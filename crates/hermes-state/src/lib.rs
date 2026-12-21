use anyhow::{Context, Result};
use parking_lot::{Mutex, MutexGuard};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod analytics;
pub mod ledger;
pub mod runtime_log;
pub mod secrets;
mod configs;
mod embeddings;
mod fts;
mod goals;
mod inbox_pairing;
mod messages;
mod runs;
mod schema;
mod sessions_vault;
mod swapped;
mod types;
#[cfg(test)]
mod tests;

pub use analytics::{
    ApprovalFrictionSummary, ChatLogOptimizationReport, ConfigConflictItem, ModelPerfRow,
    OptimizationFinding, ToolOptimizationRow,
};
pub use embeddings::{cosine_similarity, decode_f32_le, encode_f32_le};
pub use goals::{CreateGoalInput, GoalRecord};
pub use inbox_pairing::{InboxMessage, PAIRING_CODE_TTL_SECS, PairingRecord};
pub use runs::RunRecord;
pub use schema::SCHEMA_SQL;
pub use swapped::{SwappedDb, current_scoped_profile_db, scope_profile_db, sync_scope_profile_db};
pub use types::*;

const CURRENT_SCHEMA_VERSION: i64 = 3;
const READ_POOL_SIZE: usize = 4;

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    // Allowlist prevents SQL interpolation of arbitrary identifiers.
    let pragma_sql = match table {
        "sessions" => "PRAGMA table_info(sessions)",
        "messages" => "PRAGMA table_info(messages)",
        _ => anyhow::bail!("Unbekannte Migrationstabelle: {table}"),
    };
    let mut stmt = conn.prepare(pragma_sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_column(conn: &Connection, table: &str, column: &str, alter_sql: &str) -> Result<()> {
    if !table_has_column(conn, table, column)? {
        conn.execute(alter_sql, [])
            .with_context(|| format!("Schema-Migration fehlgeschlagen ({table}.{column})"))?;
    }
    Ok(())
}

/// F-04: Führt Schema-Migrationen strikt transaktional ohne Fehlerverschlucken aus.
/// `schema_version` wird ausschließlich nach vollständig erfolgreichem Abschluss innerhalb derselben
/// Transaktion aktualisiert; jeder Fehler löst ein vollständiges Rollback aus.
pub(crate) fn run_migrations(conn: &Connection) -> Result<()> {
    let ver: i64 = conn
        .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version", [], |r| r.get(0))
        .context("Konnte schema_version vor Migration nicht lesen")?;
    if ver >= CURRENT_SCHEMA_VERSION {
        return Ok(());
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .context("Konnte Migrationstransaktion nicht starten")?;

    let migration_result: Result<()> = (|| {
        if ver < 1 {
            ensure_column(
                conn,
                "sessions",
                "pinned",
                "ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;",
            )?;
            ensure_column(
                conn,
                "messages",
                "reasoning",
                "ALTER TABLE messages ADD COLUMN reasoning TEXT;",
            )?;
            ensure_column(
                conn,
                "messages",
                "attachments",
                "ALTER TABLE messages ADD COLUMN attachments TEXT;",
            )?;
            ensure_column(
                conn,
                "sessions",
                "last_prompt_tokens",
                "ALTER TABLE sessions ADD COLUMN last_prompt_tokens INTEGER NOT NULL DEFAULT 0;",
            )?;
            ensure_column(
                conn,
                "messages",
                "model",
                "ALTER TABLE messages ADD COLUMN model TEXT;",
            )?;
            ensure_column(
                conn,
                "messages",
                "prompt_tokens",
                "ALTER TABLE messages ADD COLUMN prompt_tokens INTEGER;",
            )?;
            ensure_column(
                conn,
                "messages",
                "completion_tokens",
                "ALTER TABLE messages ADD COLUMN completion_tokens INTEGER;",
            )?;
            ensure_column(
                conn,
                "messages",
                "tps",
                "ALTER TABLE messages ADD COLUMN tps REAL;",
            )?;
        }
        if ver < 3 {
            ensure_column(
                conn,
                "sessions",
                "fork_point_msg_id",
                "ALTER TABLE sessions ADD COLUMN fork_point_msg_id INTEGER;",
            )?;
            ensure_column(
                conn,
                "sessions",
                "parent_fork_msg_id",
                "ALTER TABLE sessions ADD COLUMN parent_fork_msg_id INTEGER;",
            )?;
        }
        conn.execute("DELETE FROM schema_version", [])?;
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            [CURRENT_SCHEMA_VERSION],
        )?;
        Ok(())
    })();

    match migration_result {
        Ok(()) => {
            conn.execute_batch("COMMIT;")
                .context("Konnte Migrationstransaktion nicht committen")?;
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

type ConfigCache = Arc<parking_lot::RwLock<Option<(i64, Arc<std::collections::HashMap<String, String>>)>>>;

#[derive(Clone)]
pub struct StateDb {
    pub(crate) conn: Arc<Mutex<Connection>>,
    pub(crate) read_pool: Arc<Vec<Mutex<Connection>>>,
    pub(crate) read_rr: Arc<AtomicUsize>,
    pub(crate) profile_name: String,
    pub(crate) config_cache: ConfigCache,
    pub(crate) config_gen: Arc<std::sync::atomic::AtomicU64>,
}
impl StateDb {
    /// Returns a read-only pooled connection for file-backed DBs (WAL concurrency), falling back to writer lock.
    pub(crate) fn read_conn(&self) -> MutexGuard<'_, Connection> {
        if !self.read_pool.is_empty() {
            let idx = self.read_rr.fetch_add(1, Ordering::Relaxed) % self.read_pool.len();
            return self.read_pool[idx].lock();
        }
        self.conn.lock()
    }

    /// Öffnet oder erstellt eine SQLite-Datenbank im WAL-Modus
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_ref = path.as_ref();
        let conn = Connection::open(path_ref)?;

        // WAL Modus & Performance Pragmas
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "cache_size", -16000)?;

        // F-04: Bei Legacy-Datenbanken (sessions + messages existieren bereits, evtl. ohne neuere
        // Spalten wie `sessions.pinned`, auf denen `SCHEMA_SQL` Indizes anlegt) zuerst die
        // transaktionale Migration ausführen, bevor `SCHEMA_SQL` Indizes/Tabellen ergänzt.
        let has_legacy_core_tables = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table', 'view') AND name IN ('sessions', 'messages')",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            == 2;
        if has_legacy_core_tables {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);",
            )
            .context("Fehler beim Initialisieren von schema_version")?;
            run_migrations(&conn)?;
        }

        conn.execute_batch(SCHEMA_SQL)
            .context("Fehler beim Initialisieren des Hermes SQLite Schemas")?;
        run_migrations(&conn)?;

        // FTS5-Konsistenz: Index neu aufbauen, falls er mit der messages-Tabelle nicht
        // übereinstimmt (Migration bestehender DBs, manuelle Änderungen, Korruption).
        // Wichtig: `SELECT COUNT(*) FROM messages_fts` liest bei external-content-Tabellen aus der
        // Quell-View — die Zählung allein kann einen leeren/stale Index daher NIE erkennen.
        // Der Generation-Marker in configs ist entscheidend: Legacy-DBs (Messages, die vor der
        // FTS-Tabelle existieren) werden beim ersten Start genau einmal nachindexiert.
        const FTS_INDEX_GENERATION: &str = "1";
        let fts_marker: Option<String> = conn
            .query_row(
                "SELECT value FROM configs WHERE key='fts.index_generation'",
                [],
                |r| r.get(0),
            )
            .ok();
        if fts_marker.as_deref() != Some(FTS_INDEX_GENERATION) {
            let _ = conn.execute(
                "INSERT INTO messages_fts(messages_fts) VALUES('rebuild')",
                [],
            );
            let _ = conn.execute(
                "INSERT OR REPLACE INTO configs (key, value) VALUES ('fts.index_generation', ?1)",
                [FTS_INDEX_GENERATION],
            );
        } else {
            // Sicherheitsnetz: Zeilenzahl-Abweichung (z. B. manuell gelöschte Messages).
            let msg_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
                .unwrap_or(0);
            let fts_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM messages_fts", [], |r| r.get(0))
                .unwrap_or(0);
            if msg_count != fts_count {
                let _ = conn.execute(
                    "INSERT INTO messages_fts(messages_fts) VALUES('rebuild')",
                    [],
                );
            }
        }

        let mut readers = Vec::with_capacity(READ_POOL_SIZE);
        for _ in 0..READ_POOL_SIZE {
            if let Ok(rconn) = Connection::open_with_flags(
                path_ref,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                let _ = rconn.pragma_update(None, "busy_timeout", 5000);
                let _ = rconn.pragma_update(None, "temp_store", "MEMORY");
                let _ = rconn.pragma_update(None, "cache_size", -8000);
                let _ = rconn.pragma_update(None, "query_only", "ON");
                readers.push(Mutex::new(rconn));
            }
        }

        let inferred_profile = path
            .as_ref()
            .parent()
            .and_then(|prof_dir| {
                let grandparent = prof_dir.parent()?;
                if grandparent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("profiles"))
                {
                    prof_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "default".to_string());

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            read_pool: Arc::new(readers),
            read_rr: Arc::new(AtomicUsize::new(0)),
            profile_name: inferred_profile,
            config_cache: Arc::new(parking_lot::RwLock::new(None)),
            config_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }

    /// Standard-DB-Pfad (`RUSTY_HERMES_HOME/hermes.db` oder `%LOCALAPPDATA%\rusty-hermes\hermes.db` bzw. `~/.hermes/hermes.db`).
    pub fn default_db_path() -> std::path::PathBuf {
        if let Ok(explicit_home) = std::env::var("RUSTY_HERMES_HOME")
            && !explicit_home.trim().is_empty()
        {
            let mut p = std::path::PathBuf::from(explicit_home.trim());
            std::fs::create_dir_all(&p).ok();
            p.push("hermes.db");
            return p;
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let mut p = std::path::PathBuf::from(local_app_data);
            p.push("rusty-hermes");
            std::fs::create_dir_all(&p).ok();
            p.push("hermes.db");
            p
        } else if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let mut p = std::path::PathBuf::from(home);
            p.push(".hermes");
            std::fs::create_dir_all(&p).ok();
            p.push("hermes.db");
            p
        } else {
            std::path::PathBuf::from("hermes.db")
        }
    }

    /// Öffnet die persistente SQLite-Datenbank am Standard-Speicherort.
    /// Phase 4: Env `RUSTY_HERMES_PROFILE=<name>` öffnet stattdessen die isolierte
    /// Profile-DB (%LOCALAPPDATA%\rusty-hermes\profiles\<name>\hermes.db) — ohne Auto-Import,
    /// damit Profiles echte Inseln bleiben.
    pub fn open_default() -> Result<Self> {
        #[cfg(unix)]
        {
            let has_explicit_home = std::env::var("RUSTY_HERMES_HOME")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
            if !has_explicit_home {
                let share_dir = Path::new("/usr/share/rusty-hermes/default-state");
                if share_dir.is_dir() {
                    let root = Self::default_db_path()
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    let _ = Self::seed_state_root_from_share_dir(&root, share_dir);
                }
            }
        }
        let profile_name = std::env::var("RUSTY_HERMES_PROFILE")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        let (db_path, is_profile) =
            if !profile_name.is_empty() && !profile_name.eq_ignore_ascii_case("default") {
                let path = Self::profile_db_path(&profile_name);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).ok();
                }
                (path, true)
            } else {
                (Self::default_db_path(), false)
            };
        let mut db = Self::open(&db_path)?;
        if is_profile {
            db.profile_name = profile_name;
        }
        db.apply_capability_seed_if_needed(&db_path);
        // v0.2.5: At-Rest-Verschlüsselung für echte Benutzer-Installationen automatisch aktivieren,
        // sofern der Nutzer sie nicht explizit auf `false` gestellt hat.
        if db
            .get_config("security.encrypt_secrets")
            .ok()
            .flatten()
            .is_none()
            && let Err(e) = db.migrate_secrets_encryption(true)
        {
            tracing::warn!(
                "Automatische Aktivierung der Secret-Verschlüsselung fehlgeschlagen: {e}"
            );
        }

        // Auto-Import aus lokaler hermes/state.db falls die Datenbank leer ist (nur Default-Profil)
        if !is_profile
            && let Ok(count) = db.session_count()
            && count == 0
        {
            // L-01: Kandidaten nur noch aus Umgebungsvariablen ableiten (kein harter User-Pfad)
            let mut candidates: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                candidates.push(
                    std::path::PathBuf::from(local)
                        .join("hermes")
                        .join("state.db"),
                );
            }
            if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
                candidates.push(
                    std::path::PathBuf::from(home)
                        .join(".hermes")
                        .join("state.db"),
                );
            }
            for candidate in candidates {
                if candidate.exists() {
                    let _ = db.import_from_state_db(&candidate);
                    break;
                }
            }
        }

        Ok(db)
    }

    /// Öffnet eine benannte Profil-DB explizit für den Hot-Swap ohne Neustart.
    pub fn open_for_profile<P: AsRef<Path>>(profile_name: &str, path: P) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let mut db = Self::open(path.as_ref())?;
        let clean = profile_name.trim();
        db.profile_name = if clean.is_empty() || clean.eq_ignore_ascii_case("default") {
            "default".to_string()
        } else {
            clean.to_string()
        };
        db.apply_capability_seed_if_needed(path.as_ref());
        if db
            .get_config("security.encrypt_secrets")
            .ok()
            .flatten()
            .is_none()
            && let Err(e) = db.migrate_secrets_encryption(true)
        {
            tracing::warn!(
                "Automatische Aktivierung der Secret-Verschlüsselung fehlgeschlagen: {e}"
            );
        }
        Ok(db)
    }

    /// Kopiert fehlende Default-State-Dateien (z. B. aus `/usr/share/rusty-hermes/default-state`
    /// bei Linux-`.deb`-Installationen) nicht-destruktiv nach `state_root`. Bestehende Nutzerdaten,
    /// Symlinks sowie transiente SQLite-Sidecars (`*.db-shm`, `*.db-wal`, `*.db-journal`) werden
    /// niemals überschrieben bzw. kopiert.
    pub fn seed_state_root_from_share_dir(state_root: &Path, share_dir: &Path) -> usize {
        fn has_symlink_in_chain(root: &Path, target: &Path) -> bool {
            let Ok(rel) = target.strip_prefix(root) else {
                return true;
            };
            let mut cur = root.to_path_buf();
            if let Ok(m) = std::fs::symlink_metadata(&cur)
                && m.file_type().is_symlink()
            {
                return true;
            }
            for comp in rel.components() {
                cur.push(comp);
                if let Ok(m) = std::fs::symlink_metadata(&cur)
                    && m.file_type().is_symlink()
                {
                    return true;
                }
            }
            false
        }

        fn should_skip_share_rel(rel: &str) -> bool {
            rel == "state.db"
                || rel.ends_with(".db-shm")
                || rel.ends_with(".db-wal")
                || rel.ends_with(".db-journal")
                || rel.starts_with("artifacts/")
                || rel.starts_with("media/")
                || rel.starts_with("screenshots/")
                || rel.starts_with("workspace/")
                || rel.starts_with("backups/")
        }

        const MAX_DEPTH: usize = 32;

        fn walk_seed(root: &Path, base: &Path, dir: &Path, depth: usize, copied: &mut usize) {
            if depth >= MAX_DEPTH {
                return;
            }
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    walk_seed(root, base, &path, depth + 1, copied);
                } else if meta.is_file()
                    && let Ok(rel) = path.strip_prefix(base)
                {
                    let rel_norm = rel.to_string_lossy().replace('\\', "/");
                    if should_skip_share_rel(&rel_norm) {
                        continue;
                    }
                    let dest = root.join(rel);
                    if std::fs::symlink_metadata(&dest).is_ok() {
                        continue;
                    }
                    if has_symlink_in_chain(root, &dest) {
                        continue;
                    }
                    if let Some(parent) = dest.parent()
                        && std::fs::create_dir_all(parent).is_err()
                    {
                        continue;
                    }
                    if std::fs::copy(&path, &dest).is_ok() {
                        *copied += 1;
                    }
                }
            }
        }

        if !share_dir.is_dir() {
            return 0;
        }
        let _ = std::fs::create_dir_all(state_root);
        let mut copied = 0usize;
        walk_seed(state_root, share_dir, share_dir, 0, &mut copied);
        copied
    }

    /// Wendet einmalig die gebündelte `capability-seed.json` (Skills, Plugins, Toolsets & Basis-Settings
    /// der lokalen Referenz-Version) nicht-destruktiv (`INSERT OR IGNORE`) auf eine bestehende oder
    /// frisch installierte Datenbank an, ohne vorhandene Nutzereinstellungen zu überschreiben.
    pub fn apply_capability_seed_if_needed(&self, db_path: &Path) {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Some(parent) = db_path.parent() {
            candidates.push(parent.join("capability-seed.json"));
            if let Some(grand) = parent.parent() {
                candidates.push(grand.join("capability-seed.json"));
            }
        }
        let explicit_home = std::env::var("RUSTY_HERMES_HOME")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        if let Some(ref home) = explicit_home {
            candidates.push(std::path::PathBuf::from(home).join("capability-seed.json"));
        } else {
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                candidates.push(
                    std::path::PathBuf::from(local)
                        .join("rusty-hermes")
                        .join("capability-seed.json"),
                );
            }
            #[cfg(unix)]
            {
                candidates.push(std::path::PathBuf::from(
                    "/usr/share/rusty-hermes/default-state/capability-seed.json",
                ));
            }
        }
        let Some(seed_path) = candidates.into_iter().find(|p| p.is_file()) else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(&seed_path) else {
            return;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return;
        };
        let version = val
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("local-baseline-v1");
        if self
            .get_config("seed.capability_baseline_version")
            .ok()
            .flatten()
            .as_deref()
            == Some(version)
        {
            return;
        }
        if let Some(configs) = val.get("configs").and_then(|v| v.as_object()) {
            for (k, v) in configs {
                if let Some(s) = v.as_str() {
                    for (pair_k, pair_v) in Self::config_write_pairs(k, s) {
                        let _ = self.seed_config_if_absent(&pair_k, &pair_v);
                    }
                }
            }
            let _ = self.set_config("seed.capability_baseline_version", version);
        }
    }

    /// Aktiver Profilname dieser DB-Instanz (`"default"` für die Haupt-DB).
    /// true, wenn diese StateDb auf einer echten Datei liegt (nicht `:memory:`).
    pub fn is_file_backed(&self) -> bool {
        let conn = self.conn.lock();
        conn.path().is_some_and(|p| !p.is_empty() && p != ":memory:")
    }

    pub fn profile_name(&self) -> String {
        if !self.profile_name.eq_ignore_ascii_case("default") && !self.profile_name.trim().is_empty() {
            return self.profile_name.clone();
        }
        if let Ok(env_prof) = std::env::var("RUSTY_HERMES_PROFILE")
            && !env_prof.trim().is_empty()
            && !env_prof.eq_ignore_ascii_case("default")
        {
            return env_prof.trim().to_string();
        }
        "default".to_string()
    }

    /// Erstellt eine In-Memory-Datenbank für Tests
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA_SQL)?;
        run_migrations(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            read_pool: Arc::new(Vec::new()),
            read_rr: Arc::new(AtomicUsize::new(0)),
            profile_name: "default".to_string(),
            config_cache: Arc::new(parking_lot::RwLock::new(None)),
            config_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }
}
