use anyhow::{Context, Result};
use hermes_types::{Message, Role, ToolCall};
use parking_lot::Mutex;
use rusqlite::{Connection, params};
use std::path::Path;
use std::sync::Arc;

pub mod ledger;
pub mod runtime_log;
pub mod secrets;

pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_prompts (
    hash TEXT PRIMARY KEY,
    prompt TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    runtime_revision INTEGER NOT NULL DEFAULT 0,
    runtime_generation INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL,
    created_source TEXT,
    user_id TEXT,
    session_key TEXT,
    chat_id TEXT,
    chat_type TEXT,
    thread_id TEXT,
    display_name TEXT,
    origin_json TEXT,
    expiry_finalized INTEGER DEFAULT 0,
    model TEXT,
    model_config TEXT,
    system_prompt TEXT,
    system_prompt_hash TEXT,
    parent_session_id TEXT,
    started_at REAL NOT NULL,
    ended_at REAL,
    end_reason TEXT,
    message_count INTEGER DEFAULT 0,
    tool_call_count INTEGER DEFAULT 0,
    input_tokens INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    cache_read_tokens INTEGER DEFAULT 0,
    cache_write_tokens INTEGER DEFAULT 0,
    reasoning_tokens INTEGER DEFAULT 0,
    cwd TEXT,
    git_branch TEXT,
    git_repo_root TEXT,
    title TEXT,
    last_activity_at REAL,
    pinned INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    last_prompt_tokens INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT,
    reasoning TEXT,
    tool_call_id TEXT,
    tool_calls TEXT,
    tool_name TEXT,
    attachments TEXT,
    timestamp REAL NOT NULL,
    token_count INTEGER,
    active INTEGER NOT NULL DEFAULT 1,
    message_uid TEXT,
    model TEXT,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    tps REAL
);

CREATE TABLE IF NOT EXISTS configs (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Phase 1: Todo-Liste pro Session (todo_list-Tool)
CREATE TABLE IF NOT EXISTS todos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    completed_at REAL
);

CREATE INDEX IF NOT EXISTS idx_todos_session ON todos(session_id);

-- Phase 2.3: Message-History-Checkpoints für Rewind (Snapshot vor Tool-Batches)
CREATE TABLE IF NOT EXISTS checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    label TEXT,
    last_message_rowid INTEGER NOT NULL DEFAULT 0,
    message_count INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_session ON checkpoints(session_id);

-- Phase 2.7: Async-Delegationen (Subagents) — Status + Ergebnis pro Delegation
CREATE TABLE IF NOT EXISTS async_delegations (
    id TEXT PRIMARY KEY,
    parent_session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    child_session_id TEXT NOT NULL,
    goal TEXT NOT NULL,
    context TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    result_summary TEXT,
    error TEXT,
    created_at REAL NOT NULL,
    finished_at REAL
);

CREATE INDEX IF NOT EXISTS idx_delegations_parent ON async_delegations(parent_session_id);

-- Stage B: Vault (Credential-/Secret-Speicher für JSON-RPC `vault.*`)
CREATE TABLE IF NOT EXISTS vault_items (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT 'admin',
    source TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

-- Phase 3: Delivery-Ledger für Chat-Plattformen (Telegram/Discord/Slack)
CREATE TABLE IF NOT EXISTS platform_deliveries (
    id TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    chat_id TEXT NOT NULL,
    user_id TEXT,
    content TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    error TEXT,
    created_at REAL NOT NULL,
    delivered_at REAL
);

CREATE INDEX IF NOT EXISTS idx_platform_deliveries ON platform_deliveries(platform, chat_id);

-- Phase 5: Idempotency-Keys für die OpenAI-kompatible API (/v1/chat/completions)
CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key TEXT PRIMARY KEY,
    session_id TEXT,
    response_json TEXT NOT NULL,
    created_at REAL NOT NULL
);

-- Paket 2: Sicherheits-Audit-Log & persistente Session-Approvals
CREATE TABLE IF NOT EXISTS security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    session_id TEXT,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    tool_name TEXT,
    risk_level TEXT,
    detail TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON security_audit_logs(id DESC);

CREATE TABLE IF NOT EXISTS approved_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    pattern_key TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    input_summary TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(session_id, pattern_key)
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id);
CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages(timestamp);

-- Phase 1: Volltextsuche über alle Nachrichten (session_search-Tool) —
-- spiegelt das FTS5-Design des Original-Hermes (externer Content, Tool-Prefix-Truncation).
CREATE VIEW IF NOT EXISTS messages_fts_src AS
    SELECT id,
           CASE WHEN role = 'tool'
                THEN substr(COALESCE(content, ''), 1, 8192)
                ELSE content END AS content,
           tool_name, tool_calls
    FROM messages;

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    content,
    tool_name,
    tool_calls,
    content='messages_fts_src',
    content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS messages_fts_insert AFTER INSERT ON messages
BEGIN
    INSERT INTO messages_fts(rowid, content, tool_name, tool_calls)
    VALUES (new.id,
            CASE WHEN new.role = 'tool' THEN substr(COALESCE(new.content, ''), 1, 8192) ELSE new.content END,
            new.tool_name, new.tool_calls);
END;

CREATE TRIGGER IF NOT EXISTS messages_fts_delete AFTER DELETE ON messages
BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, content, tool_name, tool_calls)
    VALUES ('delete', old.id,
            CASE WHEN old.role = 'tool' THEN substr(COALESCE(old.content, ''), 1, 8192) ELSE old.content END,
            old.tool_name, old.tool_calls);
END;

CREATE TRIGGER IF NOT EXISTS messages_fts_update AFTER UPDATE OF content, tool_name, tool_calls, role ON messages
WHEN (old.content IS NOT new.content
    OR old.tool_name IS NOT new.tool_name
    OR old.tool_calls IS NOT new.tool_calls
    OR old.role IS NOT new.role)
BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, content, tool_name, tool_calls)
    VALUES ('delete', old.id,
            CASE WHEN old.role = 'tool' THEN substr(COALESCE(old.content, ''), 1, 8192) ELSE old.content END,
            old.tool_name, old.tool_calls);
    INSERT INTO messages_fts(rowid, content, tool_name, tool_calls)
    VALUES (new.id,
            CASE WHEN new.role = 'tool' THEN substr(COALESCE(new.content, ''), 1, 8192) ELSE new.content END,
            new.tool_name, new.tool_calls);
END;
"#;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub source: String,
    pub model: Option<String>,
    pub last_activity_at: f64,
    pub message_count: i64,
    pub title: Option<String>,
    pub pinned: bool,
    /// Phase 4: Parent-Session (Delegation/Branch) — für die Starmap.
    #[serde(default)]
    pub parent_session_id: Option<String>,
}

/// Stage B: Vault-Eintrag (Credential/Secret). `value` wird nur bei `include_values=true` geliefert.
#[derive(Debug, Clone, serde::Serialize)]
pub struct VaultItem {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub updated_at: f64,
}

/// Per-message usage and model metadata stored alongside assistant messages.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct MessageMeta {
    pub model: Option<String>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub tps: Option<f64>,
}

/// Paket 2: Persistenter Sicherheits-Audit-Log-Eintrag.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecurityAuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub session_id: Option<String>,
    pub category: String,
    pub action: String,
    pub tool_name: Option<String>,
    pub risk_level: Option<String>,
    pub detail: String,
}

/// Paket 2: Persistiertes Approval-Pattern für eine Session.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ApprovedPatternRecord {
    pub id: i64,
    pub session_id: String,
    pub pattern_key: String,
    pub tool_name: String,
    pub input_summary: String,
    pub created_at: String,
}

/// Paket 2: Status der lokalen DPAPI-Verschlüsselung für Secrets & Vault.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SecretsEncryptionStatus {
    pub supported: bool,
    pub enabled: bool,
    pub encrypted_config_keys: usize,
    pub plaintext_sensitive_keys: usize,
    pub encrypted_vault_items: usize,
    pub plaintext_vault_items: usize,
}

/// Paket 4: Diagnose- & Wartungs-Statistiken der SQLite-Datenbank.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct DbMaintenanceStats {
    pub db_path: Option<String>,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
    pub integrity: String,
    pub session_count: i64,
    pub message_count: i64,
    pub audit_count: i64,
    pub approved_pattern_count: i64,
    pub profile: String,
}

/// Phase 1: Eintrag der Todo-Liste einer Session.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TodoItem {
    pub id: i64,
    pub text: String,
    pub done: bool,
}

/// Phase 2.3: Message-History-Checkpoint (Snapshot-Stand vor einem Tool-Batch).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Checkpoint {
    pub id: i64,
    pub session_id: String,
    pub label: Option<String>,
    /// Rowid der letzten in den Snapshot einbezogenen Nachricht.
    pub last_message_rowid: i64,
    pub message_count: i64,
    pub created_at: f64,
}

/// Phase 2.7: Async-Delegation (Subagent) — Status + Ergebnis einer delegierten Aufgabe.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Delegation {
    pub id: String,
    pub parent_session_id: String,
    /// Session des Subagenten (Live-Transkript via get_messages).
    pub child_session_id: String,
    pub goal: String,
    pub context: Option<String>,
    /// running | completed | failed | stopped | timed_out
    pub status: String,
    pub result_summary: Option<String>,
    pub error: Option<String>,
    pub created_at: f64,
    pub finished_at: Option<f64>,
}

/// Phase 3: Delivery-Ledger-Eintrag für Chat-Plattformen (Telegram/Discord/Slack).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlatformDelivery {
    pub id: String,
    pub platform: String,
    pub chat_id: String,
    pub user_id: Option<String>,
    pub content: String,
    /// pending | delivered | failed
    pub status: String,
    pub error: Option<String>,
    pub created_at: f64,
    pub delivered_at: Option<f64>,
}

/// Phase 1: Treffer einer Volltextsuche über Nachrichten (session_search-Tool).
#[derive(Debug, Clone, serde::Serialize)]
pub struct FtsHit {
    pub id: i64,
    pub session_id: String,
    pub role: String,
    pub tool_name: Option<String>,
    pub timestamp: f64,
    /// Kurzer Kontext-Ausschnitt um den Treffer (FTS5-Snippet).
    pub snippet: String,
}

// ── WP-1.2: session_search support types (upstream parity) ────────────────────────────────────

/// One FTS5 discovery hit with session metadata (upstream `_DISCOVER_SEARCH_FIELDS`).
#[derive(Debug, Clone)]
pub struct DiscoverHit {
    pub id: i64,
    pub session_id: String,
    pub role: String,
    pub snippet: String,
    pub timestamp: f64,
    pub tool_name: Option<String>,
    pub source: Option<String>,
    pub model: Option<String>,
    pub session_started: Option<f64>,
}

/// Upstream `get_messages_around`: up to `window` messages either side of an anchor id (ascending).
#[derive(Debug, Clone, Default)]
pub struct MessagesAround {
    pub window: Vec<(i64, Message)>,
    pub messages_before: i64,
    pub messages_after: i64,
}

/// Upstream `get_anchored_view`: anchored window plus session bookends.
#[derive(Debug, Clone, Default)]
pub struct AnchoredView {
    pub window: Vec<(i64, Message)>,
    pub messages_before: i64,
    pub messages_after: i64,
    pub bookend_start: Vec<(i64, Message)>,
    pub bookend_end: Vec<(i64, Message)>,
}

/// One browse row (upstream `list_recent_sessions_bounded`, simplified — see method docs).
#[derive(Debug, Clone)]
pub struct RecentSession {
    pub id: String,
    pub title: Option<String>,
    pub source: String,
    pub started_at: f64,
    pub last_active: f64,
    pub message_count: i64,
    pub preview: String,
}

/// Full session metadata for the session_search tool (upstream `get_session`).
#[derive(Debug, Clone)]
pub struct SessionMeta {
    pub id: String,
    pub title: Option<String>,
    pub source: String,
    pub model: Option<String>,
    pub started_at: f64,
    pub end_reason: Option<String>,
    pub parent_session_id: Option<String>,
}

#[derive(Clone)]
pub struct StateDb {
    conn: Arc<Mutex<Connection>>,
    profile_name: String,
}

impl StateDb {
    /// Öffnet oder erstellt eine SQLite-Datenbank im WAL-Modus
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conn = Connection::open(path)?;

        // WAL Modus & Performance Pragmas
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        conn.execute_batch(SCHEMA_SQL)
            .context("Fehler beim Initialisieren des Hermes SQLite Schemas")?;

        let _ = conn.execute(
            "ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;",
            [],
        );
        // Phase 4: Denkprozess/CoT persistieren (Legacy-DBs migrieren idempotent)
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN reasoning TEXT;", []);
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN attachments TEXT;", []);
        let _ = conn.execute(
            "ALTER TABLE sessions ADD COLUMN last_prompt_tokens INTEGER NOT NULL DEFAULT 0;",
            [],
        );
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN model TEXT;", []);
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN prompt_tokens INTEGER;", []);
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN completion_tokens INTEGER;", []);
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN tps REAL;", []);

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

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            profile_name: "default".to_string(),
        })
    }

    /// Standard-DB-Pfad (%LOCALAPPDATA%\rusty-hermes\hermes.db bzw. ~/.hermes/hermes.db).
    pub fn default_db_path() -> std::path::PathBuf {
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
        Ok(db)
    }

    /// Wendet einmalig die gebündelte `capability-seed.json` (Skills, Plugins, Toolsets & Basis-Settings
    /// der lokalen Referenz-Version) auf eine bestehende oder frisch installierte Datenbank an.
    pub fn apply_capability_seed_if_needed(&self, db_path: &Path) {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Some(parent) = db_path.parent() {
            candidates.push(parent.join("capability-seed.json"));
            if let Some(grand) = parent.parent() {
                candidates.push(grand.join("capability-seed.json"));
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                std::path::PathBuf::from(local)
                    .join("rusty-hermes")
                    .join("capability-seed.json"),
            );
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
                    let _ = self.set_config(k, s);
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
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            profile_name: "default".to_string(),
        })
    }
}

/// WP-4.5: Swappable aktive Profil-Datenbank — Hot-Switch ohne Neustart (multiplex_profiles).
///
/// Soundness: Alle geöffneten Profil-DBs bleiben in `kept` für die Lebensdauer des
/// SwappedDb leben (werden nie dropped), daher zeigen Deref-Referenzen immer auf
/// lebende Allokationen. StateDb nutzt Interior Mutability (eigene Mutex<Connection>),
/// daher sind parallele Shared-References sicher. NICHT tun: verschachtelte `db`-
/// Ausdrücke in einer Statement (zweites Lock desselben Mutex → Deadlock).
#[derive(Clone)]
pub struct SwappedDb {
    /// WP-4.5: Shared Inner — Clones teilen denselben Swap-Zustand.
    inner: Arc<SwappedDbInner>,
}

/// Append-only Pool von `Arc<T>`: Elemente werden niemals entfernt oder ersetzt,
/// sodass einmal zurückgegebene Rohzeiger (`&*Arc::as_ptr(...)`) für die gesamte
/// Lebensdauer von `SwappedDbInner` gültig bleiben, selbst wenn der `Vec` reallokiert.
struct AppendOnlyArcPool<T>(std::sync::Mutex<Vec<Arc<T>>>);

impl<T> AppendOnlyArcPool<T> {
    fn new(initial: Arc<T>) -> Self {
        Self(std::sync::Mutex::new(vec![initial]))
    }

    fn get_cloned(&self, idx: usize) -> Arc<T> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&guard[idx])
    }

    fn push_if_absent(&self, item: Arc<T>) -> usize {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|d| Arc::ptr_eq(d, &item)) {
            pos
        } else {
            guard.push(item);
            guard.len() - 1
        }
    }

    fn ptr_at(&self, idx: usize) -> *const T {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Arc::as_ptr(guard.get(idx).expect("current index in range"))
    }

    fn ptr_for_arc(&self, item: &Arc<T>) -> *const T {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.iter().find(|d| Arc::ptr_eq(d, item)) {
            Arc::as_ptr(existing)
        } else {
            guard.push(Arc::clone(item));
            Arc::as_ptr(guard.last().expect("just pushed"))
        }
    }

    fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

struct SwappedDbInner {
    kept: AppendOnlyArcPool<StateDb>,
    current: std::sync::atomic::AtomicUsize,
}

tokio::task_local! {
    /// Stufe 3: Request-/Task-lokaler Profil-DB-Scope für echtes Multi-Profile-Multiplexing.
    pub static TASK_PROFILE_DB: Arc<StateDb>;
}

/// Führt ein Future mit einer festen task-lokalen Profil-DB aus.
pub async fn scope_profile_db<F, R>(db: Arc<StateDb>, fut: F) -> R
where
    F: std::future::Future<Output = R>,
{
    TASK_PROFILE_DB.scope(db, fut).await
}

/// Führt einen synchronen Closure mit einer festen task-lokalen Profil-DB aus.
pub fn sync_scope_profile_db<F, R>(db: Arc<StateDb>, f: F) -> R
where
    F: FnOnce() -> R,
{
    TASK_PROFILE_DB.sync_scope(db, f)
}

/// Liefert den aktuell task-lokal gebundenen DB-Handle, falls ein Request-Scope aktiv ist.
pub fn current_scoped_profile_db() -> Option<Arc<StateDb>> {
    TASK_PROFILE_DB.try_with(|db| db.clone()).ok()
}

impl SwappedDb {
    pub fn new(db: Arc<StateDb>) -> Self {
        Self {
            inner: Arc::new(SwappedDbInner {
                kept: AppendOnlyArcPool::new(db),
                current: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// Aktueller DB-Handle — respektiert einen aktiven `TASK_PROFILE_DB`-Scope vor dem globalen Index.
    pub fn current(&self) -> Arc<StateDb> {
        if let Some(scoped) = current_scoped_profile_db() {
            return scoped;
        }
        let idx = self.inner.current.load(std::sync::atomic::Ordering::SeqCst);
        self.inner.kept.get_cloned(idx)
    }

    /// Verankert einen DB-Handle im `kept`-Pool ohne den globalen Index für andere Tasks umzuschalten.
    pub fn ensure_kept(&self, db: &Arc<StateDb>) {
        self.inner.kept.push_if_absent(Arc::clone(db));
    }

    /// Hot-Swap der aktiven Profil-DB; die alte bleibt in `kept` (keine UAF).
    /// Bereits geöffnete DBs werden per Pointer wiederverwendet (keine doppelte Verbindung).
    pub fn swap(&self, new_db: Arc<StateDb>) {
        let pos = self.inner.kept.push_if_absent(new_db);
        self.inner.current.store(pos, std::sync::atomic::Ordering::SeqCst);
    }

    /// Anzahl der geöffneten Profil-DBs (Diagnostics).
    pub fn opened_count(&self) -> usize {
        self.inner.kept.len()
    }
}

impl std::ops::Deref for SwappedDb {
    type Target = StateDb;
    fn deref(&self) -> &StateDb {
        // SAFETY: `AppendOnlyArcPool` erlaubt nur das Hinzufügen (nie Entfernen/Überschreiben)
        // von `Arc<StateDb>`. Die `Arc`-Allokation bleibt daher für die gesamte Lebensdauer von
        // `SwappedDbInner` gültig (unabhängig von `Vec`-Reallokationen). `StateDb` nutzt nur
        // Interior Mutability (`Mutex<Connection>`).
        if let Some(scoped) = current_scoped_profile_db() {
            return unsafe { &*self.inner.kept.ptr_for_arc(&scoped) };
        }
        let idx = self.inner.current.load(std::sync::atomic::Ordering::SeqCst);
        unsafe { &*self.inner.kept.ptr_at(idx) }
    }
}

impl StateDb {
    /// Legt eine neue Session an
    pub fn create_session(&self, id: &str, source: &str, model: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            r#"INSERT INTO sessions (id, source, model, started_at, last_activity_at) 
               VALUES (?1, ?2, ?3, ?4, ?4)"#,
            params![id, source, model, now],
        )?;
        Ok(())
    }

    /// Idempotentes Session-Upsert: legt eine fehlende Session an, aktualisiert
    /// `last_activity_at` und trägt ein leeres `model` nach (verhindert verwaiste Messages).
    pub fn ensure_session(&self, id: &str, source: &str, model: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            r#"INSERT OR IGNORE INTO sessions (id, source, model, started_at, last_activity_at)
               VALUES (?1, ?2, ?3, ?4, ?4)"#,
            params![id, source, model, now],
        )?;
        if let Some(m) = model.map(str::trim).filter(|m| !m.is_empty()) {
            conn.execute(
                "UPDATE sessions
                 SET model = CASE WHEN model IS NULL OR TRIM(model) = '' THEN ?2 ELSE model END,
                     last_activity_at = ?3
                 WHERE id = ?1",
                params![id, m, now],
            )?;
        } else {
            conn.execute(
                "UPDATE sessions SET last_activity_at = ?2 WHERE id = ?1",
                params![id, now],
            )?;
        }
        Ok(())
    }

    /// Fügt eine Nachricht zur Session hinzu
    pub fn append_message(&self, session_id: &str, msg: &Message) -> Result<i64> {
        let conn = self.conn.lock();
        let role_str = match msg.role {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        };

        let tool_calls_json = msg
            .tool_calls
            .as_ref()
            .map(|tc| serde_json::to_string(tc).unwrap_or_default());
        let attachments_json = msg
            .attachments
            .as_ref()
            .filter(|a| !a.is_empty())
            .and_then(|att| serde_json::to_string(att).ok());

        let timestamp_sec = msg.timestamp.timestamp_millis() as f64 / 1000.0;

        conn.execute(
            r#"INSERT INTO messages (session_id, role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp, message_uid)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"#,
            params![
                session_id,
                role_str,
                msg.content,
                msg.reasoning,
                msg.tool_call_id,
                tool_calls_json,
                msg.name,
                attachments_json,
                timestamp_sec,
                msg.id
            ],
        )?;

        let message_id = conn.last_insert_rowid();
        let added_tool_calls = msg.tool_calls.as_ref().map(|v| v.len() as i64).unwrap_or(0);

        // Session-Zähler aktualisieren
        conn.execute(
            r#"UPDATE sessions SET 
                message_count = message_count + 1,
                tool_call_count = COALESCE(tool_call_count, 0) + ?3,
                last_activity_at = ?2 
               WHERE id = ?1"#,
            params![session_id, timestamp_sec, added_tool_calls],
        )?;

        Ok(message_id)
    }

    /// Liest alle aktiven Nachrichten einer Session in chronologischer Reihenfolge
    pub fn get_messages(&self, session_id: &str) -> Result<Vec<Message>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            // COALESCE: Legacy-Zeilen ohne message_uid (vor der Spalte eingefügt) → Rowid als Fallback
            r#"SELECT COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp
               FROM messages 
               WHERE session_id = ?1 AND active = 1 
               ORDER BY id ASC"#,
        )?;

        let rows = stmt.query_map(params![session_id], |row| {
            let id: String = row.get(0)?;
            let role_raw: String = row.get(1)?;
            let content: Option<String> = row.get(2)?;
            let reasoning: Option<String> = row.get(3)?;
            let tool_call_id: Option<String> = row.get(4)?;
            let tool_calls_raw: Option<String> = row.get(5)?;
            let name: Option<String> = row.get(6)?;
            let attachments_raw: Option<String> = row.get(7)?;
            let timestamp_sec: f64 = row.get(8)?;

            let role = match role_raw.as_str() {
                "system" => Role::System,
                "user" => Role::User,
                "assistant" => Role::Assistant,
                "tool" => Role::Tool,
                _ => Role::User,
            };

            let tool_calls: Option<Vec<ToolCall>> = tool_calls_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok());
            let attachments: Option<Vec<hermes_types::Attachment>> = attachments_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok());

            let timestamp =
                chrono::DateTime::from_timestamp_millis((timestamp_sec * 1000.0) as i64)
                    .unwrap_or_else(chrono::Utc::now);

            Ok(Message {
                id,
                role,
                content,
                reasoning,
                tool_calls,
                tool_call_id,
                name,
                attachments,
                timestamp,
            })
        })?;

        let mut messages = Vec::new();
        for r in rows {
            messages.push(r?);
        }
        Ok(messages)
    }

    /// Liefert die Nachrichten einer Session mit ihren Integer-IDs (für Scroll-/Anker-Operationen).
    pub fn get_messages_with_ids(&self, session_id: &str) -> Result<Vec<(i64, Message)>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            // COALESCE: Legacy-Zeilen ohne message_uid (vor der Spalte eingefügt) → Rowid als Fallback
            r#"SELECT id, COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp
               FROM messages 
               WHERE session_id = ?1 AND active = 1 
               ORDER BY id ASC"#,
        )?;

        let rows = stmt.query_map(params![session_id], Self::row_to_message)?;

        let mut messages = Vec::new();
        for r in rows {
            messages.push(r?);
        }
        Ok(messages)
    }

    /// Phase 2.1: Deaktiviert Nachrichten weich (active=0) — sie bleiben in der DB und im FTS-Index
    /// (weil nur das `active`-Flag kippt, feuern keine FTS-Triggers), sind aber nicht mehr Teil der aktiven History.
    pub fn deactivate_messages(&self, session_id: &str, ids: &[i64]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let conn = self.conn.lock();
        let placeholders = vec!["?"; ids.len()].join(",");
        let sql = format!(
            "UPDATE messages SET active = 0 WHERE session_id = ?1 AND id IN ({})",
            placeholders
        );
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> =
            vec![Box::new(session_id.to_string())];
        for id in ids {
            params.push(Box::new(*id));
        }
        let param_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        Ok(conn.execute(&sql, param_refs.as_slice())?)
    }

    /// Phase 2.1: Aktualisiert den Content einer Nachricht an Ort und Stelle (Compaction-Summary-Update).
    pub fn update_message_content(&self, id: i64, content: &str) -> Result<usize> {
        let conn = self.conn.lock();
        Ok(conn.execute(
            "UPDATE messages SET content = ?2 WHERE id = ?1",
            params![id, content],
        )?)
    }

    /// Speichert Modell-, Token- und Geschwindigkeitsmetadaten für eine persistierte Nachricht.
    pub fn set_message_meta(&self, row_id: i64, meta: &MessageMeta) -> Result<()> {
        let conn = self.conn.lock();
        let total = match (meta.prompt_tokens, meta.completion_tokens) {
            (Some(p), Some(c)) => Some(p.saturating_add(c)),
            (Some(p), None) => Some(p),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        };
        conn.execute(
            "UPDATE messages SET model = ?2, prompt_tokens = ?3, completion_tokens = ?4, tps = ?5, token_count = COALESCE(?6, token_count) WHERE id = ?1",
            params![
                row_id,
                meta.model,
                meta.prompt_tokens,
                meta.completion_tokens,
                meta.tps,
                total
            ],
        )?;
        Ok(())
    }

    /// Lädt alle pro-Nachricht gespeicherten Nutzungsmetadaten einer Session (Key = RowID).
    pub fn get_session_message_metas(
        &self,
        session_id: &str,
    ) -> Result<std::collections::HashMap<i64, MessageMeta>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, model, prompt_tokens, completion_tokens, tps
             FROM messages
             WHERE session_id = ?1 AND active = 1
               AND (model IS NOT NULL OR prompt_tokens IS NOT NULL OR completion_tokens IS NOT NULL OR tps IS NOT NULL)",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            let id: i64 = row.get(0)?;
            let meta = MessageMeta {
                model: row.get(1)?,
                prompt_tokens: row.get(2)?,
                completion_tokens: row.get(3)?,
                tps: row.get(4)?,
            };
            Ok((id, meta))
        })?;
        let mut map = std::collections::HashMap::new();
        for r in rows {
            let (id, meta) = r?;
            map.insert(id, meta);
        }
        Ok(map)
    }

    /// Phase 2.3: Erzeugt einen Checkpoint-Snapshot des aktuellen History-Stands.
    /// Hält max. `max_checkpoints` pro Session (älteste werden entfernt).
    pub fn create_checkpoint(
        &self,
        session_id: &str,
        label: Option<&str>,
        max_checkpoints: i64,
    ) -> Result<i64> {
        let conn = self.conn.lock();
        let last_rowid: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(id), 0) FROM messages WHERE session_id = ?1 AND active = 1",
                params![session_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let message_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE session_id = ?1 AND active = 1",
                params![session_id],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            "INSERT INTO checkpoints (session_id, label, last_message_rowid, message_count, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![session_id, label, last_rowid, message_count, now],
        )?;
        let checkpoint_id = conn.last_insert_rowid();

        // Cap: älteste Checkpoints der Session entfernen
        if max_checkpoints > 0 {
            conn.execute(
                r#"DELETE FROM checkpoints WHERE session_id = ?1 AND id NOT IN (
                       SELECT id FROM checkpoints WHERE session_id = ?1 ORDER BY id DESC LIMIT ?2
                   )"#,
                params![session_id, max_checkpoints],
            )?;
        }

        Ok(checkpoint_id)
    }

    /// Phase 2.3: Listet die Checkpoints einer Session (neueste zuerst).
    pub fn list_checkpoints(&self, session_id: &str) -> Result<Vec<Checkpoint>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, session_id, label, last_message_rowid, message_count, created_at FROM checkpoints WHERE session_id = ?1 ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            Ok(Checkpoint {
                id: row.get(0)?,
                session_id: row.get(1)?,
                label: row.get(2)?,
                last_message_rowid: row.get(3)?,
                message_count: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        let mut checkpoints = Vec::new();
        for r in rows {
            checkpoints.push(r?);
        }
        Ok(checkpoints)
    }

    /// Phase 2.3: Rewind — deaktiviert alle aktiven Nachrichten nach dem Checkpoint-Stand (weich, FTS bleibt erhalten).
    pub fn rewind_to_checkpoint(&self, checkpoint_id: i64) -> Result<usize> {
        let conn = self.conn.lock();
        let (session_id, last_rowid): (String, i64) = conn.query_row(
            "SELECT session_id, last_message_rowid FROM checkpoints WHERE id = ?1",
            params![checkpoint_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(conn.execute(
            "UPDATE messages SET active = 0 WHERE session_id = ?1 AND id > ?2 AND active = 1",
            params![session_id, last_rowid],
        )?)
    }

    /// Phase 2.3: Rewind auf den N-ten neuesten User-Turn (N=1 → letzter User-Turn bleibt erhalten).
    pub fn rewind_to_user_turn(&self, session_id: &str, turns_back: i64) -> Result<usize> {
        let conn = self.conn.lock();
        let target_rowid: Option<i64> = conn
            .query_row(
                r#"SELECT id FROM messages WHERE session_id = ?1 AND role = 'user' AND active = 1
                   ORDER BY id DESC LIMIT 1 OFFSET ?2"#,
                params![session_id, turns_back.saturating_sub(1)],
                |r| r.get(0),
            )
            .ok();
        let target_rowid = match target_rowid {
            Some(id) => id,
            None => return Ok(0), // nichts zu rewinden
        };
        Ok(conn.execute(
            "UPDATE messages SET active = 0 WHERE session_id = ?1 AND id > ?2 AND active = 1",
            params![session_id, target_rowid],
        )?)
    }

    /// WP-6.3: Checkpoint-GC — entfernt alle Checkpoints (aller Sessions), deren
    /// `created_at` älter als `cutoff` (Unix-Sekunden) ist. Liefert die Anzahl.
    pub fn delete_checkpoints_older_than(&self, cutoff: f64) -> Result<usize> {
        let conn = self.conn.lock();
        Ok(conn.execute(
            "DELETE FROM checkpoints WHERE created_at < ?1",
            params![cutoff],
        )?)
    }

    /// WP-6.3: Checkpoint-GC — entfernt ALLE Checkpoints (aller Sessions). Liefert die Anzahl.
    pub fn clear_all_checkpoints(&self) -> Result<usize> {
        let conn = self.conn.lock();
        Ok(conn.execute("DELETE FROM checkpoints", [])?)
    }

    // ── Phase 2.7: Async-Delegationen (Subagents) ────────────────────────

    /// Legt eine neue Delegation im Status `running` an.
    pub fn create_delegation(
        &self,
        id: &str,
        parent_session_id: &str,
        child_session_id: &str,
        goal: &str,
        context: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            r#"INSERT INTO async_delegations (id, parent_session_id, child_session_id, goal, context, status, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'running', ?6)"#,
            params![id, parent_session_id, child_session_id, goal, context, now],
        )?;
        Ok(())
    }

    /// Setzt den Endstatus einer Delegation (completed/failed/stopped/timed_out).
    pub fn finish_delegation(
        &self,
        id: &str,
        status: &str,
        result_summary: Option<&str>,
        error: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            r#"UPDATE async_delegations SET status = ?1, result_summary = ?2, error = ?3, finished_at = ?4 WHERE id = ?5"#,
            params![status, result_summary, error, now, id],
        )?;
        Ok(())
    }

    /// Liest eine Delegation aus (None = unbekannt).
    pub fn get_delegation(&self, id: &str) -> Result<Option<Delegation>> {
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                r#"SELECT id, parent_session_id, child_session_id, goal, context, status, result_summary, error, created_at, finished_at
                   FROM async_delegations WHERE id = ?1"#,
                params![id],
                |r| {
                    Ok(Delegation {
                        id: r.get(0)?,
                        parent_session_id: r.get(1)?,
                        child_session_id: r.get(2)?,
                        goal: r.get(3)?,
                        context: r.get(4)?,
                        status: r.get(5)?,
                        result_summary: r.get(6)?,
                        error: r.get(7)?,
                        created_at: r.get(8)?,
                        finished_at: r.get(9)?,
                    })
                },
            )
            .ok();
        Ok(row)
    }

    /// Alle Delegationen einer Parent-Session (neueste zuerst).
    pub fn list_delegations(&self, parent_session_id: &str) -> Result<Vec<Delegation>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT id, parent_session_id, child_session_id, goal, context, status, result_summary, error, created_at, finished_at
               FROM async_delegations WHERE parent_session_id = ?1 ORDER BY created_at DESC"#,
        )?;
        let rows = stmt.query_map(params![parent_session_id], |r| {
            Ok(Delegation {
                id: r.get(0)?,
                parent_session_id: r.get(1)?,
                child_session_id: r.get(2)?,
                goal: r.get(3)?,
                context: r.get(4)?,
                status: r.get(5)?,
                result_summary: r.get(6)?,
                error: r.get(7)?,
                created_at: r.get(8)?,
                finished_at: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // ── Phase 3: Delivery-Ledger für Chat-Plattformen ────────────────────

    /// Legt einen Ledger-Eintrag an (status=pending) und liefert die ID zurück.
    pub fn record_platform_delivery(
        &self,
        platform: &str,
        chat_id: &str,
        user_id: Option<&str>,
        content: &str,
    ) -> Result<String> {
        let conn = self.conn.lock();
        let id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            r#"INSERT INTO platform_deliveries (id, platform, chat_id, user_id, content, status, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)"#,
            params![id, platform, chat_id, user_id, content, now],
        )?;
        Ok(id)
    }

    /// Markiert einen Ledger-Eintrag als delivered (oder failed mit Fehlermeldung).
    pub fn finish_platform_delivery(&self, id: &str, ok: bool, error: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        if ok {
            conn.execute(
                r#"UPDATE platform_deliveries SET status = 'delivered', delivered_at = ?1 WHERE id = ?2"#,
                params![now, id],
            )?;
        } else {
            conn.execute(
                r#"UPDATE platform_deliveries SET status = 'failed', error = ?1 WHERE id = ?2"#,
                params![error, id],
            )?;
        }
        Ok(())
    }

    /// Liest einen Ledger-Eintrag aus (None = unbekannt).
    pub fn get_platform_delivery(&self, id: &str) -> Result<Option<PlatformDelivery>> {
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                r#"SELECT id, platform, chat_id, user_id, content, status, error, created_at, delivered_at
                   FROM platform_deliveries WHERE id = ?1"#,
                params![id],
                |r| {
                    Ok(PlatformDelivery {
                        id: r.get(0)?,
                        platform: r.get(1)?,
                        chat_id: r.get(2)?,
                        user_id: r.get(3)?,
                        content: r.get(4)?,
                        status: r.get(5)?,
                        error: r.get(6)?,
                        created_at: r.get(7)?,
                        delivered_at: r.get(8)?,
                    })
                },
            )
            .ok();
        Ok(row)
    }

    /// Neueste Ledger-Einträge einer Plattform (optional nach Chat gefiltert).
    pub fn list_platform_deliveries(
        &self,
        platform: &str,
        chat_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<PlatformDelivery>> {
        let conn = self.conn.lock();
        let limit = limit.clamp(1, 200);
        let mut out = Vec::new();
        if let Some(chat) = chat_id {
            let mut stmt = conn.prepare(
                r#"SELECT id, platform, chat_id, user_id, content, status, error, created_at, delivered_at
                   FROM platform_deliveries WHERE platform = ?1 AND chat_id = ?2 ORDER BY created_at DESC LIMIT ?3"#,
            )?;
            let rows = stmt.query_map(params![platform, chat, limit], |r| {
                Ok(PlatformDelivery {
                    id: r.get(0)?,
                    platform: r.get(1)?,
                    chat_id: r.get(2)?,
                    user_id: r.get(3)?,
                    content: r.get(4)?,
                    status: r.get(5)?,
                    error: r.get(6)?,
                    created_at: r.get(7)?,
                    delivered_at: r.get(8)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                r#"SELECT id, platform, chat_id, user_id, content, status, error, created_at, delivered_at
                   FROM platform_deliveries WHERE platform = ?1 ORDER BY created_at DESC LIMIT ?2"#,
            )?;
            let rows = stmt.query_map(params![platform, limit], |r| {
                Ok(PlatformDelivery {
                    id: r.get(0)?,
                    platform: r.get(1)?,
                    chat_id: r.get(2)?,
                    user_id: r.get(3)?,
                    content: r.get(4)?,
                    status: r.get(5)?,
                    error: r.get(6)?,
                    created_at: r.get(7)?,
                    delivered_at: r.get(8)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    // ── Phase 5: Idempotency (OpenAI-kompatible API /v1/chat/completions) ───────────────

    /// Liefert die gespeicherte Antwort zu einem Idempotency-Key (falls vorhanden).
    pub fn get_idempotent_response(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT response_json FROM idempotency_keys WHERE idempotency_key = ?1")?;
        let mut rows = stmt.query_map(params![key], |row| row.get::<_, String>(0))?;
        match rows.next() {
            Some(Ok(v)) => Ok(Some(v)),
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    }

    /// Speichert eine Antwort unter einem Idempotency-Key (ersetzt bestehend) und räumt Einträge >7 Tage auf.
    pub fn store_idempotent_response(
        &self,
        key: &str,
        session_id: Option<&str>,
        response_json: &str,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            "INSERT OR REPLACE INTO idempotency_keys (idempotency_key, session_id, response_json, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![key, session_id, response_json, now],
        )?;
        let cutoff = now - 7_f64 * 24_f64 * 3600_f64;
        conn.execute(
            "DELETE FROM idempotency_keys WHERE created_at < ?1",
            params![cutoff],
        )?;
        Ok(())
    }

    // ── Phase 4: Branching (Context-Menü „Branch from here“) ────────────────────────────

    /// Erstellt eine neue Session als Zweig von `source_id` und kopiert alle Messages bis
    /// einschließlich `up_to_message_id`. Setzt parent_session_id (für die Starmap).
    /// Liefert die Anzahl der kopierten Messages zurück.
    pub fn branch_session(
        &self,
        source_id: &str,
        new_id: &str,
        up_to_message_id: i64,
    ) -> Result<usize> {
        let conn = self.conn.lock();
        let exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE id = ?1",
            params![source_id],
            |row| row.get(0),
        )?;
        if exists == 0 {
            return Err(anyhow::anyhow!(
                "Quell-Session existiert nicht: {}",
                source_id
            ));
        }
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            r#"INSERT INTO sessions (id, source, model, started_at, last_activity_at, parent_session_id, title)
               VALUES (?1, 'branch', NULL, ?2, ?2, ?3, ?4)"#,
            params![new_id, now, source_id, format!("Branch of {}", source_id)],
        )?;
        conn.execute(
            r#"INSERT INTO messages (session_id, role, content, reasoning, tool_call_id, tool_calls, tool_name, timestamp, message_uid)
               SELECT ?1, role, content, reasoning, tool_call_id, tool_calls, tool_name, timestamp, message_uid
               FROM messages WHERE session_id = ?2 AND id <= ?3"#,
            params![new_id, source_id, up_to_message_id],
        )?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?1",
            params![new_id],
            |row| row.get(0),
        )?;
        conn.execute(
            "UPDATE sessions SET message_count = ?2 WHERE id = ?1",
            params![new_id, count],
        )?;
        Ok(count as usize)
    }

    // ── Phase 4: Profile-Pfade (pro-Profile-Isolation) ───────────────────────────────────

    /// Wurzelverzeichnis für benannte Profiles (%LOCALAPPDATA%\rusty-hermes\profiles bzw. ~/.hermes/profiles).
    pub fn profiles_root() -> std::path::PathBuf {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let mut p = std::path::PathBuf::from(local_app_data);
            p.push("rusty-hermes");
            p.push("profiles");
            return p;
        }
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let mut p = std::path::PathBuf::from(home);
            p.push(".hermes");
            p.push("profiles");
            return p;
        }
        std::path::PathBuf::from("profiles")
    }

    /// DB-Pfad eines benannten Profiles (eigene Insel: eigener hermes.db).
    pub fn profile_db_path(name: &str) -> std::path::PathBuf {
        let mut p = Self::profiles_root();
        p.push(Self::sanitize_profile_name(name));
        p.push("hermes.db");
        p
    }

    /// Sanisiert einen Profil-Namen für die Verwendung als Verzeichnisname (alphanumerisch, -, _).
    pub fn sanitize_profile_name(name: &str) -> String {
        let mut out = String::new();
        for c in name.trim().chars() {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                out.push(c);
            } else {
                out.push('_');
            }
        }
        let out: String = out.chars().take(64).collect();
        if out.is_empty() {
            "profile".to_string()
        } else {
            out
        }
    }

    /// Datei des aktiven Profils (profiles/<active>/<fname>) — None, wenn kein benanntes Profil aktiv ist.
    /// Datei dieser konkreten Profil-DB (`profiles/<active>/<fname>`); Fallback über `RUSTY_HERMES_PROFILE`.
    pub fn profile_file(&self, fname: &str) -> Option<std::path::PathBuf> {
        if !self.profile_name.eq_ignore_ascii_case("default") && !self.profile_name.trim().is_empty() {
            return Some(
                Self::profiles_root()
                    .join(Self::sanitize_profile_name(&self.profile_name))
                    .join(fname),
            );
        }
        {
            let conn = self.conn.lock();
            if let Some(raw_path) = conn.path()
                && !raw_path.is_empty()
                && let Some(db_dir) = Path::new(raw_path).parent()
                && let Some(profiles_parent) = db_dir.parent()
                && profiles_parent.file_name().and_then(|s| s.to_str()) == Some("profiles")
            {
                return Some(db_dir.join(fname));
            }
        }
        Self::active_profile_file(fname)
    }

    pub fn active_profile_file(fname: &str) -> Option<std::path::PathBuf> {
        if let Some(scoped) = current_scoped_profile_db() {
            let name = scoped.profile_name();
            if name.trim().is_empty() || name.eq_ignore_ascii_case("default") {
                return None;
            }
            return Some(
                Self::profiles_root()
                    .join(Self::sanitize_profile_name(&name))
                    .join(fname),
            );
        }
        let profile = std::env::var("RUSTY_HERMES_PROFILE").ok()?;
        if profile.trim().is_empty() || profile.eq_ignore_ascii_case("default") {
            return None;
        }
        Some(
            Self::profiles_root()
                .join(Self::sanitize_profile_name(&profile))
                .join(fname),
        )
    }

    pub fn reindex_messages_fts(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO messages_fts(messages_fts) VALUES('rebuild')",
            [],
        )?;
        Ok(())
    }

    fn quote_fts5_term(token: &str) -> String {
        format!("\"{}\"", token.replace('"', "\"\""))
    }

    fn needs_fts5_quoting(token: &str) -> bool {
        if token.is_empty() {
            return true;
        }
        if let Some(prefix) = token.strip_suffix('*') {
            return prefix.is_empty()
                || !prefix.chars().all(|c| c.is_alphanumeric() || c == '_');
        }
        !token.chars().all(|c| c.is_alphanumeric() || c == '_')
    }

    fn tokenize_fts5_strict(raw: &str) -> Option<Vec<(bool, String)>> {
        let mut tokens = Vec::new();
        let mut chars = raw.chars().peekable();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
                continue;
            }
            if c == '"' {
                chars.next();
                let mut phrase = String::from("\"");
                let mut closed = false;
                while let Some(ch) = chars.next() {
                    if ch == '"' {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                            phrase.push_str("\"\"");
                        } else {
                            phrase.push('"');
                            closed = true;
                            break;
                        }
                    } else {
                        phrase.push(ch);
                    }
                }
                if !closed {
                    return None;
                }
                if phrase != "\"\"" {
                    tokens.push((true, phrase));
                }
            } else {
                let mut bare = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_whitespace() || ch == '"' {
                        break;
                    }
                    bare.push(ch);
                    chars.next();
                }
                if !bare.is_empty() {
                    tokens.push((false, bare));
                }
            }
        }
        Some(tokens)
    }

    /// Wandelt beliebige Suchbegriffe (Dateinamen wie `tllicense.lic`, Pfade, IPs, Bindestriche)
    /// in eine sichere FTS5-MATCH-Query um und bewahrt explizite Phrasen sowie binäre Operatoren
    /// (`AND`/`OR`/`NOT`). Unbalancierte Anführungszeichen liefern `None`.
    pub fn sanitize_fts5_query_strict(raw: &str) -> Option<String> {
        let capped: String = raw.chars().take(2048).collect();
        let tokens = Self::tokenize_fts5_strict(&capped)?;
        let is_op = |quoted: bool, s: &str| !quoted && matches!(s, "AND" | "OR" | "NOT");

        let mut out: Vec<String> = Vec::with_capacity(tokens.len());
        let mut has_prev_term = false;
        let mut prev_was_op = false;
        for (i, (quoted, tok)) in tokens.iter().enumerate() {
            if *quoted {
                out.push(tok.clone());
                has_prev_term = true;
                prev_was_op = false;
                continue;
            }
            let next_is_non_op = tokens
                .get(i + 1)
                .is_some_and(|(nq, nt)| !is_op(*nq, nt));
            if is_op(false, tok) && has_prev_term && !prev_was_op && next_is_non_op {
                out.push(tok.clone());
                has_prev_term = false;
                prev_was_op = true;
            } else if is_op(false, tok) || Self::needs_fts5_quoting(tok) {
                out.push(Self::quote_fts5_term(tok));
                has_prev_term = true;
                prev_was_op = false;
            } else {
                out.push(tok.clone());
                has_prev_term = true;
                prev_was_op = false;
            }
        }
        Some(out.join(" "))
    }

    /// Wie `sanitize_fts5_query_strict`, fällt bei unbalancierten Quotes jedoch auf einzeln
    /// gequotete Terme zurück (für `session_search` / fehlertolerante Discovery-Suche).
    pub fn sanitize_fts5_query_lenient(raw: &str) -> String {
        if let Some(s) = Self::sanitize_fts5_query_strict(raw) {
            return s;
        }
        Self::escape_all_fts5_terms(raw)
    }

    fn escape_all_fts5_terms(raw: &str) -> String {
        let capped: String = raw.chars().take(2048).collect();
        capped
            .split_whitespace()
            .filter_map(|part| {
                let cleaned = part.replace('"', "");
                if cleaned.is_empty() {
                    None
                } else {
                    Some(Self::quote_fts5_term(&cleaned))
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn is_fts5_syntax_error(err: &rusqlite::Error) -> bool {
        match err {
            rusqlite::Error::SqliteFailure(inner, msg) => {
                inner.code == rusqlite::ErrorCode::Unknown
                    || msg
                        .as_deref()
                        .is_some_and(|m| m.contains("fts5") || m.contains("syntax error"))
            }
            _ => false,
        }
    }

    /// Volltextsuche über alle Nachrichten (FTS5 MATCH + bm25-Ranking).
    /// `query` ist eine FTS5-Abfrage (z. B. `"docker" OR "compose"`); Sonderzeichen wie
    /// Punkte, Schrägstriche oder Bindestriche werden automatisch sicher gequotet.
    pub fn search_messages(&self, query: &str, limit: i64) -> Result<Vec<FtsHit>> {
        self.search_messages_with_roles(query, None, limit)
    }

    /// Wie `search_messages`, mit optionalem Rollen-Filter (Whitelist: system/user/assistant/tool).
    pub fn search_messages_with_roles(
        &self,
        query: &str,
        roles: Option<&[String]>,
        limit: i64,
    ) -> Result<Vec<FtsHit>> {
        // Cap auf Nutzer-Input (Original: MAX_FTS5_QUERY_CHARS = 2048)
        let raw_q: String = query.chars().take(2048).collect();
        if raw_q.trim().is_empty() {
            return Ok(Vec::new());
        }
        let q = Self::sanitize_fts5_query_strict(&raw_q).unwrap_or(raw_q);
        if q.trim().is_empty() {
            return Ok(Vec::new());
        }

        // Rollen-Whitelist (schützt das dynamische IN vor Injection)
        let allowed: Vec<String> = roles
            .map(|rs| {
                rs.iter()
                    .filter(|r| matches!(r.as_str(), "system" | "user" | "assistant" | "tool"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let conn = self.conn.lock();
        let mut sql = String::from(
            r#"SELECT m.id, m.session_id, m.role, m.tool_name, m.timestamp,
                      snippet(messages_fts, 0, '[', ']', '…', 16) AS snip
               FROM messages_fts f
               JOIN messages m ON m.id = f.rowid
               WHERE messages_fts MATCH ?1"#,
        );
        if !allowed.is_empty() {
            let placeholders: Vec<String> =
                (0..allowed.len()).map(|i| format!("?{}", i + 2)).collect();
            sql.push_str(&format!(" AND m.role IN ({})", placeholders.join(", ")));
        }
        sql.push_str(" ORDER BY bm25(messages_fts) ASC LIMIT ?");

        let mut stmt = conn.prepare(sql.as_str())?;
        let mut param_refs: Vec<&dyn rusqlite::ToSql> = vec![&q];
        for r in &allowed {
            param_refs.push(r);
        }
        param_refs.push(&limit);

        let rows = stmt.query_map(param_refs.as_slice(), |row| {
            Ok(FtsHit {
                id: row.get(0)?,
                session_id: row.get(1)?,
                role: row.get(2)?,
                tool_name: row.get(3)?,
                timestamp: row.get(4)?,
                snippet: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
            })
        })?;

        let mut hits = Vec::new();
        for r in rows {
            hits.push(r?);
        }
        Ok(hits)
    }

    // ── WP-1.2: session_search support (upstream parity, additive) ────────────────────────
    // (Support structs live at module level above `StateDb`.)

    /// WP-1.2: State-Root-Verzeichnis für Hilfs-JSON-Dateien (todos/projects/connectors).
    /// Mirrors the DB location selection of `open_default` (RUSTY_HERMES_PROFILE aware), but returns a directory.
    pub fn state_root_dir() -> std::path::PathBuf {
        let profile_name = std::env::var("RUSTY_HERMES_PROFILE")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        if !profile_name.is_empty() && !profile_name.eq_ignore_ascii_case("default") {
            return Self::profiles_root().join(Self::sanitize_profile_name(&profile_name));
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let mut p = std::path::PathBuf::from(local_app_data);
            p.push("rusty-hermes");
            return p;
        }
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let mut p = std::path::PathBuf::from(home);
            p.push(".hermes");
            return p;
        }
        std::path::PathBuf::from(".")
    }

    /// Upstream `get_session`: full metadata for one session; None when it does not exist.
    pub fn get_session_meta(&self, session_id: &str) -> Option<SessionMeta> {
        let conn = self.conn.lock();
        conn.query_row(
            r#"SELECT id, title, source, model, started_at, end_reason, parent_session_id
               FROM sessions WHERE id = ?1"#,
            params![session_id],
            |row| {
                Ok(SessionMeta {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    source: row.get(2)?,
                    model: row.get(3)?,
                    started_at: row.get(4)?,
                    end_reason: row.get(5)?,
                    parent_session_id: row.get(6)?,
                })
            },
        )
        .ok()
    }

    /// Upstream `resolve_session_by_title`: exact title match (latest started_at wins),
    /// preferring the numbered continuation "<title> #N". LIKE wildcards are escaped.
    pub fn resolve_session_by_title(&self, title_query: &str) -> Option<String> {
        if title_query.trim().is_empty() {
            return None;
        }
        let conn = self.conn.lock();
        let exact: Option<String> = conn
            .query_row(
                "SELECT id FROM sessions WHERE title = ?1 ORDER BY started_at DESC LIMIT 1",
                params![title_query],
                |row| row.get(0),
            )
            .ok();
        // Escape LIKE wildcards so "%"/"_" in titles cannot false-match.
        let mut escaped = String::with_capacity(title_query.len());
        for c in title_query.chars() {
            if matches!(c, '\\' | '%' | '_') {
                escaped.push('\\');
            }
            escaped.push(c);
        }
        let numbered: Option<String> = conn
            .query_row(
                r#"SELECT id FROM sessions WHERE title LIKE ?1 ESCAPE '\' ORDER BY started_at DESC LIMIT 1"#,
                params![format!("{escaped} #%")],
                |row| row.get(0),
            )
            .ok();
        numbered.or(exact)
    }

    /// FTS5 discovery search (upstream `_search_messages_impl` core route): MATCH + snippet +
    /// session metadata. `sort`: None = BM25 rank; "newest"/"oldest" = timestamp then rank.
    /// FTS syntax errors yield an empty result (upstream returns [] on OperationalError).
    #[allow(clippy::too_many_arguments)]
    pub fn search_messages_discover(
        &self,
        query: &str,
        role_filter: Option<&[String]>,
        exclude_sources: &[String],
        limit: i64,
        offset: i64,
        sort: Option<&str>,
        after_ts: Option<i64>,
        before_ts: Option<i64>,
    ) -> Result<Vec<DiscoverHit>> {
        let sanitized_query = Self::sanitize_fts5_query_lenient(query);
        if sanitized_query.trim().is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock();

        // Role whitelist (protects the dynamic IN from injection).
        let roles: Vec<String> = role_filter
            .map(|rs| {
                rs.iter()
                    .filter(|r| matches!(r.as_str(), "system" | "user" | "assistant" | "tool"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let mut sql = String::from(
            r#"SELECT m.id, m.session_id, m.role,
                      snippet(messages_fts, -1, '>>>', '<<<', '...', 40) AS snippet,
                      m.timestamp, m.tool_name, s.source, s.model, s.started_at AS session_started
               FROM messages_fts f
               JOIN messages m ON m.id = f.rowid
               JOIN sessions s ON s.id = m.session_id
               WHERE messages_fts MATCH ?1 AND m.active = 1"#,
        );
        let mut param_refs: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(sanitized_query)];
        if !roles.is_empty() {
            let start = param_refs.len();
            for r in &roles {
                param_refs.push(Box::new(r.clone()));
            }
            let placeholders: Vec<String> = (start..param_refs.len())
                .map(|i| format!("?{}", i + 1))
                .collect();
            sql.push_str(&format!(" AND m.role IN ({})", placeholders.join(", ")));
        }
        if !exclude_sources.is_empty() {
            let start = param_refs.len();
            for s in exclude_sources {
                param_refs.push(Box::new(s.clone()));
            }
            let placeholders: Vec<String> = (start..param_refs.len())
                .map(|i| format!("?{}", i + 1))
                .collect();
            sql.push_str(&format!(
                " AND s.source NOT IN ({})",
                placeholders.join(", ")
            ));
        }
        if let Some(ts) = after_ts {
            param_refs.push(Box::new(ts));
            sql.push_str(&format!(" AND s.started_at >= ?{}", param_refs.len()));
        }
        if let Some(ts) = before_ts {
            param_refs.push(Box::new(ts));
            sql.push_str(&format!(" AND s.started_at < ?{}", param_refs.len()));
        }
        match sort.map(str::trim).filter(|s| !s.is_empty()) {
            Some("newest") => sql.push_str(" ORDER BY m.timestamp DESC, rank"),
            Some("oldest") => sql.push_str(" ORDER BY m.timestamp ASC, rank"),
            _ => sql.push_str(" ORDER BY rank"),
        }
        param_refs.push(Box::new(limit));
        param_refs.push(Box::new(offset));
        sql.push_str(&format!(
            " LIMIT ?{} OFFSET ?{}",
            param_refs.len() - 1,
            param_refs.len()
        ));

        let run_discover = |params: &[Box<dyn rusqlite::ToSql>]| -> std::result::Result<Vec<DiscoverHit>, rusqlite::Error> {
            let mut stmt = conn.prepare(sql.as_str())?;
            let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|b| b.as_ref()).collect();
            let rows = stmt.query_map(refs.as_slice(), |row| {
                Ok(DiscoverHit {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    role: row.get(2)?,
                    snippet: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    timestamp: row.get(4)?,
                    tool_name: row.get(5)?,
                    source: row.get(6)?,
                    model: row.get(7)?,
                    session_started: row.get(8)?,
                })
            })?;
            let mut hits = Vec::new();
            for r in rows {
                hits.push(r?);
            }
            Ok(hits)
        };

        match run_discover(&param_refs) {
            Ok(hits) => Ok(hits),
            Err(e) if Self::is_fts5_syntax_error(&e) => {
                let fallback = Self::escape_all_fts5_terms(query);
                if fallback.is_empty() {
                    return Ok(Vec::new());
                }
                param_refs[0] = Box::new(fallback);
                match run_discover(&param_refs) {
                    Ok(hits) => Ok(hits),
                    Err(e2) if Self::is_fts5_syntax_error(&e2) => Ok(Vec::new()),
                    Err(e2) => Err(anyhow::anyhow!(e2)),
                }
            }
            Err(e) => Err(anyhow::anyhow!(e)),
        }
    }

    /// Row → (rowid, Message) conversion shared by the WP-1.2 query helpers
    /// (mirrors `get_messages_with_ids`).
    fn row_to_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, Message)> {
        let rowid: i64 = row.get(0)?;
        let id: String = row.get(1)?;
        let role_raw: String = row.get(2)?;
        let content: Option<String> = row.get(3)?;
        let reasoning: Option<String> = row.get(4)?;
        let tool_call_id: Option<String> = row.get(5)?;
        let tool_calls_raw: Option<String> = row.get(6)?;
        let name: Option<String> = row.get(7)?;
        let attachments_raw: Option<String> = row.get(8)?;
        let timestamp_sec: f64 = row.get(9)?;

        let role = match role_raw.as_str() {
            "system" => Role::System,
            "user" => Role::User,
            "assistant" => Role::Assistant,
            "tool" => Role::Tool,
            _ => Role::User,
        };
        let tool_calls: Option<Vec<ToolCall>> = tool_calls_raw
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok());
        let attachments: Option<Vec<hermes_types::Attachment>> = attachments_raw
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok());
        let timestamp = chrono::DateTime::from_timestamp_millis((timestamp_sec * 1000.0) as i64)
            .unwrap_or_else(chrono::Utc::now);

        Ok((
            rowid,
            Message {
                id,
                role,
                content,
                reasoning,
                tool_calls,
                tool_call_id,
                name,
                attachments,
                timestamp,
            },
        ))
    }

    fn fetch_messages_ordered(
        &self,
        conn: &rusqlite::Connection,
        sql: &str,
        params: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<(i64, Message)>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params, Self::row_to_message)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Upstream `get_messages_around`: up to `window` messages either side of an anchor id
    /// (ascending). Empty window when the anchor is not in the session.
    pub fn get_messages_around(
        &self,
        session_id: &str,
        around_message_id: i64,
        window: usize,
    ) -> Result<MessagesAround> {
        let conn = self.conn.lock();
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM messages WHERE id = ?1 AND session_id = ?2 LIMIT 1",
                params![around_message_id, session_id],
                |_| Ok(true),
            )
            .unwrap_or(false);
        if !exists {
            return Ok(MessagesAround {
                window: Vec::new(),
                messages_before: 0,
                messages_after: 0,
            });
        }
        // before_rows includes the anchor itself.
        let before = self.fetch_messages_ordered(
            &conn,
            "SELECT id, COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp \
             FROM messages WHERE session_id = ?1 AND id <= ?2 ORDER BY id DESC LIMIT ?3",
            &[&session_id, &around_message_id, &((window + 1) as i64)],
        )?;
        let after = self.fetch_messages_ordered(
            &conn,
            "SELECT id, COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp \
             FROM messages WHERE session_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3",
            &[&session_id, &around_message_id, &(window as i64)],
        )?;
        let window_msgs: Vec<(i64, Message)> =
            before.iter().rev().chain(after.iter()).cloned().collect();
        Ok(MessagesAround {
            messages_before: (before.len() - 1) as i64,
            messages_after: after.len() as i64,
            window: window_msgs,
        })
    }

    /// Upstream `get_anchored_view`: anchored window plus session bookends. The window is
    /// filtered to `keep_roles` (None disables) EXCEPT the anchor; bookends are the first/last
    /// `bookend` non-empty-content messages with ids strictly outside the window.
    pub fn get_anchored_view(
        &self,
        session_id: &str,
        around_message_id: i64,
        window: usize,
        bookend: usize,
        keep_roles: Option<&[&str]>,
    ) -> Result<AnchoredView> {
        let primitive = self.get_messages_around(session_id, around_message_id, window)?;
        if primitive.window.is_empty() {
            return Ok(AnchoredView {
                window: Vec::new(),
                messages_before: 0,
                messages_after: 0,
                bookend_start: Vec::new(),
                bookend_end: Vec::new(),
            });
        }

        let role_str = |m: &Message| -> &'static str {
            match m.role {
                Role::System => "system",
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::Tool => "tool",
            }
        };
        // Boundaries come from the UNFILTERED window (upstream parity).
        let first_id = primitive.window.first().map(|(id, _)| *id).unwrap();
        let last_id = primitive.window.last().map(|(id, _)| *id).unwrap();

        let filtered_window: Vec<(i64, Message)> = match keep_roles {
            Some(roles) => {
                let keep: std::collections::HashSet<&str> = roles.iter().copied().collect();
                primitive
                    .window
                    .into_iter()
                    .filter(|(rowid, m)| *rowid == around_message_id || keep.contains(role_str(m)))
                    .collect()
            }
            None => primitive.window,
        };

        let mut bookend_start = Vec::new();
        let mut bookend_end = Vec::new();
        if bookend > 0 {
            let conn = self.conn.lock();
            let cols = "id, COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, timestamp";
            match keep_roles {
                Some(roles) => {
                    let placeholders: Vec<String> =
                        (0..roles.len()).map(|i| format!("?{}", i + 3)).collect();
                    let start_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id < ?2 AND role IN ({}) AND length(content) > 0 ORDER BY id ASC LIMIT ?",
                        placeholders.join(", ")
                    );
                    let mut sp: Vec<Box<dyn rusqlite::ToSql>> =
                        vec![Box::new(session_id.to_string()), Box::new(first_id)];
                    for r in roles {
                        sp.push(Box::new(r.to_string()));
                    }
                    sp.push(Box::new(bookend as i64));
                    let refs: Vec<&dyn rusqlite::ToSql> = sp.iter().map(|b| b.as_ref()).collect();
                    let mut stmt = conn.prepare(&start_sql)?;
                    let rows = stmt.query_map(refs.as_slice(), Self::row_to_message)?;
                    for r in rows {
                        bookend_start.push(r?);
                    }

                    let end_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id > ?2 AND role IN ({}) AND length(content) > 0 ORDER BY id DESC LIMIT ?",
                        placeholders.join(", ")
                    );
                    let mut ep: Vec<Box<dyn rusqlite::ToSql>> =
                        vec![Box::new(session_id.to_string()), Box::new(last_id)];
                    for r in roles {
                        ep.push(Box::new(r.to_string()));
                    }
                    ep.push(Box::new(bookend as i64));
                    // End rows come back DESC for the LIMIT cap; flip to ASC.
                    let mut end_rows = Vec::new();
                    let refs: Vec<&dyn rusqlite::ToSql> = ep.iter().map(|b| b.as_ref()).collect();
                    let mut stmt = conn.prepare(&end_sql)?;
                    let rows = stmt.query_map(refs.as_slice(), Self::row_to_message)?;
                    for r in rows {
                        end_rows.push(r?);
                    }
                    bookend_end = end_rows.into_iter().rev().collect();
                }
                None => {
                    let start_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id < ?2 AND length(content) > 0 ORDER BY id ASC LIMIT ?3"
                    );
                    bookend_start = self.fetch_messages_ordered(
                        &conn,
                        &start_sql,
                        &[&session_id, &first_id, &(bookend as i64)],
                    )?;
                    let end_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id > ?2 AND length(content) > 0 ORDER BY id DESC LIMIT ?3"
                    );
                    let mut end_rows = self.fetch_messages_ordered(
                        &conn,
                        &end_sql,
                        &[&session_id, &last_id, &(bookend as i64)],
                    )?;
                    end_rows.reverse();
                    bookend_end = end_rows;
                }
            }
        }

        Ok(AnchoredView {
            window: filtered_window,
            messages_before: primitive.messages_before,
            messages_after: primitive.messages_after,
            bookend_start,
            bookend_end,
        })
    }

    /// Browse shape: most recent sessions by activity (upstream `list_recent_sessions_bounded`,
    /// simplified — no recursive compression-chain resolution and no cooperative timeout; the
    /// fork has no compaction rotation yet, so lineage mapping is a no-op).
    pub fn list_recent_sessions_bounded(
        &self,
        limit: i64,
        exclude_sources: &[String],
    ) -> Vec<RecentSession> {
        let conn = self.conn.lock();
        let mut sql = String::from(
            r#"SELECT s.id, s.title, s.source, s.started_at,
                      COALESCE(s.last_activity_at, s.started_at) AS last_active,
                      (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id AND m.active = 1) AS message_count,
                      (SELECT substr(m2.content, 1, 160) FROM messages m2
                        WHERE m2.session_id = s.id AND m2.active = 1
                          AND m2.role IN ('user', 'assistant') AND length(COALESCE(m2.content, '')) > 0
                        ORDER BY m2.id ASC LIMIT 1) AS preview
               FROM sessions s WHERE s.archived = 0"#,
        );
        let mut param_refs: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if !exclude_sources.is_empty() {
            let start = param_refs.len();
            for s in exclude_sources {
                param_refs.push(Box::new(s.clone()));
            }
            let placeholders: Vec<String> = (start..param_refs.len())
                .map(|i| format!("?{}", i + 1))
                .collect();
            sql.push_str(&format!(
                " AND s.source NOT IN ({})",
                placeholders.join(", ")
            ));
        }
        param_refs.push(Box::new(limit.max(0)));
        sql.push_str(&format!(
            " ORDER BY last_active DESC, s.started_at DESC, s.id DESC LIMIT ?{}",
            param_refs.len()
        ));

        let mut stmt = match conn.prepare(sql.as_str()) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let refs: Vec<&dyn rusqlite::ToSql> = param_refs.iter().map(|b| b.as_ref()).collect();
        let rows = match stmt.query_map(refs.as_slice(), |row| {
            Ok(RecentSession {
                id: row.get(0)?,
                title: row.get(1)?,
                source: row.get(2)?,
                started_at: row.get(3)?,
                last_active: row.get(4)?,
                message_count: row.get(5)?,
                preview: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
            })
        }) {
            Ok(rows) => rows,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for s in rows.flatten() {
            out.push(s);
        }
        out
    }

    /// Message storage state for the scroll guard (upstream `_get_message_storage_state`;
    /// the fork has no `compacted` column, so only `(session_id, active)` is available).
    pub fn get_message_storage_state(&self, message_id: i64) -> Option<(String, bool)> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT session_id, active FROM messages WHERE id = ?1",
            params![message_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? == 1)),
        )
        .ok()
    }

    fn is_encrypt_secrets_enabled_locked(conn: &Connection) -> bool {
        conn.query_row(
            "SELECT value FROM configs WHERE key = 'security.encrypt_secrets'",
            [],
            |row| row.get::<_, String>(0),
        )
        .ok()
        .map(|v| {
            let s = v.trim();
            s.eq_ignore_ascii_case("true") || s == "1"
        })
        .unwrap_or(false)
    }

    fn decrypt_if_needed(raw: String) -> String {
        if secrets::is_encrypted_value(&raw) {
            secrets::unprotect_secret(&raw).unwrap_or(raw)
        } else {
            raw
        }
    }

    /// Setzt einen persistenten Konfigurationswert
    pub fn set_config(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock();
        let stored_value = if secrets::dpapi_supported()
            && secrets::is_sensitive_config_key(key)
            && !value.is_empty()
            && !secrets::is_encrypted_value(value)
            && Self::is_encrypt_secrets_enabled_locked(&conn)
        {
            secrets::protect_secret(value)?
        } else {
            value.to_string()
        };
        conn.execute(
            r#"INSERT INTO configs (key, value) VALUES (?1, ?2)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value"#,
            params![key, stored_value],
        )?;
        Ok(())
    }

    /// Liest einen Konfigurationswert
    pub fn get_config(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT value FROM configs WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            Ok(Some(Self::decrypt_if_needed(raw)))
        } else {
            Ok(None)
        }
    }

    /// Löscht einen persistenten Konfigurationswert (WP-3.3: Custom-Endpoints-CRUD).
    pub fn delete_config(&self, key: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM configs WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Liest alle Konfigurationswerte
    pub fn get_all_configs(&self) -> Result<std::collections::HashMap<String, String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT key, value FROM configs")?;
        let rows = stmt.query_map([], |row| {
            let k: String = row.get(0)?;
            let v: String = row.get(1)?;
            Ok((k, Self::decrypt_if_needed(v)))
        })?;

        let mut map = std::collections::HashMap::new();
        for r in rows {
            let (k, v) = r?;
            map.insert(k, v);
        }
        // WP-0.1: kanonische Zwillinge für UI-Alias-Keys ergänzen (Roh-Keys bleiben erhalten)
        Self::apply_config_aliases(&mut map);
        Ok(map)
    }

    // ── WP-0.1 Config-Wiring: UI→canonical key aliases ─────────────────────────────
    /// UI-Keys, die das Desktop-Settings unter anderem Namen persistiert als der kanonische Key,
    /// den Agent/Gateway konsumieren (Belege: old_dont_use/_audit/parity-report.md §2.3).
    const CONFIG_ALIASES: &[(&str, &str)] = &[
        // Reihenfolge = Priorität (erster Treffer gewinnt): permissions.approval_mode vor approvals.mode
        ("permissions.approval_mode", "security.approval_mode"),
        ("approvals.mode", "security.approval_mode"),
        ("approvals.timeout", "security.approval_timeout"),
        (
            "permissions.stagnation_detection",
            "agent.stagnation_detection",
        ),
        ("command_allowlist", "permissions.command_allowlist"),
    ];

    /// Toolset-Namen (UI-`toolsets`-Allowlist) → einzelne toolset.*-Booles, die das Agent-Tool-Gating liest.
    const TOOLSET_KEYS: &[(&str, &str)] = &[
        ("filesystem", "toolset.filesystem"),
        ("terminal", "toolset.terminal"),
        ("web", "toolset.web"),
        ("git", "toolset.git"),
        ("todos", "toolset.todos"),
        ("search", "toolset.search"),
        ("edit", "toolset.edit"),
        ("process", "toolset.process"),
        ("code", "toolset.code"),
        ("session_search", "toolset.session_search"),
        ("clarify", "toolset.clarify"),
        ("delegation", "toolset.delegation"),
        ("platform", "toolset.platform"),
    ];

    /// Expandiert die `toolsets`-Allowlist in toolset.*-Booles.
    /// Leerer Wert = keine Einschränkung (alle Defaults an). "core" aktiviert die Kern-Tools (clarify, session_search).
    fn expand_toolsets(value: &str) -> Vec<(String, String)> {
        let list: Vec<String> = value
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if list.is_empty() {
            return Self::TOOLSET_KEYS
                .iter()
                .map(|(_, k)| (k.to_string(), "true".to_string()))
                .collect();
        }
        let core = list.iter().any(|l| l == "core");
        Self::TOOLSET_KEYS
            .iter()
            .map(|(name, key)| {
                let essential = *name == "clarify" || *name == "session_search";
                let enabled = (essential && core) || list.contains(&name.to_string());
                (
                    key.to_string(),
                    if enabled {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    },
                )
            })
            .collect()
    }

    /// WP-0.1: Fügt kanonische Zwillinge zu einer geladenen Config-Map hinzu, OHNE die Roh-Keys zu entfernen —
    /// UI-Lesungen finden weiterhin ihre eigenen persistierten Werte, funktionale Leser sehen die kanonischen Keys.
    pub fn apply_config_aliases(map: &mut std::collections::HashMap<String, String>) {
        for (ui_key, canonical) in Self::CONFIG_ALIASES {
            if let Some(v) = map.get(*ui_key).cloned() {
                map.entry(canonical.to_string()).or_insert(v);
            }
        }
        if let Some(raw) = map.get("toolsets") {
            for (k, v) in Self::expand_toolsets(raw) {
                map.insert(k, v);
            }
        }
    }

    /// WP-0.1: Alle (key, value)-Paare, die beim Setzen eines UI-Keys persistiert werden — das Roh-Paar plus
    /// kanonische Zwillinge / expandierte toolset.*-Booles, damit funktionale Leser Änderungen sofort sehen.
    pub fn config_write_pairs(key: &str, value: &str) -> Vec<(String, String)> {
        let mut out = vec![(key.to_string(), value.to_string())];
        if let Some((_, canonical)) = Self::CONFIG_ALIASES.iter().find(|(k, _)| *k == key) {
            out.push((canonical.to_string(), value.to_string()));
        }
        if key == "toolsets" {
            for (k, v) in Self::expand_toolsets(value) {
                out.push((k, v));
            }
        }
        out
    }

    /// Gibt die Gesamtzahl der Sessions zurück
    pub fn session_count(&self) -> Result<i64> {
        let conn = self.conn.lock();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))?;
        Ok(count)
    }

    /// Importiert Sessions, Nachrichten und Nutzungsdaten aus einer bestehenden state.db
    pub fn import_from_state_db(&self, source_path: &std::path::Path) -> Result<usize> {
        let conn = self.conn.lock();
        let path_str = source_path.to_string_lossy().to_string();

        // M-11: ATTACH nur bei Erfolg; DETACH wird auf jedem Pfad (auch Fehler) ausgeführt,
        // damit keine offene Datenbankverbindung im Connection-Pool zurückbleibt.
        if conn
            .execute(
                &format!(
                    "ATTACH DATABASE '{}' AS src_db;",
                    path_str.replace('\'', "''")
                ),
                [],
            )
            .is_err()
        {
            return Err(anyhow::anyhow!(
                "Quelldatenbank konnte nicht geöffnet werden: {}",
                source_path.display()
            ));
        }

        let result = (|| -> Result<usize> {
            let _ = conn.execute(
                r#"CREATE TABLE IF NOT EXISTS session_model_usage (
                    session_id TEXT NOT NULL,
                    model TEXT NOT NULL,
                    billing_provider TEXT NOT NULL DEFAULT '',
                    billing_base_url TEXT NOT NULL DEFAULT '',
                    billing_mode TEXT NOT NULL DEFAULT '',
                    task TEXT NOT NULL DEFAULT '',
                    api_call_count INTEGER NOT NULL DEFAULT 0,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
                    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
                    estimated_cost_usd REAL NOT NULL DEFAULT 0,
                    actual_cost_usd REAL NOT NULL DEFAULT 0,
                    cost_status TEXT,
                    cost_source TEXT,
                    first_seen REAL,
                    last_seen REAL,
                    PRIMARY KEY (session_id, model, billing_provider, billing_base_url, billing_mode, task)
                );"#,
                [],
            );

            let imported = conn.execute(
                r#"INSERT OR IGNORE INTO sessions (id, source, model, title, started_at, last_activity_at, message_count, pinned, archived)
                   SELECT id, source, model, title, started_at, COALESCE(last_activity_at, started_at), message_count, pinned, archived 
                   FROM src_db.sessions;"#,
                [],
            )?;

            let _ = conn.execute(
                r#"INSERT OR IGNORE INTO messages (id, session_id, role, content, tool_call_id, tool_calls, tool_name, timestamp, message_uid)
                   SELECT id, session_id, role, content, tool_call_id, tool_calls, tool_name, timestamp, message_uid 
                   FROM src_db.messages;"#,
                [],
            );

            // M-11: Explizite Spaltenliste statt `SELECT *` (robust gegen Schema-Diffs)
            let _ = conn.execute(
                r#"INSERT OR IGNORE INTO session_model_usage 
                   SELECT session_id, model, billing_provider, billing_base_url, billing_mode, task,
                          api_call_count, input_tokens, output_tokens, cache_read_tokens,
                          cache_write_tokens, reasoning_tokens, estimated_cost_usd, actual_cost_usd,
                          cost_status, cost_source, first_seen, last_seen
                   FROM src_db.session_model_usage;"#,
                [],
            );

            Ok(imported)
        })();

        let _ = conn.execute("DETACH DATABASE src_db;", []);
        result
    }

    // ── Phase 1: Todo-Liste (todo_list-Tool) ────────────────────────────────

    /// Fügt einen neuen Todo-Eintrag hinzu und liefert seine ID zurück.
    pub fn todo_add(&self, session_id: &str, text: &str) -> Result<i64> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO todos (session_id, text, created_at) VALUES (?1, ?2, ?3)",
            params![session_id, text, chrono::Utc::now().timestamp() as f64],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Markiert einen Todo-Eintrag als erledigt (oder wieder offen).
    pub fn todo_set_done(&self, session_id: &str, id: i64, done: bool) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE todos SET done = ?3, completed_at = CASE WHEN ?3 THEN ?4 ELSE NULL END \
             WHERE session_id = ?1 AND id = ?2",
            params![session_id, id, done, chrono::Utc::now().timestamp() as f64],
        )?;
        Ok(())
    }

    /// Entfernt einen Todo-Eintrag.
    pub fn todo_remove(&self, session_id: &str, id: i64) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM todos WHERE session_id = ?1 AND id = ?2",
            params![session_id, id],
        )?;
        Ok(())
    }

    /// Entfernt alle erledigten Einträge und liefert die Anzahl zurück.
    pub fn todo_clear_completed(&self, session_id: &str) -> Result<usize> {
        let conn = self.conn.lock();
        Ok(conn.execute(
            "DELETE FROM todos WHERE session_id = ?1 AND done = 1",
            params![session_id],
        )?)
    }

    /// Listet alle Todos einer Session (offene zuerst).
    pub fn todo_list(&self, session_id: &str) -> Result<Vec<TodoItem>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, text, done FROM todos WHERE session_id = ?1 ORDER BY done ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            Ok(TodoItem {
                id: row.get(0)?,
                text: row.get(1)?,
                done: row.get::<_, i64>(2)? != 0,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| anyhow::anyhow!(e))
    }

    /// Listet alle gespeicherten Sessions auf
    pub fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT id, source, model, COALESCE(last_activity_at, started_at, 0), message_count, title, COALESCE(pinned, 0), parent_session_id
               FROM sessions 
               WHERE archived = 0 
               ORDER BY pinned DESC, COALESCE(last_activity_at, started_at, 0) DESC"#,
        )?;

        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let source: String = row.get(1)?;
            let model: Option<String> = row.get(2)?;
            let last_activity: f64 = row.get(3)?;
            let message_count: i64 = row.get(4)?;
            let title: Option<String> = row.get(5)?;
            let pinned_int: i64 = row.get(6).unwrap_or(0);
            let parent_session_id: Option<String> = row.get(7).ok();
            Ok(SessionSummary {
                id,
                source,
                model,
                last_activity_at: last_activity,
                message_count,
                title,
                pinned: pinned_int != 0,
                parent_session_id,
            })
        })?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    /// Stage A (RPC): Einzelne Session nach ID laden (für `session.resume`/`session.status`).
    pub fn get_session_summary(&self, session_id: &str) -> Result<Option<SessionSummary>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT id, source, model, COALESCE(last_activity_at, started_at, 0), message_count, title, COALESCE(pinned, 0), parent_session_id
               FROM sessions 
               WHERE archived = 0 AND id = ?1"#,
        )?;

        let mut rows = stmt.query(params![session_id])?;
        if let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let source: String = row.get(1)?;
            let model: Option<String> = row.get(2)?;
            let last_activity: f64 = row.get(3)?;
            let message_count: i64 = row.get(4)?;
            let title: Option<String> = row.get(5)?;
            let pinned_int: i64 = row.get(6).unwrap_or(0);
            let parent_session_id: Option<String> = row.get(7).ok();
            Ok(Some(SessionSummary {
                id,
                source,
                model,
                last_activity_at: last_activity,
                message_count,
                title,
                pinned: pinned_int != 0,
                parent_session_id,
            }))
        } else {
            Ok(None)
        }
    }

    /// Pinnt oder entpinnt eine Session
    pub fn toggle_session_pin(&self, session_id: &str, pinned: bool) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE sessions SET pinned = ?2 WHERE id = ?1",
            params![session_id, if pinned { 1 } else { 0 }],
        )?;
        Ok(())
    }

    // ── Stage B: Session-Setter für JSON-RPC (tui_gateway-Parität) ─────────

    /// Stage B: Session-Titel setzen (`session.title`).
    pub fn update_session_title(&self, session_id: &str, title: &str) -> Result<()> {
        let conn = self.conn.lock();
        let n = conn.execute(
            "UPDATE sessions SET title = ?2 WHERE id = ?1",
            params![session_id, title],
        )?;
        if n == 0 {
            return Err(anyhow::anyhow!("Session nicht gefunden: {}", session_id));
        }
        Ok(())
    }

    /// Leitet aus dem ersten regulären Nutzer-Prompt einen kompakten Session-Titel ab.
    /// Slash-Commands (z. B. `/help`) oder leerer Text liefern `None`.
    pub fn derive_auto_title(prompt: &str) -> Option<String> {
        let first_line = prompt
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())?;
        let collapsed: String = first_line.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() || collapsed.starts_with('/') {
            return None;
        }
        let max_chars = 56;
        if collapsed.chars().count() <= max_chars {
            Some(collapsed)
        } else {
            let truncated: String = collapsed.chars().take(max_chars - 1).collect();
            Some(format!("{}…", truncated.trim_end()))
        }
    }

    /// Setzt den Session-Titel automatisch, sofern aktuell noch kein Titel gesetzt ist.
    /// Überschreibt niemals einen manuell vergebenen Titel.
    pub fn set_session_title_if_empty(
        &self,
        session_id: &str,
        candidate_prompt: &str,
    ) -> Result<Option<String>> {
        let Some(title) = Self::derive_auto_title(candidate_prompt) else {
            return Ok(None);
        };
        let conn = self.conn.lock();
        let n = conn.execute(
            "UPDATE sessions SET title = ?2 WHERE id = ?1 AND (title IS NULL OR TRIM(title) = '')",
            params![session_id, title],
        )?;
        if n > 0 {
            Ok(Some(title))
        } else {
            Ok(None)
        }
    }

    /// Setzt `cwd` für die Session, sofern aktuell noch kein Arbeitsverzeichnis gesetzt ist.
    pub fn set_session_cwd_if_empty(&self, session_id: &str, cwd: &str) -> Result<()> {
        let clean = cwd.trim();
        if clean.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE sessions SET cwd = ?2 WHERE id = ?1 AND (cwd IS NULL OR TRIM(cwd) = '')",
            params![session_id, clean],
        )?;
        Ok(())
    }

    /// Aktualisiert den Session-Titel nur, wenn er noch exakt `expected_current` entspricht
    /// (schützt manuelle Umbenennungen vor späterem Auto-Titel-Feinschliff).
    pub fn update_session_title_if_matches(
        &self,
        session_id: &str,
        expected_current: &str,
        new_title: &str,
    ) -> Result<bool> {
        let clean = new_title.trim();
        if clean.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock();
        let n = conn.execute(
            "UPDATE sessions SET title = ?3 WHERE id = ?1 AND title = ?2",
            params![session_id, expected_current, clean],
        )?;
        Ok(n > 0)
    }

    /// Liest das gespeicherte Arbeitsverzeichnis (`cwd`) einer Session.
    pub fn get_session_cwd(&self, session_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT cwd FROM sessions WHERE id = ?1 LIMIT 1")?;
        let mut rows = stmt.query(params![session_id])?;
        if let Some(row) = rows.next()? {
            let val: Option<String> = row.get(0)?;
            return Ok(val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
        }
        Ok(None)
    }

    /// Aktualisiert das persistierte Arbeitsverzeichnis (`cwd`) einer Session.
    pub fn update_session_cwd(&self, session_id: &str, cwd: &str) -> Result<()> {
        let clean = cwd.trim();
        if clean.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE sessions SET cwd = ?2 WHERE id = ?1",
            params![session_id, clean],
        )?;
        Ok(())
    }

    /// Stage B: Session archivieren/entarchivieren (`session.archive`, `session.set_hidden`).
    pub fn set_session_archived(&self, session_id: &str, archived: bool) -> Result<()> {
        let conn = self.conn.lock();
        let n = conn.execute(
            "UPDATE sessions SET archived = ?2 WHERE id = ?1",
            params![session_id, if archived { 1 } else { 0 }],
        )?;
        if n == 0 {
            return Err(anyhow::anyhow!("Session nicht gefunden: {}", session_id));
        }
        Ok(())
    }

    /// Aktualisiert `last_activity_at` einer Session (z. B. für Retention-/Archivierungs-Tests).
    pub fn set_session_last_activity(&self, session_id: &str, ts: f64) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE sessions SET last_activity_at = ?2 WHERE id = ?1",
            params![session_id, ts],
        )?;
        Ok(())
    }

    /// Stage B: Parent-Session setzen (spawn_tree.save / Delegation-Baum).
    pub fn set_session_parent(&self, session_id: &str, parent_id: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        let n = conn.execute(
            "UPDATE sessions SET parent_session_id = ?2 WHERE id = ?1",
            params![session_id, parent_id],
        )?;
        if n == 0 {
            return Err(anyhow::anyhow!("Session nicht gefunden: {}", session_id));
        }
        Ok(())
    }

    /// Stage B: Session schließen — `ended_at` + `end_reason` setzen (`session.close`).
    pub fn close_session(&self, session_id: &str, reason: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        let n = conn.execute(
            "UPDATE sessions SET ended_at = ?2, end_reason = ?3 WHERE id = ?1",
            params![
                session_id,
                chrono::Utc::now().timestamp_millis() as f64,
                reason.unwrap_or("closed")
            ],
        )?;
        if n == 0 {
            return Err(anyhow::anyhow!("Session nicht gefunden: {}", session_id));
        }
        Ok(())
    }

    /// Accumulates per-session & per-model token usage into SQLite (`sessions` + `session_model_usage`).
    pub fn record_session_usage(
        &self,
        session_id: &str,
        model: &str,
        input_tokens: i64,
        output_tokens: i64,
    ) -> Result<()> {
        self.record_session_usage_with_context(session_id, model, input_tokens, output_tokens, 0, 1)
    }

    /// Accumulates cumulative session throughput while tracking latest `last_prompt_tokens` occupancy separately.
    pub fn record_session_usage_with_context(
        &self,
        session_id: &str,
        model: &str,
        input_tokens: i64,
        output_tokens: i64,
        last_prompt_tokens: i64,
        api_calls: i64,
    ) -> Result<()> {
        self.record_session_usage_full(
            session_id,
            model,
            input_tokens,
            output_tokens,
            last_prompt_tokens,
            api_calls,
            0,
        )
    }

    /// Erfasst Input-/Output-/Reasoning-Tokens sowie Kontextbelegung und API-Aufrufe pro Session & Modell.
    #[allow(clippy::too_many_arguments)]
    pub fn record_session_usage_full(
        &self,
        session_id: &str,
        model: &str,
        input_tokens: i64,
        output_tokens: i64,
        last_prompt_tokens: i64,
        api_calls: i64,
        reasoning_tokens: i64,
    ) -> Result<()> {
        self.record_session_usage_with_cache(
            session_id,
            model,
            input_tokens,
            output_tokens,
            last_prompt_tokens,
            api_calls,
            reasoning_tokens,
            0,
            0,
        )
    }

    /// Erfasst Token-Verbrauch inkl. Prompt-Cache (`cache_read_tokens`, `cache_write_tokens`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_session_usage_with_cache(
        &self,
        session_id: &str,
        model: &str,
        input_tokens: i64,
        output_tokens: i64,
        last_prompt_tokens: i64,
        api_calls: i64,
        reasoning_tokens: i64,
        cache_read_tokens: i64,
        cache_write_tokens: i64,
    ) -> Result<()> {
        let inp = input_tokens.max(0);
        let outp = output_tokens.max(0);
        let reas = reasoning_tokens.max(0);
        let cr = cache_read_tokens.max(0);
        let cw = cache_write_tokens.max(0);
        let last_pt = last_prompt_tokens.max(0);
        let calls = api_calls.max(1);
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let clean_model = model.trim();
        conn.execute(
            r#"UPDATE sessions SET
                input_tokens = COALESCE(input_tokens, 0) + ?2,
                output_tokens = COALESCE(output_tokens, 0) + ?3,
                last_prompt_tokens = CASE WHEN ?6 > 0 THEN ?6 ELSE COALESCE(last_prompt_tokens, 0) END,
                reasoning_tokens = COALESCE(reasoning_tokens, 0) + ?7,
                cache_read_tokens = COALESCE(cache_read_tokens, 0) + ?8,
                cache_write_tokens = COALESCE(cache_write_tokens, 0) + ?9,
                model = COALESCE(NULLIF(?4, ''), model),
                last_activity_at = ?5
               WHERE id = ?1"#,
            params![session_id, inp, outp, clean_model, now, last_pt, reas, cr, cw],
        )?;
        let _ = conn.execute(
            r#"CREATE TABLE IF NOT EXISTS session_model_usage (
                session_id TEXT NOT NULL,
                model TEXT NOT NULL,
                billing_provider TEXT NOT NULL DEFAULT '',
                billing_base_url TEXT NOT NULL DEFAULT '',
                billing_mode TEXT NOT NULL DEFAULT '',
                task TEXT NOT NULL DEFAULT '',
                api_call_count INTEGER NOT NULL DEFAULT 0,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                cache_read_tokens INTEGER NOT NULL DEFAULT 0,
                cache_write_tokens INTEGER NOT NULL DEFAULT 0,
                reasoning_tokens INTEGER NOT NULL DEFAULT 0,
                estimated_cost_usd REAL NOT NULL DEFAULT 0,
                actual_cost_usd REAL NOT NULL DEFAULT 0,
                cost_status TEXT,
                cost_source TEXT,
                first_seen REAL,
                last_seen REAL,
                PRIMARY KEY (session_id, model, billing_provider, billing_base_url, billing_mode, task)
            );"#,
            [],
        );
        let model_key = if clean_model.is_empty() {
            "unknown"
        } else {
            clean_model
        };
        let _ = conn.execute(
            r#"INSERT INTO session_model_usage
                (session_id, model, billing_provider, billing_base_url, billing_mode, task,
                 api_call_count, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, first_seen, last_seen)
               VALUES (?1, ?2, '', '', '', '', ?6, ?3, ?4, ?8, ?9, ?7, ?5, ?5)
               ON CONFLICT(session_id, model, billing_provider, billing_base_url, billing_mode, task)
               DO UPDATE SET
                 api_call_count = api_call_count + excluded.api_call_count,
                 input_tokens = input_tokens + excluded.input_tokens,
                 output_tokens = output_tokens + excluded.output_tokens,
                 cache_read_tokens = cache_read_tokens + excluded.cache_read_tokens,
                 cache_write_tokens = cache_write_tokens + excluded.cache_write_tokens,
                 reasoning_tokens = reasoning_tokens + excluded.reasoning_tokens,
                 last_seen = excluded.last_seen"#,
            params![session_id, model_key, inp, outp, now, calls, reas, cr, cw],
        );
        Ok(())
    }

    /// Returns cumulative `(cache_read_tokens, cache_write_tokens)` for a session.
    pub fn get_session_cache_tokens(&self, session_id: &str) -> (i64, i64) {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COALESCE(cache_read_tokens, 0), COALESCE(cache_write_tokens, 0) FROM sessions WHERE id = ?1",
            params![session_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0))
    }

    /// Returns cumulative `(input_tokens, output_tokens)` for a session, or `(0, 0)` if missing.
    pub fn get_session_tokens(&self, session_id: &str) -> Result<(i64, i64)> {
        let (inp, outp, _, _) = self.get_session_token_details(session_id)?;
        Ok((inp, outp))
    }

    /// Returns `(input_tokens, output_tokens, last_prompt_tokens, api_calls)` for a session.
    pub fn get_session_token_details(&self, session_id: &str) -> Result<(i64, i64, i64, i64)> {
        let conn = self.conn.lock();
        let (inp, outp, last_pt): (i64, i64, i64) = conn
            .query_row(
                "SELECT COALESCE(input_tokens, 0), COALESCE(output_tokens, 0), COALESCE(last_prompt_tokens, 0) FROM sessions WHERE id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0));
        let api_calls: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(api_call_count), 0) FROM session_model_usage WHERE session_id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok((inp, outp, last_pt, api_calls))
    }

    /// Löscht den gesamten Chatverlauf (Sessions, Nachrichten, Checkpoints, Todos, Delegations, Usage) —
    /// Konfigurationen (`configs`), Vault (`vault_items`) und Skills bleiben erhalten.
    pub fn clear_all_chat_history(&self) -> Result<(usize, usize)> {
        let conn = self.conn.lock();
        let msg_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap_or(0);
        let sess_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap_or(0);
        let _ = conn.execute("DELETE FROM session_model_usage", []);
        let _ = conn.execute("DELETE FROM checkpoints", []);
        let _ = conn.execute("DELETE FROM todos", []);
        let _ = conn.execute("DELETE FROM async_delegations", []);
        conn.execute("DELETE FROM messages", [])?;
        conn.execute("DELETE FROM sessions", [])?;
        let _ = conn.execute(
            "INSERT INTO messages_fts(messages_fts) VALUES('rebuild')",
            [],
        );
        Ok((sess_count.max(0) as usize, msg_count.max(0) as usize))
    }

    /// Stage B: Alle Delegationen (optional gefiltert nach Parent-Session) — `subagent.list`, `delegation.status`.
    pub fn list_all_delegations(&self, parent_session_id: Option<&str>) -> Result<Vec<Delegation>> {
        let conn = self.conn.lock();
        const COLS: &str = "id, parent_session_id, child_session_id, goal, context, status, result_summary, error, created_at, finished_at";
        match parent_session_id {
            Some(pid) => {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {} FROM async_delegations WHERE parent_session_id = ?1 ORDER BY created_at DESC", COLS
                ))?;
                let rows = stmt.query_map(params![pid], |r| {
                    Ok(Delegation {
                        id: r.get(0)?,
                        parent_session_id: r.get(1)?,
                        child_session_id: r.get(2)?,
                        goal: r.get(3)?,
                        context: r.get(4)?,
                        status: r.get(5)?,
                        result_summary: r.get(6)?,
                        error: r.get(7)?,
                        created_at: r.get(8)?,
                        finished_at: r.get(9)?,
                    })
                })?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            }
            None => {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {} FROM async_delegations ORDER BY created_at DESC",
                    COLS
                ))?;
                let rows = stmt.query_map([], |r| {
                    Ok(Delegation {
                        id: r.get(0)?,
                        parent_session_id: r.get(1)?,
                        child_session_id: r.get(2)?,
                        goal: r.get(3)?,
                        context: r.get(4)?,
                        status: r.get(5)?,
                        result_summary: r.get(6)?,
                        error: r.get(7)?,
                        created_at: r.get(8)?,
                        finished_at: r.get(9)?,
                    })
                })?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            }
        }
    }

    // ── Stage B: Vault (Credential-/Secret-Speicher) ───────────────────────

    /// Stage B: Vault-Eintrag anlegen/aktualisieren (`vault.add`).
    pub fn vault_add(
        &self,
        key: &str,
        value: &str,
        owner: Option<&str>,
        source: Option<&str>,
    ) -> Result<()> {
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let conn = self.conn.lock();
        let stored_value = if secrets::dpapi_supported()
            && !value.is_empty()
            && !secrets::is_encrypted_value(value)
            && Self::is_encrypt_secrets_enabled_locked(&conn)
        {
            secrets::protect_secret(value)?
        } else {
            value.to_string()
        };
        conn.execute(
            r#"INSERT INTO vault_items (key, value, owner, source, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?5)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value, owner = excluded.owner,
                 source = COALESCE(excluded.source, vault_items.source), updated_at = excluded.updated_at"#,
            params![key, stored_value, owner.unwrap_or("admin"), source, now],
        )?;
        Ok(())
    }

    /// Stage B: Vault-Liste (`vault.list`). `include_values=false` maskiert die Werte.
    pub fn vault_list(&self, include_values: bool) -> Result<Vec<VaultItem>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT key, value, owner, source, updated_at FROM vault_items ORDER BY key",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(VaultItem {
                key: r.get(0)?,
                value: if include_values {
                    Some(Self::decrypt_if_needed(r.get::<_, String>(1)?))
                } else {
                    None
                },
                owner: r.get(2)?,
                source: r.get(3)?,
                updated_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Stage B: Vault-Eintrag entfernen (`vault.remove`). Liefert true, wenn etwas entfernt wurde.
    pub fn vault_remove(&self, key: &str) -> Result<bool> {
        let conn = self.conn.lock();
        Ok(conn.execute("DELETE FROM vault_items WHERE key = ?1", params![key])? > 0)
    }

    fn clip_utf8_with_ellipsis(raw: &str, max_chars: usize) -> String {
        if raw.chars().count() <= max_chars {
            return raw.to_string();
        }
        let mut out: String = raw.chars().take(max_chars).collect();
        out.push('…');
        out
    }

    /// Paket 2: Schreibt ein Sicherheits-, Approval- oder Guardrail-Ereignis in `security_audit_logs`.
    pub fn record_audit_event(
        &self,
        session_id: Option<&str>,
        category: &str,
        action: &str,
        tool_name: Option<&str>,
        risk_level: Option<&str>,
        detail: &str,
    ) -> Result<i64> {
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let clipped_detail = Self::clip_utf8_with_ellipsis(detail.trim(), 1000);
        let sess = session_id.map(str::trim).filter(|s| !s.is_empty());
        let tool = tool_name.map(str::trim).filter(|s| !s.is_empty());
        let risk = risk_level.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO security_audit_logs (timestamp, session_id, category, action, tool_name, risk_level, detail)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"#,
            params![ts, sess, category, action, tool, risk, clipped_detail],
        )?;
        let row_id = conn.last_insert_rowid();
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM security_audit_logs", [], |r| r.get(0))
            .unwrap_or(0);
        if total > 5000 {
            let _ = conn.execute(
                "DELETE FROM security_audit_logs WHERE id NOT IN (SELECT id FROM security_audit_logs ORDER BY id DESC LIMIT 5000)",
                [],
            );
        }
        Ok(row_id)
    }

    /// Paket 2: Listet die neuesten Audit-Events (optional gefiltert nach `category`).
    pub fn list_audit_events(
        &self,
        limit: usize,
        category: Option<&str>,
    ) -> Result<Vec<SecurityAuditEntry>> {
        let cap = limit.clamp(1, 500) as i64;
        let cat = category.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.conn.lock();
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SecurityAuditEntry> {
            Ok(SecurityAuditEntry {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                session_id: r.get(2)?,
                category: r.get(3)?,
                action: r.get(4)?,
                tool_name: r.get(5)?,
                risk_level: r.get(6)?,
                detail: r.get(7)?,
            })
        };
        if let Some(c) = cat {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp, session_id, category, action, tool_name, risk_level, detail
                 FROM security_audit_logs WHERE category = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![c, cap], map_row)?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp, session_id, category, action, tool_name, risk_level, detail
                 FROM security_audit_logs ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![cap], map_row)?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        }
    }

    /// Paket 2: Persistiert ein per `approve_pattern` freigegebenes Tool-/Input-Muster.
    pub fn add_approved_pattern(
        &self,
        session_id: &str,
        pattern_key: &str,
        tool_name: &str,
        input_summary: &str,
    ) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let summary = Self::clip_utf8_with_ellipsis(input_summary.trim(), 300);
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO approved_patterns (session_id, pattern_key, tool_name, input_summary, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5)
               ON CONFLICT(session_id, pattern_key) DO UPDATE SET
                 input_summary = excluded.input_summary,
                 created_at = excluded.created_at"#,
            params![session_id, pattern_key, tool_name, summary, now],
        )?;
        Ok(())
    }

    /// Paket 2: Listet persistierte Approval-Patterns (optional gefiltert nach Session).
    pub fn list_approved_patterns(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<ApprovedPatternRecord>> {
        let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.conn.lock();
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ApprovedPatternRecord> {
            Ok(ApprovedPatternRecord {
                id: r.get(0)?,
                session_id: r.get(1)?,
                pattern_key: r.get(2)?,
                tool_name: r.get(3)?,
                input_summary: r.get(4)?,
                created_at: r.get(5)?,
            })
        };
        if let Some(s) = sid {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, pattern_key, tool_name, input_summary, created_at
                 FROM approved_patterns WHERE session_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map(params![s], map_row)?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, pattern_key, tool_name, input_summary, created_at
                 FROM approved_patterns ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([], map_row)?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        }
    }

    /// Paket 2: Prüft, ob ein Approval-Pattern dauerhaft in SQLite hinterlegt wurde.
    pub fn is_approved_pattern(&self, session_id: &str, pattern_key: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM approved_patterns WHERE (session_id = ?1 OR session_id = '*') AND pattern_key = ?2)",
            params![session_id, pattern_key],
            |r| r.get(0),
        )?;
        Ok(exists)
    }

    /// Paket 2: Widerruft ein einzelnes persistentes Approval-Pattern anhand seiner ID.
    pub fn remove_approved_pattern(&self, id: i64) -> Result<Option<ApprovedPatternRecord>> {
        let conn = self.conn.lock();
        let existing: Option<ApprovedPatternRecord> = conn
            .query_row(
                "SELECT id, session_id, pattern_key, tool_name, input_summary, created_at FROM approved_patterns WHERE id = ?1",
                params![id],
                |r| {
                    Ok(ApprovedPatternRecord {
                        id: r.get(0)?,
                        session_id: r.get(1)?,
                        pattern_key: r.get(2)?,
                        tool_name: r.get(3)?,
                        input_summary: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .ok();
        if existing.is_some() {
            conn.execute("DELETE FROM approved_patterns WHERE id = ?1", params![id])?;
        }
        Ok(existing)
    }

    /// Paket 2: Widerruft alle Approval-Patterns (entweder pro Session oder global).
    pub fn clear_approved_patterns(&self, session_id: Option<&str>) -> Result<usize> {
        let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.conn.lock();
        let changed = if let Some(s) = sid {
            conn.execute("DELETE FROM approved_patterns WHERE session_id = ?1", params![s])?
        } else {
            conn.execute("DELETE FROM approved_patterns", [])?
        };
        Ok(changed)
    }

    /// Paket 2: Ermittelt den aktuellen Verschlüsselungsstatus über `configs` und `vault_items`.
    pub fn secrets_encryption_status(&self) -> Result<SecretsEncryptionStatus> {
        let conn = self.conn.lock();
        let mut status = SecretsEncryptionStatus {
            supported: secrets::dpapi_supported(),
            enabled: Self::is_encrypt_secrets_enabled_locked(&conn),
            ..Default::default()
        };
        {
            let mut stmt = conn.prepare("SELECT key, value FROM configs")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let k: String = row.get(0)?;
                let v: String = row.get(1)?;
                if !secrets::is_sensitive_config_key(&k) || v.is_empty() {
                    continue;
                }
                if secrets::is_encrypted_value(&v) {
                    status.encrypted_config_keys += 1;
                } else {
                    status.plaintext_sensitive_keys += 1;
                }
            }
        }
        {
            let mut stmt = conn.prepare("SELECT value FROM vault_items")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let v: String = row.get(0)?;
                if v.is_empty() {
                    continue;
                }
                if secrets::is_encrypted_value(&v) {
                    status.encrypted_vault_items += 1;
                } else {
                    status.plaintext_vault_items += 1;
                }
            }
        }
        Ok(status)
    }

    /// Paket 2: Aktiviert/deaktiviert DPAPI-Verschlüsselung und migriert vorhandene Secrets atomar.
    pub fn migrate_secrets_encryption(&self, encrypt: bool) -> Result<usize> {
        if encrypt && !secrets::dpapi_supported() {
            anyhow::bail!("Windows DPAPI wird auf dieser Plattform nicht unterstützt");
        }
        let mut conn = self.conn.lock();
        let mut cfg_updates: Vec<(String, String)> = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT key, value FROM configs")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let k: String = row.get(0)?;
                let v: String = row.get(1)?;
                if !secrets::is_sensitive_config_key(&k) || v.is_empty() {
                    continue;
                }
                if encrypt && !secrets::is_encrypted_value(&v) {
                    cfg_updates.push((k, secrets::protect_secret(&v)?));
                } else if !encrypt && secrets::is_encrypted_value(&v) {
                    cfg_updates.push((k, secrets::unprotect_secret(&v)?));
                }
            }
        }

        let mut vault_updates: Vec<(String, String)> = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT key, value FROM vault_items")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let k: String = row.get(0)?;
                let v: String = row.get(1)?;
                if v.is_empty() {
                    continue;
                }
                if encrypt && !secrets::is_encrypted_value(&v) {
                    vault_updates.push((k, secrets::protect_secret(&v)?));
                } else if !encrypt && secrets::is_encrypted_value(&v) {
                    vault_updates.push((k, secrets::unprotect_secret(&v)?));
                }
            }
        }

        let migrated = cfg_updates.len() + vault_updates.len();
        let tx = conn.transaction()?;
        tx.execute(
            r#"INSERT INTO configs (key, value) VALUES ('security.encrypt_secrets', ?1)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value"#,
            params![if encrypt { "true" } else { "false" }],
        )?;
        for (k, v) in cfg_updates {
            tx.execute(
                "UPDATE configs SET value = ?2 WHERE key = ?1",
                params![k, v],
            )?;
        }
        for (k, v) in vault_updates {
            tx.execute(
                "UPDATE vault_items SET value = ?2 WHERE key = ?1",
                params![k, v],
            )?;
        }
        tx.commit()?;
        Ok(migrated)
    }

    /// Ermittelt Nutzungsanalysen (Sessions, API-Aufrufe, Token In/Aus, Top-Modelle, Top-Skills, Tagesverlauf)
    pub fn get_usage_analytics(&self, days: i64) -> Result<serde_json::Value> {
        let conn = self.conn.lock();
        let now_sec = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let window_start = if days > 0 {
            now_sec - (days as f64 * 86400.0)
        } else {
            0.0
        };

        // Aggregationen aus sessions
        // K-02: `api_call_count` existiert NICHT in der Tabelle `sessions` — die alte Abfrage
        // schlug immer fehl und nullte dadurch auch sess_count/in/out-Tokens. Jetzt getrennt.
        let (sess_count, in_tokens, out_tokens): (i64, f64, f64) = conn
            .query_row(
                r#"SELECT 
                COUNT(*), 
                COALESCE(SUM(input_tokens), 0), 
                COALESCE(SUM(output_tokens), 0)
               FROM sessions 
               WHERE started_at >= ?1"#,
                params![window_start],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap_or((0, 0.0, 0.0));

        let api_calls: i64 = conn
            .query_row(
                r#"SELECT COALESCE(SUM(api_call_count), 0) FROM session_model_usage
               WHERE COALESCE(last_seen, first_seen, 0) >= ?1"#,
                params![window_start],
                |row| row.get(0),
            )
            .unwrap_or(0);

        // Fallback falls api_calls in session_model_usage 0 ist: aus messages ermitteln (K-02: kein erfundener Wert mehr)
        let final_api_calls = if api_calls > 0 {
            api_calls
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM messages WHERE role = 'assistant' AND timestamp >= ?1",
                params![window_start],
                |row| row.get(0),
            )
            .unwrap_or(0)
        };

        // Top-Modelle aus session_model_usage oder sessions
        let mut top_models = Vec::new();
        let stmt_models = conn.prepare(
            r#"SELECT model, COALESCE(SUM(input_tokens + output_tokens), 0) as total, COUNT(*) as cnt
               FROM session_model_usage 
               WHERE model IS NOT NULL AND model != ''
               GROUP BY model 
               ORDER BY total DESC 
               LIMIT 8"#,
        );
        if let Ok(mut stmt) = stmt_models
            && let Ok(rows) = stmt.query_map([], |row| {
                let name: String = row.get(0)?;
                let total: f64 = row.get(1)?;
                let count: i64 = row.get(2)?;
                Ok((name, total, count))
            })
        {
            for r in rows.flatten() {
                top_models.push(serde_json::json!({
                    "name": r.0,
                    "tokens": r.1,
                    "count": r.2
                }));
            }
        }

        // Falls session_model_usage leer ist, aus sessions abfragen
        if top_models.is_empty() {
            let mut stmt_sess = conn.prepare(
                r#"SELECT model, COALESCE(SUM(input_tokens + output_tokens), 0) as total, COUNT(*) as cnt
                   FROM sessions 
                   WHERE model IS NOT NULL AND model != '' AND started_at >= ?1
                   GROUP BY model 
                   ORDER BY total DESC 
                   LIMIT 8"#,
            )?;
            let rows = stmt_sess.query_map(params![window_start], |row| {
                let name: String = row.get(0)?;
                let total: f64 = row.get(1)?;
                let count: i64 = row.get(2)?;
                Ok((name, total, count))
            })?;
            for r in rows.flatten() {
                top_models.push(serde_json::json!({
                    "name": r.0,
                    "tokens": r.1,
                    "count": r.2
                }));
            }
        }

        // Top-Skills
        let mut top_skills = Vec::new();
        let mut stmt_skills = conn.prepare(
            r#"SELECT tool_name, COUNT(*) as cnt
               FROM messages 
               WHERE tool_name IS NOT NULL AND tool_name != '' AND timestamp >= ?1
               GROUP BY tool_name 
               ORDER BY cnt DESC 
               LIMIT 8"#,
        )?;
        let rows = stmt_skills.query_map(params![window_start], |row| {
            let name: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            Ok((name, count))
        })?;
        for r in rows.flatten() {
            top_skills.push(serde_json::json!({
                "name": r.0,
                "actions": r.1
            }));
        }

        // K-02: Erfundeter Fallback entfernt — ohne echte Tool-Nutzung bleibt die Liste leer.

        // Tägliche Token (Tagesverlauf für Bar Chart)
        let mut daily_bars = Vec::new();
        let mut stmt_daily = conn.prepare(
            r#"SELECT date(datetime(started_at, 'unixepoch')) as d,
                      COALESCE(SUM(input_tokens), 0) as inp,
                      COALESCE(SUM(output_tokens), 0) as outp
               FROM sessions 
               WHERE started_at >= ?1
               GROUP BY d
               ORDER BY d ASC"#,
        )?;
        let d_rows = stmt_daily.query_map(params![window_start], |row| {
            let date: String = row.get(0)?;
            let inp: f64 = row.get(1)?;
            let outp: f64 = row.get(2)?;
            Ok((date, inp, outp))
        })?;
        for r in d_rows.flatten() {
            daily_bars.push(serde_json::json!({
                "date": r.0,
                "input_tokens": r.1,
                "output_tokens": r.2
            }));
        }

        // K-02: Ausschließlich echte Werte — keine erfundenen Fallback-Zahlen mehr.
        Ok(serde_json::json!({
            "days": days,
            "sessions": sess_count,
            "api_calls": final_api_calls,
            "input_tokens": in_tokens,
            "output_tokens": out_tokens,
            "top_models": top_models,
            "top_skills": top_skills,
            "daily": daily_bars
        }))
    }

    /// Löscht eine Session und ihre Nachrichten
    pub fn delete_session(&self, session_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM sessions WHERE id = ?1", params![session_id])?;
        Ok(())
    }

    /// Führt eine PRAGMA integrity_check Überprüfung durch
    pub fn check_integrity(&self) -> Result<String> {
        let conn = self.conn.lock();
        let result: String = conn.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
        Ok(result)
    }

    fn db_file_path_locked(conn: &Connection) -> Option<std::path::PathBuf> {
        let mut stmt = conn.prepare("PRAGMA database_list;").ok()?;
        let mut rows = stmt.query([]).ok()?;
        while let Ok(Some(row)) = rows.next() {
            let name: String = row.get(1).unwrap_or_default();
            let file: String = row.get(2).unwrap_or_default();
            if name == "main" && !file.trim().is_empty() {
                return Some(std::path::PathBuf::from(file));
            }
        }
        None
    }

    /// Paket 4: Liefert den Dateipfad der aktuell verbundenen SQLite-Hauptdatenbank (oder `None` bei `:memory:`).
    pub fn db_file_path(&self) -> Option<std::path::PathBuf> {
        let conn = self.conn.lock();
        Self::db_file_path_locked(&conn)
    }

    /// Paket 4: Sammelt Diagnose- & Größen-Metriken über Datenbank, WAL und Tabellen.
    pub fn maintenance_stats(&self) -> Result<DbMaintenanceStats> {
        let (path_opt, integrity, session_count, message_count, audit_count, approved_pattern_count) = {
            let conn = self.conn.lock();
            let path_opt = Self::db_file_path_locked(&conn);
            let integrity: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
            let session_count: i64 =
                conn.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))?;
            let message_count: i64 =
                conn.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?;
            let audit_count: i64 =
                conn.query_row("SELECT COUNT(*) FROM security_audit_logs", [], |r| r.get(0))?;
            let approved_pattern_count: i64 =
                conn.query_row("SELECT COUNT(*) FROM approved_patterns", [], |r| r.get(0))?;
            (
                path_opt,
                integrity,
                session_count,
                message_count,
                audit_count,
                approved_pattern_count,
            )
        };
        let (db_size_bytes, wal_size_bytes) = if let Some(ref p) = path_opt {
            let db_sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            let mut wal_os = p.as_os_str().to_os_string();
            wal_os.push("-wal");
            let wal_sz = std::fs::metadata(std::path::PathBuf::from(wal_os))
                .map(|m| m.len())
                .unwrap_or(0);
            (db_sz, wal_sz)
        } else {
            (0, 0)
        };
        Ok(DbMaintenanceStats {
            db_path: path_opt.map(|p| p.display().to_string()),
            db_size_bytes,
            wal_size_bytes,
            integrity,
            session_count,
            message_count,
            audit_count,
            approved_pattern_count,
            profile: self.profile_name.clone(),
        })
    }

    /// Paket 4: Optimiert SQLite im laufenden Betrieb (`wal_checkpoint(TRUNCATE)`, `VACUUM`, `PRAGMA optimize`).
    pub fn optimize_database(&self) -> Result<String> {
        let before = self
            .maintenance_stats()
            .map(|s| s.db_size_bytes + s.wal_size_bytes)
            .unwrap_or(0);
        {
            let conn = self.conn.lock();
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA optimize;")?;
        }
        let after = self
            .maintenance_stats()
            .map(|s| s.db_size_bytes + s.wal_size_bytes)
            .unwrap_or(0);
        Ok(format!(
            "SQLite optimiert (WAL-Checkpoint, VACUUM, PRAGMA optimize; vorher {} Bytes → nachher {} Bytes).",
            before, after
        ))
    }

    /// Paket 4: Erstellt ein konsistentes Online-Backup der SQLite-DB via `VACUUM INTO`.
    pub fn backup_to_file(&self, dest: &Path) -> Result<u64> {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        if dest.exists() {
            let _ = std::fs::remove_file(dest);
        }
        let dest_str = dest.to_string_lossy().into_owned();
        {
            let conn = self.conn.lock();
            conn.execute("VACUUM INTO ?1", params![dest_str])?;
        }
        Ok(std::fs::metadata(dest)?.len())
    }

    /// Paket 4: Erstellt einen zeitgestempelten Snapshot im Profil-Backup-Ordner und behält max. 10 Backups.
    pub fn backup_default_snapshot(&self) -> Result<(std::path::PathBuf, u64)> {
        let dir = Self::state_root_dir().join("backups");
        let prof = Self::sanitize_profile_name(&self.profile_name);
        let fname = format!(
            "hermes-{}-{}.db",
            prof,
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        );
        let dest = dir.join(fname);
        let bytes = self.backup_to_file(&dest)?;

        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut snaps: Vec<(String, std::path::PathBuf)> = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let path = e.path();
                    let name = path.file_name()?.to_str()?.to_string();
                    if name.starts_with("hermes-") && name.ends_with(".db") {
                        Some((name, path))
                    } else {
                        None
                    }
                })
                .collect();
            snaps.sort_by(|a, b| b.0.cmp(&a.0));
            for (_, old_path) in snaps.into_iter().skip(10) {
                let _ = std::fs::remove_file(old_path);
            }
        }
        Ok((dest, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_and_message_crud() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("session_123", "test_runner", Some("qwen2.5-7b-instruct"))?;

        let user_msg = Message {
            reasoning: None,
            id: "msg_1".to_string(),
            role: Role::User,
            content: Some("Erstelle mir einen Plan".to_string()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };

        db.append_message("session_123", &user_msg)?;

        let history = db.get_messages("session_123")?;
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, "msg_1");
        assert_eq!(history[0].role, Role::User);
        assert_eq!(
            history[0].content.as_deref(),
            Some("Erstelle mir einen Plan")
        );

        // Test Config CRUD
        db.set_config("model.default", "qwen3.5-9b-evil")?;
        assert_eq!(
            db.get_config("model.default")?.as_deref(),
            Some("qwen3.5-9b-evil")
        );
        let all_configs = db.get_all_configs()?;
        assert_eq!(
            all_configs.get("model.default").map(String::as_str),
            Some("qwen3.5-9b-evil")
        );

        // Test Session List & Delete
        let sessions = db.list_sessions()?;
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, "session_123");

        // Test Integrity Check
        let integrity = db.check_integrity()?;
        assert_eq!(integrity, "ok");

        db.delete_session("session_123")?;
        let remaining = db.list_sessions()?;
        assert_eq!(remaining.len(), 0);

        Ok(())
    }

    #[test]
    fn test_fts_search_and_triggers() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("fts_s1", "test_runner", None)?;

        // User-Nachricht mit Suchbegriff
        let user_msg = Message {
            reasoning: None,
            id: "fts_m1".to_string(),
            role: Role::User,
            content: Some("Wie richte ich Docker Compose ein?".to_string()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("fts_s1", &user_msg)?;

        // Tool-Nachricht (name → tool_name-Spalte)
        let tool_msg = Message {
            reasoning: None,
            id: "fts_m2".to_string(),
            role: Role::Tool,
            content: Some("docker compose up -d succeeded".to_string()),
            tool_calls: None,
            tool_call_id: Some("call_1".to_string()),
            name: Some("terminal".to_string()),
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("fts_s1", &tool_msg)?;

        // Suche findet beide Nachrichten (bm25-Ranking)
        let hits = db.search_messages("docker", 10)?;
        assert_eq!(
            hits.len(),
            2,
            "erwartet 2 Treffer für 'docker', erhalten: {:?}",
            hits
        );
        assert!(hits.iter().all(|h| h.session_id == "fts_s1"));

        // tool_name-Spalte ist durchsuchbar
        let hits = db.search_messages("terminal", 10)?;
        assert_eq!(
            hits.len(),
            1,
            "erwartet 1 Treffer für 'terminal', erhalten: {:?}",
            hits
        );
        assert_eq!(hits[0].tool_name.as_deref(), Some("terminal"));

        // Snippet enthält Kontext
        assert!(
            hits[0].snippet.contains("docker"),
            "Snippet: {}",
            hits[0].snippet
        );

        // Ungültige FTS5-Syntax → Fehler (kein Panic)
        let bad = db.search_messages("\"unbalanced", 10);
        assert!(
            bad.is_err(),
            "ungültige FTS5-Query sollte einen Fehler liefern"
        );

        // Session löschen → Trigger entfernt Einträge aus dem Index
        db.delete_session("fts_s1")?;
        let hits = db.search_messages("docker", 10)?;
        assert!(
            hits.is_empty(),
            "nach Delete keine Treffer erwartet, erhalten: {:?}",
            hits
        );

        Ok(())
    }

    /// Phase 2.3: Checkpoint-Snapshots + Rewind (Checkpoint & User-Turn) + Cap-Verhalten.
    #[test]
    fn test_checkpoints_and_rewind() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("cp_test", "test_runner", None)?;

        // Turns 1–2 (je User + Assistant)
        for i in 1..=2u32 {
            let u = Message {
                reasoning: None,
                id: format!("u{}", i),
                role: Role::User,
                content: Some(format!("Frage {}", i)),
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            db.append_message("cp_test", &u)?;
            let a = Message {
                reasoning: None,
                id: format!("a{}", i),
                role: Role::Assistant,
                content: Some(format!("Antwort {}", i)),
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            db.append_message("cp_test", &a)?;
        }

        // Checkpoint nach Turn 2 (4 aktive Nachrichten)
        let cp = db.create_checkpoint("cp_test", Some("after-turn-2"), 10)?;
        assert!(cp > 0);
        let cps = db.list_checkpoints("cp_test")?;
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0].message_count, 4);

        // Turns 3–4 danach
        for i in 3..=4u32 {
            let u = Message {
                reasoning: None,
                id: format!("u{}", i),
                role: Role::User,
                content: Some(format!("Frage {}", i)),
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            db.append_message("cp_test", &u)?;
            let a = Message {
                reasoning: None,
                id: format!("a{}", i),
                role: Role::Assistant,
                content: Some(format!("Antwort {}", i)),
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            db.append_message("cp_test", &a)?;
        }

        // Rewind auf Checkpoint → die letzten 4 Nachrichten werden deaktiviert
        let deactivated = db.rewind_to_checkpoint(cp)?;
        assert_eq!(deactivated, 4);
        let msgs = db.get_messages("cp_test")?;
        assert_eq!(msgs.len(), 4);
        assert_eq!(msgs.last().unwrap().content.as_deref(), Some("Antwort 2"));

        // Rewind auf User-Turn N=1 → letzter aktiver User-Turn bleibt, nur "Antwort 2" fällt weg

        let deactivated = db.rewind_to_user_turn("cp_test", 1)?;
        assert_eq!(deactivated, 1);
        let msgs = db.get_messages("cp_test")?;
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs.last().unwrap().content.as_deref(), Some("Frage 2"));

        // Cap: max_checkpoints=3 → älteste Checkpoints werden entfernt
        for _ in 0..5 {
            db.create_checkpoint("cp_test", None, 3)?;
        }
        let cps = db.list_checkpoints("cp_test")?;
        assert_eq!(cps.len(), 3);

        Ok(())
    }

    /// Phase-4-Regression: Legacy-DBs (Messages existieren vor der FTS-Einführung, kein
    /// Generation-Marker in configs) müssen beim open() genau einmal nachindexiert werden.
    /// Die reine Zählung erkennt das NICHT — external-content-FTS liest `COUNT(*)` aus der
    /// Quell-View, daher ist der Marker in configs der entscheidende Trigger.
    #[test]
    fn test_fts_legacy_backfill_on_open() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("hermes_state_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("legacy_fts.db");
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", path.to_string_lossy(), ext));
        }

        // 1) DB anlegen + Message schreiben (Marker wird beim ersten Open gesetzt)
        {
            let db = StateDb::open(&path)?;
            db.create_session("legacy_s1", "test_runner", None)?;
            let m = Message {
                reasoning: None,
                id: "lm_1".to_string(),
                role: Role::User,
                content: Some("Quantenphysik Experiment starten".to_string()),
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            db.append_message("legacy_s1", &m)?;
        } // drop → Connection schließen

        // 2) Legacy-Zustand simulieren: FTS-Index leeren + Generation-Marker entfernen
        {
            let conn = Connection::open(&path)?;
            conn.execute(
                "INSERT INTO messages_fts(messages_fts) VALUES('delete-all')",
                [],
            )?;
            conn.execute("DELETE FROM configs WHERE key='fts.index_generation'", [])?;
        }

        // 3) Reopen → Backfill muss automatisch passieren (Suche findet die Legacy-Message)
        let db = StateDb::open(&path)?;
        let hits = db.search_messages("Quantenphysik", 5)?;
        assert!(
            !hits.is_empty(),
            "Legacy-DB wurde beim open() nicht nachindexiert"
        );

        // 4) Marker ist wieder gesetzt → zweites Open bleibt idempotent (keine Regression)
        drop(db);
        let db2 = StateDb::open(&path)?;
        let hits2 = db2.search_messages("Quantenphysik", 5)?;
        assert!(!hits2.is_empty());

        // Cleanup
        drop(db2);
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", path.to_string_lossy(), ext));
        }
        Ok(())
    }
}

#[cfg(test)]
mod config_alias_tests {
    use super::*;
    use std::collections::HashMap;

    fn m(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn aliases_add_canonical_and_keep_raw() {
        let mut mm = m(&[("approvals.mode", "manual"), ("approvals.timeout", "90")]);
        StateDb::apply_config_aliases(&mut mm);
        assert_eq!(mm.get("security.approval_mode").unwrap(), "manual");
        assert_eq!(mm.get("security.approval_timeout").unwrap(), "90");
        assert_eq!(mm.get("approvals.mode").unwrap(), "manual"); // Roh-Key bleibt (UI liest ihn zurück)
    }

    #[test]
    fn aliases_noop_when_absent() {
        let mut mm = m(&[("model", "x")]);
        StateDb::apply_config_aliases(&mut mm);
        assert!(!mm.contains_key("security.approval_mode"));
        assert_eq!(mm.len(), 1);
    }

    #[test]
    fn existing_canonical_wins_over_alias() {
        let mut mm = m(&[
            ("approvals.mode", "manual"),
            ("security.approval_mode", "off"),
        ]);
        StateDb::apply_config_aliases(&mut mm);
        assert_eq!(mm.get("security.approval_mode").unwrap(), "off");
    }

    #[test]
    fn toolsets_expansion_allowlist() {
        let mut mm = m(&[("toolsets", "core, filesystem, terminal, web, git")]);
        StateDb::apply_config_aliases(&mut mm);
        for k in [
            "toolset.filesystem",
            "toolset.terminal",
            "toolset.web",
            "toolset.git",
            "toolset.clarify",
            "toolset.session_search",
        ] {
            assert_eq!(mm.get(k).unwrap(), "true", "{k} should be on");
        }
        for k in ["toolset.delegation", "toolset.code", "toolset.platform"] {
            assert_eq!(mm.get(k).unwrap(), "false", "{k} should be off");
        }
    }

    #[test]
    fn toolsets_empty_resets_to_defaults() {
        let mut mm = m(&[("toolsets", ""), ("toolset.terminal", "false")]);
        StateDb::apply_config_aliases(&mut mm);
        assert_eq!(mm.get("toolset.terminal").unwrap(), "true");
    }

    #[test]
    fn write_pairs_include_twin() {
        let pairs = StateDb::config_write_pairs("approvals.mode", "manual");
        assert!(pairs.contains(&("approvals.mode".to_string(), "manual".to_string())));
        assert!(pairs.contains(&("security.approval_mode".to_string(), "manual".to_string())));
    }

    #[test]
    fn write_pairs_toolsets_expands() {
        let pairs = StateDb::config_write_pairs("toolsets", "terminal");
        let kv: HashMap<String, String> = pairs.into_iter().collect();
        assert_eq!(kv.get("toolset.terminal").unwrap(), "true");
        assert_eq!(kv.get("toolset.web").unwrap(), "false");
    }
}

// ── WP-7.1b: FTS5-Konsistenz, Schema/Migration, CRUD-Fidelity, SwappedDb ─────────────────────

#[cfg(test)]
mod wp71b_tests {
    use super::*;

    fn msg(id: &str, role: Role, content: impl Into<String>) -> Message {
        Message {
            reasoning: None,
            id: id.to_string(),
            role,
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        }
    }

    /// Frische Datei-DB: komplettes Schema (alle Tabellen + FTS-Virtual-Table), WAL-Modus und
    /// der Generation-Marker `fts.index_generation = "1"` müssen nach dem ersten open() stehen.
    #[test]
    fn fresh_db_creates_schema_wal_and_fts_marker() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fresh.db");

        let db = StateDb::open(&path)?;
        assert_eq!(
            db.get_config("fts.index_generation")?,
            Some("1".to_string()),
            "Generation-Marker muss beim ersten Open gesetzt werden"
        );
        drop(db);

        // Zweite, rohe Verbindung: Schema + WAL verifizieren.
        let conn = Connection::open(&path)?;
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        assert_eq!(mode, "wal", "DB muss im WAL-Modus laufen");

        let tables: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for expected in [
            "schema_version",
            "system_prompts",
            "sessions",
            "messages",
            "configs",
            "todos",
            "checkpoints",
            "async_delegations",
            "vault_items",
            "platform_deliveries",
            "idempotency_keys",
        ] {
            assert!(
                tables.contains(&expected.to_string()),
                "Tabelle '{expected}' fehlt nach fresh open(); vorhanden: {tables:?}"
            );
        }
        let fts_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='messages_fts'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(fts_count, 1, "FTS5-Virtual-Table messages_fts fehlt");

        Ok(())
    }

    /// Korrupter Generation-Marker (≠ "1") + geleerter Index → das Reopen muss den Index
    /// automatisch neu aufbauen und die Suche wieder funktionieren.
    #[test]
    fn corrupted_fts_marker_triggers_reindex_on_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("corrupt_marker.db");

        {
            let db = StateDb::open(&path)?;
            db.create_session("cm_s1", "test_runner", None)?;
            db.append_message(
                "cm_s1",
                &msg("cm_m1", Role::User, "Quantenphysik Experiment starten"),
            )?;
        }

        // Legacy-/Korruptions-Zustand simulieren: Index leeren + Marker auf falschen Wert setzen.
        {
            let conn = Connection::open(&path)?;
            conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('delete-all')", [])?;
            conn.execute(
                "UPDATE configs SET value='0' WHERE key='fts.index_generation'",
                [],
            )?;
        }

        // Reopen → Marker ≠ "1" → Rebuild muss laufen.
        let db = StateDb::open(&path)?;
        let hits = db.search_messages("Quantenphysik", 5)?;
        assert!(
            !hits.is_empty(),
            "Index wurde nach korruptem Marker nicht neu aufgebaut (Suche leer)"
        );
        assert_eq!(
            db.get_config("fts.index_generation")?,
            Some("1".to_string()),
            "Marker muss nach dem Rebuild wieder auf '1' stehen"
        );
        Ok(())
    }

    /// Gültiger Marker + geleerter Index: Die Zählung erkennt den Verlust NICHT (external-content-FTS
    /// liest COUNT(*) aus der Quell-View) — die Suche bleibt leer, bis `reindex_messages_fts` läuft.
    #[test]
    fn stale_index_needs_explicit_reindex_when_marker_valid() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stale_index.db");

        let db = StateDb::open(&path)?;
        db.create_session("si_s1", "test_runner", None)?;
        db.append_message(
            "si_s1",
            &msg("si_m1", Role::User, "Neutrino-Oszillation messen"),
        )?;

        // Index manuell leeren (Marker bleibt gültig).
        {
            let conn = Connection::open(&path)?;
            conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('delete-all')", [])?;
        }

        assert!(
            db.search_messages("Neutrino", 5)?.is_empty(),
            "geleerter Index darf keine Treffer liefern"
        );
        db.reindex_messages_fts()?;
        let hits = db.search_messages("Neutrino", 5)?;
        assert_eq!(hits.len(), 1, "Reindex muss die Message wieder findbar machen");
        Ok(())
    }

    /// CRUD-Fidelity: Reihenfolge + alle Felder (reasoning, tool_calls-JSON, tool_call_id, name)
    /// überleben den Roundtrip; Session-Zähler werden mitgeführt.
    #[test]
    fn message_crud_full_fidelity_and_ordering() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("fid_s1", "test_runner", Some("mock-model"))?;

        let m1 = Message {
            reasoning: Some("Denkprozess...".to_string()),
            ..msg("fid_m1", Role::User, "Erste Frage")
        };
        let tool_call = hermes_types::ToolCall {
            id: "call_42".to_string(),
            call_type: "function".to_string(),
            function: hermes_types::FunctionCall {
                name: "terminal".to_string(),
                arguments: r#"{"cmd":"ls"}"#.to_string(),
            },
        };
        let m2 = Message {
            tool_calls: Some(vec![tool_call]),
            ..msg("fid_m2", Role::Assistant, "Zweite Antwort")
        };
        let m3 = Message {
            tool_call_id: Some("call_42".to_string()),
            name: Some("terminal".to_string()),
            ..msg("fid_m3", Role::Tool, "Tool-Ausgabe")
        };

        for m in [&m1, &m2, &m3] {
            db.append_message("fid_s1", m)?;
        }

        let got = db.get_messages("fid_s1")?;
        assert_eq!(got.len(), 3, "alle 3 Nachrichten erwartet");
        // Chronologische Reihenfolge (ORDER BY id ASC)
        assert_eq!(got[0].id, "fid_m1");
        assert_eq!(got[1].id, "fid_m2");
        assert_eq!(got[2].id, "fid_m3");
        // Feld-Fidelity
        assert_eq!(got[0].reasoning.as_deref(), Some("Denkprozess..."));
        let tcs = got[1]
            .tool_calls
            .as_ref()
            .expect("tool_calls-JSON muss roundtrippen");
        assert_eq!(tcs[0].id, "call_42");
        assert_eq!(tcs[0].function.name, "terminal");
        assert_eq!(tcs[0].function.arguments, r#"{"cmd":"ls"}"#);
        assert_eq!(got[2].role, Role::Tool);
        assert_eq!(got[2].tool_call_id.as_deref(), Some("call_42"));
        assert_eq!(got[2].name.as_deref(), Some("terminal"));

        // Session-Zähler + Summary
        let summary = db.get_session_summary("fid_s1")?.expect("Session existiert");
        assert_eq!(summary.message_count, 3);
        assert_eq!(summary.model.as_deref(), Some("mock-model"));
        Ok(())
    }

    /// delete_session kaskadiert auf messages (FK ON DELETE CASCADE) und räumt den FTS-Index.
    #[test]
    fn delete_session_cascades_messages_and_fts() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("del_s1", "test_runner", None)?;
        db.append_message(
            "del_s1",
            &msg("del_m1", Role::User, "Kaskaden-Prüfung mit UniqueWord"),
        )?;

        db.delete_session("del_s1")?;
        assert!(db.get_messages("del_s1")?.is_empty(), "Messages müssen kaskadieren");
        assert_eq!(db.session_count()?, 0);
        let hits = db.search_messages("UniqueWord", 5)?;
        assert!(hits.is_empty(), "FTS-Index muss nach Delete leer sein: {hits:?}");
        Ok(())
    }

    /// Weiche Deaktivierung (active=0) + In-Place-Content-Update: Deaktivierte Messages verschwinden
    /// aus der History; das Update feuert den FTS-Trigger (alter Text weg, neuer Text findbar).
    #[test]
    fn deactivate_soft_delete_and_content_update() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("deact_s1", "test_runner", None)?;
        let id1 = db.append_message(
            "deact_s1",
            &msg("de_m1", Role::User, "Alpha-Beta-Content"),
        )?;
        let id2 = db.append_message(
            "deact_s1",
            &msg("de_m2", Role::Assistant, "Gamma-Delta-Content"),
        )?;

        // Weiche Deaktivierung der ersten Message.
        let n = db.deactivate_messages("deact_s1", &[id1])?;
        assert_eq!(n, 1);
        let active = db.get_messages("deact_s1")?;
        assert_eq!(active.len(), 1, "nur die aktive Message bleibt in der History");
        assert_eq!(active[0].id, "de_m2");

        // In-Place-Update → FTS-Trigger ersetzt den Index-Eintrag.
        let n = db.update_message_content(id2, "Omega-Epsilon-Content")?;
        assert_eq!(n, 1);
        assert!(db.search_messages("Gamma", 5)?.is_empty(), "alter Text muss weg sein");
        let hits = db.search_messages("Omega", 5)?;
        assert_eq!(hits.len(), 1, "neuer Text muss findbar sein");
        Ok(())
    }

    /// SwappedDb: new() → current zeigt auf die gegebene DB, opened_count == 1.
    #[test]
    fn swapped_db_new_current_and_count() -> Result<()> {
        let db1 = Arc::new(StateDb::open_in_memory()?);
        let sw = SwappedDb::new(db1.clone());
        assert_eq!(sw.opened_count(), 1, "genau eine geöffnete DB erwartet");
        assert!(Arc::ptr_eq(&sw.current(), &db1), "current() muss db1 sein");
        Ok(())
    }

    /// SwappedDb: swap() wechselt current() und erhöht opened_count; Deref routet an die neue DB.
    #[test]
    fn swapped_db_swap_changes_current_and_increments_count() -> Result<()> {
        let db1 = Arc::new(StateDb::open_in_memory()?);
        let db2 = Arc::new(StateDb::open_in_memory()?);
        let sw = SwappedDb::new(db1.clone());

        sw.swap(db2.clone());
        assert_eq!(sw.opened_count(), 2, "Swap muss eine zweite DB öffnen");
        assert!(Arc::ptr_eq(&sw.current(), &db2), "current() muss db2 sein");

        // Deref-Semantik: über `sw` angelegte Sessions landen in db2, nicht in db1.
        sw.create_session("via_swap", "test_runner", None)?;
        assert_eq!(db2.session_count()?, 1, "Session muss in der neuen DB liegen");
        assert_eq!(db1.session_count()?, 0, "alte DB bleibt unverändert");
        Ok(())
    }

    /// SwappedDb: Zurück-Swappen auf eine bereits geöffnete Arc wiederverwendet den Eintrag
    /// (keine doppelte Verbindung) — opened_count bleibt stabil.
    #[test]
    fn swapped_db_swap_back_reuses_existing_arc() -> Result<()> {
        let db1 = Arc::new(StateDb::open_in_memory()?);
        let db2 = Arc::new(StateDb::open_in_memory()?);
        let sw = SwappedDb::new(db1.clone());

        sw.swap(db2.clone());
        assert_eq!(sw.opened_count(), 2);
        sw.swap(db1.clone()); // gleiche Allokation → Wiederverwendung
        assert_eq!(
            sw.opened_count(),
            2,
            "Swap auf bestehende Arc darf opened_count nicht erhöhen"
        );
        assert!(Arc::ptr_eq(&sw.current(), &db1), "current() muss wieder db1 sein");
        Ok(())
    }

    /// SwappedDb: Clones teilen denselben Swap-Zustand (Shared Inner).
    #[test]
    fn swapped_db_clone_shares_state() -> Result<()> {
        let db1 = Arc::new(StateDb::open_in_memory()?);
        let db2 = Arc::new(StateDb::open_in_memory()?);
        let sw = SwappedDb::new(db1.clone());
        let clone = sw.clone();

        sw.swap(db2.clone());
        assert!(
            Arc::ptr_eq(&clone.current(), &db2),
            "Clone muss den Swap sehen (geteilter Inner)"
        );
        assert_eq!(clone.opened_count(), 2);
        Ok(())
    }

    /// open_in_memory(): Schema vollständig nutzbar (CRUD + FTS-Virtual-Table) und intakt.
    #[test]
    fn open_in_memory_schema_and_crud() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        assert_eq!(db.check_integrity()?, "ok");

        db.create_session("mem_s1", "test_runner", None)?;
        db.append_message(
            "mem_s1",
            &msg("mem_m1", Role::User, "In-Memory Volltextsuche"),
        )?;
        let hits = db.search_messages("Volltextsuche", 5)?;
        assert_eq!(hits.len(), 1, "FTS muss auch in-memory funktionieren");

        // Todo- + Checkpoint-Pfade nutzen dieselben Tabellen.
        let todo_id = db.todo_add("mem_s1", "Test-Todo")?;
        assert_eq!(db.todo_list("mem_s1")?.len(), 1);
        db.todo_set_done("mem_s1", todo_id, true)?;
        assert!(db.todo_list("mem_s1")?[0].done);

        let _cp = db.create_checkpoint("mem_s1", None, 5)?;
        assert_eq!(db.list_checkpoints("mem_s1")?.len(), 1);
        Ok(())
    }

    /// sanitize_profile_name: Trim, Nicht-Datei-Zeichen → '_', 64-Char-Cap, leer → "profile".
    #[test]
    fn sanitize_profile_name_rules() {
        assert_eq!(StateDb::sanitize_profile_name("my profile"), "my_profile");
        assert_eq!(StateDb::sanitize_profile_name("a/b\\c:d e-f_g"), "a_b_c_d_e-f_g");
        let long = StateDb::sanitize_profile_name(&"x".repeat(100));
        assert_eq!(long.len(), 64, "Name muss auf 64 Zeichen gekappt werden");
        assert_eq!(StateDb::sanitize_profile_name(""), "profile", "leerer Name → Fallback");
        assert_eq!(StateDb::sanitize_profile_name("   "), "profile", "nur Whitespace → Fallback");
    }

    #[test]
    fn ensure_session_is_idempotent_and_backfills_model() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.ensure_session("sess_auto_1", "chat", None)?;
        let summary1 = db
            .get_session_summary("sess_auto_1")?
            .expect("session created");
        assert_eq!(summary1.source, "chat");
        assert_eq!(summary1.model, None);

        db.ensure_session("sess_auto_1", "desktop", Some("qwen-3.5"))?;
        let summary2 = db
            .get_session_summary("sess_auto_1")?
            .expect("session preserved");
        assert_eq!(summary2.source, "chat", "must not overwrite original source");
        assert_eq!(summary2.model.as_deref(), Some("qwen-3.5"));

        db.ensure_session("sess_auto_1", "chat", Some("other-model"))?;
        let summary3 = db
            .get_session_summary("sess_auto_1")?
            .expect("session intact");
        assert_eq!(summary3.model.as_deref(), Some("qwen-3.5"));
        Ok(())
    }

    #[test]
    fn derive_auto_title_and_set_if_empty_never_overwrites_manual_title() -> Result<()> {
        assert_eq!(StateDb::derive_auto_title("   "), None);
        assert_eq!(StateDb::derive_auto_title("/help"), None);
        assert_eq!(
            StateDb::derive_auto_title("  Wie wird das Wetter   morgen in Solingen?\nExtra"),
            Some("Wie wird das Wetter morgen in Solingen?".to_string())
        );
        let long = "a".repeat(80);
        let titled = StateDb::derive_auto_title(&long).unwrap();
        assert_eq!(titled.chars().count(), 56);
        assert!(titled.ends_with('…'));

        let db = StateDb::open_in_memory()?;
        db.ensure_session("sess_title_1", "chat", None)?;
        let first = db.set_session_title_if_empty("sess_title_1", "Erste echte Anfrage")?;
        assert_eq!(first.as_deref(), Some("Erste echte Anfrage"));

        let second = db.set_session_title_if_empty("sess_title_1", "Zweite Anfrage")?;
        assert_eq!(second, None, "must not overwrite auto/manual title");

        db.update_session_title("sess_title_1", "Manueller Titel")?;
        let third = db.set_session_title_if_empty("sess_title_1", "Dritte Anfrage")?;
        assert_eq!(third, None);
        let summary = db.get_session_summary("sess_title_1")?.unwrap();
        assert_eq!(summary.title.as_deref(), Some("Manueller Titel"));
        Ok(())
    }

    #[test]
    fn tracks_tool_call_count_reasoning_tokens_and_cwd() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.ensure_session("sess_metrics", "chat", Some("qwen"))?;
        db.set_session_cwd_if_empty("sess_metrics", "C:\\AI")?;

        let tool_msg = Message {
            id: "m_tc".to_string(),
            role: Role::Assistant,
            content: Some(String::new()),
            reasoning: Some("Denkschritt".to_string()),
            tool_calls: Some(vec![
                ToolCall {
                    id: "c1".to_string(),
                    call_type: "function".to_string(),
                    function: hermes_types::FunctionCall {
                        name: "execute_code".to_string(),
                        arguments: "{}".to_string(),
                    },
                },
                ToolCall {
                    id: "c2".to_string(),
                    call_type: "function".to_string(),
                    function: hermes_types::FunctionCall {
                        name: "desktop_preview".to_string(),
                        arguments: "{}".to_string(),
                    },
                },
            ]),
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("sess_metrics", &tool_msg)?;
        db.record_session_usage_full("sess_metrics", "qwen", 500, 120, 420, 2, 75)?;

        let conn = db.conn.lock();
        let (tc_count, reas_tok, cwd, last_pt): (i64, i64, Option<String>, i64) = conn.query_row(
            "SELECT tool_call_count, reasoning_tokens, cwd, last_prompt_tokens FROM sessions WHERE id = 'sess_metrics'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        assert_eq!(tc_count, 2);
        assert_eq!(reas_tok, 75);
        assert_eq!(cwd.as_deref(), Some("C:\\AI"));
        assert_eq!(last_pt, 420);
        drop(conn);

        let (del_s, del_m) = db.clear_all_chat_history()?;
        assert_eq!(del_s, 1);
        assert_eq!(del_m, 1);
        Ok(())
    }
    #[tokio::test]
    async fn task_local_scope_isolates_concurrent_tasks() {
        let db_default = Arc::new(StateDb::open_in_memory().unwrap());
        let db_work = Arc::new(StateDb::open_in_memory().unwrap());
        db_default.set_config("marker", "default").unwrap();
        db_work.set_config("marker", "work").unwrap();
        let sw = SwappedDb::new(db_default.clone());
        let sw_clone = sw.clone();
        let res = scope_profile_db(db_work.clone(), async move {
            assert_eq!(sw_clone.get_config("marker").unwrap().as_deref(), Some("work"));
            assert!(Arc::ptr_eq(&sw_clone.current(), &db_work));
            sw_clone.get_config("marker").unwrap()
        })
        .await;
        assert_eq!(res.as_deref(), Some("work"));
        assert_eq!(sw.get_config("marker").unwrap().as_deref(), Some("default"));
    }

    #[test]
    fn message_meta_roundtrip_persists_tokens_model_and_tps() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("sess_meta", "chat", Some("qwen3"))?;
        let msg = Message {
            id: "m_meta_1".to_string(),
            role: Role::Assistant,
            content: Some("Antwort".to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let row_id = db.append_message("sess_meta", &msg)?;
        db.set_message_meta(
            row_id,
            &MessageMeta {
                model: Some("unsloth/qwen3.5-27b".to_string()),
                prompt_tokens: Some(1250),
                completion_tokens: Some(340),
                tps: Some(38.4),
            },
        )?;
        let metas = db.get_session_message_metas("sess_meta")?;
        let fetched = metas.get(&row_id).expect("meta row present");
        assert_eq!(fetched.model.as_deref(), Some("unsloth/qwen3.5-27b"));
        assert_eq!(fetched.prompt_tokens, Some(1250));
        assert_eq!(fetched.completion_tokens, Some(340));
        assert_eq!(fetched.tps, Some(38.4));
        Ok(())
    }

    #[test]
    fn security_audit_and_approved_patterns_roundtrip() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.record_audit_event(
            Some("sess_a"),
            "guardrail",
            "blocked",
            Some("terminal_exec"),
            Some("dangerous"),
            "Blockierter Befehl: rm -rf /",
        )?;
        db.record_audit_event(
            Some("sess_a"),
            "approval",
            "approved_pattern",
            Some("terminal_exec"),
            Some("mutating"),
            "Pattern cargo test erlaubt",
        )?;
        let all_events = db.list_audit_events(20, None)?;
        assert_eq!(all_events.len(), 2);
        assert_eq!(all_events[0].action, "approved_pattern");
        let guardrail_only = db.list_audit_events(20, Some("guardrail"))?;
        assert_eq!(guardrail_only.len(), 1);
        assert_eq!(guardrail_only[0].action, "blocked");

        db.add_approved_pattern("sess_a", "terminal_exec::cargo test", "terminal_exec", "cargo test --lib")?;
        assert!(db.is_approved_pattern("sess_a", "terminal_exec::cargo test")?);
        assert!(!db.is_approved_pattern("sess_b", "terminal_exec::cargo test")?);
        let list = db.list_approved_patterns(Some("sess_a"))?;
        assert_eq!(list.len(), 1);
        let removed = db.remove_approved_pattern(list[0].id)?;
        assert!(removed.is_some());
        assert!(!db.is_approved_pattern("sess_a", "terminal_exec::cargo test")?);

        db.add_approved_pattern("sess_a", "patch::foo.rs", "patch", "foo.rs")?;
        db.add_approved_pattern("sess_b", "patch::bar.rs", "patch", "bar.rs")?;
        assert_eq!(db.clear_approved_patterns(Some("sess_a"))?, 1);
        assert_eq!(db.list_approved_patterns(None)?.len(), 1);
        Ok(())
    }

    #[test]
    fn secrets_encryption_migrate_encrypts_and_decrypts_transparently() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.set_config("OPENAI_API_KEY", "sk-secret-abc123")?;
        db.set_config("permissions.redact_api_keys", "true")?;
        db.vault_add("github_pat", "ghp_xyz987", Some("admin"), None)?;

        let before = db.secrets_encryption_status()?;
        assert!(!before.enabled);
        assert_eq!(before.plaintext_sensitive_keys, 1);
        assert_eq!(before.encrypted_config_keys, 0);
        assert_eq!(before.plaintext_vault_items, 1);

        #[cfg(windows)]
        {
            let migrated = db.migrate_secrets_encryption(true)?;
            assert_eq!(migrated, 2);
            let after_enc = db.secrets_encryption_status()?;
            assert!(after_enc.enabled);
            assert_eq!(after_enc.encrypted_config_keys, 1);
            assert_eq!(after_enc.plaintext_sensitive_keys, 0);
            assert_eq!(after_enc.encrypted_vault_items, 1);
            assert_eq!(after_enc.plaintext_vault_items, 0);

            {
                let conn = db.conn.lock();
                let raw_cfg: String = conn.query_row(
                    "SELECT value FROM configs WHERE key = 'OPENAI_API_KEY'",
                    [],
                    |r| r.get(0),
                )?;
                assert!(secrets::is_encrypted_value(&raw_cfg));
                let raw_flag: String = conn.query_row(
                    "SELECT value FROM configs WHERE key = 'permissions.redact_api_keys'",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(raw_flag, "true");
            }

            assert_eq!(
                db.get_config("OPENAI_API_KEY")?.as_deref(),
                Some("sk-secret-abc123")
            );
            assert_eq!(
                db.get_all_configs()?.get("OPENAI_API_KEY").map(String::as_str),
                Some("sk-secret-abc123")
            );
            let vault = db.vault_list(true)?;
            assert_eq!(vault[0].value.as_deref(), Some("ghp_xyz987"));

            let dec_migrated = db.migrate_secrets_encryption(false)?;
            assert_eq!(dec_migrated, 2);
            let after_dec = db.secrets_encryption_status()?;
            assert!(!after_dec.enabled);
            assert_eq!(after_dec.encrypted_config_keys, 0);
            assert_eq!(after_dec.plaintext_sensitive_keys, 1);
        }
        Ok(())
    }

    #[test]
    fn maintenance_stats_optimize_and_vacuum_into_backup_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("main.db");
        let backup_path = dir.path().join("backups").join("snapshot.db");

        let db = StateDb::open(&db_path)?;
        db.create_session("s_maint", "chat", Some("qwen3"))?;
        let msg = Message {
            id: "m_maint_1".into(),
            role: Role::User,
            content: Some("Backup roundtrip content".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("s_maint", &msg)?;
        db.record_audit_event(Some("s_maint"), "maintenance", "check", None, None, "ok")?;

        let stats = db.maintenance_stats()?;
        assert_eq!(stats.integrity, "ok");
        assert_eq!(stats.session_count, 1);
        assert_eq!(stats.message_count, 1);
        assert_eq!(stats.audit_count, 1);
        assert!(stats.db_size_bytes > 0);
        assert!(stats.db_path.is_some());

        let opt_report = db.optimize_database()?;
        assert!(opt_report.contains("VACUUM"));

        let backup_len = db.backup_to_file(&backup_path)?;
        assert!(backup_len > 0);

        let restored = StateDb::open(&backup_path)?;
        assert_eq!(restored.check_integrity()?, "ok");
        let restored_msgs = restored.get_messages("s_maint")?;
        assert_eq!(restored_msgs.len(), 1);
        assert_eq!(
            restored_msgs[0].content.as_deref(),
            Some("Backup roundtrip content")
        );
        Ok(())
    }

    #[test]
    fn fts5_sanitization_handles_filenames_paths_ips_and_operators() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("fts_special", "chat", Some("qwen3"))?;
        let m1 = Message {
            id: "ms_1".into(),
            role: Role::User,
            content: Some(
                "Prüfe tllicense.lic und FiBuDATEVCsv.cs in D:\\KundenDaten\\foo.sln (Host 100.82.81.123, Modell qwen3.8-27b)".into(),
            ),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("fts_special", &m1)?;

        assert_eq!(db.search_messages("tllicense.lic", 10)?.len(), 1);
        assert_eq!(db.search_messages("qwen3.8-27b", 10)?.len(), 1);
        assert_eq!(
            db.search_messages("FiBuDATEVCsv.cs OR Parser.cs", 10)?.len(),
            1
        );
        assert_eq!(
            db.search_messages("100.82.81.123", 10)?.len(),
            1
        );

        let d1 = db.search_messages_discover("tllicense.lic", None, &[], 10, 0, None, None, None)?;
        assert_eq!(d1.len(), 1);
        let d2 = db.search_messages_discover(
            "D:\\KundenDaten\\foo.sln",
            None,
            &[],
            10,
            0,
            None,
            None,
            None,
        )?;
        assert_eq!(d2.len(), 1);
        // Unbalanced quotes must not fail in discover mode
        let d_unbalanced =
            db.search_messages_discover("\"tllicense.lic", None, &[], 10, 0, None, None, None)?;
        assert_eq!(d_unbalanced.len(), 1);
        let d_unbalanced_miss =
            db.search_messages_discover("\"unbalanced", None, &[], 10, 0, None, None, None)?;
        assert!(d_unbalanced_miss.is_empty());
        Ok(())
    }
}
