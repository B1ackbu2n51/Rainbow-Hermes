use crate::StateDb;
use crate::secrets;
use crate::types::*;
use anyhow::Result;
use rusqlite::{Connection, params};
use std::sync::Arc;

impl StateDb {

    pub(crate) fn is_encrypt_secrets_enabled_locked(conn: &Connection) -> bool {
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

    pub(crate) fn decrypt_if_needed(raw: String) -> String {
        if secrets::is_encrypted_value(&raw) {
            match secrets::unprotect_secret(&raw) {
                Ok(plain) => plain,
                Err(e) => {
                    tracing::warn!("Secret-Entschlüsselung fehlgeschlagen (liefere leeren Wert statt Ciphertext): {e}");
                    String::new()
                }
            }
        } else {
            raw
        }
    }

    pub(crate) fn invalidate_config_cache(&self) {
        self.config_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.config_cache.write() = None;
    }

    /// Setzt einen persistenten Konfigurationswert
    pub fn set_config(&self, key: &str, value: &str) -> Result<()> {
        let should_encrypt = secrets::dpapi_supported()
            && secrets::is_sensitive_config_key(key)
            && !value.is_empty()
            && !secrets::is_encrypted_value(value)
            && {
                let conn = self.read_conn();
                Self::is_encrypt_secrets_enabled_locked(&conn)
            };
        let stored_value = if should_encrypt {
            secrets::protect_secret(value)?
        } else {
            value.to_string()
        };
        {
            let conn = self.conn.lock();
            conn.execute(
                r#"INSERT INTO configs (key, value) VALUES (?1, ?2)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value"#,
                params![key, stored_value],
            )?;
        }
        self.invalidate_config_cache();
        Ok(())
    }

    /// Schreibt mehrere Konfigurationswerte atomar in einer einzigen `BEGIN IMMEDIATE`-Transaktion
    /// (verhindert Teilzustände und Cross-Profile-Drifts bei Multi-Key-Updates wie Toolset-Presets).
    pub fn set_configs_atomic(&self, pairs: &[(&str, &str)]) -> Result<()> {
        self.set_configs_and_delete_atomic(pairs, &[])
    }

    /// Schreibt `pairs` und löscht `delete_keys` atomar in einer einzigen `BEGIN IMMEDIATE`-Transaktion.
    pub fn set_configs_and_delete_atomic(
        &self,
        pairs: &[(&str, &str)],
        delete_keys: &[&str],
    ) -> Result<()> {
        if pairs.is_empty() && delete_keys.is_empty() {
            return Ok(());
        }
        let encrypt_enabled = if pairs.is_empty() {
            false
        } else {
            let conn = self.read_conn();
            secrets::dpapi_supported() && Self::is_encrypt_secrets_enabled_locked(&conn)
        };
        let mut prepared: Vec<(&str, String)> = Vec::with_capacity(pairs.len());
        for &(key, value) in pairs {
            let should_encrypt = encrypt_enabled
                && secrets::is_sensitive_config_key(key)
                && !value.is_empty()
                && !secrets::is_encrypted_value(value);
            let stored = if should_encrypt {
                secrets::protect_secret(value)?
            } else {
                value.to_string()
            };
            prepared.push((key, stored));
        }
        {
            let conn = self.conn.lock();
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let tx_res: Result<()> = (|| {
                if !prepared.is_empty() {
                    let mut stmt = conn.prepare(
                        r#"INSERT INTO configs (key, value) VALUES (?1, ?2)
                           ON CONFLICT(key) DO UPDATE SET value = excluded.value"#,
                    )?;
                    for (key, stored) in &prepared {
                        stmt.execute(params![key, stored])?;
                    }
                }
                if !delete_keys.is_empty() {
                    let mut del_stmt = conn.prepare("DELETE FROM configs WHERE key = ?1")?;
                    for &dk in delete_keys {
                        del_stmt.execute(params![dk])?;
                    }
                }
                Ok(())
            })();
            match tx_res {
                Ok(()) => {
                    if let Err(e) = conn.execute_batch("COMMIT") {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(e.into());
                    }
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(e);
                }
            }
        }
        self.invalidate_config_cache();
        Ok(())
    }

    /// Ergänzt einen Default-Konfigurationswert ausschließlich dann, wenn `key` noch nicht existiert
    /// (`INSERT OR IGNORE`), sodass bestehende Nutzereinstellungen bei Upgrades erhalten bleiben.
    pub fn seed_config_if_absent(&self, key: &str, value: &str) -> Result<bool> {
        let (exists, encrypt_enabled) = {
            let conn = self.read_conn();
            let exists = conn
                .query_row(
                    "SELECT 1 FROM configs WHERE key = ?1 LIMIT 1",
                    params![key],
                    |_| Ok(()),
                )
                .is_ok();
            let encrypt_enabled = !exists && Self::is_encrypt_secrets_enabled_locked(&conn);
            (exists, encrypt_enabled)
        };
        if exists {
            return Ok(false);
        }
        let stored_value = if secrets::dpapi_supported()
            && secrets::is_sensitive_config_key(key)
            && !value.is_empty()
            && !secrets::is_encrypted_value(value)
            && encrypt_enabled
        {
            secrets::protect_secret(value)?
        } else {
            value.to_string()
        };
        let inserted = {
            let conn = self.conn.lock();
            conn.execute(
                "INSERT OR IGNORE INTO configs (key, value) VALUES (?1, ?2)",
                params![key, stored_value],
            )?
        };
        if inserted > 0 {
            self.invalidate_config_cache();
        }
        Ok(inserted > 0)
    }

    /// Liest einen Konfigurationswert (nutzt WAL-Read-Pool, damit Lese-Aufrufe nicht hinter Schreib-Transaktionen blockieren).
    pub fn get_config(&self, key: &str) -> Result<Option<String>> {
        let raw_opt: Option<String> = {
            let conn = self.read_conn();
            let mut stmt = conn.prepare("SELECT value FROM configs WHERE key = ?1")?;
            let mut rows = stmt.query(params![key])?;
            if let Some(row) = rows.next()? {
                Some(row.get(0)?)
            } else {
                None
            }
        };
        Ok(raw_opt.map(Self::decrypt_if_needed))
    }

    /// Prüft, ob für `key` ein verschlüsselter Secret-Wert (`enc:...`) gespeichert ist, dessen
    /// Entschlüsselung fehlschlägt (z. B. fehlender/rotierter Master-Key oder Korruption).
    /// Ermöglicht Fail-Closed-Checks im Gateway, damit ein nicht entschlüsselbares `gateway.token`
    /// niemals als „kein Token konfiguriert“ (offener Zugriff) fehlinterpretiert wird.
    pub fn is_config_undecryptable(&self, key: &str) -> bool {
        let raw: Option<String> = {
            let conn = self.read_conn();
            conn.query_row(
                "SELECT value FROM configs WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .ok()
        };
        match raw {
            Some(r) if secrets::is_encrypted_value(&r) => secrets::unprotect_secret(&r).is_err(),
            _ => false,
        }
    }

    /// Löscht einen persistenten Konfigurationswert (WP-3.3: Custom-Endpoints-CRUD).
    pub fn delete_config(&self, key: &str) -> Result<()> {
        {
            let conn = self.conn.lock();
            conn.execute("DELETE FROM configs WHERE key = ?1", params![key])?;
        }
        self.invalidate_config_cache();
        Ok(())
    }

    fn config_cache_conn(&self) -> parking_lot::MutexGuard<'_, Connection> {
        if let Some(first) = self.read_pool.first() {
            first.lock()
        } else {
            self.conn.lock()
        }
    }

    /// Liest alle Konfigurationswerte als geteiltes `Arc<HashMap>` (mit In-Memory-Cache).
    /// v0.5.6: Prüft SQLites `PRAGMA data_version` auf einer deterministischen Verbindung, sodass
    /// externe Schreibzugriffe (`rusty_hermes config set ...` oder der Installer) den Cache der
    /// laufenden Desktop-App sofort ohne Neustart invalidieren.
    pub fn get_all_configs_arc(&self) -> Result<Arc<std::collections::HashMap<String, String>>> {
        let current_dv: i64 = {
            let conn = self.config_cache_conn();
            conn.query_row("PRAGMA data_version", [], |row| row.get(0))
                .unwrap_or(0)
        };
        if let Some((cached_dv, cached)) = self.config_cache.read().as_ref()
            && *cached_dv == current_dv
        {
            return Ok(Arc::clone(cached));
        }
        let gen_before = self.config_gen.load(std::sync::atomic::Ordering::SeqCst);
        let (loaded_dv, raw_pairs): (i64, Vec<(String, String)>) = {
            let conn = self.config_cache_conn();
            let dv: i64 = conn
                .query_row("PRAGMA data_version", [], |row| row.get(0))
                .unwrap_or(current_dv);
            let mut stmt = conn.prepare("SELECT key, value FROM configs")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut pairs = Vec::new();
            for r in rows {
                pairs.push(r?);
            }
            (dv, pairs)
        };
        let mut map = std::collections::HashMap::with_capacity(raw_pairs.len());
        for (k, v) in raw_pairs {
            map.insert(k, Self::decrypt_if_needed(v));
        }
        // WP-0.1: kanonische Zwillinge für UI-Alias-Keys ergänzen (Roh-Keys bleiben erhalten)
        Self::apply_config_aliases(&mut map);
        let arc = Arc::new(map);
        if self.config_gen.load(std::sync::atomic::Ordering::SeqCst) == gen_before {
            *self.config_cache.write() = Some((loaded_dv, Arc::clone(&arc)));
        }
        Ok(arc)
    }

    /// Liest alle Konfigurationswerte
    pub fn get_all_configs(&self) -> Result<std::collections::HashMap<String, String>> {
        Ok((*self.get_all_configs_arc()?).clone())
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
        ("permissions.output_clip_chars", "tool_output.max_bytes"),
        ("command_allowlist", "permissions.command_allowlist"),
        ("agent.reasoning_effort", "agent.reasoning"),
    ];

    /// Normalisiert ein Approval-Modus-Label (`smart`, `auto`, `manual`) für UI-Dropdown-Synchronität.
    fn normalize_approval_canonical(raw: &str) -> &'static str {
        let low = raw.trim().to_ascii_lowercase();
        if low.is_empty()
            || matches!(low.as_str(), "smart" | "intelligent" | "smart approval")
            || (low.contains("smart") && !low.contains("immer") && !low.contains("manual"))
        {
            "smart"
        } else if matches!(
            low.as_str(),
            "auto" | "off" | "trust" | "trusted" | "vertrauenswürdig" | "vertrauenswuerdig"
        ) || low.starts_with("vertrauenswürdig")
            || low.starts_with("vertrauenswuerdig")
        {
            "auto"
        } else {
            "manual"
        }
    }

    fn approval_permissions_ui_label(canonical: &str) -> &'static str {
        match canonical {
            "auto" => "vertrauenswürdig (nur Warnungen)",
            "manual" => "immer (jede Aktion)",
            _ => "smart (kritische Aktionen)",
        }
    }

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

    /// WP-0.1 + Phase 2: Fügt kanonische Zwillinge bidirektional zu einer geladenen Config-Map hinzu,
    /// OHNE vorhandene Roh-Keys zu überschreiben.
    pub fn apply_config_aliases(map: &mut std::collections::HashMap<String, String>) {
        for (ui_key, canonical) in Self::CONFIG_ALIASES {
            if let Some(v) = map.get(*ui_key).cloned() {
                map.entry(canonical.to_string()).or_insert(v);
            }
        }
        // Rückrichtung: falls nur der kanonische Key gesetzt ist, UI-Alias ergänzen
        for (ui_key, canonical) in Self::CONFIG_ALIASES {
            if let Some(v) = map.get(*canonical).cloned() {
                map.entry((*ui_key).to_string()).or_insert(v);
            }
        }
        if let Some(raw) = map.get("toolsets") {
            // Nur fehlende `toolset.*`-Keys aus der Legacy-Allowlist ergänzen;
            // explizit gespeicherte `toolset.<id>`-Einzelschalter gewinnen IMMER.
            for (k, v) in Self::expand_toolsets(raw) {
                map.entry(k).or_insert(v);
            }
        }
    }

    /// WP-0.1 + Phase 2: Alle (key, value)-Paare, die beim Setzen eines Keys bidirektional
    /// synchronisiert werden — beseitigt Split-Brain zwischen Einstellungen, Toolsets & Guardrails
    /// und Command Center.
    pub fn config_write_pairs(key: &str, value: &str) -> Vec<(String, String)> {
        let mut out = vec![(key.to_string(), value.to_string())];
        let mut push_unique = |k: &str, v: String| {
            if !out.iter().any(|(ek, _)| ek == k) {
                out.push((k.to_string(), v));
            }
        };

        match key {
            "security.approval_mode" | "approvals.mode" | "permissions.approval_mode" => {
                let canon = Self::normalize_approval_canonical(value);
                // Exakten Rohwert für den Ziel-Key bewahren (Abwärtskompatibilität), aber alle
                // Zwillinge konsistent nachziehen.
                if key == "approvals.mode" {
                    push_unique("security.approval_mode", value.to_string());
                    push_unique(
                        "permissions.approval_mode",
                        Self::approval_permissions_ui_label(canon).to_string(),
                    );
                } else if key == "permissions.approval_mode" {
                    push_unique("security.approval_mode", canon.to_string());
                    push_unique("approvals.mode", canon.to_string());
                } else {
                    push_unique("approvals.mode", canon.to_string());
                    push_unique(
                        "permissions.approval_mode",
                        Self::approval_permissions_ui_label(canon).to_string(),
                    );
                }
            }
            "permissions.stagnation_detection" => {
                push_unique("agent.stagnation_detection", value.to_string());
            }
            "agent.stagnation_detection" => {
                push_unique("permissions.stagnation_detection", value.to_string());
            }
            "permissions.output_clip_chars" => {
                push_unique("tool_output.max_bytes", value.to_string());
            }
            "tool_output.max_bytes" => {
                push_unique("permissions.output_clip_chars", value.to_string());
            }
            "approvals.timeout" => {
                push_unique("security.approval_timeout", value.to_string());
            }
            "security.approval_timeout" => {
                push_unique("approvals.timeout", value.to_string());
            }
            "command_allowlist" => {
                push_unique("permissions.command_allowlist", value.to_string());
            }
            "permissions.command_allowlist" => {
                push_unique("command_allowlist", value.to_string());
            }
            "agent.reasoning_effort" => {
                push_unique("agent.reasoning", value.to_string());
            }
            "agent.reasoning" => {
                push_unique("agent.reasoning_effort", value.to_string());
            }
            _ => {
                if let Some((_, canonical)) = Self::CONFIG_ALIASES.iter().find(|(k, _)| *k == key) {
                    push_unique(canonical, value.to_string());
                }
            }
        }
        if key == "toolsets" && value.split(',').any(|s| !s.trim().is_empty()) {
            for (k, v) in Self::expand_toolsets(value) {
                push_unique(&k, v);
            }
        }
        out
    }

    /// Gibt die Gesamtzahl der Sessions zurück
    pub fn session_count(&self) -> Result<i64> {
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_config_encrypts_at_rest_and_decrypts_on_read() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = StateDb::open_for_profile("default", tmp.path().join("hermes.db"))?;
        db.set_config("OPENAI_API_KEY", "sk-test-super-secret-123")?;

        // Raw DB column must not contain plaintext secret.
        let raw_val: String = {
            let conn = db.conn.lock();
            conn.query_row(
                "SELECT value FROM configs WHERE key = 'OPENAI_API_KEY'",
                [],
                |r| r.get(0),
            )?
        };
        assert_ne!(raw_val, "sk-test-super-secret-123");
        assert!(
            raw_val.starts_with("enc:"),
            "expected encrypted value prefix, got: {raw_val}"
        );
        assert_eq!(
            db.get_config("OPENAI_API_KEY")?.as_deref(),
            Some("sk-test-super-secret-123")
        );
        Ok(())
    }

    #[test]
    fn config_write_pairs_todo_crud_and_import_detach_on_error() -> Result<()> {
        let pairs = StateDb::config_write_pairs("toolsets", "web,terminal");
        assert!(pairs.iter().any(|(k, v)| k == "toolsets" && v == "web,terminal"));
        assert!(pairs.iter().any(|(k, v)| k == "toolset.web" && v == "true"));
        assert!(pairs.iter().any(|(k, v)| k == "toolset.terminal" && v == "true"));

        let db = StateDb::open_in_memory()?;
        db.create_session("s_todo", "cli", None)?;
        let id1 = db.todo_add("s_todo", "Audit updater")?;
        let id2 = db.todo_add("s_todo", "Write tests")?;
        db.todo_set_done("s_todo", id1, true)?;
        let list = db.todo_list("s_todo")?;
        assert_eq!(list.len(), 2);
        // Open items first (`done ASC, id ASC`)
        assert_eq!(list[0].id, id2);
        assert!(!list[0].done);
        assert_eq!(list[1].id, id1);
        assert!(list[1].done);

        assert_eq!(db.todo_clear_completed("s_todo")?, 1);
        db.todo_remove("s_todo", id2)?;
        assert!(db.todo_list("s_todo")?.is_empty());

        // Corrupt import file must fail cleanly without leaving DB wedged or attached.
        let tmp = tempfile::tempdir()?;
        let corrupt = tmp.path().join("bad.db");
        std::fs::write(&corrupt, b"not a sqlite database")?;
        assert!(db.import_from_state_db(&corrupt).is_err());
        db.set_config("after.corrupt.import", "ok")?;
        assert_eq!(db.get_config("after.corrupt.import")?.as_deref(), Some("ok"));
        Ok(())
    }

    #[test]
    fn undecryptable_encrypted_config_reports_corrupt_and_never_leaks_ciphertext() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.set_config("gateway.token", "plain-tok")?;
        assert!(!db.is_config_undecryptable("gateway.token"));
        assert!(!db.is_config_undecryptable("missing.key"));

        {
            let conn = db.conn.lock();
            conn.execute(
                "INSERT INTO configs (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params!["gateway.token", "enc:aead:v1:not-valid-base64-ciphertext!!!"],
            )?;
        }
        db.invalidate_config_cache();

        assert!(db.is_config_undecryptable("gateway.token"));
        assert_eq!(db.get_config("gateway.token")?.as_deref(), Some(""));
        Ok(())
    }

    #[test]
    fn phase2_bidirectional_config_write_pairs_eliminate_split_brain() {
        let p1 = StateDb::config_write_pairs("agent.stagnation_detection", "false");
        assert!(p1.contains(&("permissions.stagnation_detection".to_string(), "false".to_string())));

        let p2 = StateDb::config_write_pairs("tool_output.max_bytes", "65000");
        assert!(p2.contains(&("permissions.output_clip_chars".to_string(), "65000".to_string())));
        let p2b = StateDb::config_write_pairs("permissions.output_clip_chars", "48000");
        assert!(p2b.contains(&("tool_output.max_bytes".to_string(), "48000".to_string())));

        let p3 = StateDb::config_write_pairs("security.approval_mode", "manual");
        assert!(p3.contains(&("approvals.mode".to_string(), "manual".to_string())));
        assert!(p3.contains(&(
            "permissions.approval_mode".to_string(),
            "immer (jede Aktion)".to_string()
        )));

        let p4 = StateDb::config_write_pairs("agent.reasoning_effort", "low");
        assert!(p4.contains(&("agent.reasoning".to_string(), "low".to_string())));
    }
}
