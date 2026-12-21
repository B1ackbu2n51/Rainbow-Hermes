use crate::StateDb;
use crate::secrets;
use crate::types::*;
use anyhow::Result;
use rusqlite::{Connection, params};
use std::path::Path;

impl StateDb {

    /// Listet alle gespeicherten Sessions auf
    pub fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        let conn = self.read_conn();
        let mut stmt = conn.prepare(
            r#"SELECT id, source, model, COALESCE(last_activity_at, started_at, 0), message_count, title, COALESCE(pinned, 0), parent_session_id, fork_point_msg_id, parent_fork_msg_id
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
            let fork_point_msg_id: Option<i64> = row.get(8).ok().flatten();
            let parent_fork_msg_id: Option<i64> = row.get(9).ok().flatten();
            Ok(SessionSummary {
                id,
                source,
                model,
                last_activity_at: last_activity,
                message_count,
                title,
                pinned: pinned_int != 0,
                parent_session_id,
                fork_point_msg_id,
                parent_fork_msg_id,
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
        let conn = self.read_conn();
        let mut stmt = conn.prepare(
            r#"SELECT id, source, model, COALESCE(last_activity_at, started_at, 0), message_count, title, COALESCE(pinned, 0), parent_session_id, fork_point_msg_id, parent_fork_msg_id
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
            let fork_point_msg_id: Option<i64> = row.get(8).ok().flatten();
            let parent_fork_msg_id: Option<i64> = row.get(9).ok().flatten();
            Ok(Some(SessionSummary {
                id,
                source,
                model,
                last_activity_at: last_activity,
                message_count,
                title,
                pinned: pinned_int != 0,
                parent_session_id,
                fork_point_msg_id,
                parent_fork_msg_id,
            }))
        } else {
            Ok(None)
        }
    }

    /// v0.6.1: Liest den `started_at`-Unix-Zeitstempel (Sekunden) einer Session (z. B. für
    /// den Fork-Punkt-Trenner im Session-Export).
    pub fn get_session_started_at(&self, session_id: &str) -> Result<Option<f64>> {
        let conn = self.read_conn();
        let val: Option<f64> = conn
            .query_row(
                "SELECT started_at FROM sessions WHERE id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .ok()
            .flatten();
        Ok(val.filter(|v| v.is_finite() && *v > 0.0))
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

    /// Phase 5 (K2/K3): Liest den eingefrorenen System-Prompt-Snapshot einer Session für
    /// byte-identische KV-/Prefix-Cache-Stabilität über alle Turns derselben Session.
    pub fn get_session_system_prompt(&self, session_id: &str) -> Result<Option<String>> {
        let conn = self.read_conn();
        let prompt: Option<String> = conn
            .query_row(
                "SELECT system_prompt FROM sessions WHERE id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .ok()
            .flatten();
        Ok(prompt.filter(|p| !p.trim().is_empty()))
    }

    /// Phase 5 (K2/K3): Friert den System-Prompt beim ersten Turn einer Session ein (sofern noch leer),
    /// damit nachträgliche Änderungen an `MEMORY.md` oder Uhrzeit den KV-Prefix nicht invalidieren.
    pub fn freeze_session_system_prompt(&self, session_id: &str, prompt: &str) -> Result<()> {
        self.write_session_system_prompt(session_id, prompt, false)
    }

    /// Audit-07: Ersetzt einen veralteten/inkompatiblen eingefrorenen System-Prompt genau einmal
    /// (z. B. nach Wechsel des `sandbox_backend` auf `wsl_bwrap`), damit alle Folgeturns wieder
    /// einen stabilen, kompatiblen KV-Cache-Präfix besitzen.
    pub fn refresh_session_system_prompt(&self, session_id: &str, prompt: &str) -> Result<()> {
        self.write_session_system_prompt(session_id, prompt, true)
    }

    /// v0.5.18: Liest den zuletzt für diese Session angekündigten Laufzeit-/Berechtigungs-Snapshot.
    pub fn get_session_last_runtime_state(&self, session_id: &str) -> Result<Option<String>> {
        let conn = self.read_conn();
        let val: Option<String> = conn
            .query_row(
                "SELECT snapshot_json FROM session_runtime_state WHERE session_id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .ok();
        Ok(val.filter(|s| !s.trim().is_empty()))
    }

    /// v0.5.18: Speichert den aktuellen Laufzeit-/Berechtigungs-Snapshot einer Session (Upsert).
    pub fn set_session_last_runtime_state(
        &self,
        session_id: &str,
        snapshot_json: &str,
    ) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            "INSERT INTO session_runtime_state (session_id, snapshot_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(session_id) DO UPDATE SET snapshot_json = excluded.snapshot_json, updated_at = excluded.updated_at",
            params![session_id, snapshot_json, now],
        )?;
        Ok(())
    }

    /// v0.5.18: Persistiert einen KV-Cache-stabilen `[RUNTIME-UPDATE]`-Delta-Hinweis für genau
    /// eine User-Nachricht (`message_uid`), sodass spätere Turns denselben Byte-Präfix erzeugen,
    /// ohne die sichtbare Nutzernachricht in der UI zu verändern.
    pub fn save_message_runtime_delta(
        &self,
        session_id: &str,
        message_uid: &str,
        delta_text: &str,
    ) -> Result<()> {
        if message_uid.trim().is_empty() || delta_text.trim().is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        conn.execute(
            "INSERT INTO session_runtime_deltas (message_uid, session_id, delta_text, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(message_uid) DO UPDATE SET delta_text = excluded.delta_text",
            params![message_uid, session_id, delta_text, now],
        )?;
        Ok(())
    }

    /// v0.5.18: Lädt alle persistierten `[RUNTIME-UPDATE]`-Deltas einer Session (`message_uid -> delta_text`).
    pub fn get_session_runtime_deltas(
        &self,
        session_id: &str,
    ) -> Result<std::collections::HashMap<String, String>> {
        let conn = self.read_conn();
        let mut stmt = conn.prepare(
            "SELECT message_uid, delta_text FROM session_runtime_deltas WHERE session_id = ?1",
        )?;
        let rows = stmt.query_map(params![session_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut map = std::collections::HashMap::new();
        for row in rows.flatten() {
            map.insert(row.0, row.1);
        }
        Ok(map)
    }

    fn write_session_system_prompt(
        &self,
        session_id: &str,
        prompt: &str,
        overwrite: bool,
    ) -> Result<()> {
        if prompt.trim().is_empty() {
            return Ok(());
        }
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut h = DefaultHasher::new();
        prompt.hash(&mut h);
        let hash_hex = format!("{:016x}", h.finish());
        let conn = self.conn.lock();
        let _ = conn.execute(
            "INSERT OR IGNORE INTO system_prompts (hash, prompt) VALUES (?1, ?2)",
            params![hash_hex, prompt],
        );
        if overwrite {
            conn.execute(
                "UPDATE sessions SET system_prompt = ?2, system_prompt_hash = ?3 WHERE id = ?1",
                params![session_id, prompt, hash_hex],
            )?;
        } else {
            conn.execute(
                "UPDATE sessions SET system_prompt = ?2, system_prompt_hash = ?3
                 WHERE id = ?1 AND (system_prompt IS NULL OR system_prompt = '')",
                params![session_id, prompt, hash_hex],
            )?;
        }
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
    /// v0.6.2 (P2.11): Kürzt führende Pfade (`D:\...\repo\Sub` → `repo/Sub: <Frage>`)
    /// und erkennt nackte SQL-/Code-Blöcke (`SELECT ...` + abschließende Frage → `SQL: <Frage>`).
    pub fn derive_auto_title(prompt: &str) -> Option<String> {
        let non_empty_lines: Vec<String> = prompt
            .lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|l| !l.is_empty())
            .collect();
        let first_line = non_empty_lines.first()?;
        if first_line.starts_with('/') {
            return None;
        }

        let is_standalone_path = |s: &str| -> bool {
            let t = s.trim().trim_matches(|c| c == '"' || c == '\'');
            if t.is_empty() {
                return false;
            }
            let bytes = t.as_bytes();
            let win_drive = bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/');
            let unc_or_posix = t.starts_with(r"\\") || t.starts_with("~/");
            let has_sep = t.contains('\\') || t.contains('/');
            if !(win_drive || unc_or_posix) || !has_sep {
                return false;
            }
            // Keine Satzzeichen wie `?` am Ende eines regulären Satzes, der zufällig mit einem Pfad beginnt
            !t.ends_with('?') && !t.contains(" ist ") && !t.contains(" wie ")
        };

        let condense_path = |s: &str| -> String {
            let t = s.trim().trim_matches(|c| c == '"' || c == '\'');
            let segs: Vec<&str> = t
                .split(&['\\', '/'][..])
                .filter(|seg| !seg.is_empty() && !(seg.len() == 2 && seg.ends_with(':')))
                .collect();
            if segs.len() >= 2 {
                format!("{}/{}", segs[segs.len() - 2], segs[segs.len() - 1])
            } else if let Some(last) = segs.last() {
                (*last).to_string()
            } else {
                t.to_string()
            }
        };

        let is_bare_sql_start = |s: &str| -> bool {
            let up = s.trim().to_ascii_uppercase();
            matches!(
                up.as_str(),
                "SELECT" | "SELECT *" | "WITH" | "DECLARE" | "BEGIN"
            ) || up.starts_with("SELECT ")
                || up.starts_with("CREATE TABLE")
                || up.starts_with("ALTER TABLE")
                || up.starts_with("INSERT INTO")
                || up.starts_with("DELETE FROM")
                || up.starts_with("UPDATE ")
        };

        let is_code_fence = |s: &str| -> bool {
            let t = s.trim();
            t.starts_with("```") || t == "{" || t.starts_with("using System")
        };

        let looks_like_natural_question = |s: &str| -> bool {
            let t = s.trim();
            if t.len() < 6 || !t.contains(' ') {
                return false;
            }
            if t.starts_with("```")
                || t.ends_with(';')
                || t.ends_with('{')
                || t.ends_with('}')
                || t.ends_with(',')
                || t.ends_with(')')
            {
                return false;
            }
            let up = t.to_ascii_uppercase();
            for sql_kw in [
                "SELECT ", "FROM ", "WHERE ", "GROUP BY", "ORDER BY", "HAVING ", "JOIN ",
                "LEFT JOIN", "INNER JOIN", "AND ", "OR ", "ON ", "SET ", "VALUES", "UNION",
            ] {
                if up.starts_with(sql_kw) {
                    return false;
                }
            }
            true
        };

        let candidate = if is_standalone_path(first_line) {
            let short_path = condense_path(first_line);
            if let Some(follow) = non_empty_lines
                .iter()
                .skip(1)
                .find(|l| !is_standalone_path(l) && !is_code_fence(l))
            {
                format!("{short_path}: {follow}")
            } else {
                short_path
            }
        } else if non_empty_lines.len() >= 2 && (is_bare_sql_start(first_line) || is_code_fence(first_line)) {
            if let Some(trailing) = non_empty_lines
                .iter()
                .rev()
                .find(|l| looks_like_natural_question(l))
            {
                if is_bare_sql_start(first_line) || first_line.to_ascii_lowercase().starts_with("```sql") {
                    format!("SQL: {trailing}")
                } else {
                    trailing.clone()
                }
            } else {
                first_line.clone()
            }
        } else {
            first_line.clone()
        };

        let max_chars = 56;
        if candidate.chars().count() <= max_chars {
            Some(candidate)
        } else {
            let truncated: String = candidate.chars().take(max_chars - 1).collect();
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
        let conn = self.read_conn();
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

    /// Entfernt das chat-spezifische Arbeitsverzeichnis (`cwd = NULL`), sodass die Session
    /// wieder das globale Standard-Arbeitsverzeichnis (`terminal.cwd`) erbt.
    pub fn clear_session_cwd(&self, session_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE sessions SET cwd = NULL WHERE id = ?1",
            params![session_id],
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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

    /// Aktualisiert `sessions.last_prompt_tokens` gezielt (z. B. nach manueller `/compact`-Komprimierung),
    /// damit das Kontext-Meter sofort die reale reduzierte Kontextbelegung anzeigt.
    pub fn set_session_last_prompt_tokens(
        &self,
        session_id: &str,
        last_prompt_tokens: i64,
    ) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE sessions SET last_prompt_tokens = ?2 WHERE id = ?1",
            params![session_id, last_prompt_tokens.max(0)],
        )?;
        Ok(())
    }

    /// Löscht den gesamten Chatverlauf (Sessions, Nachrichten, Checkpoints, Todos, Delegations, Usage) —
    /// Konfigurationen (`configs`), Vault (`vault_items`) und Skills bleiben erhalten.
    pub fn clear_all_chat_history(&self) -> Result<(usize, usize)> {
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        let msg_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap_or(0);
        let sess_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap_or(0);
        let _ = tx.execute("DELETE FROM session_model_usage", []);
        let _ = tx.execute("DELETE FROM checkpoints", []);
        let _ = tx.execute("DELETE FROM todos", []);
        let _ = tx.execute("DELETE FROM async_delegations", []);
        let _ = tx.execute("DELETE FROM goals", []);
        let _ = tx.execute("DELETE FROM session_inbox", []);
        tx.execute("DELETE FROM messages", [])?;
        tx.execute("DELETE FROM sessions", [])?;
        let _ = tx.execute(
            "INSERT INTO messages_fts(messages_fts) VALUES('rebuild')",
            [],
        );
        tx.commit()?;
        Ok((sess_count.max(0) as usize, msg_count.max(0) as usize))
    }

    /// Stage B: Alle Delegationen (optional gefiltert nach Parent-Session) — `subagent.list`, `delegation.status`.
    pub fn list_all_delegations(&self, parent_session_id: Option<&str>) -> Result<Vec<Delegation>> {
        let conn = self.read_conn();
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
        let should_encrypt = secrets::dpapi_supported()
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
        let conn = self.conn.lock();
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
        let raw_items: Vec<VaultItem> = {
            let conn = self.read_conn();
            let mut stmt = conn.prepare(
                "SELECT key, value, owner, source, updated_at FROM vault_items ORDER BY key",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(VaultItem {
                    key: r.get(0)?,
                    value: if include_values {
                        Some(r.get::<_, String>(1)?)
                    } else {
                        None
                    },
                    owner: r.get(2)?,
                    source: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        if !include_values {
            return Ok(raw_items);
        }
        Ok(raw_items
            .into_iter()
            .map(|mut item| {
                item.value = item.value.map(Self::decrypt_if_needed);
                item
            })
            .collect())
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        // Phase 1: Rohwerte ohne Writer-Lock einlesen (kein DPAPI-Aufruf unter SQLite-Mutex).
        let (cfg_candidates, vault_candidates) = {
            let conn = self.read_conn();
            let mut cfgs: Vec<(String, String)> = Vec::new();
            {
                let mut stmt = conn.prepare("SELECT key, value FROM configs")?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let k: String = row.get(0)?;
                    let v: String = row.get(1)?;
                    if !secrets::is_sensitive_config_key(&k) || v.is_empty() {
                        continue;
                    }
                    if encrypt != secrets::is_encrypted_value(&v) {
                        cfgs.push((k, v));
                    }
                }
            }
            let mut vaults: Vec<(String, String)> = Vec::new();
            {
                let mut stmt = conn.prepare("SELECT key, value FROM vault_items")?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let k: String = row.get(0)?;
                    let v: String = row.get(1)?;
                    if v.is_empty() {
                        continue;
                    }
                    if encrypt != secrets::is_encrypted_value(&v) {
                        vaults.push((k, v));
                    }
                }
            }
            (cfgs, vaults)
        };

        // Phase 2: DPAPI-/Crypto-Transformationen außerhalb jedes SQLite-Locks ausführen.
        let mut cfg_updates: Vec<(String, String, String)> = Vec::with_capacity(cfg_candidates.len());
        for (k, v) in cfg_candidates {
            let next = if encrypt {
                secrets::protect_secret(&v)?
            } else {
                secrets::unprotect_secret(&v)?
            };
            cfg_updates.push((k, v, next));
        }
        let mut vault_updates: Vec<(String, String, String)> =
            Vec::with_capacity(vault_candidates.len());
        for (k, v) in vault_candidates {
            let next = if encrypt {
                secrets::protect_secret(&v)?
            } else {
                secrets::unprotect_secret(&v)?
            };
            vault_updates.push((k, v, next));
        }

        // Phase 3: Migrierte Werte atomar in einer Transaktion unter dem Writer-Lock schreiben.
        let mut migrated = 0usize;
        {
            let mut conn = self.conn.lock();
            let tx = conn.transaction()?;
            tx.execute(
                r#"INSERT INTO configs (key, value) VALUES ('security.encrypt_secrets', ?1)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value"#,
                params![if encrypt { "true" } else { "false" }],
            )?;
            for (k, old_v, new_v) in cfg_updates {
                migrated += tx.execute(
                    "UPDATE configs SET value = ?2 WHERE key = ?1 AND value = ?3",
                    params![k, new_v, old_v],
                )?;
            }
            for (k, old_v, new_v) in vault_updates {
                migrated += tx.execute(
                    "UPDATE vault_items SET value = ?2 WHERE key = ?1 AND value = ?3",
                    params![k, new_v, old_v],
                )?;
            }
            tx.commit()?;
        }
        self.invalidate_config_cache();
        Ok(migrated)
    }

    /// Ermittelt Nutzungsanalysen (Sessions, API-Aufrufe, Token In/Aus, Top-Modelle, Top-Skills, Tagesverlauf)
    pub fn get_usage_analytics(&self, days: i64) -> Result<serde_json::Value> {
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
        Self::db_file_path_locked(&conn)
    }

    /// Paket 4: Sammelt Diagnose- & Größen-Metriken über Datenbank, WAL und Tabellen.
    pub fn maintenance_stats(&self) -> Result<DbMaintenanceStats> {
        let (path_opt, integrity, session_count, message_count, audit_count, approved_pattern_count) = {
            let conn = self.read_conn();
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
