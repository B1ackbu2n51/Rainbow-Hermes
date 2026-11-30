use crate::StateDb;
use crate::types::*;
use anyhow::Result;
use hermes_types::{Message, Role, ToolCall};
use rusqlite::params;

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

    /// Marks any `running` delegations left over from a prior crash/restart as `interrupted`.
    pub fn recover_orphaned_running_delegations(&self) -> Result<usize> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let updated = conn.execute(
            r#"UPDATE async_delegations
               SET status = 'interrupted',
                   error = COALESCE(error, 'Gateway restarted before delegation completed'),
                   finished_at = COALESCE(finished_at, ?1)
               WHERE status = 'running'"#,
            params![now],
        )?;
        Ok(updated)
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
        let tx = conn.unchecked_transaction()?;
        let exists: i64 = tx.query_row(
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
        tx.execute(
            r#"INSERT INTO sessions (id, source, model, started_at, last_activity_at, parent_session_id, title)
               VALUES (?1, 'branch', NULL, ?2, ?2, ?3, ?4)"#,
            params![new_id, now, source_id, format!("Branch of {}", source_id)],
        )?;
        tx.execute(
            r#"INSERT INTO messages (session_id, role, content, reasoning, tool_call_id, tool_calls, tool_name, timestamp, message_uid)
               SELECT ?1, role, content, reasoning, tool_call_id, tool_calls, tool_name, timestamp, message_uid
               FROM messages WHERE session_id = ?2 AND id <= ?3"#,
            params![new_id, source_id, up_to_message_id],
        )?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM messages WHERE session_id = ?1",
            params![new_id],
            |row| row.get(0),
        )?;
        tx.execute(
            "UPDATE sessions SET message_count = ?2 WHERE id = ?1",
            params![new_id, count],
        )?;
        tx.commit()?;
        Ok(count as usize)
    }
}
