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

    /// Fügt eine Nachricht transaktional zur Session hinzu (`BEGIN IMMEDIATE`: INSERT + Counter-UPDATE atomar).
    pub fn append_message(&self, session_id: &str, msg: &Message) -> Result<i64> {
        let mut conn = self.conn.lock();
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
        let added_tool_calls = msg.tool_calls.as_ref().map(|v| v.len() as i64).unwrap_or(0);

        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        tx.execute(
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

        let message_id = tx.last_insert_rowid();

        // Session-Zähler atomar in derselben Transaktion aktualisieren
        tx.execute(
            r#"UPDATE sessions SET 
                message_count = message_count + 1,
                tool_call_count = COALESCE(tool_call_count, 0) + ?3,
                last_activity_at = ?2 
               WHERE id = ?1"#,
            params![session_id, timestamp_sec, added_tool_calls],
        )?;

        tx.commit()?;
        Ok(message_id)
    }

    /// Liest alle aktiven Nachrichten einer Session in chronologischer Reihenfolge
    pub fn get_messages(&self, session_id: &str) -> Result<Vec<Message>> {
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let updated = conn.execute(&sql, param_refs.as_slice())?;
        if updated > 0 {
            let deleted_deltas = conn
                .execute(
                    r#"DELETE FROM session_runtime_deltas
                       WHERE session_id = ?1
                         AND message_uid IN (
                             SELECT message_uid FROM messages
                             WHERE session_id = ?1 AND active = 0 AND message_uid IS NOT NULL
                         )"#,
                    params![session_id],
                )
                .unwrap_or(0);
            if deleted_deltas > 0 {
                let _ = conn.execute(
                    "DELETE FROM session_runtime_state WHERE session_id = ?1",
                    params![session_id],
                );
            }
        }
        Ok(updated)
    }

    /// Phase 2.1: Aktualisiert den Content einer Nachricht an Ort und Stelle (Compaction-Summary-Update).
    pub fn update_message_content(&self, id: i64, content: &str) -> Result<usize> {
        let conn = self.conn.lock();
        Ok(conn.execute(
            "UPDATE messages SET content = ?2 WHERE id = ?1",
            params![id, content],
        )?)
    }

    /// Persistiert eine Compaction-Summary atomar an ihrer korrekten chronologischen Stelle
    /// (zwischen `head` und `tail`), bewahrt dabei die FTS5-Suchbarkeit aller komprimierten
    /// Originalnachrichten und räumt verwaiste `session_runtime_deltas` auf.
    /// Liefert `(deactivated_original_messages, summary_rowid)`.
    pub fn persist_compaction_summary(
        &self,
        session_id: &str,
        existing_summary_rowid: Option<i64>,
        middle_ids: &[i64],
        summary_content: &str,
    ) -> Result<(usize, i64)> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;

        let deactivate_slice = |tx: &rusqlite::Transaction<'_>, ids: &[i64]| -> Result<usize> {
            if ids.is_empty() {
                return Ok(0);
            }
            let placeholders = vec!["?"; ids.len()].join(",");
            let sql = format!(
                "UPDATE messages SET active = 0 WHERE session_id = ?1 AND id IN ({})",
                placeholders
            );
            let mut p: Vec<Box<dyn rusqlite::types::ToSql>> =
                vec![Box::new(session_id.to_string())];
            for id in ids {
                p.push(Box::new(*id));
            }
            let refs: Vec<&dyn rusqlite::types::ToSql> = p.iter().map(|v| v.as_ref()).collect();
            Ok(tx.execute(&sql, refs.as_slice())?)
        };

        let cleanup_deltas = |tx: &rusqlite::Transaction<'_>| {
            let deleted_deltas = tx
                .execute(
                    r#"DELETE FROM session_runtime_deltas
                       WHERE session_id = ?1
                         AND message_uid IN (
                             SELECT message_uid FROM messages
                             WHERE session_id = ?1 AND active = 0 AND message_uid IS NOT NULL
                         )"#,
                    params![session_id],
                )
                .unwrap_or(0);
            if deleted_deltas > 0 {
                let _ = tx.execute(
                    "DELETE FROM session_runtime_state WHERE session_id = ?1",
                    params![session_id],
                );
            }
        };

        let (deactivated, summary_rowid) = if let Some(rowid) = existing_summary_rowid {
            tx.execute(
                r#"UPDATE messages
                   SET role = 'system', content = ?3, reasoning = NULL, tool_call_id = NULL,
                       tool_calls = NULL, tool_name = NULL, attachments = NULL, active = 1
                   WHERE id = ?1 AND session_id = ?2"#,
                params![rowid, session_id, summary_content],
            )?;
            let to_deactivate: Vec<i64> = middle_ids
                .iter()
                .copied()
                .filter(|&id| id != rowid)
                .collect();
            let deact = deactivate_slice(&tx, &to_deactivate)?;
            if deact > 0 {
                cleanup_deltas(&tx);
            }
            (deact, rowid)
        } else if let Some(&anchor_id) = middle_ids.first() {
            // Original-Anchor zuerst als `active = 0` archivieren, damit FTS5 (`session_search`)
            // den Volltext der ersetzten Nachricht 100 % behält.
            let archived = tx.execute(
                r#"INSERT INTO messages (
                       session_id, role, content, reasoning, tool_call_id, tool_calls, tool_name,
                       attachments, timestamp, token_count, active, message_uid, model,
                       prompt_tokens, completion_tokens, tps
                   )
                   SELECT session_id, role, content, reasoning, tool_call_id, tool_calls, tool_name,
                          attachments, timestamp, token_count, 0, message_uid, model,
                          prompt_tokens, completion_tokens, tps
                   FROM messages
                   WHERE id = ?1 AND session_id = ?2"#,
                params![anchor_id, session_id],
            )?;
            let _ = tx.execute(
                "DELETE FROM message_embeddings WHERE message_id = ?1",
                params![anchor_id],
            );
            let fresh_uid = uuid::Uuid::new_v4().to_string();
            let updated_anchor = tx.execute(
                r#"UPDATE messages
                   SET role = 'system', content = ?3, reasoning = NULL, tool_call_id = NULL,
                       tool_calls = NULL, tool_name = NULL, attachments = NULL, token_count = NULL,
                       active = 1, message_uid = ?4, model = NULL, prompt_tokens = NULL,
                       completion_tokens = NULL, tps = NULL
                   WHERE id = ?1 AND session_id = ?2"#,
                params![anchor_id, session_id, summary_content, fresh_uid],
            )?;
            let deact_rest = if middle_ids.len() > 1 {
                deactivate_slice(&tx, &middle_ids[1..])?
            } else {
                0
            };
            let total_deact = updated_anchor.max(archived).min(1) + deact_rest;
            if total_deact > 0 {
                cleanup_deltas(&tx);
            }
            (total_deact, anchor_id)
        } else {
            let fresh_uid = uuid::Uuid::new_v4().to_string();
            tx.execute(
                r#"INSERT INTO messages (
                       session_id, role, content, reasoning, tool_call_id, tool_calls, tool_name,
                       attachments, timestamp, active, message_uid
                   ) VALUES (?1, 'system', ?2, NULL, NULL, NULL, NULL, NULL, ?3, 1, ?4)"#,
                params![session_id, summary_content, now, fresh_uid],
            )?;
            (0, tx.last_insert_rowid())
        };

        tx.commit()?;
        Ok((deactivated, summary_rowid))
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let updated = conn.execute(
            "UPDATE messages SET active = 0 WHERE session_id = ?1 AND id > ?2 AND active = 1",
            params![session_id, last_rowid],
        )?;
        if updated > 0 {
            let _ = conn.execute(
                r#"DELETE FROM session_runtime_deltas
                   WHERE session_id = ?1
                     AND message_uid IN (
                         SELECT message_uid FROM messages
                         WHERE session_id = ?1 AND active = 0 AND message_uid IS NOT NULL
                     )"#,
                params![session_id],
            );
            let _ = conn.execute(
                "DELETE FROM session_runtime_state WHERE session_id = ?1",
                params![session_id],
            );
        }
        Ok(updated)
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
        let updated = conn.execute(
            "UPDATE messages SET active = 0 WHERE session_id = ?1 AND id > ?2 AND active = 1",
            params![session_id, target_rowid],
        )?;
        if updated > 0 {
            let _ = conn.execute(
                r#"DELETE FROM session_runtime_deltas
                   WHERE session_id = ?1
                     AND message_uid IN (
                         SELECT message_uid FROM messages
                         WHERE session_id = ?1 AND active = 0 AND message_uid IS NOT NULL
                     )"#,
                params![session_id],
            );
            let _ = conn.execute(
                "DELETE FROM session_runtime_state WHERE session_id = ?1",
                params![session_id],
            );
        }
        Ok(updated)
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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
        let conn = self.read_conn();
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

    // ── Phase 4 / Step 4: Forking & Branching ──────────────────────────────────────────

    /// Erstellt eine neue Session als Fork oder Branch von `source_id` mit voller Fidelity:
    /// - Kopiert ausschließlich aktive (`active = 1`) Messages in chronologischer Reihenfolge (`ORDER BY id ASC`)
    ///   inklusive `attachments` und pro-Nachricht-Metadaten (`model`, `prompt_tokens`, `completion_tokens`, `tps`, `token_count`).
    /// - Vergibt pro kopierter Message eine frische, eindeutige `message_uid` (UUID v4).
    /// - Leitet einen menschenlesbaren Titel ab (`custom_title`, sonst `<source_title|source_id> (Branch|Fork)`).
    /// - Aktualisiert `message_count` und `tool_call_count` akkurat auf der neuen Session.
    ///
    /// Liefert `(kopierte_messages, abgeleiteter_titel)` zurück.
    pub fn fork_session_with_options(
        &self,
        source_id: &str,
        new_id: &str,
        up_to_message_id: Option<i64>,
        custom_title: Option<&str>,
        model_override: Option<&str>,
    ) -> Result<(usize, String)> {
        struct ForkMessageRow {
            src_row_id: i64,
            role: String,
            content: Option<String>,
            reasoning: Option<String>,
            tool_call_id: Option<String>,
            tool_calls: Option<String>,
            tool_name: Option<String>,
            attachments: Option<String>,
            timestamp: f64,
            token_count: Option<i64>,
            model: Option<String>,
            prompt_tokens: Option<i64>,
            completion_tokens: Option<i64>,
            tps: Option<f64>,
            source_uid: Option<String>,
        }

        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;

        struct SourceSessionMeta {
            title: Option<String>,
            model: Option<String>,
            system_prompt: Option<String>,
            system_prompt_hash: Option<String>,
            cwd: Option<String>,
            last_prompt_tokens: Option<i64>,
        }

        let src_meta: SourceSessionMeta = match tx.query_row(
            "SELECT title, model, system_prompt, system_prompt_hash, cwd, last_prompt_tokens FROM sessions WHERE id = ?1",
            params![source_id],
            |row| {
                Ok(SourceSessionMeta {
                    title: row.get(0)?,
                    model: row.get(1)?,
                    system_prompt: row.get(2)?,
                    system_prompt_hash: row.get(3)?,
                    cwd: row.get(4)?,
                    last_prompt_tokens: row.get(5)?,
                })
            },
        ) {
            Ok(meta) => meta,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(anyhow::anyhow!(
                    "Quell-Session existiert nicht: {}",
                    source_id
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let source_title = src_meta.title;
        let source_model = src_meta.model;
        let source_sys_prompt = src_meta.system_prompt;
        let source_sys_hash = src_meta.system_prompt_hash;
        let source_cwd = src_meta.cwd;
        let source_last_pt = src_meta.last_prompt_tokens;

        let derived_title = custom_title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let base = source_title
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(source_id);
                let suffix = if up_to_message_id.is_some() {
                    " (Branch)"
                } else {
                    " (Fork)"
                };
                format!("{base}{suffix}")
            });

        let session_source = if up_to_message_id.is_some() {
            "branch"
        } else {
            "fork"
        };
        let effective_model = model_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(source_model);

        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        // Übernimmt system_prompt + Hash + cwd + last_prompt_tokens vom Ursprungs-Chat,
        // damit Branch & Parent denselben byte-identischen KV-Cache-Präfix teilen.
        tx.execute(
            r#"INSERT INTO sessions (
                   id, source, model, started_at, last_activity_at, parent_session_id, title,
                   system_prompt, system_prompt_hash, cwd, last_prompt_tokens
               ) VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"#,
            params![
                new_id,
                session_source,
                effective_model,
                now,
                source_id,
                derived_title,
                source_sys_prompt,
                source_sys_hash,
                source_cwd,
                source_last_pt.unwrap_or(0)
            ],
        )?;
        // Übernimmt auch die offenen/erledigten Session-Todos am Verzweigungspunkt
        let _ = tx.execute(
            r#"INSERT INTO todos (session_id, text, done, created_at)
               SELECT ?2, text, done, created_at FROM todos WHERE session_id = ?1 ORDER BY id ASC"#,
            params![source_id, new_id],
        );

        let rows: Vec<ForkMessageRow> = {
            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ForkMessageRow> {
                Ok(ForkMessageRow {
                    src_row_id: r.get(0)?,
                    role: r.get(1)?,
                    content: r.get(2)?,
                    reasoning: r.get(3)?,
                    tool_call_id: r.get(4)?,
                    tool_calls: r.get(5)?,
                    tool_name: r.get(6)?,
                    attachments: r.get(7)?,
                    timestamp: r.get(8)?,
                    token_count: r.get(9)?,
                    model: r.get(10)?,
                    prompt_tokens: r.get(11)?,
                    completion_tokens: r.get(12)?,
                    tps: r.get(13)?,
                    source_uid: r.get(14)?,
                })
            };
            let mut collected = Vec::new();
            if let Some(max_id) = up_to_message_id {
                let mut stmt = tx.prepare(
                    r#"SELECT id, role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp,
                              token_count, model, prompt_tokens, completion_tokens, tps, message_uid
                       FROM messages
                       WHERE session_id = ?1 AND active = 1 AND id <= ?2
                       ORDER BY id ASC"#,
                )?;
                let iter = stmt.query_map(params![source_id, max_id], map_row)?;
                for item in iter {
                    collected.push(item?);
                }
            } else {
                let mut stmt = tx.prepare(
                    r#"SELECT id, role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp,
                              token_count, model, prompt_tokens, completion_tokens, tps, message_uid
                       FROM messages
                       WHERE session_id = ?1 AND active = 1
                       ORDER BY id ASC"#,
                )?;
                let iter = stmt.query_map(params![source_id], map_row)?;
                for item in iter {
                    collected.push(item?);
                }
            }
            collected
        };

        // v0.5.18 (Audit MEDIUM-5): Übernimmt persisted `[RUNTIME-UPDATE]`-Deltas (mit remappter
        // `message_uid`) sowie bei vollständigem Fork auch den `session_runtime_state`-Snapshot,
        // damit Fork/Branch denselben byte-identischen KV-Cache-Präfix behalten.
        let src_deltas: std::collections::HashMap<String, (String, f64)> = {
            let mut map = std::collections::HashMap::new();
            if let Ok(mut stmt) = tx.prepare(
                "SELECT message_uid, delta_text, created_at FROM session_runtime_deltas WHERE session_id = ?1",
            ) && let Ok(iter) = stmt.query_map(params![source_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                ))
            }) {
                for (uid, text, ts) in iter.flatten() {
                    map.insert(uid, (text, ts));
                }
            }
            map
        };
        if up_to_message_id.is_none() {
            tx.execute(
                r#"INSERT OR REPLACE INTO session_runtime_state (session_id, snapshot_json, updated_at)
                   SELECT ?2, snapshot_json, updated_at FROM session_runtime_state WHERE session_id = ?1"#,
                params![source_id, new_id],
            )?;
        }

        let mut total_tool_calls: i64 = 0;
        let mut last_inserted_row_id: Option<i64> = None;
        let last_parent_row_id: Option<i64> = up_to_message_id.or_else(|| rows.last().map(|r| r.src_row_id));
        {
            let mut insert_stmt = tx.prepare(
                r#"INSERT INTO messages (
                       session_id, role, content, reasoning, tool_call_id, tool_calls, tool_name,
                       attachments, timestamp, message_uid, token_count, model, prompt_tokens,
                       completion_tokens, tps
                   ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"#,
            )?;
            let mut delta_stmt = tx.prepare(
                r#"INSERT OR REPLACE INTO session_runtime_deltas (session_id, message_uid, delta_text, created_at)
                   VALUES (?1, ?2, ?3, ?4)"#,
            )?;
            for row in &rows {
                let fresh_uid = uuid::Uuid::new_v4().to_string();
                if let Some(ref tc_raw) = row.tool_calls
                    && let Ok(parsed) = serde_json::from_str::<Vec<ToolCall>>(tc_raw)
                {
                    total_tool_calls += parsed.len() as i64;
                }
                insert_stmt.execute(params![
                    new_id,
                    row.role,
                    row.content,
                    row.reasoning,
                    row.tool_call_id,
                    row.tool_calls,
                    row.tool_name,
                    row.attachments,
                    row.timestamp,
                    fresh_uid,
                    row.token_count,
                    row.model,
                    row.prompt_tokens,
                    row.completion_tokens,
                    row.tps
                ])?;
                last_inserted_row_id = Some(tx.last_insert_rowid());
                if let Some(ref src_uid) = row.source_uid
                    && let Some((delta_text, created_at)) = src_deltas.get(src_uid)
                {
                    let _ = delta_stmt.execute(params![new_id, fresh_uid, delta_text, created_at]);
                }
            }
        }

        let count = rows.len();
        tx.execute(
            "UPDATE sessions SET message_count = ?2, tool_call_count = ?3, fork_point_msg_id = ?4, parent_fork_msg_id = ?5 WHERE id = ?1",
            params![new_id, count as i64, total_tool_calls, last_inserted_row_id, last_parent_row_id],
        )?;
        tx.commit()?;
        Ok((count, derived_title))
    }

    /// Erstellt eine neue Session als Zweig von `source_id` und kopiert alle aktiven Messages bis
    /// einschließlich `up_to_message_id`. Setzt parent_session_id (für die Starmap).
    /// Liefert die Anzahl der kopierten Messages zurück.
    pub fn branch_session(
        &self,
        source_id: &str,
        new_id: &str,
        up_to_message_id: i64,
    ) -> Result<usize> {
        let (count, _title) = self.fork_session_with_options(
            source_id,
            new_id,
            (up_to_message_id < i64::MAX).then_some(up_to_message_id),
            None,
            None,
        )?;
        Ok(count)
    }
}

#[cfg(test)]
mod append_tx_tests {
    use super::*;

    #[test]
    fn v059_append_message_rolls_back_insert_when_session_update_fails() {
        let db = StateDb::open_in_memory().unwrap();
        db.create_session("tx_s1", "test", None).unwrap();

        // Install a trigger that aborts the sessions counter UPDATE to prove atomicity.
        {
            let conn = db.conn.lock();
            conn.execute_batch(
                "CREATE TRIGGER fail_session_update
                 BEFORE UPDATE ON sessions
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated crash on counter update');
                 END;",
            )
            .unwrap();
        }

        let msg = Message {
            id: "m_rollback".to_string(),
            role: Role::User,
            content: Some("must roll back".to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };

        assert!(db.append_message("tx_s1", &msg).is_err());
        assert!(
            db.get_messages("tx_s1").unwrap().is_empty(),
            "INSERT INTO messages must be rolled back when UPDATE sessions fails"
        );
        let sess = db
            .list_sessions()
            .unwrap()
            .into_iter()
            .find(|s| s.id == "tx_s1")
            .unwrap();
        assert_eq!(sess.message_count, 0);
    }

    #[test]
    fn persist_compaction_summary_places_summary_before_tail_preserves_fts_and_updates_tokens() {
        let db = StateDb::open_in_memory().unwrap();
        db.create_session("comp_s1", "chat", Some("qwen4-35b-a3b")).unwrap();
        db.record_session_usage_with_context("comp_s1", "qwen4-35b-a3b", 307_000, 1_200, 307_000, 1)
            .unwrap();

        let mk = |role: Role, text: &str| Message {
            id: uuid::Uuid::new_v4().to_string(),
            role,
            content: Some(text.to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };

        let id_head = db.append_message("comp_s1", &mk(Role::User, "Ursprungsfrage")).unwrap();
        let id_m1 = db
            .append_message("comp_s1", &mk(Role::Assistant, "Erster Schritt mit einzigartigemTokenXYZ99"))
            .unwrap();
        let id_m2 = db
            .append_message("comp_s1", &mk(Role::User, "Zweiter Schritt mit DetailABC77"))
            .unwrap();
        let id_tail_u = db.append_message("comp_s1", &mk(Role::User, "Letzte Frage")).unwrap();
        let id_tail_a = db.append_message("comp_s1", &mk(Role::Assistant, "Letzte Antwort")).unwrap();

        let (deact, summary_rowid) = db
            .persist_compaction_summary(
                "comp_s1",
                None,
                &[id_m1, id_m2],
                "[CONTEXT-COMPACTION]Kompaktes Zwischenfazit",
            )
            .unwrap();
        assert_eq!(deact, 2);
        assert_eq!(summary_rowid, id_m1, "Summary must reuse first middle rowid for chronological slot");

        let active = db.get_messages_with_ids("comp_s1").unwrap();
        assert_eq!(active.len(), 4);
        assert_eq!(active[0].0, id_head);
        assert_eq!(active[1].0, id_m1);
        assert_eq!(active[1].1.role, Role::System);
        assert_eq!(
            active[1].1.content.as_deref(),
            Some("[CONTEXT-COMPACTION]Kompaktes Zwischenfazit")
        );
        assert_eq!(active[2].0, id_tail_u);
        assert_eq!(active[3].0, id_tail_a);

        // FTS5 recall must still find the original archived anchor message (`einzigartigemTokenXYZ99`)
        // as well as the second deactivated middle message (`DetailABC77`).
        let fts_anchor = db.search_messages("einzigartigemTokenXYZ99", 10).unwrap();
        assert!(
            !fts_anchor.is_empty(),
            "Archived anchor message must remain searchable in FTS5"
        );
        let fts_m2 = db.search_messages("DetailABC77", 10).unwrap();
        assert!(
            !fts_m2.is_empty(),
            "Deactivated middle message must remain searchable in FTS5"
        );

        // Setting last_prompt_tokens must update get_session_token_details immediately.
        db.set_session_last_prompt_tokens("comp_s1", 4_200).unwrap();
        let (_, _, lpt, _) = db.get_session_token_details("comp_s1").unwrap();
        assert_eq!(lpt, 4_200);
    }
}
