use super::*;
#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use hermes_types::{Message, Role};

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
    fn explicit_toolset_toggle_wins_over_legacy_toolsets_key() {
        // Leerer Legacy-Key `toolsets=""` darf explizit deaktivierte Einzelschalter nie überschreiben.
        let mut mm = m(&[("toolsets", ""), ("toolset.terminal", "false")]);
        StateDb::apply_config_aliases(&mut mm);
        assert_eq!(mm.get("toolset.terminal").unwrap(), "false");
        assert_eq!(mm.get("toolset.web").unwrap(), "true");

        // Auch eine gesetzte Legacy-Allowlist darf explizite Einzelschalter weder an- noch abschalten.
        let mut mm2 = m(&[
            ("toolsets", "core, web"),
            ("toolset.web", "false"),
            ("toolset.git", "true"),
        ]);
        StateDb::apply_config_aliases(&mut mm2);
        assert_eq!(mm2.get("toolset.web").unwrap(), "false");
        assert_eq!(mm2.get("toolset.git").unwrap(), "true");
        // Fehlende Keys werden weiterhin aus der Legacy-Allowlist ergänzt.
        assert_eq!(mm2.get("toolset.clarify").unwrap(), "true");
        assert_eq!(mm2.get("toolset.code").unwrap(), "false");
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

        // Leeres oder rein kommagetrenntes `toolsets` darf keine expliziten toolset.*-Toggles überschreiben.
        let empty_pairs = StateDb::config_write_pairs("toolsets", "   ");
        assert_eq!(empty_pairs.len(), 1);
        assert_eq!(empty_pairs[0].0, "toolsets");
        let comma_pairs = StateDb::config_write_pairs("toolsets", " , , ");
        assert_eq!(comma_pairs.len(), 1);
        assert_eq!(comma_pairs[0].0, "toolsets");
    }

    #[test]
    fn set_configs_and_delete_atomic_writes_and_deletes_in_one_tx() -> anyhow::Result<()> {
        let db = StateDb::open_in_memory()?;
        db.set_config("toolsets", "core, web")?;
        db.set_configs_and_delete_atomic(
            &[("toolset.web", "false"), ("toolset.terminal", "true")],
            &["toolsets"],
        )?;
        assert_eq!(db.get_config("toolsets")?, None);
        assert_eq!(db.get_config("toolset.web")?.as_deref(), Some("false"));
        assert_eq!(db.get_config("toolset.terminal")?.as_deref(), Some("true"));
        Ok(())
    }
}

// ── WP-7.1b: FTS5-Konsistenz, Schema/Migration, CRUD-Fidelity, SwappedDb ─────────────────────

#[cfg(test)]
mod wp71b_tests {
    use super::*;
use hermes_types::{Message, Role, ToolCall};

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
    fn v062_derive_auto_title_condenses_leading_path_and_sql_trailing_question() {
        assert_eq!(
            StateDb::derive_auto_title(
                "D:\\Projects\\AcmeCorp\\acme-erp-v15\\Fibu\nder custom print dialog muss abgefangen werden"
            ),
            Some("acme-erp-v15/Fibu: der custom print dialog muss abgefan…".to_string())
        );
        assert_eq!(
            StateDb::derive_auto_title(
                "SELECT\n  a.nr,\n  a.datum\nFROM stat_bel a\nWHERE YEAR(a.datum) = 2026;\n\nwie müsste dieses sql für April als Geschäftsjahresstart aussehen"
            ),
            Some("SQL: wie müsste dieses sql für April als Geschäftsjahre…".to_string())
        );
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

    #[tokio::test]
    async fn default_profile_scoped_profile_file_and_active_profile_file_never_recurse() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let default_db_path = tmp.path().join("hermes.db");
        let work_db_path = tmp.path().join("profiles").join("work").join("hermes.db");
        std::fs::create_dir_all(work_db_path.parent().unwrap())?;

        let db_default_file = Arc::new(StateDb::open(&default_db_path)?);
        let db_default_mem = Arc::new(StateDb::open_in_memory()?);
        let db_work = Arc::new(StateDb::open_for_profile("work", &work_db_path)?);

        // Regression for v0.4.0 stack overflow (0xc00000fd): scoping the default profile DB
        // (profile_name == "default", not under profiles/<name>/) and calling `profile_file` /
        // `active_profile_file` / `state_root_dir` must return cleanly without mutual recursion.
        let file_res = scope_profile_db(Arc::clone(&db_default_file), async {
            let pf = db_default_file.profile_file("SOUL.md");
            let apf = StateDb::active_profile_file("SOUL.md");
            let root = StateDb::state_root_dir();
            (pf, apf, root)
        })
        .await;
        assert_eq!(file_res.0, None);
        assert_eq!(file_res.1, None);
        assert_eq!(file_res.2, tmp.path().to_path_buf());

        let mem_res = sync_scope_profile_db(Arc::clone(&db_default_mem), || {
            (
                db_default_mem.profile_file("MEMORY.md"),
                StateDb::active_profile_file("MEMORY.md"),
            )
        });
        assert_eq!(mem_res.0, None);
        assert_eq!(mem_res.1, None);

        // Named profile DB under profiles/work/ must still resolve inside its profile directory.
        let work_res = scope_profile_db(Arc::clone(&db_work), async {
            let pf = db_work.profile_file("SOUL.md");
            let apf = StateDb::active_profile_file("SOUL.md");
            let root = StateDb::state_root_dir();
            (pf, apf, root)
        })
        .await;
        let expected_work_dir = tmp.path().join("profiles").join("work");
        assert_eq!(work_res.0, Some(expected_work_dir.join("SOUL.md")));
        assert_eq!(work_res.1, Some(expected_work_dir.join("SOUL.md")));
        assert_eq!(work_res.2, expected_work_dir);
        Ok(())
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

    #[test]
    fn config_cache_hits_and_invalidates_on_mutations() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.set_config("test.cache.key", "v1")?;

        let arc1 = db.get_all_configs_arc()?;
        let arc2 = db.get_all_configs_arc()?;
        assert!(Arc::ptr_eq(&arc1, &arc2), "expected cached Arc reuse");
        assert_eq!(arc1.get("test.cache.key").map(String::as_str), Some("v1"));

        db.set_config("test.cache.key", "v2")?;
        let arc3 = db.get_all_configs_arc()?;
        assert!(!Arc::ptr_eq(&arc1, &arc3), "set_config must invalidate cache");
        assert_eq!(arc3.get("test.cache.key").map(String::as_str), Some("v2"));

        db.delete_config("test.cache.key")?;
        let arc4 = db.get_all_configs_arc()?;
        assert!(!Arc::ptr_eq(&arc3, &arc4), "delete_config must invalidate cache");
        assert!(!arc4.contains_key("test.cache.key"));
        Ok(())
    }

    #[test]
    fn v056_config_cache_invalidates_on_external_connection_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("hermes.db");

        // Simulates running Desktop/Gateway process holding an open StateDb with populated cache
        let desktop_db = StateDb::open(&db_path)?;
        desktop_db.set_config("permissions.sandbox_backend", "docker")?;
        let cached1 = desktop_db.get_all_configs_arc()?;
        let cached2 = desktop_db.get_all_configs_arc()?;
        assert!(Arc::ptr_eq(&cached1, &cached2), "unchanged DB must hit Arc cache");
        assert_eq!(
            cached1.get("permissions.sandbox_backend").map(String::as_str),
            Some("docker")
        );

        // Simulates external `rusty_hermes config set ...` process writing to the same SQLite DB
        let cli_db = StateDb::open(&db_path)?;
        cli_db.set_config("permissions.sandbox_backend", "wsl_bwrap")?;
        cli_db.set_config("security.allow_session_live_lease", "true")?;
        drop(cli_db);

        // Running Desktop/Gateway process must immediately observe external CLI writes via PRAGMA data_version!
        let reloaded = desktop_db.get_all_configs_arc()?;
        assert!(
            !Arc::ptr_eq(&cached1, &reloaded),
            "external CLI write must invalidate in-memory config_cache via PRAGMA data_version"
        );
        assert_eq!(
            reloaded.get("permissions.sandbox_backend").map(String::as_str),
            Some("wsl_bwrap")
        );
        assert_eq!(
            reloaded.get("security.allow_session_live_lease").map(String::as_str),
            Some("true")
        );
        Ok(())
    }

    #[test]
    fn recover_orphaned_running_delegations_marks_interrupted() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("parent_rec", "test", None)?;
        db.create_delegation("del_run", "parent_rec", "child_1", "work", None)?;
        db.create_delegation("del_done", "parent_rec", "child_2", "done", None)?;
        db.finish_delegation("del_done", "completed", Some("ok"), None)?;

        let recovered = db.recover_orphaned_running_delegations()?;
        assert_eq!(recovered, 1);
        assert_eq!(db.get_delegation("del_run")?.unwrap().status, "interrupted");
        assert_eq!(db.get_delegation("del_done")?.unwrap().status, "completed");
        Ok(())
    }

    #[test]
    fn idempotency_keys_roundtrip_and_ttl_cleanup() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s_idem", "api", None)?;
        {
            let conn = db.conn.lock();
            conn.execute(
                "INSERT INTO idempotency_keys (idempotency_key, session_id, response_json, created_at) VALUES ('stale_key', 's_idem', '{\"old\":1}', 1.0)",
                [],
            )?;
        }
        db.store_idempotent_response("fresh_key", Some("s_idem"), r#"{"ok":true,"n":42}"#)?;
        assert!(db.get_idempotent_response("stale_key")?.is_none());
        assert_eq!(
            db.get_idempotent_response("fresh_key")?.as_deref(),
            Some(r#"{"ok":true,"n":42}"#)
        );
        Ok(())
    }

    #[test]
    fn branch_session_copies_up_to_message_and_rejects_missing_source() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s_src_branch", "cli", Some("gpt-5"))?;
        let mk = |id: &str, text: &str| Message {
            id: id.into(),
            role: Role::User,
            content: Some(text.into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let _r1 = db.append_message("s_src_branch", &mk("m1", "first"))?;
        let r2 = db.append_message("s_src_branch", &mk("m2", "second"))?;
        let _r3 = db.append_message("s_src_branch", &mk("m3", "third"))?;

        let copied = db.branch_session("s_src_branch", "s_branch_out", r2)?;
        assert_eq!(copied, 2);
        let msgs = db.get_messages("s_branch_out")?;
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].content.as_deref(), Some("first"));
        assert_eq!(msgs[1].content.as_deref(), Some("second"));

        assert!(db.branch_session("no_such_src", "s_branch_err", i64::MAX).is_err());
        Ok(())
    }

    #[test]
    fn fork_session_preserves_attachments_tool_counts_and_generates_fresh_uids() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s_att_src", "chat", Some("qwen3"))?;
        let att = hermes_types::Attachment {
            name: Some("diagram.png".to_string()),
            mime: Some("image/png".to_string()),
            data_url: "data:image/png;base64,iVBORw0KGgo=".to_string(),
            text_content: None,
            size: Some(128),
            local_path: None,
        };
        let u_msg = Message {
            id: "orig-uid-user".to_string(),
            role: Role::User,
            content: Some("Analysiere dieses Bild".to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: Some(vec![att.clone()]),
            timestamp: chrono::Utc::now(),
        };
        let a_msg = Message {
            id: "orig-uid-asst".to_string(),
            role: Role::Assistant,
            content: Some("Prüfe Datei".to_string()),
            reasoning: Some("Schritt 1".to_string()),
            tool_calls: Some(vec![ToolCall {
                id: "tc_1".to_string(),
                call_type: "function".to_string(),
                function: hermes_types::FunctionCall {
                    name: "fs_read".to_string(),
                    arguments: r#"{"path":"README.md"}"#.to_string(),
                },
            }]),
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("s_att_src", &u_msg)?;
        db.append_message("s_att_src", &a_msg)?;

        let (copied, title) =
            db.fork_session_with_options("s_att_src", "s_att_fork", None, None, None)?;
        assert_eq!(copied, 2);
        assert_eq!(title, "s_att_src (Fork)");

        let forked_msgs = db.get_messages("s_att_fork")?;
        assert_eq!(forked_msgs.len(), 2);
        assert_ne!(forked_msgs[0].id, "orig-uid-user");
        assert_ne!(forked_msgs[1].id, "orig-uid-asst");
        assert_ne!(forked_msgs[0].id, forked_msgs[1].id);
        let got_atts = forked_msgs[0]
            .attachments
            .as_ref()
            .expect("attachments must be preserved on fork");
        assert_eq!(got_atts.len(), 1);
        assert_eq!(got_atts[0], att);

        let conn = db.conn.lock();
        let (msg_cnt, tc_cnt): (i64, i64) = conn.query_row(
            "SELECT message_count, tool_call_count FROM sessions WHERE id = 's_att_fork'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        assert_eq!(msg_cnt, 2);
        assert_eq!(tc_cnt, 1);
        Ok(())
    }

    #[test]
    fn fork_session_excludes_deactivated_messages() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s_act_src", "chat", Some("qwen3"))?;
        let r1 = db.append_message("s_act_src", &msg("m1", Role::User, "keep-1"))?;
        let r2 = db.append_message("s_act_src", &msg("m2", Role::Assistant, "soft-deleted"))?;
        let _r3 = db.append_message("s_act_src", &msg("m3", Role::User, "keep-2"))?;
        assert!(r1 < r2);
        db.deactivate_messages("s_act_src", &[r2])?;

        let (copied, _title) =
            db.fork_session_with_options("s_act_src", "s_act_fork", None, None, None)?;
        assert_eq!(copied, 2);
        let msgs = db.get_messages("s_act_fork")?;
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].content.as_deref(), Some("keep-1"));
        assert_eq!(msgs[1].content.as_deref(), Some("keep-2"));
        let summary = db.get_session_summary("s_act_fork")?.unwrap();
        assert_eq!(summary.message_count, 2);
        Ok(())
    }

    #[test]
    fn fork_session_copies_message_meta_to_new_row_ids() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s_meta_src", "chat", Some("qwen3"))?;
        let old_row_id =
            db.append_message("s_meta_src", &msg("mm1", Role::Assistant, "Antwort mit Meta"))?;
        db.set_message_meta(
            old_row_id,
            &MessageMeta {
                model: Some("qwen3.5-27b".to_string()),
                prompt_tokens: Some(800),
                completion_tokens: Some(200),
                tps: Some(42.5),
            },
        )?;

        let (copied, _) =
            db.fork_session_with_options("s_meta_src", "s_meta_fork", None, None, None)?;
        assert_eq!(copied, 1);

        let forked_with_ids = db.get_messages_with_ids("s_meta_fork")?;
        assert_eq!(forked_with_ids.len(), 1);
        let new_row_id = forked_with_ids[0].0;
        assert_ne!(new_row_id, old_row_id);

        let metas = db.get_session_message_metas("s_meta_fork")?;
        let got = metas
            .get(&new_row_id)
            .expect("copied message_meta must exist under new_row_id");
        assert_eq!(got.model.as_deref(), Some("qwen3.5-27b"));
        assert_eq!(got.prompt_tokens, Some(800));
        assert_eq!(got.completion_tokens, Some(200));
        assert_eq!(got.tps, Some(42.5));
        Ok(())
    }

    #[test]
    fn fork_session_derives_human_title_custom_title_and_model_override() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s_title_src", "chat", Some("qwen3-base"))?;
        db.update_session_title("s_title_src", "Architektur-Review")?;
        let r1 = db.append_message("s_title_src", &msg("t1", Role::User, "eins"))?;
        let _r2 = db.append_message("s_title_src", &msg("t2", Role::Assistant, "zwei"))?;

        // Default Fork title & inherited model
        let (c_fork, t_fork) =
            db.fork_session_with_options("s_title_src", "s_fork_1", None, None, None)?;
        assert_eq!(c_fork, 2);
        assert_eq!(t_fork, "Architektur-Review (Fork)");
        let s_fork = db.get_session_summary("s_fork_1")?.unwrap();
        assert_eq!(s_fork.source, "fork");
        assert_eq!(s_fork.model.as_deref(), Some("qwen3-base"));
        assert_eq!(s_fork.title.as_deref(), Some("Architektur-Review (Fork)"));
        assert_eq!(s_fork.parent_session_id.as_deref(), Some("s_title_src"));

        // Default Branch title when up_to_message_id is Some
        let (c_branch, t_branch) =
            db.fork_session_with_options("s_title_src", "s_branch_1", Some(r1), None, None)?;
        assert_eq!(c_branch, 1);
        assert_eq!(t_branch, "Architektur-Review (Branch)");
        let s_branch = db.get_session_summary("s_branch_1")?.unwrap();
        assert_eq!(s_branch.source, "branch");
        assert_eq!(s_branch.title.as_deref(), Some("Architektur-Review (Branch)"));

        // Custom title (trimmed) + model_override
        let (c_custom, t_custom) = db.fork_session_with_options(
            "s_title_src",
            "s_custom_1",
            Some(r1),
            Some("  Experiment Alpha  "),
            Some("gpt-5-turbo"),
        )?;
        assert_eq!(c_custom, 1);
        assert_eq!(t_custom, "Experiment Alpha");
        let s_custom = db.get_session_summary("s_custom_1")?.unwrap();
        assert_eq!(s_custom.title.as_deref(), Some("Experiment Alpha"));
        assert_eq!(s_custom.model.as_deref(), Some("gpt-5-turbo"));
        Ok(())
    }

    #[test]
    fn fork_session_shares_frozen_system_prompt_and_todos_for_kv_cache_prefix_reuse() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s_kv_src", "chat", Some("qwen4-35b-a3b"))?;
        db.freeze_session_system_prompt("s_kv_src", "FROZEN_KV_SYSTEM_PROMPT_V1")?;
        let r1 = db.append_message("s_kv_src", &msg("m1", Role::User, "erste Frage"))?;
        let _r2 = db.append_message("s_kv_src", &msg("m2", Role::Assistant, "erste Antwort"))?;
        let _todo_id = db.todo_add("s_kv_src", "Geteilter Task")?;

        let (copied, _) =
            db.fork_session_with_options("s_kv_src", "s_kv_branch", Some(r1), None, None)?;
        assert_eq!(copied, 1);
        assert_eq!(
            db.get_session_system_prompt("s_kv_branch")?.as_deref(),
            Some("FROZEN_KV_SYSTEM_PROMPT_V1"),
            "branched session must inherit parent frozen system_prompt for KV-cache prefix reuse"
        );
        let branch_todos = db.todo_list("s_kv_branch")?;
        assert_eq!(branch_todos.len(), 1);
        assert_eq!(branch_todos[0].text, "Geteilter Task");
        Ok(())
    }

    #[test]
    fn delivery_ledger_roundtrip_and_failure_status() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        let d_fail = db.record_platform_delivery("telegram", "chat-1", Some("u-1"), "msg1")?;
        let d_ok = db.record_platform_delivery("telegram", "chat-1", Some("u-1"), "msg2")?;

        assert_eq!(db.get_platform_delivery(&d_fail)?.unwrap().status, "pending");
        db.finish_platform_delivery(&d_fail, false, Some("network timeout"))?;
        db.finish_platform_delivery(&d_ok, true, None)?;

        let failed = db.get_platform_delivery(&d_fail)?.unwrap();
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.error.as_deref(), Some("network timeout"));

        let delivered = db.get_platform_delivery(&d_ok)?.unwrap();
        assert_eq!(delivered.status, "delivered");
        assert!(delivered.delivered_at.is_some());

        let list = db.list_platform_deliveries("telegram", Some("chat-1"), 10)?;
        assert_eq!(list.len(), 2);
        Ok(())
    }

    #[test]
    fn capability_seed_uses_insert_or_ignore_and_preserves_existing_user_settings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("hermes.db");
        let seed_path = dir.path().join("capability-seed.json");
        let db = StateDb::open(&db_path)?;

        // Existing user already configured hardened approval mode & custom model
        db.set_config("security.approval_mode", "manual")?;
        db.set_config("approvals.mode", "manual")?;
        db.set_config("model", "user-custom-model-v9")?;

        // Reinstall drops a newer capability-seed.json (v2) with auto/off defaults + a new key
        std::fs::write(
            &seed_path,
            r#"{
                "version": "local-baseline-v2",
                "configs": {
                    "security.approval_mode": "auto",
                    "approvals.mode": "off",
                    "model": "seed-default-model",
                    "new.v2.feature_flag": "enabled"
                }
            }"#,
        )?;

        db.apply_capability_seed_if_needed(&db_path);

        // User settings MUST be preserved untouched!
        assert_eq!(
            db.get_config("security.approval_mode")?.as_deref(),
            Some("manual")
        );
        assert_eq!(db.get_config("approvals.mode")?.as_deref(), Some("manual"));
        assert_eq!(
            db.get_config("model")?.as_deref(),
            Some("user-custom-model-v9")
        );
        // Missing new key from v2 seed MUST be added!
        assert_eq!(
            db.get_config("new.v2.feature_flag")?.as_deref(),
            Some("enabled")
        );
        assert_eq!(
            db.get_config("seed.capability_baseline_version")?.as_deref(),
            Some("local-baseline-v2")
        );
        // seed_config_if_absent returns false for existing keys and true for new keys
        assert!(!db.seed_config_if_absent("model", "overwrite-attempt")?);
        assert!(db.seed_config_if_absent("brand.new.key", "hello")?);
        assert_eq!(db.get_config("brand.new.key")?.as_deref(), Some("hello"));
        Ok(())
    }

    #[test]
    fn seed_state_root_from_share_dir_copies_missing_files_and_skips_sqlite_sidecars() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let share = dir.path().join("share");
        let state = dir.path().join("user_state");
        std::fs::create_dir_all(share.join("skills").join("demo"))?;
        std::fs::create_dir_all(share.join("profiles").join("P1"))?;
        std::fs::create_dir_all(&state)?;

        std::fs::write(share.join("SOUL.md"), "SHARE_SOUL")?;
        std::fs::write(share.join("AGENTS.md"), "SHARE_AGENTS")?;
        std::fs::write(share.join("state.db"), "SHOULD_SKIP_STATE_DB")?;
        std::fs::write(share.join("skills").join("demo").join("SKILL.md"), "DEMO_SKILL")?;
        std::fs::write(share.join("profiles").join("P1").join("hermes.db"), "P1_DB")?;
        std::fs::write(share.join("profiles").join("P1").join("hermes.db-shm"), "SHM")?;
        std::fs::write(share.join("profiles").join("P1").join("hermes.db-wal"), "WAL")?;

        // Existing user SOUL.md must NOT be overwritten
        std::fs::write(state.join("SOUL.md"), "MY_EXISTING_USER_SOUL")?;

        let copied = StateDb::seed_state_root_from_share_dir(&state, &share);
        assert_eq!(copied, 3, "Expected AGENTS.md, demo/SKILL.md, profiles/P1/hermes.db");
        assert_eq!(std::fs::read_to_string(state.join("SOUL.md"))?, "MY_EXISTING_USER_SOUL");
        assert_eq!(std::fs::read_to_string(state.join("AGENTS.md"))?, "SHARE_AGENTS");
        assert_eq!(
            std::fs::read_to_string(state.join("skills").join("demo").join("SKILL.md"))?,
            "DEMO_SKILL"
        );
        assert!(!state.join("state.db").exists());
        assert!(!state.join("profiles").join("P1").join("hermes.db-shm").exists());
        assert!(!state.join("profiles").join("P1").join("hermes.db-wal").exists());
        Ok(())
    }

    /// F-04: Legacy pre-v1 DB (ohne neuere Spalten, mit fehlender oder auf 0 gesetzter
    /// `schema_version`) migriert sauber beim `StateDb::open`, bewahrt bestehende Zeilen
    /// und setzt `schema_version == CURRENT_SCHEMA_VERSION`.
    #[test]
    fn f04_legacy_pre_v1_migration_adds_columns_preserves_rows_and_sets_schema_version() -> Result<()> {
        for seed_zero_version in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join(if seed_zero_version {
                "legacy_v0.db"
            } else {
                "legacy_no_ver.db"
            });

            {
                let conn = Connection::open(&path)?;
                conn.execute_batch(
                    r#"
                    CREATE TABLE sessions (
                        id TEXT PRIMARY KEY,
                        source TEXT NOT NULL,
                        model TEXT,
                        parent_session_id TEXT,
                        started_at REAL NOT NULL,
                        message_count INTEGER DEFAULT 0,
                        title TEXT,
                        last_activity_at REAL,
                        archived INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                        role TEXT NOT NULL,
                        content TEXT,
                        tool_call_id TEXT,
                        tool_calls TEXT,
                        tool_name TEXT,
                        timestamp REAL NOT NULL,
                        token_count INTEGER,
                        active INTEGER NOT NULL DEFAULT 1,
                        message_uid TEXT
                    );
                    INSERT INTO sessions (id, source, model, started_at, message_count, title, last_activity_at, archived)
                    VALUES ('legacy_s1', 'cli', 'legacy-model', 1700000000.0, 2, 'Legacy Chat', 1700000010.0, 0);
                    INSERT INTO messages (session_id, role, content, timestamp, active, message_uid)
                    VALUES ('legacy_s1', 'user', 'Hallo aus Legacy pre-v1', 1700000001.0, 1, 'legacy_m1'),
                           ('legacy_s1', 'assistant', 'Antwort aus Legacy pre-v1', 1700000005.0, 1, 'legacy_m2');
                    "#,
                )?;
                if seed_zero_version {
                    conn.execute_batch(
                        "CREATE TABLE schema_version (version INTEGER NOT NULL);
                         INSERT INTO schema_version (version) VALUES (0);",
                    )?;
                }
                // Vorbedingungen: neue Spalten fehlen noch in der Legacy-DB.
                assert!(!table_has_column(&conn, "sessions", "pinned")?);
                assert!(!table_has_column(&conn, "sessions", "last_prompt_tokens")?);
                assert!(!table_has_column(&conn, "messages", "reasoning")?);
                assert!(!table_has_column(&conn, "messages", "attachments")?);
                assert!(!table_has_column(&conn, "messages", "model")?);
                assert!(!table_has_column(&conn, "messages", "prompt_tokens")?);
                assert!(!table_has_column(&conn, "messages", "completion_tokens")?);
                assert!(!table_has_column(&conn, "messages", "tps")?);
            }

            let db = StateDb::open(&path)?;

            // Alle migrierten Spalten sind vorhanden und schema_version == CURRENT_SCHEMA_VERSION.
            {
                let conn = db.conn.lock();
                for col in ["pinned", "last_prompt_tokens"] {
                    assert!(
                        table_has_column(&conn, "sessions", col)?,
                        "sessions.{col} fehlt nach Migration"
                    );
                }
                for col in [
                    "reasoning",
                    "attachments",
                    "model",
                    "prompt_tokens",
                    "completion_tokens",
                    "tps",
                ] {
                    assert!(
                        table_has_column(&conn, "messages", col)?,
                        "messages.{col} fehlt nach Migration"
                    );
                }
                let ver: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(ver, CURRENT_SCHEMA_VERSION);
            }

            // Beispielzeilen blieben vollständig intakt (inkl. FTS-Backfill).
            let sessions = db.list_sessions()?;
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].id, "legacy_s1");
            assert_eq!(sessions[0].title.as_deref(), Some("Legacy Chat"));
            assert!(!sessions[0].pinned);
            assert_eq!(sessions[0].message_count, 2);

            let msgs = db.get_messages("legacy_s1")?;
            assert_eq!(msgs.len(), 2);
            assert_eq!(msgs[0].id, "legacy_m1");
            assert_eq!(msgs[0].role, Role::User);
            assert_eq!(msgs[0].content.as_deref(), Some("Hallo aus Legacy pre-v1"));
            assert_eq!(msgs[1].id, "legacy_m2");
            assert_eq!(msgs[1].role, Role::Assistant);
            assert_eq!(msgs[1].content.as_deref(), Some("Antwort aus Legacy pre-v1"));

            // Idempotentes Reopen bleibt sauber.
            drop(db);
            let reopened = StateDb::open(&path)?;
            assert_eq!(reopened.get_messages("legacy_s1")?.len(), 2);
        }
        Ok(())
    }

    /// F-04: Schlägt eine Schema-Migration mittendrin fehl (z. B. `messages` ist eine VIEW statt
    /// einer Tabelle), wird die gesamte Transaktion inkl. bereits ausgeführter `ALTER TABLE`-Schritte
    /// zurückgerollt und `schema_version` bleibt unverändert auf `0`.
    #[test]
    fn f04_migration_rolls_back_atomically_on_error_without_bumping_schema_version() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("broken_migration.db");

        {
            let conn = Connection::open(&path)?;
            conn.execute_batch(
                r#"
                CREATE TABLE schema_version (version INTEGER NOT NULL);
                INSERT INTO schema_version (version) VALUES (0);
                CREATE TABLE sessions (
                    id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    model TEXT,
                    started_at REAL NOT NULL,
                    last_activity_at REAL,
                    archived INTEGER NOT NULL DEFAULT 0
                );
                CREATE VIEW messages AS
                    SELECT 1 AS id,
                           's1' AS session_id,
                           'user' AS role,
                           'malformed view' AS content,
                           1700000000.0 AS timestamp;
                "#,
            )?;
            assert!(!table_has_column(&conn, "sessions", "pinned")?);
        }

        // 1) StateDb::open muss mit Fehler abbrechen (Step 1 `sessions.pinned` klappt innerhalb der TX,
        //    Step 2 `ALTER TABLE messages ADD COLUMN reasoning` schlägt auf der VIEW fehl → ROLLBACK).
        assert!(
            StateDb::open(&path).is_err(),
            "StateDb::open muss bei fehlerhafter Migration Err liefern"
        );

        // 2) Verifizieren: schema_version blieb 0 UND Step 1 (`sessions.pinned`) wurde zurückgerollt.
        let conn = Connection::open(&path)?;
        let ver_after_open: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(
            ver_after_open, 0,
            "schema_version darf nach fehlgeschlagener Migration nicht auf {CURRENT_SCHEMA_VERSION} erhöht werden"
        );
        assert!(
            !table_has_column(&conn, "sessions", "pinned")?,
            "vorheriges ALTER TABLE sessions ADD COLUMN pinned muss durch ROLLBACK rückgängig gemacht worden sein"
        );

        // 3) Direkter Aufruf von run_migrations liefert ebenfalls Err, rollt sauber zurück und
        //    hinterlässt keine offene Transaktion auf der Connection.
        assert!(run_migrations(&conn).is_err());
        let ver_after_direct: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(ver_after_direct, 0);
        assert!(!table_has_column(&conn, "sessions", "pinned")?);
        conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")?;
        Ok(())
    }

    #[test]
    fn audit07_refresh_session_system_prompt_overwrites_stale_frozen_prompt() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s-refresh-sys", "desktop", Some("qwen4-35b-a3b"))?;
        db.freeze_session_system_prompt("s-refresh-sys", "Windows PowerShell prompt v1")?;
        // Normal freeze must NOT overwrite an already-frozen prompt
        db.freeze_session_system_prompt("s-refresh-sys", "Different prompt v2")?;
        assert_eq!(
            db.get_session_system_prompt("s-refresh-sys")?.as_deref(),
            Some("Windows PowerShell prompt v1")
        );
        // Explicit refresh MUST replace an incompatible frozen snapshot cleanly
        db.refresh_session_system_prompt("s-refresh-sys", "WSL2 Bubblewrap prompt v2")?;
        assert_eq!(
            db.get_session_system_prompt("s-refresh-sys")?.as_deref(),
            Some("WSL2 Bubblewrap prompt v2")
        );
        Ok(())
    }

    #[test]
    fn v0518_session_runtime_state_and_deltas_persist_and_cascade_on_delete() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s-rt-1", "desktop", Some("qwen4"))?;
        assert_eq!(db.get_session_last_runtime_state("s-rt-1")?, None);

        db.set_session_last_runtime_state("s-rt-1", r#"{"cwd":"C:\\work","lease_active":false}"#)?;
        assert_eq!(
            db.get_session_last_runtime_state("s-rt-1")?.as_deref(),
            Some(r#"{"cwd":"C:\\work","lease_active":false}"#)
        );

        db.save_message_runtime_delta("s-rt-1", "msg-u2", "[RUNTIME-UPDATE]\n- Lease aktiv")?;
        let deltas = db.get_session_runtime_deltas("s-rt-1")?;
        assert_eq!(
            deltas.get("msg-u2").map(String::as_str),
            Some("[RUNTIME-UPDATE]\n- Lease aktiv")
        );

        // Audit MEDIUM-5: Fork copies runtime state and remaps deltas to fresh message_uids;
        // rewind clears stale runtime state and deactivated deltas.
        let u1 = hermes_types::Message {
            id: "msg-u1".into(),
            role: hermes_types::Role::User,
            content: Some("Turn 1".into()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            reasoning: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("s-rt-1", &u1)?;
        let u2 = hermes_types::Message {
            id: "msg-u2".into(),
            role: hermes_types::Role::User,
            content: Some("Turn 2".into()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            reasoning: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("s-rt-1", &u2)?;
        db.fork_session_with_options("s-rt-1", "s-rt-fork", None, None, None)?;
        assert_eq!(
            db.get_session_last_runtime_state("s-rt-fork")?.as_deref(),
            Some(r#"{"cwd":"C:\\work","lease_active":false}"#)
        );
        let fork_deltas = db.get_session_runtime_deltas("s-rt-fork")?;
        assert_eq!(fork_deltas.len(), 1, "fork must remap message_uid delta");
        assert!(
            fork_deltas.values().any(|v| v == "[RUNTIME-UPDATE]\n- Lease aktiv"),
            "forked delta content mismatch: {fork_deltas:?}"
        );
        assert!(
            !fork_deltas.contains_key("msg-u2"),
            "forked delta must use fresh_uid, not parent uid"
        );
        db.rewind_to_user_turn("s-rt-1", 2)?;
        assert_eq!(
            db.get_session_last_runtime_state("s-rt-1")?,
            None,
            "rewind must reset runtime state so next turn reconciles cleanly"
        );
        assert!(
            db.get_session_runtime_deltas("s-rt-1")?.is_empty(),
            "rewind must remove deltas of deactivated messages"
        );

        // Cascade delete cleans up both runtime tables cleanly
        db.delete_session("s-rt-1")?;
        db.delete_session("s-rt-fork")?;
        assert_eq!(db.get_session_last_runtime_state("s-rt-1")?, None);
        assert!(db.get_session_runtime_deltas("s-rt-1")?.is_empty());
        Ok(())
    }

    #[test]
    fn v063_fork_session_records_fork_point_and_parent_fork_msg_ids() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("s-parent-fork", "chat", Some("qwen4"))?;
        let mk = |id: &str, role: Role, text: &str| Message {
            id: id.into(),
            role,
            content: Some(text.into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let r1 = db.append_message("s-parent-fork", &mk("m1", Role::User, "Hallo"))?;
        let r2 = db.append_message("s-parent-fork", &mk("m2", Role::Assistant, "Antwort 1"))?;
        let _r3 = db.append_message("s-parent-fork", &mk("m3", Role::User, "Spaeter"))?;
        assert!(r2 > r1);

        let (copied, _) = db.fork_session_with_options(
            "s-parent-fork",
            "s-child-fork",
            Some(r2),
            Some("Fork ab Antwort 1"),
            None,
        )?;
        assert_eq!(copied, 2);

        let child_summary = db
            .get_session_summary("s-child-fork")?
            .expect("forked summary exists");
        assert_eq!(child_summary.parent_session_id.as_deref(), Some("s-parent-fork"));
        assert_eq!(child_summary.parent_fork_msg_id, Some(r2));
        assert!(
            child_summary.fork_point_msg_id.is_some(),
            "fork_point_msg_id must be set to last copied child message row id"
        );
        let child_msgs = db.get_messages_with_ids("s-child-fork")?;
        assert_eq!(child_msgs.len(), 2);
        assert_eq!(child_summary.fork_point_msg_id, Some(child_msgs[1].0));

        // list_sessions must expose the same columns
        let all = db.list_sessions()?;
        let listed = all
            .iter()
            .find(|s| s.id == "s-child-fork")
            .expect("child fork listed");
        assert_eq!(listed.parent_fork_msg_id, Some(r2));
        assert_eq!(listed.fork_point_msg_id, child_summary.fork_point_msg_id);
        Ok(())
    }
}
