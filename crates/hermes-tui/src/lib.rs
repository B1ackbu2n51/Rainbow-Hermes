//! WP-5.1: Hermes TUI — ratatui-Terminal-Client des Gateways (JSON-RPC 2.0 über /api/ws).
//!
//! Module:
//! - `client`: WS-JSON-RPC-Client (Responses + Events)
//! - `state`:  pure State-Machine (testbar ohne Terminal)
//! - `render`: ratatui-Views
//! - `app`:    Event-Loop (crossterm + WS)

pub mod app;
pub mod client;
pub mod render;
pub mod sprite;
pub mod state;

#[cfg(test)]
mod tests {
    use super::state::{Key, Mode, TuiState, TranscriptItem};
    use serde_json::json;

    #[test]
    fn submit_prompt_emits_request_and_marks_turn_active() {
        let mut s = TuiState::new();
        let req = s.submit_prompt("Hallo Welt").unwrap();
        assert_eq!(req.method, "prompt.submit");
        assert_eq!(req.params["text"], "Hallo Welt");
        assert!(s.status.turn_active);
        assert!(matches!(s.transcript.last(), Some(TranscriptItem::User(t)) if t == "Hallo Welt"));
    }

    #[test]
    fn empty_prompt_is_ignored() {
        let mut s = TuiState::new();
        assert!(s.submit_prompt("   ").is_none());
        assert!(!s.status.turn_active);
    }

    #[test]
    fn assistant_deltas_merge_into_one_item() {
        let mut s = TuiState::new();
        s.handle_client_msg(None, "assistant_delta", &json!({ "delta": "Hal" }));
        s.handle_client_msg(None, "assistant_delta", &json!({ "delta": "lo!" }));
        assert_eq!(s.transcript.len(), 2); // System-Zeile + ein Assistant-Item
        match &s.transcript[1] {
            TranscriptItem::Assistant(t) => assert_eq!(t, "Hallo!"),
            _ => panic!("erwarte Assistant-Item"),
        }
    }

    #[test]
    fn tool_call_and_result_pair_up() {
        let mut s = TuiState::new();
        s.handle_client_msg(None, "tool_call", &json!({ "name": "terminal_exec", "args_summary": "ls" }));
        s.handle_client_msg(None, "tool_result", &json!({ "output_summary": "ok" }));
        match &s.transcript[1] {
            TranscriptItem::ToolCall { name, output, .. } => {
                assert_eq!(name, "terminal_exec");
                assert_eq!(output.as_deref(), Some("ok"));
            }
            _ => panic!("erwarte ToolCall-Item"),
        }
    }

    #[test]
    fn turn_completed_deactivates_turn() {
        let mut s = TuiState::new();
        s.status.turn_active = true;
        s.handle_client_msg(None, "turn_complete", &json!({}));
        assert!(!s.status.turn_active);
    }

    #[test]
    fn turn_complete_without_deltas_appends_response() {
        let mut s = TuiState::new();
        s.status.turn_active = true;
        s.handle_client_msg(None, "turn_complete", &json!({ "response": "Fertig!" }));
        assert!(matches!(s.transcript.last(), Some(TranscriptItem::Assistant(t)) if t == "Fertig!"));
    }

    #[test]
    fn turn_complete_with_deltas_does_not_duplicate() {
        let mut s = TuiState::new();
        s.handle_client_msg(None, "assistant_delta", &json!({ "delta": "Hal" }));
        s.handle_client_msg(None, "turn_complete", &json!({ "response": "Hallo!" }));
        // Nur ein Assistant-Item (das gestreamte).
        let assistants = s.transcript.iter().filter(|i| matches!(i, TranscriptItem::Assistant(_))).count();
        assert_eq!(assistants, 1);
    }

    #[test]
    fn approval_event_opens_modal() {
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "approval_pending",
            &json!({ "id": "p1", "tool_name": "terminal_exec", "input_summary": "rm -rf /tmp/x" }),
        );
        match &s.mode {
            Mode::Approval { prompt_id, options } => {
                assert_eq!(prompt_id, "p1");
                assert_eq!(options, &["approve".to_string(), "deny".to_string(), "approve_pattern".to_string()]);
            }
            _ => panic!("erwarte Approval-Modal"),
        }
    }

    #[test]
    fn approval_number_key_answers_request() {
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "approval_pending",
            &json!({ "id": "p1", "session_id": "sess-tui-1", "tool_name": "terminal_exec" }),
        );
        let (outgoing, quit) = s.handle_key(Key::Char('2'));
        assert!(!quit);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].method, "approval.answer");
        assert_eq!(outgoing[0].params["id"], "p1");
        assert_eq!(outgoing[0].params["decision"], "deny");
        assert_eq!(outgoing[0].params["session_id"], "sess-tui-1");
        assert!(matches!(s.mode, Mode::Chat));
    }

    // ── Clarify-Modal (WP-5.1) ────────────────────────────────────────────────

    #[test]
    fn clarify_event_opens_modal() {
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "clarify_pending",
            &json!({
                "id": "c1",
                "questions": [
                    { "qid": "q0", "question": "Welche Option?", "choices": ["Alpha (Recommended)", "Beta"], "multi_select": false }
                ]
            }),
        );
        match &s.mode {
            Mode::Clarify { id, questions, current, .. } => {
                assert_eq!(id, "c1");
                assert_eq!(questions.len(), 1);
                assert_eq!(&questions[0]["question"], "Welche Option?");
                assert_eq!(*current, 0);
            }
            _ => panic!("erwarte Clarify-Modal"),
        }
    }

    #[test]
    fn clarify_number_key_answers_request() {
        // Single-Select: wählen + bestätigen → request.answer mit String-Antwort.
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "clarify_pending",
            &json!({
                "id": "c1",
                "questions": [
                    { "qid": "q0", "question": "Welche Option?", "choices": ["Alpha (Recommended)", "Beta"], "multi_select": false }
                ]
            }),
        );
        let (outgoing, quit) = s.handle_key(Key::Char('2')); // Beta wählen
        assert!(!quit);
        assert!(outgoing.is_empty()); // erst Enter sendet
        let (outgoing, _) = s.handle_key(Key::Enter);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].method, "request.answer");
        assert_eq!(outgoing[0].params["id"], "c1");
        assert_eq!(outgoing[0].params["answers"]["q0"], "Beta"); // Label bleibt unverändert (Gateway strippt)
        assert!(matches!(s.mode, Mode::Chat));

        // Multi-Select: zwei Optionen toggeln → Array-Antwort in Options-Reihenfolge.
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "clarify_pending",
            &json!({
                "id": "c2",
                "questions": [
                    { "qid": "q0", "question": "Welche Tools?", "choices": ["a (Recommended)", "b", "c"], "multi_select": true }
                ]
            }),
        );
        s.handle_key(Key::Char('1'));
        s.handle_key(Key::Char('3'));
        let (outgoing, _) = s.handle_key(Key::Enter);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].method, "request.answer");
        assert_eq!(outgoing[0].params["id"], "c2");
        assert_eq!(outgoing[0].params["answers"]["q0"], json!(["a (Recommended)", "c"]));
    }

    #[test]
    fn clarify_open_ended_text_answer() {
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "clarify_pending",
            &json!({
                "id": "c3",
                "questions": [{ "qid": "q0", "question": "Wie heißt du?" }] // choices fehlt → Open-Ended
            }),
        );
        for c in "Max".chars() {
            let (outgoing, _) = s.handle_key(Key::Char(c));
            assert!(outgoing.is_empty());
        }
        assert_eq!(s.input, "Max");
        let (outgoing, _) = s.handle_key(Key::Enter);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].method, "request.answer");
        assert_eq!(outgoing[0].params["id"], "c3");
        assert_eq!(outgoing[0].params["answers"]["q0"], "Max");
        assert!(s.input.is_empty()); // Eingabezeile nach dem Senden geleert
    }

    #[test]
    fn clarify_esc_cancels() {
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "clarify_pending",
            &json!({
                "id": "c4",
                "questions": [{ "qid": "q0", "question": "Welche Option?", "choices": ["a", "b"] }]
            }),
        );
        let (outgoing, quit) = s.handle_key(Key::Esc);
        // Wie Approval: kein RPC — das wartende Clarify-Tool löst sich über seinen
        // eigenen Timeout/Cancel-Pfad.
        assert!(outgoing.is_empty());
        assert!(!quit);
        assert!(matches!(s.mode, Mode::Chat));
    }

    #[test]
    fn clarify_advances_through_questions() {
        let mut s = TuiState::new();
        s.handle_client_msg(
            None,
            "clarify_pending",
            &json!({
                "id": "c5",
                "questions": [
                    { "qid": "q0", "question": "Erste?", "choices": ["a (Recommended)", "b"] },
                    { "qid": "q1", "question": "Zweite?" } // Open-Ended
                ]
            }),
        );
        // q0 mit Option 2 beantworten → noch kein Request, nächste Frage.
        s.handle_key(Key::Char('2'));
        let (outgoing, _) = s.handle_key(Key::Enter);
        assert!(outgoing.is_empty());
        match &s.mode {
            Mode::Clarify { current, .. } => assert_eq!(*current, 1),
            _ => panic!("erwarte noch Clarify-Modal"),
        }
        // q1 mit Freitext beantworten → request.answer mit beiden Antworten.
        for c in "Ja".chars() {
            s.handle_key(Key::Char(c));
        }
        let (outgoing, _) = s.handle_key(Key::Enter);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].method, "request.answer");
        assert_eq!(outgoing[0].params["id"], "c5");
        assert_eq!(outgoing[0].params["answers"]["q0"], "b");
        assert_eq!(outgoing[0].params["answers"]["q1"], "Ja");
        assert!(matches!(s.mode, Mode::Chat));
    }

    #[test]
    fn sessions_flow_lists_and_resumes() {
        let mut s = TuiState::new();
        // 's' öffnet Sessions + Request.
        let (outgoing, _) = s.handle_key(Key::Char('s'));
        assert_eq!(outgoing[0].method, "session.list");
        assert!(matches!(s.mode, Mode::Sessions));

        // Response füllt die Liste.
        s.pending.insert(1, "session.list".to_string());
        let _ = s.handle_client_msg(Some(1), "response", &json!({ "ok": true, "sessions": [{ "id": "abc", "title": "Test" }] }));
        assert_eq!(s.sessions.len(), 1);

        // Enter resumpt die erste Session.
        let (outgoing, _) = s.handle_key(Key::Enter);
        assert_eq!(outgoing[0].method, "session.resume");
        assert_eq!(outgoing[0].params["session_id"], "abc");
    }

    #[test]
    fn prompt_submit_response_triggers_attach() {
        let mut s = TuiState::new();
        s.pending.insert(7, "prompt.submit".to_string());
        let outgoing = s.handle_client_msg(Some(7), "response", &json!({ "status": "accepted", "session_id": "sess-42" }));
        assert_eq!(s.status.session_id, "sess-42");
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].method, "session.resume");
        assert_eq!(outgoing[0].params["session_id"], "sess-42");
    }

    #[test]
    fn session_resume_snapshot_fills_transcript() {
        let mut s = TuiState::new();
        s.pending.insert(9, "session.resume".to_string());
        let _ = s.handle_client_msg(Some(9), "response", &json!({
            "session_id": "abc",
            "messages": [
                { "role": "user", "content": "Hi" },
                { "role": "assistant", "content": "Hallo!" }
            ]
        }));
        assert!(matches!(s.transcript.last(), Some(TranscriptItem::Assistant(t)) if t == "Hallo!"));
    }

    #[test]
    fn esc_aborts_active_turn_with_known_session() {
        let mut s = TuiState::new();
        s.status.turn_active = true;
        s.status.session_id = "sess-1".to_string();
        let (outgoing, _) = s.handle_key(Key::Esc);
        assert_eq!(outgoing[0].method, "prompt.abort");
        assert_eq!(outgoing[0].params["session_id"], "sess-1");
    }

    #[test]
    fn esc_without_session_is_noop() {
        let mut s = TuiState::new();
        s.status.turn_active = true; // session_id noch unbekannt
        let (outgoing, _) = s.handle_key(Key::Esc);
        assert!(outgoing.is_empty());
    }

    #[test]
    fn esc_during_idle_does_nothing() {
        let mut s = TuiState::new();
        let (outgoing, quit) = s.handle_key(Key::Esc);
        assert!(outgoing.is_empty());
        assert!(!quit);
    }

    #[test]
    fn typing_and_backspace_edit_input() {
        let mut s = TuiState::new();
        for c in "hi".chars() {
            s.handle_key(Key::Char(c));
        }
        s.handle_key(Key::Backspace);
        assert_eq!(s.input, "h");
    }

    #[test]
    fn response_for_unknown_id_is_harmless() {
        let mut s = TuiState::new();
        let initial_transcript_len = s.transcript.len();
        let outgoing = s.handle_client_msg(Some(999), "response", &json!({}));
        assert!(outgoing.is_empty());
        assert!(matches!(s.mode, Mode::Chat));
        assert!(s.pending.is_empty());
        assert_eq!(s.transcript.len(), initial_transcript_len);
        assert!(s.sessions.is_empty());
        assert!(!s.status.turn_active);
    }

    #[test]
    fn paste_inserts_multiline_text_into_input() {
        let mut s = TuiState::new();
        s.handle_key(Key::Paste("erste Zeile\nzweite Zeile".to_string()));
        assert_eq!(s.input, "erste Zeile\nzweite Zeile");
        // Enter sendet den kompletten (getrimmten) Text.
        let (outgoing, _) = s.handle_key(Key::Enter);
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].params["text"], "erste Zeile\nzweite Zeile");
    }

    #[test]
    fn letter_s_types_when_input_nonempty() {
        let mut s = TuiState::new();
        s.handle_key(Key::Char('H'));
        s.handle_key(Key::Char('s'));
        assert_eq!(s.input, "Hs");
        assert!(matches!(s.mode, Mode::Chat));
    }

    #[test]
    fn letter_s_opens_sessions_only_when_idle_and_empty() {
        let mut s = TuiState::new();
        let (outgoing, _) = s.handle_key(Key::Char('s'));
        assert_eq!(outgoing[0].method, "session.list");
        // Während eines laufenden Turns: 's' ist nur ein Zeichen.
        let mut t = TuiState::new();
        t.status.turn_active = true;
        t.handle_key(Key::Char('s'));
        assert_eq!(t.input, "s");
    }

    #[test]
    fn unicode_umlauts_are_typed_in_chat_and_clarify() {
        let mut s = TuiState::new();
        for ch in ['ü', 'ä', 'ö', 'ß', ' '] {
            s.handle_key(Key::Char(ch));
        }
        assert_eq!(s.input, "üäöß ");

        s.input.clear();
        s.mode = Mode::Clarify {
            id: "c1".into(),
            questions: vec![serde_json::json!({ "id": "q1", "question": "Name?" })],
            current: 0,
            selected: vec![],
            answers: serde_json::Map::new(),
        };
        for ch in ['H', 'ä', 'l', 'l', 'o'] {
            s.handle_key(Key::Char(ch));
        }
        assert_eq!(s.input, "Hällo");
    }

    #[test]
    fn scroll_up_down_and_reset_on_submit() {
        let mut s = TuiState::new();
        s.handle_key(Key::PageUp);
        assert_eq!(s.scroll_offset, 5);
        s.handle_key(Key::PageDown);
        assert_eq!(s.scroll_offset, 0);
        s.scroll_up(12);
        assert_eq!(s.scroll_offset, 12);
        let req = s.submit_prompt("Hallo");
        assert!(req.is_some());
        assert_eq!(s.scroll_offset, 0);
    }

    #[test]
    fn session_filter_narrows_and_selects_match() {
        let mut s = TuiState::new();
        let (out, _) = s.handle_key(Key::Char('s'));
        assert_eq!(out[0].method, "session.list");
        s.handle_client_msg(
            Some(1),
            "response",
            &serde_json::json!({ "sessions": [
                { "id": "alpha", "title": "Rust Build" },
                { "id": "beta", "title": "Python Cleanup" }
            ]}),
        );
        s.pending.insert(2, "session.list".into());
        s.handle_client_msg(
            Some(2),
            "response",
            &serde_json::json!({ "sessions": [
                { "id": "alpha", "title": "Rust Build" },
                { "id": "beta", "title": "Python Cleanup" }
            ]}),
        );
        s.handle_key(Key::Char('p'));
        s.handle_key(Key::Char('y'));
        assert_eq!(s.session_filter, "py");
        assert_eq!(s.filtered_sessions().len(), 1);
        let (out, _) = s.handle_key(Key::Enter);
        assert_eq!(out[0].method, "session.resume");
        assert_eq!(out[0].params["session_id"], "beta");
    }

    #[test]
    fn model_picker_and_skills_overlays_work_and_emit_rpc() {
        let mut s = TuiState::new();
        let (out, _) = s.handle_key(Key::Char('m'));
        assert_eq!(out[0].method, "model.options");
        assert!(matches!(s.mode, Mode::ModelPicker { .. }));
        s.pending.insert(10, "model.options".into());
        s.handle_client_msg(
            Some(10),
            "response",
            &serde_json::json!({
                "ok": true,
                "provider": "lmstudio",
                "model": "qwen3-old",
                "options": [
                    { "id": "qwen3-old", "label": "Primary", "provider": "lmstudio" },
                    { "id": "qwen3-new", "label": "Fast", "provider": "lmstudio" }
                ],
                "known_providers": ["lmstudio", "openai"]
            }),
        );
        s.handle_key(Key::Down);
        let (set_req, _) = s.handle_key(Key::Enter);
        assert_eq!(set_req[0].method, "model.set");
        assert_eq!(set_req[0].params["model"], "qwen3-new");
        assert!(matches!(s.mode, Mode::Chat));

        // Slash-Command /skills öffnet Skills/Tools-Overlay
        for ch in "/skills".chars() {
            s.handle_key(Key::Char(ch));
        }
        let (skills_req, _) = s.handle_key(Key::Enter);
        assert_eq!(skills_req.len(), 2);
        assert_eq!(skills_req[0].method, "skills.list");
        assert_eq!(skills_req[1].method, "tools.status");
        assert!(matches!(s.mode, Mode::SkillsStatus { .. }));
        s.handle_key(Key::Esc);
        assert!(matches!(s.mode, Mode::Chat));
    }

    #[test]
    fn followup_prompt_preserves_session_id() {
        let mut s = TuiState::new();
        let first = s.submit_prompt("Erster Prompt").unwrap();
        assert_eq!(first.params["session_id"], serde_json::Value::Null);
        s.status.session_id = "sess-42".into();
        let second = s.submit_prompt("Zweiter Prompt").unwrap();
        assert_eq!(second.params["session_id"], serde_json::json!("sess-42"));
    }

    #[test]
    fn openrpc_canonical_events_update_state_identically() {
        let mut s = TuiState::new();
        s.sessions.push(crate::state::SessionInfo {
            id: "sess-rpc".into(),
            title: "Alt".into(),
            updated_at: None,
        });

        s.handle_client_msg(
            None,
            "message.start",
            &serde_json::json!({ "session_id": "sess-rpc" }),
        );
        assert!(s.status.turn_active);
        assert_eq!(s.status.session_id, "sess-rpc");

        s.handle_client_msg(
            None,
            "message.delta",
            &serde_json::json!({ "text": "Hallo " }),
        );
        s.handle_client_msg(
            None,
            "message.delta",
            &serde_json::json!({ "text": "OpenRPC" }),
        );
        s.handle_client_msg(
            None,
            "tool.start",
            &serde_json::json!({ "name": "terminal", "args_text": "ls -la" }),
        );
        s.handle_client_msg(
            None,
            "tool.complete",
            &serde_json::json!({ "summary": "3 files" }),
        );
        s.handle_client_msg(
            None,
            "message.complete",
            &serde_json::json!({ "text": "Ignoriertes Duplikat" }),
        );
        assert!(!s.status.turn_active);

        s.handle_client_msg(
            None,
            "session.title",
            &serde_json::json!({ "session_id": "sess-rpc", "title": "Umbenannt" }),
        );
        assert_eq!(s.sessions[0].title, "Umbenannt");

        s.handle_client_msg(
            None,
            "error",
            &serde_json::json!({ "message": "Timeout" }),
        );

        assert!(s.transcript.iter().any(|item| matches!(
            item,
            crate::state::TranscriptItem::Assistant(txt) if txt == "Hallo OpenRPC"
        )));
        assert!(s.transcript.iter().any(|item| matches!(
            item,
            crate::state::TranscriptItem::ToolCall { name, args, output }
                if name == "terminal" && args == "ls -la" && output.as_deref() == Some("3 files")
        )));
        assert!(s.transcript.iter().any(|item| matches!(
            item,
            crate::state::TranscriptItem::System(msg) if msg.contains("Timeout")
        )));
    }
}
