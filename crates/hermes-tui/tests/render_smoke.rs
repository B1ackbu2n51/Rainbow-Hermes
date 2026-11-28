//! WP-5.1: Render-Smoke via ratatui TestBackend — jeder Mode rendert ohne Panic und
//! liefert die erwarteten Schlüssel-Inhalte im Buffer.

use hermes_tui::render;
use hermes_tui::state::{Key, ModelOption, Mode, SessionInfo, SkillEntry, TuiState, TranscriptItem};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::json;

/// Rendert den State in einen TestBackend-Buffer und liefert die Zellinhalte als String.
fn render_to_string(state: &TuiState) -> String {
    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render::render(state, f)).unwrap();
    terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect()
}

#[test]
fn chat_mode_renders_transcript_with_tool_call() {
    let mut s = TuiState::new();
    s.transcript.push(TranscriptItem::User("Hallo Welt".into()));
    s.transcript.push(TranscriptItem::Assistant("Hi! Ich helfe dir.".into()));
    s.transcript.push(TranscriptItem::ToolCall {
        name: "terminal_exec".into(),
        args: "ls -la".into(),
        output: Some("ok".into()),
    });

    let buf = render_to_string(&s);
    assert!(buf.contains("Du > Hallo Welt"), "'Du >'-Präfix fehlt:\n{buf}");
    assert!(buf.contains("terminal_exec"), "Tool-Call-Name fehlt:\n{buf}");
    assert!(buf.contains("Status"), "Statuszeile fehlt:\n{buf}");
}

#[test]
fn approval_mode_renders_modal() {
    let mut s = TuiState::new();
    s.handle_client_msg(
        None,
        "approval_pending",
        &json!({ "id": "p1", "tool_name": "terminal_exec" }),
    );

    let buf = render_to_string(&s);
    assert!(buf.contains("Approval"), "Approval-Modal fehlt:\n{buf}");
    assert!(buf.contains("approve"), "Option 'approve' fehlt:\n{buf}");
}

#[test]
fn clarify_mode_renders_question_and_choices() {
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

    let buf = render_to_string(&s);
    assert!(buf.contains("Clarify"), "Clarify-Modal fehlt:\n{buf}");
    assert!(buf.contains("Welche Option?"), "Fragetext fehlt:\n{buf}");
    assert!(
        buf.contains("(Recommended)"),
        "Recommended-Marker muss unverändert aus den Wire-Daten stammen:\n{buf}"
    );

    // Auswahl rendert ohne Panic (Highlight-Zeile).
    s.handle_key(Key::Char('1'));
    let buf = render_to_string(&s);
    assert!(buf.contains("Alpha"), "gewählte Option fehlt:\n{buf}");
}

#[test]
fn clarify_mode_renders_multi_select_checkboxes() {
    let mut s = TuiState::new();
    s.handle_client_msg(
        None,
        "clarify_pending",
        &json!({
            "id": "c2",
            "questions": [
                { "qid": "q0", "question": "Welche Tools?", "choices": ["a (Recommended)", "b"], "multi_select": true }
            ]
        }),
    );
    s.handle_key(Key::Char('1'));

    let buf = render_to_string(&s);
    assert!(buf.contains("[x]"), "angehakte Checkbox fehlt:\n{buf}");
    assert!(buf.contains("[ ]"), "leere Checkbox fehlt:\n{buf}");
}

#[test]
fn model_picker_and_skills_overlays_render_without_panic() {
    let mut s = TuiState::new();
    s.mode = Mode::ModelPicker {
        options: vec![ModelOption {
            id: "qwen3-coder".into(),
            label: "Primary".into(),
            provider: "lmstudio".into(),
        }],
        cursor: 0,
        filter: String::new(),
    };
    let buf = render_to_string(&s);
    assert!(buf.contains("Modell wechseln"), "ModelPicker-Header fehlt:\n{buf}");
    assert!(buf.contains("qwen3-coder"), "Modellname fehlt:\n{buf}");

    s.mode = Mode::SkillsStatus {
        skills: vec![SkillEntry {
            name: "rust-audit".into(),
            description: "Code review".into(),
            enabled: true,
        }],
        toolsets: vec![("filesystem".into(), true), ("web".into(), false)],
        cursor: 0,
    };
    let buf2 = render_to_string(&s);
    assert!(buf2.contains("Skills & Toolsets"), "Skills-Header fehlt:\n{buf2}");
    assert!(buf2.contains("filesystem"), "Toolset fehlt:\n{buf2}");
    assert!(buf2.contains("rust-audit"), "Skill fehlt:\n{buf2}");
}

#[test]
fn sessions_mode_renders_list() {
    let mut s = TuiState::new();
    s.mode = hermes_tui::state::Mode::Sessions;
    s.sessions.push(SessionInfo {
        id: "abc".into(),
        title: "Test-Session".into(),
        updated_at: None,
    });

    let buf = render_to_string(&s);
    assert!(buf.contains("Sessions"), "Sessions-Ansicht fehlt:\n{buf}");
    assert!(buf.contains("Test-Session"), "Session-Titel fehlt:\n{buf}");
}
