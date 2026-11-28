//! WP-5.1: E2E gegen echtes Gateway + MockProvider (hermes-testkit) —
//! prompt.submit → gestreamte Deltas landen im TUI-Transkript, kein Fehler.

use anyhow::{Context, Result};
use hermes_testkit::{GatewayRig, MockProvider};
use hermes_tui::client::{ClientMsg, GatewayClient};
use hermes_tui::state::{TuiState, TranscriptItem};
use serde_json::json;

#[tokio::test]
async fn e2e_prompt_submit_streams_assistant_text() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(50), async {
        // Mock-Provider mit skriptetem SSE-Stream (zwei Content-Deltas).
        let mock = MockProvider::new()
            .chat_stream(vec![
                json!({ "index": 0, "delta": { "role": "assistant", "content": "" }, "finish_reason": null }),
                json!({ "index": 0, "delta": { "content": "Hallo " }, "finish_reason": null }),
                json!({ "index": 0, "delta": { "content": "Welt" }, "finish_reason": "stop" }),
            ])
            .start()
            .await?;

        let handle = GatewayRig::start().await?;
        // Agent auf den Mock-Provider zeigen (wie in api_parity_routes.rs).
        handle.db.set_config("model.provider", "mock")?;
        handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
        handle.db.set_config("model", "mock-model")?;

        // TUI-Client gegen das echte Gateway (/api/ws).
        let mut client = GatewayClient::connect(&handle.base_url)
            .await
            .context("TuiClient muss sich mit dem Gateway verbinden können")?;
        let mut state = TuiState::new();
        state.status.connected = true;

        // Session anlegen + attach VOR dem Submit — so verpasst die Verbindung kein
        // Event (der Mock antwortet sofort) und es entsteht keine Doppel-Attachment.
        const SID: &str = "e2e-tui-session";
        let rid = client.send_request("session.create", json!({ "id": SID }))?;
        state.pending.insert(rid, "session.create".to_string());
        let rid = client.send_request("session.resume", json!({ "session_id": SID }))?;
        state.pending.insert(rid, "session.resume".to_string());

        // Prompt senden (bewusst NICHT in state.pending — sonst würde die State nach
        // dem Response erneut session.resume senden → doppelte Attachment).
        let id = client.send_request("prompt.submit", json!({ "session_id": SID, "text": "Hallo" }))?;
        assert_eq!(id, 3);

        // Events sammeln, bis der Turn abgeschlossen ist (Routing wie in app.rs).
        // Die Schleife endet nur über turn_complete oder einen Bail (geschlossene WS).
        loop {
            let Some(msg) = client.next_message().await else {
                anyhow::bail!("WS-Verbindung geschlossen, bevor der Turn fertig war");
            };
            match msg {
                ClientMsg::Response { id: rid, result } => match result {
                    Ok(v) => {
                        for req in state.handle_client_msg(Some(rid), "response", &v) {
                            if let Ok(nid) = client.send_request(&req.method, req.params) {
                                state.pending.insert(nid, req.method);
                            }
                        }
                    }
                    Err(_) => {
                        // Request-Fehler — für diesen Test irrelevant.
                        state.pending.remove(&rid);
                    }
                },
                ClientMsg::Event { event_type, payload } => {
                    for req in state.handle_client_msg(None, &event_type, &payload) {
                        if let Ok(nid) = client.send_request(&req.method, req.params) {
                            state.pending.insert(nid, req.method);
                        }
                    }
                    if event_type == "turn_complete" || event_type == "turn_error" {
                        break; // turn_error → die Assertions unten schlagen dann fehl
                    }
                }
            }
        }

        assert!(!state.status.turn_active, "Turn muss nach Abschluss inaktiv sein");
        assert_eq!(state.status.session_id, SID, "Session-ID aus turn_started erwartet");

        // Gestreamte Deltas zu einem Assistant-Text zusammengebaut.
        let text: String = state
            .transcript
            .iter()
            .filter_map(|i| match i {
                TranscriptItem::Assistant(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            text.contains("Hallo Welt"),
            "gestreamter Text 'Hallo Welt' im Transkript erwartet, bekommen: {text:?}"
        );

        // Kein Fehler (turn_error würde eine 'Fehler:'-Systemzeile erzeugen).
        let has_error = state.transcript.iter().any(|i| matches!(i, TranscriptItem::System(t) if t.starts_with("Fehler")));
        assert!(!has_error, "kein Fehler im Transkript erwartet");

        client.close().await;
        handle.shutdown().await?;
        mock.shutdown().await?;
        Ok(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("E2E-Test timed out (Hang?)"))??;
    Ok(())
}
