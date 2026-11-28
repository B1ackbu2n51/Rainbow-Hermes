//! WP-5.1: Client-Roundtrip gegen einen in-process Mock-Gateway-WS — verifiziert
//! Request/Response-ID-Matching und Event-Delivery der `GatewayClient`.

use futures_util::{SinkExt, StreamExt};
use hermes_tui::client::{ClientMsg, GatewayClient};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message as WsMsg;

/// Mock-Gateway: akzeptiert eine Verbindung, antwortet auf den ersten Request mit der
/// gleichen ID und pusht danach ein `assistant_delta`-Event (Notification ohne ID).
#[tokio::test]
async fn client_roundtrip_request_response_and_event() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        loop {
            let Some(Ok(msg)) = ws.next().await else { break };
            let WsMsg::Text(text) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
            // Request? (hat method + id) → Response mit gleicher ID.
            if v.get("method").is_some() && v.get("id").is_some() {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": v["id"],
                    "result": { "ok": true, "echo_method": v["method"] }
                });
                ws.send(WsMsg::Text(resp.to_string().into())).await.unwrap();
                // Event-Notification (Gateway-Konvention: params = { type, payload }).
                let ev = json!({
                    "jsonrpc": "2.0",
                    "method": "event",
                    "params": { "type": "assistant_delta", "payload": { "delta": "Hallo" } }
                });
                ws.send(WsMsg::Text(ev.to_string().into())).await.unwrap();
            }
        }
    });

    let mut client = GatewayClient::connect(&format!("ws://{addr}"))
        .await
        .expect("Mock-WS muss erreichbar sein");
    let id = client
        .send_request("prompt.submit", json!({ "text": "Hallo" }))
        .unwrap();
    assert_eq!(id, 1, "erste Request-ID ist 1");

    // Response mit der gleichen ID (ID-Matching).
    match client.next_message().await.expect("Verbindung geschlossen") {
        ClientMsg::Response { id: rid, result } => {
            assert_eq!(rid, id, "Response-ID muss zur Request-ID passen");
            let v = result.expect("Response ohne Fehler erwartet");
            assert_eq!(v["ok"], true);
            assert_eq!(v["echo_method"], "prompt.submit", "falsche Response zugestellt?");
        }
        other => panic!("erwarte Response, bekommen: {other:?}"),
    }

    // Event-Delivery: assistant_delta-Notification.
    match client.next_message().await.expect("Verbindung geschlossen") {
        ClientMsg::Event { event_type, payload } => {
            assert_eq!(event_type, "assistant_delta");
            assert_eq!(payload["delta"], "Hallo");
        }
        other => panic!("erwarte Event, bekommen: {other:?}"),
    }

    client.close().await;
    let _ = server.await;
}
