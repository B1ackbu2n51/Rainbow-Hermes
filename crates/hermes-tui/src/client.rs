//! WP-5.1: Gateway-WS-Client (JSON-RPC 2.0 über /api/ws).
//!
//! Thin Client ohne UI-Kopplung: `send_request` liefert die Request-ID,
//! `next_message` liefert die nächste eingehende Nachricht (Response oder
//! Event-Notification) — so kann der App-Loop beides in einem select! verwalten.

use anyhow::{Context, Result};
use futures_util::{FutureExt, SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio::net::TcpStream;

/// Eine eingehende WS-Nachricht aus Sicht des Clients.
#[derive(Debug)]
pub enum ClientMsg {
    /// Antwort auf einen eigenen Request (id → Result).
    Response { id: u64, result: Result<Value, String> },
    /// Event-Notification vom Gateway (`type` + `payload`).
    Event { event_type: String, payload: Value },
}

/// JSON-RPC 2.0-Client für das Hermes-Gateway (ws://…/api/ws).
pub struct GatewayClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
}

impl GatewayClient {
    /// Verbindet mit `url` (http(s):// wird zu ws(s):// umgeschrieben).
    /// Ohne Pfad wird der Gateway-JSON-RPC-Endpunkt `/api/ws` angenommen.
    pub async fn connect(url: &str) -> Result<Self> {
        let mut ws_url = if let Some(rest) = url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            url.to_string()
        };
        // Bare host:port → JSON-RPC-Endpunkt ergänzen.
        let rest = ws_url.split_once("//").map(|(_, r)| r).unwrap_or(&ws_url);
        if !rest.contains('/') {
            ws_url.push_str("/api/ws");
        }
        if let Ok(token) = std::env::var("HERMES_GATEWAY_TOKEN") {
            let token = token.trim();
            if !token.is_empty() && !ws_url.contains("token=") {
                let sep = if ws_url.contains('?') { '&' } else { '?' };
                ws_url.push(sep);
                ws_url.push_str("token=");
                ws_url.push_str(token);
            }
        }
        let (stream, _resp) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .with_context(|| format!("Gateway-WS nicht erreichbar: {url}"))?;
        Ok(Self { ws: stream, next_id: 1 })
    }

    /// Sendet einen Request und liefert die ID für das Response-Routing.
    pub fn send_request(&mut self, method: &str, params: Value) -> Result<u64> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        // Fire-and-forget: Schreibfehler werden beim nächsten next_message sichtbar.
        let _ = self.ws.send(WsMsg::Text(msg.to_string().into())).now_or_never();
        Ok(id)
    }

    /// Liefert die nächste eingehende Nachricht; `None` bei geschlossener Verbindung.
    pub async fn next_message(&mut self) -> Option<ClientMsg> {
        let msg = self.ws.next().await?;
        let Ok(WsMsg::Text(text)) = msg else { return None };
        let text = text.to_string(); // Utf8Bytes → String (serialisierbar)
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return Some(ClientMsg::Event { event_type: "raw".into(), payload: json!({ "text": text }) }) };

        // Response? (hat id + result/error, kein method)
        if v.get("id").is_some() && !v.get("method").is_some() {
            let id = v["id"].as_u64().unwrap_or(0);
            let result = if v.get("error").is_some() {
                Err(v["error"]["message"].as_str().unwrap_or("unbekannter Fehler").to_string())
            } else {
                Ok(v.get("result").cloned().unwrap_or(Value::Null))
            };
            return Some(ClientMsg::Response { id, result });
        }

        // Event-Notification: params = { type, payload } (Gateway-Konvention)
        let event_type = v["params"]["type"].as_str().unwrap_or("unknown").to_string();
        let payload = v.get("params")
            .and_then(|p| p.get("payload"))
            .cloned()
            .unwrap_or(Value::Null);
        Some(ClientMsg::Event { event_type, payload })
    }

    /// Schließt die Verbindung sauber.
    pub async fn close(&mut self) {
        let _ = self.ws.send(WsMsg::Close(None)).await;
    }
}
