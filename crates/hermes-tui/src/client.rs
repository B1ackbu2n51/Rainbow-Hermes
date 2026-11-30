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
    /// Schreibt http(s):// zu ws(s):// um, ergänzt ggf. `/api/ws` VOR `?query` und hängt
    /// bei Bedarf `HERMES_GATEWAY_TOKEN` an.
    pub fn build_ws_url(url: &str, token_override: Option<&str>) -> String {
        let mut ws_url = if let Some(rest) = url.trim().strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = url.trim().strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            url.trim().to_string()
        };
        // Path `/api/ws` vor evtl. bestehender Query (`?profile=work`) einsetzen!
        let scheme_end = ws_url.find("://").map(|i| i + 3).unwrap_or(0);
        let (head_and_path, query) = match ws_url[scheme_end..].find('?') {
            Some(q) => (&ws_url[..scheme_end + q], Some(&ws_url[scheme_end + q..])),
            None => (ws_url.as_str(), None),
        };
        if !head_and_path[scheme_end..].contains('/') {
            let new_url = match query {
                Some(q) => format!("{head_and_path}/api/ws{q}"),
                None => format!("{head_and_path}/api/ws"),
            };
            ws_url = new_url;
        }
        let tok_opt = token_override
            .map(str::to_string)
            .or_else(|| std::env::var("HERMES_GATEWAY_TOKEN").ok());
        if let Some(token) = tok_opt {
            let token = token.trim();
            if !token.is_empty() && !ws_url.contains("token=") {
                let sep = if ws_url.contains('?') { '&' } else { '?' };
                ws_url.push(sep);
                ws_url.push_str("token=");
                ws_url.push_str(token);
            }
        }
        ws_url
    }

    /// Verbindet mit `url` (http(s):// wird zu ws(s):// umgeschrieben).
    /// Ohne Pfad wird der Gateway-JSON-RPC-Endpunkt `/api/ws` angenommen.
    pub async fn connect(url: &str) -> Result<Self> {
        let ws_url = Self::build_ws_url(url, None);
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
        if let Some(Err(e)) = self.ws.send(WsMsg::Text(msg.to_string().into())).now_or_never() {
            return Err(anyhow::anyhow!("WebSocket send fehlgeschlagen: {e}"));
        }
        Ok(id)
    }

    /// Liefert die nächste eingehende Nachricht; `None` bei geschlossener Verbindung.
    pub async fn next_message(&mut self) -> Option<ClientMsg> {
        loop {
            let msg = self.ws.next().await?;
            match msg {
                Ok(WsMsg::Text(text)) => {
                    let text = text.to_string(); // Utf8Bytes → String (serialisierbar)
                    let Ok(v) = serde_json::from_str::<Value>(&text) else {
                        return Some(ClientMsg::Event {
                            event_type: "raw".into(),
                            payload: json!({ "text": text }),
                        });
                    };

                    // Response? (hat id + result/error, kein method)
                    if v.get("id").is_some() && v.get("method").is_none() {
                        let id = v["id"].as_u64().unwrap_or(0);
                        let result = if v.get("error").is_some() {
                            Err(v["error"]["message"]
                                .as_str()
                                .unwrap_or("unbekannter Fehler")
                                .to_string())
                        } else {
                            Ok(v.get("result").cloned().unwrap_or(Value::Null))
                        };
                        return Some(ClientMsg::Response { id, result });
                    }

                    // Event-Notification: params = { type, payload } (Gateway-Konvention)
                    let event_type = v["params"]["type"]
                        .as_str()
                        .unwrap_or("unknown")
                        .to_string();
                    let payload = v
                        .get("params")
                        .and_then(|p| p.get("payload"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    return Some(ClientMsg::Event { event_type, payload });
                }
                Ok(WsMsg::Ping(payload)) => {
                    if self.ws.send(WsMsg::Pong(payload)).await.is_err() {
                        return None;
                    }
                }
                Ok(WsMsg::Pong(_)) | Ok(WsMsg::Binary(_)) | Ok(WsMsg::Frame(_)) => continue,
                Ok(WsMsg::Close(_)) | Err(_) => return None,
            }
        }
    }

    /// Schließt die Verbindung sauber.
    pub async fn close(&mut self) {
        let _ = self.ws.send(WsMsg::Close(None)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ws_url_preserves_query_and_appends_token() {
        assert_eq!(
            GatewayClient::build_ws_url("http://127.0.0.1:8808?profile=work", None),
            "ws://127.0.0.1:8808/api/ws?profile=work"
        );
        assert_eq!(
            GatewayClient::build_ws_url("https://example.org:8443?profile=prod", Some("sec-1")),
            "wss://example.org:8443/api/ws?profile=prod&token=sec-1"
        );
        assert_eq!(
            GatewayClient::build_ws_url("ws://127.0.0.1:9000/api/ws?profile=p1", None),
            "ws://127.0.0.1:9000/api/ws?profile=p1"
        );
        assert_eq!(
            GatewayClient::build_ws_url("http://127.0.0.1:8808/api/ws", Some("tok")),
            "ws://127.0.0.1:8808/api/ws?token=tok"
        );
    }
}
