//! WP-5.1: Gateway-WS-Client (JSON-RPC 2.0 über /api/ws).
//!
//! Thin Client ohne UI-Kopplung: `send_request` liefert die Request-ID,
//! `next_message` liefert die nächste eingehende Nachricht (Response oder
//! Event-Notification) — so kann der App-Loop beides in einem select! verwalten.

use anyhow::{Context, Result};
use futures_util::stream::SplitStream;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// Prozentkodiert einen einzelnen URL-Query-Wert nach RFC 3986 (unreserved: `A-Za-z0-9-._~`).
pub fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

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
    ws_rx: SplitStream<WebSocketStream<MaybeTlsStream<TcpStream>>>,
    outbound_tx: Option<mpsc::UnboundedSender<WsMsg>>,
    writer_task: Option<JoinHandle<()>>,
    next_id: u64,
}

impl GatewayClient {
    /// Schreibt http(s):// zu ws(s):// um und ergänzt ggf. `/api/ws` VOR `?query` (ohne Token-Anhang).
    pub fn build_ws_endpoint_url(url: &str) -> String {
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
        ws_url
    }

    /// Schreibt http(s):// zu ws(s):// um, ergänzt ggf. `/api/ws` VOR `?query` und hängt
    /// bei Bedarf ein prozentkodiertes Token an.
    pub fn build_ws_url(url: &str, token_override: Option<&str>) -> String {
        let mut ws_url = Self::build_ws_endpoint_url(url);
        let tok_opt = token_override
            .map(str::to_string)
            .or_else(|| std::env::var("HERMES_GATEWAY_TOKEN").ok());
        if let Some(token) = tok_opt {
            let token = token.trim();
            if !token.is_empty() && !ws_url.contains("token=") {
                let sep = if ws_url.contains('?') { '&' } else { '?' };
                ws_url.push(sep);
                ws_url.push_str("token=");
                ws_url.push_str(&percent_encode_query_component(token));
            }
        }
        ws_url
    }

    /// Verbindet mit `url` (http(s):// wird zu ws(s):// umgeschrieben).
    /// `HERMES_GATEWAY_TOKEN` wird primär als `Authorization: Bearer <token>` im Handshake gesendet.
    pub async fn connect(url: &str) -> Result<Self> {
        let env_token = std::env::var("HERMES_GATEWAY_TOKEN").ok();
        Self::connect_with_token(url, env_token.as_deref()).await
    }

    /// Verbindet mit `url` und optionalem API-Token (`Authorization: Bearer <token>`, Fallback: Query).
    pub async fn connect_with_token(url: &str, token: Option<&str>) -> Result<Self> {
        let clean_token = token.map(str::trim).filter(|t| !t.is_empty());
        let ws_url = Self::build_ws_endpoint_url(url);
        let req = if let Some(tok) = clean_token {
            if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {tok}")) {
                let mut r = ws_url
                    .as_str()
                    .into_client_request()
                    .with_context(|| "Ungültige Gateway-WS-URL")?;
                r.headers_mut().insert(AUTHORIZATION, hv);
                r
            } else {
                let fallback_url = Self::build_ws_url(url, Some(tok));
                fallback_url
                    .as_str()
                    .into_client_request()
                    .with_context(|| "Ungültige Gateway-WS-URL")?
            }
        } else {
            ws_url
                .as_str()
                .into_client_request()
                .with_context(|| "Ungültige Gateway-WS-URL")?
        };

        let (stream, _resp) = tokio_tungstenite::connect_async(req)
            .await
            .with_context(|| "Gateway-WS nicht erreichbar")?;
        let (mut ws_sink, ws_rx) = stream.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<WsMsg>();
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                let is_close = matches!(frame, WsMsg::Close(_));
                if ws_sink.send(frame).await.is_err() {
                    break;
                }
                if is_close {
                    let _ = ws_sink.close().await;
                    break;
                }
            }
        });

        Ok(Self {
            ws_rx,
            outbound_tx: Some(tx),
            writer_task: Some(writer_task),
            next_id: 1,
        })
    }

    /// Reiht einen JSON-RPC-Request verlustfrei in die asynchrone Sende-Queue ein und liefert die ID.
    pub fn send_request(&mut self, method: &str, params: Value) -> Result<u64> {
        let tx = self
            .outbound_tx
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("WebSocket-Verbindung bereits geschlossen"))?;
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        tx.send(WsMsg::Text(msg.to_string().into()))
            .map_err(|_| anyhow::anyhow!("WebSocket-Sendekanal geschlossen"))?;
        Ok(id)
    }

    /// Liefert die nächste eingehende Nachricht; `None` bei geschlossener Verbindung.
    pub async fn next_message(&mut self) -> Option<ClientMsg> {
        loop {
            let msg = self.ws_rx.next().await?;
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
                    if let Some(tx) = &self.outbound_tx {
                        if tx.send(WsMsg::Pong(payload)).is_err() {
                            return None;
                        }
                    } else {
                        return None;
                    }
                }
                Ok(WsMsg::Pong(_)) | Ok(WsMsg::Binary(_)) | Ok(WsMsg::Frame(_)) => continue,
                Ok(WsMsg::Close(_)) | Err(_) => return None,
            }
        }
    }

    /// Schließt die Verbindung sauber und wartet auf das Leeren der Sende-Queue.
    pub async fn close(&mut self) {
        if let Some(tx) = self.outbound_tx.take() {
            let _ = tx.send(WsMsg::Close(None));
            drop(tx);
        }
        if let Some(handle) = self.writer_task.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        }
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
        assert_eq!(
            GatewayClient::build_ws_url(
                "https://example.org:8443?profile=prod",
                Some("a&b=c#d+e%20")
            ),
            "wss://example.org:8443/api/ws?profile=prod&token=a%26b%3Dc%23d%2Be%2520"
        );
    }

    #[tokio::test]
    async fn connect_with_token_sends_bearer_header_and_burst_requests_never_drop() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request as HsReq, Response as HsResp};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hdr_tx, hdr_rx) = tokio::sync::oneshot::channel::<(Option<String>, String)>();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut hdr_tx = Some(hdr_tx);
            #[allow(clippy::result_large_err)]
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, |req: &HsReq, resp: HsResp| {
                let auth = req
                    .headers()
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let uri = req.uri().to_string();
                if let Some(tx) = hdr_tx.take() {
                    let _ = tx.send((auth, uri));
                }
                Ok(resp)
            })
            .await
            .unwrap();

            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    WsMsg::Text(t) => {
                        let v: Value = serde_json::from_str(&t).unwrap();
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": v["id"],
                            "result": { "seq": v["params"]["seq"] }
                        });
                        ws.send(WsMsg::Text(reply.to_string().into())).await.unwrap();
                    }
                    WsMsg::Close(_) => break,
                    _ => {}
                }
            }
        });

        let mut client = GatewayClient::connect_with_token(
            &format!("http://{addr}?profile=work"),
            Some("s3cr3t&tok#1+2=ok"),
        )
        .await
        .unwrap();

        let (seen_auth, seen_uri) = hdr_rx.await.unwrap();
        assert_eq!(seen_auth.as_deref(), Some("Bearer s3cr3t&tok#1+2=ok"));
        assert_eq!(seen_uri, "/api/ws?profile=work");

        // H-3: Fire 40 back-to-back requests synchronously BEFORE awaiting next_message() — zero drops!
        for seq in 1..=40u64 {
            let rid = client
                .send_request("echo.burst", json!({ "seq": seq }))
                .unwrap();
            assert_eq!(rid, seq);
        }
        for seq in 1..=40u64 {
            match client.next_message().await.expect("expected burst response") {
                ClientMsg::Response { id, result } => {
                    assert_eq!(id, seq);
                    assert_eq!(result.unwrap()["seq"], json!(seq));
                }
                other => panic!("unexpected message: {other:?}"),
            }
        }

        client.close().await;
        let _ = server.await;
    }
}
