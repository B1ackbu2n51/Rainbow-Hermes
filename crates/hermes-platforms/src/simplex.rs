//! Nativer SimpleX-Chat-Adapter (WebSocket-JSON-Protokoll zu `simplex-chat`).
//!
//! Config-Keys: `simplex.enabled`, `simplex.ws_url` (z. B. `ws://127.0.0.1:5225`),
//! `simplex.allowed_users` / `simplex.allowed_senders`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{RwLock, mpsc};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

use crate::{PlatformAdapter, PlatformMessage};

pub struct SimplexAdapter {
    ws_url: String,
    allowed_senders: Vec<String>,
    outbound_tx: RwLock<Option<mpsc::UnboundedSender<String>>>,
}

impl SimplexAdapter {
    pub fn new(ws_url: &str) -> Self {
        Self {
            ws_url: ws_url.trim().to_string(),
            allowed_senders: Vec::new(),
            outbound_tx: RwLock::new(None),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Prüft SimpleX-Ziel-ID auf Kommando-/CRLF-Injektion (z. B. `contact:123` oder `group:45`).
    pub fn validate_target_ref(chat_id: &str) -> Result<String, String> {
        let trimmed = chat_id.strip_prefix("simplex:").unwrap_or(chat_id).trim();
        if trimmed.is_empty()
            || trimmed.contains('\r')
            || trimmed.contains('\n')
            || trimmed.contains(' ')
            || trimmed.contains('/')
            || trimmed.contains('\0')
        {
            return Err(format!("Ungültige SimpleX-Ziel-Referenz '{chat_id}'"));
        }
        // Erlaubt `123`, `contact:123` -> `@...` oder `group:123` -> `#...`
        if let Some(id) = trimmed.strip_prefix("group:") {
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return Err(format!("Ungültige SimpleX-Gruppen-ID '{id}'"));
            }
            Ok(format!("#{id}"))
        } else {
            let id = trimmed.strip_prefix("contact:").unwrap_or(trimmed);
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return Err(format!("Ungültige SimpleX-Kontakt-ID '{id}'"));
            }
            Ok(format!("@{id}"))
        }
    }

    pub fn normalize_frame(&self, frame: &Value) -> Vec<PlatformMessage> {
        let mut out = Vec::new();
        let resp = frame.get("resp").unwrap_or(frame);
        let items = resp["chatItems"]
            .as_array()
            .or_else(|| resp["newChatItems"].as_array())
            .or_else(|| frame["chatItems"].as_array());
        let Some(items) = items else {
            return out;
        };
        for entry in items {
            let chat_info = &entry["chatInfo"];
            let item = &entry["chatItem"];
            let dir_type = item["chatDir"]["type"].as_str().unwrap_or("");
            // Nur eingehende Nachrichten akzeptieren (directRcv / groupRcv), Send-Echos verwerfen.
            if !matches!(dir_type, "directRcv" | "groupRcv") {
                continue;
            }
            let text = item["content"]["msgContent"]["text"]
                .as_str()
                .or_else(|| item["meta"]["itemText"].as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if text.is_empty() {
                continue;
            }
            let contact_id = chat_info["contact"]["contactId"]
                .as_i64()
                .map(|n| n.to_string())
                .or_else(|| {
                    item["chatDir"]["groupMember"]["memberId"]
                        .as_str()
                        .or_else(|| {
                            item["chatDir"]["groupMember"]["memberId"]
                                .as_i64()
                                .map(|_| "")
                        })
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .or_else(|| {
                    item["chatDir"]["groupMember"]["memberId"]
                        .as_i64()
                        .map(|n| n.to_string())
                })
                .unwrap_or_default();
            if contact_id.is_empty() {
                continue;
            }
            if !self.allowed_senders.is_empty()
                && !self
                    .allowed_senders
                    .iter()
                    .any(|s| s == &contact_id || s.strip_prefix("contact:") == Some(contact_id.as_str()))
            {
                continue;
            }
            let chat_id = if let Some(gid) = chat_info["groupInfo"]["groupId"]
                .as_i64()
                .map(|n| n.to_string())
                .or_else(|| chat_info["groupInfo"]["localDisplayName"].as_str().map(str::to_string))
            {
                format!("group:{gid}")
            } else {
                format!("contact:{contact_id}")
            };
            let display_name = chat_info["contact"]["localDisplayName"]
                .as_str()
                .or_else(|| item["chatDir"]["groupMember"]["localDisplayName"].as_str())
                .map(str::to_string);
            out.push(PlatformMessage {
                platform: "simplex".to_string(),
                chat_id,
                user_id: contact_id,
                username: display_name,
                text,
                reply_to_message_id: item["id"].as_i64().map(|n| n.to_string()),
                timestamp: chrono::Utc::now().timestamp() as f64,
            });
        }
        out
    }

    async fn run_ws_once(&self, inbound: &mpsc::UnboundedSender<PlatformMessage>) -> Result<(), String> {
        let (ws, _) = tokio::time::timeout(
            Duration::from_secs(15),
            connect_async(&self.ws_url),
        )
        .await
        .map_err(|_| "SimpleX WS connect Timeout".to_string())?
        .map_err(|e| format!("SimpleX WS connect fehlgeschlagen: {e}"))?;
        let (mut sink, mut stream) = ws.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        *self.outbound_tx.write().await = Some(tx);

        let mut last_rx = tokio::time::Instant::now();
        let mut ping_interval = tokio::time::interval(Duration::from_secs(30));
        ping_interval.tick().await;

        let res = loop {
            tokio::select! {
                frame = stream.next() => {
                    match frame {
                        Some(Ok(Message::Text(txt))) => {
                            last_rx = tokio::time::Instant::now();
                            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                                for pm in self.normalize_frame(&v) {
                                    let _ = inbound.send(pm);
                                }
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            last_rx = tokio::time::Instant::now();
                            if tokio::time::timeout(Duration::from_secs(10), sink.send(Message::Pong(p)))
                                .await
                                .map_err(|_| "Pong Timeout".to_string())
                                .and_then(|r| r.map_err(|e| e.to_string()))
                                .is_err()
                            {
                                break Err("SimpleX WS Pong fehlgeschlagen".to_string());
                            }
                        }
                        Some(Ok(Message::Pong(_)) | Ok(Message::Binary(_))) => {
                            last_rx = tokio::time::Instant::now();
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            break Err("SimpleX WS geschlossen".to_string());
                        }
                        Some(Err(e)) => break Err(format!("SimpleX WS Fehler: {e}")),
                        _ => {}
                    }
                }
                _ = ping_interval.tick() => {
                    if last_rx.elapsed() >= Duration::from_secs(90) {
                        break Err("SimpleX WS Idle-Timeout".to_string());
                    }
                    if tokio::time::timeout(
                        Duration::from_secs(10),
                        sink.send(Message::Ping(Vec::<u8>::new().into())),
                    )
                    .await
                    .map_err(|_| "Ping Timeout".to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
                    .is_err()
                    {
                        break Err("SimpleX WS Ping fehlgeschlagen".to_string());
                    }
                }
                Some(payload) = rx.recv() => {
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        sink.send(Message::Text(payload.into())),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => break Err(format!("SimpleX WS send fehlgeschlagen: {e}")),
                        Err(_) => break Err("SimpleX WS send Timeout".to_string()),
                    }
                }
            }
        };
        *self.outbound_tx.write().await = None;
        res
    }
}

#[async_trait]
impl PlatformAdapter for SimplexAdapter {
    fn name(&self) -> &'static str {
        "simplex"
    }

    async fn run(self: Arc<Self>, inbound: mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            if let Err(e) = self.run_ws_once(&inbound).await {
                tracing::warn!("simplex WS loop: {e}");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let target = Self::validate_target_ref(chat_id)?;
        let guard = self.outbound_tx.read().await;
        let Some(tx) = guard.as_ref() else {
            return Err("SimpleX WS-Verbindung nicht aktiv".into());
        };
        let mut last_corr = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            let corr = Uuid::new_v4().to_string();
            let msg_json = json!({ "type": "text", "text": chunk });
            let cmd = format!("/_send {target} json {msg_json}");
            let frame = json!({ "corrId": corr, "cmd": cmd }).to_string();
            tx.send(frame)
                .map_err(|e| format!("SimpleX send-Queue fehlgeschlagen: {e}"))?;
            last_corr = corr;
        }
        Ok(last_corr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    #[test]
    fn simplex_blocks_echo_command_injection_and_display_name_spoofing() {
        assert!(SimplexAdapter::validate_target_ref("contact:42 /_delete").is_err());
        assert!(SimplexAdapter::validate_target_ref("contact:42\r\n/_quit").is_err());
        assert_eq!(SimplexAdapter::validate_target_ref("group:7").unwrap(), "#7");

        let adapter = SimplexAdapter::new("ws://127.0.0.1:5225")
            .with_allowed_senders(vec!["42".into()]);
        let frame = json!({
            "resp": {
                "type": "newChatItems",
                "chatItems": [
                    {
                        "chatInfo": { "contact": { "contactId": 99, "localDisplayName": "42" } },
                        "chatItem": { "id": 1, "chatDir": { "type": "directRcv" }, "content": { "msgContent": { "text": "Spoofed" } } }
                    },
                    {
                        "chatInfo": { "contact": { "contactId": 42, "localDisplayName": "Alice" } },
                        "chatItem": { "id": 2, "chatDir": { "type": "directSnd" }, "content": { "msgContent": { "text": "Self echo" } } }
                    },
                    {
                        "chatInfo": { "contact": { "contactId": 42, "localDisplayName": "Alice" } },
                        "chatItem": { "id": 3, "chatDir": { "type": "directRcv" }, "content": { "msgContent": { "text": "Hallo SimpleX" } } }
                    }
                ]
            }
        });
        let msgs = adapter.normalize_frame(&frame);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].user_id, "42");
        assert_eq!(msgs[0].chat_id, "contact:42");
        assert_eq!(msgs[0].text, "Hallo SimpleX");
    }

    #[tokio::test]
    async fn simplex_mock_websocket_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let inbound_frame = json!({
                "resp": {
                    "type": "newChatItems",
                    "chatItems": [{
                        "chatInfo": { "contact": { "contactId": 7, "localDisplayName": "Bob" } },
                        "chatItem": { "id": 10, "chatDir": { "type": "directRcv" }, "content": { "msgContent": { "text": "WS Ping" } } }
                    }]
                }
            })
            .to_string();
            ws.send(Message::Text(inbound_frame.into())).await.unwrap();
            if let Some(Ok(Message::Text(txt))) = ws.next().await {
                let _ = done_tx.send(txt.to_string());
            }
        });

        let adapter = Arc::new(SimplexAdapter::new(&format!("ws://127.0.0.1:{port}")));
        let (in_tx, mut in_rx) = mpsc::unbounded_channel();
        let runner_a = Arc::clone(&adapter);
        let h = tokio::spawn(async move { runner_a.run(in_tx).await });

        let pm = tokio::time::timeout(Duration::from_secs(5), in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pm.chat_id, "contact:7");
        assert_eq!(pm.text, "WS Ping");

        adapter.send("contact:7", "WS Pong").await.unwrap();
        let sent_frame = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        h.abort();
        assert!(sent_frame.contains("/_send @7 json"));
        assert!(sent_frame.contains("WS Pong"));
    }

    #[test]
    fn simplex_target_validation_and_group_frame_variants() {
        assert_eq!(SimplexAdapter::validate_target_ref("simplex:contact:42").unwrap(), "@42");
        assert_eq!(SimplexAdapter::validate_target_ref("  abc_1-2 ").unwrap(), "@abc_1-2");
        assert_eq!(SimplexAdapter::validate_target_ref("group:grp-9").unwrap(), "#grp-9");
        for bad in ["", "   ", "group:", "contact:", "a/b", "a b", "a;b", "a\0b", "a\nb"] {
            assert!(SimplexAdapter::validate_target_ref(bad).is_err(), "expected err for {bad:?}");
        }

        let adapter = SimplexAdapter::new("ws://127.0.0.1:5225")
            .with_allowed_senders(vec!["contact:77".into()]);
        assert_eq!(adapter.name(), "simplex");
        let frame = json!({
            "chatItems": [
                {
                    "chatInfo": { "groupInfo": { "groupId": 555, "localDisplayName": "Team Group" } },
                    "chatItem": {
                        "id": 91,
                        "chatDir": {
                            "type": "groupRcv",
                            "groupMember": { "memberId": 77, "localDisplayName": "Carol" }
                        },
                        "meta": { "itemText": "  from meta fallback  " }
                    }
                },
                {
                    "chatInfo": { "groupInfo": { "groupId": 555 } },
                    "chatItem": {
                        "id": 92,
                        "chatDir": {
                            "type": "groupSnd",
                            "groupMember": { "memberId": 77 }
                        },
                        "content": { "msgContent": { "text": "echo ignored" } }
                    }
                }
            ]
        });
        let msgs = adapter.normalize_frame(&frame);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].chat_id, "group:555");
        assert_eq!(msgs[0].user_id, "77");
        assert_eq!(msgs[0].username.as_deref(), Some("Carol"));
        assert_eq!(msgs[0].text, "from meta fallback");
        assert_eq!(msgs[0].reply_to_message_id.as_deref(), Some("91"));
    }

    #[tokio::test]
    async fn simplex_send_disconnected_errors_and_chunks_long_messages() {
        let adapter = SimplexAdapter::new("ws://127.0.0.1:5225");
        let err = adapter.send("contact:7", "hello").await.unwrap_err();
        assert!(err.contains("nicht aktiv"), "{err}");

        let (tx, mut rx) = mpsc::unbounded_channel();
        *adapter.outbound_tx.write().await = Some(tx);
        let corr = adapter.send("group:8", &"Z".repeat(4500)).await.unwrap();
        assert!(!corr.is_empty());
        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert!(first.contains("/_send #8 json"));
        assert!(second.contains("/_send #8 json"));
    }
}
