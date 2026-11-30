//! Native Matrix-Client-Server-v3-Adapter (`/_matrix/client/v3/*`).
//!
//! Config-Keys: `matrix.enabled`, `matrix.homeserver_url`, `matrix.access_token`,
//! `matrix.user_id` (optional, via `/whoami` ermittelt), `matrix.allowed_rooms` (CSV).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::{PlatformAdapter, PlatformMessage};

pub struct MatrixAdapter {
    client: reqwest::Client,
    homeserver_url: String,
    access_token: String,
    user_id: Arc<RwLock<Option<String>>>,
    allowed_rooms: Vec<String>,
}

fn encode_matrix_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for byte in seg.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

impl MatrixAdapter {
    pub fn new(
        homeserver_url: &str,
        access_token: &str,
        user_id: Option<&str>,
        allowed_rooms: Vec<String>,
    ) -> Self {
        let uid = user_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(45))
                .build()
                .unwrap_or_default(),
            homeserver_url: homeserver_url.trim_end_matches('/').to_string(),
            access_token: access_token.trim().to_string(),
            user_id: Arc::new(RwLock::new(uid)),
            allowed_rooms,
        }
    }

    pub async fn resolve_user_id(&self) -> Option<String> {
        if let Some(uid) = self.user_id.read().await.clone() {
            return Some(uid);
        }
        let url = format!("{}/_matrix/client/v3/account/whoami", self.homeserver_url);
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.access_token)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let v: Value = resp.json().await.ok()?;
        let uid = v["user_id"].as_str()?.trim().to_string();
        if uid.is_empty() {
            return None;
        }
        *self.user_id.write().await = Some(uid.clone());
        Some(uid)
    }

    pub fn normalize_room_event(
        room_id: &str,
        ev: &Value,
        self_user_id: Option<&str>,
    ) -> Option<PlatformMessage> {
        if ev["type"].as_str()? != "m.room.message" {
            return None;
        }
        let sender = ev["sender"].as_str()?.trim();
        if sender.is_empty() || self_user_id.is_some_and(|me| me == sender) {
            return None;
        }
        let content = ev.get("content")?;
        if content["msgtype"].as_str().unwrap_or("") != "m.text" {
            return None;
        }
        let body = content["body"].as_str()?;
        if body.trim().is_empty() {
            return None;
        }
        let ts_ms = ev["origin_server_ts"].as_f64();
        let timestamp = ts_ms
            .map(|ms| ms / 1000.0)
            .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64);
        Some(PlatformMessage {
            platform: "matrix".to_string(),
            chat_id: room_id.to_string(),
            user_id: sender.to_string(),
            username: Some(sender.to_string()),
            reply_to_message_id: ev["event_id"].as_str().map(str::to_string),
            text: body.to_string(),
            timestamp,
        })
    }

    pub async fn sync_once(
        &self,
        since: Option<&str>,
    ) -> Result<(Option<String>, Vec<PlatformMessage>), String> {
        let mut url = format!("{}/_matrix/client/v3/sync?timeout=30000", self.homeserver_url);
        if let Some(tok) = since.filter(|s| !s.is_empty()) {
            url.push_str(&format!("&since={}", encode_matrix_segment(tok)));
        }
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.access_token)
            .send()
            .await
            .map_err(|e| format!("Matrix /sync fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Matrix /sync JSON-Fehler ({status}): {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "Matrix /sync HTTP {}: {}",
                status.as_u16(),
                body["error"].as_str().unwrap_or("unbekannt")
            ));
        }
        let next_batch = body["next_batch"].as_str().map(str::to_string);
        let me = self.user_id.read().await.clone();
        let mut out = Vec::new();
        if let Some(joined) = body["rooms"]["join"].as_object() {
            for (room_id, room_val) in joined {
                if !self.allowed_rooms.is_empty() && !self.allowed_rooms.contains(room_id) {
                    continue;
                }
                if let Some(events) = room_val["timeline"]["events"].as_array() {
                    for ev in events {
                        if let Some(pm) = Self::normalize_room_event(room_id, ev, me.as_deref()) {
                            out.push(pm);
                        }
                    }
                }
            }
        }
        Ok((next_batch, out))
    }

    async fn put_room_event(
        &self,
        room_id: &str,
        event_type: &str,
        payload: Value,
    ) -> Result<String, String> {
        let txn_id = format!("m{}", uuid::Uuid::new_v4().simple());
        let url = format!(
            "{}/_matrix/client/v3/rooms/{}/send/{}/{}",
            self.homeserver_url,
            encode_matrix_segment(room_id),
            encode_matrix_segment(event_type),
            txn_id
        );
        let resp = self
            .client
            .put(&url)
            .bearer_auth(&self.access_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("Matrix send fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let v: Value = resp
            .json()
            .await
            .map_err(|e| format!("Matrix send JSON-Fehler ({status}): {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "Matrix API-Fehler HTTP {}: {}",
                status.as_u16(),
                v["error"].as_str().unwrap_or("unbekannt")
            ));
        }
        Ok(v["event_id"].as_str().unwrap_or_default().to_string())
    }
}

#[async_trait]
impl PlatformAdapter for MatrixAdapter {
    fn name(&self) -> &'static str {
        "matrix"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        let _ = self.resolve_user_id().await;
        let mut since: Option<String> = None;
        loop {
            match self.sync_once(since.as_deref()).await {
                Ok((next, msgs)) => {
                    if let Some(tok) = next {
                        since = Some(tok);
                    }
                    for pm in msgs {
                        let _ = inbound.send(pm);
                    }
                }
                Err(e) => {
                    tracing::warn!("matrix sync Fehler: {e}");
                    tokio::time::sleep(Duration::from_secs(4)).await;
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            last_id = self
                .put_room_event(
                    chat_id,
                    "m.room.message",
                    json!({ "msgtype": "m.text", "body": chunk }),
                )
                .await?;
        }
        Ok(last_id)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        self.put_room_event(
            chat_id,
            "m.reaction",
            json!({
                "m.relates_to": {
                    "rel_type": "m.annotation",
                    "event_id": message_id,
                    "key": emoji
                }
            }),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn matrix_normalizes_text_and_ignores_self() {
        let ev = json!({
            "type": "m.room.message",
            "event_id": "$ev1",
            "sender": "@alice:example.org",
            "origin_server_ts": 1730000000000i64,
            "content": { "msgtype": "m.text", "body": "Hallo Matrix" }
        });
        let pm = MatrixAdapter::normalize_room_event("!room:example.org", &ev, Some("@bot:example.org"))
            .expect("message expected");
        assert_eq!(pm.platform, "matrix");
        assert_eq!(pm.chat_id, "!room:example.org");
        assert_eq!(pm.user_id, "@alice:example.org");
        assert_eq!(pm.text, "Hallo Matrix");

        assert!(MatrixAdapter::normalize_room_event("!room:example.org", &ev, Some("@alice:example.org")).is_none());
    }

    #[tokio::test]
    async fn matrix_sync_send_and_react_against_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("/_matrix/client/v3/sync") {
                        json!({
                            "next_batch": "s2",
                            "rooms": {
                                "join": {
                                    "!abc:localhost": {
                                        "timeline": {
                                            "events": [{
                                                "type": "m.room.message",
                                                "event_id": "$e1",
                                                "sender": "@bob:localhost",
                                                "content": { "msgtype": "m.text", "body": "Ping" }
                                            }]
                                        }
                                    }
                                }
                            }
                        })
                        .to_string()
                    } else if req.contains("/send/m.room.message/") {
                        json!({ "event_id": "$sent_msg" }).to_string()
                    } else if req.contains("/send/m.reaction/") {
                        json!({ "event_id": "$sent_react" }).to_string()
                    } else {
                        json!({ "user_id": "@bot:localhost" }).to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = MatrixAdapter::new(
            &format!("http://127.0.0.1:{port}"),
            "syt_tok",
            None,
            vec!["!abc:localhost".into()],
        );
        assert_eq!(adapter.resolve_user_id().await.as_deref(), Some("@bot:localhost"));
        let (next, msgs) = adapter.sync_once(None).await.unwrap();
        assert_eq!(next.as_deref(), Some("s2"));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "Ping");
        assert_eq!(adapter.send("!abc:localhost", "Pong").await.unwrap(), "$sent_msg");
        adapter.react("!abc:localhost", "$e1", "👍").await.unwrap();
    }
}
