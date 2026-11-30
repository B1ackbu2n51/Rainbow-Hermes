//! Nativer Mattermost-Adapter (WebSocket Streaming + REST API v4).
//!
//! Config-Keys: `mattermost.enabled`, `mattermost.url`, `mattermost.token`,
//! `mattermost.allowed_users` / `mattermost.allowed_senders`, `mattermost.allowed_channels`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tokio_tungstenite::{connect_async, tungstenite::Message};

use crate::{PlatformAdapter, PlatformMessage};

pub struct MattermostAdapter {
    client: reqwest::Client,
    base_url: String,
    token: String,
    bot_user_id: RwLock<Option<String>>,
    allowed_senders: Vec<String>,
    allowed_channels: Vec<String>,
}

impl MattermostAdapter {
    pub fn new(base_url: &str, token: &str) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.trim().to_string(),
            bot_user_id: RwLock::new(None),
            allowed_senders: Vec::new(),
            allowed_channels: Vec::new(),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| {
                s.trim()
                    .strip_prefix("mattermost:")
                    .unwrap_or(s.trim())
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn with_allowed_channels(mut self, channels: Vec<String>) -> Self {
        self.allowed_channels = channels
            .into_iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        self
    }

    pub fn ws_url(&self) -> String {
        let base = if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.base_url.clone()
        };
        format!("{base}/api/v4/websocket")
    }

    pub async fn fetch_me(&self) -> Result<String, String> {
        let url = format!("{}/api/v4/users/me", self.base_url);
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("Mattermost /users/me fehlgeschlagen: {}", e.without_url()))?;
        let status = resp.status();
        let v: Value = resp
            .json()
            .await
            .map_err(|e| format!("Mattermost /users/me JSON-Fehler ({status}): {}", e.without_url()))?;
        let uid = v["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("Mattermost /users/me ohne id ({status}): {v}"))?
            .to_string();
        *self.bot_user_id.write().await = Some(uid.clone());
        Ok(uid)
    }

    /// Normalisiert ein Mattermost WebSocket `posted`-Event (ignoriert Bots, Webhooks und eigene Echos).
    pub fn normalize_ws_event(&self, ev: &Value, own_user_id: Option<&str>) -> Option<PlatformMessage> {
        if ev["event"].as_str() != Some("posted") {
            return None;
        }
        let post: Value = match &ev["data"]["post"] {
            Value::String(s) => serde_json::from_str(s).ok()?,
            other if other.is_object() => other.clone(),
            _ => return None,
        };
        if post["props"]["from_bot"].as_str() == Some("true")
            || post["props"]["from_bot"].as_bool() == Some(true)
            || post["props"]["from_webhook"].as_str() == Some("true")
        {
            return None;
        }
        let user_id = post["user_id"].as_str()?.trim().to_string();
        if user_id.is_empty() || own_user_id.is_some_and(|me| me == user_id) {
            return None;
        }
        if !self.allowed_senders.is_empty()
            && !self.allowed_senders.iter().any(|s| s == &user_id)
        {
            return None;
        }
        let channel_id = post["channel_id"].as_str()?.trim().to_string();
        if channel_id.is_empty() {
            return None;
        }
        if !self.allowed_channels.is_empty()
            && !self.allowed_channels.iter().any(|c| c == &channel_id)
        {
            return None;
        }
        let text = post["message"].as_str()?.trim().to_string();
        if text.is_empty() {
            return None;
        }
        let sender_name = ev["data"]["sender_name"]
            .as_str()
            .map(|s| s.trim_start_matches('@').to_string());
        let ts_ms = post["create_at"].as_f64().unwrap_or(0.0);
        Some(PlatformMessage {
            platform: "mattermost".to_string(),
            chat_id: channel_id,
            user_id,
            username: sender_name,
            text,
            reply_to_message_id: post["root_id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| post["id"].as_str())
                .map(str::to_string),
            timestamp: if ts_ms > 1e12 {
                ts_ms / 1000.0
            } else {
                chrono::Utc::now().timestamp() as f64
            },
        })
    }

    async fn run_ws_once(
        &self,
        inbound: &tokio::sync::mpsc::UnboundedSender<PlatformMessage>,
    ) -> Result<(), String> {
        // Eigene Bot-User-ID MUSS vor jedem WS-Dispatch bekannt sein (Selbst-Echo-Schutz).
        let own_id = match self.bot_user_id.read().await.clone() {
            Some(id) => id,
            None => self.fetch_me().await?,
        };
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(15),
            connect_async(&self.ws_url()),
        )
        .await
        .map_err(|_| "Mattermost WS connect Timeout".to_string())?
        .map_err(|e| format!("Mattermost WS connect fehlgeschlagen: {e}"))?;

        let auth = json!({
            "seq": 1,
            "action": "authentication_challenge",
            "data": { "token": self.token }
        });
        tokio::time::timeout(
            Duration::from_secs(10),
            ws.send(Message::Text(auth.to_string().into())),
        )
        .await
        .map_err(|_| "Mattermost WS auth send Timeout".to_string())?
        .map_err(|e| format!("Mattermost WS auth send fehlgeschlagen: {e}"))?;

        // Warte auf explizite Bestätigung von `authentication_challenge` (`seq_reply: 1, status: "OK"`).
        let auth_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut authenticated = false;
        while !authenticated {
            let remaining = auth_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("Mattermost WS authentication_challenge Timeout".to_string());
            }
            let frame = tokio::time::timeout(remaining, ws.next())
                .await
                .map_err(|_| "Mattermost WS authentication_challenge Timeout".to_string())?;
            match frame {
                Some(Ok(Message::Text(txt))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(&txt)
                        && v["seq_reply"].as_i64() == Some(1)
                    {
                        if v["status"].as_str() == Some("OK") {
                            authenticated = true;
                        } else {
                            return Err(format!(
                                "Mattermost WS authentication_challenge abgelehnt: {v}"
                            ));
                        }
                    }
                }
                Some(Ok(Message::Ping(p))) => {
                    let _ = tokio::time::timeout(Duration::from_secs(10), ws.send(Message::Pong(p))).await;
                }
                Some(Ok(Message::Close(_))) | None => {
                    return Err("Mattermost WS vor Authentifizierung geschlossen".into());
                }
                Some(Err(e)) => return Err(format!("Mattermost WS Auth-Fehler: {e}")),
                _ => {}
            }
        }

        let mut last_rx = tokio::time::Instant::now();
        let mut ping_interval = tokio::time::interval(Duration::from_secs(30));
        ping_interval.tick().await;

        loop {
            tokio::select! {
                frame = ws.next() => {
                    match frame {
                        Some(Ok(Message::Text(txt))) => {
                            last_rx = tokio::time::Instant::now();
                            if let Ok(v) = serde_json::from_str::<Value>(&txt)
                                && let Some(pm) = self.normalize_ws_event(&v, Some(&own_id))
                            {
                                let _ = inbound.send(pm);
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            last_rx = tokio::time::Instant::now();
                            if tokio::time::timeout(Duration::from_secs(10), ws.send(Message::Pong(p)))
                                .await
                                .map_err(|_| "Pong Timeout".to_string())
                                .and_then(|r| r.map_err(|e| e.to_string()))
                                .is_err()
                            {
                                return Err("Mattermost WS Pong fehlgeschlagen".into());
                            }
                        }
                        Some(Ok(Message::Pong(_)) | Ok(Message::Binary(_))) => {
                            last_rx = tokio::time::Instant::now();
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            return Err("Mattermost WS geschlossen".into());
                        }
                        Some(Err(e)) => return Err(format!("Mattermost WS Fehler: {e}")),
                        _ => {}
                    }
                }
                _ = ping_interval.tick() => {
                    if last_rx.elapsed() >= Duration::from_secs(90) {
                        return Err("Mattermost WS Idle-Timeout".into());
                    }
                    if tokio::time::timeout(
                        Duration::from_secs(10),
                        ws.send(Message::Ping(Vec::<u8>::new().into())),
                    )
                    .await
                    .map_err(|_| "Ping Timeout".to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
                    .is_err()
                    {
                        return Err("Mattermost WS Ping fehlgeschlagen".into());
                    }
                }
            }
        }
    }
}

#[async_trait]
impl PlatformAdapter for MattermostAdapter {
    fn name(&self) -> &'static str {
        "mattermost"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            if let Err(e) = self.run_ws_once(&inbound).await {
                tracing::warn!("mattermost WS loop: {e}");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let raw = chat_id.strip_prefix("mattermost:").unwrap_or(chat_id).trim();
        let (channel_id, root_id) = match raw.split_once("::") {
            Some((c, r)) if !r.trim().is_empty() => (c.trim(), Some(r.trim())),
            _ => (raw, None),
        };
        let url = format!("{}/api/v4/posts", self.base_url);
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            let mut body = json!({
                "channel_id": channel_id,
                "message": chunk,
            });
            if let Some(rid) = root_id {
                body["root_id"] = json!(rid);
            }
            let resp = self
                .client
                .post(&url)
                .bearer_auth(&self.token)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Mattermost send fehlgeschlagen: {}", e.without_url()))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("Mattermost HTTP {}: {v}", status.as_u16()));
            }
            last_id = v["id"].as_str().unwrap_or("ok").to_string();
        }
        Ok(last_id)
    }

    async fn react(&self, _chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let cached = self.bot_user_id.read().await.clone();
        let uid = match cached {
            Some(id) => id,
            None => self.fetch_me().await?,
        };
        let emoji_name = emoji.trim().trim_matches(':');
        let url = format!("{}/api/v4/reactions", self.base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.token)
            .json(&json!({
                "user_id": uid,
                "post_id": message_id,
                "emoji_name": emoji_name
            }))
            .send()
            .await
            .map_err(|e| format!("Mattermost react fehlgeschlagen: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("Mattermost react HTTP {}", resp.status().as_u16()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn mattermost_normalizes_and_blocks_bot_echo_and_spoofing() {
        let adapter = MattermostAdapter::new("https://mm.local", "tok")
            .with_allowed_senders(vec!["uid-alice".into()]);
        let spoofed = json!({
            "event": "posted",
            "data": {
                "sender_name": "@uid-alice",
                "post": json!({
                    "id": "p1",
                    "channel_id": "ch1",
                    "user_id": "uid-evil",
                    "message": "Spoof",
                    "create_at": 1730000000000i64
                }).to_string()
            }
        });
        assert!(adapter.normalize_ws_event(&spoofed, Some("uid-bot")).is_none());

        let self_echo = json!({
            "event": "posted",
            "data": {
                "post": { "id": "p2", "channel_id": "ch1", "user_id": "uid-bot", "message": "Echo" }
            }
        });
        assert!(adapter.normalize_ws_event(&self_echo, Some("uid-bot")).is_none());

        let ok_ev = json!({
            "event": "posted",
            "data": {
                "sender_name": "@alice",
                "post": json!({
                    "id": "p3",
                    "channel_id": "ch1",
                    "user_id": "uid-alice",
                    "message": "Hallo MM",
                    "create_at": 1730000000000i64
                }).to_string()
            }
        });
        let pm = adapter.normalize_ws_event(&ok_ev, Some("uid-bot")).unwrap();
        assert_eq!(pm.user_id, "uid-alice");
        assert_eq!(pm.chat_id, "ch1");
        assert_eq!(pm.text, "Hallo MM");
    }

    #[tokio::test]
    async fn mattermost_mock_rest_me_send_and_react() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break raw.len();
                        }
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
                    let content_len = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + content_len {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                    }
                    let body = if head_str.contains("/api/v4/users/me") {
                        json!({ "id": "mm-bot-1" }).to_string()
                    } else if head_str.contains("/api/v4/posts") {
                        json!({ "id": "post-out-1" }).to_string()
                    } else {
                        json!({ "emoji_name": "thumbsup" }).to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let adapter = MattermostAdapter::new(&format!("http://127.0.0.1:{port}"), "mm-pat");
        assert_eq!(adapter.ws_url(), format!("ws://127.0.0.1:{port}/api/v4/websocket"));
        assert_eq!(adapter.send("ch1", "Hallo").await.unwrap(), "post-out-1");
        adapter.react("ch1", "p3", ":thumbsup:").await.unwrap();
    }

    #[test]
    fn mattermost_ws_url_channel_allowlist_and_non_posted_events() {
        let https_adapter = MattermostAdapter::new("https://mm.example.org/", "pat")
            .with_allowed_senders(vec!["u_alice".into()])
            .with_allowed_channels(vec!["ch_allow".into()]);
        assert_eq!(https_adapter.name(), "mattermost");
        assert_eq!(https_adapter.ws_url(), "wss://mm.example.org/api/v4/websocket");

        assert!(https_adapter.normalize_ws_event(&json!({"event":"typing"}), None).is_none());
        assert!(https_adapter.normalize_ws_event(&json!({"event":"posted","data":{"post":"not-json"}}), None).is_none());
        assert!(
            https_adapter
                .normalize_ws_event(
                    &json!({
                        "event": "posted",
                        "data": {
                            "sender_name": "@alice",
                            "post": json!({"id":"p1","user_id":"u_alice","channel_id":"ch_other","message":"hi"}).to_string()
                        }
                    }),
                    None,
                )
                .is_none()
        );
        let pm = https_adapter
            .normalize_ws_event(
                &json!({
                    "event": "posted",
                    "data": {
                        "sender_name": "@alice",
                        "post": json!({"id":"p2","user_id":"u_alice","channel_id":"ch_allow","message":"  trimmed  ","create_at":1730000010000i64}).to_string()
                    }
                }),
                None,
            )
            .unwrap();
        assert_eq!(pm.chat_id, "ch_allow");
        assert_eq!(pm.username.as_deref(), Some("alice"));
        assert_eq!(pm.text, "trimmed");
        assert_eq!(pm.timestamp, 1730000010.0);
    }

    #[tokio::test]
    async fn mattermost_send_and_react_propagate_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let adapter = MattermostAdapter::new(&format!("http://127.0.0.1:{port}"), "bad-pat");
        assert!(adapter.send("mattermost:ch1", "hi").await.unwrap_err().contains("403"));
        assert!(adapter.react("ch1", "p1", "👍").await.unwrap_err().contains("403"));
        // When `/users/me` fails (`own_id` unknown), `run_ws_once` MUST refuse to connect/dispatch!
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(adapter.run_ws_once(&tx).await.is_err());
    }

    #[tokio::test]
    async fn mattermost_ws_verifies_authentication_challenge_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await; // auth challenge frame
            // Reject auth challenge (`status: "FAIL"`) + try sending a posted event right after
            ws.send(Message::Text(
                json!({ "seq_reply": 1, "status": "FAIL" }).to_string().into(),
            ))
            .await
            .unwrap();
            ws.send(Message::Text(
                json!({
                    "event": "posted",
                    "data": { "post": { "id": "p1", "channel_id": "c1", "user_id": "u1", "message": "Unauth!" } }
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        });

        let adapter = MattermostAdapter::new(&format!("http://127.0.0.1:{port}"), "bad-tok");
        *adapter.bot_user_id.write().await = Some("bot-id".into());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let err = adapter.run_ws_once(&tx).await.unwrap_err();
        assert!(err.contains("authentication_challenge"), "{err}");
        assert!(rx.try_recv().is_err(), "must never dispatch events on failed auth");
    }
}
