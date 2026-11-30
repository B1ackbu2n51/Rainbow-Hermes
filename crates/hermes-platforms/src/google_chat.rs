//! Nativer Google-Chat-Adapter (Workspace Chat Webhook + REST v1).
//!
//! Config-Keys: `google_chat.enabled`, `google_chat.verification_token`,
//! `google_chat.access_token`, `google_chat.webhook_url`, `google_chat.api_base`,
//! `google_chat.allowed_users` / `google_chat.allowed_senders`, `google_chat.allowed_spaces`.
//!
//! Gateway-Ingress: `POST /api/platforms/google_chat/events` (Fail-Closed: verlangt
//! `google_chat.verification_token` in Payload `token`, `Bearer`- oder `X-Goog-Chat-Token`-Header).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{PlatformAdapter, PlatformMessage, constant_time_eq};

pub struct GoogleChatAdapter {
    client: reqwest::Client,
    api_base: String,
    verification_token: String,
    access_token: Option<String>,
    default_webhook_url: Option<String>,
    allowed_senders: Vec<String>,
    allowed_spaces: Vec<String>,
}

impl GoogleChatAdapter {
    pub fn new(
        verification_token: &str,
        access_token: Option<&str>,
        default_webhook_url: Option<&str>,
        api_base: Option<&str>,
    ) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            api_base: api_base
                .unwrap_or("https://chat.googleapis.com/v1")
                .trim_end_matches('/')
                .to_string(),
            verification_token: verification_token.trim().to_string(),
            access_token: access_token
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            default_webhook_url: default_webhook_url
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            allowed_senders: Vec::new(),
            allowed_spaces: Vec::new(),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn with_allowed_spaces(mut self, spaces: Vec<String>) -> Self {
        self.allowed_spaces = spaces
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn verify_token(
        &self,
        event: &Value,
        auth_header: Option<&str>,
        goog_token_header: Option<&str>,
    ) -> bool {
        if self.verification_token.is_empty() {
            return false;
        }
        let candidates = [
            event["token"].as_str(),
            goog_token_header,
            auth_header
                .and_then(|h| h.trim().strip_prefix("Bearer ").or_else(|| h.trim().strip_prefix("bearer "))),
        ];
        candidates
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|cand| constant_time_eq(self.verification_token.as_bytes(), cand.as_bytes()))
    }

    pub fn handle_event(
        &self,
        event: &Value,
        auth_header: Option<&str>,
        goog_token_header: Option<&str>,
    ) -> Result<Option<PlatformMessage>, String> {
        if !self.verify_token(event, auth_header, goog_token_header) {
            return Err(
                "Google Chat verification_token ungültig oder nicht konfiguriert (fail-closed)".into(),
            );
        }
        // Sowohl klassisches Chat-App-Event als auch Workspace Add-on Payload unterstützen.
        let msg = event
            .get("message")
            .filter(|m| !m.is_null())
            .or_else(|| event["chat"]["messagePayload"].get("message"))
            .unwrap_or(&Value::Null);
        if msg.is_null() {
            if event["type"].as_str() == Some("ADDED_TO_SPACE") {
                return Ok(None);
            }
            return Ok(None);
        }
        let sender = msg
            .get("sender")
            .or_else(|| event.get("user"))
            .or_else(|| event["chat"].get("user"))
            .unwrap_or(&Value::Null);
        if sender["type"].as_str() == Some("BOT") {
            return Ok(None);
        }
        let canonical_user = sender["name"]
            .as_str()
            .or_else(|| sender["email"].as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let email = sender["email"].as_str().map(|s| s.trim().to_ascii_lowercase());
        if canonical_user.is_empty() {
            return Ok(None);
        }
        if !self.allowed_senders.is_empty()
            && !self.allowed_senders.iter().any(|allowed| {
                allowed == &canonical_user
                    || email.as_deref().is_some_and(|em| allowed == em)
            })
        {
            return Ok(None);
        }

        let space = event["space"]["name"]
            .as_str()
            .or_else(|| event["chat"]["messagePayload"]["space"]["name"].as_str())
            .or_else(|| msg["space"]["name"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if space.is_empty() {
            return Ok(None);
        }
        if !self.allowed_spaces.is_empty()
            && !self.allowed_spaces.iter().any(|s| s == &space)
        {
            return Ok(None);
        }

        let text = msg["argumentText"]
            .as_str()
            .or_else(|| msg["text"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if text.is_empty() {
            return Ok(None);
        }

        Ok(Some(PlatformMessage {
            platform: "google_chat".to_string(),
            chat_id: space,
            user_id: canonical_user,
            username: sender["displayName"].as_str().map(str::to_string),
            text,
            reply_to_message_id: msg["thread"]["name"]
                .as_str()
                .or_else(|| msg["name"].as_str())
                .map(str::to_string),
            timestamp: chrono::Utc::now().timestamp() as f64,
        }))
    }
}

#[async_trait]
impl PlatformAdapter for GoogleChatAdapter {
    fn name(&self) -> &'static str {
        "google_chat"
    }

    async fn run(self: Arc<Self>, _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        std::future::pending::<()>().await;
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let space = chat_id.strip_prefix("google_chat:").unwrap_or(chat_id).trim();
        let (target_space, thread_name) = match space.split_once("::thread::") {
            Some((s, t)) => (s.trim(), Some(t.trim())),
            None => (space, None),
        };
        let url = if let Some(tok) = &self.access_token {
            let space_path = target_space.trim_start_matches('/');
            let mut u = format!("{}/{space_path}/messages", self.api_base);
            if thread_name.is_some() {
                u.push_str("?messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD");
            }
            let mut last_id = String::new();
            for chunk in crate::chunk_message(content, 4096) {
                let mut payload = json!({ "text": chunk });
                if let Some(t) = thread_name {
                    payload["thread"] = json!({ "name": t });
                }
                let resp = self
                    .client
                    .post(&u)
                    .bearer_auth(tok)
                    .json(&payload)
                    .send()
                    .await
                    .map_err(|e| format!("Google Chat send fehlgeschlagen: {e}"))?;
                let status = resp.status();
                let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                if !status.is_success() {
                    return Err(format!("Google Chat HTTP {}: {v}", status.as_u16()));
                }
                last_id = v["name"].as_str().unwrap_or("ok").to_string();
            }
            return Ok(last_id);
        } else if let Some(wh) = &self.default_webhook_url {
            wh.clone()
        } else {
            return Err("Weder google_chat.access_token noch webhook_url konfiguriert".into());
        };

        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4096) {
            let resp = self
                .client
                .post(&url)
                .json(&json!({ "text": chunk }))
                .send()
                .await
                .map_err(|e| format!("Google Chat Webhook send fehlgeschlagen: {e}"))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("Google Chat Webhook HTTP {}: {v}", status.as_u16()));
            }
            last_id = v["name"].as_str().unwrap_or("ok").to_string();
        }
        Ok(last_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn google_chat_token_fail_closed_and_anti_spoof() {
        let unset = GoogleChatAdapter::new("", Some("acc"), None, None);
        assert!(unset.handle_event(&json!({"token": ""}), None, None).is_err());

        let adapter = GoogleChatAdapter::new("gchat-verify-1", Some("acc"), None, None)
            .with_allowed_senders(vec!["users/1001".into()])
            .with_allowed_spaces(vec!["spaces/AAA".into()]);

        let spoofed = json!({
            "type": "MESSAGE",
            "token": "gchat-verify-1",
            "space": { "name": "spaces/AAA" },
            "message": {
                "name": "spaces/AAA/messages/m1",
                "sender": { "name": "users/9999", "displayName": "users/1001", "type": "HUMAN" },
                "text": "Attack"
            }
        });
        assert!(adapter.handle_event(&spoofed, None, None).unwrap().is_none());
        assert!(adapter.handle_event(&json!({ "type": "MESSAGE", "token": "bad" }), None, None).is_err());

        let valid = json!({
            "type": "MESSAGE",
            "token": "gchat-verify-1",
            "space": { "name": "spaces/AAA" },
            "message": {
                "name": "spaces/AAA/messages/m2",
                "sender": { "name": "users/1001", "displayName": "Alice", "type": "HUMAN" },
                "argumentText": "Hallo Space",
                "thread": { "name": "spaces/AAA/threads/t1" }
            }
        });
        let pm = adapter.handle_event(&valid, None, None).unwrap().unwrap();
        assert_eq!(pm.chat_id, "spaces/AAA");
        assert_eq!(pm.user_id, "users/1001");
        assert_eq!(pm.text, "Hallo Space");
        assert_eq!(pm.reply_to_message_id.as_deref(), Some("spaces/AAA/threads/t1"));
    }

    #[test]
    fn google_chat_ignores_bot_and_supports_addon_payload() {
        let adapter = GoogleChatAdapter::new("tok", None, Some("http://127.0.0.1:9/wh"), None);
        let bot_ev = json!({
            "space": { "name": "spaces/S1" },
            "message": { "sender": { "name": "users/bot", "type": "BOT" }, "text": "Hi" }
        });
        assert!(adapter.handle_event(&bot_ev, Some("Bearer tok"), None).unwrap().is_none());

        let addon = json!({
            "chat": {
                "messagePayload": {
                    "space": { "name": "spaces/S1" },
                    "message": {
                        "sender": { "name": "users/42", "type": "HUMAN" },
                        "text": "Addon Ping"
                    }
                }
            }
        });
        let pm = adapter
            .handle_event(&addon, None, Some("tok"))
            .unwrap()
            .unwrap();
        assert_eq!(pm.chat_id, "spaces/S1");
        assert_eq!(pm.text, "Addon Ping");
    }

    #[tokio::test]
    async fn google_chat_rest_send_mock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
        let cap_srv = Arc::clone(&captured);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                *cap_srv.lock().await = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = json!({ "name": "spaces/AAA/messages/99" }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let adapter = GoogleChatAdapter::new(
            "tok",
            Some("g-oauth-1"),
            None,
            Some(&format!("http://127.0.0.1:{port}/v1")),
        );
        let id = adapter
            .send("spaces/AAA::thread::spaces/AAA/threads/t1", "Antwort")
            .await
            .unwrap();
        assert_eq!(id, "spaces/AAA/messages/99");
        let req = captured.lock().await;
        assert!(req.contains("/v1/spaces/AAA/messages?messageReplyOption="));
        assert!(req.contains("spaces/AAA/threads/t1"));
    }

    #[test]
    fn google_chat_handles_email_allowlist_added_to_space_and_space_filters() {
        let adapter = GoogleChatAdapter::new("v-tok", None, None, None)
            .with_allowed_senders(vec!["alice@example.com".into()])
            .with_allowed_spaces(vec!["spaces/ROOM_A".into()]);
        assert_eq!(adapter.name(), "google_chat");

        let join_ev = json!({ "type": "ADDED_TO_SPACE", "token": "v-tok", "space": { "name": "spaces/ROOM_A" } });
        assert!(adapter.handle_event(&join_ev, None, None).unwrap().is_none());

        let wrong_space = json!({
            "token": "v-tok",
            "space": { "name": "spaces/ROOM_B" },
            "message": { "sender": { "name": "users/1", "email": "alice@example.com", "type": "HUMAN" }, "text": "hi" }
        });
        assert!(adapter.handle_event(&wrong_space, None, None).unwrap().is_none());

        let ok_email = json!({
            "token": "v-tok",
            "space": { "name": "spaces/ROOM_A" },
            "message": { "sender": { "email": "Alice@Example.COM", "displayName": "Alice" }, "text": "  hi by email  " }
        });
        let pm = adapter.handle_event(&ok_email, None, None).unwrap().unwrap();
        assert_eq!(pm.user_id, "alice@example.com");
        assert_eq!(pm.username.as_deref(), Some("Alice"));
        assert_eq!(pm.text, "hi by email");
    }

    #[tokio::test]
    async fn google_chat_webhook_fallback_and_unconfigured_or_http_errors() {
        let unconfigured = GoogleChatAdapter::new("tok", None, None, None);
        assert!(unconfigured.send("spaces/S1", "hi").await.unwrap_err().contains("konfiguriert"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_srv = Arc::clone(&fail);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let f = Arc::clone(&fail_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = sock.read(&mut buf).await;
                    let resp = if f.load(std::sync::atomic::Ordering::Relaxed) {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
                    } else {
                        let b = json!({"name": "spaces/WH/messages/1"}).to_string();
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let wh_adapter = GoogleChatAdapter::new("tok", None, Some(&format!("http://127.0.0.1:{port}/wh")), None);
        assert_eq!(wh_adapter.send("google_chat:spaces/S1", "via webhook").await.unwrap(), "spaces/WH/messages/1");

        fail.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(wh_adapter.send("spaces/S1", "fail").await.unwrap_err().contains("403"));
    }
}
