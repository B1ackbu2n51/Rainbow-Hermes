//! Nativer Google-Chat-Adapter (Workspace Chat Webhook + REST v1).
//!
//! Config-Keys: `google_chat.enabled`, `google_chat.verification_token`,
//! `google_chat.access_token`, `google_chat.webhook_url`, `google_chat.api_base`,
//! `google_chat.allowed_users` / `google_chat.allowed_senders`, `google_chat.allowed_spaces`.
//!
//! Gateway-Ingress: `POST /api/platforms/google_chat/events` (Fail-Closed: verlangt
//! `google_chat.verification_token` in Payload `token`, `Bearer`- oder `X-Goog-Chat-Token`-Header).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{BoundedDedupCache, PlatformAdapter, PlatformMessage, constant_time_eq};

const GCHAT_DEDUP_CAPACITY: usize = 1024;

pub struct GoogleChatAdapter {
    client: reqwest::Client,
    api_base: String,
    verification_token: String,
    access_token: Option<String>,
    default_webhook_url: Option<String>,
    allowed_senders: Vec<String>,
    allowed_spaces: Vec<String>,
    seen_ids: Mutex<BoundedDedupCache>,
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
            seen_ids: Mutex::new(BoundedDedupCache::new(GCHAT_DEDUP_CAPACITY)),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| {
                crate::email::extract_canonical_email_addr(&s)
                    .unwrap_or_else(|_| s.trim().to_string())
                    .to_ascii_lowercase()
            })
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

    fn is_safe_resource_segment(seg: &str) -> bool {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && !seg.contains("..")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }

    pub fn validate_space_name(raw: &str) -> Result<&str, String> {
        if raw.chars().any(char::is_control) {
            return Err(format!("Steuerzeichen in Google-Chat-Space nicht erlaubt: '{raw:?}'"));
        }
        let s = raw.trim();
        let Some(id) = s.strip_prefix("spaces/") else {
            return Err(format!(
                "Ungültiger Google-Chat-Space '{raw}' (erwartet 'spaces/<id>')"
            ));
        };
        if !Self::is_safe_resource_segment(id) {
            return Err(format!("Ungültige Zeichen in Google-Chat-Space '{raw}'"));
        }
        Ok(s)
    }

    pub fn validate_thread_name<'a>(
        raw: &'a str,
        expected_space: Option<&str>,
    ) -> Result<&'a str, String> {
        if raw.chars().any(char::is_control) {
            return Err(format!("Steuerzeichen in Google-Chat-Thread nicht erlaubt: '{raw:?}'"));
        }
        let t = raw.trim();
        let parts: Vec<&str> = t.split('/').collect();
        if parts.len() != 4
            || parts[0] != "spaces"
            || parts[2] != "threads"
            || !Self::is_safe_resource_segment(parts[1])
            || !Self::is_safe_resource_segment(parts[3])
        {
            return Err(format!(
                "Ungültiger Google-Chat-Thread '{raw}' (erwartet 'spaces/<id>/threads/<tid>')"
            ));
        }
        if let Some(sp) = expected_space
            && let Some(sp_id) = sp.strip_prefix("spaces/")
            && parts[1] != sp_id
        {
            return Err(format!(
                "Google-Chat-Thread '{raw}' gehört nicht zu Space '{sp}'"
            ));
        }
        Ok(t)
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
        let raw_user_name = sender["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let verified_email = sender["email"]
            .as_str()
            .and_then(|s| crate::email::extract_canonical_email_addr(s).ok())
            .map(|s| s.to_ascii_lowercase());
        let canonical_user = if let Some(n) = raw_user_name {
            n.to_ascii_lowercase()
        } else if let Some(em) = &verified_email {
            em.clone()
        } else {
            return Ok(None);
        };
        if !self.allowed_senders.is_empty()
            && !self.allowed_senders.iter().any(|allowed| {
                allowed == &canonical_user
                    || verified_email.as_deref().is_some_and(|em| allowed == em)
            })
        {
            return Ok(None);
        }

        let space_raw = event["space"]["name"]
            .as_str()
            .or_else(|| event["chat"]["messagePayload"]["space"]["name"].as_str())
            .or_else(|| msg["space"]["name"].as_str())
            .unwrap_or("");
        if space_raw.is_empty() {
            return Ok(None);
        }
        let space = Self::validate_space_name(space_raw)?.to_string();
        if !self.allowed_spaces.is_empty()
            && !self.allowed_spaces.iter().any(|s| s == &space)
        {
            return Ok(None);
        }

        let thread_opt = if let Some(t_raw) = msg["thread"]["name"]
            .as_str()
            .filter(|s| !s.is_empty())
        {
            Some(Self::validate_thread_name(t_raw, Some(&space))?.to_string())
        } else {
            None
        };

        let text = msg["argumentText"]
            .as_str()
            .or_else(|| msg["text"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if text.is_empty() {
            return Ok(None);
        }

        let msg_name = msg["name"].as_str().map(str::trim).unwrap_or("");
        if !msg_name.is_empty() {
            let is_fresh = self
                .seen_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_insert(msg_name);
            if !is_fresh {
                return Ok(None);
            }
        }

        let username = if raw_user_name.is_some() {
            if let Some(em) = verified_email {
                Some(em)
            } else {
                sender["displayName"]
                    .as_str()
                    .map(str::trim)
                    .filter(|d| {
                        !d.is_empty()
                            && !d.contains('@')
                            && !d.to_ascii_lowercase().starts_with("users/")
                    })
                    .map(str::to_string)
            }
        } else {
            sender["displayName"].as_str().map(str::to_string)
        };

        Ok(Some(PlatformMessage {
            platform: "google_chat".to_string(),
            chat_id: space,
            user_id: canonical_user,
            username,
            text,
            reply_to_message_id: thread_opt.or_else(|| {
                (!msg_name.is_empty()).then(|| msg_name.to_string())
            }),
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
        let (raw_space, raw_thread) = match space.split_once("::thread::") {
            Some((s, t)) if !t.trim().is_empty() => (s.trim(), Some(t.trim())),
            Some((s, _)) => (s.trim(), None),
            None => (space, None),
        };
        let target_space = Self::validate_space_name(raw_space)?;
        let thread_name = match raw_thread {
            Some(t) => Some(Self::validate_thread_name(t, Some(target_space))?),
            None => None,
        };
        let url = if let Some(tok) = &self.access_token {
            let mut u = format!("{}/{target_space}/messages", self.api_base);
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
                    .map_err(|e| format!("Google Chat send fehlgeschlagen: {}", e.without_url()))?;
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
                .map_err(|e| format!("Google Chat Webhook send fehlgeschlagen: {}", e.without_url()))?;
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

    #[tokio::test]
    async fn google_chat_rejects_space_traversal_deduplicates_replays_and_matches_bot_runner_auth() {
        let adapter = GoogleChatAdapter::new("tok-sec", Some("oauth"), None, None);

        for bad_space in [
            "../admin",
            "spaces/../admin",
            "spaces/AAA/../../v1/users",
            "spaces/AAA?key=evil",
            "spaces/AAA#frag",
            "spaces/AAA%2f..",
            "spaces/AAA\\evil",
            "spaces/AAA bbb",
            "spaces/AAA\r\n",
            "users/1001",
        ] {
            assert!(
                GoogleChatAdapter::validate_space_name(bad_space).is_err(),
                "must reject invalid space {bad_space:?}"
            );
            let ev = json!({
                "token": "tok-sec",
                "space": { "name": bad_space },
                "message": {
                    "name": "spaces/AAA/messages/m1",
                    "sender": { "name": "users/1001", "type": "HUMAN" },
                    "text": "hi"
                }
            });
            assert!(
                adapter.handle_event(&ev, None, None).is_err(),
                "handle_event must reject traversal space {bad_space:?}"
            );
            assert!(
                adapter.send(bad_space, "hi").await.is_err(),
                "send must reject traversal space {bad_space:?}"
            );
        }

        // Bad thread_name (traversal or cross-space mismatch) rejected too
        assert!(
            adapter
                .send("spaces/AAA::thread::spaces/BBB/threads/t1", "hi")
                .await
                .is_err()
        );
        assert!(
            adapter
                .send("spaces/AAA::thread::spaces/AAA/threads/t1?x=1", "hi")
                .await
                .is_err()
        );

        // Webhook replay protection on `message.name`
        let replay_ev = json!({
            "token": "tok-sec",
            "space": { "name": "spaces/AAA" },
            "message": {
                "name": "spaces/AAA/messages/replay-1",
                "sender": { "name": "users/1001", "email": "Alice@Example.com", "displayName": "Alice", "type": "HUMAN" },
                "text": "Once only"
            }
        });
        let first = adapter.handle_event(&replay_ev, None, None).unwrap();
        assert!(first.is_some());
        let second = adapter.handle_event(&replay_ev, None, None).unwrap();
        assert!(second.is_none(), "replayed Google Chat message.name must be ignored");

        // End-to-end parity with `is_platform_sender_authorized` when sender has both `users/...` and verified `email`
        let pm = first.unwrap();
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.set_config("google_chat.allowed_senders", "alice@example.com")
            .unwrap();
        assert!(crate::is_platform_sender_authorized(
            &db,
            "google_chat",
            &pm.user_id,
            pm.username.as_deref()
        ));
    }
}
