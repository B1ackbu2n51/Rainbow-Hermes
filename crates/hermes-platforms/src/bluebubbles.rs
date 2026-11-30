//! Nativer BlueBubbles-Adapter (macOS iMessage REST API + Webhook).
//!
//! Config-Keys: `bluebubbles.enabled`, `bluebubbles.server_url`, `bluebubbles.password`,
//! `bluebubbles.webhook_secret`, `bluebubbles.allowed_users` / `bluebubbles.allowed_senders`.
//!
//! Gateway-Ingress: `POST /api/platforms/bluebubbles/webhook` (Fail-Closed: verlangt
//! `bluebubbles.webhook_secret` bzw. `bluebubbles.password` per Header oder Query).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{BoundedDedupCache, PlatformAdapter, PlatformMessage, constant_time_eq, percent_encode_segment};

const BLUEBUBBLES_DEDUP_CAPACITY: usize = 1024;

pub struct BlueBubblesAdapter {
    client: reqwest::Client,
    server_url: String,
    password: String,
    webhook_secret: String,
    allowed_senders: Vec<String>,
    seen_ids: Mutex<BoundedDedupCache>,
}

impl BlueBubblesAdapter {
    pub fn new(server_url: &str, password: &str, webhook_secret: Option<&str>) -> Self {
        let pw = password.trim().to_string();
        let wh_sec = webhook_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| pw.clone());
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            server_url: server_url.trim_end_matches('/').to_string(),
            password: pw,
            webhook_secret: wh_sec,
            allowed_senders: Vec::new(),
            seen_ids: Mutex::new(BoundedDedupCache::new(BLUEBUBBLES_DEDUP_CAPACITY)),
        }
    }

    fn redact_secrets(&self, raw: &str) -> String {
        let mut out = raw.to_string();
        let encoded_pw = percent_encode_segment(&self.password);
        if !encoded_pw.is_empty() {
            out = out.replace(&encoded_pw, "<REDACTED>");
        }
        if !self.password.is_empty() {
            out = out.replace(&self.password, "<REDACTED>");
        }
        let encoded_wh = percent_encode_segment(&self.webhook_secret);
        if !encoded_wh.is_empty() {
            out = out.replace(&encoded_wh, "<REDACTED>");
        }
        if !self.webhook_secret.is_empty() {
            out = out.replace(&self.webhook_secret, "<REDACTED>");
        }
        out
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| Self::normalize_address(&s))
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn normalize_address(raw: &str) -> String {
        let stripped = raw
            .trim()
            .strip_prefix("bluebubbles:")
            .or_else(|| raw.trim().strip_prefix("imessage:"))
            .unwrap_or(raw.trim())
            .trim();
        let after_semi = stripped.rsplit(';').next().unwrap_or(stripped).trim();
        let compact: String = after_semi
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '(' | ')'))
            .collect();
        let digits = compact.strip_prefix('+').unwrap_or(&compact);
        if digits.len() >= 6 && digits.chars().all(|c| c.is_ascii_digit()) {
            format!("+{digits}")
        } else {
            after_semi.to_ascii_lowercase()
        }
    }

    pub fn verify_webhook_auth(
        &self,
        auth_header: Option<&str>,
        header_secret: Option<&str>,
        query_password: Option<&str>,
    ) -> bool {
        if self.webhook_secret.is_empty() {
            return false;
        }
        let candidates = [
            header_secret,
            query_password,
            auth_header
                .and_then(|h| h.trim().strip_prefix("Bearer ").or_else(|| h.trim().strip_prefix("bearer "))),
        ];
        candidates
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|cand| constant_time_eq(self.webhook_secret.as_bytes(), cand.as_bytes()))
    }

    pub fn handle_webhook(
        &self,
        payload: &Value,
        auth_header: Option<&str>,
        header_secret: Option<&str>,
        query_password: Option<&str>,
    ) -> Result<Option<PlatformMessage>, String> {
        if !self.verify_webhook_auth(auth_header, header_secret, query_password) {
            return Err("BlueBubbles Secret/Password ungültig oder nicht konfiguriert (fail-closed)".into());
        }
        let event_type = payload["type"].as_str().unwrap_or("new-message");
        if !matches!(event_type, "new-message" | "message") {
            return Ok(None);
        }
        let data = payload.get("data").filter(|d| d.is_object()).unwrap_or(payload);
        if data["isFromMe"].as_bool() == Some(true)
            || data["associatedMessageType"].as_i64().is_some_and(|t| t != 0)
        {
            return Ok(None);
        }
        let text = data["text"].as_str().unwrap_or("").trim().to_string();
        if text.is_empty() {
            return Ok(None);
        }
        let sender_raw = data["handle"]["address"]
            .as_str()
            .or_else(|| data["sender"].as_str())
            .unwrap_or("");
        let canonical = Self::normalize_address(sender_raw);
        if canonical.is_empty() {
            return Ok(None);
        }
        if !self.allowed_senders.is_empty()
            && !self.allowed_senders.iter().any(|s| s == &canonical)
        {
            return Ok(None);
        }
        let msg_guid = data["guid"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(guid) = msg_guid {
            let is_fresh = self
                .seen_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_insert(guid);
            if !is_fresh {
                return Ok(None);
            }
        }
        let chat_guid = data["chats"][0]["guid"]
            .as_str()
            .or_else(|| data["chatGuid"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("iMessage;-;{canonical}"));
        let ts_ms = data["dateCreated"].as_f64().unwrap_or(0.0);
        Ok(Some(PlatformMessage {
            platform: "bluebubbles".to_string(),
            chat_id: chat_guid,
            user_id: canonical,
            username: data["handle"]["displayName"].as_str().map(str::to_string),
            text,
            reply_to_message_id: msg_guid.map(str::to_string),
            timestamp: if ts_ms > 1e12 {
                ts_ms / 1000.0
            } else {
                chrono::Utc::now().timestamp() as f64
            },
        }))
    }

    fn resolve_chat_guid(chat_id: &str) -> String {
        let stripped = chat_id
            .strip_prefix("bluebubbles:")
            .unwrap_or(chat_id)
            .trim();
        if stripped.contains(';') {
            stripped.to_string()
        } else {
            format!("iMessage;-;{}", Self::normalize_address(stripped))
        }
    }

    fn map_tapback(emoji: &str) -> &'static str {
        match emoji.trim() {
            "❤️" | "❤" | "♥" | "love" => "love",
            "👍" | "like" => "like",
            "👎" | "dislike" => "dislike",
            "😂" | "😆" | "laugh" => "laugh",
            "‼️" | "!" | "emphasize" => "emphasize",
            "❓" | "?" | "question" => "question",
            _ => "like",
        }
    }
}

#[async_trait]
impl PlatformAdapter for BlueBubblesAdapter {
    fn name(&self) -> &'static str {
        "bluebubbles"
    }

    async fn run(self: Arc<Self>, _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        // Push-basiert über `POST /api/platforms/bluebubbles/webhook`.
        std::future::pending::<()>().await;
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let chat_guid = Self::resolve_chat_guid(chat_id);
        let url = format!(
            "{}/api/v1/message/text?password={}",
            self.server_url,
            percent_encode_segment(&self.password)
        );
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            let resp = self
                .client
                .post(&url)
                .json(&json!({
                    "chatGuid": chat_guid,
                    "tempGuid": format!("temp-{}", Uuid::new_v4()),
                    "message": chunk,
                    "method": "private-api"
                }))
                .send()
                .await
                .map_err(|e| {
                    let clean = self.redact_secrets(&e.without_url().to_string());
                    format!("BlueBubbles send fehlgeschlagen: {clean}")
                })?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(self.redact_secrets(&format!(
                    "BlueBubbles HTTP {}: {v}",
                    status.as_u16()
                )));
            }
            last_id = v["data"]["guid"].as_str().unwrap_or("ok").to_string();
        }
        Ok(last_id)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let chat_guid = Self::resolve_chat_guid(chat_id);
        let url = format!(
            "{}/api/v1/message/react?password={}",
            self.server_url,
            percent_encode_segment(&self.password)
        );
        let resp = self
            .client
            .post(&url)
            .json(&json!({
                "chatGuid": chat_guid,
                "selectedMessageGuid": message_id,
                "reaction": Self::map_tapback(emoji)
            }))
            .send()
            .await
            .map_err(|e| {
                let clean = self.redact_secrets(&e.without_url().to_string());
                format!("BlueBubbles react fehlgeschlagen: {clean}")
            })?;
        if !resp.status().is_success() {
            return Err(self.redact_secrets(&format!(
                "BlueBubbles react HTTP {}",
                resp.status().as_u16()
            )));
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
    fn bluebubbles_webhook_fail_closed_anti_spoof_and_echo() {
        let unset = BlueBubblesAdapter::new("http://127.0.0.1:1234", "", None);
        assert!(unset.handle_webhook(&json!({"type":"new-message"}), None, None, None).is_err());

        let adapter = BlueBubblesAdapter::new("http://127.0.0.1:1234", "bb-pw", Some("wh-sec"))
            .with_allowed_senders(vec!["+49170111222".into()]);

        let spoof = json!({
            "type": "new-message",
            "data": {
                "guid": "msg-1",
                "isFromMe": false,
                "handle": { "address": "+49170999888", "displayName": "+49170111222" },
                "text": "Attack"
            }
        });
        assert!(adapter.handle_webhook(&spoof, None, Some("wrong"), None).is_err());
        assert!(adapter.handle_webhook(&spoof, None, Some("wh-sec"), None).unwrap().is_none());

        let echo = json!({
            "type": "new-message",
            "data": {
                "guid": "msg-2",
                "isFromMe": true,
                "handle": { "address": "+49170111222" },
                "text": "Own echo"
            }
        });
        assert!(adapter.handle_webhook(&echo, None, None, Some("wh-sec")).unwrap().is_none());

        let ok = json!({
            "type": "new-message",
            "data": {
                "guid": "msg-3",
                "isFromMe": false,
                "chats": [{ "guid": "iMessage;-;+49170111222" }],
                "handle": { "address": "49170111222" },
                "text": "Hallo iMessage"
            }
        });
        let pm = adapter
            .handle_webhook(&ok, Some("Bearer wh-sec"), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(pm.user_id, "+49170111222");
        assert_eq!(pm.chat_id, "iMessage;-;+49170111222");
    }

    #[tokio::test]
    async fn bluebubbles_mock_send_and_tapback_react() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let cap_srv = Arc::clone(&captured);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cap_req = Arc::clone(&cap_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    cap_req
                        .lock()
                        .await
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let body = json!({ "status": 200, "data": { "guid": "bb-out-1" } }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = BlueBubblesAdapter::new(&format!("http://127.0.0.1:{port}"), "pw99", None);
        assert_eq!(adapter.send("+49170111222", "Hi").await.unwrap(), "bb-out-1");
        adapter.react("iMessage;-;+49170111222", "msg-3", "❤️").await.unwrap();
        let reqs = captured.lock().await;
        assert!(reqs[0].contains("/api/v1/message/text?password=pw99"));
        assert!(reqs[1].contains("\"reaction\":\"love\""));
    }

    #[test]
    fn bluebubbles_address_normalization_tapbacks_and_webhook_variants() {
        assert_eq!(BlueBubblesAdapter::normalize_address("bluebubbles:+49 170-111 (222)"), "+49170111222");
        assert_eq!(BlueBubblesAdapter::normalize_address("imessage:;+1 (555) 123-4567"), "+15551234567");
        assert_eq!(BlueBubblesAdapter::normalize_address("iMessage;-;Alice@Example.COM"), "alice@example.com");
        assert_eq!(BlueBubblesAdapter::resolve_chat_guid("bluebubbles:Alice@Example.COM"), "iMessage;-;alice@example.com");
        assert_eq!(BlueBubblesAdapter::resolve_chat_guid("SMS;-;+15550001"), "SMS;-;+15550001");

        assert_eq!(BlueBubblesAdapter::map_tapback("❤️"), "love");
        assert_eq!(BlueBubblesAdapter::map_tapback("👍"), "like");
        assert_eq!(BlueBubblesAdapter::map_tapback("👎"), "dislike");
        assert_eq!(BlueBubblesAdapter::map_tapback("😂"), "laugh");
        assert_eq!(BlueBubblesAdapter::map_tapback("‼️"), "emphasize");
        assert_eq!(BlueBubblesAdapter::map_tapback("❓"), "question");
        assert_eq!(BlueBubblesAdapter::map_tapback("🔥"), "like");

        let adapter = BlueBubblesAdapter::new("http://127.0.0.1:1234", "pw-only", None);
        assert!(adapter.verify_webhook_auth(Some("bearer pw-only"), None, None));
        assert!(adapter.verify_webhook_auth(None, Some("pw-only"), None));
        assert!(!adapter.verify_webhook_auth(None, Some(""), Some("wrong")));

        // Tapback / non-message / empty text / empty sender events ignored cleanly
        assert!(adapter.handle_webhook(&json!({"type":"typing-indicator"}), Some("Bearer pw-only"), None, None).unwrap().is_none());
        assert!(adapter.handle_webhook(&json!({"type":"new-message","data":{"associatedMessageType":2000,"text":"Liked","handle":{"address":"a@b.c"}}}), Some("Bearer pw-only"), None, None).unwrap().is_none());
        assert!(adapter.handle_webhook(&json!({"type":"new-message","data":{"text":"  ","handle":{"address":"a@b.c"}}}), Some("Bearer pw-only"), None, None).unwrap().is_none());

        // Fallback fields `sender` + `chatGuid` + `dateCreated` ms -> s
        let fallback_payload = json!({
            "type": "message",
            "guid": "g-fb",
            "sender": "Alice@Example.com",
            "chatGuid": "iMessage;-;alice@example.com",
            "dateCreated": 1730000123000.0,
            "text": "Fallback msg"
        });
        let pm = adapter
            .handle_webhook(&fallback_payload, None, Some("pw-only"), None)
            .unwrap()
            .unwrap();
        assert_eq!(pm.user_id, "alice@example.com");
        assert_eq!(pm.chat_id, "iMessage;-;alice@example.com");
        assert_eq!(pm.timestamp, 1730000123.0);
    }

    #[tokio::test]
    async fn bluebubbles_send_and_react_propagate_http_errors() {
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
                    let body = json!({"status": 500, "error": "boom"}).to_string();
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = BlueBubblesAdapter::new(&format!("http://127.0.0.1:{port}"), "pw", None);
        assert_eq!(adapter.name(), "bluebubbles");
        let send_err = adapter.send("+49170111222", "hello").await.unwrap_err();
        assert!(send_err.contains("500"));
        let react_err = adapter.react("iMessage;-;+49170111222", "m1", "👎").await.unwrap_err();
        assert!(react_err.contains("500"));
    }

    #[tokio::test]
    async fn bluebubbles_redacts_password_on_network_error_and_deduplicates_webhook_replays() {
        let secret_pw = "bb$uperSecret!2026";
        let encoded_pw = percent_encode_segment(secret_pw);
        // Closed local port -> immediate connection refused reqwest::Error
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = probe.local_addr().unwrap().port();
        drop(probe);

        let adapter = BlueBubblesAdapter::new(
            &format!("http://127.0.0.1:{closed_port}"),
            secret_pw,
            Some("wh-tok"),
        );
        let send_err = adapter.send("+49170111222", "hi").await.unwrap_err();
        assert!(!send_err.contains(secret_pw), "raw password leaked: {send_err}");
        assert!(!send_err.contains(&encoded_pw), "encoded password leaked: {send_err}");
        assert!(!send_err.contains("password="), "query password leaked: {send_err}");

        let react_err = adapter
            .react("iMessage;-;+49170111222", "g1", "👍")
            .await
            .unwrap_err();
        assert!(!react_err.contains(secret_pw), "raw password leaked: {react_err}");
        assert!(!react_err.contains(&encoded_pw), "encoded password leaked: {react_err}");

        // Webhook replay protection on `data.guid`
        let payload = json!({
            "type": "new-message",
            "data": {
                "guid": "guid-replay-99",
                "isFromMe": false,
                "handle": { "address": "+49170111222" },
                "text": "Once"
            }
        });
        assert!(
            adapter
                .handle_webhook(&payload, Some("Bearer wh-tok"), None, None)
                .unwrap()
                .is_some()
        );
        assert!(
            adapter
                .handle_webhook(&payload, Some("Bearer wh-tok"), None, None)
                .unwrap()
                .is_none(),
            "replayed BlueBubbles guid must be ignored"
        );
    }
}
