//! Nativer LINE Messaging API v2 Adapter (Webhook + Push REST).
//!
//! Config-Keys: `line.enabled`, `line.channel_access_token`, `line.channel_secret`,
//! `line.api_base`, `line.allowed_users` / `line.allowed_senders`.
//!
//! Gateway-Ingress: `POST /api/platforms/line/webhook` (Fail-Closed: verlangt
//! `X-Line-Signature` als Base64-HMAC-SHA256 über den Request-Body).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::{BoundedDedupCache, PlatformAdapter, PlatformMessage, constant_time_eq};

type HmacSha256 = Hmac<Sha256>;
const LINE_DEDUP_CAPACITY: usize = 1024;

pub struct LineAdapter {
    client: reqwest::Client,
    api_base: String,
    channel_access_token: String,
    channel_secret: String,
    allowed_senders: Vec<String>,
    seen_ids: Mutex<BoundedDedupCache>,
}

impl LineAdapter {
    pub fn new(
        channel_access_token: &str,
        channel_secret: &str,
        api_base: Option<&str>,
    ) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            api_base: api_base
                .unwrap_or("https://api.line.me/v2/bot")
                .trim_end_matches('/')
                .to_string(),
            channel_access_token: channel_access_token.trim().to_string(),
            channel_secret: channel_secret.trim().to_string(),
            allowed_senders: Vec::new(),
            seen_ids: Mutex::new(BoundedDedupCache::new(LINE_DEDUP_CAPACITY)),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| {
                s.trim()
                    .strip_prefix("line:")
                    .unwrap_or(s.trim())
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Berechnet `X-Line-Signature` (`base64(HMAC-SHA256(channel_secret, body))`).
    pub fn compute_signature(channel_secret: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(channel_secret.as_bytes()).expect("HMAC-Key");
        mac.update(body);
        base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
    }

    /// Fail-Closed-Verifikation von `X-Line-Signature`.
    pub fn verify_signature(&self, header_sig: &str, body: &[u8]) -> bool {
        if self.channel_secret.is_empty() {
            return false;
        }
        let expected = Self::compute_signature(&self.channel_secret, body);
        constant_time_eq(expected.as_bytes(), header_sig.trim().as_bytes())
    }

    pub fn process_webhook(
        &self,
        signature_header: &str,
        body: &[u8],
    ) -> Result<Vec<PlatformMessage>, String> {
        if !self.verify_signature(signature_header, body) {
            return Err("Ungültige oder fehlende X-Line-Signature".into());
        }
        let v: Value =
            serde_json::from_slice(body).map_err(|e| format!("Ungültiges LINE JSON: {e}"))?;
        Ok(self.parse_events(&v))
    }

    pub fn parse_events(&self, body: &Value) -> Vec<PlatformMessage> {
        let mut out = Vec::new();
        let Some(events) = body["events"].as_array() else {
            return out;
        };
        for ev in events {
            if ev["type"].as_str() != Some("message") {
                continue;
            }
            if ev["message"]["type"].as_str() != Some("text") {
                continue;
            }
            let text = ev["message"]["text"].as_str().unwrap_or("").trim().to_string();
            if text.is_empty() {
                continue;
            }
            let Some(user_id) = ev["source"]["userId"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if !self.allowed_senders.is_empty()
                && !self.allowed_senders.iter().any(|s| s == user_id)
            {
                continue;
            }
            let dedup_id = ev["webhookEventId"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    ev["message"]["id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            if let Some(id) = dedup_id {
                let is_fresh = self
                    .seen_ids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_and_insert(id);
                if !is_fresh {
                    continue;
                }
            }
            let chat_id = ev["source"]["groupId"]
                .as_str()
                .or_else(|| ev["source"]["roomId"].as_str())
                .unwrap_or(user_id)
                .trim()
                .to_string();
            let ts = ev["timestamp"]
                .as_f64()
                .map(|ms| if ms > 1e12 { ms / 1000.0 } else { ms })
                .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64);
            out.push(PlatformMessage {
                platform: "line".to_string(),
                chat_id,
                user_id: user_id.to_string(),
                username: None,
                text,
                reply_to_message_id: ev["message"]["id"].as_str().map(str::to_string),
                timestamp: ts,
            });
        }
        out
    }
}

#[async_trait]
impl PlatformAdapter for LineAdapter {
    fn name(&self) -> &'static str {
        "line"
    }

    async fn run(self: Arc<Self>, _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        // Push-basiert über `POST /api/platforms/line/webhook`.
        std::future::pending::<()>().await;
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let to = chat_id.strip_prefix("line:").unwrap_or(chat_id).trim();
        let url = format!("{}/message/push", self.api_base);
        let chunks = crate::chunk_message(content, 5000);
        // LINE erlaubt max. 5 Message-Objekte pro Push-API-Call.
        for batch in chunks.chunks(5) {
            let messages: Vec<Value> = batch
                .iter()
                .map(|c| json!({ "type": "text", "text": c }))
                .collect();
            let resp = self
                .client
                .post(&url)
                .bearer_auth(&self.channel_access_token)
                .json(&json!({
                    "to": to,
                    "messages": messages,
                }))
                .send()
                .await
                .map_err(|e| format!("LINE send fehlgeschlagen: {}", e.without_url()))?;
            let status = resp.status();
            if !status.is_success() {
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!("LINE HTTP {}: {txt}", status.as_u16()));
            }
        }
        Ok("ok".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn line_hmac_signature_is_fail_closed_and_enforces_allowlist() {
        let no_sec = LineAdapter::new("acc", "", None);
        assert!(!no_sec.verify_signature("anything", b"{}"));

        let adapter = LineAdapter::new("acc-tok", "line-secret-1", None)
            .with_allowed_senders(vec!["U123456".into()]);
        let payload = json!({
            "events": [
                {
                    "type": "message",
                    "timestamp": 1730000000000i64,
                    "source": { "type": "user", "userId": "U123456" },
                    "message": { "id": "m1", "type": "text", "text": "Hallo LINE" }
                },
                {
                    "type": "message",
                    "timestamp": 1730000001000i64,
                    "source": { "type": "group", "groupId": "C999", "userId": "U999999" },
                    "message": { "id": "m2", "type": "text", "text": "Fremd" }
                },
                {
                    "type": "message",
                    "source": { "type": "group", "groupId": "C999" },
                    "message": { "id": "m3", "type": "text", "text": "Ohne userId" }
                }
            ]
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let sig = LineAdapter::compute_signature("line-secret-1", &raw);
        assert!(adapter.process_webhook("bad-sig", &raw).is_err());

        let msgs = adapter.process_webhook(&sig, &raw).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].user_id, "U123456");
        assert_eq!(msgs[0].text, "Hallo LINE");
    }

    #[tokio::test]
    async fn line_mock_push_send_and_chunking() {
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
                    let mut buf = vec![0u8; 32768];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    cap_req
                        .lock()
                        .await
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = LineAdapter::new(
            "line-channel-tok",
            "sec",
            Some(&format!("http://127.0.0.1:{port}/v2/bot")),
        );
        adapter.send("U123456", &"A".repeat(6500)).await.unwrap();
        let reqs = captured.lock().await;
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].contains("/v2/bot/message/push"));
        assert!(reqs[0].to_ascii_lowercase().contains("authorization: bearer line-channel-tok"));
    }

    #[test]
    fn line_parse_events_handles_group_room_empty_non_text_and_timestamp_variants() {
        let adapter = LineAdapter::new("acc", "sec", None);
        assert!(adapter.process_webhook(&LineAdapter::compute_signature("sec", b"not-json"), b"not-json").is_err());

        let payload = json!({
            "events": [
                { "type": "follow", "source": { "userId": "U1" } },
                { "type": "message", "source": { "userId": "U1" }, "message": { "type": "image" } },
                { "type": "message", "source": { "userId": "U1" }, "message": { "type": "text", "text": "   " } },
                {
                    "type": "message",
                    "timestamp": 1730000005i64,
                    "source": { "type": "group", "groupId": " G_grp ", "userId": "U_g" },
                    "message": { "id": "mg", "type": "text", "text": "  group msg  " }
                },
                {
                    "type": "message",
                    "timestamp": 1730000006000i64,
                    "source": { "type": "room", "roomId": "R_room", "userId": "U_r" },
                    "message": { "id": "mr", "type": "text", "text": "room msg" }
                }
            ]
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let sig = LineAdapter::compute_signature("sec", &raw);
        let msgs = adapter.process_webhook(&sig, &raw).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].platform, "line");
        assert_eq!(msgs[0].chat_id, "G_grp");
        assert_eq!(msgs[0].text, "group msg");
        assert_eq!(msgs[0].timestamp, 1730000005.0);
        assert_eq!(msgs[1].chat_id, "R_room");
        assert_eq!(msgs[1].timestamp, 1730000006.0);
        assert_eq!(msgs[1].reply_to_message_id.as_deref(), Some("mr"));
    }

    #[tokio::test]
    async fn line_send_batches_over_five_chunks_and_propagates_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bodies_srv = Arc::clone(&bodies);
        let fail_srv = Arc::clone(&fail_mode);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let b_srv = Arc::clone(&bodies_srv);
                let f_srv = Arc::clone(&fail_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                    b_srv.lock().await.push(raw);
                    let resp = if f_srv.load(std::sync::atomic::Ordering::Relaxed) {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 10\r\nConnection: close\r\n\r\nbad token!"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = LineAdapter::new("tok", "sec", Some(&format!("http://127.0.0.1:{port}/v2/bot")));
        assert_eq!(adapter.name(), "line");
        // >25,000 chars => 6 chunks of <=5000 => 2 push batches (5 + 1)
        adapter.send("line:U_batch", &"B".repeat(26_000)).await.unwrap();
        {
            let reqs = bodies.lock().await;
            assert_eq!(reqs.len(), 2, "6 chunks must split into 2 LINE push batches");
            assert!(reqs[0].contains("\"to\":\"U_batch\""));
        }

        fail_mode.store(true, std::sync::atomic::Ordering::Relaxed);
        let err = adapter.send("U_batch", "hi").await.unwrap_err();
        assert!(err.contains("401"));
    }

    #[test]
    fn line_deduplicates_replayed_webhook_events() {
        let adapter = LineAdapter::new("acc", "sec", None);
        let payload = json!({
            "events": [{
                "webhookEventId": "01HXYZREPLAY",
                "type": "message",
                "source": { "type": "user", "userId": "U1" },
                "message": { "id": "m_100", "type": "text", "text": "Hello once" }
            }]
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let sig = LineAdapter::compute_signature("sec", &raw);
        assert_eq!(adapter.process_webhook(&sig, &raw).unwrap().len(), 1);
        assert!(
            adapter.process_webhook(&sig, &raw).unwrap().is_empty(),
            "replayed LINE webhookEventId must be ignored"
        );
    }
}
