//! Nativer WhatsApp-Adapter über HTTP/JSON-Bridge (Baileys/whatsmeow REST-Bridge).
//!
//! Config-Keys: `whatsapp.enabled`, `whatsapp.bridge_url` (Default `http://127.0.0.1:3001`),
//! `whatsapp.bridge_token`, `whatsapp.allowed_users` / `whatsapp.allowed_senders` / `whatsapp.allow_from`,
//! `whatsapp.allowed_groups` / `whatsapp.group_allow_from`.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, Ordering},
};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{BoundedDedupCache, PlatformAdapter, PlatformMessage};

const WHATSAPP_DEDUP_CAPACITY: usize = 512;

pub struct WhatsAppAdapter {
    client: reqwest::Client,
    bridge_url: String,
    bridge_token: Option<String>,
    own_jid: Option<String>,
    allowed_senders: Vec<String>,
    allowed_groups: Vec<String>,
    last_ts_ms: AtomicI64,
    seen_ids: Mutex<BoundedDedupCache>,
}

impl WhatsAppAdapter {
    pub fn new(bridge_url: &str, bridge_token: Option<&str>, own_jid: Option<&str>) -> Self {
        let initial_since_ms = chrono::Utc::now().timestamp_millis().max(1);
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            bridge_url: bridge_url.trim_end_matches('/').to_string(),
            bridge_token: bridge_token
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            own_jid: own_jid
                .map(Self::normalize_sender_id)
                .filter(|s| !s.is_empty()),
            allowed_senders: Vec::new(),
            allowed_groups: Vec::new(),
            last_ts_ms: AtomicI64::new(initial_since_ms),
            seen_ids: Mutex::new(BoundedDedupCache::new(WHATSAPP_DEDUP_CAPACITY)),
        }
    }

    pub fn with_since_ms(self, since_ms: i64) -> Self {
        self.last_ts_ms.store(since_ms.max(0), Ordering::Relaxed);
        self
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| Self::normalize_sender_id(&s))
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn with_allowed_groups(mut self, groups: Vec<String>) -> Self {
        self.allowed_groups = groups
            .into_iter()
            .map(|g| g.trim().to_ascii_lowercase())
            .filter(|g| !g.is_empty())
            .collect();
        self
    }

    /// Kanonisiert eine WhatsApp-JID / Telefonnummer (entfernt `@s.whatsapp.net`, `@c.us` und
    /// Multi-Device-Suffix `:12`), vertraut niemals `pushName`.
    pub fn normalize_sender_id(raw: &str) -> String {
        let mut s = raw.trim();
        s = s.strip_prefix("whatsapp:").unwrap_or(s).trim();
        if let Some((user_part, domain)) = s.split_once('@') {
            if domain.eq_ignore_ascii_case("g.us") {
                return s.to_ascii_lowercase();
            }
            let base = user_part.split(':').next().unwrap_or(user_part).trim();
            if !domain.eq_ignore_ascii_case("lid") {
                let compact: String = base
                    .chars()
                    .filter(|c| !matches!(c, ' ' | '-' | '(' | ')'))
                    .collect();
                let digits = compact.strip_prefix('+').unwrap_or(&compact);
                if digits.len() >= 6 && digits.chars().all(|c| c.is_ascii_digit()) {
                    return format!("+{digits}");
                }
            }
            return format!("{}@{}", base.to_ascii_lowercase(), domain.to_ascii_lowercase());
        }
        let compact: String = s
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '(' | ')'))
            .collect();
        let digits = compact.strip_prefix('+').unwrap_or(&compact);
        if digits.len() >= 6 && digits.chars().all(|c| c.is_ascii_digit()) {
            format!("+{digits}")
        } else {
            s.to_ascii_lowercase()
        }
    }

    pub fn normalize_event(item: &Value) -> Option<PlatformMessage> {
        if item["fromMe"].as_bool() == Some(true) || item["isFromMe"].as_bool() == Some(true) {
            return None;
        }
        let text = item["text"]
            .as_str()
            .or_else(|| item["body"].as_str())
            .or_else(|| item["message"]["conversation"].as_str())
            .or_else(|| item["message"]["extendedTextMessage"]["text"].as_str())?
            .trim()
            .to_string();
        if text.is_empty() {
            return None;
        }
        let chat_raw = item["chat_id"]
            .as_str()
            .or_else(|| item["remoteJid"].as_str())
            .or_else(|| item["from"].as_str())?
            .trim();
        if chat_raw.is_empty() || chat_raw.eq_ignore_ascii_case("status@broadcast") {
            return None;
        }
        let is_group = chat_raw.to_ascii_lowercase().ends_with("@g.us");
        let sender_raw = if is_group {
            item["participant"]
                .as_str()
                .or_else(|| item["sender"].as_str())
                .or_else(|| item["author"].as_str())?
        } else {
            item["sender"]
                .as_str()
                .or_else(|| item["participant"].as_str())
                .unwrap_or(chat_raw)
        };
        let canonical_user = Self::normalize_sender_id(sender_raw);
        if canonical_user.is_empty() {
            return None;
        }
        let chat_id = if is_group {
            chat_raw.to_ascii_lowercase()
        } else {
            canonical_user.clone()
        };
        let raw_ts = item["timestamp"].as_f64().unwrap_or(0.0);
        let ts = if raw_ts > 1e12 {
            raw_ts / 1000.0
        } else if raw_ts > 0.0 {
            raw_ts
        } else {
            chrono::Utc::now().timestamp() as f64
        };
        Some(PlatformMessage {
            platform: "whatsapp".to_string(),
            chat_id,
            user_id: canonical_user,
            username: item["pushName"]
                .as_str()
                .or_else(|| item["senderName"].as_str())
                .map(str::to_string),
            text,
            reply_to_message_id: item["id"]
                .as_str()
                .or_else(|| item["quotedId"].as_str())
                .map(str::to_string),
            timestamp: ts,
        })
    }

    pub async fn poll_once(&self) -> Result<Vec<PlatformMessage>, String> {
        let since = self.last_ts_ms.load(Ordering::Relaxed);
        let url = format!("{}/messages?since={since}", self.bridge_url);
        let mut req = self.client.get(&url);
        if let Some(tok) = &self.bridge_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("WhatsApp poll fehlgeschlagen: {}", e.without_url()))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("WhatsApp JSON-Fehler ({status}): {}", e.without_url()))?;
        if !status.is_success() {
            return Err(format!("WhatsApp Bridge HTTP {}: {body}", status.as_u16()));
        }
        let arr = body
            .as_array()
            .or_else(|| body["messages"].as_array())
            .cloned()
            .unwrap_or_default();

        let mut max_ts_ms = since;
        let mut out = Vec::new();
        for item in &arr {
            let item_ts_ms = item["timestamp"].as_f64().and_then(|ts| {
                if ts > 1e12 {
                    Some(ts as i64)
                } else if ts > 0.0 {
                    Some((ts * 1000.0) as i64)
                } else {
                    None
                }
            });
            if since > 0
                && let Some(ts_ms) = item_ts_ms
                && ts_ms < since
            {
                continue;
            }
            let Some(pm) = Self::normalize_event(item) else {
                continue;
            };
            if self
                .own_jid
                .as_deref()
                .is_some_and(|own| own == pm.user_id)
            {
                continue;
            }
            if !self.allowed_senders.is_empty()
                && !self.allowed_senders.iter().any(|s| s == &pm.user_id)
            {
                continue;
            }
            if pm.chat_id.ends_with("@g.us")
                && !self.allowed_groups.is_empty()
                && !self
                    .allowed_groups
                    .iter()
                    .any(|g| g.trim_end_matches("@g.us") == pm.chat_id.trim_end_matches("@g.us"))
            {
                continue;
            }
            let dedup_key = item["id"]
                .as_str()
                .or_else(|| item["key"]["id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!(
                        "wa:{}:{}:{}:{}",
                        pm.chat_id,
                        pm.user_id,
                        item_ts_ms.unwrap_or(0),
                        pm.text
                    )
                });
            let is_fresh = self
                .seen_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_insert(&dedup_key);
            if !is_fresh {
                continue;
            }
            if let Some(ts_ms) = item_ts_ms
                && ts_ms > max_ts_ms
            {
                max_ts_ms = ts_ms;
            }
            out.push(pm);
        }
        if max_ts_ms > since {
            self.last_ts_ms.store(max_ts_ms, Ordering::Relaxed);
        }
        Ok(out)
    }
}

#[async_trait]
impl PlatformAdapter for WhatsAppAdapter {
    fn name(&self) -> &'static str {
        "whatsapp"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            match self.poll_once().await {
                Ok(msgs) => {
                    for pm in msgs {
                        let _ = inbound.send(pm);
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(e) => {
                    tracing::warn!("whatsapp polling Fehler: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let to = chat_id.strip_prefix("whatsapp:").unwrap_or(chat_id).trim();
        let url = format!("{}/send", self.bridge_url);
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4096) {
            let mut req = self.client.post(&url).json(&json!({
                "to": to,
                "chat_id": to,
                "message": chunk,
            }));
            if let Some(tok) = &self.bridge_token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("WhatsApp send fehlgeschlagen: {}", e.without_url()))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("WhatsApp send HTTP {}: {v}", status.as_u16()));
            }
            last_id = v["id"]
                .as_str()
                .or_else(|| v["messageId"].as_str())
                .unwrap_or("ok")
                .to_string();
        }
        Ok(last_id)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let to = chat_id.strip_prefix("whatsapp:").unwrap_or(chat_id).trim();
        let url = format!("{}/react", self.bridge_url);
        let mut req = self.client.post(&url).json(&json!({
            "chat_id": to,
            "message_id": message_id,
            "emoji": emoji,
        }));
        if let Some(tok) = &self.bridge_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("WhatsApp react fehlgeschlagen: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("WhatsApp react HTTP {}", resp.status().as_u16()));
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
    fn whatsapp_canonical_id_strips_device_suffix_and_ignores_pushname() {
        assert_eq!(
            WhatsAppAdapter::normalize_sender_id("491701234567:12@s.whatsapp.net"),
            "+491701234567"
        );
        assert_eq!(
            WhatsAppAdapter::normalize_sender_id("whatsapp:+49 170 1234567"),
            "+491701234567"
        );
        let ev = json!({
            "id": "m1",
            "from": "49170999888:3@s.whatsapp.net",
            "pushName": "+491701234567",
            "text": "Hallo",
            "timestamp": 1730000000
        });
        let pm = WhatsAppAdapter::normalize_event(&ev).unwrap();
        assert_eq!(pm.user_id, "+49170999888");
        assert_eq!(pm.username.as_deref(), Some("+491701234567"));
        assert_ne!(pm.user_id, "+491701234567");
    }

    #[test]
    fn whatsapp_ignores_from_me_and_status_broadcast() {
        assert!(
            WhatsAppAdapter::normalize_event(&json!({
                "from": "491701234567@s.whatsapp.net",
                "fromMe": true,
                "text": "echo"
            }))
            .is_none()
        );
        assert!(
            WhatsAppAdapter::normalize_event(&json!({
                "from": "status@broadcast",
                "participant": "491701234567@s.whatsapp.net",
                "text": "story"
            }))
            .is_none()
        );
    }

    #[test]
    fn whatsapp_normalizes_group_participant() {
        let ev = json!({
            "id": "g1",
            "remoteJid": "120363012345@g.us",
            "participant": "49170555666:1@s.whatsapp.net",
            "message": { "extendedTextMessage": { "text": "Group ping" } },
            "timestamp": 1730000005000i64
        });
        let pm = WhatsAppAdapter::normalize_event(&ev).unwrap();
        assert_eq!(pm.chat_id, "120363012345@g.us");
        assert_eq!(pm.user_id, "+49170555666");
        assert_eq!(pm.text, "Group ping");
    }

    #[tokio::test]
    async fn whatsapp_mock_poll_allowlist_send_chunking_and_react() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let captured_srv = Arc::clone(&captured);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let captured_req = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    captured_req.lock().await.push(req.clone());
                    let body = if req.contains("GET /messages") {
                        json!({
                            "messages": [
                                {
                                    "id": "m-allow",
                                    "from": "49170111222:4@s.whatsapp.net",
                                    "pushName": "Alice",
                                    "text": "Allowed",
                                    "timestamp": 1730000010
                                },
                                {
                                    "id": "m-block",
                                    "from": "49170999999@s.whatsapp.net",
                                    "pushName": "+49170111222",
                                    "text": "Spoofed",
                                    "timestamp": 1730000011
                                },
                                {
                                    "id": "m-own",
                                    "from": "49170000000@s.whatsapp.net",
                                    "text": "Own",
                                    "timestamp": 1730000012
                                }
                            ]
                        })
                        .to_string()
                    } else if req.contains("POST /send") {
                        json!({ "id": "wa-sent-1" }).to_string()
                    } else {
                        json!({ "ok": true }).to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = WhatsAppAdapter::new(
            &format!("http://127.0.0.1:{port}"),
            Some("bridge-tok-1"),
            Some("+49170000000"),
        )
        .with_since_ms(0)
        .with_allowed_senders(vec!["+49170111222".to_string()]);
        let msgs = adapter.poll_once().await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].user_id, "+49170111222");
        assert_eq!(msgs[0].text, "Allowed");
        // Second poll against an inclusive bridge returning the exact same message IDs must NOT replay!
        assert!(adapter.poll_once().await.unwrap().is_empty());

        let long_msg = "x".repeat(5000);
        let id = adapter.send("+49170111222", &long_msg).await.unwrap();
        assert_eq!(id, "wa-sent-1");
        adapter.react("whatsapp:+49170111222", "m-allow", "👍").await.unwrap();

        let reqs = captured.lock().await;
        assert!(reqs.iter().any(|r| r.to_ascii_lowercase().contains("authorization: bearer bridge-tok-1")));
        assert!(reqs.iter().any(|r| r.contains("POST /react") && !r.contains("whatsapp:+49170111222")));
        let send_reqs = reqs.iter().filter(|r| r.contains("POST /send")).count();
        assert_eq!(send_reqs, 2, "5000 chars should split into 2 chunks");
    }

    #[test]
    fn whatsapp_normalize_lid_group_and_message_fallbacks() {
        assert_eq!(WhatsAppAdapter::normalize_sender_id("whatsapp:+49 170-12 (34)"), "+491701234");
        assert_eq!(WhatsAppAdapter::normalize_sender_id("99887766:3@lid"), "99887766@lid");
        assert_eq!(WhatsAppAdapter::normalize_sender_id("120363012345@G.US"), "120363012345@g.us");
        assert_eq!(WhatsAppAdapter::normalize_sender_id("491701234567@c.us"), "+491701234567");

        let by_conv = WhatsAppAdapter::normalize_event(&json!({
            "remoteJid": "49170999111@s.whatsapp.net",
            "message": { "conversation": "  from conv  " },
            "timestamp": 1730000200
        }))
        .unwrap();
        assert_eq!(by_conv.user_id, "+49170999111");
        assert_eq!(by_conv.text, "from conv");
        assert_eq!(by_conv.timestamp, 1730000200.0);
    }

    #[tokio::test]
    async fn whatsapp_allowed_groups_filter_and_http_errors() {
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
                    let (status_line, body) = if f.load(std::sync::atomic::Ordering::Relaxed) {
                        ("HTTP/1.1 502 Bad Gateway", json!({"error":"down"}).to_string())
                    } else {
                        (
                            "HTTP/1.1 200 OK",
                            json!([
                                { "id": "g_ok", "remoteJid": "111@g.us", "participant": "49170111222@s.whatsapp.net", "body": "In allowlist", "timestamp": 1000 },
                                { "id": "g_no", "remoteJid": "222@g.us", "participant": "49170111222@s.whatsapp.net", "body": "Wrong group", "timestamp": 1005 }
                            ]).to_string(),
                        )
                    };
                    let resp = format!("{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Default startup cursor (`since = now_ms`) skips historical messages (< now_ms)
        let default_adapter = WhatsAppAdapter::new(&format!("http://127.0.0.1:{port}"), None, None);
        assert!(
            default_adapter.poll_once().await.unwrap().is_empty(),
            "startup poll must skip historical messages older than now_ms"
        );

        let adapter = WhatsAppAdapter::new(&format!("http://127.0.0.1:{port}"), None, None)
            .with_since_ms(0)
            .with_allowed_groups(vec!["111@g.us".into()]);
        assert_eq!(adapter.name(), "whatsapp");
        let msgs = adapter.poll_once().await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].chat_id, "111@g.us");

        fail.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(adapter.poll_once().await.unwrap_err().contains("502"));
        assert!(adapter.send("111@g.us", "hi").await.unwrap_err().contains("502"));
        assert!(adapter.react("111@g.us", "m1", "👍").await.unwrap_err().contains("502"));
    }
}
