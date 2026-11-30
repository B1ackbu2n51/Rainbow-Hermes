//! Nativer WhatsApp-Cloud-API-Adapter (Meta Graph API + Webhook-Verifikation).
//!
//! Config-Keys: `whatsapp_cloud.enabled`, `whatsapp_cloud.access_token`,
//! `whatsapp_cloud.phone_number_id`, `whatsapp_cloud.app_secret`,
//! `whatsapp_cloud.verify_token`, `whatsapp_cloud.api_base`,
//! `whatsapp_cloud.allowed_senders` / `whatsapp_cloud.allowed_users`.
//!
//! Gateway-Ingress: `GET`/`POST /api/platforms/whatsapp_cloud/webhook` (Fail-Closed:
//! ohne konfiguriertes `app_secret`/`verify_token` wird jede Anfrage abgewiesen).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::{BoundedDedupCache, PlatformAdapter, PlatformMessage, constant_time_eq, encode_hex};

type HmacSha256 = Hmac<Sha256>;
const WA_CLOUD_DEDUP_CAPACITY: usize = 1024;

pub struct WhatsAppCloudAdapter {
    client: reqwest::Client,
    api_base: String,
    access_token: String,
    phone_number_id: String,
    app_secret: String,
    verify_token: String,
    allowed_senders: Vec<String>,
    seen_ids: Mutex<BoundedDedupCache>,
}

impl WhatsAppCloudAdapter {
    pub fn new(
        access_token: &str,
        phone_number_id: &str,
        app_secret: &str,
        verify_token: &str,
        api_base: Option<&str>,
    ) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            api_base: api_base
                .unwrap_or("https://graph.facebook.com/v21.0")
                .trim_end_matches('/')
                .to_string(),
            access_token: access_token.trim().to_string(),
            phone_number_id: phone_number_id.trim().to_string(),
            app_secret: app_secret.trim().to_string(),
            verify_token: verify_token.trim().to_string(),
            allowed_senders: Vec::new(),
            seen_ids: Mutex::new(BoundedDedupCache::new(WA_CLOUD_DEDUP_CAPACITY)),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| Self::normalize_wa_phone(&s))
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn normalize_wa_phone(raw: &str) -> String {
        crate::canonicalize_messaging_address(raw)
    }

    /// Berechnet `X-Hub-Signature-256` (`sha256=<hex>`).
    pub fn compute_signature(app_secret: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(app_secret.as_bytes()).expect("HMAC-Key");
        mac.update(body);
        format!("sha256={}", encode_hex(&mac.finalize().into_bytes()))
    }

    /// Fail-Closed-Verifikation der Meta GET-Webhook-Challenge.
    pub fn verify_challenge(
        &self,
        mode: Option<&str>,
        token: Option<&str>,
        challenge: Option<&str>,
    ) -> Result<String, String> {
        if self.verify_token.is_empty() {
            return Err("whatsapp_cloud.verify_token nicht konfiguriert (fail-closed)".into());
        }
        if mode != Some("subscribe") {
            return Err("Ungültiger hub.mode".into());
        }
        let tok = token.unwrap_or("");
        if !constant_time_eq(self.verify_token.as_bytes(), tok.as_bytes()) {
            return Err("Ungültiger hub.verify_token".into());
        }
        let chal = challenge
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "hub.challenge fehlt".to_string())?;
        Ok(chal.to_string())
    }

    /// Fail-Closed-HMAC-Verifikation von `X-Hub-Signature-256`.
    pub fn verify_signature(&self, header_sig: &str, body: &[u8]) -> bool {
        if self.app_secret.is_empty() {
            return false;
        }
        let expected = Self::compute_signature(&self.app_secret, body);
        constant_time_eq(expected.as_bytes(), header_sig.trim().as_bytes())
    }

    pub fn process_webhook(
        &self,
        signature_header: &str,
        body: &[u8],
    ) -> Result<Vec<PlatformMessage>, String> {
        if !self.verify_signature(signature_header, body) {
            return Err("Ungültige oder fehlende X-Hub-Signature-256".into());
        }
        let v: Value =
            serde_json::from_slice(body).map_err(|e| format!("Ungültiges Webhook-JSON: {e}"))?;
        Ok(self.parse_webhook_payload(&v))
    }

    pub fn parse_webhook_payload(&self, body: &Value) -> Vec<PlatformMessage> {
        let mut out = Vec::new();
        let Some(entries) = body["entry"].as_array() else {
            return out;
        };
        for entry in entries {
            let Some(changes) = entry["changes"].as_array() else {
                continue;
            };
            for ch in changes {
                let val = &ch["value"];
                let display_own = val["metadata"]["display_phone_number"]
                    .as_str()
                    .map(Self::normalize_wa_phone);
                let profile_by_wa_id: std::collections::HashMap<String, String> = val["contacts"]
                    .as_array()
                    .map(|cs| {
                        cs.iter()
                            .filter_map(|c| {
                                let id = c["wa_id"].as_str().map(Self::normalize_wa_phone)?;
                                let name = c["profile"]["name"].as_str()?.to_string();
                                Some((id, name))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let Some(msgs) = val["messages"].as_array() else {
                    continue;
                };
                for m in msgs {
                    let text = m["text"]["body"]
                        .as_str()
                        .or_else(|| m["button"]["text"].as_str())
                        .or_else(|| m["interactive"]["button_reply"]["title"].as_str())
                        .or_else(|| m["interactive"]["list_reply"]["title"].as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if text.is_empty() {
                        continue;
                    }
                    let Some(from_raw) = m["from"].as_str() else {
                        continue;
                    };
                    let sender = Self::normalize_wa_phone(from_raw);
                    if sender.is_empty()
                        || display_own.as_deref().is_some_and(|o| o == sender)
                    {
                        continue;
                    }
                    if !self.allowed_senders.is_empty()
                        && !self.allowed_senders.iter().any(|s| s == &sender)
                    {
                        continue;
                    }
                    let wamid = m["id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(id) = wamid {
                        let is_fresh = self
                            .seen_ids
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .check_and_insert(id);
                        if !is_fresh {
                            continue;
                        }
                    }
                    let ts = m["timestamp"]
                        .as_str()
                        .and_then(|s| s.parse::<f64>().ok())
                        .or_else(|| m["timestamp"].as_f64())
                        .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64);
                    out.push(PlatformMessage {
                        platform: "whatsapp_cloud".to_string(),
                        chat_id: sender.clone(),
                        user_id: sender.clone(),
                        username: profile_by_wa_id.get(&sender).cloned(),
                        text,
                        reply_to_message_id: wamid.map(str::to_string),
                        timestamp: ts,
                    });
                }
            }
        }
        out
    }
}

#[async_trait]
impl PlatformAdapter for WhatsAppCloudAdapter {
    fn name(&self) -> &'static str {
        "whatsapp_cloud"
    }

    async fn run(self: Arc<Self>, _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        // Push-basiert über `POST /api/platforms/whatsapp_cloud/webhook`.
        std::future::pending::<()>().await;
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let to_raw = chat_id
            .strip_prefix("whatsapp_cloud:")
            .or_else(|| chat_id.strip_prefix("whatsapp:"))
            .unwrap_or(chat_id)
            .trim();
        let to = to_raw.trim_start_matches('+');
        let url = format!("{}/{}/messages", self.api_base, self.phone_number_id);
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4096) {
            let resp = self
                .client
                .post(&url)
                .bearer_auth(&self.access_token)
                .json(&json!({
                    "messaging_product": "whatsapp",
                    "recipient_type": "individual",
                    "to": to,
                    "type": "text",
                    "text": { "preview_url": false, "body": chunk }
                }))
                .send()
                .await
                .map_err(|e| format!("WhatsApp Cloud send fehlgeschlagen: {}", e.without_url()))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("WhatsApp Cloud HTTP {}: {v}", status.as_u16()));
            }
            last_id = v["messages"][0]["id"].as_str().unwrap_or("ok").to_string();
        }
        Ok(last_id)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let to = chat_id
            .strip_prefix("whatsapp_cloud:")
            .or_else(|| chat_id.strip_prefix("whatsapp:"))
            .unwrap_or(chat_id)
            .trim()
            .trim_start_matches('+');
        let url = format!("{}/{}/messages", self.api_base, self.phone_number_id);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.access_token)
            .json(&json!({
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": to,
                "type": "reaction",
                "reaction": {
                    "message_id": message_id,
                    "emoji": emoji
                }
            }))
            .send()
            .await
            .map_err(|e| format!("WhatsApp Cloud react fehlgeschlagen: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!(
                "WhatsApp Cloud react HTTP {}",
                resp.status().as_u16()
            ));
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
    fn wa_cloud_challenge_verify_is_fail_closed() {
        let empty = WhatsAppCloudAdapter::new("tok", "123", "sec", "", None);
        assert!(empty.verify_challenge(Some("subscribe"), Some(""), Some("c1")).is_err());

        let configured = WhatsAppCloudAdapter::new("tok", "123", "sec", "verify-123", None);
        assert!(configured.verify_challenge(Some("subscribe"), Some("wrong"), Some("c1")).is_err());
        assert_eq!(
            configured
                .verify_challenge(Some("subscribe"), Some("verify-123"), Some("chal-xyz"))
                .unwrap(),
            "chal-xyz"
        );
    }

    #[test]
    fn wa_cloud_hmac_and_anti_spoofing_allowlist() {
        let no_secret = WhatsAppCloudAdapter::new("tok", "123", "", "vt", None);
        assert!(!no_secret.verify_signature("sha256=deadbeef", b"{}"));

        let adapter = WhatsAppCloudAdapter::new("tok", "123", "my-app-sec", "vt", None)
            .with_allowed_senders(vec!["+491701111111".into()]);
        let payload = json!({
            "entry": [{
                "changes": [{
                    "value": {
                        "metadata": { "display_phone_number": "15550009999" },
                        "contacts": [
                            { "wa_id": "491701111111", "profile": { "name": "Alice" } },
                            { "wa_id": "491709999999", "profile": { "name": "+491701111111" } }
                        ],
                        "statuses": [{ "id": "st1", "status": "delivered" }],
                        "messages": [
                            { "from": "491701111111", "id": "wamid.1", "timestamp": "1730000000", "text": { "body": "Hi!" } },
                            { "from": "491709999999", "id": "wamid.2", "timestamp": "1730000001", "text": { "body": "Evil" } },
                            { "from": "15550009999", "id": "wamid.3", "timestamp": "1730000002", "text": { "body": "Echo" } }
                        ]
                    }
                }]
            }]
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let sig = WhatsAppCloudAdapter::compute_signature("my-app-sec", &raw);
        assert!(adapter.process_webhook("sha256=wrong", &raw).is_err());

        let msgs = adapter.process_webhook(&sig, &raw).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].user_id, "+491701111111");
        assert_eq!(msgs[0].text, "Hi!");
        assert_eq!(msgs[0].reply_to_message_id.as_deref(), Some("wamid.1"));
    }

    #[tokio::test]
    async fn wa_cloud_send_and_react_mock_graph_api() {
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
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    cap_req.lock().await.push(req);
                    let body = json!({ "messages": [{ "id": "wamid.out.42" }] }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = WhatsAppCloudAdapter::new(
            "eaag-tok",
            "987654",
            "sec",
            "vt",
            Some(&format!("http://127.0.0.1:{port}/v21.0")),
        );
        let id = adapter.send("+491701111111", "Antwort").await.unwrap();
        assert_eq!(id, "wamid.out.42");
        adapter.react("+491701111111", "wamid.1", "✅").await.unwrap();

        let reqs = captured.lock().await;
        assert!(reqs[0].contains("/v21.0/987654/messages"));
        assert!(reqs[0].to_ascii_lowercase().contains("authorization: bearer eaag-tok"));
    }

    #[test]
    fn wa_cloud_normalizes_phones_rejects_bad_challenge_and_parses_interactive_replies() {
        assert_eq!(WhatsAppCloudAdapter::normalize_wa_phone("whatsapp:+49 170-123 (456)"), "+49170123456");
        assert_eq!(WhatsAppCloudAdapter::normalize_wa_phone("49170123456"), "+49170123456");
        assert_eq!(WhatsAppCloudAdapter::normalize_wa_phone("short"), "short");

        let adapter = WhatsAppCloudAdapter::new("tok", "pn", "sec", "vt-secret", None);
        assert_eq!(adapter.name(), "whatsapp_cloud");
        assert!(adapter.verify_challenge(Some("unsubscribe"), Some("vt-secret"), Some("c")).is_err());
        assert!(adapter.verify_challenge(Some("subscribe"), Some("vt-secret"), Some("   ")).is_err());
        assert!(adapter.process_webhook(&WhatsAppCloudAdapter::compute_signature("sec", b"{bad"), b"{bad").is_err());

        let interactive = json!({
            "entry": [{
                "changes": [{
                    "value": {
                        "messages": [
                            { "from": "49170111222", "id": "b1", "timestamp": 1730000100, "button": { "text": "Yes" } },
                            { "from": "49170111223", "id": "b2", "timestamp": "1730000101", "interactive": { "button_reply": { "title": "Approve" } } },
                            { "from": "49170111224", "id": "b3", "interactive": { "list_reply": { "title": "Option 2" } } },
                            { "from": "49170111225", "id": "b4", "text": { "body": "   " } }
                        ]
                    }
                }]
            }]
        });
        let raw = serde_json::to_vec(&interactive).unwrap();
        let sig = WhatsAppCloudAdapter::compute_signature("sec", &raw);
        let msgs = adapter.process_webhook(&sig, &raw).unwrap();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0].text, "Yes");
        assert_eq!(msgs[1].text, "Approve");
        assert_eq!(msgs[2].text, "Option 2");
        assert_eq!(msgs[0].timestamp, 1730000100.0);
    }

    #[tokio::test]
    async fn wa_cloud_send_and_react_propagate_http_errors() {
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
                    let body = json!({ "error": { "message": "Invalid OAuth token" } }).to_string();
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = WhatsAppCloudAdapter::new("bad", "123", "sec", "vt", Some(&format!("http://127.0.0.1:{port}")));
        assert!(adapter.send("whatsapp_cloud:+49170", "hi").await.unwrap_err().contains("401"));
        assert!(adapter.react("whatsapp_cloud:+49170", "m1", "👍").await.unwrap_err().contains("401"));
    }

    #[test]
    fn wa_cloud_deduplicates_replayed_wamid() {
        let adapter = WhatsAppCloudAdapter::new("tok", "pn", "sec", "vt", None);
        let payload = json!({
            "entry": [{
                "changes": [{
                    "value": {
                        "messages": [
                            { "from": "49170111222", "id": "wamid.replay.1", "text": { "body": "Hello" } }
                        ]
                    }
                }]
            }]
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let sig = WhatsAppCloudAdapter::compute_signature("sec", &raw);
        assert_eq!(adapter.process_webhook(&sig, &raw).unwrap().len(), 1);
        assert!(
            adapter.process_webhook(&sig, &raw).unwrap().is_empty(),
            "replayed WhatsApp Cloud wamid must be ignored"
        );
    }
}
