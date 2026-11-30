//! Native Signal-Adapter (`signal-cli-rest-api`).
//!
//! Config-Keys: `signal.enabled`, `signal.api_url`, `signal.phone_number`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{PlatformAdapter, PlatformMessage};

pub struct SignalAdapter {
    client: reqwest::Client,
    api_url: String,
    phone_number: String,
    allowed_senders: Vec<String>,
    allowed_groups: Vec<String>,
}

fn encode_segment(seg: &str) -> String {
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

impl SignalAdapter {
    pub fn new(api_url: &str, phone_number: &str) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            api_url: api_url.trim_end_matches('/').to_string(),
            phone_number: phone_number.trim().to_string(),
            allowed_senders: Vec::new(),
            allowed_groups: Vec::new(),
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

    pub fn with_allowed_groups(mut self, groups: Vec<String>) -> Self {
        self.allowed_groups = groups
            .into_iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .collect();
        self
    }

    pub fn normalize_signal_id(id: &str) -> String {
        crate::canonicalize_messaging_address(id)
    }

    pub fn normalize_envelope(item: &Value) -> Option<PlatformMessage> {
        let env = item.get("envelope").unwrap_or(item);
        let data = env.get("dataMessage")?;
        let text = data["message"].as_str()?;
        if text.trim().is_empty() {
            return None;
        }
        let sender = env["sourceNumber"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| env["source"].as_str().map(str::trim).filter(|s| !s.is_empty()))
            .or_else(|| env["sourceUuid"].as_str().map(str::trim).filter(|s| !s.is_empty()))?
            .to_string();
        if sender.is_empty() {
            return None;
        }
        let group_id = data["groupInfo"]["groupId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let chat_id = if let Some(gid) = group_id {
            if gid.starts_with("group.") {
                gid.to_string()
            } else {
                format!("group.{gid}")
            }
        } else {
            sender.clone()
        };
        let ts_ms = data["timestamp"]
            .as_f64()
            .or_else(|| env["timestamp"].as_f64());
        let reply_id = data["quote"]["id"]
            .as_i64()
            .map(|i| i.to_string())
            .or_else(|| data["timestamp"].as_i64().map(|i| i.to_string()));
        Some(PlatformMessage {
            platform: "signal".to_string(),
            chat_id,
            user_id: sender,
            username: env["sourceName"].as_str().map(str::to_string),
            text: text.to_string(),
            reply_to_message_id: reply_id,
            timestamp: ts_ms
                .map(|m| m / 1000.0)
                .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64),
        })
    }

    pub async fn receive_once(&self) -> Result<Vec<PlatformMessage>, String> {
        let url = format!(
            "{}/v1/receive/{}",
            self.api_url,
            encode_segment(&self.phone_number)
        );
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("Signal receive fehlgeschlagen: {}", e.without_url()))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Signal JSON-Fehler ({status}): {}", e.without_url()))?;
        if !status.is_success() {
            return Err(format!("Signal API HTTP {}: {}", status.as_u16(), body));
        }
        let own_id = Self::normalize_signal_id(&self.phone_number);
        let msgs = body
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Self::normalize_envelope)
                    .filter(|pm| {
                        let norm_sender = Self::normalize_signal_id(&pm.user_id);
                        if !own_id.is_empty() && norm_sender == own_id {
                            return false;
                        }
                        if !self.allowed_senders.is_empty()
                            && !self
                                .allowed_senders
                                .iter()
                                .any(|s| Self::normalize_signal_id(s) == norm_sender)
                        {
                            return false;
                        }
                        if let Some(raw_gid) = pm.chat_id.strip_prefix("group.")
                            && !self.allowed_groups.is_empty()
                        {
                            let group_allowed = self.allowed_groups.iter().any(|g| {
                                let norm_g = g.trim().strip_prefix("group.").unwrap_or(g.trim());
                                norm_g == raw_gid || g.trim() == pm.chat_id
                            });
                            if !group_allowed {
                                return false;
                            }
                        }
                        true
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(msgs)
    }
}

#[async_trait]
impl PlatformAdapter for SignalAdapter {
    fn name(&self) -> &'static str {
        "signal"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            match self.receive_once().await {
                Ok(msgs) => {
                    for pm in msgs {
                        let _ = inbound.send(pm);
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(e) => {
                    tracing::warn!("signal polling Fehler: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let recipient = chat_id.strip_prefix("signal:").unwrap_or(chat_id).trim();
        let url = format!("{}/v2/send", self.api_url);
        let mut last_ts = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            let resp = self
                .client
                .post(&url)
                .json(&json!({
                    "message": chunk,
                    "number": self.phone_number,
                    "recipients": [recipient]
                }))
                .send()
                .await
                .map_err(|e| format!("Signal send fehlgeschlagen: {}", e.without_url()))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("Signal send HTTP {}: {v}", status.as_u16()));
            }
            last_ts = v["timestamp"].as_i64().map(|n| n.to_string()).unwrap_or_else(|| v["timestamp"].as_str().unwrap_or("ok").to_string());
        }
        Ok(last_ts)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let target = chat_id.strip_prefix("signal:").unwrap_or(chat_id).trim();
        let url = format!(
            "{}/v1/reactions/{}",
            self.api_url,
            encode_segment(&self.phone_number)
        );
        let ts = message_id.trim().parse::<i64>().unwrap_or(0);
        let resp = self
            .client
            .post(&url)
            .json(&json!({
                "recipient": target,
                "reaction": emoji,
                "target_author": target,
                "timestamp": ts
            }))
            .send()
            .await
            .map_err(|e| format!("Signal react fehlgeschlagen: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("Signal react HTTP {}", resp.status().as_u16()));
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
    fn signal_normalizes_dm_and_group() {
        let dm = json!({
            "envelope": {
                "sourceNumber": "+491511111111",
                "sourceName": "Alice",
                "dataMessage": { "timestamp": 1730000001000i64, "message": "Hi" }
            }
        });
        let m = SignalAdapter::normalize_envelope(&dm).unwrap();
        assert_eq!(m.platform, "signal");
        assert_eq!(m.chat_id, "+491511111111");
        assert_eq!(m.text, "Hi");

        let grp = json!({
            "envelope": {
                "source": "+491522222222",
                "dataMessage": {
                    "timestamp": 1730000002000i64,
                    "message": "Group hi",
                    "groupInfo": { "groupId": "grpABC" }
                }
            }
        });
        let gm = SignalAdapter::normalize_envelope(&grp).unwrap();
        assert_eq!(gm.chat_id, "group.grpABC");
    }

    #[tokio::test]
    async fn signal_receive_send_react_mock() {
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
                    let body = if req.contains("/v1/receive/") {
                        json!([{
                            "envelope": {
                                "sourceNumber": "+491599",
                                "dataMessage": { "timestamp": 1700000000000i64, "message": "Ping" }
                            }
                        }])
                        .to_string()
                    } else if req.contains("/v2/send") {
                        json!({ "timestamp": 1700000005000i64 }).to_string()
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = SignalAdapter::new(&format!("http://127.0.0.1:{port}"), "+491500");
        let msgs = adapter.receive_once().await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "Ping");
        assert_eq!(adapter.send("+491599", "Pong").await.unwrap(), "1700000005000");
        adapter.react("+491599", "1700000000000", "✅").await.unwrap();
    }

    #[test]
    fn signal_normalize_signal_id_handles_e164_spaces_prefix_and_uuids() {
        assert_eq!(SignalAdapter::normalize_signal_id("signal:+49 151-123456"), "+49151123456");
        assert_eq!(SignalAdapter::normalize_signal_id("49151123456"), "+49151123456");
        assert_eq!(
            SignalAdapter::normalize_signal_id("A1B2C3D4-E5F6-7890-ABCD-1234567890AB"),
            "a1b2c3d4-e5f6-7890-abcd-1234567890ab"
        );
    }

    #[test]
    fn signal_blocks_sourcename_spoofing_in_auth_and_accepts_uuid_fallback() {
        let uuid_env = json!({
            "envelope": {
                "sourceUuid": "11111111-2222-3333-4444-555555555555",
                "sourceName": "+49151999999",
                "dataMessage": { "timestamp": 1730000003000i64, "message": "UUID Ping" }
            }
        });
        let pm = SignalAdapter::normalize_envelope(&uuid_env).unwrap();
        assert_eq!(pm.user_id, "11111111-2222-3333-4444-555555555555");

        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.set_config("signal.allowed_users", "+49151999999").unwrap();
        // sourceName == allowlist number MUST NOT authorize a different UUID/sender!
        assert!(!crate::is_platform_sender_authorized(
            &db,
            "signal",
            &pm.user_id,
            pm.username.as_deref(),
        ));
        assert!(crate::is_platform_sender_authorized(
            &db,
            "signal",
            "49 151 999999",
            None,
        ));
    }

    #[test]
    fn signal_ignores_empty_or_missing_datamessage() {
        assert!(SignalAdapter::normalize_envelope(&json!({"envelope": {"sourceNumber": "+49151", "dataMessage": {"message": "  "}}})).is_none());
        assert!(SignalAdapter::normalize_envelope(&json!({"envelope": {"sourceNumber": "+49151"}})).is_none());
    }

    #[tokio::test]
    async fn signal_receive_filters_own_phone_spoofed_sourcename_allowed_senders_and_groups() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = json!([
                        { "envelope": { "sourceNumber": "+491500", "dataMessage": { "timestamp": 1, "message": "Own echo" } } },
                        { "envelope": { "sourceNumber": "+491588", "sourceName": "+491511", "dataMessage": { "timestamp": 2, "message": "Spoofed" } } },
                        { "envelope": { "sourceNumber": "+491511", "dataMessage": { "timestamp": 3, "message": "Bad group", "groupInfo": { "groupId": "grpBAD" } } } },
                        { "envelope": { "sourceNumber": "+49 1511", "dataMessage": { "timestamp": 4, "message": "Good group", "groupInfo": { "groupId": "grpOK" } } } }
                    ])
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let adapter = SignalAdapter::new(&format!("http://127.0.0.1:{port}"), "+491500")
            .with_allowed_senders(vec!["491511".into()])
            .with_allowed_groups(vec!["group.grpOK".into()]);
        let msgs = adapter.receive_once().await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "Good group");
        assert_eq!(msgs[0].chat_id, "group.grpOK");
    }

    #[tokio::test]
    async fn signal_propagates_http_errors_and_chunks_long_send() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let send_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sc = Arc::clone(&send_count);
        let fm = Arc::clone(&fail_mode);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let sc = Arc::clone(&sc);
                let fm = Arc::clone(&fm);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break raw.len(); }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
                    };
                    let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                    let cl = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    }).unwrap_or(0);
                    while raw.len() < hdr_end + cl {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break; }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let (status, body) = if fm.load(std::sync::atomic::Ordering::SeqCst) {
                        ("500 Internal Server Error", json!({"error":"down"}).to_string())
                    } else {
                        if head.contains("/v2/send") {
                            sc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        ("200 OK", json!({"timestamp": 1730000009000i64}).to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let adapter = SignalAdapter::new(&format!("http://127.0.0.1:{port}"), "+491500");
        adapter.send("+491599", &"S".repeat(5000)).await.unwrap();
        assert_eq!(send_count.load(std::sync::atomic::Ordering::SeqCst), 2);

        fail_mode.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(adapter.receive_once().await.unwrap_err().contains("HTTP 500"));
        assert!(adapter.send("+491599", "hi").await.unwrap_err().contains("HTTP 500"));
        assert!(adapter.react("+491599", "1", "👍").await.unwrap_err().contains("HTTP 500"));
    }

    #[test]
    fn signal_normalizes_quoted_reply_and_fractional_timestamp() {
        let env = json!({
            "envelope": {
                "sourceNumber": "+491522222222",
                "sourceName": "Bob",
                "dataMessage": {
                    "timestamp": 1730000008000i64,
                    "message": "Antwort mit Quote",
                    "quote": { "id": 1730000001000i64 }
                }
            }
        });
        let pm = SignalAdapter::normalize_envelope(&env).unwrap();
        assert_eq!(pm.reply_to_message_id.as_deref(), Some("1730000001000"));
        assert!((pm.timestamp - 1730000008.0).abs() < 0.01);
        assert_eq!(pm.username.as_deref(), Some("Bob"));
    }

    #[tokio::test]
    async fn signal_send_strips_platform_prefix_in_recipients_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
        let cap_srv = Arc::clone(&captured);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let hdr_end = loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 { break raw.len(); }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
                };
                let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                let cl = head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                }).unwrap_or(0);
                while raw.len() < hdr_end + cl {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 { break; }
                    raw.extend_from_slice(&buf[..n]);
                }
                *cap_srv.lock().await = String::from_utf8_lossy(&raw).to_string();
                let body = json!({"timestamp": 1730000012000i64}).to_string();
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let adapter = SignalAdapter::new(&format!("http://127.0.0.1:{port}"), "+491500");
        adapter.send("signal:+491599", "Test").await.unwrap();
        let raw_req = captured.lock().await;
        assert!(raw_req.contains("\"+491599\""));
        assert!(!raw_req.contains("signal:+491599"));

        // Empty `sourceNumber: ""` MUST fall back to `sourceUuid`!
        let empty_num_env = json!({
            "envelope": {
                "sourceNumber": "",
                "source": "   ",
                "sourceUuid": "a1b2c3d4-e5f6-7890-abcd-1234567890ab",
                "dataMessage": { "timestamp": 1730000009000i64, "message": "Privacy mode ping" }
            }
        });
        let pm_uuid = SignalAdapter::normalize_envelope(&empty_num_env).expect("must fallback to sourceUuid");
        assert_eq!(pm_uuid.user_id, "a1b2c3d4-e5f6-7890-abcd-1234567890ab");
    }
}
