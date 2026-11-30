//! Nativer ntfy-Adapter (NDJSON-Poll + JSON-Publish, Echo- & Traversal-Schutz).
//!
//! Config-Keys: `ntfy.enabled`, `ntfy.server_url` (Default `https://ntfy.sh`),
//! `ntfy.topic`, `ntfy.token`, `ntfy.allowed_users` / `ntfy.allowed_senders`.

use std::sync::{Arc, atomic::{AtomicI64, Ordering}};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{PlatformAdapter, PlatformMessage, percent_encode_segment};

const SELF_ECHO_TAG: &str = "hermes-bot";

pub struct NtfyAdapter {
    client: reqwest::Client,
    server_url: String,
    topic: String,
    token: Option<String>,
    allowed_senders: Vec<String>,
    last_ts: AtomicI64,
}

impl NtfyAdapter {
    pub fn new(server_url: &str, topic: &str, token: Option<&str>) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            server_url: server_url.trim_end_matches('/').to_string(),
            topic: topic.trim().to_string(),
            token: token
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            allowed_senders: Vec::new(),
            last_ts: AtomicI64::new(0),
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

    pub fn validate_topic(topic: &str) -> Result<&str, String> {
        let t = topic.trim();
        if t.is_empty()
            || t.contains('/')
            || t.contains('\\')
            || t.contains("..")
            || t.contains('\r')
            || t.contains('\n')
        {
            return Err(format!("Ungültiges ntfy-Topic '{topic}'"));
        }
        Ok(t)
    }

    pub fn normalize_ndjson_line(&self, line: &str) -> Option<(i64, PlatformMessage)> {
        let v: Value = serde_json::from_str(line.trim()).ok()?;
        if v["event"].as_str() != Some("message") {
            return None;
        }
        // Eigene Antworten mit Bot-Tag verwerfen (Loop-Schutz).
        if v["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().any(|t| t.as_str() == Some(SELF_ECHO_TAG)))
        {
            return None;
        }
        let text = v["message"].as_str()?.trim().to_string();
        if text.is_empty() {
            return None;
        }
        let topic = v["topic"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.topic)
            .to_string();
        let sender = v["sender"]
            .as_str()
            .or_else(|| v["user"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if !self.allowed_senders.is_empty() {
            let uid = sender?;
            if !self.allowed_senders.iter().any(|a| a == uid) {
                return None;
            }
        }
        let user_id = sender
            .map(str::to_string)
            .unwrap_or_else(|| format!("ntfy:{topic}"));
        let ts = v["time"]
            .as_i64()
            .unwrap_or_else(|| chrono::Utc::now().timestamp());
        Some((
            ts,
            PlatformMessage {
                platform: "ntfy".to_string(),
                chat_id: topic,
                user_id,
                username: v["title"].as_str().map(str::to_string),
                text,
                reply_to_message_id: v["id"].as_str().map(str::to_string),
                timestamp: ts as f64,
            },
        ))
    }

    pub async fn poll_once(&self) -> Result<Vec<PlatformMessage>, String> {
        let topic = Self::validate_topic(&self.topic)?;
        let since = self.last_ts.load(Ordering::Relaxed);
        let since_param = if since > 0 {
            since.to_string()
        } else {
            "all".to_string()
        };
        let url = format!(
            "{}/{}/json?poll=1&since={since_param}",
            self.server_url,
            percent_encode_segment(topic)
        );
        let mut req = self.client.get(&url);
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("ntfy poll fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("ntfy poll HTTP {}: {body}", status.as_u16()));
        }
        let mut max_ts = since;
        let mut out = Vec::new();
        for line in body.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Some((ts, pm)) = self.normalize_ndjson_line(line) {
                if ts > max_ts {
                    max_ts = ts;
                }
                if since == 0 || ts >= since {
                    out.push(pm);
                }
            }
        }
        if max_ts > since {
            self.last_ts.store(max_ts + 1, Ordering::Relaxed);
        }
        Ok(out)
    }
}

#[async_trait]
impl PlatformAdapter for NtfyAdapter {
    fn name(&self) -> &'static str {
        "ntfy"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            match self.poll_once().await {
                Ok(msgs) => {
                    for pm in msgs {
                        let _ = inbound.send(pm);
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                Err(e) => {
                    tracing::warn!("ntfy polling Fehler: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let raw_topic = chat_id.strip_prefix("ntfy:").unwrap_or(chat_id).trim();
        let topic = if raw_topic.is_empty() {
            Self::validate_topic(&self.topic)?
        } else {
            Self::validate_topic(raw_topic)?
        };
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4096) {
            let mut req = self.client.post(&self.server_url).json(&json!({
                "topic": topic,
                "message": chunk,
                "tags": [SELF_ECHO_TAG],
            }));
            if let Some(tok) = &self.token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("ntfy send fehlgeschlagen: {e}"))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("ntfy HTTP {}: {v}", status.as_u16()));
            }
            last_id = v["id"].as_str().unwrap_or("ok").to_string();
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
    fn ntfy_blocks_self_echo_traversal_and_enforces_allowlist() {
        assert!(NtfyAdapter::validate_topic("../admin").is_err());
        assert!(NtfyAdapter::validate_topic("alerts/sub").is_err());

        let adapter = NtfyAdapter::new("https://ntfy.sh", "hermes-in", None)
            .with_allowed_senders(vec!["u_alice".into()]);
        assert!(
            adapter
                .normalize_ndjson_line(&json!({
                    "id": "n1", "event": "message", "topic": "hermes-in",
                    "sender": "u_alice", "tags": ["hermes-bot"], "message": "Echo"
                }).to_string())
                .is_none()
        );
        assert!(
            adapter
                .normalize_ndjson_line(&json!({
                    "id": "n2", "event": "message", "topic": "hermes-in",
                    "message": "Anonymous blocked when allowlist set"
                }).to_string())
                .is_none()
        );
        let (_, pm) = adapter
            .normalize_ndjson_line(&json!({
                "id": "n3", "event": "message", "topic": "hermes-in",
                "sender": "u_alice", "time": 1730000010, "message": "Ping"
            }).to_string())
            .unwrap();
        assert_eq!(pm.user_id, "u_alice");
        assert_eq!(pm.text, "Ping");
    }

    #[tokio::test]
    async fn ntfy_mock_ndjson_poll_and_publish() {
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
                    cap_req.lock().await.push(req.clone());
                    let body = if req.contains("GET /") {
                        format!(
                            "{}\n{}\n",
                            json!({ "id": "e1", "event": "keepalive" }),
                            json!({ "id": "m1", "event": "message", "topic": "t1", "sender": "alice", "time": 1730000020, "message": "Hi ntfy" }),
                        )
                    } else {
                        json!({ "id": "ntfy-out-1" }).to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = NtfyAdapter::new(&format!("http://127.0.0.1:{port}"), "t1", Some("tk_abc"));
        let msgs = adapter.poll_once().await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "Hi ntfy");

        let id = adapter.send("t1", "Antwort").await.unwrap();
        assert_eq!(id, "ntfy-out-1");
        let reqs = captured.lock().await;
        assert!(reqs.iter().any(|r| r.contains(SELF_ECHO_TAG)));
    }

    #[test]
    fn ntfy_topic_validation_and_ndjson_edge_cases() {
        for bad in ["", "   ", "a/b", "a\\b", "..\\x", "topic\r\nx", "topic\nx"] {
            assert!(NtfyAdapter::validate_topic(bad).is_err(), "expected err for {bad:?}");
        }
        assert_eq!(NtfyAdapter::validate_topic("  my-alerts ").unwrap(), "my-alerts");

        let adapter = NtfyAdapter::new("https://ntfy.sh", "fallback-topic", None);
        assert!(adapter.normalize_ndjson_line("not-json").is_none());
        assert!(adapter.normalize_ndjson_line(r#"{"event":"open"}"#).is_none());
        assert!(adapter.normalize_ndjson_line(r#"{"event":"message","message":"   "}"#).is_none());

        let (ts, pm) = adapter
            .normalize_ndjson_line(&json!({
                "id": "m_user",
                "event": "message",
                "user": "bob",
                "title": "Bob Title",
                "time": 1730000099,
                "message": "  trimmed body  "
            }).to_string())
            .unwrap();
        assert_eq!(ts, 1730000099);
        assert_eq!(pm.chat_id, "fallback-topic");
        assert_eq!(pm.user_id, "bob");
        assert_eq!(pm.username.as_deref(), Some("Bob Title"));
        assert_eq!(pm.text, "trimmed body");
        assert_eq!(pm.reply_to_message_id.as_deref(), Some("m_user"));
    }

    #[tokio::test]
    async fn ntfy_incremental_since_and_http_error_propagation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let urls = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let urls_srv = Arc::clone(&urls);
        let fail_srv = Arc::clone(&fail);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let u_srv = Arc::clone(&urls_srv);
                let f_srv = Arc::clone(&fail_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    u_srv.lock().await.push(req.lines().next().unwrap_or("").to_string());
                    let resp = if f_srv.load(std::sync::atomic::Ordering::Relaxed) {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndown".to_string()
                    } else {
                        let body = format!(
                            "{}\n{}\n",
                            json!({ "id": "p1", "event": "message", "topic": "top", "time": 100, "message": "old" }),
                            json!({ "id": "p2", "event": "message", "topic": "top", "time": 105, "message": "new" }),
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = NtfyAdapter::new(&format!("http://127.0.0.1:{port}"), "top", None);
        assert_eq!(adapter.name(), "ntfy");
        let first = adapter.poll_once().await.unwrap();
        assert_eq!(first.len(), 2);
        let second = adapter.poll_once().await.unwrap();
        assert!(second.is_empty(), "since=106 filters older timestamps <= 105");

        {
            let seen = urls.lock().await;
            assert!(seen[0].contains("since=all"));
            assert!(seen[1].contains("since=106"));
        }

        fail.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(adapter.poll_once().await.unwrap_err().contains("503"));
        assert!(adapter.send("ntfy:../bad", "x").await.is_err());
        assert!(adapter.send("ntfy:", "hi").await.unwrap_err().contains("503"));
    }
}
