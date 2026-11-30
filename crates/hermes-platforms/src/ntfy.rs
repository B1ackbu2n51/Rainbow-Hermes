//! Nativer ntfy-Adapter (NDJSON-Poll + JSON-Publish, Echo- & Traversal-Schutz).
//!
//! Config-Keys: `ntfy.enabled`, `ntfy.server_url` (Default `https://ntfy.sh`),
//! `ntfy.topic`, `ntfy.token`, `ntfy.allowed_users` / `ntfy.allowed_senders`.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, Ordering},
};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{BoundedDedupCache, PlatformAdapter, PlatformMessage, percent_encode_segment};

const SELF_ECHO_TAG: &str = "hermes-bot";
const NTFY_DEDUP_CAPACITY: usize = 512;

pub struct NtfyAdapter {
    client: reqwest::Client,
    server_url: String,
    topic: String,
    token: Option<String>,
    allowed_senders: Vec<String>,
    allow_anonymous_topic: bool,
    last_ts: AtomicI64,
    seen_ids: Mutex<BoundedDedupCache>,
}

impl NtfyAdapter {
    pub fn new(server_url: &str, topic: &str, token: Option<&str>) -> Self {
        let initial_since = chrono::Utc::now().timestamp().max(1);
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
            allow_anonymous_topic: false,
            last_ts: AtomicI64::new(initial_since),
            seen_ids: Mutex::new(BoundedDedupCache::new(NTFY_DEDUP_CAPACITY)),
        }
    }

    pub fn from_configs(configs: &std::collections::HashMap<String, String>) -> Option<Self> {
        let topic = configs
            .get("ntfy.topic")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let server_url = configs
            .get("ntfy.server_url")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("https://ntfy.sh");
        let allowed = crate::configured_allowlist_entries(configs, "ntfy");
        let allow_anon = crate::config_bool(configs, "ntfy.allow_anonymous_topic");
        Some(
            Self::new(server_url, topic, configs.get("ntfy.token").map(String::as_str))
                .with_allowed_senders(allowed)
                .with_allow_anonymous_topic(allow_anon),
        )
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn with_allow_anonymous_topic(mut self, allow: bool) -> Self {
        self.allow_anonymous_topic = allow;
        self
    }

    pub fn with_since(self, since_ts: i64) -> Self {
        self.last_ts.store(since_ts.max(0), Ordering::Relaxed);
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
        Self::validate_topic(&topic).ok()?;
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
        let user_id = match sender {
            Some(uid) => uid.to_string(),
            None if self.allow_anonymous_topic => format!("ntfy-anon:{topic}"),
            None => return None,
        };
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
                reply_to_message_id: v["id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                timestamp: ts as f64,
            },
        ))
    }

    pub async fn poll_once(&self) -> Result<Vec<PlatformMessage>, String> {
        let topic = Self::validate_topic(&self.topic)?;
        let since = self.last_ts.load(Ordering::Relaxed);
        let url = format!(
            "{}/{}/json?poll=1&since={since}",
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
            .map_err(|e| format!("ntfy poll fehlgeschlagen: {}", e.without_url()))?;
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
                if ts < since {
                    continue;
                }
                let dedup_key = pm
                    .reply_to_message_id
                    .clone()
                    .unwrap_or_else(|| format!("ntfy:{ts}:{}:{}", pm.user_id, pm.text));
                let is_fresh = self
                    .seen_ids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_and_insert(&dedup_key);
                if !is_fresh {
                    continue;
                }
                if ts > max_ts {
                    max_ts = ts;
                }
                out.push(pm);
            }
        }
        if max_ts > since {
            // Bewusst `max_ts` (nicht `max_ts + 1`), damit weitere Events derselben Sekunde
            // nicht verloren gehen; Wiederholungen filtert `seen_ids` zuverlässig heraus.
            self.last_ts.store(max_ts, Ordering::Relaxed);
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
                .map_err(|e| format!("ntfy send fehlgeschlagen: {}", e.without_url()))?;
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
        let now_ts = chrono::Utc::now().timestamp() + 1;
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
                            json!({ "id": "m1", "event": "message", "topic": "t1", "sender": "alice", "time": now_ts, "message": "Hi ntfy" }),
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

        // Anonymous message without `sender` / `user` MUST be dropped by default (C-3: no `ntfy:<topic>` shared user_id!)
        assert!(
            adapter
                .normalize_ndjson_line(&json!({
                    "id": "m_anon",
                    "event": "message",
                    "topic": "fallback-topic",
                    "time": 1730000099,
                    "message": "Anonymous ping"
                }).to_string())
                .is_none(),
            "anonymous ntfy messages without sender/user must be rejected by default"
        );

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
    async fn ntfy_incremental_since_same_second_dedup_and_http_error_propagation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let urls = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let poll_step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let urls_srv = Arc::clone(&urls);
        let step_srv = Arc::clone(&poll_step);
        let fail_srv = Arc::clone(&fail);
        let base_ts = chrono::Utc::now().timestamp() + 5;
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let u_srv = Arc::clone(&urls_srv);
                let s_srv = Arc::clone(&step_srv);
                let f_srv = Arc::clone(&fail_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    u_srv.lock().await.push(req.lines().next().unwrap_or("").to_string());
                    let resp = if f_srv.load(std::sync::atomic::Ordering::Relaxed) {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndown".to_string()
                    } else {
                        let step = s_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let body = if step == 0 {
                            // Includes an old historical message (< startup cursor) + 1 live message at `base_ts`
                            format!(
                                "{}\n{}\n",
                                json!({ "id": "p_old", "event": "message", "topic": "top", "sender": "alice", "time": 100, "message": "historical" }),
                                json!({ "id": "p1", "event": "message", "topic": "top", "sender": "alice", "time": base_ts, "message": "first-in-sec" }),
                            )
                        } else {
                            // Second poll in the SAME second `base_ts`: server replays `p1` (inclusive since) + delivers `p2` at `base_ts`!
                            format!(
                                "{}\n{}\n",
                                json!({ "id": "p1", "event": "message", "topic": "top", "sender": "alice", "time": base_ts, "message": "first-in-sec" }),
                                json!({ "id": "p2", "event": "message", "topic": "top", "sender": "bob", "time": base_ts, "message": "second-same-sec" }),
                            )
                        };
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
        assert_eq!(first.len(), 1, "historical p_old (< startup ts) must be skipped");
        assert_eq!(first[0].text, "first-in-sec");

        let second = adapter.poll_once().await.unwrap();
        assert_eq!(
            second.len(),
            1,
            "p1 must be deduplicated (no replay) while p2 in the same second must NOT be dropped!"
        );
        assert_eq!(second[0].text, "second-same-sec");

        let third = adapter.poll_once().await.unwrap();
        assert!(third.is_empty(), "both p1 and p2 are now seen -> zero replay");

        {
            let seen = urls.lock().await;
            assert!(!seen[0].contains("since=all"), "startup poll must never request since=all");
            assert!(seen[1].contains(&format!("since={base_ts}")));
        }

        fail.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(adapter.poll_once().await.unwrap_err().contains("503"));
        assert!(adapter.send("ntfy:../bad", "x").await.is_err());
        assert!(adapter.send("ntfy:", "hi").await.unwrap_err().contains("503"));
    }

    #[tokio::test]
    async fn ntfy_blocks_shared_topic_pairing_bypass_in_bot_runner() {
        let mut cfg = std::collections::HashMap::new();
        cfg.insert("ntfy.topic".into(), "public-alerts".into());
        let strict = NtfyAdapter::from_configs(&cfg).unwrap();
        assert!(
            strict
                .normalize_ndjson_line(&json!({
                    "id": "a1", "event": "message", "topic": "public-alerts", "message": "anon"
                }).to_string())
                .is_none()
        );

        cfg.insert("ntfy.allow_anonymous_topic".into(), "true".into());
        let opt_in = NtfyAdapter::from_configs(&cfg).unwrap();
        let (_, pm) = opt_in
            .normalize_ndjson_line(&json!({
                "id": "a2", "event": "message", "topic": "public-alerts", "message": "anon"
            }).to_string())
            .unwrap();
        assert_eq!(pm.user_id, "ntfy-anon:public-alerts");

        // Even if a message with `ntfy:public-alerts` or `ntfy-anon:public-alerts` reaches BotRunner,
        // it MUST NEVER create a single-code pairing entry that would open a shared topic!
        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = Arc::new(hermes_agent::AgentLoop::new(Arc::clone(&db)));
        let runner = Arc::new(crate::BotRunner::new(Arc::clone(&db), agent));
        let handles = runner.start();

        for synthetic_uid in ["ntfy:public-alerts", "ntfy-anon:public-alerts"] {
            runner.push_message(PlatformMessage {
                platform: "ntfy".into(),
                chat_id: "public-alerts".into(),
                user_id: synthetic_uid.into(),
                username: None,
                text: "try pairing".into(),
                reply_to_message_id: None,
                timestamp: 1.0,
            });
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            db.list_pending_pairings(Some("ntfy")).unwrap().is_empty(),
            "shared ntfy topic IDs must never create pairing codes"
        );
        assert!(!crate::is_platform_sender_authorized(
            &db,
            "ntfy",
            "ntfy:public-alerts",
            None
        ));

        for h in handles {
            h.abort();
        }
    }
}
