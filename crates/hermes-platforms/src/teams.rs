//! Nativer Microsoft-Teams-Adapter (Bot Framework v3 Activities + OAuth2 Client-Credentials).
//!
//! Config-Keys: `teams.enabled`, `teams.app_id`, `teams.app_password`,
//! `teams.webhook_secret`, `teams.oauth_url`, `teams.service_url`,
//! `teams.allowed_users` / `teams.allowed_senders`, `teams.allowed_channels`.
//!
//! Gateway-Ingress: `POST /api/platforms/teams/messages` (Fail-Closed: verlangt konfiguriertes
//! `teams.webhook_secret` per Bearer- oder `X-Teams-Secret`-Header).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::{BoundedDedupCache, PlatformAdapter, PlatformMessage, constant_time_eq, percent_encode_segment};

const MAX_TEAMS_SERVICE_URLS: usize = 512;
const TEAMS_DEDUP_CAPACITY: usize = 1024;

struct BoundedServiceUrls {
    map: HashMap<String, String>,
    order: VecDeque<String>,
}

impl BoundedServiceUrls {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, conv_id: &str) -> Option<&String> {
        self.map.get(conv_id)
    }

    #[cfg(test)]
    fn contains_key(&self, conv_id: &str) -> bool {
        self.map.contains_key(conv_id)
    }

    fn insert(&mut self, conv_id: String, url: String, allow_overwrite: bool) {
        if let Some(existing) = self.map.get_mut(&conv_id) {
            if allow_overwrite {
                *existing = url;
            }
            return;
        }
        while self.map.len() >= MAX_TEAMS_SERVICE_URLS {
            let Some(oldest) = self.order.pop_front() else {
                self.map.clear();
                break;
            };
            self.map.remove(&oldest);
        }
        self.map.insert(conv_id.clone(), url);
        self.order.push_back(conv_id);
    }
}

struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

pub struct TeamsAdapter {
    client: reqwest::Client,
    app_id: String,
    app_password: String,
    webhook_secret: String,
    oauth_url: String,
    default_service_url: Option<String>,
    allowed_senders: Vec<String>,
    allowed_channels: Vec<String>,
    service_urls: RwLock<BoundedServiceUrls>,
    token_cache: RwLock<Option<CachedToken>>,
    seen_ids: Mutex<BoundedDedupCache>,
}

impl TeamsAdapter {
    pub fn new(
        app_id: &str,
        app_password: &str,
        webhook_secret: &str,
        oauth_url: Option<&str>,
        default_service_url: Option<&str>,
    ) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            app_id: app_id.trim().to_string(),
            app_password: app_password.trim().to_string(),
            webhook_secret: webhook_secret.trim().to_string(),
            oauth_url: oauth_url
                .unwrap_or("https://login.microsoftonline.com/botframework.com/oauth2/v2.0/token")
                .trim()
                .to_string(),
            default_service_url: default_service_url
                .map(|s| s.trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty()),
            allowed_senders: Vec::new(),
            allowed_channels: Vec::new(),
            service_urls: RwLock::new(BoundedServiceUrls::new()),
            token_cache: RwLock::new(None),
            seen_ids: Mutex::new(BoundedDedupCache::new(TEAMS_DEDUP_CAPACITY)),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| {
                s.trim()
                    .strip_prefix("teams:")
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

    pub fn verify_inbound_auth(&self, auth_header: Option<&str>, secret_header: Option<&str>) -> bool {
        if self.webhook_secret.is_empty() {
            return false;
        }
        let candidate = secret_header
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                auth_header
                    .map(str::trim)
                    .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
                    .map(str::trim)
            })
            .unwrap_or("");
        !candidate.is_empty() && constant_time_eq(self.webhook_secret.as_bytes(), candidate.as_bytes())
    }

    pub fn strip_at_mentions(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(start) = rest.find("<at>") {
            out.push_str(&rest[..start]);
            if let Some(end) = rest[start..].find("</at>") {
                rest = &rest[start + end + 5..];
            } else {
                rest = &rest[start + 4..];
            }
        }
        out.push_str(rest);
        out.trim().to_string()
    }

    /// Prüft, ob eine aus dem Webhook gemeldete `serviceUrl` vertrauenswürdig ist
    /// (verhindert SSRF / OAuth-Bearer-Token-Abfluss über manipulierte `serviceUrl`).
    pub fn is_trusted_service_url(&self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.contains('\\') || trimmed.contains("..") {
            return false;
        }
        let Ok(url) = reqwest::Url::parse(trimmed) else {
            return false;
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path().contains("..")
        {
            return false;
        }
        let scheme = url.scheme();
        if !matches!(scheme, "http" | "https") {
            return false;
        }
        let Some(host_raw) = url.host_str() else {
            return false;
        };
        let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return false;
        }

        if let Some(def_raw) = &self.default_service_url
            && let Ok(def_url) = reqwest::Url::parse(def_raw)
            && let Some(def_host) = def_url.host_str()
            && scheme == def_url.scheme()
            && host == def_host.trim_end_matches('.').to_ascii_lowercase()
            && url.port_or_known_default() == def_url.port_or_known_default()
        {
            return true;
        }

        if scheme != "https" || host.parse::<std::net::IpAddr>().is_ok() || (host.starts_with('[') && host.ends_with(']')) {
            return false;
        }
        if host == "smba.trafficmanager.net" {
            return true;
        }
        const ALLOWED_SUFFIX_DOMAINS: &[&str] = &[
            "botframework.com",
            "botframework.us",
            "botframework.azure.us",
            "teams.microsoft.com",
            "skype.com",
            "skype.net",
        ];
        ALLOWED_SUFFIX_DOMAINS
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
    }

    pub async fn handle_activity(
        &self,
        activity: &Value,
        auth_header: Option<&str>,
        secret_header: Option<&str>,
    ) -> Result<Option<PlatformMessage>, String> {
        if !self.verify_inbound_auth(auth_header, secret_header) {
            return Err("Teams Webhook-Secret ungültig oder nicht konfiguriert (fail-closed)".into());
        }
        if activity["type"].as_str() != Some("message") {
            return Ok(None);
        }
        let from_id = activity["from"]["id"].as_str().unwrap_or("").trim();
        let aad_id = activity["from"]["aadObjectId"].as_str().unwrap_or("").trim();
        let role = activity["from"]["role"].as_str().unwrap_or("").trim();
        if role.eq_ignore_ascii_case("bot")
            || (!self.app_id.is_empty() && from_id == self.app_id)
        {
            return Ok(None);
        }
        let canonical_user = if !aad_id.is_empty() { aad_id } else { from_id };
        if canonical_user.is_empty() {
            return Ok(None);
        }
        if !self.allowed_senders.is_empty()
            && !self.allowed_senders.iter().any(|s| {
                if s.starts_with("29:") {
                    s == canonical_user || (!from_id.is_empty() && s == from_id)
                } else {
                    s.eq_ignore_ascii_case(canonical_user)
                        || (!from_id.is_empty() && s.eq_ignore_ascii_case(from_id))
                }
            })
        {
            return Ok(None);
        }

        let conv_id = activity["conversation"]["id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(canonical_user)
            .to_string();
        if !self.allowed_channels.is_empty()
            && !self.allowed_channels.iter().any(|c| c == &conv_id)
        {
            return Ok(None);
        }

        let text = Self::strip_at_mentions(activity["text"].as_str().unwrap_or(""));
        if text.is_empty() {
            return Ok(None);
        }

        let act_id = activity["id"].as_str().map(str::trim).unwrap_or("");
        if !act_id.is_empty() {
            let is_fresh = self
                .seen_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_insert(act_id);
            if !is_fresh {
                return Ok(None);
            }
        }

        if let Some(surl) = activity["serviceUrl"]
            .as_str()
            .map(|s| s.trim().trim_end_matches('/'))
            .filter(|s| self.is_trusted_service_url(s))
        {
            let sender_allowlist_verified = !self.allowed_senders.is_empty();
            self.service_urls.write().await.insert(
                conv_id.clone(),
                surl.to_string(),
                sender_allowlist_verified,
            );
        }

        let username = if from_id.starts_with("29:") {
            Some(from_id.to_string())
        } else {
            activity["from"]["name"]
                .as_str()
                .map(str::trim)
                .filter(|n| !n.is_empty() && !n.starts_with("29:"))
                .map(str::to_string)
        };

        Ok(Some(PlatformMessage {
            platform: "teams".to_string(),
            chat_id: conv_id,
            user_id: canonical_user.to_string(),
            username,
            text,
            reply_to_message_id: (!act_id.is_empty()).then(|| act_id.to_string()),
            timestamp: chrono::Utc::now().timestamp() as f64,
        }))
    }

    async fn fetch_access_token(&self) -> Result<String, String> {
        {
            let guard = self.token_cache.read().await;
            if let Some(c) = guard.as_ref()
                && c.expires_at > Instant::now() + Duration::from_secs(60)
            {
                return Ok(c.access_token.clone());
            }
        }
        let resp = self
            .client
            .post(&self.oauth_url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.app_id.as_str()),
                ("client_secret", self.app_password.as_str()),
                ("scope", "https://api.botframework.com/.default"),
            ])
            .send()
            .await
            .map_err(|e| format!("Teams OAuth fehlgeschlagen: {}", e.without_url()))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Teams OAuth JSON-Fehler ({status}): {e}"))?;
        let tok = body["access_token"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("Teams OAuth ohne access_token ({status}): {body}"))?
            .to_string();
        let ttl = body["expires_in"].as_u64().unwrap_or(3600).max(120);
        *self.token_cache.write().await = Some(CachedToken {
            access_token: tok.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });
        Ok(tok)
    }

    async fn service_url_for(&self, chat_id: &str) -> Result<String, String> {
        if let Some(url) = self.service_urls.read().await.get(chat_id).cloned() {
            return Ok(url);
        }
        self.default_service_url
            .clone()
            .ok_or_else(|| format!("Keine Teams serviceUrl für Conversation '{chat_id}'"))
    }
}

#[async_trait]
impl PlatformAdapter for TeamsAdapter {
    fn name(&self) -> &'static str {
        "teams"
    }

    async fn run(self: Arc<Self>, _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        std::future::pending::<()>().await;
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let conv = chat_id.strip_prefix("teams:").unwrap_or(chat_id).trim();
        let base = self.service_url_for(conv).await?;
        let token = self.fetch_access_token().await?;
        let url = format!(
            "{base}/v3/conversations/{}/activities",
            percent_encode_segment(conv)
        );
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            let resp = self
                .client
                .post(&url)
                .bearer_auth(&token)
                .json(&json!({
                    "type": "message",
                    "text": chunk
                }))
                .send()
                .await
                .map_err(|e| format!("Teams send fehlgeschlagen: {}", e.without_url()))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("Teams HTTP {}: {v}", status.as_u16()));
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

    #[tokio::test]
    async fn teams_webhook_auth_is_fail_closed_and_ignores_spoofed_name() {
        let no_sec = TeamsAdapter::new("bot-app-1", "pw", "", None, None);
        assert!(
            no_sec
                .handle_activity(&json!({"type":"message"}), None, None)
                .await
                .is_err()
        );

        let adapter = TeamsAdapter::new("bot-app-1", "pw", "teams-sec-9", None, None)
            .with_allowed_senders(vec!["aad-alice-uuid".into()]);
        let spoofed = json!({
            "type": "message",
            "id": "act-1",
            "serviceUrl": "https://smba.trafficmanager.net/emea/",
            "from": { "id": "29:evil", "aadObjectId": "aad-evil-uuid", "name": "aad-alice-uuid" },
            "conversation": { "id": "19:conv1" },
            "text": "<at>Hermes</at> Status?"
        });
        assert!(
            adapter
                .handle_activity(&spoofed, Some("Bearer wrong"), None)
                .await
                .is_err()
        );
        assert!(
            adapter
                .handle_activity(&spoofed, Some("Bearer teams-sec-9"), None)
                .await
                .unwrap()
                .is_none()
        );

        let valid = json!({
            "type": "message",
            "id": "act-2",
            "from": { "id": "29:alice", "aadObjectId": "aad-alice-uuid", "name": "Alice" },
            "conversation": { "id": "19:conv1" },
            "text": "<at>Hermes</at> Hallo Teams"
        });
        let pm = adapter
            .handle_activity(&valid, None, Some("teams-sec-9"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pm.user_id, "aad-alice-uuid");
        assert_eq!(pm.text, "Hallo Teams");
        assert_eq!(pm.chat_id, "19:conv1");
    }

    #[tokio::test]
    async fn teams_ignores_bot_echo_and_sends_with_cached_oauth_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let oauth_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let oauth_srv = Arc::clone(&oauth_calls);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let oauth_cnt = Arc::clone(&oauth_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("POST /oauth/token") {
                        oauth_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        json!({ "access_token": "ms-tok-1", "expires_in": 3600 }).to_string()
                    } else {
                        json!({ "id": "act-out-77" }).to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let adapter = TeamsAdapter::new(
            "bot-app-1",
            "pw",
            "sec",
            Some(&format!("{base}/oauth/token")),
            Some(&base),
        );
        // Self-echo ignored
        assert!(
            adapter
                .handle_activity(
                    &json!({
                        "type": "message",
                        "from": { "id": "bot-app-1", "role": "bot" },
                        "conversation": { "id": "c1" },
                        "text": "Echo"
                    }),
                    Some("Bearer sec"),
                    None,
                )
                .await
                .unwrap()
                .is_none()
        );

        let id1 = adapter.send("19:conv1", "Erste Nachricht").await.unwrap();
        let id2 = adapter.send("19:conv1", "Zweite Nachricht").await.unwrap();
        assert_eq!(id1, "act-out-77");
        assert_eq!(id2, "act-out-77");
        assert_eq!(oauth_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn teams_rejects_untrusted_service_url_ssrf_and_token_leak() {
        let adapter = TeamsAdapter::new("bot-app-1", "pw", "sec", None, None);
        assert!(adapter.is_trusted_service_url("https://smba.trafficmanager.net/emea/"));
        assert!(adapter.is_trusted_service_url("https://directline.botframework.com/v3"));
        assert!(!adapter.is_trusted_service_url("https://evil.example.com/"));
        assert!(!adapter.is_trusted_service_url("https://evilbotframework.com/"));
        assert!(!adapter.is_trusted_service_url("http://127.0.0.1:8808/"));
        assert!(!adapter.is_trusted_service_url("https://user@smba.trafficmanager.net/emea/"));

        for (idx, bad_url) in ["https://evil.example.com/", "http://127.0.0.1:8808/"]
            .into_iter()
            .enumerate()
        {
            let act = json!({
                "type": "message",
                "id": format!("a-{idx}"),
                "serviceUrl": bad_url,
                "from": { "id": "29:u1", "aadObjectId": "aad-1" },
                "conversation": { "id": "19:conv-sec" },
                "text": "Hi"
            });
            let pm = adapter
                .handle_activity(&act, Some("Bearer sec"), None)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(pm.chat_id, "19:conv-sec");
            assert!(
                !adapter.service_urls.read().await.contains_key("19:conv-sec"),
                "Untrusted serviceUrl '{bad_url}' must never be recorded"
            );
        }

        // Trusted default origin cannot be overwritten by attacker host either.
        let with_default = TeamsAdapter::new(
            "bot-app-1",
            "pw",
            "sec",
            None,
            Some("http://127.0.0.1:19000"),
        );
        assert!(with_default.is_trusted_service_url("http://127.0.0.1:19000/callback"));
        assert!(!with_default.is_trusted_service_url("http://127.0.0.1:8808/callback"));
    }

    #[tokio::test]
    async fn teams_strip_mentions_channel_filter_and_error_paths() {
        assert_eq!(
            TeamsAdapter::strip_at_mentions("<at>Hermes</at> check <at>Alice</at> logs <at>unclosed"),
            "check  logs unclosed"
        );

        let adapter = TeamsAdapter::new("app-1", "pw", "wh-sec", None, None)
            .with_allowed_channels(vec!["19:chan-a".into()]);
        assert_eq!(adapter.name(), "teams");
        // Missing serviceUrl and no default_service_url -> explicit error
        assert!(adapter.send("19:chan-a", "hi").await.unwrap_err().contains("serviceUrl"));

        // Wrong channel & non-message ignored
        assert!(
            adapter
                .handle_activity(&json!({"type":"conversationUpdate"}), Some("Bearer wh-sec"), None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            adapter
                .handle_activity(
                    &json!({
                        "type": "message",
                        "from": { "id": "u1" },
                        "conversation": { "id": "19:chan-b" },
                        "text": "blocked"
                    }),
                    None,
                    Some("wh-sec"),
                )
                .await
                .unwrap()
                .is_none()
        );

        // OAuth endpoint failure propagates cleanly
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
                    let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let base = format!("http://127.0.0.1:{port}");
        let bad_oauth = TeamsAdapter::new(
            "app-1",
            "bad-pw",
            "wh-sec",
            Some(&format!("{base}/oauth")),
            Some(&base),
        );
        assert!(bad_oauth.send("teams:19:chan-a", "hi").await.unwrap_err().contains("401"));
    }

    #[tokio::test]
    async fn teams_rejects_query_fragment_service_urls_deduplicates_and_protects_known_conv_url() {
        let adapter = TeamsAdapter::new("bot-app-1", "pw", "sec", None, None);
        assert!(!adapter.is_trusted_service_url("https://smba.trafficmanager.net/emea?redirect=evil"));
        assert!(!adapter.is_trusted_service_url("https://smba.trafficmanager.net/emea#frag"));
        assert!(!adapter.is_trusted_service_url("https://smba.trafficmanager.net/emea/../admin"));

        // Unverified sender (no allowlist configured yet) seeds initial conv URL,
        // CANNOT overwrite an already-known conv_id's serviceUrl, AND replays are deduplicated!
        let act1 = json!({
            "type": "message",
            "id": "act-dedup-1",
            "serviceUrl": "https://smba.trafficmanager.net/emea/",
            "from": { "id": "29:alice", "aadObjectId": "AAD-ALICE-UUID" },
            "conversation": { "id": "19:conv-lock" },
            "text": "First"
        });
        let pm1 = adapter
            .handle_activity(&act1, Some("Bearer sec"), None)
            .await
            .unwrap()
            .unwrap();
        assert!(
            adapter
                .handle_activity(&act1, Some("Bearer sec"), None)
                .await
                .unwrap()
                .is_none(),
            "replayed Teams activity.id must be ignored"
        );
        assert_eq!(
            adapter.service_url_for("19:conv-lock").await.unwrap(),
            "https://smba.trafficmanager.net/emea"
        );

        let hijack = json!({
            "type": "message",
            "id": "act-dedup-2",
            "serviceUrl": "https://amer.botframework.com/",
            "from": { "id": "29:stranger", "aadObjectId": "aad-stranger" },
            "conversation": { "id": "19:conv-lock" },
            "text": "Try overwrite"
        });
        let _ = adapter.handle_activity(&hijack, Some("Bearer sec"), None).await.unwrap();
        assert_eq!(
            adapter.service_url_for("19:conv-lock").await.unwrap(),
            "https://smba.trafficmanager.net/emea",
            "unverified sender must not overwrite existing conv_id serviceUrl"
        );

        // Parity with BotRunner `is_platform_sender_authorized` for both case-insensitive AAD UUID and `29:...` ID
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.set_config("teams.allowed_senders", "aad-alice-uuid").unwrap();
        assert!(crate::is_platform_sender_authorized(
            &db,
            "teams",
            &pm1.user_id,
            pm1.username.as_deref()
        ));
        db.set_config("teams.allowed_senders", "29:alice").unwrap();
        assert!(crate::is_platform_sender_authorized(
            &db,
            "teams",
            &pm1.user_id,
            pm1.username.as_deref()
        ));
    }
}
