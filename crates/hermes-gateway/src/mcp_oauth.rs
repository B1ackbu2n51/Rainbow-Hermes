//! WP-4.2: MCP OAuth flows (auth-code + PKCE, RFC 8628 device grant).
//!
//! Mirrors upstream `tools/mcp_dashboard_oauth.py` state machine plus the discovery/token logic of
//! `tools/mcp_oauth_manager.py`:
//!
//!   starting → authorization_required (authorization_url published) → approved | error
//!
//! The browser callback (`GET /api/mcp/oauth/callback/{server_name}`) delivers code/state/error to
//! the waiting worker, which exchanges the code for tokens and stores them via `hermes-auth`
//! (profile-aware token dir; tests may override the directory).
//!
//! Concurrency: the registry lives behind `Arc<tokio::sync::Mutex<_>>`; workers lock it only for
//! brief mutations — never across the 300s callback wait — so the callback endpoint can always
//! deliver.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Flow lifecycle states (upstream `DashboardOAuthFlow.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowStatus {
    Starting,
    AuthorizationRequired,
    Approved,
    Error,
}

impl FlowStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FlowStatus::Starting => "starting",
            FlowStatus::AuthorizationRequired => "authorization_required",
            FlowStatus::Approved => "approved",
            FlowStatus::Error => "error",
        }
    }

    /// Terminal states are never reopened by a late callback.
    pub fn is_terminal(&self) -> bool {
        matches!(self, FlowStatus::Approved | FlowStatus::Error)
    }
}

/// Payload delivered from the browser callback to the waiting worker.
#[derive(Debug, Clone)]
pub struct CallbackPayload {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// One in-flight MCP OAuth flow (upstream `DashboardOAuthFlow`).
pub struct McpOAuthFlow {
    pub flow_id: String,
    pub server_name: String,
    status: FlowStatus,
    authorization_url: Option<String>,
    expected_state: Option<String>,
    error: Option<String>,
    cancelled: bool,
    /// Tool names discovered after approval (best-effort; empty when unknown).
    tools: Vec<String>,
    worker_done: bool,
    created_at: Instant,
    callback_tx: Option<tokio::sync::oneshot::Sender<CallbackPayload>>,
}

impl McpOAuthFlow {
    fn new(flow_id: String, server_name: String) -> Self {
        Self {
            flow_id,
            server_name,
            status: FlowStatus::Starting,
            authorization_url: None,
            expected_state: None,
            error: None,
            cancelled: false,
            tools: Vec::new(),
            worker_done: false,
            created_at: Instant::now(),
            callback_tx: None,
        }
    }

    /// JSON snapshot for the dashboard (upstream `snapshot()`).
    pub fn snapshot(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "flow_id": self.flow_id,
            "server_name": self.server_name,
            "status": self.status.as_str(),
        });
        if let Some(url) = &self.authorization_url {
            v["authorization_url"] = serde_json::Value::String(url.clone());
        }
        if let Some(err) = &self.error {
            v["error"] = serde_json::Value::String(err.clone());
        }
        if self.cancelled {
            v["cancelled"] = serde_json::Value::Bool(true);
        }
        v
    }

    pub fn status(&self) -> FlowStatus {
        self.status
    }

    /// Publish the authorization URL and flip to `authorization_required`.
    fn publish_authorization_url(&mut self, url: String) {
        if self.status.is_terminal() {
            return;
        }
        self.authorization_url = Some(url);
        self.status = FlowStatus::AuthorizationRequired;
    }

    /// Mark the flow as failed. A non-cancelled error after approval is a no-op (sticky).
    pub fn mark_error(&mut self, error: String, cancelled: bool) {
        if self.status == FlowStatus::Approved && !cancelled {
            return;
        }
        self.error = Some(error);
        self.cancelled = cancelled || self.cancelled;
        self.status = FlowStatus::Error;
    }

    pub fn mark_approved(&mut self, tools: Vec<String>) {
        self.tools = tools;
        self.status = FlowStatus::Approved;
    }

    pub fn mark_worker_done(&mut self) {
        self.worker_done = true;
    }

    /// Constant-time state comparison for callback matching (upstream `secrets.compare_digest`).
    fn state_matches(&self, candidate: &str) -> bool {
        let Some(expected) = &self.expected_state else {
            return false;
        };
        constant_time_eq(expected.as_bytes(), candidate.as_bytes())
    }

    /// Takes the callback sender out of the flow (single delivery).
    fn take_callback_tx(&mut self) -> Option<tokio::sync::oneshot::Sender<CallbackPayload>> {
        self.callback_tx.take()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::Digest as _;
    let da = sha2::Sha256::digest(a);
    let db = sha2::Sha256::digest(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    diff == 0
}

/// In-memory registry of live OAuth flows (upstream `_mcp_oauth_flows`).
#[derive(Default)]
pub struct McpOAuthRegistry {
    flows: HashMap<String, McpOAuthFlow>,
    /// Test/override hook: when set, tokens are saved here instead of the profile-aware dir.
    pub token_dir_override: Option<PathBuf>,
}

/// Max concurrent live flows (upstream `_MAX_PENDING_MCP_OAUTH_FLOWS`).
pub const MAX_PENDING_MCP_OAUTH_FLOWS: usize = 8;
/// Flows older than this are GC'd once terminal (upstream GC window).
const FLOW_TTL: Duration = Duration::from_secs(600);

/// Errors surfaced by the callback endpoint.
#[derive(Debug)]
pub enum CallbackError {
    /// No matching live flow (expired or unknown state) → 404.
    Expired,
    /// State mismatch / already used → 409; invalid payload → 400.
    Rejected(String),
}

impl McpOAuthRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test helper: registry with an explicit token directory override.
    pub fn with_token_dir(dir: &std::path::Path) -> Self {
        Self {
            flows: HashMap::new(),
            token_dir_override: Some(dir.to_path_buf()),
        }
    }

    /// Drops terminal flows older than the TTL (upstream `_gc_mcp_oauth_flows`).
    pub fn gc(&mut self) {
        let now = Instant::now();
        self.flows.retain(|_, f| {
            !(f.status.is_terminal() && now.duration_since(f.created_at) > FLOW_TTL)
        });
    }

    /// Creates a flow for `server_name`. Returns 429/409-style errors as Err strings.
    pub fn create_flow(&mut self, server_name: &str) -> Result<String, String> {
        self.gc();
        let live = self.flows.values().filter(|f| !f.worker_done).count();
        if live >= MAX_PENDING_MCP_OAUTH_FLOWS {
            return Err("Too many MCP OAuth flows are already in progress".to_string());
        }
        if self
            .flows
            .values()
            .any(|f| f.server_name == server_name && !f.worker_done)
        {
            return Err(format!("MCP OAuth for '{server_name}' is already in progress"));
        }
        let flow_id = random_token(24);
        self.flows.insert(flow_id.clone(), McpOAuthFlow::new(flow_id.clone(), server_name.to_string()));
        Ok(flow_id)
    }

    pub fn get(&self, flow_id: &str) -> Option<&McpOAuthFlow> {
        self.flows.get(flow_id)
    }

    /// Snapshot including the (best-effort) tool list.
    pub fn snapshot(&self, flow_id: &str) -> Option<serde_json::Value> {
        let f = self.flows.get(flow_id)?;
        let mut snap = f.snapshot();
        if let Some(obj) = snap.as_object_mut() {
            obj.insert("tools".to_string(), serde_json::json!(f.tools));
        }
        Some(snap)
    }

    /// Cancels an in-flight flow (idempotent; a settled flow is left as-is).
    pub fn cancel(&mut self, flow_id: &str) -> Option<String> {
        let f = self.flows.get_mut(flow_id)?;
        if !f.status.is_terminal() {
            f.mark_error("Cancelled by user".to_string(), true);
        }
        Some(f.snapshot()["status"].as_str().unwrap_or("expired").to_string())
    }

    /// Delivers a browser callback to the matching live flow.
    pub fn deliver_callback(
        &mut self,
        server_name: &str,
        code: Option<String>,
        state: Option<String>,
        error: Option<String>,
    ) -> Result<(), CallbackError> {
        self.gc();
        let candidates: Vec<&McpOAuthFlow> = self
            .flows
            .values()
            .filter(|f| f.server_name == server_name && f.status == FlowStatus::AuthorizationRequired)
            .collect();
        if candidates.is_empty() {
            return Err(CallbackError::Expired);
        }
        // Require a valid constant-time state match on every callback (fail-closed on missing state).
        let flow_id = match &state {
            Some(s) if !s.trim().is_empty() => candidates
                .into_iter()
                .find(|f| f.state_matches(s))
                .map(|f| f.flow_id.clone())
                .ok_or(CallbackError::Rejected("state mismatch".to_string()))?,
            _ => {
                return Err(CallbackError::Rejected(
                    "missing oauth state parameter".to_string(),
                ));
            }
        };
        let Some(tx) = self.flows.get_mut(&flow_id).and_then(|f| f.take_callback_tx()) else {
            return Err(CallbackError::Rejected(
                "callback already received".to_string(),
            ));
        };
        if tx.send(CallbackPayload { code, state, error }).is_err() {
            // Worker already gone — treat as rejected (upstream 409/400).
            return Err(CallbackError::Rejected("worker no longer waiting".to_string()));
        }
        Ok(())
    }

    /// Internal: worker-side mutations.
    pub(crate) fn with_flow<F>(&mut self, flow_id: &str, f: F)
    where
        F: FnOnce(&mut McpOAuthFlow),
    {
        if let Some(flow) = self.flows.get_mut(flow_id) {
            f(flow);
        }
    }

    /// Installs the callback channel for a flow (worker calls this before publishing the URL).
    pub(crate) fn install_callback(
        &mut self,
        flow_id: &str,
        tx: tokio::sync::oneshot::Sender<CallbackPayload>,
        expected_state: Option<String>,
    ) {
        if let Some(flow) = self.flows.get_mut(flow_id) {
            flow.callback_tx = Some(tx);
            flow.expected_state = expected_state;
        }
    }

    /// Saves tokens for the flow's server (profile-aware dir unless overridden).
    pub(crate) fn save_tokens(&self, server_name: &str, tokens: &serde_json::Value) -> Result<PathBuf, String> {
        match &self.token_dir_override {
            Some(dir) => hermes_auth::mcp_tokens::save_mcp_tokens_in(dir, server_name, tokens),
            None => hermes_auth::mcp_tokens::save_mcp_tokens(server_name, tokens),
        }
        .map_err(|e| e.to_string())
    }
}

/// URL-safe random token (upstream `secrets.token_urlsafe`).
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Fills `buf` with cryptographically secure OS entropy via `ring::rand::SystemRandom`.
fn fill_random(buf: &mut [u8]) {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    if rng.fill(buf).is_ok() {
        return;
    }
    // Defensive fallback via UUID v4 OS CSPRNG if ring ever fails.
    for chunk in buf.chunks_mut(16) {
        let u = uuid::Uuid::new_v4();
        let bytes = u.as_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// PKCE pair: random verifier + S256 challenge.
pub fn pkce_pair() -> (String, String) {
    let verifier = random_token(32); // ≥43 chars base64url
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

/// OAuth server metadata subset (RFC 8414).
#[derive(Debug, Clone, Deserialize)]
struct AsMetadata {
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    device_authorization_endpoint: Option<String>,
}

/// RFC 9728 protected resource metadata subset.
#[derive(Debug, Clone, Deserialize)]
struct PrmMetadata {
    #[serde(default)]
    authorization_servers: Vec<String>,
}

fn url_origin(url: &str) -> Option<String> {
    let rest = url.trim().split_once("://")?;
    let authority = rest.1.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}://{}", rest.0, authority))
}

fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1")
}

fn validate_oauth_endpoint_url(target_url: &str, allow_loopback: bool) -> Result<(), String> {
    let parsed = reqwest::Url::parse(target_url.trim())
        .map_err(|e| format!("Invalid OAuth endpoint URL '{target_url}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("Refusing non-HTTP(S) OAuth endpoint scheme: {}", parsed.scheme()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Refusing OAuth endpoint URL with embedded credentials".to_string());
    }
    let host = parsed.host_str().unwrap_or("");
    if is_loopback_host(host) {
        if allow_loopback {
            return Ok(());
        }
        return Err(format!("Refusing loopback OAuth redirect target from external server: {target_url}"));
    }
    crate::custom_endpoints::validate_probe_url(target_url)?;
    let mut cfg = std::collections::HashMap::new();
    cfg.insert("security.allow_private_urls".to_string(), "false".to_string());
    hermes_tools::GuardrailConfig::from_configs(&cfg)
        .check_url(target_url)
        .map_err(|e| format!("Blocked OAuth SSRF endpoint: {e}"))
}

/// Discovers authorization-server metadata for an MCP server URL (RFC 9728 → RFC 8414 chain).
async fn discover_metadata(client: &reqwest::Client, url: &str) -> Result<AsMetadata, String> {
    let origin = url_origin(url).ok_or_else(|| format!("Invalid MCP URL: {url}"))?;
    let source_is_loopback = reqwest::Url::parse(&origin)
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false);
    validate_oauth_endpoint_url(&origin, source_is_loopback)?;

    // 1) Direct AS metadata at the server origin.
    if let Some(meta) = fetch_as_metadata(client, &origin).await {
        return Ok(meta);
    }

    // 2) RFC 9728 protected-resource metadata → authorization_servers[0] → retry.
    let path = url.strip_prefix(&origin).unwrap_or("");
    let prm_url = format!("{}/.well-known/oauth-protected-resource{}", origin, path);
    if let Ok(resp) = client.get(&prm_url).send().await
        && resp.status().is_success()
        && let Ok(prm) = resp.json::<PrmMetadata>().await
        && let Some(server) = prm.authorization_servers.first()
    {
        let server_origin = url_origin(server).unwrap_or_else(|| server.clone());
        validate_oauth_endpoint_url(&server_origin, source_is_loopback)?;
        if let Some(meta) = fetch_as_metadata(client, &server_origin).await {
            return Ok(meta);
        }
    }

    Err(format!(
        "OAuth metadata not discoverable for {url} (tried AS + protected-resource well-known endpoints)"
    ))
}

async fn fetch_as_metadata(client: &reqwest::Client, origin: &str) -> Option<AsMetadata> {
    let url = format!("{origin}/.well-known/oauth-authorization-server");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<AsMetadata>().await.ok()
}

/// Dynamic Client Registration (RFC 7591); falls back to a static client id.
async fn register_client(
    client: &reqwest::Client,
    meta: &AsMetadata,
    redirect_uri: &str,
    allow_loopback: bool,
) -> Result<String, String> {
    let Some(reg_url) = &meta.registration_endpoint else {
        return Ok("hermes-rust-gateway".to_string()); // static fallback id
    };
    validate_oauth_endpoint_url(reg_url, allow_loopback)?;
    let resp = client
        .post(reg_url)
        .json(&serde_json::json!({
            "client_name": "Hermes Rust Gateway",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }))
        .send()
        .await
        .map_err(|e| format!("DCR request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Dynamic client registration rejected (HTTP {})", resp.status()));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    body["client_id"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "DCR response missing client_id".to_string())
}

/// Marks a flow as failed + worker-done (brief registry lock).
async fn mark_failed(
    registry: &Arc<tokio::sync::Mutex<McpOAuthRegistry>>,
    flow_id: &str,
    msg: String,
) {
    registry.lock().await.with_flow(flow_id, |f| f.mark_error(msg, false));
    registry.lock().await.with_flow(flow_id, |f| f.mark_worker_done());
}

/// Runs the full OAuth worker for one flow: discovery → PKCE/device → wait callback → token exchange.
///
/// `registry` is shared; the worker locks it only for brief mutations so the callback endpoint can
/// always deliver while this task waits up to 300s.
pub async fn run_oauth_flow(
    client: reqwest::Client,
    registry: Arc<tokio::sync::Mutex<McpOAuthRegistry>>,
    flow_id: String,
    server_name: String,
    url: String,
    redirect_uri: String,
) {
    // 1) Discovery.
    let source_is_loopback = url_origin(&url)
        .and_then(|o| reqwest::Url::parse(&o).ok())
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false);
    let meta = match discover_metadata(&client, &url).await {
        Ok(m) => m,
        Err(e) => {
            mark_failed(&registry, &flow_id, e).await;
            return;
        }
    };

    // 2) Client id (DCR or static).
    let client_id = match register_client(&client, &meta, &redirect_uri, source_is_loopback).await {
        Ok(id) => id,
        Err(e) => {
            mark_failed(&registry, &flow_id, e).await;
            return;
        }
    };

    // 3) Device grant when the server exposes no authorization endpoint (headless path).
    if meta.authorization_endpoint.is_none() {
        let device_url = match &meta.device_authorization_endpoint {
            Some(u) => u.clone(),
            None => {
                mark_failed(&registry, &flow_id, "Server exposes neither an authorization nor a device endpoint".into()).await;
                return;
            }
        };
        if let Err(e) = validate_oauth_endpoint_url(&device_url, source_is_loopback) {
            mark_failed(&registry, &flow_id, e).await;
            return;
        }

        let resp = match client.post(&device_url).form(&[("client_id", &client_id)]).send().await {
            Ok(r) => r,
            Err(e) => {
                mark_failed(&registry, &flow_id, format!("Device authorization request failed: {e}")).await;
                return;
            }
        };
        if !resp.status().is_success() {
            mark_failed(&registry, &flow_id, format!("Device authorization rejected (HTTP {})", resp.status())).await;
            return;
        }
        let body: serde_json::Value = match resp.json().await {
            Ok(b) => b,
            Err(e) => {
                mark_failed(&registry, &flow_id, format!("Invalid device response: {e}")).await;
                return;
            }
        };
        let device_code = match body["device_code"].as_str() {
            Some(s) => s.to_string(),
            None => {
                mark_failed(&registry, &flow_id, "Device response missing device_code".into()).await;
                return;
            }
        };
        let verification_uri = body
            .get("verification_uri_complete")
            .or_else(|| body.get("verification_uri"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| url.clone());
        let user_code = body.get("user_code").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Err(e) = validate_oauth_endpoint_url(&verification_uri, source_is_loopback) {
            mark_failed(&registry, &flow_id, e).await;
            return;
        }
        tracing::info!(server = %url, user_code = %user_code, verification_uri = %verification_uri, "MCP device flow started");

        // Publish the verification URL so the dashboard can show it.
        registry.lock().await.with_flow(&flow_id, |f| {
            f.publish_authorization_url(verification_uri);
        });

        let mut interval = body["interval"].as_u64().unwrap_or(5).max(1);
        let expires_in = body["expires_in"].as_u64().unwrap_or(600);
        let token_url: String = meta
            .token_endpoint
            .clone()
            .unwrap_or_else(|| url.clone());
        if let Err(e) = validate_oauth_endpoint_url(&token_url, source_is_loopback) {
            mark_failed(&registry, &flow_id, e).await;
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(expires_in);

        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            if Instant::now() > deadline {
                mark_failed(&registry, &flow_id, "Device authorization expired".into()).await;
                return;
            }
            let poll = client
                .post(token_url.as_str())
                .form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", device_code.as_str()),
                    ("client_id", &client_id),
                ])
                .send()
                .await;
            let Ok(resp) = poll else {
                continue; // transient network error — keep polling until expiry
            };
            if resp.status().is_success() {
                match resp.json::<serde_json::Value>().await {
                    Ok(tokens) => {
                        save_and_approve(&registry, &flow_id, &server_name, tokens).await;
                        return;
                    }
                    Err(e) => {
                        mark_failed(&registry, &flow_id, format!("Invalid token response: {e}")).await;
                        return;
                    }
                }
            }
            let status = resp.status();
            let err_body: serde_json::Value = resp.json().await.unwrap_or_default();
            match err_body["error"].as_str() {
                Some("authorization_pending") => continue,
                Some("slow_down") => interval += 5,
                Some(other) => {
                    mark_failed(&registry, &flow_id, format!("Device authorization failed: {other}")).await;
                    return;
                }
                None => {
                    mark_failed(&registry, &flow_id, format!("Token poll rejected (HTTP {})", status)).await;
                    return;
                }
            }
        }
    }

    // 4) Auth-code + PKCE.
    let (verifier, challenge) = pkce_pair();
    let state = random_token(16);
    let auth_endpoint: String = meta
        .authorization_endpoint
        .clone()
        .unwrap_or_else(|| url.clone());
    if let Err(e) = validate_oauth_endpoint_url(&auth_endpoint, source_is_loopback) {
        mark_failed(&registry, &flow_id, e).await;
        return;
    }
    let auth_url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
        auth_endpoint,
        urlenc(&client_id),
        urlenc(&redirect_uri),
        urlenc(&state),
        urlenc(&challenge),
    );

    let (tx, rx) = tokio::sync::oneshot::channel::<CallbackPayload>();
    {
        registry.lock().await.install_callback(&flow_id, tx, Some(state.clone()));
        registry.lock().await.with_flow(&flow_id, |f| f.publish_authorization_url(auth_url));
    }

    // 5) Wait for the browser callback (upstream 300s timeout).
    let payload = match tokio::time::timeout(Duration::from_secs(300), rx).await {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => {
            mark_failed(&registry, &flow_id, "Callback channel closed".into()).await;
            return;
        }
        Err(_) => {
            mark_failed(&registry, &flow_id, "OAuth callback timed out (300s)".into()).await;
            return;
        }
    };

    if let Some(err) = &payload.error {
        mark_failed(&registry, &flow_id, format!("Authorization failed: {err}")).await;
        return;
    }
    let code = match payload.code {
        Some(c) => c,
        None => {
            mark_failed(&registry, &flow_id, "Callback carried no authorization code".into()).await;
            return;
        }
    };

    // 6) Token exchange.
    let token_endpoint: String = meta.token_endpoint.clone().unwrap_or_else(|| url.clone());
    if let Err(e) = validate_oauth_endpoint_url(&token_endpoint, source_is_loopback) {
        mark_failed(&registry, &flow_id, e).await;
        return;
    }
    let tokens = match exchange_code(
        &client,
        &token_endpoint,
        &code,
        &redirect_uri,
        &client_id,
        &verifier,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            mark_failed(&registry, &flow_id, e).await;
            return;
        }
    };

    save_and_approve(&registry, &flow_id, &server_name, tokens).await;
}

async fn save_and_approve(
    registry: &Arc<tokio::sync::Mutex<McpOAuthRegistry>>,
    flow_id: &str,
    server_name: &str,
    tokens: serde_json::Value,
) {
    let result = {
        let reg = registry.lock().await;
        reg.save_tokens(server_name, &tokens)
    };
    match result {
        Ok(_) => {
            registry.lock().await.with_flow(flow_id, |f| f.mark_approved(Vec::new()));
        }
        Err(e) => {
            registry.lock().await.with_flow(flow_id, |f| {
                f.mark_error(format!("Token storage failed: {e}"), false);
            });
        }
    }
    registry.lock().await.with_flow(flow_id, |f| f.mark_worker_done());
}

/// Exchanges an auth-code for tokens (form-encoded POST to the token endpoint).
pub async fn exchange_code(
    client: &reqwest::Client,
    token_endpoint: &str,
    code: &str,
    redirect_uri: &str,
    client_id: &str,
    verifier: &str,
) -> Result<serde_json::Value, String> {
    let resp = client
        .post(token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|e| format!("Token exchange request failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "Token exchange rejected (HTTP {}): {}",
            status,
            truncate(&body, 200)
        ));
    }
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("Invalid token response: {e}"))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        // Cut on a char boundary.
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &s[..end])
    }
}

/// Minimal percent-encoding for query values (RFC 3986 unreserved set).
fn urlenc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_s256() {
        let (verifier, challenge) = pkce_pair();
        assert!(verifier.len() >= 43);
        // S256: base64url(sha256(verifier)), 43 chars without padding.
        let digest = Sha256::digest(verifier.as_bytes());
        let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
        assert_eq!(challenge, expected);
    }

    #[test]
    fn random_token_is_urlsafe_and_unique() {
        let a = random_token(24);
        let b = random_token(24);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn urlenc_encodes_reserved_chars() {
        assert_eq!(urlenc("https://x/y?z=1"), "https%3A%2F%2Fx%2Fy%3Fz%3D1");
        assert_eq!(urlenc("abc-_.~"), "abc-_.~");
    }

    #[test]
    fn flow_state_machine_terminal_is_sticky() {
        let mut f = McpOAuthFlow::new("f1".into(), "srv".into());
        f.publish_authorization_url("https://auth/x".into());
        assert_eq!(f.status, FlowStatus::AuthorizationRequired);
        f.mark_error("boom".into(), false);
        assert_eq!(f.status, FlowStatus::Error);
        // A late approval reopens the attempt (upstream _reopen_ended_attempt).
        f.mark_approved(vec![]);
        assert_eq!(f.status, FlowStatus::Approved);

        let mut g = McpOAuthFlow::new("f2".into(), "srv".into());
        g.mark_error("cancelled".into(), true);
        assert_eq!(g.status, FlowStatus::Error);
    }

    #[test]
    fn registry_dedupes_per_server_and_caps_flows() {
        let mut reg = McpOAuthRegistry::new();
        let id1 = reg.create_flow("srv").unwrap();
        assert!(!id1.is_empty());
        // Same server → 409-style error.
        assert!(reg.create_flow("srv").is_err());
        // Different servers are fine until the cap.
        for i in 0..MAX_PENDING_MCP_OAUTH_FLOWS - 1 {
            reg.create_flow(&format!("other-{i}")).unwrap();
        }
        assert!(reg.create_flow("overflow").is_err());
    }

    #[test]
    fn callback_requires_matching_state() {
        let mut reg = McpOAuthRegistry::new();
        let id = reg.create_flow("srv").unwrap();
        // Install a channel + expected state, publish URL.
        let (tx, _rx) = tokio::sync::oneshot::channel::<CallbackPayload>();
        reg.install_callback(&id, tx, Some("state-abc".into()));
        reg.with_flow(&id, |f| f.publish_authorization_url("https://auth/x".into()));

        // Missing or blank state → rejected fail-closed (channel untouched).
        assert!(matches!(
            reg.deliver_callback("srv", Some("code".into()), None, None),
            Err(CallbackError::Rejected(_))
        ));
        assert!(matches!(
            reg.deliver_callback("srv", Some("code".into()), Some("   ".into()), None),
            Err(CallbackError::Rejected(_))
        ));
        // Wrong state → rejected (channel untouched).
        assert!(matches!(
            reg.deliver_callback("srv", Some("code".into()), Some("wrong".into()), None),
            Err(CallbackError::Rejected(_))
        ));
        // Drop the receiver to simulate a dead worker → "worker no longer waiting" rejection.
        drop(_rx);
        let res = reg.deliver_callback("srv", Some("code".into()), Some("state-abc".into()), None);
        assert!(matches!(res, Err(CallbackError::Rejected(_))));
    }

    #[test]
    fn callback_unknown_server_is_expired() {
        let mut reg = McpOAuthRegistry::new();
        assert!(matches!(
            reg.deliver_callback("ghost", Some("c".into()), None, None),
            Err(CallbackError::Expired)
        ));
    }

    #[test]
    fn cancel_marks_error_and_is_idempotent() {
        let mut reg = McpOAuthRegistry::new();
        let id = reg.create_flow("srv").unwrap();
        let status = reg.cancel(&id).unwrap();
        assert_eq!(status, "error");
        // Second cancel: settled flow left as-is.
        let status2 = reg.cancel(&id).unwrap();
        assert_eq!(status2, "error");
    }

    /// Spins up a mock OAuth server (metadata + token endpoint) and returns its address.
    async fn spawn_mock_oauth_server() -> std::net::SocketAddr {
        use axum::{routing::get, routing::post, Router};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || async move {
                    axum::body::Body::from(format!(
                        r#"{{"issuer":"http://{addr}/mcp","authorization_endpoint":"http://{addr}/authorize","token_endpoint":"http://{addr}/token"}}"#
                    ))
                }),
            )
            .route(
                "/token",
                post(|| async {
                    axum::Json(serde_json::json!({
                        "access_token": "at-123",
                        "refresh_token": "rt-456",
                        "expires_in": 3600,
                        "token_type": "Bearer"
                    }))
                }),
            );

        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        addr
    }

    #[tokio::test]
    async fn full_auth_code_flow_against_mock_server() {
        let addr = spawn_mock_oauth_server().await;
        let client = reqwest::Client::new();
        let mcp_url = format!("http://{addr}/mcp");
        let redirect_uri = format!("http://{addr}/callback/mock-srv");

        let tmp = tempfile::tempdir().unwrap();
        let registry = Arc::new(tokio::sync::Mutex::new(McpOAuthRegistry::with_token_dir(tmp.path())));
        let flow_id = {
            let mut reg = registry.lock().await;
            reg.create_flow("mock-srv").unwrap()
        };

        // Spawn the worker (it will publish the auth URL and wait for the callback).
        let wait_flow_id = flow_id.clone();
        tokio::spawn(run_oauth_flow(
            client,
            registry.clone(),
            flow_id,
            "mock-srv".to_string(),
            mcp_url,
            redirect_uri,
        ));

        // Wait until the flow reaches authorization_required with a URL.
        let state = loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let reg = registry.lock().await;
            if let Some(snap) = reg.snapshot(&wait_flow_id) {
                match snap["status"].as_str() {
                    Some("authorization_required") => {
                        let url = snap["authorization_url"].as_str().expect("url present").to_string();
                        let prefix = format!("http://{addr}/authorize");
                        assert!(url.starts_with(prefix.as_str()));
                        break auth_url_state(&url);
                    }
                    Some("error") => panic!("flow errored early: {}", snap["error"]),
                    _ => continue,
                }
            }
        };

        // Simulate the browser hitting the callback with code + state.
        {
            let mut reg = registry.lock().await;
            reg.deliver_callback("mock-srv", Some("the-code".into()), Some(state), None)
                .expect("callback must be delivered");
        }

        // Wait for approval.
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let reg = registry.lock().await;
            if let Some(snap) = reg.snapshot(&wait_flow_id) {
                match snap["status"].as_str() {
                    Some("approved") => break,
                    Some("error") => panic!("flow errored: {}", snap["error"]),
                    _ => continue,
                }
            }
        }

        // Tokens must be stored encrypted at rest in the override dir.
        let token_file = tmp.path().join("mock_srv.json");
        assert!(token_file.exists(), "token file missing at {:?}", token_file);
        let disk = std::fs::read_to_string(token_file).unwrap();
        assert!(!disk.contains("at-123"), "OAuth token must not be stored in plaintext");
        let envelope: serde_json::Value = serde_json::from_str(&disk).unwrap();
        assert_eq!(envelope["encrypted"], true);
        let ct = envelope["ciphertext"].as_str().expect("encrypted ciphertext");
        let plain = hermes_state::secrets::unprotect_secret(ct).expect("decrypt token envelope");
        let tokens: serde_json::Value = serde_json::from_str(&plain).unwrap();
        assert_eq!(tokens["access_token"], "at-123");
    }

    /// Extracts the `state` query parameter from an authorization URL.
    fn auth_url_state(url: &str) -> String {
        url.split("state=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test]
    async fn device_flow_against_mock_server() {
        use axum::{routing::get, routing::post, Router};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || async move {
                    axum::Json(serde_json::json!({
                        "issuer": format!("http://{addr}/mcp"),
                        "token_endpoint": format!("http://{addr}/token"),
                        "device_authorization_endpoint": format!("http://{addr}/device")
                    }))
                }),
            )
            .route(
                "/device",
                post(move || async move {
                    axum::Json(serde_json::json!({
                        "device_code": "dc-1",
                        "user_code": "ABCD-EFGH",
                        "verification_uri": format!("http://{addr}/verify"),
                        "interval": 1,
                        "expires_in": 60
                    }))
                }),
            )
            .route(
                "/token",
                post(|| async {
                    axum::Json(serde_json::json!({
                        "access_token": "device-at-1",
                        "refresh_token": "device-rt-1",
                        "expires_in": 3600,
                        "token_type": "Bearer"
                    }))
                }),
            );

        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });

        let client = reqwest::Client::new();
        // Full worker path: no authorization_endpoint → device flow.
        let token_dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(tokio::sync::Mutex::new(McpOAuthRegistry::with_token_dir(token_dir.path())));
        let flow_id = {
            let mut reg = registry.lock().await;
            reg.create_flow("device-srv").unwrap()
        };

        tokio::spawn(run_oauth_flow(
            client,
            registry.clone(),
            flow_id.clone(),
            "device-srv".to_string(),
            format!("http://{addr}/mcp"),
            format!("http://{addr}/callback/device-srv"),
        ));

        // Wait for approval (device poll interval is 1s).
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let reg = registry.lock().await;
            if let Some(snap) = reg.snapshot(&flow_id) {
                match snap["status"].as_str() {
                    Some("approved") => break,
                    Some("error") => panic!("device flow errored: {}", snap["error"]),
                    _ => {}
                }
            }
            if Instant::now() > deadline {
                panic!("device flow did not approve within 10s");
            }
        }

        // Tokens stored in the override dir.
        let token_file = token_dir.path().join("device_srv.json");
        assert!(token_file.exists());
    }

    #[tokio::test]
    async fn discovery_fails_for_unreachable_server() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        // Unreachable loopback port → connection error quickly without hitting SSRF block.
        let err = discover_metadata(&client, "http://127.0.0.1:1/mcp")
            .await
            .expect_err("must fail");
        assert!(err.contains("not discoverable"), "got: {err}");
    }

    #[tokio::test]
    async fn oauth_url_origin_discovery_and_device_verification_uri_block_xss_and_ssrf() {
        assert_eq!(
            url_origin("https://auth.example.com?foo=1#bar").as_deref(),
            Some("https://auth.example.com")
        );
        assert_eq!(
            url_origin("https://auth.example.com#frag").as_deref(),
            Some("https://auth.example.com")
        );

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        for blocked_mcp in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5:8080/mcp",
            "http://[fd00:ec2::254]/mcp",
        ] {
            let err = discover_metadata(&client, blocked_mcp)
                .await
                .expect_err("must block unsafe discovery origin");
            assert!(!err.contains("not discoverable"), "should reject before network probe: {err}");
        }

        // Device flow returning `javascript:` verification_uri MUST fail before publishing authorization_url!
        use axum::{Router, routing::{get, post}};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || async move {
                    axum::Json(serde_json::json!({
                        "device_authorization_endpoint": format!("http://{addr}/device"),
                        "token_endpoint": format!("http://{addr}/token"),
                    }))
                }),
            )
            .route(
                "/device",
                post(|| async {
                    axum::Json(serde_json::json!({
                        "device_code": "dc-xss",
                        "user_code": "XSS1",
                        "verification_uri": "javascript:alert(document.domain)",
                        "interval": 1,
                        "expires_in": 30
                    }))
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });

        let token_dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(tokio::sync::Mutex::new(McpOAuthRegistry::with_token_dir(token_dir.path())));
        let flow_id = registry.lock().await.create_flow("xss-srv").unwrap();
        run_oauth_flow(
            client,
            registry.clone(),
            flow_id.clone(),
            "xss-srv".to_string(),
            format!("http://{addr}/mcp"),
            format!("http://{addr}/callback/xss-srv"),
        )
        .await;

        let snap = registry.lock().await.snapshot(&flow_id).unwrap();
        assert_eq!(snap["status"], "error", "{snap}");
        assert!(
            snap["authorization_url"].is_null(),
            "unsafe verification_uri must never be published: {snap}"
        );
    }
}
