//! WP-3.3: Provider-OAuth — port of upstream `hermes_cli/web_routers/oauth.py` +
//! `web_server_oauth.py` (catalog/status, disconnect, in-browser device-code logins) with the
//! auth-code+PKCE flow completed as a real `/start` + `/submit` pair (upstream's dashboard
//! always 400s on submit; the fork implements it for the PKCE-capable provider).
//!
//! Upstream parity notes:
//! - Sessions are in-memory (single-process), expire after 15 min, GC'd on `/start`; every
//!   device-code flow reports progress through one worker-updated `status` field that the poll
//!   route long-polls (`wait`, capped at 25 s like upstream `_LONG_POLL_CAP_SECONDS`).
//! - Tokens land in the hermes-auth credential pool (WP-0.2) via the path-explicit
//!   `write_credential_pool_at` boundary — owned rows (the persistable provider/source pairs)
//!   are stored verbatim, borrowed ones fingerprinted; no token ever touches any other file.
//! - Provider endpoints are config-overridable (`oauth.<id>.base_url`, `oauth.<id>.token_url`,
//!   `oauth.anthropic.authorize_url`/`.redirect_uri`) so tests run against a local mock server;
//!   production defaults are the real upstream provider endpoints (constants mirrored from
//!   `hermes_cli/auth_constants.py`).
//! - The poller task receives a snapshot of the request's profile-scoped config, so endpoint
//!   overrides survive outside request scope (upstream runs pollers in the starting request's
//!   context for exactly this reason).
//!
//! Documented deviations:
//! - Token protection is the fork's global token-gate middleware (loopback-exempt) instead of
//!   per-route `_require_token`; wire keys, status codes and response shapes stay upstream.
//! - User-facing error strings are German; code/identifiers English.
//! - `anthropic` is flow `auth_code_pkce` here (upstream keeps it "external" to avoid an
//!   unattended token-minting endpoint); the brief requires a working auth-code+PKCE flow, and
//!   upstream's own disconnect special-case already treats Hermes as owning these credentials.
//! - The Nous free-tier handoff subsystem does not exist in the fork: `/nous/handoff` keeps its
//!   contract (auth, `since`/`wait` long-poll) and reports a neutral "none" record.
//! - Status cards omit the nous-only `free_tier`/`account_tier` garnish fields; codex/xAI
//!   `last_refresh` is folded into the pool row instead of the status card.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use hermes_auth::home::{sanitize_profile_name, state_root};
use hermes_auth::model::PooledCredential;
use hermes_auth::pool::{load_pool_at, unsuppress_credential_source_at, write_credential_pool_at};
use hermes_auth::store::AuthStore;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::AppState;

// ── upstream constants (hermes_cli/auth_constants.py) ────────────────────────────────

const NOUS_PORTAL_BASE: &str = "https://portal.nousresearch.com";
const NOUS_CLIENT_ID: &str = "hermes-cli";
const NOUS_SCOPE: &str = "inference:invoke";

const CODEX_ISSUER: &str = "https://auth.openai.com";
const CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
/// OpenAI's effective device-code lifetime.
const CODEX_EXPIRES_IN_SECS: i64 = 15 * 60;

const MINIMAX_BASE: &str = "https://api.minimax.io";
const MINIMAX_CLIENT_ID: &str = "78257093-7e40-4613-99e0-527b14b39113";

const XAI_ISSUER: &str = "https://auth.x.ai";
const XAI_CLIENT_ID: &str = "b1a00492-073a-47ea-816f-4c329264a828";
const XAI_SCOPE: &str = "openid profile email offline_access grok-cli:access api:access";

const ANTHROPIC_AUTHORIZE_URL: &str = "https://claude.ai/oauth/authorize";
const ANTHROPIC_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
const ANTHROPIC_REDIRECT_URI: &str = "https://console.anthropic.com/oauth/code/callback";
const ANTHROPIC_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const ANTHROPIC_SCOPES: &str = "org:create_api_key user:profile user:inference";

/// RFC 8628 device-code grant type.
const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// MiniMax's user-code grant type (PKCE-bound).
const MINIMAX_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:user_code";

/// Session TTL (upstream `_OAUTH_SESSION_TTL_SECONDS`).
const OAUTH_SESSION_TTL_SECS: i64 = 15 * 60;
/// Long-poll cap for `/poll` and `/nous/handoff` (upstream `_LONG_POLL_CAP_SECONDS`).
const LONG_POLL_CAP_SECS: f64 = 25.0;

// ── shared state ──────────────────────────────────────────────────────────────────────

#[derive(Clone)]
/// Shared state for all `/api/providers/oauth/*` routes (held in `AppState`).
pub struct OauthState {
    /// In-memory device-code / PKCE sessions (upstream `_oauth_sessions`). Values are Arc'd so a
    /// spawned poller keeps its session alive after cancel pops it from the map.
    pub sessions: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<OauthSession>>>>>,
    /// Nous free-tier handoff records (fork seam — see module docs): profile → record JSON.
    pub handoffs: Arc<std::sync::Mutex<HashMap<Option<String>, Value>>>,
}

impl Default for OauthState {
    fn default() -> Self {
        Self {
            sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            handoffs: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }
}

impl OauthState {
    pub fn new() -> Self {
        Self::default()
    }
}

/// One in-flight login session (upstream `_oauth_sessions` dict shape).
#[derive(Debug, Clone)]
pub struct OauthSession {
    pub session_id: String,
    pub provider: String,
    /// "device_code" | "auth_code_pkce".
    pub flow: String,
    pub profile: Option<String>,
    /// Epoch seconds.
    pub created_at: f64,
    /// pending | approved | denied | expired | error | cancelled.
    pub status: String,
    pub error_message: Option<String>,
    /// Set by the cancel route BEFORE the session is popped from the map, so a poller still
    /// holding this dict stops saving (upstream's atomic cancel contract).
    pub cancelled: bool,
    /// Device-code expiry epoch seconds.
    pub expires_at: Option<f64>,
    pub user_code: Option<String>,
    pub verification_url: Option<String>,
    /// Poll interval in seconds (device flows).
    pub poll_interval: i32,
    /// Provider-specific state (code_verifier, oauth_state, device_auth_id, client_id, …).
    pub extra: Map<String, Value>,
}

// ── error + config plumbing (fork conventions; cf. local_models/api.rs) ───────────────

type ApiError = (StatusCode, String);

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "ok": false, "error": msg.into() }))).into_response()
}

/// Flat config for the requested profile island; `None`/`"default"` → main DB. Unknown named
/// profiles are an error (upstream `_config_profile_scope`).
fn read_configs(
    state: &AppState,
    profile: Option<&str>,
) -> Result<HashMap<String, String>, ApiError> {
    let name = profile
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"));
    match name {
        Some(n) => {
            let path = hermes_state::StateDb::profile_db_path(n);
            if !path.exists() {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("Profil '{n}' nicht gefunden"),
                ));
            }
            hermes_state::StateDb::open(&path)
                .map(|db| db.get_all_configs().unwrap_or_default())
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
        None => Ok(state.db.get_all_configs().unwrap_or_default()),
    }
}

fn config_str(configs: &HashMap<String, String>, key: &str, default: &str) -> String {
    configs
        .get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .unwrap_or(default)
        .to_string()
}

/// The `?profile=` name after normalization (upstream `_oauth_profile_name`).
fn profile_name(profile: Option<&str>) -> Option<String> {
    let requested = profile?.trim().to_string();
    if requested.is_empty() || requested.eq_ignore_ascii_case("current") {
        None
    } else {
        Some(requested)
    }
}

// ── profile-aware home resolution (mirrors hermes_auth::home, keyed on the request) ───

/// Profile-aware auth-store path: `<base>/auth.json` or `<base>/profiles/<NAME>/auth.json`.
fn auth_store_path_for_profile(profile: Option<&str>) -> PathBuf {
    let base = state_root();
    match profile_name(profile) {
        Some(n) => base
            .join("profiles")
            .join(sanitize_profile_name(&n))
            .join("auth.json"),
        None => base.join("auth.json"),
    }
}

/// Global (non-profile) store for read-side fallback, when the request targets a named profile.
fn global_auth_path_for_profile(profile: Option<&str>) -> Option<PathBuf> {
    let name = profile_name(profile)?;
    let global = state_root().join("auth.json");
    if global == auth_store_path_for_profile(Some(&name)) {
        None
    } else {
        Some(global)
    }
}

/// The `.env` file next to the profile's home (upstream `get_env_path()`).
fn env_file_for_profile(profile: Option<&str>) -> PathBuf {
    let base = state_root();
    match profile_name(profile) {
        Some(n) => base
            .join("profiles")
            .join(sanitize_profile_name(&n))
            .join(".env"),
        None => base.join(".env"),
    }
}

/// Reads a `KEY=VALUE` from the process environment first, then the `.env` file (same parser
/// as hermes-auth's pool hydration).
fn read_env_value(var: &str, env_file: Option<&Path>) -> Option<String> {
    if let Ok(v) = std::env::var(var)
        && !v.trim().is_empty()
    {
        return Some(v.trim().to_string());
    }
    if let Some(file) = env_file
        && let Ok(content) = std::fs::read_to_string(file)
    {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let body = line.strip_prefix("export ").unwrap_or(line).trim();
            if let Some((k, v)) = body.split_once('=')
                && k.trim() == var
            {
                let mut val = v.trim();
                if val.len() >= 2 {
                    let cs: Vec<char> = val.chars().collect();
                    if (cs.first() == Some(&'"') && cs.last() == Some(&'"'))
                        || (cs.first() == Some(&'\'') && cs.last() == Some(&'\''))
                    {
                        val = &val[1..val.len() - 1];
                    }
                }
                if !val.trim().is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

// ── provider catalog (upstream `_OAUTH_PROVIDER_CATALOG`) ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    DeviceCode,
    AuthCodePkce,
    External,
}

impl Flow {
    fn as_str(self) -> &'static str {
        match self {
            Flow::DeviceCode => "device_code",
            Flow::AuthCodePkce => "auth_code_pkce",
            Flow::External => "external",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ProviderMeta {
    id: &'static str,
    name: &'static str,
    flow: Flow,
    cli_command: &'static str,
    docs_url: &'static str,
    /// Pool `source` for rows this provider's flows write (persistable pairs in hermes-auth).
    pool_source: &'static str,
}

/// The curated catalog in upstream order. `anthropic` is the fork's PKCE provider (see module
/// docs); everything else mirrors `_OAUTH_PROVIDER_CATALOG`.
fn provider_catalog() -> Vec<ProviderMeta> {
    vec![
        ProviderMeta {
            id: "nous",
            name: "Nous Portal",
            flow: Flow::DeviceCode,
            cli_command: "hermes auth add nous",
            docs_url: "https://portal.nousresearch.com",
            pool_source: "device_code",
        },
        ProviderMeta {
            id: "openai-codex",
            name: "ChatGPT or Codex Subscription",
            flow: Flow::DeviceCode,
            cli_command: "hermes auth add openai-codex",
            docs_url: "https://platform.openai.com/docs",
            pool_source: "device_code",
        },
        ProviderMeta {
            id: "qwen-oauth",
            name: "Qwen (via Qwen CLI)",
            flow: Flow::External,
            cli_command: "hermes auth add qwen-oauth",
            docs_url: "https://github.com/QwenLM/qwen-code",
            pool_source: "",
        },
        ProviderMeta {
            id: "minimax-oauth",
            name: "MiniMax (OAuth)",
            flow: Flow::DeviceCode,
            cli_command: "hermes auth add minimax-oauth",
            docs_url: "https://www.minimax.io",
            pool_source: "oauth",
        },
        ProviderMeta {
            id: "xai-oauth",
            name: "xAI Grok OAuth (SuperGrok / Premium+)",
            flow: Flow::DeviceCode,
            cli_command: "hermes auth add xai-oauth",
            docs_url: "https://hermes-agent.nousresearch.com/docs/guides/xai-grok-oauth",
            pool_source: "device_code",
        },
        ProviderMeta {
            id: "anthropic",
            name: "Anthropic Account",
            flow: Flow::AuthCodePkce,
            cli_command: "hermes auth add anthropic",
            docs_url: "https://docs.claude.com/en/api/getting-started",
            pool_source: "hermes_pkce",
        },
        ProviderMeta {
            id: "claude-code",
            name: "Anthropic OAuth: Required Extra Usage Credits to Use Subscription",
            flow: Flow::External,
            cli_command: "claude setup-token",
            docs_url: "https://docs.claude.com/en/docs/claude-code",
            pool_source: "",
        },
    ]
}

/// Config-overridable base URL for a provider's endpoints (`oauth.<id>.base_url`).
fn provider_base(configs: &HashMap<String, String>, id: &str, default: &str) -> String {
    config_str(configs, &format!("oauth.{id}.base_url"), default)
}

// ── token helpers (upstream `_truncate_token` / `_token_fields`) ──────────────────────

/// `…XXXXXX` (last N chars) for UI display; JWTs show only the tail of the signature segment.
fn truncate_token(value: Option<&str>, visible: usize) -> String {
    let Some(s0) = value else {
        return String::new();
    };
    if s0.is_empty() {
        return String::new();
    }
    let mut s = s0.to_string();
    if s.matches('.').count() >= 2
        && let Some(pos) = s.rfind('.')
    {
        s = s[pos + 1..].to_string();
    }
    if s.chars().count() <= visible {
        s
    } else {
        let tail: String = s
            .chars()
            .rev()
            .take(visible)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("…{tail}")
    }
}

fn now_epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Epoch ms → aware ISO string (upstream `_epoch_ms_to_iso`).
fn epoch_ms_to_iso(value: Option<i64>) -> Option<String> {
    let ts = value?;
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ts).map(|d| d.to_rfc3339())
}

/// Pool fields from a token-endpoint payload (upstream `_token_fields`): no `refresh_token` in
/// the response keeps the previous one.
fn token_fields(
    payload: &Value,
    previous_refresh: Option<&str>,
) -> Result<(String, Option<String>, Option<i64>), ApiError> {
    let access = payload
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if access.is_empty() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Token-Antwort enthält kein access_token".into(),
        ));
    }
    let ttl_secs = payload
        .get("expires_in")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        .unwrap_or(0);
    let refresh = payload
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| previous_refresh.map(str::to_string));
    let expires_at_ms = if ttl_secs > 0 {
        Some((now_epoch_secs() * 1000.0 + ttl_secs as f64 * 1000.0) as i64)
    } else {
        None
    };
    Ok((access, refresh, expires_at_ms))
}

/// Saves one OAuth row into the credential pool at `path` (the WP-0.2 write boundary — owned
/// rows verbatim, borrowed rows fingerprinted). Replaces any existing row of the same source
/// (re-login supersedes), keeps other sources; also clears a prior source suppression: an
/// interactive login is an explicit re-enable (upstream xAI poller semantics).
fn save_oauth_tokens(
    path: &Path,
    provider: &str,
    meta: ProviderMeta,
    access_token: String,
    refresh_token: Option<String>,
    expires_at_ms: Option<i64>,
) -> Result<(), ApiError> {
    let _ = unsuppress_credential_source_at(path, provider, meta.pool_source);
    // Rows of the same source are replaced by this login; other sources survive the merge.
    let removed_ids: Vec<String> = AuthStore::load(path)
        .ok()
        .and_then(|store| store.credential_pool.get(provider).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter(|row| row.get("source").and_then(Value::as_str) == Some(meta.pool_source))
        .filter_map(|row| row.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();

    let mut entry = PooledCredential::new(provider);
    entry.label = meta.name.to_string();
    entry.auth_type = "oauth".to_string();
    entry.source = meta.pool_source.to_string();
    entry.access_token = access_token;
    entry.refresh_token = refresh_token;
    entry.expires_at_ms = expires_at_ms;
    entry.last_refresh =
        Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    write_credential_pool_at(path, provider, vec![entry], &removed_ids)
        .map(|_| ())
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Credential-Pool-Schreiben fehlgeschlagen: {e}"),
            )
        })
}

// ── session registry helpers (upstream `_new_oauth_session` / GC) ─────────────────────

fn new_session(
    provider_id: &str,
    flow: &str,
    profile: Option<&str>,
) -> Arc<tokio::sync::Mutex<OauthSession>> {
    let sid = random_token_urlsafe(16);
    Arc::new(tokio::sync::Mutex::new(OauthSession {
        session_id: sid.clone(),
        provider: provider_id.to_string(),
        flow: flow.to_string(),
        profile: profile_name(profile),
        created_at: now_epoch_secs(),
        status: "pending".to_string(),
        error_message: None,
        cancelled: false,
        expires_at: None,
        user_code: None,
        verification_url: None,
        poll_interval: 5,
        extra: Map::new(),
    }))
}

/// Drops sessions older than the TTL (upstream `_gc_oauth_sessions`).
async fn gc_sessions(state: &OauthState) {
    let cutoff = now_epoch_secs() - OAUTH_SESSION_TTL_SECS as f64;
    let mut sessions = state.sessions.lock().await;
    // try_lock: a session held by an in-flight save is skipped this round (GC is best-effort).
    let stale: Vec<String> = sessions
        .iter()
        .filter(|(_, s)| s.try_lock().map(|g| g.created_at < cutoff).unwrap_or(false))
        .map(|(id, _)| id.clone())
        .collect();
    for id in stale {
        sessions.remove(&id);
    }
}

/// `secrets.token_urlsafe(n)` equivalent (n random bytes → unpadded URL-safe base64).
fn random_token_urlsafe(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    // Two UUIDv4s give 32 cryptographically-random bytes; take what we need.
    let id1 = uuid::Uuid::new_v4();
    let id2 = uuid::Uuid::new_v4();
    let u1 = id1.as_bytes();
    let u2 = id2.as_bytes();
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = if i < 16 { u1[i] } else { u2[(i - 16) % 16] };
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

// ── request bodies / queries (upstream web_models.py) ─────────────────────────────────

#[derive(Deserialize)]
pub struct OAuthSubmitBody {
    session_id: String,
    code: String,
}

#[derive(Deserialize)]
pub struct ProfileQuery {
    profile: Option<String>,
}

#[derive(Deserialize)]
pub struct PollQuery {
    profile: Option<String>,
    /// Long-poll seconds (upstream `wait`); capped at 25 s.
    #[serde(default)]
    wait: f64,
}

#[derive(Deserialize)]
pub struct HandoffQuery {
    profile: Option<String>,
    /// The `updated_at` the caller already shows; answer once it changes.
    since: Option<String>,
    #[serde(default)]
    wait: f64,
}

// ── status cards (upstream `_status_card` / `_resolve_provider_status`) ───────────────

/// Resolves one provider's login state from the credential pool (+ env fallback for anthropic).
fn resolve_provider_status(profile: Option<&str>, meta: ProviderMeta) -> Value {
    let path = auth_store_path_for_profile(profile);
    let global = global_auth_path_for_profile(profile);
    let env_file = Some(env_file_for_profile(profile));

    // anthropic: registry-ordered env vars after the pool (upstream `_anthropic_oauth_status`).
    if meta.id == "anthropic" {
        for var in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ] {
            if let Some(v) = read_env_value(var, env_file.as_deref()) {
                return json!({
                    "logged_in": true,
                    "source": "env_var",
                    "source_label": var,
                    "token_preview": truncate_token(Some(&v), 6),
                    "expires_at": null,
                    "has_refresh_token": false,
                });
            }
        }
    }

    let pool = match load_pool_at(&path, meta.id, global.as_deref(), env_file.as_deref()) {
        Ok(p) => p,
        Err(_) => return json!({ "logged_in": false }),
    };
    let now_ms = (now_epoch_secs() * 1000.0) as i64;
    // First usable row: non-empty runtime key and not expired/dead.
    let row = pool.entries().iter().find(|e| {
        !e.runtime_api_key().is_empty()
            && e.last_status.as_deref() != Some("dead")
            && match e.expires_at_ms {
                Some(exp) => exp > now_ms,
                None => true,
            }
    });
    let Some(row) = row else {
        return json!({ "logged_in": false, "source": null });
    };

    let source_label = match row.source.as_str() {
        "device_code" => format!("{} (Device Code)", meta.name),
        "hermes_pkce" => "Hermes PKCE".to_string(),
        other if other.starts_with("env:") => other.trim_start_matches("env:").to_string(),
        _ => meta.name.to_string(),
    };
    let expires_at = epoch_ms_to_iso(row.expires_at_ms).or_else(|| row.expires_at.clone());
    json!({
        "logged_in": true,
        "source": row.source,
        "source_label": source_label,
        "token_preview": truncate_token(Some(row.runtime_api_key()), 6),
        "expires_at": expires_at,
        "has_refresh_token": row.refresh_token.is_some(),
    })
}

/// The manual-disconnect hint when the API cannot clear a provider (upstream
/// `_oauth_provider_disconnect_hint`).
fn disconnect_hint(meta: ProviderMeta, status: &Value) -> Option<String> {
    if meta.flow == Flow::External && meta.id != "anthropic" {
        return Some("Vom Provider-CLI verwaltet; dort entfernen.".to_string());
    }
    if status.get("source").and_then(Value::as_str) == Some("env_var") {
        return Some("Entferne den API-Key unter Einstellungen → Keys.".to_string());
    }
    None
}

// ── route 1: GET /api/providers/oauth ─────────────────────────────────────────────────

pub async fn list_oauth_providers(
    State(state): State<AppState>,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let profile = q.profile.as_deref();
    if let Err(e) = read_configs(&state, profile) {
        return err(e.0, e.1);
    }
    let mut providers = Vec::new();
    for meta in provider_catalog() {
        let status = resolve_provider_status(profile, meta);
        let hint = disconnect_hint(meta, &status);
        providers.push(json!({
            "id": meta.id,
            "name": meta.name,
            "flow": meta.flow.as_str(),
            "cli_command": meta.cli_command,
            "docs_url": meta.docs_url,
            "disconnect_hint": hint,
            "disconnect_command": null,
            "disconnectable": hint.is_none(),
            "status": status,
        }));
    }
    Json(json!({ "providers": providers })).into_response()
}

// ── route 2: DELETE /api/providers/oauth/{provider_id} ────────────────────────────────

pub async fn disconnect_oauth_provider(
    State(state): State<AppState>,
    AxumPath(provider_id): AxumPath<String>,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let profile = q.profile.as_deref();
    if let Err(e) = read_configs(&state, profile) {
        return err(e.0, e.1);
    }
    let catalog = provider_catalog();
    let Some(meta) = catalog.iter().copied().find(|m| m.id == provider_id) else {
        let available: Vec<&str> = catalog.iter().map(|m| m.id).collect();
        return err(
            StatusCode::BAD_REQUEST,
            format!(
                "Unbekannter Provider: {provider_id}. Verfügbar: {}",
                available.join(", ")
            ),
        );
    };

    // Flow-only rejection first so external providers never reach status resolution.
    let status = resolve_provider_status(profile, meta);
    if let Some(hint) = disconnect_hint(meta, &status) {
        return err(
            StatusCode::BAD_REQUEST,
            format!(
                "{} kann nicht automatisch getrennt werden. {hint}",
                meta.name
            ),
        );
    }

    let path = auth_store_path_for_profile(profile);
    let mut store = AuthStore::load(&path).unwrap_or_else(|_| AuthStore::empty());
    let had_rows = store
        .credential_pool
        .get(&provider_id)
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    if !had_rows {
        return err(
            StatusCode::CONFLICT,
            format!(
                "Für {} wurden keine gespeicherten Credentials entfernt.",
                meta.name
            ),
        );
    }
    store.credential_pool.remove(&provider_id);
    if let Err(e) = store.save(&path) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "Credentials für {} konnten nicht entfernt werden: {e}",
                meta.name
            ),
        );
    }
    Json(json!({ "ok": true, "provider": provider_id })).into_response()
}

// ── device-code flow starters (upstream `_DEVICE_CODE_STARTERS`) ──────────────────────

/// POSTs a form body; returns the parsed JSON or an ApiError with the upstream-style detail.
async fn post_form_json(
    client: &reqwest::Client,
    url: &str,
    form: Vec<(String, String)>,
) -> Result<Value, ApiError> {
    let resp = client
        .post(url)
        .timeout(Duration::from_secs(30))
        .form(&form)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Anfrage fehlgeschlagen: {e}"),
            )
        })?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        let detail = http_error_detail(&body);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("HTTP {}: {detail}", status.as_u16()),
        ));
    }
    Ok(body)
}

async fn post_json_body(
    client: &reqwest::Client,
    url: &str,
    payload: &Value,
) -> Result<(u16, Value), ApiError> {
    let resp = client
        .post(url)
        .timeout(Duration::from_secs(30))
        .json(payload)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Anfrage fehlgeschlagen: {e}"),
            )
        })?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    Ok((status.as_u16(), body))
}

/// Best-effort short provider error detail (upstream `_http_response_error_detail`).
fn http_error_detail(body: &Value) -> String {
    if let Some(obj) = body.as_object() {
        for key in ["error_description", "message", "detail"] {
            if let Some(v) = obj.get(key).and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                return v.trim().to_string();
            }
        }
        if let Some(e) = obj.get("error").and_then(Value::as_str)
            && !e.trim().is_empty()
        {
            return e.trim().to_string();
        }
    }
    String::new()
}

/// Starts the device-code request for a provider; returns (user_code, verification_url,
/// expires_in_secs, poll_interval_secs, extra state) or an error.
async fn start_device_request(
    client: &reqwest::Client,
    configs: &HashMap<String, String>,
    meta: ProviderMeta,
) -> Result<(String, String, i64, i32, Map<String, Value>), ApiError> {
    match meta.id {
        "nous" => {
            let base = provider_base(configs, "nous", NOUS_PORTAL_BASE);
            let url = format!("{}/api/oauth/device/code", base.trim_end_matches('/'));
            let body = post_form_json(
                client,
                &url,
                vec![
                    ("client_id".into(), NOUS_CLIENT_ID.to_string()),
                    ("scope".into(), NOUS_SCOPE.to_string()),
                ],
            )
            .await?;
            let device_code = body
                .get("device_code")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let user_code = body
                .get("user_code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let verification_url = body
                .get("verification_uri_complete")
                .or_else(|| body.get("verification_uri"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if device_code.is_empty() || user_code.is_empty() {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Device-Code-Antwort unvollständig".into(),
                ));
            }
            let expires_in = body
                .get("expires_in")
                .and_then(Value::as_i64)
                .unwrap_or(900);
            let interval = body
                .get("interval")
                .and_then(Value::as_i64)
                .unwrap_or(5)
                .max(1) as i32;
            let mut extra = Map::new();
            extra.insert("device_code".into(), json!(device_code));
            Ok((user_code, verification_url, expires_in, interval, extra))
        }
        "openai-codex" => {
            let issuer = provider_base(configs, "openai-codex", CODEX_ISSUER);
            let url = format!(
                "{}/api/accounts/deviceauth/usercode",
                issuer.trim_end_matches('/')
            );
            let (status, body) =
                post_json_body(client, &url, &json!({ "client_id": CODEX_OAUTH_CLIENT_ID }))
                    .await?;
            if status != 200 {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("OpenAI hat die Device-Code-Anfrage abgelehnt (HTTP {status})."),
                ));
            }
            let user_code = body
                .get("user_code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let device_auth_id = body
                .get("device_auth_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if user_code.is_empty() || device_auth_id.is_empty() {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Device-Code-Antwort unvollständig".into(),
                ));
            }
            let interval = body
                .get("interval")
                .and_then(Value::as_i64)
                .unwrap_or(5)
                .max(3) as i32;
            let mut extra = Map::new();
            extra.insert("device_auth_id".into(), json!(device_auth_id));
            Ok((
                user_code,
                format!("{issuer}/codex/device"),
                CODEX_EXPIRES_IN_SECS,
                interval,
                extra,
            ))
        }
        "minimax-oauth" => {
            let base = provider_base(configs, "minimax-oauth", MINIMAX_BASE);
            // PKCE extension: verifier + challenge bind the token exchange to this session.
            let (verifier, challenge) = pkce_pair();
            let state = random_token_urlsafe(16);
            let url = format!("{}/oauth/code", base.trim_end_matches('/'));
            let (status, body) = post_json_body(
                client,
                &url,
                &json!({ "client_id": MINIMAX_CLIENT_ID, "code_challenge": challenge, "state": state }),
            )
            .await?;
            if !(200..300).contains(&status) {
                let detail = http_error_detail(&body);
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("MiniMax Device-Code-Anfrage fehlgeschlagen (HTTP {status}{detail})"),
                ));
            }
            let user_code = body
                .get("user_code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let verification_url = body
                .get("verification_uri")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if user_code.is_empty() {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Device-Code-Antwort unvollständig".into(),
                ));
            }
            // `interval` is milliseconds; `expired_in` is a unix-ms timestamp OR seconds-from-now.
            let interval_ms = body.get("interval").and_then(Value::as_i64);
            let expired_raw = body
                .get("expired_in")
                .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
                .unwrap_or(900);
            let (expires_at, expires_in_secs) = if expired_raw > 1_000_000_000_000 {
                let ts = expired_raw as f64 / 1000.0;
                (ts, ((ts - now_epoch_secs()).max(0.0)) as i64)
            } else {
                (now_epoch_secs() + expired_raw as f64, expired_raw)
            };
            let mut extra = Map::new();
            extra.insert("code_verifier".into(), json!(verifier));
            extra.insert("state".into(), json!(state));
            extra.insert("interval_ms".into(), json!(interval_ms));
            extra.insert("expired_in_raw".into(), json!(expired_raw));
            extra.insert("expires_at_override".into(), json!(expires_at));
            Ok((
                user_code,
                verification_url,
                expires_in_secs,
                ((interval_ms.unwrap_or(2000)) / 1000).max(2) as i32,
                extra,
            ))
        }
        "xai-oauth" => {
            let issuer = provider_base(configs, "xai-oauth", XAI_ISSUER);
            // Discovery (upstream `_xai_oauth_discovery`), with static fallbacks.
            let mut device_url = format!("{issuer}/oauth2/device/code");
            let mut token_url = format!("{issuer}/oauth2/token");
            if let Ok(resp) = client
                .get(format!("{issuer}/.well-known/openid-configuration"))
                .timeout(Duration::from_secs(15))
                .send()
                .await
                && let Ok(body) = resp.json::<Value>().await
            {
                device_url = body
                    .get("device_authorization_endpoint")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or(device_url);
                token_url = body
                    .get("token_endpoint")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or(token_url);
            }
            let body = post_form_json(
                client,
                &device_url,
                vec![
                    ("client_id".into(), XAI_CLIENT_ID.to_string()),
                    ("scope".into(), XAI_SCOPE.to_string()),
                ],
            )
            .await?;
            let user_code = body
                .get("user_code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let device_code = body
                .get("device_code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if user_code.is_empty() || device_code.is_empty() {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Device-Code-Antwort unvollständig".into(),
                ));
            }
            let verification_url = body
                .get("verification_uri_complete")
                .or_else(|| body.get("verification_uri"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let expires_in = body
                .get("expires_in")
                .and_then(Value::as_i64)
                .unwrap_or(900);
            let interval = body
                .get("interval")
                .and_then(Value::as_i64)
                .unwrap_or(5)
                .max(1) as i32;
            let mut extra = Map::new();
            extra.insert("device_code".into(), json!(device_code));
            extra.insert("token_url".into(), json!(token_url));
            Ok((user_code, verification_url, expires_in, interval, extra))
        }
        _ => Err((StatusCode::BAD_REQUEST, "Unsupported flow".into())),
    }
}

/// PKCE S256 pair (upstream `_generate_pkce` / `_pkce_code_verifier`).
fn pkce_pair() -> (String, String) {
    let verifier = random_token_urlsafe(32);
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize());
    (verifier, challenge)
}

// ── device-code pollers (upstream `_oauth_poller` bodies) ─────────────────────────────

/// Generic RFC 8628 token-poll loop for nous/xai-style providers: POST the token endpoint with
/// the device grant until success / expiry / cancel; `slow_down` grows the interval by 1 s.
async fn poll_device_token_generic(
    client: &reqwest::Client,
    sess: &Arc<tokio::sync::Mutex<OauthSession>>,
    token_url: String,
    form: Vec<(String, String)>,
) -> Result<Value, ApiError> {
    let (deadline, mut interval) = {
        let s = sess.lock().await;
        (
            s.expires_at.unwrap_or(now_epoch_secs() + 900.0),
            s.poll_interval.max(1),
        )
    };
    loop {
        if is_cancelled(sess).await {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "cancelled".into()));
        }
        tokio::time::sleep(Duration::from_secs_f64(interval as f64)).await;
        match client
            .post(&token_url)
            .timeout(Duration::from_secs(30))
            .form(&form)
            .header("Accept", "application/json")
            .send()
            .await
        {
            Ok(r) => {
                let status = r.status();
                let body: Value = r.json().await.unwrap_or(Value::Null);
                if status.is_success() {
                    return Ok(body);
                }
                let error_code = body.get("error").and_then(Value::as_str).unwrap_or("");
                match error_code {
                    "authorization_pending" => {} // user hasn't approved yet — keep polling
                    "slow_down" => interval = (interval + 1).min(30),
                    "expired_token" | "invalid_grant" => {
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Device-Code abgelaufen oder ungültig ({error_code})"),
                        ));
                    }
                    other if !other.is_empty() => {
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Token-Poll fehlgeschlagen: {other}"),
                        ));
                    }
                    _ => {} // non-200 without a known error code — keep polling until expiry
                }
            }
            Err(e) => {
                // Transient transport blip: log and retry (upstream `_codex_post` semantics).
                tracing::warn!("oauth/device: token-poll transport blip: {e}");
            }
        }
        if now_epoch_secs() >= deadline {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "expired".into()));
        }
    }
}

async fn is_cancelled(sess: &Arc<tokio::sync::Mutex<OauthSession>>) -> bool {
    sess.lock().await.cancelled
}

/// The poller task for one device-code session (upstream `_start_poller` + provider bodies).
/// Saves tokens into the credential pool under the same lock section as the cancel check.
/// `configs` is a snapshot of the starting request's profile-scoped config, so endpoint
/// overrides survive outside request scope.
async fn run_device_poller(state: OauthState, sid: String, configs: HashMap<String, String>) {
    let Some(sess_arc) = state.sessions.lock().await.get(&sid).cloned() else {
        return; // vanished before the poller started — no-op (upstream `_oauth_poller`)
    };
    let client = hermes_tools::shared_http_client().clone();

    let result: Result<(), ApiError> = async {
        let s0 = sess_arc.lock().await;
        let provider = s0.provider.clone();
        let extra = s0.extra.clone();
        drop(s0);

        match provider.as_str() {
            "nous" => {
                let base = config_str(&configs, "oauth.nous.base_url", NOUS_PORTAL_BASE);
                let token_url = format!("{}/api/oauth/token", base.trim_end_matches('/'));
                let device_code = extra
                    .get("device_code")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let body = poll_device_token_generic(
                    &client,
                    &sess_arc,
                    token_url,
                    vec![
                        ("grant_type".into(), DEVICE_CODE_GRANT_TYPE.to_string()),
                        ("device_code".into(), device_code),
                        ("client_id".into(), NOUS_CLIENT_ID.to_string()),
                    ],
                )
                .await?;
                let (access, refresh, expires_at_ms) = token_fields(&body, None)?;
                save_and_approve(&sess_arc, &provider, access, refresh, expires_at_ms).await
            }
            "openai-codex" => {
                let issuer = config_str(&configs, "oauth.openai-codex.base_url", CODEX_ISSUER);
                let token_url =
                    config_str(&configs, "oauth.openai-codex.token_url", CODEX_TOKEN_URL);
                // Step 2: poll deviceauth/token until authorized (403/404 = not yet).
                let device_auth_id = extra
                    .get("device_auth_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let user_code = {
                    let s = sess_arc.lock().await;
                    s.user_code.clone().unwrap_or_default()
                };
                let deadline = {
                    let s = sess_arc.lock().await;
                    s.expires_at
                        .unwrap_or(now_epoch_secs() + CODEX_EXPIRES_IN_SECS as f64)
                };
                let interval = {
                    let s = sess_arc.lock().await;
                    s.poll_interval.max(1)
                } as f64;
                let code_resp = loop {
                    if is_cancelled(&sess_arc).await {
                        return Ok(()); // cancelled — the cancel route owns the status
                    }
                    tokio::time::sleep(Duration::from_secs_f64(interval)).await;
                    match post_json_body(
                        &client,
                        &format!(
                            "{}/api/accounts/deviceauth/token",
                            issuer.trim_end_matches('/')
                        ),
                        &json!({ "device_auth_id": device_auth_id, "user_code": user_code }),
                    )
                    .await
                    {
                        Ok((200, body)) => break body,
                        Ok((403 | 404, _)) => {} // not authorized yet
                        Ok((status, body)) => {
                            let detail = http_error_detail(&body);
                            return Err((
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!(
                                    "deviceauth/token-Poll hat HTTP {status} geliefert{detail}"
                                ),
                            ));
                        }
                        Err((_, msg)) => {
                            tracing::warn!("oauth/codex: deviceauth poll transport blip: {msg}")
                        }
                    }
                    if now_epoch_secs() >= deadline {
                        mark_expired(&sess_arc).await;
                        return Ok(());
                    }
                };
                // Step 3: exchange authorization_code + code_verifier at the token URL.
                let authorization_code = code_resp
                    .get("authorization_code")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let code_verifier = code_resp
                    .get("code_verifier")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if authorization_code.is_empty() || code_verifier.is_empty() {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Device-Auth-Antwort unvollständig".into(),
                    ));
                }
                let body = post_form_json(
                    &client,
                    &token_url,
                    vec![
                        ("grant_type".to_string(), "authorization_code".to_string()),
                        ("code".to_string(), authorization_code),
                        (
                            "redirect_uri".to_string(),
                            format!("{issuer}/deviceauth/callback"),
                        ),
                        ("client_id".to_string(), CODEX_OAUTH_CLIENT_ID.to_string()),
                        ("code_verifier".to_string(), code_verifier),
                    ],
                )
                .await?;
                let (access, refresh, expires_at_ms) = token_fields(&body, None)?;
                save_and_approve(&sess_arc, &provider, access, refresh, expires_at_ms).await
            }
            "minimax-oauth" => {
                let base = config_str(&configs, "oauth.minimax-oauth.base_url", MINIMAX_BASE);
                let token_url = format!("{}/oauth/token", base.trim_end_matches('/'));
                let user_code = {
                    let s = sess_arc.lock().await;
                    s.user_code.clone().unwrap_or_default()
                };
                let code_verifier = extra
                    .get("code_verifier")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let body = poll_device_token_generic(
                    &client,
                    &sess_arc,
                    token_url,
                    vec![
                        ("grant_type".into(), MINIMAX_GRANT_TYPE.to_string()),
                        ("user_code".into(), user_code),
                        ("client_id".into(), MINIMAX_CLIENT_ID.to_string()),
                        ("code_verifier".into(), code_verifier),
                    ],
                )
                .await?;
                // MiniMax's `expired_in` is overloaded (unix-ms OR seconds-from-now).
                let expired_raw = body
                    .get("expired_in")
                    .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
                    .unwrap_or(0) as i64;
                let expires_at_ms = if expired_raw > 1_000_000_000_000 {
                    Some(expired_raw)
                } else if expired_raw > 0 {
                    Some((now_epoch_secs() * 1000.0 + expired_raw as f64 * 1000.0) as i64)
                } else {
                    None
                };
                let (access, refresh, _) = token_fields(&body, None)?;
                save_and_approve(&sess_arc, &provider, access, refresh, expires_at_ms).await
            }
            "xai-oauth" => {
                let token_url = extra
                    .get("token_url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let device_code = extra
                    .get("device_code")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let body = poll_device_token_generic(
                    &client,
                    &sess_arc,
                    token_url,
                    vec![
                        ("grant_type".into(), DEVICE_CODE_GRANT_TYPE.to_string()),
                        ("device_code".into(), device_code),
                        ("client_id".into(), XAI_CLIENT_ID.to_string()),
                    ],
                )
                .await?;
                let (access, refresh, expires_at_ms) = token_fields(&body, None)?;
                save_and_approve(&sess_arc, &provider, access, refresh, expires_at_ms).await
            }
            _ => Ok(()), // non-device session — nothing to poll
        }
    }
    .await;

    match result {
        Ok(()) => {} // approved (or cancelled) inside save_and_approve / cancel check
        Err((_, msg)) if msg == "cancelled" => {} // cancel route already set the status
        Err((_, msg)) if msg == "expired" => {
            mark_expired(&sess_arc).await;
        }
        Err((_, msg)) => {
            let mut s = sess_arc.lock().await;
            if s.status == "pending" {
                s.status = "error".to_string();
                s.error_message = Some(msg);
            }
        }
    }
}

/// Marks the session expired (code lifetime ran out without approval).
async fn mark_expired(sess: &Arc<tokio::sync::Mutex<OauthSession>>) {
    let mut s = sess.lock().await;
    if s.status == "pending" && !s.cancelled {
        s.status = "expired".to_string();
        s.error_message = Some("Device-Code ist abgelaufen, bevor die Freigabe erfolgte.".into());
    }
}

/// Saves the tokens into the credential pool and marks the session approved — in ONE lock
/// section with the cancel check (upstream's atomic save contract: a cancel landing between
/// check and save must never persist tokens).
async fn save_and_approve(
    sess: &Arc<tokio::sync::Mutex<OauthSession>>,
    provider: &str,
    access: String,
    refresh: Option<String>,
    expires_at_ms: Option<i64>,
) -> Result<(), ApiError> {
    let Some(meta) = provider_catalog().into_iter().find(|m| m.id == provider) else {
        let mut s = sess.lock().await;
        s.status = "failed".to_string();
        s.error_message = Some(format!("Unbekannter OAuth-Provider: {provider}"));
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Unbekannter OAuth-Provider: {provider}"),
        ));
    };
    let path = auth_store_path_for_profile(sess.lock().await.profile.as_deref());
    // Hold the session lock across the pool write (small JSON file — mirrors upstream, which
    // holds _oauth_sessions_lock + the profile scope across its savers).
    let mut s = sess.lock().await;
    if s.cancelled {
        s.status = "cancelled".to_string();
        return Ok(());
    }
    save_oauth_tokens(&path, provider, meta, access, refresh, expires_at_ms)?;
    s.status = "approved".to_string();
    Ok(())
}

// ── route 3: POST /api/providers/oauth/{provider_id}/start ────────────────────────────

pub async fn start_oauth_login(
    State(state): State<AppState>,
    AxumPath(provider_id): AxumPath<String>,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let profile = q.profile.as_deref();
    let configs = match read_configs(&state, profile) {
        Ok(c) => c,
        Err(e) => return err(e.0, e.1),
    };
    gc_sessions(&state.oauth).await;

    let Some(meta) = provider_catalog().into_iter().find(|m| m.id == provider_id) else {
        return err(
            StatusCode::BAD_REQUEST,
            format!("Unbekannter Provider {provider_id}"),
        );
    };
    if meta.flow == Flow::External {
        return err(
            StatusCode::BAD_REQUEST,
            format!(
                "{provider_id} nutzt ein externes CLI; führe `{}` manuell aus",
                meta.cli_command
            ),
        );
    }

    let client = hermes_tools::shared_http_client().clone();
    match meta.flow {
        Flow::DeviceCode => {
            let (user_code, verification_url, expires_in, interval, extra) =
                match start_device_request(&client, &configs, meta).await {
                    Ok(v) => v,
                    Err(e) => return err(e.0, e.1),
                };

            let sess_arc = new_session(meta.id, "device_code", profile);
            {
                let mut s = sess_arc.lock().await;
                s.user_code = Some(user_code.clone());
                s.verification_url = Some(verification_url.clone());
                s.poll_interval = interval;
                s.expires_at = Some(now_epoch_secs() + expires_in as f64);
                for (k, v) in extra {
                    s.extra.insert(k, v);
                }
            }
            let sid = sess_arc.lock().await.session_id.clone();
            state
                .oauth
                .sessions
                .lock()
                .await
                .insert(sid.clone(), sess_arc.clone());
            // The poller runs outside request scope with a snapshot of the profile-scoped config.
            tokio::spawn(run_device_poller(
                (*state.oauth).clone(),
                sid.clone(),
                configs,
            ));
            Json(json!({
                "session_id": sid,
                "flow": "device_code",
                "user_code": user_code,
                "verification_url": verification_url,
                "expires_in": expires_in,
                "poll_interval": interval,
            }))
            .into_response()
        }
        Flow::AuthCodePkce => {
            // Anthropic-style auth-code + PKCE: the UI opens authorization_url, then submits
            // the pasted `code#state` via /submit (upstream's CLI flow, dashboard-shaped).
            let authorize_base = config_str(
                &configs,
                "oauth.anthropic.authorize_url",
                ANTHROPIC_AUTHORIZE_URL,
            );
            let redirect_uri = config_str(
                &configs,
                "oauth.anthropic.redirect_uri",
                ANTHROPIC_REDIRECT_URI,
            );
            let (verifier, challenge) = pkce_pair();
            let oauth_state = random_token_urlsafe(32);
            let params: Vec<(String, String)> = vec![
                ("code".into(), "true".into()),
                ("client_id".into(), ANTHROPIC_CLIENT_ID.to_string()),
                ("response_type".into(), "code".into()),
                ("redirect_uri".into(), redirect_uri.clone()),
                ("scope".into(), ANTHROPIC_SCOPES.to_string()),
                ("code_challenge".into(), challenge),
                ("code_challenge_method".into(), "S256".into()),
                ("state".into(), oauth_state.clone()),
            ];
            let query: String = params
                .iter()
                .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let sep = if authorize_base.contains('?') {
                "&"
            } else {
                "?"
            };
            let authorization_url = format!("{authorize_base}{sep}{query}");

            let sess_arc = new_session(meta.id, "auth_code_pkce", profile);
            {
                let mut s = sess_arc.lock().await;
                s.extra.insert("code_verifier".into(), json!(verifier));
                s.extra.insert("oauth_state".into(), json!(oauth_state));
                s.extra.insert("redirect_uri".into(), json!(redirect_uri));
                // PKCE sessions live as long as the session TTL (no device-code clock).
                s.expires_at = Some(now_epoch_secs() + OAUTH_SESSION_TTL_SECS as f64);
            }
            let sid = sess_arc.lock().await.session_id.clone();
            state
                .oauth
                .sessions
                .lock()
                .await
                .insert(sid.clone(), sess_arc.clone());
            Json(json!({
                "session_id": sid,
                "flow": "auth_code_pkce",
                "authorization_url": authorization_url,
                "redirect_uri": redirect_uri,
            }))
            .into_response()
        }
        Flow::External => unreachable!("external rejected above"),
    }
}

/// Minimal percent-encoding for query values (no regex dependency).
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ── route 4: POST /api/providers/oauth/{provider_id}/submit ───────────────────────────

pub async fn submit_oauth_code(
    State(state): State<AppState>,
    AxumPath(provider_id): AxumPath<String>,
    Query(q): Query<ProfileQuery>,
    Json(body): Json<OAuthSubmitBody>,
) -> Response {
    let profile = q.profile.as_deref();
    let configs = match read_configs(&state, profile) {
        Ok(c) => c,
        Err(e) => return err(e.0, e.1),
    };

    // Upstream: submit is only supported for PKCE-capable providers; everything else 400s.
    let Some(meta) = provider_catalog().into_iter().find(|m| m.id == provider_id) else {
        return err(
            StatusCode::BAD_REQUEST,
            format!("submit not supported for {provider_id}"),
        );
    };
    if meta.flow != Flow::AuthCodePkce {
        return err(
            StatusCode::BAD_REQUEST,
            format!("submit not supported for {provider_id}"),
        );
    }

    let sessions = state.oauth.sessions.clone();
    let Some(sess_arc) = sessions.lock().await.get(&body.session_id).cloned() else {
        return err(
            StatusCode::NOT_FOUND,
            "Session nicht gefunden oder abgelaufen",
        );
    };
    {
        let s = sess_arc.lock().await;
        if s.provider != provider_id {
            return err(
                StatusCode::BAD_REQUEST,
                "Provider-Mismatch für diese Session",
            );
        }
        if s.flow != "auth_code_pkce" || s.status != "pending" {
            return err(
                StatusCode::BAD_REQUEST,
                format!("Submit wird für diesen Provider nicht unterstützt ({provider_id})"),
            );
        }
    }

    // Upstream CSRF guard: the pasted value is `code#state`; compare state in constant time.
    let parts: Vec<&str> = body.code.splitn(2, '#').collect();
    let code = parts[0].trim().to_string();
    let received_state = parts.get(1).copied().unwrap_or("").to_string();
    let expected_state = sess_arc
        .lock()
        .await
        .extra
        .get("oauth_state")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !constant_time_eq(&received_state, &expected_state) {
        return err(
            StatusCode::BAD_REQUEST,
            "State-Mismatch — die Weiterleitung stammt nicht von diesem Login.",
        );
    }
    if code.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Kein Autorisierungscode übergeben");
    }

    let verifier = sess_arc
        .lock()
        .await
        .extra
        .get("code_verifier")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let redirect_uri = sess_arc
        .lock()
        .await
        .extra
        .get("redirect_uri")
        .and_then(Value::as_str)
        .unwrap_or(ANTHROPIC_REDIRECT_URI)
        .to_string();
    let token_url = config_str(&configs, "oauth.anthropic.token_url", ANTHROPIC_TOKEN_URL);

    // Anthropic's token endpoint takes a JSON body (upstream `_post_oauth_token`).
    let client = hermes_tools::shared_http_client().clone();
    let payload = json!({
        "grant_type": "authorization_code",
        "client_id": ANTHROPIC_CLIENT_ID,
        "code": code,
        "state": received_state,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    });
    let resp = match client
        .post(&token_url)
        .timeout(Duration::from_secs(30))
        .json(&payload)
        .header("Accept", "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Token-Anfrage fehlgeschlagen: {e}"),
            );
        }
    };
    let status = resp.status();
    let token_body: Value = resp.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        let detail = http_error_detail(&token_body);
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Token-Austausch fehlgeschlagen (HTTP {status}{detail})"),
        );
    }
    let (access, refresh, expires_at_ms) = match token_fields(&token_body, None) {
        Ok(t) => t,
        Err((_, msg)) => return err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };

    // One lock section with the cancel check + save (upstream atomic contract).
    let path = auth_store_path_for_profile(profile);
    let mut s = sess_arc.lock().await;
    if s.cancelled {
        s.status = "cancelled".to_string();
        return Json(json!({ "ok": false, "session_id": body.session_id, "status": "cancelled" }))
            .into_response();
    }
    if let Err(e) = save_oauth_tokens(&path, &provider_id, meta, access, refresh, expires_at_ms) {
        s.status = "error".to_string();
        s.error_message = Some(e.1.clone());
        return err(e.0, e.1);
    }
    s.status = "approved".to_string();
    Json(json!({ "ok": true, "session_id": body.session_id, "status": "approved" })).into_response()
}

/// Length- and content-constant string comparison via SHA-256 digests (F-15 convention).
fn constant_time_eq(a: &str, b: &str) -> bool {
    use sha2::Digest as _;
    let da = sha2::Sha256::digest(a.as_bytes());
    let db = sha2::Sha256::digest(b.as_bytes());
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    diff == 0
}

// ── route 5: GET /api/providers/oauth/{provider_id}/poll/{session_id} ─────────────────

pub async fn poll_oauth_session(
    State(state): State<AppState>,
    AxumPath((provider_id, session_id)): AxumPath<(String, String)>,
    Query(q): Query<PollQuery>,
) -> Response {
    let profile = q.profile.as_deref();
    if let Err(e) = read_configs(&state, profile) {
        return err(e.0, e.1);
    }

    let sessions = state.oauth.sessions.clone();
    let Some(sess_arc) = sessions.lock().await.get(&session_id).cloned() else {
        return err(
            StatusCode::NOT_FOUND,
            "Session nicht gefunden oder abgelaufen",
        );
    };
    {
        let s = sess_arc.lock().await;
        if s.provider != provider_id {
            return err(
                StatusCode::BAD_REQUEST,
                "Provider-Mismatch für diese Session",
            );
        }
        if s.profile != profile_name(profile) {
            return err(
                StatusCode::BAD_REQUEST,
                "OAuth-Session-Profil stimmt nicht überein",
            );
        }
    }

    // Long-poll: answer as soon as the session leaves "pending", else after `wait` (capped).
    let wait = q.wait.clamp(0.0, LONG_POLL_CAP_SECS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs_f64(wait);
    loop {
        let status = {
            let s = sess_arc.lock().await;
            if s.cancelled {
                "cancelled".to_string()
            } else {
                s.status.clone()
            }
        };
        if status != "pending" || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let s = sess_arc.lock().await;
    Json(json!({
        "session_id": session_id,
        "status": if s.cancelled { "cancelled" } else { &s.status },
        "error_message": s.error_message,
        "expires_at": s.expires_at.and_then(|ts| epoch_ms_to_iso(Some((ts * 1000.0) as i64))),
        // Nous-specific fields (shape parity; None without a handoff/sign-in detail).
        "reason": null,
        "account_email": null,
        "model": null,
        "handoff": null,
        "handoff_status": null,
        "retryable": null,
        "retry_after": null,
    }))
    .into_response()
}

// ── route 6: GET /api/providers/oauth/nous/handoff ────────────────────────────────────

/// The profile's latest free-tier handoff (fork seam — see module docs): keeps the upstream
/// contract (token-protected via the global gate, `since`/`wait` long-poll) and reports a
/// neutral record when no handoff exists.
pub async fn nous_handoff_status(
    State(state): State<AppState>,
    Query(q): Query<HandoffQuery>,
) -> Response {
    let profile = q.profile.as_deref();
    if let Err(e) = read_configs(&state, profile) {
        return err(e.0, e.1);
    }
    let key = profile_name(profile);

    fn record(state: &OauthState, key: Option<String>) -> Value {
        state
            .handoffs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
            .unwrap_or(json!({ "status": "none", "updated_at": null, "apps": [], "reconnect": [] }))
    }

    let wait = q.wait.clamp(0.0, LONG_POLL_CAP_SECS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs_f64(wait);
    loop {
        let current = record(&state.oauth, key.clone());
        let changed = match &q.since {
            Some(s) => current.get("updated_at").and_then(Value::as_str) != Some(s.as_str()),
            None => true,
        };
        if changed || tokio::time::Instant::now() >= deadline {
            return Json(current).into_response();
        }
        tokio::time::sleep(Duration::from_secs_f64(1.0)).await;
    }
}

// ── route 7: DELETE /api/providers/oauth/sessions/{session_id} ────────────────────────

pub async fn cancel_oauth_session(
    State(state): State<AppState>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let profile = q.profile.as_deref();
    if let Err(e) = read_configs(&state, profile) {
        return err(e.0, e.1);
    }

    // Mark cancelled BEFORE popping so a poller still holding the dict stops saving
    // (upstream cancel contract).
    let mut sessions = state.oauth.sessions.lock().await;
    let Some(sess_arc) = sessions.get(&session_id).cloned() else {
        return Json(json!({ "ok": false, "message": "session not found" })).into_response();
    };
    {
        let s = sess_arc.lock().await;
        if s.profile != profile_name(profile) {
            return err(
                StatusCode::BAD_REQUEST,
                "OAuth-Session-Profil stimmt nicht überein",
            );
        }
    }
    {
        let mut s = sess_arc.lock().await;
        s.cancelled = true;
        if s.status == "pending" {
            s.status = "cancelled".to_string();
        }
    }
    sessions.remove(&session_id);
    Json(json!({ "ok": true, "session_id": session_id })).into_response()
}

// ── unit tests (flow engine pieces that need no live server) ──────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_token_shapes() {
        assert_eq!(truncate_token(None, 6), "");
        assert_eq!(truncate_token(Some(""), 6), "");
        assert_eq!(truncate_token(Some("abcdef"), 6), "abcdef");
        // Long plain token → ellipsis + last chars.
        let t = truncate_token(Some("abcdefghij"), 4);
        assert_eq!(t, "…ghij");
        // JWT: only the tail of the signature segment is shown.
        let jwt = "aaa.bbb.cccccccccc";
        assert_eq!(truncate_token(Some(jwt), 6), "…cccccc");
    }

    #[test]
    fn pkce_pair_is_s256_of_verifier() {
        let (verifier, challenge) = pkce_pair();
        assert_eq!(verifier.len(), 43); // 32 bytes → unpadded urlsafe b64
        let mut h = Sha256::new();
        h.update(verifier.as_bytes());
        let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize());
        assert_eq!(challenge, expected);
    }

    #[test]
    fn token_fields_keeps_previous_refresh_when_absent() {
        let payload = json!({ "access_token": "at-1", "expires_in": 3600 });
        let (access, refresh, exp) = token_fields(&payload, Some("rt-old")).unwrap();
        assert_eq!(access, "at-1");
        assert_eq!(refresh.as_deref(), Some("rt-old"));
        assert!(exp.unwrap() > (now_epoch_secs() * 1000.0 - 5.0) as i64);

        let payload2 = json!({ "access_token": "at-2", "refresh_token": "rt-new" });
        let (_, refresh2, exp2) = token_fields(&payload2, Some("rt-old")).unwrap();
        assert_eq!(refresh2.as_deref(), Some("rt-new"));
        assert!(exp2.is_none());

        assert!(token_fields(&json!({}), None).is_err());
    }

    #[test]
    fn url_encode_roundtrip() {
        assert_eq!(url_encode("a b+c/d"), "a%20b%2Bc%2Fd");
        assert_eq!(url_encode("abc-123_X.y~z"), "abc-123_X.y~z");
    }

    #[test]
    fn catalog_has_seven_providers_and_pkce_for_anthropic() {
        let cat = provider_catalog();
        assert_eq!(cat.len(), 7);
        let anthropic = cat.iter().find(|m| m.id == "anthropic").unwrap();
        assert_eq!(anthropic.flow, Flow::AuthCodePkce);
        assert_eq!(anthropic.pool_source, "hermes_pkce");
        // Persistable pairs: every device/PKCE source must survive the pool write boundary.
        for meta in &cat {
            if !meta.pool_source.is_empty() {
                let borrowed = hermes_auth::sanitize::is_borrowed_credential_source(
                    meta.pool_source,
                    Some(meta.id),
                );
                assert!(
                    !borrowed,
                    "pool source {} of {} must be persistable (not borrowed)",
                    meta.pool_source, meta.id
                );
            }
        }
    }

    #[tokio::test]
    async fn session_gc_drops_only_stale_sessions() {
        let state = OauthState::new();
        let fresh = new_session("nous", "device_code", None);
        let stale = new_session("nous", "device_code", None);
        {
            let mut s = stale.lock().await;
            s.created_at = now_epoch_secs() - OAUTH_SESSION_TTL_SECS as f64 - 10.0;
        }
        let fresh_id = fresh.lock().await.session_id.clone();
        state.sessions.lock().await.insert(fresh_id, fresh);
        let stale_id = stale.lock().await.session_id.clone();
        state.sessions.lock().await.insert(stale_id, stale);
        gc_sessions(&state).await;
        assert_eq!(state.sessions.lock().await.len(), 1);
    }

    #[test]
    fn constant_time_eq_matrix() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn profile_name_normalization() {
        assert_eq!(profile_name(None), None);
        assert_eq!(profile_name(Some("  ")), None);
        assert_eq!(profile_name(Some("current")), None);
        assert_eq!(profile_name(Some("work")), Some("work".to_string()));
    }

    #[test]
    fn disconnect_hint_matrix() {
        let cat = provider_catalog();
        let qwen = *cat.iter().find(|m| m.id == "qwen-oauth").unwrap();
        assert!(disconnect_hint(qwen, &json!({ "logged_in": false })).is_some());
        let anthropic = *cat.iter().find(|m| m.id == "anthropic").unwrap();
        assert_eq!(
            disconnect_hint(anthropic, &json!({ "source": "env_var" })).as_deref(),
            Some("Entferne den API-Key unter Einstellungen → Keys.")
        );
        assert_eq!(
            disconnect_hint(anthropic, &json!({ "logged_in": false })),
            None
        );
    }
}
