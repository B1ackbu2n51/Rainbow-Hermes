//! WP-3.3: Custom Endpoints CRUD — port of upstream `hermes_cli/web_routers/config_env.py`
//! (the `/api/providers/custom-endpoints/*` section) into the fork's flat StateDb config store.
//!
//! Upstream parity notes:
//! - Entries live under `providers.<id>` in config.yaml; the fork stores the same shape as flat
//!   dotted keys (`providers.<id>.name`, `.base_url`, … — the established convention for nested
//!   sections, cf. `tts.providers.*`). The API key never sits inside the entry: it is written to
//!   a named slot behind `key_env` (upstream's `.env` indirection; here the flat config value
//!   under that name), so the entry itself stays secret-free — same contract as upstream #69449.
//! - List/upsert/activate/delete are profile-scoped (`?profile=` → that island's DB, 404 for an
//!   unknown named profile); validate is unscoped (upstream takes no profile).
//! - The load→mutate→save span holds a process-wide mutation lock so concurrent writes cannot
//!   drop each other (upstream `_CONFIG_MUTATION_LOCK`).
//! - `is_current` accepts both spellings of the active provider — the stored key and
//!   `custom:<lowercased name>` (upstream `_model_names_provider`).
//! - The fork's legacy bare-custom slot (`provider: custom` + `custom.endpoint.url`) keeps
//!   working untouched (G1) and is surfaced as a `direct-config` row when it is the active route.
//!
//! Documented deviations:
//! - User-facing error strings are German; code/identifiers English.
//! - The legacy `custom_providers:` list migration path does not exist in the fork (no such key
//!   has ever been written), so only the `providers.` shape is handled.
//! - `validate` probes `{base}/models` (falling back to `{base}/v1/models`) and reports the
//!   upstream result shape; the transport-route re-probe (`transport_checked`) is omitted — the
//!   fork's runtime auto-detects the route at request time, so the extra probe adds no signal.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hermes_state::StateDb;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;

/// Felder eines Endpunkts (flache Config-Werte unter `providers.<id>.*`).
type EntryFields = std::collections::BTreeMap<String, String>;

/// Process-wide lock for the load→mutate→save span (upstream `_CONFIG_MUTATION_LOCK`).
static CONFIG_MUTATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

type ApiError = (StatusCode, String);

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "ok": false, "error": msg.into() }))).into_response()
}

#[derive(Deserialize)]
pub struct ProfileQuery {
    profile: Option<String>,
}

/// The `?profile=` name after normalization ("current"/blank → main island).
fn profile_name(profile: Option<&str>) -> Option<String> {
    let requested = profile?.trim().to_string();
    if requested.is_empty() || requested.eq_ignore_ascii_case("current") {
        None
    } else {
        Some(requested)
    }
}

/// The config island for the request: main DB, or the named profile's own DB (404 when absent).
fn open_island(state: &AppState, profile: Option<&str>) -> Result<Arc<StateDb>, ApiError> {
    match profile_name(profile) {
        Some(n) => {
            let path = StateDb::profile_db_path(&n);
            if !path.exists() {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("Profil '{n}' nicht gefunden"),
                ));
            }
            Ok(Arc::new(StateDb::open(&path).map_err(|e| {
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })?))
        }
        None => Ok(state.db.current()),
    }
}

// ── id / key-env helpers (upstream `_custom_endpoint_id` / `custom_endpoint_key_env`) ───

/// Slug for a custom endpoint: lowercase alphanumerics, runs of other chars → `-`, trimmed.
fn custom_endpoint_slug(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '_');
    trimmed.to_string()
}

/// Env-var-style name holding the endpoint's API key (upstream `custom_endpoint_key_env`).
fn custom_endpoint_key_env(identity: &str) -> String {
    let mut slug = String::new();
    for c in identity.trim().to_uppercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else {
            slug.push('_');
        }
    }
    let slug = slug.trim_matches('_').to_string();
    if slug.is_empty() {
        "HERMES_CUSTOM_API_KEY".to_string()
    } else {
        format!("HERMES_CUSTOM_{slug}_API_KEY")
    }
}

pub(crate) fn is_blocked_probe_v4(v4: std::net::Ipv4Addr, allow_private: bool) -> bool {
    let oct = v4.octets();
    let always_blocked = v4.is_unspecified()
        || oct[0] == 0
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || oct == [100, 100, 100, 200];
    if always_blocked {
        return true;
    }
    if !allow_private {
        let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
        if v4.is_loopback() || v4.is_private() || is_cgnat {
            return true;
        }
    }
    false
}

pub(crate) fn is_blocked_probe_v6(v6: std::net::Ipv6Addr, allow_private: bool) -> bool {
    if v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local() {
        return true;
    }
    if v6.is_loopback() {
        return !allow_private;
    }
    let seg = v6.segments();
    // AWS IPv6 IMDS (`fd00:ec2::254`) and ULA (`fc00::/7`)
    let is_aws_imds = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    // NAT64 (`64:ff9b::/96` and RFC 8215 local-use `64:ff9b:1::/48`)
    let is_nat64 = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && ((seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) || seg[2] == 0x0001);
    if is_aws_imds || is_ula || is_nat64 {
        return true;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_probe_v4(mapped, allow_private);
    }
    // Deprecated IPv4-compatible IPv6 (`::a.b.c.d`, e.g. `::169.254.169.254`) — note `::` and `::1` were already handled above.
    if seg[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    false
}

pub(crate) fn is_blocked_probe_ip(ip: std::net::IpAddr, allow_private: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_blocked_probe_v4(v4, allow_private),
        std::net::IpAddr::V6(v6) => is_blocked_probe_v6(v6, allow_private),
    }
}

/// `base_url` must carry an http/https scheme, non-empty host, and must not point to
/// link-local cloud metadata, mDNS/subdomain-localhost, ULA, NAT64, IPv4-compat, or unspecified
/// addresses (bare `localhost`/loopback/LAN hosts remain allowed when `allow_private` is enabled).
pub(crate) fn validate_probe_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return Err("Ungültige Endpunkt-URL.".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| "Ungültige Endpunkt-URL (http:// oder https:// erforderlich).".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Nur http:// oder https:// Endpunkt-URLs sind erlaubt.".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Endpunkt-URLs dürfen keine eingebetteten Zugangsdaten enthalten.".to_string());
    }
    let Some(host) = parsed.host_str() else {
        return Err("Endpunkt-URL ohne Hostname.".to_string());
    };
    let lower = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if lower.is_empty()
        || matches!(
            lower.as_str(),
            "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data" | "local"
        )
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
    {
        return Err("Zielhost der Endpunkt-URL ist blockiert.".to_string());
    }
    if let Ok(ip) = lower.parse::<std::net::IpAddr>()
        && is_blocked_probe_ip(ip, true)
    {
        return Err("Link-local/Metadata-, ULA-, NAT64- oder ungebundene IP-Adressen sind für Endpunkt-URLs blockiert.".to_string());
    }
    Ok(())
}

/// Async DNS-validating SSRF check: runs `validate_probe_url`, then resolves domain hostnames and
/// fails closed on lookup failure/timeout, metadata/link-local/ULA/NAT64 IPs, or private/loopback
/// IPs when `!allow_private`.
pub(crate) async fn validate_probe_url_dns(raw: &str, allow_private: bool) -> Result<(), String> {
    validate_probe_url(raw)?;
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|_| "Ungültige Endpunkt-URL.".to_string())?;
    let host_clean = parsed
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
        if is_blocked_probe_ip(ip, allow_private) {
            return Err("Ziel-IP der Endpunkt-URL ist durch SSRF-Regeln blockiert.".to_string());
        }
        return Ok(());
    }
    if !allow_private && host_clean.eq_ignore_ascii_case("localhost") {
        return Err("Lokale Hosts sind für diese Endpunkt-URL nicht erlaubt.".to_string());
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let resolved = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host_clean, port)),
    )
    .await
    .map_err(|_| "DNS-Auflösung der Endpunkt-URL ist abgelaufen (Fail-Closed).".to_string())?
    .map_err(|_| "DNS-Auflösung der Endpunkt-URL fehlgeschlagen (Fail-Closed).".to_string())?;
    let addrs: Vec<std::net::SocketAddr> = resolved.collect();
    if addrs.is_empty() {
        return Err("DNS-Auflösung lieferte keine Adresse (Fail-Closed).".to_string());
    }
    if addrs.iter().any(|sa| is_blocked_probe_ip(sa.ip(), allow_private)) {
        return Err("Aufgelöste Ziel-IP der Endpunkt-URL ist blockiert (DNS-Rebinding-/SSRF-Schutz).".to_string());
    }
    Ok(())
}

/// Redirect-freier HTTP-Client für lokale/remote Endpunkt-Probes.
pub(crate) fn probe_http_client(timeout: std::time::Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default()
}

fn validate_base_url(base_url: &str) -> Result<(), &'static str> {
    let Some((scheme, rest)) = base_url.split_once("://") else {
        return Err("missing-scheme");
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err("bad-scheme");
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.trim().is_empty() || host.contains(char::is_whitespace) {
        return Err("missing-host");
    }
    validate_probe_url(base_url).map_err(|_| "blocked-host")?;
    Ok(())
}

// ── entry collection (flat `providers.<id>.*` keys → upstream provider entries) ────────

/// Groups the flat config into endpoint entries: id → field map. Only ids with a non-empty
/// `base_url` count as endpoints (upstream skips baseless rows). Sorted by id for determinism.
pub(crate) fn collect_endpoints(configs: &HashMap<String, String>) -> Vec<(String, EntryFields)> {
    let mut grouped: HashMap<String, EntryFields> = HashMap::new();
    const PREFIX: &str = "providers.";
    for (key, value) in configs {
        if !key.starts_with(PREFIX) {
            continue;
        }
        let rest = &key[PREFIX.len()..];
        let Some((id, field)) = rest.split_once('.') else {
            continue; // bare `providers` key — not an entry field
        };
        if id.is_empty() || field.is_empty() {
            continue;
        }
        grouped
            .entry(id.to_string())
            .or_default()
            .insert(field.to_string(), value.clone());
    }
    let mut entries: Vec<(String, EntryFields)> = grouped
        .into_iter()
        .filter(|(_, fields)| {
            !fields
                .get("base_url")
                .map(|v| v.trim())
                .unwrap_or("")
                .is_empty()
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

/// Resolves an endpoint id: stored key first (exact string identity — upstream
/// `find_provider_entry`), then the slug fallback for callers that send an unslugged display
/// name (upstream `_resolve_custom_endpoint_entry`).
fn resolve_entry<'a>(
    endpoints: &'a [(String, EntryFields)],
    endpoint_id: &str,
) -> Option<&'a (String, EntryFields)> {
    let want = endpoint_id.trim();
    if want.is_empty() {
        return None;
    }
    if let Some(e) = endpoints.iter().find(|(id, _)| id == want) {
        return Some(e);
    }
    let slug = custom_endpoint_slug(want);
    if !slug.is_empty() && slug != want {
        return endpoints.iter().find(|(id, _)| *id == slug);
    }
    None
}

/// The model list of an entry: `models` array + the default model first (upstream
/// `_models_from_custom_endpoint_entry`).
fn models_from_entry(fields: &EntryFields) -> Vec<String> {
    let mut models: Vec<String> = fields
        .get("models")
        .and_then(|raw| serde_json::from_str::<Vec<Value>>(raw).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .collect();
    let default_model = fields.get("model").map(|v| v.trim()).unwrap_or("");
    if !default_model.is_empty() {
        models.insert(0, default_model.to_string());
    }
    let mut seen: HashSet<String> = HashSet::new();
    models.retain(|m| seen.insert(m.clone()));
    models
}

/// `(has_api_key, preview)` for an entry (upstream `_api_key_display`): the key_env slot wins;
/// a hand-written plaintext `api_key` field is honored for legacy entries.
fn api_key_display(
    fields: &EntryFields,
    configs: &HashMap<String, String>,
) -> (bool, Option<String>) {
    if let Some(key_env) = fields
        .get("key_env")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    {
        // The slot exists in the store → the key is set; show the reference, never the value.
        if configs.contains_key(key_env) {
            return (true, Some(format!("${{{key_env}}}")));
        }
    }
    if let Some(plaintext) = fields
        .get("api_key")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    {
        // Legacy hand-written entry: redact to a tail preview.
        let tail: String = plaintext
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return (true, Some(format!("…{tail}")));
    }
    (false, None)
}

/// True when `model.provider` points at this entry — stored key or `custom:<name>` spelling
/// (upstream `_model_names_provider`: trim + lowercase on both sides, no slugging).
fn model_names_provider(current_provider: &str, endpoint_id: &str, fields: &EntryFields) -> bool {
    let mut names: HashSet<String> = HashSet::new();
    let key = endpoint_id.trim().to_lowercase();
    if !key.is_empty() {
        names.insert(key);
    }
    if let Some(name) = fields.get("name") {
        let n = name.trim().to_lowercase();
        if !n.is_empty() {
            names.insert(n);
        }
    }
    let current = current_provider.trim().to_lowercase();
    let current = current
        .strip_prefix("custom:")
        .unwrap_or(&current)
        .trim()
        .to_string();
    names.contains(&current)
}

/// One list row (upstream `_endpoint_row`).
fn endpoint_row(
    endpoint_id: &str,
    fields: &EntryFields,
    configs: &HashMap<String, String>,
    current_provider: &str,
) -> Value {
    let base_url = fields
        .get("base_url")
        .map(|v| v.trim())
        .unwrap_or("")
        .to_string();
    let models = models_from_entry(fields);
    let model = fields
        .get("model")
        .map(|v| v.trim())
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .or_else(|| models.first().cloned());
    let (has_api_key, api_key_preview) = api_key_display(fields, configs);
    json!({
        "id": endpoint_id,
        "name": fields.get("name").map(String::as_str).unwrap_or(endpoint_id),
        "base_url": base_url,
        "model": model,
        "models": models,
        "api_mode": fields.get("api_mode").map(|v| v.trim()).filter(|m| !m.is_empty()).unwrap_or(""),
        "context_length": fields.get("context_length").and_then(|v| v.parse::<i64>().ok()),
        "discover_models": fields.get("discover_models").map(|v| v != "false" && v != "0").unwrap_or(true),
        "has_api_key": has_api_key,
        "api_key_preview": api_key_preview,
        "is_current": model_names_provider(current_provider, endpoint_id, fields),
        "source": "providers",
    })
}

/// The active main-slot block (upstream `current`): provider / model / base_url.
fn current_block(configs: &HashMap<String, String>) -> Value {
    json!({
        "provider": configs.get("model.provider").map(|v| v.trim()).unwrap_or(""),
        "model": configs.get("model").map(|v| v.trim()).unwrap_or(""),
        // The fork's legacy bare-custom slot (G1): custom.endpoint.url.
        "base_url": configs.get("custom.endpoint.url").map(|v| v.trim()).unwrap_or(""),
    })
}

/// Full list response: provider entries + the legacy direct-config row when it is active
/// (upstream `_custom_endpoint_response`, fork-adapted — no `custom_providers` legacy rows).
fn custom_endpoint_response(configs: &HashMap<String, String>) -> Value {
    let current = current_block(configs);
    let current_provider = current["provider"].as_str().unwrap_or("").to_string();
    let current_model = current["model"].as_str().unwrap_or("").to_string();
    let current_base_url = current["base_url"].as_str().unwrap_or("").to_string();

    let mut endpoints: Vec<Value> = collect_endpoints(configs)
        .iter()
        .map(|(id, fields)| endpoint_row(id, fields, configs, &current_provider))
        .collect();

    // Legacy bare-custom slot (fork G1): `provider: custom` + custom.endpoint.url.
    let is_bare_custom =
        current_provider.eq_ignore_ascii_case("custom") && !current_base_url.is_empty();
    if is_bare_custom
        && !endpoints
            .iter()
            .any(|e| e["id"] == "custom" || e["is_current"] == json!(true))
    {
        let models_json = if current_model.is_empty() {
            json!([])
        } else {
            json!([current_model])
        };
        let preview_json: Value = if configs.contains_key("CUSTOM_API_KEY") {
            json!("${CUSTOM_API_KEY}")
        } else {
            Value::Null
        };
        endpoints.insert(
            0,
            json!({
                "id": "custom",
                "name": "Custom",
                "base_url": current_base_url,
                "model": current_model,
                "models": models_json,
                "api_mode": "",
                "context_length": null,
                "discover_models": true,
                "has_api_key": configs.contains_key("CUSTOM_API_KEY"),
                "api_key_preview": preview_json,
                "is_current": true,
                "source": "direct-config",
            }),
        );
    }

    json!({ "endpoints": endpoints, "current": current })
}

// ── request bodies (upstream `CustomEndpointUpdate`) ───────────────────────────────────

#[derive(Deserialize)]
pub struct CustomEndpointBody {
    /// Stored key of an existing entry; falls back to the name for new entries.
    #[serde(default)]
    id: Option<String>,
    name: String,
    base_url: String,
    model: String,
    /// `None` = keep the current key (absent or null — upstream semantics); `Some("")` = clear;
    /// `Some(key)` = set.
    #[serde(default)]
    api_key: Option<String>,
    /// `None` = keep; `Some("")` = auto-detect; `Some(mode)` = pin the transport.
    #[serde(default)]
    api_mode: Option<String>,
    #[serde(default)]
    context_length: Option<i64>,
    #[serde(default)]
    discover_models: bool,
    #[serde(default)]
    make_default: bool,
    /// Discovered model catalogue (the panel's Test button); merged over the stored list.
    #[serde(default)]
    models: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct ValidateBody {
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    api_key: Option<String>,
    /// Accepted for upstream parity; the fork auto-detects the transport at request time.
    #[serde(default)]
    #[allow(dead_code)]
    model: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    api_mode: Option<String>,
}

// ── route 8: GET /api/providers/custom-endpoints ───────────────────────────────────────

pub async fn list_handler(
    State(state): State<AppState>,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let island = match open_island(&state, q.profile.as_deref()) {
        Ok(db) => db,
        Err(e) => return err(e.0, e.1),
    };
    let configs = island.get_all_configs().unwrap_or_default();
    Json(custom_endpoint_response(&configs)).into_response()
}

// ── route 9: POST /api/providers/custom-endpoints (create/update) ──────────────────────

pub async fn upsert_handler(
    State(state): State<AppState>,
    Query(q): Query<ProfileQuery>,
    Json(body): Json<CustomEndpointBody>,
) -> Response {
    let name = body.name.trim().to_string();
    let base_url = body.base_url.trim().trim_end_matches('/').to_string();
    let model = body.model.trim().to_string();

    if name.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Name fehlt");
    }
    if base_url.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Endpunkt-URL fehlt");
    }
    if let Err(kind) = validate_base_url(&base_url) {
        return err(
            StatusCode::BAD_REQUEST,
            match kind {
                "missing-scheme" | "bad-scheme" => {
                    "Die Endpunkt-URL muss ein Scheme enthalten (z. B. http://)"
                }
                _ => "Die Endpunkt-URL muss einen Host enthalten",
            },
        );
    }
    if model.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Modell fehlt");
    }

    let island = match open_island(&state, q.profile.as_deref()) {
        Ok(db) => db,
        Err(e) => return err(e.0, e.1),
    };

    // RMW span under the mutation lock (upstream `_write_custom_endpoint`).
    let _lock = CONFIG_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let configs = match island.get_all_configs() {
        Ok(c) => c,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    // Resolve the existing entry by stored key or name (upstream `_resolve_custom_endpoint_entry`).
    let endpoints = collect_endpoints(&configs);
    let lookup_id = body
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&body.name);
    let existing = resolve_entry(&endpoints, lookup_id);

    // New entries get the slug of id-or-name; edits keep their stored key verbatim
    // (upstream `coerce_provider_id` = trim only — dots/case from hand-written keys survive).
    let endpoint_id = match existing {
        Some((stored_key, _)) => stored_key.trim().to_string(),
        None => {
            let slug = custom_endpoint_slug(lookup_id);
            if slug.is_empty() {
                "custom".to_string()
            } else {
                slug
            }
        }
    };

    // Merge onto the existing fields (hand-written keys survive an unrelated edit).
    let mut entry: EntryFields = existing.map(|(_, f)| (*f).clone()).unwrap_or_default();
    entry.insert("name".into(), name);
    entry.insert("base_url".into(), base_url);
    entry.insert("model".into(), model.clone());
    entry.insert("discover_models".into(), body.discover_models.to_string());

    // api_mode: None = keep, Some("") = auto-detect (drop), Some(mode) = pin.
    if let Some(api_mode) = &body.api_mode {
        let mode = api_mode.trim();
        if mode.is_empty() {
            entry.remove("api_mode");
        } else {
            entry.insert("api_mode".into(), mode.to_string());
        }
    }

    // Model catalogue: current default first, then discovered models, then any remaining stored
    // entries (upstream order).  Dedupe keeps only the first occurrence of each name.
    let mut models: Vec<String> = Vec::new();
    if !model.is_empty() {
        models.push(model.clone());
    }
    if let Some(list) = &body.models {
        for m in list.iter().map(|m| m.trim()).filter(|m| !m.is_empty()) {
            if !models.iter().any(|x| x == m) {
                models.push(m.to_string());
            }
        }
    } else {
        // No discovered models provided — preserve any stored model names (from the old entry's
        // models array) that are not already present.  This keeps legacy entries intact.
        let stored_models: Vec<String> = entry
            .get("models")
            .and_then(|raw| serde_json::from_str::<Vec<Value>>(raw).ok())
            .unwrap_or_default()
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string)
            .collect();
        for m in stored_models {
            if !models.contains(&m) {
                models.push(m);
            }
        }
    }
    if !model.is_empty() && !models.contains(&model) {
        models.insert(0, model.clone());
    } else {
        // Keep the default first (upstream order).
        let pos = models.iter().position(|m| m == &model);
        if let Some(pos) = pos {
            let m = models.remove(pos);
            models.insert(0, m);
        }
    }
    entry.insert(
        "models".into(),
        serde_json::to_string(&models).unwrap_or_else(|_| "[]".into()),
    );

    if let Some(ctx) = body.context_length.filter(|c| *c > 0) {
        entry.insert("context_length".into(), ctx.to_string());
    }

    // API key: never inside the entry — a named slot behind `key_env` (upstream #69449).
    let env_var = custom_endpoint_key_env(&endpoint_id);
    match &body.api_key {
        Some(key) if !key.trim().is_empty() => {
            if let Err(e) = island.set_config(&env_var, key.trim()) {
                return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            entry.insert("key_env".into(), env_var);
            entry.remove("api_key"); // a plaintext field would shadow the slot on legacy reads
        }
        Some(_) => {
            // Blank = clear (upstream: "not leave it alone").
            let _ = island.delete_config(&env_var);
            entry.remove("key_env");
            entry.remove("api_key");
        }
        None => {} // keep whatever is stored
    }

    // Stale-field cleanup: dropped fields (e.g. api_mode set to "") must not survive in the DB,
    // so every field key of the target id is removed before the merged entry is written back.
    for field in entry_fields_of(&configs, &endpoint_id) {
        let _ = island.delete_config(&format!("providers.{endpoint_id}.{field}"));
    }
    // Rename case: the old key's fields move to the new id.
    if let Some((stored_key, _)) = existing
        && stored_key.trim() != endpoint_id
    {
        for field in entry_fields_of(&configs, stored_key) {
            let _ = island.delete_config(&format!("providers.{stored_key}.{field}"));
        }
    }

    // Persist the merged entry.
    for (field, value) in &entry {
        if let Err(e) = island.set_config(&format!("providers.{endpoint_id}.{field}"), value) {
            return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    }

    // make_default: the model route and its provider entry are one change (upstream).
    if body.make_default {
        if let Err(e) = island.set_config("model.provider", &endpoint_id) {
            return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        if let Err(e) = island.set_config("model", &model) {
            return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        // Mirror the key pointer onto the main slot (upstream `model.key_env`).
        if let Some(key_env) = entry.get("key_env") {
            let _ = island.set_config("model.key_env", key_env);
        } else {
            let _ = island.delete_config("model.key_env");
        }
    }

    // Re-read for the response (single source of truth).
    let configs = island.get_all_configs().unwrap_or_default();
    let mut response = custom_endpoint_response(&configs);
    response["ok"] = json!(true);
    response["id"] = json!(endpoint_id);
    Json(response).into_response()
}

/// The field names stored under `providers.<id>.*` (for rename cleanup).
fn entry_fields_of(configs: &HashMap<String, String>, id: &str) -> Vec<String> {
    let prefix = format!("providers.{id}.");
    configs
        .keys()
        .filter_map(|k| k.strip_prefix(&prefix))
        .filter(|f| !f.is_empty())
        .map(str::to_string)
        .collect()
}

// ── route 10: POST /api/providers/custom-endpoints/{endpoint_id}/activate ──────────────

pub async fn activate_handler(
    State(state): State<AppState>,
    AxumPath(endpoint_id): AxumPath<String>,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let island = match open_island(&state, q.profile.as_deref()) {
        Ok(db) => db,
        Err(e) => return err(e.0, e.1),
    };

    let _lock = CONFIG_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let configs = match island.get_all_configs() {
        Ok(c) => c,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let endpoints = collect_endpoints(&configs);
    let Some((stored_key, fields)) = resolve_entry(&endpoints, &endpoint_id) else {
        return err(StatusCode::NOT_FOUND, "Custom-Endpunkt nicht gefunden");
    };
    let model = fields.get("model").map(|v| v.trim()).unwrap_or("");
    let base_url = fields.get("base_url").map(|v| v.trim()).unwrap_or("");
    if model.is_empty() || base_url.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Custom-Endpunkt ist unvollständig");
    }

    // The main slot names the endpoint by its stored key verbatim (upstream `coerce_provider_id`).
    let provider_key = stored_key.trim().to_string();
    if let Err(e) = island.set_config("model.provider", &provider_key) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = island.set_config("model", model) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    // Mirror the key pointer (upstream: `model.key_env` + drop any plaintext mirror).
    match fields.get("key_env") {
        Some(key_env) => {
            let _ = island.set_config("model.key_env", key_env);
            let _ = island.delete_config("model.api_key");
        }
        None => {
            let _ = island.delete_config("model.key_env");
        }
    }

    Json(json!({ "ok": true, "provider": provider_key, "model": model })).into_response()
}

// ── route 11: DELETE /api/providers/custom-endpoints/{endpoint_id} ─────────────────────

pub async fn delete_handler(
    State(state): State<AppState>,
    AxumPath(endpoint_id): AxumPath<String>,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let island = match open_island(&state, q.profile.as_deref()) {
        Ok(db) => db,
        Err(e) => return err(e.0, e.1),
    };

    let _lock = CONFIG_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let configs = match island.get_all_configs() {
        Ok(c) => c,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let endpoints = collect_endpoints(&configs);
    let Some((stored_key, fields)) = resolve_entry(&endpoints, &endpoint_id) else {
        return err(StatusCode::NOT_FOUND, "Custom-Endpunkt nicht gefunden");
    };
    let provider_key = stored_key.trim().to_string();

    // Remove the entry's fields + its key slot (the derived slot name too — upstream removes
    // `custom_endpoint_key_env(provider_key)` unconditionally to clear orphaned keys).
    for field in entry_fields_of(&configs, stored_key) {
        let _ = island.delete_config(&format!("providers.{stored_key}.{field}"));
    }
    if let Some(key_env) = fields.get("key_env") {
        let _ = island.delete_config(key_env);
    }
    let derived_slot = custom_endpoint_key_env(&provider_key);
    if fields
        .get("key_env")
        .map(|v| v != &derived_slot)
        .unwrap_or(true)
    {
        let _ = island.delete_config(&derived_slot);
    }

    // Detach the main slot when it names this endpoint (upstream `_detach_main_model_from_provider`):
    // otherwise the agent would keep authenticating to the deleted host with the deleted key.
    let current_provider = configs
        .get("model.provider")
        .map(|v| v.trim())
        .unwrap_or("");
    if model_names_provider(current_provider, stored_key, fields) {
        for field in ["provider", "base_url", "api_key", "key_env"] {
            let _ = island.delete_config(&format!("model.{field}"));
        }
    }

    // Re-read for the response.
    let configs = island.get_all_configs().unwrap_or_default();
    let mut response = custom_endpoint_response(&configs);
    response["ok"] = json!(true);
    Json(response).into_response()
}

// ── route 12: POST /api/providers/custom-endpoints/validate ────────────────────────────

/// Probes `{base}/models` (OpenAI-compatible) and reports the model list (upstream
/// `validate_custom_endpoint`). Unscoped — upstream takes no profile.
pub async fn validate_handler(
    State(state): State<AppState>,
    Json(body): Json<ValidateBody>,
) -> Response {
    let base_url = body.base_url.trim().trim_end_matches('/').to_string();
    if base_url.is_empty() {
        return Json(json!({ "ok": false, "reachable": true, "message": "Zuerst eine Endpunkt-URL eingeben.", "models": [] })).into_response();
    }
    let allow_private = state
        .db
        .get_config("security.allow_private_urls")
        .ok()
        .flatten()
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0"))
        .unwrap_or(true);
    if let Err(msg) = validate_probe_url_dns(&base_url, allow_private).await {
        return Json(json!({ "ok": false, "reachable": false, "message": msg, "models": [] })).into_response();
    }

    let mut headers = axum::http::HeaderMap::new();
    headers.insert("accept", axum::http::HeaderValue::from_static("application/json"));
    if let Some(key) = body
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        && let Ok(v) = format!("Bearer {key}").try_into()
    {
        headers.insert(axum::http::header::AUTHORIZATION, v);
    }

    // Candidate URLs: as given, then with a /v1 suffix (hosts that serve under /v1). A 404 on an
    // earlier candidate falls through to the next one; connection errors do too.
    let mut candidates = vec![format!("{base_url}/models")];
    if !base_url.ends_with("/v1") {
        candidates.push(format!("{base_url}/v1/models"));
    }

    static VALIDATE_CLIENT: std::sync::LazyLock<reqwest::Client> =
        std::sync::LazyLock::new(|| probe_http_client(std::time::Duration::from_secs(8)));

    let mut outcome: Option<(u16, Value)> = None;
    for (i, url) in candidates.iter().enumerate() {
        match VALIDATE_CLIENT
            .get(url)
            .headers(headers.clone())
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                let value: Value = resp.json().await.unwrap_or(Value::Null);
                if status.as_u16() == 404 && i + 1 < candidates.len() {
                    continue; // the host may serve under /v1 — try the next candidate
                }
                outcome = Some((status.as_u16(), value));
                break;
            }
            Err(_) => continue, // unreachable — try the next candidate
        }
    }

    let Some((status, body)) = outcome else {
        return Json(json!({ "ok": false, "reachable": false, "message": format!("Konnte {base_url}/models nicht erreichen."), "models": [] })).into_response();
    };
    if status == 401 || status == 403 {
        return Json(json!({ "ok": false, "reachable": true, "message": "Der Endpunkt hat den API-Key abgelehnt.", "models": [] })).into_response();
    }
    if !(200..300).contains(&status) {
        return Json(json!({ "ok": false, "reachable": true, "message": format!("Endpunkt hat HTTP {status} zurückgegeben."), "models": [] })).into_response();
    }

    // Parse the model list: `data[]` (OpenAI shape) or a bare array; keep alias metadata.
    let items = body
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| body.as_array().cloned())
        .unwrap_or_default();
    let mut models: Vec<String> = Vec::new();
    let mut details: Vec<Value> = Vec::new();
    for item in &items {
        if let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            models.push(id.trim().to_string());
            let mut detail = json!({ "id": id.trim() });
            for meta in ["canonical_model", "reasoning_effort"] {
                if let Some(v) = item
                    .get(meta)
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    detail[meta] = json!(v.trim());
                }
            }
            details.push(detail);
        }
    }
    if models.is_empty() {
        return Json(json!({ "ok": false, "reachable": true, "message": "Der Endpunkt hat keine Modelle gemeldet.", "models": [], "model_details": [] })).into_response();
    }

    Json(json!({ "ok": true, "reachable": true, "message": "", "models": models, "model_details": details }))
        .into_response()
}

// ── unit tests (store logic that needs no live server) ────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn configs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn slug_and_key_env_shapes() {
        assert_eq!(custom_endpoint_slug("My Local"), "my-local");
        assert_eq!(
            custom_endpoint_slug("  local-127.0.0.1:8283 "),
            "local-127-0-0-1-8283"
        );
        assert_eq!(custom_endpoint_slug("___"), "");
        assert_eq!(
            custom_endpoint_key_env("my-local"),
            "HERMES_CUSTOM_MY_LOCAL_API_KEY"
        );
        assert_eq!(
            custom_endpoint_key_env("127.0.0.1:8283"),
            "HERMES_CUSTOM_127_0_0_1_8283_API_KEY"
        );
        assert_eq!(custom_endpoint_key_env(""), "HERMES_CUSTOM_API_KEY");
    }

    #[test]
    fn base_url_validation() {
        assert!(validate_base_url("http://127.0.0.1:1234/v1").is_ok());
        assert!(validate_base_url("https://host.example").is_ok());
        assert_eq!(validate_base_url("notaurl"), Err("missing-scheme"));
        assert_eq!(validate_base_url("http:///no-host"), Err("missing-host"));
    }

    #[test]
    fn collect_endpoints_groups_and_filters() {
        let c = configs(&[
            ("providers.a.name", "A"),
            ("providers.a.base_url", "http://a/v1"),
            ("providers.b.base_url", ""), // baseless → not an endpoint
            ("tts.provider", "edge"),     // unrelated prefix
            ("providers", "stray"),       // bare key
        ]);
        let entries = collect_endpoints(&c);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "a");
    }

    #[test]
    fn resolve_entry_exact_then_slug_fallback() {
        let c = configs(&[("providers.my-local.base_url", "http://x")]);
        let endpoints = collect_endpoints(&c);
        assert!(resolve_entry(&endpoints, "my-local").is_some()); // exact stored key
        assert!(resolve_entry(&endpoints, "My Local!").is_some()); // slug fallback for display names
        assert!(resolve_entry(&endpoints, "ghost").is_none());
        assert_eq!(resolve_entry(&endpoints, "   "), None); // empty after trim
    }

    #[test]
    fn models_from_entry_orders_default_first_and_dedupes() {
        let mut fields = EntryFields::new();
        fields.insert("model".into(), "main".to_string());
        fields.insert("models".into(), json!(["alt", "main"]).to_string());
        assert_eq!(models_from_entry(&fields), vec!["main", "alt"]);
    }

    #[test]
    fn api_key_display_prefers_key_env_slot() {
        let mut fields = EntryFields::new();
        fields.insert("key_env".into(), "HERMES_CUSTOM_X_API_KEY".to_string());
        let c = configs(&[("HERMES_CUSTOM_X_API_KEY", "sk-secret")]);
        assert_eq!(
            api_key_display(&fields, &c),
            (true, Some("${HERMES_CUSTOM_X_API_KEY}".to_string()))
        );

        // Slot referenced but absent → still honest: no key set.
        let c2 = configs(&[]);
        assert_eq!(api_key_display(&fields, &c2), (false, None));

        // Legacy plaintext field → redacted tail preview.
        let mut legacy = EntryFields::new();
        legacy.insert("api_key".into(), "sk-key1234".to_string());
        assert_eq!(
            api_key_display(&legacy, &c2),
            (true, Some("…1234".to_string()))
        );
    }

    #[test]
    fn model_names_provider_accepts_both_spellings() {
        let mut fields = EntryFields::new();
        fields.insert("name".into(), "My Local".to_string());
        assert!(model_names_provider("my-local", "my-local", &fields)); // stored key
        assert!(model_names_provider("custom:my local", "my-local", &fields)); // custom:<name>
        assert!(!model_names_provider("openai", "my-local", &fields));
    }

    #[test]
    fn response_includes_direct_config_row_for_bare_custom() {
        let c = configs(&[
            ("model.provider", "custom"),
            ("model", "qwen3.5-9b-evil"),
            ("custom.endpoint.url", "http://127.0.0.1:1234/v1"),
        ]);
        let v = custom_endpoint_response(&c);
        assert_eq!(v["endpoints"].as_array().unwrap().len(), 1);
        assert_eq!(v["endpoints"][0]["id"], "custom");
        assert_eq!(v["endpoints"][0]["source"], "direct-config");
        assert_eq!(v["endpoints"][0]["is_current"], json!(true));
        assert_eq!(v["current"]["base_url"], "http://127.0.0.1:1234/v1");
    }

    #[test]
    fn response_lists_provider_entries_with_key_preview() {
        let c = configs(&[
            ("providers.my-local.name", "My Local"),
            ("providers.my-local.base_url", "http://127.0.0.1:9/v1"),
            ("providers.my-local.model", "qwen-test"),
            (
                "providers.my-local.key_env",
                "HERMES_CUSTOM_MY_LOCAL_API_KEY",
            ),
            ("HERMES_CUSTOM_MY_LOCAL_API_KEY", "sk-ep-secret"),
        ]);
        let v = custom_endpoint_response(&c);
        let row = &v["endpoints"].as_array().unwrap()[0];
        assert_eq!(row["id"], "my-local");
        assert_eq!(row["has_api_key"], json!(true));
        assert_eq!(row["api_key_preview"], "${HERMES_CUSTOM_MY_LOCAL_API_KEY}");
        // The secret itself never appears in the response.
        assert!(!v.to_string().contains("sk-ep-secret"));
    }

    #[tokio::test]
    async fn validate_probe_url_and_dns_block_metadata_trailing_dot_ula_nat64_and_ipv4_compat() {
        for bad in [
            "http://metadata.google.internal/computeMetadata/v1",
            "http://metadata.google.internal./computeMetadata/v1",
            "http://metadata.goog/computeMetadata/v1",
            "http://METADATA.GOOG./computeMetadata/v1",
            "http://evil.localhost:8080/v1",
            "http://evil.localhost.:8080/v1",
            "http://printer.local/v1",
            "http://PRINTER.LOCAL./v1",
            "http://[fd00:ec2::254]/latest/meta-data",
            "http://[fd12:3456:789a::1]:8080/v1",
            "http://[fc00::1]:8080/v1",
            "http://[::169.254.169.254]/latest/meta-data",
            "http://[::ffff:169.254.169.254]/latest/meta-data",
            "http://[64:ff9b::a9fe:a9fe]/latest/meta-data",
            "http://[64:ff9b::10.0.0.1]/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0:11434/v1",
        ] {
            assert!(
                validate_probe_url(bad).is_err(),
                "expected validate_probe_url to block {bad}"
            );
        }

        // Loopback allowed when allow_private=true, rejected when allow_private=false
        assert!(validate_probe_url("http://127.0.0.1:11434/v1").is_ok());
        assert!(validate_probe_url_dns("http://127.0.0.1:11434/v1", true).await.is_ok());
        assert!(validate_probe_url_dns("http://127.0.0.1:11434/v1", false).await.is_err());
        assert!(validate_probe_url_dns("http://10.1.2.3:8080/v1", false).await.is_err());
        assert!(validate_probe_url_dns("http://localhost:11434/v1", false).await.is_err());
        // Unresolvable domain must fail closed
        assert!(
            validate_probe_url_dns("http://nonexistent-ssrf-test.invalid/v1", false)
                .await
                .is_err()
        );
    }
}
