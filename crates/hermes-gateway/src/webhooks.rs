//! WP-4.4 — Webhooks: Ingress mit Signaturprüfung + Outbound-Delivery-Queue.
//!
//! Port von upstream `gateway/platforms/webhook.py` (Signatur-Schemata) und
//! `agent/outbound_webhooks.py` (fire-and-forget Queue).
//!
//! Signatur-Schemata (upstream `_validate_signature`, in Prüf-Reihenfolge):
//! 1. Svix/AgentMail: base64-HMAC-SHA256 über `{id}.{timestamp}.{body}`; `whsec_`-Keys
//!    werden base64-dekodiert; mehrere `v1,<b64>`-Einträge (Secret-Rotation); Replay-Fenster 300 s.
//!    Standard Webhooks nutzen dasselbe Schema unter `webhook-id/-timestamp/-signature` —
//!    nur wenn kein svix-* Header da ist UND `webhook-signature` existiert (Commitment).
//! 2. Linear: hex-HMAC des Bodies (`linear-signature`). GitHub: `sha256=<hex>`
//!    (`X-Hub-Signature-256`). GitLab: Plain-Token-Vergleich (`X-Gitlab-Token`).
//! 3. Generic V2: `X-Webhook-Signature-V2` = hex-HMAC von `<timestamp>.<body>`,
//!    `X-Webhook-Timestamp` erforderlich — Präsenz COMMITTED zu V2 (kein Fallback auf V1,
//!    sonst Replay via gestripptem Timestamp).
//! 4. Generic V1 (legacy): body-only HMAC (`X-Webhook-Signature`) — Replay-fähig, Warnung.
//!
//! `INSECURE_NO_AUTH` als Secret-Sentinel skippt die Prüfung (Testing only; upstream bindet
//! das zusätzlich auf Loopback).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Replay-Fenster für timestamp-gebundene Signaturen (upstream `_V2_REPLAY_WINDOW_SECONDS`).
pub const V2_REPLAY_WINDOW_SECS: u64 = 300;
/// Body-Cap, geprüft vor der Verarbeitung.
const MAX_BODY_BYTES: usize = 1_048_576;
/// Rate-Limit pro Route: max. Events pro Minute.
const RATE_LIMIT_PER_MINUTE: u32 = 60;
/// Idempotency-Cache: TTL + Max-Einträge.
const SEEN_TTL: Duration = Duration::from_secs(600);
const SEEN_MAX: usize = 1024;
/// Ring-Buffer für akzeptierte Inbound-Events (Inspektion/Tests).
const EVENT_RING_MAX: usize = 100;

// ─────────────── Signatur-Primitiven (Port der webhook.py-Helfer) ───────────────

/// hex(HMAC-SHA256(secret, data)) — upstream `_hex_hmac`.
pub fn hex_hmac_sha256(secret: &str, data: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(data);
    hex_lower(&mac.finalize().into_bytes())
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time string comparison without early length return — delegates to `hermes_platforms::constant_time_eq`
/// (SHA-256 digest XOR over both inputs so neither content nor length leaks via timing).
pub fn ct_eq(a: &str, b: &str) -> bool {
    hermes_platforms::constant_time_eq(a.as_bytes(), b.as_bytes())
}

/// True, wenn der Integer-Timestamp *raw* im Replay-Fenster liegt; unparsebar → False.
pub fn timestamp_fresh(raw: &str, window_secs: u64) -> bool {
    let Ok(ts) = raw.trim().parse::<i64>() else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    now.abs_diff(ts) <= window_secs
}

/// Svix-kompatible Signatur (AgentMail / Standard Webhooks): base64-HMAC-SHA256 von
/// `{id}.{timestamp}.{body}`. `whsec_`-Prefixed Secrets werden als base64-Key dekodiert;
/// ein all-NUL/Blank-Key wird abgelehnt (signiert identisch zum leeren Secret).
pub fn validate_svix_signature(
    body: &[u8],
    secret: &str,
    msg_id: &str,
    timestamp: &str,
    signature_header: &str,
) -> bool {
    if msg_id.is_empty() || timestamp.is_empty() || signature_header.is_empty() || secret.is_empty() {
        return false;
    }
    if !timestamp_fresh(timestamp, V2_REPLAY_WINDOW_SECS) {
        return false;
    }
    let key: Vec<u8> = if let Some(b64key) = secret.strip_prefix("whsec_") {
        match base64::engine::general_purpose::STANDARD.decode(b64key.as_bytes()) {
            Ok(k) => k,
            Err(_) => return false,
        }
    } else {
        // Manche Provider dokumentieren Svix-Header, geben aber ein rohes Shared Secret aus.
        secret.as_bytes().to_vec()
    };
    if key.iter().all(|b| matches!(b, 0 | b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)) {
        return false;
    }
    let mut signed = Vec::with_capacity(msg_id.len() + timestamp.len() + body.len() + 2);
    signed.extend_from_slice(msg_id.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(timestamp.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);

    let Ok(mut mac) = HmacSha256::new_from_slice(&key) else {
        return false;
    };
    mac.update(&signed);
    let expected = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());

    // Mehrere space-separierte "vN,<base64>"-Einträge während Secret-Rotation.
    signature_header.split_whitespace().any(|part| {
        let (version, sig) = match part.split_once(',') {
            Some((v, s)) => (v, s),
            None => return false,
        };
        version == "v1" && ct_eq(sig, &expected)
    })
}

/// Vollständiger Dispatch — Port von `WebhookAdapter._validate_signature`.
pub fn validate_webhook_signature(headers: &HeaderMap, body: &[u8], secret: &str) -> bool {
    let h = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    // 1. Svix / AgentMail — oder Standard Webhooks unter anderen Header-Namen (Commitment:
    //    nur wenn kein svix-* Header existiert UND webhook-signature da ist).
    let mut ids = [h("svix-id"), h("svix-timestamp"), h("svix-signature")];
    if !ids.iter().any(|s| !s.is_empty()) && !h("webhook-signature").is_empty() {
        ids = [h("webhook-id"), h("webhook-timestamp"), h("webhook-signature")];
    }
    if ids.iter().any(|s| !s.is_empty()) {
        return validate_svix_signature(body, secret, &ids[0], &ids[1], &ids[2]);
    }

    // 2. Linear (hex-HMAC des Bodies), GitHub (sha256=<hex>), GitLab (Plain-Token).
    let linear_sig = h("linear-signature");
    let gh_sig = h("X-Hub-Signature-256");
    let gl_token = h("X-Gitlab-Token");
    for (provided, expected) in [
        (&linear_sig, hex_hmac_sha256(secret, body)),
        (&gh_sig, format!("sha256={}", hex_hmac_sha256(secret, body))),
        (&gl_token, secret.to_string()),
    ] {
        if !provided.is_empty() {
            return ct_eq(provided, &expected);
        }
    }

    // 3. Generic V2: hex-HMAC von "<timestamp>.<body>"; Präsenz committed zu V2 — kein
    //    Fallback auf V1 bei fehlendem/veraltetem Timestamp (Replay-Schutz).
    let v2_sig = h("X-Webhook-Signature-V2");
    if !v2_sig.is_empty() {
        let ts = h("X-Webhook-Timestamp");
        if ts.is_empty() || !timestamp_fresh(&ts, V2_REPLAY_WINDOW_SECS) {
            return false;
        }
        let mut signed = Vec::with_capacity(ts.len() + body.len() + 1);
        signed.extend_from_slice(ts.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);
        return ct_eq(&v2_sig, &hex_hmac_sha256(secret, &signed));
    }

    // 4. Generic V1 (legacy): body-only HMAC — replay-fähig (upstream warnt einmal pro Route).
    let v1 = h("X-Webhook-Signature");
    if !v1.is_empty() {
        return ct_eq(&v1, &hex_hmac_sha256(secret, body));
    }

    false
}

// ─────────────── Ingress-State + Outbound-Queue ───────────────

/// Konfiguration einer Webhook-Route (upstream: `platforms.webhook.extra.routes` in config.yaml;
/// hier als JSON im KV-Store unter `webhook_routes`).
#[derive(Debug, Clone)]
pub struct RouteConfig {
    pub secret: String,
}

impl RouteConfig {
    /// Upstream-Sentinel: Validierung explizit deaktiviert (Testing only).
    pub fn insecure_no_auth(&self) -> bool {
        self.secret == "INSECURE_NO_AUTH"
    }
}

/// Outbound-Ziel (upstream `hooks.outbound`-Eintrag): URL + Event-Namen + optionales Secret.
#[derive(Debug, Clone)]
pub struct OutboundTarget {
    pub url: String,
    pub events: Vec<String>,
    pub secret: Option<String>,
    /// Timeout in Sekunden, geclampt auf [1, 60] (upstream DEFAULT/MAX_TIMEOUT_SECONDS).
    pub timeout_secs: u64,
}

fn is_blocked_ssrf_ip(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            if v4.is_loopback() {
                return !allow_loopback;
            }
            // Unspecified, private (RFC 1918), link-local / cloud metadata (169.254.0.0/16),
            // CGNAT (100.64.0.0/10), broadcast, multicast, benchmark (198.18.0.0/15), reserved (240.0.0.0/4)
            v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
                || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
                || oct[0] >= 240
                || oct[0] == 0
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_blocked_ssrf_ip(std::net::IpAddr::V4(mapped_v4), allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7 (includes fd00:ec2::254)
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
        }
    }
}

fn env_allows_webhook_loopback() -> bool {
    std::env::var("HERMES_WEBHOOK_ALLOW_LOOPBACK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn validate_outbound_webhook_url_with_opts(url: &str, allow_loopback: bool) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Outbound webhook URL darf nicht leer sein.".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("Ungültige Outbound-Webhook-URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "Unerlaubtes URL-Schema '{other}' für Outbound-Webhook (nur http/https)."
            ));
        }
    }
    let Some(raw_host) = parsed.host_str() else {
        return Err("Outbound-Webhook-URL enthält keinen Hostnamen.".to_string());
    };
    let host_str = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare_ip = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host_str);
    if let Ok(ip) = bare_ip.parse::<std::net::IpAddr>() {
        if is_blocked_ssrf_ip(ip, allow_loopback) {
            return Err(format!(
                "SSRF-Schutz: Outbound-Webhook-Ziel-IP '{ip}' ist nicht erlaubt."
            ));
        }
        return Ok(());
    }
    if host_str.is_empty() {
        return Err("Outbound-Webhook-Host ist leer.".to_string());
    }
    if host_str == "localhost" || host_str.ends_with(".localhost") {
        if allow_loopback {
            return Ok(());
        }
        return Err(
            "SSRF-Schutz: Loopback-Host 'localhost' ist für Outbound-Webhooks gesperrt.".to_string(),
        );
    }
    if host_str == "metadata.google.internal"
        || host_str == "metadata.goog"
        || host_str == "instance-data"
        || host_str == "metadata"
        || host_str.ends_with(".internal")
        || host_str.ends_with(".local")
    {
        return Err(format!(
            "SSRF-Schutz: Interner/Metadata-Host '{host_str}' ist für Outbound-Webhooks gesperrt."
        ));
    }
    Ok(())
}

/// Validiert eine Outbound-Webhook-URL gegen SSRF (blockiert Loopback, RFC1918, Link-Local,
/// Cloud-Metadata, CGNAT & nicht-HTTP(S)-Schemata). `HERMES_WEBHOOK_ALLOW_LOOPBACK=1` schaltet
/// ausschließlich Loopback-Ziele für lokale Tests frei.
pub fn validate_outbound_webhook_url(url: &str) -> Result<(), String> {
    validate_outbound_webhook_url_with_opts(url, env_allows_webhook_loopback())
}

impl OutboundTarget {
    fn from_value(v: &Value) -> Option<Self> {
        let url = v.get("url")?.as_str()?.to_string();
        if validate_outbound_webhook_url(&url).is_err() {
            return None;
        }
        let events = v
            .get("events")?
            .as_array()?
            .iter()
            .filter_map(|e| e.as_str().map(String::from))
            .collect::<Vec<_>>();
        if events.is_empty() {
            return None;
        }
        let secret = v.get("secret").and_then(|s| s.as_str()).map(String::from);
        let timeout_secs = v.get("timeout").and_then(|t| t.as_u64()).unwrap_or(10).clamp(1, 60);
        Some(Self { url, events, secret, timeout_secs })
    }
}

pub struct WebhookState {
    /// route_name -> RouteConfig (aus KV-Key `webhook_routes`).
    pub routes: Mutex<HashMap<String, RouteConfig>>,
    /// Idempotency-Cache: delivery_id -> Empfangszeitpunkt.
    pub seen: Mutex<HashMap<String, Instant>>,
    /// Rate-Limit-Fenster pro Route: route -> Vec<Empfangszeitpunkte>.
    pub rate_hits: Mutex<HashMap<String, Vec<Instant>>>,
    /// Ring-Buffer der zuletzt akzeptierten Inbound-Events (Inspektion/Tests).
    pub events: Mutex<VecDeque<Value>>,
    /// Outbound-Ziele — mit dem Worker geteilt (upstream `hooks.outbound`).
    pub outbound_targets: Arc<Mutex<Vec<OutboundTarget>>>,
    /// Sender der fire-and-forget Queue (bounded 256, Drop bei Volllauf — upstream-Verhalten).
    pub outbound_tx: tokio::sync::mpsc::Sender<Value>,
}

impl WebhookState {
    /// Erzeugt den State und spawnt den Outbound-Worker (1 Task, bounded Queue).
    pub fn start() -> Self {
        Self::start_with_loopback(false)
    }

    pub(crate) fn start_with_loopback(allow_loopback_override: bool) -> Self {
        let outbound_targets: Arc<Mutex<Vec<OutboundTarget>>> = Arc::new(Mutex::new(Vec::new()));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Value>(256);
        let worker_targets = outbound_targets.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(60))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());
            while let Some(event) = rx.recv().await {
                let allow_lo = allow_loopback_override || env_allows_webhook_loopback();
                outbound_deliver(&client, &worker_targets, &event, allow_lo).await;
            }
        });
        Self {
            routes: Mutex::new(HashMap::new()),
            seen: Mutex::new(HashMap::new()),
            rate_hits: Mutex::new(HashMap::new()),
            events: Mutex::new(VecDeque::with_capacity(EVENT_RING_MAX)),
            outbound_targets,
            outbound_tx: tx,
        }
    }

    /// Lädt die Routen-Tabelle aus dem KV-Store (`webhook_routes`: JSON-Object).
    pub fn load_routes(&self, db: &hermes_state::StateDb) {
        let Ok(Some(raw)) = db.get_config("webhook_routes") else {
            return;
        };
        let Ok(obj) = serde_json::from_str::<Value>(&raw) else {
            return;
        };
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        routes.clear();
        if let Some(map) = obj.as_object() {
            for (name, cfg) in map {
                let secret = cfg.get("secret").and_then(|s| s.as_str()).unwrap_or("").to_string();
                if !secret.is_empty() {
                    routes.insert(name.clone(), RouteConfig { secret });
                }
            }
        }
    }

    /// Registriert Outbound-Ziele aus dem KV-Store (`webhooks.outbound`: JSON-Array).
    /// Idempotent über (event, url)-Triples — upstream `_registered`.
    pub fn register_outbound_targets(&self, db: &hermes_state::StateDb) {
        let Ok(Some(raw)) = db.get_config("webhooks.outbound") else {
            return;
        };
        let Ok(arr) = serde_json::from_str::<Value>(&raw) else {
            return;
        };
        let Some(items) = arr.as_array() else {
            return;
        };
        let mut targets = self.outbound_targets.lock().unwrap_or_else(|e| e.into_inner());
        for item in items {
            if let Some(t) = OutboundTarget::from_value(item) {
                let dup = t.events.iter().any(|e| {
                    targets.iter().any(|x| x.url == t.url && x.events.contains(e))
                });
                if !dup {
                    targets.push(t);
                }
            }
        }
    }

    /// Test-/Ops-Helfer: Route direkt setzen (umgeht den KV-Store).
    pub fn set_route(&self, name: &str, secret: &str) {
        self.routes.lock().unwrap_or_else(|e| e.into_inner()).insert(
            name.to_string(),
            RouteConfig { secret: secret.to_string() },
        );
    }

    /// Test-/Ops-Helfer: Outbound-Ziel direkt setzen.
    pub fn add_outbound_target(&self, target: OutboundTarget) {
        self.outbound_targets.lock().unwrap_or_else(|e| e.into_inner()).push(target);
    }
}

/// Outbound-Worker-Kern: liefert *event* an alle passenden Ziele (2 Versuche, 1 s Backoff).
async fn outbound_deliver(
    client: &reqwest::Client,
    targets: &Arc<Mutex<Vec<OutboundTarget>>>,
    event: &Value,
    allow_loopback: bool,
) {
    let Some(event_name) = event.get("event").and_then(|e| e.as_str()) else {
        return;
    };
    let Ok(body) = serde_json::to_vec(event) else {
        return;
    };
    // Ziele kurz lesen (Lock nie über .await halten).
    let snapshot: Vec<OutboundTarget> = targets.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for target in &snapshot {
        if !target.events.iter().any(|e| e == event_name) {
            continue;
        }
        if validate_outbound_webhook_url_with_opts(&target.url, allow_loopback).is_err() {
            continue;
        }
        // DNS-Auflösung vor dem Senden gegen DNS-Rebinding auf interne/Metadata-IPs prüfen.
        if let Ok(parsed) = reqwest::Url::parse(&target.url)
            && let Some(host_str) = parsed.host_str()
        {
            let port = parsed.port_or_known_default().unwrap_or(80);
            if let Ok(addrs) = tokio::net::lookup_host((host_str, port)).await
                && addrs.into_iter().any(|sa| is_blocked_ssrf_ip(sa.ip(), allow_loopback))
            {
                continue;
            }
        }
        for attempt in 0..2u32 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let mut req = client
                .post(&target.url)
                .body(body.clone())
                .timeout(Duration::from_secs(target.timeout_secs));
            if let Some(secret) = &target.secret {
                // Upstream: X-Hermes-Signature-256: sha256=<hex> über den rohen Body.
                req = req.header(
                    "X-Hermes-Signature-256",
                    format!("sha256={}", hex_hmac_sha256(secret, &body)),
                );
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => break,
                _ => {}
            }
        }
    }
}

// ─────────────── HTTP-Routen ───────────────

/// POST /api/webhooks/{route} — Ingress mit Signaturprüfung, Idempotency und Rate-Limit.
pub async fn webhook_ingress_handler(
    State(state): State<crate::AppState>,
    AxumPath(route_name): AxumPath<String>,
    req: axum::extract::Request,
) -> Response {
    let peer_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let headers = req.headers().clone();
    let Ok(body) = axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES + 1).await else {
        return Json(json!({ "ok": false, "error": "payload too large" })).into_response();
    };
    // Body-Cap vor der Verarbeitung.
    if body.len() > MAX_BODY_BYTES {
        return Json(json!({ "ok": false, "error": "payload too large" })).into_response();
    }

    let wh = &state.webhooks;
    let Some(route_cfg) = wh.routes.lock().unwrap_or_else(|e| e.into_inner()).get(&route_name).cloned() else {
        return Json(json!({ "ok": false, "error": format!("unknown webhook route '{route_name}'") })).into_response();
    };

    // INSECURE_NO_AUTH ist ausschließlich auf Loopback erlaubt (niemals auf LAN/Internet).
    if route_cfg.insecure_no_auth() {
        let is_loopback = peer_ip.map(|ip| ip.is_loopback()).unwrap_or(false);
        if !is_loopback {
            return (
                axum::http::StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "INSECURE_NO_AUTH is restricted to loopback requests" })),
            )
                .into_response();
        }
    } else if !validate_webhook_signature(&headers, &body, &route_cfg.secret) {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid signature" })),
        )
            .into_response();
    }

    // Idempotency: Delivery-ID aus den Provider-Headern.
    let delivery_id = [
        headers.get("X-GitHub-Delivery").and_then(|v| v.to_str().ok()),
        headers.get("svix-id").and_then(|v| v.to_str().ok()),
        headers.get("webhook-id").and_then(|v| v.to_str().ok()),
        headers.get("X-Webhook-ID").and_then(|v| v.to_str().ok()),
    ]
    .into_iter()
    .flatten()
    .find(|s| !s.is_empty());

    if let Some(id) = delivery_id {
        let mut seen = wh.seen.lock().unwrap_or_else(|e| e.into_inner());
        now_prune(&mut seen);
        if seen.contains_key(id) {
            return Json(json!({ "ok": true, "duplicate": true })).into_response();
        }
        while seen.len() >= SEEN_MAX {
            if let Some(oldest_key) = seen
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
            {
                seen.remove(&oldest_key);
            } else {
                break;
            }
        }
        seen.insert(id.to_string(), Instant::now());
    }

    // Rate-Limit: max. RATE_LIMIT_PER_MINUTE pro Route pro Minute.
    {
        let mut hits = wh.rate_hits.lock().unwrap_or_else(|e| e.into_inner());
        let window = hits.entry(route_name.clone()).or_default();
        window.retain(|t| t.elapsed() < Duration::from_secs(60));
        if window.len() >= RATE_LIMIT_PER_MINUTE as usize {
            return Json(json!({ "ok": false, "error": "rate limit exceeded" })).into_response();
        }
        window.push(Instant::now());
    }

    // Akzeptiert: Event in den Ring-Buffer legen (Inspektion/Tests) + Event-Bus & Goal-Wakeups auslösen.
    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let event_name = payload
        .get("event")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    {
        let mut ring = wh.events.lock().unwrap_or_else(|e| e.into_inner());
        ring.push_back(json!({
            "route": route_name,
            "event": payload.get("event").cloned().unwrap_or(Value::Null),
            "payload": payload,
        }));
        while ring.len() > EVENT_RING_MAX {
            ring.pop_front();
        }
    }
    let _ = state.event_bus.send(
        json!({
            "type": "webhook_received",
            "route": route_name,
            "event": event_name,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        })
        .to_string(),
    );
    // Autonome Goals wecken, die auf `webhook:<route>` oder das empfangene `event` warten.
    let db = state.db.current();
    let route_event_key = format!("webhook:{route_name}");
    let mut woken_goals = 0usize;
    if let Ok(active_goals) = db.list_goals(Some("active")) {
        let now_ts = chrono::Utc::now().timestamp() as f64;
        for g in active_goals {
            let matches_wake = g.wake_event.as_deref().is_some_and(|we| {
                let wt = we.trim();
                wt.eq_ignore_ascii_case(&route_event_key)
                    || event_name
                        .as_deref()
                        .is_some_and(|en| !en.is_empty() && wt.eq_ignore_ascii_case(en))
            });
            if matches_wake && db.set_goal_wake(&g.id, Some(now_ts), None).is_ok() {
                woken_goals += 1;
            }
        }
    }

    Json(json!({ "ok": true, "woken_goals": woken_goals })).into_response()
}

/// GET /api/webhooks/events — Ring-Buffer der zuletzt akzeptierten Events (Inspektion/Tests).
pub async fn webhook_events_handler(State(state): State<crate::AppState>) -> Response {
    let events = state.webhooks.events.lock().unwrap_or_else(|e| e.into_inner());
    let list: Vec<Value> = events.iter().cloned().collect();
    Json(json!({ "ok": true, "events": list })).into_response()
}

/// POST /api/webhooks/outbound — pusht ein Event in die Outbound-Queue (fire-and-forget).
pub async fn webhook_outbound_handler(
    State(state): State<crate::AppState>,
    Json(body): Json<Value>,
) -> Response {
    let event_name = body.get("event").and_then(|e| e.as_str()).unwrap_or("").to_string();
    if event_name.is_empty() {
        return Json(json!({ "ok": false, "error": "'event' is required" })).into_response();
    }
    // Fire-and-forget: Drop bei voller Queue (upstream-Verhalten).
    let sent = state.webhooks.outbound_tx.try_send(body).is_ok();
    Json(json!({ "ok": sent, "queued": sent })).into_response()
}

// ─────────────── Route-CRUD (WP-8.3a: SPA-Verwaltungsoberfläche) ───────────────

/// Persistiert die In-Memory-Routentabelle in den KV-Store (`webhook_routes`, JSON-Object
/// `name -> {secret}` — identisches Format wie `load_routes` beim Start erwartet).
fn persist_routes(state: &crate::AppState) -> Result<(), String> {
    let routes = state.webhooks.routes.lock().unwrap_or_else(|e| e.into_inner());
    let mut obj = serde_json::Map::new();
    for (name, cfg) in routes.iter() {
        obj.insert(name.clone(), json!({ "secret": cfg.secret }));
    }
    let encoded = serde_json::to_string(&Value::Object(obj))
        .map_err(|e| format!("JSON-Serialisierung fehlgeschlagen: {e}"))?;
    state
        .db
        .set_config("webhook_routes", &encoded)
        .map_err(|e| format!("KV-Persistenz fehlgeschlagen: {e}"))
}

/// GET /api/webhooks/routes — Routenliste. Ehrliche Lücke (Seam): Secrets werden NICHT
/// zurückgesendet (auch nicht maskiert) — ein Reveal-Endpunkt existiert bewusst noch nicht,
/// um Klartext-Secrets nie über den Bus/Logpfad zu schleusen; die SPA zeigt nur Auth-Status.
pub async fn webhook_routes_list_handler(State(state): State<crate::AppState>) -> Response {
    let routes = state.webhooks.routes.lock().unwrap_or_else(|e| e.into_inner());
    let list: Vec<Value> = routes
        .iter()
        .map(|(name, cfg)| {
            json!({
                "name": name,
                "has_secret": !cfg.secret.is_empty(),
                "insecure_no_auth": cfg.insecure_no_auth(),
            })
        })
        .collect();
    Json(json!({ "ok": true, "routes": list })).into_response()
}

/// POST /api/webhooks/routes — erzeugt/überschreibt eine Route (Upsert) + KV-Persistenz.
/// Reservierte Namen: `outbound` und `routes` (statische CRUD-Routen haben dieselbe Methode
/// wie der Ingress und würden ihn verdecken); `events` bleibt erlaubbar, da dort nur die
/// GET-Methoden statisch belegt sind (Ingress ist POST).
pub async fn webhook_routes_create_handler(
    State(state): State<crate::AppState>,
    Json(body): Json<Value>,
) -> Response {
    let name = body.get("name").and_then(|n| n.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Json(json!({ "ok": false, "error": "'name' required: non-empty, max 64 chars" })).into_response();
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Json(json!({ "ok": false, "error": "'name' allowed: ASCII alphanumerics and - _ ." })).into_response();
    }
    if name == "outbound" || name == "routes" {
        return Json(json!({ "ok": false, "error": format!("route name '{name}' is reserved by the CRUD API") })).into_response();
    }
    let secret = body.get("secret").and_then(|s| s.as_str()).unwrap_or("").to_string();
    if secret.is_empty() {
        return Json(json!({ "ok": false, "error": "'secret' required (\"INSECURE_NO_AUTH\" disables validation — testing only)" })).into_response();
    }
    state
        .webhooks
        .routes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(name.clone(), RouteConfig { secret });
    if let Err(e) = persist_routes(&state) {
        return Json(json!({ "ok": false, "error": e })).into_response();
    }
    Json(json!({ "ok": true, "name": name })).into_response()
}

/// DELETE /api/webhooks/routes/{name} — entfernt eine Route + KV-Persistenz.
pub async fn webhook_routes_delete_handler(
    State(state): State<crate::AppState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let removed = state.webhooks.routes.lock().unwrap_or_else(|e| e.into_inner()).remove(&name).is_some();
    if !removed {
        return Json(json!({ "ok": false, "error": format!("unknown webhook route '{name}'") })).into_response();
    }
    if let Err(e) = persist_routes(&state) {
        return Json(json!({ "ok": true, "warning": e })).into_response();
    }
    Json(json!({ "ok": true, "name": name })).into_response()
}

/// Alle Webhook-Routen (WP-4.4 Ingress/Outbound + WP-8.3a Route-CRUD).
pub fn routes() -> Router<crate::AppState> {
    Router::new()
        .route("/api/webhooks/{route}", post(webhook_ingress_handler))
        .route("/api/webhooks/events", get(webhook_events_handler))
        .route("/api/webhooks/outbound", post(webhook_outbound_handler))
        .route("/api/webhooks/routes", get(webhook_routes_list_handler))
        .route("/api/webhooks/routes", post(webhook_routes_create_handler))
        .route(
            "/api/webhooks/routes/{name}",
            delete(webhook_routes_delete_handler),
        )
}

fn now_prune(seen: &mut HashMap<String, Instant>) {
    seen.retain(|_, t| t.elapsed() < SEEN_TTL);
}

// ─────────────── Tests ───────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, HeaderMap};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.insert(
                header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                header::HeaderValue::from_str(v).unwrap(),
            );
        }
        m
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn github_signature_accept_and_reject() {
        let body = br#"{"action":"opened"}"#;
        let secret = "gh-secret";
        let good = format!("sha256={}", hex_hmac_sha256(secret, body));
        assert!(validate_webhook_signature(&headers(&[("X-Hub-Signature-256", &good)]), body, secret));
        // Falsches Secret → abgelehnt.
        let bad = format!("sha256={}", hex_hmac_sha256("wrong", body));
        assert!(!validate_webhook_signature(&headers(&[("X-Hub-Signature-256", &bad)]), body, secret));
    }

    #[test]
    fn gitlab_token_accept_and_reject() {
        let body = br#"{"object_kind":"push"}"#;
        assert!(validate_webhook_signature(&headers(&[("X-Gitlab-Token", "gl-token")]), body, "gl-token"));
        assert!(!validate_webhook_signature(&headers(&[("X-Gitlab-Token", "wrong")]), body, "gl-token"));
    }

    #[test]
    fn linear_signature_accept_and_reject() {
        let body = br#"{"type":"issue.created"}"#;
        let good = hex_hmac_sha256("lin-secret", body);
        assert!(validate_webhook_signature(&headers(&[("linear-signature", &good)]), body, "lin-secret"));
        assert!(!validate_webhook_signature(&headers(&[("linear-signature", "deadbeef")]), body, "lin-secret"));
    }

    #[test]
    fn svix_signature_full_scheme() {
        let body = br#"{"email":"a@b.c"}"#;
        let secret = format!("whsec_{}", base64::engine::general_purpose::STANDARD.encode(b"svix-key-123"));
        let ts = now_secs().to_string();

        // Erwartete Signatur manuell bauen.
        let mut signed = Vec::new();
        signed.extend_from_slice(b"msg-1.");
        signed.extend_from_slice(ts.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);
        let mut mac = HmacSha256::new_from_slice(b"svix-key-123").unwrap();
        mac.update(&signed);
        let sig = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        let h = headers(&[("svix-id", "msg-1"), ("svix-timestamp", &ts), ("svix-signature", &format!("v1,{sig}"))]);
        assert!(validate_webhook_signature(&h, body, &secret));

        // Veralteter Timestamp → abgelehnt (Replay-Fenster).
        let h2 = headers(&[("svix-id", "msg-1"), ("svix-timestamp", "1000"), ("svix-signature", &format!("v1,{sig}"))]);
        assert!(!validate_webhook_signature(&h2, body, &secret));

        // Falsche Signatur → abgelehnt.
        let h3 = headers(&[("svix-id", "msg-1"), ("svix-timestamp", &ts), ("svix-signature", "v1,AAAA")]);
        assert!(!validate_webhook_signature(&h3, body, &secret));

        // whsec_ ohne gültiges base64 → abgelehnt.
        assert!(!validate_svix_signature(body, "whsec_!!!", "msg-1", &ts, &format!("v1,{sig}")));
    }

    #[test]
    fn standard_webhooks_header_names() {
        // Dasselbe Schema unter webhook-id/-timestamp/-signature (Commitment nur ohne svix-*).
        let body = br#"{"x":1}"#;
        let secret = "std-secret";
        let ts = now_secs().to_string();
        let mut signed = Vec::new();
        signed.extend_from_slice(b"wh-1.");
        signed.extend_from_slice(ts.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&signed);
        let sig = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        let h = headers(&[("webhook-id", "wh-1"), ("webhook-timestamp", &ts), ("webhook-signature", &format!("v1,{sig}"))]);
        assert!(validate_webhook_signature(&h, body, secret));
    }

    #[test]
    fn generic_v2_timestamp_bound() {
        let body = br#"{"hello":"world"}"#;
        let secret = "gen-secret";
        let ts = now_secs().to_string();
        let mut signed = Vec::new();
        signed.extend_from_slice(ts.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);
        let good = hex_hmac_sha256(secret, &signed);

        // Gültig: V2 + frischer Timestamp.
        assert!(validate_webhook_signature(
            &headers(&[("X-Webhook-Signature-V2", &good), ("X-Webhook-Timestamp", &ts)]),
            body,
            secret
        ));
        // Fehlender Timestamp → abgelehnt (Commitment zu V2, kein Fallback).
        assert!(!validate_webhook_signature(&headers(&[("X-Webhook-Signature-V2", &good)]), body, secret));
        // Veralteter Timestamp → abgelehnt.
        let mut signed_stale = Vec::new();
        signed_stale.extend_from_slice(b"1000.");
        signed_stale.extend_from_slice(body);
        let good_stale = hex_hmac_sha256(secret, &signed_stale);
        assert!(!validate_webhook_signature(
            &headers(&[("X-Webhook-Signature-V2", &good_stale), ("X-Webhook-Timestamp", "1000")]),
            body,
            secret
        ));
    }

    #[test]
    fn generic_v1_legacy_body_only() {
        let body = br#"{"legacy":true}"#;
        let good = hex_hmac_sha256("v1-secret", body);
        assert!(validate_webhook_signature(&headers(&[("X-Webhook-Signature", &good)]), body, "v1-secret"));
        // Kein Header → abgelehnt.
        assert!(!validate_webhook_signature(&headers(&[]), body, "v1-secret"));
    }

    #[test]
    fn timestamp_fresh_boundaries() {
        let now = now_secs();
        assert!(timestamp_fresh(&now.to_string(), 300));
        assert!(!timestamp_fresh(&(now - 400).to_string(), 300));
        assert!(!timestamp_fresh("not-a-number", 300));
    }

    #[test]
    fn route_config_insecure_sentinel() {
        assert!(RouteConfig { secret: "INSECURE_NO_AUTH".into() }.insecure_no_auth());
        assert!(!RouteConfig { secret: "abc".into() }.insecure_no_auth());
    }

    #[test]
    fn ct_eq_compares_digest_without_length_short_circuit() {
        assert!(ct_eq("", ""));
        assert!(ct_eq("sha256=deadbeef", "sha256=deadbeef"));
        assert!(!ct_eq("sha256=deadbeef", "sha256=deadbeee"));
        assert!(!ct_eq("short", "much-longer-webhook-secret-value"));
        assert!(!ct_eq("", "nonempty"));
    }

    // ── Outbound-Queue-Roundtrip gegen lokalen Mock-Server ──

    type HookSink = Arc<Mutex<Vec<(String, String)>>>;

    async fn mock_hook(
        State(rcv): State<HookSink>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> Json<Value> {
        let sig = headers
            .get("X-Hermes-Signature-256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        rcv.lock().unwrap_or_else(|e| e.into_inner()).push((sig, String::from_utf8_lossy(&body).into_owned()));
        Json(json!({ "ok": true }))
    }

    #[tokio::test]
    async fn outbound_queue_roundtrip() {
        let received: HookSink = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route("/hook", post(mock_hook)).with_state(received.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let state = WebhookState::start_with_loopback(true);
        state.add_outbound_target(OutboundTarget {
            url: format!("http://127.0.0.1:{port}/hook"),
            events: vec!["test_event".into()],
            secret: Some("out-secret".into()),
            timeout_secs: 5,
        });

        let event = json!({ "event": "test_event", "data": 42 });
        state.outbound_tx.try_send(event).unwrap();

        // Worker liefert asynchron — kurz warten.
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if !received.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
                break;
            }
        }
        let got = received.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!got.is_empty(), "outbound delivery did not arrive");
        let (sig, body) = &got[0];
        assert!(body.contains("test_event"));
        // Signatur prüfen: sha256=<hex> über den rohen Body.
        let expected = format!("sha256={}", hex_hmac_sha256("out-secret", body.as_bytes()));
        assert_eq!(sig, &expected);
    }

    #[tokio::test]
    async fn outbound_event_filtering() {
        // Ziel für "other_event" darf ein "test_event" NICHT erhalten.
        let received: HookSink = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route("/hook", post(mock_hook)).with_state(received.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let state = WebhookState::start_with_loopback(true);
        state.add_outbound_target(OutboundTarget {
            url: format!("http://127.0.0.1:{port}/hook"),
            events: vec!["other_event".into()],
            secret: None,
            timeout_secs: 5,
        });

        state.outbound_tx.try_send(json!({ "event": "test_event" })).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(received.lock().unwrap_or_else(|e| e.into_inner()).is_empty(), "non-matching event was delivered");
    }
}
