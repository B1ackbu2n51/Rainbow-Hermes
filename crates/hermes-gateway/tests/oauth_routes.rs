//! WP-3.3: Integration tests for all 7 `/api/providers/oauth/*` gateway routes — exercised
//! against a **live** gateway via `GatewayRig` plus an in-test axum mock OAuth server
//! (device-code + token endpoints, PKCE authorize/token endpoints).
//!
//! Route coverage:
//! - GET    /api/providers/oauth                          (catalog shape, 7 providers, status cards)
//! - DELETE /api/providers/oauth/{provider_id}            (external hint, unknown provider, no-rows 409)
//! - POST   /api/providers/oauth/{provider_id}/start      (device-code + auth-code/PKCE sessions)
//! - POST   /api/providers/oauth/{provider_id}/submit     (PKCE code#state exchange, state guard)
//! - GET    /api/providers/oauth/{provider_id}/poll/{sid} (long-poll to approved; unknown 404)
//! - GET    /api/providers/oauth/nous/handoff             (neutral "none" record, since/wait contract)
//! - DELETE /api/providers/oauth/sessions/{session_id}    (cancel before approval → no tokens saved)
//!
//! Both flow types run end-to-end against the mock:
//! - device-code (nous): start → poller POSTs the token endpoint until approved → the access +
//!   refresh tokens land in the hermes-auth credential pool at `<RUSTY_HERMES_HOME>/auth.json`.
//! - auth-code+PKCE (anthropic): start → authorization_url with S256 challenge → submit `code#state`
//!   → token exchange against the mock's JSON token endpoint → pool row with source `hermes_pkce`.
//!
//! Hard acceptance criterion verified here: **no plaintext secret on disk** — after each flow,
//! every file under the isolated home is scanned and only `auth.json` may contain the token.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hermes_testkit::GatewayRig;
use serde_json::{Value, json};

// ─────────────── process-global env isolation (RUSTY_HERMES_HOME) ───────────────

/// Serializes the tests: `RUSTY_HERMES_HOME` is process-global and every test wants its own.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs `fut` with a fresh temp dir as `RUSTY_HERMES_HOME`.
async fn isolated<R>(fut: impl std::future::Future<Output = R>) -> R {
    let _guard = ENV_LOCK.lock().await;
    let tmp = tempfile::TempDir::new().expect("temp home dir");
    // Edition 2024: env mutation is unsafe (process-global, racy under parallel tests).
    unsafe { std::env::set_var("RUSTY_HERMES_HOME", tmp.path()) };
    let out = fut.await;
    unsafe { std::env::remove_var("RUSTY_HERMES_HOME") };
    drop(tmp);
    out
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// Distinctive tokens so the plaintext-on-disk scan cannot false-positive on other content.
const NOUS_ACCESS_TOKEN: &str = "nous-device-access-token-SECRETA1B2C3D4E5F6";
const NOUS_REFRESH_TOKEN: &str = "nous-device-refresh-token-SECRETG7H8I9J0K1L2";
const ANTHROPIC_ACCESS_TOKEN: &str = "anthropic-pkce-access-token-SECRET9Z8Y7X6W5V4U";

/// The auth store of the current test home.
fn auth_store_path() -> std::path::PathBuf {
    let home = std::env::var("RUSTY_HERMES_HOME").expect("home set by isolated()");
    std::path::PathBuf::from(home).join("auth.json")
}

/// Scans every file under the test home for `needle`; returns the relative paths that contain it.
fn files_containing(needle: &str) -> Vec<String> {
    let home = std::env::var("RUSTY_HERMES_HOME").expect("home set by isolated()");
    let root = std::path::PathBuf::from(&home);
    let mut out = Vec::new();
    fn walk(dir: &std::path::Path, root: &std::path::Path, needle: &str, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, needle, out);
            } else if let Ok(bytes) = std::fs::read(&path)
                && String::from_utf8_lossy(&bytes).contains(needle)
            {
                out.push(
                    path.strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    walk(&root, &root, needle, &mut out);
    out
}

// ─────────────── in-test mock OAuth server ──────────────────────────────────────────────

/// Mock state: per-device-code poll counters + the approval threshold (u32::MAX = never).
#[derive(Default)]
struct MockOauthState {
    token_polls: Mutex<HashMap<String, u32>>,
    approve_after: std::sync::atomic::AtomicU32,
}

impl MockOauthState {
    fn new() -> Self {
        let s = Self::default();
        s.approve_after
            .store(2, std::sync::atomic::Ordering::SeqCst); // pending, pending, success
        s
    }
}

/// Percent-decodes a form-encoded value (`+` = space, `%XX` bytes).
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit() =>
            {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'%'));
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a `application/x-www-form-urlencoded` body into key/value pairs (no extra deps).
fn parse_form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (url_decode(k), url_decode(v)))
        .collect()
}

/// POST /api/oauth/device/code — the Nous portal's device-code endpoint.
async fn mock_device_code(body: String) -> Response {
    let form = parse_form(&body);
    if form.get("client_id").map(|s| s.as_str()) != Some("hermes-cli") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unknown_client" })),
        )
            .into_response();
    }
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    Json(json!({
        "device_code": format!("dc-{n}"),
        "user_code": "ABCD-1234",
        "verification_uri_complete": "https://mock.local/activate?user_code=ABCD-1234",
        "expires_in": 900,
        "interval": 1
    }))
    .into_response()
}

/// POST /api/oauth/token — the device-grant token endpoint (authorization_pending until approved).
async fn mock_device_token(
    state: axum::extract::State<Arc<MockOauthState>>,
    body: String,
) -> Response {
    let form = parse_form(&body);
    if form.get("grant_type").map(|s| s.as_str())
        != Some("urn:ietf:params:oauth:grant-type:device_code")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type" })),
        )
            .into_response();
    }
    let device_code = form.get("device_code").cloned().unwrap_or_default();
    let polls = {
        let mut map = state.token_polls.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(device_code.clone()).or_insert(0) += 1;
        map[&device_code]
    };
    if polls
        < state
            .approve_after
            .load(std::sync::atomic::Ordering::SeqCst)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "authorization_pending" })),
        )
            .into_response();
    }
    Json(json!({
        "access_token": NOUS_ACCESS_TOKEN,
        "refresh_token": NOUS_REFRESH_TOKEN,
        "expires_in": 3600
    }))
    .into_response()
}

/// POST /v1/oauth/token — the Anthropic-style JSON token endpoint (auth-code + PKCE).
async fn mock_pkce_token(body: String) -> Response {
    let payload: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if payload.get("grant_type").and_then(Value::as_str) != Some("authorization_code")
        || payload
            .get("code_verifier")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_request" })),
        )
            .into_response();
    }
    Json(json!({
        "access_token": ANTHROPIC_ACCESS_TOKEN,
        "refresh_token": "anthropic-pkce-refresh-SECRET",
        "expires_in": 3600
    }))
    .into_response()
}

/// GET /oauth/authorize — recorded for completeness (the UI opens it; the API never fetches it).
async fn mock_authorize(_headers: HeaderMap) -> Response {
    Json(json!({ "ok": true })).into_response()
}

/// Starts the in-test OAuth mock on an ephemeral loopback port.
async fn start_mock_oauth() -> (String, Arc<MockOauthState>) {
    let state = Arc::new(MockOauthState::new());
    let app = Router::new()
        .route("/api/oauth/device/code", post(mock_device_code))
        .route(
            "/api/oauth/token",
            post(
                |s: axum::extract::State<Arc<MockOauthState>>, body: String| {
                    mock_device_token(s, body)
                },
            ),
        )
        .route("/v1/oauth/token", post(mock_pkce_token))
        .route("/oauth/authorize", get(mock_authorize))
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock binds");
    let port = listener.local_addr().expect("mock addr").port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    (format!("http://127.0.0.1:{port}"), state)
}

// ─────────────── device-code flow (nous) end-to-end ──────────────────────────────────────

/// start → poller approves against the mock → tokens land in the credential pool; a full-home
/// scan proves no plaintext secret anywhere else on disk.
#[tokio::test]
async fn device_code_flow_nous_end_to_end() -> Result<()> {
    isolated(async {
        let (mock_url, _state) = start_mock_oauth().await;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("oauth.nous.base_url", &mock_url)?;
        let http = client();
        let base = handle.base_url.clone();

        // Start the device-code flow.
        let v: Value = http
            .post(format!("{base}/api/providers/oauth/nous/start"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["flow"], "device_code", "{v}");
        assert_eq!(v["user_code"], "ABCD-1234", "{v}");
        let session_id = v["session_id"].as_str().context("session id")?.to_string();

        // Long-poll until the background poller approves (mock: pending, pending, success).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut status: String;
        loop {
            let v: Value = http
                .get(format!(
                    "{base}/api/providers/oauth/nous/poll/{session_id}?wait=5"
                ))
                .send()
                .await?
                .json()
                .await?;
            status = v["status"].as_str().context("status")?.to_string();
            if status != "pending" || tokio::time::Instant::now() > deadline {
                break;
            }
        }
        assert_eq!(status, "approved", "device flow must approve");

        // The tokens landed in the hermes-auth credential pool (WP-0.2 write boundary).
        let store_text = std::fs::read_to_string(auth_store_path()).expect("auth.json exists");
        let store: Value = serde_json::from_str(&store_text).context("auth.json parses")?;
        let nous_rows = store["credential_pool"]["nous"]
            .as_array()
            .context("nous pool rows")?;
        assert_eq!(nous_rows.len(), 1, "{store}");
        assert_eq!(nous_rows[0]["access_token"], NOUS_ACCESS_TOKEN);
        assert_eq!(nous_rows[0]["refresh_token"], NOUS_REFRESH_TOKEN);
        assert_eq!(nous_rows[0]["source"], "device_code");
        assert_eq!(nous_rows[0]["auth_type"], "oauth");

        // Hard criterion: no plaintext secret anywhere else on disk.
        let offenders = files_containing(NOUS_ACCESS_TOKEN);
        assert_eq!(offenders, vec!["auth.json".to_string()], "{offenders:?}");
        let offenders_rt = files_containing(NOUS_REFRESH_TOKEN);
        assert_eq!(
            offenders_rt,
            vec!["auth.json".to_string()],
            "{offenders_rt:?}"
        );

        // The catalog now reports nous as logged in with a refresh token.
        let v: Value = http
            .get(format!("{base}/api/providers/oauth"))
            .send()
            .await?
            .json()
            .await?;
        let providers = v["providers"].as_array().context("providers")?;
        let nous = providers
            .iter()
            .find(|p| p["id"] == "nous")
            .context("nous row")?;
        assert_eq!(nous["status"]["logged_in"], json!(true), "{nous}");
        assert_eq!(nous["status"]["source"], "device_code", "{nous}");
        assert_eq!(nous["status"]["has_refresh_token"], json!(true), "{nous}");

        // Disconnect removes the stored credentials (route 2 happy path).
        let resp = http
            .delete(format!("{base}/api/providers/oauth/nous"))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let v: Value = resp.json().await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        let store_text = std::fs::read_to_string(auth_store_path()).expect("auth.json exists");
        let store: Value = serde_json::from_str(&store_text).unwrap();
        assert!(
            !store["credential_pool"].get("nous").is_some()
                || store["credential_pool"]["nous"]
                    .as_array()
                    .map(Vec::is_empty)
                    == Some(true),
            "nous rows removed: {store}"
        );

        // A second disconnect with no stored rows → 409 (upstream semantics).
        let resp = http
            .delete(format!("{base}/api/providers/oauth/nous"))
            .send()
            .await?;
        assert_eq!(resp.status(), 409);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── auth-code + PKCE flow (anthropic) end-to-end ────────────────────────────

/// start → authorization_url with S256 challenge → submit `code#state` → token exchange → pool
/// row with source `hermes_pkce`; the state guard rejects a mismatched state.
#[tokio::test]
async fn pkce_flow_anthropic_end_to_end() -> Result<()> {
    isolated(async {
        let (mock_url, _state) = start_mock_oauth().await;
        let handle = GatewayRig::start().await?;
        handle.db.set_config(
            "oauth.anthropic.authorize_url",
            &format!("{mock_url}/oauth/authorize"),
        )?;
        handle.db.set_config(
            "oauth.anthropic.token_url",
            &format!("{mock_url}/v1/oauth/token"),
        )?;
        let http = client();
        let base = handle.base_url.clone();

        // Start the PKCE flow.
        let v: Value = http
            .post(format!("{base}/api/providers/oauth/anthropic/start"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["flow"], "auth_code_pkce", "{v}");
        let session_id = v["session_id"].as_str().context("session id")?.to_string();
        let authorization_url = v["authorization_url"]
            .as_str()
            .context("authorization url")?
            .to_string();
        assert!(authorization_url.contains("code_challenge="), "{v}");
        assert!(
            authorization_url.contains("code_challenge_method=S256"),
            "{v}"
        );

        // Extract the state from the query string (URL-safe base64 — no percent-encoding).
        let query = authorization_url.split('?').nth(1).context("query")?;
        let state = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("state="))
            .context("state param")?
            .to_string();
        assert!(!state.is_empty());

        // A mismatched state is rejected before any token request (CSRF guard).
        let resp = http
            .post(format!("{base}/api/providers/oauth/anthropic/submit"))
            .json(&json!({ "session_id": session_id, "code": "evil-code#wrong-state" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("State-Mismatch"),
            "{v}"
        );

        // Submit the real code#state → token exchange against the mock.
        let v: Value = http
            .post(format!("{base}/api/providers/oauth/anthropic/submit"))
            .json(&json!({ "session_id": session_id, "code": format!("mock-auth-code#{state}") }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(v["status"], "approved", "{v}");

        // Pool row with the PKCE source.
        let store_text = std::fs::read_to_string(auth_store_path()).expect("auth.json exists");
        let store: Value = serde_json::from_str(&store_text).context("auth.json parses")?;
        let rows = store["credential_pool"]["anthropic"]
            .as_array()
            .context("anthropic pool rows")?;
        assert_eq!(rows.len(), 1, "{store}");
        assert_eq!(rows[0]["access_token"], ANTHROPIC_ACCESS_TOKEN);
        assert_eq!(rows[0]["source"], "hermes_pkce");

        // No plaintext secret anywhere else on disk.
        let offenders = files_containing(ANTHROPIC_ACCESS_TOKEN);
        assert_eq!(offenders, vec!["auth.json".to_string()], "{offenders:?}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── cancel semantics (route 7) ──────────────────────────────────────────────

/// Cancelling a pending device session removes it from the registry and — with approval
/// disabled on the mock — guarantees no tokens are ever saved.
#[tokio::test]
async fn cancel_device_session_saves_nothing() -> Result<()> {
    isolated(async {
        let (mock_url, state) = start_mock_oauth().await;
        // Never approve: this session's polls stay pending forever.
        state
            .approve_after
            .store(u32::MAX, std::sync::atomic::Ordering::SeqCst);

        let handle = GatewayRig::start().await?;
        handle.db.set_config("oauth.nous.base_url", &mock_url)?;
        let http = client();
        let base = handle.base_url.clone();

        let v: Value = http
            .post(format!("{base}/api/providers/oauth/nous/start"))
            .send()
            .await?
            .json()
            .await?;
        let session_id = v["session_id"].as_str().context("session id")?.to_string();

        // Cancel immediately.
        let resp = http
            .delete(format!("{base}/api/providers/oauth/sessions/{session_id}"))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let v: Value = resp.json().await?;
        assert_eq!(v["ok"], json!(true), "{v}");

        // The session is gone from the registry.
        let resp = http
            .get(format!("{base}/api/providers/oauth/nous/poll/{session_id}"))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);

        // Give the poller a beat, then verify nothing was persisted.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        if auth_store_path().exists() {
            let store: Value =
                serde_json::from_str(&std::fs::read_to_string(auth_store_path()).unwrap()).unwrap();
            assert!(
                !store["credential_pool"].get("nous").is_some(),
                "cancelled session must not save tokens: {store}"
            );
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── route coverage for the remaining OAuth routes ──────────────────────────

/// Catalog shape (7 providers), external-provider rejections, unknown ids, handoff contract.
#[tokio::test]
async fn oauth_route_coverage() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // Route 1: catalog — all seven providers with their flow + status shape.
        let v: Value = http
            .get(format!("{base}/api/providers/oauth"))
            .send()
            .await?
            .json()
            .await?;
        let providers = v["providers"].as_array().context("providers")?;
        assert_eq!(providers.len(), 7, "{v}");
        let ids: Vec<&str> = providers.iter().filter_map(|p| p["id"].as_str()).collect();
        for expected in [
            "nous",
            "openai-codex",
            "qwen-oauth",
            "minimax-oauth",
            "xai-oauth",
            "anthropic",
            "claude-code",
        ] {
            assert!(ids.contains(&expected), "missing {expected}: {v}");
        }
        for p in providers {
            assert!(p["status"].get("logged_in").is_some(), "{p}");
            assert_eq!(p["status"]["logged_in"], json!(false), "fresh home: {p}");
        }

        // Route 2: external provider → 400 with the manual-disconnect hint.
        let resp = http
            .delete(format!("{base}/api/providers/oauth/qwen-oauth"))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("Vom Provider-CLI verwaltet"),
            "{v}"
        );

        // Route 2: unknown provider → 400 listing the available ids.
        let resp = http
            .delete(format!("{base}/api/providers/oauth/unknown-provider"))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"].as_str().context("error")?.contains("Verfügbar"),
            "{v}"
        );

        // Route 3: external provider start → 400 with the CLI command hint.
        let resp = http
            .post(format!("{base}/api/providers/oauth/qwen-oauth/start"))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("externes CLI"),
            "{v}"
        );

        // Route 3: unknown provider start → 400.
        let resp = http
            .post(format!("{base}/api/providers/oauth/ghost/start"))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);

        // Route 4: submit on a non-PKCE provider → 400 (upstream always rejects).
        let resp = http
            .post(format!("{base}/api/providers/oauth/nous/submit"))
            .json(&json!({ "session_id": "nope", "code": "x" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);

        // Route 5: unknown session → 404.
        let resp = http
            .get(format!(
                "{base}/api/providers/oauth/nous/poll/no-such-session"
            ))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);

        // Route 6: handoff — neutral "none" record with the long-poll contract.
        let v: Value = http
            .get(format!("{base}/api/providers/oauth/nous/handoff?wait=1"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["status"], "none", "{v}");

        // Route 7: unknown session cancel → ok:false (upstream returns a body, not an error).
        let v: Value = http
            .delete(format!(
                "{base}/api/providers/oauth/sessions/unknown-session"
            ))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(false), "{v}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
