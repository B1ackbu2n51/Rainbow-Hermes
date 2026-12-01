//! A-15e / A-15g / A-15h / A-16:
//! - Dynamic Command Registry REST endpoints (`GET /api/commands`, `POST /api/commands/execute`)
//! - Native Rust Plugin Invocation (`POST /api/plugins/native/invoke`)
//! - Operational Web Dashboard (`GET /dashboard`, `GET /api/dashboard/overview`)
//! - Deterministic Test Controller & Trend API (`POST /api/test-controller/run`, `GET /api/test-controller/trends`)

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hermes_agent::command_registry::CommandRegistry;
use hermes_agent::native_plugins::{disk_cleanup, security_guidance};
use hermes_agent::test_controller::{
    DEFAULT_SEED, EvaluationEngine, ExecutionMode, TestController, TestControllerConfig,
    TestDomain, TrendAnalysis,
};
use serde_json::{Value, json};

use crate::gateway_server::{AppState, GatewayServer};

/// Validates a Live Test Controller OpenAI-compatible endpoint URL.
/// Allows loopback `http://127.0.0.1` / `http://localhost` / `http://[::1]` and public `https://` hosts;
/// strictly blocks cloud metadata IPs/hostnames, private/link-local non-loopback IPs, and non-HTTP(S) schemes.
pub fn validate_live_endpoint_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("Ungültige Live-Endpoint-URL (leer oder Steuerzeichen).".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("Ungültige Live-Endpoint-URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Live-Endpoint-URL darf keine eingebetteten Zugangsdaten enthalten.".to_string());
    }
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "Live-Endpoint-Schema '{scheme}' nicht erlaubt (nur loopback http:// oder öffentliches https://)."
        ));
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "Live-Endpoint-URL benötigt einen Hostnamen.".to_string())?;
    let host_clean = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();

    if matches!(
        host_clean.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "metadata.aws.internal"
            | "metadata.azure.internal"
    ) || host_clean.ends_with(".metadata.google.internal")
        || host_clean.ends_with(".internal")
    {
        return Err(format!(
            "Cloud-Metadata-/interner Host '{host_clean}' ist für Live-Endpoints blockiert."
        ));
    }

    let is_loopback_host = if host_clean == "localhost" || host_clean == "localhost." {
        true
    } else if let Ok(ip) = host_clean.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    true
                } else {
                    let oct = v4.octets();
                    let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
                    if v4.is_link_local()
                        || v4.is_private()
                        || v4.is_unspecified()
                        || v4.is_broadcast()
                        || v4.is_multicast()
                        || is_cgnat
                    {
                        return Err(format!(
                            "Private/Link-Local/Metadata-IP '{v4}' ist für Live-Endpoints blockiert."
                        ));
                    }
                    false
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    true
                } else if let Some(v4) = v6.to_ipv4_mapped() {
                    if v4.is_loopback() {
                        true
                    } else {
                        let oct = v4.octets();
                        let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
                        if v4.is_link_local()
                            || v4.is_private()
                            || v4.is_unspecified()
                            || v4.is_broadcast()
                            || v4.is_multicast()
                            || is_cgnat
                        {
                            return Err(format!(
                                "IPv4-mapped private/metadata IP '{v6}' ist für Live-Endpoints blockiert."
                            ));
                        }
                        false
                    }
                } else {
                    let segs = v6.segments();
                    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
                    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
                    if v6.is_unspecified()
                        || v6.is_multicast()
                        || is_ula
                        || is_link_local
                    {
                        return Err(format!(
                            "Private/Link-Local/Metadata-IPv6 '{v6}' ist für Live-Endpoints blockiert."
                        ));
                    }
                    false
                }
            }
        }
    } else {
        false
    };

    if scheme == "http" && !is_loopback_host {
        return Err(format!(
            "Unverschlüsseltes http:// ist nur für Loopback (127.0.0.1/localhost) erlaubt, nicht für '{host_clean}'."
        ));
    }

    Ok(trimmed.to_string())
}

/// Resolves `<hermes_home>` consistently across gateway modules.
pub fn hermes_home() -> PathBuf {
    std::env::var("RUSTY_HERMES_HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var("LOCALAPPDATA")
                .ok()
                .map(|p| PathBuf::from(p).join("rusty-hermes"))
                .or_else(|| {
                    std::env::var("USERPROFILE")
                        .or_else(|_| std::env::var("HOME"))
                        .ok()
                        .map(|h| PathBuf::from(h).join(".hermes"))
                })
                .unwrap_or_else(|| PathBuf::from("."))
        })
}

/// Path to the persistent Test Controller JSONL trend log.
pub fn test_controller_history_path() -> PathBuf {
    hermes_home()
        .join("evals")
        .join("test-controller-history.jsonl")
}

/// Builds the live telemetry overview JSON shared by `GET /api/dashboard/overview`
/// and JSON-RPC `dashboard.overview`.
pub fn build_dashboard_overview(state: &AppState) -> Value {
    let db = state.db.current();
    let sessions_count = db.list_sessions().map(|s| s.len()).unwrap_or(0);

    let goals = db.list_goals(None).unwrap_or_default();
    let mut active_goals = 0usize;
    let mut completed_goals = 0usize;
    let mut blocked_goals = 0usize;
    for g in &goals {
        match g.status.as_str() {
            "completed" | "done" => completed_goals += 1,
            "blocked" | "failed" | "cancelled" => blocked_goals += 1,
            _ => active_goals += 1,
        }
    }
    let goals_summary = json!({
        "total": goals.len(),
        "active": active_goals,
        "completed": completed_goals,
        "blocked": blocked_goals,
    });

    let usage_summary = db
        .get_usage_analytics(30)
        .unwrap_or_else(|_| json!({ "total_tokens": 0, "sessions": sessions_count }));

    let platforms_count = state
        .platform_state
        .lock()
        .ok()
        .and_then(|ps| ps.runner.as_ref().map(|r| r.registered_platforms().len()))
        .unwrap_or(0);

    let plugin_dirs = GatewayServer::collect_plugin_dirs();
    let mut discovered_plugins = 2usize; // Built-in native Rust plugins: disk-cleanup + security-guidance
    for dir in &plugin_dirs {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && (p.join("plugin.yaml").is_file()
                        || p.join("plugin.yml").is_file()
                        || p.join("__init__.py").is_file())
                {
                    discovered_plugins += 1;
                }
            }
        }
    }

    let mcp_servers_count = crate::mcp::McpManager::load_config().mcp_servers.len();
    let registry = CommandRegistry::for_runtime(Some(&db), &plugin_dirs);
    let commands_count = registry.list().len();

    let history = EvaluationEngine::load_history(&test_controller_history_path());
    let test_controller_latest_trend = if let Some(last) = history.last() {
        let prev = &history[..history.len().saturating_sub(1)];
        let analysis = EvaluationEngine::compute_trends(prev, last);
        json!({
            "latest_run_id": last.run_id,
            "latest_score": last.composite_score,
            "passed": last.passed,
            "total": last.total,
            "timestamp_utc": last.timestamp_utc,
            "analysis": analysis,
        })
    } else {
        Value::Null
    };

    json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "health": "ok",
        "sessions_count": sessions_count,
        "goals_summary": goals_summary,
        "usage_summary": usage_summary,
        "platforms_count": platforms_count,
        "plugins_count": discovered_plugins,
        "mcp_servers_count": mcp_servers_count,
        "commands_count": commands_count,
        "i18n_languages": crate::i18n::supported_languages(),
        "test_controller_latest_trend": test_controller_latest_trend,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    })
}

/// Runs the deterministic [`TestController`] from JSON parameters (shared by HTTP & RPC).
pub async fn run_test_controller_from_params(params: &Value) -> Value {
    let seed = params
        .get("seed")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_SEED);
    let verify_repro = params
        .get("verify_repro")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let case_filter = params
        .get("case_filter")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let explicit_model_version = params
        .get("model_version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let is_live = params
        .get("live")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let (mode, model_version) = if is_live {
        let Some(raw_endpoint) = params
            .get("endpoint")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return json!({
                "ok": false,
                "error": "live=true erfordert ein nicht-leeres 'endpoint'-Feld.",
            });
        };
        let endpoint = match validate_live_endpoint_url(raw_endpoint) {
            Ok(valid) => valid,
            Err(err) => {
                return json!({
                    "ok": false,
                    "error": err,
                });
            }
        };
        let Some(model) = params
            .get("model")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            return json!({
                "ok": false,
                "error": "live=true erfordert ein nicht-leeres 'model'-Feld.",
            });
        };
        let api_key = params
            .get("api_key")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let timeout_secs = params
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(60)
            .clamp(5, 600);
        let mv = explicit_model_version.unwrap_or_else(|| model.clone());
        (
            ExecutionMode::Live {
                endpoint,
                model,
                api_key,
                timeout_secs,
            },
            mv,
        )
    } else {
        let mv = explicit_model_version
            .unwrap_or_else(|| format!("rainbow-hermes-{}", env!("CARGO_PKG_VERSION")));
        (ExecutionMode::Deterministic, mv)
    };

    let domains: Vec<TestDomain> = match params.get("domains").and_then(|v| v.as_array()) {
        Some(arr) if !arr.is_empty() => {
            let mut parsed = Vec::new();
            for item in arr {
                let Some(raw) = item.as_str() else {
                    return json!({
                        "ok": false,
                        "error": "domains muss eine Liste von Domain-Namen sein (soul, agents, security, memory, agent, multi_agent).",
                    });
                };
                match TestDomain::from_str_lossy(raw) {
                    Some(d) => {
                        if !parsed.contains(&d) {
                            parsed.push(d);
                        }
                    }
                    None => {
                        return json!({
                            "ok": false,
                            "error": format!("Unbekannte Test-Domain '{raw}'."),
                        });
                    }
                }
            }
            parsed
        }
        _ => TestDomain::ALL.to_vec(),
    };

    let history_path = test_controller_history_path();
    let cfg = TestControllerConfig {
        seed,
        model_version,
        domains,
        case_filter,
        history_path: Some(history_path),
        mode,
    };

    let mut report = TestController::run(&cfg).await;
    if verify_repro {
        let repro_check = TestController::verify_reproducibility(&cfg).await;
        report.reproducibility_verified = Some(repro_check.verified);
    }

    let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ok".to_string(), Value::Bool(true));
    }
    val
}

/// Loads persisted Test Controller history and computes [`TrendAnalysis`] (shared by HTTP & RPC).
pub fn load_test_controller_trends() -> Value {
    let path = test_controller_history_path();
    let history = EvaluationEngine::load_history(&path);
    let trend = if let Some(last) = history.last() {
        let prev = &history[..history.len().saturating_sub(1)];
        EvaluationEngine::compute_trends(prev, last)
    } else {
        TrendAnalysis {
            runs_analyzed: 0,
            latest_score: 0.0,
            moving_avg_score: 0.0,
            score_delta_vs_prev: 0.0,
            flakiness_index: 0.0,
            per_domain_delta: BTreeMap::new(),
        }
    };
    let recent_start = history.len().saturating_sub(50);
    let recent_points = &history[recent_start..];
    json!({
        "ok": true,
        "history_path": path.to_string_lossy(),
        "total_runs": history.len(),
        "trend": trend,
        "points": recent_points,
    })
}

// ─────────────── HTTP Handlers ───────────────

/// `GET /api/commands` — returns the dynamic runtime slash command registry.
pub async fn commands_list_handler(State(state): State<AppState>) -> Json<Value> {
    let db = state.db.current();
    let plugin_dirs = GatewayServer::collect_plugin_dirs();
    let registry = CommandRegistry::for_runtime(Some(&db), &plugin_dirs);
    let mut val = registry.to_json();
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ok".to_string(), Value::Bool(true));
    }
    Json(val)
}

/// `POST /api/commands/execute` — safely executes read-only/native built-in slash commands
/// (`/disk-cleanup`, `/security-guidance`, `/help`, `/status`).
pub async fn commands_execute_handler(
    State(state): State<AppState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let raw_cmd = body
        .get("command")
        .or_else(|| body.get("input"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if raw_cmd.is_empty() {
        return Json(json!({ "ok": false, "error": "command erforderlich" }));
    }

    let mut tokens: Vec<String> = raw_cmd.split_whitespace().map(str::to_string).collect();
    let cmd_token = tokens.remove(0);
    if let Some(extra_args) = body.get("args").and_then(|v| v.as_array()) {
        for a in extra_args {
            if let Some(s) = a.as_str() {
                tokens.push(s.to_string());
            }
        }
    }
    let norm = cmd_token
        .trim()
        .trim_start_matches('/')
        .to_ascii_lowercase();
    let arg_refs: Vec<&str> = tokens.iter().map(String::as_str).collect();

    match norm.as_str() {
        "disk-cleanup" | "disk_cleanup" | "security-guidance" | "security_guidance" => {
            let home = hermes_home();
            let output = CommandRegistry::execute_native_command(&norm, &arg_refs, &home)
                .unwrap_or_default();
            Json(json!({
                "ok": true,
                "command": format!("/{norm}"),
                "output": output,
            }))
        }
        "help" => {
            let db = state.db.current();
            let plugin_dirs = GatewayServer::collect_plugin_dirs();
            let reg = CommandRegistry::for_runtime(Some(&db), &plugin_dirs);
            let lines: Vec<String> = reg
                .list()
                .into_iter()
                .map(|c| format!("/{} — {} ({})", c.name, c.description, c.usage))
                .collect();
            Json(json!({
                "ok": true,
                "command": "/help",
                "count": lines.len(),
                "output": lines.join("\n"),
            }))
        }
        "status" => {
            let overview = build_dashboard_overview(&state);
            Json(json!({
                "ok": true,
                "command": "/status",
                "output": format!(
                    "Rainbow Hermes v{} — Health: {}, Sessions: {}, Commands: {}",
                    overview["version"].as_str().unwrap_or("?"),
                    overview["health"].as_str().unwrap_or("ok"),
                    overview["sessions_count"],
                    overview["commands_count"],
                ),
                "status": overview,
            }))
        }
        _ => Json(json!({
            "ok": false,
            "error": format!("Befehl '/{norm}' wird nicht über /api/commands/execute unterstützt (erlaubt: /disk-cleanup, /security-guidance, /help, /status)."),
        })),
    }
}

/// `GET /api/dashboard/overview` — live telemetry JSON for the operational web dashboard.
pub async fn dashboard_overview_handler(State(state): State<AppState>) -> Json<Value> {
    Json(build_dashboard_overview(&state))
}

/// `GET /dashboard` — self-contained UTF-8 HTML operational dashboard page (strict CSP, zero inline scripts).
pub async fn dashboard_html_handler() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        DASHBOARD_HTML,
    )
        .into_response()
}

/// `GET /dashboard.js` — externalized JavaScript bundle for `/dashboard` (enables strict `script-src 'self'`).
pub async fn dashboard_js_handler() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        DASHBOARD_JS,
    )
        .into_response()
}

/// `POST /api/test-controller/run` — runs deterministic Test Controller & appends JSONL history.
pub async fn test_controller_run_handler(
    Json(body): Json<Value>,
) -> Json<Value> {
    Json(run_test_controller_from_params(&body).await)
}

/// `GET /api/test-controller/trends` — returns Test Controller trend analysis & recent points.
pub async fn test_controller_trends_handler() -> Json<Value> {
    Json(load_test_controller_trends())
}

/// `POST /api/plugins/native/invoke` — safely invokes native Rust plugins (`disk-cleanup`, `security-guidance`).
pub async fn native_plugin_invoke_handler(Json(body): Json<Value>) -> Json<Value> {
    let plugin = body
        .get("plugin")
        .or_else(|| body.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let mut args: Vec<String> = Vec::new();
    if let Some(action) = body
        .get("action")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push(action.to_string());
    }
    if let Some(arr) = body.get("args").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                args.push(s.to_string());
            }
        }
    }

    match plugin.as_str() {
        "disk-cleanup" | "disk_cleanup" => {
            let home = hermes_home();
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = disk_cleanup::execute_slash_command(&arg_refs, &home);
            Json(json!({
                "ok": true,
                "plugin": "disk-cleanup",
                "output": output,
            }))
        }
        "security-guidance" | "security_guidance" => {
            if let Some(content) = body.get("content").and_then(|v| v.as_str()) {
                let file_hint = body.get("file_hint").and_then(|v| v.as_str());
                let advisories = security_guidance::scan_content_for_advisories(content, file_hint);
                let output = if advisories.is_empty() {
                    "No security advisories detected.".to_string()
                } else {
                    advisories
                        .iter()
                        .map(|a| format!("[{}] {}: {}", a.severity, a.rule_id, a.title))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                return Json(json!({
                    "ok": true,
                    "plugin": "security-guidance",
                    "advisories_count": advisories.len(),
                    "advisories": advisories,
                    "output": output,
                }));
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = security_guidance::execute_slash_command(&arg_refs);
            Json(json!({
                "ok": true,
                "plugin": "security-guidance",
                "output": output,
            }))
        }
        other => Json(json!({
            "ok": false,
            "error": format!("Unbekanntes natives Plugin '{other}' (erlaubt: disk-cleanup, security-guidance)."),
        })),
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/dashboard", get(dashboard_html_handler))
        .route("/api/dashboard/overview", get(dashboard_overview_handler))
        .route("/api/commands", get(commands_list_handler))
        .route("/api/commands/execute", post(commands_execute_handler))
        .route("/api/test-controller/run", post(test_controller_run_handler))
        .route(
            "/api/test-controller/trends",
            get(test_controller_trends_handler),
        )
        .route(
            "/api/plugins/native/invoke",
            post(native_plugin_invoke_handler),
        )
}

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Rainbow Hermes — Operational Dashboard</title>
<style>
  :root { color-scheme: dark; --bg: #0f1117; --card: #181c26; --border: #2a3142; --fg: #e7ecf5; --muted: #98a2b3; --accent: #7c5cff; --ok: #22c55e; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.5; }
  header { display: flex; justify-content: space-between; align-items: center; padding: 1rem 1.5rem; border-bottom: 1px solid var(--border); background: var(--card); }
  header h1 { margin: 0; font-size: 1.15rem; }
  header a { color: #fff; background: var(--accent); text-decoration: none; padding: 0.45rem 0.9rem; border-radius: 6px; font-size: 0.9rem; }
  main { max-width: 1120px; margin: 1.5rem auto; padding: 0 1.25rem; display: grid; gap: 1rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 0.85rem; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; }
  .label { font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .value { font-size: 1.5rem; font-weight: 700; margin-top: 0.25rem; }
  .ok { color: var(--ok); }
  button { background: var(--accent); color: #fff; border: 0; border-radius: 6px; padding: 0.5rem 0.9rem; cursor: pointer; font-weight: 600; }
  button:disabled { opacity: 0.6; cursor: wait; }
  pre { background: #0b0d12; border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem; overflow: auto; font-size: 0.82rem; max-height: 260px; }
  .row { display: flex; gap: 0.6rem; flex-wrap: wrap; align-items: center; }
</style>
</head>
<body>
<header>
  <h1>Rainbow Hermes — Operational Dashboard</h1>
  <div class="row">
    <button id="refreshBtn" type="button">Aktualisieren</button>
    <a href="/">Zur vollständigen Web-App</a>
  </div>
</header>
<main id="dashboard-root" data-overview-url="/api/dashboard/overview" data-trends-url="/api/test-controller/trends" data-tc-run-url="/api/test-controller/run" data-native-invoke-url="/api/plugins/native/invoke">
  <section class="grid" id="metrics">
    <div class="card"><div class="label">Systemzustand</div><div class="value ok" id="m-health">…</div></div>
    <div class="card"><div class="label">Version</div><div class="value" id="m-version">…</div></div>
    <div class="card"><div class="label">Aktive Sessions</div><div class="value" id="m-sessions">…</div></div>
    <div class="card"><div class="label">Slash-Befehle</div><div class="value" id="m-commands">…</div></div>
    <div class="card"><div class="label">Plugins</div><div class="value" id="m-plugins">…</div></div>
    <div class="card"><div class="label">MCP-Server</div><div class="value" id="m-mcp">…</div></div>
  </section>

  <section class="card">
    <div class="row" style="justify-content: space-between; margin-bottom: 0.5rem;">
      <strong>Test-Controller &amp; Qualitätstrends</strong>
      <button id="runTcBtn" type="button">Test-Controller ausführen</button>
    </div>
    <div id="tc-summary" class="label">Noch nicht geladen…</div>
    <pre id="tc-output">{}</pre>
  </section>

  <section class="card">
    <div class="row" style="justify-content: space-between; margin-bottom: 0.5rem;">
      <strong>Native Rust Plugins</strong>
      <div class="row">
        <button id="btnCleanup" type="button">/disk-cleanup status</button>
        <button id="btnSecRules" type="button">/security-guidance rules</button>
      </div>
    </div>
    <pre id="plugin-output">Bereit.</pre>
  </section>
</main>
<script src="/dashboard.js"></script>
</body>
</html>
"#;

const DASHBOARD_JS: &str = r#"const root = document.getElementById('dashboard-root');
const OVERVIEW_URL = (root && root.dataset.overviewUrl) || '/api/dashboard/overview';
const TRENDS_URL = (root && root.dataset.trendsUrl) || '/api/test-controller/trends';
const TC_RUN_URL = (root && root.dataset.tcRunUrl) || '/api/test-controller/run';
const NATIVE_INVOKE_URL = (root && root.dataset.nativeInvokeUrl) || '/api/plugins/native/invoke';

async function loadOverview() {
  const res = await fetch(OVERVIEW_URL);
  const data = await res.json();
  document.getElementById('m-health').textContent = data.health || 'unknown';
  document.getElementById('m-version').textContent = data.version || '-';
  document.getElementById('m-sessions').textContent = String(data.sessions_count ?? 0);
  document.getElementById('m-commands').textContent = String(data.commands_count ?? 0);
  document.getElementById('m-plugins').textContent = String(data.plugins_count ?? 0);
  document.getElementById('m-mcp').textContent = String(data.mcp_servers_count ?? 0);
  const tr = await (await fetch(TRENDS_URL)).json();
  document.getElementById('tc-summary').textContent =
    'Läufe: ' + (tr.total_runs ?? 0) + ' | Letzter Score: ' + ((tr.trend && tr.trend.latest_score != null) ? tr.trend.latest_score.toFixed(1) + '%' : '-');
  document.getElementById('tc-output').textContent = JSON.stringify(tr, null, 2);
}
async function runTestController() {
  const btn = document.getElementById('runTcBtn');
  btn.disabled = true;
  try {
    const res = await fetch(TC_RUN_URL, { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({}) });
    const data = await res.json();
    document.getElementById('tc-output').textContent = JSON.stringify(data, null, 2);
    await loadOverview();
  } finally { btn.disabled = false; }
}
async function invokeNative(plugin, action) {
  const res = await fetch(NATIVE_INVOKE_URL, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ plugin, action })
  });
  const data = await res.json();
  document.getElementById('plugin-output').textContent = data.output || JSON.stringify(data, null, 2);
}
document.getElementById('refreshBtn').addEventListener('click', loadOverview);
document.getElementById('runTcBtn').addEventListener('click', runTestController);
document.getElementById('btnCleanup').addEventListener('click', () => invokeNative('disk-cleanup', 'status'));
document.getElementById('btnSecRules').addEventListener('click', () => invokeNative('security-guidance', 'rules'));
loadOverview().catch(err => { document.getElementById('tc-output').textContent = String(err); });
"#;
