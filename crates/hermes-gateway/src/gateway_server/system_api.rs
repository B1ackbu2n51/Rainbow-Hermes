use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use super::types::ConfigSetRequest;

/// Offizieller SHA-256-Hash des Python-3.14.11-Windows-64-Bit-Installers (`python-3.14.11-amd64.exe`).
/// Audit-S6 / v0.5.19: Vereinheitlicht mit `hermes-installer` auf Python 3.14.11 (vollständige
/// `cp314`-Wheel-Abdeckung für `onnxruntime`/`faster-whisper`/`piper-tts`; Fail-Closed-Integritätsprüfung).
pub(crate) const PYTHON_31411_AMD64_SHA256: &str =
    "6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae";

/// Erzeugt das gehärtete PowerShell-Skript für den Windows-Python-Fallback-Installer:
/// isoliertes eindeutiges Temp-Verzeichnis, zwingender SHA-256-Pin (`PYTHON_31411_AMD64_SHA256`),
/// Windows-Authenticode-Signaturprüfung (Python Software Foundation) und Aufräumen im `finally`-Block.
pub(crate) fn build_verified_python_install_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; \
         [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
         $dir = Join-Path $env:TEMP ('hermes-py-' + [Guid]::NewGuid().ToString('N')); \
         New-Item -ItemType Directory -Path $dir -Force | Out-Null; \
         try {{ \
           $exe = Join-Path $dir 'python-3.14.11-amd64.exe'; \
           Invoke-WebRequest -UseBasicParsing -Uri 'https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe' -OutFile $exe; \
           $got = (Get-FileHash -Path $exe -Algorithm SHA256).Hash.ToLowerInvariant(); \
           if ($got -ne '{sha256}') {{ throw ('SHA-256 mismatch: ' + $got) }}; \
           $sig = Get-AuthenticodeSignature -FilePath $exe; \
           if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ne 'Python Software Foundation') {{ \
             throw ('Authenticode verification failed: ' + $sig.Status) \
           }}; \
           Start-Process -FilePath $exe -ArgumentList '/quiet InstallAllUsers=0 PrependPath=1 Include_test=0 Include_pip=1' -Wait; \
         }} finally {{ \
           Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue \
         }}",
        sha256 = PYTHON_31411_AMD64_SHA256
    )
}

fn resolve_system_powershell_exe() -> std::path::PathBuf {
    if cfg!(windows) {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let candidate = std::path::PathBuf::from(sys_root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if candidate.is_file() {
            return candidate;
        }
        std::path::PathBuf::from("powershell.exe")
    } else {
        std::path::PathBuf::from("powershell")
    }
}

impl AppState {
    /// Sicherheitskritische Konfigurationsschlüssel, die weder über HTTP (`POST /api/config`)
    /// noch über WebSocket-RPC (`config.set`) überschrieben werden dürfen.
    pub fn is_http_blocked_config_key(key: &str) -> bool {
        let lower = key.trim().to_ascii_lowercase();
        lower.starts_with("gateway.")
            || lower.starts_with("update.")
            || lower.starts_with("updates.")
            || lower.starts_with("mcp.server.")
            || lower.starts_with("mcp.security.")
            || lower.starts_with("mcp.command_sha256.")
            || lower.starts_with("plugins.sandbox.")
            || lower.starts_with("tts.providers.")
            || lower.starts_with("stt.providers.")
            || lower.starts_with("shell_hooks")
            || lower.starts_with("security.untrusted_stage2.")
            || lower.starts_with("security.prompt_guard.")
            || matches!(
                lower.as_str(),
                "local_runtime.command"
                    | "permissions.disable_default_blocked_paths"
                    | "permissions.sandbox_backend"
                    | "permissions.sandbox_mode"
                    | "permissions.sandbox_image"
                    | "permissions.sandbox_allow_network"
                    | "permissions.sandbox_require_network_isolation"
                    | "permissions.sandbox_workspace_readonly"
                    | "permissions.windows_restricted_token"
                    | "permissions.windows_low_integrity"
                    | "browser.chrome_path"
                    | "browser.command"
                    | "terminal.ssh_command"
                    | "terminal.cwd"
                    | "terminal.workspace_dirs"
                    | "terminal.sandbox_writable_dirs"
                    | "terminal.sandbox_always_mount_dir"
                    | "terminal.sandbox_always_mount_mode"
                    | "sessions.export_dir"
                    | "artifacts.registered_paths"
                    | "python.executable"
                    | "platforms.python"
                    | "debug.block_external_upload"
                    | "security.master_key"
                    | "security.yolo_mode"
                    | "security.yolo"
                    | "security.encrypt_secrets"
                    | "security.allow_private_urls"
                    | "security.profile"
                    | "security.allow_auto_computer_use"
                    | "security.allow_auto_remote_exec"
                    | "security.allow_auto_windows_os_shell"
                    | "security.allow_session_live_lease"
                    | "security.inherit_parent_live_lease_session"
                    | "security.live_lease_require_shell_approval"
                    | "security.subagent_deny_mutating"
                    | "security.untrusted_stage2"
                    | "security.prompt_guard"
                    | "vault.locked"
                    | "vault.passphrase_hash"
                    | "plugins.roots"
                    | "plugins.trusted"
                    | "mcp.command_allowlist"
                    | "mcp.allowlist_mode"
                    | "mcp.sandbox_backend"
                    | "mcp.sandbox_image"
                    | "mcp.allow_network"
                    | "mcp.network_isolation"
                    | "mcp.allow_private_urls"
            )
    }
}

impl GatewayServer {
    /// Sanitizes an optional `?redirect=` query parameter for `/api/auth/bootstrap`.
    /// Accepts ONLY a single-leading-slash relative path (e.g. `"/"`, `"/?win=quick"`);
    /// strictly rejects protocol-relative `"//..."`, schemes `"://"`, backslashes `\`,
    /// or control characters — falling back to `"/"`.
    pub fn sanitize_bootstrap_redirect(raw: Option<&str>) -> String {
        let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return "/".to_string();
        };
        if !candidate.starts_with('/')
            || candidate.starts_with("//")
            || candidate.starts_with("/\\")
            || candidate.contains("://")
            || candidate.contains('\\')
            || candidate.chars().any(|c| c.is_control())
        {
            return "/".to_string();
        }
        candidate.to_string()
    }

    /// Zero-Trust Desktop Bootstrap: tauscht `?token=` gegen ein `HttpOnly; SameSite=Strict`-Cookie ein
    /// und leitet auf das validierte relative Ziel (`?redirect=...`, Default `/`) weiter,
    /// sodass das Token nie im WebView-JS/localStorage liegen muss.
    pub(super) async fn auth_bootstrap_handler(
        State(state): State<AppState>,
        Query(q): Query<std::collections::HashMap<String, String>>,
    ) -> axum::response::Response {
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;

        let got = q.get("token").map(String::as_str).unwrap_or("");
        if state.has_undecryptable_auth_secret() || got.is_empty() || !state.verify_api_token(got) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "Unauthorized: invalid bootstrap token" })),
            )
                .into_response();
        }
        let safe_redirect = Self::sanitize_bootstrap_redirect(q.get("redirect").map(String::as_str));
        let location_val = HeaderValue::from_str(&safe_redirect)
            .unwrap_or_else(|_| HeaderValue::from_static("/"));
        let effective = state.effective_api_token();
        let mut resp = axum::response::Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, location_val)
            .header(header::REFERRER_POLICY, "no-referrer")
            .body(axum::body::Body::empty())
            .unwrap_or_else(|_| StatusCode::FOUND.into_response());
        let cookie_val = if state.active_auth_mode() == "session" {
            state.issue_session_token(86400).or(effective)
        } else {
            effective
        };
        if let Some(tok) = cookie_val.as_deref()
            && let Ok(cookie) = HeaderValue::from_str(&format!(
                "hermes_session={tok}; HttpOnly; SameSite=Strict; Path=/"
            ))
        {
            resp.headers_mut().insert(header::SET_COOKIE, cookie);
        }
        resp
    }

    /// `POST /api/auth/login` — authentifiziert per `{token}` oder `{username, password}` und setzt ein `HttpOnly; SameSite=Strict`-Cookie.
    pub(super) async fn auth_login_handler(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> axum::response::Response {
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;

        let mode = state.active_auth_mode();
        if state.has_undecryptable_auth_secret() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "Unauthorized: auth secret cannot be decrypted", "mode": mode })),
            )
                .into_response();
        }
        let req_token = body["token"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let body_creds = match (body["username"].as_str(), body["password"].as_str()) {
            (Some(u), Some(p)) if !u.trim().is_empty() && !p.is_empty() => {
                Some((u.trim().to_string(), p.to_string()))
            }
            _ => None,
        };
        let header_creds = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(AppState::parse_basic_auth_header);

        let token_ok = req_token.is_some_and(|got| state.verify_api_token(got));
        let basic_ok = body_creds
            .or(header_creds)
            .is_some_and(|(u, p)| state.verify_basic_credentials(&u, &p));

        if !(token_ok || basic_ok) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "Unauthorized: invalid credentials", "mode": mode })),
            )
                .into_response();
        }

        let cookie_val = if matches!(mode.as_str(), "session" | "basic") {
            state
                .issue_session_token(86400)
                .or_else(|| state.effective_api_token())
        } else {
            state
                .effective_api_token()
                .or_else(|| state.issue_session_token(86400))
        };

        let mut resp = Json(json!({
            "ok": true,
            "mode": mode,
            "authenticated": true,
        }))
        .into_response();
        if let Some(val) = cookie_val.as_deref()
            && let Ok(cookie) = HeaderValue::from_str(&format!(
                "hermes_session={val}; HttpOnly; SameSite=Strict; Path=/"
            ))
        {
            resp.headers_mut().insert(header::SET_COOKIE, cookie);
        }
        resp
    }

    /// WP-4.4: Portal-Status (`GET /api/portal`) — prüft Nous-OAuth/NOUS_API_KEY und fragt bei
    /// aktiven Credentials das Subscription-/Quota-Endpoint kurzlebig ab (mit lokalem Fallback).
    pub(super) async fn portal_status_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let provider = configs.get("model.provider").cloned().unwrap_or_default();
        let portal_url = configs
            .get("portal.base_url")
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "https://portal.nousresearch.com".to_string());
        let default_inf = configs
            .get("portal.inference_url")
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "https://inference-api.nousresearch.com/v1".to_string());

        let token = hermes_auth::load_pool("nous")
            .ok()
            .and_then(|pool| {
                pool.current()
                    .or_else(|| pool.entries().first())
                    .map(|c| c.runtime_api_key().to_string())
            })
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                configs
                    .get("NOUS_API_KEY")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
            })
            .or_else(|| {
                std::env::var("NOUS_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });

        let Some(tok) = token else {
            return Json(json!({
                "logged_in": false,
                "portal_url": portal_url,
                "inference_url": "",
                "provider": provider,
                "free_tier": false,
                "account_tier": null,
                "subscription_url": format!("{}/manage-subscription", portal_url.trim_end_matches('/')),
                "features": []
            }));
        };

        let mut inference_url = default_inf;
        let mut free_tier = false;
        let mut account_tier = json!("connected");
        let mut features = json!(["web_search", "image_generate", "tts", "cloud_browser", "modal"]);
        let mut quota = serde_json::Value::Null;

        if let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            && let Ok(resp) = client
                .get(format!("{}/api/subscription", portal_url.trim_end_matches('/')))
                .bearer_auth(&tok)
                .send()
                .await
            && resp.status().is_success()
            && let Ok(v) = resp.json::<serde_json::Value>().await
        {
            if let Some(u) = v["inference_url"].as_str().filter(|s| !s.trim().is_empty()) {
                inference_url = u.to_string();
            }
            if let Some(ft) = v["free_tier"].as_bool() {
                free_tier = ft;
            }
            if !v["account_tier"].is_null() {
                account_tier = v["account_tier"].clone();
            }
            if v["features"].is_array() {
                features = v["features"].clone();
            }
            if !v["quota"].is_null() {
                quota = v["quota"].clone();
            }
        }

        Json(json!({
            "logged_in": true,
            "portal_url": portal_url,
            "inference_url": inference_url,
            "provider": provider,
            "free_tier": free_tier,
            "account_tier": account_tier,
            "quota": quota,
            "subscription_url": format!("{}/manage-subscription", portal_url.trim_end_matches('/')),
            "features": features
        }))
    }

    pub(super) async fn status_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let session_count = state.db.list_sessions().map(|s| s.len()).unwrap_or(0);
        let integrity = state.db.check_integrity().unwrap_or_else(|e| e.to_string());
        // Phase 4 / Hot-Swap: Aktives Profil aus aktueller Profil-DB lesen
        let active_profile = state.db.current().profile_name();
        let configs = state.db.get_all_configs().unwrap_or_default();
        let bool_flag = |k: &str, def: bool| -> bool {
            configs
                .get(k)
                .map(|v| v != "false" && v != "0")
                .unwrap_or(def)
        };
        let webaccess_port: u16 = configs
            .get("webaccess.port")
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(8809);
        let webaccess_pin_configured = configs
            .get("webaccess.pin")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        Json(json!({
            "status": "healthy",
            "version": concat!(env!("CARGO_PKG_VERSION"), "-rust"),
            "backend": "rusty-hermes-core",
            "active_sessions": session_count,
            "db_integrity": integrity,
            "active_profile": active_profile,
            "desktop_repo_scan_enabled": bool_flag("desktop.repo_scan_enabled", true),
            "gateway_auto_restart": bool_flag("gateway.auto_restart", false),
            "gateway_remote_sync": bool_flag("gateway.remote_sync", false),
            "webaccess": {
                "enabled": bool_flag("webaccess.enabled", false),
                "port": webaccess_port,
                "pin_configured": webaccess_pin_configured
            }
        }))
    }


    /// GET /api/lm-monitor — aktueller Snapshot des Nutzungs-Centers (GPU, tok/s, Modelle, System).
    pub(super) async fn lm_monitor_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let mut snap = state
            .lm_monitor
            .snapshot
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| json!({ "error": "Snapshot gesperrt" }));
        let sys = tokio::task::spawn_blocking(lm_monitor::sample_system_metrics)
            .await
            .unwrap_or_else(|_| json!({}));
        if let Some(obj) = snap.as_object_mut() {
            obj.insert("system".to_string(), sys.clone());
        }
        Json(json!({ "ok": true, "monitor": snap, "system": sys }))
    }

    /// GET /api/lm-monitor/history?window=1h — Langzeit-Trafficbuch + Perzentile (LM Monitor v2.1.0).
    pub(super) async fn lm_monitor_history_handler(
        State(state): State<AppState>,
        axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    ) -> Json<serde_json::Value> {
        let window = q.get("window").map(String::as_str).unwrap_or("24h");
        let mut hist = state.lm_monitor.book.history(window);
        if let Some(obj) = hist.as_object_mut() {
            obj.insert("ok".to_string(), json!(true));
        }
        Json(hist)
    }

    /// GET /api/lm-monitor/backends — parallele Erreichbarkeit & geladene Modelle lokaler Backends.
    pub(super) async fn lm_monitor_backends_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let base = state
            .lm_monitor
            .snapshot
            .lock()
            .ok()
            .and_then(|s| s.get("base_url").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_else(|| "http://127.0.0.1:1234".to_string());
        let backends = lm_monitor_book::probe_backends(&base).await;
        Json(json!({ "ok": true, "backends": backends }))
    }

    /// POST /api/lm-monitor/bench — führt einen 128-Token Streaming-Benchmark auf einem Backend aus.
    pub(super) async fn lm_monitor_bench_handler(
        State(state): State<AppState>,
        Json(body): Json<serde_json::Value>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        let default_base = state
            .lm_monitor
            .snapshot
            .lock()
            .ok()
            .and_then(|s| s.get("base_url").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_else(|| "http://127.0.0.1:1234".to_string());
        let url = body
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_base);
        let model = body.get("model").and_then(|v| v.as_str());
        let max_tokens = body.get("max_tokens").and_then(|v| v.as_u64()).unwrap_or(128) as u32;
        let prompt = body.get("prompt").and_then(|v| v.as_str());
        let temperature = body.get("temperature").and_then(|v| v.as_f64());
        let reasoning_effort = body.get("reasoning_effort").and_then(|v| v.as_str());
        match lm_monitor_book::run_benchmark_with_reasoning(
            url,
            model,
            max_tokens,
            prompt,
            temperature,
            reasoning_effort,
            &state.lm_monitor.book,
        )
        .await
        {
            Ok(res) => {
                let recent = state.lm_monitor.book.recent(50);
                if let Ok(mut snap) = state.lm_monitor.snapshot.lock() {
                    if let Some(t) = res.get("tps").and_then(|v| v.as_f64()) {
                        snap["current_tps"] = json!(t);
                    }
                    snap["last_run"] = res.clone();
                    snap["requests"] = json!(recent);
                }
                (axum::http::StatusCode::OK, Json(res))
            }
            Err(e) => (
                axum::http::StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": e })),
            ),
        }
    }

    /// POST /api/lm-monitor/clear — leert den persistierten Request-Verlauf.
    pub(super) async fn lm_monitor_clear_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        state.lm_monitor.book.clear();
        if let Ok(mut snap) = state.lm_monitor.snapshot.lock() {
            snap["requests"] = json!([]);
            snap["prefills"] = json!([]);
            snap["active_requests"] = json!([]);
            snap["current_tps"] = serde_json::Value::Null;
            snap["last_run"] = serde_json::Value::Null;
        }
        Json(json!({ "ok": true }))
    }

    /// POST /api/lm-monitor/bench/stream — Live-SSE-Messung für die LM-Monitor-UI.
    pub(super) async fn lm_monitor_bench_stream_handler(
        State(state): State<AppState>,
        Json(body): Json<serde_json::Value>,
    ) -> axum::response::Response {
        let default_base = state
            .lm_monitor
            .snapshot
            .lock()
            .ok()
            .and_then(|s| s.get("base_url").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_else(|| "http://127.0.0.1:1234".to_string());
        let url = body
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_base)
            .to_string();
        let model = body.get("model").and_then(|v| v.as_str()).map(str::to_string);
        let max_tokens = body.get("max_tokens").and_then(|v| v.as_u64()).unwrap_or(512) as u32;
        let prompt = body.get("prompt").and_then(|v| v.as_str()).map(str::to_string);
        let temperature = body.get("temperature").and_then(|v| v.as_f64());
        let reasoning_effort = body
            .get("reasoning_effort")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let mon = std::sync::Arc::clone(&state.lm_monitor);
        tokio::spawn(async move {
            lm_monitor_book::run_benchmark_streaming(
                lm_monitor_book::BenchmarkParams {
                    url,
                    model,
                    max_tokens,
                    prompt,
                    temperature,
                    reasoning_effort,
                },
                tx,
                mon,
            )
            .await;
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv()
                .await
                .map(|bytes| (Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(bytes)), rx))
        });
        let mut resp = axum::response::Response::new(axum::body::Body::from_stream(stream));
        resp.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        resp.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-cache"),
        );
        resp
    }

    /// GET /api/system/metrics — CPU/RAM, aktueller tok/s-Durchsatz & aktives Profil für Statusbar.
    pub(super) async fn system_metrics_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let sys = tokio::task::spawn_blocking(lm_monitor::sample_system_metrics)
            .await
            .unwrap_or_else(|_| json!({}));
        let (current_tps, server_online, gpu) = state
            .lm_monitor
            .snapshot
            .lock()
            .map(|s| {
                (
                    s["current_tps"].clone(),
                    s["server_online"].clone(),
                    s["gpu"].clone(),
                )
            })
            .unwrap_or_else(|_| (serde_json::Value::Null, serde_json::Value::Null, serde_json::Value::Null));
        Json(json!({
            "ok": true,
            "cpu_percent": sys["cpu_percent"],
            "ram_percent": sys["ram_percent"],
            "ram_used_gb": sys["ram_used_gb"],
            "ram_total_gb": sys["ram_total_gb"],
            "current_tps": current_tps,
            "server_online": server_online,
            "gpu": gpu,
            "active_profile": state.db.current().profile_name(),
        }))
    }


    pub(crate) fn is_http_blocked_config_key(key: &str) -> bool {
        AppState::is_http_blocked_config_key(key)
    }

    pub(crate) fn mask_config_value_if_sensitive(key: &str, value: &str) -> String {
        if hermes_state::secrets::is_sensitive_config_key(key) && !value.trim().is_empty() {
            crate::env_api::redacted_preview(value)
        } else {
            value.to_string()
        }
    }

    pub(super) async fn config_get_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let all = state.db.get_all_configs().unwrap_or_default();
        let masked: std::collections::HashMap<String, String> = all
            .into_iter()
            .map(|(k, v)| {
                let mv = Self::mask_config_value_if_sensitive(&k, &v);
                (k, mv)
            })
            .collect();
        Json(json!(masked))
    }

    pub(super) async fn config_set_handler(
        State(state): State<AppState>,
        Json(req): Json<ConfigSetRequest>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        use axum::http::StatusCode;

        // F-02: Fail-closed Validierung für `permissions.sandbox_mode` — ungültige Werte
        // (z. B. Tippfehler wie `"projct"`) werden mit HTTP 400 abgelehnt und nie in die DB geschrieben.
        if req.key.trim().eq_ignore_ascii_case("permissions.sandbox_mode")
            && !req.value.trim().is_empty()
            && let Err(msg) = hermes_tools::sandbox::parse_sandbox_mode(req.value.trim())
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": msg })),
            );
        }
        if Self::is_http_blocked_config_key(&req.key) {
            return (
                StatusCode::OK,
                Json(json!({
                    "ok": false,
                    "error": format!("Schlüssel '{}' kann aus Sicherheitsgründen nicht über HTTP geändert werden.", req.key)
                })),
            );
        }
        if hermes_state::secrets::is_sensitive_config_key(&req.key)
            && (crate::env_api::is_redacted_preview(&req.value) || Self::is_masked_secret(&req.value))
        {
            return (StatusCode::OK, Json(json!({ "ok": true, "skipped_redacted": true })));
        }
        // Leeren des Legacy-Keys `toolsets` (inkl. reiner Komma-/Whitespace-Eingaben) entfernt nur
        // das veraltete Override-Feld, ohne explizite `toolset.*`-Einzelschalter zu überschreiben.
        if req.key.trim() == "toolsets" && !req.value.split(',').any(|s| !s.trim().is_empty()) {
            let db = state.db.current();
            if let Err(e) = db.delete_config("toolsets") {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                );
            }
            let _ = state.event_bus.send(
                json!({
                    "type": "config_synced",
                    "key": "toolsets",
                    "value": "",
                    "synced_keys": ["toolsets"],
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string(),
            );
            return (
                StatusCode::OK,
                Json(json!({ "ok": true, "deleted": true, "synced_keys": ["toolsets"] })),
            );
        }
        // WP-0.1: kanonische Zwillinge für UI-Alias-Keys persistieren (approvals.* → security.*, toolsets → toolset.*)
        let pairs = hermes_state::StateDb::config_write_pairs(&req.key, &req.value);
        for (k, v) in &pairs {
            if k.trim().eq_ignore_ascii_case("permissions.sandbox_mode")
                && !v.trim().is_empty()
                && let Err(msg) = hermes_tools::sandbox::parse_sandbox_mode(v.trim())
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": msg })),
                );
            }
            if Self::is_http_blocked_config_key(k) {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "ok": false,
                        "error": format!("Schlüssel '{}' kann aus Sicherheitsgründen nicht über HTTP geändert werden.", k)
                    })),
                );
            }
            if let Err(e) = state.db.set_config(k, v) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                );
            }
        }
        let trimmed_val = req.value.trim();
        if !trimmed_val.is_empty() {
            if req.key == "model" {
                if let Err(e) = state.db.set_config("model.default", trimmed_val) {
                    tracing::warn!("config_set: Konnte model.default-Spiegelung nicht speichern: {e}");
                }
            } else if req.key == "model.default"
                && let Err(e) = state.db.set_config("model", trimmed_val)
            {
                tracing::warn!("config_set: Konnte model-Spiegelung nicht speichern: {e}");
            }
        }
        // Phase 2: Live-Sync-Event für Statusbar, Einstellungen, Toolsets & Command Center
        let safe_val = if hermes_state::secrets::is_sensitive_config_key(&req.key) {
            "[REDACTED]".to_string()
        } else {
            req.value.clone()
        };
        let synced_keys: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
        let _ = state.event_bus.send(
            json!({
                "type": "config_synced",
                "key": req.key,
                "value": safe_val,
                "synced_keys": synced_keys,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        (StatusCode::OK, Json(json!({ "ok": true, "synced_keys": synced_keys })))
    }

    pub(super) async fn system_repair_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let db = state.db.current();
        match db.check_integrity() {
            Ok(integrity) => {
                // F-02 / Async-Hygiene: SQLite VACUUM (`optimize_database`) auf den Blocking-Pool
                // auslagern, damit Tokio-Async-Worker-Threads niemals blockieren.
                let db_opt = std::sync::Arc::clone(&db);
                let opt = match tokio::task::spawn_blocking(move || db_opt.optimize_database()).await
                {
                    Ok(Ok(summary)) => summary,
                    Ok(Err(e)) => format!("Optimierung übersprungen: {e}"),
                    Err(e) => format!("Optimierungs-Task abgebrochen: {e}"),
                };
                let fts = match db.reindex_messages_fts() {
                    Ok(()) => "FTS5-Index neu aufgebaut.".to_string(),
                    Err(e) => format!("FTS5-Warnung: {e}"),
                };
                let msg = format!(
                    "SQLite Integrität: {integrity} · {opt} · {fts}"
                );
                let _ = db.record_audit_event(
                    None,
                    "maintenance",
                    "repair",
                    None,
                    None,
                    &msg,
                );
                hermes_state::runtime_log::append_log("INFO", "maintenance", &msg);
                Json(json!({
                    "ok": true,
                    "message": msg,
                }))
            }
            Err(e) => Json(json!({
                "ok": false,
                "message": format!("Integritätsfehler: {}", e)
            })),
        }
    }

    pub(super) async fn system_install_python_handler() -> Json<serde_json::Value> {
        tokio::task::spawn_blocking(move || {
            crate::pty_api::enrich_console_process_path();
            let detect_py = || -> Option<(String, String)> {
                let mut candidates: Vec<std::path::PathBuf> = Vec::new();
                if let Ok(out) = std::process::Command::new("where").arg("python.exe").output()
                    && out.status.success()
                {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        let t = line.trim();
                        if !t.is_empty() {
                            candidates.push(std::path::PathBuf::from(t));
                        }
                    }
                }
                if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
                    let progs = std::path::PathBuf::from(&local_app).join("Programs").join("Python");
                    if let Ok(entries) = std::fs::read_dir(&progs) {
                        let mut dirs: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
                        dirs.sort();
                        dirs.reverse();
                        for d in dirs {
                            candidates.push(d.join("python.exe"));
                        }
                    }
                    candidates.push(
                        std::path::PathBuf::from(&local_app)
                            .join("rusty-hermes")
                            .join("tools")
                            .join("python")
                            .join("python.exe"),
                    );
                }
                for root in [r"C:\Program Files", r"C:\"] {
                    if let Ok(entries) = std::fs::read_dir(root) {
                        for e in entries.flatten() {
                            let p = e.path();
                            if p.is_dir()
                                && p.file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(|n| n.to_ascii_lowercase().starts_with("python3"))
                            {
                                candidates.push(p.join("python.exe"));
                            }
                        }
                    }
                }
                for c in candidates {
                    if !c.is_file() || c.to_string_lossy().to_ascii_lowercase().contains(r"\windowsapps\") {
                        continue;
                    }
                    let mut cmd = std::process::Command::new(&c);
                    cmd.arg("--version");
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(0x0800_0000);
                    }
                    if let Ok(out) = cmd.output()
                        && out.status.success()
                    {
                        let s1 = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        let s2 = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        let ver = if !s1.is_empty() { s1 } else { s2 };
                        if ver.starts_with("Python 3") {
                            return Some((c.to_string_lossy().to_string(), ver));
                        }
                    }
                }
                None
            };

            if detect_py().is_none() {
                let _ = std::process::Command::new("winget")
                    .args([
                        "install",
                        "-e",
                        "--id",
                        "Python.Python.3.14",
                        "--accept-package-agreements",
                        "--accept-source-agreements",
                    ])
                    .status();
            }
            let ps_exe = resolve_system_powershell_exe();
            if detect_py().is_none() {
                let script = build_verified_python_install_script();
                let _ = std::process::Command::new(&ps_exe)
                    .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
                    .status();
            }
            crate::pty_api::enrich_console_process_path();
            if let Some((py_path, py_ver)) = detect_py() {
                if let Some(py_dir) = std::path::Path::new(&py_path).parent() {
                    let scripts_dir = py_dir.join("Scripts");
                    let py_dir_s = py_dir.to_string_lossy().replace('\'', "''");
                    let scripts_s = scripts_dir.to_string_lossy().replace('\'', "''");
                    let ps = format!(
                        "$u = [Environment]::GetEnvironmentVariable('Path', 'User'); \
                         if (-not $u) {{ $u = '' }}; \
                         $parts = $u -split ';' | Where-Object {{ $_ -ne '' }}; \
                         $changed = $false; \
                         foreach ($add in @('{py_dir_s}', '{scripts_s}')) {{ \
                             if (-not ($parts | Where-Object {{ $_.TrimEnd('\\') -ieq $add.TrimEnd('\\') }})) {{ \
                                 $parts = @($add) + $parts; $changed = $true; \
                             }} \
                         }}; \
                         if ($changed) {{ [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User') }}"
                    );
                    let _ = std::process::Command::new(&ps_exe)
                        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
                        .status();
                }
                Json(json!({
                    "ok": true,
                    "installed": true,
                    "version": py_ver,
                    "path": py_path,
                    "message": format!("Python für Konsole & Plugins eingerichtet: {py_ver} ({py_path})")
                }))
            } else {
                Json(json!({
                    "ok": false,
                    "installed": false,
                    "error": "Python 3 konnte nicht automatisch installiert werden. Bitte Python 3.14 von python.org installieren."
                }))
            }
        })
        .await
        .unwrap_or_else(|e| Json(json!({ "ok": false, "error": e.to_string() })))
    }

    pub(super) async fn system_logs_handler(
        State(state): State<AppState>,
        Query(q): Query<phase45_api::SystemLogsQuery>,
    ) -> Json<serde_json::Value> {
        let limit = q.limit.unwrap_or(200);
        let mut logs = hermes_state::runtime_log::recent_logs(limit, q.level.as_deref());
        if logs.is_empty() {
            let session_count = state.db.list_sessions().map(|s| s.len()).unwrap_or(0);
            let integrity = state.db.check_integrity().unwrap_or_else(|e| e.to_string());
            logs = vec![
                format!(
                    "[Core] Rusty Hermes Backend v{}-rust (Axum REST & WebSocket IPC)",
                    env!("CARGO_PKG_VERSION")
                ),
                format!(
                    "[State] SQLite hermes.db — Integrität: {}, Sessions: {}",
                    integrity, session_count
                ),
            ];
        }
        let audit = state.db.list_audit_events(50, None).unwrap_or_default();
        let log_file = hermes_state::runtime_log::log_file_path().map(|p| p.display().to_string());
        Json(json!({
            "logs": logs,
            "audit": audit,
            "log_file": log_file,
        }))
    }


    pub(super) fn get_lan_ips() -> (Option<String>, Vec<serde_json::Value>) {
        let primary_ip = std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| {
                s.connect("8.8.8.8:80")?;
                s.local_addr()
            })
            .map(|addr| addr.ip().to_string())
            .ok();

        let mut list = Vec::new();
        if let Some(ref p) = primary_ip {
            list.push(serde_json::json!({ "name": "Standard LAN / Primär", "ip": p }));
        }

        // L-03: PowerShell-Aufruf nur auf Windows; andere Plattformen nutzen den UDP-Probe-Weg.
        if cfg!(target_os = "windows")
            && let Ok(output) = std::process::Command::new(resolve_system_powershell_exe())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.InterfaceAlias + ':::' + $_.IPAddress }"
                ])
                .output()
                && let Ok(text) = String::from_utf8(output.stdout) {
                    for line in text.lines() {
                        let parts: Vec<&str> = line.trim().split(":::").collect();
                        if parts.len() == 2 {
                            let alias = parts[0].trim();
                            let ip = parts[1].trim();
                            if !list.iter().any(|item| item["ip"] == ip) {
                                list.push(serde_json::json!({ "name": alias, "ip": ip }));
                            }
                        }
                    }
                }

        if list.is_empty() {
            list.push(serde_json::json!({ "name": "Localhost", "ip": "127.0.0.1" }));
        }

        (primary_ip, list)
    }

    pub(super) async fn system_network_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let (primary, interfaces) = tokio::task::spawn_blocking(Self::get_lan_ips)
            .await
            .unwrap_or_else(|_| {
                (
                    None,
                    vec![serde_json::json!({ "name": "Localhost", "ip": "127.0.0.1" })],
                )
            });
        // M-10: Tatsächlicher Port statt harter 8808 (relevant bei Port-Fallback)
        let port = state.port;
        let rec_ip = primary.unwrap_or_else(|| "127.0.0.1".to_string());
        Json(json!({
            "ok": true,
            "recommended_ip": rec_ip,
            "recommended_url": format!("http://{}:{}", rec_ip, port),
            "interfaces": interfaces,
            "port": port
        }))
    }

    /// `GET /api/security/prompt-guard/status` — Status von Llama Prompt Guard 2 (86M / 22M).
    pub(super) async fn prompt_guard_status_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let status = hermes_agent::prompt_guard::prompt_guard_status(&configs);
        Json(json!({ "ok": true, "status": status }))
    }

    /// `GET /api/security/sandbox-status` — Ehrlicher Isolations- & Shield-Status (OS, Sandbox-Backend,
    /// Namespace-Isolation, Windows-Standardmodus-Warnung, Live-Probe (v0.5.18), Stage-2-Shield & Prompt-Guard-Flags).
    pub(super) async fn sandbox_status_handler(
        State(state): State<AppState>,
        Query(params): Query<std::collections::HashMap<String, String>>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let backend = configs
            .get("permissions.sandbox_backend")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "os".to_string());
        let configured_image = configs
            .get("permissions.sandbox_image")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let force_refresh = params
            .get("refresh")
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        let stage2_enabled = configs
            .get("security.untrusted_stage2")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        let pg_cfg = hermes_agent::PromptGuardRuntimeConfig::from_configs(&configs);
        let needs_blocking_probe = matches!(
            backend.as_str(),
            "docker" | "podman" | "wsl_bwrap" | "wsl-bwrap" | "bwrap" | "bubblewrap"
        );
        let backend_for_probe = backend.clone();
        let img_for_probe = configured_image.clone();
        let active_profile = state.db.current().profile_name();
        let mut summary = if needs_blocking_probe {
            match tokio::time::timeout(
                std::time::Duration::from_secs(6),
                tokio::task::spawn_blocking(move || {
                    hermes_tools::sandbox::sandbox_isolation_summary_live(
                        &backend_for_probe,
                        img_for_probe.as_deref(),
                        force_refresh,
                    )
                }),
            )
            .await
            {
                Ok(Ok(val)) => val,
                _ => {
                    let mut fallback = hermes_tools::sandbox::sandbox_isolation_summary_with_image(
                        &backend,
                        configured_image.as_deref(),
                        false,
                    );
                    if let Some(obj) = fallback.as_object_mut() {
                        obj.insert(
                            "live_probe".to_string(),
                            json!({
                                "state": "timeout",
                                "ok": false,
                                "isolated": false,
                                "backend": backend,
                                "backend_label": backend,
                                "summary": format!("Live-Prüfung für '{backend}' abgelaufen (Timeout nach 6 s)"),
                                "error_detail": "Die Hintergrundprüfung hat nicht rechtzeitig geantwortet (Daemon oder WSL2 startet ggf. noch).",
                                "remediation_hint": "Prüfe, ob Docker Desktop bzw. WSL2 läuft, und klicke auf 'Neu prüfen'.",
                                "remediation_cmd": serde_json::Value::Null
                            }),
                        );
                    }
                    fallback
                }
            }
        } else {
            hermes_tools::sandbox::sandbox_isolation_summary_live(
                &backend,
                configured_image.as_deref(),
                false,
            )
        };
        if let Some(obj) = summary.as_object_mut() {
            obj.insert("ok".to_string(), json!(true));
            obj.insert("active_profile".to_string(), json!(active_profile));
            obj.entry("sandbox_backend".to_string())
                .or_insert_with(|| json!(backend));
            obj.insert(
                "untrusted_stage2_enabled".to_string(),
                json!(stage2_enabled),
            );
            obj.insert(
                "prompt_guard_fail_closed".to_string(),
                json!(pg_cfg.fail_closed),
            );
            obj.insert(
                "prompt_guard_scan_workspace_code".to_string(),
                json!(pg_cfg.scan_workspace_code),
            );
        } else {
            summary = json!({
                "ok": true,
                "sandbox_backend": backend,
                "untrusted_stage2_enabled": stage2_enabled,
                "prompt_guard_fail_closed": pg_cfg.fail_closed,
                "prompt_guard_scan_workspace_code": pg_cfg.scan_workspace_code,
            });
        }
        Json(summary)
    }

    /// Phase 2 (Teil 2c): `GET /api/security/effective` — Aggregierte „Effektive Sicherheitslage“
    /// (Single Source of Truth für Einstellungen → Sicherheit & Command Center Live-Sync).
    pub(super) async fn security_effective_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let profile = configs
            .get("security.profile")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "standard".to_string());
        let raw_approval = configs
            .get("security.approval_mode")
            .or_else(|| configs.get("permissions.approval_mode"))
            .or_else(|| configs.get("approvals.mode"))
            .cloned()
            .unwrap_or_else(|| "smart".to_string());
        let parsed_approval = hermes_agent::approval::ApprovalMode::parse(&raw_approval);
        let approval_canonical = match parsed_approval {
            hermes_agent::approval::ApprovalMode::Manual => "manual",
            hermes_agent::approval::ApprovalMode::Auto => "auto",
            hermes_agent::approval::ApprovalMode::Smart => "smart",
        };
        let yolo_mode = configs
            .get("security.yolo_mode")
            .or_else(|| configs.get("security.yolo"))
            .is_some_and(|v| v == "true" || v == "1");
        let backend = configs
            .get("permissions.sandbox_backend")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "os".to_string());
        let configured_image = configs
            .get("permissions.sandbox_image")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let needs_blocking_probe = matches!(
            backend.as_str(),
            "docker" | "podman" | "wsl_bwrap" | "wsl-bwrap" | "bwrap" | "bubblewrap"
        );
        let backend_for_probe = backend.clone();
        let img_for_probe = configured_image.clone();
        let sandbox_isolation = if needs_blocking_probe {
            match tokio::time::timeout(
                std::time::Duration::from_secs(4),
                tokio::task::spawn_blocking(move || {
                    hermes_tools::sandbox::sandbox_isolation_summary_live(
                        &backend_for_probe,
                        img_for_probe.as_deref(),
                        false,
                    )
                }),
            )
            .await
            {
                Ok(Ok(val)) => val,
                _ => hermes_tools::sandbox::sandbox_isolation_summary_with_image(
                    &backend,
                    configured_image.as_deref(),
                    false,
                ),
            }
        } else {
            hermes_tools::sandbox::sandbox_isolation_summary_live(
                &backend,
                configured_image.as_deref(),
                false,
            )
        };
        let sandbox_image = sandbox_isolation["sandbox_image"]
            .as_str()
            .unwrap_or(hermes_tools::sandbox::DEFAULT_BASE_SANDBOX_IMAGE)
            .to_string();
        let fs_iso = sandbox_isolation["filesystem_namespace_isolated"]
            .as_bool()
            .unwrap_or(false);
        let net_iso = sandbox_isolation["network_namespace_isolated"]
            .as_bool()
            .unwrap_or(false);
        let windows_os_floor_active = cfg!(target_os = "windows")
            && backend == "os"
            && !configs
                .get("security.allow_auto_windows_os_shell")
                .is_some_and(|v| v == "true" || v == "1");
        let pg_cfg = hermes_agent::PromptGuardRuntimeConfig::from_configs(&configs);
        let pg_status = hermes_agent::prompt_guard::prompt_guard_status(&configs);
        let stage2_enabled = configs
            .get("security.untrusted_stage2")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        let stagnation_enabled = configs
            .get("permissions.stagnation_detection")
            .or_else(|| configs.get("agent.stagnation_detection"))
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        let approved_patterns = state
            .db
            .list_approved_patterns(None)
            .map(|v| v.len())
            .unwrap_or(0);
        let recent_audit = state.db.list_audit_events(8, None).unwrap_or_default();

        const TOOLSET_IDS: &[&str] = &[
            "filesystem", "edit", "search", "terminal", "process", "code", "git", "web",
            "browser", "vision", "image_gen", "video_gen", "tts", "x_search", "computer_use",
            "desktop_ui", "todos", "session_search", "skills", "delegation", "clarify",
            "kanban", "project", "connections", "platform", "discord", "feishu", "yuanbao",
        ];
        let active_toolsets = TOOLSET_IDS
            .iter()
            .filter(|id| hermes_tools::toolsets::is_toolset_toggle_enabled(&configs, id))
            .count();

        let mut checks = Vec::new();
        checks.push(json!({
            "id": "sandbox_isolation",
            "label": "Shell-Sandbox & Namespace-Isolation",
            "level": if fs_iso && net_iso { "green" } else { "amber" },
            "detail": format!(
                "Backend `{}` · Modus `{}` · FS-Namespace: {} · Netzwerk-Namespace: {}{}",
                backend,
                guardrails.sandbox_mode,
                if fs_iso { "Ja" } else { "Nein" },
                if net_iso { "Ja" } else { "Nein" },
                if windows_os_floor_active { " · RH-001 Manual-Floor aktiv" } else { "" }
            ),
            "cli_only": true,
            "cli_cmd": "rusty_hermes config set permissions.sandbox_backend wsl_bwrap"
        }));
        checks.push(json!({
            "id": "approval_policy",
            "label": "Freigabemodus & Yolo-Schutz",
            "level": if yolo_mode { "red" } else if approval_canonical == "auto" && !windows_os_floor_active { "amber" } else { "green" },
            "detail": format!(
                "Modus `{}`{} · Yolo: {} · Session-Patterns: {} · Build-Preset: {} · Skript-Preset: {}",
                approval_canonical,
                if windows_os_floor_active { " (Windows-Shell-Floor: manual)" } else { "" },
                if yolo_mode { "AKTIV" } else { "Aus" },
                approved_patterns,
                if guardrails.allow_workspace_builds { "An" } else { "Aus" },
                if guardrails.allow_workspace_scripts { "An" } else { "Aus" }
            ),
            "cli_only": false
        }));
        checks.push(json!({
            "id": "prompt_guard",
            "label": "Prompt Guard 2 & Stage-2 Shield",
            "level": if stage2_enabled && pg_cfg.fail_closed { "green" } else if stage2_enabled { "amber" } else { "red" },
            "detail": format!(
                "Profil `{}` · Stage-2: {} · Prompt Guard Fail-Closed: {} · Aktiv: {}",
                profile,
                if stage2_enabled { "An" } else { "Aus" },
                if pg_cfg.fail_closed { "Ja" } else { "Nein (Notice)" },
                if pg_status.active { "Ja" } else { "Nein" }
            ),
            "cli_only": true,
            "cli_cmd": "rusty_hermes config set security.profile strict"
        }));
        checks.push(json!({
            "id": "guardrails",
            "label": "Guardrails, Destruktiv- & Loop-Schutz",
            "level": if guardrails.prevent_destructive && stagnation_enabled && guardrails.redact_secrets { "green" } else { "amber" },
            "detail": format!(
                "Destruktiv-Block: {} · LoopGuard: {} · Secret-Redaction: {} · Gesperrte Pfade: {}",
                if guardrails.prevent_destructive { "An" } else { "Aus" },
                if stagnation_enabled { "An" } else { "Aus" },
                if guardrails.redact_secrets { "An" } else { "Aus" },
                guardrails.blocked_paths.len()
            ),
            "cli_only": false
        }));

        let overall = if checks.iter().any(|c| c["level"] == "red") {
            "red"
        } else if checks.iter().any(|c| c["level"] == "amber") {
            "amber"
        } else {
            "green"
        };

        let allow_session_live_lease = configs
            .get("security.allow_session_live_lease")
            .is_some_and(|v| {
                let t = v.trim();
                t.eq_ignore_ascii_case("true") || t == "1"
            });
        let active_profile = state.db.current().profile_name();

        Json(json!({
            "ok": true,
            "overall_level": overall,
            "active_profile": active_profile,
            "security_profile": profile,
            "allow_session_live_lease": allow_session_live_lease,
            "approval_mode": approval_canonical,
            "approval_mode_raw": raw_approval,
            "yolo_mode": yolo_mode,
            "windows_os_manual_floor": windows_os_floor_active,
            "sandbox_backend": backend,
            "sandbox_image": sandbox_image,
            "sandbox_mode": guardrails.sandbox_mode,
            "sandbox_isolation": sandbox_isolation,
            "stage2_enabled": stage2_enabled,
            "prompt_guard_fail_closed": pg_cfg.fail_closed,
            "prompt_guard_active": pg_status.active,
            "stagnation_detection": stagnation_enabled,
            "prevent_destructive": guardrails.prevent_destructive,
            "redact_secrets": guardrails.redact_secrets,
            "allow_workspace_builds": guardrails.allow_workspace_builds,
            "allow_workspace_scripts": guardrails.allow_workspace_scripts,
            "blocked_paths_count": guardrails.blocked_paths.len(),
            "allowlist_count": guardrails.command_allowlist.len(),
            "approved_patterns_count": approved_patterns,
            "live_leases_active": hermes_agent::approval::any_active_live_lease_count(),
            "active_toolsets": active_toolsets,
            "total_toolsets": TOOLSET_IDS.len(),
            "checks": checks,
            "recent_audit_events": recent_audit
        }))
    }

    /// Phase 4: `GET /api/sessions/{id}/live-lease` — Aktueller In-Memory Live-Host-Status der Session.
    pub(super) async fn session_live_lease_get_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let is_strict = hermes_tools::sandbox::is_strict_security_profile_active(&configs);
        let strict_allows_lease = configs
            .get("security.allow_session_live_lease")
            .is_some_and(|v| v == "true" || v == "1");
        let strict_blocks_lease = is_strict && !strict_allows_lease;
        let db_cur = state.db.current();
        let st = hermes_state::sync_scope_profile_db(db_cur, || {
            hermes_agent::approval::live_lease_status(&session_id)
        });
        Json(json!({
            "ok": true,
            "status": st,
            "strict_blocks_lease": strict_blocks_lease,
            "max_duration_minutes": hermes_agent::approval::MAX_LIVE_LEASE_MINUTES
        }))
    }

    /// Phase 4 / v0.5.8: `POST /api/sessions/{id}/live-lease` — Startet/beendet einen In-Memory Session-Live-Lease
    /// (1–720 Min. / max. 12 h, nur über menschliche UI-Bestätigung, niemals per Agenten-Tool).
    pub(super) async fn session_live_lease_post_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
        Json(body): Json<serde_json::Value>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        use axum::http::StatusCode;
        let record_live_audit = |db: &hermes_state::StateDb,
                                 action_name: &str,
                                 risk: &str,
                                 detail: &str| {
            if let Err(e) = db.record_audit_event(
                Some(&session_id),
                "live_host",
                action_name,
                None,
                Some(risk),
                detail,
            ) {
                hermes_state::runtime_log::append_log(
                    "WARN",
                    "audit",
                    &format!(
                        "Live-Lease-Audit-Eintrag fehlgeschlagen (action='{action_name}', session='{session_id}'): {e}"
                    ),
                );
            }
        };
        let action = body["action"]
            .as_str()
            .unwrap_or("grant")
            .trim()
            .to_ascii_lowercase();
        let db_cur = state.db.current();
        match action.as_str() {
            "revoke" | "stop" => {
                let existed = hermes_state::sync_scope_profile_db(std::sync::Arc::clone(&db_cur), || {
                    hermes_agent::approval::revoke_live_lease(&session_id)
                });
                record_live_audit(
                    &db_cur,
                    "lease_revoked",
                    "mutating",
                    "Session-Live-Lease durch Nutzer beendet",
                );
                let _ = state.event_bus.send(
                    json!({
                        "type": "live_lease_changed",
                        "session_id": session_id,
                        "lease_active": false,
                        "lease_scope": "none",
                        "allow_live_requests": false,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
                (StatusCode::OK, Json(json!({ "ok": true, "revoked": existed })))
            }
            "set_requests" => {
                let allowed = body["allow_requests"].as_bool().unwrap_or(false);
                if hermes_agent::is_external_protocol_or_platform_session(&session_id) {
                    record_live_audit(
                        &db_cur,
                        "requests_blocked_external",
                        "dangerous",
                        "1-Shot Live-PC-Anfragen für externe Protokoll-/Plattform-Session abgelehnt",
                    );
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "ok": false,
                            "error": "Externe Protokoll- und Plattform-Sessions dürfen keine Live-PC-Anfragen aktivieren."
                        })),
                    );
                }
                if allowed && body["human_confirmed"].as_bool() != Some(true) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": "Menschliche Bestätigung (human_confirmed=true) zum Aktivieren von 1-Shot Live-PC-Anfragen erforderlich."
                        })),
                    );
                }
                let st = hermes_state::sync_scope_profile_db(std::sync::Arc::clone(&db_cur), || {
                    hermes_agent::approval::set_session_live_requests(&session_id, allowed)
                });
                record_live_audit(
                    &db_cur,
                    if allowed { "requests_enabled" } else { "requests_disabled" },
                    "mutating",
                    "1-Shot Live-PC-Anfragen umgeschaltet",
                );
                let _ = state.event_bus.send(
                    json!({
                        "type": "live_lease_changed",
                        "session_id": session_id,
                        "lease_active": st.lease_active,
                        "lease_scope": st.lease_scope,
                        "remaining_secs": st.remaining_secs,
                        "allow_live_requests": st.allow_live_requests,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
                (StatusCode::OK, Json(json!({ "ok": true, "status": st })))
            }
            "grant" => {
                if body["human_confirmed"].as_bool() != Some(true) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": "Menschliche Bestätigung (human_confirmed=true) erforderlich."
                        })),
                    );
                }
                if hermes_agent::is_external_protocol_or_platform_session(&session_id) {
                    record_live_audit(
                        &db_cur,
                        "lease_blocked_external",
                        "dangerous",
                        "Session-Lease für externe Protokoll-/Plattform-Session abgelehnt",
                    );
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "ok": false,
                            "error": "Externe Protokoll- und Plattform-Sessions dürfen keinen Workspace- oder Live-PC-Lease erhalten."
                        })),
                    );
                }
                // Audit M3 (Fail-Closed Least Privilege): Fehlendes `scope` fällt auf Stufe 1 (`workspace`),
                // niemals stillschweigend auf Stufe 2 (`full_host`) zurück.
                let lease_scope = match body["scope"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    None => hermes_agent::approval::LeaseScope::Workspace,
                    Some(raw_scope) => match hermes_agent::approval::LeaseScope::parse_strict(raw_scope) {
                        Some(parsed) => parsed,
                        None => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "ok": false,
                                    "error": format!("Unbekannter Lease-Umfang '{raw_scope}' (erlaubt: workspace, full_host).")
                                })),
                            );
                        }
                    },
                };
                let configs = db_cur.get_all_configs().unwrap_or_default();
                let profile = std::env::var("HERMES_SECURITY_PROFILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| configs.get("security.profile").cloned())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "standard".to_string());
                let is_strict = hermes_tools::sandbox::is_strict_security_profile_active(&configs);
                let strict_allows_lease = configs
                    .get("security.allow_session_live_lease")
                    .is_some_and(|v| v == "true" || v == "1");
                if is_strict && !strict_allows_lease {
                    record_live_audit(
                        &db_cur,
                        "lease_blocked_strict",
                        "dangerous",
                        "Session-Live-Lease im Profil strict ohne CLI-Opt-in abgelehnt",
                    );
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "ok": false,
                            "error": "Im Sicherheitsprofil 'strict' sind zeitliche Session-Leases gesperrt. CLI-Opt-in: `rusty_hermes config set security.allow_session_live_lease true` (oder nutze 1-Shot Live-Anfragen)."
                        })),
                    );
                }
                let approval_mode = configs
                    .get("security.approval_mode")
                    .or_else(|| configs.get("permissions.approval_mode"))
                    .or_else(|| configs.get("approvals.mode"))
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "smart".to_string());
                let shell_manual_opt_in = configs
                    .get("security.live_lease_require_shell_approval")
                    .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
                let mins = body["duration_minutes"]
                    .as_u64()
                    .unwrap_or(15)
                    .clamp(1, hermes_agent::approval::MAX_LIVE_LEASE_MINUTES);
                // Audit M3: Stufe 1 (`workspace`) aktiviert niemals heimlich 1-Shot-Full-Host-Anfragen.
                let allow_req = if lease_scope == hermes_agent::approval::LeaseScope::Workspace {
                    false
                } else {
                    body["allow_requests"].as_bool().unwrap_or(true)
                };
                let cwd = body["cwd"]
                    .as_str()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| db_cur.get_session_cwd(&session_id).ok().flatten())
                    .or_else(|| configs.get("terminal.cwd").cloned());
                let st = hermes_state::sync_scope_profile_db(std::sync::Arc::clone(&db_cur), || {
                    hermes_agent::approval::grant_live_lease_scoped(
                        &session_id,
                        mins,
                        allow_req,
                        cwd,
                        lease_scope,
                    )
                });
                let audit_risk = if lease_scope == hermes_agent::approval::LeaseScope::Workspace {
                    "mutating"
                } else {
                    "dangerous"
                };
                record_live_audit(
                    &db_cur,
                    if lease_scope == hermes_agent::approval::LeaseScope::Workspace {
                        "workspace_lease_granted"
                    } else {
                        "lease_granted"
                    },
                    audit_risk,
                    &format!(
                        "Session-Lease gestartet (Stufe={}, {mins} Min., Profil={profile}, Freigabemodus={approval_mode}, Shell-Manual-OptIn={shell_manual_opt_in}, blocked_paths+Destruktivschutz aktiv)",
                        lease_scope.as_str()
                    ),
                );
                let _ = state.event_bus.send(
                    json!({
                        "type": "live_lease_changed",
                        "session_id": session_id,
                        "lease_active": st.lease_active,
                        "lease_scope": st.lease_scope,
                        "remaining_secs": st.remaining_secs,
                        "allow_live_requests": st.allow_live_requests,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
                (StatusCode::OK, Json(json!({ "ok": true, "status": st })))
            }
            _ => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Unbekannte Aktion: {action}") })),
            ),
        }
    }

    /// Phase 4 (Mechanismus A): `POST /api/sessions/{id}/live-promote` — Führt einen zuvor in der Sandbox
    /// getesteten Befehl nach expliziter menschlicher UI-Bestätigung 1-Shot auf dem Host-PC aus.
    pub(super) async fn session_live_promote_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
        Json(body): Json<serde_json::Value>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        use axum::http::StatusCode;
        if body["human_confirmed"].as_bool() != Some(true) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Menschliche 1-Shot-Bestätigung (human_confirmed=true) erforderlich."
                })),
            );
        }
        let cmd = body["cmd"].as_str().unwrap_or("").trim();
        if cmd.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Kein Befehl angegeben." })),
            );
        }
        if cmd.len() > 16_384 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Befehl überschreitet das Sicherheitslimit von 16 KiB." })),
            );
        }
        let db_cur = state.db.current();
        let configs = db_cur.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        // Zero-Trust: DEFAULT_BLOCKED_PATHS, Credential-Store-Schutz & prevent_destructive bleiben IMMER aktiv!
        if let Some(reason) = guardrails.command_blocked_reason(cmd) {
            let _ = db_cur.record_audit_event(
                Some(&session_id),
                "live_host",
                "promote_blocked",
                Some("terminal_exec"),
                Some("dangerous"),
                &reason,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": reason })),
            );
        }
        let dir = body["dir"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| guardrails.project_dir.clone());
        if let Some(ref d) = dir
            && guardrails.path_blocked(d)
        {
            let msg = format!("Pfad ist gesperrt (permissions.blocked_paths): {d}");
            let _ = db_cur.record_audit_event(
                Some(&session_id),
                "live_host",
                "promote_blocked",
                Some("terminal_exec"),
                Some("dangerous"),
                &msg,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": msg })),
            );
        }

        let sb_limits = hermes_tools::sandbox::SandboxLimits::from_configs(&configs)
            .with_working_dir(dir.as_deref());
        let redacted_cmd = guardrails.redact_output(cmd);
        let _ = db_cur.record_audit_event(
            Some(&session_id),
            "live_host",
            "promoted_from_sandbox",
            Some("terminal_exec"),
            Some("dangerous"),
            &redacted_cmd,
        );
        match hermes_tools::ToolExecutor::execute_sandboxed_command(
            cmd,
            dir.as_deref(),
            &hermes_tools::sandbox::SandboxBackend::Os,
            &sb_limits,
            hermes_tools::DEFAULT_TIMEOUT_SECS,
        )
        .await
        {
            Ok(out) => {
                let safe_out = guardrails.post_process(&out.output);
                (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "exit_code": out.exit_code,
                        "output": safe_out
                    })),
                )
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            ),
        }
    }

    /// `POST /api/security/prompt-guard/scan` — Klassifiziert externen/unvertrauenswürdigen Text.
    pub(super) async fn prompt_guard_scan_handler(
        State(state): State<AppState>,
        Json(body): Json<serde_json::Value>,
    ) -> axum::response::Response {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        let text = body
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if text.trim().is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "text darf nicht leer sein" })),
            )
                .into_response();
        }
        let source = body
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("api_scan")
            .to_string();
        let mut configs = state.db.get_all_configs().unwrap_or_default();
        configs.insert("security.prompt_guard.enabled".to_string(), "true".to_string());
        if let Some(v) = body.get("variant").and_then(|v| v.as_str()) {
            configs.insert("security.prompt_guard.variant".to_string(), v.to_string());
        }
        if let Some(a) = body.get("action").and_then(|v| v.as_str()) {
            configs.insert("security.prompt_guard.action".to_string(), a.to_string());
        }
        if let Some(th) = body.get("threshold").and_then(|v| v.as_f64()) {
            configs.insert("security.prompt_guard.threshold".to_string(), format!("{th}"));
        }
        let cfg = hermes_agent::PromptGuardRuntimeConfig::from_configs(&configs);
        match tokio::task::spawn_blocking(move || {
            hermes_agent::scan_untrusted_tool_output(&cfg, &source, &text)
        })
        .await
        {
            Ok(Ok(Some(report))) => (StatusCode::OK, Json(json!({ "ok": true, "report": report }))).into_response(),
            Ok(Ok(None)) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ok": false,
                    "error": "Kein Llama-Prompt-Guard-2-Modell installiert (nutze POST /api/security/prompt-guard/download oder `rusty_hermes security prompt-guard download`)."
                })),
            )
                .into_response(),
            Ok(Err(e)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("Prompt-Guard-Scan fehlgeschlagen: {e}") })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("Prompt-Guard-Worker abgebrochen: {e}") })),
            )
                .into_response(),
        }
    }

    /// `POST /api/security/prompt-guard/download` — Lädt Llama Prompt Guard 2 (`22m` oder `86m`).
    pub(super) async fn prompt_guard_download_handler(
        State(_state): State<AppState>,
        Json(body): Json<serde_json::Value>,
    ) -> axum::response::Response {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        let raw_variant = body
            .get("variant")
            .and_then(|v| v.as_str())
            .unwrap_or("86m");
        let Some(variant) = hermes_agent::PromptGuardVariant::parse(raw_variant) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Ungültige Variante (erlaubt: 22m, 86m)" })),
            )
                .into_response();
        };
        match hermes_agent::download_prompt_guard_model(variant, None, None).await {
            Ok(res) => (StatusCode::OK, Json(json!({ "ok": true, "download": res }))).into_response(),
            Err(e) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": format!("Download fehlgeschlagen: {e}") })),
            )
                .into_response(),
        }
    }

    /// P3: `GET /api/debug/prompt-budget` — Aufschlüsselung des Turn-1-Prompt-Budgets
    /// (SOUL.md, AGENTS.md, MEMORY.md, USER.md, aktive Skills, Tool-Schemas nach Toolset & MCP).
    pub(super) async fn debug_prompt_budget_handler(
        State(state): State<AppState>,
        Query(params): Query<std::collections::HashMap<String, String>>,
    ) -> Json<serde_json::Value> {
        let platform = params
            .get("platform")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let db = state.db.current();
        let agent = hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db));
        let breakdown = agent.analyze_prompt_budget(platform, &[]);
        Json(json!({
            "ok": true,
            "budget": breakdown,
        }))
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn f02_config_save_rejects_unknown_sandbox_mode_and_repair_offloads_vacuum() {
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::remote_support::RemoteSessionManager::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut state = AppState::new(agent, std::sync::Arc::clone(&db), remote, port);
        let tok = "f02-http-config-test-token";
        state.api_token = Some(tok.to_string());
        let router = GatewayServer::create_router(state.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://127.0.0.1:{port}");

        // Invalid permissions.sandbox_mode ("projct") -> HTTP 400 + ok: false + NOT written to DB.
        let resp = client
            .post(format!("{base}/api/config"))
            .bearer_auth(tok)
            .json(&json!({ "key": "permissions.sandbox_mode", "value": "projct" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], false, "{body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.contains("projct")),
            "error should explain invalid sandbox mode: {body}"
        );
        assert!(
            db.get_config("permissions.sandbox_mode").unwrap().is_none(),
            "invalid permissions.sandbox_mode must never be persisted"
        );

        // POST /api/system/repair runs optimize_database via spawn_blocking without blocking Tokio workers.
        let repair_resp = client
            .post(format!("{base}/api/system/repair"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(repair_resp.status(), reqwest::StatusCode::OK);
        let repair_body: serde_json::Value = repair_resp.json().await.unwrap();
        assert_eq!(repair_body["ok"], true, "{repair_body}");

        handle.abort();
    }

    #[test]
    fn inherit_parent_live_lease_session_config_key_is_http_blocked() {
        assert!(AppState::is_http_blocked_config_key(
            "security.inherit_parent_live_lease_session"
        ));
        assert!(AppState::is_http_blocked_config_key(
            "SECURITY.INHERIT_PARENT_LIVE_LEASE_SESSION"
        ));
    }

    #[tokio::test]
    async fn p1_p2_p3_gateway_endpoints_toolset_presets_memory_hygiene_and_prompt_budget() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("hermes.db");
        let db = std::sync::Arc::new(hermes_state::StateDb::open(&db_path).unwrap());
        let tok = "p1p2p3-test-token-4455667788";
        db.set_config("gateway.token", tok).unwrap();
        db.set_config("gateway.require_loopback_token", "true").unwrap();

        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::remote_support::RemoteSessionManager::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut state = AppState::new(agent, std::sync::Arc::clone(&db), remote, port);
        state.api_token = Some(tok.to_string());
        let router = GatewayServer::create_router(state.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://127.0.0.1:{port}");
        let client = reqwest::Client::new();

        // P1: GET /api/toolsets returns presets + per-toolset estimated_tokens
        let ts_resp = client
            .get(format!("{base}/api/toolsets"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(ts_resp.status(), reqwest::StatusCode::OK);
        let ts_body: serde_json::Value = ts_resp.json().await.unwrap();
        assert!(ts_body["presets"].as_array().is_some_and(|a| a.len() == 4));
        assert!(ts_body["active_schema_tokens"].as_u64().unwrap_or(0) > 0);

        // P1: POST /api/toolsets/preset applies coding_lean and rejects unknown presets
        let lean_resp = client
            .post(format!("{base}/api/toolsets/preset"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "preset": "coding_lean" }))
            .send()
            .await
            .unwrap();
        let lean_body: serde_json::Value = lean_resp.json().await.unwrap();
        assert_eq!(lean_body["success"], true);
        assert_eq!(db.get_config("toolset.kanban").unwrap().as_deref(), Some("false"));
        assert_eq!(db.get_config("toolset.desktop_ui").unwrap().as_deref(), Some("false"));
        assert_eq!(db.get_config("toolset.filesystem").unwrap().as_deref(), Some("true"));

        let bad_preset_resp = client
            .post(format!("{base}/api/toolsets/preset"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "preset": "does_not_exist" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_preset_resp.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_preset: serde_json::Value = bad_preset_resp.json().await.unwrap();
        assert_eq!(bad_preset["success"], false);

        // P3: GET /api/debug/prompt-budget requires auth and returns structured breakdown
        let unauth_budget = client
            .get(format!("{base}/api/debug/prompt-budget"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_budget.status(), reqwest::StatusCode::UNAUTHORIZED);

        let budget_body: serde_json::Value = client
            .get(format!("{base}/api/debug/prompt-budget"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(budget_body["ok"], true);
        assert!(budget_body["budget"]["total_estimated_tokens"].as_u64().unwrap_or(0) > 0);
        assert!(budget_body["budget"]["sections"].as_array().is_some_and(|a| a.len() >= 6));

        // P2: GET /api/memory/hygiene rejects SOUL.md and succeeds for MEMORY.md
        let bad_hygiene: serde_json::Value = client
            .get(format!("{base}/api/memory/hygiene?file=SOUL.md"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_hygiene["ok"], false);

        let ok_hygiene: serde_json::Value = client
            .get(format!("{base}/api/memory/hygiene?file=MEMORY.md"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_hygiene["ok"], true);
        assert!(ok_hygiene["report"]["content_sha256"].is_string());

        // Audit #13: POST /api/memory/hygiene/apply without expected_sha256 must fail closed
        let missing_sha: serde_json::Value = client
            .post(format!("{base}/api/memory/hygiene/apply"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "file": "MEMORY.md", "line_indices": [0] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(missing_sha["ok"], false);

        // Audit #12: full_kanban preset still persists toolset.profile="lean" (fail-closed for future opt-in sets)
        let full_resp: serde_json::Value = client
            .post(format!("{base}/api/toolsets/preset"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "preset": "full_kanban" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(full_resp["success"], true);
        assert_eq!(db.get_config("toolset.profile").unwrap().as_deref(), Some("lean"));
        assert_eq!(db.get_config("toolset.kanban").unwrap().as_deref(), Some("true"));

        // v0.5.20: Explicit POST /api/toolsets/toggle wins over legacy `toolsets` key,
        // rejects unknown/reserved IDs (`profile`, traversal), and preset cleans stale `toolsets`.
        db.set_config("toolsets", "core, filesystem, terminal, web, git").unwrap();
        let tog_off = client
            .post(format!("{base}/api/toolsets/toggle"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "id": "terminal", "enabled": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(tog_off.status(), reqwest::StatusCode::OK);
        let tog_off_body: serde_json::Value = tog_off.json().await.unwrap();
        assert_eq!(tog_off_body["success"], true);

        let tog_on = client
            .post(format!("{base}/api/toolsets/toggle"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "id": "code", "enabled": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(tog_on.status(), reqwest::StatusCode::OK);

        let after_tog: serde_json::Value = client
            .get(format!("{base}/api/toolsets"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_tog["toolsets"]["terminal"], false);
        assert_eq!(after_tog["toolsets"]["code"], true);

        for bad_id in ["", "profile", "../evil", "nonexistent_toolset"] {
            let bad_resp = client
                .post(format!("{base}/api/toolsets/toggle"))
                .bearer_auth(tok)
                .json(&serde_json::json!({ "id": bad_id, "enabled": true }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST, "id={bad_id}");
            let bad_json: serde_json::Value = bad_resp.json().await.unwrap();
            assert_eq!(bad_json["success"], false);
        }
        assert_eq!(db.get_config("toolset.profile").unwrap().as_deref(), Some("lean"));

        // Drift-Guard: every catalog ID returned by GET /api/toolsets must be accepted by is_known_toolset_toggle_id
        for item in ts_body["catalog"].as_array().unwrap() {
            let cid = item["id"].as_str().unwrap();
            assert!(
                GatewayServer::is_known_toolset_toggle_id(cid),
                "catalog id '{cid}' missing from is_known_toolset_toggle_id allowlist"
            );
        }

        // Clearing legacy `toolsets` via POST /api/config deletes the legacy key WITHOUT clobbering toolset.terminal=false
        let clear_legacy = client
            .post(format!("{base}/api/config"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "key": "toolsets", "value": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(clear_legacy.status(), reqwest::StatusCode::OK);
        assert_eq!(db.get_config("toolsets").unwrap(), None);
        assert_eq!(db.get_config("toolset.terminal").unwrap().as_deref(), Some("false"));

        // Re-seed legacy `toolsets`, then verify memory.memory_enabled="False" (case-insensitive)
        // surfaces requires-config hint and excludes memory tool tokens from active_schema_tokens.
        db.set_config("toolsets", "core, filesystem, terminal, web, git").unwrap();
        db.set_config("memory.memory_enabled", " False ").unwrap();
        let mem_ts: serde_json::Value = client
            .get(format!("{base}/api/toolsets"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let mem_entry = mem_ts["catalog"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "memory")
            .unwrap();
        assert_eq!(mem_entry["status"], "requires-config");
        assert!(mem_entry["status_note"].as_str().unwrap_or("").contains("memory.memory_enabled"));
        let tokens_mem_off = mem_ts["active_schema_tokens"].as_u64().unwrap();
        db.set_config("memory.memory_enabled", "true").unwrap();
        let mem_ts_on: serde_json::Value = client
            .get(format!("{base}/api/toolsets"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(mem_ts_on["active_schema_tokens"].as_u64().unwrap() > tokens_mem_off);

        // Preset cleans stale legacy `toolsets` key atomically alongside explicit toolset.* values.
        let clean_preset = client
            .post(format!("{base}/api/toolsets/preset"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "preset": "coding_lean" }))
            .send()
            .await
            .unwrap();
        assert_eq!(clean_preset.status(), reqwest::StatusCode::OK);
        assert_eq!(db.get_config("toolsets").unwrap(), None);

        // Scoped profile DB isolation: toggling a toolset under a scoped profile writes only to that profile DB.
        let scoped_db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let scoped_res = hermes_state::scope_profile_db(std::sync::Arc::clone(&scoped_db), async {
            GatewayServer::toolsets_toggle_handler(
                axum::extract::State(state.clone()),
                axum::Json(super::super::types::ToolsetTogglePayload {
                    id: "browser".to_string(),
                    enabled: false,
                }),
            )
            .await
        })
        .await;
        assert_eq!(scoped_res.0, axum::http::StatusCode::OK);
        assert_eq!(scoped_db.get_config("toolset.browser").unwrap().as_deref(), Some("false"));
        // Default DB (`coding_lean` has git=true) must not be mutated when scoped profile disables git.
        let scoped_res2 = hermes_state::scope_profile_db(std::sync::Arc::clone(&scoped_db), async {
            GatewayServer::toolsets_toggle_handler(
                axum::extract::State(state.clone()),
                axum::Json(super::super::types::ToolsetTogglePayload {
                    id: "git".to_string(),
                    enabled: false,
                }),
            )
            .await
        })
        .await;
        assert_eq!(scoped_res2.0, axum::http::StatusCode::OK);
        assert_eq!(scoped_db.get_config("toolset.git").unwrap().as_deref(), Some("false"));
        assert_eq!(db.get_config("toolset.git").unwrap().as_deref(), Some("true"));

        handle.abort();
    }
}
