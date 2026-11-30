use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Path, Query, State},
    response::Json,
};
use serde_json::json;
use super::types::{
    ContentPayload, McpAddPayload, McpCatalogInstallPayload, McpIdPayload, McpTogglePayload,
    McpToolsFilterPayload,
};

impl GatewayServer {
    /* ----------------------------------------------------------------------
    MCP (MODEL CONTEXT PROTOCOL) HANDLERS
    ---------------------------------------------------------------------- */
    fn mask_mcp_map(map: &mut std::collections::HashMap<String, String>) {
        for (k, v) in map.iter_mut() {
            if !v.trim().is_empty()
                && (hermes_state::secrets::is_sensitive_config_key(k)
                    || k.to_ascii_lowercase().contains("authorization")
                    || k.to_ascii_lowercase().contains("api-key")
                    || k.to_ascii_lowercase().contains("x-api-key")
                    || k.to_ascii_lowercase().contains("bearer"))
            {
                *v = crate::env_api::redacted_preview(v);
            }
        }
    }

    pub(super) async fn mcp_servers_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let mut servers = McpManager::list_all_with_keepalive(Some(&state.mcp_keepalive));
        for srv in &mut servers {
            Self::mask_mcp_map(&mut srv.env);
            Self::mask_mcp_map(&mut srv.headers);
        }
        Json(json!({ "servers": servers }))
    }

    pub(super) async fn mcp_probe_handler(Json(payload): Json<McpIdPayload>) -> Json<serde_json::Value> {
        // M-08: Der Probe startet jetzt einen echten Prozess — nicht auf dem Async-Thread blockieren.
        let id = payload.id.clone();
        let res = tokio::task::spawn_blocking(move || McpManager::probe_server(&id))
            .await
            .unwrap_or_else(|e| json!({ "ok": false, "error": format!("Probe-Task fehlgeschlagen: {}", e) }));
        Json(res)
    }

    pub(super) async fn mcp_toggle_handler(
        Json(payload): Json<McpTogglePayload>,
    ) -> Json<serde_json::Value> {
        match McpManager::toggle_server(&payload.id, payload.enabled) {
            Ok(_) => Json(json!({ "success": true })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn mcp_add_handler(Json(p): Json<McpAddPayload>) -> Json<serde_json::Value> {
        let existing = McpManager::load_config().mcp_servers.remove(&p.id);
        let mut env = p.env.unwrap_or_default();
        let mut headers = p.headers.unwrap_or_default();
        if let Some(prev) = existing {
            for (k, v) in env.iter_mut() {
                if crate::env_api::is_redacted_preview(v)
                    && let Some(orig) = prev.env.get(k)
                {
                    *v = orig.clone();
                }
            }
            for (k, v) in headers.iter_mut() {
                if crate::env_api::is_redacted_preview(v)
                    && let Some(orig) = prev.headers.get(k)
                {
                    *v = orig.clone();
                }
            }
        }
        let entry = McpServerEntry {
            command: p.command,
            args: p.args.unwrap_or_default(),
            env,
            url: p.url,
            tools: p.tools,
            headers,
            auth: p.auth,
            enabled: p.enabled.unwrap_or(true),
        };
        match McpManager::add_or_update_server(p.id, entry) {
            Ok(_) => Json(json!({ "success": true })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn mcp_tools_filter_handler(
        Json(p): Json<McpToolsFilterPayload>,
    ) -> Json<serde_json::Value> {
        match McpManager::update_tools_filter(&p.id, p.tools) {
            Ok(_) => Json(json!({ "success": true, "id": p.id })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn mcp_remove_handler(Json(payload): Json<McpIdPayload>) -> Json<serde_json::Value> {
        match McpManager::remove_server(&payload.id) {
            Ok(_) => Json(json!({ "success": true })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn mcp_config_get_handler() -> Json<serde_json::Value> {
        let mut cfg = McpManager::load_config();
        for entry in cfg.mcp_servers.values_mut() {
            Self::mask_mcp_map(&mut entry.env);
            Self::mask_mcp_map(&mut entry.headers);
        }
        let content = serde_json::to_string_pretty(&cfg)
            .unwrap_or_else(|_| "{\n  \"mcpServers\": {}\n}".to_string());
        Json(json!({ "content": content }))
    }

    pub(super) async fn mcp_config_save_handler(
        Json(payload): Json<ContentPayload>,
    ) -> Json<serde_json::Value> {
        let prev = McpManager::load_config();
        let Ok(mut parsed) = serde_json::from_str::<crate::mcp::McpConfigFile>(&payload.content) else {
            return match McpManager::save_raw_json(&payload.content) {
                Ok(_) => Json(json!({ "success": true })),
                Err(e) => Json(json!({ "success": false, "error": e })),
            };
        };
        for (id, entry) in parsed.mcp_servers.iter_mut() {
            if let Some(old) = prev.mcp_servers.get(id) {
                for (k, v) in entry.env.iter_mut() {
                    if crate::env_api::is_redacted_preview(v)
                        && let Some(orig) = old.env.get(k)
                    {
                        *v = orig.clone();
                    }
                }
                for (k, v) in entry.headers.iter_mut() {
                    if crate::env_api::is_redacted_preview(v)
                        && let Some(orig) = old.headers.get(k)
                    {
                        *v = orig.clone();
                    }
                }
            }
        }
        let merged = match serde_json::to_string_pretty(&parsed) {
            Ok(s) => s,
            Err(e) => return Json(json!({ "success": false, "error": e.to_string() })),
        };
        match McpManager::save_raw_json(&merged) {
            Ok(_) => Json(json!({ "success": true })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    /* ----------------------------------------------------------------------
    WP-4.2: MCP-KATALOG + OAUTH HANDLERS
    ---------------------------------------------------------------------- */

    /// GET /api/mcp/catalog — 66 Einträge mit live installed/enabled-State.
    pub(super) async fn mcp_catalog_handler() -> Json<serde_json::Value> {
        match crate::mcp_catalog::list_catalog() {
            Ok(entries) => Json(json!({ "entries": entries })),
            Err(e) => Json(json!({ "error": e, "entries": [] })),
        }
    }

    /// POST /api/mcp/catalog/install — installiert einen Katalog-Eintrag in die lokale Config.
    pub(super) async fn mcp_catalog_install_handler(
        Json(payload): Json<McpCatalogInstallPayload>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        let name = payload.name.trim().to_string();
        match crate::mcp_catalog::install_entry(&name, payload.env.unwrap_or_default(), payload.enable) {
            Ok(_) => (
                axum::http::StatusCode::OK,
                Json(json!({ "ok": true, "name": name })),
            ),
            Err(e) if e.starts_with("No catalog entry") => (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            ),
            Err(e) => (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e })),
            ),
        }
    }

    /// POST /api/mcp/servers/{name}/auth — startet den MCP-OAuth-Flow und liefert die
    /// Authorization-URL (upstream `auth_mcp_server`). Wartet max. 30 s auf discovery+PKCE.
    pub(super) async fn mcp_auth_handler(
        State(state): State<AppState>,
        Path(name): Path<String>,
        headers: axum::http::HeaderMap,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        let cfg = McpManager::load_config();
        let Some(entry) = cfg.mcp_servers.get(&name) else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("Server '{name}' not found") })),
            );
        };
        if entry.url.as_deref().filter(|u| !u.is_empty()).is_none() {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "stdio servers authenticate via env keys, not OAuth" })),
            );
        }
        if !entry.headers.is_empty() && entry.auth.as_deref() != Some("oauth") {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "This server uses header/API-key auth, not OAuth" })),
            );
        }

        // Redirect-URI nur auf verifiziertes Loopback beschränken (verhindert Host-Header-Injection / OAuth-Token-Diebstahl).
        let validated_host = headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|h| {
                if let Ok(u) = reqwest::Url::parse(&format!("http://{h}")) {
                    u.username().is_empty()
                        && u.password().is_none()
                        && u.path() == "/"
                        && u.query().is_none()
                        && u.fragment().is_none()
                        && matches!(
                            u.host_str().map(|s| s.to_ascii_lowercase()).as_deref(),
                            Some("127.0.0.1" | "localhost" | "[::1]")
                        )
                } else {
                    false
                }
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("127.0.0.1:{}", state.port));
        let redirect_uri = format!("http://{validated_host}/api/mcp/oauth/callback/{name}");

        // Flow anlegen (429/409-Semantik wie upstream).
        let flow_id = {
            let mut reg = state.mcp_oauth.lock().await;
            match reg.create_flow(&name) {
                Ok(id) => id,
                Err(e) => {
                    let status = if e.starts_with("Too many") {
                        axum::http::StatusCode::TOO_MANY_REQUESTS
                    } else {
                        axum::http::StatusCode::CONFLICT
                    };
                    return (status, Json(json!({ "error": e })));
                }
            }
        };

        // Worker starten: Discovery → PKCE/Device → Callback-Wait → Token-Exchange.
        let url = entry.url.clone().unwrap_or_default();
        let wait_flow_id = flow_id.clone();
        let oauth_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_default();
        tokio::spawn(crate::mcp_oauth::run_oauth_flow(
            oauth_client,
            state.mcp_oauth.clone(),
            flow_id,
            name,
            url,
            redirect_uri,
        ));

        // Max. 30 s auf authorization_required/error warten (upstream wait_for_authorization_url).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let snap = state.mcp_oauth.lock().await.snapshot(&wait_flow_id);
            if let Some(snap) = &snap {
                match snap["status"].as_str() {
                    Some("authorization_required") | Some("approved") => {
                        return (axum::http::StatusCode::OK, Json(snap.clone()));
                    }
                    Some("error") => {
                        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(snap.clone()));
                    }
                    _ => {}
                }
            }
            if std::time::Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "OAuth flow did not reach authorization_required within 30s" })),
        )
    }

    /// GET /api/mcp/oauth/flows/{flow_id} — Flow-Status-Poll (upstream `mcp_oauth_flow_status`).
    pub(super) async fn mcp_oauth_flow_status_handler(
        State(state): State<AppState>,
        Path(flow_id): Path<String>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        let snap = state.mcp_oauth.lock().await.snapshot(&flow_id);
        match snap {
            Some(snap) => (axum::http::StatusCode::OK, Json(snap)),
            None => (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": "OAuth flow not found or expired" })),
            ),
        }
    }

    /// DELETE /api/mcp/oauth/flows/{flow_id} — Flow abbrechen (idempotent; upstream `cancel_mcp_oauth_flow`).
    pub(super) async fn mcp_oauth_cancel_handler(
        State(state): State<AppState>,
        Path(flow_id): Path<String>,
    ) -> Json<serde_json::Value> {
        let status = state.mcp_oauth.lock().await.cancel(&flow_id);
        match status {
            Some(status) => Json(json!({ "ok": true, "status": status })),
            None => Json(json!({ "ok": true, "status": "expired" })),
        }
    }

    /// GET /api/mcp/oauth/callback/{server_name} — Browser-Callback (code/state/error).
    /// Liefert HTML wie upstream; liefert den Payload an den wartenden Worker.
    pub(super) async fn mcp_oauth_callback_handler(
        State(state): State<AppState>,
        Path(server_name): Path<String>,
        Query(params): Query<std::collections::HashMap<String, String>>,
    ) -> (axum::http::StatusCode, axum::response::Html<String>) {
        let code = params.get("code").cloned();
        let state_param = params.get("state").cloned();
        let error = params.get("error").cloned();

        match state.mcp_oauth.lock().await.deliver_callback(&server_name, code, state_param, error.clone()) {
            Ok(()) => {
                if error.is_some() {
                    (
                        axum::http::StatusCode::BAD_REQUEST,
                        axum::response::Html("<h1>Authorization failed</h1><p>Return to Hermes for details.</p>".into()),
                    )
                } else {
                    (
                        axum::http::StatusCode::OK,
                        axum::response::Html(
                            "<h1>Authorization received</h1><p>You can close this tab and return to Hermes.</p>".into(),
                        ),
                    )
                }
            }
            Err(crate::mcp_oauth::CallbackError::Expired) => (
                axum::http::StatusCode::NOT_FOUND,
                axum::response::Html(
                    "<h1>OAuth flow expired</h1><p>Return to Hermes and try again.</p>".into(),
                ),
            ),
            Err(crate::mcp_oauth::CallbackError::Rejected(msg)) => {
                let status = if msg.contains("already received") {
                    axum::http::StatusCode::CONFLICT
                } else {
                    axum::http::StatusCode::BAD_REQUEST
                };
                (
                    status,
                    axum::response::Html(
                        "<h1>OAuth callback rejected</h1><p>The callback was invalid or already used.</p>".into(),
                    ),
                )
            }
        }
    }

}
