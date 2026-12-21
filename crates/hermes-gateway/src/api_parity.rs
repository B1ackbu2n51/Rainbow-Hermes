//! WP-2.3 P3: api_server parity routes (upstream `gateway/platforms/api_server.py`).
//!
//! Adds the missing upstream paths with real handlers on top of the existing Rust gateway:
//! - Health endpoints (`/health`, `/health/detailed`, `/v1/health`)
//! - OpenAI-compatible extras (`POST /v1/responses` + GET/DELETE by id, `/v1/capabilities`,
//!   `/v1/skills`, `/v1/toolsets`, `/api/model/options`)
//! - Session sub-routes (get / patch / delete / fork / chat / chat-stream / model-lock)
//! - Generic platform webhook ingress (`POST /api/platforms/{platform}/events`)
//! - Job aliases for the cron scheduler (`/api/jobs/*`, `POST /api/cron/fire`)
//!
//! Documented deviations from upstream:
//! - `/v1/responses` snapshots live in an in-memory store (upstream persists to SQLite).
//! - `chat/stream` emits incremental SSE events (`turn_started`, agent deltas/tool events,
//!   `turn_complete`/`error`) — the Rust agent loop streams via provider chunk callbacks.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use hermes_agent::TurnOutput;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::gateway_server::{ChatPromptRequest, CronIdPayload, GatewayServer};

/// In-memory response store for `/v1/responses` (documented deviation: upstream persists).
static RESPONSE_STORE: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();

fn response_store() -> &'static Mutex<HashMap<String, Value>> {
    RESPONSE_STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

// ─────────────── Health ───────────────

/// GET /health + /v1/health — minimal liveness probe (upstream `_handle_health`).
pub async fn health_handler() -> Json<Value> {
    Json(json!({ "status": "ok", "version": concat!(env!("CARGO_PKG_VERSION"), "-rust"), "backend": "rusty-hermes-core" }))
}

/// GET /health/detailed — richer status (upstream `_handle_health_detailed`).
pub async fn health_detailed_handler(State(state): State<AppState>) -> Json<Value> {
    let session_count = state.db.list_sessions().map(|s| s.len()).unwrap_or(0);
    let integrity = state.db.check_integrity().unwrap_or_else(|e| e.to_string());
    let ps = state
        .platform_state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let platforms: Vec<String> = ps
        .runner
        .as_ref()
        .map(|r| r.registered_platforms())
        .unwrap_or_default();
    Json(json!({
        "status": "ok",
        "version": concat!(env!("CARGO_PKG_VERSION"), "-rust"),
        "backend": "rusty-hermes-core",
        "active_sessions": session_count,
        "db_integrity": integrity,
        "platforms": platforms,
    }))
}

// ─────────────── Model options & capabilities ───────────────

/// GET /api/model/options — configured models + providers (upstream `_handle_model_options`).
pub async fn model_options_handler(State(state): State<AppState>) -> Json<Value> {
    let configs = state.db.get_all_configs().unwrap_or_default();
    let mut options: Vec<Value> = Vec::new();
    if let Some(m) = configs.get("model").filter(|v| !v.trim().is_empty()) {
        options
            .push(json!({ "id": m, "label": format!("Primary ({m})"), "source": "config:model" }));
    }
    if let Some(f) = configs.get("fallback_model").filter(|v| {
        !v.trim().is_empty() && v.as_str() != configs.get("model").map(String::as_str).unwrap_or("")
    }) {
        options.push(json!({ "id": f, "label": format!("Fallback ({f})"), "source": "config:fallback_model" }));
    }
    // provider.* config keys → verfügbare Provider (dedupliziert)
    let mut providers: Vec<String> = configs
        .keys()
        .filter(|k| k.starts_with("provider."))
        .map(|k| {
            k.strip_prefix("provider.")
                .unwrap_or("")
                .split('.')
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect();
    providers.retain(|p| !p.is_empty());
    providers.sort();
    providers.dedup();
    Json(json!({ "ok": true, "options": options, "providers": providers }))
}

/// GET /v1/capabilities — Agent-Fähigkeiten (Toolsets + Skills + Plattformen).
pub async fn capabilities_handler(State(state): State<AppState>) -> Json<Value> {
    let Json(toolsets) = GatewayServer::toolsets_get_handler(State(state.clone())).await;
    let Json(skills) = GatewayServer::skills_list_handler(State(state.clone())).await;
    // skills_list_handler liefert je nach Version Array oder {"skills": [...]}
    let skill_count = if let Some(a) = skills.as_array() {
        a.len()
    } else {
        skills
            .get("skills")
            .and_then(|s| s.as_array())
            .map(Vec::len)
            .unwrap_or(0)
    };
    let ps = state
        .platform_state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let platforms: Vec<String> = ps
        .runner
        .as_ref()
        .map(|r| r.registered_platforms())
        .unwrap_or_default();
    Json(json!({
        "version": concat!(env!("CARGO_PKG_VERSION"), "-rust"),
        "toolsets": toolsets,
        "skills_count": skill_count,
        "platforms": platforms,
        "api": { "openai_compat": true, "responses_api": true },
    }))
}

/// GET /v1/skills — Alias der bestehenden Skills-Liste (identisches Payload).
pub async fn skills_v1_handler(State(state): State<AppState>) -> Json<Value> {
    GatewayServer::skills_list_handler(State(state)).await
}

/// GET /v1/toolsets — Alias des bestehenden Toolset-Zustands (identisches Payload).
pub async fn toolsets_v1_handler(State(state): State<AppState>) -> Json<Value> {
    GatewayServer::toolsets_get_handler(State(state)).await
}

// ─────────────── OpenAI Responses API ───────────────

#[derive(Deserialize)]
pub struct ResponsesRequest {
    /// string | array of items (Responses-API) — oder `messages` (Chat-Style-Fallback).
    pub input: Option<Value>,
    #[serde(default)]
    pub messages: Option<Vec<Value>>,
    pub model: Option<String>,
}

/// Extrahiert den User-Prompt aus einem Responses-/Chat-Request.
fn extract_prompt(req: &ResponsesRequest) -> String {
    if let Some(input) = &req.input {
        if let Some(s) = input.as_str() {
            return s.to_string();
        }
        if let Some(arr) = input.as_array() {
            let mut parts: Vec<String> = Vec::new();
            for item in arr {
                match (
                    item.get("role").and_then(|r| r.as_str()),
                    item.get("content"),
                ) {
                    (Some("user"), Some(c)) => {
                        if let Some(s) = c.as_str() {
                            parts.push(s.to_string());
                        } else if let Some(ca) = c.as_array() {
                            for part in ca {
                                if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
                                    parts.push(t.to_string());
                                }
                            }
                        }
                    }
                    (None, _) => {
                        // Bare item mit `text`-Feld (z. B. {"type":"input_text","text":...})
                        if let Some(t) = item.get("text").and_then(|t| t.as_str()) {
                            parts.push(t.to_string());
                        }
                    }
                    _ => {}
                }
            }
            return parts.join("\n");
        }
    }
    // Chat-Style-Fallback: letzte User-Nachricht.
    if let Some(messages) = &req.messages {
        for m in messages.iter().rev() {
            if m.get("role").and_then(|r| r.as_str()) == Some("user")
                && let Some(c) = m.get("content").and_then(|c| c.as_str())
            {
                return c.to_string();
            }
        }
    }
    String::new()
}

/// POST /v1/responses — OpenAI-Responses-API-kompatible Turn-Ausführung.
pub async fn responses_create_handler(
    State(state): State<AppState>,
    Json(req): Json<ResponsesRequest>,
) -> (StatusCode, Json<Value>) {
    let prompt = extract_prompt(&req);
    if prompt.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": { "message": "input is required", "type": "invalid_request_error" } }),
            ),
        );
    }
    let session_id = format!("api_responses_{}", uuid::Uuid::new_v4());
    let _ = state.db.ensure_session(&session_id, "api_server", None);

    // Stage A: Turn-Gate (Queue-on-Busy) — identisch zum /api/chat-Pfad.
    state.turn_gate.mark_running(&session_id);
    let turn_result = state.active_agent().run_turn(&session_id, &prompt).await;
    crate::rpc::finish_turn_and_drain(&state, &session_id);

    match turn_result {
        Ok(turn) => {
            let id = format!("resp_{}", uuid::Uuid::new_v4().simple());
            let envelope = json!({
                "id": id,
                "object": "response",
                "created_at": chrono::Utc::now().timestamp(),
                "status": if turn.aborted { "incomplete" } else { "completed" },
                "model": req.model.clone().unwrap_or_else(|| "hermes".to_string()),
                "session_id": session_id,
                "output": [{
                    "type": "message",
                    "id": format!("msg_{}", uuid::Uuid::new_v4().simple()),
                    "role": "assistant",
                    "status": "completed",
                    "content": [{ "type": "output_text", "text": turn.response, "annotations": [] }]
                }],
            });
            response_store()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id.clone(), envelope.clone());
            (StatusCode::OK, Json(envelope))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": { "message": e.to_string(), "type": "api_error" } })),
        ),
    }
}

/// GET /v1/responses/{id} — gespeicherter Response-Snapshot.
pub async fn responses_get_handler(Path(id): Path<String>) -> (StatusCode, Json<Value>) {
    match response_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
    {
        Some(v) => (StatusCode::OK, Json(v.clone())),
        None => (
            StatusCode::NOT_FOUND,
            Json(
                json!({ "error": { "message": format!("response '{id}' not found"), "type": "invalid_request_error" } }),
            ),
        ),
    }
}

/// DELETE /v1/responses/{id}.
pub async fn responses_delete_handler(Path(id): Path<String>) -> (StatusCode, Json<Value>) {
    match response_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id)
    {
        Some(_) => (StatusCode::OK, Json(json!({ "id": id, "deleted": true }))),
        None => (
            StatusCode::NOT_FOUND,
            Json(
                json!({ "error": { "message": format!("response '{id}' not found"), "type": "invalid_request_error" } }),
            ),
        ),
    }
}

// ─────────────── Platform webhook ingress ───────────────

/// POST /api/platforms/{platform}/events — generischer Webhook-Ingress für Plattform-Events.
///
/// Spiegelbild von upstream `_handle_platform_event_callback`: Das Payload wird in eine
/// `PlatformMessage` normalisiert und an den Bot-Runner-Consumer (Agent-Loop) gepusht.
/// Die Authentifizierung bleibt beim Ziel-Adapter selbst (z. B. Slack-Signatur auf dessen
/// eigener Route); externe Plattformen besitzen keinen API-Server-Key.
pub async fn platform_events_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(platform): Path<String>,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    if body.len() > 1024 * 1024 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "ok": false, "error": "Webhook-Payload überschreitet das Limit von 1 MiB" })),
        );
    }
    let platform_lower = platform.trim().to_ascii_lowercase();
    // Native Plattformen nutzen ihre eigenen signierten Adapter/Routen
    // — niemals ungesicherten Bypass über `/api/platforms/SLACK/events` zulassen.
    let configs = state.db.get_all_configs().unwrap_or_default();
    let is_native_active = matches!(platform_lower.as_str(), "slack" | "telegram" | "discord")
        || (hermes_plugins::platform_selection::NATIVE_PLATFORMS
            .contains(&platform_lower.as_str())
            && hermes_plugins::platform_selection::select_backend(&configs, &platform_lower)
                == hermes_plugins::platform_selection::PlatformBackend::Native);
    if is_native_active {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": format!(
                    "Native Plattform '{platform}' darf nicht über die generische Bridge-Route eingespeist werden"
                )
            })),
        );
    }

    // Fail-Closed Secret-/Signaturprüfung für generische Plattform-Event-Webhooks.
    let secret = state
        .db
        .get_config(&format!("messaging.{platform_lower}.webhook_secret"))
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let Some(secret) = secret else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": format!(
                    "Plattform-Ingress abgelehnt (Fail-Closed): 'messaging.{platform_lower}.webhook_secret' ist nicht konfiguriert"
                )
            })),
        );
    };
    let header_secret_ok = headers
        .get("x-hermes-platform-secret")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|got| crate::webhooks::ct_eq(got.trim(), &secret));
    let sig_ok = crate::webhooks::validate_webhook_signature(&headers, &body, &secret);
    if !header_secret_ok && !sig_ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "Ungültige Plattform-Webhook-Signatur oder fehlendes X-Hermes-Platform-Secret" })),
        );
    }

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid JSON body: {e}") })),
            );
        }
    };

    // Flexible Feldnamen über die Upstream-Adapter hinweg.
    let text = payload
        .get("text")
        .or_else(|| payload.get("message"))
        .or_else(|| payload.get("content"))
        .map(|v| v.as_str().unwrap_or("").to_string())
        .filter(|s| !s.trim().is_empty());
    let Some(text) = text else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "no message content in payload" })),
        );
    };
    let chat_id = payload
        .get("chat_id")
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| {
            payload
                .get("conversation")
                .and_then(|c| c.get("id"))
                .and_then(|v| v.as_str())
                .map(String::from)
        })
        .unwrap_or_else(|| format!("{platform}:default"));
    let user_id = payload
        .get("user_id")
        .and_then(|v| v.as_str())
        .or_else(|| {
            payload
                .get("sender")
                .and_then(|s| s.get("id"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("unknown")
        .to_string();
    let username = payload
        .get("username")
        .or_else(|| payload.get("user"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let reply_to_message_id = payload
        .get("reply_to_message_id")
        .and_then(|v| v.as_str())
        .map(String::from);

    let ps = state
        .platform_state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(runner) = &ps.runner else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "platform runner not active" })),
        );
    };
    // Plattform muss entweder bereits registriert sein oder ein bekanntes Upstream-Adapter-
    // Verzeichnis besitzen (Bridge-Adapters laden asynchron nach).
    let registered = runner.registered_platforms();
    let known_upstream = hermes_plugins::platform_selection::UPSTREAM_PLATFORMS_WITH_ADAPTER
        .contains(&platform.as_str());
    if !registered.iter().any(|p| p.eq_ignore_ascii_case(&platform)) && !known_upstream {
        return (
            StatusCode::NOT_FOUND,
            Json(
                json!({ "error": format!("unknown platform '{platform}'"), "registered_platforms": registered }),
            ),
        );
    }

    let msg = hermes_platforms::PlatformMessage {
        platform: platform.clone(),
        chat_id,
        user_id,
        username,
        text,
        reply_to_message_id,
        timestamp: chrono::Utc::now().timestamp() as f64,
    };
    runner.push_message(msg);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "delivered": true })),
    )
}

// ─────────────── Session sub-routes ───────────────

/// GET /api/sessions/{id} — einzelne Session-Summary.
pub async fn session_get_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    match state.db.get_session_summary(&id) {
        Ok(Some(summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "session": summary })),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("session '{id}' not found") })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
pub struct SessionPatchRequest {
    pub title: Option<String>,
    pub pinned: Option<bool>,
    pub archived: Option<bool>,
}

/// PATCH /api/sessions/{id} — Titel/Pin/Archiv aktualisieren.
pub async fn session_patch_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SessionPatchRequest>,
) -> (StatusCode, Json<Value>) {
    if req.title.is_none() && req.pinned.is_none() && req.archived.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "nothing to update" })),
        );
    }
    let mut updated: Vec<&str> = Vec::new();
    if let Some(t) = &req.title {
        let trimmed = t.trim();
        if trimmed.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "title must not be empty" })),
            );
        }
        match state.db.update_session_title(&id, trimmed) {
            Ok(()) => {
                updated.push("title");
                let _ = state.event_bus.send(
                    json!({
                        "type": "session_title",
                        "session_id": id,
                        "title": trimmed,
                    })
                    .to_string(),
                );
                let _ = state.event_bus.send(
                    json!({
                        "type": "sessions_changed",
                        "session_id": id,
                    })
                    .to_string(),
                );
            }
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("Session nicht gefunden") {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                return (code, Json(json!({ "error": msg })));
            }
        }
    }
    if let Some(p) = req.pinned {
        match state.db.toggle_session_pin(&id, p) {
            Ok(()) => updated.push("pinned"),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                );
            }
        }
    }
    if let Some(a) = req.archived {
        match state.db.set_session_archived(&id, a) {
            Ok(()) => updated.push("archived"),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                );
            }
        }
    }
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "session_id": id, "updated": updated })),
    )
}

/// DELETE /api/sessions/{id}.
pub async fn session_delete_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let existed = state
        .db
        .get_session_summary(&id)
        .ok()
        .flatten()
        .is_some();
    match state.db.delete_session(&id) {
        Ok(()) => {
            if existed {
                let profile_name = state.db.current().profile_name();
                let _ = hermes_tools::GuardrailConfig::remove_session_attachment_dir(
                    &profile_name,
                    &id,
                );
                let _ = hermes_tools::GuardrailConfig::remove_session_sandbox_dir(
                    &profile_name,
                    &id,
                );
            }
            (StatusCode::OK, Json(json!({ "ok": true, "deleted": id })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

/// GET /api/sessions/{id}/attachments — listet die für diese Session im isolierten
/// Sandbox-Anhangsverzeichnis (`/attachments`, schreibgeschützt) bereitgestellten Dateien auf.
pub async fn session_attachments_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let trimmed_id = id.trim();
    if trimmed_id.is_empty()
        || trimmed_id.contains(['/', '\\', '\0', '\r', '\n'])
        || trimmed_id.contains("..")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Ungültige session_id" })),
        );
    }
    let profile_name = state.db.current().profile_name();
    let dir = hermes_tools::GuardrailConfig::session_attachment_dir(&profile_name, trimmed_id);
    let mut files: Vec<Value> = Vec::new();
    if let Ok(meta) = std::fs::symlink_metadata(&dir)
        && !meta.file_type().is_symlink()
        && meta.is_dir()
        && let Ok(entries) = std::fs::read_dir(&dir)
    {
        let mut names_and_sizes: Vec<(String, u64)> = Vec::new();
        for entry in entries.flatten().take(128) {
            let path = entry.path();
            let Ok(fmeta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if fmeta.file_type().is_symlink() || !fmeta.is_file() {
                continue;
            }
            let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if fname.is_empty() || fname.contains(['/', '\\', '\0']) {
                continue;
            }
            names_and_sizes.push((fname, fmeta.len()));
        }
        names_and_sizes.sort_by(|a, b| a.0.cmp(&b.0));
        for (fname, size_bytes) in names_and_sizes {
            files.push(json!({
                "name": fname,
                "sandbox_path": format!("/attachments/{fname}"),
                "size_bytes": size_bytes
            }));
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "session_id": trimmed_id,
            "sandbox_dir": "/attachments",
            "readonly": true,
            "files": files
        })),
    )
}

#[derive(Deserialize, Default)]
pub struct SessionForkRequest {
    #[serde(default)]
    pub up_to_message_id: Option<i64>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

/// POST /api/sessions/{id}/fork — vollständige Kopie oder Branch der Session (upstream `_handle_fork_session`).
/// Akzeptiert sowohl leeren Body als auch optionales JSON `{ up_to_message_id?, title?, model? }`.
pub async fn session_fork_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let req: SessionForkRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        SessionForkRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("invalid JSON body: {e}") })),
                );
            }
        }
    };
    if state
        .db
        .get_session_summary(&id)
        .map(|o| o.is_none())
        .unwrap_or(true)
    {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("session '{id}' not found") })),
        );
    }
    let new_id = format!("fork_{}", uuid::Uuid::new_v4());
    match state.db.fork_session_with_options(
        &id,
        &new_id,
        req.up_to_message_id,
        req.title.as_deref(),
        req.model.as_deref(),
    ) {
        Ok((copied, title)) => {
            let _ = state.event_bus.send(
                json!({
                    "type": "sessions_changed",
                    "session_id": new_id,
                    "parent_session_id": id,
                })
                .to_string(),
            );
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "session_id": new_id,
                    "parent_session_id": id,
                    "title": title,
                    "messages_copied": copied,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
pub struct SessionChatRequest {
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub attachments: Vec<hermes_types::Attachment>,
    #[serde(default)]
    pub model: Option<String>,
}

/// POST /api/sessions/{id}/chat — Agent-Turn in der gegebenen Session (delegiert an /api/chat).
pub async fn session_chat_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SessionChatRequest>,
) -> Json<Value> {
    GatewayServer::chat_prompt_handler(
        State(state),
        Json(ChatPromptRequest {
            session_id: Some(id),
            prompt: req.message,
            attachments: req.attachments,
            model: req.model,
        }),
    )
    .await
}

/// POST /api/sessions/{id}/compress — WP-8.2a: REST-Alias für den RPC `session.compress`.
/// Komprimiert die Session-History in eine Summary-Message (gleiche Logik wie rpc.rs).
pub async fn session_compress_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Json<Value> {
    let db = state.db.current();
    match hermes_agent::compress_session_manual(&db, &id).await {
        Ok(val) => Json(val),
        Err(e) => Json(json!({ "ok": false, "error": format!("compress: {e}") })),
    }
}

/// POST /api/sessions/{id}/chat/stream — inkrementeller SSE-Stream eines Agent-Turns
/// (upstream `_handle_session_chat_stream`).
///
/// Wire-Format (SSE-Frames, `event:` = Eventtyp, `data:` = JSON):
/// - `turn_started`    `{"session_id"}` — erste Frame.
/// - `assistant_delta` `{"type","session_id","delta","timestamp"}` — inkrementeller Text.
/// - `tool_call`       `{"type","session_id","call_id","name","args_summary","timestamp"}`.
/// - `tool_result`     `{"type","session_id","call_id","name","output_summary","timestamp"}`.
/// - Jedes weitere Agent-Event dieser Session wird 1:1 weitergereicht (Name = sein "type").
/// - `turn_complete`   `{"type","session_id","response","reasoning","tool_calls_count","aborted"}`.
/// - `error`           `{"session_id","error"}` — terminale Frame bei Turn-Fehler.
pub async fn session_chat_stream_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SessionChatRequest>,
) -> Response {
    let title_seed = if !req.message.trim().is_empty() {
        req.message.clone()
    } else if let Some(att) = req.attachments.first() {
        att.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|n| format!("🖼️ {n}"))
            .unwrap_or_else(|| "🖼️ Bildanalyse".to_string())
    } else {
        String::new()
    };
    let req_model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref m) = req_model
        && let Err(e) = state
            .db
            .set_configs_atomic(&[("model", m.as_str()), ("model.default", m.as_str())])
    {
        tracing::warn!("chat_stream: Konnte Modell-Wechsel '{m}' nicht persistieren: {e}");
    }
    crate::GatewayServer::ensure_chat_session_visible(&state, &id, &title_seed, req_model.as_deref());
    state.turn_gate.acquire_session(&id).await;
    let gate_guard = crate::rpc::SessionGateGuard::new(state.clone(), id.clone());

    // Vor dem Turn-Start abonnieren, damit kein Agent-Event verloren geht.
    let rx_bus = state.event_bus.subscribe();
    let active_model_for_pump = crate::GatewayServer::resolve_effective_chat_model(
        &state,
        req_model.as_deref(),
    )
    .unwrap_or_else(|| "default".to_string());

    // Der Turn läuft in einem Task; das Done-Signal (mpsc) markiert dessen Abschluss
    // (nach `finish_turn_and_drain`, d. h. alle Bus-Events sind bereits zugestellt).
    let (done_tx, done_rx) = tokio::sync::mpsc::unbounded_channel::<Result<TurnOutput, String>>();
    {
        let state_bg = state.clone();
        let message = req.message;
        let attachments = req.attachments;
        let req_model_bg = req_model.clone();
        let active_model_bg = active_model_for_pump.clone();
        let sid = id.clone();
        let scoped_db = hermes_state::current_scoped_profile_db();
        tokio::spawn(async move {
            let _gate_holder = gate_guard;
            let work = async move {
                let mut overrides = std::collections::HashMap::new();
                if let Some(ref m) = req_model_bg {
                    overrides.insert("model".to_string(), m.clone());
                }
                let turn_result = state_bg
                    .active_agent()
                    .run_turn_with_overrides_and_attachments(&sid, &message, &overrides, &attachments)
                    .await;
                if let Ok(ref turn) = turn_result {
                    state_bg.lm_monitor.record_turn_stats(
                        &active_model_bg,
                        turn.prompt_tokens,
                        turn.completion_tokens,
                        turn.tps,
                        turn.duration_secs,
                    );
                }
                _gate_holder.finish_and_drain();
                let _ = done_tx.send(turn_result.map_err(|e| e.to_string()));
            };
            if let Some(db) = scoped_db {
                hermes_state::scope_profile_db(db, work).await;
            } else {
                work.await;
            }
        });
    }

    // Pump-Task: reicht Agent-Events als SSE-Frames in den mpsc-Kanal weiter.
    let (frame_tx, frame_rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
    {
        let session_id = id.clone();
        let bus_tx = state.event_bus.clone();
        let db_for_pump = hermes_state::current_scoped_profile_db()
            .unwrap_or_else(|| state.db.current());
        tokio::spawn(async move {
            sse_pump(
                rx_bus,
                session_id,
                done_rx,
                frame_tx,
                bus_tx,
                db_for_pump,
                active_model_for_pump,
            )
            .await;
        });
    }

    // Response-Body: Stream über den mpsc-Kanal. `unfold` hält den State im Future
    // (kein Self-Reference-Problem); Ende des Kanals = Ende des Streams.
    let stream = futures_util::stream::unfold(
        SseMpscState { rx: frame_rx },
        |mut state| async move {
            state.rx.recv().await.map(|bytes| (Ok::<_, std::convert::Infallible>(bytes), state))
        },
    );

    let body = Body::from_stream(stream);
    let mut resp = Response::new(body);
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

/// Baut eine SSE-Frame (`event: <name>\ndata: <json>\n\n`).
fn sse_frame(event: &str, data: &Value) -> Bytes {
    format!(
        "event: {event}\ndata: {}\n\n",
        serde_json::to_string(data).unwrap_or_default()
    )
    .into()
}

/// Liefert die SSE-Frame für `raw`, falls es ein Agent-Event **dieser** Session ist.
/// Events anderer Sessions und globale Events (ohne `session_id`) bleiben auf dem WS-Bus.
/// `turn_started`/`turn_complete` werden hier nicht weitergereicht — der Pump sendet sie
/// selbst (identisches Framing) und emittiert sie zusätzlich auf den Bus für andere Tabs.
fn forward_event_frame(raw: &str, session_id: &str) -> Option<Bytes> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let ev_type = v.get("type")?.as_str()?.to_string();
    if matches!(ev_type.as_str(), "turn_started" | "turn_complete") {
        return None;
    }
    match v.get("session_id").and_then(|s| s.as_str()) {
        Some(sid) if sid == session_id => {}
        _ => return None,
    }
    Some(sse_frame(&ev_type, &v))
}

/// Stream-State: mpsc-Empfänger für die SSE-Frames des Pump-Tasks.
struct SseMpscState {
    rx: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
}

/// Pump-Task eines `chat/stream`-Turns: sendet `turn_started`, reicht dann live die
/// Agent-Events der Session vom Event-Bus weiter und schließt mit `turn_complete`/`error`.
/// `turn_started`/`turn_complete` werden zusätzlich auf den Bus emittiert (Live-Sync für
/// andere Tabs/Clients — identisch zum `/api/chat`-Pfad).
async fn sse_pump(
    mut rx_bus: tokio::sync::broadcast::Receiver<String>,
    session_id: String,
    mut done_rx: tokio::sync::mpsc::UnboundedReceiver<Result<TurnOutput, String>>,
    tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
    bus_tx: tokio::sync::broadcast::Sender<String>,
    db: std::sync::Arc<hermes_state::StateDb>,
    active_model: String,
) {
    let _ = tx.send(sse_frame(
        "turn_started",
        &json!({ "session_id": session_id }),
    ));
    let _ = bus_tx.send(
        json!({
            "type": "turn_started",
            "session_id": session_id,
            "timestamp": chrono::Utc::now().to_rfc3339()
        })
        .to_string(),
    );

    loop {
        tokio::select! {
            res = rx_bus.recv() => match res {
                Ok(raw) => {
                    // Andere Session / globales Event → verwerfen (bleibt auf dem WS-Bus).
                    if let Some(frame) = forward_event_frame(&raw, &session_id)
                        && tx.send(frame).is_err() {
                            return; // Client weg → Stream beendet.
                        }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Langsamer Client: verpasste Events überspringen (WS-Bus bleibt Quelle).
                }
                Err(_) => {
                    let _ = tx.send(sse_frame(
                        "error",
                        &json!({ "session_id": session_id, "error": "event bus closed" }),
                    ));
                    return;
                }
            },
            res = done_rx.recv() => match res {
                Some(Ok(turn)) => {
                    // Restliche gepufferte Events zuerst drainen.
                    while let Ok(raw) = rx_bus.try_recv() {
                        if let Some(frame) = forward_event_frame(&raw, &session_id)
                            && tx.send(frame).is_err() {
                                return;
                            }
                    }
                    let (in_tok, out_tok, last_pt, calls) = db
                        .get_session_token_details(&session_id)
                        .unwrap_or((
                            turn.prompt_tokens as i64,
                            turn.completion_tokens as i64,
                            turn.last_prompt_tokens as i64,
                            turn.api_calls as i64,
                        ));
                    let total_in = in_tok.max(turn.prompt_tokens as i64);
                    let total_out = out_tok.max(turn.completion_tokens as i64);
                    let usage = json!({
                        "input_tokens": total_in,
                        "output_tokens": total_out,
                        "total_tokens": total_in.saturating_add(total_out),
                        "last_prompt_tokens": if last_pt > 0 { last_pt as u64 } else { turn.last_prompt_tokens },
                        "api_calls": calls.max(turn.api_calls as i64),
                    });
                    let now_iso = chrono::Utc::now().to_rfc3339();
                    let turn_total_tokens = turn.prompt_tokens.saturating_add(turn.completion_tokens);
                    // Live-Sync für andere Tabs/Clients (Format wie `/api/chat`).
                    let _ = bus_tx.send(
                        json!({
                            "type": "turn_complete",
                            "session_id": session_id,
                            "reasoning": turn.reasoning.clone(),
                            "tool_calls_count": turn.tool_calls.len(),
                            "aborted": turn.aborted,
                            "prompt_tokens": turn.prompt_tokens,
                            "completion_tokens": turn.completion_tokens,
                            "total_tokens": turn_total_tokens,
                            "last_prompt_tokens": turn.last_prompt_tokens,
                            "api_calls": turn.api_calls,
                            "model": active_model.clone(),
                            "tps": turn.tps,
                            "duration_secs": turn.duration_secs,
                            "assistant_message_id": turn.assistant_message_id,
                            "usage": usage,
                            "timestamp": now_iso.clone()
                        })
                        .to_string(),
                    );
                    let _ = tx.send(sse_frame(
                        "turn_complete",
                        &json!({
                            "type": "turn_complete",
                            "session_id": session_id,
                            "response": turn.response,
                            "reasoning": turn.reasoning,
                            "tool_calls_count": turn.tool_calls.len(),
                            "aborted": turn.aborted,
                            "prompt_tokens": turn.prompt_tokens,
                            "completion_tokens": turn.completion_tokens,
                            "total_tokens": turn_total_tokens,
                            "last_prompt_tokens": turn.last_prompt_tokens,
                            "api_calls": turn.api_calls,
                            "model": active_model,
                            "tps": turn.tps,
                            "duration_secs": turn.duration_secs,
                            "assistant_message_id": turn.assistant_message_id,
                            "timestamp": now_iso,
                            "usage": usage,
                        }),
                    ));
                    return; // terminale Frame → Stream endet.
                }
                Some(Err(err_msg)) => {
                    let _ = tx.send(sse_frame(
                        "error",
                        &json!({ "session_id": session_id, "error": err_msg }),
                    ));
                    return;
                }
                None => {
                    // Sender dropped ohne Wert (Turn-Task panic) → Stream beenden.
                    let _ = tx.send(sse_frame(
                        "error",
                        &json!({ "session_id": session_id, "error": "turn task dropped" }),
                    ));
                    return;
                }
            },
        }
    }
}

#[derive(Deserialize)]
pub struct SessionModelRequest {
    pub model: String,
}

/// POST /api/sessions/{id}/model — Session auf ein bestimmtes Modell sperren (upstream `_handle_session_model_lock`).
pub async fn session_model_lock_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SessionModelRequest>,
) -> (StatusCode, Json<Value>) {
    if req.model.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "model is required" })),
        );
    }
    match state
        .db
        .set_config(&format!("sessions.{id}.model"), &req.model)
    {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "session_id": id, "model": req.model })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

// ─────────────── Jobs (Cron-Aliase) ───────────────

/// GET /api/jobs — geplante Jobs auflisten (Alias des Cron-Schedulers).
pub async fn jobs_list_handler(State(state): State<AppState>) -> Json<Value> {
    let jobs = state.active_cron_scheduler().list_jobs().await;
    Json(json!({ "ok": true, "jobs": jobs }))
}

#[derive(Deserialize)]
pub struct JobCreateRequest {
    pub prompt: String,
    #[serde(default)]
    pub title: Option<String>,
    /// Cron-Ausdruck oder Intervall in Minuten; Default `0 9 * * *` (täglich 09:00).
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub target_channel: Option<String>,
}

/// POST /api/jobs — geplanten Job anlegen.
pub async fn jobs_create_handler(
    State(state): State<AppState>,
    Json(req): Json<JobCreateRequest>,
) -> (StatusCode, Json<Value>) {
    let id = uuid::Uuid::new_v4().to_string();
    let job = crate::bots_and_cron::CronJob {
        id: id.clone(),
        title: req.title.unwrap_or_else(|| "job".to_string()),
        schedule: req.schedule.unwrap_or_else(|| "0 9 * * *".to_string()),
        prompt: req.prompt,
        target_channel: req.target_channel.unwrap_or_else(|| "chat".to_string()),
        model: None,
        enabled: true,
        last_run: None,
        last_status: None,
        last_error: None,
        next_run: None,
        next_run_at: None,
    };
    state.active_cron_scheduler().add_job(job).await;
    (
        StatusCode::CREATED,
        Json(json!({ "ok": true, "job_id": id })),
    )
}

/// GET /api/jobs/{id}.
pub async fn jobs_get_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let jobs = state.active_cron_scheduler().list_jobs().await;
    match jobs.into_iter().find(|j| j.id == id) {
        Some(job) => (StatusCode::OK, Json(json!({ "ok": true, "job": job }))),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("job '{id}' not found") })),
        ),
    }
}

#[derive(Deserialize)]
pub struct JobPatchRequest {
    pub title: Option<String>,
    pub prompt: Option<String>,
    pub schedule: Option<String>,
    pub enabled: Option<bool>,
}

/// PATCH /api/jobs/{id} — Felder aktualisieren (Upsert).
pub async fn jobs_patch_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<JobPatchRequest>,
) -> (StatusCode, Json<Value>) {
    let mut jobs = state.active_cron_scheduler().list_jobs().await;
    let Some(pos) = jobs.iter().position(|j| j.id == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("job '{id}' not found") })),
        );
    };
    if let Some(t) = req.title {
        jobs[pos].title = t;
    }
    if let Some(p) = req.prompt {
        jobs[pos].prompt = p;
    }
    if let Some(s) = req.schedule {
        jobs[pos].schedule = s;
    }
    if let Some(e) = req.enabled {
        jobs[pos].enabled = e;
    }
    state.active_cron_scheduler().add_job(jobs.remove(pos)).await;
    (StatusCode::OK, Json(json!({ "ok": true, "job_id": id })))
}

/// DELETE /api/jobs/{id}.
pub async fn jobs_delete_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    match state.active_cron_scheduler().delete_job(&id).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "deleted": id }))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        ),
    }
}

/// POST /api/jobs/{id}/pause — Job deaktivieren.
pub async fn jobs_pause_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    match state.active_cron_scheduler().toggle_job(&id, false).await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "job_id": id, "paused": true })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        ),
    }
}

/// POST /api/jobs/{id}/resume — Job aktivieren.
pub async fn jobs_resume_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    match state.active_cron_scheduler().toggle_job(&id, true).await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "job_id": id, "paused": false })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        ),
    }
}

/// POST /api/jobs/{id}/run — sofortige Ausführung (delegiert an den Cron-Run-Now-Pfad).
pub async fn jobs_run_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Json<Value> {
    GatewayServer::cron_run_now_handler(State(state), Json(CronIdPayload { id })).await
}

#[derive(Deserialize)]
pub struct CronFireRequest {
    pub job_id: Option<String>,
    /// Alternativ: Job-Titel (NAS-Webhooks kennen oft nur den Namen).
    pub name: Option<String>,
}

/// POST /api/cron/fire — NAS→Agent-Fire-Webhook (upstream `_handle_cron_fire`):
/// führt einen Job per id oder Titel sofort aus.
pub async fn cron_fire_handler(
    State(state): State<AppState>,
    Json(req): Json<CronFireRequest>,
) -> (StatusCode, Json<Value>) {
    let jobs = state.active_cron_scheduler().list_jobs().await;
    let job_id = req
        .job_id
        .as_ref()
        .and_then(|id| {
            jobs.iter()
                .find(|j| j.id.as_str() == id)
                .map(|j| j.id.clone())
        })
        .or_else(|| {
            req.name.as_ref().and_then(|n| {
                jobs.iter()
                    .find(|j| j.title.eq_ignore_ascii_case(n))
                    .map(|j| j.id.clone())
            })
        });
    let Some(job_id) = job_id else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "job not found" })),
        );
    };
    let Json(result) =
        GatewayServer::cron_run_now_handler(State(state), Json(CronIdPayload { id: job_id })).await;
    (StatusCode::OK, Json(result))
}

// ─────────────── Tests ───────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// POST /v1/responses mit Plain-String-Input.
    #[test]
    fn extract_prompt_plain_string() {
        let req = ResponsesRequest {
            input: Some(json!("hallo welt")),
            messages: None,
            model: None,
        };
        assert_eq!(extract_prompt(&req), "hallo welt");
    }

    /// Array-Input: User-Messages (String + Content-Parts) und Bare-Text-Items werden
    /// zusammengeführt; andere Rollen ignoriert.
    #[test]
    fn extract_prompt_array_user_and_bare_items() {
        let req = ResponsesRequest {
            input: Some(json!([
                { "role": "user", "content": "erste Frage" },
                { "type": "input_text", "text": "bare item" },
                { "role": "assistant", "content": "sollte ignoriert werden" },
                { "role": "user", "content": [{ "type": "input_text", "text": "zweite Frage" }] }
            ])),
            messages: None,
            model: None,
        };
        assert_eq!(extract_prompt(&req), "erste Frage\nbare item\nzweite Frage");
    }

    /// Chat-Style-Fallback: die letzte User-Nachricht gewinnt.
    #[test]
    fn extract_prompt_messages_fallback_last_user_wins() {
        let req = ResponsesRequest {
            input: None,
            messages: Some(vec![
                json!({ "role": "user", "content": "alte Frage" }),
                json!({ "role": "assistant", "content": "Antwort" }),
                json!({ "role": "user", "content": "neue Frage" }),
            ]),
            model: None,
        };
        assert_eq!(extract_prompt(&req), "neue Frage");
    }

    /// Kein Input, keine Messages → leer (Handler antwortet dann mit 400).
    #[test]
    fn extract_prompt_empty_when_nothing() {
        let req = ResponsesRequest { input: None, messages: Some(vec![json!({ "role": "system", "content": "sys" })]), model: None };
        assert_eq!(extract_prompt(&req), "");
        let req2 = ResponsesRequest { input: Some(json!("   ")), messages: None, model: None };
        assert!(extract_prompt(&req2).trim().is_empty());
    }

    /// GET /health — Liveness-Shape (Status/Version/Backend).
    #[tokio::test]
    async fn health_handler_shape() {
        let Json(v) = health_handler().await;
        assert_eq!(v["status"], "ok");
        assert_eq!(v["backend"], "rusty-hermes-core");
        assert!(v.get("version").is_some());
    }

    /// GET /v1/responses/{id} für unbekannte Id → 404 mit OpenAI-Fehler-Shape.
    #[tokio::test]
    async fn responses_get_unknown_id_404() {
        let (status, Json(v)) = responses_get_handler(Path("resp_does_not_exist".to_string())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(v["error"]["type"], "invalid_request_error");
        assert!(v["error"]["message"].as_str().unwrap().contains("not found"));
    }

    /// DELETE /v1/responses/{id} für unbekannte Id → 404.
    #[tokio::test]
    async fn responses_delete_unknown_id_404() {
        let (status, Json(v)) = responses_delete_handler(Path("resp_never_stored".to_string())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(v["error"]["type"], "invalid_request_error");
    }

    /// Response-Store-Roundtrip über die Handler: speichern → GET 200 (gleicher Snapshot)
    /// → DELETE 200 deleted:true → danach wieder 404.
    #[tokio::test]
    async fn responses_store_roundtrip_via_handlers() {
        let id = format!("resp_wptest_{}", uuid::Uuid::new_v4().simple());
        let envelope = json!({ "id": id, "object": "response", "status": "completed" });
        response_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), envelope.clone());

        let (status, Json(got)) = responses_get_handler(Path(id.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(got, envelope, "Snapshot muss unverändert zurückkommen");

        let (status, Json(del)) = responses_delete_handler(Path(id.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(del["deleted"], true);
        assert_eq!(del["id"], id);

        let (status, _) = responses_get_handler(Path(id)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "nach DELETE muss der Snapshot weg sein");
    }

    #[test]
    fn chat_request_structs_deserialize_optional_model() {
        let with_model: SessionChatRequest = serde_json::from_value(json!({
            "message": "Hallo",
            "model": "qwen3.5-27b"
        }))
        .expect("SessionChatRequest mit model");
        assert_eq!(with_model.model.as_deref(), Some("qwen3.5-27b"));

        let without_model: SessionChatRequest = serde_json::from_value(json!({
            "message": "Hallo"
        }))
        .expect("SessionChatRequest ohne model");
        assert_eq!(without_model.model, None);

        let prompt_with_model: ChatPromptRequest = serde_json::from_value(json!({
            "session_id": "s1",
            "prompt": "Hi",
            "model": "llama-3.3-70b"
        }))
        .expect("ChatPromptRequest mit model");
        assert_eq!(prompt_with_model.model.as_deref(), Some("llama-3.3-70b"));
    }

    #[tokio::test]
    async fn v0511_session_attachments_handler_lists_staged_files_and_rejects_traversal() {
        let _env_guard = crate::test_env::ENV_LOCK.lock().await;
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(db.clone()));
        let remote_manager = std::sync::Arc::new(crate::remote_support::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote_manager, 0);
        let sid = format!("v0511_gw_{}", uuid::Uuid::new_v4().simple());
        let dir = hermes_tools::GuardrailConfig::session_attachment_dir("default", &sid);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("check.py"), "print(1)\n").unwrap();
        std::fs::write(dir.join("tllicense.lic"), "LIC").unwrap();

        let (status, Json(body)) =
            session_attachments_handler(State(state.clone()), Path(sid.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["sandbox_dir"], "/attachments");
        assert_eq!(body["readonly"], true);
        let files = body["files"].as_array().expect("files array");
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["name"], "check.py");
        assert_eq!(files[0]["sandbox_path"], "/attachments/check.py");
        assert_eq!(files[1]["name"], "tllicense.lic");
        assert_eq!(files[1]["sandbox_path"], "/attachments/tllicense.lic");

        // Traversal session_id rejected with 400
        let (bad_status, _) =
            session_attachments_handler(State(state.clone()), Path("../other".to_string())).await;
        assert_eq!(bad_status, StatusCode::BAD_REQUEST);

        // Session delete removes the staged attachment directory cleanly
        let _ = state.db.create_session(&sid, "chat", None);
        let (del_status, _) = session_delete_handler(State(state), Path(sid.clone())).await;
        assert_eq!(del_status, StatusCode::OK);
        assert!(!dir.exists(), "session delete must clean up attachment dir");
    }
}
