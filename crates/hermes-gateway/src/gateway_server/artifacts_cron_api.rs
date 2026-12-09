use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use super::types::{
    ContentPayload, CronIdPayload, CronTogglePayload, FileQuery, PathPayload, SaveArtifactPayload,
    emit_bus_json,
};

struct StagedPreviewEntry {
    html: String,
    created_at: Instant,
}

static SANDBOXED_PREVIEW_STORE: LazyLock<Mutex<HashMap<String, StagedPreviewEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

const SANDBOXED_PREVIEW_TTL: Duration = Duration::from_secs(15 * 60);
const SANDBOXED_PREVIEW_MAX_ENTRIES: usize = 32;

pub(crate) fn stage_sandboxed_preview_html(html: String) -> String {
    let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let now = Instant::now();
    if let Ok(mut map) = SANDBOXED_PREVIEW_STORE.lock() {
        map.retain(|_, v| now.duration_since(v.created_at) < SANDBOXED_PREVIEW_TTL);
        while map.len() >= SANDBOXED_PREVIEW_MAX_ENTRIES {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            } else {
                break;
            }
        }
        map.insert(token.clone(), StagedPreviewEntry { html, created_at: now });
    }
    token
}

pub(crate) fn lookup_sandboxed_preview_html(token: &str) -> Option<String> {
    let clean = token.trim();
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let now = Instant::now();
    let mut map = SANDBOXED_PREVIEW_STORE.lock().ok()?;
    map.retain(|_, v| now.duration_since(v.created_at) < SANDBOXED_PREVIEW_TTL);
    map.get(clean).map(|e| e.html.clone())
}

impl GatewayServer {
    /// Liefert das Ergebnis eines Cron-Laufs optional an einen konfigurierten Plattform-Kanal (`<platform>:<chat_id>`).
    async fn deliver_cron_output(target_channel: &str, title: &str, response: &str) {
        let trimmed = target_channel.trim();
        let Some((platform, chat_id)) = trimmed.split_once(':') else {
            return;
        };
        let platform = platform.trim().to_ascii_lowercase();
        let chat_id = chat_id.trim();
        if platform.is_empty() || chat_id.is_empty() {
            return;
        }
        if let Some(sender) = hermes_agent::platform_registry::find_sender(&platform) {
            let body = format!(
                "⏱️ Cron '{}':\n{}",
                title,
                response.chars().take(3500).collect::<String>()
            );
            if let Err(e) = (sender.send_fn)(chat_id, &body).await {
                tracing::warn!(
                    platform = %platform,
                    chat_id = %chat_id,
                    "Cron-Auslieferung fehlgeschlagen: {e}"
                );
            }
        }
    }

    /// K-03: Echter Cron-Scheduler-Task. Alle 20 s werden fällige Jobs ermittelt und
    /// sequenziell über den Agenten ausgeführt; Ergebnis landet in der echten History.
    pub(super) async fn cron_scheduler_task(state: AppState) {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(20));
        // Der erste Tick feuert sofort — überspringen, damit wir nicht beim Start ausführen.
        ticker.tick().await;

        loop {
            ticker.tick().await;
            // Stufe 3 (Multi-Profile Cron): alle bereits geladenen Profile sowie existierende
            // lokale Profile aus profiles.json in-process ticken (Parität zu `hermes serve`).
            if state.db.current().is_file_backed() {
                for name in crate::phase45_api::list_existing_profile_names() {
                    let _ = state.profile_pool.get_or_open(&name);
                }
            }
            let runtimes = state.profile_pool.list_loaded();
            let now = chrono::Utc::now();

            for rt in runtimes {
                let state_c = state.clone();
                let rt_c = Arc::clone(&rt);
                hermes_state::scope_profile_db(Arc::clone(&rt.db), async move {
                    let paused = rt_c
                        .db
                        .get_config("pause.active")
                        .ok()
                        .flatten()
                        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                        .map(|v| v.get("at").is_some())
                        .unwrap_or(false);
                    if paused {
                        return;
                    }
                    let due_jobs: Vec<CronJob> = rt_c.cron_scheduler.due_jobs(now).await;
                    for job in due_jobs {
                        if !rt_c.cron_scheduler.try_claim_job(&job.id).await {
                            tracing::debug!(profile = %rt_c.name, job_id = %job.id, "Cron-Job läuft bereits — Tick übersprungen");
                            continue;
                        }
                        tracing::info!(profile = %rt_c.name, job_id = %job.id, "Cron-Job fällig — führe aus");

                        let cron_session = format!("cron_{}", job.id);
                        let _ = rt_c.db.create_session(&cron_session, "cron", None);
                        let t0 = std::time::Instant::now();
                        match rt_c.agent.run_turn(&cron_session, &job.prompt).await {
                            Ok(turn) => {
                                let duration = t0.elapsed().as_millis() as u64;
                                rt_c.cron_scheduler
                                    .record_run(&job.id, &job.title, "success", duration, &turn.response)
                                    .await;
                                Self::deliver_cron_output(&job.target_channel, &job.title, &turn.response).await;
                            }
                            Err(e) => {
                                let duration = t0.elapsed().as_millis() as u64;
                                let err_msg = e.to_string();
                                rt_c.cron_scheduler
                                    .record_run(&job.id, &job.title, "error", duration, &err_msg)
                                    .await;
                            }
                        }
                        rt_c.cron_scheduler
                            .advance_job(&job.id, chrono::Utc::now())
                            .await;

                        let _ = state_c.event_bus.send(format!(
                            "cron [{}]: Job '{}' abgeschlossen",
                            rt_c.name, job.title
                        ));
                        emit_bus_json(
                            &state_c.event_bus,
                            "cron_changed",
                            json!({
                                "profile": rt_c.name,
                                "job_id": job.id,
                                "title": job.title
                            }),
                        );
                    }
                })
                .await;
            }
        }
    }


    /* ----------------------------------------------------------------------
    ARTIFACTS HANDLERS
    ---------------------------------------------------------------------- */
    pub(super) async fn artifacts_list_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let items = ArtifactsManager::list_with_db(Some(&state.db));
        Json(json!({ "artifacts": items }))
    }

    pub(super) async fn artifacts_read_handler(
        State(state): State<AppState>,
        Query(q): Query<FileQuery>,
    ) -> Json<serde_json::Value> {
        match ArtifactsManager::read_content_with_db(&q.path, Some(&state.db)) {
            Ok(c) => Json(json!({ "success": true, "content": c })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn artifacts_open_handler(
        State(state): State<AppState>,
        Json(p): Json<PathPayload>,
    ) -> Json<serde_json::Value> {
        match ArtifactsManager::open_external_with_db(&p.path, Some(&state.db)) {
            Ok(_) => Json(json!({ "success": true })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn artifacts_save_handler(
        State(state): State<AppState>,
        Json(p): Json<SaveArtifactPayload>,
    ) -> Json<serde_json::Value> {
        match ArtifactsManager::save_generated(
            p.title.as_deref(),
            p.kind.as_deref(),
            p.ext.as_deref(),
            &p.content,
            Some(&state.db),
        ) {
            Ok(item) => {
                emit_bus_json(
                    &state.event_bus,
                    "artifacts_changed",
                    json!({ "path": item.path, "id": item.id }),
                );
                Json(json!({ "success": true, "artifact": item }))
            }
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn artifacts_open_html_handler(
        State(state): State<AppState>,
        Json(p): Json<ContentPayload>,
    ) -> Json<serde_json::Value> {
        match ArtifactsManager::open_temp_html(&p.content, true) {
            Ok(staged_path) => {
                emit_bus_json(
                    &state.event_bus,
                    "artifacts_changed",
                    json!({ "path": staged_path }),
                );
                Json(json!({ "success": true, "path": staged_path }))
            }
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    /// Sandboxed HTML Artifact Preview Staging (`POST /api/artifacts/preview-stage`):
    /// Stores up to 4 MiB of generated HTML in a bounded in-memory TTL store (max 32 entries, 15 min)
    /// and returns a capability URL `/api/artifacts/preview-render/<token>` so `<iframe sandbox="allow-scripts">`
    /// receives its own isolated opaque-origin CSP instead of inheriting the parent UI's strict `script-src 'self'`.
    pub(super) async fn artifacts_preview_stage_handler(
        Json(p): Json<ContentPayload>,
    ) -> axum::response::Response {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        const MAX_STAGED_HTML_BYTES: usize = 4 * 1024 * 1024;
        if p.content.len() > MAX_STAGED_HTML_BYTES {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "ok": false,
                    "error": "HTML-Vorschau überschreitet das 4-MiB-Limit."
                })),
            )
                .into_response();
        }
        let token = stage_sandboxed_preview_html(p.content);
        Json(json!({
            "ok": true,
            "token": token,
            "url": format!("/api/artifacts/preview-render/{token}")
        }))
        .into_response()
    }

    /// Serves staged artifact HTML (`GET /api/artifacts/preview-render/{token}`) with an isolated
    /// sandbox CSP (`connect-src 'none'`, `frame-ancestors 'self'`, `script-src 'unsafe-inline' 'unsafe-eval' blob: data:`)
    /// meant exclusively for `<iframe sandbox="allow-scripts">` (opaque `null` origin, no `allow-same-origin`).
    pub(super) async fn artifacts_preview_render_handler(
        axum::extract::Path(token): axum::extract::Path<String>,
    ) -> axum::response::Response {
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;

        let Some(html) = lookup_sandboxed_preview_html(&token) else {
            return (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "Vorschau abgelaufen oder nicht gefunden — bitte neu laden.",
            )
                .into_response();
        };
        const ARTIFACT_PREVIEW_CSP: &str = "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' blob: data:; style-src 'unsafe-inline' data:; img-src data: blob:; font-src data:; media-src data: blob:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";
        let mut resp = axum::response::Response::new(axum::body::Body::from(html));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        resp.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        resp.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(ARTIFACT_PREVIEW_CSP),
        );
        resp
    }

    pub(super) async fn artifacts_delete_handler(
        State(state): State<AppState>,
        Json(p): Json<PathPayload>,
    ) -> Json<serde_json::Value> {
        match ArtifactsManager::delete_with_db(&p.path, Some(&state.db)) {
            Ok(_) => {
                emit_bus_json(
                    &state.event_bus,
                    "artifacts_changed",
                    json!({ "deleted": p.path }),
                );
                Json(json!({ "success": true, "ok": true }))
            }
            Err(e) => Json(json!({ "success": false, "ok": false, "error": e })),
        }
    }

    pub(super) async fn artifacts_clear_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        match ArtifactsManager::clear_all_with_db(Some(&state.db)) {
            Ok(removed) => {
                let _ = state
                    .desktop_state
                    .update_snapshot(crate::desktop_bridge::PreviewSnapshotPatch {
                        open: Some(false),
                        url: Some(String::new()),
                        title: Some(String::new()),
                        content: Some(String::new()),
                        ..Default::default()
                    });
                emit_bus_json(
                    &state.event_bus,
                    "artifacts_changed",
                    json!({ "cleared": removed }),
                );
                Json(json!({ "success": true, "ok": true, "deleted": removed }))
            }
            Err(e) => Json(json!({ "success": false, "ok": false, "error": e })),
        }
    }

    pub(super) async fn sessions_clear_all_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        match state.db.clear_all_chat_history() {
            Ok((deleted_sessions, deleted_messages)) => {
                let profile_name = state.db.current().profile_name();
                let _ = hermes_tools::GuardrailConfig::remove_profile_attachment_dir(&profile_name);
                let _ = hermes_tools::GuardrailConfig::remove_profile_sandbox_dir(&profile_name);
                let _ = state.db.set_config("artifacts.dismissed", "[]");
                let _ = state.event_bus.send(
                    json!({
                        "type": "sessions.changed",
                        "reason": "clear_all",
                        "deleted_sessions": deleted_sessions
                    })
                    .to_string(),
                );
                Json(json!({
                    "ok": true,
                    "deleted_sessions": deleted_sessions,
                    "deleted_messages": deleted_messages
                }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(super) async fn preview_snapshot_get_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        Json(json!({ "ok": true, "snapshot": state.desktop_state.get_snapshot() }))
    }

    pub(super) async fn preview_snapshot_post_handler(
        State(state): State<AppState>,
        Json(patch): Json<crate::desktop_bridge::PreviewSnapshotPatch>,
    ) -> Json<serde_json::Value> {
        let snap = state.desktop_state.update_snapshot(patch);
        Json(json!({ "ok": true, "snapshot": snap }))
    }

    /* ----------------------------------------------------------------------
    CRON AUTOMATION HANDLERS
    ---------------------------------------------------------------------- */
    pub(super) async fn cron_jobs_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let jobs = state.active_cron_scheduler().list_jobs().await;
        Json(json!({ "jobs": jobs }))
    }

    pub(super) async fn cron_create_handler(
        State(state): State<AppState>,
        Json(job): Json<CronJob>,
    ) -> Json<serde_json::Value> {
        let job_id = job.id.clone();
        state.active_cron_scheduler().add_job(job).await;
        emit_bus_json(&state.event_bus, "cron_changed", json!({ "job_id": job_id }));
        Json(json!({ "success": true }))
    }

    pub(super) async fn cron_update_handler(
        State(state): State<AppState>,
        Json(payload): Json<crate::bots_and_cron::CronUpdatePayload>,
    ) -> Json<serde_json::Value> {
        match state.active_cron_scheduler().update_job(payload).await {
            Ok(job) => {
                emit_bus_json(&state.event_bus, "cron_changed", json!({ "job_id": job.id }));
                Json(json!({ "success": true, "job": job }))
            }
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn cron_toggle_handler(
        State(state): State<AppState>,
        Json(p): Json<CronTogglePayload>,
    ) -> Json<serde_json::Value> {
        match state.active_cron_scheduler().toggle_job(&p.id, p.enabled).await {
            Ok(_) => {
                emit_bus_json(&state.event_bus, "cron_changed", json!({ "job_id": p.id, "enabled": p.enabled }));
                Json(json!({ "success": true }))
            }
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub async fn cron_run_now_handler(
        State(state): State<AppState>,
        Json(p): Json<CronIdPayload>,
    ) -> Json<serde_json::Value> {
        let scheduler = state.active_cron_scheduler();
        let jobs = scheduler.list_jobs().await;
        if let Some(j) = jobs.into_iter().find(|j| j.id == p.id) {
            if !scheduler.try_claim_job(&j.id).await {
                return Json(json!({ "success": false, "error": "Job läuft bereits" }));
            }
            let t0 = std::time::Instant::now();
            let cron_session = format!("cron_{}", p.id);
            let _ = state.db.create_session(&cron_session, "cron", None);
            let res = match state.active_agent().run_turn(&cron_session, &j.prompt).await {
                Ok(turn) => {
                    let duration = t0.elapsed().as_millis() as u64;
                    scheduler
                        .record_run(&j.id, &j.title, "success", duration, &turn.response)
                        .await;
                    Self::deliver_cron_output(&j.target_channel, &j.title, &turn.response).await;
                    json!({ "success": true, "output": turn.response, "duration_ms": duration })
                }
                Err(e) => {
                    let duration = t0.elapsed().as_millis() as u64;
                    let err_msg = e.to_string();
                    scheduler
                        .record_run(&j.id, &j.title, "error", duration, &err_msg)
                        .await;
                    json!({ "success": false, "error": err_msg, "duration_ms": duration })
                }
            };
            emit_bus_json(&state.event_bus, "cron_changed", json!({ "job_id": j.id }));
            Json(res)
        } else {
            Json(json!({ "success": false, "error": "Job nicht gefunden" }))
        }
    }

    pub(super) async fn cron_delete_handler(
        State(state): State<AppState>,
        Json(p): Json<CronIdPayload>,
    ) -> Json<serde_json::Value> {
        match state.active_cron_scheduler().delete_job(&p.id).await {
            Ok(_) => {
                emit_bus_json(&state.event_bus, "cron_changed", json!({ "removed_job": p.id }));
                Json(json!({ "success": true }))
            }
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn cron_history_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let hist = state.active_cron_scheduler().list_history().await;
        Json(json!({ "history": hist }))
    }

}
