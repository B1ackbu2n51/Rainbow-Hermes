use crate::gateway_server::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use hermes_state::CreateGoalInput;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct CreateGoalRequest {
    pub title: String,
    pub objective: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub definition_of_done: String,
    #[serde(default)]
    pub verify_command: Option<String>,
    #[serde(default)]
    pub max_steps: Option<i64>,
    #[serde(default)]
    pub max_tokens: Option<i64>,
    #[serde(default)]
    pub max_duration_secs: Option<i64>,
    #[serde(default)]
    pub worktree_path: Option<String>,
    #[serde(default)]
    pub wake_at: Option<f64>,
    #[serde(default)]
    pub wake_event: Option<String>,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/goals", get(list_goals_handler).post(create_goal_handler))
        .route(
            "/api/goals/{id}",
            get(get_goal_handler).delete(delete_goal_handler),
        )
        .route("/api/goals/{id}/step", post(step_goal_handler))
        .route("/api/goals/{id}/complete", post(complete_goal_handler))
        .route("/api/goals/{id}/pause", post(pause_goal_handler))
        .route("/api/goals/{id}/resume", post(resume_goal_handler))
        .route("/api/goals/{id}/wake", post(wake_goal_handler))
}

async fn list_goals_handler(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Value> {
    let status = q.get("status").map(|s| s.as_str());
    match state.db.current().list_goals(status) {
        Ok(goals) => Json(json!({ "ok": true, "goals": goals })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn create_goal_handler(
    State(state): State<AppState>,
    Json(req): Json<CreateGoalRequest>,
) -> Json<Value> {
    if req.title.trim().is_empty() || req.objective.trim().is_empty() {
        return Json(json!({ "ok": false, "error": "title und objective sind Pflichtfelder" }));
    }
    let configs = state.db.get_all_configs().unwrap_or_default();
    let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
    if let Some(vcmd) = req.verify_command.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Some(reason) = guardrails
            .destructive_block_reason(vcmd)
            .or_else(|| guardrails.command_blocked_path_reason(vcmd))
    {
        return Json(json!({
            "ok": false,
            "error": format!("verify_command durch Sicherheits-Guardrails abgelehnt: {}", reason)
        }));
    }
    if let Some(wp) = req.worktree_path.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && guardrails.path_blocked(wp)
    {
        return Json(json!({
            "ok": false,
            "error": format!("worktree_path ist durch Sicherheits-Guardrails gesperrt: {}", wp)
        }));
    }
    let session_id = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("goal-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
    let input = CreateGoalInput {
        session_id,
        title: req.title.trim().to_string(),
        objective: req.objective.trim().to_string(),
        definition_of_done: req.definition_of_done,
        verify_command: req.verify_command,
        max_steps: req.max_steps.map(|v| v.clamp(1, 500)),
        max_tokens: req.max_tokens.map(|v| v.clamp(1_000, 10_000_000)),
        max_duration_secs: req.max_duration_secs.map(|v| v.clamp(30, 86_400)),
        worktree_path: req.worktree_path,
        wake_at: req.wake_at,
        wake_event: req.wake_event,
    };
    match state.db.current().create_goal(&input) {
        Ok(goal) => {
            hermes_agent::goals::emit_goal_updated(&goal);
            Json(json!({ "ok": true, "goal": goal }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn get_goal_handler(State(state): State<AppState>, Path(id): Path<String>) -> Json<Value> {
    match state.db.current().get_goal(id.trim()) {
        Ok(Some(goal)) => Json(json!({ "ok": true, "goal": goal })),
        Ok(None) => Json(json!({ "ok": false, "error": "Goal nicht gefunden" })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn delete_goal_handler(State(state): State<AppState>, Path(id): Path<String>) -> Json<Value> {
    let gid = id.trim();
    match state.db.current().delete_goal(gid) {
        Ok(deleted) => {
            if deleted {
                let _ = state.event_bus.send(
                    json!({
                        "type": "goal_updated",
                        "goal_id": gid,
                        "status": "deleted",
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
            }
            Json(json!({ "ok": true, "deleted": deleted }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn complete_goal_handler(State(state): State<AppState>, Path(id): Path<String>) -> Json<Value> {
    let db = state.db.current();
    let Some(goal) = db.get_goal(id.trim()).ok().flatten() else {
        return Json(json!({ "ok": false, "error": "Goal nicht gefunden" }));
    };
    let (new_status, _finished, note) =
        hermes_agent::goals::verify_goal_completion(&db, &goal, true).await;
    match db.update_goal_status(&goal.id, new_status, note.as_deref()) {
        Ok(Some(updated)) => {
            hermes_agent::goals::emit_goal_updated(&updated);
            Json(json!({ "ok": true, "goal": updated }))
        }
        Ok(None) => Json(json!({ "ok": false, "error": "Goal nicht gefunden" })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn step_goal_handler(State(state): State<AppState>, Path(id): Path<String>) -> Json<Value> {
    let db = state.db.current();
    let agent = state.active_agent();
    match hermes_agent::goals::run_goal_step(&agent, &db, id.trim()).await {
        Ok(goal) => Json(json!({ "ok": true, "goal": goal })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn pause_goal_handler(State(state): State<AppState>, Path(id): Path<String>) -> Json<Value> {
    match state.db.current().update_goal_status(id.trim(), "paused", None) {
        Ok(Some(goal)) => {
            hermes_agent::goals::emit_goal_updated(&goal);
            Json(json!({ "ok": true, "goal": goal }))
        }
        Ok(None) => Json(json!({ "ok": false, "error": "Goal nicht gefunden" })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn resume_goal_handler(State(state): State<AppState>, Path(id): Path<String>) -> Json<Value> {
    match state.db.current().update_goal_status(id.trim(), "active", None) {
        Ok(Some(goal)) => {
            hermes_agent::goals::emit_goal_updated(&goal);
            Json(json!({ "ok": true, "goal": goal }))
        }
        Ok(None) => Json(json!({ "ok": false, "error": "Goal nicht gefunden" })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn wake_goal_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Value> {
    let db = state.db.current();
    let gid = id.trim().to_string();
    let _ = db.set_goal_wake(&gid, None, None);
    let sync = q.get("sync").map(|v| v == "1" || v == "true").unwrap_or(false);
    let agent = state.active_agent();
    if sync {
        match hermes_agent::goals::run_goal_step(&agent, &db, &gid).await {
            Ok(goal) => Json(json!({ "ok": true, "goal": goal })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    } else {
        let scoped_db = hermes_state::current_scoped_profile_db();
        tokio::spawn(async move {
            let work = async move {
                let _ = hermes_agent::goals::run_goal_step(&agent, &db, &gid).await;
            };
            if let Some(profile_db) = scoped_db {
                hermes_state::scope_profile_db(profile_db, work).await;
            } else {
                work.await;
            }
        });
        Json(json!({ "ok": true, "woken": true }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_state::StateDb;
    use std::sync::Arc;

    #[tokio::test]
    async fn goals_api_and_auth_bootstrap_and_inbox_roundtrip() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("gateway.require_loopback_token", "true").unwrap();
        let agent = Arc::new(hermes_agent::AgentLoop::new(Arc::clone(&db)));
        let remote = Arc::new(crate::remote_support::RemoteSessionManager::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut state = AppState::new(agent, db.clone(), remote, port);
        let token = "boot-secret-tok".to_string();
        state.api_token = Some(token.clone());
        let router = crate::GatewayServer::create_router(state);
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://127.0.0.1:{port}");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 0. Unauthenticated request on loopback with require_loopback_token=true is 401
        let unauth = client
            .get(format!("{base}/api/goals"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 1. /api/auth/bootstrap sets HttpOnly cookie and redirects to /
        let boot_resp = client
            .get(format!("{base}/api/auth/bootstrap?token={token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), reqwest::StatusCode::FOUND);
        let cookie_hdr = boot_resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie_hdr.contains("hermes_session="));
        assert!(cookie_hdr.contains("HttpOnly"));
        assert!(cookie_hdr.contains("SameSite=Strict"));
        let cookie_pair = cookie_hdr.split(';').next().unwrap().to_string();

        // 2. Cookie unlocks POST /api/goals -> pause -> resume
        let created_json: Value = client
            .post(format!("{base}/api/goals"))
            .header("cookie", &cookie_pair)
            .json(&json!({ "title": "Ship v0.3", "objective": "Verify all suites" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created_json["ok"], true);
        let goal_id = created_json["goal"]["id"].as_str().unwrap().to_string();

        let paused_json: Value = client
            .post(format!("{base}/api/goals/{goal_id}/pause"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused_json["goal"]["status"], "paused");

        let resumed_json: Value = client
            .post(format!("{base}/api/goals/{goal_id}/resume"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resumed_json["goal"]["status"], "active");

        // 3. Session Inbox POST + GET
        let inbox_post: Value = client
            .post(format!("{base}/api/sessions/sess-target/inbox"))
            .header("cookie", &cookie_pair)
            .json(&json!({ "content": "Ping aus Test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inbox_post["ok"], true);

        let inbox_get: Value = client
            .get(format!("{base}/api/sessions/sess-target/inbox"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inbox_get["messages"].as_array().unwrap().len(), 1);

        // 4. CSRF guard: cookie-authenticated mutating request with cross-site Origin is 403
        let csrf_resp = client
            .post(format!("{base}/api/goals"))
            .header("cookie", &cookie_pair)
            .header("origin", "https://evil.example")
            .json(&json!({ "title": "CSRF", "objective": "Blocked" }))
            .send()
            .await
            .unwrap();
        assert_eq!(csrf_resp.status(), reqwest::StatusCode::FORBIDDEN);

        // 5. Goal complete + delete roundtrip
        let comp_json: Value = client
            .post(format!("{base}/api/goals/{goal_id}/complete"))
            .header("cookie", &cookie_pair)
            .json(&json!({ "checkpoint": "Verified" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(comp_json["ok"], true, "{comp_json}");
        assert_eq!(comp_json["goal"]["status"], "achieved");

        let del_json: Value = client
            .delete(format!("{base}/api/goals/{goal_id}"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(del_json["ok"], true, "{del_json}");
        let list_after_del: Value = client
            .get(format!("{base}/api/goals"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            list_after_del["goals"]
                .as_array()
                .unwrap()
                .iter()
                .all(|g| g["id"].as_str() != Some(goal_id.as_str())),
            "deleted goal must not appear in GET /api/goals: {list_after_del}"
        );

        // 6. Config masking, redacted preview preservation & blocked security keys
        db.set_config("OPENAI_API_KEY", "sk-secret-cfg-test").unwrap();
        let cfg_get: Value = client
            .get(format!("{base}/api/config"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let masked_val = cfg_get["OPENAI_API_KEY"]
            .as_str()
            .expect("masked OPENAI_API_KEY present");
        assert!(
            masked_val.starts_with("«redacted:"),
            "expected redacted preview, got: {masked_val}"
        );
        assert!(
            !cfg_get.to_string().contains("sk-secret-cfg-test"),
            "raw secret must never leak from GET /api/config"
        );

        // Posting back the redacted preview must NOT clobber the stored secret
        let red_post: Value = client
            .post(format!("{base}/api/config"))
            .header("cookie", &cookie_pair)
            .json(&json!({ "key": "OPENAI_API_KEY", "value": masked_val }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(red_post["ok"], true, "{red_post}");
        assert_eq!(
            db.get_config("OPENAI_API_KEY").unwrap().as_deref(),
            Some("sk-secret-cfg-test"),
            "redacted preview must not overwrite stored API key"
        );

        // Restricted security/updater override keys must be rejected over HTTP /api/config
        for (blocked_k, blocked_v) in [
            ("update.signing_pubkey", "evil-pubkey"),
            ("permissions.disable_default_blocked_paths", "true"),
        ] {
            let blk: Value = client
                .post(format!("{base}/api/config"))
                .header("cookie", &cookie_pair)
                .json(&json!({ "key": blocked_k, "value": blocked_v }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(blk["ok"], false, "expected rejection for {blocked_k}: {blk}");
            assert!(
                db.get_config(blocked_k).unwrap().is_none(),
                "{blocked_k} must not be persisted via HTTP /api/config"
            );
        }

        // 7. Stored-key SSRF/exfiltration protection on POST /api/providers/test-key
        let ssrf_probe: Value = client
            .post(format!("{base}/api/providers/test-key"))
            .header("cookie", &cookie_pair)
            .json(&json!({
                "key_name": "OPENAI_API_KEY",
                "base_url": "https://evil.example/v1"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            ssrf_probe["ok"], false,
            "stored key must not be sent to mismatched host: {ssrf_probe}"
        );

        // 8. Unified /api/pairing/* SQLite roundtrip (pending -> approve -> revoke)
        let pending_rec = db
            .get_or_create_pairing_code("telegram", "u77", "c77", Some("eve"))
            .unwrap();
        let pending_json: Value = client
            .get(format!("{base}/api/pairing/pending"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            pending_json
                .to_string()
                .contains(&pending_rec.code),
            "pending code must appear in GET /api/pairing/pending: {pending_json}"
        );

        let approve_json: Value = client
            .post(format!("{base}/api/pairing/approve"))
            .header("cookie", &cookie_pair)
            .json(&json!({ "platform": "telegram", "code": pending_rec.code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(approve_json["ok"], true, "{approve_json}");
        assert!(db.is_platform_user_paired("telegram", "u77").unwrap());

        let revoke_json: Value = client
            .post(format!("{base}/api/platforms/pairings/revoke"))
            .header("cookie", &cookie_pair)
            .json(&json!({ "platform": "telegram", "user_id": "u77" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(revoke_json["ok"], true, "{revoke_json}");
        assert!(!db.is_platform_user_paired("telegram", "u77").unwrap());

        server_handle.abort();
    }
}
