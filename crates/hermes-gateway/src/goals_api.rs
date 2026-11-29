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
        .route("/api/goals/{id}", get(get_goal_handler))
        .route("/api/goals/{id}/step", post(step_goal_handler))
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
        max_steps: req.max_steps,
        max_tokens: req.max_tokens,
        max_duration_secs: req.max_duration_secs,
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
        tokio::spawn(async move {
            let _ = hermes_agent::goals::run_goal_step(&agent, &db, &gid).await;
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

        server_handle.abort();
    }
}
