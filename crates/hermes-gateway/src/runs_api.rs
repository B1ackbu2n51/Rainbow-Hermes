//! Asynchrones Runs-API (`/api/runs`, `/api/runs/{id}`, `/api/runs/{id}/cancel`).

use crate::gateway_server::AppState;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct CreateRunRequest {
    pub prompt: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListRunsQuery {
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn create_run_handler(
    State(state): State<AppState>,
    Json(body): Json<CreateRunRequest>,
) -> impl IntoResponse {
    let prompt = body.prompt.trim().to_string();
    if prompt.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "prompt darf nicht leer sein" })),
        )
            .into_response();
    }
    let db = state.db.current();
    let run_id = format!("run_{}", uuid::Uuid::new_v4().simple());
    let session_id = body
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("run:{}", run_id));

    let Ok(record) = db.create_run(&run_id, &session_id, &prompt) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "Konnte Run nicht speichern" })),
        )
            .into_response();
    };
    let _ = db.update_run_status(&run_id, "running", None, None);

    let agent = Arc::clone(&state.agent);
    let db_bg = Arc::clone(&db);
    let rid = run_id.clone();
    let sid = session_id.clone();
    let mut overrides = HashMap::new();
    if let Some(m) = body.model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        overrides.insert("model.default".to_string(), m.to_string());
    }
    tokio::spawn(async move {
        let res = agent
            .run_turn_with_overrides(&sid, &prompt, &overrides)
            .await;
        match res {
            Ok(out) => {
                if out.aborted {
                    let _ = db_bg.update_run_status(&rid, "cancelled", Some(&out.response), Some("Abgebrochen"));
                } else {
                    let _ = db_bg.update_run_status(&rid, "completed", Some(&out.response), None);
                }
            }
            Err(e) => {
                let _ = db_bg.update_run_status(&rid, "failed", None, Some(&e.to_string()));
            }
        }
    });

    let live = db.get_run(&run_id).ok().flatten().unwrap_or(record);
    (
        StatusCode::ACCEPTED,
        Json(json!({ "ok": true, "run": live, "id": live.id, "status": live.status })),
    )
        .into_response()
}

pub async fn list_runs_handler(
    State(state): State<AppState>,
    Query(q): Query<ListRunsQuery>,
) -> Json<Value> {
    let db = state.db.current();
    let runs = db.list_runs(q.limit.unwrap_or(50)).unwrap_or_default();
    Json(json!({ "ok": true, "runs": runs }))
}

pub async fn get_run_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let db = state.db.current();
    match db.get_run(&id) {
        Ok(Some(run)) => (StatusCode::OK, Json(json!({ "ok": true, "run": run }))).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("Run '{id}' nicht gefunden") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn cancel_run_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let db = state.db.current();
    let Ok(Some(run)) = db.get_run(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("Run '{id}' nicht gefunden") })),
        )
            .into_response();
    };
    let _ = hermes_agent::request_abort(&run.session_id);
    match db.cancel_run(&id) {
        Ok(Some(updated)) => (StatusCode::OK, Json(json!({ "ok": true, "run": updated }))).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Run nicht gefunden" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::{get, post}};

    #[tokio::test]
    async fn api_runs_create_poll_and_cancel_roundtrip() {
        let llm_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_port = llm_l.local_addr().unwrap().port();
        let llm_app = axum::Router::new().fallback(axum::routing::any(|_b: axum::body::Bytes| async {
            axum::Json(json!({
                "id": "c1",
                "object": "chat.completion",
                "choices": [{ "message": { "role": "assistant", "content": "Run finished OK" }, "finish_reason": "stop" }],
                "usage": { "prompt_tokens": 5, "completion_tokens": 3 }
            }))
        }));
        tokio::spawn(async move {
            let _ = axum::serve(llm_l, llm_app).await;
        });

        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("model.name", "test-model").unwrap();
        db.set_config("custom.endpoint.url", &format!("http://127.0.0.1:{llm_port}/v1"))
            .unwrap();
        db.set_config("OPENAI_API_KEY", "test-key").unwrap();
        let agent = Arc::new(hermes_agent::AgentLoop::new(db.clone()));
        let remote = Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, db.clone(), remote, 0);

        let app = Router::new()
            .route("/api/runs", post(create_run_handler).get(list_runs_handler))
            .route("/api/runs/{id}", get(get_run_handler))
            .route("/api/runs/{id}/cancel", post(cancel_run_handler))
            .with_state(state);

        let gw_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_port = gw_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(gw_l, app).await;
        });
        let client = reqwest::Client::new();
        let base = format!("http://127.0.0.1:{gw_port}");

        let resp = client
            .post(format!("{base}/api/runs"))
            .json(&json!({ "prompt": "Ping run" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let created: Value = resp.json().await.unwrap();
        let rid = created["id"].as_str().unwrap().to_string();

        // Poll up to 4s until background run finishes
        let mut final_status = String::new();
        for _ in 0..80 {
            let r = client
                .get(format!("{base}/api/runs/{rid}"))
                .send()
                .await
                .unwrap();
            let v: Value = r.json().await.unwrap();
            final_status = v["run"]["status"].as_str().unwrap_or("").to_string();
            if final_status == "completed" || final_status == "failed" {
                assert_eq!(v["run"]["status"], "completed", "unexpected failure: {v}");
                assert_eq!(v["run"]["result"], "Run finished OK");
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(final_status, "completed");

        // Cancel on unknown run -> 404
        let c_resp = client
            .post(format!("{base}/api/runs/missing-id/cancel"))
            .send()
            .await
            .unwrap();
        assert_eq!(c_resp.status(), StatusCode::NOT_FOUND);
    }
}
