//! Mock-Provider-HTTP-Server: an axum-based **OpenAI-compatible** mock on an ephemeral
//! port.
//!
//! Endpoints (mirroring the gateway's own OpenAI-compatible handlers in
//! `crates/hermes-gateway/src/phase45_api.rs`):
//! - `POST /v1/chat/completions` — scripted response, SSE stream or injected error;
//!   every request body is recorded for assertions ([`MockHandle::requests`]).
//! - `GET /v1/models` — OpenAI model list.
//!
//! SSE shape: one `data: <json>\n\n` line per chunk plus the OpenAI terminator
//! `data: [DONE]\n\n`. Each scripted chunk is **one choices-array element as upstream
//! sends it** (e.g. `{"index":0,"delta":{"content":"Hi"},"finish_reason":null}`) and is
//! wrapped into a standard `chat.completion.chunk` envelope — the exact shape emitted by
//! the gateway's own streaming path (`phase45_api.rs`). If a chunk already carries a
//! top-level `choices` key it is treated as a full chunk object and emitted verbatim.
//! Chunks are delivered in order within one response body (same lean approach as the
//! gateway: no token-level pacing).

use std::sync::{Arc, Mutex};

use anyhow::Result;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

/// Default scripted response: a minimal valid non-stream chat completion.
fn default_chat_response() -> Value {
    json!({
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "created": 0,
        "model": "mock-model",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": "Mock-Antwort" },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 }
    })
}

/// Builds the SSE body for a scripted chunk sequence (see module docs for the shape).
fn build_sse_body(chunks: &[Value]) -> String {
    let mut body = String::new();
    for chunk in chunks {
        // One choices-array element as upstream sends it → wrap into the standard envelope.
        let line_value = if chunk.get("choices").is_some() {
            chunk.clone()
        } else {
            json!({
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "created": 0,
                "model": "mock-model",
                "choices": [chunk]
            })
        };
        body.push_str(&format!("data: {}\n\n", line_value));
    }
    // OpenAI terminator.
    body.push_str("data: [DONE]\n\n");
    body
}

/// Builder for a mock provider (configure, then [`MockProvider::start`]).
pub struct MockProvider {
    chat_response: Value,
    chat_stream: Option<Vec<Value>>,
    pending_error: Option<(u16, Value)>,
    models: Vec<String>,
}

impl MockProvider {
    /// Creates a mock with defaults (minimal non-stream completion, model list `["mock-model"]`).
    pub fn new() -> Self {
        Self {
            chat_response: default_chat_response(),
            chat_stream: None,
            pending_error: None,
            models: vec!["mock-model".to_string()],
        }
    }

    /// Scripts the response for `POST /v1/chat/completions` (returned verbatim as JSON).
    pub fn chat_response(mut self, value: Value) -> Self {
        self.chat_response = value;
        self
    }

    /// Scripts an SSE stream: one `data:` line per chunk + the `[DONE]` terminator.
    /// Each chunk is one choices-array element as upstream sends it (see module docs).
    pub fn chat_stream(mut self, chunks: Vec<Value>) -> Self {
        self.chat_stream = Some(chunks);
        self
    }

    /// Makes the **next** `POST /v1/chat/completions` request fail with `status` and
    /// `body` (one-shot; later requests fall back to the scripted response/stream).
    pub fn error(mut self, status: u16, body: Value) -> Self {
        self.pending_error = Some((status, body));
        self
    }

    /// Scripts the model list for `GET /v1/models`.
    pub fn models(mut self, list: Vec<String>) -> Self {
        self.models = list;
        self
    }

    /// Starts the mock server on an ephemeral port (live pre-bound listener — no race window).
    pub async fn start(self) -> Result<MockHandle> {
        let (listener, port) = crate::bind_ephemeral_listener().await?;

        let inner = Arc::new(MockInner {
            chat_response: self.chat_response,
            chat_stream: self.chat_stream,
            models: self.models,
            pending_error: Mutex::new(self.pending_error),
            requests: Mutex::new(Vec::new()),
        });

        let app = Router::new()
            .route("/v1/chat/completions", post(chat_completions_handler))
            .route("/v1/models", get(models_handler));
        // Bake the state in → `Router<()>`, which is what `axum::serve` accepts directly.
        let app = app.with_state(Arc::clone(&inner));

        // axum has no graceful-stop API → shutdown aborts this task (drops the listener).
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(MockHandle {
            base_url: format!("http://127.0.0.1:{port}"),
            inner,
            task,
        })
    }
}

impl Default for MockProvider {
    fn default() -> Self {
        Self::new()
    }
}

/// Runtime state shared with the axum handlers (thread-safe).
struct MockInner {
    chat_response: Value,
    chat_stream: Option<Vec<Value>>,
    models: Vec<String>,
    /// One-shot error for the next chat request.
    pending_error: Mutex<Option<(u16, Value)>>,
    /// Recorded `POST /v1/chat/completions` request bodies (in order).
    requests: Mutex<Vec<Value>>,
}

/// A running mock provider instance (see [`MockProvider::start`]).
pub struct MockHandle {
    /// Base URL of the live server, e.g. `http://127.0.0.1:54321`.
    pub base_url: String,
    inner: Arc<MockInner>,
    task: tokio::task::JoinHandle<()>,
}

impl MockHandle {
    /// Recorded request bodies of `POST /v1/chat/completions` (in arrival order).
    pub fn requests(&self) -> Vec<Value> {
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Stops the mock server (aborts the serve task; drops the listener socket).
    pub async fn shutdown(self) -> Result<()> {
        self.task.abort();
        Ok(())
    }
}

async fn chat_completions_handler(State(inner): State<Arc<MockInner>>, body: Bytes) -> Response {
    // Record every request body for assertions.
    let recorded = serde_json::from_slice::<Value>(&body)
        .unwrap_or_else(|_| json!(String::from_utf8_lossy(&body)));
    inner
        .requests
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(recorded);

    // One-shot error injection takes precedence for the next request.
    if let Some((status, err_body)) = inner
        .pending_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (status_code, Json(err_body)).into_response();
    }

    match &inner.chat_stream {
        Some(chunks) => {
            // SSE — same wire format as the gateway's own streaming path.
            let mut resp = Response::new(axum::body::Body::from(build_sse_body(chunks)));
            resp.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("text/event-stream"),
            );
            resp.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-cache"),
            );
            resp
        }
        None => Json(inner.chat_response.clone()).into_response(),
    }
}

async fn models_handler(State(inner): State<Arc<MockInner>>) -> Json<Value> {
    // Same envelope as the gateway's GET /v1/models handler.
    Json(json!({
        "object": "list",
        "data": inner.models.iter().map(|m| json!({
            "id": m, "object": "model", "created": 0, "owned_by": "mock"
        })).collect::<Vec<_>>()
    }))
}
