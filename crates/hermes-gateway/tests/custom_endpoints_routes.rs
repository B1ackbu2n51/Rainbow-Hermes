//! WP-3.3: Integration tests for all 5 `/api/providers/custom-endpoints/*` gateway routes —
//! exercised against a **live** gateway via `GatewayRig`, with an in-test axum mock of the
//! OpenAI-compatible `/models` endpoint for the validate route.
//!
//! Route coverage:
//! - GET    /api/providers/custom-endpoints                     (list shape, key preview, G1 direct-config row)
//! - POST   /api/providers/custom-endpoints                     (create + update merge, key slot, make_default)
//! - POST   /api/providers/custom-endpoints/{id}/activate       (main-slot assignment roundtrip)
//! - DELETE /api/providers/custom-endpoints/{id}                (entry + key slot removed, main slot detached)
//! - POST   /api/providers/custom-endpoints/validate            (probe success / 401 / unreachable / empty URL)
//!
//! Storage contract verified against the StateDb directly: entries live under flat
//! `providers.<id>.*` keys; the API key never sits inside the entry — it is stored in a named
//! slot behind `key_env`, so no plaintext secret appears in the endpoint row.

use anyhow::{Context, Result};
use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use hermes_testkit::GatewayRig;
use serde_json::{Value, json};

// ─────────────── process-global env isolation (RUSTY_HERMES_HOME) ───────────────

/// Serializes the tests: `RUSTY_HERMES_HOME` is process-global and every test wants its own.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs `fut` with a fresh temp dir as `RUSTY_HERMES_HOME`.
async fn isolated<R>(fut: impl std::future::Future<Output = R>) -> R {
    let _guard = ENV_LOCK.lock().await;
    let tmp = tempfile::TempDir::new().expect("temp home dir");
    // Edition 2024: env mutation is unsafe (process-global, racy under parallel tests).
    unsafe { std::env::set_var("RUSTY_HERMES_HOME", tmp.path()) };
    let out = fut.await;
    unsafe { std::env::remove_var("RUSTY_HERMES_HOME") };
    drop(tmp);
    out
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

// ─────────────── in-test mock: OpenAI-compatible /models (served under /v1) ────────────

/// Starts a mock that answers `GET /v1/models` with two models (Bearer-gated); `GET /models`
/// 404s, which also exercises the validate route's `/v1` fallback.
async fn start_mock_models() -> String {
    let app = Router::new().route(
        "/v1/models",
        get(|headers: axum::http::HeaderMap| async move {
            let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
            if auth != "Bearer good-key" {
                return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid key" }))).into_response();
            }
            Json(json!({
                "data": [
                    { "id": "model-a" },
                    { "id": "model-b-high", "canonical_model": "model-b", "reasoning_effort": "high" }
                ]
            }))
            .into_response()
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock binds");
    let port = listener.local_addr().expect("mock addr").port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    format!("http://127.0.0.1:{port}")
}

// ─────────────── CRUD roundtrip (routes 8–11) ──────────────────────────────────────────

/// create → list → activate → update (key cleared, models merged) → delete — with the StateDb
/// checked directly at every step for the flat-key storage contract.
#[tokio::test]
async fn crud_roundtrip() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // ── create (route 9)
        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints"))
            .json(&json!({
                "name": "My Local",
                "base_url": "http://127.0.0.1:9/v1/",
                "model": "qwen-test",
                "api_key": "sk-secret-ep"
            }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(v["id"], "my-local", "{v}");

        // Storage contract: flat keys, key in its own slot behind key_env — never inside the entry.
        assert_eq!(
            handle.db.get_config("providers.my-local.base_url")?,
            Some("http://127.0.0.1:9/v1".to_string()),
            "trailing slash stripped"
        );
        assert_eq!(
            handle.db.get_config("providers.my-local.model")?,
            Some("qwen-test".into())
        );
        assert_eq!(
            handle.db.get_config("providers.my-local.key_env")?,
            Some("HERMES_CUSTOM_MY_LOCAL_API_KEY".to_string())
        );
        assert_eq!(
            handle.db.get_config("HERMES_CUSTOM_MY_LOCAL_API_KEY")?,
            Some("sk-secret-ep".into()),
            "key lives in its named slot"
        );
        assert_eq!(
            handle.db.get_config("providers.my-local.api_key")?,
            None,
            "no plaintext field"
        );

        // ── list (route 8)
        let v: Value = http
            .get(format!("{base}/api/providers/custom-endpoints"))
            .send()
            .await?
            .json()
            .await?;
        let endpoints = v["endpoints"].as_array().context("endpoints")?;
        assert_eq!(endpoints.len(), 1, "{v}");
        let row = &endpoints[0];
        assert_eq!(row["id"], "my-local");
        assert_eq!(row["name"], "My Local");
        assert_eq!(row["base_url"], "http://127.0.0.1:9/v1");
        assert_eq!(row["model"], "qwen-test");
        assert_eq!(row["has_api_key"], json!(true));
        assert_eq!(row["api_key_preview"], "${HERMES_CUSTOM_MY_LOCAL_API_KEY}");
        assert_eq!(row["is_current"], json!(false));
        assert_eq!(row["source"], "providers");
        // The secret itself never appears in the response.
        assert!(!v.to_string().contains("sk-secret-ep"));

        // ── activate (route 10)
        let v: Value = http
            .post(format!(
                "{base}/api/providers/custom-endpoints/my-local/activate"
            ))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(v["provider"], "my-local", "{v}");
        assert_eq!(v["model"], "qwen-test", "{v}");
        assert_eq!(
            handle.db.get_config("model.provider")?,
            Some("my-local".into())
        );
        assert_eq!(handle.db.get_config("model")?, Some("qwen-test".into()));

        // The list now marks the endpoint as current.
        let v: Value = http
            .get(format!("{base}/api/providers/custom-endpoints"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["endpoints"][0]["is_current"], json!(true), "{v}");
        assert_eq!(v["current"]["provider"], "my-local", "{v}");

        // ── update (route 9 again): new model, key cleared, discovered models merged.
        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints"))
            .json(&json!({
                "id": "my-local",
                "name": "My Local 2",
                "base_url": "http://127.0.0.1:9/v1",
                "model": "qwen-new",
                "api_key": "",
                "models": ["m1", "m2"]
            }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(v["id"], "my-local", "stored key kept verbatim: {v}");
        assert_eq!(
            handle.db.get_config("providers.my-local.model")?,
            Some("qwen-new".into())
        );
        assert_eq!(
            handle.db.get_config("HERMES_CUSTOM_MY_LOCAL_API_KEY")?,
            None,
            "blank clears the slot"
        );

        let v: Value = http
            .get(format!("{base}/api/providers/custom-endpoints"))
            .send()
            .await?
            .json()
            .await?;
        let row = &v["endpoints"][0];
        assert_eq!(row["name"], "My Local 2");
        assert_eq!(row["has_api_key"], json!(false));
        let models = row["models"].as_array().context("models")?;
        // Default model first, then the discovered catalogue.
        assert_eq!(
            models.iter().map(|m| m.as_str()).collect::<Vec<_>>(),
            vec![Some("qwen-new"), Some("m1"), Some("m2")]
        );

        // ── delete (route 11)
        let v: Value = http
            .delete(format!("{base}/api/providers/custom-endpoints/my-local"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(
            v["endpoints"].as_array().context("endpoints")?.len(),
            0,
            "{v}"
        );
        // Entry fields + key slot gone.
        assert_eq!(handle.db.get_config("providers.my-local.base_url")?, None);
        assert_eq!(
            handle.db.get_config("HERMES_CUSTOM_MY_LOCAL_API_KEY")?,
            None
        );
        // Main slot detached (it named the deleted endpoint).
        assert_eq!(handle.db.get_config("model.provider")?, None, "detached");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── make_default on create ────────────────────────────────────────────────

/// `make_default: true` assigns the main slot in the same write (route 9).
#[tokio::test]
async fn upsert_make_default_assigns_main_slot() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints"))
            .json(&json!({
                "name": "Default EP",
                "base_url": "http://127.0.0.1:8000/v1",
                "model": "vllm-model",
                "make_default": true
            }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(
            handle.db.get_config("model.provider")?,
            Some("default-ep".into())
        );
        assert_eq!(handle.db.get_config("model")?, Some("vllm-model".into()));

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── validate route (route 12) ─────────────────────────────────────────────

/// Probe success via the /v1 fallback, Bearer rejection, unreachable host, empty URL.
#[tokio::test]
async fn validate_route() -> Result<()> {
    isolated(async {
        let mock_url = start_mock_models().await;
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // Success: the mock serves under /v1 (the bare /models 404s → fallback is used).
        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints/validate"))
            .json(&json!({ "base_url": &mock_url, "api_key": "good-key" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(v["reachable"], json!(true), "{v}");
        let models = v["models"].as_array().context("models")?;
        assert_eq!(
            models.iter().map(|m| m.as_str()).collect::<Vec<_>>(),
            vec![Some("model-a"), Some("model-b-high")]
        );
        // Alias metadata survives in model_details.
        let details = v["model_details"].as_array().context("details")?;
        assert_eq!(details[1]["canonical_model"], "model-b", "{v}");

        // Wrong key → 401 → rejected (reachable).
        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints/validate"))
            .json(&json!({ "base_url": &mock_url, "api_key": "bad-key" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(false), "{v}");
        assert_eq!(v["reachable"], json!(true), "{v}");
        assert!(
            v["message"].as_str().context("msg")?.contains("abgelehnt"),
            "{v}"
        );

        // Unreachable host (closed port) → reachable:false.
        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints/validate"))
            .json(&json!({ "base_url": "http://127.0.0.1:1/v1" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(false), "{v}");
        assert_eq!(v["reachable"], json!(false), "{v}");

        // Empty URL → short-circuit without a probe.
        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints/validate"))
            .json(&json!({ "base_url": "" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(false), "{v}");
        assert!(
            v["message"]
                .as_str()
                .context("msg")?
                .contains("Endpunkt-URL"),
            "{v}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── error envelopes + profile scoping ─────────────────────────────────────

/// Validation 400s, unknown-id 404s, unknown-profile 404 (German envelopes).
#[tokio::test]
async fn error_envelopes_and_profile_scope() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // Missing name → 400.
        let resp = http
            .post(format!("{base}/api/providers/custom-endpoints"))
            .json(&json!({ "name": "", "base_url": "http://x/v1", "model": "m" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"].as_str().context("err")?.contains("Name fehlt"),
            "{v}"
        );

        // Missing scheme → 400.
        let resp = http
            .post(format!("{base}/api/providers/custom-endpoints"))
            .json(&json!({ "name": "X", "base_url": "notaurl", "model": "m" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"].as_str().context("err")?.contains("Scheme"),
            "{v}"
        );

        // Unknown endpoint activate/delete → 404.
        for (method, url) in [
            (
                "POST",
                format!("{base}/api/providers/custom-endpoints/ghost/activate"),
            ),
            (
                "DELETE",
                format!("{base}/api/providers/custom-endpoints/ghost"),
            ),
        ] {
            let resp = match method {
                "POST" => http.post(&url).send().await?,
                _ => http.delete(&url).send().await?,
            };
            assert_eq!(resp.status(), 404, "{method}");
            let v: Value = resp.json().await?;
            assert!(
                v["error"]
                    .as_str()
                    .context("err")?
                    .contains("nicht gefunden"),
                "{v}"
            );
        }

        // Unknown named profile → 404 (list + upsert).
        let resp = http
            .get(format!(
                "{base}/api/providers/custom-endpoints?profile=no-such-profile-xyz"
            ))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);
        let v: Value = resp.json().await?;
        assert!(
            v["error"].as_str().context("err")?.contains("Profil"),
            "{v}"
        );

        let resp = http
            .post(format!(
                "{base}/api/providers/custom-endpoints?profile=no-such-profile-xyz"
            ))
            .json(&json!({ "name": "X", "base_url": "http://x/v1", "model": "m" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);
        let v: Value = resp.json().await?;
        assert!(
            v["error"].as_str().context("err")?.contains("Profil"),
            "{v}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── G1: the legacy bare-custom slot keeps working ─────────────────────────

/// A hand-written `provider: custom` + `custom.endpoint.url` (the fork's pre-WP-3.3 shape) is
/// still surfaced — as a direct-config row — and nothing about it changed.
#[tokio::test]
async fn g1_direct_config_row_still_works() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "custom")?;
        handle.db.set_config("model", "qwen3.5-9b-evil")?;
        handle
            .db
            .set_config("custom.endpoint.url", "http://127.0.0.1:1234/v1")?;
        let http = client();
        let base = handle.base_url.clone();

        let v: Value = http
            .get(format!("{base}/api/providers/custom-endpoints"))
            .send()
            .await?
            .json()
            .await?;
        let endpoints = v["endpoints"].as_array().context("endpoints")?;
        assert_eq!(endpoints.len(), 1, "{v}");
        assert_eq!(endpoints[0]["id"], "custom", "{v}");
        assert_eq!(endpoints[0]["source"], "direct-config", "{v}");
        assert_eq!(endpoints[0]["is_current"], json!(true), "{v}");
        assert_eq!(endpoints[0]["base_url"], "http://127.0.0.1:1234/v1", "{v}");
        assert_eq!(v["current"]["provider"], "custom", "{v}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── runtime integration (additive hermes-agent branch) ────────────────────

/// An activated endpoint resolves at the agent layer: `providers.<id>.base_url` + the key_env
/// slot feed the inference provider (the WP-3.3 additive branch in resolve_provider_endpoint).
#[tokio::test]
async fn activated_endpoint_resolves_at_agent_layer() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        let v: Value = http
            .post(format!("{base}/api/providers/custom-endpoints"))
            .json(&json!({
                "name": "Runtime EP",
                "base_url": "http://127.0.0.1:9/v1",
                "model": "rt-model",
                "api_key": "sk-runtime"
            }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");

        let v: Value = http
            .post(format!(
                "{base}/api/providers/custom-endpoints/runtime-ep/activate"
            ))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], json!(true), "{v}");

        // The agent's resolver (same code path run_turn uses) finds base + key.
        let configs = handle.db.get_all_configs()?;
        let provider_name = configs.get("model.provider").cloned().unwrap_or_default();
        assert_eq!(provider_name, "runtime-ep");
        let (url, key) = hermes_agent::AgentLoop::resolve_provider_endpoint(
            &configs,
            &provider_name.to_lowercase(),
        );
        assert_eq!(url, "http://127.0.0.1:9/v1");
        assert_eq!(key.as_deref(), Some("sk-runtime"));

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
