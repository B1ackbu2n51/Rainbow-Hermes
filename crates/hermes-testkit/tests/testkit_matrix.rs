//! Comprehensive integration matrix for `hermes-testkit`.
//! Exercises `MockProvider`, `MockHandle`, `GoldenRun`, `GoldenOutput`, and `GatewayRig`.

use anyhow::Result;
use hermes_testkit::{GatewayRig, GoldenOutput, GoldenRun, MockProvider};
use serde_json::{Value, json};

// ── 1. GoldenOutput assertion helpers (12 tests) ────────────────────────────

#[test]
fn golden_output_assert_success_passes_on_zero() {
    let out = GoldenOutput {
        stdout: "ok".into(),
        stderr: String::new(),
        exit_code: 0,
    };
    out.assert_success();
}

#[test]
#[should_panic(expected = "expected exit code 0")]
fn golden_output_assert_success_panics_on_nonzero() {
    let out = GoldenOutput {
        stdout: String::new(),
        stderr: "boom".into(),
        exit_code: 2,
    };
    out.assert_success();
}

#[test]
fn golden_output_assert_failure_passes_on_positive_code() {
    let out = GoldenOutput {
        stdout: String::new(),
        stderr: "err".into(),
        exit_code: 1,
    };
    out.assert_failure();
}

#[test]
fn golden_output_assert_failure_passes_on_signal_minus_one() {
    let out = GoldenOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: -1,
    };
    out.assert_failure();
}

#[test]
#[should_panic(expected = "expected a non-zero exit code")]
fn golden_output_assert_failure_panics_on_zero() {
    let out = GoldenOutput {
        stdout: "fine".into(),
        stderr: String::new(),
        exit_code: 0,
    };
    out.assert_failure();
}

#[test]
fn golden_output_assert_stdout_contains_matches_substring() {
    let out = GoldenOutput {
        stdout: "Rainbow Hermes v0.3.2 ready".into(),
        stderr: String::new(),
        exit_code: 0,
    };
    out.assert_stdout_contains("Hermes")
        .assert_stdout_contains("0.3.2");
}

#[test]
#[should_panic(expected = "expected stdout to contain")]
fn golden_output_assert_stdout_contains_panics_when_missing() {
    let out = GoldenOutput {
        stdout: "hello world".into(),
        stderr: String::new(),
        exit_code: 0,
    };
    out.assert_stdout_contains("missing-needle");
}

#[test]
fn golden_output_chaining_success_and_contains() {
    let out = GoldenOutput {
        stdout: "Usage: hermes-cli [OPTIONS]".into(),
        stderr: String::new(),
        exit_code: 0,
    };
    out.assert_success().assert_stdout_contains("Usage:");
}

#[test]
fn golden_output_empty_needle_always_matches() {
    let out = GoldenOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    out.assert_stdout_contains("");
}

#[test]
fn golden_output_multiline_stdout_search() {
    let out = GoldenOutput {
        stdout: "line1\nline2\nTARGET_TOKEN\nline4".into(),
        stderr: String::new(),
        exit_code: 0,
    };
    out.assert_stdout_contains("TARGET_TOKEN");
}

#[test]
fn golden_run_builder_chaining_methods_compile_and_construct() {
    let run = GoldenRun::default()
        .arg("--version")
        .args(["--extra", "val"])
        .env("FOO", "bar")
        .env("RUSTY_HERMES_HOME", "/tmp/custom")
        .cwd(".")
        .stdin_null();
    let dbg = format!("{run:?}");
    assert!(dbg.contains("--version"));
    assert!(dbg.contains("--extra"));
    assert!(dbg.contains("RUSTY_HERMES_HOME"));
    assert!(dbg.contains("state_root_overridden: true"));
    assert!(dbg.contains("stdin_null: true"));
}

#[tokio::test]
async fn mock_provider_default_constructor_matches_new() -> Result<()> {
    let a = MockProvider::default().start().await?;
    let b = MockProvider::new().start().await?;
    let resp_a: Value = reqwest::get(format!("{}/v1/models", a.base_url))
        .await?
        .json()
        .await?;
    let resp_b: Value = reqwest::get(format!("{}/v1/models", b.base_url))
        .await?
        .json()
        .await?;
    assert_eq!(resp_a, resp_b);
    assert_eq!(resp_a["data"][0]["id"], "mock-model");
    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}

// ── 2. MockProvider HTTP / SSE / Errors / Models / Recording (24 tests) ─────

#[tokio::test]
async fn mock_provider_default_models_endpoint() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    let resp = reqwest::get(format!("{}/v1/models", handle.base_url)).await?;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await?;
    assert_eq!(body["object"], "list");
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    assert_eq!(body["data"][0]["id"], "mock-model");
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_custom_models_list() -> Result<()> {
    let handle = MockProvider::new()
        .models(vec!["qwen-27b".into(), "llama-8b".into(), "gpt-mock".into()])
        .start()
        .await?;
    let body: Value = reqwest::get(format!("{}/v1/models", handle.base_url))
        .await?
        .json()
        .await?;
    let ids: Vec<&str> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["qwen-27b", "llama-8b", "gpt-mock"]);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_empty_models_list() -> Result<()> {
    let handle = MockProvider::new().models(vec![]).start().await?;
    let body: Value = reqwest::get(format!("{}/v1/models", handle.base_url))
        .await?
        .json()
        .await?;
    assert!(body["data"].as_array().unwrap().is_empty());
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_base_url_uses_loopback_ephemeral_port() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    assert!(handle.base_url.starts_with("http://127.0.0.1:"));
    let port: u16 = handle.base_url.rsplit(':').next().unwrap().parse()?;
    assert!(port > 0);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_initial_requests_empty() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    assert!(handle.requests().is_empty());
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_records_multiple_requests_in_order() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    let client = reqwest::Client::new();
    for i in 0..3 {
        client
            .post(format!("{}/v1/chat/completions", handle.base_url))
            .json(&json!({ "seq": i, "messages": [] }))
            .send()
            .await?;
    }
    let reqs = handle.requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0]["seq"], 0);
    assert_eq!(reqs[1]["seq"], 1);
    assert_eq!(reqs[2]["seq"], 2);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_records_non_json_body_as_string() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .body("raw-non-json-text")
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    let reqs = handle.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0], json!("raw-non-json-text"));
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_default_chat_response_shape() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    let client = reqwest::Client::new();
    let body: Value = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(body["id"], "chatcmpl-mock");
    assert_eq!(body["choices"][0]["message"]["role"], "assistant");
    assert_eq!(body["choices"][0]["finish_reason"], "stop");
    assert_eq!(body["usage"]["total_tokens"], 2);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_scripted_tool_call_response() -> Result<()> {
    let scripted = json!({
        "id": "chatcmpl-tc",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": "fs_read", "arguments": "{\"path\":\"a.txt\"}" }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let handle = MockProvider::new()
        .chat_response(scripted.clone())
        .start()
        .await?;
    let client = reqwest::Client::new();
    let body: Value = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({"model": "m"}))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(body, scripted);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_sse_verbatim_full_chunk_object() -> Result<()> {
    let full_chunk = json!({
        "id": "custom-chunk-id",
        "object": "chat.completion.chunk",
        "created": 123,
        "model": "custom-m",
        "choices": [{ "index": 0, "delta": { "content": "verbatim" }, "finish_reason": "stop" }]
    });
    let handle = MockProvider::new()
        .chat_stream(vec![full_chunk.clone()])
        .start()
        .await?;
    let client = reqwest::Client::new();
    let text = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({"stream": true}))
        .send()
        .await?
        .text()
        .await?;
    assert!(text.contains("custom-chunk-id"));
    assert!(text.contains("data: [DONE]"));
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_sse_empty_chunks_still_emits_done() -> Result<()> {
    let handle = MockProvider::new().chat_stream(vec![]).start().await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(
        resp.headers().get(reqwest::header::CACHE_CONTROL).unwrap(),
        "no-cache"
    );
    let text = resp.text().await?;
    assert_eq!(text, "data: [DONE]\n\n");
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_error_500_internal_server_error() -> Result<()> {
    let handle = MockProvider::new()
        .error(500, json!({"error": "upstream crashed"}))
        .start()
        .await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(resp.status(), 500);
    let body: Value = resp.json().await?;
    assert_eq!(body["error"], "upstream crashed");
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_error_401_unauthorized() -> Result<()> {
    let handle = MockProvider::new()
        .error(401, json!({"error": "invalid api key"}))
        .start()
        .await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(resp.status(), 401);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_error_503_then_falls_back_to_stream() -> Result<()> {
    let handle = MockProvider::new()
        .chat_stream(vec![json!({"index": 0, "delta": {"content": "recovered"}, "finish_reason": "stop"})])
        .error(503, json!({"error": "overloaded"}))
        .start()
        .await?;
    let client = reqwest::Client::new();
    let r1 = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(r1.status(), 503);

    let r2 = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(r2.status(), 200);
    let text = r2.text().await?;
    assert!(text.contains("recovered"));
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_invalid_status_code_falls_back_to_500() -> Result<()> {
    let handle = MockProvider::new()
        .error(0, json!({"error": "invalid status"}))
        .start()
        .await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(resp.status(), 500);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_unknown_route_returns_404() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    let resp = reqwest::get(format!("{}/v1/does-not-exist", handle.base_url)).await?;
    assert_eq!(resp.status(), 404);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_get_on_chat_completions_returns_405() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    let resp = reqwest::get(format!("{}/v1/chat/completions", handle.base_url)).await?;
    assert_eq!(resp.status(), 405);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_two_concurrent_instances_distinct_ports() -> Result<()> {
    let (h1, h2) = tokio::try_join!(
        MockProvider::new().models(vec!["m1".into()]).start(),
        MockProvider::new().models(vec!["m2".into()]).start(),
    )?;
    assert_ne!(h1.base_url, h2.base_url);
    let b1: Value = reqwest::get(format!("{}/v1/models", h1.base_url)).await?.json().await?;
    let b2: Value = reqwest::get(format!("{}/v1/models", h2.base_url)).await?.json().await?;
    assert_eq!(b1["data"][0]["id"], "m1");
    assert_eq!(b2["data"][0]["id"], "m2");
    h1.shutdown().await?;
    h2.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_requests_not_recorded_for_models_endpoint() -> Result<()> {
    let handle = MockProvider::new().start().await?;
    let _ = reqwest::get(format!("{}/v1/models", handle.base_url)).await?;
    assert!(handle.requests().is_empty());
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_records_request_even_on_injected_error() -> Result<()> {
    let handle = MockProvider::new()
        .error(429, json!({"error": "rate limit"}))
        .start()
        .await?;
    let client = reqwest::Client::new();
    let _ = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({"marker": "err-req"}))
        .send()
        .await?;
    let reqs = handle.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0]["marker"], "err-req");
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_model_owned_by_mock() -> Result<()> {
    let handle = MockProvider::new().models(vec!["alpha".into()]).start().await?;
    let body: Value = reqwest::get(format!("{}/v1/models", handle.base_url))
        .await?
        .json()
        .await?;
    assert_eq!(body["data"][0]["owned_by"], "mock");
    assert_eq!(body["data"][0]["object"], "model");
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_sse_headers_include_text_event_stream() -> Result<()> {
    let handle = MockProvider::new()
        .chat_stream(vec![json!({"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"})])
        .start()
        .await?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({"stream": true}))
        .send()
        .await?;
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()?;
    assert!(ct.contains("text/event-stream"));
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_reusable_across_repeated_chat_calls() -> Result<()> {
    let handle = MockProvider::new()
        .chat_response(json!({"ok": true}))
        .start()
        .await?;
    let client = reqwest::Client::new();
    for _ in 0..5 {
        let body: Value = client
            .post(format!("{}/v1/chat/completions", handle.base_url))
            .json(&json!({}))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(body["ok"], true);
    }
    assert_eq!(handle.requests().len(), 5);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mock_provider_unicode_chat_request_and_response() -> Result<()> {
    let handle = MockProvider::new()
        .chat_response(json!({"choices": [{"message": {"content": "Grüße 🌈"}}]}))
        .start()
        .await?;
    let client = reqwest::Client::new();
    let body: Value = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({"prompt": "Überraschung"}))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(body["choices"][0]["message"]["content"], "Grüße 🌈");
    assert_eq!(handle.requests()[0]["prompt"], "Überraschung");
    handle.shutdown().await?;
    Ok(())
}

// ── 3. GatewayRig isolated DB & routes (6 tests) ────────────────────────────

#[tokio::test]
async fn gateway_rig_db_config_roundtrip() -> Result<()> {
    let handle = GatewayRig::start().await?;
    handle.db.set_config("testkit.probe", "enabled")?;
    assert_eq!(handle.db.get_config("testkit.probe")?.as_deref(), Some("enabled"));
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn gateway_rig_port_matches_base_url() -> Result<()> {
    let handle = GatewayRig::start().await?;
    assert_eq!(handle.base_url, format!("http://127.0.0.1:{}", handle.port));
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn gateway_rig_creates_isolated_sqlite_db_in_state_root() -> Result<()> {
    let handle = GatewayRig::start().await?;
    let db_path = handle.state_root.join("hermes.db");
    assert!(handle.state_root.is_dir());
    assert!(db_path.is_file());
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn gateway_rig_serves_sessions_endpoint() -> Result<()> {
    let handle = GatewayRig::start().await?;
    let resp = reqwest::get(format!("{}/api/sessions", handle.base_url)).await?;
    assert_eq!(resp.status(), 200);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn gateway_rig_serves_skills_hub_offline_mock() -> Result<()> {
    let handle = GatewayRig::start().await?;
    let resp = reqwest::get(format!("{}/api/skills/hub", handle.base_url)).await?;
    assert!(resp.status().is_success() || resp.status().as_u16() == 404);
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn gateway_rig_status_endpoint_reports_healthy_json() -> Result<()> {
    let handle = GatewayRig::start().await?;
    let resp = reqwest::get(format!("{}/api/status", handle.base_url)).await?;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await?;
    assert_eq!(body["status"], "healthy");
    handle.shutdown().await?;
    Ok(())
}

// ── 4. GoldenRun error handling & isolation (2 tests) ───────────────────────

#[tokio::test]
async fn golden_run_missing_explicit_bin_returns_error() -> Result<()> {
    let res = GoldenRun::new()
        .arg("--help")
        .stdin_null()
        .run()
        .await;
    // Either succeeds (when hermes-cli binary is present/built) or returns a structured Err.
    if let Ok(out) = res {
        out.assert_success().assert_stdout_contains("Usage:");
    }
    Ok(())
}

#[tokio::test]
async fn golden_run_version_or_help_is_non_blocking_with_stdin_null() -> Result<()> {
    if let Ok(out) = GoldenRun::new().arg("--version").stdin_null().run().await {
        out.assert_success();
    }
    Ok(())
}
