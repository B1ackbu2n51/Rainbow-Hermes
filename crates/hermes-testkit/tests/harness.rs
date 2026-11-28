//! WP-0.4: Tests of the test harness itself (hermes-testkit).
//!
//! Covers all three rigs through their public API only — exactly what Phases 1–7 will consume.

use anyhow::Result;
use hermes_testkit::{GatewayRig, GoldenRun, MockProvider};
use serde_json::{Value, json};

/// Test 1: gateway rig starts a real server on an ephemeral port, serves /api/status
/// with HTTP 200, and shuts down without hanging.
#[tokio::test]
async fn gateway_rig_serves_status_and_shuts_down() -> Result<()> {
    let result = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let handle = GatewayRig::start().await?;

        // Isolated state root with a real DB file inside.
        assert!(handle.state_root.is_dir(), "state root must exist");
        assert!(
            handle.state_root.join("hermes.db").exists(),
            "isolated hermes.db must exist under the temp state root"
        );

        // Real route on the live server: GET /api/status → 200 + healthy.
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/api/status", handle.base_url))
            .send()
            .await?;
        assert_eq!(resp.status(), 200, "GET /api/status must return 200");
        let body: Value = resp.json().await?;
        assert_eq!(body["status"], "healthy");

        // Graceful stop (no hang).
        handle.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("gateway rig test timed out (hang?)"))??;
    Ok(result)
}

/// Test 2: CLI golden — `--help` exits 0 and prints the usage header.
/// (Note: clap renders the bin name from argv[0] in the usage line, so we assert on the
/// "Usage:" header rather than a fixed binary-name string.)
#[tokio::test]
async fn cli_golden_help_exits_zero_with_usage() -> Result<()> {
    let output = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        GoldenRun::new().arg("--help").run().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("CLI --help timed out"))??;

    output.assert_success();
    output.assert_stdout_contains("Usage:");
    Ok(())
}

/// Test 3: CLI golden — a bogus subcommand exits non-zero.
#[tokio::test]
async fn cli_golden_bogus_subcommand_fails() -> Result<()> {
    let output = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        GoldenRun::new().arg("definitely-not-a-command").run().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("CLI bogus subcommand timed out"))??;

    output.assert_failure();
    Ok(())
}

/// Test 4: mock provider — default response is a valid completion, a scripted response
/// comes back verbatim, and exactly one request body (with the model field) is recorded.
#[tokio::test]
async fn mock_provider_chat_response_roundtrip() -> Result<()> {
    let client = reqwest::Client::new();

    // Default behavior: minimal valid non-stream completion.
    let handle = MockProvider::new().start().await?;
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(
            &json!({ "model": "mock-model", "messages": [{ "role": "user", "content": "Hallo" }] }),
        )
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await?;
    assert_eq!(body["object"], "chat.completion");
    assert!(body["choices"][0]["message"]["content"].is_string());
    handle.shutdown().await?;

    // Scripted response is returned verbatim.
    let scripted = json!({
        "id": "chatcmpl-scripted",
        "object": "chat.completion",
        "created": 7,
        "model": "scripted-model",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": "Skriptierte Antwort" },
            "finish_reason": "stop"
        }]
    });
    let handle = MockProvider::new()
        .chat_response(scripted.clone())
        .start()
        .await?;
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({ "model": "scripted-model", "messages": [{ "role": "user", "content": "Hallo" }] }))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await?;
    assert_eq!(body, scripted, "scripted response must come back verbatim");

    // Exactly one recorded request body, containing the model field.
    let requests = handle.requests();
    assert_eq!(requests.len(), 1, "exactly one chat request expected");
    assert!(
        requests[0].get("model").is_some(),
        "recorded body must contain 'model'"
    );
    handle.shutdown().await?;
    Ok(())
}

/// Test 5: mock provider — SSE stream delivers all scripted chunks in order, ending with [DONE].
#[tokio::test]
async fn mock_provider_streams_sse_chunks_in_order() -> Result<()> {
    let client = reqwest::Client::new();
    let handle = MockProvider::new()
        .chat_stream(vec![
            json!({ "index": 0, "delta": { "role": "assistant", "content": "" }, "finish_reason": null }),
            json!({ "index": 0, "delta": { "content": "Hallo " }, "finish_reason": null }),
            json!({ "index": 0, "delta": { "content": "Welt" }, "finish_reason": "stop" }),
        ])
        .start()
        .await?;

    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({ "model": "mock-model", "stream": true, "messages": [{ "role": "user", "content": "Hallo" }] }))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()?;
    assert!(
        content_type.contains("text/event-stream"),
        "SSE content type expected, got {content_type}"
    );

    let text = resp.text().await?;

    // Parse `data:` lines in order.
    let mut chunks: Vec<Value> = vec![];
    let mut saw_done = false;
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            let data = data.trim();
            if data == "[DONE]" {
                saw_done = true;
            } else {
                chunks.push(serde_json::from_str(data)?);
            }
        }
    }

    assert!(saw_done, "SSE stream must end with the [DONE] terminator");
    assert_eq!(
        chunks.len(),
        3,
        "all three scripted chunks expected in order"
    );
    // Each chunk is wrapped into a standard chat.completion.chunk envelope.
    for (i, c) in chunks.iter().enumerate() {
        assert_eq!(
            c["object"], "chat.completion.chunk",
            "chunk {i} must be a completion chunk"
        );
        let delta = &c["choices"][0]["delta"];
        match i {
            0 => assert_eq!(delta["content"], ""),
            1 => assert_eq!(delta["content"], "Hallo "),
            _ => assert_eq!(delta["content"], "Welt"),
        }
    }
    handle.shutdown().await?;
    Ok(())
}

/// Test 6: mock provider — injected error returns the scripted status + body (one-shot).
#[tokio::test]
async fn mock_provider_error_status_and_body() -> Result<()> {
    let client = reqwest::Client::new();
    let err_body = json!({ "error": { "message": "Rate limit exceeded", "type": "rate_limit_error", "code": 429 } });

    let handle = MockProvider::new()
        .error(429, err_body.clone())
        .start()
        .await?;
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(
            &json!({ "model": "mock-model", "messages": [{ "role": "user", "content": "Hallo" }] }),
        )
        .send()
        .await?;
    assert_eq!(resp.status(), 429, "injected error status expected");
    let body: Value = resp.json().await?;
    assert_eq!(body, err_body, "error body must match the scripted one");

    // One-shot: the next request falls back to the default completion.
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .json(&json!({ "model": "mock-model", "messages": [{ "role": "user", "content": "Nochmal" }] }))
        .send()
        .await?;
    assert_eq!(resp.status(), 200, "error must be one-shot");

    // Both requests were recorded.
    assert_eq!(handle.requests().len(), 2);
    handle.shutdown().await?;
    Ok(())
}

/// Test 7: isolation — two concurrent gateway rigs get different ports and independent
/// state roots, and both serve HTTP 200 simultaneously.
#[tokio::test]
async fn two_gateway_rigs_are_isolated() -> Result<()> {
    let (r1, r2) = tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let (h1, h2) = tokio::join!(GatewayRig::start(), GatewayRig::start());
        Ok::<_, anyhow::Error>((h1?, h2?))
    })
    .await
    .map_err(|_| anyhow::anyhow!("concurrent rig start timed out"))??;

    assert_ne!(r1.port, r2.port, "rigs must bind different ephemeral ports");
    assert_ne!(
        r1.state_root, r2.state_root,
        "rigs must use independent state roots"
    );

    // Both serve 200 simultaneously.
    let client = reqwest::Client::new();
    let (resp1, resp2) = tokio::join!(
        client.get(format!("{}/api/status", r1.base_url)).send(),
        client.get(format!("{}/api/status", r2.base_url)).send()
    );
    assert_eq!(resp1?.status(), 200);
    assert_eq!(resp2?.status(), 200);

    r1.shutdown().await?;
    r2.shutdown().await?;
    Ok(())
}
