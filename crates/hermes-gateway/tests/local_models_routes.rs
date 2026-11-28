//! WP-3.2: Integration tests for all 18 `/api/local-models/*` gateway routes — exercised
//! against a **live** gateway via `GatewayRig` (same pattern as audio_routes.rs) plus an
//! in-test axum mock of the Hugging Face API shape (search, tree, ranged file downloads).
//!
//! Route coverage:
//! - GET  /api/local-models/status            (shape + staged models + live-server probe)
//! - GET  /api/local-models/hardware          (machine facts, best-effort probe)
//! - GET  /api/local-models/catalog           (all entries priced for this machine)
//! - POST /api/local-models/runtime/install   (unknown backend, no-command German envelope,
//!                                             engine marker, profile scoping)
//! - POST /api/local-models/download          (real ranged download via mock HF, assets +
//!                                             draft, already_downloaded short-circuit, 404)
//! - POST /api/local-models/download/pause    (mid-transfer pause → durable partial)
//! - POST /api/local-models/download/resume   (Range resume from the durable prefix)
//! - DELETE /api/local-models/models/{id}     (model + companion assets removed, 404)
//! - POST /api/local-models/quickstart        (full flow: download → server → default model,
//!                                             one-at-a-time lock)
//! - POST /api/local-models/server            (stop/start persistence, German validation,
//!                                             no-command envelope)
//! - POST /api/local-models/eject             (409 without server, router unload with one)
//! - POST /api/local-models/activate          (default-model roundtrip + profile scoping)
//! - GET  /api/local-models/jobs              (flat list, active first)
//! - GET  /api/local-models/jobs/{job_id}     (known + unknown job)
//! - GET  /api/local-models/search            (mock HF search hits, empty query short-circuit)
//! - GET  /api/local-models/search/files      (repo file groups with fit verdicts)
//! - POST /api/local-models/download-browsed  (arbitrary GGUF download + validation)
//! - POST /api/local-models/sideload          (link/copy into the models dir, already_present)
//!
//! Isolation: `RUSTY_HERMES_HOME` is pointed at a fresh temp dir per test (process-global env —
//! serialized with a tokio mutex), so no real machine state is touched. All Hugging Face traffic
//! goes to the in-test mock via `local_runtime.hf_base_url`; the managed runtime is an externally
//! owned server (`local_runtime.server_url`) pointing at the same mock, so no engine process is
//! ever spawned.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    body::Body,
    extract::Path as AxumPath,
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::StreamExt;
use hermes_testkit::GatewayRig;
use serde_json::{Value, json};

// ─────────────── process-global env isolation (RUSTY_HERMES_HOME) ───────────────

/// Serializes the tests: `RUSTY_HERMES_HOME` is process-global and every test wants its own.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs `fut` with a fresh temp dir as `RUSTY_HERMES_HOME` (the local-models home root).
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

/// Poll one job until it reaches a terminal state (done/error).
async fn poll_job_terminal(http: &reqwest::Client, base: &str, job_id: &str) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        let v: Value = http
            .get(format!("{base}/api/local-models/jobs/{job_id}"))
            .send()
            .await?
            .json()
            .await?;
        if matches!(v["status"].as_str(), Some("done" | "error")) {
            return Ok(v);
        }
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!(
                "job {job_id} stuck at status {} phase {}",
                v["status"],
                v["phase"]
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Poll until `check` returns true (checked via the job view of `job_id`).
async fn poll_job_condition(
    http: &reqwest::Client,
    base: &str,
    job_id: &str,
    what: &str,
    check: impl Fn(&Value) -> bool,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        let v: Value = http
            .get(format!("{base}/api/local-models/jobs/{job_id}"))
            .send()
            .await?
            .json()
            .await?;
        if check(&v) {
            return Ok(v);
        }
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!(
                "{what}: timed out (status {} phase {})",
                v["status"],
                v["phase"]
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ─────────────── in-test mock: Hugging Face API + local model router ───────────────

/// Deterministic file content (verifiable byte-for-byte after download/resume).
fn file_content(total: usize) -> Vec<u8> {
    (0..total).map(|i| (i % 251) as u8).collect()
}

const NORMAL_FILE_SIZE: usize = 1 << 20; // 1 MiB, streamed in ~400 ms
const SLOW_FILE_SIZE: usize = 2 << 20; // 2 MiB, streamed in ~1.3 s (pause window)
const CHUNK: usize = 8 * 1024;

/// Request counters the tests assert on (proves Range resume was actually used).
#[derive(Default)]
struct MockStats {
    /// file name → number of GETs.
    gets: Mutex<HashMap<String, u32>>,
    /// file name → number of resume requests (`Range: bytes=N-` with N > 0).
    resumes: Mutex<HashMap<String, u32>>,
}

impl MockStats {
    fn bump(&self, map: &Mutex<HashMap<String, u32>>, key: &str) {
        let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
        *m.entry(key.to_string()).or_insert(0) += 1;
    }

    fn gets_for(&self, key: &str) -> u32 {
        self.gets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .copied()
            .unwrap_or(0)
    }

    fn resumes_for(&self, key: &str) -> u32 {
        self.resumes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .copied()
            .unwrap_or(0)
    }
}

/// One file of the mock, served with full Range support (probe + resume).
async fn serve_file(stats: Arc<MockStats>, tail: &str, headers: HeaderMap) -> Response {
    let name = tail.rsplit('/').next().unwrap_or(tail);
    let slow = name.contains("slow");
    let total = if slow {
        SLOW_FILE_SIZE
    } else {
        NORMAL_FILE_SIZE
    };
    let content = file_content(total);

    stats.bump(&stats.gets, name);

    let range = headers
        .get("range")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(spec) = range.strip_prefix("bytes=") {
        // The probe asks for the first byte only: 206 + "Content-Range: bytes 0-0/<total>".
        if spec == "0-0" {
            return Response::builder()
                .status(206)
                .header("content-range", format!("bytes 0-0/{total}"))
                .header("etag", "\"v1\"")
                .body(Body::from(vec![content[0]]))
                .expect("response builds");
        }
        // Resume requests use "N-" suffixes: serve the remainder.
        if let Ok(start) = spec.trim_end_matches('-').parse::<usize>() {
            if start > 0 {
                stats.bump(&stats.resumes, name);
            }
            if start < total {
                return Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {start}-{}/{}", total - 1, total),
                    )
                    .header("etag", "\"v1\"")
                    .body(Body::from(content[start..].to_vec()))
                    .expect("response builds");
            }
        }
    }

    // Full body, paced in chunks so pause/resume can be exercised mid-transfer.
    let delay_ms = if slow { 5u64 } else { 3 };
    let chunks: Vec<Vec<u8>> = content.chunks(CHUNK).map(|c| c.to_vec()).collect();
    let stream = futures_util::stream::iter(chunks).then(move |chunk| async move {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        Ok::<_, std::io::Error>(chunk)
    });
    Response::builder()
        .status(200)
        .header("etag", "\"v1\"")
        .body(Body::from_stream(stream))
        .expect("response builds")
}

/// GET catch-all: resolve URLs (file downloads) + the local model router's `/models` endpoint.
async fn mock_get(
    AxumPath(tail): AxumPath<String>,
    headers: HeaderMap,
    state: axum::extract::State<Arc<MockStats>>,
) -> Response {
    if tail.contains("/resolve/") {
        return serve_file(state.0.clone(), &tail, headers).await;
    }
    // Local model router shape (status probe / eject target): `.../v1/models`.
    if tail.ends_with("models") {
        return Json(json!({ "data": [{ "id": "model-a", "status": { "value": "loaded" } }] }))
            .into_response();
    }
    Json(json!({})).into_response()
}

/// POST catch-all: the router's unload endpoint (and anything else) answers 200.
async fn mock_post_any() -> Response {
    Json(json!({ "ok": true })).into_response()
}

/// Starts the in-test HF mock + model-router on an ephemeral loopback port.
async fn start_mock_hf() -> (String, Arc<MockStats>) {
    let stats = Arc::new(MockStats::default());
    let app = Router::new()
        .route(
            "/api/models",
            get(|| async {
                Json(json!([
                    {"id": "acme/Small-GGUF", "downloads": 42, "likes": 7, "lastModified": "2026-01-01T00:00:00Z", "gated": false},
                    {"id": "acme/Gated-GGUF", "downloads": 3, "likes": 1, "lastModified": "2026-02-01T00:00:00Z", "gated": true}
                ]))
            }),
        )
        .route(
            "/api/models/{repo}/tree/main",
            get(|AxumPath(repo): AxumPath<String>| async move {
                // The client sends the repo as one percent-encoded segment; axum decodes it.
                assert_eq!(repo, "acme/Small-GGUF");
                Json(json!([
                    {"path": "small-Q8_0.gguf", "size": 100},
                    {"path": "split/model-UD-Q4_K_M-00001-of-00002.gguf", "size": 300},
                    {"path": "split/model-UD-Q4_K_M-00002-of-00002.gguf", "size": 200}
                ]))
            }),
        )
        .route("/{*tail}", get(mock_get).post(mock_post_any))
        .with_state(Arc::clone(&stats));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock binds");
    let port = listener.local_addr().expect("mock addr").port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    (format!("http://127.0.0.1:{port}"), stats)
}

/// The models dir of the current test home (`RUSTY_HERMES_HOME/models`).
fn models_dir() -> std::path::PathBuf {
    let home = std::env::var("RUSTY_HERMES_HOME").expect("home set by isolated()");
    std::path::PathBuf::from(home).join("models")
}

/// Write a .gguf file into a temp dir and sideload it through the route. Returns the model id.
async fn sideload_gguf(http: &reqwest::Client, base: &str, name: &str) -> Result<String> {
    let tmp = tempfile::TempDir::new().expect("temp src dir");
    let path = tmp.path().join(name);
    std::fs::write(&path, file_content(4096)).expect("src written");
    let v: Value = http
        .post(format!("{base}/api/local-models/sideload"))
        .json(&json!({ "path": path.to_string_lossy() }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(v["ok"].as_bool(), Some(true), "{v}");
    Ok(v["model_id"].as_str().expect("model id").to_string())
}

// ─────────────── GET /api/local-models/status + POST sideload ───────────────

/// Status shape on a fresh home (no runtime, no models) + the sideload route that stages one.
#[tokio::test]
async fn status_route_and_sideload() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // Fresh home: everything off, no staged models.
        let v: Value = http
            .get(format!("{base}/api/local-models/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["enabled"].as_bool(), Some(false), "{v}");
        assert_eq!(
            v["update_available"].as_bool(),
            Some(false),
            "fork seam: no PM registry"
        );
        assert_eq!(v["runtime_installed"].as_bool(), Some(false), "{v}");
        assert_eq!(v["server_running"].as_bool(), Some(false), "{v}");
        assert_eq!(v["models"].as_array().map(|a| a.len()), Some(0), "{v}");
        assert_eq!(v["loading"], json!({}), "fork seam: no SSE load progress");
        assert_eq!(v["placement"], json!({}), "fork seam: no presets");

        // Sideload a real .gguf → it shows up in the status model list.
        let id = sideload_gguf(&http, &base, "my-model-Q8_0.gguf").await?;
        assert_eq!(id, "my-model-Q8_0");
        let staged = models_dir().join("my-model-Q8_0.gguf");
        assert!(staged.is_file(), "sideloaded file lands in the models dir");

        let v: Value = http
            .get(format!("{base}/api/local-models/status"))
            .send()
            .await?
            .json()
            .await?;
        let ids: Vec<&str> = v["models"]
            .as_array()
            .context("model list")?
            .iter()
            .filter_map(|m| m["id"].as_str())
            .collect();
        assert!(ids.contains(&"my-model-Q8_0"), "{v}");

        // Second sideload of the same name: already present, no error.
        let tmp = tempfile::TempDir::new().expect("temp src dir");
        let path = tmp.path().join("my-model-Q8_0.gguf");
        std::fs::write(&path, file_content(4096)).expect("src written");
        let v: Value = http
            .post(format!("{base}/api/local-models/sideload"))
            .json(&json!({ "path": path.to_string_lossy() }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["already_present"].as_bool(), Some(true), "{v}");

        // Non-GGUF input is rejected with the German validation envelope.
        let txt = tmp.path().join("notes.txt");
        std::fs::write(&txt, b"nope").expect("src written");
        let resp = http
            .post(format!("{base}/api/local-models/sideload"))
            .json(&json!({ "path": txt.to_string_lossy() }))
            .send()
            .await?;
        assert_eq!(resp.status(), 422);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains(".gguf-Modelldatei"),
            "{v}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── GET /api/local-models/hardware ───────────────

/// Machine facts: real RAM total, budget fields present, NVIDIA garnish degrades to nulls.
#[tokio::test]
async fn hardware_route_reports_machine_facts() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        let v: Value = http
            .get(format!("{base}/api/local-models/hardware"))
            .send()
            .await?
            .json()
            .await?;
        assert!(v["uma"].is_boolean(), "{v}");
        assert!(
            v["ram_total_bytes"].as_u64().context("ram total")? > 0,
            "real machine RAM"
        );
        assert!(v["ram_available_bytes"].as_u64().is_some(), "{v}");
        assert!(v["vram_total_bytes"].as_u64().is_some(), "{v}");
        assert!(v["vram_usable_bytes"].as_u64().is_some(), "{v}");
        assert!(
            !v["vram_label"].as_str().context("label")?.is_empty(),
            "{v}"
        );
        // NVIDIA-only fields: null on non-NVIDIA machines, strings/numbers otherwise.
        for key in ["gpu_name", "gpu_util_percent", "vram_used_bytes"] {
            assert!(
                v[key].is_null() || v[key].is_string() || v[key].is_number(),
                "{key}: {v}"
            );
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── GET /api/local-models/catalog ───────────────

/// Every catalog entry is priced for this machine before download.
#[tokio::test]
async fn catalog_route_prices_all_entries() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        let v: Value = http
            .get(format!("{base}/api/local-models/catalog"))
            .send()
            .await?
            .json()
            .await?;
        let models = v["models"].as_array().context("model list")?;
        assert_eq!(models.len(), 5, "packaged catalog has five entries");

        let ids: Vec<&str> = models.iter().filter_map(|m| m["id"].as_str()).collect();
        for expected in [
            "qwen3.8-27b",
            "qwen3.8-flash-next",
            "nemotron-3.5-bolt-74b-a9b",
            "qwen3.6-35b-a3b",
            "deepseek-v4-flash",
        ] {
            assert!(ids.contains(&expected), "missing {expected}: {v}");
        }

        for m in models {
            for key in ["id", "display_name", "fits", "size_label", "downloaded"] {
                assert!(m.get(key).is_some(), "{key} missing: {m}");
            }
            assert!(
                !m["fit_summary"].as_str().context("fit summary")?.is_empty(),
                "{m}"
            );
        }

        // At most one recommendation; when present it carries a reason.
        let recommended: Vec<&Value> = models
            .iter()
            .filter(|m| m["recommended"] == json!(true))
            .collect();
        assert!(recommended.len() <= 1, "at most one recommendation: {v}");
        for r in &recommended {
            assert!(
                !r["recommended_reason"]
                    .as_str()
                    .context("reason")?
                    .is_empty(),
                "{r}"
            );
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/local-models/runtime/install ───────────────

/// Unknown backend → 400; no configured command → German "nicht verfügbar" job error; a real
/// (fake) engine file → done + `.engine.json` marker; unknown profile → scoped 404 in the job.
#[tokio::test]
async fn runtime_install_route() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // Unknown backend is rejected up front (no job).
        let resp = http
            .post(format!("{base}/api/local-models/runtime/install"))
            .json(&json!({ "backend": "bogus" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("unknown backend bogus"),
            "{v}"
        );

        // No configured command → the job fails with the established German envelope.
        let v: Value = http
            .post(format!("{base}/api/local-models/runtime/install"))
            .json(&json!({ "backend": "cpu" }))
            .send()
            .await?
            .json()
            .await?;
        let job_id = v["job_id"].as_str().context("job id")?.to_string();
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "error", "{done}");
        assert!(
            done["error"]
                .as_str()
                .context("error")?
                .contains("nicht verfügbar"),
            "German envelope expected: {done}"
        );

        // A configured command that exists on disk → install succeeds and records the marker.
        let engine = models_dir().join("fake-engine");
        std::fs::create_dir_all(engine.parent().context("models dir")?).expect("dir created");
        std::fs::write(&engine, b"#!/bin/sh\n").expect("engine written");
        handle
            .db
            .set_config("local_runtime.command", engine.to_string_lossy().as_ref())?;
        handle.db.set_config("local_runtime.tag", "b99")?;

        let v: Value = http
            .post(format!("{base}/api/local-models/runtime/install"))
            .json(&json!({}))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["tag"], "b99", "{v}");
        let backend = v["backend"].as_str().context("backend")?.to_string();
        let job_id = v["job_id"].as_str().context("job id")?.to_string();
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "done", "{done}");

        // Real registry effect: the engine marker is written under the models dir.
        let marker =
            std::fs::read_to_string(models_dir().join(".engine.json")).expect("marker exists");
        let m: Value = serde_json::from_str(&marker).expect("marker JSON");
        assert_eq!(m["tag"], "b99", "{m}");
        assert_eq!(m["backend"], backend, "{m}");

        // Status now reports the installed engine.
        let v: Value = http
            .get(format!("{base}/api/local-models/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["runtime_installed"].as_bool(), Some(true), "{v}");
        assert_eq!(v["tag"], "b99", "{v}");

        // Profile scoping: an unknown profile is a 404 inside the job (upstream semantics).
        let v: Value = http
            .post(format!(
                "{base}/api/local-models/runtime/install?profile=no-such-profile-xyz"
            ))
            .json(&json!({ "backend": "cpu" }))
            .send()
            .await?
            .json()
            .await?;
        let job_id = v["job_id"].as_str().context("job id")?.to_string();
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "error", "{done}");
        assert!(
            done["error"]
                .as_str()
                .context("error")?
                .contains("Profil 'no-such-profile-xyz' nicht gefunden"),
            "{done}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/local-models/download (real ranged download) ───────────────

/// A catalog variant downloads for real from the mock HF server: main file + mmproj asset +
/// optional draft, byte-exact; a second call short-circuits as already_downloaded.
#[tokio::test]
async fn download_route_real_download_via_mock_hf() -> Result<()> {
    isolated(async {
        let (mock_url, stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        handle
            .db
            .set_config("local_runtime.hf_base_url", &mock_url)?;
        let http = client();
        let base = handle.base_url.clone();

        // Exact variant id → no budget gate, deterministic on any machine.
        let v: Value = http
            .post(format!("{base}/api/local-models/download"))
            .json(&json!({ "model_id": "Qwen3.8-27B-UD-Q4_K_M" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["model_id"], "Qwen3.8-27B-UD-Q4_K_M", "{v}");
        let job_id = v["job_id"].as_str().context("job id")?.to_string();

        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "done", "{done}");
        assert_eq!(done["percent"], 100.0, "{done}");

        // Byte-exact main file + mmproj asset + optional draft (all from the mock).
        let expected = file_content(NORMAL_FILE_SIZE);
        for name in [
            "Qwen3.8-27B-UD-Q4_K_M.gguf",
            "mmproj-Qwen3.8-27B-BF16.gguf",
            "Qwen3.8-27B-DFlash2-Q4_K_M.gguf",
        ] {
            let dir = if name.starts_with("Qwen3.8-27B-UD") {
                models_dir()
            } else {
                assets_dir()
            };
            let path = dir.join(name);
            assert!(path.is_file(), "{name} downloaded");
            assert_eq!(
                std::fs::read(&path).expect("file reads"),
                expected,
                "{name} byte-exact"
            );
        }
        // The probe + transfer really hit the mock (not a cached/short-circuited path).
        assert!(stats.gets_for("Qwen3.8-27B-UD-Q4_K_M.gguf") >= 1);

        // Catalog now reads the entry as downloaded.
        let v: Value = http
            .get(format!("{base}/api/local-models/catalog"))
            .send()
            .await?
            .json()
            .await?;
        let row = v["models"]
            .as_array()
            .context("list")?
            .iter()
            .find(|m| m["id"] == "qwen3.8-27b")
            .context("entry row")?;
        assert_eq!(row["downloaded"], json!(true), "{row}");
        assert_eq!(row["downloaded_model_id"], "Qwen3.8-27B-UD-Q4_K_M", "{row}");

        // Second download of the same variant: everything on disk → short-circuit, no job.
        let v: Value = http
            .post(format!("{base}/api/local-models/download"))
            .json(&json!({ "model_id": "Qwen3.8-27B-UD-Q4_K_M" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["already_downloaded"], json!(true), "{v}");
        assert!(v["job_id"].is_null(), "{v}");

        // Unknown model → 404 with the German envelope.
        let resp = http
            .post(format!("{base}/api/local-models/download"))
            .json(&json!({ "model_id": "no-such-model" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("Unbekanntes Modell"),
            "{v}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

fn assets_dir() -> std::path::PathBuf {
    let home = std::env::var("RUSTY_HERMES_HOME").expect("home set by isolated()");
    std::path::PathBuf::from(home).join("assets")
}

// ─────────────── pause + resume (download-browsed, slow file) ───────────────

/// Mid-transfer pause parks the job with a durable partial; resume continues from the Range
/// offset and completes byte-exact. Also covers download/pause + download/resume + browsed 422.
#[tokio::test]
async fn download_pause_resume_roundtrip() -> Result<()> {
    isolated(async {
        let (mock_url, stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        handle
            .db
            .set_config("local_runtime.hf_base_url", &mock_url)?;
        let http = client();
        let base = handle.base_url.clone();

        // Browsed download of a slow file (2 MiB, ~1.3 s) → room to pause mid-transfer.
        let v: Value = http
            .post(format!("{base}/api/local-models/download-browsed"))
            .json(&json!({ "repo": "acme/Slow", "paths": ["slow-model-Q8_0.gguf"] }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["model_id"], "slow-model-Q8_0", "{v}");
        let job_id = v["job_id"].as_str().context("job id")?.to_string();

        // Wait until bytes are flowing, then pause.
        let running = poll_job_condition(&http, &base, &job_id, "download started", |j| {
            j["status"] == json!("running") && j["done_bytes"].as_u64().unwrap_or(0) > 0
        })
        .await?;
        assert!(
            running["total_bytes"].as_u64() == Some(SLOW_FILE_SIZE as u64),
            "{running}"
        );

        let v: Value = http
            .post(format!("{base}/api/local-models/download/pause"))
            .json(&json!({ "job_id": job_id }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["paused"], json!(true), "{v}");

        let paused = poll_job_condition(&http, &base, &job_id, "pause landed", |j| {
            j["status"] == json!("paused")
        })
        .await?;
        assert!(paused["can_resume"].as_bool() == Some(true), "{paused}");

        // Durable partial: data + identity sidecar under models/.partials.
        let partials = models_dir().join(".partials");
        let entries = std::fs::read_dir(&partials)
            .expect("partials dir exists")
            .count();
        assert!(
            entries >= 2,
            "partial + sidecar present ({entries} entries)"
        );
        let part_size: u64 = std::fs::read_dir(&partials)?
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("part"))
            .map(|e| e.metadata().expect("meta").len())
            .sum();
        assert!(
            part_size > 0 && part_size < SLOW_FILE_SIZE as u64,
            "partial is mid-file: {part_size}"
        );

        // Resume: the downloader must continue from the durable prefix (Range request).
        let v: Value = http
            .post(format!("{base}/api/local-models/download/resume"))
            .json(&json!({ "job_id": job_id }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["resumed"], json!(true), "{v}");

        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "done", "{done}");

        // Byte-exact result proves the resumed tail was appended to the durable prefix.
        let dest = models_dir().join("slow-model-Q8_0.gguf");
        assert_eq!(
            std::fs::read(&dest).expect("file reads"),
            file_content(SLOW_FILE_SIZE)
        );
        assert!(
            stats.resumes_for("slow-model-Q8_0.gguf") >= 1,
            "Range resume was used"
        );

        // Now staged: a repeat browsed download short-circuits.
        let v: Value = http
            .post(format!("{base}/api/local-models/download-browsed"))
            .json(&json!({ "repo": "acme/Slow", "paths": ["slow-model-Q8_0.gguf"] }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["already_downloaded"], json!(true), "{v}");

        // Validation + unknown-job envelopes.
        let resp = http
            .post(format!("{base}/api/local-models/download-browsed"))
            .json(&json!({ "repo": "acme/Slow", "paths": ["README.md"] }))
            .send()
            .await?;
        assert_eq!(resp.status(), 422);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains(".gguf-Dateien"),
            "{v}"
        );

        for (route, body) in [
            ("download/pause", json!({ "job_id": "nope" })),
            ("download/resume", json!({ "job_id": "nope" })),
        ] {
            let resp = http
                .post(format!("{base}/api/local-models/{route}"))
                .json(&body)
                .send()
                .await?;
            assert_eq!(resp.status(), 404, "{route}");
            let v: Value = resp.json().await?;
            assert!(
                v["error"]
                    .as_str()
                    .context("error")?
                    .contains("Unbekannter Download-Job"),
                "{v}"
            );
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── DELETE /api/local-models/models/{model_id} ───────────────

/// Removes every split part plus the owning entry's companion assets.
#[tokio::test]
async fn delete_model_route() -> Result<()> {
    isolated(async {
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // Stage a catalog variant by name + its mmproj asset, then delete the family.
        sideload_gguf(&http, &base, "Qwen3.8-27B-UD-Q4_K_M.gguf").await?;
        std::fs::create_dir_all(assets_dir()).expect("assets dir");
        let mmproj = assets_dir().join("mmproj-Qwen3.8-27B-BF16.gguf");
        std::fs::write(&mmproj, b"x").expect("asset written");

        let v: Value = http
            .delete(format!(
                "{base}/api/local-models/models/Qwen3.8-27B-UD-Q4_K_M"
            ))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"].as_bool(), Some(true), "{v}");
        assert!(
            !models_dir().join("Qwen3.8-27B-UD-Q4_K_M.gguf").exists(),
            "model removed"
        );
        assert!(!mmproj.exists(), "companion asset removed");

        // Unknown model → 404 German envelope.
        let resp = http
            .delete(format!("{base}/api/local-models/models/ghost"))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("Modell nicht gefunden"),
            "{v}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/local-models/quickstart (full flow) ───────────────

/// One click from nothing to a working default: download leg via the mock HF server, server
/// leg against an externally owned router, profile-scoped config writes — plus the one-at-a-time
/// quickstart lock.
#[tokio::test]
async fn quickstart_route_full_flow() -> Result<()> {
    isolated(async {
        let (mock_url, _stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        // Engine present (no install leg), downloads from the mock, server externally owned.
        let engine = models_dir().join("fake-engine");
        std::fs::create_dir_all(engine.parent().context("models dir")?).expect("dir created");
        std::fs::write(&engine, b"#!/bin/sh\n").expect("engine written");
        handle
            .db
            .set_config("local_runtime.command", engine.to_string_lossy().as_ref())?;
        handle
            .db
            .set_config("local_runtime.hf_base_url", &mock_url)?;
        handle
            .db
            .set_config("local_runtime.server_url", &format!("{mock_url}/router"))?;

        let http = client();
        let base = handle.base_url.clone();

        let v: Value = http
            .post(format!("{base}/api/local-models/quickstart"))
            .json(&json!({ "model_id": "qwen3.8-27b" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["model_id"], "qwen3.8-27b", "{v}");
        assert_eq!(v["needs_runtime"].as_bool(), Some(false), "{v}");
        assert_eq!(v["needs_download"].as_bool(), Some(true), "{v}");
        assert!(v["download_bytes"].as_u64().context("bytes")? > 0, "{v}");
        let job_id = v["job_id"].as_str().context("job id")?.to_string();

        // One quickstart at a time: the second call hits the lock while the first runs.
        let resp = http
            .post(format!("{base}/api/local-models/quickstart"))
            .json(&json!({ "model_id": "qwen3.8-27b" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 409, "quickstart lock held");
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("Setup läuft bereits"),
            "{v}"
        );

        // The first job runs the whole flow to done.
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "done", "{done}");

        // Real file effects: model + assets on disk under the test home.
        assert!(
            models_dir().join("Qwen3.8-27B-UD-Q4_K_M.gguf").is_file(),
            "model downloaded"
        );
        assert!(
            assets_dir().join("mmproj-Qwen3.8-27B-BF16.gguf").is_file(),
            "asset downloaded"
        );

        // Real config effects (profile-scoped writes, default island here): the runtime is on
        // and the variant is the new default model for fresh chats.
        assert_eq!(
            handle.db.get_config("local_runtime.enabled")?,
            Some("true".into())
        );
        assert_eq!(
            handle.db.get_config("model.provider")?,
            Some("llamacpp".into())
        );
        assert_eq!(
            handle.db.get_config("model.default")?,
            Some("Qwen3.8-27B-UD-Q4_K_M".into())
        );

        // Status reflects the live (externally owned) server and its loaded model.
        let v: Value = http
            .get(format!("{base}/api/local-models/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["server_running"].as_bool(), Some(true), "{v}");
        assert_eq!(v["active_model_id"], "Qwen3.8-27B-UD-Q4_K_M", "{v}");
        assert_eq!(v["loaded_models"]["model-a"], "loaded", "{v}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/local-models/server (stop/start) ───────────────

/// The off switch is durable: stop flips the config flag, start re-enables and verifies.
#[tokio::test]
async fn server_route_stop_start() -> Result<()> {
    isolated(async {
        let (mock_url, _stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // Invalid action → 400 German validation.
        let resp = http
            .post(format!("{base}/api/local-models/server"))
            .json(&json!({ "action": "restart" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("'stop' oder 'start'"),
            "{v}"
        );

        // Stop with nothing running: still ok, and the flag is durably off.
        let v: Value = http
            .post(format!("{base}/api/local-models/server"))
            .json(&json!({ "action": "stop" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"].as_bool(), Some(true), "{v}");
        assert_eq!(
            handle.db.get_config("local_runtime.enabled")?,
            Some("false".into())
        );

        // Start with an externally owned server: enabled + verified.
        handle
            .db
            .set_config("local_runtime.server_url", &format!("{mock_url}/router"))?;
        let v: Value = http
            .post(format!("{base}/api/local-models/server"))
            .json(&json!({ "action": "start" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"].as_bool(), Some(true), "{v}");
        assert_eq!(
            handle.db.get_config("local_runtime.enabled")?,
            Some("true".into())
        );

        // Start with neither command nor server URL → the German "nicht verfügbar" envelope.
        let handle2 = GatewayRig::start().await?;
        let base2 = handle2.base_url.clone();
        let resp = http
            .post(format!("{base2}/api/local-models/server"))
            .json(&json!({ "action": "start" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 502);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("nicht verfügbar"),
            "{v}"
        );

        handle.shutdown().await?;
        handle2.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/local-models/eject ───────────────

/// 409 without a reachable server; with an externally owned router the unload request goes out.
#[tokio::test]
async fn eject_route() -> Result<()> {
    isolated(async {
        let (mock_url, _stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        let http = client();
        let base = handle.base_url.clone();

        // No server configured → 409.
        let resp = http
            .post(format!("{base}/api/local-models/eject"))
            .json(&json!({ "model_id": "model-a" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 409);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("läuft nicht"),
            "{v}"
        );

        // Externally owned server → the unload request is sent and accepted.
        handle
            .db
            .set_config("local_runtime.server_url", &format!("{mock_url}/router"))?;
        let v: Value = http
            .post(format!("{base}/api/local-models/eject"))
            .json(&json!({ "model_id": "model-a" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"].as_bool(), Some(true), "{v}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/local-models/activate (roundtrip) ───────────────

/// Activating a staged model makes it the default for new chats (config writes, real server
/// leg); activating another moves the assignment. Unknown models and unknown profiles 404.
#[tokio::test]
async fn activate_roundtrip_and_profile_scope() -> Result<()> {
    isolated(async {
        let (mock_url, _stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        handle
            .db
            .set_config("local_runtime.server_url", &format!("{mock_url}/router"))?;
        let http = client();
        let base = handle.base_url.clone();

        sideload_gguf(&http, &base, "model-a.gguf").await?;
        sideload_gguf(&http, &base, "model-b.gguf").await?;

        // Activate model-a → job done + default-model config writes.
        let v: Value = http
            .post(format!("{base}/api/local-models/activate"))
            .json(&json!({ "model_id": "model-a" }))
            .send()
            .await?
            .json()
            .await?;
        let job_id = v["job_id"].as_str().context("job id")?.to_string();
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "done", "{done}");
        assert_eq!(
            handle.db.get_config("model.provider")?,
            Some("llamacpp".into())
        );
        assert_eq!(
            handle.db.get_config("model.default")?,
            Some("model-a".into())
        );
        assert_eq!(
            handle.db.get_config("local_runtime.enabled")?,
            Some("true".into())
        );

        // Activate model-b → the assignment moves (roundtrip).
        let v: Value = http
            .post(format!("{base}/api/local-models/activate"))
            .json(&json!({ "model_id": "model-b" }))
            .send()
            .await?
            .json()
            .await?;
        let job_id = v["job_id"].as_str().context("job id")?.to_string();
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "done", "{done}");
        assert_eq!(
            handle.db.get_config("model.default")?,
            Some("model-b".into())
        );

        // Status reports the active llamacpp model.
        let v: Value = http
            .get(format!("{base}/api/local-models/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["active_model_id"], "model-b", "{v}");

        // Unknown (unstaged) model → 404 German envelope, no job.
        let resp = http
            .post(format!("{base}/api/local-models/activate"))
            .json(&json!({ "model_id": "ghost-model" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("ist nicht heruntergeladen"),
            "{v}"
        );

        // Profile scoping: an unknown profile fails inside the job (upstream semantics).
        let v: Value = http
            .post(format!(
                "{base}/api/local-models/activate?profile=no-such-profile-xyz"
            ))
            .json(&json!({ "model_id": "model-a" }))
            .send()
            .await?
            .json()
            .await?;
        let job_id = v["job_id"].as_str().context("job id")?.to_string();
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "error", "{done}");
        assert!(
            done["error"]
                .as_str()
                .context("error")?
                .contains("Profil 'no-such-profile-xyz' nicht gefunden"),
            "{done}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── GET /api/local-models/jobs + jobs/{job_id} ───────────────

/// One flat list (active first, then recent settled) and per-job lookup with 404 for unknown.
#[tokio::test]
async fn jobs_routes() -> Result<()> {
    isolated(async {
        let (mock_url, _stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        handle
            .db
            .set_config("local_runtime.hf_base_url", &mock_url)?;
        let http = client();
        let base = handle.base_url.clone();

        // A slow browsed download stays running long enough to observe the list shape.
        let v: Value = http
            .post(format!("{base}/api/local-models/download-browsed"))
            .json(&json!({ "repo": "acme/Slow", "paths": ["slow-jobs-Q8_0.gguf"] }))
            .send()
            .await?
            .json()
            .await?;
        let job_id = v["job_id"].as_str().context("job id")?.to_string();

        // Let it start, then list: our running job is first and the shape is a flat array.
        poll_job_condition(&http, &base, &job_id, "download started", |j| {
            j["status"] == json!("running") && j["done_bytes"].as_u64().unwrap_or(0) > 0
        })
        .await?;
        let v: Value = http
            .get(format!("{base}/api/local-models/jobs"))
            .send()
            .await?
            .json()
            .await?;
        let jobs = v["jobs"].as_array().context("flat job list")?;
        assert!(!jobs.is_empty(), "{v}");
        assert_eq!(jobs[0]["job_id"], job_id, "active job first: {v}");
        for j in jobs {
            for key in ["job_id", "kind", "status", "phase"] {
                assert!(j.get(key).is_some(), "{key} missing: {j}");
            }
        }

        // Per-job lookup.
        let v: Value = http
            .get(format!("{base}/api/local-models/jobs/{job_id}"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["job_id"], job_id, "{v}");

        // Unknown job → 404 German envelope.
        let resp = http
            .get(format!("{base}/api/local-models/jobs/nope"))
            .send()
            .await?;
        assert_eq!(resp.status(), 404);
        let v: Value = resp.json().await?;
        assert!(
            v["error"]
                .as_str()
                .context("error")?
                .contains("Job nicht gefunden"),
            "{v}"
        );

        // After settling, the job stays in the recent list (flat, ≤20 settled).
        let done = poll_job_terminal(&http, &base, &job_id).await?;
        assert_eq!(done["status"], "done", "{done}");
        let v: Value = http
            .get(format!("{base}/api/local-models/jobs"))
            .send()
            .await?
            .json()
            .await?;
        let jobs = v["jobs"].as_array().context("flat job list")?;
        assert!(
            jobs.iter().any(|j| j["job_id"] == job_id),
            "settled job still listed: {v}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── GET /api/local-models/search + search/files ───────────────

/// HF full-text search against the mock (hits shape) and repo file groups with fit verdicts.
#[tokio::test]
async fn search_routes() -> Result<()> {
    isolated(async {
        let (mock_url, _stats) = start_mock_hf().await;
        let handle = GatewayRig::start().await?;
        handle
            .db
            .set_config("local_runtime.hf_base_url", &mock_url)?;
        let http = client();
        let base = handle.base_url.clone();

        // Full-text search: the mock's hits come back with their metadata.
        let v: Value = http
            .get(format!("{base}/api/local-models/search?q=small&limit=5"))
            .send()
            .await?
            .json()
            .await?;
        let hits = v["hits"].as_array().context("hits")?;
        assert_eq!(hits.len(), 2, "{v}");
        assert_eq!(hits[0]["repo"], "acme/Small-GGUF", "{v}");
        assert_eq!(hits[0]["downloads"], 42, "{v}");
        assert_eq!(hits[0]["gated"], json!(false), "{v}");
        assert_eq!(hits[1]["gated"], json!(true), "{v}");

        // Empty query short-circuits to an empty list (no HF call).
        let v: Value = http
            .get(format!("{base}/api/local-models/search?q="))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["hits"].as_array().context("hits")?.len(), 0, "{v}");

        // Repo files: split parts collapse into one group (largest first) with a fit verdict.
        let v: Value = http
            .get(format!(
                "{base}/api/local-models/search/files?repo=acme/Small-GGUF"
            ))
            .send()
            .await?
            .json()
            .await?;
        let files = v["files"].as_array().context("file groups")?;
        assert_eq!(files.len(), 2, "{v}");
        assert_eq!(files[0]["label"], "Q4_K_M", "largest group first: {v}");
        assert_eq!(files[0]["total_bytes"], 500, "{v}");
        assert_eq!(
            files[0]["paths"].as_array().context("parts")?.len(),
            2,
            "{v}"
        );
        assert_eq!(files[1]["label"], "Q8_0", "{v}");
        for g in files {
            assert!(!g["fit"].as_str().context("fit verdict")?.is_empty(), "{g}");
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
