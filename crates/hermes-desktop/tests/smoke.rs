//! WP-7.1b: Smoke test — the desktop binary starts, opens its (redirected) state DB and serves
//! HTTP on the configured port. All writes are isolated under a tempdir via LOCALAPPDATA.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn exe_path() -> std::path::PathBuf {
    // CARGO_BIN_EXE_<name> is set by cargo at RUNTIME for integration tests.
    for name in [
        "CARGO_BIN_EXE_hermes-desktop",
        "CARGO_BIN_EXE_hermes_desktop",
    ] {
        if let Ok(p) = std::env::var(name) {
            return std::path::PathBuf::from(p);
        }
    }
    panic!("CARGO_BIN_EXE_hermes-desktop not set — run via `cargo test`")
}

#[test]
fn desktop_starts_and_serves_on_configured_port() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let local_app_data = tmp.path().join("localappdata");
    std::fs::create_dir_all(local_app_data.join("rusty-hermes")).expect("state dir");

    // Free port for the gateway (probe-bind, then release).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("port probe bind");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    // Pre-seed the default state DB (under the redirected LOCALAPPDATA) with gateway.port,
    // so the binary binds a deterministic free port instead of 8808.
    let db_path = local_app_data.join("rusty-hermes").join("hermes.db");
    {
        let db = hermes_state::StateDb::open(&db_path).expect("seed state DB");
        db.set_config("gateway.port", &port.to_string())
            .expect("set gateway.port");
        // Isolate smoke test from any live local LLM (LM Studio :1234 / Ollama :11434) running on the host
        db.set_config("LMSTUDIO_BASE_URL", "http://127.0.0.1:1/v1")
            .expect("set isolated smoke LMSTUDIO_BASE_URL");
    }

    let mut child = std::process::Command::new(exe_path())
        .env("LOCALAPPDATA", &local_app_data)
        .env("HERMES_GATEWAY_TOKEN", "smoke-test-token") // skip token generation + config write
        .env("RUSTY_HERMES_NO_BROWSER", "1") // no browser window during tests
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn hermes-desktop");

    // Read stdout on a background thread so the main test can enforce a deadline.
    let stdout = child.stdout.take().expect("stdout piped");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(l) => {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let expected_url = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut banner: Option<String> = None;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(l) if l.contains("läuft auf") && l.contains(&expected_url) => {
                banner = Some(l);
                break;
            }
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break, // process died early
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }

    assert!(
        banner.is_some(),
        "desktop did not report 'läuft auf http://{expected_url}' within 30s"
    );

    // End-to-end: the embedded UI and all modular assets must be served with HTTP 200.
    let (home_status, home_body) = http_request(port, "GET", "/", None, None);
    assert_eq!(home_status, 200);
    assert!(!home_body.contains("chat-suggestions-bar"), "static composer suggestions bar should stay removed");
    assert!(!home_body.contains("Nutzungsdaten"), "static privacy telemetry banner should stay removed");

    for (path, marker) in [
        ("/", "HERMES"),
        ("/", "composer-connectivity-pill"),
        ("/", "pet-speech-tail"),
        ("/css/app.css", "--midground"),
        ("/js/i18n.js", "HERMES_I18N"),
        ("/js/diff-card.js", "HermesDiff"),
        ("/js/timeline-rail.js", "HermesTimeline"),
        ("/js/queue-panel.js", "HermesQueue"),
        ("/js/themes-compat.js", "nous-alt"),
        ("/js/native-bridge.js", "HermesNative"),
        ("/js/pane-shell.js", "HermesPaneShell"),
        ("/js/artifacts-preview.js", "HermesArtifacts"),
        ("/js/capabilities-panel.js", "HermesCapabilities"),
        ("/js/offline-mode.js", "HermesConnectivity"),
        ("/js/pet-drag.js", "HermesPetDrag"),
        ("/js/chat-stream.js", "HermesChatStream"),
        ("/js/status-metrics.js", "HermesStatusMetrics"),
    ] {
        let (status, resp) = http_request(port, "GET", path, None, None);
        assert_eq!(status, 200, "expected HTTP 200 for {path}, got {status}");
        assert!(resp.contains(marker), "expected '{marker}' in {path}");
    }

    // Loopback token enforcement: unauthenticated /api/config must fail closed (401),
    // while public /api/status reports healthy + auth_required.
    let (unauth_status_code, unauth_status_body) = http_request(port, "GET", "/api/status", None, None);
    assert_eq!(unauth_status_code, 200, "unauth /api/status: {unauth_status_body}");
    assert!(unauth_status_body.contains("healthy"), "unauth /api/status body: {unauth_status_body}");
    let (unauth_cfg_code, _) = http_request(port, "GET", "/api/config", None, None);
    assert_eq!(unauth_cfg_code, 401, "unauthenticated /api/config must be rejected with 401");

    let tok = Some("smoke-test-token");
    // End-to-end: gateway health, pet config persistence (species + position), and git status query parity.
    let (status_code, status_body) = http_request(port, "GET", "/api/status", None, tok);
    assert_eq!(status_code, 200, "/api/status: {status_body}");
    assert!(status_body.contains("healthy"), "/api/status body: {status_body}");
    assert!(status_body.contains("active_sessions"), "/api/status body: {status_body}");

    let (sys_code, sys_body) = http_request(port, "GET", "/api/system/metrics", None, tok);
    assert_eq!(sys_code, 200, "/api/system/metrics: {sys_body}");
    assert!(sys_body.contains("ram_percent"), "/api/system/metrics body: {sys_body}");
    assert!(sys_body.contains("active_profile"), "/api/system/metrics body: {sys_body}");

    for (key, val) in [
        ("pet.enabled", "true"),
        ("pet.species", "dragon"),
        ("pet.position", r#"{"x":120,"y":240}"#),
    ] {
        let payload = serde_json::json!({ "key": key, "value": val }).to_string();
        let (code, body) = http_request(port, "POST", "/api/config", Some(&payload), tok);
        assert_eq!(code, 200, "POST /api/config {key}: {body}");
    }
    let (cfg_code, cfg_body) = http_request(port, "GET", "/api/config", None, tok);
    assert_eq!(cfg_code, 200, "GET /api/config: {cfg_body}");
    assert!(cfg_body.contains("dragon"), "pet.species missing: {cfg_body}");
    assert!(cfg_body.contains("240"), "pet.position missing: {cfg_body}");

    // Without ?path= -> 400 (contract), with ?path=. -> 200 (UI fix).
    let (git_missing_code, _) = http_request(port, "GET", "/api/git/status", None, tok);
    assert_eq!(git_missing_code, 400, "missing ?path= should be HTTP 400");
    let (git_ok_code, _) = http_request(port, "GET", "/api/git/status?path=.", None, tok);
    assert_eq!(git_ok_code, 200, "/api/git/status?path=. must return HTTP 200");
    let (msgs_code, msgs_body) = http_request(port, "GET", "/api/sessions/smoke-empty/messages", None, tok);
    assert_eq!(msgs_code, 200, "GET /api/sessions/{{id}}/messages: {msgs_body}");
    assert!(msgs_body.contains("\"messages\""), "missing messages field: {msgs_body}");

    // Regression for v0.4.0 0xc00000fd crash: requests with `X-Hermes-Profile: default`
    // scope the default profile DB and invoke `profile_file` (memory API + chat/stream).
    let (mem_code, mem_body) = http_request_with_headers(
        port,
        "GET",
        "/api/memory/get?file=SOUL.md",
        None,
        tok,
        &[("X-Hermes-Profile", "default")],
    );
    assert_eq!(mem_code, 200, "GET /api/memory/get with X-Hermes-Profile: default failed: {mem_body}");
    assert!(mem_body.contains("\"ok\":true"), "memory/get body: {mem_body}");

    let stream_payload = serde_json::json!({
        "message": "ping",
        "attachments": []
    })
    .to_string();
    let (stream_code, stream_body) = http_request_with_headers(
        port,
        "POST",
        "/api/sessions/smoke-default-prof/chat/stream",
        Some(&stream_payload),
        tok,
        &[("X-Hermes-Profile", "default")],
    );
    assert_eq!(stream_code, 200, "POST /chat/stream with X-Hermes-Profile: default failed: {stream_body}");
    assert!(
        stream_body.contains("event: turn_started"),
        "expected turn_started SSE frame: {stream_body}"
    );
    // Process must remain alive and responsive after the scoped default-profile chat turn.
    let (after_code, after_body) = http_request(port, "GET", "/api/status", None, tok);
    assert_eq!(after_code, 200, "gateway unresponsive after default-profile chat submit: {after_body}");

    let _ = child.kill();
    let _ = child.wait();
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    bearer_token: Option<&str>,
) -> (u16, String) {
    http_request_with_headers(port, method, path, body, bearer_token, &[])
}

fn http_request_with_headers(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect to gateway");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let payload = body.unwrap_or("");
    let auth_header = bearer_token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let mut extras = String::new();
    for (k, v) in extra_headers {
        extras.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_header}{extras}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_header}{extras}Connection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).expect("send HTTP request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(&raw)
        .to_string();
    (status, resp_body)
}
