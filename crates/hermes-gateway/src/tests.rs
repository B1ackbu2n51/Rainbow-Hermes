use super::*;
use hermes_types::JsonRpcResponse;

#[tokio::test]
async fn test_rpc_prompt_submit_dispatch() -> Result<()> {
    let db = Arc::new(StateDb::open_in_memory()?);
    db.create_session("session_rpc_test", "desktop", None)?;
    let agent = Arc::new(AgentLoop::new(db.clone()));
    let remote_manager = Arc::new(RemoteSessionManager::new());
    let state = AppState::new(agent, db, remote_manager, 8808);

    let raw_rpc = r#"{"jsonrpc":"2.0","id":42,"method":"prompt.submit","params":{"session_id":"session_rpc_test","prompt":"exec: echo Hermes Core (Rust)"}}"#;
    let response_str = GatewayServer::handle_rpc_request(&state, raw_rpc).await?;

    let resp: JsonRpcResponse = serde_json::from_str(&response_str)?;
    assert_eq!(resp.id, 42);
    assert!(resp.error.is_none());
    assert!(resp.result.is_some());
    assert!(
        resp.result.unwrap()["response"]
            .as_str()
            .unwrap()
            .contains("Hermes Core (Rust)")
    );

    Ok(())
}

#[tokio::test]
async fn test_remote_session_token_lifecycle() -> Result<()> {
    let manager = RemoteSessionManager::new();
    let session = manager.create_token().await;
    assert!(session.token.starts_with("HERMES-"));
    assert_eq!(session.status, SessionStatus::Pending);

    // Client registriert sich
    let registered = manager
        .register_client(
            &session.token,
            Some("TEST-PC".to_string()),
            Some("Windows 11".to_string()),
        )
        .await
        .expect("Client registration failed");
    assert_eq!(registered.status, SessionStatus::AwaitingConsent);

    // Zustimmung erteilen
    let consented = manager
        .grant_consent(&session.token, true)
        .await
        .expect("Consent failed");
    assert_eq!(consented.status, SessionStatus::Active);
    assert!(consented.consent_granted);

    // Not-Aus auslösen
    let aborted = manager
        .abort_session(&session.token, "Killswitch Test")
        .await
        .expect("Abort failed");
    assert_eq!(aborted.status, SessionStatus::Terminated);
    assert_eq!(
        aborted.termination_reason.as_deref(),
        Some("Killswitch Test")
    );

    // Remote Terminal Befehl-Queueing & Rückmeldung Test
    let session2 = manager.create_token().await;
    let _ = manager
        .register_client(
            &session2.token,
            Some("TARGET-PC".to_string()),
            Some("Windows 10".to_string()),
        )
        .await
        .expect("Register failed");
    let _ = manager
        .grant_consent(&session2.token, true)
        .await
        .expect("Consent failed");

    // 1. Host stellt Befehl in Warteschlange
    let (cmd_id, rx) = manager
        .queue_command(&session2.token, "ipconfig /all", None)
        .await
        .expect("Queue command failed");

    // 2. Zielrechner holt Befehl ab
    let polled = manager
        .poll_command(&session2.token)
        .await
        .expect("Poll command failed");
    assert_eq!(polled.id, cmd_id);
    assert_eq!(polled.command, "ipconfig /all");

    // 3. Zielrechner übermittelt Ergebnis
    manager
        .complete_command(
            &session2.token,
            crate::remote_support::RemoteCommandResult {
                id: cmd_id.clone(),
                output: "Windows IP Configuration: OK".to_string(),
                exit_code: 0,
            },
        )
        .await
        .expect("Complete command failed");

    // 4. Host empfängt das Ergebnis
    let result = rx.await.expect("Receive result failed");
    assert_eq!(result.id, cmd_id);
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.output, "Windows IP Configuration: OK");

    Ok(())
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn capabilities_and_artifacts_new_routes_roundtrip() {
    let _guard = crate::test_env::ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let home_skills = tmp.path().join("skills");
    let ws_dir = tmp.path().join("workspace");
    std::fs::create_dir_all(&home_skills).unwrap();
    std::fs::create_dir_all(&ws_dir).unwrap();

    let db = Arc::new(StateDb::open_in_memory().unwrap());
    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let remote = Arc::new(RemoteSessionManager::new());

    let old_home = std::env::var_os("RUSTY_HERMES_HOME");
    let old_skills = std::env::var_os("HERMES_SKILLS_DIR");
    let old_profile = std::env::var_os("USERPROFILE");
    unsafe {
        std::env::set_var("RUSTY_HERMES_HOME", tmp.path());
        std::env::set_var("HERMES_SKILLS_DIR", &home_skills);
        std::env::set_var("USERPROFILE", tmp.path());
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(agent, db, remote, port);
    let router = GatewayServer::create_router(state);
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // 1. Toolsets catalog contains dynamic agent toolsets alongside legacy 7
    let ts_json: serde_json::Value = client
        .get(format!("{base}/api/toolsets"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ts_json["toolsets"]["edit"].as_bool().unwrap());
    assert!(ts_json["toolsets"]["desktop_ui"].as_bool().unwrap());
    let catalog = ts_json["catalog"].as_array().unwrap();
    assert!(catalog.len() >= 25);
    let kanban_item = catalog.iter().find(|c| c["id"] == "kanban").expect("kanban in catalog");
    assert_eq!(kanban_item["status"], "rust-native");
    assert_eq!(kanban_item["tools"].as_array().unwrap().len(), 15);
    let image_gen_item = catalog.iter().find(|c| c["id"] == "image_gen").expect("image_gen in catalog");
    assert_eq!(image_gen_item["status"], "seam-stub");

    // 2. Skills Save -> Details -> Delete roundtrip
    let save_res: serde_json::Value = client
        .post(format!("{base}/api/skills/save"))
        .json(&serde_json::json!({
            "name": "edited-skill",
            "content": "# Edited Skill\nUpdated body"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(save_res["ok"], true);

    let det_res: serde_json::Value = client
        .get(format!("{base}/api/skills/details?name=edited-skill"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(det_res["ok"], true);
    assert!(det_res["content"].as_str().unwrap().contains("Updated body"));

    let del_res: serde_json::Value = client
        .post(format!("{base}/api/skills/delete"))
        .json(&serde_json::json!({ "name": "edited-skill", "archive": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_res["ok"], true);

    // 3. Plugin config + uninstall roundtrip
    let pcfg: serde_json::Value = client
        .post(format!("{base}/api/plugins/config"))
        .json(&serde_json::json!({ "id": "python-repl", "settings": { "timeout": 15 } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pcfg["ok"], true);

    let pun: serde_json::Value = client
        .post(format!("{base}/api/plugins/uninstall"))
        .json(&serde_json::json!({ "id": "github-pr-reviewer" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pun["ok"], true);

    // 4. Workspace write inside RUSTY_HERMES_HOME succeeds + rejects outside
    let ok_file = ws_dir.join("note.md");
    let w_ok: serde_json::Value = client
        .post(format!("{base}/api/files/write"))
        .json(&serde_json::json!({ "path": ok_file.to_string_lossy(), "content": "# Hi" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(w_ok["ok"], true);
    assert_eq!(std::fs::read_to_string(&ok_file).unwrap(), "# Hi");

    let outside = std::env::temp_dir().join("hermes-disallowed-write-test.txt");
    let w_bad: serde_json::Value = client
        .post(format!("{base}/api/files/write"))
        .json(&serde_json::json!({ "path": outside.to_string_lossy(), "content": "nope" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(w_bad["ok"], false);

    // 5. Preview snapshot POST + GET roundtrip
    let p_post: serde_json::Value = client
        .post(format!("{base}/api/preview/snapshot"))
        .json(&serde_json::json!({ "open": true, "title": "Chart", "content": "a\nb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p_post["snapshot"]["title"], "Chart");

    server_handle.abort();
    unsafe {
        match old_home {
            Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
            None => std::env::remove_var("RUSTY_HERMES_HOME"),
        }
        match old_skills {
            Some(v) => std::env::set_var("HERMES_SKILLS_DIR", v),
            None => std::env::remove_var("HERMES_SKILLS_DIR"),
        }
        match old_profile {
            Some(v) => std::env::set_var("USERPROFILE", v),
            None => std::env::remove_var("USERPROFILE"),
        }
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn provider_test_key_live_models_and_python_repl_plugin_status() {
    let _guard = crate::test_env::ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mock_app = axum::Router::new()
        .route(
            "/v1/models",
            axum::routing::get(|headers: axum::http::HeaderMap| async move {
                if let Some(x_key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
                    let ver = headers
                        .get("anthropic-version")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if x_key == "ant-secret" && ver == "2023-06-01" {
                        return (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "data": [{ "id": "claude-sonnet-4-20250514" }]
                            })),
                        );
                    }
                    return (
                        axum::http::StatusCode::UNAUTHORIZED,
                        axum::Json(serde_json::json!({ "error": "unauthorized" })),
                    );
                }
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == "Bearer mock-secret-key" {
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "data": [
                                { "id": "live-custom-model-1" },
                                { "id": "live-custom-model-2" }
                            ]
                        })),
                    )
                } else {
                    (
                        axum::http::StatusCode::UNAUTHORIZED,
                        axum::Json(serde_json::json!({ "error": "invalid token" })),
                    )
                }
            }),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });
    let mock_base = format!("http://127.0.0.1:{mock_port}");

    let db = Arc::new(StateDb::open_in_memory().unwrap());
    db.set_config("providers.my_mock.name", "Mock Proxy").unwrap();
    db.set_config("providers.my_mock.base_url", &format!("{mock_base}/v1")).unwrap();
    db.set_config("providers.my_mock.key_env", "MOCK_PROXY_KEY").unwrap();
    db.set_config("MOCK_PROXY_KEY", "mock-secret-key").unwrap();

    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let remote = Arc::new(RemoteSessionManager::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(agent, db, remote, port);
    let router = GatewayServer::create_router(state);
    let gw_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let gw_base = format!("http://127.0.0.1:{port}");

    // 1. OpenAI-kompatibler Key-Test (OK + 401)
    let ok_res: serde_json::Value = client
        .post(format!("{gw_base}/api/providers/test-key"))
        .json(&serde_json::json!({
            "key_name": "CUSTOM_API_KEY",
            "base_url": format!("{mock_base}/v1"),
            "api_key": "mock-secret-key"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_res["ok"], true, "test-key ok: {ok_res}");
    assert_eq!(ok_res["model_count"], 2);

    let bad_res: serde_json::Value = client
        .post(format!("{gw_base}/api/providers/test-key"))
        .json(&serde_json::json!({
            "key_name": "CUSTOM_API_KEY",
            "base_url": format!("{mock_base}/v1"),
            "api_key": "wrong-key"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_res["ok"], false);
    assert_eq!(bad_res["status_code"], 401);

    // 2. Anthropic-Header-Probe (x-api-key + anthropic-version)
    let ant_res: serde_json::Value = client
        .post(format!("{gw_base}/api/providers/test-key"))
        .json(&serde_json::json!({
            "key_name": "ANTHROPIC_API_KEY",
            "provider": "anthropic",
            "base_url": mock_base,
            "api_key": "ant-secret"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ant_res["ok"], true, "anthropic test-key: {ant_res}");
    assert_eq!(ant_res["models"], serde_json::json!(["claude-sonnet-4-20250514"]));

    // 3. Live-Modelle aus gespeicherten Custom Endpoints abrufen
    let live_res: serde_json::Value = client
        .get(format!("{gw_base}/api/providers/models/live"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(live_res["ok"], true);
    let live_models = live_res["models"].as_array().expect("live models array");
    assert!(
        live_models.iter().any(|m| m["id"] == "live-custom-model-1" && m["provider"] == "my_mock"),
        "live_res: {live_res}"
    );

    // 4. python-repl ist Builtin ohne fehlerhafte Bridge-Schaltfläche
    let plugins_res: serde_json::Value = client
        .get(format!("{gw_base}/api/plugins/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let installed = plugins_res["installed"].as_array().expect("installed plugins");
    let py_plugin = installed
        .iter()
        .find(|p| p["id"] == "python-repl")
        .expect("python-repl plugin");
    assert_eq!(py_plugin["is_builtin"], true);
    assert_eq!(py_plugin["bridge_supported"], false);
    assert_ne!(py_plugin["status"], "python-bridge");

    gw_handle.abort();
    mock_handle.abort();
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn memory_api_supports_agents_and_user_docs_with_profile_scoping() {
    let _guard = crate::test_env::ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old_home = std::env::var_os("RUSTY_HERMES_HOME");
    let temp_home = std::env::temp_dir().join(format!(
        "hermes_mem_api_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let prof = format!("mem_test_prof_{}", uuid::Uuid::new_v4().simple());
    let prof_dir = StateDb::profile_db_path(&prof)
        .parent()
        .expect("profile dir")
        .to_path_buf();
    std::fs::create_dir_all(&temp_home).unwrap();
    std::fs::create_dir_all(&prof_dir).unwrap();

    struct EnvRestore {
        old_home: Option<std::ffi::OsString>,
        temp_home: std::path::PathBuf,
        prof_dir: std::path::PathBuf,
    }
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            unsafe {
                match &self.old_home {
                    Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
                    None => std::env::remove_var("RUSTY_HERMES_HOME"),
                }
            }
            let _ = std::fs::remove_dir_all(&self.temp_home);
            let _ = std::fs::remove_dir_all(&self.prof_dir);
        }
    }
    let _restore = EnvRestore {
        old_home,
        temp_home: temp_home.clone(),
        prof_dir: prof_dir.clone(),
    };
    unsafe {
        std::env::set_var("RUSTY_HERMES_HOME", &temp_home);
    }

    let db = Arc::new(
        StateDb::open_for_profile(&prof, prof_dir.join("hermes.db")).unwrap(),
    );
    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let remote = Arc::new(RemoteSessionManager::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = AppState::new(agent, db, remote, port);
    let router = GatewayServer::create_router(state);
    let gw_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // 1. Default templates when neither profile nor global AGENTS.md/USER.md exists
    //    (Hinweis: globales LOCALAPPDATA/USERPROFILE kann bereits USER.md haben; daher nur testen, dass
    //    ein noch nicht im Profil gespeichertes Dokument nicht scope="profile" und nicht exists=true hat,
    //    und ein dediziertes Template bzw. geerbtes Dokument geliefert wird.)
    let agents_get: serde_json::Value = client
        .get(format!("{base}/api/memory?file=AGENTS.md"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(agents_get["ok"], true, "{agents_get}");
    assert_eq!(agents_get["file"], "AGENTS.md");
    assert_eq!(agents_get["profile"], prof);
    assert_ne!(agents_get["scope"], "profile");
    assert_eq!(agents_get["exists"], false);

    let user_get: serde_json::Value = client
        .get(format!("{base}/api/memory?file=USER.md"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(user_get["ok"], true, "{user_get}");
    assert_eq!(user_get["file"], "USER.md");
    assert_eq!(user_get["profile"], prof);
    assert_eq!(user_get["exists"], false);

    // 2. Save AGENTS.md + USER.md in profile scope and verify GET roundtrip
    let agents_body = "# Profil-Agentenregeln\n- Immer cargo test laufen lassen.";
    let user_body = "# Profil-Benutzer\n- Bevorzugt kompakte Antworten.";
    for (fname, content) in [("AGENTS.md", agents_body), ("USER.md", user_body)] {
        let save_res: serde_json::Value = client
            .post(format!("{base}/api/memory"))
            .json(&serde_json::json!({ "file": fname, "content": content }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(save_res["ok"], true, "{save_res}");
        assert_eq!(save_res["profile"], prof, "{save_res}");
        assert_eq!(save_res["file"], fname, "{save_res}");

        let get_res: serde_json::Value = client
            .get(format!("{base}/api/memory?file={fname}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(get_res["ok"], true, "{get_res}");
        assert_eq!(get_res["profile"], prof, "{get_res}");
        assert_eq!(get_res["scope"], "profile", "{get_res}");
        assert_eq!(get_res["exists"], true, "{get_res}");
        assert_eq!(get_res["content"], content, "{get_res}");
    }

    gw_handle.abort();
}

#[test]
fn skill_root_candidates_includes_install_exe_dir_as_bundled() {
    let candidates = skill_root_candidates();
    assert!(!candidates.is_empty());
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let expected = std::fs::canonicalize(dir.join("skills")).unwrap_or_else(|_| dir.join("skills"));
        assert!(
            candidates.iter().any(|(p, prov)| {
                *prov == "bundled"
                    && std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()) == expected
            }),
            "expected exe-adjacent bundled skills dir in {candidates:?}"
        );
    }
}

#[test]
fn gateway_server_modular_reexports_and_portable_bridge_paths() {
    let _fn_ptr: fn(AppState) -> axum::Router = GatewayServer::create_router;
    let _walk: fn(&std::path::Path) -> Vec<(String, String, String)> =
        crate::gateway_server::walkdir_skills;
    let _plugin_dirs = GatewayServer::portable_data_roots();
    assert!(!_plugin_dirs.is_empty());
    for root in &_plugin_dirs {
        let s = root.to_string_lossy().to_ascii_lowercase();
        for forbidden in [r"c:\ai\ghidra", r"c:\ai\models", r"c:\ai\hermes\", r"c:\ai\lm_monitor"] {
            assert!(!s.contains(forbidden), "unexpected hardcoded dev path: {s}");
        }
    }
}

async fn spawn_test_gateway(
    db: Arc<StateDb>,
    api_token: Option<String>,
) -> (String, tokio::task::JoinHandle<()>) {
    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let remote = Arc::new(RemoteSessionManager::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut state = AppState::new(agent, db, remote, port);
    state.api_token = api_token;
    let router = GatewayServer::create_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

#[tokio::test]
async fn gateway_token_gate_enforces_bearer_auth_and_allows_health() {
    use axum::extract::ConnectInfo;

    let db = Arc::new(StateDb::open_in_memory().unwrap());
    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let remote = Arc::new(RemoteSessionManager::new());
    let mut state = AppState::new(agent, db, remote, 8808);
    state.api_token = Some("secret-tok-123".to_string());

    // 1) Loopback (127.0.0.1) is intentionally exempt
    let (base_local, h_local) = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let router = GatewayServer::create_router(state.clone());
        let h = tokio::spawn(async move {
            let _ = axum::serve(
                l,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        (format!("http://127.0.0.1:{port}"), h)
    };
    let client = reqwest::Client::new();
    assert_eq!(
        client.get(format!("{base_local}/api/status")).send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );
    // DNS-Rebinding protection: foreign Host header on loopback must be 403
    assert_eq!(
        client
            .get(format!("{base_local}/api/status"))
            .header("Host", "evil.attacker.com:8808")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    // Browser-CSRF protection: foreign Origin or Sec-Fetch-Site: cross-site must be 403
    assert_eq!(
        client
            .get(format!("{base_local}/api/status"))
            .header("Origin", "https://evil.com")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base_local}/api/status"))
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    // Local Origin (localhost / tauri://localhost) must be allowed
    assert_eq!(
        client
            .get(format!("{base_local}/api/status"))
            .header("Origin", "tauri://localhost")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    h_local.abort();

    // 2) Non-loopback LAN peer enforces Bearer / ?token=
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = GatewayServer::create_router(state).layer(axum::middleware::from_fn(
        |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            req.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((
                [192, 168, 1, 50],
                40000,
            ))));
            next.run(req).await
        },
    ));
    let h_remote = tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service()).await;
    });
    let base = format!("http://127.0.0.1:{port}");

    assert_eq!(
        client.get(format!("{base}/api/status")).send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base}/api/status"))
            .bearer_auth("wrong-tok")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base}/api/status"))
            .bearer_auth("secret-tok-123")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    // Regular REST route must reject ?token= query auth to prevent URL/log leakage
    assert_eq!(
        client
            .get(format!("{base}/api/status?token=secret-tok-123"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    // Browser-triggered remote endpoint accepts ?token= and sets Referrer-Policy: no-referrer
    let remote_resp = client
        .get(format!("{base}/api/remote/session?token=secret-tok-123"))
        .send()
        .await
        .unwrap();
    assert_ne!(remote_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        remote_resp
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    h_remote.abort();
}

#[tokio::test]
async fn system_status_portal_config_and_network_routes() {
    let db = Arc::new(StateDb::open_in_memory().unwrap());
    let (base, gw_handle) = spawn_test_gateway(db, None).await;
    let client = reqwest::Client::new();

    for path in [
        "/api/status",
        "/api/portal",
        "/api/system/metrics",
        "/api/system/network",
        "/api/system/logs",
    ] {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "GET {path}");
    }

    let set_resp = client
        .post(format!("{base}/api/config"))
        .json(&serde_json::json!({ "key": "display.personality", "value": "Concise" }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_resp.status(), reqwest::StatusCode::OK);

    let cfg: serde_json::Value = client
        .get(format!("{base}/api/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg["display.personality"], "Concise", "{cfg}");

    gw_handle.abort();
}

#[tokio::test]
async fn files_cwd_and_terminal_exec_routes_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_str = tmp.path().to_string_lossy().to_string();
    let file_str = tmp.path().join("probe.txt").to_string_lossy().to_string();

    let db = Arc::new(StateDb::open_in_memory().unwrap());
    let (base, gw_handle) = spawn_test_gateway(db, None).await;
    let client = reqwest::Client::new();

    let cwd_set: serde_json::Value = client
        .post(format!("{base}/api/system/cwd"))
        .json(&serde_json::json!({ "cwd": dir_str }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cwd_set["ok"], true, "{cwd_set}");

    let cwd_get: serde_json::Value = client
        .get(format!("{base}/api/system/cwd"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cwd_get["cwd"], dir_str, "{cwd_get}");

    let write_res: serde_json::Value = client
        .post(format!("{base}/api/files/write"))
        .json(&serde_json::json!({ "path": file_str, "content": "hermes-file-ok" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(write_res["ok"], true, "{write_res}");

    let list_res: serde_json::Value = client
        .get(format!("{base}/api/files/list"))
        .query(&[("path", &dir_str)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = list_res["entries"].as_array().expect("entries array");
    assert!(entries.iter().any(|e| e["name"] == "probe.txt"), "{list_res}");

    let read_res: serde_json::Value = client
        .get(format!("{base}/api/files/read"))
        .query(&[("path", &file_str)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read_res["content"], "hermes-file-ok", "{read_res}");

    let exec_res: serde_json::Value = client
        .post(format!("{base}/api/terminal/exec"))
        .json(&serde_json::json!({ "cmd": "echo hermes_exec_ok" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_res["ok"], true, "{exec_res}");
    assert!(
        exec_res["output"].as_str().unwrap_or("").contains("hermes_exec_ok"),
        "{exec_res}"
    );

    gw_handle.abort();
}

#[tokio::test]
async fn ws_control_pending_delegations_and_platforms_routes() {
    let db = Arc::new(StateDb::open_in_memory().unwrap());
    let (base, gw_handle) = spawn_test_gateway(db, None).await;
    let client = reqwest::Client::new();

    for (path, key) in [
        ("/api/clarify/pending", "pending"),
        ("/api/approvals/pending", "pending"),
        ("/api/delegations", "delegations"),
        ("/api/platforms/status", "platforms"),
        ("/api/messaging/status", "platforms"),
    ] {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "GET {path}");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(body.get(key).is_some(), "missing {key} in {path}: {body}");
    }

    gw_handle.abort();
}

#[tokio::test]
async fn sessions_pin_analytics_and_chat_control_routes() {
    let db = Arc::new(StateDb::open_in_memory().unwrap());
    let (base, gw_handle) = spawn_test_gateway(db, None).await;
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/api/sessions"))
        .json(&serde_json::json!({ "title": "Test Session", "source": "desktop" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = created["session_id"]
        .as_str()
        .or_else(|| created["id"].as_str())
        .expect("session_id")
        .to_string();

    let list: serde_json::Value = client
        .get(format!("{base}/api/sessions"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        list["sessions"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["id"] == sid)),
        "{list}"
    );

    let pin_res: serde_json::Value = client
        .post(format!("{base}/api/sessions/pin"))
        .json(&serde_json::json!({ "id": sid, "pinned": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pin_res["ok"], true, "{pin_res}");

    let analytics = client
        .get(format!("{base}/api/analytics/usage"))
        .send()
        .await
        .unwrap();
    assert_eq!(analytics.status(), reqwest::StatusCode::OK);

    let abort_res: serde_json::Value = client
        .post(format!("{base}/api/chat/abort"))
        .json(&serde_json::json!({ "session_id": sid }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(abort_res["ok"], true, "{abort_res}");
    assert_eq!(abort_res["aborted"], false, "{abort_res}");

    let steer_res: serde_json::Value = client
        .post(format!("{base}/api/chat/steer"))
        .json(&serde_json::json!({ "session_id": sid, "message": "stop" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(steer_res["ok"], true, "{steer_res}");
    assert_eq!(steer_res["queued"], false, "{steer_res}");

    gw_handle.abort();
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn chat_stream_sse_forwards_deltas_skill_and_turn_complete_events() {
    let _guard = crate::test_env::ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mock_app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async move {
            let sse = concat!(
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Plan\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Antwort bereit\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":4}}\n\n",
                "data: [DONE]\n\n"
            );
            (
                axum::http::StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                sse,
            )
        }),
    );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let db = Arc::new(StateDb::open_in_memory().unwrap());
    db.set_config("model.provider", "custom").unwrap();
    db.set_config("custom.endpoint.url", &format!("http://127.0.0.1:{mock_port}/v1"))
        .unwrap();
    db.set_config("CUSTOM_API_KEY", "k").unwrap();
    db.set_config("memory.auto_extract", "false").unwrap();
    let sid = "sess_stream_parity";
    db.create_session(sid, "desktop", None).unwrap();

    let (base, gw_handle) = spawn_test_gateway(db, None).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/api/sessions/{sid}/chat/stream"))
        .json(&serde_json::json!({ "prompt": "Hallo Stream" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(ct.contains("text/event-stream"), "unexpected content-type: {ct}");
    let body = resp.text().await.unwrap();
    for expected in [
        "event: turn_started",
        "event: turn_complete",
        "\"reasoning\":\"Plan\"",
        "\"response\":\"Antwort bereit\"",
    ] {
        assert!(body.contains(expected), "missing {expected} in SSE body:\n{body}");
    }

    gw_handle.abort();
    mock_handle.abort();
}
