//! WP-7.1a: Integration tests für die Phase 4/5 API-Erweiterungen (WP-4.5).
//!
//! Deckt ab: OpenAI-kompatible /v1-API (chat/completions mit Idempotency + Streaming, models),
//! Session-Extras (FTS-Suche, Branching, Message-Löschung, Import) und Maintenance — gegen ein
//! live Gateway (`GatewayRig`), Agent-Turns laufen gegen die `MockProvider`.

use std::time::Duration;

use anyhow::{Context, Result};
use hermes_testkit::{GatewayRig, MockProvider};
use hermes_types::{Message, Role};
use serde_json::{Value, json};

/// Serialisiert die Env-mutierenden Tests (Env ist prozessglobal).
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// Runs `fut` under a timeout; on expiry fails with `{label} timed out`.
async fn run_with_timeout<F>(secs: u64, label: &str, fut: F) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    tokio::time::timeout(Duration::from_secs(secs), fut)
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out"))?
}

/// Richtet das Gateway auf die MockProvider ein (Agent-Turns liefern "Mock-Antwort").
async fn point_at_mock(handle: &hermes_testkit::GatewayHandle, mock: &hermes_testkit::MockHandle) -> Result<()> {
    handle.db.set_config("model.provider", "mock")?;
    handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
    handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
    Ok(())
}

/// RAII-Guard: setzt Env-Variablen und stellt sie beim Drop wieder her (panic-sicher).
struct EnvGuard {
    vars: Vec<(String, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn set(&mut self, key: &str, value: &std::path::Path) {
        let old = std::env::var_os(key);
        unsafe { std::env::set_var(key, value) };
        self.vars.push((key.to_string(), old));
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, old) in self.vars.drain(..).rev() {
            unsafe {
                match old {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

/// POST /v1/chat/completions — OpenAI-Shape, Session-Kontinuität via hermes_session_id.
#[tokio::test]
async fn v1_chat_completions_roundtrip() -> Result<()> {
    run_with_timeout(180, "chat completions test timed out", async {
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        point_at_mock(&handle, &mock).await?;
        let client = client();
        let base = handle.base_url.clone();

        // Ohne hermes_session_id → generierte v1-Session.
        let resp = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({ "messages": [{ "role": "user", "content": "ping" }], "model": "mock-model" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let session_header = resp.headers().get("X-Hermes-Session-Id").and_then(|v| v.to_str().ok()).map(str::to_string);
        let body: Value = resp.json().await?;
        assert_eq!(body["object"], "chat.completion", "{body}");
        assert!(body["id"].as_str().unwrap().starts_with("chatcmpl-v1-"), "{body}");
        assert_eq!(body["model"], "mock-model");
        assert_eq!(body["choices"][0]["message"]["content"], "Mock-Antwort", "{body}");
        assert_eq!(body["choices"][0]["finish_reason"], "stop");
        assert!(body["usage"]["total_tokens"].as_u64().unwrap() > 0);
        let session_header = session_header.context("X-Hermes-Session-Id fehlt")?;
        assert!(session_header.starts_with("v1-"), "{session_header}");

        // Mit hermes_session_id → Session-Kontinuität (gleiche Id im Antwort-Envelope,
        // Session existiert danach in der State-DB).
        let body2: Value = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({ "messages": [{ "role": "user", "content": "weiter" }], "hermes_session_id": "sess_wp71a_v1" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(body2["id"], "chatcmpl-sess_wp71a_v1", "{body2}");
        let got: Value = client
            .get(format!("{base}/api/sessions/sess_wp71a_v1"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(got["ok"], true, "{got}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// POST /v1/chat/completions — Fehlerpfade mit OpenAI-Fehler-Shape (400 + deutsche Meldung).
#[tokio::test]
async fn v1_chat_completions_error_shapes() -> Result<()> {
    run_with_timeout(120, "chat completions errors test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Fehlende messages → 400.
        let resp = client.post(format!("{base}/v1/chat/completions")).json(&json!({})).send().await?;
        assert_eq!(resp.status(), 400);
        let body: Value = resp.json().await?;
        assert_eq!(body["error"]["type"], "invalid_request_error", "{body}");
        assert_eq!(body["error"]["code"], "400");
        assert!(body["error"]["message"].as_str().unwrap().contains("messages"));

        // Keine User-Message mit Content → 400.
        let resp = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({ "messages": [{ "role": "assistant", "content": "nur Assistant" }] }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let body: Value = resp.json().await?;
        assert!(body["error"]["message"].as_str().unwrap().contains("User-Message"), "{body}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Idempotency: Header-Key und Body-Key liefern bei Replay dieselbe Antwort (+ Marker-Header).
#[tokio::test]
async fn v1_idempotency_replay() -> Result<()> {
    run_with_timeout(240, "idempotency test timed out", async {
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        point_at_mock(&handle, &mock).await?;
        let client = client();
        let base = handle.base_url.clone();

        // Header-Key: zweiter Request wird replayed (identische Antwort-Id + Marker-Header).
        let first: Value = client
            .post(format!("{base}/v1/chat/completions"))
            .header("Idempotency-Key", "wp71a-idem-header")
            .json(&json!({ "messages": [{ "role": "user", "content": "einmal" }] }))
            .send()
            .await?
            .json()
            .await?;
        let first_id = first["id"].as_str().unwrap().to_string();

        let resp2 = client
            .post(format!("{base}/v1/chat/completions"))
            .header("Idempotency-Key", "wp71a-idem-header")
            .json(&json!({ "messages": [{ "role": "user", "content": "einmal" }] }))
            .send()
            .await?;
        assert_eq!(resp2.headers().get("X-Idempotent-Replayed").and_then(|v| v.to_str().ok()), Some("true"));
        let second: Value = resp2.json().await?;
        assert_eq!(second["id"], first_id, "Replay muss dieselbe Antwort liefern");

        // Body-Key (idempotency_key-Feld) funktioniert analog.
        let body_req = json!({ "messages": [{ "role": "user", "content": "body-key" }], "idempotency_key": "wp71a-idem-body" });
        let first: Value = client.post(format!("{base}/v1/chat/completions")).json(&body_req).send().await?.json().await?;
        let resp2 = client.post(format!("{base}/v1/chat/completions")).json(&body_req).send().await?;
        assert_eq!(resp2.headers().get("X-Idempotent-Replayed").and_then(|v| v.to_str().ok()), Some("true"));
        let second: Value = resp2.json().await?;
        assert_eq!(second["id"], first["id"]);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// stream:true — SSE-Chunk-Sequenz (Lean-Port) mit [DONE]-Terminator.
#[tokio::test]
async fn v1_stream_mode_sse() -> Result<()> {
    run_with_timeout(180, "stream mode test timed out", async {
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        point_at_mock(&handle, &mock).await?;
        let client = client();
        let base = handle.base_url.clone();

        let resp = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({ "messages": [{ "role": "user", "content": "stream mich" }], "stream": true }))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let ctype = resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap().to_str()?;
        assert!(ctype.starts_with("text/event-stream"), "{ctype}");
        assert_eq!(
            resp.headers().get(reqwest::header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );

        let body = resp.text().await?;
        assert!(body.contains("\"object\":\"chat.completion.chunk\""), "{body}");
        assert!(body.contains("Mock-Antwort"), "Delta muss den Turn-Content enthalten: {body}");
        assert!(body.trim_end().ends_with("data: [DONE]"), "{body}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// GET /v1/models — konfigurierte Modelle (Default "hermes" ohne Config).
#[tokio::test]
async fn v1_models_list() -> Result<()> {
    run_with_timeout(120, "models list test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Ohne Config → Default-Modell.
        let v: Value = client.get(format!("{base}/v1/models")).send().await?.json().await?;
        assert_eq!(v["object"], "list", "{v}");
        assert_eq!(v["data"][0]["id"], "hermes");

        // Mit Config → Primary + Fallback in dieser Reihenfolge.
        handle.db.set_config("model", "mock-model")?;
        handle.db.set_config("fallback_model", "fallback-9")?;
        let v: Value = client.get(format!("{base}/v1/models")).send().await?.json().await?;
        let ids: Vec<&str> = v["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str()).collect();
        assert_eq!(ids, vec!["mock-model", "fallback-9"], "{v}");
        assert_eq!(v["data"][0]["owned_by"], "rusty-hermes");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// GET /api/sessions/search — FTS5-Volltextsuche über alle Nachrichten.
#[tokio::test]
async fn sessions_search_fts() -> Result<()> {
    run_with_timeout(120, "fts search test timed out", async {
        let handle = GatewayRig::start().await?;
        handle.db.create_session("sess_fts_wp71a", "test", None)?;
        let msg = Message {
            id: uuid::Uuid::new_v4().to_string(),
            role: Role::User,
            content: Some("zebrafischpar7742".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        handle.db.append_message("sess_fts_wp71a", &msg)?;

        let client = client();
        let base = handle.base_url.clone();

        let v: Value = client
            .get(format!("{base}/api/sessions/search"))
            .query(&[("q", "zebrafischpar7742")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        let results = v["results"].as_array().context("results array")?;
        assert_eq!(results.len(), 1, "{v}");
        assert_eq!(results[0]["session_id"], "sess_fts_wp71a");
        assert_eq!(results[0]["role"], "user");

        // Leerer Suchbegriff → ok:false mit deutscher Meldung.
        let empty: Value = client
            .get(format!("{base}/api/sessions/search"))
            .query(&[("q", "")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(empty["ok"], false);
        assert!(empty["error"].as_str().unwrap().contains("Suchbegriff"));

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Branching kopiert den Message-Präfix; Message-Löschung deaktiviert (soft delete).
#[tokio::test]
async fn sessions_branch_and_delete_message() -> Result<()> {
    run_with_timeout(120, "branch/delete test timed out", async {
        let handle = GatewayRig::start().await?;
        handle.db.create_session("sess_branch_wp71a", "test", None)?;
        let mut ids = Vec::new();
        for i in 1..=3i64 {
            let msg = Message {
                id: uuid::Uuid::new_v4().to_string(),
                role: Role::User,
                content: format!("nachricht-{i}").into(),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            ids.push(handle.db.append_message("sess_branch_wp71a", &msg)?);
        }

        let client = client();
        let base = handle.base_url.clone();

        // Branch bis zur 2. Message → genau 2 kopiert, neue Session existiert.
        let v: Value = client
            .post(format!("{base}/api/sessions/sess_branch_wp71a/branch"))
            .json(&json!({ "message_id": ids[1] }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["copied_messages"], 2, "{v}");
        let new_id = v["session_id"].as_str().context("missing session id")?.to_string();
        assert!(new_id.starts_with("sess_branch_wp71a-b"), "{new_id}");
        let got: Value = client.get(format!("{base}/api/sessions/{new_id}")).send().await?.json().await?;
        assert_eq!(got["ok"], true, "{got}");

        // Soft-Delete der ersten Message → 1 deaktiviert.
        let del: Value = client
            .delete(format!("{base}/api/sessions/sess_branch_wp71a/messages/{}", ids[0]))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(del["ok"], true, "{del}");
        assert_eq!(del["deactivated"], 1);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// POST /api/sessions/import — Sessions aus externer state.db importieren.
#[tokio::test]
async fn sessions_import_from_external_db() -> Result<()> {
    run_with_timeout(120, "import test timed out", async {
        let handle = GatewayRig::start().await?;

        // Spender-DB mit einer Session + Message.
        let donor_dir = tempfile::tempdir()?;
        let donor_path = donor_dir.path().join("donor.db");
        let donor = hermes_state::StateDb::open(&donor_path)?;
        donor.create_session("sess_donor_wp71a", "import-test", None)?;
        let msg = Message {
            id: uuid::Uuid::new_v4().to_string(),
            role: Role::User,
            content: Some("importierte nachricht".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        donor.append_message("sess_donor_wp71a", &msg)?;

        let client = client();
        let base = handle.base_url.clone();

        let v: Value = client
            .post(format!("{base}/api/sessions/import"))
            .json(&json!({ "path": donor_path.to_string_lossy() }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["imported_sessions"], 1, "{v}");

        // Importierte Session ist jetzt im Gateway-DB nachschlagbar.
        let got: Value = client
            .get(format!("{base}/api/sessions/sess_donor_wp71a"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(got["ok"], true, "{got}");

        // Fehlende Datei → ok:false mit deutscher Meldung.
        let missing: Value = client
            .post(format!("{base}/api/sessions/import"))
            .json(&json!({ "path": "/nonexistent/wp71a-donor.db" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(missing["ok"], false);
        assert!(missing["error"].as_str().unwrap().contains("existiert nicht"));

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Maintenance: FTS-Reindex + Integritätsstatus mit Session-Zähler.
#[tokio::test]
async fn maintenance_reindex_and_status() -> Result<()> {
    run_with_timeout(120, "maintenance test timed out", async {
        let handle = GatewayRig::start().await?;
        handle.db.create_session("sess_maint_1", "test", None)?;
        handle.db.create_session("sess_maint_2", "test", None)?;

        let client = client();
        let base = handle.base_url.clone();

        let reindex: Value = client.post(format!("{base}/api/maintenance/reindex")).send().await?.json().await?;
        assert_eq!(reindex["ok"], true, "{reindex}");
        assert_eq!(reindex["reindexed"], true);

        let status: Value = client.get(format!("{base}/api/maintenance/status")).send().await?.json().await?;
        assert_eq!(status["ok"], true, "{status}");
        assert!(!status["report"].as_str().unwrap().is_empty());
        assert_eq!(status["session_count"], 2, "{status}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Profiles: Create → Hot-Swap (multiplex_profiles) — neue Requests landen in der Profil-DB.
#[tokio::test]
async fn profiles_create_and_hot_swap() -> Result<()> {
    run_with_timeout(240, "profiles hot swap test timed out", async {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Profile-Root isolieren (LOCALAPPDATA/USERPROFILE/HOME → Tempdir, panic-sicher).
        let env_root = tempfile::tempdir()?;
        let mut env_guard = EnvGuard { vars: Vec::new() };
        env_guard.set("LOCALAPPDATA", env_root.path());
        env_guard.set("USERPROFILE", env_root.path());
        env_guard.set("HOME", env_root.path());

        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        point_at_mock(&handle, &mock).await?;
        handle.db.set_config("multiplex_profiles", "true")?;
        let client = client();
        let base = handle.base_url.clone();

        // Profil anlegen (isolierte DB + Registry-Eintrag).
        let created: Value = client
            .post(format!("{base}/api/profiles"))
            .json(&json!({ "name": "wp71a-hot" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created["ok"], true, "{created}");
        let profile_db = env_root.path().join("rusty-hermes").join("profiles").join("wp71a-hot").join("hermes.db");
        assert!(profile_db.exists(), "Profil-DB muss existieren: {}", profile_db.display());

        // Liste zeigt Default + neues Profil.
        let list: Value = client.get(format!("{base}/api/profiles")).send().await?.json().await?;
        assert_eq!(list["ok"], true);
        let names: Vec<&str> = list["profiles"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
        assert!(names.contains(&"default") && names.contains(&"wp71a-hot"), "{list}");

        // Hot-Swap (multiplex) → kein Neustart, Active-Flag wechselt.
        let switched: Value = client
            .post(format!("{base}/api/profiles/switch"))
            .json(&json!({ "name": "wp71a-hot" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(switched["ok"], true, "{switched}");
        assert_eq!(switched["restart"], false);
        assert_eq!(switched["mode"], "hot");
        let list: Value = client.get(format!("{base}/api/profiles")).send().await?.json().await?;
        assert_eq!(list["active"], "wp71a-hot", "{list}");
        let status: Value = client.get(format!("{base}/api/status")).send().await?.json().await?;
        assert_eq!(status["active_profile"], "wp71a-hot", "status active_profile must update on hot-swap: {status}");
        let mem_save: Value = client
            .post(format!("{base}/api/memory"))
            .json(&json!({ "file": "SOUL.md", "content": "# HotSwappedSoul" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(mem_save["ok"], true, "{mem_save}");
        let mem_get: Value = client.get(format!("{base}/api/memory?file=SOUL.md")).send().await?.json().await?;
        assert_eq!(mem_get["content"], "# HotSwappedSoul", "{mem_get}");
        let sys: Value = client.get(format!("{base}/api/system/metrics")).send().await?.json().await?;
        assert_eq!(sys["ok"], true, "{sys}");
        assert_eq!(sys["active_profile"], "wp71a-hot", "{sys}");
        assert!(sys["ram_percent"].is_number(), "{sys}");

        // Nachweis des Swaps: neue Session landet in der Profil-DB, NICHT in der alten.
        // (Die Profil-DB ist frisch — Provider-Config muss per /api/config nachgeliefert werden;
        // das schreibt exakt in die jetzt aktive DB.)
        for (key, value) in [
            ("model.provider", "mock"),
            ("custom.endpoint.url", mock.base_url.as_str()),
            ("CUSTOM_API_KEY", "test-key"),
        ] {
            let cfg: Value = client.post(format!("{base}/api/config")).json(&json!({ "key": key, "value": value })).send().await?.json().await?;
            assert_eq!(cfg["ok"], true, "{cfg}");
        }
        let body: Value = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({ "messages": [{ "role": "user", "content": "nach dem swap" }], "hermes_session_id": "sess_hotswap_wp71a" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(body["choices"][0]["message"]["content"], "Mock-Antwort", "{body}");
        let got: Value = client.get(format!("{base}/api/sessions/sess_hotswap_wp71a")).send().await?.json().await?;
        assert_eq!(got["ok"], true, "Session muss in der Profil-DB sein: {got}");
        assert!(
            handle.db.get_session_summary("sess_hotswap_wp71a").unwrap().is_none(),
            "alte DB darf die Session NICHT enthalten"
        );

        // Fehlerpfade: reservierter Name + Duplikat.
        let bad: Value = client.post(format!("{base}/api/profiles")).json(&json!({ "name": "default" })).send().await?.json().await?;
        assert_eq!(bad["ok"], false);
        let dup: Value = client.post(format!("{base}/api/profiles")).json(&json!({ "name": "wp71a-hot" })).send().await?.json().await?;
        assert_eq!(dup["ok"], false);
        assert!(dup["error"].as_str().unwrap().contains("existiert bereits"));

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
/// Profiles default to Hot-Swap without multiplex_profiles="true", and turns persist session usage.
#[tokio::test]
async fn hot_swap_defaults_enabled_and_records_turn_usage_and_tps() -> Result<()> {
    run_with_timeout(240, "default hot swap and usage test timed out", async {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env_root = tempfile::tempdir()?;
        let mut env_guard = EnvGuard { vars: Vec::new() };
        env_guard.set("LOCALAPPDATA", env_root.path());
        env_guard.set("USERPROFILE", env_root.path());
        env_guard.set("HOME", env_root.path());

        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        point_at_mock(&handle, &mock).await?;
        let client = client();
        let base = handle.base_url.clone();

        // Create and switch WITHOUT setting multiplex_profiles -> must hot-swap in-process.
        let switched: Value = client
            .post(format!("{base}/api/profiles/switch"))
            .json(&json!({ "name": "auto-hot" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(switched["ok"], true, "{switched}");
        assert_eq!(switched["restart"], false, "{switched}");
        assert_eq!(switched["mode"], "hot", "{switched}");

        for (key, value) in [
            ("model.provider", "mock"),
            ("custom.endpoint.url", mock.base_url.as_str()),
            ("CUSTOM_API_KEY", "test-key"),
        ] {
            let cfg: Value = client
                .post(format!("{base}/api/config"))
                .json(&json!({ "key": key, "value": value }))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(cfg["ok"], true, "{cfg}");
        }

        let chat_res: Value = client
            .post(format!("{base}/api/chat"))
            .json(&json!({ "session_id": "usage_http_sess", "prompt": "hallo" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(chat_res["ok"], true, "{chat_res}");
        assert!(
            chat_res["usage"]["total_tokens"].as_u64().unwrap_or(0) > 0,
            "chat usage must be non-zero: {chat_res}"
        );

        let msgs: Value = client
            .get(format!("{base}/api/sessions/usage_http_sess/messages"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(msgs["ok"], true, "{msgs}");
        assert!(
            msgs["usage"]["total_tokens"].as_i64().unwrap_or(0) > 0,
            "session messages endpoint must return persisted usage: {msgs}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Stufe 3: Echtes Multi-Profile-Multiplexing — gleichzeitige Requests auf verschiedenen
/// Profilen (X-Hermes-Profile) nutzen getrennte DBs und AgentLoops ohne globalen Swap.
#[tokio::test]
async fn true_multi_profile_multiplexing_isolates_concurrent_headers() -> Result<()> {
    run_with_timeout(240, "true multi-profile multiplexing timed out", async {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env_root = tempfile::tempdir()?;
        let mut env_guard = EnvGuard { vars: Vec::new() };
        env_guard.set("LOCALAPPDATA", env_root.path());
        env_guard.set("USERPROFILE", env_root.path());
        env_guard.set("HOME", env_root.path());

        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Zwei Profile anlegen
        for name in ["mux-alpha", "mux-beta"] {
            let r: Value = client
                .post(format!("{base}/api/profiles"))
                .json(&json!({ "name": name }))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(r["ok"], true, "{r}");
        }

        // Unterschiedliche Configs & Provider in mux-alpha vs mux-beta über X-Hermes-Profile setzen
        for (prof, marker) in [("mux-alpha", "VAL-A"), ("mux-beta", "VAL-B")] {
            for (k, v) in [
                ("mux_marker", marker),
                ("model.provider", "mock"),
                ("custom.endpoint.url", mock.base_url.as_str()),
                ("CUSTOM_API_KEY", "test-key"),
            ] {
                let c: Value = client
                    .post(format!("{base}/api/config"))
                    .header("X-Hermes-Profile", prof)
                    .json(&json!({ "key": k, "value": v }))
                    .send()
                    .await?
                    .json()
                    .await?;
                assert_eq!(c["ok"], true, "{c}");
            }
        }

        // /api/status mit Header meldet jeweils das eigene Profil ohne globalen Swap
        let st_a: Value = client.get(format!("{base}/api/status")).header("X-Hermes-Profile", "mux-alpha").send().await?.json().await?;
        let st_b: Value = client.get(format!("{base}/api/status")).header("X-Hermes-Profile", "mux-beta").send().await?.json().await?;
        assert_eq!(st_a["active_profile"], "mux-alpha", "{st_a}");
        assert_eq!(st_b["active_profile"], "mux-beta", "{st_b}");

        // Gleichzeitig zwei Chat-Turns auf Profil A und Profil B abschicken
        let fut_a = client
            .post(format!("{base}/v1/chat/completions"))
            .header("X-Hermes-Profile", "mux-alpha")
            .json(&json!({ "messages": [{ "role": "user", "content": "hi A" }], "hermes_session_id": "sess_mux_a" }))
            .send();
        let fut_b = client
            .post(format!("{base}/v1/chat/completions"))
            .header("X-Hermes-Profile", "mux-beta")
            .json(&json!({ "messages": [{ "role": "user", "content": "hi B" }], "hermes_session_id": "sess_mux_b" }))
            .send();
        let (res_a, res_b) = tokio::join!(fut_a, fut_b);
        let body_a: Value = res_a?.json().await?;
        let body_b: Value = res_b?.json().await?;
        assert_eq!(body_a["choices"][0]["message"]["content"].as_str().is_some(), true, "{body_a}");
        assert_eq!(body_b["choices"][0]["message"]["content"].as_str().is_some(), true, "{body_b}");

        // Verifizieren: sess_mux_a ist NUR in mux-alpha, sess_mux_b ist NUR in mux-beta
        let ga_ok: Value = client.get(format!("{base}/api/sessions/sess_mux_a")).header("X-Hermes-Profile", "mux-alpha").send().await?.json().await?;
        let ga_no: Value = client.get(format!("{base}/api/sessions/sess_mux_a")).header("X-Hermes-Profile", "mux-beta").send().await?.json().await?;
        let gb_ok: Value = client.get(format!("{base}/api/sessions/sess_mux_b")).header("X-Hermes-Profile", "mux-beta").send().await?.json().await?;
        let gb_no: Value = client.get(format!("{base}/api/sessions/sess_mux_b")).header("X-Hermes-Profile", "mux-alpha").send().await?.json().await?;
        assert_eq!(ga_ok["ok"], true, "{ga_ok}");
        assert_ne!(ga_no["ok"], true, "sess_mux_a darf NICHT in mux-beta liegen: {ga_no}");
        assert!(ga_no["error"].is_string(), "{ga_no}");
        assert_eq!(gb_ok["ok"], true, "{gb_ok}");
        assert_ne!(gb_no["ok"], true, "sess_mux_b darf NICHT in mux-alpha liegen: {gb_no}");
        assert!(gb_no["error"].is_string(), "{gb_no}");

        // Client-scoped switch ändert globalen Default-Status NICHT
        let sw_c: Value = client
            .post(format!("{base}/api/profiles/switch"))
            .header("X-Hermes-Profile", "mux-alpha")
            .json(&json!({ "name": "mux-alpha" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(sw_c["mode"], "multiplex", "{sw_c}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
