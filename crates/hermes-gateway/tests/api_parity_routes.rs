//! WP-2.3 P2/P3: Integration tests for config-driven platform selection and the
//! api_server parity routes — exercised against a **live** gateway via `GatewayRig`.
//!
//! Covers:
//! - P2: `{platform}.backend` selection at the gateway level (default native, explicit
//!   bridge, other platforms route to the bridge) + `/api/platforms/status.pending_bridge`.
//! - P3: health endpoints, OpenAI Responses API roundtrip (with `MockProvider`),
//!   generic platform webhook ingress, session sub-routes, job aliases, cron fire.

use std::time::Duration;

use anyhow::{Context, Result};
use hermes_testkit::{GatewayRig, MockProvider};
use serde_json::{Value, json};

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

/// Serialisiert alle Rig-Tests dieser Datei: `AppState::new` registriert prozess-globale
/// Agent-Event-Hooks (last rig wins — siehe gateway_rig.rs), daher würden parallele Rigs
/// Agent-Events in den falschen Bus routen.
static RIG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn lock_rigs() -> tokio::sync::MutexGuard<'static, ()> {
    RIG_LOCK.lock().await
}

/// P2: Default = native for telegram (unchanged behavior); explicit `telegram.backend=bridge`
/// routes to the bridge; other platforms (`matrix`) route to the bridge when enabled.
#[tokio::test]
async fn p2_backend_selection_gateway_level() -> Result<()> {
    run_with_timeout(180, "p2 backend selection test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let client = client();

        // Fake upstream root so `spawn_bridge_platform` finds adapter dirs deterministically.
        let fake_root =
            std::env::temp_dir().join(format!("wp23_fake_upstream_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(fake_root.join("agent"))?;
        for name in ["telegram", "whatsapp", "wecom"] {
            let dir = fake_root.join("plugins").join("platforms").join(name);
            std::fs::create_dir_all(&dir).with_context(|| format!("mkdir {}", dir.display()))?;
            std::fs::write(dir.join("adapter.py"), "# WP-2.3 test stub adapter\n")?;
        }
        // SAFETY: single-threaded env mutation inside this test; no other test reads it.
        unsafe { std::env::set_var("HERMES_AGENT_ROOT", &fake_root) };

        let base = handle.base_url.clone();

        // 1) Default (no config): nothing registered, nothing pending.
        let status: Value = client
            .get(format!("{base}/api/platforms/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(
            status["platforms"],
            json!([]),
            "default: no platforms active"
        );
        assert_eq!(
            status["pending_bridge"],
            json!([]),
            "default: nothing pending"
        );

        // 2) telegram enabled with token, NO backend key → native adapter registered.
        handle.db.set_config("telegram.enabled", "true")?;
        handle
            .db
            .set_config("telegram.bot_token", "test-token-123")?;
        client
            .post(format!("{base}/api/platforms/reload"))
            .send()
            .await?
            .error_for_status()?;
        let status: Value = client
            .get(format!("{base}/api/platforms/status"))
            .send()
            .await?
            .json()
            .await?;
        assert!(
            status["platforms"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "telegram"),
            "default backend must be native (telegram registered): {status}"
        );

        // 3) Explicit telegram.backend=bridge → bridge path selected, not native.
        handle.db.set_config("telegram.backend", "bridge")?;
        client
            .post(format!("{base}/api/platforms/reload"))
            .send()
            .await?
            .error_for_status()?;
        let status: Value = client
            .get(format!("{base}/api/platforms/status"))
            .send()
            .await?
            .json()
            .await?;
        assert!(
            status["pending_bridge"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "telegram"),
            "explicit bridge must be pending in the bridge lane: {status}"
        );

        // 4) Bridge-only platform (wecom) enabled + explicit whatsapp.backend=bridge → route to bridge.
        handle.db.set_config("wecom.enabled", "true")?;
        handle.db.set_config("whatsapp.enabled", "true")?;
        handle.db.set_config("whatsapp.backend", "bridge")?;
        client
            .post(format!("{base}/api/platforms/reload"))
            .send()
            .await?
            .error_for_status()?;
        let status: Value = client
            .get(format!("{base}/api/platforms/status"))
            .send()
            .await?
            .json()
            .await?;
        assert!(
            status["pending_bridge"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "wecom")
                && status["pending_bridge"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p == "whatsapp"),
            "non-native and bridge-overridden platforms must route to the bridge: {status}"
        );

        // 5) Back to native → registered synchronously again.
        handle.db.set_config("telegram.backend", "native")?;
        client
            .post(format!("{base}/api/platforms/reload"))
            .send()
            .await?
            .error_for_status()?;
        let status: Value = client
            .get(format!("{base}/api/platforms/status"))
            .send()
            .await?
            .json()
            .await?;
        assert!(
            status["platforms"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "telegram"),
            "explicit native must register the native adapter: {status}"
        );

        unsafe { std::env::remove_var("HERMES_AGENT_ROOT") };
        let _ = std::fs::remove_dir_all(&fake_root); // cleanup fake upstream root
        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: Health endpoints (`/health`, `/v1/health`, `/health/detailed`).
#[tokio::test]
async fn p3_health_endpoints() -> Result<()> {
    run_with_timeout(120, "health endpoints test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        for path in ["/health", "/v1/health"] {
            let resp: Value = client
                .get(format!("{base}{path}"))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(resp["status"], "ok", "{path}: {resp}");
        }
        let detailed: Value = client
            .get(format!("{base}/health/detailed"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(detailed["status"], "ok");
        assert!(
            detailed.get("platforms").is_some(),
            "detailed must list platforms: {detailed}"
        );
        assert!(detailed.get("active_sessions").is_some());

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: OpenAI Responses API roundtrip — POST /v1/responses runs a real agent turn against
/// the MockProvider, GET returns the stored snapshot, DELETE removes it.
#[tokio::test]
async fn p3_openai_responses_roundtrip() -> Result<()> {
    run_with_timeout(180, "responses roundtrip test timed out", async {
        let _rig_lock = lock_rigs().await;
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        // Point the agent at the mock provider (custom endpoint override).
        handle.db.set_config("model.provider", "mock")?;
        handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
        handle.db.set_config("model", "mock-model")?;

        let client = client();
        let base = handle.base_url.clone();

        // POST /v1/responses (Responses-API input shape)
        let resp: Value = client
            .post(format!("{base}/v1/responses"))
            .json(&json!({ "input": [{ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "ping" }] }], "model": "mock-model" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(resp["object"], "response", "{resp}");
        let id = resp["id"].as_str().context("missing response id")?.to_string();
        assert!(id.starts_with("resp_"), "{id}");
        assert_eq!(resp["status"], "completed", "{resp}");
        assert_eq!(resp["output"][0]["content"][0]["text"], "Mock-Antwort", "{resp}");

        // GET /v1/responses/{id} — stored snapshot.
        let got: Value = client.get(format!("{base}/v1/responses/{id}")).send().await?.json().await?;
        assert_eq!(got["id"], id);
        assert_eq!(got["output"][0]["content"][0]["text"], "Mock-Antwort");

        // DELETE /v1/responses/{id}.
        let del: Value = client.delete(format!("{base}/v1/responses/{id}")).send().await?.json().await?;
        assert_eq!(del["deleted"], true);
        let status = client.get(format!("{base}/v1/responses/{id}")).send().await?.status();
        assert_eq!(status, 404, "deleted response must be gone");

        // Empty input → 400.
        let bad: Value = client.post(format!("{base}/v1/responses")).json(&json!({})).send().await?.json().await?;
        let status = client.post(format!("{base}/v1/responses")).json(&json!({})).send().await?.status();
        assert_eq!(status, 400, "{bad}");

        handle.shutdown().await?;
        Ok(())
    }).await
}

/// P3: Generic platform webhook ingress — native platforms (telegram/discord/slack/whatsapp…) are
/// blocked from unsigned bridge injection (403); bridge platforms (wecom) require configured
/// `webhook_secret` fail-closed (401) and deliver cleanly once authenticated; dedicated native
/// signed webhooks verify fail-closed; unknown platforms → 404.
#[tokio::test]
async fn p3_platform_webhook_ingress() -> Result<()> {
    run_with_timeout(120, "webhook ingress test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Native platforms (telegram, whatsapp) must be rejected on generic bridge ingress (403).
        for native in ["telegram", "whatsapp"] {
            let native_resp = client
                .post(format!("{base}/api/platforms/{native}/events"))
                .json(&json!({ "chat_id": "c-42", "user_id": "u1", "username": "alice", "text": "hallo" }))
                .send()
                .await?;
            assert_eq!(native_resp.status(), 403, "{native} must reject generic ingress");
        }

        // Bridge platform (wecom) without configured webhook_secret fails closed (401).
        let unauth_resp = client
            .post(format!("{base}/api/platforms/wecom/events"))
            .json(&json!({ "chat_id": "wc-42", "user_id": "u1", "text": "hallo" }))
            .send()
            .await?;
        assert_eq!(unauth_resp.status(), 401);

        // Configure webhook_secret and authenticate with X-Hermes-Platform-Secret → delivered.
        handle
            .db
            .set_config("messaging.wecom.webhook_secret", "test-bridge-secret")?;
        let resp: Value = client
            .post(format!("{base}/api/platforms/wecom/events"))
            .header("x-hermes-platform-secret", "test-bridge-secret")
            .json(&json!({ "chat_id": "wc-42", "user_id": "u1", "username": "alice", "text": "hallo" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["delivered"], true);

        // Flexible field names (message + conversation.id) on bridge platform.
        let resp: Value = client
            .post(format!("{base}/api/platforms/wecom/events"))
            .header("x-hermes-platform-secret", "test-bridge-secret")
            .json(&json!({ "conversation": { "id": "wc-7" }, "sender": { "id": "u9" }, "message": "hi" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(resp["delivered"], true, "{resp}");

        // Unknown platform without secret → 401 (fail-closed); with secret → 404.
        let unauth_unknown = client
            .post(format!("{base}/api/platforms/not_a_platform/events"))
            .json(&json!({ "text": "x" }))
            .send()
            .await?;
        assert_eq!(unauth_unknown.status(), 401);
        handle
            .db
            .set_config("messaging.not_a_platform.webhook_secret", "probe-secret")?;
        let status = client
            .post(format!("{base}/api/platforms/not_a_platform/events"))
            .header("x-hermes-platform-secret", "probe-secret")
            .json(&json!({ "text": "x" }))
            .send()
            .await?;
        assert_eq!(status.status(), 404);

        // No message content on authenticated bridge platform → 400.
        let status = client
            .post(format!("{base}/api/platforms/wecom/events"))
            .header("x-hermes-platform-secret", "test-bridge-secret")
            .json(&json!({ "chat_id": "c" }))
            .send()
            .await?;
        assert_eq!(status.status(), 400);

        // Dedicated native signed webhook ingress routes (WhatsApp Cloud, LINE, Teams, Google Chat, BlueBubbles)
        handle.db.set_config("whatsapp_cloud.enabled", "true")?;
        handle.db.set_config("whatsapp_cloud.access_token", "wa-tok")?;
        handle.db.set_config("whatsapp_cloud.phone_number_id", "1001")?;
        handle.db.set_config("whatsapp_cloud.app_secret", "wa-app-sec")?;
        handle.db.set_config("whatsapp_cloud.verify_token", "wa-vt-1")?;
        handle.db.set_config("line.enabled", "true")?;
        handle.db.set_config("line.channel_access_token", "line-tok")?;
        handle.db.set_config("line.channel_secret", "line-sec-1")?;
        handle.db.set_config("teams.enabled", "true")?;
        handle.db.set_config("teams.app_id", "bot-app-id")?;
        handle.db.set_config("teams.webhook_secret", "teams-sec-1")?;
        handle.db.set_config("google_chat.enabled", "true")?;
        handle.db.set_config("google_chat.verification_token", "gchat-vt-1")?;
        handle.db.set_config("bluebubbles.enabled", "true")?;
        handle.db.set_config("bluebubbles.server_url", "http://127.0.0.1:9999")?;
        handle.db.set_config("bluebubbles.password", "bb-pw-1")?;
        client.post(format!("{base}/api/platforms/reload")).send().await?.error_for_status()?;

        // 1) WhatsApp Cloud GET challenge & POST HMAC
        let bad_chal = client
            .get(format!("{base}/api/platforms/whatsapp_cloud/webhook?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=ch1"))
            .send()
            .await?;
        assert_eq!(bad_chal.status(), 403);
        let ok_chal = client
            .get(format!("{base}/api/platforms/whatsapp_cloud/webhook?hub.mode=subscribe&hub.verify_token=wa-vt-1&hub.challenge=ch_ok"))
            .send()
            .await?;
        assert_eq!(ok_chal.status(), 200);
        assert_eq!(ok_chal.text().await?, "ch_ok");

        let wa_body = serde_json::to_vec(&json!({ "entry": [] }))?;
        let wa_sig = hermes_platforms::whatsapp_cloud::WhatsAppCloudAdapter::compute_signature("wa-app-sec", &wa_body);
        assert_eq!(
            client.post(format!("{base}/api/platforms/whatsapp_cloud/webhook"))
                .header("x-hub-signature-256", "sha256=bad")
                .body(wa_body.clone())
                .send()
                .await?
                .status(),
            403
        );
        assert_eq!(
            client.post(format!("{base}/api/platforms/whatsapp_cloud/webhook"))
                .header("x-hub-signature-256", wa_sig)
                .body(wa_body)
                .send()
                .await?
                .status(),
            200
        );

        // 2) LINE HMAC
        let line_body = serde_json::to_vec(&json!({ "events": [] }))?;
        let line_sig = hermes_platforms::line::LineAdapter::compute_signature("line-sec-1", &line_body);
        assert_eq!(
            client.post(format!("{base}/api/platforms/line/webhook"))
                .header("x-line-signature", "bad")
                .body(line_body.clone())
                .send()
                .await?
                .status(),
            403
        );
        assert_eq!(
            client.post(format!("{base}/api/platforms/line/webhook"))
                .header("x-line-signature", line_sig)
                .body(line_body)
                .send()
                .await?
                .status(),
            200
        );

        // 3) Teams Bearer/Secret
        assert_eq!(
            client.post(format!("{base}/api/platforms/teams/messages"))
                .header("x-teams-secret", "wrong")
                .json(&json!({ "type": "message", "text": "hi" }))
                .send()
                .await?
                .status(),
            401
        );
        assert_eq!(
            client.post(format!("{base}/api/platforms/teams/messages"))
                .header("x-teams-secret", "teams-sec-1")
                .json(&json!({ "type": "ping" }))
                .send()
                .await?
                .status(),
            200
        );

        // 4) Google Chat verification token
        assert_eq!(
            client.post(format!("{base}/api/platforms/google_chat/events"))
                .json(&json!({ "token": "wrong", "type": "MESSAGE" }))
                .send()
                .await?
                .status(),
            401
        );
        assert_eq!(
            client.post(format!("{base}/api/platforms/google_chat/events"))
                .json(&json!({ "token": "gchat-vt-1", "type": "ADDED_TO_SPACE" }))
                .send()
                .await?
                .status(),
            200
        );

        // 5) BlueBubbles password/secret
        assert_eq!(
            client.post(format!("{base}/api/platforms/bluebubbles/webhook"))
                .json(&json!({ "type": "typing" }))
                .send()
                .await?
                .status(),
            401
        );
        assert_eq!(
            client.post(format!("{base}/api/platforms/bluebubbles/webhook?password=bb-pw-1"))
                .json(&json!({ "type": "typing" }))
                .send()
                .await?
                .status(),
            200
        );

        // 6) Valid signature/auth + malformed JSON -> 400 BAD_REQUEST (distinct from 401/403 bad signature)
        let bad_json = b"{malformed-json".to_vec();
        let wa_bad_json_sig = hermes_platforms::whatsapp_cloud::WhatsAppCloudAdapter::compute_signature("wa-app-sec", &bad_json);
        assert_eq!(
            client.post(format!("{base}/api/platforms/whatsapp_cloud/webhook"))
                .header("x-hub-signature-256", wa_bad_json_sig)
                .body(bad_json.clone())
                .send()
                .await?
                .status(),
            400
        );
        let line_bad_json_sig = hermes_platforms::line::LineAdapter::compute_signature("line-sec-1", &bad_json);
        assert_eq!(
            client.post(format!("{base}/api/platforms/line/webhook"))
                .header("x-line-signature", line_bad_json_sig)
                .body(bad_json.clone())
                .send()
                .await?
                .status(),
            400
        );
        assert_eq!(
            client.post(format!("{base}/api/platforms/teams/messages"))
                .header("x-teams-secret", "teams-sec-1")
                .body(bad_json.clone())
                .send()
                .await?
                .status(),
            400
        );
        assert_eq!(
            client.post(format!("{base}/api/platforms/bluebubbles/webhook?password=bb-pw-1"))
                .body(bad_json)
                .send()
                .await?
                .status(),
            400
        );

        // 7) 1 MiB body limit on all 6 external platform webhook routes -> 413 PAYLOAD_TOO_LARGE
        let oversized = vec![b'x'; 1024 * 1024 + 32];
        for route in [
            "/api/platforms/slack/events",
            "/api/platforms/whatsapp_cloud/webhook",
            "/api/platforms/line/webhook",
            "/api/platforms/teams/messages",
            "/api/platforms/google_chat/events",
            "/api/platforms/bluebubbles/webhook",
        ] {
            let st = client
                .post(format!("{base}{route}"))
                .body(oversized.clone())
                .send()
                .await?
                .status();
            assert_eq!(st, 413, "route {route} must reject >1MiB webhook payload with 413");
        }

        // 8) Messaging UI save + toggle + status across all 16 native platforms (with live restart_platforms)
        let expected_token_keys: &[(&str, Option<&str>, Option<&str>)] = &[
            ("telegram", Some("telegram.bot_token"), None),
            ("discord", Some("discord.bot_token"), None),
            ("slack", Some("slack.bot_token"), Some("slack.signing_secret")),
            ("matrix", Some("matrix.access_token"), None),
            ("signal", None, None),
            ("email", Some("email.password"), None),
            ("whatsapp", Some("whatsapp.bridge_token"), None),
            ("whatsapp_cloud", Some("whatsapp_cloud.access_token"), Some("whatsapp_cloud.app_secret")),
            ("teams", Some("teams.app_password"), Some("teams.webhook_secret")),
            ("google_chat", Some("google_chat.verification_token"), Some("google_chat.verification_token")),
            ("irc", Some("irc.password"), None),
            ("line", Some("line.channel_access_token"), Some("line.channel_secret")),
            ("mattermost", Some("mattermost.token"), None),
            ("ntfy", Some("ntfy.token"), None),
            ("bluebubbles", Some("bluebubbles.password"), Some("bluebubbles.webhook_secret")),
            ("simplex", None, None),
        ];
        for (plat, primary_key, secret_key) in expected_token_keys {
            let tok_val = if *plat == "simplex" {
                "ws://127.0.0.1:15225".to_string()
            } else {
                format!("tok-{plat}-live")
            };
            let sec_val = format!("sec-{plat}-live");
            let save_res: Value = client
                .post(format!("{base}/api/messaging/save"))
                .json(&json!({
                    "id": plat,
                    "token": tok_val,
                    "signing_secret": sec_val,
                    "allowlist": ["alice"],
                }))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(save_res["success"], true, "messaging/save failed for {plat}: {save_res}");
            if let Some(pk) = primary_key {
                // Note: for google_chat, signing_secret also maps to google_chat.verification_token
                let expected = if *secret_key == Some(*pk) { &sec_val } else { &tok_val };
                assert_eq!(
                    handle.db.get_config(pk)?.as_deref(),
                    Some(expected.as_str()),
                    "primary key {pk} mismatch for {plat}"
                );
            }
            if let Some(sk) = secret_key {
                assert_eq!(
                    handle.db.get_config(sk)?.as_deref(),
                    Some(sec_val.as_str()),
                    "secret key {sk} mismatch for {plat}"
                );
            }
            let tog_res: Value = client
                .post(format!("{base}/api/messaging/toggle"))
                .json(&json!({ "id": plat, "running": true }))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(tog_res["success"], true, "messaging/toggle failed for {plat}: {tog_res}");
            assert_eq!(handle.db.get_config(&format!("{plat}.enabled"))?.as_deref(), Some("true"));
        }

        // Verify live reload happened on messaging/save + toggle WITHOUT manual /api/platforms/reload:
        // LINE should immediately verify against the new `sec-line-live` secret!
        let live_line_body = serde_json::to_vec(&json!({ "events": [] }))?;
        let live_line_sig = hermes_platforms::line::LineAdapter::compute_signature("sec-line-live", &live_line_body);
        assert_eq!(
            client.post(format!("{base}/api/platforms/line/webhook"))
                .header("x-line-signature", live_line_sig)
                .body(live_line_body)
                .send()
                .await?
                .status(),
            200
        );

        let status_res: Value = client
            .get(format!("{base}/api/messaging/status"))
            .send()
            .await?
            .json()
            .await?;
        let status_arr = status_res["platforms"].as_array().unwrap();
        for (plat, _, _) in expected_token_keys {
            let entry = status_arr.iter().find(|p| p["id"] == *plat).unwrap_or_else(|| panic!("missing {plat}"));
            assert_eq!(entry["enabled"], true, "{plat} enabled should be true: {entry}");
            assert_eq!(entry["token_set"], true, "{plat} token_set should be true: {entry}");
        }

        handle.shutdown().await?;
        Ok(())
    }).await
}

/// P3: Session sub-routes — get / patch / delete / fork.
#[tokio::test]
async fn p3_session_subroutes() -> Result<()> {
    run_with_timeout(120, "session subroutes test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        handle
            .db
            .create_session("sess_parity", "parity-test", None)?;
        let client = client();
        let base = handle.base_url.clone();

        // GET /api/sessions/{id}
        let got: Value = client
            .get(format!("{base}/api/sessions/sess_parity"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(got["ok"], true, "{got}");

        // PATCH title
        let patched: Value = client
            .patch(format!("{base}/api/sessions/sess_parity"))
            .json(&json!({ "title": "Parity-Test" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(patched["updated"], json!(["title"]), "{patched}");

        // Empty title rejected with 400
        let empty_patch = client
            .patch(format!("{base}/api/sessions/sess_parity"))
            .json(&json!({ "title": "   " }))
            .send()
            .await?;
        assert_eq!(empty_patch.status(), 400);

        // Missing session PATCH -> 404
        let missing_patch = client
            .patch(format!("{base}/api/sessions/does_not_exist"))
            .json(&json!({ "title": "Nope" }))
            .send()
            .await?;
        assert_eq!(missing_patch.status(), 404);

        // Fork → new session id, 0 messages copied (empty source).
        let fork: Value = client
            .post(format!("{base}/api/sessions/sess_parity/fork"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(fork["ok"], true, "{fork}");
        let fork_id = fork["session_id"]
            .as_str()
            .context("missing fork id")?
            .to_string();
        assert!(fork_id.starts_with("fork_"), "{fork_id}");

        // DELETE → gone.
        let del: Value = client
            .delete(format!("{base}/api/sessions/sess_parity"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(del["ok"], true);
        let status = client
            .get(format!("{base}/api/sessions/sess_parity"))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);

        // Unknown session → 404.
        let status = client
            .get(format!("{base}/api/sessions/does_not_exist"))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: Job aliases for the cron scheduler — create / get / pause / resume / delete.
#[tokio::test]
async fn p3_job_aliases() -> Result<()> {
    run_with_timeout(120, "job aliases test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // POST /api/jobs → 201 + job_id.
        let resp = client
            .post(format!("{base}/api/jobs"))
            .json(&json!({ "prompt": "parity job", "title": "Parity-Job", "schedule": "30" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 201);
        let created: Value = resp.json().await?;
        let id = created["job_id"]
            .as_str()
            .context("missing job_id")?
            .to_string();

        // GET /api/jobs/{id}
        let got: Value = client
            .get(format!("{base}/api/jobs/{id}"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(got["ok"], true, "{got}");
        assert_eq!(got["job"]["title"], "Parity-Job");

        // pause / resume
        let paused: Value = client
            .post(format!("{base}/api/jobs/{id}/pause"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(paused["paused"], true, "{paused}");
        let resumed: Value = client
            .post(format!("{base}/api/jobs/{id}/resume"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(resumed["paused"], false, "{resumed}");

        // DELETE → gone.
        let del: Value = client
            .delete(format!("{base}/api/jobs/{id}"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(del["ok"], true);
        let status = client
            .get(format!("{base}/api/jobs/{id}"))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: `POST /api/cron/fire` — NAS→agent fire webhook runs a job by title.
#[tokio::test]
async fn p3_cron_fire_by_title() -> Result<()> {
    run_with_timeout(180, "cron fire test timed out", async {
        let _rig_lock = lock_rigs().await;
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "mock")?;
        handle
            .db
            .set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;

        let client = client();
        let base = handle.base_url.clone();

        // Create the job first (via the alias route).
        let created: Value = client
            .post(format!("{base}/api/jobs"))
            .json(&json!({ "prompt": "fire me", "title": "Fire-Target" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created["ok"], true);

        // Fire by title → 200 + execution result (success against the mock provider).
        let fired: Value = client
            .post(format!("{base}/api/cron/fire"))
            .json(&json!({ "name": "Fire-Target" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(fired["success"], true, "{fired}");

        // Unknown job → 404.
        let status = client
            .post(format!("{base}/api/cron/fire"))
            .json(&json!({ "name": "nope" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: Capability/metadata endpoints — `/v1/capabilities`, `/v1/skills`, `/v1/toolsets`,
/// `/api/model/options` return 200 with the expected shapes.
#[tokio::test]
async fn p3_capability_metadata_endpoints() -> Result<()> {
    run_with_timeout(120, "capability endpoints test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model", "mock-model")?;
        handle.db.set_config("provider.openai.api_key", "x")?; // → shows up in provider list

        let client = client();
        let base = handle.base_url.clone();

        let caps: Value = client
            .get(format!("{base}/v1/capabilities"))
            .send()
            .await?
            .json()
            .await?;
        assert!(caps.get("toolsets").is_some(), "{caps}");
        assert!(caps.get("skills_count").is_some());
        assert!(caps["api"]["openai_compat"] == true);

        let skills: Value = client
            .get(format!("{base}/v1/skills"))
            .send()
            .await?
            .json()
            .await?;
        // Same payload as /api/skills/list (alias) — just must be valid JSON with 200.
        assert!(skills.is_object() || skills.is_array(), "{skills}");

        let toolsets: Value = client
            .get(format!("{base}/v1/toolsets"))
            .send()
            .await?
            .json()
            .await?;
        assert!(toolsets.get("toolsets").is_some(), "{toolsets}");

        let options: Value = client
            .get(format!("{base}/api/model/options"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(options["ok"], true, "{options}");
        assert!(
            options["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "openai"),
            "provider.openai.* config must surface in the provider list: {options}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: `/api/model/options` — Primary/Fallback-Optionen + Provider-Deduplizierung.
#[tokio::test]
async fn p3_model_options_shape() -> Result<()> {
    run_with_timeout(120, "model options test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Ohne Config → leere Listen (aber ok).
        let empty: Value = client.get(format!("{base}/api/model/options")).send().await?.json().await?;
        assert_eq!(empty["ok"], true, "{empty}");
        assert_eq!(empty["options"].as_array().unwrap().len(), 0);
        assert_eq!(empty["providers"].as_array().unwrap().len(), 0);

        // Primary + Fallback + Provider-Config.
        handle.db.set_config("model", "mock-model")?;
        handle.db.set_config("fallback_model", "fallback-9")?;
        handle.db.set_config("provider.openai.api_key", "x")?;
        let v: Value = client.get(format!("{base}/api/model/options")).send().await?.json().await?;
        assert_eq!(v["ok"], true, "{v}");
        let options = v["options"].as_array().unwrap();
        assert!(
            options.iter().any(|o| o["id"] == "mock-model" && o["source"] == "config:model"),
            "{v}"
        );
        assert!(
            options.iter().any(|o| o["id"] == "fallback-9" && o["source"] == "config:fallback_model"),
            "{v}"
        );
        let providers: Vec<&str> = v["providers"].as_array().unwrap().iter().filter_map(|p| p.as_str()).collect();
        assert!(providers.contains(&"openai"), "{v}");

        // Fallback == Primary → keine Duplikat-Option.
        handle.db.set_config("fallback_model", "mock-model")?;
        let v: Value = client.get(format!("{base}/api/model/options")).send().await?.json().await?;
        assert_eq!(v["options"].as_array().unwrap().len(), 1, "{v}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Phase 6: Unreachable inference provider on `/api/chat` and `/api/sessions/{id}/chat/stream`
/// must return structured diagnostic details (no panic / no hang).
#[tokio::test]
async fn phase6_chat_offline_provider_returns_diagnostic_and_stream_completion() -> Result<()> {
    run_with_timeout(120, "offline provider chat test timed out", async {
        let _rig_lock = lock_rigs().await;
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let dead_port = dead_listener.local_addr()?.port();
        drop(dead_listener);

        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "custom")?;
        handle
            .db
            .set_config("custom.endpoint.url", &format!("http://127.0.0.1:{dead_port}/v1"))?;
        handle.db.set_config("model", "offline-test-model")?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;

        let client = client();
        let base = handle.base_url.clone();
        let sid = "sess_offline_provider";

        let blocking: Value = client
            .post(format!("{base}/api/chat"))
            .json(&json!({ "session_id": sid, "prompt": "Hallo im Offline-Test" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(blocking["ok"], true, "{blocking}");
        let resp_text = blocking["response"].as_str().unwrap_or_default();
        assert!(
            resp_text.contains("Inferenz-Server antwortet nicht"),
            "expected structured inference diagnostic, got: {blocking}"
        );
        let reasoning_text = blocking["reasoning"].as_str().unwrap_or_default();
        assert!(
            reasoning_text.contains("Alle Inferenz-Kandidaten fehlgeschlagen"),
            "expected failure reasoning, got: {blocking}"
        );

        let stream_resp = client
            .post(format!("{base}/api/sessions/{sid}/chat/stream"))
            .json(&json!({ "message": "Stream Offline Test" }))
            .send()
            .await?;
        assert_eq!(stream_resp.status(), 200);
        let sse_body = stream_resp.text().await?;
        assert!(sse_body.contains("event: turn_started"), "{sse_body}");
        assert!(
            sse_body.contains("Inferenz-Server antwortet nicht"),
            "expected SSE frame to surface diagnostic, got: {sse_body}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: Session-Chat (delegiert an /api/chat), SSE-Stream-Framing und Model-Lock.
#[tokio::test]
async fn p3_session_chat_stream_and_model_lock() -> Result<()> {
    run_with_timeout(240, "session chat/stream test timed out", async {
        let _rig_lock = lock_rigs().await;
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "mock")?;
        handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
        let client = client();
        let base = handle.base_url.clone();
        let sid = "sess_parity_chat";

        // POST /api/sessions/{id}/chat — Agent-Turn in der Session.
        let chat: Value = client
            .post(format!("{base}/api/sessions/{sid}/chat"))
            .json(&json!({ "message": "ping" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(chat["ok"], true, "{chat}");
        assert_eq!(chat["session_id"], sid);
        assert_eq!(chat["response"], "Mock-Antwort", "{chat}");

        // POST /api/sessions/{id}/chat/stream — SSE-Framing (turn_started + turn_complete).
        let resp = client
            .post(format!("{base}/api/sessions/{sid}/chat/stream"))
            .json(&json!({ "message": "stream" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let ctype = resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap().to_str()?;
        assert!(ctype.starts_with("text/event-stream"), "{ctype}");
        let body = resp.text().await?;
        assert!(body.contains("event: turn_started"), "{body}");
        assert!(body.contains("event: turn_complete"), "{body}");
        // Das turn_complete-Data-Feld trägt die Antwort.
        let complete_block = body
            .split("\n\n")
            .find(|b| b.starts_with("event: turn_complete"))
            .context("turn_complete block fehlt")?;
        let data_line = complete_block.lines().find(|l| l.starts_with("data: ")).context("data line fehlt")?;
        let event: Value = serde_json::from_str(data_line.trim_start_matches("data: "))?;
        assert_eq!(event["response"], "Mock-Antwort", "{event}");

        // POST /api/sessions/{id}/model — Model-Lock landet in der Config.
        let locked: Value = client
            .post(format!("{base}/api/sessions/{sid}/model"))
            .json(&json!({ "model": "locked-model" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(locked["ok"], true, "{locked}");
        assert_eq!(locked["model"], "locked-model");
        let cfg = handle.db.get_config(&format!("sessions.{sid}.model"))?;
        assert_eq!(cfg.as_deref(), Some("locked-model"));

        // Leeres Modell → 400.
        let status = client
            .post(format!("{base}/api/sessions/{sid}/model"))
            .json(&json!({ "model": "" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 400);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// P3: Job-Aliase — List/Patch/Run (Run delegiert an den Cron-Run-Now-Pfad).
#[tokio::test]
async fn p3_jobs_list_patch_run() -> Result<()> {
    run_with_timeout(240, "jobs list/patch/run test timed out", async {
        let _rig_lock = lock_rigs().await;
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "mock")?;
        handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
        let client = client();
        let base = handle.base_url.clone();

        // Create.
        let created: Value = client
            .post(format!("{base}/api/jobs"))
            .json(&json!({ "prompt": "wp71a job", "title": "WP71a-Job" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created["ok"], true, "{created}");
        let id = created["job_id"].as_str().context("missing job_id")?.to_string();

        // List enthält den Job.
        let list: Value = client.get(format!("{base}/api/jobs")).send().await?.json().await?;
        assert_eq!(list["ok"], true);
        let jobs = list["jobs"].as_array().context("jobs array")?;
        assert!(jobs.iter().any(|j| j["id"] == id && j["title"] == "WP71a-Job"), "{list}");

        // Patch Titel + Schedule → sichtbar im GET.
        let patched: Value = client
            .patch(format!("{base}/api/jobs/{id}"))
            .json(&json!({ "title": "Patched", "schedule": "5" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(patched["ok"], true, "{patched}");
        let got: Value = client.get(format!("{base}/api/jobs/{id}")).send().await?.json().await?;
        assert_eq!(got["job"]["title"], "Patched", "{got}");
        assert_eq!(got["job"]["schedule"], "5");

        // Run → sofortige Ausführung gegen die MockProvider.
        let run: Value = client.post(format!("{base}/api/jobs/{id}/run")).send().await?.json().await?;
        assert_eq!(run["success"], true, "{run}");
        assert_eq!(run["output"], "Mock-Antwort", "{run}");

        // Patch/Run unbekannter Job → 404 bzw. Fehlermeldung.
        let status = client
            .patch(format!("{base}/api/jobs/nope"))
            .json(&json!({ "title": "x" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// WP-8.2a: `chat/stream` — inkrementelles SSE mit `assistant_delta`-Events aus den
/// Provider-Chunks (statt nur turn_started/turn_complete am Ende).
#[tokio::test]
async fn wp82a_chat_stream_incremental_deltas() -> Result<()> {
    run_with_timeout(240, "incremental stream test timed out", async {
        let _rig_lock = lock_rigs().await;
        let mock = MockProvider::new()
            .chat_stream(vec![
                json!({ "index": 0, "delta": { "content": "Hallo" } }),
                json!({ "index": 0, "delta": { "content": " Welt" }, "finish_reason": "stop" }),
            ])
            .start()
            .await?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "mock")?;
        handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;

        let client = client();
        let base = handle.base_url.clone();
        let sid = "sess_stream_deltas";

        let resp = client
            .post(format!("{base}/api/sessions/{sid}/chat/stream"))
            .json(&json!({ "message": "stream it" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let ctype = resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap().to_str()?;
        assert!(ctype.starts_with("text/event-stream"), "{ctype}");
        let body = resp.text().await?;

        // turn_started zuerst, turn_complete zuletzt.
        let started_at = body.find("event: turn_started").context("turn_started fehlt")?;
        let complete_at = body.find("event: turn_complete").context("turn_complete fehlt")?;
        assert!(started_at < complete_at, "Falsche Frame-Reihenfolge: {body}");

        // Inkrementelle Deltas aus den Provider-Chunks (Reihenfolge erhalten).
        let delta_blocks: Vec<&str> = body
            .split("\n\n")
            .filter(|b| b.starts_with("event: assistant_delta"))
            .collect();
        assert!(!delta_blocks.is_empty(), "keine assistant_delta-Events: {body}");
        let mut deltas = String::new();
        for block in delta_blocks {
            let data_line = block
                .lines()
                .find(|l| l.starts_with("data: "))
                .context("data line fehlt")?;
            let ev: Value = serde_json::from_str(data_line.trim_start_matches("data: "))?;
            assert_eq!(ev["session_id"], sid, "{ev}");
            deltas.push_str(ev["delta"].as_str().context("delta-Feld fehlt")?);
        }
        assert_eq!(deltas, "Hallo Welt", "Deltas müssen die Chunk-Reihenfolge abbilden: {body}");

        // turn_complete trägt die gemergte Antwort.
        let complete_block = body
            .split("\n\n")
            .find(|b| b.starts_with("event: turn_complete"))
            .context("turn_complete block fehlt")?;
        let data_line = complete_block.lines().find(|l| l.starts_with("data: ")).context("data line fehlt")?;
        let event: Value = serde_json::from_str(data_line.trim_start_matches("data: "))?;
        assert_eq!(event["response"], "Hallo Welt", "{event}");
        assert_eq!(event["aborted"], false, "{event}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// WP-8.2a: `POST /api/sessions/{id}/compress` (REST-Alias für session.compress) —
/// deaktiviert die History und hängt eine Summary-Message mit Compaction-Marker an.
#[tokio::test]
async fn wp82a_session_compress_endpoint() -> Result<()> {
    run_with_timeout(120, "compress endpoint test timed out", async {
        let _rig_lock = lock_rigs().await;
        let mock = MockProvider::new().start().await?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "mock")?;
        handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;

        let sid = "sess_compress";
        handle.db.create_session(sid, "test", None)?;
        let texts: [(&str, hermes_types::Role); 4] = [
            ("Frage 1", hermes_types::Role::User),
            ("Antwort 1", hermes_types::Role::Assistant),
            ("Frage 2", hermes_types::Role::User),
            ("Antwort 2", hermes_types::Role::Assistant),
        ];
        for (i, (text, role)) in texts.iter().enumerate() {
            let msg = hermes_types::Message {
                id: format!("msg-{sid}-{i}"),
                role: (*role).clone(),
                content: Some(text.to_string()),
                reasoning: None,
                tool_call_id: None,
                tool_calls: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            handle.db.append_message(sid, &msg)?;
        }

        let client = client();
        let base = handle.base_url.clone();
        let resp = client.post(format!("{base}/api/sessions/{sid}/compress")).send().await?;
        assert_eq!(resp.status(), 200);
        let data: Value = resp.json().await?;
        assert_eq!(data["ok"], true, "{data}");
        assert_eq!(data["deactivated_messages"], 2, "{data}");

        // Die Summary-Message trägt den Compaction-Marker; die letzte Turn-Gruppe bleibt aktiv.
        let msgs_resp = client.get(format!("{base}/api/sessions/{sid}/messages")).send().await?;
        let msgs: Value = msgs_resp.json().await?;
        let list = msgs["messages"].as_array().context("messages fehlt")?;
        assert!(!list.is_empty(), "{msgs}");
        let joined: String = list
            .iter()
            .filter_map(|m| m["content"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains(hermes_agent::compression::COMPACTION_MARKER),
            "Compaction-Marker fehlt: {msgs}"
        );
        assert!(joined.contains("Frage 2"), "Letzte User-Nachricht sollte erhalten bleiben: {msgs}");
        assert!(joined.contains("Antwort 2"), "Letzte Assistant-Antwort sollte erhalten bleiben: {msgs}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Phase 7: `/api/sessions/{id}/chat/stream` emits live `reasoning_delta` events cleanly separated
/// from `assistant_delta` (both explicit `reasoning_content` and split `<think>...</think>` chunks).
#[tokio::test]
async fn phase7_chat_stream_emits_reasoning_delta_and_splits_think_tags() -> Result<()> {
    run_with_timeout(120, "phase7 reasoning stream test timed out", async {
        let _rig_lock = lock_rigs().await;
        let mock = MockProvider::new()
            .chat_stream(vec![
                json!({ "index": 0, "delta": { "reasoning_content": "Plan " } }),
                json!({ "index": 0, "delta": { "content": "<thi" } }),
                json!({ "index": 0, "delta": { "content": "nk>Check</thi" } }),
                json!({ "index": 0, "delta": { "content": "nk>Antwort!" }, "finish_reason": "stop" }),
            ])
            .start()
            .await?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "mock")?;
        handle.db.set_config("custom.endpoint.url", &mock.base_url)?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;

        let client = client();
        let base = handle.base_url.clone();
        let sid = "sess_stream_reasoning";

        let resp = client
            .post(format!("{base}/api/sessions/{sid}/chat/stream"))
            .json(&json!({ "message": "reason first" }))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let body = resp.text().await?;

        let collect_deltas = |ev_prefix: &str| -> Result<String> {
            let mut out = String::new();
            for block in body.split("\n\n").filter(|b| b.starts_with(ev_prefix)) {
                if let Some(data_line) = block.lines().find(|l| l.starts_with("data: ")) {
                    let ev: Value = serde_json::from_str(data_line.trim_start_matches("data: "))?;
                    out.push_str(ev["delta"].as_str().unwrap_or(""));
                }
            }
            Ok(out)
        };

        assert_eq!(collect_deltas("event: reasoning_delta")?, "Plan Check");
        assert_eq!(collect_deltas("event: assistant_delta")?, "Antwort!");

        let complete_block = body
            .split("\n\n")
            .find(|b| b.starts_with("event: turn_complete"))
            .context("turn_complete fehlt")?;
        let data_line = complete_block.lines().find(|l| l.starts_with("data: ")).context("data line fehlt")?;
        let complete: Value = serde_json::from_str(data_line.trim_start_matches("data: "))?;
        assert_eq!(complete["response"], "Antwort!");
        assert_eq!(complete["reasoning"], "Plan Check");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Phase 7: `GET /api/sessions/{id}/messages` serializes `tool_calls` and `tool_call_id`
/// so streamed `.tool-card` entries persist across `turn_complete` and session reloads.
#[tokio::test]
async fn phase7_session_messages_preserve_tool_calls_and_tool_call_id() -> Result<()> {
    run_with_timeout(120, "phase7 tool_calls persistence test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let sid = "sess_tool_cards";
        handle.db.create_session(sid, "test", None)?;

        let tc: hermes_types::ToolCall = serde_json::from_value(json!({
            "id": "call_read_1",
            "type": "function",
            "function": { "name": "read_file", "arguments": "{\"path\":\"README.md\"}" }
        }))?;
        handle.db.append_message(
            sid,
            &hermes_types::Message {
                id: "m1".into(),
                role: hermes_types::Role::User,
                content: Some("lies README".into()),
                reasoning: None,
                tool_call_id: None,
                tool_calls: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )?;
        handle.db.append_message(
            sid,
            &hermes_types::Message {
                id: "m2".into(),
                role: hermes_types::Role::Assistant,
                content: Some("Ich prüfe die Datei.".into()),
                reasoning: None,
                tool_call_id: None,
                tool_calls: Some(vec![tc]),
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )?;
        handle.db.append_message(
            sid,
            &hermes_types::Message {
                id: "m3".into(),
                role: hermes_types::Role::Tool,
                content: Some("Hallo Hermes!".into()),
                reasoning: None,
                tool_call_id: Some("call_read_1".into()),
                tool_calls: None,
                name: Some("read_file".into()),
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )?;
        handle.db.append_message(
            sid,
            &hermes_types::Message {
                id: "m4".into(),
                role: hermes_types::Role::Assistant,
                content: Some("Fertig gelesen.".into()),
                reasoning: Some("Kurzer Check".into()),
                tool_call_id: None,
                tool_calls: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )?;

        let resp = client()
            .get(format!("{}/api/sessions/{sid}/messages", handle.base_url))
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let data: Value = resp.json().await?;
        let msgs = data["messages"].as_array().context("messages array fehlt")?;
        assert_eq!(msgs.len(), 4, "{data}");
        assert_eq!(msgs[1]["tool_calls"][0]["id"], "call_read_1");
        assert_eq!(msgs[1]["tool_calls"][0]["function"]["name"], "read_file");
        assert_eq!(msgs[2]["role"], "tool");
        assert_eq!(msgs[2]["tool_call_id"], "call_read_1");
        assert_eq!(msgs[2]["tool_name"], "read_file");
        assert_eq!(msgs[2]["content"], "Hallo Hermes!");
        assert_eq!(msgs[3]["reasoning"], "Kurzer Check");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Follow-up: Neue Chat-Session erscheint sofort mit Titel in `/api/sessions`
/// (bereits bevor der laufende Turn abgeschlossen ist), und `/api/lm-monitor`
/// liefert `running_models` + `available_models`.
#[tokio::test]
async fn followup_session_visible_immediately_and_lm_monitor_shape() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    run_with_timeout(120, "followup immediate session visibility test timed out", async {
        let _rig_lock = lock_rigs().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mock_port = listener.local_addr()?.port();
        let (req_tx, req_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = req_tx.send(());
                let _ = tokio::time::timeout(Duration::from_secs(10), release_rx).await;
                let sse_payload = concat!(
                    "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",",
                    "\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{}",
                    sse_payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "custom")?;
        handle
            .db
            .set_config("custom.endpoint.url", &format!("http://127.0.0.1:{mock_port}/v1"))?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
        handle.db.set_config("model", "delayed-local-model")?;

        let client = client();
        let base = handle.base_url.clone();
        let sid = "sess_immediate_sidebar";

        // SSE-Request starten (Headers kommen sofort, LLM-Antwort hängt absichtlich bis release_tx).
        let stream_resp = client
            .post(format!("{base}/api/sessions/{sid}/chat/stream"))
            .json(&json!({ "message": "Wie wird das Wetter morgen in Solingen?" }))
            .send()
            .await?;
        assert_eq!(stream_resp.status(), 200);

        // Warten bis der Agent tatsächlich den hängenden Inferenz-Request abgesetzt hat.
        tokio::time::timeout(Duration::from_secs(10), req_rx)
            .await
            .context("agent did not reach delayed inference endpoint")?
            .context("req_tx dropped")?;

        // Noch WÄHREND der Turn läuft muss die Session mit abgeleitetem Titel in /api/sessions stehen!
        let list: Value = client
            .get(format!("{base}/api/sessions"))
            .send()
            .await?
            .json()
            .await?;
        let sessions = list["sessions"].as_array().context("sessions array fehlt")?;
        let entry = sessions
            .iter()
            .find(|s| s["id"] == sid)
            .with_context(|| format!("Session {sid} erschien nicht sofort vor Turn-Ende: {list}"))?;
        assert_eq!(
            entry["title"],
            "Wie wird das Wetter morgen in Solingen?",
            "{entry}"
        );
        assert_eq!(entry["model"], "delayed-local-model", "{entry}");

        // LM-Monitor-Struktur inkl. running_models / available_models prüfen.
        let lm: Value = client
            .get(format!("{base}/api/lm-monitor"))
            .send()
            .await?
            .json()
            .await?;
        assert!(lm["monitor"].get("running_models").and_then(|v| v.as_array()).is_some(), "{lm}");
        assert!(lm["monitor"].get("available_models").and_then(|v| v.as_array()).is_some(), "{lm}");

        let _ = release_tx.send(());
        let sse_body = stream_resp.text().await?;
        assert!(sse_body.contains("event: turn_started"), "{sse_body}");
        assert!(sse_body.contains("event: turn_complete"), "{sse_body}");

        let _ = server_task.await;
        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// End-to-End: Angehängte Bilder in `/api/sessions/{id}/chat/stream` werden als
/// multimodale OpenAI-`image_url`-Parts an das LLM gesendet UND in `/messages` persistiert.
#[tokio::test]
async fn stream_chat_forwards_image_attachments_and_persists_them() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    run_with_timeout(120, "stream_chat image attachment test timed out", async {
        let _rig_lock = lock_rigs().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mock_port = listener.local_addr()?.port();
        let (body_tx, body_rx) = tokio::sync::oneshot::channel::<String>();

        let server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + cl);
                    }
                    if let Some(tot) = expected_total
                        && raw.len() >= tot
                    {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&raw).into_owned();
                let body_str = req_str.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("").to_string();
                let _ = body_tx.send(body_str);

                let sse_payload = concat!(
                    "data: {\"id\":\"chatcmpl-vis\",\"object\":\"chat.completion.chunk\",",
                    "\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Ich sehe ein Gewürzregal.\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{}",
                    sse_payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "custom")?;
        handle
            .db
            .set_config("custom.endpoint.url", &format!("http://127.0.0.1:{mock_port}/v1"))?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
        handle.db.set_config("model", "vision-test-model")?;

        let client = client();
        let base = handle.base_url.clone();
        let sid = "sess_vision_attach";
        let data_url = "data:image/jpeg;base64,/9j/4AAQSkZJRg==";

        let stream_resp = client
            .post(format!("{base}/api/sessions/{sid}/chat/stream"))
            .json(&json!({
                "message": "und auf dem",
                "attachments": [{ "name": "regal.jpg", "mime": "image/jpeg", "dataUrl": data_url }]
            }))
            .send()
            .await?;
        assert_eq!(stream_resp.status(), 200);
        let sse_body = stream_resp.text().await?;
        assert!(sse_body.contains("Ich sehe ein Gewürzregal."), "{sse_body}");

        let raw_llm_req = tokio::time::timeout(Duration::from_secs(10), body_rx)
            .await
            .context("timed out waiting for LLM body")?
            .context("body_tx dropped")?;
        let llm_json: Value = serde_json::from_str(&raw_llm_req)?;
        let llm_msgs = llm_json["messages"].as_array().context("messages missing")?;
        let user_msg = llm_msgs.last().context("user msg missing")?;
        assert_eq!(user_msg["role"], "user");
        let parts = user_msg["content"].as_array().context("multimodal array expected")?;
        assert_eq!(parts[0]["type"], "text");
        let user_text = parts[0]["text"].as_str().context("text content missing")?;
        assert!(user_text.starts_with("und auf dem"), "unexpected text: {user_text}");
        assert!(
            user_text.contains("/attachments/regal")
                && user_text.contains(".jpg")
                && user_text.contains("$HERMES_ATTACHMENTS_DIR"),
            "sandbox attachment notice missing: {user_text}"
        );
        assert_eq!(parts[1]["type"], "image_url");
        assert_eq!(parts[1]["image_url"]["url"], data_url);

        let msgs_resp: Value = client
            .get(format!("{base}/api/sessions/{sid}/messages"))
            .send()
            .await?
            .json()
            .await?;
        let stored_msgs = msgs_resp["messages"].as_array().context("stored messages missing")?;
        assert_eq!(stored_msgs[0]["attachments"][0]["name"], "regal.jpg");
        assert_eq!(stored_msgs[0]["attachments"][0]["dataUrl"], data_url);

        let _ = server_task.await;
        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// End-to-End: Text-/Code- und Binär-/PDF-Anhänge werden vom Backend aufbereitet,
/// ans LLM weitergereicht (<attachment> bzw. lokaler Pfad) und in /messages persistiert.
#[tokio::test]
async fn stream_chat_forwards_text_and_binary_file_attachments() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    run_with_timeout(120, "stream_chat text/binary attachment test timed out", async {
        let _rig_lock = lock_rigs().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mock_port = listener.local_addr()?.port();
        let (body_tx, body_rx) = tokio::sync::oneshot::channel::<String>();

        let server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + cl);
                    }
                    if let Some(tot) = expected_total
                        && raw.len() >= tot
                    {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&raw).into_owned();
                let body_str = req_str.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("").to_string();
                let _ = body_tx.send(body_str);

                let sse_payload = concat!(
                    "data: {\"id\":\"chatcmpl-file\",\"object\":\"chat.completion.chunk\",",
                    "\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Beide Dateien erhalten.\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{}",
                    sse_payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let handle = GatewayRig::start().await?;
        handle.db.set_config("model.provider", "custom")?;
        handle
            .db
            .set_config("custom.endpoint.url", &format!("http://127.0.0.1:{mock_port}/v1"))?;
        handle.db.set_config("CUSTOM_API_KEY", "test-key")?;
        handle.db.set_config("model", "text-test-model")?;

        let client = client();
        let base = handle.base_url.clone();
        let sid = "sess_file_attach";

        let stream_resp = client
            .post(format!("{base}/api/sessions/{sid}/chat/stream"))
            .json(&json!({
                "message": "Prüfe diese Dateien",
                "attachments": [
                    { "name": "config.json", "mime": "application/json", "size": 15, "textContent": "{\"ok\":true}", "dataUrl": "" },
                    { "name": "handbuch.pdf", "mime": "application/pdf", "dataUrl": "data:application/pdf;base64,JVBERi0xLjQK" }
                ]
            }))
            .send()
            .await?;
        assert_eq!(stream_resp.status(), 200);
        let sse_body = stream_resp.text().await?;
        assert!(sse_body.contains("Beide Dateien erhalten."), "{sse_body}");

        let raw_llm_req = tokio::time::timeout(Duration::from_secs(10), body_rx)
            .await
            .context("timed out waiting for LLM body")?
            .context("body_tx dropped")?;
        let llm_json: Value = serde_json::from_str(&raw_llm_req)?;
        let llm_msgs = llm_json["messages"].as_array().context("messages missing")?;
        let user_msg = llm_msgs.last().context("user msg missing")?;
        let user_text = user_msg["content"].as_str().context("string content expected")?;
        assert!(user_text.contains("<attachment name=\"config.json\" mime=\"application/json\">"), "{user_text}");
        assert!(user_text.contains("{\"ok\":true}"), "{user_text}");
        assert!(user_text.contains("handbuch.pdf"), "{user_text}");
        assert!(user_text.contains("Lokal gespeichert unter:"), "{user_text}");

        let msgs_resp: Value = client
            .get(format!("{base}/api/sessions/{sid}/messages"))
            .send()
            .await?
            .json()
            .await?;
        let stored_msgs = msgs_resp["messages"].as_array().context("stored messages missing")?;
        assert_eq!(stored_msgs[0]["attachments"][0]["name"], "config.json");
        assert_eq!(stored_msgs[0]["attachments"][1]["name"], "handbuch.pdf");
        if let Some(p) = stored_msgs[0]["attachments"][1]["localPath"].as_str() {
            let _ = std::fs::remove_file(p);
        }

        let _ = server_task.await;
        handle.shutdown().await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn delegations_tail_steer_and_interrupt_routes() -> Result<()> {
    run_with_timeout(60, "delegation control routes test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        handle.db.create_session("parent-del", "chat", None)?;
        handle.db.create_session("subagent_del9", "delegation", None)?;
        handle.db.create_delegation(
            "del-ctrl-1",
            "parent-del",
            "subagent_del9",
            "Test Subagent Task",
            None,
        )?;
        handle.db.append_message(
            "subagent_del9",
            &hermes_types::Message {
                id: "m1".into(),
                role: hermes_types::Role::Assistant,
                content: Some("Subagent untersucht Logs".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )?;

        let tail: Value = client
            .get(format!("{base}/api/delegations/del-ctrl-1/tail"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(tail["ok"], true, "{tail}");
        assert_eq!(tail["available"], true, "{tail}");
        assert!(tail["text"].as_str().unwrap_or("").contains("Subagent untersucht Logs"), "{tail}");

        let steer: Value = client
            .post(format!("{base}/api/delegations/del-ctrl-1/steer"))
            .json(&json!({ "text": "Priorisiere API-Tests" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(steer["ok"], true, "{steer}");
        assert_eq!(steer["queued_inbox"], true, "{steer}");
        assert_eq!(steer["status"], "queued_inbox", "{steer}");

        let stop: Value = client
            .post(format!("{base}/api/delegations/del-ctrl-1/interrupt"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(stop["ok"], true, "{stop}");
        assert_eq!(stop["status"], "stopped", "{stop}");

        let after = handle.db.get_delegation("del-ctrl-1")?.unwrap();
        assert_eq!(after.status, "stopped");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn sessions_list_auto_archives_expired_non_pinned_sessions() -> Result<()> {
    run_with_timeout(60, "sessions auto archive test timed out", async {
        let _rig_lock = lock_rigs().await;
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        handle.db.set_config("sessions.auto_archive", "true")?;
        handle.db.set_config("sessions.retention_days", "30")?;
        handle.db.set_config("desktop.repo_scan_enabled", "false")?;

        handle.db.create_session("sess-fresh", "chat", None)?;
        handle.db.create_session("sess-stale", "chat", None)?;
        handle.db.create_session("sess-stale-pinned", "chat", None)?;
        handle.db.toggle_session_pin("sess-stale-pinned", true)?;

        // Backdate stale sessions via SQLite (1_700_000_000 is ~2023, well above 1e9 and > 30 days old)
        let old_ts = 1_700_000_000.0_f64;
        handle.db.set_session_last_activity("sess-stale", old_ts)?;
        handle.db.set_session_last_activity("sess-stale-pinned", old_ts)?;

        let status: Value = client.get(format!("{base}/api/status")).send().await?.json().await?;
        assert_eq!(status["desktop_repo_scan_enabled"], false, "{status}");

        let list: Value = client.get(format!("{base}/api/sessions")).send().await?.json().await?;
        let ids: Vec<&str> = list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["id"].as_str())
            .collect();
        assert!(ids.contains(&"sess-fresh"), "{ids:?}");
        assert!(ids.contains(&"sess-stale-pinned"), "{ids:?}");
        assert!(!ids.contains(&"sess-stale"), "stale unpinned session should auto-archive: {ids:?}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
