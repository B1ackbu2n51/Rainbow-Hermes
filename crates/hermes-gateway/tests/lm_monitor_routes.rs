//! WP-7.1a: Integration tests für das Nutzungs-Center (GET /api/lm-monitor).
//!
//! Deckt ab: Initial-Snapshot-Shape über HTTP (Default-Base-URL) und die Config-gesteuerte
//! Base-URL (`lm_monitor.base_url`) — letztere mit einem manuell gebauten Mini-Rig, weil die
//! Base-URL bei `AppState::new` gelesen wird.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use hermes_agent::AgentLoop;
use hermes_gateway::{AppState, GatewayServer, RemoteSessionManager};
use hermes_state::StateDb;
use hermes_testkit::GatewayRig;
use serde_json::Value;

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

/// GET /api/lm-monitor — Snapshot-Envelope über HTTP mit Default-Base-URL.
///
/// Bewusst unabhängig davon, ob der Hintergrund-Poller schon lief (Integrationstests starten
/// die Sampler, weil RUST_TEST_THREADS hier nicht gesetzt ist) und ob lokal ein LM Studio auf
/// Port 1234 antwortet: geprüft wird das deterministische Envelope-Vertrag.
#[tokio::test]
async fn lm_monitor_route_default_snapshot() -> Result<()> {
    run_with_timeout(120, "lm monitor default test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        let v: Value = client
            .get(format!("{base}/api/lm-monitor"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        let m = &v["monitor"];
        // Default-Base-URL (keine Config gesetzt).
        assert_eq!(m["base_url"], "http://127.0.0.1:1234", "{v}");
        // Envelope-Vollständigkeit + Typen (Werte sind poller-abhängig, Struktur nicht).
        assert!(m["ts"].is_u64(), "ts muss Zahl sein: {m}");
        assert!(m["server_online"].is_null() || m["server_online"].is_boolean(), "{m}");
        assert!(m["gpu"].is_null() || m["gpu"].is_object(), "{m}");
        assert!(!m["lms_status"].as_str().unwrap_or("").is_empty(), "{m}");
        assert!(m["current_tps"].is_null() || m["current_tps"].is_number(), "{m}");
        assert!(m["requests"].is_array(), "requests muss Array sein: {m}");
        assert!(m["prefills"].is_array(), "prefills muss Array sein: {m}");
        assert!(m["active_requests"].is_array(), "active_requests muss Array sein: {m}");
        assert!(m["models"].is_array(), "models muss Array sein: {m}");

        // GET /api/lm-monitor/history — v2.1.0 Stats-Contract prüfen.
        let h: Value = client
            .get(format!("{base}/api/lm-monitor/history?window=24h"))
            .send()
            .await?
            .json()
            .await?;
        let st = &h["stats"];
        for key in [
            "tpot_ms",
            "p50_ttft",
            "max_context_tokens",
            "reasoning_tokens_sum",
            "reasoning_count",
            "answer_tokens_sum",
            "cached_tokens_sum",
            "cache_eff_sum",
            "prompt_new_eff",
            "kv_hit_count",
            "kv_speedup",
            "cold_prefill_base_tps",
        ] {
            assert!(st.get(key).is_some(), "history.stats missing v2.1.0 key '{key}': {st}");
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// `lm_monitor.base_url` aus der Config wird in den Snapshot übernommen (Mini-Rig, weil die
/// Base-URL bei AppState::new gelesen wird).
#[tokio::test]
async fn lm_monitor_route_custom_base_url() -> Result<()> {
    run_with_timeout(120, "lm monitor custom base test timed out", async {
        let tmp = tempfile::tempdir().context("temp state root")?;
        let db_path = tmp.path().join("hermes.db");
        let db = Arc::new(StateDb::open(&db_path).context("state db")?);
        db.set_config("lm_monitor.base_url", "http://127.0.0.1:9876")
            .context("set base url config")?;

        let agent = Arc::new(AgentLoop::new(db.clone()));
        let remote_manager = Arc::new(RemoteSessionManager::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.context("bind")?;
        let port = listener.local_addr().context("local addr")?.port();

        let state = AppState::new(agent, db.clone(), remote_manager, port);
        let app = GatewayServer::create_router(state);
        tokio::spawn(async move {
            let _ = GatewayServer::serve_with_listener(listener, app).await;
        });

        let base_url = format!("http://127.0.0.1:{port}");
        let client = client();
        // Server-Readiness abwarten.
        let mut v: Option<Value> = None;
        for _ in 0..100 {
            if let Ok(resp) = client.get(format!("{base_url}/health")).send().await
                && resp.status().is_success()
            {
                v = Some(resp.json().await?);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = v.expect("gateway must come up");

        let snap: Value = client
            .get(format!("{base_url}/api/lm-monitor"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(snap["ok"], true, "{snap}");
        assert_eq!(snap["monitor"]["base_url"], "http://127.0.0.1:9876", "{snap}");

        Ok(())
    })
    .await
}
