use super::{AppState, GatewayServer};
use crate::*;
use serde_json::json;
use std::sync::{LazyLock, Mutex, Weak};
use axum::Router;
use hermes_types::{JsonRpcRequest, JsonRpcResponse};

static ACTIVE_PTY_REGISTRIES: LazyLock<Mutex<Vec<Weak<crate::pty_api::PtyRegistry>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

pub(super) fn register_pty_registry_for_shutdown(reg: &std::sync::Arc<crate::pty_api::PtyRegistry>) {
    let mut guard = ACTIVE_PTY_REGISTRIES.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|w| w.strong_count() > 0);
    guard.push(std::sync::Arc::downgrade(reg));
}

fn kill_all_registered_pty_sessions() {
    let regs: Vec<std::sync::Arc<crate::pty_api::PtyRegistry>> = {
        let mut guard = ACTIVE_PTY_REGISTRIES.lock().unwrap_or_else(|e| e.into_inner());
        let live: Vec<_> = guard.iter().filter_map(Weak::upgrade).collect();
        guard.clear();
        live
    };
    for reg in regs {
        reg.kill_all();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Audit F4 (Linux): Verhindert über `PR_SET_DUMPABLE=0`, dass unisolierte Kindprozesse
/// (oder nicht-root Debug-Prozesse derselben UID) `/proc/<gateway-pid>/environ` bzw. Core-Dumps
/// des Gateways auslesen können. Auf Nicht-Linux-Plattformen ein sicherer No-Op.
fn harden_process_dumpable() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` ist ein reiner Prozess-Attribut-Syscall
        // ohne Zeigerargumente und ohne Seiteneffekte auf Rust-Speicherinvarianten.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            hermes_state::runtime_log::append_log(
                "WARN",
                "security",
                &format!("PR_SET_DUMPABLE=0 fehlgeschlagen (rc={rc})"),
            );
        }
    }
}

impl GatewayServer {
    pub async fn handle_rpc_request(state: &AppState, raw_json: &str) -> Result<String> {
        let req: JsonRpcRequest = serde_json::from_str(raw_json)?;

        let (result, error) = match req.method.as_str() {
            "prompt.submit" => {
                let prompt = req.params["prompt"].as_str().unwrap_or_default();
                let session_id = req.params["session_id"].as_str().unwrap_or("default");

                match state.active_agent().run_turn(session_id, prompt).await {
                    Ok(turn) => (
                        Some(json!({
                            "response": turn.response,
                            "reasoning": turn.reasoning,
                            "tool_calls": turn.tool_calls
                        })),
                        None,
                    ),
                    Err(e) => (
                        None,
                        Some(hermes_types::JsonRpcError {
                            code: -32603,
                            message: e.to_string(),
                            data: None,
                        }),
                    ),
                }
            }
            _ => (
                None,
                Some(hermes_types::JsonRpcError {
                    code: -32601,
                    message: format!("Methode '{}' nicht gefunden", req.method),
                    data: None,
                }),
            ),
        };

        let resp = JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id,
            result,
            error,
        };

        Ok(serde_json::to_string(&resp)?)
    }

    /// Startet den Gateway-Server auf der angegebenen Adresse.
    /// Phase 4 (Profile-Switch-Re-Exec): Die alte Instanz hält den Port ggf. noch —
    /// bis zu ~10 s nachbinden, bevor ein AddrInUse-Fehler propagiert wird.
    pub async fn serve(addr: &str, app: Router) -> Result<()> {
        let listener = Self::bind_with_retry(addr).await?;
        Self::serve_with_listener(listener, app).await
    }

    /// F-06: Bind mit Retry-Fenster (AddrInUse → 20×500 ms), liefert den gebundenen Listener.
    pub async fn bind_with_retry(addr: &str) -> Result<tokio::net::TcpListener> {
        let mut attempts = 0;
        loop {
            match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => return Ok(l),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempts < 20 => {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// F-06: Startet den Gateway-Server auf einem bereits gebundenen Listener
    /// (ermöglicht dynamischen Port-Fallback). F-01: stellt ConnectInfo bereit,
    /// damit token_gate die Peer-Adresse prüfen kann.
    pub async fn serve_with_listener(
        listener: tokio::net::TcpListener,
        app: Router,
    ) -> Result<()> {
        harden_process_dumpable();
        if hermes_state::runtime_log::log_file_path().is_none() {
            hermes_state::runtime_log::init_log_file(
                hermes_state::StateDb::state_root_dir()
                    .join("logs")
                    .join("hermes.log"),
                5 * 1024 * 1024,
            );
        }
        hermes_state::runtime_log::init_tracing_subscriber();
        if let Ok(local_addr) = listener.local_addr() {
            hermes_state::runtime_log::append_log(
                "INFO",
                "gateway",
                &format!("Gateway gestartet auf {}", local_addr),
            );
        }
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await?;
        kill_all_registered_pty_sessions();
        hermes_state::runtime_log::append_log("INFO", "gateway", "Gateway sauber beendet");
        Ok(())
    }

    /// Prüft per kurzem HTTP-GET auf `/api/status`, ob unter `base_url` wirklich ein Hermes-Gateway antwortet.
    pub async fn probe_gateway_status(base_url: &str) -> bool {
        let url = format!("{}/api/status", base_url.trim_end_matches('/'));
        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(400))
            .build()
        else {
            return false;
        };
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                resp.json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("status").cloned())
                    .is_some()
            }
            _ => false,
        }
    }

    /// Sucht über `spawn-ledger.json` (und optional `fallback_port`, z. B. 8808) ein laufendes,
    /// nicht-isoliertes Host-Gateway, an das sich Desktop/TUI/CLI anhängen können.
    pub async fn discover_active_gateway(
        fallback_port: Option<u16>,
    ) -> Option<hermes_state::ledger::HostBackendRecord> {
        for rec in hermes_state::ledger::list_attachable() {
            if Self::probe_gateway_status(&rec.dial_url()).await {
                return Some(rec);
            }
        }
        if let Some(port) = fallback_port.filter(|p| *p > 0) {
            let url = format!("http://127.0.0.1:{port}");
            if Self::probe_gateway_status(&url).await {
                return Some(hermes_state::ledger::HostBackendRecord {
                    pid: 0,
                    port,
                    host: "127.0.0.1".to_string(),
                    profile: "default".to_string(),
                    purpose: "probe".to_string(),
                    isolated: false,
                    started_at: String::new(),
                });
            }
        }
        None
    }
}
