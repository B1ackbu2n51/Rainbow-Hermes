//! Gateway-API-Integrationstest-Rig: starts a **real** `GatewayServer` on an ephemeral
//! port with a fully isolated state root.
//!
//! Construction mirrors `crates/hermes-cli/src/main.rs` (the `gateway` subcommand):
//! `StateDb` → `AgentLoop::new(db)` → `RemoteSessionManager::new()` →
//! `AppState::new(agent, db, remote_manager, port)` → `GatewayServer::create_router(state)`,
//! served via `GatewayServer::serve_with_listener`.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use hermes_agent::AgentLoop;
use hermes_gateway::{AppState, GatewayServer, RemoteSessionManager};
use hermes_state::StateDb;
use tempfile::TempDir;

/// Entry point for the gateway rig (unit struct — use [`GatewayRig::start`]).
pub struct GatewayRig;

impl GatewayRig {
    /// Starts an isolated gateway instance.
    ///
    /// - Fresh temp state root per call (`TempDir` kept alive inside the handle, so the
    ///   directory survives until `shutdown()`/drop). The State-DB is opened at
    ///   `<state_root>/hermes.db` via explicit path — this is the same fallback
    ///   construction main.rs uses (`StateDb::open_default()` → `StateDb::open(path)`),
    ///   just bound to the temp root instead of `%LOCALAPPDATA%\rusty-hermes`.
    /// - Ephemeral port: a live listener on `127.0.0.1:0` is handed directly to
    ///   `serve_with_listener`, so there is no close-then-rebind race window.
    ///
    /// Note (process-global side effects of `AppState::new`, inherited from the real
    /// gateway): it registers global clarify/agent event hooks (last rig wins), spawns
    /// the LM-Studio monitor poller and starts the delegation supervisor (idempotent).
    /// None of these touch the network except the LM monitor, which polls an
    /// unreachable default endpoint and simply retries.
    pub async fn start() -> Result<GatewayHandle> {
        // 1) Fresh temp state root — isolated per rig/test run.
        let tmp = TempDir::new().context("could not create temp state root")?;
        let state_root = tmp.path().to_path_buf();

        // 2) State-DB bound to that root (explicit path, like main.rs's fallback).
        let db_path = state_root.join("hermes.db");
        let db = Arc::new(StateDb::open(&db_path).with_context(|| {
            format!("could not open isolated State-DB at {}", db_path.display())
        })?);

        // 3) AgentLoop + RemoteSessionManager — exactly like main.rs.
        let agent = Arc::new(AgentLoop::new(db.clone()));
        let remote_manager = Arc::new(RemoteSessionManager::new());

        // 4) Ephemeral port via live pre-bound listener (no race window).
        let (listener, port) = crate::bind_ephemeral_listener().await?;

        // 5) Router + background serve task (deterministic offline skills hub catalog in test rigs).
        let state = AppState::new(agent, db.clone(), remote_manager, port);
        let skills_dir = std::env::var_os("RUSTY_HERMES_HOME")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("skills"))
            .unwrap_or_else(|| state_root.join("skills"));
        *state.skills_hub.lock().await =
            hermes_gateway::skills_hub::SkillsHubState::new_with_mock(skills_dir);
        let app = GatewayServer::create_router(state);
        let serve_task = tokio::spawn(async move {
            let _ = GatewayServer::serve_with_listener(listener, app).await;
        });

        Ok(GatewayHandle {
            base_url: format!("http://127.0.0.1:{port}"),
            state_root,
            db,
            port,
            tmp,
            serve_task: Some(serve_task),
        })
    }
}

/// A running isolated gateway instance (see [`GatewayRig::start`]).
pub struct GatewayHandle {
    /// Base URL of the live server, e.g. `http://127.0.0.1:54321`.
    pub base_url: String,
    /// Fresh temp state root for this rig (kept alive until shutdown/drop).
    pub state_root: PathBuf,
    /// The isolated State-DB — seed config (`db.set_config(...)`) before exercising
    /// handlers that read it; handlers read the DB live per request.
    pub db: Arc<StateDb>,
    /// Actual bound (ephemeral) port.
    pub port: u16,

    // Kept alive so the temp state root survives until this handle is dropped/shutdown.
    #[allow(dead_code)] // intentionally never read — existence alone keeps the TempDir alive
    tmp: TempDir,
    serve_task: Option<tokio::task::JoinHandle<()>>,
}

impl GatewayHandle {
    /// Stops the server and removes the temp state root.
    ///
    /// `GatewayServer` has no graceful-stop API, so this kills the serve task (abort) —
    /// dropping the future also drops the listener socket, so no further connections are
    /// accepted; in-flight requests may be cut short. The `TempDir` is dropped with the
    /// handle, deleting the isolated state root. Orphaned lm_monitor child processes are
    /// terminated as well (see [`kill_lm_monitor_children`]).
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(task) = self.serve_task.take() {
            task.abort();
        }
        kill_lm_monitor_children();
        Ok(())
    }
}

impl Drop for GatewayHandle {
    /// Safety net: also cleans up when the handle is dropped without an explicit shutdown.
    fn drop(&mut self) {
        kill_lm_monitor_children();
    }
}

// ── Orphan-process cleanup (Windows) ────────────────────────────────────────

/// `AppState::new` starts the LM-Studio monitor (`lm_monitor::spawn`), which spawns
/// **OS-level child processes** on plain std threads: a PowerShell GPU sampler and an
/// `lms log stream --json --stats` reader. These outlive the rig — and, on Windows, even
/// the test process itself (child processes are not killed with their parent). Because they
/// inherit stdout/stderr handles, they keep cargo's output pipes open long after the tests
/// finished, which hangs any `cargo test ... | <consumer>` pipeline until they die.
///
/// This therefore terminates the **direct children** of the current process whose names
/// match those samplers (`powershell.exe`, `lms.exe`). Killing them also ends the sampler
/// threads (they read to EOF and return without respawning). The pure-thread model poller
/// keeps running harmlessly until the test binary exits. Note: with several rigs alive in
/// one process, dropping one rig stops all rigs' samplers — harmless for tests.
#[cfg(windows)]
fn kill_lm_monitor_children() {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_TERMINATE, TerminateProcess,
    };

    let my_pid = unsafe { GetCurrentProcessId() };
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == 0 || snapshot == -1 {
        return;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            let name = wide_name_to_string(&entry.szExeFile);
            if entry.th32ParentProcessID == my_pid && is_lm_monitor_child_name(&name) {
                let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, entry.th32ProcessID) };
                if h != 0 {
                    unsafe {
                        TerminateProcess(h, 1);
                    }
                    unsafe { CloseHandle(h) };
                }
            }
            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snapshot) };
}

/// Non-Windows: the GPU sampler is Windows-only and `lms` is typically absent — nothing to clean up.
#[cfg(not(windows))]
fn kill_lm_monitor_children() {}

#[cfg(windows)]
fn is_lm_monitor_child_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "powershell.exe" || n == "lms.exe"
}

#[cfg(windows)]
fn wide_name_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}
