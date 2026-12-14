use anyhow::Result;
use hermes_agent::AgentLoop;
use hermes_state::StateDb;
use std::sync::Arc;

/// WP-2.3 P3: api_server parity routes (upstream gateway/platforms/api_server.py).
pub mod acp_server;
pub mod api_parity;
pub mod artifacts;
/// Desktop-UI-Bridge + Preview-Snapshot-Store (verbindet hermes_tools::desktop_ui mit SSE/SPA).
pub mod desktop_bridge;
/// A-15g / A-15h / A-16: Operational Dashboard, Dynamic Commands HTTP API, Native Plugin Invoke & Test Controller API.
pub mod dashboard_api;
/// A-15f: Complete DE/EN i18n catalog with 1:1 parity against desktop UI.
pub mod i18n;
/// WP-3.1: Audio/TTS/STT endpoints (upstream hermes_cli/web_routers/audio.py).
pub mod audio_api;
pub mod bots_and_cron;
/// WP-3.3: Custom Endpoints CRUD (upstream hermes_cli/web_routers/config_env.py) — 5 routes over the flat StateDb store.
pub mod custom_endpoints;
/// WP-4.3: Git-Review-Suite (upstream hermes_cli/web_routers/git.py + web_git.py) — 21 Routen, Shell-Out an git/gh.
pub mod git_review;
/// Autonome Langzeit-Ziele (`/api/goals`).
pub mod goals_api;
/// Hintergrund-Supervisor für Live-Kanban-Dispatch & Goal-Wakeups.
pub mod kanban_supervisor;
/// WP-4.1: Skills Hub + Curator routes (pluggable source adapters, local store, curator workflow).
pub mod skills_hub;
/// Nutzungs-Center: LM Studio Monitor (GPU, lms-log-stream, Modell-Poller).
pub mod lm_monitor;
pub mod lm_monitor_book;
/// WP-3.2: Local Models (upstream hermes_cli/web_routers/local_models.py) — registry + HF downloads + 18 routes.
pub mod local_models;
pub mod mcp;
pub mod mcp_server;
/// WP-4.2: MCP-Katalog (Nous-approved, aus Upstream-Manifesten generiert).
pub mod mcp_catalog;
/// WP-4.2: MCP-OAuth-Flows (auth-code + PKCE, RFC 8628 Device Grant).
pub mod mcp_oauth;
/// WP-4.2: Security-Checks für konfigurierte MCP-Server-Einträge (IOC + Shell-Egress-Block).
pub mod mcp_security;
/// WP-3.3: Provider-OAuth (upstream hermes_cli/web_routers/oauth.py) — device-code + auth-code/PKCE flows into the credential pool.
pub mod oauth_api;
pub mod phase45_api;
/// Stufe 3: Multi-Profile-Runtime-Pool (echtes Profile-Multiplexing).
pub mod profile_pool;
pub mod remote_support;
/// Stage A: JSON-RPC 2.0 über WebSocket (wire-kompatibel zum Original-`tui_gateway`).
pub mod rpc;
/// Phase 4: OpenRPC Contract-Sync gegen `gateway-contract.openrpc.json`.
pub mod rpc_contract;
/// WP-4.4: DM-Pairing — Code-basierte Freigabe neuer Nutzer auf Messaging-Plattformen.
pub mod pairing;
/// WP-4.4: Webhooks — Ingress mit Signaturprüfung + Outbound-Delivery-Queue.
pub mod webhooks;
pub mod updater;
pub mod version_api;
/// Eingebettete Web-/Desktop-UI (Single Source of Truth für `serve`, `gateway` & `desktop`).
pub mod web_ui;
/// WP-4.6: UI-Einstellungs-Store (ui-preferences.json mit Directory-Lock).
pub mod ui_preferences;
/// WP-4.6: Env-Var-Verwaltung (.env + Prozess-Umgebung, Credential-Maskierung).
pub mod env_api;
/// WP-8.2b: Interaktive PTY-Terminals über WebSocket (Windows ConPTY) — persistente Sessions.
pub mod pty_api;
/// WP-8.2b: Browser Real-Profile-Panel (Status + Snapshot Create/Reset).
pub mod browser_profile_api;
pub mod runs_api;

/// WP-7.1a: Gemeinsame Sperre für Unit-Tests, die Prozess-Env-Variablen manipulieren
/// (Env ist prozessglobal — parallele Tests würden sich sonst gegenseitig überschreiben).
#[cfg(test)]
pub(crate) mod test_env {
    pub static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Setzt `var` auf `value` für die Dauer des kritischen Abschnitts und stellt den
    /// vorherigen Zustand (Wert oder Abwesenheit) wieder her.
    pub fn with_var<R>(var: &str, value: &std::path::Path, f: impl FnOnce() -> R) -> R {
        let old = std::env::var_os(var);
        unsafe { std::env::set_var(var, value) };
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        match old {
            Some(v) => unsafe { std::env::set_var(var, v) },
            None => unsafe { std::env::remove_var(var) },
        }
        match out {
            Ok(r) => r,
            Err(e) => std::panic::resume_unwind(e),
        }
    }
}

pub use crate::artifacts::{ArtifactItem, ArtifactsManager};
pub use crate::bots_and_cron::{
    CronHistoryEntry, CronJob, CronScheduler, MessagingManager, PlatformInfo,
};
pub use crate::desktop_bridge::{DesktopBridgeFn, register_desktop_bridge};
pub use crate::gateway_server::{
    AppState, GatewayServer, ensure_loopback_gateway_token, walkdir_skills,
};

/// Liefert priorisierte Verzeichnisse für lokale Skills inkl. Herkunft (`bundled` / `hub` / `external`).
pub fn skill_root_candidates() -> Vec<(std::path::PathBuf, &'static str)> {
    let mut raw: Vec<(std::path::PathBuf, &'static str)> = Vec::new();
    if let Ok(v) = std::env::var("RUSTY_HERMES_HOME") {
        raw.push((std::path::PathBuf::from(v).join("skills"), "hub"));
    }
    if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
        raw.push((std::path::PathBuf::from(v), "external"));
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        raw.push((
            std::path::PathBuf::from(local_app)
                .join("rusty-hermes")
                .join("skills"),
            "hub",
        ));
    } else if let Ok(user_home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        raw.push((
            std::path::PathBuf::from(user_home)
                .join(".hermes")
                .join("skills"),
            "hub",
        ));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        raw.push((dir.join("skills"), "bundled"));
    }
    raw.push((std::path::PathBuf::from("skills"), "bundled"));

    let mut seen = Vec::new();
    let mut out = Vec::new();
    for (dir, prov) in raw {
        let canon = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen.contains(&canon) {
            seen.push(canon);
            out.push((dir, prov));
        }
    }
    out
}

/// Sucht ein benanntes Skill-Verzeichnis (mit SKILL.md) über alle registrierten Skill-Wurzeln.
pub fn find_skill_dir_in_roots(name: &str) -> Option<(std::path::PathBuf, &'static str)> {
    let needle = name.trim();
    if needle.is_empty() {
        return None;
    }
    for (base, prov) in skill_root_candidates() {
        if !base.exists() {
            continue;
        }
        for (sname, spath, _) in walkdir_skills(&base) {
            if sname == needle {
                return Some((std::path::PathBuf::from(spath), prov));
            }
        }
    }
    None
}

/// Rejects Windows UNC network shares (`\\server\share`, `//server/share`) and Win32 device/verbatim paths
/// (`\\.\...`, `\\?\...`, `\??\...`) as well as empty or NUL-containing paths.
pub fn is_unsafe_unc_or_device_path(path: &std::path::Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return true;
    }
    trimmed.starts_with(r"\\?\")
        || trimmed.starts_with(r"\\.\")
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with(r"\??\")
        || hermes_tools::GuardrailConfig::is_unc_or_nt_device_path(trimmed)
}

pub fn canonical_path_within(candidate: &std::path::Path, allowed_roots: &[std::path::PathBuf]) -> bool {
    if is_unsafe_unc_or_device_path(candidate) {
        return false;
    }
    // Check `symlink_metadata` FIRST so dangling symlinks (`candidate.exists() == false`,
    // `symlink_metadata().is_ok()` with `is_symlink() == true`) are rejected outright and
    // can NEVER escape `allowed_roots` via parent-directory fallback!
    let check_path = match std::fs::symlink_metadata(candidate) {
        Ok(meta) if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(candidate, &meta) => {
            if !candidate.exists() {
                return false;
            }
            candidate.canonicalize().ok()
        }
        Ok(_) => candidate.canonicalize().ok(),
        Err(_) => {
            if let Some(parent) = candidate.parent() {
                if is_unsafe_unc_or_device_path(parent) {
                    return false;
                }
                if let Ok(pmeta) = std::fs::symlink_metadata(parent)
                    && hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(parent, &pmeta)
                    && !parent.exists()
                {
                    return false;
                }
                parent
                    .canonicalize()
                    .ok()
                    .and_then(|cp| candidate.file_name().map(|f| cp.join(f)))
            } else {
                None
            }
        }
    };
    let Some(canon) = check_path else {
        return false;
    };
    allowed_roots.iter().any(|root| {
        root.canonicalize()
            .map(|rc| canon.starts_with(&rc))
            .unwrap_or(false)
    })
}
pub use crate::mcp::{McpConfigFile, McpManager, McpServerEntry, McpServerView};
pub use crate::remote_support::{
    ActivityEvent, RemoteSession, RemoteSessionManager, SessionStatus,
};
pub use crate::rpc::{RpcHub, TurnGate, TurnJob};


pub mod gateway_server;

#[cfg(test)]
mod tests;
