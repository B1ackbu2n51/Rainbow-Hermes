//! WP-8.2b — Interaktive PTY-Terminals über WebSocket (Windows, Pipe-/ConPTY-Modus).
//!
//! Ersetzt das statische "ConPTY Terminal-Deck" der SPA durch echte, persistente
//! Shell-Sessions: `GET /api/pty/sessions`, `DELETE /api/pty/sessions/{id}` und
//! `WS /api/pty/ws?profile=<powershell|cmd|pwsh>[&session_id=<id>]`.
//!
//! Wire-Format (xterm.js-kompatibel):
//! - Client → Server, Text-JSON: `{"type":"input","data":"..."}`,
//!   `{"type":"resize","cols":N,"rows":M}`, `{"type":"close"}`.
//! - Client → Server, Binary: rohe Eingabe-Bytes (alternativ zu `input`).
//! - Server → Client, Text-JSON: `{"type":"ready","session_id","pid","profile"}`,
//!   `{"type":"exit","code":N}`, `{"type":"error","message"}`.
//! - Server → Client, Binary: rohe Ausgabe-Bytes (Scrollback-Replay beim Anhängen,
//!   danach Live-Stream).
//!
//! Sessions überleben WS-Trennungen und SPA-Reloads (Registry pro Gateway-Prozess,
//! max. [`MAX_SESSIONS`] — älteste wird evictet). Auf Nicht-Windows-Plattformen
//! liefert den Endpunkt einen ehrlichen Fehler statt einer Fake-Konsole.
//!
//! Backend-Modus (Windows): Standard = **Pipe-Mode** mit expliziten std-Handles; ConPTY ist
//! opt-in via `RUSTY_HERMES_PTY_CONPTY=1`. Empirisch nachgewiesen (A/B-Probe, s. `old_dont_use/_audit/pty-conpty-probe.md`):
//! Auf dem Zielhost-Build bricht die PSEUDOCONSOLE-Attribut-Anbindung still aus — das Kind bekommt
//! eine Default-Console und die ConPTY-Pipes bleiben trocken; explizite std-Handles liefern dagegen
//! zuverlässig Output. Pipe-Mode-Deltas (G1): keine lokale Echo/Zeilenbearbeitung durch den
//! Console-Host, `resize` ist ein No-op (xterm.js toleriert fehlende Resize-Antworten).

use std::collections::HashMap;
#[cfg(any(windows, unix))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde_json::{json, Value};

/// Max. gleichzeitige PTY-Sessions pro Gateway-Prozess (älteste wird evictet).
pub const MAX_SESSIONS: usize = 8;
/// Scrollback-Replay-Puffer pro Session (Bytes) — beim Anhängen an eine laufende
/// Session wird dieser Puffer vor dem Live-Stream nachgesendet.
#[cfg_attr(not(any(windows, unix)), allow(dead_code))]
const REPLAY_CAP_BYTES: usize = 512 * 1024;

/// Standard-Shell-Profil für das aktuelle Betriebssystem.
pub fn default_profile() -> &'static str {
    #[cfg(windows)]
    {
        "powershell"
    }
    #[cfg(all(unix, not(windows)))]
    {
        if std::path::Path::new("/bin/bash").exists() || std::path::Path::new("/usr/bin/bash").exists() {
            "bash"
        } else {
            "sh"
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        "sh"
    }
}

/// Verfügbare Shell-Profile für die Desktop-UI (`GET /api/pty/sessions`).
pub fn available_profiles() -> Vec<Value> {
    #[cfg(windows)]
    {
        vec![
            json!({ "id": "powershell", "label": "PowerShell", "icon": "🟢" }),
            json!({ "id": "cmd", "label": "CMD", "icon": "⚫" }),
            json!({ "id": "pwsh", "label": "PowerShell 7", "icon": "🔵" }),
            json!({ "id": "sandbox", "label": "🐳 Sandbox-Shell (Chat)", "icon": "🐳" }),
        ]
    }
    #[cfg(all(unix, not(windows)))]
    {
        let mut out = vec![json!({ "id": "bash", "label": "Bash", "icon": "🐧" })];
        if std::path::Path::new("/bin/zsh").exists() || std::path::Path::new("/usr/bin/zsh").exists() {
            out.push(json!({ "id": "zsh", "label": "Zsh", "icon": "⚡" }));
        }
        out.push(json!({ "id": "sh", "label": "POSIX sh", "icon": "🐚" }));
        out.push(json!({ "id": "sandbox", "label": "🐳 Sandbox-Shell (Chat)", "icon": "🐳" }));
        out
    }
    #[cfg(not(any(windows, unix)))]
    {
        vec![
            json!({ "id": "sh", "label": "POSIX sh", "icon": "🐚" }),
            json!({ "id": "sandbox", "label": "🐳 Sandbox-Shell (Chat)", "icon": "🐳" }),
        ]
    }
}

fn describe_sandbox_availability(configs: &HashMap<String, String>) -> (bool, String, String) {
    let backend = hermes_tools::sandbox::SandboxBackend::from_configs(configs);
    match backend {
        hermes_tools::sandbox::SandboxBackend::Os => (
            false,
            "os".to_string(),
            "🐳 Sandbox-Shell (Docker/WSL2 erforderlich)".to_string(),
        ),
        hermes_tools::sandbox::SandboxBackend::Bwrap => (
            true,
            "bwrap".to_string(),
            "🐳 Sandbox-Shell (bwrap)".to_string(),
        ),
        hermes_tools::sandbox::SandboxBackend::WslBwrap => (
            true,
            "wsl_bwrap".to_string(),
            "🐳 Sandbox-Shell (WSL2 bwrap)".to_string(),
        ),
        hermes_tools::sandbox::SandboxBackend::Docker(img) => (
            true,
            "docker".to_string(),
            format!("🐳 Sandbox-Shell ({img})"),
        ),
        hermes_tools::sandbox::SandboxBackend::Podman(img) => (
            true,
            "podman".to_string(),
            format!("🐳 Sandbox-Shell ({img})"),
        ),
    }
}

pub fn available_profiles_for_configs(configs: &HashMap<String, String>) -> Vec<Value> {
    let (sb_ok, sb_backend, sb_label) = describe_sandbox_availability(configs);
    let mut profiles = available_profiles();
    for p in &mut profiles {
        if p.get("id").and_then(Value::as_str) == Some("sandbox") {
            p["label"] = json!(sb_label);
            p["sandbox_available"] = json!(sb_ok);
            p["sandbox_backend"] = json!(sb_backend);
        }
    }
    profiles
}

/// Bekannte Shell-Profile → Startbefehle.
pub fn profile_command(profile: &str) -> Option<&'static str> {
    #[cfg(windows)]
    {
        match profile.to_ascii_lowercase().as_str() {
            "powershell" => Some("powershell.exe -NoLogo"),
            "cmd" => Some("cmd.exe"),
            "pwsh" => Some("pwsh.exe"),
            _ => None,
        }
    }
    #[cfg(all(unix, not(windows)))]
    {
        match profile.to_ascii_lowercase().as_str() {
            "bash" | "default" | "shell" => Some("/bin/bash -i"),
            "zsh" => Some("zsh -i"),
            "sh" => Some("/bin/sh -i"),
            _ => None,
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        match profile.to_ascii_lowercase().as_str() {
            "sh" | "default" => Some("/bin/sh -i"),
            _ => None,
        }
    }
}

static ENRICHED_CONSOLE_PATH: std::sync::LazyLock<Mutex<Option<String>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));

/// Liefert den zuletzt ermittelten angereicherten `PATH` für Kindprozesse (ohne `std::env::set_var` UB).
pub fn enriched_console_path() -> Option<String> {
    ENRICHED_CONSOLE_PATH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn prepend_dirs_to_process_path(
    extra_dirs: Vec<std::path::PathBuf>,
    sep: char,
    case_insensitive: bool,
) {
    if extra_dirs.is_empty() {
        return;
    }
    let norm_entry = |s: &str| -> String {
        let trimmed = s.trim().trim_end_matches(['\\', '/']);
        if case_insensitive {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        }
    };
    let current_path = enriched_console_path()
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_default();
    let existing: Vec<String> = current_path
        .split(sep)
        .map(norm_entry)
        .filter(|s| !s.is_empty())
        .collect();
    let mut to_prepend: Vec<String> = Vec::new();
    let mut seen_new: Vec<String> = Vec::new();
    for dir in extra_dirs {
        let dir_str = dir.to_string_lossy().to_string();
        let norm = norm_entry(&dir_str);
        if !norm.is_empty() && !existing.contains(&norm) && !seen_new.contains(&norm) {
            seen_new.push(norm);
            to_prepend.push(dir_str);
        }
    }
    if !to_prepend.is_empty() {
        let joined = to_prepend.join(&sep.to_string());
        let new_path = if current_path.is_empty() {
            joined
        } else {
            format!("{joined}{sep}{current_path}")
        };
        *ENRICHED_CONSOLE_PATH
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(new_path);
    }
}

/// Stellt sicher, dass der aktuelle Gateway-Prozess (und damit alle gespawnten Konsolen-Sessions
/// und MCP-Server wie `npx`) installierte Python-3- und Node.js-Umgebungen sowie die Hermes-Binaries
/// im `PATH` findet, auch wenn sie nachträglich installiert oder benutzerlokal abgelegt wurden.
#[cfg(windows)]
pub fn enrich_console_process_path() {
    let mut extra_dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let local_root = std::path::PathBuf::from(&local_app);
        let hermes_bin = local_root.join("rusty-hermes").join("bin");
        if hermes_bin.is_dir() {
            extra_dirs.push(hermes_bin);
        }
        let hermes_tools = local_root.join("rusty-hermes").join("tools");
        let hermes_py = hermes_tools.join("python");
        if hermes_py.join("python.exe").is_file() {
            extra_dirs.push(hermes_py.clone());
            let scripts = hermes_py.join("Scripts");
            if scripts.is_dir() {
                extra_dirs.push(scripts);
            }
        }
        let hermes_node = hermes_tools.join("nodejs");
        if hermes_node.join("node.exe").is_file() {
            extra_dirs.push(hermes_node);
        }
        let local_node = local_root.join("Programs").join("nodejs");
        if local_node.join("node.exe").is_file() {
            extra_dirs.push(local_node);
        }
        let py_progs = local_root.join("Programs").join("Python");
        if let Ok(entries) = std::fs::read_dir(&py_progs) {
            let mut dirs: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                if d.join("python.exe").is_file() {
                    extra_dirs.push(d.clone());
                    let scripts = d.join("Scripts");
                    if scripts.is_dir() {
                        extra_dirs.push(scripts);
                    }
                }
            }
        }
    }
    for node_dir in [r"C:\Program Files\nodejs", r"C:\Program Files (x86)\nodejs"] {
        let p = std::path::PathBuf::from(node_dir);
        if p.join("node.exe").is_file() {
            extra_dirs.push(p);
        }
    }
    if let Ok(nvm_sym) = std::env::var("NVM_SYMLINK") {
        let trimmed = nvm_sym.trim();
        if !trimmed.is_empty() {
            let p = std::path::PathBuf::from(trimmed);
            if p.join("node.exe").is_file() {
                extra_dirs.push(p);
            }
        }
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        let volta_bin = std::path::PathBuf::from(up).join(".volta").join("bin");
        if volta_bin.join("node.exe").is_file() {
            extra_dirs.push(volta_bin);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let npm_global = std::path::PathBuf::from(appdata).join("npm");
        if npm_global.is_dir() {
            extra_dirs.push(npm_global);
        }
    }
    for root in [r"C:\Program Files", r"C:\"] {
        if let Ok(entries) = std::fs::read_dir(root) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("python3"))
                    && p.join("python.exe").is_file()
                {
                    extra_dirs.push(p.clone());
                    let scripts = p.join("Scripts");
                    if scripts.is_dir() {
                        extra_dirs.push(scripts);
                    }
                }
            }
        }
    }
    prepend_dirs_to_process_path(extra_dirs, ';', true);
}

#[cfg(not(windows))]
pub fn enrich_console_process_path() {
    let mut extra_dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        let home_dir = std::path::PathBuf::from(home);
        let local_bin = home_dir.join(".local").join("bin");
        if local_bin.is_dir() {
            extra_dirs.push(local_bin);
        }
        let hermes_node = home_dir.join(".hermes").join("tools").join("nodejs").join("bin");
        if hermes_node.join("node").is_file() {
            extra_dirs.push(hermes_node);
        }
        let volta_bin = home_dir.join(".volta").join("bin");
        if volta_bin.join("node").is_file() {
            extra_dirs.push(volta_bin);
        }
        let nvm_dir = home_dir.join(".nvm").join("versions").join("node");
        if let Ok(entries) = std::fs::read_dir(&nvm_dir) {
            let mut dirs: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                let bin = d.join("bin");
                if bin.join("node").is_file() {
                    extra_dirs.push(bin);
                    break;
                }
            }
        }
    }
    let usr_local_bin = std::path::PathBuf::from("/usr/local/bin");
    if usr_local_bin.is_dir() {
        extra_dirs.push(usr_local_bin);
    }
    prepend_dirs_to_process_path(extra_dirs, ':', false);
}

// ─────────────── Session-Registry (prozessweit) ───────────────

/// Entfernt ANSI CSI-/OSC-Escape-Sequenzen und normalisiert `\r\n`/Carriage-Returns für `read_terminal`.
fn strip_ansi_for_terminal_read(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            if i + 1 < chars.len() && chars[i + 1] == '[' {
                // CSI sequence: ESC [ ... <final byte 0x40..=0x7E>
                i += 2;
                while i < chars.len() {
                    let c = chars[i];
                    i += 1;
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
                continue;
            } else if i + 1 < chars.len() && chars[i + 1] == ']' {
                // OSC sequence: ESC ] ... (BEL or ESC \)
                i += 2;
                while i < chars.len() {
                    if chars[i] == '\x07' {
                        i += 1;
                        break;
                    }
                    if chars[i] == '\x1b' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            } else {
                i += 2.min(chars.len() - i);
                continue;
            }
        }
        if ch == '\r' {
            if i + 1 < chars.len() && chars[i + 1] == '\n' {
                i += 1;
                continue;
            }
            // Bare CR: keep newline break so progress lines don't concatenate unreadable blobs
            out.push('\n');
            i += 1;
            continue;
        }
        if ch.is_control() && ch != '\n' && ch != '\t' {
            i += 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Prozessweite Registry aller PTY-Sessions — überlebt WS-Trennungen & SPA-Reloads.
#[derive(Default)]
pub struct PtyRegistry {
    sessions: Mutex<HashMap<String, Arc<PtySession>>>,
}

impl PtyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fügt eine Session hinzu; evictet die älteste, wenn [`MAX_SESSIONS`] überschritten.
    pub fn insert(&self, session: Arc<PtySession>) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_SESSIONS && !map.contains_key(&session.id) {
            // Älteste (niedrigstes created_at) entfernen — f64 → partial_cmp.
            use std::cmp::Ordering;
            let oldest_id = map.iter().min_by(|a, b| a.1.created_at.partial_cmp(&b.1.created_at).unwrap_or(Ordering::Equal)).map(|(id, _)| id.clone());
            if let Some(oldest_id) = oldest_id {
                let old = map.remove(&oldest_id);
                drop(map);
                if let Some(s) = old {
                    s.kill();
                }
                map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            }
        }
        map.insert(session.id.clone(), session);
    }

    pub fn get(&self, id: &str) -> Option<Arc<PtySession>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned()
    }

    pub fn remove(&self, id: &str) -> bool {
        let removed = self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        if let Some(s) = &removed {
            s.kill();
        }
        removed.is_some()
    }

    /// Liste aller Sessions (für `GET /api/pty/sessions` + SPA-Tab-Restore).
    pub fn list(&self) -> Vec<Value> {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<Value> = map.values().map(|s| s.describe()).collect();
        out.sort_by(|a, b| a["created_at"].as_f64().unwrap_or(0.0).partial_cmp(&b["created_at"].as_f64().unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal));
        out
    }

    /// v0.6.1 + v0.6.2 (P1.6): Liest ANSI-bereinigte Zeilen aus dem Replay-Puffer der zuletzt
    /// aktiven offenen In-App-PTY-Session. Bei gesetzter `chat_session_id` werden strikt NUR
    /// PTY-Sessions dieser Chat-Session berücksichtigt (verhindert Cross-Session-Leaks!).
    pub fn read_latest_session_lines(&self) -> Option<Vec<String>> {
        self.read_latest_session_lines_for_chat(None)
    }

    pub fn read_latest_session_lines_for_chat(
        &self,
        chat_session_id: Option<&str>,
    ) -> Option<Vec<String>> {
        let filter_sid = match chat_session_id {
            Some(raw) => {
                let t = raw.trim();
                // Audit HIGH-4: Leere `Some("")` muss Fail-Closed abbrechen (kein Wildcard-Leak!)
                if t.is_empty() {
                    return None;
                }
                Some(t)
            }
            None => None,
        };
        let latest = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.values()
                .filter(|s| match filter_sid {
                    Some(sid) => s.chat_session_id.as_deref() == Some(sid),
                    None => true,
                })
                .max_by(|a, b| {
                    a.created_at
                        .partial_cmp(&b.created_at)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .cloned()?
        };
        let raw = latest
            .replay
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let text = hermes_tools::ToolExecutor::decode_windows_console_bytes(&raw);
        let cleaned = strip_ansi_for_terminal_read(&text);
        let lines: Vec<String> = cleaned.lines().map(str::to_string).collect();
        Some(lines)
    }

    /// Alle Sessions beenden (Shutdown-Hygiene). Beendet Prozesse sofort und räumt
    /// laufende Sandbox-Container synchron mit kurzem Timeout auf (Audit MEDIUM-2).
    pub fn kill_all(&self) {
        let sessions: Vec<Arc<PtySession>> = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        for s in &sessions {
            s.kill_process_only();
        }
        let mut cleanup_threads = Vec::new();
        for s in &sessions {
            if let Some((engine, cname)) = s.take_container_cleanup() {
                cleanup_threads.push(std::thread::spawn(move || {
                    run_container_rm_sync(&engine, &cname, false);
                }));
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        for t in cleanup_threads {
            while !t.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for PtyRegistry {
    fn drop(&mut self) {
        self.kill_all();
    }
}

#[cfg(windows)]
#[derive(Clone)]
struct WindowsHandles {
    h_input_write: isize,
    h_output_read: isize,
    /// Wird vom Watcher-Thread nach dem Warten unter `handles`-Lock geleert und geschlossen (einziger Waiter).
    h_process: Option<isize>,
    /// HPCON ist ein isize in windows-sys 0.52 — Send/Sync ohne Wrapper.
    h_pc: isize,
}

#[cfg(unix)]
#[derive(Clone)]
struct UnixHandles {
    /// Referenzgezählter PTY-Master-FD — verhindert FD-Close-/Reuse-Race zwischen Reader, Writer und Drop.
    master: Arc<std::os::fd::OwnedFd>,
    child_pid: libc::pid_t,
}

/// Eine interaktive Shell-Session (Windows: ConPTY/Pipe, Unix/Linux: POSIX PTY).
pub struct PtySession {
    pub id: String,
    pub profile: String,
    pub pid: u32,
    pub created_at: f64,
    /// Effektives Start-Arbeitsverzeichnis (für UI-Anzeige / CWD-Sync).
    pub cwd: Option<String>,
    /// Optional verknüpfte Chat-Session-ID (z. B. für CWD-Sync / Sandbox-Shell).
    pub chat_session_id: Option<String>,
    /// Exit-Code des Kindprozesses (-1 = läuft noch) — vom Watcher-Thread gesetzt.
    exit_code: Arc<AtomicI32>,
    /// Live-Ausgabe-Broadcast (mehrere WS-Clients können sich anhängen).
    out_tx: tokio::sync::broadcast::Sender<Vec<u8>>,
    /// Exit-Ereignis-Broadcast (einmalig, vom Watcher-Thread gesendet).
    exit_tx: tokio::sync::broadcast::Sender<i32>,
    /// Scrollback-Replay-Puffer (capped) für Anhängende Clients.
    replay: Mutex<Vec<u8>>,
    /// Optionales `(engine, container_name)`-Paar für sauberes `docker/podman rm -f` bei Kill/Drop.
    container_cleanup: Mutex<Option<(String, String)>>,
    /// Windows Pipe-Mode Zeilenpuffer + lokales Echo + `\r`→`\n`-Normalisierung für nicht-TTY Container-Shells (Audit HIGH-3).
    #[cfg(windows)]
    pipe_line_mode: bool,
    #[cfg(windows)]
    pipe_line_buf: Mutex<String>,
    /// Windows-Handles; `None` nach Drop-Beginn — Reader/Writer prüfen vor Zugriff.
    #[cfg(windows)]
    handles: Mutex<Option<WindowsHandles>>,
    /// Unix-PTY-Handles; `None` nach Drop-Beginn.
    #[cfg(unix)]
    handles: Mutex<Option<UnixHandles>>,
    /// ClosePseudoConsole nur einmal (kill() kann mehrfach aufgerufen werden).
    #[cfg(windows)]
    pc_closed: AtomicBool,
    /// SIGKILL-Eskalations-Timer pro Unix-Session nur einmal starten.
    #[cfg(unix)]
    kill_escalated: AtomicBool,
}

impl PtySession {
    pub fn describe(&self) -> Value {
        let code = self.exit_code.load(Ordering::Acquire);
        json!({
            "id": self.id,
            "profile": self.profile,
            "pid": self.pid,
            "created_at": self.created_at,
            "cwd": self.cwd,
            "chat_session_id": self.chat_session_id,
            "exited": code >= 0,
            "exit_code": if code >= 0 { Value::from(code) } else { Value::Null },
        })
    }

    fn take_container_cleanup(&self) -> Option<(String, String)> {
        self.container_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn trigger_container_cleanup_async(&self) {
        if let Some((engine, cname)) = self.take_container_cleanup() {
            std::thread::spawn(move || {
                run_container_rm_sync(&engine, &cname, true);
            });
        }
    }

    /// Exit-Code (None = läuft noch).
    pub fn exit_code(&self) -> Option<i32> {
        let v = self.exit_code.load(Ordering::Acquire);
        if v >= 0 { Some(v) } else { None }
    }

    /// Live-Ausgabe abonnieren (Broadcast — späte Abonnenten verpassen alte Frames,
    /// der Replay-Puffer deckt die Lücke beim Anhängen ab).
    pub fn subscribe_output(&self) -> tokio::sync::broadcast::Receiver<Vec<u8>> {
        self.out_tx.subscribe()
    }

    pub fn subscribe_exit(&self) -> tokio::sync::broadcast::Receiver<i32> {
        self.exit_tx.subscribe()
    }

    /// Scrollback-Replay-Puffer (Chunked, max. [`REPLAY_CAP_BYTES`]).
    pub fn replay_chunks(&self, chunk_size: usize) -> Vec<Vec<u8>> {
        let buf = self.replay.lock().unwrap_or_else(|e| e.into_inner()).clone();
        buf.chunks(chunk_size).map(|c| c.to_vec()).collect()
    }

    /// Replay-Puffer befüllen (Reader-Thread + Tests); älteste Bytes fallen raus.
    #[cfg_attr(not(any(windows, unix)), allow(dead_code))]
    fn push_replay(&self, chunk: &[u8]) {
        let mut replay = self.replay.lock().unwrap_or_else(|e| e.into_inner());
        replay.extend_from_slice(chunk);
        if replay.len() > REPLAY_CAP_BYTES {
            let excess = replay.len() - REPLAY_CAP_BYTES;
            replay.drain(..excess);
        }
    }

    #[cfg(windows)]
    fn process_pipe_line_input(&self, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        // Audit Round-2 Finding 6: Unbegrenztes Pufferwachstum bei Paste ohne Zeilenumbruch verhindern.
        const MAX_PIPE_LINE_BYTES: usize = 64 * 1024;
        let mut to_pipe = Vec::new();
        let mut echo = Vec::new();
        let mut buf = self.pipe_line_buf.lock().unwrap_or_else(|e| e.into_inner());
        let text = String::from_utf8_lossy(data);
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    echo.extend_from_slice(b"\r\n");
                    to_pipe.extend_from_slice(buf.as_bytes());
                    to_pipe.push(b'\n');
                    buf.clear();
                }
                '\n' => {
                    echo.extend_from_slice(b"\r\n");
                    to_pipe.extend_from_slice(buf.as_bytes());
                    to_pipe.push(b'\n');
                    buf.clear();
                }
                '\x7f' | '\x08' => {
                    if buf.pop().is_some() {
                        echo.extend_from_slice(b"\x08 \x08");
                    }
                }
                '\x03' => {
                    buf.clear();
                    echo.extend_from_slice(b"^C\r\n");
                }
                '\x04' => {
                    if buf.is_empty() {
                        echo.extend_from_slice(b"^D\r\n");
                        to_pipe.extend_from_slice(b"exit\n");
                    }
                }
                '\x1b' => {
                    // CSI/SS3 Escape-Sequenzen (z. B. Pfeiltasten) im Pipe-Modus schlucken.
                    if matches!(chars.peek(), Some('[' | 'O')) {
                        chars.next();
                        while let Some(&c) = chars.peek() {
                            chars.next();
                            if ('@'..='~').contains(&c) {
                                break;
                            }
                        }
                    }
                }
                c if (!c.is_control() || c == '\t')
                    && buf.len() + c.len_utf8() <= MAX_PIPE_LINE_BYTES =>
                {
                    buf.push(c);
                    let mut tmp = [0u8; 4];
                    echo.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                }
                _ => {}
            }
        }
        (to_pipe, echo)
    }

    /// Eingabe-Bytes an die Shell schreiben (blockiert → von Async-Contexts via spawn_blocking aufrufen).
    pub fn write_input(&self, data: &[u8]) -> Result<(), String> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Storage::FileSystem::WriteFile;
            let h = self.handles.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(h) = h else { return Err("Session bereits geschlossen".into()) };
            if data.is_empty() {
                return Ok(());
            }
            if self.pipe_line_mode {
                let (to_pipe, echo_bytes) = self.process_pipe_line_input(data);
                if !echo_bytes.is_empty() {
                    self.push_replay(&echo_bytes);
                    let _ = self.out_tx.send(echo_bytes);
                }
                if to_pipe.is_empty() {
                    return Ok(());
                }
                let mut written: u32 = 0;
                // SAFETY: gültige Pipe-Handle + validierter Puffer.
                let ok = unsafe {
                    WriteFile(
                        h.h_input_write,
                        to_pipe.as_ptr(),
                        to_pipe.len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    return Err("Write auf Input-Pipe fehlgeschlagen".into());
                }
                return Ok(());
            }
            let mut written: u32 = 0;
            // SAFETY: gültige Pipe-Handle + validierter Puffer.
            let ok = unsafe { WriteFile(h.h_input_write, data.as_ptr(), data.len() as u32, &mut written, std::ptr::null_mut()) };
            if ok == 0 {
                return Err("Write auf Input-Pipe fehlgeschlagen".into());
            }
            Ok(())
        }
        #[cfg(all(unix, not(windows)))]
        {
            use std::os::fd::AsRawFd;
            let h = self.handles.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(h) = h else { return Err("Session bereits geschlossen".into()) };
            if data.is_empty() {
                return Ok(());
            }
            let fd = h.master.as_raw_fd();
            let mut offset = 0usize;
            while offset < data.len() {
                // SAFETY: `h.master` (Arc<OwnedFd>) hält den FD über den gesamten write-Aufruf offen.
                let n = unsafe {
                    libc::write(
                        fd,
                        data[offset..].as_ptr() as *const libc::c_void,
                        data.len() - offset,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(format!("Write auf PTY-Master fehlgeschlagen: {err}"));
                }
                if n == 0 {
                    return Err("Write auf PTY-Master lieferte 0 Bytes".into());
                }
                offset += n as usize;
            }
            Ok(())
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = data;
            Err("PTY wird auf dieser Plattform nicht unterstützt".into())
        }
    }

    /// Pseudoconsole auf neue Größe setzen (blockiert, schnell).
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::{COORD, SetConsoleScreenBufferSize, SetConsoleWindowInfo, SMALL_RECT};
            let h = self.handles.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(h) = h else { return Err("Session bereits geschlossen".into()) };
            let cols = cols.clamp(1, 500) as i16;
            let rows = rows.clamp(1, 200) as i16;
            // SAFETY: gültige Console-Handle (Pipe der Pseudoconsole).
            unsafe {
                SetConsoleScreenBufferSize(h.h_output_read, COORD { X: cols, Y: rows });
                let rect = SMALL_RECT { Left: 0, Top: 0, Right: cols - 1, Bottom: rows - 1 };
                SetConsoleWindowInfo(h.h_output_read, 1 /* bAbsolute=TRUE */, &rect);
            }
            Ok(())
        }
        #[cfg(all(unix, not(windows)))]
        {
            use std::os::fd::AsRawFd;
            let h = self.handles.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(h) = h else { return Err("Session bereits geschlossen".into()) };
            let cols = cols.clamp(1, 500);
            let rows = rows.clamp(1, 200);
            let ws = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: `h.master` hält den PTY-Master-FD sicher offen; winsize ist initialisiert.
            let rc = unsafe { libc::ioctl(h.master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) };
            if rc != 0 {
                return Err(format!("PTY-Resize fehlgeschlagen: {}", std::io::Error::last_os_error()));
            }
            // SAFETY: Prozessgruppe über Änderung informieren.
            unsafe {
                libc::kill(-h.child_pid, libc::SIGWINCH);
            }
            Ok(())
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (cols, rows);
            Err("PTY wird auf dieser Plattform nicht unterstützt".into())
        }
    }

    /// Kindprozess beenden + Pseudoconsole trennen + Container-Cleanup anstoßen (idempotent).
    pub fn kill(&self) {
        self.kill_process_only();
        self.trigger_container_cleanup_async();
    }

    fn kill_process_only(&self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::ClosePseudoConsole;
            use windows_sys::Win32::System::Threading::TerminateProcess;
            let h_pc = {
                let guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref h) = *guard {
                    if let Some(hp) = h.h_process {
                        // SAFETY: `handles`-Lock verhindert, dass der Watcher-Thread `hp`
                        // gleichzeitig schließt (kein Use-After-Close auf `h_process`).
                        unsafe {
                            TerminateProcess(hp, 1);
                        }
                    }
                    Some(h.h_pc)
                } else {
                    None
                }
            };
            if let Some(h_pc) = h_pc
                && self.pc_closed.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok()
                && h_pc != 0
            {
                // SAFETY: PSEUDOCONSOLE-Handle gehört zu dieser Session (Pipe-Mode: h_pc == 0 → Skip).
                unsafe {
                    ClosePseudoConsole(h_pc);
                }
            }
        }
        #[cfg(all(unix, not(windows)))]
        {
            let h = self.handles.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(h) = h {
                let child_pid = h.child_pid;
                // SAFETY: Session-eigene PID/Prozessgruppe zunächst sauber beenden (SIGHUP + SIGTERM).
                unsafe {
                    libc::kill(-child_pid, libc::SIGHUP);
                    libc::kill(-child_pid, libc::SIGTERM);
                    libc::kill(child_pid, libc::SIGTERM);
                }
                // Eskalation auf SIGKILL nach ~350 ms, falls der Kindprozess SIGHUP/SIGTERM ignoriert/trapped.
                if self.exit_code.load(Ordering::Acquire) < 0
                    && self
                        .kill_escalated
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                {
                    let exit_code = Arc::clone(&self.exit_code);
                    std::thread::spawn(move || {
                        for _ in 0..14 {
                            if exit_code.load(Ordering::Acquire) >= 0 {
                                return;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(25));
                        }
                        if exit_code.load(Ordering::Acquire) < 0 {
                            // SAFETY: Prozessgruppe und Kindprozess dieser Session erzwingend beenden.
                            unsafe {
                                libc::kill(-child_pid, libc::SIGKILL);
                                libc::kill(child_pid, libc::SIGKILL);
                            }
                        }
                    });
                }
            }
        }
    }

    /// Session erzeugen: ConPTY/Pipe anlegen + Standard-Shell spawnen.
    pub fn spawn(profile: &str) -> Result<Arc<Self>, String> {
        Self::spawn_in_dir(profile, None, None)
    }

    /// Session erzeugen mit optionalem Start-Arbeitsverzeichnis & verknüpfter Chat-Session-ID.
    pub fn spawn_in_dir(
        profile: &str,
        cwd: Option<&std::path::Path>,
        chat_session_id: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::spawn_in_dir_with_env(profile, cwd, chat_session_id, None)
    }

    /// Session erzeugen mit optionalem Start-Arbeitsverzeichnis, Chat-Session-ID und `terminal.env_passthrough`.
    pub fn spawn_in_dir_with_env(
        profile: &str,
        cwd: Option<&std::path::Path>,
        chat_session_id: Option<String>,
        env_passthrough: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        let command = profile_command(profile).ok_or_else(|| format!("Unbekanntes PTY-Profil '{profile}'"))?;
        #[cfg(windows)]
        {
            Self::spawn_windows_cmdline(
                profile,
                None,
                command,
                cwd,
                chat_session_id,
                None,
                env_passthrough,
            )
        }
        #[cfg(all(unix, not(windows)))]
        {
            let _ = command;
            let (bin, arg) = match profile.to_ascii_lowercase().as_str() {
                "zsh" => ("zsh", "-i"),
                "sh" => ("/bin/sh", "-i"),
                _ => {
                    if std::path::Path::new("/bin/bash").exists() {
                        ("/bin/bash", "-i")
                    } else if std::path::Path::new("/usr/bin/bash").exists() {
                        ("/usr/bin/bash", "-i")
                    } else {
                        ("/bin/sh", "-i")
                    }
                }
            };
            Self::spawn_unix_command_ext(
                profile,
                bin,
                &[arg],
                cwd,
                chat_session_id,
                None,
                env_passthrough,
            )
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (command, cwd, chat_session_id, env_passthrough);
            Err("PTY wird auf dieser Plattform nicht unterstützt".into())
        }
    }

    /// Session erzeugen für ein explizites `(program, args)`-Tupel (z. B. gehärtete Sandbox-Shell).
    pub fn spawn_command(
        profile: &str,
        program: &str,
        args: &[String],
        cwd: Option<&std::path::Path>,
        chat_session_id: Option<String>,
        container_cleanup: Option<(String, String)>,
    ) -> Result<Arc<Self>, String> {
        #[cfg(windows)]
        {
            // Audit Round-2 Finding 7: PATH vor `resolve_windows_program_on_path` anreichern.
            enrich_console_process_path();
            let resolved_prog = resolve_windows_program_on_path(program);
            let prog_for_cmd = resolved_prog
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| program.to_string());
            let cmdline = build_windows_cmdline(&prog_for_cmd, args)?;
            Self::spawn_windows_cmdline(
                profile,
                resolved_prog.as_deref(),
                &cmdline,
                cwd,
                chat_session_id,
                container_cleanup,
                None,
            )
        }
        #[cfg(all(unix, not(windows)))]
        {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            Self::spawn_unix_command_ext(
                profile,
                program,
                &arg_refs,
                cwd,
                chat_session_id,
                container_cleanup,
                None,
            )
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (profile, program, args, cwd, chat_session_id, container_cleanup);
            Err("PTY wird auf dieser Plattform nicht unterstützt".into())
        }
    }

    #[cfg(windows)]
    fn spawn_windows_cmdline(
        profile: &str,
        app_path: Option<&std::path::Path>,
        command: &str,
        cwd: Option<&std::path::Path>,
        chat_session_id: Option<String>,
        container_cleanup: Option<(String, String)>,
        env_passthrough: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation};
            use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
            use windows_sys::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON};
            use windows_sys::Win32::System::Pipes::CreatePipe;
            use windows_sys::Win32::System::Threading::{
                CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, STARTUPINFOEXW, UpdateProcThreadAttribute,
            };

            static WIN_PTY_SPAWN_LOCK: Mutex<()> = Mutex::new(());
            let _spawn_guard = WIN_PTY_SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());

            // Pipes: Input (Parent→Console) + Output (Console→Parent), beide inheritable,
            // aber Parent-Enden werden sofort via HANDLE_FLAG_INHERIT=0 vor Vererbung geschützt.
            let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: std::ptr::null_mut(), bInheritHandle: 1 };
            let mut h_in_read: HANDLE = INVALID_HANDLE_VALUE;
            let mut h_in_write: HANDLE = INVALID_HANDLE_VALUE;
            let mut h_out_read: HANDLE = INVALID_HANDLE_VALUE;
            let mut h_out_write: HANDLE = INVALID_HANDLE_VALUE;
            // SAFETY: Schließt ausschließlich lokal erzeugte, noch gültige Pipe-Handles im Fehlerpfad.
            let close_pipes = |h_in_r: HANDLE, h_in_w: HANDLE, h_out_r: HANDLE, h_out_w: HANDLE| unsafe {
                for h in [h_in_r, h_in_w, h_out_r, h_out_w] {
                    if h != 0 && h != INVALID_HANDLE_VALUE {
                        CloseHandle(h);
                    }
                }
            };
            // SAFETY: Out-Parameter werden initialisiert.
            if unsafe { CreatePipe(&mut h_in_read, &mut h_in_write, &sa, 0) } == 0
                || unsafe { CreatePipe(&mut h_out_read, &mut h_out_write, &sa, 0) } == 0
            {
                close_pipes(h_in_read, h_in_write, h_out_read, h_out_write);
                return Err("CreatePipe für ConPTY fehlgeschlagen".into());
            }
            // SAFETY: Parent-Pipe-Enden dürfen nicht an Kindprozesse/andere Tasks vererbt werden.
            unsafe {
                SetHandleInformation(h_in_write, HANDLE_FLAG_INHERIT, 0);
                SetHandleInformation(h_out_read, HANDLE_FLAG_INHERIT, 0);
            }

            // Backend-Auswahl: Standard = Pipe-Mode (explizite std-Handles), ConPTY opt-in via
            // RUSTY_HERMES_PTY_CONPTY=1. Grund (empirisch nachgewiesen, s. old_dont_use/_audit/pty-conpty-probe.md):
            // Auf dem Zielhost-Build wird das PSEUDOCONSOLE-Attribut von CreateProcessW still
            // ignoriert — das Kind bekommt eine Default-Console und die ConPTY-Pipes bleiben trocken;
            // explizite std-Handles liefern dagegen zuverlässig Output über dieselben Pipes.
            let use_conpty = std::env::var("RUSTY_HERMES_PTY_CONPTY").ok().as_deref() == Some("1");

            let mut h_pc: HPCON = 0;
            if use_conpty {
                // SAFETY: Validierte Pipe-Handles. CreatePseudoConsole liefert HRESULT (S_OK == 0).
                if unsafe { CreatePseudoConsole(COORD { X: 100, Y: 30 }, h_in_read, h_out_write, 0, &mut h_pc) } != 0 {
                    close_pipes(h_in_read, h_in_write, h_out_read, h_out_write);
                    return Err("CreatePseudoConsole fehlgeschlagen".into());
                }
            }

            // Proc-Thread-Attribute mit PSEUDOCONSOLE (nur ConPTY-Pfad). Der Pipe-Modus nutzt ein
            // klassisches STARTUPINFOW mit expliziten std-Handles.
            let mut attr_size: usize = 0;
            // SAFETY: Size-Query mit `null_mut()` ist der dokumentierte Win32-Aufruf zur Puffergrößen-Ermittlung.
            if use_conpty
                && (unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size) } != 0
                    || attr_size == 0)
            {
                // SAFETY: `h_pc` wurde erfolgreich per CreatePseudoConsole erzeugt und noch nicht geschlossen.
                unsafe {
                    if h_pc != 0 {
                        ClosePseudoConsole(h_pc);
                    }
                }
                close_pipes(h_in_read, h_in_write, h_out_read, h_out_write);
                return Err("InitializeProcThreadAttributeList (Size-Query) fehlgeschlagen".into());
            }
            let mut attr_list: Vec<usize> = if use_conpty {
                vec![0usize; attr_size.div_ceil(std::mem::size_of::<usize>())]
            } else {
                Vec::new()
            };
            // SAFETY: Win32 C-POD-Strukturen `STARTUPINFOEXW` und `STARTUPINFOW` sind vollständig zero-initialisierbar.
            let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
            let mut si_pipe: STARTUPINFOW = unsafe { std::mem::zeroed() };
            if use_conpty {
                si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
                // SAFETY: attr_list ist pointer-aligned und groß genug (Size-Query oben).
                if unsafe { InitializeProcThreadAttributeList(attr_list.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST, 1, 0, &mut attr_size) } == 0 {
                    unsafe {
                        if h_pc != 0 {
                            ClosePseudoConsole(h_pc);
                        }
                    }
                    close_pipes(h_in_read, h_in_write, h_out_read, h_out_write);
                    return Err("InitializeProcThreadAttributeList fehlgeschlagen".into());
                }
                // WICHTIG: STARTUPINFOEX muss auf die Attribute-Liste zeigen — sonst wird
                // PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE von CreateProcessW ignoriert und das
                // Kind hängt am echten Console des Parents (kein Output über die ConPTY-Pipes).
                si_ex.lpAttributeList = attr_list.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
                // SAFETY: PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE erwartet das HPCON-Handle direkt als
                // lpValue-Wert (nicht &h_pc); Handle bleibt bis nach CreateProcessW gültig.
                if unsafe { UpdateProcThreadAttribute(attr_list.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize, h_pc as *const std::ffi::c_void, std::mem::size_of::<HPCON>(), std::ptr::null_mut(), std::ptr::null()) } == 0 {
                    unsafe {
                        DeleteProcThreadAttributeList(attr_list.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST);
                        if h_pc != 0 {
                            ClosePseudoConsole(h_pc);
                        }
                    }
                    close_pipes(h_in_read, h_in_write, h_out_read, h_out_write);
                    return Err("UpdateProcThreadAttribute(PSEUDOCONSOLE) fehlgeschlagen".into());
                }
            } else {
                // Pipe-Mode: Kind liest Eingabe von h_in_read, schreibt Output/stderr nach h_out_write.
                // WICHTIG: STARTF_USESTDHANDLES — ohne dieses Flag werden explizite hStd*-Werte
                // von CreateProcessW still ignoriert (Kind erbt Parent-Handles).
                si_pipe.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
                si_pipe.dwFlags = STARTF_USESTDHANDLES;
                si_pipe.hStdInput = h_in_read;
                si_pipe.hStdOutput = h_out_write;
                si_pipe.hStdError = h_out_write;
            }

            enrich_console_process_path();

            // SAFETY: `PROCESS_INFORMATION` ist eine C-POD-Struktur ohne Nicht-Null-Invarianten.
            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            let app_wide: Option<Vec<u16>> = app_path
                .map(|p| format!("{}\0", p.to_string_lossy()).encode_utf16().collect());
            let app_ptr = app_wide
                .as_ref()
                .map(|w| w.as_ptr())
                .unwrap_or(std::ptr::null());
            let mut cmd_wide = format!("{command}\0").encode_utf16().collect::<Vec<u16>>();
            let cwd_wide: Option<Vec<u16>> = cwd
                .filter(|p| p.is_dir())
                .map(|p| format!("{}\0", p.to_string_lossy()).encode_utf16().collect());
            let cwd_ptr = cwd_wide
                .as_ref()
                .map(|w| w.as_ptr())
                .unwrap_or(std::ptr::null());
            let mut env_block =
                hermes_tools::build_sanitized_windows_env_block_with_passthrough(env_passthrough);
            const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
            // SAFETY: Alle Pointer valid; CommandLine ist mutierbar (CreateProcessW darf in-place
            // schreiben) und UTF-16-Env-Block wird von CreateProcess kopiert.
            let created = unsafe {
                if use_conpty {
                    CreateProcessW(
                        app_ptr,
                        cmd_wide.as_mut_ptr(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        1, // bInheritHandles — Pipes müssen geerbt werden.
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                        env_block.as_mut_ptr() as *mut std::ffi::c_void,
                        cwd_ptr,
                        &si_ex as *const STARTUPINFOEXW as *const _,
                        &mut pi,
                    )
                } else {
                    CreateProcessW(
                        app_ptr,
                        cmd_wide.as_mut_ptr(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        1, // bInheritHandles — Pipes müssen geerbt werden.
                        CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW_FLAG,
                        env_block.as_mut_ptr() as *mut std::ffi::c_void,
                        cwd_ptr,
                        &si_pipe,
                        &mut pi,
                    )
                }
            };
            if created == 0 {
                // Aufräumen + ehrlicher Fehler ohne Roh-Mount-Pfade zu leaken (Audit LOW-3).
                // SAFETY: `attr_list` und `h_pc` wurden im ConPTY-Pfad initialisiert und genau einmal freigegeben.
                unsafe {
                    if use_conpty {
                        DeleteProcThreadAttributeList(attr_list.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST);
                        ClosePseudoConsole(h_pc);
                    }
                }
                close_pipes(h_in_read, h_in_write, h_out_read, h_out_write);
                return Err(format!("PTY-Prozess konnte nicht gestartet werden (Profil '{profile}')"));
            }

            // SAFETY: `CreateProcessW` war erfolgreich; `attr_list`, Thread-Handle und Kind-Pipe-Enden gehören lokal dem Parent.
            unsafe {
                if use_conpty {
                    DeleteProcThreadAttributeList(attr_list.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST);
                }
                // Parent schließt Thread-Handle + die Kind-Seiten der Pipes.
                if pi.hThread != 0 && pi.hThread != INVALID_HANDLE_VALUE {
                    CloseHandle(pi.hThread);
                }
                CloseHandle(h_in_read);
                CloseHandle(h_out_write);
            }

            let pid = pi.dwProcessId;
            let (out_tx, _rx) = tokio::sync::broadcast::channel(4096);
            let (exit_tx, _rx) = tokio::sync::broadcast::channel(4);
            let exit_code = Arc::new(AtomicI32::new(-1));

            let session = Arc::new(Self {
                id: uuid::Uuid::new_v4().to_string(),
                profile: profile.to_ascii_lowercase(),
                pid,
                created_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0),
                cwd: cwd.map(|p| p.to_string_lossy().into_owned()),
                chat_session_id,
                exit_code: Arc::clone(&exit_code),
                out_tx,
                exit_tx,
                replay: Mutex::new(Vec::with_capacity(16 * 1024)),
                container_cleanup: Mutex::new(container_cleanup),
                #[cfg(windows)]
                pipe_line_mode: !use_conpty && profile.eq_ignore_ascii_case("sandbox"),
                #[cfg(windows)]
                pipe_line_buf: Mutex::new(String::new()),
                #[cfg(windows)]
                handles: Mutex::new(Some(WindowsHandles { h_input_write: h_in_write, h_output_read: h_out_read, h_process: Some(pi.hProcess), h_pc })),
                #[cfg(windows)]
                pc_closed: AtomicBool::new(false),
            });

            // Reader-Thread: Output-Pipe → Broadcast + Replay-Puffer.
            let reader_session = Arc::clone(&session);
            std::thread::spawn(move || {
                use windows_sys::Win32::Storage::FileSystem::ReadFile;
                let mut buf = [0u8; 16 * 1024];
                loop {
                    // Handle pro Iteration holen (Drop kann sie entfernen).
                    let Some(h) = reader_session.handles.lock().unwrap_or_else(|e| e.into_inner()).clone() else { break };
                    let mut n: u32 = 0;
                    // SAFETY: Pipe-Handle + Stack-Puffer.
                    let ok = unsafe { ReadFile(h.h_output_read, buf.as_mut_ptr(), buf.len() as u32, &mut n, std::ptr::null_mut()) };
                    if ok == 0 || n == 0 {
                        break; // Pipe geschlossen (Shell beendet) → EOF.
                    }
                    let chunk = buf[..n as usize].to_vec();
                    reader_session.push_replay(&chunk);
                    // Broadcast: Receiver, die zu langsam sind, laggen — kein Problem für Terminals.
                    let _ = reader_session.out_tx.send(chunk);
                }
            });

            // Watcher-Thread: Prozess-Exit → Exit-Code + Exit-Ereignis; entfernt h_process
            // atomar unter `handles`-Lock und schließt es anschließend (einziger Waiter).
            {
                let watcher_session = Arc::clone(&session);
                let h_process = pi.hProcess;
                std::thread::spawn(move || {
                    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
                    // SAFETY: Prozess-Handle bleibt bis hierher offen (kein anderer Waiter).
                    unsafe {
                        WaitForSingleObject(h_process, INFINITE);
                        let mut code: u32 = 0;
                        if GetExitCodeProcess(h_process, &mut code) != 0 {
                            watcher_session.exit_code.store(code as i32, Ordering::Relaxed);
                        } else {
                            watcher_session.exit_code.store(1, Ordering::Relaxed);
                        }
                    }
                    {
                        let mut guard = watcher_session.handles.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(ref mut h) = *guard {
                            let _ = h.h_process.take();
                        }
                    }
                    // SAFETY: `h_process` wurde aus `handles` entfernt; kein paralleler
                    // `TerminateProcess`-Aufruf kann dieses Handle noch benutzen.
                    unsafe {
                        CloseHandle(h_process);
                    }
                    let final_code = watcher_session.exit_code.load(Ordering::Relaxed);
                    if final_code != 0 {
                        watcher_session.trigger_container_cleanup_async();
                    }
                    let _ = watcher_session.exit_tx.send(final_code);
                });
            }

            Ok(session)
        }
    }

    #[cfg(all(unix, not(windows)))]
    #[allow(dead_code)]
    fn spawn_unix_command(profile: &str, bin: &str, args: &[&str]) -> Result<Arc<Self>, String> {
        Self::spawn_unix_command_ext(profile, bin, args, None, None, None, None)
    }

    #[cfg(all(unix, not(windows)))]
    fn spawn_unix_command_ext(
        profile: &str,
        bin: &str,
        args: &[&str],
        cwd: Option<&std::path::Path>,
        chat_session_id: Option<String>,
        container_cleanup: Option<(String, String)>,
        env_passthrough: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::{Command, Stdio};

        static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

        // SAFETY: POSIX PTY-Master öffnen, FD_CLOEXEC setzen und sofort in RAII OwnedFd kapseln.
        let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        if master_raw < 0 {
            return Err(format!(
                "posix_openpt fehlgeschlagen: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `master_raw >= 0` ist ein frisch geöffneter gültiger Dateideskriptor.
        unsafe {
            libc::fcntl(master_raw, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        // SAFETY: master_raw ist exklusiv in unserem Besitz; jeder Early-Return schließt ihn sauber.
        let master_owned = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let master_fd_num = master_owned.as_raw_fd();

        let slave_cstr = {
            let _pts_guard = PTSNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: gültiger master_fd; ptsname-Puffer ist durch PTSNAME_LOCK geschützt.
            unsafe {
                if libc::grantpt(master_fd_num) != 0 || libc::unlockpt(master_fd_num) != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(format!("grantpt/unlockpt fehlgeschlagen: {err}"));
                }
                let ptr = libc::ptsname(master_fd_num);
                if ptr.is_null() {
                    let err = std::io::Error::last_os_error();
                    return Err(format!("ptsname fehlgeschlagen: {err}"));
                }
                std::ffi::CStr::from_ptr(ptr).to_owned()
            }
        };

        // SAFETY: Slave-TTY mit O_CLOEXEC öffnen und in OwnedFd kapseln.
        let slave_raw = unsafe {
            libc::open(
                slave_cstr.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if slave_raw < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("PTY-Slave öffnen fehlgeschlagen: {err}"));
        }
        // SAFETY: `slave_raw >= 0` ist exklusiv in unserem Besitz und wird sofort in RAII `OwnedFd` gekapselt.
        let slave_owned = unsafe { OwnedFd::from_raw_fd(slave_raw) };
        let slave_fd_num = slave_owned.as_raw_fd();

        let ws = libc::winsize {
            ws_row: 30,
            ws_col: 100,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `master_fd_num` ist ein offener PTY-Master-FD und `&ws` ein gültiger `libc::winsize`-Zeiger.
        unsafe {
            libc::ioctl(master_fd_num, libc::TIOCSWINSZ as _, &ws);
        }

        // SAFETY: slave_fd für stdin/stdout/stderr duplizieren (OwnedFd schließt bei Fehler automatisch).
        let (fd_in, fd_out, fd_err) = unsafe {
            let f0 = libc::dup(slave_fd_num);
            let f1 = libc::dup(slave_fd_num);
            let f2 = libc::dup(slave_fd_num);
            if f0 < 0 || f1 < 0 || f2 < 0 {
                if f0 >= 0 {
                    libc::close(f0);
                }
                if f1 >= 0 {
                    libc::close(f1);
                }
                if f2 >= 0 {
                    libc::close(f2);
                }
                return Err("dup für PTY-Slave fehlgeschlagen".into());
            }
            (f0, f1, f2)
        };

        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env("TERM", "xterm-256color")
            .env("COLORTERM", "truecolor");
        if let Some(dir) = cwd.filter(|p| p.is_dir()) {
            cmd.current_dir(dir);
        }
        if let Some(p) = enriched_console_path() {
            cmd.env("PATH", p);
        }
        hermes_tools::sanitize_std_child_env_with_passthrough(&mut cmd, env_passthrough);
        // SAFETY: `fd_in`, `fd_out` und `fd_err` sind frisch per `libc::dup` erzeugte exklusive FDs;
        // `Stdio::from_raw_fd` übernimmt jeweils das Eigentum.
        let (stdin_stdio, stdout_stdio, stderr_stdio) = unsafe {
            (
                Stdio::from_raw_fd(fd_in),
                Stdio::from_raw_fd(fd_out),
                Stdio::from_raw_fd(fd_err),
            )
        };
        cmd.stdin(stdin_stdio)
            .stdout(stdout_stdio)
            .stderr(stderr_stdio);

        // SAFETY: setsid + TIOCSCTTY im frisch geforkten Kindprozess vor exec.
        unsafe {
            cmd.pre_exec(move || {
                libc::close(master_fd_num);
                libc::close(slave_fd_num);
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return Err(format!("Shell '{bin}' konnte nicht gestartet werden: {e}"));
            }
        };

        // Parent schließt Slave-FD sofort via Drop, damit EOF beim Shell-Exit sauber am Master ankommt.
        drop(slave_owned);

        let pid = child.id();
        let (out_tx, _rx) = tokio::sync::broadcast::channel(4096);
        let (exit_tx, _rx) = tokio::sync::broadcast::channel(4);
        let exit_code = Arc::new(AtomicI32::new(-1));
        let master = Arc::new(master_owned);

        let session = Arc::new(Self {
            id: uuid::Uuid::new_v4().to_string(),
            profile: profile.to_ascii_lowercase(),
            pid,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
            cwd: cwd.map(|p| p.to_string_lossy().into_owned()),
            chat_session_id,
            exit_code: Arc::clone(&exit_code),
            out_tx,
            exit_tx,
            replay: Mutex::new(Vec::with_capacity(16 * 1024)),
            container_cleanup: Mutex::new(container_cleanup),
            handles: Mutex::new(Some(UnixHandles {
                master: Arc::clone(&master),
                child_pid: pid as libc::pid_t,
            })),
            kill_escalated: AtomicBool::new(false),
        });

        let reader_session = Arc::clone(&session);
        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                let Some(h) = reader_session
                    .handles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                else {
                    break;
                };
                // SAFETY: `h.master` (Arc<OwnedFd>) garantiert gültigen FD über gesamten read-Aufruf.
                let n = unsafe {
                    libc::read(
                        h.master.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }
                let chunk = buf[..n as usize].to_vec();
                reader_session.push_replay(&chunk);
                let _ = reader_session.out_tx.send(chunk);
            }
        });

        let watcher_session = Arc::clone(&session);
        std::thread::spawn(move || {
            let code = match child.wait() {
                Ok(status) => status
                    .code()
                    .or_else(|| status.signal().map(|sig| 128 + sig))
                    .unwrap_or(1),
                Err(_) => 1,
            };
            watcher_session.exit_code.store(code, Ordering::Release);
            if code != 0 {
                watcher_session.trigger_container_cleanup_async();
            }
            let _ = watcher_session.exit_tx.send(code);
        });

        Ok(session)
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Console::ClosePseudoConsole;
            if self.exit_code.load(Ordering::Acquire) < 0 {
                self.kill();
            } else {
                self.trigger_container_cleanup_async();
            }
            if let Some(h) = self.handles.lock().unwrap_or_else(|e| e.into_inner()).take() {
                if self
                    .pc_closed
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                    && h.h_pc != 0
                {
                    // SAFETY: PSEUDOCONSOLE-Handle gehört zu dieser Session.
                    unsafe {
                        ClosePseudoConsole(h.h_pc);
                    }
                }
                // h_process wurde vom Watcher-Thread geschlossen (oder ist noch offen,
                // wenn der Prozess läuft — dann wartet der Watcher weiter auf dem Arc).
                // SAFETY: Handles gehören zu dieser Session.
                unsafe {
                    CloseHandle(h.h_input_write);
                    CloseHandle(h.h_output_read);
                }
            }
        }
        #[cfg(all(unix, not(windows)))]
        {
            if self.exit_code.load(Ordering::Acquire) < 0 {
                self.kill();
            } else {
                self.trigger_container_cleanup_async();
            }
            // OwnedFd schließt master_fd exakt einmal, sobald Reader/Writer ihre Arc-Klone droppen.
            let _ = self.handles.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }
}

// ─────────────── Sicheres Quoting & Sandbox-/CWD-Auflösung ───────────────

fn run_container_rm_sync(engine: &str, cname: &str, retry_once: bool) {
    let run_once = || -> bool {
        let mut cmd = std::process::Command::new(engine);
        cmd.args(["rm", "-f", cname])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        cmd.status().is_ok_and(|s| s.success())
    };
    if !run_once() && retry_once {
        // Audit MEDIUM-2: Early-Kill-Race abfangen, falls `docker run --name` noch startete.
        std::thread::sleep(std::time::Duration::from_millis(450));
        let _ = run_once();
    }
}

#[cfg(windows)]
fn resolve_windows_program_on_path(program: &str) -> Option<std::path::PathBuf> {
    let trimmed = program.trim();
    if trimmed.is_empty() || trimmed.contains(['\\', '/', ':', '\0', '\r', '\n', '"']) {
        return None;
    }
    let has_ext = trimmed.to_ascii_lowercase().ends_with(".exe");
    let candidates: Vec<String> = if has_ext {
        vec![trimmed.to_string()]
    } else {
        vec![format!("{trimmed}.exe"), trimmed.to_string()]
    };
    let path_str = enriched_console_path().or_else(|| std::env::var("PATH").ok())?;
    for dir in std::env::split_paths(&path_str) {
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn is_windows_pipe_mode() -> bool {
    #[cfg(windows)]
    {
        std::env::var("RUSTY_HERMES_PTY_CONPTY").ok().as_deref() != Some("1")
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Windows MSVCRT `CommandLineToArgvW`-konformes Quoting eines einzelnen Arguments.
/// Lehnt NUL sowie CR/LF ab, damit niemals Befehlszeilen- oder Zeilenumbrüche eingeschleust werden.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn quote_windows_cmdline_arg(arg: &str) -> Result<String, String> {
    if arg.contains(['\0', '\r', '\n']) {
        return Err("Ungültiges Steuerzeichen in PTY-Prozessargument".to_string());
    }
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return Ok(arg.to_string());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_windows_cmdline(program: &str, args: &[String]) -> Result<String, String> {
    let prog = program.trim();
    if prog.is_empty() || prog.contains(['\0', '\r', '\n', '"']) {
        return Err("Ungültiger Programmname für PTY-Session".to_string());
    }
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_windows_cmdline_arg(prog)?);
    for a in args {
        parts.push(quote_windows_cmdline_arg(a)?);
    }
    Ok(parts.join(" "))
}

fn sanitize_chat_session_id(raw: Option<&str>) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
    {
        return None;
    }
    if hermes_agent::is_external_protocol_or_platform_session(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

fn validate_safe_host_dir(
    raw: &str,
    guardrails: &hermes_tools::GuardrailConfig,
) -> Option<std::path::PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let p = std::path::PathBuf::from(trimmed);
    // Audit Round-3 Issue #2: Auch gemischte Windows-UNC-/NT-Device-Pfade (`\/host\share`,
    // `/\host/share`, `/??/...`, `//./...`) zwingend VOR `canonical_or_normalized` & `p.is_dir()` ablehnen.
    if crate::is_unsafe_unc_or_device_path(&p)
        || hermes_tools::GuardrailConfig::is_unc_or_nt_device_path(trimmed)
    {
        return None;
    }
    let canon = hermes_tools::GuardrailConfig::canonical_or_normalized(trimmed);
    if crate::is_unsafe_unc_or_device_path(std::path::Path::new(&canon))
        || hermes_tools::GuardrailConfig::is_unc_or_nt_device_path(&canon)
    {
        return None;
    }
    if guardrails.path_blocked(trimmed) || guardrails.path_blocked(&canon) {
        return None;
    }
    if p.is_dir() { Some(p) } else { None }
}

fn resolve_pty_start_cwd(
    db_cur: &hermes_state::StateDb,
    configs: &HashMap<String, String>,
    chat_session_id: Option<&str>,
    requested_cwd: Option<&str>,
) -> Option<std::path::PathBuf> {
    let guardrails = hermes_tools::GuardrailConfig::from_configs(configs);
    if let Some(req) = requested_cwd
        && let Some(dir) = validate_safe_host_dir(req, &guardrails)
    {
        return Some(dir);
    }
    if let Some(sid) = chat_session_id
        && let Ok(Some(sess_cwd)) = db_cur.get_session_cwd(sid)
        && let Some(dir) = validate_safe_host_dir(&sess_cwd, &guardrails)
    {
        return Some(dir);
    }
    if let Some(global_cwd) = configs.get("terminal.cwd")
        && let Some(dir) = validate_safe_host_dir(global_cwd, &guardrails)
    {
        return Some(dir);
    }
    None
}

fn resolve_sandbox_shell_spec(
    db_cur: &hermes_state::StateDb,
    configs: &HashMap<String, String>,
    chat_session_id: Option<&str>,
    allocate_tty: bool,
) -> Result<(hermes_tools::sandbox::InteractiveSandboxShellSpec, Option<String>), String> {
    // Fail-Closed: explizit gesetztes ungültiges sandbox_image hart ablehnen statt stillem Fallback.
    if let Some(raw_img) = configs
        .get("permissions.sandbox_image")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let backend_raw = configs
            .get("permissions.sandbox_backend")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(backend_raw.as_str(), "docker" | "podman") {
            hermes_tools::sandbox::validate_container_image(raw_img)?;
        }
    }
    let backend = hermes_tools::sandbox::SandboxBackend::from_configs(configs);
    if let hermes_tools::sandbox::SandboxBackend::Docker(ref img)
    | hermes_tools::sandbox::SandboxBackend::Podman(ref img) = backend
    {
        let engine = if matches!(backend, hermes_tools::sandbox::SandboxBackend::Docker(_)) {
            "docker"
        } else {
            "podman"
        };
        hermes_tools::sandbox::resolve_container_engine(engine)?;
        if hermes_tools::sandbox::probe_container_image_present(engine, img) == Some(false) {
            return Err(format!(
                "Sandbox-Image '{img}' ist lokal noch nicht vorhanden. Baue & aktiviere es z. B. via `rusty_hermes sandbox build-image --activate`."
            ));
        }
    }

    let prof = db_cur.profile_name();
    let guardrails = hermes_tools::GuardrailConfig::from_configs(configs);
    // Audit HIGH-2 + Round-2 Finding 1 (Fail-Closed): Sowohl `session_cwd`/`terminal.cwd` als auch
    // der `current_dir()`-Fallback werden strikt gegen `blocked_paths`, UNC/Device-Pfade und breite
    // Host-Wurzeln (roh + kanonisiert) geprüft; bei fehlendem gültigem Verzeichnis harter Abbruch
    // statt `None`-Fallback auf ungeprüftes `current_dir()` in `sandbox.rs`.
    let is_safe_sandbox_workspace = |d: &std::path::Path| -> bool {
        let s = d.to_string_lossy();
        let canon = hermes_tools::GuardrailConfig::canonical_or_normalized(&s);
        !hermes_tools::GuardrailConfig::is_broad_forbidden_workspace_root(&s)
            && !hermes_tools::GuardrailConfig::is_broad_forbidden_workspace_root(&canon)
    };
    let start_dir = resolve_pty_start_cwd(db_cur, configs, chat_session_id, None)
        .filter(|d| is_safe_sandbox_workspace(d))
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .and_then(|d| validate_safe_host_dir(&d.to_string_lossy(), &guardrails))
                .filter(|d| is_safe_sandbox_workspace(d))
        })
        .ok_or_else(|| {
            "Sandbox-Shell erfordert ein gültiges, nicht gesperrtes Arbeitsverzeichnis (Fail-Closed: bitte Projektordner im Chat oder in den Einstellungen wählen)."
                .to_string()
        })?;
    let project_dir_str = Some(start_dir.to_string_lossy().into_owned());

    let mut limits = hermes_tools::sandbox::SandboxLimits::from_configs(configs)
        .with_working_dir(project_dir_str.as_deref())
        .with_skills_dir(hermes_tools::GuardrailConfig::primary_skills_dir());

    if let Some(sid) = chat_session_id {
        // Audit HIGH-2: Nur für tatsächlich in SQLite existierende Desktop-Sessions
        // `/sandbox` anlegen/mounten und Fehler bei `ensure_session_sandbox_dir` fail-closed melden.
        if db_cur.get_session_summary(sid).ok().flatten().is_some() {
            let sb_dir = hermes_tools::GuardrailConfig::ensure_session_sandbox_dir(&prof, sid)?;
            limits = limits.with_session_sandbox_dir(Some(sb_dir));
            let att_dir = hermes_tools::GuardrailConfig::session_attachment_dir(&prof, sid);
            if std::fs::symlink_metadata(&att_dir)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                limits = limits.with_session_attachments_dir(Some(att_dir));
            }
            // Optionaler Read-Only Eltern-Sandbox-Mount für Subagent-Chats (analog tool_dispatch).
            let mut cur = sid.to_string();
            for _ in 0..4 {
                let Some(psid) = db_cur
                    .get_session_summary(&cur)
                    .ok()
                    .flatten()
                    .and_then(|s| s.parent_session_id)
                    .filter(|p| !p.trim().is_empty() && p != &cur)
                else {
                    break;
                };
                if sanitize_chat_session_id(Some(&psid)).is_none() {
                    break;
                }
                let pdir = hermes_tools::GuardrailConfig::session_sandbox_dir(&prof, &psid);
                if std::fs::symlink_metadata(&pdir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    limits = limits.with_parent_sandbox_dir(Some(pdir));
                    break;
                }
                cur = psid;
            }
        }
    }

    let cname = format!(
        "hermes-pty-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let spec = hermes_tools::sandbox::build_interactive_sandbox_shell_command(
        &backend,
        project_dir_str.as_deref(),
        &limits,
        allocate_tty,
        Some(&cname),
    )?;
    Ok((spec, project_dir_str))
}

// ─────────────── HTTP/WS-Handler ───────────────

#[derive(serde::Deserialize)]
pub struct PtyWsQuery {
    pub profile: Option<String>,
    pub session_id: Option<String>,
    pub chat_session_id: Option<String>,
    pub cwd: Option<String>,
}

/// GET /api/pty/sessions — alle aktiven PTY-Sessions + OS-/Profil-Metadaten.
pub async fn pty_sessions_list(State(state): State<crate::gateway_server::AppState>) -> Json<Value> {
    let configs = state.db.current().get_all_configs().unwrap_or_default();
    let (sandbox_available, sandbox_backend, _) = describe_sandbox_availability(&configs);
    Json(json!({
        "ok": true,
        "os": std::env::consts::OS,
        "backend": if cfg!(windows) { "ConPTY" } else { "PTY" },
        "pipe_mode": is_windows_pipe_mode(),
        "default_profile": default_profile(),
        "profiles": available_profiles_for_configs(&configs),
        "sandbox_available": sandbox_available,
        "sandbox_backend": sandbox_backend,
        "sessions": state.pty_registry.list(),
    }))
}

/// DELETE /api/pty/sessions/{id} — Session beenden + entfernen.
pub async fn pty_session_delete(
    State(state): State<crate::gateway_server::AppState>,
    Path(id): Path<String>,
) -> Json<Value> {
    if state.pty_registry.remove(&id) {
        Json(json!({ "ok": true, "removed": id }))
    } else {
        Json(json!({ "ok": false, "error": format!("PTY-Session '{id}' nicht gefunden") }))
    }
}

/// WS /api/pty/ws — interaktive PTY-Session (xterm.js).
pub async fn pty_ws_handler(
    ws: WebSocketUpgrade,
    Query(q): Query<PtyWsQuery>,
    State(state): State<crate::gateway_server::AppState>,
) -> impl axum::response::IntoResponse {
    ws.on_upgrade(move |socket| handle_pty_socket(socket, q, state))
}

async fn handle_pty_socket(
    mut socket: WebSocket,
    q: PtyWsQuery,
    state: crate::gateway_server::AppState,
) {
    let registry = Arc::clone(&state.pty_registry);
    // Session auflösen oder neu erzeugen.
    let session = match &q.session_id {
        Some(id) => match registry.get(id) {
            Some(s) => s,
            None => {
                let _ = socket.send(WsMessage::Text(json!({ "type": "error", "message": format!("PTY-Session '{id}' nicht gefunden") }).to_string().into())).await;
                return;
            }
        },
        None => {
            let requested_profile = q
                .profile
                .as_deref()
                .unwrap_or(default_profile())
                .trim()
                .to_ascii_lowercase();
            let clean_chat_sid = sanitize_chat_session_id(q.chat_session_id.as_deref());
            let requested_cwd = q.cwd.clone();
            let db_cur = state.db.current();
            let spawn_res = tokio::task::spawn_blocking(move || {
                let configs = db_cur.get_all_configs().unwrap_or_default();
                if requested_profile == "sandbox" {
                    #[cfg(windows)]
                    let allocate_tty =
                        std::env::var("RUSTY_HERMES_PTY_CONPTY").ok().as_deref() == Some("1");
                    #[cfg(not(windows))]
                    let allocate_tty = true;
                    let (spec, _proj_dir) = resolve_sandbox_shell_spec(
                        &db_cur,
                        &configs,
                        clean_chat_sid.as_deref(),
                        allocate_tty,
                    )?;
                    PtySession::spawn_command(
                        "sandbox",
                        &spec.program,
                        &spec.args,
                        None,
                        clean_chat_sid,
                        spec.container_cleanup,
                    )
                } else {
                    let start_cwd = resolve_pty_start_cwd(
                        &db_cur,
                        &configs,
                        clean_chat_sid.as_deref(),
                        requested_cwd.as_deref(),
                    );
                    let env_passthrough = configs
                        .get("terminal.env_passthrough")
                        .map(String::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    PtySession::spawn_in_dir_with_env(
                        &requested_profile,
                        start_cwd.as_deref(),
                        clean_chat_sid,
                        env_passthrough,
                    )
                }
            })
            .await;

            match spawn_res {
                Ok(Ok(s)) => {
                    registry.insert(Arc::clone(&s));
                    s
                }
                Ok(Err(e)) => {
                    let _ = socket
                        .send(WsMessage::Text(
                            json!({ "type": "error", "message": e }).to_string().into(),
                        ))
                        .await;
                    return;
                }
                Err(e) => {
                    let _ = socket
                        .send(WsMessage::Text(
                            json!({ "type": "error", "message": format!("PTY-Spawn fehlgeschlagen: {e}") })
                                .to_string()
                                .into(),
                        ))
                        .await;
                    return;
                }
            }
        }
    };

    // Ready + Scrollback-Replay (bevor Live-Stream beginnt).
    let ready = json!({
        "type": "ready",
        "session_id": session.id,
        "pid": session.pid,
        "profile": session.profile,
        "cwd": session.cwd,
        "chat_session_id": session.chat_session_id,
        "pipe_mode": is_windows_pipe_mode(),
    });
    if socket.send(WsMessage::Text(ready.to_string().into())).await.is_err() {
        return;
    }
    for chunk in session.replay_chunks(64 * 1024) {
        if socket.send(WsMessage::Binary(chunk.into())).await.is_err() {
            return;
        }
    }

    let mut out_rx = session.subscribe_output();
    let mut exit_rx = session.subscribe_exit();

    loop {
        tokio::select! {
            msg = socket.recv() => {
                match msg {
                    Some(Ok(WsMessage::Text(text))) => {
                        // Text-JSON: input / resize / close.
                        if let Ok(v) = serde_json::from_str::<Value>(&text) {
                            match v.get("type").and_then(Value::as_str) {
                                Some("input") => {
                                    let data = v.get("data").and_then(Value::as_str).unwrap_or("").to_string();
                                    let bytes = data.into_bytes();
                                    let s = Arc::clone(&session);
                                    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || s.write_input(&bytes)).await {
                                        let _ = socket.send(WsMessage::Text(json!({ "type": "error", "message": e }).to_string().into())).await;
                                    }
                                }
                                Some("resize") => {
                                    let cols = v.get("cols").and_then(Value::as_u64).unwrap_or(80) as u16;
                                    let rows = v.get("rows").and_then(Value::as_u64).unwrap_or(24) as u16;
                                    // Resize-Fehler ist nicht fatal (Console kann schon weg sein).
                                    let _ = session.resize(cols, rows);
                                }
                                Some("close") => {
                                    registry.remove(&session.id);
                                    let _ = socket.send(WsMessage::Text(json!({ "type": "exit", "code": 0 }).to_string().into())).await;
                                    break;
                                }
                                _ => {} // Unbekannter Typ → ignorieren.
                            }
                        }
                    }
                    Some(Ok(WsMessage::Binary(bytes))) => {
                        // Binary = rohe Eingabe-Bytes (xterm.js-kompatibel).
                        let s = Arc::clone(&session);
                        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || s.write_input(&bytes)).await {
                            let _ = socket.send(WsMessage::Text(json!({ "type": "error", "message": e }).to_string().into())).await;
                        }
                    }
                    Some(Ok(WsMessage::Ping(p))) => {
                        if socket.send(WsMessage::Pong(p)).await.is_err() { break; }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break, // Client getrennt — Session bleibt leben.
                    Some(Err(_)) => break,
                    Some(Ok(_)) => {} // Pong → ignorieren.
                }
            }
            chunk = out_rx.recv() => {
                match chunk {
                    Ok(data) => {
                        if socket.send(WsMessage::Binary(data.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            code = exit_rx.recv() => {
                match code {
                    Ok(code) => {
                        let _ = socket.send(WsMessage::Text(json!({ "type": "exit", "code": code }).to_string().into())).await;
                        break;
                    }
                    Err(_) => continue, // Lagged/Closed → Reader-Thread endet mit Exit.
                }
            }
        }
    }
}

pub fn routes() -> Router<crate::gateway_server::AppState> {
    Router::new()
        .route("/api/pty/sessions", get(pty_sessions_list))
        .route("/api/pty/sessions/{id}", delete(pty_session_delete))
        .route("/api/pty/ws", get(pty_ws_handler))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_session(id: &str) -> Arc<PtySession> {
        let (out_tx, _rx) = tokio::sync::broadcast::channel(16);
        let (exit_tx, _rx2) = tokio::sync::broadcast::channel(4);
        Arc::new(PtySession {
            id: id.into(),
            profile: "cmd".into(),
            pid: 0,
            created_at: 1.0,
            cwd: None,
            chat_session_id: None,
            exit_code: Arc::new(AtomicI32::new(-1)),
            out_tx,
            exit_tx,
            replay: Mutex::new(Vec::new()),
            container_cleanup: Mutex::new(None),
            #[cfg(windows)]
            pipe_line_mode: false,
            #[cfg(windows)]
            pipe_line_buf: Mutex::new(String::new()),
            #[cfg(windows)]
            handles: Mutex::new(None),
            #[cfg(unix)]
            handles: Mutex::new(None),
            #[cfg(windows)]
            pc_closed: AtomicBool::new(false),
            #[cfg(unix)]
            kill_escalated: AtomicBool::new(false),
        })
    }

    #[test]
    fn windows_cmdline_quoting_and_control_char_rejection() {
        assert_eq!(quote_windows_cmdline_arg("docker").unwrap(), "docker");
        assert_eq!(
            quote_windows_cmdline_arg(r"C:\My Projects\app:/workspace:ro").unwrap(),
            r#""C:\My Projects\app:/workspace:ro""#
        );
        assert_eq!(
            quote_windows_cmdline_arg(r#"a"b\c\"#).unwrap(),
            r#""a\"b\c\\""#
        );
        assert!(quote_windows_cmdline_arg("bad\narg").is_err());
        assert!(quote_windows_cmdline_arg("bad\rarg").is_err());
        assert!(quote_windows_cmdline_arg("bad\0arg").is_err());
        assert!(build_windows_cmdline("doc\"ker", &[]).is_err());
        let line = build_windows_cmdline(
            "docker",
            &[
                "run".to_string(),
                "-v".to_string(),
                r"C:\Users\Test User\proj:/workspace:ro".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(
            line,
            r#"docker run -v "C:\Users\Test User\proj:/workspace:ro""#
        );
    }

    #[test]
    fn sanitize_chat_session_id_rejects_traversal_and_external_protocols() {
        assert_eq!(
            sanitize_chat_session_id(Some("sess-12345_abc")).as_deref(),
            Some("sess-12345_abc")
        );
        for bad in [
            "",
            "   ",
            "../other",
            "a/b",
            r"a\b",
            "telegram:12345",
            "discord:999",
            "webhook:hook1",
            "mcp-server",
            "acp-session-1",
            "teams:abc",
            "bad\nid",
        ] {
            assert!(
                sanitize_chat_session_id(Some(bad)).is_none(),
                "must reject {bad:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn pipe_line_mode_normalizes_cr_backspace_and_ctrl_c() {
        let (out_tx, _rx) = tokio::sync::broadcast::channel(16);
        let (exit_tx, _rx2) = tokio::sync::broadcast::channel(4);
        let s = PtySession {
            id: "pipe-test".into(),
            profile: "sandbox".into(),
            pid: 0,
            created_at: 1.0,
            cwd: None,
            chat_session_id: None,
            exit_code: Arc::new(AtomicI32::new(-1)),
            out_tx,
            exit_tx,
            replay: Mutex::new(Vec::new()),
            container_cleanup: Mutex::new(None),
            pipe_line_mode: true,
            pipe_line_buf: Mutex::new(String::new()),
            handles: Mutex::new(None),
            pc_closed: AtomicBool::new(false),
        };
        let (to_pipe1, echo1) = s.process_pipe_line_input(b"lss\x7f\r");
        assert_eq!(to_pipe1, b"ls\n", "CR must normalize to LF after backspace");
        assert_eq!(echo1, b"lss\x08 \x08\r\n");
        let (to_pipe2, echo2) = s.process_pipe_line_input(b"abc\x03echo hi\r\n");
        assert_eq!(to_pipe2, b"echo hi\n", "Ctrl+C must clear buffer and CRLF must not emit CR");
        assert_eq!(echo2, b"abc^C\r\necho hi\r\n");
        let (to_pipe3, _) = s.process_pipe_line_input(b"\x04");
        assert_eq!(to_pipe3, b"exit\n", "Ctrl+D on empty line must cleanly exit shell");
    }

    #[test]
    fn resolve_pty_start_cwd_prefers_session_cwd_and_rejects_blocked_or_unc() {
        let base = std::env::temp_dir().join(format!("hermes-pty-cwd-{}", uuid::Uuid::new_v4().simple()));
        let sess_dir = base.join("chat-proj");
        let glob_dir = base.join("global-proj");
        let blocked_dir = base.join("blocked-dir");
        std::fs::create_dir_all(&sess_dir).unwrap();
        std::fs::create_dir_all(&glob_dir).unwrap();
        std::fs::create_dir_all(&blocked_dir).unwrap();

        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.ensure_session("sess-cwd-1", "test", None).unwrap();
        db.update_session_cwd("sess-cwd-1", &sess_dir.to_string_lossy())
            .unwrap();

        let mut configs = HashMap::new();
        configs.insert("terminal.cwd".to_string(), glob_dir.to_string_lossy().into_owned());
        configs.insert(
            "permissions.blocked_paths".to_string(),
            blocked_dir.to_string_lossy().into_owned(),
        );

        // Session CWD wins over global terminal.cwd
        let got = resolve_pty_start_cwd(&db, &configs, Some("sess-cwd-1"), None).unwrap();
        assert_eq!(got, sess_dir);

        // Blocked requested CWD falls back safely to session CWD
        let got_blocked = resolve_pty_start_cwd(
            &db,
            &configs,
            Some("sess-cwd-1"),
            Some(&blocked_dir.to_string_lossy()),
        )
        .unwrap();
        assert_eq!(got_blocked, sess_dir);

        // Unsafe UNC & mixed-slash Windows UNC/NT-device paths rejected before p.is_dir()
        for bad_unc in [
            r"\\evil\share\dir",
            r"\/evil\share\dir",
            r"/\evil/share/dir",
            r"/??/C:/Windows",
            r"//./pipe/foo",
        ] {
            let got_unc = resolve_pty_start_cwd(&db, &configs, None, Some(bad_unc)).unwrap();
            assert_eq!(got_unc, glob_dir, "must reject unsafe UNC/device path: {bad_unc}");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn profile_command_maps_known_profiles() {
        #[cfg(windows)]
        {
            assert_eq!(profile_command("powershell"), Some("powershell.exe -NoLogo"));
            assert_eq!(profile_command("CMD"), Some("cmd.exe"));
            assert_eq!(profile_command("pwsh"), Some("pwsh.exe"));
            assert_eq!(profile_command("bash"), None);
        }
        #[cfg(unix)]
        {
            assert_eq!(profile_command("bash"), Some("/bin/bash -i"));
            assert_eq!(profile_command("sh"), Some("/bin/sh -i"));
            assert_eq!(profile_command("zsh"), Some("zsh -i"));
            assert_eq!(profile_command("powershell"), None);
        }
    }

    #[test]
    fn registry_insert_get_remove() {
        let reg = PtyRegistry::new();
        let s = test_session("test-1");
        reg.insert(Arc::clone(&s));
        assert!(reg.get("test-1").is_some());
        let list = reg.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["id"], "test-1");
        assert!(!list[0]["exited"].as_bool().unwrap());
        assert!(reg.remove("test-1"));
        assert!(!reg.remove("test-1"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn spawn_cmd_session_streams_output() {
        // E2E auf Windows: cmd.exe (Pipe-Modus-Default; ConPTY via RUSTY_HERMES_PTY_CONPTY=1) — "echo hello" muss zurückkommen.
        let s = PtySession::spawn("cmd").expect("cmd-Session");
        std::thread::sleep(std::time::Duration::from_millis(800)); // Prompt bereit.
        let mut rx = s.subscribe_output();
        s.write_input(b"echo hello\r\n").unwrap();
        let mut seen = String::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        // Deadline ZWINGEND: broadcast-recv() ohne Timeout-Slicing würde ewig blockieren,
        // wenn kein Output ankommt (Deadline-Check im Loop-Header wäre sonst unerreichbar).
        while !seen.contains("hello") {
            if std::time::Instant::now() >= deadline {
                break;
            }
            match tokio::time::timeout(std::time::Duration::from_millis(250), rx.recv()).await {
                Ok(Ok(chunk)) => seen.push_str(&String::from_utf8_lossy(&chunk)),
                Ok(Err(_)) => break, // Channel getrennt (Reader-Thread beendet).
                Err(_) => continue,  // Timeout-Slice → Deadline prüfen.
            }
        }
        assert!(seen.contains("hello"), "Output fehlte: {seen:?}");
        s.kill();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn spawn_cmd_session_respects_start_cwd() {
        let dir = std::env::temp_dir().join(format!("hermes-pty-startcwd-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = PtySession::spawn_in_dir("cmd", Some(&dir), Some("sess-test-cwd".into()))
            .expect("cmd-Session mit CWD");
        assert_eq!(s.chat_session_id.as_deref(), Some("sess-test-cwd"));
        assert_eq!(s.cwd.as_deref(), Some(dir.to_string_lossy().as_ref()));
        std::thread::sleep(std::time::Duration::from_millis(600));
        let mut rx = s.subscribe_output();
        s.write_input(b"cd\r\n").unwrap();
        let mut seen = String::new();
        let needle = dir.file_name().unwrap().to_string_lossy().to_ascii_lowercase();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
        while !seen.to_ascii_lowercase().contains(&needle) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            match tokio::time::timeout(std::time::Duration::from_millis(250), rx.recv()).await {
                Ok(Ok(chunk)) => seen.push_str(&String::from_utf8_lossy(&chunk)),
                Ok(Err(_)) => break,
                Err(_) => continue,
            }
        }
        s.kill();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            seen.to_ascii_lowercase().contains(&needle),
            "cmd-Session startete nicht im Ziel-CWD '{needle}': {seen:?}"
        );
    }

    #[test]
    fn replay_buffer_caps_and_chunks() {
        let s = test_session("replay");
        s.push_replay(&vec![0x41u8; REPLAY_CAP_BYTES + 1024]);
        let chunks = s.replay_chunks(1024);
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        assert_eq!(total, REPLAY_CAP_BYTES, "Puffer muss auf Cap gekappt sein");
        assert!(!chunks.is_empty());
    }

    #[test]
    fn write_input_without_handles_is_honest_error() {
        let s = test_session("no-handles");
        #[cfg(windows)]
        {
            assert!(s.write_input(b"x").is_err());
            assert!(s.resize(80, 24).is_err());
        }
        #[cfg(not(windows))]
        {
            assert!(s.write_input(b"x").is_err());
            assert!(s.resize(80, 24).is_err());
        }
    }

    #[cfg(all(unix, not(windows)))]
    #[tokio::test]
    async fn unix_pty_kill_escalates_to_sigkill_and_reports_exit_code_137() {
        // Real POSIX PTY trapping SIGHUP and SIGTERM so only SIGKILL can terminate it.
        let s = PtySession::spawn_unix_command(
            "sh",
            "/bin/sh",
            &["-c", "trap '' TERM HUP; echo pty_trap_ready; sleep 30"],
        )
        .expect("unix pty spawn");
        let mut out_rx = s.subscribe_output();
        let mut exit_rx = s.subscribe_exit();

        // Wait until shell confirms traps are armed
        let mut seen = String::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !seen.contains("pty_trap_ready") && std::time::Instant::now() < deadline {
            if let Ok(Ok(chunk)) =
                tokio::time::timeout(std::time::Duration::from_millis(100), out_rx.recv()).await
            {
                seen.push_str(&String::from_utf8_lossy(&chunk));
            }
            if s.replay_chunks(4096)
                .into_iter()
                .any(|c| String::from_utf8_lossy(&c).contains("pty_trap_ready"))
            {
                break;
            }
        }

        s.kill();
        let code = tokio::time::timeout(std::time::Duration::from_secs(5), exit_rx.recv())
            .await
            .expect("SIGKILL escalation must terminate trapped shell within 5s")
            .expect("exit channel value");
        assert_eq!(
            code,
            128 + libc::SIGKILL,
            "Signal kill must report 128 + SIGKILL (137), never 0"
        );
        assert_eq!(s.exit_code(), Some(128 + libc::SIGKILL));
    }

    #[cfg(all(unix, not(windows)))]
    #[tokio::test]
    async fn unix_pty_concurrent_io_resize_and_drop_is_fd_race_free() {
        let s = PtySession::spawn("sh").expect("sh session");
        let mut exit_rx = s.subscribe_exit();
        let s1 = Arc::clone(&s);
        let s2 = Arc::clone(&s);
        let t1 = std::thread::spawn(move || {
            for _ in 0..40 {
                let _ = s1.write_input(b"echo ok\n");
                let _ = s1.resize(90, 30);
            }
        });
        let t2 = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            s2.kill();
        });
        assert!(t1.join().is_ok(), "concurrent I/O+resize thread must not panic");
        assert!(t2.join().is_ok(), "concurrent kill thread must not panic");
        if s.exit_code().is_none() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), exit_rx.recv()).await;
        }
        assert!(
            s.exit_code().is_some() || s.write_input(b"echo after\n").is_err(),
            "killed PTY session must be closed or report an exit code"
        );
        drop(s);
    }
}
