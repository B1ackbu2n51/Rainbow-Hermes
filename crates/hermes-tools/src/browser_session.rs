//! WP-1.3b (run B): minimal headless-Chrome session layer for the browser tool suite.
//!
//! This is deliberately a MINIMAL session layer compared to upstream's full supervisor
//! stack (`tools/browser_supervisor.py` + `browser_session*.py`): it launches one local
//! headless Chrome per session, connects a [`CdpClient`] to the first page target and
//! exposes the small action set the fork's browser tools need (navigate / evaluate /
//! screenshot / click / type). There is no cloud-backend routing, no multi-tab switching,
//! no supervisor registry — those stay upstream concepts out of scope for this run.
//!
//! # Launch sequence
//! 1. Spawn `chrome.exe --headless=new --remote-debugging-port=0 --user-data-dir=<temp>`
//!    (port 0 → the OS picks a free port; Chrome publishes it in `<dir>/DevToolsActivePort`).
//! 2. Poll that file (bounded ~60s) and parse the real debug port.
//! 3. Poll `http://127.0.0.1:<port>/json/list` (plain std HTTP GET, no extra deps) until a
//!    `page` target with a `webSocketDebuggerUrl` appears.
//! 4. Connect [`CdpClient`] to that URL and enable the `Page` domain so spontaneous events
//!    (e.g. `Page.javascriptDialogOpening`) are delivered.
//!
//! # Events / dialogs
//! Spontaneous CDP events accumulate in the client's single-consumer channel. Every command
//! issued through this session first drains already-queued events; dialog-opening events are
//! kept in [`BrowserSession::pending_dialogs`] so `browser_dialog` can answer them later
//! without racing for the event channel.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

static BROWSER_USER_DATA_DIR_OVERRIDE: LazyLock<Mutex<Option<PathBuf>>> =
    LazyLock::new(|| Mutex::new(None));

/// Setzt oder löscht den thread-sicheren In-Memory-Override für das Chrome/Edge User-Data-Dir.
pub fn set_user_data_dir_override(path: Option<PathBuf>) {
    *BROWSER_USER_DATA_DIR_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = path;
}

/// Liest das aktive Browser-User-Data-Dir (In-Memory-Override vor Env-Fallback).
pub fn get_user_data_dir_override() -> Option<PathBuf> {
    if let Some(p) = BROWSER_USER_DATA_DIR_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return Some(p);
    }
    std::env::var("RUSTY_HERMES_BROWSER_USER_DATA_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};

use crate::browser_cdp::{CdpClient, page_enable_params};

/// Bounded wait for Chrome to publish `DevToolsActivePort` after spawn.
pub const LAUNCH_PORT_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounded wait for the first page target on `/json/list`.
pub const LAUNCH_TARGET_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounded wait for a CDP command response (a renderer blocked by a modal JS dialog can leave
/// commands unanswered indefinitely — the browser tools must never hang the agent loop).
pub const CDP_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounded wait for the DevTools WebSocket handshake.
pub const CDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Parses a Chrome `DevToolsActivePort` file body and returns the real debug port.
///
/// The file contains two lines: `<port>\n<ws-path>`. Only the first line matters here;
/// anything else (empty file, non-numeric, out-of-range) is an error so callers can keep
/// polling or fail cleanly.
pub fn parse_devtools_active_port(content: &str) -> Result<u16> {
    let port = content
        .lines()
        .next()
        .context("DevToolsActivePort file is empty")?
        .trim();
    let value: u32 = port
        .parse()
        .with_context(|| format!("invalid DevToolsActivePort port line: {port:?}"))?;
    if value == 0 || value > 65535 {
        return Err(anyhow!("DevToolsActivePort port out of range: {value}"));
    }
    Ok(value as u16)
}

/// Minimal blocking HTTP GET with proper response framing (Content-Length, chunked, or
/// read-to-EOF fallback). Returns the response body.
///
/// Used for Chrome's DevTools JSON endpoints (`/json/list`, `/json/version`) — deliberately
/// std-only so the session layer adds no dependencies. Call from `spawn_blocking` in async
/// code; it blocks on socket I/O with a 5s connect timeout.
pub fn http_get(url: &str) -> Result<String> {
    let without_scheme = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("only http:// URLs are supported, got: {url}"))?;
    let (authority, path) = match without_scheme.split_once('/') {
        Some((a, rest)) => (a.to_string(), format!("/{}", rest)),
        None => (without_scheme.to_string(), "/".to_string()),
    };

    // authority = "host" or "host:port" (default port 80 when absent).
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.to_string()),
        _ => (authority.clone(), "80".to_string()),
    };

    let addr: std::net::SocketAddr = format!("{host}:{port}")
        .parse()
        .with_context(|| format!("HTTP GET {url}: invalid host/port"))?;
    let mut tcp = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .with_context(|| format!("HTTP GET {url}: connect failed"))?;
    // Read timeout: Chrome's DevTools HTTP server answers on the browser main thread — during a
    // loaded startup it can accept the connection and stall. Without this bound, one stalled
    // response hangs read_to_end (and any polling loop around it) forever.
    tcp.set_read_timeout(Some(Duration::from_secs(5)))
        .with_context(|| format!("HTTP GET {url}: set_read_timeout failed"))?;

    use std::io::Write;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        path, authority
    );
    tcp.write_all(request.as_bytes())
        .context("HTTP GET write failed")?;
    tcp.flush().ok();

    let stream = std::io::BufReader::new(tcp);
    const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
    const MAX_HTTP_BODY_BYTES: usize = 32 * 1024 * 1024;
    read_http_response_bounded(url, stream, MAX_HTTP_HEADER_BYTES, MAX_HTTP_BODY_BYTES)
}

pub(crate) fn read_http_response_bounded<R: std::io::Read>(
    url: &str,
    mut stream: R,
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<String> {
    // Read the response with proper HTTP framing. Chrome's DevTools server answers with a
    // Content-Length body but keeps the connection open (it ignores Connection: close), so
    // read_to_end would block forever waiting for an EOF that never comes.
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    // 1) Headers, up to \r\n\r\n, strictly bounded by max_header_bytes.
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            if end > max_header_bytes {
                return Err(anyhow!(
                    "HTTP GET {url}: response headers exceed {max_header_bytes} byte limit"
                ));
            }
            break end;
        }
        if buf.len() > max_header_bytes {
            return Err(anyhow!(
                "HTTP GET {url}: response headers exceed {max_header_bytes} byte limit"
            ));
        }
        let mut tmp = [0u8; 16 * 1024];
        let n = stream
            .read(&mut tmp)
            .with_context(|| format!("HTTP GET {url}: read failed"))?;
        if n == 0 {
            return Err(anyhow!(
                "HTTP GET {url}: connection closed before response headers"
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(anyhow!("HTTP GET {url}: unexpected status: {status_line}"));
    }

    // 2) Body framing: Content-Length (Chrome's DevTools), chunked, or read-to-EOF fallback.
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
                    let parsed_cl: u64 = v
                        .trim()
                        .parse()
                        .with_context(|| format!("HTTP GET {url}: invalid Content-Length {v:?}"))?;
                    if parsed_cl > max_body_bytes as u64 {
                        return Err(anyhow!(
                            "HTTP GET {url}: Content-Length {parsed_cl} exceeds {max_body_bytes} byte limit"
                        ));
                    }
                    content_length = Some(parsed_cl as usize);
                }
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => chunked = true,
                _ => {}
            }
        }
    }

    let mut body: Vec<u8> = buf[header_end..].to_vec();
    if let Some(cl) = content_length {
        loop {
            if body.len() >= cl {
                break;
            }
            let mut tmp = [0u8; 16 * 1024];
            let n = stream
                .read(&mut tmp)
                .with_context(|| format!("HTTP GET {url}: read failed"))?;
            if n == 0 {
                return Err(anyhow!("HTTP GET {url}: connection closed mid-body"));
            }
            if body.len().saturating_add(n) > max_body_bytes.saturating_add(16 * 1024) {
                return Err(anyhow!(
                    "HTTP GET {url}: Content-Length body exceeds {max_body_bytes} byte limit"
                ));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    } else if chunked {
        let mut decoded: Vec<u8> = Vec::new();
        loop {
            // Wait for a complete size line ending with `\n`.
            loop {
                if body.contains(&b'\n') {
                    break;
                }
                let mut tmp = [0u8; 16 * 1024];
                let n = stream
                    .read(&mut tmp)
                    .with_context(|| format!("HTTP GET {url}: read failed"))?;
                if n == 0 {
                    return Err(anyhow!(
                        "HTTP GET {url}: connection closed mid-chunked-body"
                    ));
                }
                body.extend_from_slice(&tmp[..n]);
                if body.len() > max_body_bytes {
                    return Err(anyhow!("HTTP GET {url}: chunked response too large"));
                }
            }
            let line_end = body.iter().position(|&b| b == b'\n').unwrap();
            let size_token = String::from_utf8_lossy(&body[..line_end])
                .trim()
                .split(';')
                .next()
                .unwrap_or("0")
                .to_string();
            let size: usize = usize::from_str_radix(&size_token, 16)
                .with_context(|| format!("HTTP GET {url}: bad chunk size {size_token:?}"))?;
            if size == 0 {
                break;
            }
            if size > max_body_bytes
                || decoded.len().saturating_add(size) > max_body_bytes
            {
                return Err(anyhow!("HTTP GET {url}: chunked body exceeds limit"));
            }
            let data_start = line_end + 1;
            let data_end = data_start
                .checked_add(size)
                .ok_or_else(|| anyhow!("HTTP GET {url}: chunk size overflow"))?;
            let min_need = data_end.saturating_add(1);
            loop {
                if body.len() >= min_need {
                    let has_crlf = body.get(data_end..data_end + 2) == Some(b"\r\n");
                    let has_lf = body.get(data_end) == Some(&b'\n');
                    if has_crlf || has_lf || body.len() >= data_end + 2 {
                        break;
                    }
                }
                let mut tmp = [0u8; 16 * 1024];
                let n = stream
                    .read(&mut tmp)
                    .with_context(|| format!("HTTP GET {url}: read failed"))?;
                if n == 0 {
                    return Err(anyhow!(
                        "HTTP GET {url}: connection closed mid-chunked-body"
                    ));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&body[data_start..data_end]);
            let consume = if body.get(data_end..data_end + 2) == Some(b"\r\n") {
                data_end + 2
            } else if body.get(data_end) == Some(&b'\n') {
                data_end + 1
            } else {
                data_end
            };
            body.drain(..consume);
        }
        return Ok(String::from_utf8_lossy(&decoded).to_string());
    } else {
        // Unframed (HTTP/1.0 style): read to EOF, strictly bounded by max_body_bytes.
        if body.len() > max_body_bytes {
            return Err(anyhow!(
                "HTTP GET {url}: unframed response body exceeds {max_body_bytes} byte limit"
            ));
        }
        loop {
            let mut tmp = [0u8; 16 * 1024];
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if body.len().saturating_add(n) > max_body_bytes {
                        return Err(anyhow!(
                            "HTTP GET {url}: unframed response body exceeds {max_body_bytes} byte limit"
                        ));
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                Err(e) => return Err(anyhow!("HTTP GET {url}: read failed: {e}")),
            }
        }
    }
    Ok(String::from_utf8_lossy(&body).to_string())
}

/// Resolves the Chrome executable path.
///
/// Order: env `RUSTY_HERMES_CHROME_PATH` (test/relocation hook) → standard Windows install
/// location → bare `chrome` (PATH lookup at spawn time).
pub fn resolve_chrome_path() -> PathBuf {
    if let Ok(v) = std::env::var("RUSTY_HERMES_CHROME_PATH")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v.trim());
    }
    const WINDOWS_DEFAULT: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let default = PathBuf::from(WINDOWS_DEFAULT);
    if default.exists() {
        return default;
    }
    PathBuf::from("chrome")
}

/// Launch configuration for a [`BrowserSession`].
#[derive(Debug, Clone, Default)]
pub struct BrowserSessionConfig {
    /// Explicit Chrome executable (None → [`resolve_chrome_path`]).
    pub chrome_path: Option<PathBuf>,
}

/// A native JS dialog captured from `Page.javascriptDialogOpening`.
#[derive(Debug, Clone)]
pub struct PendingDialog {
    /// Stable id assigned by the session (upstream lists candidate ids on ambiguity).
    pub id: String,
    /// Dialog message text.
    pub message: String,
    /// `"alert"` | `"confirm"` | `"prompt"` | `"beforeunload"`.
    pub dialog_type: String,
}

struct Launched {
    client: CdpClient,
    tab_id: String,
    chrome_pid: u32,
    child: Option<Child>,
    user_data_dir: PathBuf,
    /// WP-8.2b: True wenn `user_data_dir` eine externe (Real-Profile-Snapshot-)Dir ist —
    /// dann wird sie beim Close/Drop NICHT gelöscht.
    persistent_user_data_dir: bool,
    debug_port: u16,
}

impl Drop for Launched {
    fn drop(&mut self) {
        // Safety net: if the session is dropped without an explicit close(), still kill the
        // browser process tree so no orphaned chrome.exe survives.
        if self.chrome_pid > 0 {
            Self::kill_tree(self.chrome_pid);
        }
        if !self.persistent_user_data_dir && !self.user_data_dir.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.user_data_dir);
        }
    }
}

impl Launched {
    /// Kills the Chrome process tree (parent + children). Best effort, never panics.
    fn kill_tree(pid: u32) {
        #[cfg(windows)]
        {
            // Synchronous /T (tree) kill: must complete BEFORE we reap the direct child,
            // otherwise taskkill races our own kill() and orphans gpu/renderer/crashpad children.
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .output();
        }
        #[cfg(not(windows))]
        {
            // Best effort: kill the parent; children of a dead Chrome usually exit too.
            unsafe {
                libc_kill(pid);
            }
        }
    }

    fn reap(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill(); // no-op when taskkill already removed it
            let _ = child.wait();
        }
        self.child = None;
    }
}

#[cfg(not(windows))]
unsafe fn libc_kill(pid: u32) {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return;
    };
    if pid_i32 <= 0 {
        return;
    }
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: `pid_i32` is validated to fit in `i32` and be strictly positive (`> 0`), preventing
    // negative wraparound (`kill(-1, SIGKILL)` / process-group broadcast) or `0`.
    let _ = unsafe { kill(pid_i32, 9) }; // SIGKILL
}

/// One headless-Chrome session (lazy launch on first use).
///
/// Not `Clone`; sessions live in the tool layer's registry keyed by session id. All methods
/// that touch CDP take `&mut self` and must be awaited sequentially per session.
pub struct BrowserSession {
    pub id: String,
    config: BrowserSessionConfig,
    state: Option<Launched>,
    dialogs: Vec<PendingDialog>,
    dialog_seq: u64,
    cloud_provider: Option<String>,
    cloud_session_id: Option<String>,
}

impl std::fmt::Debug for BrowserSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSession")
            .field("id", &self.id)
            .field("launched", &self.state.is_some())
            .field("pending_dialogs", &self.dialogs.len())
            .field("cloud_provider", &self.cloud_provider)
            .field("cloud_session_id", &self.cloud_session_id)
            .finish()
    }
}

impl BrowserSession {
    /// Creates an un-launched session (lazy launch on first action).
    pub fn new(id: impl Into<String>) -> Self {
        Self::with_config(id, BrowserSessionConfig::default())
    }

    /// Creates an un-launched session with explicit launch configuration.
    pub fn with_config(id: impl Into<String>, config: BrowserSessionConfig) -> Self {
        Self {
            id: id.into(),
            config,
            state: None,
            dialogs: Vec::new(),
            dialog_seq: 0,
            cloud_provider: None,
            cloud_session_id: None,
        }
    }

    /// True when Chrome is running and the CDP connection is established.
    pub fn is_launched(&self) -> bool {
        self.state.is_some()
    }

    /// Active cloud browser provider name, if attached to a remote/cloud browser session.
    pub fn cloud_provider(&self) -> Option<&str> {
        self.cloud_provider.as_deref()
    }

    /// Active cloud browser provider session ID, if created via `cloud_browser`.
    pub fn cloud_session_id(&self) -> Option<&str> {
        self.cloud_session_id.as_deref()
    }

    /// The active tab (target) id of the launched session, if any.
    pub fn tab_id(&self) -> Option<&str> {
        self.state.as_ref().map(|s| s.tab_id.as_str())
    }

    /// Debug port of the running Chrome instance, if launched.
    pub fn debug_port(&self) -> Option<u16> {
        self.state.as_ref().map(|s| s.debug_port)
    }

    /// User-data-dir of the running Chrome instance (unique per launch), if launched.
    pub fn user_data_dir(&self) -> Option<&Path> {
        self.state.as_ref().map(|s| s.user_data_dir.as_path())
    }

    /// Launches headless Chrome and connects CDP. Idempotent: a second call on an already
    /// launched session is a no-op `Ok`.
    pub async fn launch(&mut self) -> Result<()> {
        if self.state.is_some() {
            return Ok(());
        }

        let chrome = self
            .config
            .chrome_path
            .clone()
            .unwrap_or_else(resolve_chrome_path);
        // WP-8.2b: Real-Profile-Snapshot-Override — bevorzugt thread-sicheren In-Memory-Override,
        // Fallback auf Env `RUSTY_HERMES_BROWSER_USER_DATA_DIR` (kein Multi-Thread `set_var` UB).
        let persistent_user_data_dir = get_user_data_dir_override()
            .filter(|p| p.is_dir());
        let uses_persistent_profile = persistent_user_data_dir.is_some();
        let user_data_dir = match persistent_user_data_dir {
            Some(p) => p,
            None => {
                let dir = std::env::temp_dir().join(format!("hermes-browser-{}", uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&dir).with_context(|| {
                    format!(
                        "failed to create browser user-data-dir {}",
                        dir.display()
                    )
                })?;
                dir
            }
        };
        // Drop-guard ensures cancelling the launch future mid-flight kills the orphaned Chrome
        // process tree and removes any temporary user-data-dir (never touching persistent profiles).
        struct LaunchChildGuard {
            pid: u32,
            child: Option<Child>,
            user_data_dir: PathBuf,
            persistent: bool,
            armed: bool,
        }
        impl LaunchChildGuard {
            fn disarm(mut self) -> Option<Child> {
                self.armed = false;
                self.child.take()
            }
        }
        impl Drop for LaunchChildGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                Launched::kill_tree(self.pid);
                if let Some(mut c) = self.child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                if !self.persistent && !self.user_data_dir.as_os_str().is_empty() {
                    let _ = std::fs::remove_dir_all(&self.user_data_dir);
                }
            }
        }

        let child = Command::new(&chrome)
            .arg("--headless=new")
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", user_data_dir.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--window-size=1280,720")
            .arg("about:blank")
            .spawn()
            .with_context(|| format!("failed to launch Chrome at {}", chrome.display()))?;
        let pid = child.id();
        let launch_guard = LaunchChildGuard {
            pid,
            child: Some(child),
            user_data_dir: user_data_dir.clone(),
            persistent: uses_persistent_profile,
            armed: true,
        };

        // 1) Wait for DevToolsActivePort (bounded).
        let port_file = user_data_dir.join("DevToolsActivePort");
        let deadline = Instant::now() + LAUNCH_PORT_TIMEOUT;
        let mut port: Option<u16> = None;
        while port.is_none() {
            if let Ok(content) = std::fs::read_to_string(&port_file)
                && let Ok(p) = parse_devtools_active_port(&content)
            {
                port = Some(p);
            }
            if port.is_none() && Instant::now() > deadline {
                return Err(anyhow!(
                    "Chrome (pid {pid}) did not publish DevToolsActivePort within {}s",
                    LAUNCH_PORT_TIMEOUT.as_secs()
                ));
            }
            if port.is_none() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        let debug_port = port.expect("port resolved above");
        if std::env::var_os("RUSTY_HERMES_CDP_TRACE").is_some() {
            eprintln!(
                "[cdp-trace] launch[{}]: DevToolsActivePort published, debug port {}",
                self.id, debug_port
            );
        }

        // 2) Poll /json/list for the first page target (bounded).
        let list_url = format!("http://127.0.0.1:{debug_port}/json/list");
        let deadline = Instant::now() + LAUNCH_TARGET_TIMEOUT;
        let mut target: Option<(String, String)> = None; // (targetId, webSocketDebuggerUrl)
        while target.is_none() {
            let url = list_url.clone(); // owned by the blocking task (closure must not borrow locals)
            match tokio::task::spawn_blocking(move || http_get(&url)).await {
                Ok(Ok(body)) => {
                    if let Ok(targets) = serde_json::from_str::<Vec<Value>>(&body) {
                        for t in &targets {
                            if t.get("type").and_then(Value::as_str) == Some("page")
                                && t.get("webSocketDebuggerUrl")
                                    .and_then(Value::as_str)
                                    .is_some()
                            {
                                target = Some((
                                    t.get("id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    t.get("webSocketDebuggerUrl")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_string(),
                                ));
                                break;
                            }
                        }
                    }
                }
                Ok(Err(_)) => {} // endpoint not ready yet — keep polling
                Err(_) => {
                    return Err(anyhow!("HTTP poll task for /json/list failed"));
                }
            }
            if target.is_none() && Instant::now() > deadline {
                return Err(anyhow!(
                    "no page target appeared on {list_url} within {}s",
                    LAUNCH_TARGET_TIMEOUT.as_secs()
                ));
            }
            if target.is_none() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        let (tab_id, ws_url) = target.expect("target resolved above");
        if std::env::var_os("RUSTY_HERMES_CDP_TRACE").is_some() {
            eprintln!(
                "[cdp-trace] launch[{}]: page target found: {} ({})",
                self.id, tab_id, ws_url
            );
        }

        // 3) Connect CDP and enable the Page domain (dialog events need it). Bounded: a wedged
        // DevTools endpoint must not stall the launch forever.
        let mut client =
            match tokio::time::timeout(CDP_CONNECT_TIMEOUT, CdpClient::connect(&ws_url)).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    return Err(e.context("CDP connect to page target failed"));
                }
                Err(_) => {
                    return Err(anyhow!(
                        "CDP WebSocket handshake to {} timed out after {}s",
                        ws_url,
                        CDP_CONNECT_TIMEOUT.as_secs()
                    ));
                }
            };
        if let Err(e) = client
            .send_command("Page.enable", page_enable_params())
            .await
        {
            return Err(e.context("Page.enable failed after CDP connect"));
        }

        let child = launch_guard.disarm();
        self.state = Some(Launched {
            client,
            tab_id,
            chrome_pid: pid,
            child,
            user_data_dir,
            persistent_user_data_dir: uses_persistent_profile,
            debug_port,
        });
        Ok(())
    }

    /// Attaches an existing [`BrowserSession`] to a remote CDP WebSocket URL (Cloud Browser / remote Chromium),
    /// rejecting private/loopback/metadata targets by default (`allow_private = false`).
    pub async fn connect_remote_cdp(&mut self, ws_url: &str) -> Result<()> {
        self.connect_remote_cdp_with_allow_private(ws_url, false)
            .await
    }

    /// Attaches an existing [`BrowserSession`] to a remote CDP WebSocket URL with explicit `allow_private` policy.
    pub async fn connect_remote_cdp_with_allow_private(
        &mut self,
        ws_url: &str,
        allow_private: bool,
    ) -> Result<()> {
        if self.state.is_some() {
            return Ok(());
        }
        let parsed = reqwest::Url::parse(ws_url.trim())
            .with_context(|| format!("Ungültige Remote-CDP-URL: {ws_url}"))?;
        if !matches!(parsed.scheme(), "ws" | "wss") {
            return Err(anyhow!(
                "Remote-CDP-URL muss ws:// oder wss:// verwenden (bekam '{}')",
                parsed.scheme()
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(anyhow!(
                "Remote-CDP-URL mit eingebetteten Zugangsdaten (@) aus SSRF-Gründen blockiert"
            ));
        }
        let host_raw = parsed
            .host_str()
            .ok_or_else(|| anyhow!("Remote-CDP-URL ohne Host: {ws_url}"))?;
        let clean = crate::guardrails::GuardrailConfig::normalize_url_host(host_raw);
        if clean.is_empty() {
            return Err(anyhow!("Remote-CDP-URL ohne Host: {ws_url}"));
        }
        if crate::guardrails::GuardrailConfig::is_metadata_hostname(&clean) {
            return Err(anyhow!("Cloud-Metadata-Ziel '{host_raw}' als Remote-CDP blockiert"));
        }
        if !allow_private
            && (crate::guardrails::GuardrailConfig::is_localhost_hostname(&clean)
                || crate::guardrails::GuardrailConfig::is_local_mdns_hostname(&clean))
        {
            return Err(anyhow!(
                "Lokaler Host '{host_raw}' als Remote-CDP blockiert (SSRF-Schutz)"
            ));
        }
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "wss" { 443 } else { 80 });
        if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
            if crate::guardrails::GuardrailConfig::is_cloud_metadata_ip(ip) {
                return Err(anyhow!("Cloud-Metadata-IP '{ip}' als Remote-CDP blockiert"));
            }
            if !allow_private && crate::guardrails::GuardrailConfig::is_ssrf_blocked_ip(ip) {
                return Err(anyhow!(
                    "Private/Loopback-IP '{ip}' als Remote-CDP blockiert (SSRF-Schutz)"
                ));
            }
        } else {
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((clean.as_str(), port))
                    .await
                    .with_context(|| {
                        format!("DNS-Auflösung für Remote-CDP-Host '{clean}' fehlgeschlagen")
                    })?
                    .collect();
            if addrs.is_empty() {
                return Err(anyhow!(
                    "DNS-Auflösung für Remote-CDP-Host '{clean}' lieferte keine Adressen"
                ));
            }
            for addr in &addrs {
                let ip = addr.ip();
                if crate::guardrails::GuardrailConfig::is_cloud_metadata_ip(ip) {
                    return Err(anyhow!(
                        "Cloud-Metadata-IP '{ip}' via DNS für Remote-CDP '{clean}' blockiert"
                    ));
                }
                if !allow_private && crate::guardrails::GuardrailConfig::is_ssrf_blocked_ip(ip) {
                    return Err(anyhow!(
                        "Private/Loopback-IP '{ip}' via DNS für Remote-CDP '{clean}' blockiert"
                    ));
                }
            }
        }
        let mut client = tokio::time::timeout(CDP_CONNECT_TIMEOUT, CdpClient::connect(ws_url))
            .await
            .map_err(|_| anyhow!("Remote-CDP-Handshake Timeout für {ws_url}"))??;
        let _ = client
            .send_command("Page.enable", page_enable_params())
            .await;
        self.state = Some(Launched {
            client,
            tab_id: "remote".to_string(),
            chrome_pid: 0,
            child: None,
            user_data_dir: PathBuf::new(),
            persistent_user_data_dir: true,
            debug_port: 0,
        });
        Ok(())
    }

    /// Lazy launch on first use (default session lifecycle of the browser tools).
    pub async fn ensure_launched(&mut self) -> Result<()> {
        if !self.is_launched() {
            self.launch().await?;
        }
        Ok(())
    }

    /// Lazy launch honoring config/env backend selection (`local`, `remote_cdp`,
    /// `browserbase`, `browser_use`, `firecrawl`, `cloud`, `auto`).
    pub async fn ensure_launched_with_configs(
        &mut self,
        configs: &std::collections::HashMap<String, String>,
    ) -> Result<()> {
        if self.is_launched() {
            return Ok(());
        }
        let cfg_or_env = |k: &str, ek: &str| -> Option<String> {
            configs
                .get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var(ek)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };
        let allow_private = [
            "browser.allow_private_endpoints",
            "browser.allow_private_urls",
            "security.allow_private_urls",
        ]
        .iter()
        .any(|k| {
            configs
                .get(*k)
                .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        });

        if let Some(remote_ws) = cfg_or_env("browser.remote_cdp_url", "BROWSER_REMOTE_CDP_URL") {
            self.connect_remote_cdp_with_allow_private(&remote_ws, allow_private)
                .await?;
            self.cloud_provider = Some("remote_cdp".to_string());
            self.cloud_session_id = None;
            return Ok(());
        }

        let backend = cfg_or_env("browser.backend", "BROWSER_BACKEND")
            .unwrap_or_default()
            .to_ascii_lowercase();
        match backend.as_str() {
            "browserbase" | "browser_use" | "browseruse" | "firecrawl" | "cloud" => {
                let provider_override = if backend == "cloud" {
                    None
                } else {
                    Some(backend.as_str())
                };
                let cloud_sess =
                    crate::cloud_browser::create_cloud_browser_session(configs, provider_override)
                        .await
                        .map_err(|e| anyhow!(e))?;
                if let Err(cdp_err) = self
                    .connect_remote_cdp_with_allow_private(&cloud_sess.cdp_ws_url, allow_private)
                    .await
                {
                    if let Err(close_err) = crate::cloud_browser::close_cloud_browser_session(
                        &cloud_sess.provider,
                        &cloud_sess.session_id,
                        configs,
                    )
                    .await
                    {
                        tracing::warn!(
                            "ensure_launched_with_configs: Rollback-Close für Cloud-Session ({}/{}) fehlgeschlagen: {}",
                            cloud_sess.provider,
                            cloud_sess.session_id,
                            close_err
                        );
                    }
                    return Err(cdp_err);
                }
                self.cloud_provider = Some(cloud_sess.provider);
                self.cloud_session_id = Some(cloud_sess.session_id);
                Ok(())
            }
            "auto" => match self.launch().await {
                Ok(()) => Ok(()),
                Err(local_err) => {
                    let has_cloud_key =
                        cfg_or_env("BROWSERBASE_API_KEY", "BROWSERBASE_API_KEY").is_some()
                            || cfg_or_env("BROWSER_USE_API_KEY", "BROWSER_USE_API_KEY").is_some()
                            || cfg_or_env("FIRECRAWL_API_KEY", "FIRECRAWL_API_KEY").is_some();
                    if !has_cloud_key {
                        return Err(local_err);
                    }
                    let cloud_sess =
                        crate::cloud_browser::create_cloud_browser_session(configs, None)
                            .await
                            .map_err(|cloud_err| {
                                anyhow!(
                                    "Lokaler Chrome fehlgeschlagen ({local_err}); Cloud-Browser-Fallback ebenfalls fehlgeschlagen: {cloud_err}"
                                )
                            })?;
                    if let Err(cdp_err) = self
                        .connect_remote_cdp_with_allow_private(
                            &cloud_sess.cdp_ws_url,
                            allow_private,
                        )
                        .await
                    {
                        if let Err(close_err) = crate::cloud_browser::close_cloud_browser_session(
                            &cloud_sess.provider,
                            &cloud_sess.session_id,
                            configs,
                        )
                        .await
                        {
                            tracing::warn!(
                                "ensure_launched_with_configs[auto]: Rollback-Close für Cloud-Session ({}/{}) fehlgeschlagen: {}",
                                cloud_sess.provider,
                                cloud_sess.session_id,
                                close_err
                            );
                        }
                        return Err(cdp_err);
                    }
                    self.cloud_provider = Some(cloud_sess.provider);
                    self.cloud_session_id = Some(cloud_sess.session_id);
                    Ok(())
                }
            },
            "" | "local" => self.launch().await,
            other => Err(anyhow!(
                "Unbekanntes browser.backend '{other}' (erlaubt: local, auto, cloud, browserbase, browser_use, firecrawl)"
            )),
        }
    }

    /// Drains already-queued spontaneous CDP events. `Page.javascriptDialogOpening` events
    /// are kept in [`Self::pending_dialogs`]; everything else is dropped (debug-logged).
    /// Returns the number of events consumed.
    pub fn drain_events(&mut self) -> usize {
        let Some(launched) = self.state.as_mut() else {
            return 0;
        };
        let mut count = 0;
        while let Some(event) = launched.client.try_next_event() {
            count += 1;
            if event.method == "Page.javascriptDialogOpening" {
                self.dialog_seq += 1;
                self.dialogs.push(PendingDialog {
                    id: format!("dlg-{}", self.dialog_seq),
                    message: event
                        .params
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    dialog_type: event
                        .params
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("alert")
                        .to_string(),
                });
            } else {
                tracing::debug!(
                    "browser_session[{}]: dropping CDP event {}",
                    self.id,
                    event.method
                );
            }
        }
        count
    }

    /// Waits (bounded) for a dialog-opening event to arrive and drain it into the pending
    /// list. Returns true when at least one new pending dialog exists after the wait.
    pub async fn wait_for_dialog(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.pending_dialogs().is_empty() {
                return true;
            }
            let Some(launched) = self.state.as_mut() else {
                return false;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match tokio::time::timeout(remaining, launched.client.next_event()).await {
                Ok(Some(event)) => {
                    if event.method == "Page.javascriptDialogOpening" {
                        self.dialog_seq += 1;
                        self.dialogs.push(PendingDialog {
                            id: format!("dlg-{}", self.dialog_seq),
                            message: event
                                .params
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            dialog_type: event
                                .params
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("alert")
                                .to_string(),
                        });
                    } else {
                        tracing::debug!(
                            "browser_session[{}]: dropping CDP event {}",
                            self.id,
                            event.method
                        );
                    }
                }
                Ok(None) => return false, // connection closed
                Err(_) => return !self.pending_dialogs().is_empty(), // timeout
            }
        }
    }

    /// Queued dialogs awaiting a `browser_dialog` response.
    pub fn pending_dialogs(&self) -> &[PendingDialog] {
        &self.dialogs
    }

    /// Removes the dialog with the given id (after it was answered).
    pub fn remove_dialog(&mut self, id: &str) {
        self.dialogs.retain(|d| d.id != id);
    }

    /// Sends a raw CDP command on the active tab's connection (drains queued events first).
    /// Bounded by [`CDP_COMMAND_TIMEOUT`] — see its docs for why an unbounded await is unsafe.
    pub async fn send_raw(&mut self, method: &str, params: Value) -> Result<Value> {
        if !self.is_launched() {
            return Err(anyhow!("browser session '{}' is not launched", self.id));
        }
        self.drain_events();
        let launched = self.state.as_mut().expect("launched checked above");
        launched
            .client
            .send_command_timeout(method, params, CDP_COMMAND_TIMEOUT)
            .await
    }

    /// Prüft erlaubte Navigations-Schemes (blockt file://, javascript:, chrome:// etc.).
    pub fn validate_navigation_url(url: &str) -> Result<()> {
        let lower = url.trim().to_ascii_lowercase();
        if lower == "about:blank"
            || lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("data:text/")
        {
            Ok(())
        } else {
            Err(anyhow!(
                "Browser-Navigation zu unsicherem URL-Scheme blockiert (nur http/https/about:blank/data:text erlaubt): {url}"
            ))
        }
    }

    /// Navigates the active tab to `url` (Page.navigate). Returns the CDP result object.
    pub async fn navigate(&mut self, url: &str) -> Result<Value> {
        use crate::browser_cdp::page_navigate_params;
        Self::validate_navigation_url(url)?;
        self.ensure_launched().await?;
        self.send_raw("Page.navigate", page_navigate_params(url))
            .await
    }

    /// Evaluates a JS expression in the active tab and returns its value
    /// (`returnByValue` + `awaitPromise`). A JS exception becomes `Err` with the text.
    pub async fn eval_js_value(&mut self, expression: &str) -> Result<Value> {
        use crate::browser_cdp::runtime_evaluate_params;
        let res = self
            .send_raw(
                "Runtime.evaluate",
                runtime_evaluate_params(expression, true, true),
            )
            .await?;
        if let Some(details) = res.get("exceptionDetails") {
            let text = details
                .get("exception")
                .and_then(|e| e.get("description"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    details
                        .get("text")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| details.to_string());
            return Err(anyhow!("JavaScript exception: {text}"));
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Captures a full-page screenshot as PNG bytes.
    pub async fn screenshot(&mut self) -> Result<Vec<u8>> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let res = self
            .send_raw("Page.captureScreenshot", json!({ "format": "png" }))
            .await?;
        let b64 = res
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("screenshot response missing base64 'data' field"))?;
        STANDARD
            .decode(b64)
            .context("failed to decode screenshot base64 payload")
    }

    /// Clicks at viewport coordinates (left button, single click).
    pub async fn click(&mut self, x: f64, y: f64) -> Result<()> {
        let pressed = json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1 });
        let released = json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1 });
        self.send_raw("Input.dispatchMouseEvent", pressed).await?;
        self.send_raw("Input.dispatchMouseEvent", released).await?;
        Ok(())
    }

    /// Types `text` at the current focus (Input.insertText — one command, any characters).
    pub async fn type_text(&mut self, text: &str) -> Result<()> {
        self.send_raw("Input.insertText", json!({ "text": text }))
            .await?;
        Ok(())
    }

    /// Closes the session: WebSocket close frame, kill the Chrome process tree, remove the
    /// temp user-data-dir. Idempotent — closing an un-launched (or already closed) session
    /// is a no-op `Ok`.
    pub fn close(&mut self) -> Result<()> {
        self.cloud_provider = None;
        self.cloud_session_id = None;
        let Some(mut launched) = self.state.take() else {
            return Ok(()); // idempotent: nothing to close
        };
        if let Err(e) = launched.client.close() {
            tracing::debug!(
                "browser_session[{}]: WS close frame failed (best effort): {}",
                self.id,
                e
            );
        }
        if launched.chrome_pid > 0 {
            Launched::kill_tree(launched.chrome_pid);
        }
        launched.reap();
        // Remove temp user-data-dir without blocking a Tokio worker thread with `std::thread::sleep`.
        let dir = launched.user_data_dir.clone();
        let persistent = launched.persistent_user_data_dir;
        if !persistent && !dir.as_os_str().is_empty() && std::fs::remove_dir_all(&dir).is_err() {
            let session_id = self.id.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    for attempt in 0..40 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        let target = dir.clone();
                        match tokio::task::spawn_blocking(move || std::fs::remove_dir_all(&target))
                            .await
                        {
                            Ok(Ok(())) => break,
                            Ok(Err(_)) if attempt < 39 => {}
                            Ok(Err(e)) => tracing::warn!(
                                "browser_session[{}]: user-data-dir cleanup failed: {}",
                                session_id,
                                e
                            ),
                            Err(e) => {
                                tracing::warn!(
                                    "browser_session[{}]: user-data-dir cleanup task failed: {}",
                                    session_id,
                                    e
                                );
                                break;
                            }
                        }
                    }
                });
            } else {
                let _ = std::thread::Builder::new()
                    .name("hermes-browser-cleanup".to_string())
                    .spawn(move || {
                        for attempt in 0..40 {
                            std::thread::sleep(Duration::from_millis(500));
                            match std::fs::remove_dir_all(&dir) {
                                Ok(()) => break,
                                Err(_) if attempt < 39 => {}
                                Err(e) => tracing::warn!(
                                    "browser_session[{}]: user-data-dir cleanup failed: {}",
                                    session_id,
                                    e
                                ),
                            }
                        }
                    });
            }
        }
        Ok(())
    }
}

/// Test helper: true when a Chrome executable is resolvable on this host.
pub fn chrome_available() -> bool {
    let p = resolve_chrome_path();
    if p == Path::new("chrome") {
        // Bare PATH lookup — probe via `where`/`which`.
        #[cfg(windows)]
        {
            return Command::new("where")
                .arg("chrome")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        }
        #[cfg(not(windows))]
        {
            return Command::new("which")
                .arg("chrome")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        }
    }
    p.exists()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn parse_devtools_active_port_valid() {
        assert_eq!(
            parse_devtools_active_port("9515\n/devtools/browser/abc-123").unwrap(),
            9515
        );
        // Tolerant of CRLF and trailing whitespace.
        assert_eq!(
            parse_devtools_active_port("4242\r\n/devtools/browser/x\r\n").unwrap(),
            4242
        );
    }

    #[test]
    fn parse_devtools_active_port_invalid() {
        assert!(parse_devtools_active_port("").is_err());
        assert!(parse_devtools_active_port("\n/devtools/browser/x").is_err());
        assert!(parse_devtools_active_port("not-a-port\n/devtools/browser/x").is_err());
        // 0 and >65535 are out of range.
        assert!(parse_devtools_active_port("0\n/devtools/browser/x").is_err());
        assert!(parse_devtools_active_port("70000\n/devtools/browser/x").is_err());
    }

    #[test]
    fn close_is_idempotent_without_launch() {
        let mut session = BrowserSession::new("unit-close");
        assert!(!session.is_launched());
        assert!(
            session.close().is_ok(),
            "first close on un-launched session must be Ok"
        );
        assert!(
            session.close().is_ok(),
            "second close must also be Ok (idempotent)"
        );
        assert!(!session.is_launched());
    }

    #[tokio::test]
    async fn launch_with_bogus_chrome_path_fails_cleanly() {
        let mut session = BrowserSession::with_config(
            "unit-bogus",
            BrowserSessionConfig {
                chrome_path: Some(PathBuf::from(r"C:\definitely-not-chrome-xyz.exe")),
            },
        );
        let err = tokio::time::timeout(Duration::from_secs(10), session.launch())
            .await
            .expect("launch must not hang")
            .unwrap_err();
        assert!(
            err.to_string().contains("failed to launch Chrome"),
            "got: {err}"
        );
        assert!(!session.is_launched());
    }

    #[tokio::test]
    async fn close_after_launch_is_idempotent_and_kills_process() {
        if !chrome_available() {
            eprintln!("SKIP (no chrome.exe): close_after_launch idempotency E2E");
            return;
        }
        let mut session = BrowserSession::new("unit-close-e2e");
        session
            .launch()
            .await
            .expect("launch must succeed on this host");
        let _pid = {
            let s = session.state.as_ref().expect("launched");
            s.chrome_pid
        };
        assert!(session.close().is_ok());
        assert!(
            !session.is_launched(),
            "close() must clear the launched state"
        );
        assert!(session.close().is_ok(), "second close must be a no-op Ok");

        // The Chrome process tree must be gone: parent pid no longer exists.
        tokio::time::sleep(Duration::from_millis(500)).await;
        #[cfg(windows)]
        {
            let pid = _pid;
            let out = Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                .output()
                .expect("tasklist");
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                !text.contains(&pid.to_string()),
                "chrome pid {pid} still running:\n{text}"
            );
        }
    }

    #[test]
    fn http_get_rejects_non_http() {
        assert!(http_get("ftp://127.0.0.1:1/x").is_err());
    }

    #[tokio::test]
    async fn close_preserves_persistent_dir_on_remote_cdp_session() {
        let persistent_dir = std::env::temp_dir()
            .join(format!("hermes_persist_browser_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&persistent_dir).unwrap();
        let marker = persistent_dir.join("ProfileMarker.txt");
        std::fs::write(&marker, "keep-me").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            use futures_util::{SinkExt, StreamExt};
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(ws) = tokio_tungstenite::accept_async(stream).await
            {
                let (mut tx, mut rx) = ws.split();
                while let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(txt))) = rx.next().await {
                    if let Ok(req) = serde_json::from_str::<Value>(txt.as_ref()) {
                        let id = req["id"].as_u64().unwrap_or(1);
                        let reply = json!({ "id": id, "result": {} }).to_string();
                        let _ = tx.send(tokio_tungstenite::tungstenite::Message::text(reply)).await;
                    }
                }
            }
        });

        let mut sess = BrowserSession::new("remote-test");
        sess.connect_remote_cdp_with_allow_private(&format!("ws://127.0.0.1:{port}"), true)
            .await
            .unwrap();
        // Attach a persistent dir on the Launched state to verify close() never deletes it.
        if let Some(ref mut l) = sess.state {
            l.user_data_dir = persistent_dir.clone();
            l.persistent_user_data_dir = true;
        }
        sess.close().unwrap();
        srv.abort();
        let exists = marker.exists();
        let _ = std::fs::remove_dir_all(&persistent_dir);
        assert!(exists, "persistent user_data_dir must survive close()");
    }

    #[tokio::test]
    async fn connect_remote_cdp_rejects_non_ws_schemes_and_cloud_metadata_ssrf() {
        let mut sess = BrowserSession::new("remote-sec");
        for bad in [
            "http://127.0.0.1:9222/json",
            "https://example.com/cdp",
            "file:///tmp/sock",
            "ws://169.254.169.254/devtools/browser/1",
            "wss://metadata.google.internal/devtools/browser/1",
        ] {
            assert!(
                sess.connect_remote_cdp(bad).await.is_err(),
                "connect_remote_cdp must reject '{bad}'"
            );
            assert!(!sess.is_launched());
        }
    }

    #[test]
    fn validate_navigation_url_blocks_dangerous_schemes_and_http_get_handles_chunked() {
        for bad in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:application/octet-stream;base64,AA==",
            "chrome://settings",
            "about:config",
        ] {
            assert!(
                BrowserSession::validate_navigation_url(bad).is_err(),
                "validate_navigation_url must reject '{bad}'"
            );
        }
        assert!(BrowserSession::validate_navigation_url("data:text/html,%3Ch1%3Eok%3C/h1%3E").is_ok());
        assert!(BrowserSession::validate_navigation_url("https://example.com").is_ok());
        assert!(BrowserSession::validate_navigation_url("http://127.0.0.1:9222").is_ok());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            use std::io::Write;
            let (mut sock, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf);
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Connection: close\r\n",
                "\r\n",
                "5\r\nHello\r\n",
                "6\r\n World\r\n",
                "0\r\n\r\n"
            );
            let _ = sock.write_all(resp.as_bytes());
        });
        let body = http_get(&format!("http://127.0.0.1:{port}/json")).unwrap();
        assert_eq!(body, "Hello World");
        handle.join().unwrap();

        // Bounded header, Content-Length (> u32::MAX too!), and unframed EOF body caps
        let huge_headers = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\nok", "A".repeat(2048));
        assert!(
            read_http_response_bounded("http://test/h", std::io::Cursor::new(huge_headers.into_bytes()), 512, 4096)
                .is_err()
        );
        let huge_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5000000000\r\n\r\nhi";
        assert!(
            read_http_response_bounded("http://test/cl", std::io::Cursor::new(&huge_cl[..]), 512, 4096)
                .is_err()
        );
        let mut huge_eof = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        huge_eof.extend_from_slice(&[b'Z'; 1024]);
        assert!(
            read_http_response_bounded("http://test/eof", std::io::Cursor::new(huge_eof), 512, 256)
                .is_err()
        );
    }

    #[tokio::test]
    async fn connect_remote_cdp_blocks_private_by_default_and_rolls_back_leaked_cloud_session() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut sess = BrowserSession::new("remote-priv-check");
        for bad in [
            "ws://127.0.0.1:9222/devtools/browser/1",
            "ws://localhost.:9222/devtools/browser/1",
            "ws://SUB.LOCALHOST./devtools/browser/1",
            "ws://box.LOCAL./devtools/browser/1",
            "wss://metadata.goog./devtools/browser/1",
            "ws://[fd00:ec2::254]/devtools/browser/1",
            "wss://user:pass@example.com/cdp",
        ] {
            assert!(
                sess.connect_remote_cdp(bad).await.is_err(),
                "default connect_remote_cdp must reject: {bad}"
            );
        }

        // When create_cloud_browser_session succeeds but connect_remote_cdp fails, close_cloud_browser_session must run
        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_port = api_listener.local_addr().unwrap().port();
        let close_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let close_flag = std::sync::Arc::clone(&close_called);
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = api_listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("DELETE /v1/browser/session/fc_leak_1") {
                        close_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        r#"{"success":true}"#
                    } else {
                        // Return a blocked metadata CDP URL so connect_remote_cdp fails immediately
                        r#"{"id":"fc_leak_1","cdpUrl":"ws://169.254.169.254/devtools/browser/bad"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let mut cfgs = std::collections::HashMap::new();
        cfgs.insert("browser.backend".into(), "firecrawl".into());
        cfgs.insert("browser.allow_private_endpoints".into(), "true".into());
        cfgs.insert("FIRECRAWL_API_KEY".into(), "fc-test-k".into());
        cfgs.insert(
            "browser.firecrawl_api_url".into(),
            format!("http://127.0.0.1:{api_port}"),
        );
        let mut leak_sess = BrowserSession::new("cloud-rollback-test");
        assert!(leak_sess.ensure_launched_with_configs(&cfgs).await.is_err());
        assert!(
            close_called.load(std::sync::atomic::Ordering::SeqCst),
            "paid cloud browser session must be closed when connect_remote_cdp fails"
        );
    }
}
