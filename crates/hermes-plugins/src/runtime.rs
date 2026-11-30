//! Python plugin bridge runtime (WP-2.2) — full lifecycle on top of the WP-0.3 spike protocol.
//!
//! Spawns one OS process per plugin running `python/bridge_shim.py` (shipped with this crate),
//! which speaks line-oriented JSON-RPC over stdio and drives ONE upstream Python plugin through
//! its real entry point for all six kind families (general, memory-provider, model-provider,
//! context-engine, image-gen, delegation, platform-adapter). The runtime adds what the spike's
//! [`crate::bridge::BridgeClient`] deliberately left out:
//!
//! - a configurable interpreter path (vendored CPython by default, venvs for plugins with pip deps),
//! - per-call timeouts and structured errors ([`BridgeError`]) instead of plain `anyhow`,
//! - the full method surface (`load` / `call_hook` / `list_tools` / `call_tool` / `capabilities` /
//!   `unload`) mapped onto [`PluginRuntime`],
//! - a [`PluginManager`] that keeps many plugins alive concurrently (one process each, no
//!   cross-talk) and respawns a crashed plugin once by default (configurable).
//!
//! The WP-0.3 spike (`bridge.rs` + `_bridge/bootstrap.py`) is untouched; this module extends
//! alongside it with the richer shim at `python/bridge_shim.py`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

/// Path of the full-lifecycle shim script (shipped with this crate).
pub const SHIM_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/python/bridge_shim.py");

/// Default handshake (load) timeout — heavier than the spike's 10s because real provider
/// plugins import repo-level packages and may load dictionaries on first use.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-call timeout for hook/tool requests (provider tools may do network work).
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Structured bridge errors. Crashes and timeouts are distinct so callers can implement
/// restart policies; plugin-side exceptions arrive as [`BridgeError::PluginError`].
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// The child process died (exit status or closed stdout). Subsequent calls fail fast.
    #[error("bridge process died ({reason})")]
    Crashed { reason: String },
    /// A request exceeded its per-call timeout; the bridge may still be alive but desynced —
    /// treat the runtime as dead and respawn if a restart policy allows it.
    #[error("bridge request '{method}' timed out after {secs}s")]
    Timeout { method: String, secs: u64 },
    /// The plugin raised an exception (or reported a protocol-level failure) for one request;
    /// the bridge keeps serving. `kind` is the RPC method that failed.
    #[error("plugin error [{kind}]: {message}")]
    PluginError { kind: String, message: String },
    /// The named plugin is not running in this manager.
    #[error("plugin '{0}' is not running")]
    NotFound(String),
    /// Wire-format problem (invalid JSON on the bridge stdout).
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Result type for per-call operations on a live runtime.
pub type RuntimeResult<T> = std::result::Result<T, BridgeError>;

/// Configuration for one plugin process. Cloneable so the manager can respawn with identical settings.
#[derive(Debug, Clone)]
pub struct ShimConfig {
    /// Python interpreter to spawn; `None` = vendored CPython (or `RUSTY_HERMES_PYTHON`).
    pub interpreter: Option<PathBuf>,
    /// Plugin directory (package dir for all kinds except platform-adapter).
    pub plugin_dir: PathBuf,
    /// One of the six upstream kind families (`PluginKind::as_str()` values) or `"platform-adapter"`.
    pub kind: String,
    /// Adapter module name for `platform-adapter` (default `"adapter"`).
    pub module_name: Option<String>,
    /// Extra directories appended to the child's sys.path — e.g. the upstream hermes-agent
    /// checkout root so `agent.*`, `tools.*`, `hermes_cli.*` resolve from the live tree.
    pub extra_sys_path: Vec<PathBuf>,
    /// Environment variables set on the child process only (e.g. `HERMES_HOME`).
    pub envs: Vec<(String, String)>,
    /// Timeout for the initial `load` handshake.
    pub handshake_timeout: Duration,
    /// Per-call timeout for hook/tool requests.
    pub call_timeout: Duration,
}

impl ShimConfig {
    /// New config with production defaults (30s handshake / 60s per call).
    pub fn new(plugin_dir: impl Into<PathBuf>, kind: impl Into<String>) -> Self {
        Self {
            interpreter: None,
            plugin_dir: plugin_dir.into(),
            kind: kind.into(),
            module_name: None,
            extra_sys_path: Vec::new(),
            envs: Vec::new(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            call_timeout: DEFAULT_CALL_TIMEOUT,
        }
    }

    /// Set the Python interpreter (e.g. a venv with the plugin's pip dependencies).
    pub fn with_interpreter(mut self, interpreter: impl Into<PathBuf>) -> Self {
        self.interpreter = Some(interpreter.into());
        self
    }

    /// Append an extra sys.path directory for the child process.
    pub fn with_extra_sys_path(mut self, dir: impl Into<PathBuf>) -> Self {
        self.extra_sys_path.push(dir.into());
        self
    }

    /// Set one environment variable on the child process only.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.envs.push((key.into(), value.into()));
        self
    }

    /// Override both timeouts (handshake, per-call).
    pub fn with_timeouts(mut self, handshake: Duration, call: Duration) -> Self {
        self.handshake_timeout = handshake;
        self.call_timeout = call;
        self
    }
}

/// Client for one running bridge-shim process. Not `Clone`; wrap in [`PluginRuntime`] to share.
pub struct ShimClient {
    child: Option<Child>,
    stdin: Option<tokio::process::ChildStdin>,
    reader: tokio::io::BufReader<tokio::process::ChildStdout>,
    next_id: u64,
    info: Value,
    dead_reason: Option<String>,
}

/// Resolved shim path: compile-time `SHIM_PATH`, falling back to installed exe/state locations.
pub fn resolve_shim_path() -> Option<PathBuf> {
    let compile_time = PathBuf::from(SHIM_PATH);
    if compile_time.is_file() {
        return Some(compile_time);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for rel in ["python/bridge_shim.py", "../python/bridge_shim.py", "bridge_shim.py"] {
            let cand = dir.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for env_var in ["RUSTY_HERMES_HOME", "LOCALAPPDATA", "HOME"] {
        if let Ok(base) = std::env::var(env_var) {
            let p = if env_var == "LOCALAPPDATA" {
                PathBuf::from(base).join("rusty-hermes").join("plugins").join("bridge_shim.py")
            } else if env_var == "HOME" {
                PathBuf::from(base).join(".hermes").join("plugins").join("bridge_shim.py")
            } else {
                PathBuf::from(base).join("plugins").join("bridge_shim.py")
            };
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Returns `true` if a host environment variable holds sensitive credentials/config that should not leak to plugins.
pub(crate) fn is_sensitive_plugin_env(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    up == "HERMES_GATEWAY_TOKEN"
        || up == "HERMES_MASTER_KEY"
        || up == "HERMES_SIGNING_KEY"
        || up == "HERMES_KEYSTORE_PATH"
        || up == "DATABASE_URL"
        || up == "GOOGLE_APPLICATION_CREDENTIALS"
        || up.starts_with("AWS_")
        || up.starts_with("AZURE_")
        || up.ends_with("_API_KEY")
        || up.ends_with("_SECRET")
        || up.ends_with("_TOKEN")
        || up.ends_with("_PASSWORD")
        || up.ends_with("_PASS")
        || up.ends_with("_PRIVATE_KEY")
}

/// Strips sensitive host environment variables from plugin subprocesses before explicit plugin `envs` are applied.
pub(crate) fn sanitize_plugin_child_env(cmd: &mut Command) {
    for (k, _) in std::env::vars() {
        if is_sensitive_plugin_env(&k) {
            cmd.env_remove(&k);
        }
    }
}

const MAX_BRIDGE_RESPONSE_LINE_BYTES: usize = 16 * 1024 * 1024;

impl ShimClient {
    /// Spawn the shim process (no handshake yet). The interpreter must exist. `envs` are set on
    /// the child only (e.g. `HERMES_HOME`, provider credentials, a stubbed CLI on `PATH`).
    pub async fn spawn_process(interpreter: &Path, envs: &[(String, String)]) -> Result<Self> {
        let shim = resolve_shim_path()
            .ok_or_else(|| anyhow!("Bridge-Shim fehlt: {}", SHIM_PATH))?;
        let mut cmd = Command::new(interpreter);
        cmd.arg(&shim)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        sanitize_plugin_child_env(&mut cmd);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn Python bridge: {}", interpreter.display()))?;
        let stdin = child.stdin.take().context("bridge stdin not piped")?;
        let stdout = child.stdout.take().context("bridge stdout not piped")?;
        Ok(Self {
            child: Some(child),
            stdin: Some(stdin),
            reader: tokio::io::BufReader::new(stdout),
            next_id: 1,
            info: Value::Null,
            dead_reason: None,
        })
    }

    /// True while the process has not been observed to die (updated on pipe I/O).
    pub fn is_alive(&self) -> bool {
        self.dead_reason.is_none()
    }

    /// The `load` handshake info for the currently loaded plugin.
    pub fn info(&self) -> &Value {
        &self.info
    }

    /// Store the `load` handshake result (called once by [`PluginRuntime::spawn`]).
    pub fn set_info(&mut self, value: Value) {
        self.info = value;
    }

    /// Send one request and wait for its response within `timeout`.
    pub async fn request(
        &mut self,
        method: &str,
        params: &Value,
        timeout: Duration,
    ) -> RuntimeResult<Value> {
        if let Some(reason) = &self.dead_reason {
            return Err(BridgeError::Crashed {
                reason: reason.clone(),
            });
        }
        let id = self.next_id;
        self.next_id += 1;
        let line = format!(
            "{}\n",
            json!({ "id": id, "method": method, "params": params })
        );

        {
            let stdin = match self.stdin.as_mut() {
                Some(stdin) => stdin,
                None => return Err(BridgeError::Protocol("bridge stdin unavailable".into())),
            };
            if let Err(err) = stdin.write_all(line.as_bytes()).await {
                self.mark_dead(&format!("stdin write failed: {err}"));
                return Err(BridgeError::Crashed {
                    reason: format!("stdin write failed: {err}"),
                });
            }
            if let Err(err) = stdin.flush().await {
                self.mark_dead(&format!("stdin flush failed: {err}"));
                return Err(BridgeError::Crashed {
                    reason: format!("stdin flush failed: {err}"),
                });
            }
        }

        match tokio::time::timeout(timeout, self.read_response(id, method)).await {
            Ok(result) => result,
            // A timed-out call desyncs the request/response pairing; mark dead so callers respawn.
            Err(_) => {
                self.mark_dead(&format!("request '{method}' timed out"));
                Err(BridgeError::Timeout {
                    method: method.to_string(),
                    secs: timeout.as_secs(),
                })
            }
        }
    }

    /// Read lines until the response tagged with `expected_id` arrives; stale responses are
    /// skipped. EOF marks the bridge dead (with the child's exit status when available).
    async fn read_response(&mut self, expected_id: u64, method: &str) -> RuntimeResult<Value> {
        loop {
            use tokio::io::AsyncReadExt;
            let mut raw = Vec::new();
            let read_res = (&mut self.reader)
                .take((MAX_BRIDGE_RESPONSE_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut raw)
                .await;
            if raw.len() > MAX_BRIDGE_RESPONSE_LINE_BYTES {
                self.mark_dead("bridge response exceeded 16 MiB line limit");
                return Err(BridgeError::Protocol(
                    "bridge response exceeded 16 MiB line limit".into(),
                ));
            }
            let line = String::from_utf8_lossy(&raw).into_owned();
            match read_res {
                Ok(0) => {
                    // stdout is only closed when the child exits (or detaches); wait briefly for
                    // the real exit status so crashes report it instead of a bare "stdout closed".
                    let mut detail = "stdout closed".to_string();
                    if let Some(child) = self.child.as_mut()
                        && let Ok(Ok(status)) =
                            tokio::time::timeout(Duration::from_secs(2), child.wait()).await
                    {
                        detail = match status.code() {
                            // Normalize across platforms (tokio prints "exit code: N" on Windows).
                            Some(code) => format!("exit status {code}"),
                            None => format!("terminated by signal ({status})"),
                        };
                    } // process somehow lingers — keep "stdout closed"
                    self.mark_dead(&detail);
                    return Err(BridgeError::Crashed { reason: detail });
                }
                Ok(_) => {}
                Err(err) => {
                    self.mark_dead(&format!("stdout read failed: {err}"));
                    return Err(BridgeError::Crashed {
                        reason: format!("stdout read failed: {err}"),
                    });
                }
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(trimmed)
                .map_err(|err| BridgeError::Protocol(format!("bridge sent invalid JSON: {err}")))?;
            if value.get("id").and_then(Value::as_u64) != Some(expected_id) {
                continue; // stale response from a previously timed-out request — skip it
            }
            let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
            if !ok {
                let message = value
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("<keine Fehlermeldung>")
                    .to_string();
                return Err(BridgeError::PluginError {
                    kind: method.to_string(),
                    message,
                });
            }
            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn mark_dead(&mut self, reason: &str) {
        if self.dead_reason.is_none() {
            tracing::warn!(target: "hermes_plugins.runtime", "Bridge-Prozess beendet: {reason}");
            self.dead_reason = Some(reason.to_string());
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

impl Drop for ShimClient {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

/// A running plugin: one OS process speaking the shim protocol. Cheaply cloneable handle; all
/// calls serialize on an internal mutex (one in-flight request per plugin, like upstream's
/// per-provider instance).
#[derive(Clone)]
pub struct PluginRuntime {
    inner: Arc<Mutex<ShimClient>>,
    config: ShimConfig,
}

impl PluginRuntime {
    /// Spawn the process and complete the `load` handshake (imports the plugin for its kind).
    pub async fn spawn(config: &ShimConfig) -> Result<Self> {
        let interpreter = resolve_interpreter(&config.interpreter)?;
        let mut client = ShimClient::spawn_process(&interpreter, &config.envs).await?;

        let params = json!({
            "plugin_dir": config.plugin_dir.to_string_lossy(),
            "kind": config.kind,
            "module_name": config.module_name,
            "extra_sys_path": config.extra_sys_path.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        });
        let info = client
            .request("load", &params, config.handshake_timeout)
            .await
            .map_err(|err| anyhow!(err.to_string()))?;
        client.set_info(info);

        Ok(Self {
            inner: Arc::new(Mutex::new(client)),
            config: config.clone(),
        })
    }

    /// The `load` handshake info (name, hooks/tools/profiles per kind).
    pub async fn info(&self) -> Value {
        self.inner.lock().await.info().clone()
    }

    /// True while the process has not been observed to die.
    pub async fn is_alive(&self) -> bool {
        self.inner.lock().await.is_alive()
    }

    /// Call a registered hook (general plugins) or an instance lifecycle method (provider kinds).
    pub async fn call_hook(&self, name: &str, payload: &Value) -> RuntimeResult<Value> {
        let params = json!({ "name": name, "payload": payload });
        self.request("call_hook", &params).await
    }

    /// List the plugin's tools (registered tool names for general plugins; `get_tool_schemas()`
    /// for memory providers; empty otherwise).
    pub async fn list_tools(&self) -> RuntimeResult<Vec<Value>> {
        let result = self.request("list_tools", &json!({})).await?;
        Ok(result.as_array().cloned().unwrap_or_default())
    }

    /// Call a tool: registered handler (general), `handle_tool_call` (memory providers) or the
    /// named instance method (image-gen / delegation / context-engine).
    pub async fn call_tool(&self, name: &str, args: &Value) -> RuntimeResult<Value> {
        let params = json!({ "name": name, "args": args });
        self.request("call_tool", &params).await
    }

    /// The `capabilities` surface: load info + python version, plugin dir and kind.
    pub async fn capabilities(&self) -> RuntimeResult<Value> {
        self.request("capabilities", &json!({})).await
    }

    /// Unload the plugin in-process (drops module/instance state); the process stays alive for
    /// a subsequent `load`. Dropping the runtime kills the process outright.
    pub async fn unload(&self) -> RuntimeResult<()> {
        self.request("unload", &json!({})).await?;
        Ok(())
    }

    /// The config this runtime was spawned with (used for respawns).
    pub fn config(&self) -> &ShimConfig {
        &self.config
    }

    async fn request(&self, method: &str, params: &Value) -> RuntimeResult<Value> {
        let mut client = self.inner.lock().await;
        client
            .request(method, params, self.config.call_timeout)
            .await
    }
}

/// Manager for many concurrently running plugins. One OS process per plugin — isolation is the
/// operating system's, so two plugins can never share Python state or crash each other.
#[derive(Clone)]
pub struct PluginManager {
    runtimes: Arc<Mutex<HashMap<String, PluginRuntime>>>,
    respawns_used: Arc<Mutex<HashMap<String, u32>>>,
    /// How many times a crashed plugin may be respawned automatically (default 1).
    pub max_respawns: u32,
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginManager {
    /// New manager with the default restart policy (one automatic respawn per plugin).
    pub fn new() -> Self {
        Self::with_max_respawns(1)
    }

    /// New manager with an explicit restart budget (`0` = never auto-respawn).
    pub fn with_max_respawns(max_respawns: u32) -> Self {
        Self {
            runtimes: Arc::new(Mutex::new(HashMap::new())),
            respawns_used: Arc::new(Mutex::new(HashMap::new())),
            max_respawns,
        }
    }

    /// Spawn a plugin process and complete its load handshake. Fails if the name is already running.
    pub async fn spawn_plugin(&self, name: &str, config: ShimConfig) -> Result<()> {
        if self.runtimes.lock().await.contains_key(name) {
            bail!("Plugin '{name}' läuft bereits");
        }
        let runtime = PluginRuntime::spawn(&config).await?;
        let mut runtimes = self.runtimes.lock().await;
        if runtimes.contains_key(name) {
            drop(runtimes);
            drop(runtime);
            bail!("Plugin '{name}' läuft bereits");
        }
        runtimes.insert(name.to_string(), runtime);
        Ok(())
    }

    /// Handle for a running plugin (cloned; cheap).
    pub async fn get(&self, name: &str) -> RuntimeResult<PluginRuntime> {
        self.runtimes
            .lock()
            .await
            .get(name)
            .cloned()
            .ok_or_else(|| BridgeError::NotFound(name.to_string()))
    }

    /// Names of all running plugins (sorted for determinism).
    pub async fn list_plugins(&self) -> Vec<String> {
        let mut names: Vec<String> = self.runtimes.lock().await.keys().cloned().collect();
        names.sort();
        names
    }

    /// Call a hook on a running plugin, auto-respawning once (per the restart budget) if it crashed.
    pub async fn call_hook(
        &self,
        plugin: &str,
        hook: &str,
        payload: &Value,
    ) -> RuntimeResult<Value> {
        let runtime = self.get(plugin).await?;
        match runtime.call_hook(hook, payload).await {
            Ok(value) => Ok(value),
            Err(err @ BridgeError::Crashed { .. }) | Err(err @ BridgeError::Timeout { .. }) => {
                if self.try_respawn(plugin).await? {
                    let fresh = self.get(plugin).await?;
                    return fresh.call_hook(hook, payload).await;
                }
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// Call a tool on a running plugin (same restart policy as [`Self::call_hook`]).
    pub async fn call_tool(&self, plugin: &str, name: &str, args: &Value) -> RuntimeResult<Value> {
        let runtime = self.get(plugin).await?;
        match runtime.call_tool(name, args).await {
            Ok(value) => Ok(value),
            Err(err @ BridgeError::Crashed { .. }) | Err(err @ BridgeError::Timeout { .. }) => {
                if self.try_respawn(plugin).await? {
                    let fresh = self.get(plugin).await?;
                    return fresh.call_tool(name, args).await;
                }
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// Unload the plugin in-process (state cleared, process kept).
    pub async fn unload_plugin(&self, name: &str) -> RuntimeResult<()> {
        let runtime = self.get(name).await?;
        runtime.unload().await
    }

    /// Stop a plugin's process and forget it.
    pub async fn remove_plugin(&self, name: &str) -> bool {
        self.runtimes.lock().await.remove(name).is_some()
    }

    /// Respawn a crashed plugin if its restart budget allows; returns whether a fresh runtime is now running.
    async fn try_respawn(&self, name: &str) -> RuntimeResult<bool> {
        let config = match self
            .runtimes
            .lock()
            .await
            .get(name)
            .map(|rt| rt.config().clone())
        {
            Some(config) => config,
            None => return Ok(false),
        };
        let mut used = self.respawns_used.lock().await;
        let count = used.entry(name.to_string()).or_insert(0);
        if *count >= self.max_respawns {
            return Ok(false);
        }
        *count += 1;

        tracing::info!(target: "hermes_plugins.runtime", plugin = name, respawn = *count, max = self.max_respawns, "Plugin-Prozess wird neu gestartet");
        let runtime = match PluginRuntime::spawn(&config).await {
            Ok(runtime) => runtime,
            Err(err) => {
                return Err(BridgeError::Crashed {
                    reason: format!("respawn failed: {err}"),
                });
            }
        };
        self.runtimes.lock().await.insert(name.to_string(), runtime);
        Ok(true)
    }
}

/// Repository root, two levels above this crate's manifest dir.
fn repo_root() -> Option<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(|path| path.to_path_buf())
}

/// Resolve the Python interpreter: explicit config first, then `RUSTY_HERMES_PYTHON`, then the
/// newest vendored `tools/python-*/python.exe` (or `python3`) — same resolution as the spike.
pub fn resolve_interpreter(explicit: &Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit
        && path.is_file()
    {
        return Ok(path.clone());
    }
    if let Some(path) = explicit {
        bail!("Interpreter ist keine Datei: {}", path.display());
    }

    if let Ok(path) = std::env::var("RUSTY_HERMES_PYTHON") {
        let candidate = PathBuf::from(&path);
        if candidate.is_file() {
            return Ok(candidate);
        }
        bail!("RUSTY_HERMES_PYTHON ist keine Datei: {path}");
    }

    if let Some(root) = repo_root() {
        let tools_dir = root.join("tools");
        if let Ok(entries) = std::fs::read_dir(&tools_dir) {
            let mut candidates: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| {
                    path.is_dir()
                        && path
                            .file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with("python-"))
                })
                .map(|dir| {
                    dir.join(if cfg!(windows) {
                        "python.exe"
                    } else {
                        "python3"
                    })
                })
                .filter(|path| path.is_file())
                .collect();
            if !candidates.is_empty() {
                candidates.sort();
                return Ok(candidates.pop().expect("candidates non-empty"));
            }
        }
    }

    if let Some(sys_py) = probe_system_python_on_path() {
        return Ok(sys_py);
    }

    bail!("Kein Python-Interpreter gefunden (weder vendoriertes tools/python-* noch System-Python im PATH)")
}

/// Scans `PATH` for a runnable system Python executable without spawning subprocesses
/// (skips 0-byte Microsoft Store `WindowsApps` reparse stubs).
pub fn probe_system_python_on_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let names: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe", "py.exe"]
    } else {
        &["python3", "python"]
    };
    for dir in std::env::split_paths(&path_var) {
        for exe in names {
            let candidate = dir.join(exe);
            if candidate.is_file()
                && let Ok(meta) = std::fs::metadata(&candidate)
                && meta.len() > 0
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// Returns `true` when either vendored or system Python is available for legacy plugin bridges.
pub fn system_python_available() -> bool {
    resolve_interpreter(&None).is_ok()
}

/// The live upstream hermes-agent checkout (read-only reference for contract modules and the
/// `plugins/platforms/*` adapter dirs). Resolution: `HERMES_AGENT_ROOT` first, then the default
/// install locations — same rule as the WP-2.2 real-plugin E2E tests.
pub fn upstream_root() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("HERMES_AGENT_ROOT") {
        let path = PathBuf::from(&path);
        if path.join("agent").is_dir() && path.join("plugins").is_dir() {
            return Some(path);
        }
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    [
        Path::new(&home)
            .join("AppData")
            .join("Local")
            .join("hermes")
            .join("hermes-agent"),
        Path::new(&home).join(".hermes").join("hermes-agent"),
    ]
    .into_iter()
    .find(|candidate| candidate.join("agent").is_dir() && candidate.join("plugins").is_dir())
}

/// The shared test venv Python (`tests/data/.venv-plugins`) when it exists and carries the
/// platform-adapter dependencies (aiohttp + httpx); `None` otherwise so callers fall back to
/// [`resolve_interpreter`] (vendored CPython — missing third-party deps then auto-stub).
pub fn plugins_venv_python() -> Option<PathBuf> {
    let venv = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(".venv-plugins");
    [
        venv.join("Scripts").join("python.exe"),
        venv.join("bin").join("python"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file() && python_imports_ok(candidate, &["aiohttp", "httpx"]))
}

fn python_imports_ok(python: &Path, modules: &[&str]) -> bool {
    let code = format!("import {}", modules.join(", "));
    std::process::Command::new(python)
        .arg("-c")
        .arg(&code)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shim_script_exists() {
        assert!(
            Path::new(SHIM_PATH).is_file(),
            "Bridge-Shim fehlt: {SHIM_PATH}"
        );
    }

    #[test]
    fn resolve_interpreter_finds_vendored_python() {
        let python = resolve_interpreter(&None).expect("vendored Python");
        assert!(python.is_file());
    }

    #[test]
    fn config_builder_chains() {
        let config = ShimConfig::new("/tmp/plugin", "general")
            .with_env("K", "V")
            .with_extra_sys_path("/tmp/extra")
            .with_timeouts(Duration::from_secs(5), Duration::from_secs(7));
        assert_eq!(config.kind, "general");
        assert_eq!(config.envs, vec![("K".to_string(), "V".to_string())]);
        assert_eq!(config.extra_sys_path.len(), 1);
        assert_eq!(config.handshake_timeout, Duration::from_secs(5));
        assert_eq!(config.call_timeout, Duration::from_secs(7));
    }

    #[test]
    fn bridge_error_display_shapes() {
        let err = BridgeError::Crashed {
            reason: "exit status 3".into(),
        };
        assert!(err.to_string().contains("died"));
        let err = BridgeError::Timeout {
            method: "call_hook".into(),
            secs: 5,
        };
        assert!(err.to_string().contains("timed out"));
        let err = BridgeError::PluginError {
            kind: "load".into(),
            message: "boom".into(),
        };
        assert!(err.to_string().contains("[load]"));
    }

    #[test]
    fn sensitive_plugin_env_vars_are_identified() {
        for key in [
            "HERMES_GATEWAY_TOKEN",
            "HERMES_MASTER_KEY",
            "OPENAI_API_KEY",
            "DB_PASSWORD",
            "SMTP_PASS",
            "DATABASE_URL",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "AWS_SECRET_ACCESS_KEY",
            "AZURE_CLIENT_SECRET",
            "SSH_PRIVATE_KEY",
        ] {
            assert!(is_sensitive_plugin_env(key), "should strip {key}");
        }
        for safe in ["PATH", "HOME", "USERPROFILE", "LANG", "HERMES_HOME"] {
            assert!(!is_sensitive_plugin_env(safe), "should preserve {safe}");
        }
    }

    #[test]
    fn bridge_shim_prepare_sys_path_bounds_ancestor_walk_and_never_exposes_roots_or_tmp() {
        let Ok(python) = resolve_interpreter(&None) else {
            return; // skip only if no Python interpreter is available in minimal CI
        };
        let tmp = tempfile::tempdir().unwrap();
        let pkg_root = tmp.path().join("workspace_root");
        let adapter_dir = pkg_root.join("plugins").join("platforms").join("slack");
        std::fs::create_dir_all(&adapter_dir).unwrap();

        let py_code = r#"
import importlib.util, json, os, sys, tempfile
spec = importlib.util.spec_from_file_location("bridge_shim", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
before = list(sys.path)
mod._prepare_sys_path(sys.argv[2], [], True)
added_adapter = sys.path[len(before):]
sys.path[:] = before
# Direct child of system tempdir: tempdir itself MUST NOT be added!
tmp_child = os.path.join(tempfile.gettempdir(), "isolated_plugin_test")
mod._prepare_sys_path(tmp_child, [], False)
added_general = sys.path[len(before):]
sys.path[:] = before
print(json.dumps({"adapter": added_adapter, "general": added_general, "tmp": os.path.realpath(tempfile.gettempdir())}))
"#;
        let out = std::process::Command::new(&python)
            .args([
                "-c",
                py_code,
                SHIM_PATH,
                &adapter_dir.to_string_lossy(),
            ])
            .output()
            .expect("spawn python for shim test");
        assert!(
            out.status.success(),
            "python shim test failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        let adapter_paths: Vec<String> = parsed["adapter"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let tmp_real = parsed["tmp"].as_str().unwrap();

        // Must expose `<pkg_root>/plugins` and `<pkg_root>`, skip `platforms`, and NEVER climb to `tmp.path()`, system temp, or `/` / `C:\`!
        assert!(adapter_paths.iter().any(|p| p.ends_with("workspace_root")));
        assert!(adapter_paths.iter().any(|p| p.ends_with("plugins")));
        assert!(!adapter_paths.iter().any(|p| p.ends_with("platforms")));
        assert!(
            !adapter_paths.iter().any(|p| p == tmp.path().to_string_lossy().as_ref()),
            "must stop at parent of plugins, got: {adapter_paths:?}"
        );
        assert!(
            !adapter_paths.iter().any(|p| p == "/" || p.ends_with(":\\") || p == tmp_real),
            "must never expose filesystem or temp root: {adapter_paths:?}"
        );

        let general_paths: Vec<String> = parsed["general"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(
            !general_paths.iter().any(|p| os_path_eq(p, tmp_real)),
            "general plugin directly under tempdir must not add tempdir to sys.path: {general_paths:?}"
        );
    }

    fn os_path_eq(a: &str, b: &str) -> bool {
        let na = a.trim_end_matches(['/', '\\']);
        let nb = b.trim_end_matches(['/', '\\']);
        if cfg!(windows) {
            na.eq_ignore_ascii_case(nb)
        } else {
            na == nb
        }
    }
}
