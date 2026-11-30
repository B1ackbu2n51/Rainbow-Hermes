//! Python plugin bridge client (WP-0.3 spike).
//!
//! Spawns a vendored CPython running `_bridge/bootstrap.py` and talks line-oriented
//! JSON-RPC over stdio so upstream Python plugins load unmodified: `init` imports the
//! plugin and reports its surface, `hook` calls registered hooks, `ping` checks liveness.
//! A dead child process yields a clean error ("bridge process died"), never a panic;
//! subsequent calls fail fast.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

/// Handshake (init) timeout for [`BridgeClient::spawn`].
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-call timeout for hook/ping requests.
const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(30);

/// Client for one running Python plugin bridge process.
pub struct BridgeClient {
    child: Option<Child>,
    stdin: Option<tokio::process::ChildStdin>,
    reader: tokio::io::BufReader<tokio::process::ChildStdout>,
    next_id: u64,
    surface: Value,
    dead_reason: Option<String>,
    hook_timeout: Duration,
}

impl BridgeClient {
    /// Spawn the bridge for `plugin_dir` and complete the init handshake (10s timeout).
    pub async fn spawn(plugin_dir: &Path, kind: &str) -> Result<Self> {
        Self::spawn_with_envs(plugin_dir, kind, &[]).await
    }

    /// Like [`Self::spawn`] but with extra environment variables set on the child process only.
    pub async fn spawn_with_envs(
        plugin_dir: &Path,
        kind: &str,
        envs: &[(&str, &str)],
    ) -> Result<Self> {
        Self::spawn_with_envs_timeout(plugin_dir, kind, envs, HANDSHAKE_TIMEOUT).await
    }

    /// Like [`Self::spawn_with_envs`] with a configurable handshake timeout (default 10s;
    /// heavy adapter imports under load may need more headroom).
    pub async fn spawn_with_envs_timeout(
        plugin_dir: &Path,
        kind: &str,
        envs: &[(&str, &str)],
        handshake_timeout: Duration,
    ) -> Result<Self> {
        let repo_root = repo_root().context("Repository root not found")?;
        let python = resolve_python(&repo_root)
            .or_else(|_| crate::runtime::resolve_interpreter(&None))?;
        let bootstrap = repo_root.join("_bridge").join("bootstrap.py");
        if !bootstrap.is_file() {
            bail!("Bridge-Skript fehlt: {}", bootstrap.display());
        }

        let mut cmd = Command::new(&python);
        cmd.arg(bootstrap)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        crate::runtime::sanitize_plugin_child_env(&mut cmd);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn Python bridge: {}", python.display()))?;
        let stdin = child.stdin.take().context("bridge stdin not piped")?;
        let stdout = child.stdout.take().context("bridge stdout not piped")?;

        let mut client = Self {
            child: Some(child),
            stdin: Some(stdin),
            reader: tokio::io::BufReader::new(stdout),
            next_id: 1,
            surface: Value::Null,
            dead_reason: None,
            hook_timeout: DEFAULT_HOOK_TIMEOUT,
        };

        let params = json!({ "plugin_dir": plugin_dir.to_string_lossy(), "kind": kind });
        let surface = client.request("init", &params, handshake_timeout).await?;
        client.surface = surface;
        Ok(client)
    }

    /// Call a registered hook with `args` decoded as keyword arguments.
    pub async fn call_hook(&mut self, hook: &str, args: &Value) -> Result<Value> {
        let params = json!({ "hook": hook, "args": args });
        self.request("hook", &params, self.hook_timeout).await
    }

    /// Ping the bridge; `Ok(())` on `"pong"`.
    pub async fn ping(&mut self) -> Result<()> {
        let result = self.request("ping", &json!({}), self.hook_timeout).await?;
        if result == json!("pong") {
            Ok(())
        } else {
            bail!("unexpected ping response: {}", result)
        }
    }

    /// True while the bridge process has not been observed to die (updated on pipe I/O).
    pub fn is_alive(&self) -> bool {
        self.dead_reason.is_none()
    }

    /// The init handshake surface (`name`/`hooks`/`tools` or `name`/`classes`/`functions`).
    pub fn surface(&self) -> &Value {
        &self.surface
    }

    /// Per-call timeout for hook/ping requests (default 30s).
    pub fn set_hook_timeout(&mut self, timeout: Duration) {
        self.hook_timeout = timeout;
    }

    async fn request(&mut self, method: &str, params: &Value, timeout: Duration) -> Result<Value> {
        if let Some(reason) = &self.dead_reason {
            bail!("bridge process died ({reason})");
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
                None => bail!("bridge stdin unavailable"),
            };
            if let Err(err) = stdin.write_all(line.as_bytes()).await {
                self.mark_dead(&format!("stdin write failed: {err}"));
                bail!("bridge process died (stdin write failed: {err})");
            }
            if let Err(err) = stdin.flush().await {
                self.mark_dead(&format!("stdin flush failed: {err}"));
                bail!("bridge process died (stdin flush failed: {err})");
            }
        }

        match tokio::time::timeout(timeout, self.read_response(id)).await {
            Ok(result) => result,
            Err(_) => {
                self.mark_dead(&format!("request '{method}' timed out after {}s", timeout.as_secs()));
                bail!(
                    "bridge request '{method}' timed out after {}s",
                    timeout.as_secs()
                );
            }
        }
    }

    /// Read lines until the response tagged with `expected_id` arrives; stale responses
    /// (e.g. from a previously timed-out call) are skipped. EOF marks the bridge dead.
    async fn read_response(&mut self, expected_id: u64) -> Result<Value> {
        use tokio::io::AsyncReadExt as _;
        const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
        loop {
            let mut line = String::new();
            let bytes = (&mut self.reader)
                .take((MAX_LINE_BYTES + 1) as u64)
                .read_line(&mut line)
                .await
                .context("failed to read bridge stdout")?;
            if bytes > MAX_LINE_BYTES {
                self.mark_dead("bridge response line exceeded 16 MiB limit");
                bail!("bridge response line exceeded 16 MiB safety limit");
            }
            if bytes == 0 {
                let mut detail = "stdout closed".to_string();
                if let Some(child) = self.child.as_mut()
                    && let Ok(Some(status)) = child.try_wait()
                {
                    detail = format!("exit status {status}");
                }
                self.mark_dead(&format!("bridge process died ({detail})"));
                bail!("bridge process died ({detail})");
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(trimmed)
                .map_err(|err| anyhow!("bridge sent invalid JSON: {err}"))?;
            if value.get("id").and_then(Value::as_u64) != Some(expected_id) {
                continue; // stale response from a timed-out request — skip it
            }
            let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
            if !ok {
                let message = value
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("<keine Fehlermeldung>");
                bail!("bridge error: {message}");
            }
            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn mark_dead(&mut self, reason: &str) {
        if self.dead_reason.is_none() {
            tracing::warn!(target: "hermes_plugins.bridge", "Bridge-Prozess beendet: {reason}");
            self.dead_reason = Some(reason.to_string());
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

impl Drop for BridgeClient {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

/// Repository root, two levels above this crate's manifest dir.
fn repo_root() -> Option<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(|path| path.to_path_buf())
}

/// Locate the vendored CPython: `RUSTY_HERMES_PYTHON` override first, then the newest
/// `tools/python-*/python.exe` (or `python3`) relative to the repository root.
fn resolve_python(repo_root: &Path) -> Result<PathBuf> {
    if let Ok(path) = std::env::var("RUSTY_HERMES_PYTHON") {
        let candidate = PathBuf::from(&path);
        if candidate.is_file() {
            return Ok(candidate);
        }
        bail!("RUSTY_HERMES_PYTHON ist keine Datei: {path}");
    }

    let tools_dir = repo_root.join("tools");
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&tools_dir)
        .with_context(|| format!("Tools-Verzeichnis nicht gefunden: {}", tools_dir.display()))?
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

    if candidates.is_empty() {
        bail!(
            "Kein vendoriertes Python gefunden unter {}",
            tools_dir.display()
        );
    }
    candidates.sort();
    Ok(candidates.pop().expect("candidates non-empty"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_root_contains_workspace_manifest() {
        let root = repo_root().expect("repo root");
        assert!(
            root.join("Cargo.toml").is_file(),
            "Workspace-Manifest fehlt unter {}",
            root.display()
        );
    }

    #[test]
    fn resolve_python_finds_vendored_interpreter() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Empty root without tools/python-* fails cleanly
        assert!(resolve_python(tmp.path()).is_err());

        // Seed two vendored versions and verify newest wins
        let bin = if cfg!(windows) { "python.exe" } else { "python3" };
        let v1 = tmp.path().join("tools").join("python-3.11.9");
        let v2 = tmp.path().join("tools").join("python-3.12.4");
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::create_dir_all(&v2).unwrap();
        std::fs::write(v1.join(bin), b"").unwrap();
        std::fs::write(v2.join(bin), b"").unwrap();

        let python = resolve_python(tmp.path()).expect("vendored Python");
        assert_eq!(python, v2.join(bin));
        assert!(python.is_file(), "Interpreter fehlt: {}", python.display());
    }

    #[test]
    fn bootstrap_script_exists() {
        let root = repo_root().expect("repo root");
        assert!(
            root.join("_bridge").join("bootstrap.py").is_file(),
            "Bridge-Skript fehlt"
        );
    }
}
