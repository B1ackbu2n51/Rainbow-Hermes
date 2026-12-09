//! Phase 1: `execute_code` — Python-Bridge mit persistentem Kernel (JSON-Lines-Protokoll).
//!
//! - Ein `python -u`-Prozess läuft dauerhaft; jeder Aufruf sendet eine JSON-Zeile
//!   `{"code": "..."}` und liest genau eine Antwort-Zeile `{"stdout","stderr","error"}`.
//! - Der Interpreter-Zustand (Variablen, Imports) bleibt zwischen Aufrufen erhalten.
//! - Fällt der Kernel aus, wird er automatisch neu gestartet und der Aufruf einmal wiederholt.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, OnceLock};
use tokio::io::AsyncWriteExt;
#[cfg(not(windows))]
use tokio::process::Command;
use tokio::time::Duration;

/// Default-Timeout pro Code-Ausführung (Sekunden).
pub const CODE_TIMEOUT_SECS: u64 = 300;

/// Eingebettetes Python-Bridge-Skript (liest JSON-Zeilen von stdin, antwortet mit JSON-Zeilen).
const BRIDGE_SCRIPT: &str = r#"import sys, json, io, contextlib, traceback

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

g = {}
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception as e:
        print(json.dumps({"error": "bad request: %s" % e}), flush=True)
        continue
    code = req.get("code", "")
    out, err = io.StringIO(), io.StringIO()
    error = None
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            exec(compile(code, "<kernel>", "exec"), g)
    except SystemExit:
        pass
    except BaseException:
        error = traceback.format_exc()
    print(json.dumps({"stdout": out.getvalue(), "stderr": err.getvalue(), "error": error}, ensure_ascii=False), flush=True)
"#;

/// v0.5.11 (Audit Round 2 Minor #1): Vollständiger Sicherheits-Fingerprint der aktiven
/// Sandbox-Grenzen eines Python-Kernels — jede nachträgliche Verschärfung erzwingt einen Neustart.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelLimitsFingerprint {
    attachments_dir: Option<std::path::PathBuf>,
    sandbox_dir: Option<std::path::PathBuf>,
    parent_sandbox_dir: Option<std::path::PathBuf>,
    shared_dir: Option<std::path::PathBuf>,
    always_mount_mode: String,
    workspace_readonly: bool,
    writable_workspace_dirs: Vec<std::path::PathBuf>,
    project_dir: Option<std::path::PathBuf>,
    extra_workspace_dirs: Vec<std::path::PathBuf>,
    sandbox_mode: Option<String>,
    allow_network: bool,
    strict_profile: bool,
    windows_restricted_token: bool,
    windows_low_integrity: bool,
    max_memory_mb: Option<u64>,
    max_processes: Option<u32>,
}

impl KernelLimitsFingerprint {
    fn from_limits(
        limits: &crate::sandbox::SandboxLimits,
        attachments_dir: Option<std::path::PathBuf>,
        sandbox_dir: Option<std::path::PathBuf>,
        parent_sandbox_dir: Option<std::path::PathBuf>,
        shared_dir: Option<std::path::PathBuf>,
    ) -> Self {
        Self {
            attachments_dir,
            sandbox_dir,
            parent_sandbox_dir,
            shared_dir,
            always_mount_mode: limits.always_mount_mode.clone(),
            workspace_readonly: limits.workspace_readonly,
            writable_workspace_dirs: limits.writable_workspace_dirs.clone(),
            project_dir: limits.project_dir.clone(),
            extra_workspace_dirs: limits.extra_workspace_dirs.clone(),
            sandbox_mode: limits.sandbox_mode.clone(),
            allow_network: limits.allow_network,
            strict_profile: limits.strict_profile,
            windows_restricted_token: limits.windows_restricted_token,
            windows_low_integrity: limits.windows_low_integrity,
            max_memory_mb: limits.max_memory_mb,
            max_processes: limits.max_processes,
        }
    }
}

struct KernelState {
    #[cfg(windows)]
    child: crate::sandbox::win_restricted_token::SuspendedJobChild,
    #[cfg(windows)]
    stdin: tokio::fs::File,
    #[cfg(windows)]
    stdout: tokio::fs::File,
    #[cfg(not(windows))]
    child: tokio::process::Child,
    #[cfg(not(windows))]
    stdin: tokio::process::ChildStdin,
    #[cfg(not(windows))]
    stdout: tokio::process::ChildStdout,
    /// Rest-Bytes zwischen JSON-Zeilen (Antwort kann in mehreren Chunks ankommen).
    stdout_buf: Vec<u8>,
    /// v0.5.11 (Audit M5 + Round 2 Minor #1): Vollständiger Sandbox-Fingerprint des laufenden Kernels.
    fingerprint: KernelLimitsFingerprint,
    #[cfg(not(windows))]
    _job_guard: Option<crate::sandbox::ChildJobGuard>,
}

impl KernelState {
    async fn kill(&mut self) {
        #[cfg(windows)]
        {
            self.child.terminate();
        }
        #[cfg(not(windows))]
        {
            let _ = self.child.kill().await;
        }
    }
}

const MAX_SESSION_KERNELS: usize = 8;
const DEFAULT_KERNEL_SESSION: &str = "__default__";

struct SessionKernelEntry {
    lock: Arc<tokio::sync::Mutex<Option<KernelState>>>,
    last_used_seq: u64,
}

struct KernelPool {
    entries: HashMap<String, SessionKernelEntry>,
    seq: u64,
}

static CODE_KERNELS: LazyLock<tokio::sync::Mutex<KernelPool>> = LazyLock::new(|| {
    tokio::sync::Mutex::new(KernelPool {
        entries: HashMap::new(),
        seq: 0,
    })
});

/// Liefert den per-Session-Kernel-Mutex (evictet ggf. den ältesten inaktiven Kernel > MAX_SESSION_KERNELS).
async fn session_kernel_mutex(
    session_id: &str,
) -> Arc<tokio::sync::Mutex<Option<KernelState>>> {
    let key = if session_id.trim().is_empty() {
        DEFAULT_KERNEL_SESSION
    } else {
        session_id
    };
    let evicted = {
        let mut pool = CODE_KERNELS.lock().await;
        pool.seq = pool.seq.saturating_add(1);
        let seq = pool.seq;
        if let Some(entry) = pool.entries.get_mut(key) {
            entry.last_used_seq = seq;
            return Arc::clone(&entry.lock);
        }
        let mut to_evict = None;
        if pool.entries.len() >= MAX_SESSION_KERNELS
            && let Some(oldest_key) = pool
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| k.clone())
        {
            to_evict = pool.entries.remove(&oldest_key).map(|e| e.lock);
        }
        let lock = Arc::new(tokio::sync::Mutex::new(None));
        pool.entries.insert(
            key.to_string(),
            SessionKernelEntry {
                lock: Arc::clone(&lock),
                last_used_seq: seq,
            },
        );
        (lock, to_evict)
    };
    if let Some(old_lock) = evicted.1 {
        let mut guard = old_lock.lock().await;
        if let Some(state) = guard.as_mut() {
            state.kill().await;
        }
        *guard = None;
    }
    evicted.0
}

/// Erkannter Python-Binary-Name (gecacht).
static PYTHON_BIN: OnceLock<Option<String>> = OnceLock::new();

/// Findet einen verfügbaren Python-Interpreter ("python" oder "python3").
pub fn find_python() -> Option<&'static str> {
    PYTHON_BIN
        .get_or_init(|| {
            for name in ["python", "python3"] {
                if let Ok(output) = std::process::Command::new(name).arg("--version").output()
                    && output.status.success()
                {
                    return Some(name.to_string());
                }
            }
            None
        })
        .as_ref()
        .map(|s| s.as_str())
}

/// Startet (neu) den Kernel-Prozess (mit bereinigtem Environment & Zero-Race OS-Sandbox-Limits).
fn start_kernel_with_limits(
    python: &str,
    limits: &crate::sandbox::SandboxLimits,
) -> anyhow::Result<KernelState> {
    #[cfg(windows)]
    {
        // RH43-03: Zero-Race `CREATE_SUSPENDED` → `ChildJobGuard::try_new` → `assign_handle` → `ResumeThread`.
        let mut env_overrides = vec![
            ("PYTHONUTF8".to_string(), "1".to_string()),
            ("PYTHONIOENCODING".to_string(), "utf-8".to_string()),
        ];
        let att_host = crate::sandbox::resolve_safe_attachment_mount_dir(
            limits.session_attachments_dir.as_deref(),
        );
        let sb_host = crate::sandbox::resolve_safe_attachment_mount_dir(
            limits.session_sandbox_dir.as_deref(),
        );
        let psb_host = crate::sandbox::resolve_safe_attachment_mount_dir(
            limits.parent_sandbox_dir.as_deref(),
        );
        let sh_host = crate::sandbox::resolve_safe_shared_mount_dir(
            limits.always_mount_dir.as_deref(),
            &limits.always_mount_mode,
            &limits.blocked_paths,
        )
        .map(|(p, _)| p);
        if let Some((_, sandbox_vars)) = crate::sandbox::prepare_windows_sandbox_env_vars(limits) {
            env_overrides.extend(sandbox_vars);
        }
        if let Some(ref att) = att_host {
            env_overrides.push(("HERMES_ATTACHMENTS_DIR".to_string(), att.clone()));
        }
        if let Some(ref sb) = sb_host {
            env_overrides.push(("HERMES_SANDBOX_DIR".to_string(), sb.clone()));
        }
        if let Some(ref psb) = psb_host {
            env_overrides.push(("HERMES_PARENT_SANDBOX_DIR".to_string(), psb.clone()));
        }
        if let Some(ref sh) = sh_host {
            env_overrides.push(("HERMES_SHARED_DIR".to_string(), sh.clone()));
        }
        let cwd = limits
            .project_dir
            .as_deref()
            .filter(|p| std::path::Path::new(p).is_dir());
        let args = vec![
            "-X".to_string(),
            "utf8".to_string(),
            "-u".to_string(),
            "-c".to_string(),
            BRIDGE_SCRIPT.to_string(),
        ];
        let mut child = crate::sandbox::win_restricted_token::spawn_in_job_suspended(
            python,
            &args,
            cwd,
            &env_overrides,
            true,
            crate::sandbox::win_restricted_token::StderrMode::Null,
            limits,
            false,
            false,
        )
        .map_err(|e| anyhow::anyhow!("Python-Kernel-Start fehlgeschlagen: {}", e))?;
        let stdin_std = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("Kein Kernel-stdin"))?;
        let stdout_std = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("Kein Kernel-stdout"))?;
        Ok(KernelState {
            child,
            stdin: tokio::fs::File::from_std(stdin_std),
            stdout: tokio::fs::File::from_std(stdout_std),
            stdout_buf: Vec::new(),
            fingerprint: KernelLimitsFingerprint::from_limits(
                limits,
                att_host.map(std::path::PathBuf::from),
                sb_host.map(std::path::PathBuf::from),
                psb_host.map(std::path::PathBuf::from),
                sh_host.map(std::path::PathBuf::from),
            ),
        })
    }

    #[cfg(not(windows))]
    {
        let mut cmd = Command::new(python);
        let att_host = crate::sandbox::resolve_safe_attachment_mount_dir(
            limits.session_attachments_dir.as_deref(),
        );
        let sb_host = crate::sandbox::resolve_safe_attachment_mount_dir(
            limits.session_sandbox_dir.as_deref(),
        );
        let psb_host = crate::sandbox::resolve_safe_attachment_mount_dir(
            limits.parent_sandbox_dir.as_deref(),
        );
        let sh_host = crate::sandbox::resolve_safe_shared_mount_dir(
            limits.always_mount_dir.as_deref(),
            &limits.always_mount_mode,
            &limits.blocked_paths,
        )
        .map(|(p, _)| p);
        cmd.env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .env_remove("HERMES_ATTACHMENTS_DIR")
            .env_remove("HERMES_SANDBOX_DIR")
            .env_remove("HERMES_PARENT_SANDBOX_DIR")
            .env_remove("HERMES_SHARED_DIR");
        if let Some(ref att) = att_host {
            cmd.env("HERMES_ATTACHMENTS_DIR", att);
        }
        if let Some(ref sb) = sb_host {
            cmd.env("HERMES_SANDBOX_DIR", sb);
        }
        if let Some(ref psb) = psb_host {
            cmd.env("HERMES_PARENT_SANDBOX_DIR", psb);
        }
        if let Some(ref sh) = sh_host {
            cmd.env("HERMES_SHARED_DIR", sh);
        }
        crate::sanitize_child_env(&mut cmd);
        crate::sandbox::configure_unix_process_group(&mut cmd, limits);
        let mut job_guard = Some(
            crate::sandbox::ChildJobGuard::try_new(limits).map_err(|e| {
                anyhow::anyhow!("Fail-Closed (RH-A02): ChildJobGuard fehlgeschlagen: {e}")
            })?,
        );
        if let Some(ref pdir) = limits.project_dir
            && std::path::Path::new(pdir).is_dir()
        {
            cmd.current_dir(pdir);
        }
        let mut child = cmd
            .arg("-X")
            .arg("utf8")
            .arg("-u")
            .arg("-c")
            .arg(BRIDGE_SCRIPT)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| anyhow::anyhow!("Python-Kernel-Start fehlgeschlagen: {}", e))?;
        if let (Some(g), Some(pid)) = (job_guard.as_mut(), child.id()) {
            let _ = g.assign_pid(pid);
        }

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("Kein Kernel-stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("Kein Kernel-stdout"))?;
        Ok(KernelState {
            child,
            stdin,
            stdout,
            stdout_buf: Vec::new(),
            fingerprint: KernelLimitsFingerprint::from_limits(
                limits,
                att_host.map(std::path::PathBuf::from),
                sb_host.map(std::path::PathBuf::from),
                psb_host.map(std::path::PathBuf::from),
                sh_host.map(std::path::PathBuf::from),
            ),
            _job_guard: job_guard,
        })
    }
}

/// Prüft, ob der Kernel-Prozess noch läuft.
fn kernel_alive(state: &mut KernelState) -> bool {
    #[cfg(windows)]
    {
        state.child.try_exit_code().is_none()
    }
    #[cfg(not(windows))]
    {
        state.child.try_wait().map(|s| s.is_none()).unwrap_or(false)
    }
}

/// Startet den Kernel für `session_id`, falls nicht vorhanden oder tot.
async fn ensure_kernel_for_session_with_limits(
    session_id: &str,
    python: &str,
    limits: &crate::sandbox::SandboxLimits,
) -> anyhow::Result<()> {
    // F-02 (Fail-Closed): Unbekannter `permissions.sandbox_mode` lehnt den Kernel-Start ab.
    limits.validate().map_err(|e| anyhow::anyhow!(e))?;
    let k_lock = session_kernel_mutex(session_id).await;
    let mut guard = k_lock.lock().await;
    let desired_att = crate::sandbox::resolve_safe_attachment_mount_dir(
        limits.session_attachments_dir.as_deref(),
    )
    .map(std::path::PathBuf::from);
    let desired_sb = crate::sandbox::resolve_safe_attachment_mount_dir(
        limits.session_sandbox_dir.as_deref(),
    )
    .map(std::path::PathBuf::from);
    let desired_psb = crate::sandbox::resolve_safe_attachment_mount_dir(
        limits.parent_sandbox_dir.as_deref(),
    )
    .map(std::path::PathBuf::from);
    let desired_sh = crate::sandbox::resolve_safe_shared_mount_dir(
        limits.always_mount_dir.as_deref(),
        &limits.always_mount_mode,
        &limits.blocked_paths,
    )
    .map(|(p, _)| std::path::PathBuf::from(p));
    let desired_fp = KernelLimitsFingerprint::from_limits(
        limits,
        desired_att,
        desired_sb,
        desired_psb,
        desired_sh,
    );
    let needs_restart = match guard.as_mut() {
        Some(s) => !kernel_alive(s) || s.fingerprint != desired_fp,
        None => true,
    };
    if needs_restart {
        if let Some(s) = guard.as_mut() {
            s.kill().await;
        }
        *guard = Some(start_kernel_with_limits(python, limits)?);
    }
    Ok(())
}

/// Beendet den Default-Kernel (nächster Aufruf startet frisch).
pub async fn reset_kernel() {
    reset_kernel_for_session(DEFAULT_KERNEL_SESSION).await;
}

/// Beendet den Kernel einer bestimmten Session (nächster Aufruf startet frisch).
pub async fn reset_kernel_for_session(session_id: &str) {
    let k_lock = session_kernel_mutex(session_id).await;
    let mut guard = k_lock.lock().await;
    if let Some(state) = guard.as_mut() {
        state.kill().await;
    }
    *guard = None;
}

/// Liest genau eine JSON-Antwort-Zeile aus dem Kernel-stdout (mit Timeout).
async fn read_response_line(
    state: &mut KernelState,
    timeout_secs: u64,
) -> anyhow::Result<(String, String, Option<String>)> {
    use tokio::io::AsyncReadExt;

    tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        loop {
            if let Some(pos) = state.stdout_buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = state.stdout_buf.drain(..=pos).collect();
                line_bytes.pop(); // '\n' entfernen
                let line = String::from_utf8_lossy(&line_bytes).to_string();
                return parse_response(&line);
            }
            let mut chunk = [0u8; 4096];
            let n = state.stdout.read(&mut chunk).await?;
            if n == 0 {
                return Err(anyhow::anyhow!("Kernel-stdout EOF (Prozess beendet)"));
            }
            state.stdout_buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("Code-Ausführung hat {}s überschritten", timeout_secs))?
}

fn parse_response(line: &str) -> anyhow::Result<(String, String, Option<String>)> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).map_err(|e| {
        anyhow::anyhow!(
            "Ungültige Kernel-Antwort ({}): {}",
            e,
            line.chars().take(200).collect::<String>()
        )
    })?;
    Ok((
        v["stdout"].as_str().unwrap_or("").to_string(),
        v["stderr"].as_str().unwrap_or("").to_string(),
        v["error"].as_str().map(String::from),
    ))
}

/// Führt Python-Code im Default-Kernel aus und liefert (stdout, stderr, error).
pub async fn execute_code(
    code: &str,
    reset: bool,
) -> anyhow::Result<(String, String, Option<String>)> {
    execute_code_with_timeout(DEFAULT_KERNEL_SESSION, code, reset, CODE_TIMEOUT_SECS).await
}

/// Führt Python-Code im isolierten Session-Kernel aus und liefert (stdout, stderr, error).
pub async fn execute_code_for_session(
    session_id: &str,
    code: &str,
    reset: bool,
) -> anyhow::Result<(String, String, Option<String>)> {
    execute_code_with_timeout(session_id, code, reset, CODE_TIMEOUT_SECS).await
}

/// Wie `execute_code_for_session`, aber mit konfigurierbarem Timeout in Sekunden.
pub async fn execute_code_with_timeout(
    session_id: &str,
    code: &str,
    reset: bool,
    timeout_secs: u64,
) -> anyhow::Result<(String, String, Option<String>)> {
    execute_code_with_limits(
        session_id,
        code,
        reset,
        timeout_secs,
        &crate::sandbox::SandboxLimits::default(),
    )
    .await
}

/// Führt Python-Code im isolierten Session-Kernel unter expliziten `SandboxLimits` (Landlock/JobObject/RLIMIT_AS) aus.
pub async fn execute_code_with_limits(
    session_id: &str,
    code: &str,
    reset: bool,
    timeout_secs: u64,
    limits: &crate::sandbox::SandboxLimits,
) -> anyhow::Result<(String, String, Option<String>)> {
    limits.validate().map_err(|e| anyhow::anyhow!(e))?;
    let python = find_python().ok_or_else(|| {
        anyhow::anyhow!("Kein Python-Interpreter gefunden (python/python3 nicht auf PATH)")
    })?;

    if reset {
        reset_kernel_for_session(session_id).await;
    }
    ensure_kernel_for_session_with_limits(session_id, python, limits).await?;

    let k_lock = session_kernel_mutex(session_id).await;
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        let mut stdin_broken = false;
        let outcome: anyhow::Result<(String, String, Option<String>)> = {
            let mut guard = k_lock.lock().await;
            let state = match guard.as_mut() {
                Some(s) => s,
                None => return Err(anyhow::anyhow!("Kernel nicht verfügbar")),
            };

            let payload = serde_json::json!({ "code": code }).to_string() + "\n";
            if let Err(e) = state.stdin.write_all(payload.as_bytes()).await {
                stdin_broken = true;
                Err(anyhow::anyhow!(
                    "Kernel-stdin-Schreiben fehlgeschlagen: {}",
                    e
                ))
            } else {
                read_response_line(state, timeout_secs).await
            }
        };

        match outcome {
            Ok(r) => return Ok(r),
            Err(e) => {
                // Kernel gestorben oder Reactor-Handle veraltet? → neu starten und einmal erneut versuchen
                let mut guard = k_lock.lock().await;
                let dead = !guard.as_mut().is_some_and(kernel_alive);
                drop(guard);
                if (dead || stdin_broken) && attempts < 2 {
                    reset_kernel_for_session(session_id).await;
                    ensure_kernel_for_session_with_limits(session_id, python, limits).await?;
                    continue;
                }
                // Bei Timeout / hängendem oder desynchronisiertem Kernel Prozess sauber beenden,
                // damit nachfolgende Aufrufe mit einem frischen Kernel starten.
                reset_kernel_for_session(session_id).await;
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialisiert alle Kernel-Tests (gemeinsamer globaler Kernel — sonst racen die Tests).
    async fn kernel_test_lock() -> tokio::sync::MutexGuard<'static, ()> {
        static LOCK: LazyLock<tokio::sync::Mutex<()>> =
            LazyLock::new(|| tokio::sync::Mutex::new(()));
        LOCK.lock().await
    }

    fn require_python() -> bool {
        match find_python() {
            Some(p) => {
                eprintln!("Python gefunden: {}", p);
                true
            }
            None => {
                eprintln!("SKIP: kein Python auf PATH");
                false
            }
        }
    }

    #[tokio::test]
    async fn test_execute_code_basic() {
        let _lock = kernel_test_lock().await;
        if !require_python() {
            return;
        }
        let (stdout, stderr, error) = execute_code("print(1 + 41)", false).await.unwrap();
        assert_eq!(stdout.trim(), "42");
        assert!(stderr.is_empty());
        assert!(error.is_none());
    }

    #[tokio::test]
    async fn test_execute_code_state_persists() {
        let _lock = kernel_test_lock().await;
        if !require_python() {
            return;
        }
        let _ = execute_code("x = 41", false).await.unwrap();
        let (stdout, _, error) = execute_code("print(x + 1)", false).await.unwrap();
        assert_eq!(stdout.trim(), "42");
        assert!(error.is_none());
    }

    #[tokio::test]
    async fn test_execute_code_error_capture() {
        let _lock = kernel_test_lock().await;
        if !require_python() {
            return;
        }
        let (_, _, error) = execute_code("1 / 0", false).await.unwrap();
        assert!(error.as_deref().unwrap_or("").contains("ZeroDivisionError"));
    }

    #[tokio::test]
    async fn test_execute_code_reset() {
        let _lock = kernel_test_lock().await;
        if !require_python() {
            return;
        }
        let _ = execute_code("y = 99", false).await.unwrap();
        // Reset → Variable ist weg
        let (_, _, error) = execute_code("print(y)", true).await.unwrap();
        assert!(error.as_deref().unwrap_or("").contains("NameError"));
    }

    #[tokio::test]
    async fn test_execute_code_utf8_umlauts_and_emojis() {
        let _lock = kernel_test_lock().await;
        if !require_python() {
            return;
        }
        let code = r#"msg = "für Solingen: 9,7 °C · 16,8 l/m² · 🌡️ 💧 📅 ⚠️"
print(msg)
assert "für" in msg and "🌡️" in msg and "l/m²" in msg
"#;
        let (stdout, stderr, error) = execute_code(code, true).await.unwrap();
        assert!(error.is_none(), "unexpected UTF-8 kernel error: {:?}", error);
        assert!(stderr.is_empty(), "unexpected stderr: {}", stderr);
        assert!(stdout.contains("für Solingen: 9,7 °C"));
        assert!(stdout.contains("🌡️ 💧 📅 ⚠️"));
    }

    #[tokio::test]
    async fn test_execute_code_timeout_kills_and_recovers() {
        let _lock = kernel_test_lock().await;
        if !require_python() {
            return;
        }
        let err = execute_code_with_timeout(DEFAULT_KERNEL_SESSION, "import time; time.sleep(10)", true, 1)
            .await
            .expect_err("sleeping kernel must time out");
        assert!(err.to_string().contains("überschritten"));

        let (stdout, _, error) = execute_code("print(123)", false).await.unwrap();
        assert_eq!(stdout.trim(), "123");
        assert!(error.is_none());
    }

    #[tokio::test]
    async fn test_execute_code_sessions_are_isolated() {
        if !require_python() {
            return;
        }
        let (_, _, err_a) = execute_code_for_session("sess-iso-a", "secret_var = 99", true)
            .await
            .unwrap();
        assert!(err_a.is_none());

        let (_, _, err_b) = execute_code_for_session("sess-iso-b", "print(secret_var)", true)
            .await
            .unwrap();
        assert!(
            err_b.as_deref().unwrap_or("").contains("NameError"),
            "Session B must not see variables from Session A: {:?}",
            err_b
        );

        reset_kernel_for_session("sess-iso-a").await;
        reset_kernel_for_session("sess-iso-b").await;
    }

    #[tokio::test]
    async fn test_kernel_rejects_unknown_sandbox_mode_fail_closed() {
        let mut cfg = HashMap::new();
        cfg.insert("permissions.sandbox_mode".into(), "projct".into());
        let limits = crate::sandbox::SandboxLimits::from_configs(&cfg);

        let err_ensure = ensure_kernel_for_session_with_limits("sess-f02-bad", "python", &limits)
            .await
            .expect_err("unknown sandbox_mode must fail closed in ensure_kernel_for_session_with_limits");
        assert!(
            err_ensure.to_string().contains("projct"),
            "error should mention invalid mode: {err_ensure}"
        );

        let err_exec = execute_code_with_limits("sess-f02-bad", "print(1)", false, 5, &limits)
            .await
            .expect_err("unknown sandbox_mode must fail closed in execute_code_with_limits");
        assert!(
            err_exec.to_string().contains("projct"),
            "error should mention invalid mode: {err_exec}"
        );
    }
}
