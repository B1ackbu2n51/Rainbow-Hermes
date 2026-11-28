//! Phase 1: `execute_code` — Python-Bridge mit persistentem Kernel (JSON-Lines-Protokoll).
//!
//! - Ein `python -u`-Prozess läuft dauerhaft; jeder Aufruf sendet eine JSON-Zeile
//!   `{"code": "..."}` und liest genau eine Antwort-Zeile `{"stdout","stderr","error"}`.
//! - Der Interpreter-Zustand (Variablen, Imports) bleibt zwischen Aufrufen erhalten.
//! - Fällt der Kernel aus, wird er automatisch neu gestartet und der Aufruf einmal wiederholt.

use std::sync::{LazyLock, OnceLock};
use tokio::io::AsyncWriteExt;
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

struct KernelState {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    /// Rest-Bytes zwischen JSON-Zeilen (Antwort kann in mehreren Chunks ankommen).
    stdout_buf: Vec<u8>,
}

static CODE_KERNEL: LazyLock<tokio::sync::Mutex<Option<KernelState>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));

/// Lock auf den Kernel-Zustand (tokio-Mutex: Guard darf über Await-Punkte gehalten werden).
async fn kernel_lock() -> tokio::sync::MutexGuard<'static, Option<KernelState>> {
    CODE_KERNEL.lock().await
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

/// Startet (neu) den Kernel-Prozess.
fn start_kernel(python: &str) -> anyhow::Result<KernelState> {
    let mut child = Command::new(python)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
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
    })
}

/// Prüft, ob der Kernel-Prozess noch läuft.
fn kernel_alive(state: &mut KernelState) -> bool {
    state.child.try_wait().map(|s| s.is_none()).unwrap_or(false)
}

/// Startet den Kernel, falls nicht vorhanden oder tot.
async fn ensure_kernel(python: &str) -> anyhow::Result<()> {
    let mut guard = kernel_lock().await;
    let alive = if let Some(s) = guard.as_mut() {
        kernel_alive(s)
    } else {
        false
    };
    if !alive {
        *guard = Some(start_kernel(python)?);
    }
    Ok(())
}

/// Beendet den Kernel (nächster Aufruf startet frisch).
pub async fn reset_kernel() {
    let mut guard = kernel_lock().await;
    if let Some(state) = guard.as_mut() {
        let _ = state.child.kill().await;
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

/// Führt Python-Code im persistenten Kernel aus und liefert (stdout, stderr, error).
pub async fn execute_code(
    code: &str,
    reset: bool,
) -> anyhow::Result<(String, String, Option<String>)> {
    execute_code_with_timeout(code, reset, CODE_TIMEOUT_SECS).await
}

/// Wie `execute_code`, aber mit konfigurierbarem Timeout in Sekunden.
pub async fn execute_code_with_timeout(
    code: &str,
    reset: bool,
    timeout_secs: u64,
) -> anyhow::Result<(String, String, Option<String>)> {
    let python = find_python().ok_or_else(|| {
        anyhow::anyhow!("Kein Python-Interpreter gefunden (python/python3 nicht auf PATH)")
    })?;

    if reset {
        reset_kernel().await;
    }
    ensure_kernel(python).await?;

    let mut attempts = 0u32;
    loop {
        attempts += 1;
        let outcome: anyhow::Result<(String, String, Option<String>)> = {
            let mut guard = kernel_lock().await;
            let state = match guard.as_mut() {
                Some(s) => s,
                None => return Err(anyhow::anyhow!("Kernel nicht verfügbar")),
            };

            let payload = serde_json::json!({ "code": code }).to_string() + "\n";
            if let Err(e) = state.stdin.write_all(payload.as_bytes()).await {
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
                // Kernel gestorben? → neu starten und einmal erneut versuchen
                let mut guard = kernel_lock().await;
                let dead = guard
                    .as_mut()
                    .and_then(|s| s.child.try_wait().ok())
                    .flatten()
                    .is_some();
                drop(guard);
                if dead && attempts < 2 {
                    reset_kernel().await;
                    ensure_kernel(python).await?;
                    continue;
                }
                // Bei Timeout / hängendem oder desynchronisiertem Kernel Prozess sauber beenden,
                // damit nachfolgende Aufrufe mit einem frischen Kernel starten.
                reset_kernel().await;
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
        let err = execute_code_with_timeout("import time; time.sleep(10)", true, 1)
            .await
            .expect_err("sleeping kernel must time out");
        assert!(err.to_string().contains("überschritten"));

        let (stdout, _, error) = execute_code("print(123)", false).await.unwrap();
        assert_eq!(stdout.trim(), "123");
        assert!(error.is_none());
    }
}
