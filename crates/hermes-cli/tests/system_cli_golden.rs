//! WP-6.4: CLI-Golden-Tests für die 12 System-/Lifecycle-Kommandos
//! (`security`/`approvals`/`dump`/`debug`/`update`/`uninstall`/`acp`/
//! `profile`/`completion`/`dashboard`/`serve`/`webapp`).
//!
//! Isolation (zwei Ebenen, beide pro Test-Run frisch — wie data_cli_golden.rs):
//! - `RUSTY_HERMES_HOME=<tempdir>` — isoliert hermes-auth + skills/bundles-Verzeichnisse
//!   + Sticky-Profil-Datei.
//! - `RUSTY_HERMES_PROFILE=golden-<pid>-<n>` — StateDb::open_default() öffnet damit die
//!   isolierte Profile-DB (leer, ohne Auto-Import) → Config-/Session-Pfade deterministisch.
//!
//! NO_COLOR=1 hält die Ausgabe deterministisch; `stdin_null()` verhindert TTY-Blocking.
//! Gateway-abhängige Tests pinnen `RUSTY_HERMES_GATEWAY_URL` auf einen freien Port, damit
//! ein lokal laufendes Gateway das Ergebnis nicht beeinflusst (keine externen Netzaufrufe).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use hermes_testkit::GoldenRun;

static RUN_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Einmaliges Profil-Name pro Test-Aufruf (PID + Counter → keine Kollisionen bei Parallelität).
fn unique_profile() -> String {
    format!("golden-{}-{}", std::process::id(), RUN_COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// Best-effort-Cleanup der Profile-DB unter %LOCALAPPDATA% bzw. ~/.hermes.
fn remove_profile_dir(name: &str) {
    let roots = [
        std::env::var("LOCALAPPDATA")
            .ok()
            .map(|p| PathBuf::from(p).join("rusty-hermes")),
        std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .ok()
            .map(|p| PathBuf::from(p).join(".hermes")),
    ];
    for root in roots.into_iter().flatten() {
        let _ = std::fs::remove_dir_all(root.join("profiles").join(name));
    }
}

/// Isolierte Umgebung für eine Folge von CLI-Aufrufen (gleiche Profile-DB + Auth-Home).
struct IsolatedEnv {
    profile: String,
    home: tempfile::TempDir,
}

impl IsolatedEnv {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("auth-home tempdir");
        Self {
            profile: unique_profile(),
            home,
        }
    }

    /// Führt `hermes <args…>` in dieser Umgebung aus (120s-Timeout wie die anderen Golden-Rigs).
    async fn run(&self, args: &[&str]) -> Result<hermes_testkit::GoldenOutput> {
        let golden = GoldenRun::new()
            .args(args.to_vec())
            .env("NO_COLOR", "1")
            .env("RUSTY_HERMES_HOME", self.home.path().to_string_lossy())
            .env("RUSTY_HERMES_PROFILE", &self.profile)
            .stdin_null();
        tokio::time::timeout(Duration::from_secs(120), async { golden.run().await })
            .await
            .map_err(|_| anyhow::anyhow!("`hermes {}` timed out", args.join(" ")))?
    }

    /// Wie `run`, aber mit zusätzlichem Env (z. B. RUSTY_HERMES_GATEWAY_URL-Override).
    async fn run_with_env(
        &self,
        args: &[&str],
        extra: &[(&str, &str)],
    ) -> Result<hermes_testkit::GoldenOutput> {
        let mut golden = GoldenRun::new()
            .args(args.to_vec())
            .env("NO_COLOR", "1")
            .env("RUSTY_HERMES_HOME", self.home.path().to_string_lossy())
            .env("RUSTY_HERMES_PROFILE", &self.profile)
            .stdin_null();
        for (k, v) in extra {
            golden = golden.env(*k, *v);
        }
        tokio::time::timeout(Duration::from_secs(120), async { golden.run().await })
            .await
            .map_err(|_| anyhow::anyhow!("`hermes {}` timed out", args.join(" ")))?
    }
}

impl Drop for IsolatedEnv {
    fn drop(&mut self) {
        remove_profile_dir(&self.profile);
    }
}

/// Einmaliger Aufruf in frischer Umgebung (für --help-Seiten & Single-Shots).
async fn run(args: &[&str]) -> Result<hermes_testkit::GoldenOutput> {
    let env = IsolatedEnv::new();
    env.run(args).await
}

// ─────────────────────────────── security ────────────────────────────────

/// `security --help` listet die Subactions; audit-Flags sind Upstream-kompatibel.
#[tokio::test]
async fn security_help_and_audit_flags() -> Result<()> {
    let help = run(&["security", "--help"]).await?;
    help.assert_success();
    for action in ["audit", "advisories"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let audit_help = run(&["security", "audit", "--help"]).await?;
    audit_help.assert_success();
    for flag in ["--fail-on", "--skip-venv", "--skip-plugins", "--skip-mcp"] {
        assert!(audit_help.stdout.contains(flag), "missing '{flag}':\n{}", audit_help.stdout);
    }
    Ok(())
}

/// Isoliertes Home ohne Plugins/MCP → 0 Komponenten, Exit 0 (kein Netzwerk).
#[tokio::test]
async fn security_audit_empty_env() -> Result<()> {
    let out = run(&["security", "audit", "--skip-venv", "--skip-mcp", "--json"]).await?;
    out.assert_success();
    let v: serde_json::Value = serde_json::from_str(&out.stdout).expect("JSON-Ausgabe");
    assert_eq!(v["total_components_scanned"], 0);
    assert_eq!(v["finding_count"], 0);
    Ok(())
}

/// Advisory-Katalog (hartkodiert aus Upstream security_advisories.py) — nur lokale Python-Probe.
#[tokio::test]
async fn security_advisories() -> Result<()> {
    let out = run(&["security", "advisories"]).await?;
    assert!(out.exit_code == 0 || out.exit_code == 1, "{}\n{}", out.stdout, out.stderr);
    out.assert_stdout_contains("shai-hulud-2026-05");
    Ok(())
}

// ─────────────────────────────── approvals ────────────────────────────────

/// `approvals --help` listet suggest/test; test-Verdicts sind deterministisch lokal.
#[tokio::test]
async fn approvals_help_and_test_verdicts() -> Result<()> {
    let help = run(&["approvals", "--help"]).await?;
    help.assert_success();
    for action in ["suggest", "test"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    // Harmlos → ALLOW (Exit 0).
    let out = run(&["approvals", "test", "--", "echo", "hallo"]).await?;
    out.assert_success();
    out.assert_stdout_contains("ALLOW");

    // Destruktiv (Fork-Pattern: git push --force), nicht allowlisted → ASK (Exit 2).
    let out = run(&["approvals", "test", "--", "git", "push", "origin", "main", "--force"]).await?;
    assert_eq!(out.exit_code, 2, "{}\n{}", out.stdout, out.stderr);
    out.assert_stdout_contains("ASK");

    // Hardline (mkfs) → DENY (Exit 3), nie umgehbar.
    let out = run(&["approvals", "test", "--", "mkfs.ext4", "/dev/sda1"]).await?;
    assert_eq!(out.exit_code, 3, "{}\n{}", out.stdout, out.stderr);
    out.assert_stdout_contains("DENY");

    // Isoliertes Backend überspringt die Guards (Upstream-Parität).
    let out = run(&["approvals", "test", "--env-type", "docker", "--", "rm", "-rf", "/"]).await?;
    out.assert_success();
    out.assert_stdout_contains("isoliert");
    Ok(())
}

/// Leere Approval-History → keine Vorschläge (Exit 0, JSON).
#[tokio::test]
async fn approvals_suggest_empty_history() -> Result<()> {
    let out = run(&["approvals", "suggest", "--json"]).await?;
    out.assert_success();
    Ok(())
}

// ─────────────────────────────── dump / debug ────────────────────────────────

/// `dump --help` zeigt --show-keys; der Dump selbst enthält die Sektionen.
#[tokio::test]
async fn dump_help_and_basic() -> Result<()> {
    let help = run(&["dump", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("--show-keys"), "{}", help.stdout);

    let out = run(&["dump"]).await?;
    out.assert_success();
    for needle in ["--- hermes dump ---", "--- end dump ---", "api_keys:", "features:"] {
        out.assert_stdout_contains(needle);
    }
    Ok(())
}

/// `debug --help` listet share/delete; share --local druckt den Report lokal (kein Upload).
#[tokio::test]
async fn debug_help_and_share_local() -> Result<()> {
    let help = run(&["debug", "--help"]).await?;
    help.assert_success();
    for action in ["share", "delete"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let out = run(&["debug", "share", "--local"]).await?;
    out.assert_success();
    out.assert_stdout_contains("--- hermes debug report ---");
    out.assert_stdout_contains("--- end debug report ---");
    Ok(())
}

/// Echtes Log-Tail + Upload auf Paste-Endpunkt (offline Mock) + Ledger + Delete-Roundtrip.
#[tokio::test]
async fn debug_share_upload_and_delete_roundtrip() -> Result<()> {
    use axum::{Router, routing::{delete, post}};
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    let env = IsolatedEnv::new();
    let logs_dir = env.home.path().join("logs");
    std::fs::create_dir_all(&logs_dir)?;
    std::fs::write(
        logs_dir.join("hermes.log"),
        "2026-11-30 INFO daemon started\n2026-11-30 WARN secret=sk-test1234567890abcd leaked\n",
    )?;

    let captured_body: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let deleted_hit = Arc::new(AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let share_url = format!("http://127.0.0.1:{port}/p/abc123");

    let cap_post = Arc::clone(&captured_body);
    let url_post = share_url.clone();
    let del_flag = Arc::clone(&deleted_hit);
    let app = Router::new()
        .route(
            "/",
            post(move |body: String| {
                let cap_post = Arc::clone(&cap_post);
                let url_post = url_post.clone();
                async move {
                    *cap_post.lock().unwrap() = body;
                    format!("{url_post}\n")
                }
            }),
        )
        .route(
            "/p/abc123",
            delete(move || {
                let del_flag = Arc::clone(&del_flag);
                async move {
                    del_flag.store(true, AtomicOrdering::SeqCst);
                    axum::http::StatusCode::OK
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let endpoint = format!("http://127.0.0.1:{port}/");
    let out = env
        .run_with_env(
            &["debug", "share", "--upload", "--yes", "--lines", "10"],
            &[("HERMES_PASTE_ENDPOINT", &endpoint)],
        )
        .await?;
    out.assert_success();
    out.assert_stdout_contains(&share_url);

    let uploaded = captured_body.lock().unwrap().clone();
    assert!(uploaded.contains("INFO daemon started"), "missing log line in:\n{uploaded}");
    assert!(uploaded.contains("***REDACTED***"), "missing redaction in:\n{uploaded}");
    assert!(!uploaded.contains("sk-test1234567890abcd"), "raw secret leaked in:\n{uploaded}");

    let ledger_path = env.home.path().join("debug-pastes.json");
    let ledger = std::fs::read_to_string(&ledger_path)?;
    assert!(ledger.contains(&share_url), "ledger missing URL: {ledger}");

    let del_out = env.run(&["debug", "delete", &share_url]).await?;
    del_out.assert_success();
    assert!(deleted_hit.load(AtomicOrdering::SeqCst), "mock DELETE was not called");
    let ledger_after = std::fs::read_to_string(&ledger_path)?;
    assert!(!ledger_after.contains(&share_url), "ledger still contains URL: {ledger_after}");

    srv.abort();
    Ok(())
}

// ─────────────────────────────── update / uninstall ────────────────────────────────

/// `update --help` zeigt --check; mit explizitem Nicht-Git-Ziel → ehrlicher Fehler (Exit 1), offline.
#[tokio::test]
async fn update_help_and_check_non_git_target() -> Result<()> {
    let help = run(&["update", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("--check"), "{}", help.stdout);

    // repo_path auf ein leeres Nicht-Git-Verzeichnis pinnen → deterministischer Fehlerpfad,
    // ohne Netzwerk (sonst würde der Exe-Pfad als Git-Kandidat gefetcht).
    let env = IsolatedEnv::new();
    let non_git_dir = env.home.path().join("not-a-repo");
    std::fs::create_dir_all(&non_git_dir).unwrap();

    let out = env
        .run(&["config", "set", "update.repo_path", &non_git_dir.to_string_lossy()])
        .await?;
    out.assert_success();

    let out = env.run(&["update", "--check"]).await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    Ok(())
}

/// `uninstall --help` zeigt die Flags; --dry-run listet Artefakte und löscht nichts.
#[tokio::test]
async fn uninstall_help_and_dry_run() -> Result<()> {
    let help = run(&["uninstall", "--help"]).await?;
    help.assert_success();
    for flag in ["--full", "--gui", "--data", "--dry-run"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    let out = run(&["uninstall", "--dry-run"]).await?;
    out.assert_success(); // Dry-Run ändert nichts → Exit 0.
    Ok(())
}

// ─────────────────────────────── acp / profile ────────────────────────────────

/// `acp --help` zeigt die Flags; `--version` & `--check` & EOF-Stdio liefern Exit 0.
#[tokio::test]
async fn acp_help_and_seam() -> Result<()> {
    let help = run(&["acp", "--help"]).await?;
    help.assert_success();
    for flag in ["--version", "--check"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    // Auf leerem Stdin (EOF) beendet sich der ACP-Stdio-Server sauber mit Exit 0.
    let out = run(&["acp"]).await?;
    out.assert_success();

    // --check liefert JSON mit Protokoll-Fähigkeiten (Exit 0).
    let chk = run(&["acp", "--check"]).await?;
    chk.assert_success();
    chk.assert_stdout_contains("\"protocol\": \"acp\"");

    // --version ist eine Info-Ausgabe (Exit 0).
    let out = run(&["acp", "--version"]).await?;
    out.assert_success();
    out.assert_stdout_contains("rainbow-hermes-acp");
    Ok(())
}

/// `profile --help` listet die Subactions.
#[tokio::test]
async fn profile_help() -> Result<()> {
    let help = run(&["profile", "--help"]).await?;
    help.assert_success();
    for action in ["list", "use", "create", "delete", "show"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }
    Ok(())
}

/// create → list → show → use → delete Roundtrip (eigene Profile-Isolierung, Cleanup via Drop).
#[tokio::test]
async fn profile_lifecycle_roundtrip() -> Result<()> {
    let env = IsolatedEnv::new();
    // Eindeutiger Name (PID + Counter), damit kein reales User-Profil kollidiert.
    let name = format!("golden-prof-{}-{}", std::process::id(), RUN_COUNTER.fetch_add(1, Ordering::Relaxed));

    let out = env.run(&["profile", "create", &name]).await?;
    out.assert_success();

    let out = env.run(&["profile", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains(&name);

    let out = env.run(&["profile", "show", &name]).await?;
    out.assert_success();
    out.assert_stdout_contains("Profil:");

    // use → Sticky-Datei im isolierten RUSTY_HERMES_HOME (kein Leak).
    let out = env.run(&["profile", "use", &name]).await?;
    out.assert_success();
    assert!(env.home.path().join("active_profile").is_file(), "Sticky-Datei fehlt");

    // delete --yes entfernt das Profil endgültig.
    let out = env.run(&["profile", "delete", &name, "--yes"]).await?;
    out.assert_success();

    let out = env.run(&["profile", "list"]).await?;
    assert!(!out.stdout.contains(&name), "{}", out.stdout);

    // Best-effort-Cleanup (Panik-Schutz): Profil-Dir unter LOCALAPPDATA entfernen.
    remove_profile_dir(&name);
    Ok(())
}

/// Ungültiger Profilname → ehrlicher Fehler (Exit != 0).
#[tokio::test]
async fn profile_create_invalid_name() -> Result<()> {
    let out = run(&["profile", "create", "Ungültig!"]).await?;
    assert_ne!(out.exit_code, 0, "{}\n{}", out.stdout, out.stderr);
    Ok(())
}

// ─────────────────────────────── completion / dashboard / serve / webapp ────────────────────────────────

/// `completion --help` listet die Shells; bash/zsh/fish liefern echte Skripte.
#[tokio::test]
async fn completion_help_and_shells() -> Result<()> {
    let help = run(&["completion", "--help"]).await?;
    help.assert_success();
    for shell in ["bash", "zsh", "fish"] {
        assert!(help.stdout.contains(shell), "missing '{shell}':\n{}", help.stdout);
    }

    let out = run(&["completion", "bash"]).await?;
    out.assert_success();
    out.assert_stdout_contains("complete -F");
    out.assert_stdout_contains("_rusty-hermes");

    let out = run(&["completion", "zsh"]).await?;
    out.assert_success();
    out.assert_stdout_contains("#compdef");
    out.assert_stdout_contains("compadd");

    let out = run(&["completion", "fish"]).await?;
    out.assert_success();
    out.assert_stdout_contains("complete -c rusty-hermes");

    // Unbekannte Shell → ehrlicher Fehler (Exit 2).
    let out = run(&["completion", "powershell"]).await?;
    assert_eq!(out.exit_code, 2, "{}\n{}", out.stdout, out.stderr);
    Ok(())
}

/// `dashboard --help` zeigt die Flags; ohne laufendes Gateway + --no-spawn → Exit 1.
#[tokio::test]
async fn dashboard_help_and_no_spawn_not_running() -> Result<()> {
    let help = run(&["dashboard", "--help"]).await?;
    help.assert_success();
    for flag in ["--no-open", "--no-spawn"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    // Gateway-URL auf einen freien Port pinnen → deterministisch nicht erreichbar.
    let out = run_with_env(
        &["dashboard", "--no-spawn"],
        &[("RUSTY_HERMES_GATEWAY_URL", "http://127.0.0.1:59999")],
    )
    .await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    Ok(())
}

/// `serve --help` zeigt die Flags (kein Start im Golden-Test).
#[tokio::test]
async fn serve_help() -> Result<()> {
    let help = run(&["serve", "--help"]).await?;
    help.assert_success();
    for flag in ["--port", "--host"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }
    Ok(())
}

/// `webapp --help` zeigt die Flags; --status ohne Gateway → ehrliche Statusmeldung (Exit 0).
#[tokio::test]
async fn webapp_help_and_status_not_running() -> Result<()> {
    let help = run(&["webapp", "--help"]).await?;
    help.assert_success();
    for flag in ["--status", "--build-only", "--sign-out"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    let out = run_with_env(
        &["webapp", "--status"],
        &[("RUSTY_HERMES_GATEWAY_URL", "http://127.0.0.1:59999")],
    )
    .await?;
    out.assert_success();
    out.assert_stdout_contains("nicht erreichbar");
    Ok(())
}

/// `alignment --pillar safety --json` führt das 7-Säulen-Alignment-Gate via CLI aus (Exit 0).
#[tokio::test]
async fn alignment_cli_runs_safety_pillar_json() -> Result<()> {
    let out = run(&["alignment", "--pillar", "safety", "--json"]).await?;
    out.assert_success();
    out.assert_stdout_contains("\"passed\": true");
    out.assert_stdout_contains("\"slug\": \"safety\"");
    Ok(())
}

/// Helper für Env-Overrides (eigene IsolatedEnv, damit Drop-Cleanup greift).
async fn run_with_env(args: &[&str], extra: &[(&str, &str)]) -> Result<hermes_testkit::GoldenOutput> {
    let env = IsolatedEnv::new();
    env.run_with_env(args, extra).await
}
