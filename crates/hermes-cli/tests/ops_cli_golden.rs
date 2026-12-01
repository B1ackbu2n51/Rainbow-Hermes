//! WP-6.2: CLI-Golden-Tests für die 13 Ops-Kommandos
//! (`browser`/`worktree`/`egress`/`pause`/`resume`/`webhook`/`peer`/`portal`/`project`/
//! `hooks`/`pairing`/`console`/`skin`).
//!
//! Isolation (zwei Ebenen, beide pro Test-Run frisch):
//! - `RUSTY_HERMES_HOME=<tempdir>` — isoliert hermes-auth + pairing-Store + egress-Config.
//! - `RUSTY_HERMES_PROFILE=golden-<pid>-<n>` — StateDb::open_default() öffnet damit die
//!   isolierte Profile-DB (leer, ohne Auto-Import) → Config-Lese-/Schreibpfade deterministisch.
//!
//! NO_COLOR=1 hält die Ausgabe deterministisch; `stdin_null()` verhindert TTY-Blocking
//! bei interaktiven Kommandos (`console`).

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

/// Isolierte Umgebung für eine Folge von CLI-Aufrufe (gleiche Profile-DB + Auth-Home).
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

// ─────────────────────────────── browser ────────────────────────────────────

/// `browser --help` listet close-profile; unbekannter Browser → ehrlicher Fehler.
/// (close-profile selbst wird NICHT ausgeführt: es scannt das ECHTE LOCALAPPDATA-Profil-Dir
/// und würde laufende Browser des Users killen.)
#[tokio::test]
async fn browser_help_and_unknown_browser_error() -> Result<()> {
    let help = run(&["browser", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("close-profile"), "{}", help.stdout);

    let out = run(&["browser", "close-profile", "--browser", "bogus"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("unknown browser 'bogus'"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ─────────────────────────────── worktree ───────────────────────────────────

/// `worktree --help` listet list/prune/restore; leeres (isoliertes) Home → keine Worktrees.
#[tokio::test]
async fn worktree_help_and_empty_list() -> Result<()> {
    let help = run(&["worktree", "--help"]).await?;
    help.assert_success();
    for action in ["list", "prune", "restore"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let out = run(&["worktree", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No worktrees found.");
    Ok(())
}

// ─────────────────────────────── egress ─────────────────────────────────────

/// `egress --help` listet den Lifecycle; status meldet ehrlich die WP-6.2-Seam (G1).
#[tokio::test]
async fn egress_help_and_honest_status() -> Result<()> {
    let help = run(&["egress", "--help"]).await?;
    help.assert_success();
    for action in ["install", "setup", "start", "stop", "restart", "reload", "status", "disable", "config"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let out = run(&["egress", "status"]).await?;
    out.assert_success();
    out.assert_stdout_contains("not available in the Rust fork");
    out.assert_stdout_contains("disabled");
    Ok(())
}

// ───────────────────────────── pause / resume ───────────────────────────────

/// `pause --reason` → State-Flag; `resume` hebt es auf (Roundtrip in isoliertem Profil).
#[tokio::test]
async fn pause_resume_roundtrip() -> Result<()> {
    let help = run(&["pause", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("--reason"), "{}", help.stdout);

    let resume_help = run(&["resume", "--help"]).await?;
    resume_help.assert_success();

    let env = IsolatedEnv::new();
    let out = env.run(&["pause", "--reason", "golden-test"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Hermes paused");
    out.assert_stdout_contains("golden-test");
    out.assert_stdout_contains("pause.active");

    let out = env.run(&["resume"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Hermes resumed");
    Ok(())
}

// ─────────────────────────────── webhook ────────────────────────────────────

/// `webhook subscribe` → list zeigt die Route; remove räumt auf.
#[tokio::test]
async fn webhook_subscribe_list_remove_roundtrip() -> Result<()> {
    let help = run(&["webhook", "--help"]).await?;
    help.assert_success();
    for action in ["subscribe", "list", "remove", "test"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["webhook", "subscribe", "test-route", "Test-Prompt"]).await?;
    out.assert_success();

    let out = env.run(&["webhook", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("test-route");
    out.assert_stdout_contains("/api/webhooks/test-route");

    let out = env.run(&["webhook", "remove", "test-route"]).await?;
    out.assert_success();

    let out = env.run(&["webhook", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No webhook subscriptions.");
    Ok(())
}

// ─────────────────────────────── peer ───────────────────────────────────────

/// `peer add` → list zeigt Bot + URL; remove räumt auf (inkl. Key-Env).
#[tokio::test]
async fn peer_add_list_remove_roundtrip() -> Result<()> {
    let help = run(&["peer", "--help"]).await?;
    help.assert_success();
    for action in ["add", "list", "remove", "dm", "run", "status", "stop"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["peer", "add", "testbot", "http://127.0.0.1:9999", "--note", "smoke"]).await?;
    out.assert_success();
    out.assert_stdout_contains("registered");

    let out = env.run(&["peer", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("testbot");
    out.assert_stdout_contains("http://127.0.0.1:9999");

    let out = env.run(&["peer", "remove", "testbot"]).await?;
    out.assert_success();

    let out = env.run(&["peer", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No peers registered.");
    Ok(())
}

// ─────────────────────────────── portal ─────────────────────────────────────

/// `portal info` zeigt ehrlichen Auth-Status (isoliertes Home → not logged in).
#[tokio::test]
async fn portal_info_honest_status() -> Result<()> {
    let help = run(&["portal", "--help"]).await?;
    help.assert_success();
    for action in ["info", "login", "open", "tools"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let out = run(&["portal", "info"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Nous Portal");
    out.assert_stdout_contains("not logged in");
    Ok(())
}

// ─────────────────────────────── project ────────────────────────────────────

/// `project create` → list zeigt das Projekt (isoliertes Profil).
#[tokio::test]
async fn project_create_list_roundtrip() -> Result<()> {
    let help = run(&["project", "--help"]).await?;
    help.assert_success();
    for action in ["create", "list", "show", "add-folder", "remove-folder", "rename", "set-primary", "use"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["project", "create", "smokeproj"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Created project smokeproj");

    let out = env.run(&["project", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("smokeproj");
    Ok(())
}

// ─────────────────────────────── hooks ──────────────────────────────────────

/// `hooks --help` listet die Subactions; doctor auf leerem Profil → ehrliche Meldung.
#[tokio::test]
async fn hooks_help_and_empty_doctor() -> Result<()> {
    let help = run(&["hooks", "--help"]).await?;
    help.assert_success();
    for action in ["list", "test", "revoke", "doctor"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let out = run(&["hooks", "doctor"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No shell hooks configured");
    Ok(())
}

// ─────────────────────────────── pairing ────────────────────────────────────

/// `pairing list` auf isoliertem Home → keine Pairings (Store leer).
#[tokio::test]
async fn pairing_list_empty() -> Result<()> {
    let help = run(&["pairing", "--help"]).await?;
    help.assert_success();
    for action in ["list", "approve", "revoke", "clear-pending"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let out = run(&["pairing", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No pairings (pending or approved).");
    Ok(())
}

// ─────────────────────────────── console ────────────────────────────────────

/// `console` mit EOF-Stdin beendet sich sauber (Banner + bye, Exit 0) — kein TTY-Blocking.
#[tokio::test]
async fn console_eof_clean_exit() -> Result<()> {
    let help = run(&["console", "--help"]).await?;
    help.assert_success();

    let out = run(&["console"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Hermes console");
    out.assert_stdout_contains("bye.");
    Ok(())
}

// ─────────────────────────────── skin ───────────────────────────────────────

/// `skin use mono` → list markiert mono als aktiv (Config-Key display.skin).
#[tokio::test]
async fn skin_use_list_roundtrip() -> Result<()> {
    let help = run(&["skin", "--help"]).await?;
    help.assert_success();
    for action in ["list", "use", "set"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["skin", "use", "mono"]).await?;
    out.assert_success();
    out.assert_stdout_contains("active skin → mono");

    let out = env.run(&["skin", "list"]).await?;
    out.assert_success();
    assert!(out.stdout.contains("* mono"), "{}", out.stdout);
    Ok(())
}
