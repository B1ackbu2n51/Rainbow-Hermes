//! WP-6.1: CLI-Golden-Tests für die 10 Provider-/System-Kommandos
//! (`model`/`moa`/`fallback`/`secrets`/`logout`/`proxy`/`lsp`/`codex-runtime`/`setup`/`migrate`).
//!
//! Isolation (zwei Ebenen, beide pro Test-Run frisch):
//! - `RUSTY_HERMES_HOME=<tempdir>` — isoliert den hermes-auth-Credential-Pool (inkl. des
//!   Global-Fallback-Merges, der unterhalb von state_root auflöst).
//! - `RUSTY_HERMES_PROFILE=golden-<pid>-<n>` — StateDb::open_default() öffnet damit die
//!   isolierte Profile-DB `%LOCALAPPDATA%\rusty-hermes\profiles\<name>\hermes.db` (leer,
//!   ohne Auto-Import). Damit sind Config-Lese- UND -Schreibpfade deterministisch.
//!
//! NO_COLOR=1 hält die Ausgabe deterministisch (colored deaktiviert sich auf Pipes ohnehin).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use hermes_testkit::GoldenRun;

static RUN_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Einmalige Profil-Name pro Test-Aufruf (PID + Counter → keine Kollisionen bei Parallelität).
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
            .env("RUSTY_HERMES_PROFILE", &self.profile);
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

// ─────────────────────────────── model ──────────────────────────────────────

/// `model --help` listet alle vier Subactions; `show` auf leerem Profil zeigt Defaults.
#[tokio::test]
async fn model_help_and_show_defaults() -> Result<()> {
    let help = run(&["model", "--help"]).await?;
    help.assert_success();
    for action in ["show", "list", "set", "switch"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    // Profil-Anzeige liefert Provider, Modell (leer → "(nicht gesetzt)" oder Seed) und Endpoint.
    let out = run(&["model", "show"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Provider:");
    out.assert_stdout_contains("lmstudio");
    out.assert_stdout_contains("Modell:");
    out.assert_stdout_contains("Endpoint:");
    Ok(())
}

// ─────────────────────────────── moa ────────────────────────────────────────

/// `moa --help` listet alle Subactions; set → list → show Roundtrip + Slot-Validierung.
#[tokio::test]
async fn moa_help_set_list_show_roundtrip() -> Result<()> {
    let help = run(&["moa", "--help"]).await?;
    help.assert_success();
    for action in ["list", "show", "set", "clear"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env
        .run(&[
            "moa",
            "set",
            "testpreset",
            "--ref",
            "openai:gpt-5.5",
            "--agg",
            "openrouter:anthropic/claude-opus-4.8",
        ])
        .await?;
    out.assert_success();
    out.assert_stdout_contains("MoA-Preset gespeichert");
    out.assert_stdout_contains("testpreset");

    let out = env.run(&["moa", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Mixture of Agents presets");
    out.assert_stdout_contains("testpreset");
    out.assert_stdout_contains("openai:gpt-5.5");
    out.assert_stdout_contains("anthropic/claude-opus-4.8");

    let out = env.run(&["moa", "show", "testpreset"]).await?;
    out.assert_success();
    out.assert_stdout_contains("\"provider\": \"openai\"");

    // Ungültiger Slot (kein 'provider:model') → Fehler + Non-Zero-Exit.
    let out = env.run(&["moa", "set", "bad", "--ref", "nocolonhere"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("Ungültiger Slot"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ───────────────────────────── fallback ─────────────────────────────────────

/// `fallback --help` listet alle Subactions; add → list → remove Roundtrip auf leerem Profil.
#[tokio::test]
async fn fallback_help_add_list_remove_roundtrip() -> Result<()> {
    let help = run(&["fallback", "--help"]).await?;
    help.assert_success();
    for action in ["list", "add", "remove", "clear"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["fallback", "add", "ollama", "llama3.2"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Fallback hinzugefügt");
    out.assert_stdout_contains("ollama:llama3.2");

    let out = env.run(&["fallback", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Fallback-Kette");
    out.assert_stdout_contains("llama3.2");

    let out = env.run(&["fallback", "remove", "1"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Fallback entfernt");

    let out = env.run(&["fallback", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Keine Fallback-Provider konfiguriert.");
    Ok(())
}

// ───────────────────────────── secrets ──────────────────────────────────────

/// `secrets --help` listet die Quellen; set → show → remove Roundtrip + Key-Validierung.
#[tokio::test]
async fn secrets_help_set_show_remove_roundtrip() -> Result<()> {
    let help = run(&["secrets", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("bitwarden"), "{}", help.stdout);
    assert!(help.stdout.contains("onepassword"), "{}", help.stdout);

    let bw_help = run(&["secrets", "bitwarden", "--help"]).await?;
    bw_help.assert_success();
    for action in ["status", "show", "set", "remove"] {
        assert!(bw_help.stdout.contains(action), "missing '{action}':\n{}", bw_help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["secrets", "bitwarden", "set", "enabled", "true"]).await?;
    out.assert_success();
    out.assert_stdout_contains("secrets.bitwarden.enabled = true");

    let out = env.run(&["secrets", "bitwarden", "show"]).await?;
    out.assert_success();
    out.assert_stdout_contains("secrets.bitwarden.enabled");
    out.assert_stdout_contains("true");

    let out = env.run(&["secrets", "bitwarden", "remove", "enabled"]).await?;
    out.assert_success();
    out.assert_stdout_contains("entfernt: secrets.bitwarden.enabled");

    // Unbekannter Key → Fehler + Non-Zero-Exit.
    let out = env.run(&["secrets", "bitwarden", "set", "bogus_key", "x"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("Unbekannter Key"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ───────────────────────────── logout ───────────────────────────────────────

/// `logout --help` zeigt den Provider-Flag; leeres (isoliertes) Pool → ehrliche Meldung.
#[tokio::test]
async fn logout_help_and_honest_empty_pool() -> Result<()> {
    let help = run(&["logout", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("--provider"), "{}", help.stdout);

    // Isolierte Auth-Home → Pool leer → ehrliche "nichts zu entfernen"-Meldung, Exit 0.
    let out = run(&["logout", "--provider", "nous"]).await?;
    out.assert_success();
    out.assert_stdout_contains("hat keine Credentials im Pool — nichts zu entfernen.");
    Ok(())
}

// ───────────────────────────── proxy ────────────────────────────────────────

/// `proxy --help` listet alle Subactions; providers + status (isoliert → not logged in).
#[tokio::test]
async fn proxy_help_providers_status() -> Result<()> {
    let help = run(&["proxy", "--help"]).await?;
    help.assert_success();
    for action in ["start", "status", "providers"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let out = run(&["proxy", "providers"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Available proxy upstream providers:");
    out.assert_stdout_contains("nous");
    out.assert_stdout_contains("xai");

    // Isolierte Auth-Home → beide Adapter ohne Credential.
    let out = run(&["proxy", "status"]).await?;
    out.assert_success();
    assert!(out.stdout.contains("[nous"), "{}", out.stdout);
    assert!(out.stdout.contains("[xai"), "{}", out.stdout);
    out.assert_stdout_contains("not logged in");
    Ok(())
}

// ───────────────────────────── lsp ──────────────────────────────────────────

/// `lsp --help` listet alle Subactions; add → list → remove Roundtrip + Builtin-Schutz.
#[tokio::test]
async fn lsp_help_add_list_remove_roundtrip() -> Result<()> {
    let help = run(&["lsp", "--help"]).await?;
    help.assert_success();
    for action in ["status", "list", "add", "remove", "enable", "disable", "which"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env
        .run(&["lsp", "add", "my-lsp", "--command", "my-lsp-bin", "--ext", ".foo,.bar"])
        .await?;
    out.assert_success();
    out.assert_stdout_contains("Custom-Server angelegt");

    let out = env.run(&["lsp", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("my-lsp (custom)");

    let out = env.run(&["lsp", "remove", "my-lsp"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Custom-Server entfernt");

    // Builtin-Servers dürfen nicht als Custom angelegt werden.
    let out = env.run(&["lsp", "add", "rust-analyzer", "--command", "x"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("eingebauter Server"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ─────────────────────────── codex-runtime ──────────────────────────────────

/// `codex-runtime --help` listet status/migrate; status zeigt Runtime-Default + CLI-Check.
#[tokio::test]
async fn codex_runtime_help_and_status() -> Result<()> {
    let help = run(&["codex-runtime", "--help"]).await?;
    help.assert_success();
    for action in ["status", "migrate"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    // Leeres Profil → openai_runtime-Default 'auto'; codex-CLI-Zeile immer vorhanden.
    let out = run(&["codex-runtime", "status"]).await?;
    out.assert_success();
    out.assert_stdout_contains("openai_runtime:");
    out.assert_stdout_contains("auto");
    out.assert_stdout_contains("codex CLI:");
    Ok(())
}

// ───────────────────────────── setup ────────────────────────────────────────

/// `setup --help` zeigt die Flags; non-interactive Wizard schreibt Config + Summary.
#[tokio::test]
async fn setup_help_non_interactive_and_bad_section() -> Result<()> {
    let help = run(&["setup", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("--non-interactive"), "{}", help.stdout);
    assert!(help.stdout.contains("--reset"), "{}", help.stdout);

    // Non-TTY + --yes → Defaults, keine Prompts; Summary wie upstream setup_summary.py.
    let out = run(&["setup", "all", "--yes"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Setup abgeschlossen");
    out.assert_stdout_contains("Provider:");
    out.assert_stdout_contains("Gateway");
    out.assert_stdout_contains("Toolset");
    out.assert_stdout_contains("Nächste Schritte");

    // Unbekannte Sektion → Fehler + Non-Zero-Exit.
    let out = run(&["setup", "bogus-section"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("Unbekannte Sektion"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ───────────────────────────── migrate ──────────────────────────────────────

/// `migrate --help` listet xai/relay; Dry-Run meldet retired Modelle, --apply schreibt.
#[tokio::test]
async fn migrate_help_xai_dry_run_and_apply() -> Result<()> {
    let help = run(&["migrate", "--help"]).await?;
    help.assert_success();
    for action in ["xai", "relay"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    // Retired xAI-Modell in die (isolierte) Config schreiben.
    let out = env.run(&["config", "set", "model", "grok-3"]).await?;
    out.assert_success();

    // Dry-Run (Default): findet das Modell, schreibt nichts.
    let out = env.run(&["migrate", "xai"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Veraltete xAI-Modelle");
    out.assert_stdout_contains("'grok-3' → 'grok-4.3'");
    out.assert_stdout_contains("Dry-Run — keine Änderungen geschrieben (nutze --apply).");

    // Apply: schreibt den Replacement + Backup-Key.
    let out = env.run(&["migrate", "xai", "--apply"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Einträge migriert");

    // Zweiter Scan ist sauber → Migration idempotent.
    let out = env.run(&["migrate", "xai"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Keine veralteten xAI-Modelle in der Config gefunden.");
    Ok(())
}
