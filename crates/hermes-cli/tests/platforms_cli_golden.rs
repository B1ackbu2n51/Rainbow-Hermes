//! WP-6.5: CLI-Golden-Tests für die 7 Platform-/Messaging-Kommandos
//! (`whatsapp`/`whatsapp-cloud`/`slack`/`send`/`logs`/`prompt-size`/`login`).
//!
//! Isolation (zwei Ebenen, beide pro Test-Run frisch — wie system_cli_golden.rs):
//! - `RUSTY_HERMES_HOME=<tempdir>` — isoliert hermes-auth + logs/skills-Verzeichnisse.
//!   tempfile::TempDir liefert einen nativen Windows-Pfad, damit die CLI (native Exe) den
//!   Env-Wert ohne MSYS-Pfadübersetzung auflösen kann.
//! - `RUSTY_HERMES_PROFILE=golden-<pid>-<n>` — StateDb::open_default() öffnet damit die
//!   isolierte Profile-DB (leer, ohne Auto-Import) → Config-/Session-Pfade deterministisch.
//!
//! NO_COLOR=1 hält die Ausgabe deterministisch; `stdin_null()` verhindert TTY-Blocking.
//! Keine externen Netzaufrufe: `send`-Tests nutzen fehlende Credentials oder einen geschlossenen
//! Loopback-Port (Connection-Refused), nie echte Plattform-APIs.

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

/// Isolierte Umgebung für eine Folge von CLI-Aufrufe (gleiche Profile-DB + Auth-/Logs-Home).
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

    /// Legt eine Logdatei unter `<home>/logs/<name>` an (für die `logs`-Tail-Tests).
    fn write_log(&self, name: &str, content: &str) {
        let dir = self.home.path().join("logs");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), content).unwrap();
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

/// Helper: stderr-Contains-Assertion (testkit hat nur assert_stdout_contains; stderr ist public).
fn assert_stderr(out: &hermes_testkit::GoldenOutput, needle: &str) {
    assert!(
        out.stderr.contains(needle),
        "expected stderr to contain {:?}:\n--- stderr ---\n{}",
        needle,
        out.stderr
    );
}

// ─────────────────────────────── whatsapp / whatsapp-cloud ──────────────────

/// `whatsapp --help` zeigt die Flags; Setup schreibt echte Config-Keys + ehrliche Seam (G1).
#[tokio::test]
async fn whatsapp_help_and_setup() -> Result<()> {
    let help = run(&["whatsapp", "--help"]).await?;
    help.assert_success();
    for flag in ["--mode", "--allowed-users", "--enable", "--disable"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    // Repräsentativer Aufruf: Mode + Allowlist setzen → Status + ehrliche Seam (Exit 0).
    let out = run(&["whatsapp", "--mode", "bot", "--allowed-users", "15551234567"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Modus:");
    out.assert_stdout_contains("bot");
    out.assert_stdout_contains("nicht verfügbar"); // ehrliche Seam (G1)

    // Ungültiger Modus → ehrlicher Fehler (Exit != 0).
    let bad = run(&["whatsapp", "--mode", "bogus"]).await?;
    assert_ne!(bad.exit_code, 0, "{}\n{}", bad.stdout, bad.stderr);
    Ok(())
}

/// `whatsapp-cloud --help` zeigt die Flags; Setup schreibt Config-Keys + ehrliche Seam (G1).
#[tokio::test]
async fn whatsapp_cloud_help_and_setup() -> Result<()> {
    let help = run(&["whatsapp-cloud", "--help"]).await?;
    help.assert_success();
    for flag in ["--token", "--verify-token", "--webhook-url"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    let out = run(&["whatsapp-cloud", "--token", "abc123", "--enable"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Access-Token:");
    out.assert_stdout_contains("gesetzt");
    out.assert_stdout_contains("nicht verfügbar"); // ehrliche Seam (G1)
    Ok(())
}

// ─────────────────────────────── slack manifest ──────────────────────────────

/// `slack manifest --help` zeigt die Flags; Manifest ist gültiges Slack-JSON.
#[tokio::test]
async fn slack_manifest_help_and_json() -> Result<()> {
    let help = run(&["slack", "manifest", "--help"]).await?;
    help.assert_success();
    for flag in ["--write", "--name", "--slashes-only", "--agent-view", "--no-assistant"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    // Volles Manifest → gültiges JSON mit slash_commands + bot-scopes.
    let out = run(&["slack", "manifest"]).await?;
    out.assert_success();
    let v: serde_json::Value = serde_json::from_str(&out.stdout).expect("Manifest-JSON");
    assert!(!v["features"]["slash_commands"].as_array().unwrap().is_empty());
    assert!(!v["oauth_config"]["scopes"]["bot"].as_array().unwrap().is_empty());
    assert_eq!(v["settings"]["socket_mode_enabled"], true);

    // --slashes-only → nur das features.slash_commands-Array.
    let out = run(&["slack", "manifest", "--slashes-only"]).await?;
    out.assert_success();
    let v: serde_json::Value = serde_json::from_str(&out.stdout).expect("slashes-only JSON");
    assert!(!v["features"]["slash_commands"].as_array().unwrap().is_empty());
    assert!(v.get("display_information").is_none());

    // Validierung: zu kurze Long-Description → Exit 2.
    let short = "x".repeat(10);
    let out = run(&["slack", "manifest", "--long-description", &short]).await?;
    assert_eq!(out.exit_code, 2, "{}\n{}", out.stdout, out.stderr);
    Ok(())
}

// ─────────────────────────────── send ────────────────────────────────────────

/// `send --help` zeigt die Flags; --list + ehrliche Fehlerpfade (kein externes Netz).
#[tokio::test]
async fn send_help_list_and_errors() -> Result<()> {
    let help = run(&["send", "--help"]).await?;
    help.assert_success();
    for flag in ["--to", "--file", "--subject", "--list", "--json"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    // --list ohne konfigurierte Plattformen → Exit 0 + Hinweis.
    let out = run(&["send", "--list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Keine Messaging-Plattformen");

    // Bare platform ohne Home-Channel → ehrlicher Fehler (Exit 1).
    let out = run(&["send", "--to", "telegram", "hallo"]).await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    assert_stderr(&out, "kein Standard-Chat");

    // Plattform ohne nativen Rust-Adapter → ehrliche Seam (Exit 1).
    let out = run(&["send", "--to", "whatsapp:1234567890", "hallo"]).await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    assert_stderr(&out, "keinen nativen Adapter");

    // Fehlendes --to → Usage-Fehler (Exit 2).
    let out = run(&["send", "hallo"]).await?;
    assert_eq!(out.exit_code, 2, "{}\n{}", out.stdout, out.stderr);
    Ok(())
}

/// `send` mit konfiguriertem Telegram + geschlossenem Loopback-Port → echter Adapter-Aufruf
/// (Connection-Refused), kein externes Netz. Beweist die echte Adapter-Wiring.
#[tokio::test]
async fn send_real_adapter_call_loopback() -> Result<()> {
    let env = IsolatedEnv::new();
    env.run(&["config", "set", "telegram.bot_token", "test-token"]).await?.assert_success();
    // Geschlossener Loopback-Port → deterministischer Connection-Refused (kein externes Netz).
    env.run(&["config", "set", "telegram.api_base", "http://127.0.0.1:59998"]).await?.assert_success();

    let out = env.run(&["send", "--to", "telegram:42", "hello world"]).await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    // Der Adapter hat den echten Telegram-Endpunkt aufgerufen (bottest-token/sendMessage).
    assert_stderr(&out, "sendMessage");

    // --json liefert ein strukturiertes Fehler-Ergebnis.
    let out = env.run(&["send", "--to", "telegram:42", "hello", "--json"]).await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    let v: serde_json::Value = serde_json::from_str(&out.stdout).expect("JSON-Fehler");
    assert!(v["error"].as_str().is_some());
    Ok(())
}

// ─────────────────────────────── logs ────────────────────────────────────────

/// `logs --help` zeigt die Flags; list + ehrlicher "nicht gefunden"-Pfad (G1).
#[tokio::test]
async fn logs_help_list_and_not_found() -> Result<()> {
    let help = run(&["logs", "--help"]).await?;
    help.assert_success();
    for flag in ["--lines", "--follow", "--level", "--session", "--since", "--component"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    // list ohne Log-Verzeichnis → Exit 0 + Hinweis.
    let out = run(&["logs", "list"]).await?;
    out.assert_success();

    // Default (agent) ohne Datei → ehrlicher Fehler (Exit 1).
    let out = run(&["logs"]).await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    assert_stderr(&out, "nicht gefunden");

    // Ungültiges --level → ehrlicher Fehler (Exit 1).
    let out = run(&["logs", "--level", "BOGUS"]).await?;
    assert_eq!(out.exit_code, 1, "{}\n{}", out.stdout, out.stderr);
    Ok(())
}

/// `logs` liest echte Logdateien: Tail + Level-Filter (deterministisch, isoliertes Home).
#[tokio::test]
async fn logs_tail_and_level_filter() -> Result<()> {
    let env = IsolatedEnv::new();
    env.write_log(
        "agent.log",
        "2026-11-11 10:00:00 INFO agent.run: started\n\
         2026-11-11 10:00:01 ERROR tools.terminal_tool: boom\n\
         2026-11-11 10:00:02 DEBUG cli: detail\n",
    );

    // Tail zeigt alle Zeilen (Exit 0).
    let out = env.run(&["logs", "-n", "5"]).await?;
    out.assert_success();
    out.assert_stdout_contains("started");
    out.assert_stdout_contains("boom");

    // Level-Filter → nur die ERROR-Zeile.
    let out = env.run(&["logs", "--level", "ERROR"]).await?;
    out.assert_success();
    out.assert_stdout_contains("boom");
    assert!(!out.stdout.contains("started"), "{}", out.stdout);

    // list zeigt jetzt die Datei mit Größe/Alter (Exit 0).
    let out = env.run(&["logs", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("agent.log");
    Ok(())
}

// ─────────────────────────────── prompt-size ─────────────────────────────────

/// `prompt-size --help` zeigt die Flags; echte Berechnung (System-Prompt + Tool-Schemas).
#[tokio::test]
async fn prompt_size_help_and_breakdown() -> Result<()> {
    let help = run(&["prompt-size", "--help"]).await?;
    help.assert_success();
    for flag in ["--platform", "--json"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    // Menschliche Ausgabe: echte Zahlen aus dem Fork-Prompt-Builder.
    let out = run(&["prompt-size"]).await?;
    out.assert_success();
    out.assert_stdout_contains("System-Prompt gesamt");
    out.assert_stdout_contains("Tool-Schemas");

    // JSON-Ausgabe: strukturierte Breakdown (echte Werte > 0).
    let out = run(&["prompt-size", "--json"]).await?;
    out.assert_success();
    let v: serde_json::Value = serde_json::from_str(&out.stdout).expect("JSON-Breakdown");
    assert!(v["system_prompt"]["bytes"].as_u64().unwrap() > 0);
    assert!(v["tools"]["count"].as_u64().unwrap() > 0);
    assert!(v["tools"]["json_bytes"].as_u64().unwrap() > 0);
    Ok(())
}

// ─────────────────────────────── login (hidden, deprecated) ──────────────────

/// `login` ist hidden in --help; expliziter Aufruf zeigt die Deprecation-Meldung (Exit 0).
#[tokio::test]
async fn login_hidden_and_deprecated() -> Result<()> {
    // Hidden: kein "login"-Kommando-Eintrag in der Top-Level-Hilfe.
    let help = run(&["--help"]).await?;
    help.assert_success();
    assert!(
        !help.stdout.contains("\n    login"),
        "login sollte hidden sein:\n{}",
        help.stdout
    );

    // Expliziter Aufruf (auch mit Flags) → Deprecation-Meldung, Exit 0.
    let out = run(&["login", "--provider", "anthropic"]).await?;
    out.assert_success();
    out.assert_stdout_contains("veraltet");
    Ok(())
}
