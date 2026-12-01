//! WP-6.3: CLI-Golden-Tests für die 14 Data-/Management-Kommandos
//! (`backup`/`checkpoints`/`import`/`bundles`/`curator`/`pets`/`journey`/
//! `computer-use`/`connectors`/`insights`/`usage`/`monitoring`/`vault`/`verify`).
//!
//! Isolation (zwei Ebenen, beide pro Test-Run frisch):
//! - `RUSTY_HERMES_HOME=<tempdir>` — isoliert hermes-auth + pets/skills/bundles-Verzeichnisse.
//! - `RUSTY_HERMES_PROFILE=golden-<pid>-<n>` — StateDb::open_default() öffnet damit die
//!   isolierte Profile-DB (leer, ohne Auto-Import) → Config-/Vault-/Checkpoint-Pfade deterministisch.
//!
//! NO_COLOR=1 hält die Ausgabe deterministisch; `stdin_null()` verhindert TTY-Blocking.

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

    /// Wie `run`, aber mit zusätzlichem Env (z. B. HERMES_CUA_DRIVER_CMD-Override).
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

// ─────────────────────────────── backup + import ─────────────────────────────

/// `backup --help` zeigt die Flags; create → zip existiert; import stellt wieder her.
#[tokio::test]
async fn backup_help_and_create_import_roundtrip() -> Result<()> {
    let help = run(&["backup", "--help"]).await?;
    help.assert_success();
    for flag in ["--output", "--quick", "--label", "--keep"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    // Kritische State-Datei anlegen, damit der Backup nicht leer ist.
    std::fs::write(env.home.path().join("auth.json"), "{}").unwrap();

    let zip_path = env.home.path().join("golden-backup.zip");
    let out = env.run(&["backup", "-o", &zip_path.to_string_lossy()]).await?;
    out.assert_success();
    out.assert_stdout_contains("Backup created");
    assert!(zip_path.is_file(), "backup zip missing: {}", zip_path.display());

    // Import in dieselbe (isolierte) Umgebung → Datei wird wiederhergestellt.
    let out = env.run(&["import", &zip_path.to_string_lossy()]).await?;
    out.assert_success();
    out.assert_stdout_contains("restored");
    Ok(())
}

// ─────────────────────────────── checkpoints ─────────────────────────────────

/// `checkpoints --help` listet die Subactions; create → list zeigt den Checkpoint; clear -f räumt auf.
#[tokio::test]
async fn checkpoints_help_and_create_list_clear_roundtrip() -> Result<()> {
    let help = run(&["checkpoints", "--help"]).await?;
    help.assert_success();
    for action in ["status", "list", "create", "rewind", "prune", "clear", "clear-legacy"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["checkpoints", "create", "golden-session", "--label", "smoke"]).await?;
    out.assert_success();
    out.assert_stdout_contains("checkpoint #1 created");
    out.assert_stdout_contains("golden-session");

    let out = env.run(&["checkpoints", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("golden-session");
    out.assert_stdout_contains("smoke");

    let out = env.run(&["checkpoints", "clear-legacy"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No legacy archives to clear.");

    let out = env.run(&["checkpoints", "clear", "-f"]).await?;
    out.assert_success();
    out.assert_stdout_contains("cleared 1 checkpoint");

    let out = env.run(&["checkpoints", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No checkpoints found.");
    Ok(())
}

// ─────────────────────────────── bundles ─────────────────────────────────────

/// `bundles --help` listet die Subactions; create → show → delete Roundtrip (isoliertes State-Root).
#[tokio::test]
async fn bundles_help_and_create_show_delete_roundtrip() -> Result<()> {
    let help = run(&["bundles", "--help"]).await?;
    help.assert_success();
    for action in ["list", "show", "create", "delete", "reload"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&[
        "bundles", "create", "smoke-bundle", "--skill", "alpha", "--skill", "beta", "-d", "Test-Bundle",
    ])
    .await?;
    out.assert_success();
    out.assert_stdout_contains("Created bundle");
    out.assert_stdout_contains("/smoke-bundle");

    let out = env.run(&["bundles", "show", "smoke-bundle"]).await?;
    out.assert_success();
    out.assert_stdout_contains("alpha");
    out.assert_stdout_contains("beta");
    out.assert_stdout_contains("Test-Bundle");

    let out = env.run(&["bundles", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("/smoke-bundle");

    let out = env.run(&["bundles", "delete", "smoke-bundle"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Deleted bundle");

    let out = env.run(&["bundles", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No bundles installed yet.");
    Ok(())
}

// ─────────────────────────────── curator ─────────────────────────────────────

/// `curator --help` listet die Subactions; status + run --dry-run laufen auf dem isolierten Skills-Dir.
#[tokio::test]
async fn curator_help_and_status_dry_run() -> Result<()> {
    let help = run(&["curator", "--help"]).await?;
    help.assert_success();
    for action in ["status", "usage", "run", "pause", "resume", "archive", "restore", "list-archived", "prune"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    // Ein Skill anlegen, damit status/usage echte Daten haben.
    let skill_dir = env.home.path().join("skills").join("golden-skill");
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(skill_dir.join("SKILL.md"), "# Golden Skill\n\ndescription: Test-Skill für WP-6.3\n").unwrap();

    let out = env.run(&["curator", "status"]).await?;
    out.assert_success();
    out.assert_stdout_contains("curator: ENABLED");
    out.assert_stdout_contains("golden-skill");

    let out = env.run(&["curator", "run", "--dry-run"]).await?;
    out.assert_success();
    out.assert_stdout_contains("DRY-RUN");
    out.assert_stdout_contains("auto: checked=1");

    // Ehrliche Seam (G1): pin existiert im Fork nicht → Exit 1 + Begründung.
    let out = env.run(&["curator", "pin", "golden-skill"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("nicht verfügbar"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ─────────────────────────────── pets ────────────────────────────────────────

/// `pets --help` listet die Subactions; scale/off/doctor laufen echt über display.pet.*-Config.
#[tokio::test]
async fn pets_help_and_scale_off_doctor() -> Result<()> {
    let help = run(&["pets", "--help"]).await?;
    help.assert_success();
    for action in ["list", "install", "select", "show", "off", "scale", "remove", "doctor"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["pets", "list", "--installed"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No pets installed.");

    let out = env.run(&["pets", "scale", "1.5"]).await?;
    out.assert_success();
    out.assert_stdout_contains("pet scale set to 1.5");

    // Clamp-Parität: >3.0 wird auf 3.0 begrenzt.
    let out = env.run(&["pets", "scale", "9"]).await?;
    out.assert_success();
    out.assert_stdout_contains("pet scale set to 3");

    // Nicht-Zahl → ehrlicher Fehler (Exit 1).
    let out = env.run(&["pets", "scale", "abc"]).await?;
    out.assert_failure();
    assert!(out.stderr.contains("keine Zahl"), "{}", out.stderr);

    let out = env.run(&["pets", "off"]).await?;
    out.assert_success();
    out.assert_stdout_contains("pet disabled");

    let out = env.run(&["pets", "doctor"]).await?;
    out.assert_success();
    out.assert_stdout_contains("petdex doctor");
    out.assert_stdout_contains("display.pet.enabled:     false");
    Ok(())
}

// ─────────────────────────────── journey ─────────────────────────────────────

/// `journey --help` listet die Subactions; leeres isoliertes Profil → ehrliche Leermeldung.
#[tokio::test]
async fn journey_help_and_empty_show() -> Result<()> {
    let help = run(&["journey", "--help"]).await?;
    help.assert_success();
    for action in ["list", "delete", "edit"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["journey"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No learning data yet");

    // Skill anlegen → Timeline zeigt ihn (echte Daten aus dem Profile-Skills-Dir).
    let skill_dir = env.home.path().join("skills").join("learned-skill");
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(skill_dir.join("SKILL.md"), "# Learned\n").unwrap();

    let out = env.run(&["journey"]).await?;
    out.assert_success();
    out.assert_stdout_contains("learned-skill");

    let out = env.run(&["journey", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("learned-skill");

    // delete -y entfernt den Skill (echte Datei-Operation).
    let out = env.run(&["journey", "delete", "learned-skill", "-y"]).await?;
    out.assert_success();
    out.assert_stdout_contains("deleted skill 'learned-skill'");
    Ok(())
}

// ─────────────────────────────── computer-use ────────────────────────────────

/// `computer-use --help` listet die Subactions; status/doctor mit deterministischem
/// HERMES_CUA_DRIVER_CMD-Override (nicht auflösbar → "not installed", Exit 1 bzw. doctor rc=2).
#[tokio::test]
async fn computer_use_help_and_status_doctor() -> Result<()> {
    let help = run(&["computer-use", "--help"]).await?;
    help.assert_success();
    for action in ["install", "status", "doctor", "enable", "disable", "permissions"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let override_env: &[(&str, &str)] = &[("HERMES_CUA_DRIVER_CMD", "definitely-not-a-real-binary-xyz")];

    let out = env.run_with_env(&["computer-use", "status"], override_env).await?;
    out.assert_failure(); // Binary fehlt → Exit 1 (upstream-Semantik)
    out.assert_stdout_contains("cua-driver: not installed");

    let out = env.run_with_env(&["computer-use", "doctor"], override_env).await?;
    out.assert_failure();
    assert!(out.stdout.contains("not found on PATH"), "{}", out.stdout);

    // enable/disable laufen echt über die Config.
    let out = env.run(&["computer-use", "enable"]).await?;
    out.assert_success();
    out.assert_stdout_contains("computer-use enabled");
    Ok(())
}

// ─────────────────────────────── connectors ──────────────────────────────────

/// `connectors --help` listet die Subactions; leeres isoliertes Registry → ehrliche Leermeldung.
#[tokio::test]
async fn connectors_help_and_empty_list() -> Result<()> {
    let help = run(&["connectors", "--help"]).await?;
    help.assert_success();
    for action in ["list", "accounts", "connect", "rename", "disconnect"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["connectors", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No connectors are available.");

    // connect ist eine ehrliche Seam (kein Portal-Gateway im Fork) → Exit 1 + Begründung.
    let out = env.run(&["connectors", "connect", "gmail"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("nicht verfügbar"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ─────────────────────────────── insights ────────────────────────────────────

/// `insights --help` zeigt die Flags; leeres isoliertes Profil → ehrliche Leermeldung (Exit 0).
#[tokio::test]
async fn insights_help_and_no_data() -> Result<()> {
    let help = run(&["insights", "--help"]).await?;
    help.assert_success();
    for flag in ["--days", "--source"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    let out = run(&["insights"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Keine Session-Daten vorhanden");
    Ok(())
}

// ─────────────────────────────── usage ───────────────────────────────────────

/// `usage --help` zeigt den Provider-Flag; der Aufruf selbst ist eine ehrliche Seam (Exit 1).
#[tokio::test]
async fn usage_help_and_honest_seam() -> Result<()> {
    let help = run(&["usage", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("--provider"), "{}", help.stdout);

    let out = run(&["usage"]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("hermes insights"),
        "expected pointer to `hermes insights`:\n{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}

// ─────────────────────────────── monitoring ──────────────────────────────────

/// `monitoring --help` listet status; status liest die Config echt (isoliert → disabled).
#[tokio::test]
async fn monitoring_help_and_status() -> Result<()> {
    let help = run(&["monitoring", "--help"]).await?;
    help.assert_success();
    assert!(help.stdout.contains("status"), "{}", help.stdout);

    let out = run(&["monitoring", "status"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Gateway monitoring");
    out.assert_stdout_contains("Health export:  disabled");
    out.assert_stdout_contains("OTLP endpoint:  not configured");
    Ok(())
}

// ─────────────────────────────── vault ───────────────────────────────────────

/// `vault --help` listet die Subactions; add → list (maskiert) → rm Roundtrip in isolierter DB.
#[tokio::test]
async fn vault_help_and_add_list_rm_roundtrip() -> Result<()> {
    let help = run(&["vault", "--help"]).await?;
    help.assert_success();
    for action in ["add", "list", "rm", "lock", "unlock", "sources"] {
        assert!(help.stdout.contains(action), "missing '{action}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    let out = env.run(&["vault", "add", "test-key", "s3cret-value", "--source", "cli"]).await?;
    out.assert_success();
    out.assert_stdout_contains("'test-key' saved");

    // Werte sind standardmäßig maskiert (Parität: "passwords are never shown").
    let out = env.run(&["vault", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("test-key");
    assert!(!out.stdout.contains("s3cret-value"), "value must be masked:\n{}", out.stdout);

    // --show-values zeigt den Wert.
    let out = env.run(&["vault", "list", "--show-values"]).await?;
    out.assert_success();
    out.assert_stdout_contains("s3cret-value");

    let out = env.run(&["vault", "sources"]).await?;
    out.assert_success();
    out.assert_stdout_contains("cli");

    let out = env.run(&["vault", "rm", "test-key"]).await?;
    out.assert_success();
    out.assert_stdout_contains("'test-key' removed");

    let out = env.run(&["vault", "list"]).await?;
    out.assert_success();
    out.assert_stdout_contains("No vault items.");
    Ok(())
}

// ─────────────────────────────── verify ──────────────────────────────────────

/// `verify --help` zeigt die Flags; --detect-only erkennt ein Cargo-Projekt (echte Erkennung);
/// leeres Verzeichnis → ehrlicher "no recipe"-Fehler (Exit 1).
#[tokio::test]
async fn verify_help_and_detect_only() -> Result<()> {
    let help = run(&["verify", "--help"]).await?;
    help.assert_success();
    for flag in ["--detect-only", "--save", "--skip-start", "--phase", "--port", "--timeout", "--ready-timeout", "--json"] {
        assert!(help.stdout.contains(flag), "missing '{flag}':\n{}", help.stdout);
    }

    let env = IsolatedEnv::new();
    // Cargo-Projekt anlegen → Erkennung muss "Rust project" liefern.
    let proj = env.home.path().join("verify-proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"golden\"\nversion = \"0.1.0\"\n").unwrap();

    let out = env.run(&["verify", &proj.to_string_lossy(), "--detect-only"]).await?;
    out.assert_success();
    out.assert_stdout_contains("Rust project");
    out.assert_stdout_contains("\"kind\": \"cargo\"");
    out.assert_stdout_contains("detected");

    // Leeres Verzeichnis → kein Rezept (Exit 1, ehrliche Meldung).
    let empty = env.home.path().join("empty-proj");
    std::fs::create_dir_all(&empty).unwrap();
    let out = env.run(&["verify", &empty.to_string_lossy()]).await?;
    out.assert_failure();
    assert!(
        format!("{}{}", out.stdout, out.stderr).contains("No recognizable project found"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    Ok(())
}
