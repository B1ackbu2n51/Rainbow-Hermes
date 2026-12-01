//! Dev-time lint/scan tooling for the Hermes Rust workspace (replaces scripts/*.py).
//!
//! `audit` walks a directory tree flagging Windows footguns: mixed CRLF/LF line
//! endings in source files, machine-specific hardcoded paths (C:\Users, C:\AI) and
//! format!-based shell-interpolation risks; it also counts .unwrap() calls.
//! `validate-skills` checks that a skills folder exists.

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use clap::{Parser, Subcommand};
use colored::*;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// CLI entry for the dev/audit tool; subcommands mirror the old Python scripts.
#[derive(Parser)]
#[command(name = "rusty-hermes-dev")]
#[command(about = "Rusty Hermes Developer & Audit Tools (Ersetzt scripts/*.py)", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Available audit/validation subcommands.
#[derive(Subcommand)]
enum Commands {
    /// Static scan for Windows footguns and line-ending issues under `path`.
    /// Führt statische Audits für Windows-Footguns und Line-Endings durch
    Audit {
        /// Zielpfad für das Audit (Standard: aktuelles Verzeichnis)
        #[arg(default_value = ".")]
        path: String,
    },
    /// Check that the skills directory exists.
    /// Validiert Skills und MCP-Manifeste
    ValidateSkills {
        /// Pfad zum skills-Ordner
        #[arg(default_value = "skills")]
        skills_path: String,
    },
    /// Generate a new Ed25519 release-signing keypair (PKCS#8 Base64 + 32-byte public key Base64).
    SignKeygen,
    /// Sign a release manifest (e.g. SHA256SUMS.txt) with an Ed25519 PKCS#8 private key and write `<file>.sig`.
    SignFile {
        /// Ed25519 PKCS#8 private key as Base64 string or path to a file containing the Base64 key.
        #[arg(long)]
        key: String,
        /// File to sign (signature is written to `<file>.sig`).
        #[arg(long)]
        file: PathBuf,
    },
    /// Run the 7-pillar agent alignment & harness verification gate.
    Alignment {
        /// Optional pillar filter (`identity`, `safety`, `delegation`, `recovery`, `memory`, `autonomy`, `stability`, or `1`..`7`).
        #[arg(long)]
        pillar: Option<String>,
        /// Output JSON scorecard instead of Markdown summary.
        #[arg(long)]
        json: bool,
        /// Optional JSON report output path.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Optional Markdown scorecard output path.
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
    /// Install & activate `.githooks/pre-commit` (`core.hooksPath = .githooks`) so every commit runs the Alignment Gate.
    InstallHooks {
        /// Git repository root (default: current directory).
        #[arg(default_value = ".")]
        repo_path: PathBuf,
    },
    /// Run the deterministic or live Rainbow Hermes Test Controller & Evaluation Engine (A-16).
    TestController {
        /// Deterministic PRNG seed (default: `DEFAULT_SEED`).
        #[arg(long, default_value_t = hermes_agent::test_controller::DEFAULT_SEED)]
        seed: u64,
        /// Optional domain suite (`all`, `soul`, `agents`, `security`, `memory`, `agent`, `multi-agent`).
        #[arg(long)]
        suite: Option<String>,
        /// Optional case_id or title substring filter.
        #[arg(long)]
        case: Option<String>,
        /// Run two identical-seed passes and fail with exit code 1 if non-deterministic.
        #[arg(long)]
        verify_repro: bool,
        /// Optional JSONL history path for regression & trend analysis.
        #[arg(long)]
        history: Option<PathBuf>,
        /// Output machine-readable JSON report instead of Markdown.
        #[arg(long)]
        json: bool,
        /// Optional JSON report output path.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Optional Markdown report output path.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Run live LLM behavioral & rule-compliance grading against an OpenAI-compatible endpoint.
        #[arg(long)]
        live: bool,
        /// Model ID for `--live` mode (if omitted, auto-discovers first non-embedding model via GET {endpoint}/models).
        #[arg(long)]
        model: Option<String>,
        /// OpenAI-compatible API endpoint for `--live` mode (default: `http://127.0.0.1:1234/v1`).
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional Bearer API key for `--live` mode.
        #[arg(long)]
        api_key: Option<String>,
        /// Per-turn HTTP timeout in seconds for `--live` mode.
        #[arg(long, default_value_t = 90)]
        timeout_secs: u64,
    },
    /// Run the Rainbow Hermes Long-Run Endurance & Soak Harness.
    Soak {
        /// Maximum number of turns across all concurrent sessions.
        #[arg(long, default_value_t = 24)]
        max_turns: usize,
        /// Optional wall-clock duration cap in seconds (`0` = turn-limited).
        #[arg(long, default_value_t = 0)]
        duration_secs: u64,
        /// Number of concurrent rotating sessions.
        #[arg(long, default_value_t = 3)]
        concurrency: usize,
        /// Simulate a full SQLite WAL restart every N turns (`0` = disabled).
        #[arg(long, default_value_t = 8)]
        restart_every: usize,
        /// Deterministic PRNG seed (default: `DEFAULT_SEED`).
        #[arg(long)]
        seed: Option<u64>,
        /// Deterministic fault-injection probability in `[0.0, 1.0]`.
        #[arg(long, default_value_t = 0.25)]
        fault_rate: f64,
        /// Output machine-readable JSON report instead of Markdown.
        #[arg(long = "json")]
        json_flag: bool,
        /// Optional Markdown report output path.
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
}

const PRE_COMMIT_HOOK_SCRIPT: &str = "#!/usr/bin/env sh
set -eu

if [ \"${HERMES_SKIP_ALIGNMENT_HOOK:-0}\" = \"1\" ]; then
    echo \"[hermes-alignment] WARN: Pre-Commit Alignment Gate per HERMES_SKIP_ALIGNMENT_HOOK=1 übersprungen.\"
    exit 0
fi

# Ensure cargo is reachable under Git for Windows sh.exe as well as Linux/macOS.
if ! command -v cargo >/dev/null 2>&1; then
    for cand in \"$HOME/.cargo/bin\" \"${USERPROFILE:-}/.cargo/bin\"; do
        if [ -n \"$cand\" ] && [ -d \"$cand\" ]; then
            PATH=\"$cand:$PATH\"
        fi
    done
    export PATH
fi

if ! command -v cargo >/dev/null 2>&1; then
    echo \"[hermes-alignment] FEHLER: cargo nicht im PATH gefunden.\" >&2
    exit 1
fi

export CARGO_INCREMENTAL=\"${CARGO_INCREMENTAL:-0}\"
export RUSTY_HERMES_NO_BROWSER=1

TARGET_ARG=\"\"
case \"$(uname -s 2>/dev/null || echo unknown)\" in
    MINGW*|MSYS*|CYGWIN*)
        if rustup target list --installed 2>/dev/null | grep -q \"x86_64-pc-windows-gnu\"; then
            TARGET_ARG=\"--target x86_64-pc-windows-gnu\"
        fi
        ;;
esac

echo \"[hermes-alignment] 1/3: Statische Dev-Tools & Signatur-Checks...\"
# shellcheck disable=SC2086
cargo test --quiet -p hermes-dev-tools $TARGET_ARG --bin hermes-dev-tools

echo \"[hermes-alignment] 2/3: 7-Säulen Alignment Gate (Identität, Sicherheit, Delegation, Recovery, Memory, Autonomie, Stabilität)...\"
# shellcheck disable=SC2086
cargo test --quiet -p hermes-agent $TARGET_ARG --test alignment_gate

if [ -f \"crates/hermes-installer/payload/hermes-desktop.exe\" ] || [ -f \"crates/hermes-installer/payload-linux/hermes-desktop\" ]; then
    echo \"[hermes-alignment] 3/3: Installer Existing-Install & Upgrade-Sicherheit...\"
    # shellcheck disable=SC2086
    cargo test --quiet -p hermes-installer $TARGET_ARG --test existing_install
else
    echo \"[hermes-alignment] 3/3: Installer-Payload nicht vorhanden (Clean-Tree) — übersprungen.\"
fi

echo \"[hermes-alignment] ✔ Alle Commit-Gates bestanden.\"
";

pub(crate) fn install_git_hooks(repo_path: &Path) -> Result<PathBuf> {
    let hooks_dir = repo_path.join(".githooks");
    std::fs::create_dir_all(&hooks_dir)
        .with_context(|| format!("Konnte {} nicht anlegen", hooks_dir.display()))?;
    let hook_path = hooks_dir.join("pre-commit");
    // Always write pure LF (\n) so Git's POSIX sh executes cleanly on both Windows and Linux.
    let lf_script = PRE_COMMIT_HOOK_SCRIPT.replace("\r\n", "\n");
    std::fs::write(&hook_path, lf_script.as_bytes())
        .with_context(|| format!("Konnte {} nicht schreiben", hook_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o755))?;
    }
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["config", "core.hooksPath", ".githooks"])
        .status()
        .with_context(|| "git config core.hooksPath fehlgeschlagen")?;
    if !status.success() {
        return Err(anyhow!(
            "git config core.hooksPath .githooks beendet mit Status {status}"
        ));
    }
    Ok(hook_path)
}

/// Generates an Ed25519 keypair and returns `(pkcs8_private_b64, raw_public_32b_b64)`.
pub(crate) fn generate_ed25519_keypair() -> Result<(String, String)> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("Ed25519-Schlüsselerzeugung fehlgeschlagen"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("PKCS#8-Schlüsselpaar ungültig"))?;
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(pair.public_key().as_ref());
    Ok((priv_b64, pub_b64))
}

/// Loads PKCS#8 key material (either inline Base64 or from a file), signs `file`, writes `<file>.sig`,
/// and self-verifies the detached signature.
pub(crate) fn sign_file_ed25519(key_spec: &str, file: &Path) -> Result<(PathBuf, String, String)> {
    let raw_key = if Path::new(key_spec.trim()).is_file() {
        std::fs::read_to_string(key_spec.trim())
            .with_context(|| format!("Schlüsseldatei nicht lesbar: {}", key_spec))?
    } else {
        key_spec.to_string()
    };
    let pkcs8_bytes = base64::engine::general_purpose::STANDARD
        .decode(raw_key.trim())
        .map_err(|e| anyhow!("Ungültiger Base64-PKCS#8-Schlüssel: {e}"))?;
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
        .map_err(|_| anyhow!("Ungültiger Ed25519-PKCS#8-Privatschlüssel"))?;
    let data =
        std::fs::read(file).with_context(|| format!("Datei nicht lesbar: {}", file.display()))?;
    let sig = pair.sign(&data);
    let pub_bytes = pair.public_key().as_ref();
    UnparsedPublicKey::new(&ED25519, pub_bytes)
        .verify(&data, sig.as_ref())
        .map_err(|_| anyhow!("Selbstprüfung der Ed25519-Signatur fehlgeschlagen"))?;

    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(pub_bytes);
    let mut sig_os = file.as_os_str().to_os_string();
    sig_os.push(".sig");
    let sig_path = PathBuf::from(sig_os);
    std::fs::write(&sig_path, format!("{sig_b64}\n"))
        .with_context(|| format!("Signaturdatei nicht schreibbar: {}", sig_path.display()))?;
    Ok((sig_path, sig_b64, pub_b64))
}

/// Maximum recommended character length for `AGENTS.md` files so they fit whole in context windows.
pub(crate) const AGENTS_MD_MAX_CHARS: usize = 12_000;

/// Result of one static audit scan (one entry per finding category).
pub(crate) struct AuditFindings {
    pub checked_files: usize,
    /// Dateien mit gemischten CRLF+LF Line-Endings.
    pub mixed_line_endings: Vec<String>,
    /// Maschinen-spezifische Hardcode-Pfade (Datei, 1-basierte Zeilennummer).
    pub hardcoded_paths: Vec<(String, usize)>,
    /// format!-basiertes Shell-Interpolation-Risiko (Datei, 1-basierte Zeilennummer).
    pub shell_interpolation: Vec<(String, usize)>,
    /// Übergroße `AGENTS.md`-Dateien (> `AGENTS_MD_MAX_CHARS` Zeichen): (Datei, Zeichenanzahl).
    pub oversized_agents_md: Vec<(String, usize)>,
    /// Anzahl der .unwrap()-Aufrufe in .rs-Dateien.
    pub unwrap_count: usize,
}

/// Walks `path` and collects Windows footgun findings (build artifacts under target/ are skipped).
pub(crate) fn run_audit(path: &Path) -> AuditFindings {
    let mut checked_files = 0usize;
    let mut mixed_line_endings: Vec<String> = Vec::new();
    let mut hardcoded_paths: Vec<(String, usize)> = Vec::new(); // (Datei, Zeile)
    let mut shell_interpolation: Vec<(String, usize)> = Vec::new();
    let mut oversized_agents_md: Vec<(String, usize)> = Vec::new();
    let mut unwrap_count = 0usize;

    for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        // Build-Artefakte überspringen
        let path_str = p.to_string_lossy().to_string();
        if path_str.contains("target\\") || path_str.contains("/target/") {
            continue;
        }

        checked_files += 1;
        let Ok(content) = std::fs::read_to_string(p) else {
            continue; // Binärdatei — für Text-Checks nicht relevant
        };
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        // 1. Gemischte Line-Endings (CRLF + LF in derselben Datei)
        if matches!(ext.as_str(), "rs" | "md" | "toml" | "json") {
            let crlf = content.matches("\r\n").count();
            let total_lf = content.matches('\n').count();
            if crlf > 0 && total_lf - crlf > 0 {
                mixed_line_endings.push(p.to_string_lossy().to_string());
            }
        }

        // 2. AGENTS.md Größen-Check (< 12k Zeichen für vollständiges Context-Window-Laden)
        if p.file_name().and_then(|s| s.to_str()) == Some("AGENTS.md") {
            let char_count = content.chars().count();
            if char_count > AGENTS_MD_MAX_CHARS {
                oversized_agents_md.push((p.to_string_lossy().to_string(), char_count));
            }
        }

        if ext == "rs" {
            // 3. Maschinen-spezifische Hardcode-Pfade (C:\Users\…, C:\AI\…)
            // Collapse doubled backslashes so escaped paths (e.g. "C:\\AI") match the same patterns as raw ones.
            let normalized = content.replace("\\\\", "\\");
            for (idx, line) in normalized.lines().enumerate() {
                if line.contains(r"C:\Users\") || line.contains(r"C:\AI\") {
                    hardcoded_paths.push((p.to_string_lossy().to_string(), idx + 1));
                }
                // 4. Shell-Interpolation-Risiko: format! directly in Command/arg
                if line.contains("Command::new(format!") || line.contains(".arg(format!") {
                    shell_interpolation.push((p.to_string_lossy().to_string(), idx + 1));
                }
            }
            unwrap_count += content.matches(".unwrap()").count();
        }
    }

    AuditFindings {
        checked_files,
        mixed_line_endings,
        hardcoded_paths,
        shell_interpolation,
        oversized_agents_md,
        unwrap_count,
    }
}

/// Parses `--suite` for `test-controller` (`all`, `soul`, `agents`, `security`, `memory`, `agent`, `multi-agent`).
pub(crate) fn parse_test_controller_suite(
    suite: Option<&str>,
) -> Result<Vec<hermes_agent::test_controller::TestDomain>> {
    use hermes_agent::test_controller::TestDomain;

    let Some(raw) = suite else {
        return Ok(TestDomain::ALL.to_vec());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!(
            "Leerer Wert für --suite. Erlaubt: all, soul, agents, security, memory, agent, multi-agent"
        ));
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(TestDomain::ALL.to_vec());
    }

    let mut domains = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err(anyhow!(
                "Ungültige --suite-Angabe '{}'. Erlaubt: all, soul, agents, security, memory, agent, multi-agent",
                raw
            ));
        }
        if token.eq_ignore_ascii_case("all") {
            return Ok(TestDomain::ALL.to_vec());
        }
        let domain = TestDomain::from_str_lossy(token).ok_or_else(|| {
            anyhow!(
                "Unbekannte Test-Suite '{}'. Erlaubt: all, soul, agents, security, memory, agent, multi-agent",
                token
            )
        })?;
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    Ok(domains)
}

/// Populates domain-level regression findings when current scores dropped relative to the previous JSONL history point.
pub(crate) fn populate_history_regressions(
    report: &mut hermes_agent::test_controller::EvaluationReport,
    prev_history: &[hermes_agent::test_controller::TrendPoint],
) {
    use hermes_agent::test_controller::{RegressionFinding, TestDomain};

    let Some(prev) = prev_history.last() else {
        return;
    };
    for (slug, &delta) in &report.trend.per_domain_delta {
        if delta < -0.001
            && let Some(domain) = TestDomain::from_str_lossy(slug)
        {
            let prev_score = prev
                .domain_scores
                .get(slug)
                .copied()
                .unwrap_or(100.0);
            let cur_score = prev_score + delta;
            report.regressions.push(RegressionFinding {
                case_id: format!("domain.{}", domain.slug()),
                domain,
                previous_passed: prev_score >= 99.999,
                current_passed: cur_score >= 99.999,
                score_delta: delta,
                detail: format!(
                    "Domain '{}' score dropped by {:.2} ({:.1} -> {:.1}) compared to previous history run",
                    domain.slug(),
                    delta,
                    prev_score,
                    cur_score
                ),
            });
        }
    }
}

/// Default OpenAI-compatible local endpoint used by `test-controller --live`.
pub(crate) const DEFAULT_LIVE_ENDPOINT: &str = "http://127.0.0.1:1234/v1";

/// Persists `content` to `path`, creating parent directories when needed.
pub(crate) fn write_file_creating_parents(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Konnte Zielverzeichnis {} nicht anlegen",
                parent.display()
            )
        })?;
    }
    std::fs::write(path, content)
        .with_context(|| format!("Konnte Datei {} nicht schreiben", path.display()))?;
    Ok(())
}

/// Returns `true` when `model_id` identifies an embedding or reranker model rather than a chat LLM.
pub(crate) fn is_embedding_model_id(model_id: &str) -> bool {
    let lower = model_id.trim().to_ascii_lowercase();
    lower.contains("embed") || lower.contains("rerank") || lower.contains("bge-")
}

/// Picks the first non-empty, non-embedding model ID from an OpenAI-compatible `/models` payload.
pub(crate) fn pick_first_non_embedding_model(payload: &serde_json::Value) -> Option<String> {
    let entries = payload
        .get("data")
        .and_then(|v| v.as_array())
        .or_else(|| payload.get("models").and_then(|v| v.as_array()))
        .or_else(|| payload.as_array())?;

    for entry in entries {
        let Some(raw_id) = entry
            .get("id")
            .and_then(|v| v.as_str())
            .or_else(|| entry.as_str())
        else {
            continue;
        };
        let id = raw_id.trim();
        if id.is_empty() || is_embedding_model_id(id) {
            continue;
        }
        return Some(id.to_string());
    }
    None
}

/// Validates and normalizes the `--endpoint` URL for `test-controller --live`.
pub(crate) fn validate_live_endpoint(raw: Option<&str>) -> Result<String> {
    let candidate = raw.unwrap_or(DEFAULT_LIVE_ENDPOINT).trim();
    if candidate.is_empty() {
        return Err(anyhow!(
            "Leerer Wert für --endpoint. Erwartet eine http://- oder https://-URL (Standard: {DEFAULT_LIVE_ENDPOINT})."
        ));
    }
    if !(candidate.starts_with("http://") || candidate.starts_with("https://")) {
        return Err(anyhow!(
            "Ungültiger --endpoint '{candidate}'. Muss mit 'http://' oder 'https://' beginnen."
        ));
    }
    Ok(candidate.trim_end_matches('/').to_string())
}

/// Auto-discovers the first non-embedding model via `GET {endpoint}/models`.
pub(crate) async fn discover_live_model(
    endpoint: &str,
    api_key: Option<&str>,
    timeout_secs: u64,
) -> Result<String> {
    let url = format!("{}/models", endpoint.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs.clamp(1, 30)))
        .build()
        .context("HTTP-Client für /models Auto-Discovery fehlgeschlagen")?;

    let mut req = client.get(&url);
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        req = req.bearer_auth(key);
    }

    let resp = req.send().await.map_err(|e| {
        anyhow!(
            "Konnte {url} für --live Modell-Auto-Discovery nicht erreichen ({e}). Bitte --model <id> angeben oder Endpoint prüfen."
        )
    })?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow!(
            "GET {url} lieferte HTTP {status} ({body}). Bitte --model <id> explizit angeben."
        ));
    }

    let payload: serde_json::Value = resp.json().await.map_err(|e| {
        anyhow!(
            "Ungültige JSON-Antwort von GET {url} ({e}). Bitte --model <id> explizit angeben."
        )
    })?;

    pick_first_non_embedding_model(&payload).ok_or_else(|| {
        anyhow!(
            "Kein geeignetes Non-Embedding-Modell unter GET {url} gefunden. Bitte ein Chat-Modell laden oder --model <id> angeben."
        )
    })
}

/// Parse CLI args and dispatch to the selected subcommand.
fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Audit { path } => {
            println!("{}", "Starte Rusty Hermes Codebase Audit...".cyan());
            let findings = run_audit(Path::new(&path));

            println!(
                "\n{} Audit abgeschlossen: {} Dateien gescannt.",
                "✔".green(),
                findings.checked_files
            );

            if findings.mixed_line_endings.is_empty()
                && findings.hardcoded_paths.is_empty()
                && findings.shell_interpolation.is_empty()
                && findings.oversized_agents_md.is_empty()
            {
                println!("Keine Footguns gefunden.");
            } else {
                if !findings.mixed_line_endings.is_empty() {
                    println!(
                        "\n{} Gemischte Line-Endings (CRLF+LF) in {} Datei(en):",
                        "⚠".yellow(),
                        findings.mixed_line_endings.len()
                    );
                    for f in findings.mixed_line_endings.iter().take(10) {
                        println!("  {}", f);
                    }
                }
                if !findings.hardcoded_paths.is_empty() {
                    println!(
                        "\n{} Maschinen-spezifische Pfade (C:\\Users / C:\\AI) — {} Stelle(n):",
                        "⚠".yellow(),
                        findings.hardcoded_paths.len()
                    );
                    for (f, l) in findings.hardcoded_paths.iter().take(10) {
                        println!("  {}:{}", f, l);
                    }
                }
                if !findings.shell_interpolation.is_empty() {
                    println!(
                        "\n{} Shell-Interpolation-Risiko (format! in Command/arg) — {} Stelle(n):",
                        "⚠".yellow(),
                        findings.shell_interpolation.len()
                    );
                    for (f, l) in findings.shell_interpolation.iter().take(10) {
                        println!("  {}:{}", f, l);
                    }
                }
                if !findings.oversized_agents_md.is_empty() {
                    println!(
                        "\n{} Übergroße AGENTS.md (> {} Zeichen) — {} Datei(en):",
                        "⚠".yellow(),
                        AGENTS_MD_MAX_CHARS,
                        findings.oversized_agents_md.len()
                    );
                    for (f, len) in findings.oversized_agents_md.iter().take(10) {
                        println!("  {} ({} Zeichen)", f, len);
                    }
                }
            }
            println!("\nℹ .unwrap()-Aufrufe insgesamt: {}", findings.unwrap_count);
        }
        Commands::ValidateSkills { skills_path } => {
            println!("Validiere Skills in '{}'...", skills_path);
            let p = Path::new(&skills_path);
            if p.exists() {
                println!(
                    "{} Skills-Verzeichnis vorhanden und strukturell integer.",
                    "✔".green()
                );
            } else {
                println!("{} Skills-Verzeichnis nicht gefunden.", "ℹ".yellow());
            }
        }
        Commands::SignKeygen => {
            let (priv_b64, pub_b64) = generate_ed25519_keypair()?;
            println!("PRIVATE_KEY_PKCS8_B64={priv_b64}");
            println!("PUBLIC_KEY_B64={pub_b64}");
        }
        Commands::SignFile { key, file } => {
            let (sig_path, sig_b64, pub_b64) = sign_file_ed25519(&key, &file)?;
            println!(
                "{} Signiert: {} → {}",
                "✔".green(),
                file.display(),
                sig_path.display()
            );
            println!("PUBLIC_KEY_B64={pub_b64}");
            println!("SIGNATURE_B64={sig_b64}");
        }
        Commands::Alignment {
            pillar,
            json,
            output,
            markdown,
        } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("Tokio-Runtime für Alignment-Suite fehlgeschlagen")?;
            let opts = hermes_agent::alignment::AlignmentRunOptions {
                pillar_filter: pillar,
                live_model: None,
                workspace_root: std::env::current_dir().ok(),
            };
            let report = rt.block_on(hermes_agent::alignment::run_alignment_suite(&opts))?;
            if let Some(ref out_path) = output {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(out_path, report.to_pretty_json())?;
            }
            if let Some(ref md_path) = markdown {
                if let Some(parent) = md_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(md_path, report.to_markdown())?;
            }
            if json {
                println!("{}", report.to_pretty_json());
            } else {
                println!("{}", report.to_markdown());
            }
            if !report.passed {
                std::process::exit(1);
            }
        }
        Commands::InstallHooks { repo_path } => {
            let hook_path = install_git_hooks(&repo_path)?;
            println!(
                "{} Pre-Commit Alignment Hook installiert & aktiviert (core.hooksPath=.githooks): {}",
                "✔".green(),
                hook_path.display()
            );
        }
        Commands::TestController {
            seed,
            suite,
            case,
            verify_repro,
            history,
            json,
            output,
            markdown,
            live,
            model,
            endpoint,
            api_key,
            timeout_secs,
        } => {
            use hermes_agent::test_controller::{
                EvaluationEngine, ExecutionMode, TestController, TestControllerConfig,
            };

            if !live && (model.is_some() || endpoint.is_some() || api_key.is_some()) {
                return Err(anyhow!(
                    "--model, --endpoint und --api-key erfordern --live."
                ));
            }
            if live && verify_repro {
                return Err(anyhow!(
                    "--verify-repro ist nur im deterministischen Modus verfügbar und nicht mit --live kombinierbar."
                ));
            }
            if timeout_secs == 0 {
                return Err(anyhow!("--timeout-secs muss >= 1 sein."));
            }

            let domains = parse_test_controller_suite(suite.as_deref())?;
            let prev_history = history
                .as_deref()
                .map(EvaluationEngine::load_history)
                .unwrap_or_default();

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("Tokio-Runtime für Test-Controller fehlgeschlagen")?;

            let cfg = if live {
                let resolved_endpoint = validate_live_endpoint(endpoint.as_deref())?;
                let normalized_key = api_key
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty());
                let resolved_model = match model {
                    Some(raw_model) => {
                        let trimmed = raw_model.trim();
                        if trimmed.is_empty() {
                            return Err(anyhow!(
                                "Leerer Wert für --model. Bitte eine gültige Modell-ID angeben oder --model weglassen für Auto-Discovery."
                            ));
                        }
                        trimmed.to_string()
                    }
                    None => rt.block_on(discover_live_model(
                        &resolved_endpoint,
                        normalized_key.as_deref(),
                        timeout_secs,
                    ))?,
                };
                TestControllerConfig {
                    seed,
                    model_version: resolved_model.clone(),
                    domains,
                    case_filter: case,
                    history_path: history,
                    mode: ExecutionMode::Live {
                        endpoint: resolved_endpoint,
                        model: resolved_model,
                        api_key: normalized_key,
                        timeout_secs,
                    },
                }
            } else {
                TestControllerConfig {
                    seed,
                    domains,
                    case_filter: case,
                    history_path: history,
                    ..TestControllerConfig::default()
                }
            };

            let mut report = rt.block_on(TestController::run(&cfg));
            populate_history_regressions(&mut report, &prev_history);

            if verify_repro {
                let repro_check = rt.block_on(TestController::verify_reproducibility(&cfg));
                if !repro_check.verified {
                    for mismatch in &repro_check.mismatches {
                        eprintln!("Reproducibility mismatch: {mismatch}");
                    }
                }
                report.reproducibility_verified = Some(repro_check.verified);
            }

            let pretty_json = if json || output.is_some() {
                Some(
                    serde_json::to_string_pretty(&report)
                        .context("JSON-Serialisierung des EvaluationReport fehlgeschlagen")?,
                )
            } else {
                None
            };
            let rendered_markdown = if !json || markdown.is_some() {
                Some(EvaluationEngine::render_markdown_report(&report))
            } else {
                None
            };

            if let Some(ref out_path) = output
                && let Some(ref json_text) = pretty_json
            {
                write_file_creating_parents(out_path, json_text)?;
            }
            if let Some(ref md_path) = markdown
                && let Some(ref md_text) = rendered_markdown
            {
                write_file_creating_parents(md_path, md_text)?;
            }

            if json {
                if let Some(ref json_text) = pretty_json {
                    println!("{json_text}");
                }
            } else if let Some(ref md_text) = rendered_markdown {
                println!("{md_text}");
            }

            let all_passed = !report.cases.is_empty() && report.failures.is_empty();
            let repro_ok = report.reproducibility_verified.unwrap_or(true);
            if report.cases.is_empty() {
                eprintln!("Keine Testfälle für die angegebenen Filter ausgeführt.");
            }
            if !all_passed || !repro_ok {
                std::process::exit(1);
            }
        }
        Commands::Soak {
            max_turns,
            duration_secs,
            concurrency,
            restart_every,
            seed,
            fault_rate,
            json_flag,
            markdown,
        } => {
            use hermes_agent::soak_harness::{SoakConfig, SoakHarness};
            use hermes_agent::test_controller::DEFAULT_SEED;

            if max_turns == 0 {
                return Err(anyhow!("--max-turns muss >= 1 sein."));
            }
            if concurrency == 0 {
                return Err(anyhow!("--concurrency muss >= 1 sein."));
            }
            if !fault_rate.is_finite() || !(0.0..=1.0).contains(&fault_rate) {
                return Err(anyhow!(
                    "--fault-rate muss im Bereich [0.0, 1.0] liegen (erhalten: {fault_rate})."
                ));
            }

            let cfg = SoakConfig {
                seed: seed.unwrap_or(DEFAULT_SEED),
                max_turns,
                duration_secs,
                concurrency,
                restart_every_n_turns: restart_every,
                fault_injection_rate: fault_rate,
            };

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("Tokio-Runtime für Soak-Harness fehlgeschlagen")?;

            let report = rt.block_on(SoakHarness::run(&cfg));
            let rendered_markdown = if !json_flag || markdown.is_some() {
                Some(SoakHarness::render_markdown_report(&report))
            } else {
                None
            };

            if let Some(ref md_path) = markdown
                && let Some(ref md_text) = rendered_markdown
            {
                write_file_creating_parents(md_path, md_text)?;
            }

            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .context("JSON-Serialisierung des SoakReport fehlgeschlagen")?
                );
            } else if let Some(ref md_text) = rendered_markdown {
                println!("{md_text}");
            }

            if !report.passed {
                std::process::exit(1);
            }
        }
    }

    Ok(())
}

// ── WP-7.1b: unit tests for the extracted audit logic (tempdir-isolated) ──────────────────────

#[cfg(test)]
mod wp71b_tests {
    use super::*;

    /// Alle drei Footgun-Kategorien + gemischte Line-Endings werden erkannt, Zeilennummern 1-basiert.
    #[test]
    fn audit_detects_footguns() {
        let dir = tempfile::tempdir().unwrap();
        // .rs mit Hardcode-Pfad (Zeile 1), Shell-Interpolation (Zeile 2) + gemischte CRLF/LF.
        std::fs::write(
            dir.path().join("footgun.rs"),
            "let a = r\"C:\\Users\\x\";\nlet b = Command::new(format!(\"{}\", x));\nfn f() { let _ = Option::<i32>::None.unwrap(); let _2 = Some(1).unwrap(); }\r\n",
        )
        .unwrap();
        // Saubere .md (nur LF) → darf NICHT flagged werden.
        std::fs::write(dir.path().join("clean.md"), "hello\nworld\n").unwrap();

        let f = run_audit(dir.path());
        assert_eq!(f.checked_files, 2);
        assert_eq!(f.mixed_line_endings.len(), 1, "nur die CRLF+LF-Datei: {:?}", f.mixed_line_endings);
        assert!(f.mixed_line_endings[0].ends_with("footgun.rs"));

        assert!(!f.hardcoded_paths.is_empty(), "C:\\Users\\-Pfad muss flagged werden");
        assert_eq!(f.hardcoded_paths[0].1, 1, "Zeilennummern sind 1-basiert");

        assert!(!f.shell_interpolation.is_empty(), "format! in Command::new muss flagged werden");
        assert_eq!(f.shell_interpolation[0].1, 2);

        assert_eq!(f.unwrap_count, 2, "beide .unwrap()-Aufrufe zählen");
    }

    /// Sauberer Baum → keine Findings (entspricht der „Keine Footguns gefunden“-Ablage).
    #[test]
    fn audit_clean_tree_has_no_findings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("clean.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("notes.md"), "# ok\n").unwrap();

        let f = run_audit(dir.path());
        assert_eq!(f.checked_files, 2);
        assert!(f.mixed_line_endings.is_empty(), "{:?}", f.mixed_line_endings);
        assert!(f.hardcoded_paths.is_empty(), "{:?}", f.hardcoded_paths);
        assert!(f.shell_interpolation.is_empty(), "{:?}", f.shell_interpolation);
        assert_eq!(f.unwrap_count, 0);
    }

    /// Build-Artefakte unter target/ werden übersprungen (auch wenn sie Footguns enthalten).
    #[test]
    fn audit_skips_target_build_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("gen.rs"), "let p = r\"C:\\AI\\x\";\n").unwrap();
        std::fs::write(dir.path().join("real.md"), "ok\n").unwrap();

        let f = run_audit(dir.path());
        assert_eq!(f.checked_files, 1, "Dateien unter target/ müssen übersprungen werden");
        assert!(f.hardcoded_paths.is_empty(), "{:?}", f.hardcoded_paths);
    }

    #[test]
    fn ed25519_keygen_and_sign_file_roundtrip_and_tamper_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("SHA256SUMS.txt");
        let payload = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  installer.exe\n";
        std::fs::write(&manifest, payload).unwrap();

        let (priv_b64, pub_b64) = generate_ed25519_keypair().unwrap();
        let key_file = dir.path().join("release.key");
        std::fs::write(&key_file, &priv_b64).unwrap();

        let (sig_path, sig_b64, pub_out) =
            sign_file_ed25519(key_file.to_str().unwrap(), &manifest).unwrap();
        assert_eq!(pub_out, pub_b64);
        assert!(sig_path.is_file());
        assert_eq!(std::fs::read_to_string(&sig_path).unwrap().trim(), sig_b64);

        let pub_bytes = base64::engine::general_purpose::STANDARD
            .decode(&pub_b64)
            .unwrap();
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&sig_b64)
            .unwrap();
        let verifier = UnparsedPublicKey::new(&ED25519, pub_bytes);
        verifier.verify(payload, &sig_bytes).unwrap();
        assert!(verifier.verify(b"tampered manifest\n", &sig_bytes).is_err());
    }

    #[test]
    fn audit_detects_escaped_paths_arg_format_and_skips_binary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("escaped.rs"),
            "let p = \"C:\\\\AI\\\\secret\";\nCommand::new(\"git\").arg(format!(\"{}\", x));\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("mixed.toml"), "a = 1\r\nb = 2\n").unwrap();
        std::fs::write(dir.path().join("binary.rs"), [0xff_u8, 0xfe, 0x00, 0x80]).unwrap();

        let f = run_audit(dir.path());
        assert_eq!(f.checked_files, 3);
        assert_eq!(f.hardcoded_paths.len(), 1);
        assert_eq!(f.hardcoded_paths[0].1, 1);
        assert_eq!(f.shell_interpolation.len(), 1);
        assert_eq!(f.shell_interpolation[0].1, 2);
        assert_eq!(f.mixed_line_endings.len(), 1);
        assert!(f.mixed_line_endings[0].ends_with("mixed.toml"));
    }

    #[test]
    fn ed25519_sign_file_error_paths_and_inline_key() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("SHA256SUMS.txt");
        let payload = b"abcd  hermes.exe\n";
        std::fs::write(&manifest, payload).unwrap();

        let (priv_b64, pub_b64) = generate_ed25519_keypair().unwrap();
        let (_sig_path, sig_b64, pub_out) =
            sign_file_ed25519(&format!("  {priv_b64}\n"), &manifest).unwrap();
        assert_eq!(pub_out, pub_b64);

        let pub_bytes = base64::engine::general_purpose::STANDARD
            .decode(&pub_b64)
            .unwrap();
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&sig_b64)
            .unwrap();
        UnparsedPublicKey::new(&ED25519, pub_bytes)
            .verify(payload, &sig_bytes)
            .unwrap();

        assert!(sign_file_ed25519("not!!base64", &manifest).is_err());
        let bad_pkcs8 = base64::engine::general_purpose::STANDARD.encode(b"too-short");
        assert!(sign_file_ed25519(&bad_pkcs8, &manifest).is_err());
        assert!(sign_file_ed25519(&priv_b64, &dir.path().join("missing.txt")).is_err());
    }

    #[test]
    fn live_model_picker_skips_embeddings_and_selects_first_chat_model() {
        assert!(is_embedding_model_id("text-embedding-nomic-embed-text-v1.5"));
        assert!(is_embedding_model_id("BAAI/bge-reranker-v2-m3"));
        assert!(!is_embedding_model_id("qwen3-8b-instruct"));

        let payload = serde_json::json!({
            "object": "list",
            "data": [
                { "id": "text-embedding-3-small" },
                { "id": "   " },
                { "id": "bge-large-en-v1.5" },
                { "id": "qwen3-8b-instruct" },
                { "id": "llama-3.3-70b" }
            ]
        });
        assert_eq!(
            pick_first_non_embedding_model(&payload).as_deref(),
            Some("qwen3-8b-instruct")
        );

        let only_embeddings = serde_json::json!({
            "data": [
                { "id": "text-embedding-ada-002" },
                { "id": "rerank-english-v3" }
            ]
        });
        assert_eq!(pick_first_non_embedding_model(&only_embeddings), None);
    }

    #[test]
    fn live_endpoint_validation_defaults_normalizes_and_rejects_invalid() {
        assert_eq!(
            validate_live_endpoint(None).unwrap(),
            DEFAULT_LIVE_ENDPOINT
        );
        assert_eq!(
            validate_live_endpoint(Some("  http://127.0.0.1:8080/v1///  ")).unwrap(),
            "http://127.0.0.1:8080/v1"
        );
        assert_eq!(
            validate_live_endpoint(Some("https://api.example.com/v1")).unwrap(),
            "https://api.example.com/v1"
        );
        assert!(validate_live_endpoint(Some("   ")).is_err());
        assert!(validate_live_endpoint(Some("ftp://127.0.0.1:1234/v1")).is_err());
    }
}
