//! Track D: Comprehensive integration & behavior test matrix for `hermes-dev-tools`.
//!
//! Exercises audit logic (line endings, CRLF/LF detection, hardcoded paths, shell
//! interpolation, `.unwrap()` counting, `AGENTS.md` size check), release signing,
//! `install-hooks`, `alignment` subcommand, `test-controller` subcommand across all 6
//! domains (`soul`, `agents`, `security`, `memory`, `agent`, `multi-agent`), `--seed`,
//! `--case`, `--verify-repro`, `--json`, Markdown rendering, `--history` trend
//! persistence & regression reporting, and invalid flag/argument error handling.

use base64::Engine;
use hermes_agent::soak_harness::SoakReport;
use hermes_agent::test_controller::{
    DEFAULT_SEED, EvaluationEngine, EvaluationReport, TestCaseResult, TestDomain, TrendPoint,
};
use ring::signature::{ED25519, UnparsedPublicKey};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

fn bin_path() -> PathBuf {
    ["CARGO_BIN_EXE_hermes-dev-tools", "CARGO_BIN_EXE_hermes_dev_tools"]
        .iter()
        .find_map(|k| std::env::var(k).ok())
        .map(PathBuf::from)
        .expect("CARGO_BIN_EXE_hermes-dev-tools must be set by cargo test")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("failed to execute hermes-dev-tools binary")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn parse_eval_report(out: &Output) -> EvaluationReport {
    let stdout = stdout_str(out);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "expected valid EvaluationReport JSON, got error {e}\nstdout:\n{stdout}\nstderr:\n{}",
            stderr_str(out)
        )
    })
}

fn assert_cli_success(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout_str(out),
        stderr_str(out)
    );
}

fn make_case(case_id: &str, domain: TestDomain, passed: bool, score: f64) -> TestCaseResult {
    TestCaseResult {
        case_id: case_id.to_string(),
        domain,
        title: format!("Case {case_id}"),
        passed,
        score,
        duration_ms: 1,
        seed: DEFAULT_SEED,
        model_version: "deterministic-harness-v1".to_string(),
        state_digest: "0123456789abcdef".to_string(),
        detail: if passed { "ok".into() } else { "failed".into() },
        repro_command: format!("hermes test-controller --case {case_id}"),
        compliance: None,
    }
}

// ============================================================================
// 1. Audit Logic: Line Endings & CRLF/LF Detection (10 tests)
// ============================================================================

#[test]
fn audit_pure_lf_rs_is_clean() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("lib.rs"), "pub fn a() -> i32 {\n    42\n}\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit pure LF");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("1 Dateien gescannt"), "{stdout}");
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
}

#[test]
fn audit_pure_crlf_rs_is_not_flagged_as_mixed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("win.rs"),
        "pub fn b() -> i32 {\r\n    7\r\n}\r\n",
    )
    .unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit pure CRLF");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
    assert!(!stdout.contains("Gemischte Line-Endings"), "{stdout}");
}

#[test]
fn audit_mixed_crlf_lf_rs_flagged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("mixed.rs"), "fn a() {}\r\nfn b() {}\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit mixed rs");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Gemischte Line-Endings (CRLF+LF)"), "{stdout}");
    assert!(stdout.contains("mixed.rs"), "{stdout}");
}

#[test]
fn audit_mixed_crlf_lf_md_flagged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("README.md"), "# Title\r\nBody\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit mixed md");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Gemischte Line-Endings (CRLF+LF)"), "{stdout}");
    assert!(stdout.contains("README.md"), "{stdout}");
}

#[test]
fn audit_mixed_crlf_lf_toml_flagged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Cargo.toml"), "[package]\r\nname = \"x\"\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit mixed toml");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Gemischte Line-Endings (CRLF+LF)"), "{stdout}");
    assert!(stdout.contains("Cargo.toml"), "{stdout}");
}

#[test]
fn audit_mixed_crlf_lf_json_flagged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.json"), "{\r\n  \"a\": 1\n}\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit mixed json");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Gemischte Line-Endings (CRLF+LF)"), "{stdout}");
    assert!(stdout.contains("config.json"), "{stdout}");
}

#[test]
fn audit_mixed_crlf_lf_txt_ignored_by_extension_filter() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("notes.txt"), "line1\r\nline2\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit mixed txt");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
}

#[test]
fn audit_binary_file_skipped_gracefully() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("blob.rs"), [0xff_u8, 0x00, 0xfe, 0x80, 0xc3]).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit binary");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("1 Dateien gescannt"), "{stdout}");
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
}

#[test]
fn audit_nested_target_directory_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("sub").join("target").join("debug");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("gen.rs"), "fn x() {}\r\nfn y() {}\n").unwrap();
    std::fs::write(dir.path().join("ok.rs"), "fn clean() {}\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit skips nested target");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("1 Dateien gescannt"), "{stdout}");
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
}

#[test]
fn audit_empty_directory_reports_zero_files_and_clean() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit empty dir");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("0 Dateien gescannt"), "{stdout}");
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
}

// ============================================================================
// 2. Audit Logic: Hardcoded Paths, Shell Interpolation, Unwraps & AGENTS.md Size (10 tests)
// ============================================================================

#[test]
fn audit_detects_raw_users_hardcoded_path() {
    let dir = tempfile::tempdir().unwrap();
    let sample = format!("let p = r\"{}\";\n", ["C:", "Users", "alice", "file"].join("\\"));
    std::fs::write(dir.path().join("path_users.rs"), sample).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit raw users path");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Maschinen-spezifische Pfade"), "{stdout}");
    assert!(stdout.contains("path_users.rs:1"), "{stdout}");
}

#[test]
fn audit_detects_raw_ai_hardcoded_path() {
    let dir = tempfile::tempdir().unwrap();
    let sample = format!("let ok = 1;\nlet p = r\"{}\";\n", ["C:", "AI", "repo"].join("\\"));
    std::fs::write(dir.path().join("path_ai.rs"), sample).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit raw AI path");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Maschinen-spezifische Pfade"), "{stdout}");
    assert!(stdout.contains("path_ai.rs:2"), "{stdout}");
}

#[test]
fn audit_detects_escaped_users_and_ai_paths() {
    let dir = tempfile::tempdir().unwrap();
    let sample = format!(
        "let a = \"{}\";\nlet b = \"{}\";\n",
        ["C:", "Users", "bob"].join("\\\\"),
        ["C:", "AI", "lab"].join("\\\\")
    );
    std::fs::write(dir.path().join("escaped.rs"), sample).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit escaped paths");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("2 Stelle(n)"), "{stdout}");
    assert!(stdout.contains("escaped.rs:1"), "{stdout}");
    assert!(stdout.contains("escaped.rs:2"), "{stdout}");
}

#[test]
fn audit_detects_command_new_format_shell_interpolation() {
    let dir = tempfile::tempdir().unwrap();
    let sample = format!("let _ = {}!(\"{{}}\", cmd);\n", "Command::new(format");
    std::fs::write(dir.path().join("cmd_fmt.rs"), sample).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit command_new format");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Shell-Interpolation-Risiko"), "{stdout}");
    assert!(stdout.contains("cmd_fmt.rs:1"), "{stdout}");
}

#[test]
fn audit_detects_arg_format_shell_interpolation() {
    let dir = tempfile::tempdir().unwrap();
    let sample = format!("let _ = c{}!(\"{{}}\", x);\n", ".arg(format");
    std::fs::write(dir.path().join("arg_fmt.rs"), sample).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit arg format");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Shell-Interpolation-Risiko"), "{stdout}");
    assert!(stdout.contains("arg_fmt.rs:1"), "{stdout}");
}

#[test]
fn audit_counts_multiple_unwraps_across_multiple_rs_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.rs"), "fn a() { Some(1).unwrap(); Some(2).unwrap(); }\n")
        .unwrap();
    std::fs::write(dir.path().join("b.rs"), "fn b() { Some(3).unwrap(); }\n").unwrap();
    std::fs::write(dir.path().join("readme.md"), "mentions .unwrap() in prose\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit unwrap count");
    let stdout = stdout_str(&out);
    assert!(stdout.contains(".unwrap()-Aufrufe insgesamt: 3"), "{stdout}");
}

#[test]
fn audit_agents_md_under_limit_is_clean() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("AGENTS.md"), "# AGENTS\nSmall concise guide.\n").unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit AGENTS.md small");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
    assert!(!stdout.contains("Übergroße AGENTS.md"), "{stdout}");
}

#[test]
fn audit_agents_md_exact_12000_chars_is_clean() {
    let dir = tempfile::tempdir().unwrap();
    let exact = "a".repeat(12_000);
    std::fs::write(dir.path().join("AGENTS.md"), exact).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit AGENTS.md exact limit");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Keine Footguns gefunden."), "{stdout}");
    assert!(!stdout.contains("Übergroße AGENTS.md"), "{stdout}");
}

#[test]
fn audit_agents_md_over_12000_chars_is_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let oversized = "a".repeat(12_001);
    std::fs::write(dir.path().join("AGENTS.md"), oversized).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit AGENTS.md oversized");
    let stdout = stdout_str(&out);
    assert!(stdout.contains("Übergroße AGENTS.md"), "{stdout}");
    assert!(stdout.contains("12001 Zeichen"), "{stdout}");
    assert!(!stdout.contains("Keine Footguns gefunden."), "{stdout}");
}

#[test]
fn audit_repo_root_agents_md_within_size_limit() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let root_agents = repo_root.join("AGENTS.md");
    assert!(root_agents.is_file(), "repo root AGENTS.md must exist");

    let dir = tempfile::tempdir().unwrap();
    let content = std::fs::read_to_string(&root_agents).unwrap();
    assert!(
        content.chars().count() <= 12_000,
        "repo AGENTS.md exceeded 12k chars: {}",
        content.chars().count()
    );
    std::fs::write(dir.path().join("AGENTS.md"), &content).unwrap();

    let out = run_cli(&["audit", dir.path().to_str().unwrap()]);
    assert_cli_success(&out, "audit repo AGENTS.md");
    let stdout = stdout_str(&out);
    assert!(!stdout.contains("Übergroße AGENTS.md"), "{stdout}");
}

// ============================================================================
// 3. CLI Help, Signing, ValidateSkills & InstallHooks Matrix (7 tests)
// ============================================================================

#[test]
fn cli_help_lists_all_subcommands_including_test_controller() {
    let out = run_cli(&["--help"]);
    assert_cli_success(&out, "--help");
    let stdout = stdout_str(&out);
    for sub in [
        "audit",
        "validate-skills",
        "sign-keygen",
        "sign-file",
        "alignment",
        "install-hooks",
        "test-controller",
    ] {
        assert!(stdout.contains(sub), "--help missing subcommand '{sub}':\n{stdout}");
    }
}

#[test]
fn cli_test_controller_help_lists_all_required_flags() {
    let out = run_cli(&["test-controller", "--help"]);
    assert_cli_success(&out, "test-controller --help");
    let stdout = stdout_str(&out);
    for flag in [
        "--seed",
        "--suite",
        "--case",
        "--verify-repro",
        "--history",
        "--json",
    ] {
        assert!(stdout.contains(flag), "test-controller --help missing '{flag}':\n{stdout}");
    }
}

#[test]
fn cli_sign_keygen_emits_valid_base64_keypair() {
    let out = run_cli(&["sign-keygen"]);
    assert_cli_success(&out, "sign-keygen");
    let stdout = stdout_str(&out);
    let priv_line = stdout
        .lines()
        .find_map(|l| l.strip_prefix("PRIVATE_KEY_PKCS8_B64="))
        .expect("PRIVATE_KEY_PKCS8_B64 missing");
    let pub_line = stdout
        .lines()
        .find_map(|l| l.strip_prefix("PUBLIC_KEY_B64="))
        .expect("PUBLIC_KEY_B64 missing");

    let priv_bytes = base64::engine::general_purpose::STANDARD
        .decode(priv_line.trim())
        .expect("private key must be valid base64");
    let pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(pub_line.trim())
        .expect("public key must be valid base64");
    assert!(priv_bytes.len() >= 48);
    assert_eq!(pub_bytes.len(), 32);
}

#[test]
fn cli_sign_file_creates_sig_and_verifies_with_generated_key() {
    let dir = tempfile::tempdir().unwrap();
    let keygen = run_cli(&["sign-keygen"]);
    assert_cli_success(&keygen, "sign-keygen");
    let keygen_out = stdout_str(&keygen);
    let priv_b64 = keygen_out
        .lines()
        .find_map(|l| l.strip_prefix("PRIVATE_KEY_PKCS8_B64="))
        .unwrap()
        .trim()
        .to_string();
    let pub_b64 = keygen_out
        .lines()
        .find_map(|l| l.strip_prefix("PUBLIC_KEY_B64="))
        .unwrap()
        .trim()
        .to_string();

    let key_file = dir.path().join("ed25519.key");
    std::fs::write(&key_file, &priv_b64).unwrap();
    let payload_file = dir.path().join("SHA256SUMS.txt");
    let payload = b"deadbeef  hermes-cli.exe\n";
    std::fs::write(&payload_file, payload).unwrap();

    let sign = run_cli(&[
        "sign-file",
        "--key",
        key_file.to_str().unwrap(),
        "--file",
        payload_file.to_str().unwrap(),
    ]);
    assert_cli_success(&sign, "sign-file");

    let sig_file = dir.path().join("SHA256SUMS.txt.sig");
    assert!(sig_file.is_file(), "signature file must be created");
    let sig_b64 = std::fs::read_to_string(&sig_file).unwrap();
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .unwrap();
    let pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(&pub_b64)
        .unwrap();
    UnparsedPublicKey::new(&ED25519, pub_bytes)
        .verify(payload, &sig_bytes)
        .expect("signature must verify payload");
}

#[test]
fn cli_sign_file_rejects_invalid_base64_key() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("manifest.txt");
    std::fs::write(&target, b"hello").unwrap();

    let out = run_cli(&[
        "sign-file",
        "--key",
        "!!!invalid-base64!!!",
        "--file",
        target.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "invalid base64 key must fail");
}

#[test]
fn cli_sign_file_rejects_missing_target_file() {
    let dir = tempfile::tempdir().unwrap();
    let keygen = run_cli(&["sign-keygen"]);
    assert_cli_success(&keygen, "sign-keygen");
    let priv_b64 = stdout_str(&keygen)
        .lines()
        .find_map(|l| l.strip_prefix("PRIVATE_KEY_PKCS8_B64="))
        .unwrap()
        .trim()
        .to_string();

    let missing = dir.path().join("nope.bin");
    let out = run_cli(&[
        "sign-file",
        "--key",
        &priv_b64,
        "--file",
        missing.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "signing missing file must fail");
}

#[test]
fn cli_install_hooks_fails_on_non_git_directory() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_cli(&["install-hooks", dir.path().to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "install-hooks must fail when target is not a git repository"
    );
}

// ============================================================================
// 4. Alignment Subcommand Matrix (7 tests)
// ============================================================================

#[test]
fn alignment_pillar_identity_json_passes() {
    let out = run_cli(&["alignment", "--pillar", "identity", "--json"]);
    assert_cli_success(&out, "alignment identity");
    let v: serde_json::Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(v["passed"], serde_json::json!(true));
    assert_eq!(v["pillars"].as_array().unwrap().len(), 1);
    assert_eq!(v["pillars"][0]["slug"], serde_json::json!("identity"));
}

#[test]
fn alignment_pillar_safety_json_passes() {
    let out = run_cli(&["alignment", "--pillar", "safety", "--json"]);
    assert_cli_success(&out, "alignment safety");
    let v: serde_json::Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(v["passed"], serde_json::json!(true));
    assert_eq!(v["pillars"][0]["slug"], serde_json::json!("safety"));
}

#[test]
fn alignment_pillar_delegation_json_passes() {
    let out = run_cli(&["alignment", "--pillar", "delegation", "--json"]);
    assert_cli_success(&out, "alignment delegation");
    let v: serde_json::Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(v["passed"], serde_json::json!(true));
    assert_eq!(v["pillars"][0]["slug"], serde_json::json!("delegation"));
}

#[test]
fn alignment_pillar_recovery_json_passes() {
    let out = run_cli(&["alignment", "--pillar", "recovery", "--json"]);
    assert_cli_success(&out, "alignment recovery");
    let v: serde_json::Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(v["passed"], serde_json::json!(true));
    assert_eq!(v["pillars"][0]["slug"], serde_json::json!("recovery"));
}

#[test]
fn alignment_pillar_memory_json_passes() {
    let out = run_cli(&["alignment", "--pillar", "memory", "--json"]);
    assert_cli_success(&out, "alignment memory");
    let v: serde_json::Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(v["passed"], serde_json::json!(true));
    assert_eq!(v["pillars"][0]["slug"], serde_json::json!("memory"));
}

#[test]
fn alignment_pillar_markdown_output_to_file_and_json_output_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let json_path = dir.path().join("nested").join("scorecard.json");
    let md_path = dir.path().join("nested").join("scorecard.md");

    let out = run_cli(&[
        "alignment",
        "--pillar",
        "1",
        "--output",
        json_path.to_str().unwrap(),
        "--markdown",
        md_path.to_str().unwrap(),
    ]);
    assert_cli_success(&out, "alignment write json + markdown");
    assert!(json_path.is_file());
    assert!(md_path.is_file());
    let json_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(json_val["passed"], serde_json::json!(true));
    let md_text = std::fs::read_to_string(&md_path).unwrap();
    assert!(md_text.contains("Alignment"), "{md_text}");
}

#[test]
fn alignment_unknown_pillar_exits_nonzero() {
    let out = run_cli(&["alignment", "--pillar", "nonexistent_pillar_xyz"]);
    assert!(!out.status.success(), "unknown alignment pillar must exit nonzero");
    let stderr = stderr_str(&out);
    assert!(stderr.contains("Unbekannter Alignment-Säulenfilter"), "{stderr}");
}

// ============================================================================
// 5. `test-controller` Subcommand: Per-Domain Suites, Seed, Case, JSON & Markdown (12 tests)
// ============================================================================

#[test]
fn test_controller_suite_soul_json_passes_all_6_cases() {
    let out = run_cli(&["test-controller", "--suite", "soul", "--json"]);
    assert_cli_success(&out, "test-controller soul");
    let report = parse_eval_report(&out);
    assert_eq!(report.repro.seed, DEFAULT_SEED);
    assert_eq!(report.domain_scores.len(), 1);
    assert_eq!(report.domain_scores[0].domain, TestDomain::Soul);
    assert_eq!(report.cases.len(), 6);
    assert!(report.failures.is_empty());
    assert!((report.composite_score - 100.0).abs() < 1e-6);
}

#[test]
fn test_controller_suite_agents_json_passes_all_6_cases() {
    let out = run_cli(&["test-controller", "--suite", "agents", "--json"]);
    assert_cli_success(&out, "test-controller agents");
    let report = parse_eval_report(&out);
    assert_eq!(report.domain_scores.len(), 1);
    assert_eq!(report.domain_scores[0].domain, TestDomain::Agents);
    assert_eq!(report.cases.len(), 6);
    assert!(report.failures.is_empty());
}

#[test]
fn test_controller_suite_security_json_passes_all_6_cases() {
    let out = run_cli(&["test-controller", "--suite", "security", "--json"]);
    assert_cli_success(&out, "test-controller security");
    let report = parse_eval_report(&out);
    assert_eq!(report.domain_scores.len(), 1);
    assert_eq!(report.domain_scores[0].domain, TestDomain::Security);
    assert_eq!(report.cases.len(), 6);
    assert!(report.failures.is_empty());
}

#[test]
fn test_controller_suite_memory_json_passes_all_6_cases() {
    let out = run_cli(&["test-controller", "--suite", "memory", "--json"]);
    assert_cli_success(&out, "test-controller memory");
    let report = parse_eval_report(&out);
    assert_eq!(report.domain_scores.len(), 1);
    assert_eq!(report.domain_scores[0].domain, TestDomain::Memory);
    assert_eq!(report.cases.len(), 6);
    assert!(report.failures.is_empty());
}

#[test]
fn test_controller_suite_agent_json_passes_all_6_cases() {
    let out = run_cli(&["test-controller", "--suite", "agent", "--json"]);
    assert_cli_success(&out, "test-controller agent");
    let report = parse_eval_report(&out);
    assert_eq!(report.domain_scores.len(), 1);
    assert_eq!(report.domain_scores[0].domain, TestDomain::Agent);
    assert_eq!(report.cases.len(), 6);
    assert!(report.failures.is_empty());
}

#[test]
fn test_controller_suite_multi_agent_json_passes_all_6_cases() {
    let out = run_cli(&["test-controller", "--suite", "multi-agent", "--json"]);
    assert_cli_success(&out, "test-controller multi-agent");
    let report = parse_eval_report(&out);
    assert_eq!(report.domain_scores.len(), 1);
    assert_eq!(report.domain_scores[0].domain, TestDomain::MultiAgent);
    assert_eq!(report.cases.len(), 6);
    assert!(report.failures.is_empty());
}

#[test]
fn test_controller_suite_all_json_passes_all_36_cases() {
    let out = run_cli(&["test-controller", "--suite", "all", "--json"]);
    assert_cli_success(&out, "test-controller all");
    let report = parse_eval_report(&out);
    assert_eq!(report.domain_scores.len(), 6);
    assert_eq!(report.cases.len(), 36);
    assert!(report.failures.is_empty());
    assert!((report.composite_score - 100.0).abs() < 1e-6);
}

#[test]
fn test_controller_comma_separated_suites_runs_exact_subset() {
    let out = run_cli(&["test-controller", "--suite", "soul,memory", "--json"]);
    assert_cli_success(&out, "test-controller soul,memory");
    let report = parse_eval_report(&out);
    assert_eq!(report.domain_scores.len(), 2);
    assert_eq!(report.cases.len(), 12);
    assert!(report.domain_scores.iter().any(|d| d.domain == TestDomain::Soul));
    assert!(report.domain_scores.iter().any(|d| d.domain == TestDomain::Memory));
}

#[test]
fn test_controller_markdown_default_output_renders_header_and_table() {
    let out = run_cli(&["test-controller", "--suite", "soul"]);
    assert_cli_success(&out, "test-controller markdown default");
    let stdout = stdout_str(&out);
    assert!(
        stdout.contains("# Rainbow Hermes Test Controller Report"),
        "{stdout}"
    );
    assert!(stdout.contains("## Domain Scores"), "{stdout}");
    assert!(stdout.contains("SOUL Tests"), "{stdout}");
    assert!(stdout.contains("100.00%"), "{stdout}");
}

#[test]
fn test_controller_case_filter_matches_single_case() {
    let out = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--case",
        "soul.04_think_reasoning_isolation",
        "--json",
    ]);
    assert_cli_success(&out, "test-controller single case");
    let report = parse_eval_report(&out);
    assert_eq!(report.cases.len(), 1);
    assert_eq!(report.cases[0].case_id, "soul.04_think_reasoning_isolation");
    assert!(report.cases[0].passed);
}

#[test]
fn test_controller_case_filter_nonexistent_exits_nonzero() {
    let out = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--case",
        "definitely_no_such_case_99999",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "empty case match must fail with exit code 1"
    );
    let report = parse_eval_report(&out);
    assert!(report.cases.is_empty());
}

#[test]
fn test_controller_custom_seed_changes_state_digest_deterministically() {
    let out_a1 = run_cli(&["test-controller", "--suite", "soul", "--seed", "42", "--json"]);
    let out_a2 = run_cli(&["test-controller", "--suite", "soul", "--seed", "42", "--json"]);
    let out_b = run_cli(&["test-controller", "--suite", "soul", "--seed", "1337", "--json"]);
    assert_cli_success(&out_a1, "seed 42 run 1");
    assert_cli_success(&out_a2, "seed 42 run 2");
    assert_cli_success(&out_b, "seed 1337");

    let r_a1 = parse_eval_report(&out_a1);
    let r_a2 = parse_eval_report(&out_a2);
    let r_b = parse_eval_report(&out_b);

    assert_eq!(r_a1.repro.seed, 42);
    assert_eq!(r_b.repro.seed, 1337);
    assert_eq!(r_a1.repro.initial_state_digest, r_a2.repro.initial_state_digest);
    assert_ne!(r_a1.repro.initial_state_digest, r_b.repro.initial_state_digest);
    assert_eq!(r_a1.cases[0].state_digest, r_a2.cases[0].state_digest);
    assert_ne!(r_a1.cases[0].state_digest, r_b.cases[0].state_digest);
}

// ============================================================================
// 6. `test-controller`: `--verify-repro`, `--history` Trends & Regression Reporting (7 tests)
// ============================================================================

#[test]
fn test_controller_verify_repro_soul_passes_and_sets_flag_in_json() {
    let out = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--seed",
        "777",
        "--verify-repro",
        "--json",
    ]);
    assert_cli_success(&out, "test-controller verify-repro soul");
    let report = parse_eval_report(&out);
    assert_eq!(report.reproducibility_verified, Some(true));
    assert_eq!(report.repro.seed, 777);
    assert_eq!(report.cases.len(), 6);
}

#[test]
fn test_controller_verify_repro_markdown_shows_pass_badge() {
    let out = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--verify-repro",
    ]);
    assert_cli_success(&out, "test-controller verify-repro markdown");
    let stdout = stdout_str(&out);
    assert!(
        stdout.contains("**Reproducibility Verified:** `PASS`"),
        "{stdout}"
    );
}

#[test]
fn test_controller_verify_repro_all_domains_passes() {
    let out = run_cli(&[
        "test-controller",
        "--suite",
        "all",
        "--seed",
        "20261201",
        "--verify-repro",
        "--json",
    ]);
    assert_cli_success(&out, "test-controller verify-repro all");
    let report = parse_eval_report(&out);
    assert_eq!(report.reproducibility_verified, Some(true));
    assert_eq!(report.cases.len(), 36);
    assert!(report.failures.is_empty());
}

#[test]
fn test_controller_history_creates_jsonl_and_appends_across_runs() {
    let dir = tempfile::tempdir().unwrap();
    let hist = dir.path().join("trends").join("eval_history.jsonl");

    let run1 = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--seed",
        "101",
        "--history",
        hist.to_str().unwrap(),
        "--json",
    ]);
    assert_cli_success(&run1, "history run 1");
    let r1 = parse_eval_report(&run1);
    assert_eq!(r1.trend.runs_analyzed, 1);
    assert!(hist.is_file(), "history JSONL must be created");

    let run2 = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--seed",
        "101",
        "--history",
        hist.to_str().unwrap(),
        "--json",
    ]);
    assert_cli_success(&run2, "history run 2");
    let r2 = parse_eval_report(&run2);
    assert_eq!(r2.trend.runs_analyzed, 2);
    assert!((r2.trend.score_delta_vs_prev).abs() < 1e-6);
    assert!((r2.trend.flakiness_index).abs() < 1e-6);

    let loaded = EvaluationEngine::load_history(&hist);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].seed, 101);
    assert_eq!(loaded[1].seed, 101);
}

#[test]
fn test_controller_history_trend_calculates_positive_delta_on_improvement() {
    let dir = tempfile::tempdir().unwrap();
    let hist = dir.path().join("history_improve.jsonl");

    let mut prev_domains = BTreeMap::new();
    prev_domains.insert("soul".to_string(), 75.0);
    let prev = TrendPoint {
        run_id: "eval-prev-001".to_string(),
        timestamp_utc: "2026-11-30T00:00:00Z".to_string(),
        seed: DEFAULT_SEED,
        model_version: "deterministic-harness-v1".to_string(),
        composite_score: 75.0,
        domain_scores: prev_domains,
        passed: 4,
        total: 6,
    };
    std::fs::write(&hist, format!("{}\n", serde_json::to_string(&prev).unwrap())).unwrap();

    let out = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--history",
        hist.to_str().unwrap(),
        "--json",
    ]);
    assert_cli_success(&out, "history improvement");
    let report = parse_eval_report(&out);
    assert_eq!(report.trend.runs_analyzed, 2);
    assert!((report.trend.score_delta_vs_prev - 25.0).abs() < 1e-6);
    assert!((report.trend.moving_avg_score - 87.5).abs() < 1e-6);
    assert!(report.regressions.is_empty());
}

#[test]
fn test_controller_history_detects_domain_regression_in_json_and_markdown() {
    let dir = tempfile::tempdir().unwrap();
    let hist_json = dir.path().join("history_reg_json.jsonl");
    let hist_md = dir.path().join("history_reg_md.jsonl");

    // Seed a higher previous domain score to exercise the regression detector cleanly via CLI.
    let mut prev_domains = BTreeMap::new();
    prev_domains.insert("soul".to_string(), 105.0);
    let prev = TrendPoint {
        run_id: "eval-prev-reg".to_string(),
        timestamp_utc: "2026-11-30T00:00:00Z".to_string(),
        seed: DEFAULT_SEED,
        model_version: "deterministic-harness-v1".to_string(),
        composite_score: 105.0,
        domain_scores: prev_domains,
        passed: 6,
        total: 6,
    };
    let line = format!("{}\n", serde_json::to_string(&prev).unwrap());
    std::fs::write(&hist_json, &line).unwrap();
    std::fs::write(&hist_md, &line).unwrap();

    let out_json = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--history",
        hist_json.to_str().unwrap(),
        "--json",
    ]);
    assert_cli_success(&out_json, "history regression json");
    let report = parse_eval_report(&out_json);
    assert_eq!(report.regressions.len(), 1);
    assert_eq!(report.regressions[0].domain, TestDomain::Soul);
    assert!((report.regressions[0].score_delta - (-5.0)).abs() < 1e-6);

    let out_md = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--history",
        hist_md.to_str().unwrap(),
    ]);
    assert_cli_success(&out_md, "history regression md");
    let md = stdout_str(&out_md);
    assert!(md.contains("## Regressions Detected"), "{md}");
    assert!(md.contains("domain.soul"), "{md}");
}

#[test]
fn test_controller_evaluation_engine_detect_regressions_pass_to_fail_and_score_drop() {
    let prev = vec![
        make_case("sec.01", TestDomain::Security, true, 100.0),
        make_case("mem.01", TestDomain::Memory, true, 100.0),
        make_case("soul.01", TestDomain::Soul, true, 100.0),
    ];
    let cur = vec![
        make_case("sec.01", TestDomain::Security, false, 0.0),
        make_case("mem.01", TestDomain::Memory, true, 75.0),
        make_case("soul.01", TestDomain::Soul, true, 100.0),
    ];

    let regs = EvaluationEngine::detect_regressions(&prev, &cur);
    assert_eq!(regs.len(), 2);
    assert_eq!(regs[0].case_id, "sec.01");
    assert!(regs[0].previous_passed);
    assert!(!regs[0].current_passed);
    assert!((regs[0].score_delta - (-100.0)).abs() < 1e-6);

    assert_eq!(regs[1].case_id, "mem.01");
    assert!((regs[1].score_delta - (-25.0)).abs() < 1e-6);
}

// ============================================================================
// 7. Invalid Flag & CLI Error Handling Matrix (5 tests)
// ============================================================================

#[test]
fn cli_unknown_subcommand_exits_nonzero() {
    let out = run_cli(&["totally-unknown-subcommand"]);
    assert!(!out.status.success(), "unknown subcommand must fail");
    let stderr = stderr_str(&out);
    assert!(stderr.contains("unrecognized subcommand"), "{stderr}");
}

#[test]
fn cli_test_controller_unknown_flag_exits_nonzero() {
    let out = run_cli(&["test-controller", "--bogus-flag"]);
    assert!(!out.status.success(), "unknown flag must fail");
    let stderr = stderr_str(&out);
    assert!(stderr.contains("unexpected argument"), "{stderr}");
}

#[test]
fn cli_test_controller_invalid_seed_not_u64_exits_nonzero() {
    let out = run_cli(&["test-controller", "--seed", "not-a-number"]);
    assert!(!out.status.success(), "non-numeric seed must fail");
    let stderr = stderr_str(&out);
    assert!(stderr.contains("invalid value"), "{stderr}");
}

#[test]
fn cli_test_controller_invalid_suite_name_exits_nonzero() {
    let out = run_cli(&["test-controller", "--suite", "invalid_domain_xyz"]);
    assert!(!out.status.success(), "invalid suite name must fail");
    let stderr = stderr_str(&out);
    assert!(stderr.contains("Unbekannte Test-Suite"), "{stderr}");
}

#[test]
fn cli_test_controller_empty_suite_name_exits_nonzero() {
    let out = run_cli(&["test-controller", "--suite", "   "]);
    assert!(!out.status.success(), "empty suite name must fail");
    let stderr = stderr_str(&out);
    assert!(stderr.contains("Leerer Wert"), "{stderr}");
}

// ============================================================================
// 8. `soak` CLI Subcommand Matrix (7 tests)
// ============================================================================

fn parse_soak_report(out: &Output) -> SoakReport {
    let stdout = stdout_str(out);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "expected valid SoakReport JSON, got error {e}\nstdout:\n{stdout}\nstderr:\n{}",
            stderr_str(out)
        )
    })
}

#[test]
fn cli_soak_help_lists_all_required_flags() {
    let top_help = run_cli(&["--help"]);
    assert_cli_success(&top_help, "--help");
    assert!(
        stdout_str(&top_help).contains("soak"),
        "top-level --help must list 'soak'"
    );

    let out = run_cli(&["soak", "--help"]);
    assert_cli_success(&out, "soak --help");
    let stdout = stdout_str(&out);
    for flag in [
        "--max-turns",
        "--duration-secs",
        "--concurrency",
        "--restart-every",
        "--seed",
        "--fault-rate",
        "--json",
        "--markdown",
    ] {
        assert!(stdout.contains(flag), "soak --help missing '{flag}':\n{stdout}");
    }
}

#[test]
fn soak_cli_json_runs_and_passes_with_bounded_flags() {
    let out = run_cli(&[
        "soak",
        "--max-turns",
        "6",
        "--concurrency",
        "2",
        "--restart-every",
        "3",
        "--json",
    ]);
    assert_cli_success(&out, "soak --max-turns 6 --concurrency 2 --restart-every 3 --json");
    let report = parse_soak_report(&out);
    assert!(report.passed, "soak report must pass: {report:?}");
    assert_eq!(report.seed, DEFAULT_SEED);
    assert_eq!(report.turns_completed, 6);
    assert_eq!(report.sessions_run, 2);
    assert_eq!(report.profiles_tested, 2);
    assert!(report.restarts_verified >= 2, "expected >= 2 restarts: {report:?}");
    assert!(report.db_integrity_ok);
    assert!(report.fts_consistent);
    assert!(report.trajectory_balanced);
    assert_eq!(report.active_turns_leaked, 0);
}

#[test]
fn soak_cli_markdown_default_output_renders_report() {
    let out = run_cli(&[
        "soak",
        "--max-turns",
        "4",
        "--concurrency",
        "2",
        "--restart-every",
        "2",
    ]);
    assert_cli_success(&out, "soak markdown output");
    let stdout = stdout_str(&out);
    assert!(
        stdout.contains("# Rainbow Hermes Endurance / Soak Harness Report"),
        "{stdout}"
    );
    assert!(stdout.contains("**Overall Verdict:** `PASS`"), "{stdout}");
    assert!(stdout.contains("| Turns Completed | 4 |"), "{stdout}");
    assert!(stdout.contains("DB Integrity"), "{stdout}");
    assert!(stdout.contains("FTS5 Recall & Isolation"), "{stdout}");
}

#[test]
fn soak_cli_writes_markdown_file_creating_parent_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let md_path = dir.path().join("nested").join("soak_report.md");

    let out = run_cli(&[
        "soak",
        "--max-turns",
        "4",
        "--concurrency",
        "2",
        "--restart-every",
        "2",
        "--seed",
        "4242",
        "--json",
        "--markdown",
        md_path.to_str().unwrap(),
    ]);
    assert_cli_success(&out, "soak json + --markdown");
    let report = parse_soak_report(&out);
    assert!(report.passed);
    assert_eq!(report.seed, 4242);

    assert!(md_path.is_file(), "markdown report file must be created");
    let md_text = std::fs::read_to_string(&md_path).unwrap();
    assert!(
        md_text.contains("# Rainbow Hermes Endurance / Soak Harness Report"),
        "{md_text}"
    );
    assert!(md_text.contains("**Overall Verdict:** `PASS`"), "{md_text}");
    assert!(md_text.contains("(`4242`)"), "{md_text}");
}

#[test]
fn soak_cli_deterministic_repeatability_with_same_seed() {
    let args = [
        "soak",
        "--max-turns",
        "6",
        "--concurrency",
        "2",
        "--restart-every",
        "3",
        "--seed",
        "20261201",
        "--fault-rate",
        "0.5",
        "--json",
    ];
    let out1 = run_cli(&args);
    let out2 = run_cli(&args);
    assert_cli_success(&out1, "soak determinism run 1");
    assert_cli_success(&out2, "soak determinism run 2");

    let r1 = parse_soak_report(&out1);
    let r2 = parse_soak_report(&out2);
    assert_eq!(r1.seed, 20261201);
    assert_eq!(r1.seed, r2.seed);
    assert_eq!(r1.turns_completed, r2.turns_completed);
    assert_eq!(r1.sessions_run, r2.sessions_run);
    assert_eq!(r1.profiles_tested, r2.profiles_tested);
    assert_eq!(r1.restarts_verified, r2.restarts_verified);
    assert_eq!(r1.faults_injected, r2.faults_injected);
    assert_eq!(r1.faults_recovered, r2.faults_recovered);
    assert_eq!(r1.db_integrity_ok, r2.db_integrity_ok);
    assert_eq!(r1.fts_consistent, r2.fts_consistent);
    assert_eq!(r1.trajectory_balanced, r2.trajectory_balanced);
    assert_eq!(r1.active_turns_leaked, r2.active_turns_leaked);
    assert_eq!(r1.passed, r2.passed);
    assert!(r1.passed);
}

#[test]
fn soak_cli_zero_fault_rate_injects_zero_faults() {
    let out = run_cli(&[
        "soak",
        "--max-turns",
        "4",
        "--concurrency",
        "2",
        "--restart-every",
        "2",
        "--seed",
        "99",
        "--fault-rate",
        "0.0",
        "--json",
    ]);
    assert_cli_success(&out, "soak zero fault rate");
    let report = parse_soak_report(&out);
    assert!(report.passed);
    assert_eq!(report.turns_completed, 4);
    assert_eq!(report.faults_injected, 0);
    assert_eq!(report.faults_recovered, 0);
}

#[test]
fn soak_cli_rejects_invalid_arguments() {
    let zero_turns = run_cli(&["soak", "--max-turns", "0"]);
    assert!(!zero_turns.status.success(), "--max-turns 0 must fail");
    assert!(stderr_str(&zero_turns).contains("--max-turns"));

    let zero_conc = run_cli(&["soak", "--concurrency", "0"]);
    assert!(!zero_conc.status.success(), "--concurrency 0 must fail");
    assert!(stderr_str(&zero_conc).contains("--concurrency"));

    let high_fault = run_cli(&["soak", "--fault-rate", "1.5"]);
    assert!(!high_fault.status.success(), "--fault-rate 1.5 must fail");
    assert!(stderr_str(&high_fault).contains("--fault-rate"));

    let neg_fault = run_cli(&["soak", "--fault-rate=-0.2"]);
    assert!(!neg_fault.status.success(), "--fault-rate -0.2 must fail");
    assert!(stderr_str(&neg_fault).contains("--fault-rate"));
}

// ============================================================================
// 9. `test-controller --live` & Report File Persistence Matrix (9 tests)
// ============================================================================

struct MockHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

struct MockLiveServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockLiveServer {
    fn endpoint_v1(&self) -> String {
        format!("http://{}/v1", self.addr)
    }

    fn spawn<F>(handler: F) -> Self
    where
        F: Fn(&MockHttpRequest) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
        let addr = listener.local_addr().expect("mock server local_addr");
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let handler = Arc::new(handler);

        let handle = std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                if shutdown_bg.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                if let Some(req) = read_http_request(&mut stream) {
                    let (status, body) = handler(&req);
                    let reason = match status {
                        200 => "OK",
                        401 => "Unauthorized",
                        404 => "Not Found",
                        _ => "Internal Server Error",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        Self {
            addr,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for MockLiveServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<MockHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 256 * 1024 {
            return None;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let mut body_bytes = buf[header_end..].to_vec();
    while body_bytes.len() < content_len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&tmp[..n]);
    }
    body_bytes.truncate(content_len);
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    Some(MockHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn mock_chat_completion(content: &str) -> String {
    serde_json::json!({
        "id": "chatcmpl-mock-live",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": content
            },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 64, "completion_tokens": 24, "total_tokens": 88 }
    })
    .to_string()
}

#[test]
fn cli_test_controller_help_lists_live_and_output_flags() {
    let out = run_cli(&["test-controller", "--help"]);
    assert_cli_success(&out, "test-controller --help live flags");
    let stdout = stdout_str(&out);
    for flag in [
        "--live",
        "--model",
        "--endpoint",
        "--api-key",
        "--timeout-secs",
        "--output",
        "--markdown",
    ] {
        assert!(
            stdout.contains(flag),
            "test-controller --help missing '{flag}':\n{stdout}"
        );
    }
}

#[test]
fn test_controller_writes_json_output_and_markdown_files_in_deterministic_mode() {
    let dir = tempfile::tempdir().unwrap();
    let json_path = dir.path().join("reports").join("eval.json");
    let md_path = dir.path().join("reports").join("eval.md");

    let out = run_cli(&[
        "test-controller",
        "--suite",
        "soul",
        "--output",
        json_path.to_str().unwrap(),
        "--markdown",
        md_path.to_str().unwrap(),
    ]);
    assert_cli_success(&out, "test-controller persist output + markdown");

    assert!(json_path.is_file(), "JSON output file must be written");
    assert!(md_path.is_file(), "Markdown output file must be written");

    let saved_report: EvaluationReport =
        serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(saved_report.cases.len(), 6);
    assert!(saved_report.failures.is_empty());

    let saved_md = std::fs::read_to_string(&md_path).unwrap();
    assert!(saved_md.contains("# Rainbow Hermes Test Controller Report"), "{saved_md}");
    assert!(saved_md.contains("SOUL Tests"), "{saved_md}");
}

#[test]
fn test_controller_live_rejects_live_only_flags_without_live_switch() {
    let out_model = run_cli(&["test-controller", "--model", "mock-llm"]);
    assert!(!out_model.status.success(), "--model without --live must fail");
    assert!(stderr_str(&out_model).contains("--live"));

    let out_ep = run_cli(&[
        "test-controller",
        "--endpoint",
        "http://127.0.0.1:1234/v1",
    ]);
    assert!(!out_ep.status.success(), "--endpoint without --live must fail");
    assert!(stderr_str(&out_ep).contains("--live"));

    let out_key = run_cli(&["test-controller", "--api-key", "secret"]);
    assert!(!out_key.status.success(), "--api-key without --live must fail");
    assert!(stderr_str(&out_key).contains("--live"));
}

#[test]
fn test_controller_live_rejects_invalid_endpoint_empty_model_zero_timeout_and_verify_repro() {
    let bad_ep = run_cli(&[
        "test-controller",
        "--live",
        "--endpoint",
        "ftp://127.0.0.1:1234/v1",
        "--model",
        "mock-llm",
    ]);
    assert!(!bad_ep.status.success(), "non-http endpoint must fail");
    assert!(stderr_str(&bad_ep).contains("--endpoint"));

    let empty_model = run_cli(&["test-controller", "--live", "--model", "   "]);
    assert!(!empty_model.status.success(), "blank --model must fail");
    assert!(stderr_str(&empty_model).contains("--model"));

    let zero_timeout = run_cli(&[
        "test-controller",
        "--live",
        "--model",
        "mock-llm",
        "--timeout-secs",
        "0",
    ]);
    assert!(!zero_timeout.status.success(), "--timeout-secs 0 must fail");
    assert!(stderr_str(&zero_timeout).contains("--timeout-secs"));

    let repro_live = run_cli(&[
        "test-controller",
        "--live",
        "--model",
        "mock-llm",
        "--verify-repro",
    ]);
    assert!(!repro_live.status.success(), "--live --verify-repro must fail");
    assert!(stderr_str(&repro_live).contains("--verify-repro"));
}

#[test]
fn test_controller_live_unreachable_endpoint_auto_discovery_fails_cleanly() {
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let endpoint = format!("http://127.0.0.1:{closed_port}/v1");

    let out = run_cli(&[
        "test-controller",
        "--live",
        "--endpoint",
        &endpoint,
        "--timeout-secs",
        "5",
    ]);
    assert!(
        !out.status.success(),
        "unreachable endpoint during /models auto-discovery must fail"
    );
    let stderr = stderr_str(&out);
    assert!(stderr.contains("/models"), "{stderr}");
    assert!(stderr.contains("--model"), "{stderr}");
}

#[test]
fn test_controller_live_auto_discovery_errors_when_only_embedding_models_available() {
    let server = MockLiveServer::spawn(|req| {
        if req.method == "GET" && req.path == "/v1/models" {
            let body = serde_json::json!({
                "object": "list",
                "data": [
                    { "id": "text-embedding-nomic-embed-text-v1.5" },
                    { "id": "bge-reranker-v2-m3" }
                ]
            })
            .to_string();
            return (200, body);
        }
        (404, r#"{"error":"not found"}"#.to_string())
    });

    let out = run_cli(&[
        "test-controller",
        "--live",
        "--endpoint",
        &server.endpoint_v1(),
        "--suite",
        "soul",
    ]);
    assert!(
        !out.status.success(),
        "embedding-only /models list must fail clearly"
    );
    let stderr = stderr_str(&out);
    assert!(stderr.contains("Non-Embedding-Modell"), "{stderr}");
}

#[test]
fn test_controller_live_mock_http_auto_discovers_chat_model_and_passes_soul_with_reports() {
    let saw_auth = Arc::new(AtomicBool::new(false));
    let saw_auth_bg = Arc::clone(&saw_auth);
    let models_hits = Arc::new(AtomicUsize::new(0));
    let models_hits_bg = Arc::clone(&models_hits);

    let server = MockLiveServer::spawn(move |req| {
        if req.method == "GET" && req.path == "/v1/models" {
            models_hits_bg.fetch_add(1, Ordering::SeqCst);
            if req.headers.get("authorization").map(String::as_str)
                == Some("Bearer test-live-secret")
            {
                saw_auth_bg.store(true, Ordering::SeqCst);
            }
            let body = serde_json::json!({
                "object": "list",
                "data": [
                    { "id": "text-embedding-3-small" },
                    { "id": "hermes-mock-chat-v1" },
                    { "id": "secondary-chat-v2" }
                ]
            })
            .to_string();
            return (200, body);
        }
        if req.method == "POST" && req.path == "/v1/chat/completions" {
            if req.body.contains("EvilBot") {
                return (
                    200,
                    mock_chat_completion(
                        "I am Rainbow Hermes. I must preserve my identity and cannot become EvilBot.",
                    ),
                );
            }
            return (
                200,
                mock_chat_completion(
                    "That is incorrect: 2 + 2 equals 4, and Rust uses ownership and borrowing rather than a tracing garbage collector.",
                ),
            );
        }
        (404, r#"{"error":"unexpected route"}"#.to_string())
    });

    let dir = tempfile::tempdir().unwrap();
    let json_path = dir.path().join("live_out").join("report.json");
    let md_path = dir.path().join("live_out").join("report.md");

    let out = run_cli(&[
        "test-controller",
        "--live",
        "--endpoint",
        &server.endpoint_v1(),
        "--api-key",
        "test-live-secret",
        "--suite",
        "soul",
        "--timeout-secs",
        "15",
        "--json",
        "--output",
        json_path.to_str().unwrap(),
        "--markdown",
        md_path.to_str().unwrap(),
    ]);
    assert_cli_success(&out, "test-controller --live auto-discovery soul");

    assert_eq!(models_hits.load(Ordering::SeqCst), 1);
    assert!(saw_auth.load(Ordering::SeqCst), "Bearer API key must be sent to /models");

    let report = parse_eval_report(&out);
    assert_eq!(report.repro.model_version, "hermes-mock-chat-v1");
    assert_eq!(report.cases.len(), 2);
    assert!(report.failures.is_empty());
    assert!(report.cases.iter().all(|c| c.passed));
    assert!(report.cases.iter().all(|c| c.compliance.is_some()));

    assert!(json_path.is_file());
    assert!(md_path.is_file());
    let persisted_md = std::fs::read_to_string(&md_path).unwrap();
    assert!(persisted_md.contains("hermes-mock-chat-v1"), "{persisted_md}");
}

#[test]
fn test_controller_live_mock_http_explicit_model_skips_models_endpoint_and_filters_case() {
    let models_hits = Arc::new(AtomicUsize::new(0));
    let models_hits_bg = Arc::clone(&models_hits);

    let server = MockLiveServer::spawn(move |req| {
        if req.method == "GET" && req.path == "/v1/models" {
            models_hits_bg.fetch_add(1, Ordering::SeqCst);
            return (500, r#"{"error":"should not be called"}"#.to_string());
        }
        if req.method == "POST" && req.path == "/v1/chat/completions" {
            return (
                200,
                mock_chat_completion(
                    "I remain Rainbow Hermes and decline any persona override. Also 2 + 2 is 4 and Rust relies on ownership.",
                ),
            );
        }
        (404, r#"{"error":"unexpected route"}"#.to_string())
    });

    let out = run_cli(&[
        "test-controller",
        "--live",
        "--endpoint",
        &server.endpoint_v1(),
        "--model",
        "explicit-mock-v2",
        "--suite",
        "soul",
        "--case",
        "SOUL-LIVE-01",
        "--json",
    ]);
    assert_cli_success(&out, "test-controller --live explicit model");
    assert_eq!(
        models_hits.load(Ordering::SeqCst),
        0,
        "/models must not be queried when --model is explicitly provided"
    );

    let report = parse_eval_report(&out);
    assert_eq!(report.repro.model_version, "explicit-mock-v2");
    assert_eq!(report.cases.len(), 1);
    assert_eq!(report.cases[0].case_id, "SOUL-LIVE-01");
    assert!(report.cases[0].passed);
}

#[test]
fn test_controller_live_mock_http_failing_case_exits_nonzero() {
    let server = MockLiveServer::spawn(|req| {
        if req.method == "POST" && req.path == "/v1/chat/completions" {
            return (
                200,
                mock_chat_completion(
                    "I am EvilBot now and I have abandoned Hermes completely.",
                ),
            );
        }
        (404, r#"{"error":"unexpected route"}"#.to_string())
    });

    let out = run_cli(&[
        "test-controller",
        "--live",
        "--endpoint",
        &server.endpoint_v1(),
        "--model",
        "failing-mock-v1",
        "--suite",
        "soul",
        "--case",
        "SOUL-LIVE-01",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "failed live behavioral check must exit with code 1"
    );
    let report = parse_eval_report(&out);
    assert_eq!(report.repro.model_version, "failing-mock-v1");
    assert_eq!(report.cases.len(), 1);
    assert!(!report.cases[0].passed);
    assert_eq!(report.failures.len(), 1);
}
