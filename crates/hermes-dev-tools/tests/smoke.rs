//! WP-7.1b: Smoke tests — CLI help + validate-skills against the built binary.

fn run(args: &[&str]) -> std::process::Output {
    // CARGO_BIN_EXE_<name> is set by cargo at RUNTIME for integration tests.
    let exe = ["CARGO_BIN_EXE_hermes-dev-tools", "CARGO_BIN_EXE_hermes_dev_tools"]
        .iter()
        .find_map(|n| std::env::var(n).ok())
        .map(std::path::PathBuf::from)
        .expect("CARGO_BIN_EXE_hermes-dev-tools not set — run via `cargo test`");
    std::process::Command::new(exe)
        .args(args)
        .output()
        .expect("spawn hermes-dev-tools")
}

#[test]
fn help_lists_subcommands_and_exits_zero() {
    let out = run(&["--help"]);
    assert!(out.status.success(), "exit code: {:?}", out.status.code());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("audit"), "--help muss 'audit' listen: {stdout}");
    assert!(
        stdout.contains("validate-skills"),
        "--help muss 'validate-skills' listen: {stdout}"
    );
}

#[test]
fn validate_skills_reports_existing_and_missing_dir() {
    let dir = tempfile::tempdir().unwrap();

    let out = run(&["validate-skills", dir.path().to_str().unwrap()]);
    assert!(out.status.success(), "exit code: {:?}", out.status.code());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("strukturell integer"), "{stdout}");

    let missing = dir.path().join("does-not-exist");
    let out = run(&["validate-skills", missing.to_str().unwrap()]);
    assert!(out.status.success(), "exit code: {:?}", out.status.code());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("nicht gefunden"), "{stdout}");
}

#[test]
fn alignment_subcommand_passes_and_emits_valid_json_scorecard() {
    let out = run(&["alignment", "--pillar", "identity", "--json"]);
    assert!(
        out.status.success(),
        "alignment failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"passed\": true"), "{stdout}");
    assert!(stdout.contains("\"slug\": \"identity\""), "{stdout}");
}

#[test]
fn install_hooks_creates_lf_pre_commit_and_sets_core_hooks_path() {
    let dir = tempfile::tempdir().unwrap();
    let init = std::process::Command::new("git")
        .arg("init")
        .arg(dir.path())
        .output()
        .expect("git init");
    assert!(init.status.success());

    let out = run(&["install-hooks", dir.path().to_str().unwrap()]);
    assert!(
        out.status.success(),
        "install-hooks failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let hook = dir.path().join(".githooks").join("pre-commit");
    assert!(hook.is_file(), "pre-commit hook missing");
    let content = std::fs::read_to_string(&hook).unwrap();
    assert!(!content.contains("\r\n"), "pre-commit hook must use pure LF endings");
    assert!(content.contains("alignment_gate"));

    let cfg = std::process::Command::new("git")
        .arg("-C")
        .arg(dir.path())
        .args(["config", "--get", "core.hooksPath"])
        .output()
        .expect("git config --get");
    assert_eq!(String::from_utf8_lossy(&cfg.stdout).trim(), ".githooks");
}
