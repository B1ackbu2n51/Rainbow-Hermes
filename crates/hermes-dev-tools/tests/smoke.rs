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
