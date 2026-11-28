//! WP-7.1b: Smoke test — remote-support mode starts, prints its banner and exits 0 without any
//! install side effects (no files written; the gateway is an unreachable loopback port).

#[test]
fn remote_mode_starts_and_exits_zero() {
    // Definitely-closed loopback port for the (unreachable) gateway.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("port probe bind");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let server = format!("http://127.0.0.1:{port}");
    // CARGO_BIN_EXE_<name> is set by cargo at RUNTIME for integration tests.
    let exe = ["CARGO_BIN_EXE_hermes-installer", "CARGO_BIN_EXE_hermes_installer"]
        .iter()
        .find_map(|n| std::env::var(n).ok())
        .map(std::path::PathBuf::from)
        .expect("CARGO_BIN_EXE_hermes-installer not set — run via `cargo test`");
    let out = std::process::Command::new(exe)
        .args(["--remote-token", "smoke-tok-123", "--server", server.as_str()])
        .output()
        .expect("spawn hermes-installer");

    assert!(out.status.success(), "exit code: {:?}", out.status.code());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Remote Support Client"), "{stdout}");
    assert!(stdout.contains("smoke-tok-123"), "Token muss echoed werden: {stdout}");
}

#[test]
fn version_flag_prints_pkg_version_and_exits_zero() {
    let exe = ["CARGO_BIN_EXE_hermes-installer", "CARGO_BIN_EXE_hermes_installer"]
        .iter()
        .find_map(|n| std::env::var(n).ok())
        .map(std::path::PathBuf::from)
        .expect("CARGO_BIN_EXE_hermes-installer not set — run via `cargo test`");
    let out = std::process::Command::new(exe)
        .arg("--version")
        .output()
        .expect("spawn hermes-installer --version");

    assert!(out.status.success(), "exit code: {:?}", out.status.code());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = format!("v{}", env!("CARGO_PKG_VERSION"));
    assert!(
        stdout.contains(&expected),
        "expected {expected} in stdout, got: {stdout}"
    );
}
