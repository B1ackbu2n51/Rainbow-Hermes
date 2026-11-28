//! WP-2.4: CLI-Golden-Tests für `hermes plugins` (list/install/enable/disable/info).
//!
//! Isolation: every run gets a fresh temp `RUSTY_HERMES_HOME` unless the test pins one via
//! `.env("RUSTY_HERMES_HOME", ...)` — multi-step flows share one pinned root so state persists
//! across invocations. NO_COLOR=1 keeps output deterministic (colored auto-disables on pipes).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use hermes_testkit::GoldenRun;

/// Runs one `hermes plugins ...` invocation with a timeout and NO_COLOR.
async fn run(args: &[&str], home: Option<&Path>) -> Result<hermes_testkit::GoldenOutput> {
    let mut golden = GoldenRun::new().args(args.to_vec()).env("NO_COLOR", "1");
    if let Some(home) = home {
        golden = golden.env("RUSTY_HERMES_HOME", home.to_string_lossy());
    }
    tokio::time::timeout(Duration::from_secs(120), async { golden.run().await })
        .await
        .map_err(|_| anyhow::anyhow!("`hermes plugins {}` timed out", args.join(" ")))?
}

/// `plugins --help` exits 0 and lists all five actions; per-action help works too.
#[tokio::test]
async fn plugins_help_lists_all_actions() -> Result<()> {
    let output = run(&["plugins", "--help"], None).await?;
    output.assert_success();
    for action in ["list", "install", "enable", "disable", "info"] {
        assert!(
            output.stdout.contains(action),
            "missing '{action}' in help:\n{}",
            output.stdout
        );
    }

    // Per-action --help (clap generates it from the doc comments).
    let install_help = run(&["plugins", "install", "--help"], None).await?;
    install_help.assert_success();
    assert!(
        install_help.stdout.contains("--enable"),
        "{}",
        install_help.stdout
    );
    Ok(())
}

/// `list` on an empty state root: exit 0 + German empty message.
#[tokio::test]
async fn list_empty_state() -> Result<()> {
    let output = run(&["plugins", "list"], None).await?;
    output.assert_success();
    output.assert_stdout_contains("Keine Plugins installiert.");
    Ok(())
}

/// Writes a minimal local plugin fixture (plugin.yaml + one payload file).
fn write_local_plugin_fixture(dir: &Path, name: &str, version: &str) -> PathBuf {
    let plugin_dir = dir.join(name);
    std::fs::create_dir_all(&plugin_dir).expect("create fixture dir");
    std::fs::write(
        plugin_dir.join("plugin.yaml"),
        format!(
            "name: {name}\nversion: {version}\ndescription: Golden-Test-Plugin (WP-2.4)\nauthor: Hermes Rust\n"
        ),
    )
    .expect("write plugin.yaml");
    std::fs::write(plugin_dir.join("README.md"), "# fixture").expect("write README");
    plugin_dir
}

/// Full local-dir flow: install → list (opt-in, not enabled) → info (manifest fields) →
/// disable → list reflects disabled → enable → list reflects enabled; idempotent re-install
/// updates in place and preserves the selection.
#[tokio::test]
async fn local_install_flow_enable_disable_info() -> Result<()> {
    let home = tempfile::tempdir().context("state root tempdir")?;
    let src_root = tempfile::tempdir().context("source tempdir")?;
    let source = write_local_plugin_fixture(src_root.path(), "demo-plugin", "1.2.3");

    // 1) Install from the local directory (opt-in: installed but not enabled).
    let out = run(
        &["plugins", "install", &source.to_string_lossy()],
        Some(home.path()),
    )
    .await?;
    out.assert_success();
    out.assert_stdout_contains("Installiert");
    out.assert_stdout_contains("demo-plugin");

    // 2) list shows the plugin with its manifest version, opt-in status.
    let out = run(&["plugins", "list"], Some(home.path())).await?;
    out.assert_success();
    out.assert_stdout_contains("demo-plugin");
    out.assert_stdout_contains("1.2.3");
    out.assert_stdout_contains("not enabled");

    // 3) info shows the full manifest dump + kind classification + status.
    let out = run(&["plugins", "info", "demo-plugin"], Some(home.path())).await?;
    out.assert_success();
    out.assert_stdout_contains("Golden-Test-Plugin (WP-2.4)");
    out.assert_stdout_contains("\"version\": \"1.2.3\"");
    out.assert_stdout_contains("Typ:      general");
    out.assert_stdout_contains("Status:   not enabled");

    // 4) disable → list reflects disabled; enable → list reflects enabled.
    let out = run(&["plugins", "disable", "demo-plugin"], Some(home.path())).await?;
    out.assert_success();
    out.assert_stdout_contains("Plugin deaktiviert");
    let out = run(&["plugins", "list"], Some(home.path())).await?;
    out.assert_success();
    assert!(out.stdout.contains("disabled"), "{}", out.stdout);

    let out = run(&["plugins", "enable", "demo-plugin"], Some(home.path())).await?;
    out.assert_success();
    out.assert_stdout_contains("Plugin aktiviert");
    let out = run(&["plugins", "list"], Some(home.path())).await?;
    out.assert_success();
    assert!(out.stdout.contains("enabled"), "{}", out.stdout);

    // 5) Idempotent re-install updates in place and preserves the enabled state.
    std::fs::write(
        source.join("plugin.yaml"),
        "name: demo-plugin\nversion: 1.3.0\ndescription: Golden-Test-Plugin (WP-2.4)\n",
    )
    .expect("bump fixture version");
    let out = run(
        &["plugins", "install", &source.to_string_lossy()],
        Some(home.path()),
    )
    .await?;
    out.assert_success();
    let out = run(&["plugins", "info", "demo-plugin"], Some(home.path())).await?;
    out.assert_success();
    out.assert_stdout_contains("\"version\": \"1.3.0\"");
    assert!(out.stdout.contains("Status:   enabled"), "{}", out.stdout);

    // 6) Unknown plugin names → clear error + non-zero exit (all three name-taking actions).
    for action in ["info", "enable", "disable"] {
        let out = run(
            &["plugins", action, "definitely-not-installed"],
            Some(home.path()),
        )
        .await?;
        out.assert_failure();
        let combined = format!("{}{}", out.stdout, out.stderr);
        assert!(
            combined.contains("Unbekanntes Plugin"),
            "{action}:\n{combined}"
        );
    }

    // 7) Invalid source → non-zero exit.
    let out = run(
        &["plugins", "install", "no-such-dir-or-url-xyz"],
        Some(home.path()),
    )
    .await?;
    out.assert_failure();
    Ok(())
}

/// Runs a git command, failing the test with captured output on error.
fn git(args: &[&str], cwd: Option<&Path>) -> Result<()> {
    let mut cmd = std::process::Command::new("git");
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    // Deterministic commit identity regardless of host git config.
    for (key, value) in [
        ("GIT_AUTHOR_NAME", "wp24-test"),
        ("GIT_AUTHOR_EMAIL", "wp24@test.local"),
        ("GIT_COMMITTER_NAME", "wp24-test"),
        ("GIT_COMMITTER_EMAIL", "wp24@test.local"),
    ] {
        cmd.env(key, value);
    }
    let out = cmd.output().context("spawn git")?;
    if !out.status.success() {
        anyhow::bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Builds a local bare git repo containing one plugin (no network involved).
fn build_bare_git_fixture(root: &Path, name: &str, version: &str) -> Result<PathBuf> {
    let worktree = root.join("worktree");
    std::fs::create_dir_all(&worktree).expect("create worktree");
    std::fs::write(
        worktree.join("plugin.yaml"),
        format!("name: {name}\nversion: {version}\ndescription: Git-Fixture-Plugin (WP-2.4)\n"),
    )
    .expect("write plugin.yaml");

    git(&["init", "-b", "main"], Some(&worktree))?;
    git(&["add", "-A"], Some(&worktree))?;
    git(&["commit", "-m", "fixture"], Some(&worktree))?;

    let bare = root.join("bare.git");
    std::fs::create_dir_all(&bare).expect("create bare dir");
    git(
        &[
            "clone",
            "--bare",
            worktree.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        None,
    )?;
    Ok(bare)
}

/// Git-URL install against a LOCAL bare repo (file:// scheme, no network) proves the shell-out
/// path: clone → manifest parse → registry entry with revision + source "git".
#[tokio::test]
async fn git_url_install_from_local_bare_repo() -> Result<()> {
    let home = tempfile::tempdir().context("state root tempdir")?;
    let src_root = tempfile::tempdir().context("fixture tempdir")?;
    let bare = build_bare_git_fixture(src_root.path(), "git-demo", "2.0.0")?;

    // file:// URL so the source is unambiguously a git clone (not a local dir copy).
    let url = format!("file://{}", bare.to_string_lossy().replace('\\', "/"));
    let out = run(&["plugins", "install", &url], Some(home.path())).await?;
    out.assert_success();
    out.assert_stdout_contains("git-demo");

    // list: source column is git (revision recorded in the install metadata).
    let out = run(&["plugins", "list"], Some(home.path())).await?;
    out.assert_success();
    assert!(out.stdout.contains("git-demo"), "{}", out.stdout);
    assert!(out.stdout.contains("2.0.0"), "{}", out.stdout);

    // info: provenance block shows the recorded revision + source URL.
    let out = run(&["plugins", "info", "git-demo"], Some(home.path())).await?;
    out.assert_success();
    out.assert_stdout_contains("Revision:");
    assert!(out.stdout.contains(&url), "{}", out.stdout);

    // Re-install of the same URL is idempotent (update in place, no error).
    let out = run(&["plugins", "install", &url], Some(home.path())).await?;
    out.assert_success();
    Ok(())
}
