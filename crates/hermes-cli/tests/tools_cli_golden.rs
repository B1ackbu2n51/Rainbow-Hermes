//! WP-1.1: CLI-Golden-Tests für `tools list` (Upstream-Toolset-Sektion) und `tools show`.
//!
//! Isolation note: `tools list`/`show` are read-only invocations; the state DB is opened at
//! its default path but never written (per hermes-testkit cli_golden docs). NO_COLOR=1 keeps
//! output deterministic regardless of parent TTY/env.

use anyhow::Result;
use hermes_testkit::GoldenRun;

/// Runs `tools list` in an isolated `RUSTY_HERMES_HOME` with a generous budget and NO_COLOR.
async fn run_tools_list() -> Result<hermes_testkit::GoldenOutput> {
    let tmp_home = tempfile::tempdir()?;
    let output = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        GoldenRun::new()
            .args(["tools", "list"])
            .env("NO_COLOR", "1")
            .env("RUSTY_HERMES_HOME", tmp_home.path().to_string_lossy().as_ref())
            .run()
            .await
    })
    .await
    .map_err(|_| anyhow::anyhow!("`tools list` timed out"))??;
    Ok(output)
}

/// `tools list` keeps the legacy toggle lines byte-for-byte AND adds the all-sets section.
#[tokio::test]
async fn tools_list_shows_all_sets_section_and_legacy_toggles() -> Result<()> {
    let output = run_tools_list().await?;
    output.assert_success();

    // Legacy block: header + all 7 toggle lines (mark may be ✔ or ✖ depending on config).
    output.assert_stdout_contains("Toolsets:");
    let start = output
        .stdout
        .find("Toolsets:")
        .expect("legacy header present");
    let end = output
        .stdout
        .find("Upstream-Toolsets (59):")
        .expect("WP-1.1 all-sets section must be present");
    let legacy_section = &output.stdout[start..end];
    for name in [
        "filesystem",
        "terminal",
        "git",
        "web",
        "memory",
        "developer",
        "timeline",
    ] {
        let has_line = legacy_section.lines().any(|l| {
            l.trim_end() == format!("  ✔ {name}") || l.trim_end() == format!("  ✖ {name}")
        });
        assert!(
            has_line,
            "legacy toggle line for '{name}' missing:\n{legacy_section}"
        );
    }

    // WP-1.1 section: name + description + tool count per set; legacy tool list still present.
    output.assert_stdout_contains("file — File manipulation tools");
    output.assert_stdout_contains("(4 Tools)");
    output.assert_stdout_contains(
        "hermes-gateway — Gateway toolset - union of all messaging platform tools",
    );
    // WP-1.2: +desktop_project, +manage_connections → 19 registered fork tools.
    // WP-1.3a: +30 Tools Batch B (vision/image/video/tts/x_search/computer_use/discord/feishu/yuanbao/desktop_ui) → 49.
    // WP-1.3b (run B): +browser tool suite (browser_exec/browser_cdp/browser_dialog/browser_vault) → 53.
    // WP-1.4: +kanban tool suite (15 tools, upstream plugins/kanban canonical names) → 68.
    // +memory, +skills_list, +skill_view → 71; +send_session_message, +goal_manage → 73; +skill_manage, +email_send, +email_read, +sms_send → 77; v0.5.18: +markdown_doc_write, +folder_memory → 79; v0.5.21: +langflow_list_flows, +langflow_run → 81 registered fork tools.
    output.assert_stdout_contains("Verfügbare Tools (81):");
    output.assert_stdout_contains("send_session_message");
    output.assert_stdout_contains("goal_manage");
    output.assert_stdout_contains("skill_manage");
    output.assert_stdout_contains("email_send");
    output.assert_stdout_contains("sms_send");
    output.assert_stdout_contains("markdown_doc_write");
    output.assert_stdout_contains("folder_memory");
    output.assert_stdout_contains("langflow_list_flows");
    output.assert_stdout_contains("langflow_run");
    Ok(())
}

/// `tools show <real set>` exits 0 and lists the resolved tools (German header).
#[tokio::test]
async fn tools_show_real_set_lists_resolved_tools() -> Result<()> {
    let tmp_home = tempfile::tempdir()?;
    let output = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        GoldenRun::new()
            .args(["tools", "show", "file"])
            .env("NO_COLOR", "1")
            .env("RUSTY_HERMES_HOME", tmp_home.path().to_string_lossy().as_ref())
            .run()
            .await
    })
    .await
    .map_err(|_| anyhow::anyhow!("`tools show file` timed out"))??;

    output.assert_success();
    output.assert_stdout_contains("Toolset 'file' — aufgelöste Tools (4):");
    for tool in ["read_file", "write_file", "patch", "search_files"] {
        assert!(
            output.stdout.contains(tool),
            "resolved list must contain '{tool}'\n{}",
            output.stdout
        );
    }
    Ok(())
}

/// `tools show <unknown>` exits non-zero with a German error message.
#[tokio::test]
async fn tools_show_unknown_set_fails_with_german_error() -> Result<()> {
    let tmp_home = tempfile::tempdir()?;
    let output = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        GoldenRun::new()
            .args(["tools", "show", "definitely-not-a-set"])
            .env("NO_COLOR", "1")
            .env("RUSTY_HERMES_HOME", tmp_home.path().to_string_lossy().as_ref())
            .run()
            .await
    })
    .await
    .map_err(|_| anyhow::anyhow!("`tools show definitely-not-a-set` timed out"))??;

    output.assert_failure();
    let combined = format!("{}{}", output.stdout, output.stderr);
    assert!(
        combined.contains("Unbekannter Toolset"),
        "German error text expected in output:\n{combined}"
    );
    Ok(())
}

/// Env override RUSTY_HERMES_TOOLSET marks the active set in `tools list`.
#[tokio::test]
async fn tools_list_marks_active_set_from_env_override() -> Result<()> {
    let tmp_home = tempfile::tempdir()?;
    let output = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        GoldenRun::new()
            .args(["tools", "list"])
            .env("NO_COLOR", "1")
            .env("RUSTY_HERMES_HOME", tmp_home.path().to_string_lossy().as_ref())
            .env("RUSTY_HERMES_TOOLSET", "file")
            .run()
            .await
    })
    .await
    .map_err(|_| anyhow::anyhow!("`tools list` (env override) timed out"))??;

    output.assert_success();
    assert!(
        output.stdout.contains("▶ file —"),
        "active set 'file' must be marked with ▶:\n{}",
        output.stdout
    );
    Ok(())
}
