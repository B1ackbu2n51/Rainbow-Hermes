//! CLI-Golden-Test-Rig: executes the `hermes-cli` binary as a child process and
//! captures stdout / stderr / exit code for golden assertions.
//!
//! Binary resolution order (documented):
//! 1. Env `RUSTY_HERMES_CLI_BIN` — explicit path to the binary (wins over everything; a
//!    missing pinned binary is a hard error).
//! 2. The workspace target dir: `<CARGO_MANIFEST_DIR>/../../target/debug/hermes-cli.exe`
//!    (`hermes-testkit` lives in `crates/`, so two levels up is the workspace root; on
//!    this Windows host the exe suffix is `.exe`, other platforms get the bare name).
//! 3. If (2) misses (cold target dir), the binary is built once via a nested
//!    `cargo build -p hermes-cli` from the workspace root before execution.
//!
//! Isolation: unless the caller overrides it via `.env("RUSTY_HERMES_HOME", ...)`, each
//! run gets a **fresh temp dir** as `RUSTY_HERMES_HOME` (honored by hermes-auth's home
//! resolution, so auth-store paths are isolated per run). Note that
//! `StateDb::open_default()` itself resolves via `%LOCALAPPDATA%`; commands that exit at
//! clap parse time (`--help`, bogus subcommands) never open the DB, and any command that
//! does write to it will use the real default path — keep golden tests on read-only or
//! parse-time-exiting invocations for full isolation.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use tempfile::TempDir;

/// Builder for one CLI execution (see [`GoldenRun::run`]).
#[derive(Debug)]
pub struct GoldenRun {
    args: Vec<String>,
    envs: Vec<(String, String)>,
    cwd: Option<PathBuf>,
    state_root_overridden: bool,
    stdin_null: bool,
}

impl GoldenRun {
    pub fn new() -> Self {
        Self {
            args: Vec::new(),
            envs: Vec::new(),
            cwd: None,
            state_root_overridden: false,
            stdin_null: false,
        }
    }

    /// Adds a single argument.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Adds multiple arguments.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for a in args {
            self.args.push(a.into());
        }
        self
    }

    /// Sets an environment variable for the child process. Setting `RUSTY_HERMES_HOME`
    /// here disables the default per-run temp state root (the caller owns that path).
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let k = key.into();
        if k == "RUSTY_HERMES_HOME" {
            self.state_root_overridden = true;
        }
        self.envs.push((k, value.into()));
        self
    }

    /// Sets the working directory for the child process.
    pub fn cwd(mut self, path: impl AsRef<Path>) -> Self {
        self.cwd = Some(path.as_ref().to_path_buf());
        self
    }

    /// Detaches the child's stdin from the test harness (Stdio::null → immediate EOF).
    /// Required for interactive commands (e.g. `console`) so they cannot block on an
    /// inherited TTY when tests run in a terminal.
    pub fn stdin_null(mut self) -> Self {
        self.stdin_null = true;
        self
    }

    /// Executes the CLI binary and captures its output.
    pub async fn run(self) -> Result<GoldenOutput> {
        let bin = match resolve_cli_bin() {
            Ok(p) => p,
            // Cold target dir (binary never built): build it once via nested cargo — but only
            // when the caller did not pin an explicit binary via RUSTY_HERMES_CLI_BIN.
            // Safe to nest: the outer cargo build has finished and released its locks by the
            // time tests run, and this only triggers when the workspace-target binary is missing.
            Err(err)
                if std::env::var("RUSTY_HERMES_CLI_BIN").map_or(true, |v| v.trim().is_empty()) =>
            {
                let built = tokio::task::spawn_blocking(build_cli_binary)
                    .await
                    .context("CLI auto-build task panicked")?;
                match built {
                    Ok(p) => p,
                    Err(build_err) => {
                        return Err(anyhow::anyhow!(
                            "{err} (auto-build also failed: {build_err})"
                        ));
                    }
                }
            }
            Err(err) => return Err(err),
        };

        let mut cmd = tokio::process::Command::new(&bin);
        for arg in &self.args {
            cmd.arg(arg);
        }
        if self.stdin_null {
            cmd.stdin(std::process::Stdio::null());
        }
        if let Some(cwd) = &self.cwd {
            cmd.current_dir(cwd);
        }

        // Default isolation: fresh temp state root per run (kept alive until the child exits).
        let _state_root_guard = if self.state_root_overridden {
            None
        } else {
            Some(TempDir::new().context("could not create temp state root for CLI run")?)
        };
        if let Some(dir) = &_state_root_guard {
            cmd.env("RUSTY_HERMES_HOME", dir.path());
        }
        for (k, v) in &self.envs {
            cmd.env(k, v);
        }

        let output = cmd
            .output()
            .await
            .with_context(|| format!("failed to spawn CLI binary {}", bin.display()))?;

        Ok(GoldenOutput {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            // Unix processes killed by a signal have no exit code → report -1.
            exit_code: output.status.code().unwrap_or(-1),
        })
    }
}

impl Default for GoldenRun {
    fn default() -> Self {
        Self::new()
    }
}

/// Captured result of one CLI execution (see [`GoldenRun::run`]).
pub struct GoldenOutput {
    pub stdout: String,
    pub stderr: String,
    /// Process exit code (-1 if killed by a signal on Unix).
    pub exit_code: i32,
}

impl GoldenOutput {
    /// Panics (with captured output for context) unless the process exited with 0.
    pub fn assert_success(&self) -> &Self {
        if self.exit_code != 0 {
            panic!(
                "expected exit code 0 but got {}.\n--- stdout ---\n{}\n--- stderr ---\n{}",
                self.exit_code, self.stdout, self.stderr
            );
        }
        self
    }

    /// Panics (with captured output for context) unless the process exited non-zero.
    pub fn assert_failure(&self) -> &Self {
        if self.exit_code == 0 {
            panic!(
                "expected a non-zero exit code but got 0.\n--- stdout ---\n{}\n--- stderr ---\n{}",
                self.stdout, self.stderr
            );
        }
        self
    }

    /// Panics (with captured output for context) unless stdout contains `needle`.
    pub fn assert_stdout_contains(&self, needle: &str) -> &Self {
        if !self.stdout.contains(needle) {
            panic!(
                "expected stdout to contain {:?} but it did not.\n--- stdout ---\n{}\n--- stderr ---\n{}",
                needle, self.stdout, self.stderr
            );
        }
        self
    }
}

/// Resolves the CLI binary (see module docs for the order).
fn resolve_cli_bin() -> Result<PathBuf> {
    // 1) Explicit override wins — a missing pinned binary is a hard error (no auto-build).
    if let Ok(p) = std::env::var("RUSTY_HERMES_CLI_BIN")
        && !p.trim().is_empty()
    {
        let pb = PathBuf::from(p);
        anyhow::ensure!(
            pb.exists(),
            "RUSTY_HERMES_CLI_BIN points to a missing binary: {}",
            pb.display()
        );
        return Ok(pb);
    }

    // 2) Active test-runner target directory (e.g. target/<triple>/debug for `--target x86_64-pc-windows-gnu`),
    //    then plain workspace target/debug and well-known target triples.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_root = manifest_dir.join("../..").join("target");
    let primary_name = if cfg!(windows) {
        "hermes-cli.exe"
    } else {
        "hermes-cli"
    };
    let fallback_name = if cfg!(windows) {
        "hermes-cli"
    } else {
        "hermes-cli.exe"
    };

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        search_dirs.push(dir.to_path_buf());
        if let Some(parent) = dir.parent() {
            search_dirs.push(parent.to_path_buf());
        }
    }
    search_dirs.push(target_root.join("debug"));
    for triple in ["x86_64-pc-windows-gnu", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"] {
        search_dirs.push(target_root.join(triple).join("debug"));
    }

    for dir in &search_dirs {
        for name in [primary_name, fallback_name] {
            let candidate = dir.join(name);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
    }

    let target_debug = target_root.join("debug");
    Err(anyhow!(
        "hermes-cli binary not found at {} — build it first (cargo build -p hermes-cli) or set RUSTY_HERMES_CLI_BIN",
        target_debug.join(primary_name).display()
    ))
}

/// Builds the CLI binary via a nested `cargo build -p hermes-cli` from the workspace root.
/// Only invoked when the workspace-target binary is missing (cold target dir).
fn build_cli_binary() -> Result<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.join("../..");
    // Prefer the cargo binary that runs this test suite ($CARGO), fall back to PATH.
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());

    let out = std::process::Command::new(&cargo)
        .arg("build")
        .args(["-p", "hermes-cli"])
        .current_dir(&workspace_root)
        .output()
        .with_context(|| format!("failed to spawn `{cargo}` for CLI auto-build"))?;

    if !out.status.success() {
        anyhow::bail!(
            "`{cargo} build -p hermes-cli` exited with {}:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    resolve_cli_bin().map_err(|_| anyhow!("hermes-cli binary still missing after auto-build"))
}
