//! WP-2.3 P1 — 28x platform adapter load matrix through the Python bridge.
//!
//! Every upstream `plugins/platforms/<name>/adapter.py` is loaded **unmodified** through
//! [`PluginRuntime`] (kind `platform-adapter`) and a capability/introspection query is run:
//! module import + class/interface discovery must succeed for all 28 dirs. Adapters that need
//! credentials to *instantiate* are satisfied by import+discovery — none of the 27 standard
//! adapters starts a connection at import time, so no credentials are required here (all of
//! them read tokens from config/env only inside `connect()`/`start()`, which this WP does not
//! drive).
//!
//! Named exception: **homeassistant** — its upstream dir is empty (no `adapter.py`); the Home
//! Assistant platform moved out of core into `plugin-catalog/homeassistant.yaml` in Oct 2026.
//! The matrix documents it as a load failure with the expected "adapter module not found" error.
//!
//! Two matrices run:
//! - **live**: plugin_dir points at the live upstream checkout (`HERMES_AGENT_ROOT` or default
//!   install path), contract modules resolve from the same tree;
//! - **hermetic**: the 27 adapter dirs are copied into `tests/data/platforms/` (committed
//!   fixture, no bytecode) and loaded from there. Self-imports (`plugins.platforms.<name>.*`)
//!   resolve through a temp package root assembled at runtime so the copies — not the live
//!   tree — provide the adapter code; contract modules still come from the upstream checkout
//!   (the fork repo does not vendor `gateway/`, `agent/`, ...).
//!
//! Environment: shared test venv `tests/data/.venv-plugins` (aiohttp, httpx, websockets,
//! Pillow, mutagen, psutil, qrcode, cryptography, python-dotenv, PyNaCl, discord.py, slack-bolt,
//! slack-sdk, lark-oapi, dingtalk-stream + alibabacloud stack, google-api-python-client,
//! aiosqlite, asyncpg). Tests skip with a clear message when the venv or the upstream checkout
//! is unavailable on this host.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use hermes_plugins::platform_selection::{UPSTREAM_PLATFORMS, UPSTREAM_PLATFORMS_WITH_ADAPTER};
use hermes_plugins::runtime::{PluginRuntime, ShimConfig, plugins_venv_python, upstream_root};
use serde_json::Value;

/// Handshake budget: real adapters import repo-level packages (gateway.*, agent.*) and may pull
/// heavy third-party stacks from the venv.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(90);
const CALL_BUDGET: Duration = Duration::from_secs(30);

fn data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
}

/// Interpreter with the platform-adapter deps; `None` → skip (documented in test messages).
fn require_venv_python() -> Option<PathBuf> {
    plugins_venv_python().or_else(|| hermes_plugins::runtime::resolve_interpreter(&None).ok())
}

async fn load_adapter(
    plugin_dir: &Path,
    interpreter: &Path,
    extra_sys_path: &[PathBuf],
) -> Result<PluginRuntime> {
    let mut config = ShimConfig::new(plugin_dir, "platform-adapter")
        .with_interpreter(interpreter)
        .with_timeouts(HANDSHAKE_BUDGET, CALL_BUDGET);
    for dir in extra_sys_path {
        config = config.with_extra_sys_path(dir.clone());
    }
    PluginRuntime::spawn(&config).await
}

/// Assert the load handshake + capability query succeeded and report the discovered interface.
async fn assert_discovered(runtime: &PluginRuntime, platform: &str) -> Result<(usize, usize)> {
    let info = runtime.info().await;
    assert_eq!(
        info["kind"], "platform-adapter",
        "{platform}: wrong kind in load info"
    );
    assert_eq!(info["name"], platform, "{platform}: name mismatch");
    let classes: Vec<Value> = info["classes"].as_array().cloned().unwrap_or_default();
    let functions: Vec<Value> = info["functions"].as_array().cloned().unwrap_or_default();
    assert!(
        !classes.is_empty(),
        "{platform}: no classes discovered — {info}"
    );

    // Capability/introspection query (the P1 acceptance probe).
    let caps = runtime
        .capabilities()
        .await
        .with_context(|| format!("{platform}: capabilities failed"))?;
    assert_eq!(
        caps["loaded"],
        Value::from(true),
        "{platform}: not loaded per capabilities"
    );
    assert_eq!(caps["kind"], "platform-adapter", "{platform}");
    Ok((classes.len(), functions.len()))
}

/// Run the matrix over `dirs` (name → plugin_dir) and return per-platform class/function counts.
async fn run_matrix(
    dirs: &[(String, PathBuf)],
    interpreter: &Path,
    extra_sys_path: &[PathBuf],
    label: &str,
) -> Result<Vec<(String, usize, usize)>> {
    let mut summary = Vec::new();
    for (name, dir) in dirs {
        let runtime = load_adapter(dir, interpreter, extra_sys_path)
            .await
            .with_context(|| {
                format!(
                    "[{label}] failed to load platform adapter '{name}' from {}",
                    dir.display()
                )
            })?;
        let (classes, functions) = assert_discovered(&runtime, name).await?;
        println!("[{label}] {name}: classes={classes} functions={functions}");
        summary.push((name.clone(), classes, functions));
    }
    Ok(summary)
}

/// Recursively copy a directory tree (skips nothing — fixtures are already bytecode-free).
fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_all(&entry.path(), &target)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Assemble a temp package root so `plugins.platforms.<name>.*` self-imports resolve to the
/// committed fixture copies: `<tmp>/plugins/__init__.py` + `<tmp>/plugins/platforms/<name>/...`.
fn assemble_fixture_package_root(fixture_platforms_dir: &Path) -> Result<tempfile::TempDir> {
    let tmp = tempfile::TempDir::new()?;
    let plugins_pkg = tmp.path().join("plugins");
    std::fs::create_dir_all(plugins_pkg.join("platforms"))?;
    // Regular package shell (one comment line, like upstream's).
    std::fs::write(
        plugins_pkg.join("__init__.py"),
        "# fixture plugins package (WP-2.3)\n",
    )?;
    for entry in std::fs::read_dir(fixture_platforms_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        copy_dir_all(
            &entry.path(),
            &plugins_pkg.join("platforms").join(entry.file_name()),
        )?;
    }
    Ok(tmp)
}

/// P1 core acceptance: all 28 upstream dirs, live checkout. 27 load + discover; homeassistant is
/// the documented named exception (empty dir → "adapter module not found").
#[tokio::test]
async fn matrix_live_upstream_28x() -> Result<()> {
    let Some(upstream) = upstream_root() else {
        eprintln!(
            "SKIP: live hermes-agent checkout not found (set HERMES_AGENT_ROOT) — P1 live matrix skipped"
        );
        return Ok(());
    };
    let interpreter = match require_venv_python() {
        Some(p) => p,
        None => {
            eprintln!(
                "SKIP: no Python with the platform-adapter deps available — P1 live matrix skipped"
            );
            return Ok(());
        }
    };

    let platforms_root = upstream.join("plugins").join("platforms");
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    for name in UPSTREAM_PLATFORMS {
        assert!(
            platforms_root.join(name).is_dir(),
            "upstream platform dir missing: {name}"
        );
        dirs.push(((*name).to_string(), platforms_root.join(name)));
    }

    // The 27 standard adapters must all load and discover.
    let standard_dirs: Vec<(String, PathBuf)> = dirs
        .iter()
        .filter(|(name, _)| UPSTREAM_PLATFORMS_WITH_ADAPTER.contains(&name.as_str()))
        .cloned()
        .collect();
    let summary = run_matrix(
        &standard_dirs,
        &interpreter,
        std::slice::from_ref(&upstream),
        "live",
    )
    .await?;
    assert_eq!(
        summary.len(),
        27,
        "expected all 27 standard adapters to load"
    );

    // Named exception: homeassistant has no adapter.py (empty upstream dir).
    let ha_dir = platforms_root.join("homeassistant");
    let err = match load_adapter(&ha_dir, &interpreter, std::slice::from_ref(&upstream)).await {
        Ok(_) => panic!("homeassistant must fail to load (no adapter.py)"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("adapter module not found"),
        "unexpected homeassistant error: {err}"
    );
    println!("[live] homeassistant: documented exception ({err})");

    let total_classes: usize = summary.iter().map(|(_, c, _)| c).sum();
    println!(
        "P1 live matrix: 27/27 loaded + discovered ({} classes total), homeassistant = named exception",
        total_classes
    );
    Ok(())
}

/// P1 hermeticity: the same matrix against the committed copies in `tests/data/platforms/`,
/// with self-imports resolved through a temp package root built from those copies.
#[tokio::test]
async fn matrix_hermetic_fixture_28x() -> Result<()> {
    let Some(upstream) = upstream_root() else {
        eprintln!(
            "SKIP: live hermes-agent checkout not found (set HERMES_AGENT_ROOT) — P1 fixture matrix skipped"
        );
        return Ok(());
    };
    let interpreter = match require_venv_python() {
        Some(p) => p,
        None => {
            eprintln!(
                "SKIP: no Python with the platform-adapter deps available — P1 fixture matrix skipped"
            );
            return Ok(());
        }
    };

    let fixture_platforms = data_dir().join("platforms");
    assert!(
        fixture_platforms.is_dir(),
        "fixture dir missing: {}",
        fixture_platforms.display()
    );
    // The committed fixture must mirror the upstream inventory (28 dirs, 27 with adapter.py).
    for name in UPSTREAM_PLATFORMS {
        let dir = fixture_platforms.join(name);
        assert!(dir.is_dir(), "fixture platform dir missing: {name}");
        if UPSTREAM_PLATFORMS_WITH_ADAPTER.contains(name) {
            assert!(
                dir.join("adapter.py").is_file(),
                "fixture adapter.py missing for {name}"
            );
        }
    }

    let pkg_root = assemble_fixture_package_root(&fixture_platforms)?;
    // extra_sys_path order matters: fixture package root first (self-imports → copies), then the
    // upstream checkout (contract modules gateway.*/agent.*/... which the fork repo does not vendor).
    let extra = vec![pkg_root.path().to_path_buf(), upstream];

    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    for name in UPSTREAM_PLATFORMS_WITH_ADAPTER {
        dirs.push(((*name).to_string(), fixture_platforms.join(name)));
    }
    let summary = run_matrix(&dirs, &interpreter, &extra, "fixture").await?;
    assert_eq!(
        summary.len(),
        27,
        "expected all 27 standard adapters to load from the fixture"
    );

    // Named exception holds for the fixture copy as well.
    let err = match load_adapter(
        &fixture_platforms.join("homeassistant"),
        &interpreter,
        &extra,
    )
    .await
    {
        Ok(_) => panic!("homeassistant must fail to load (no adapter.py)"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("adapter module not found"),
        "unexpected error: {err}"
    );

    let total_classes: usize = summary.iter().map(|(_, c, _)| c).sum();
    println!(
        "P1 fixture matrix: 27/27 loaded + discovered ({} classes total), homeassistant = named exception",
        total_classes
    );
    Ok(())
}
