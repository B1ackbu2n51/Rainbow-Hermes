//! WP-0.3 spike — Python plugin bridge over stdio JSON-RPC.
//!
//! Script-based tests (1–4) use tiny throwaway plugins written to a temp dir by each test;
//! acceptance tests (5–6) load the real upstream security-guidance plugin and the sms
//! platform adapter from the hermes-agent checkout (override with RUSTY_HERMES_UPSTREAM).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use hermes_plugins::bridge::BridgeClient;
use serde_json::{Value, json};
use tempfile::TempDir;

/// Handshake budget for tests: Python startup can exceed the default 10s on a busy machine.
const HANDSHAKE_HEADROOM: Duration = Duration::from_secs(60);

/// Upstream hermes-agent checkout root (opt-in via RUSTY_HERMES_UPSTREAM).
fn upstream_root() -> Option<PathBuf> {
    let raw = std::env::var("RUSTY_HERMES_UPSTREAM").ok()?;
    let path = PathBuf::from(raw);
    path.is_dir().then_some(path)
}

/// Write a throwaway general plugin package into `tmp` and return its directory.
fn write_plugin(tmp: &Path, name: &str, init_py: &str) -> PathBuf {
    let plugin_dir = tmp.join(name);
    std::fs::create_dir_all(&plugin_dir).expect("create temp plugin dir");
    std::fs::write(plugin_dir.join("__init__.py"), init_py).expect("write __init__.py");
    plugin_dir
}

fn surface_hooks(surface: &Value) -> Vec<String> {
    surface["hooks"]
        .as_array()
        .expect("surface.hooks is a list")
        .iter()
        .map(|value| value.as_str().expect("hook name is a string").to_string())
        .collect()
}

// 1. handshake: init responds with the registered hooks list -> spawn returns the surface.
#[tokio::test]
async fn bridge_handshake_reports_hooks() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "tiny_plugin",
        r#"
def register(ctx):
    ctx.register_hook("alpha", lambda **kw: {"got": kw})
    ctx.register_hook("beta", lambda **kw: None)
"#,
    );

    let client =
        BridgeClient::spawn_with_envs_timeout(&plugin_dir, "general", &[], HANDSHAKE_HEADROOM)
            .await?;
    assert!(client.is_alive(), "bridge must be alive after handshake");
    let surface = client.surface();
    assert_eq!(
        surface["name"], "tiny_plugin",
        "unexpected surface: {surface}"
    );
    let hooks = surface_hooks(surface);
    assert!(
        hooks.contains(&"alpha".to_string()),
        "missing alpha in {hooks:?}"
    );
    assert!(
        hooks.contains(&"beta".to_string()),
        "missing beta in {hooks:?}"
    );
    Ok(())
}

// 2. request/response roundtrip: a hook call returns the expected JSON value.
#[tokio::test]
async fn bridge_hook_roundtrip() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "tiny_plugin",
        r#"
def register(ctx):
    ctx.register_hook("alpha", lambda **kw: {"got": kw})
"#,
    );

    let mut client =
        BridgeClient::spawn_with_envs_timeout(&plugin_dir, "general", &[], HANDSHAKE_HEADROOM)
            .await?;
    client.ping().await?;
    let result = client.call_hook("alpha", &json!({ "x": 42 })).await?;
    assert_eq!(
        result,
        json!({"got": {"x": 42}}),
        "unexpected hook result: {result}"
    );

    // Unknown hook -> clean bridge error, not a panic.
    let err = client.call_hook("nope", &json!({})).await.unwrap_err();
    assert!(
        err.to_string().contains("unknown hook"),
        "expected unknown-hook error, got: {err}"
    );
    Ok(())
}

// 3. timeout: the script sleeps 5s on a hook, the client times out at 1s -> Err, no panic.
#[tokio::test]
async fn bridge_hook_timeout_is_clean_error() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "tiny_plugin",
        r#"
import time

def register(ctx):
    def slow(**_kw):
        time.sleep(5)
        return "done"
    ctx.register_hook("slow", slow)
"#,
    );

    let mut client =
        BridgeClient::spawn_with_envs_timeout(&plugin_dir, "general", &[], HANDSHAKE_HEADROOM)
            .await?;
    client.set_hook_timeout(Duration::from_secs(1));
    let err = client.call_hook("slow", &json!({})).await.unwrap_err();
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );
    Ok(())
}

// 4. crash recovery: the script kills itself inside a hook -> next call is a clean Err,
// is_alive() == false, and subsequent calls fail fast without touching the pipe.
#[tokio::test]
async fn bridge_crash_yields_clean_error_and_fail_fast() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "tiny_plugin",
        r#"
import os

def register(ctx):
    def boom(**_kw):
        os._exit(3)  # kill the bridge before it can respond
    ctx.register_hook("boom", boom)
"#,
    );

    let mut client =
        BridgeClient::spawn_with_envs_timeout(&plugin_dir, "general", &[], HANDSHAKE_HEADROOM)
            .await?;
    assert!(client.is_alive());

    let first = client.call_hook("boom", &json!({})).await.unwrap_err();
    assert!(
        first.to_string().contains("died"),
        "expected death error, got: {first}"
    );
    assert!(!client.is_alive(), "is_alive must be false after the crash");

    let second = client.call_hook("boom", &json!({})).await.unwrap_err();
    assert!(
        second.to_string().contains("died"),
        "fail-fast call failed oddly: {second}"
    );
    Ok(())
}

// 5. real plugin (general): security-guidance loads unmodified with its env flag set;
// pre_tool_call refuses a dangerous write in block mode.
#[tokio::test]
async fn real_plugin_security_guidance_blocks_dangerous_write() -> Result<()> {
    let Some(upstream) = upstream_root() else {
        eprintln!("SKIP: Upstream-Repo nicht gefunden (RUSTY_HERMES_UPSTREAM)");
        return Ok(());
    };
    let plugin_dir = upstream.join("plugins").join("security-guidance");
    assert!(
        plugin_dir.is_dir(),
        "Plugin fehlt: {}",
        plugin_dir.display()
    );

    // SECURITY_GUIDANCE_BLOCK=1 enables block mode (read from __init__.py's _env_flag).
    let mut client = BridgeClient::spawn_with_envs_timeout(
        &plugin_dir,
        "general",
        &[("SECURITY_GUIDANCE_BLOCK", "1")],
        HANDSHAKE_HEADROOM,
    )
    .await?;

    let hooks = surface_hooks(client.surface());
    assert!(
        hooks.contains(&"pre_tool_call".to_string()),
        "missing pre_tool_call in {hooks:?}"
    );
    assert!(
        hooks.contains(&"transform_tool_result".to_string()),
        "missing transform_tool_result in {hooks:?}"
    );

    let result = client
        .call_hook(
            "pre_tool_call",
            &json!({
                "tool_name": "write_file",
                "args": {
                    "path": "/tmp/spike.py",
                    "content": "import os\nos.system('rm -rf /')"
                }
            }),
        )
        .await?;
    assert_eq!(result["action"], "block", "unexpected result: {result}");
    let message = result["message"].as_str().unwrap_or("");
    assert!(
        !message.is_empty() && message.contains("Security guidance"),
        "unexpected block message: {message}"
    );
    Ok(())
}

// 6. real platform adapter (sms, smallest upstream adapter): imports and reports its interface.
#[tokio::test]
async fn real_platform_adapter_sms_exposes_interface() -> Result<()> {
    let Some(upstream) = upstream_root() else {
        eprintln!("SKIP: Upstream-Repo nicht gefunden (RUSTY_HERMES_UPSTREAM)");
        return Ok(());
    };
    let plugin_dir = upstream.join("plugins").join("platforms").join("sms");
    assert!(
        plugin_dir.is_dir(),
        "Adapter fehlt: {}",
        plugin_dir.display()
    );

    // The adapter imports a heavy gateway.* chain; give the handshake headroom under load.
    let client = BridgeClient::spawn_with_envs_timeout(
        &plugin_dir,
        "platform-adapter",
        &[],
        Duration::from_secs(60),
    )
    .await?;
    let surface = client.surface();
    assert_eq!(surface["name"], "sms", "unexpected surface: {surface}");
    let classes = surface["classes"]
        .as_array()
        .expect("surface.classes is a list")
        .len();
    let functions = surface["functions"]
        .as_array()
        .expect("surface.functions is a list")
        .len();
    assert!(classes > 0, "no public classes reported: {surface}");
    assert!(functions > 0, "no public functions reported: {surface}");
    Ok(())
}
