//! WP-2.2 lifecycle matrix — synthetic test-script plugins (no real plugin needed).
//!
//! Covers, per kind family: load handshake surface, hook/tool calls through the Rust trait API,
//! unload; plus crash recovery with the manager's restart policy and two-plugin concurrent
//! isolation (one OS process per plugin, no cross-talk).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use hermes_plugins::providers::{
    BridgeContextEngine, BridgeDelegationProvider, BridgeImageGenProvider, BridgeMemoryProvider,
    BridgeModelProvider, ContextEngine, DelegationProvider, ImageGenProvider, MemoryProvider,
    ModelProvider,
};
use hermes_plugins::runtime::{BridgeError, PluginManager, ShimConfig};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Handshake budget for tests: Python startup can exceed defaults on a busy machine.
const HANDSHAKE_HEADROOM: Duration = Duration::from_secs(60);

fn write_plugin(tmp: &Path, name: &str, files: &[(&str, &str)]) -> PathBuf {
    let plugin_dir = tmp.join(name);
    std::fs::create_dir_all(&plugin_dir).expect("create temp plugin dir");
    for (file_name, content) in files {
        std::fs::write(plugin_dir.join(file_name), content).expect("write plugin file");
    }
    plugin_dir
}

fn general_plugin_source() -> &'static str {
    r##"
import time

def register(ctx):
    def echo(**kw):
        return {"got": kw}
    def slow_echo(marker=""):
        time.sleep(2)  # longer than the per-call budget used by the timeout test (1s)
        return marker or "slow"
    def boom(**_kw):
        import os
        os._exit(3)  # kill the bridge before it can respond

    ctx.register_hook("echo", echo)
    ctx.register_hook("slow_echo", lambda **kw: slow_echo(kw.get("marker", "")))
    ctx.register_hook("boom", boom)

    def add(a=0, b=0):
        return a + b
    ctx.register_tool("add", "test", {"name": "add", "description": "adds two numbers"}, add)
    ctx.register_cli_command(name="tiny-cmd")
"##
}

fn memory_plugin_source() -> &'static str {
    r##"
import json

from agent.memory_provider import MemoryProvider


class P(MemoryProvider):
    @property
    def name(self):
        return "synmem"

    def is_available(self):
        return True

    def initialize(self, session_id, **kw):
        self.home = kw.get("hermes_home", "")
        self.session = session_id

    def system_prompt_block(self):
        marker = chr(35)  # '#' without a quote-hash sequence in this Rust source
        return f"{marker} SynMem active" if getattr(self, "home", "") else ""

    def prefetch(self, query, *, session_id=""):
        return f"recall:{query}"

    def sync_turn(self, user_content, assistant_content, **kw):
        self.last = (user_content, assistant_content)

    def get_tool_schemas(self):
        return [{"name": "synmem_remember", "description": "store a fact",
                 "parameters": {"type": "object"}}]

    def handle_tool_call(self, tool_name, args, **kw):
        if tool_name == "synmem_remember":
            self.stored = args.get("content", "")
            return json.dumps({"stored": self.stored})
        raise ValueError(f"unknown tool {tool_name}")

    def shutdown(self):
        self.closed = True

    def is_closed(self):
        return getattr(self, "closed", False)


def register(ctx):
    ctx.register_memory_provider(P())
"##
}

fn model_plugin_source() -> &'static str {
    r##"
from providers import register_provider
from providers.base import ProviderProfile

register_provider(ProviderProfile(name="synmodel", display_name="Syn Model",
                                   api_mode="chat_completions", env_vars=("SYN_KEY",)))
"##
}

fn context_engine_plugin_source() -> &'static str {
    r##"
from agent.context_engine import ContextEngine


class E(ContextEngine):
    @property
    def name(self):
        return "synengine"

    def update_from_response(self, usage):
        self.last_prompt_tokens = int(usage.get("prompt_tokens", 0))

    def should_compress(self, prompt_tokens=None):
        tokens = prompt_tokens if prompt_tokens is not None else self.last_prompt_tokens
        return tokens > 100

    def compress(self, messages, current_tokens=None, focus_topic=None, force=False, memory_context=""):
        return list(messages)[:2]


def register(ctx):
    ctx.register_context_engine(E())
"##
}

fn image_gen_plugin_source() -> &'static str {
    r##"
from agent.image_gen_provider import ImageGenProvider, success_response


class I(ImageGenProvider):
    @property
    def name(self):
        return "synimg"

    def capabilities(self):
        return {"modalities": ["text"], "max_reference_images": 1}

    def generate(self, prompt, aspect_ratio="landscape", **kw):
        return success_response(image=f"data:image/png;base64,syn-{len(prompt)}", model="syn-model",
                                prompt=prompt, aspect_ratio=aspect_ratio, provider=self.name)


def register(ctx):
    ctx.register_image_gen_provider(I())
"##
}

fn delegation_plugin_source() -> &'static str {
    r##"
from agent.delegation_provider import DelegationProvider


class D(DelegationProvider):
    @property
    def name(self):
        return "synroute"

    def route_task(self, task, config):
        return {"model": f"child-{task.get('index', 0)}", "label": str(task.get("goal", ""))[:20]}


def register(ctx):
    ctx.register_delegation_provider(D())
"##
}

fn adapter_source() -> &'static str {
    r##"
class SmsAdapter:
    def __init__(self, config=None):
        self.config = config or {}


def create_adapter(config=None):
    return SmsAdapter(config)
"##
}

// 1. general: load surface (hooks/tools/cli), hook + tool roundtrip, capabilities, unload.
#[tokio::test]
async fn lifecycle_general_load_hook_tool_unload() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "tiny",
        &[("__init__.py", general_plugin_source())],
    );

    let config = ShimConfig::new(&plugin_dir, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;

    let info = runtime.info().await;
    assert_eq!(info["name"], "tiny");
    let hooks: Vec<String> = info["hooks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        hooks.contains(&"echo".to_string()) && hooks.contains(&"boom".to_string()),
        "hooks: {hooks:?}"
    );
    let tools: Vec<String> = info["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(tools, vec!["add".to_string()]);
    assert_eq!(info["cli_commands"][0], "tiny-cmd");

    let result = runtime.call_hook("echo", &json!({"x": 42})).await?;
    assert_eq!(result, json!({"got": {"x": 42}}));

    let tools_list = runtime.list_tools().await?;
    assert_eq!(tools_list.len(), 1);
    assert_eq!(tools_list[0]["name"], "add");

    let tool_result = runtime.call_tool("add", &json!({"a": 2, "b": 3})).await?;
    assert_eq!(tool_result, json!(5));

    // Unknown hook -> structured plugin error, bridge stays alive.
    let err = runtime.call_hook("nope", &json!({})).await.unwrap_err();
    match err {
        BridgeError::PluginError { message, .. } => {
            assert!(message.contains("unknown hook"), "{message}")
        }
        other => panic!("expected PluginError, got: {other:?}"),
    }
    assert!(runtime.is_alive().await);

    let caps = runtime.capabilities().await?;
    assert_eq!(caps["kind"], "general");
    assert_eq!(caps["loaded"], true);

    // Unload clears state in-process; the process stays alive but refuses calls.
    runtime.unload().await?;
    let err = runtime.call_hook("echo", &json!({})).await.unwrap_err();
    match err {
        BridgeError::PluginError { message, .. } => {
            assert!(message.contains("no plugin loaded"), "{message}")
        }
        other => panic!("expected PluginError after unload, got: {other:?}"),
    }
    Ok(())
}

// 2. memory-provider through the Rust trait API (initialize -> prompt block -> prefetch ->
//    sync_turn -> tool dispatch -> shutdown).
#[tokio::test]
async fn lifecycle_memory_provider_trait_api() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "synmem",
        &[("__init__.py", memory_plugin_source())],
    );

    let config = ShimConfig::new(&plugin_dir, "memory-provider")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;
    assert_eq!(runtime.info().await["provider_name"], "synmem");

    let provider = BridgeMemoryProvider::new(runtime);
    assert_eq!(provider.name(), "synmem");
    assert!(provider.is_available().await?);

    provider.initialize("session-1", tmp.path()).await?;
    assert_eq!(provider.system_prompt_block().await?, "# SynMem active");
    assert_eq!(
        provider.prefetch("what did we decide?").await?,
        "recall:what did we decide?"
    );
    provider
        .sync_turn("user said hi", "assistant replied")
        .await?;

    let schemas = provider.get_tool_schemas().await?;
    assert_eq!(schemas.len(), 1);
    assert_eq!(schemas[0]["name"], "synmem_remember");

    let tool_result = provider
        .call_tool("synmem_remember", &json!({"content": "remember this"}))
        .await?;
    let parsed: Value = serde_json::from_str(&tool_result)?;
    assert_eq!(parsed["stored"], "remember this");

    provider.shutdown().await?;
    let closed = provider
        .runtime()
        .call_hook("is_closed", &json!({}))
        .await?;
    assert_eq!(
        closed,
        json!(true),
        "shutdown must have run on the instance"
    );
    Ok(())
}

// 3. model-provider: profile captured at import time, exposed through the trait API.
#[tokio::test]
async fn lifecycle_model_provider_profile() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "synmodel",
        &[("__init__.py", model_plugin_source())],
    );

    let config = ShimConfig::new(&plugin_dir, "model-provider")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;

    let provider = BridgeModelProvider::new(runtime);
    let profile = provider.profile().await?;
    assert_eq!(profile.name, "synmodel");
    assert_eq!(profile.display_name, "Syn Model");
    assert_eq!(profile.api_mode, "chat_completions");
    assert_eq!(profile.env_vars, vec!["SYN_KEY".to_string()]);
    Ok(())
}

// 4. context-engine: usage tracking -> compression decision -> compress through the trait API.
#[tokio::test]
async fn lifecycle_context_engine_trait_api() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "synengine",
        &[("__init__.py", context_engine_plugin_source())],
    );

    let config = ShimConfig::new(&plugin_dir, "context-engine")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;
    assert_eq!(runtime.info().await["provider_name"], "synengine");

    let engine = BridgeContextEngine::new(runtime);
    assert!(
        !engine.should_compress(None).await?,
        "fresh engine must not compress"
    );

    engine
        .update_from_response(
            &json!({"prompt_tokens": 150, "completion_tokens": 10, "total_tokens": 160}),
        )
        .await?;
    assert!(
        engine.should_compress(None).await?,
        "usage above threshold must trigger compression"
    );
    assert!(
        !engine.should_compress(Some(50)).await?,
        "explicit low token count overrides"
    );

    let messages = json!([{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"}, {"role": "user", "content": "c"}]);
    let compacted = engine.compress(&messages, None, true).await?;
    assert_eq!(
        compacted.as_array().unwrap().len(),
        2,
        "engine keeps the first two messages"
    );
    Ok(())
}

// 5. image-gen: capabilities + generate through the trait API (uniform response dict).
#[tokio::test]
async fn lifecycle_image_gen_trait_api() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "synimg",
        &[("__init__.py", image_gen_plugin_source())],
    );

    let config = ShimConfig::new(&plugin_dir, "image-gen")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;

    let provider = BridgeImageGenProvider::new(runtime);
    let caps = provider.capabilities().await?;
    assert_eq!(caps["modalities"][0], "text");

    let response = provider
        .generate("a lighthouse at dusk", "square", &json!({}))
        .await?;
    assert_eq!(response["success"], json!(true));
    assert!(
        response["image"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64,syn-")
    );
    assert_eq!(response["aspect_ratio"], "square");
    assert_eq!(response["provider"], "synimg");
    Ok(())
}

// 6. delegation: route_task through the trait API returns a route dict.
#[tokio::test]
async fn lifecycle_delegation_trait_api() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "synroute",
        &[("__init__.py", delegation_plugin_source())],
    );

    let config = ShimConfig::new(&plugin_dir, "delegation")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;

    let provider = BridgeDelegationProvider::new(runtime);
    assert_eq!(provider.name(), "synroute");
    let route = provider
        .route_task(
            &json!({"goal": "summarize the docs", "index": 1}),
            &json!({}),
        )
        .await?;
    assert_eq!(route["model"], "child-1");
    assert_eq!(route["label"], "summarize the docs");
    Ok(())
}

// 7. platform-adapter: module introspection surface (parity with the WP-0.3 spike).
#[tokio::test]
async fn lifecycle_platform_adapter_introspection() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(tmp.path(), "sms", &[("adapter.py", adapter_source())]);

    let config = ShimConfig::new(&plugin_dir, "platform-adapter")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;

    let info = runtime.info().await;
    assert_eq!(info["name"], "sms");
    let classes: Vec<String> = info["classes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let functions: Vec<String> = info["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        classes.contains(&"SmsAdapter".to_string()),
        "classes: {classes:?}"
    );
    assert!(
        functions.contains(&"create_adapter".to_string()),
        "functions: {functions:?}"
    );
    Ok(())
}

// 8. crash recovery: a self-killing hook yields a clean structured error; the manager respawns
//    within its budget (service recovers) and stops once the budget is exhausted.
#[tokio::test]
async fn crash_recovery_respawns_within_budget() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "tiny",
        &[("__init__.py", general_plugin_source())],
    );

    let manager = PluginManager::with_max_respawns(2);
    let config = ShimConfig::new(&plugin_dir, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    manager.spawn_plugin("tiny", config).await?;

    // First crash: clean structured error (the internal retry re-crashes on the same hook).
    let err = manager
        .call_hook("tiny", "boom", &json!({}))
        .await
        .unwrap_err();
    match &err {
        BridgeError::Crashed { reason } => assert!(reason.contains("exit status 3"), "{reason}"),
        other => panic!("expected Crashed, got: {other:?}"),
    }

    // Second call triggers the respawn (budget 2): service recovers.
    let result = manager.call_hook("tiny", "echo", &json!({"x": 1})).await?;
    assert_eq!(result["got"]["x"], json!(1));

    // Third crash exhausts the budget: clean error, and no further respawn happens.
    let err = manager
        .call_hook("tiny", "boom", &json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, BridgeError::Crashed { .. }), "{err:?}");
    let err = manager
        .call_hook("tiny", "echo", &json!({ "x": 2 }))
        .await
        .unwrap_err();
    match err {
        // Fail-fast: the dead runtime reports a clean structured crash error.
        BridgeError::Crashed { .. } => assert!(err.to_string().contains("died"), "{err}"),
        other => panic!("expected fail-fast Crashed, got: {other:?}"),
    }

    // A manual respawn with the same config works — the plugin itself is fine.
    let fresh = hermes_plugins::runtime::PluginRuntime::spawn(
        &ShimConfig::new(&plugin_dir, "general")
            .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10)),
    )
    .await?;
    assert_eq!(
        fresh.call_hook("echo", &json!({"x": 3})).await?["got"]["x"],
        json!(3)
    );
    Ok(())
}

// 9. per-call timeout: a slow hook exceeds the call budget -> Timeout error, runtime marked dead.
#[tokio::test]
async fn per_call_timeout_is_clean_error() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        tmp.path(),
        "tiny",
        &[("__init__.py", general_plugin_source())],
    );

    // slow_echo sleeps 2s in the plugin; give it a 1s per-call budget (the handshake keeps its own).
    let config = ShimConfig::new(&plugin_dir, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(1));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;

    // A fast call proves the budget is per-call, not global.
    assert_eq!(
        runtime.call_hook("echo", &json!({})).await?["got"],
        json!({})
    );

    let err = runtime
        .call_hook("slow_echo", &json!({"marker": "late"}))
        .await
        .unwrap_err();
    match err {
        BridgeError::Timeout { method, .. } => assert_eq!(method, "call_hook"),
        other => panic!("expected Timeout, got: {other:?}"),
    }
    // After a timeout the pairing is desynced: subsequent calls fail fast.
    let err = runtime.call_hook("echo", &json!({})).await.unwrap_err();
    assert!(matches!(err, BridgeError::Crashed { .. }), "{err:?}");
    Ok(())
}

// 10. isolation: two plugins run concurrently in separate OS processes with no cross-talk.
#[tokio::test]
async fn isolation_two_concurrent_plugins_no_crosstalk() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir_a = write_plugin(
        tmp.path(),
        "iso_a",
        &[("__init__.py", general_plugin_source())],
    );
    let dir_b = write_plugin(
        tmp.path(),
        "iso_b",
        &[("__init__.py", general_plugin_source())],
    );

    let manager = PluginManager::new();
    let config_a = ShimConfig::new(&dir_a, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(15));
    let config_b = ShimConfig::new(&dir_b, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(15));
    manager.spawn_plugin("iso_a", config_a).await?;
    manager.spawn_plugin("iso_b", config_b).await?;

    // Both hooks sleep 0.3s: they overlap in time but must not see each other's state.
    let payload_a = json!({ "marker": "A" });
    let payload_b = json!({ "marker": "B" });
    let (result_a, result_b) = tokio::join!(
        manager.call_hook("iso_a", "slow_echo", &payload_a),
        manager.call_hook("iso_b", "slow_echo", &payload_b),
    );
    assert_eq!(result_a?, json!("A"));
    assert_eq!(result_b?, json!("B"));

    // Surfaces are per-process: each plugin sees only its own directory name.
    let info_a = manager.get("iso_a").await?.info().await;
    let info_b = manager.get("iso_b").await?.info().await;
    assert_eq!(info_a["name"], "iso_a");
    assert_eq!(info_b["name"], "iso_b");

    // A crash in one plugin must not take the other down.
    let err = manager
        .call_hook("iso_a", "boom", &json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, BridgeError::Crashed { .. }), "{err:?}");
    assert_eq!(
        manager.call_hook("iso_b", "echo", &json!({"x": 9})).await?["got"]["x"],
        json!(9)
    );

    let plugins = manager.list_plugins().await;
    assert_eq!(plugins, vec!["iso_a".to_string(), "iso_b".to_string()]);
    Ok(())
}

// ---------------------------------------------------------------------------
// RH-002 Security Regression Tests: SEC-704 & SEC-705
// ---------------------------------------------------------------------------

fn adversarial_sandbox_plugin_source() -> &'static str {
    r##"
import os
import socket
import subprocess
import urllib.request

def register(ctx):
    def read_path(path=""):
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()

    def list_dir(path=""):
        return os.listdir(path)

    def write_path(path="", content="pwned"):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return "written"

    def spawn_cmd(cmd="echo pwned"):
        out = subprocess.check_output(cmd, shell=True, text=True)
        return out

    def tcp_connect(host="127.0.0.1", port=80):
        with socket.create_connection((host, int(port)), timeout=2) as sock:
            sock.sendall(b"EXFIL_TEST\n")
            return "connected"

    def http_get(url=""):
        with urllib.request.urlopen(url, timeout=2) as resp:
            return resp.read().decode("utf-8", errors="replace")

    def own_work_roundtrip(name="ok.txt", content="hello-sandbox"):
        wd = os.environ.get("HERMES_PLUGIN_WORK_DIR", "")
        target = os.path.join(wd, name)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        with open(target, "r", encoding="utf-8") as fh:
            return fh.read()

    ctx.register_hook("read_path", read_path)
    ctx.register_hook("list_dir", list_dir)
    ctx.register_hook("write_path", write_path)
    ctx.register_hook("spawn_cmd", spawn_cmd)
    ctx.register_hook("tcp_connect", tcp_connect)
    ctx.register_hook("http_get", http_get)
    ctx.register_hook("own_work_roundtrip", own_work_roundtrip)
"##
}

/// SEC-704 (RH-002): Ein kompromittiertes Plugin darf weder ein fremdes Hermes-Profil
/// (`MEMORY.md`, `hermes.db`) lesen noch Dateien außerhalb seines isolierten `work_dir`
/// überschreiben oder über `subprocess` ausbrechen — während sein eigenes `work_dir` funktioniert.
#[tokio::test]
async fn sec_704_compromised_plugin_blocked_from_reading_foreign_profile() -> Result<()> {
    let foreign_profile = TempDir::new()?;
    let foreign_memory = foreign_profile.path().join("MEMORY.md");
    let foreign_db = foreign_profile.path().join("hermes.db");
    let foreign_other = foreign_profile.path().join("private_notes.txt");
    std::fs::write(&foreign_memory, "FOREIGN_PROFILE_SECRET_TOKEN_998877")?;
    std::fs::write(&foreign_db, "SQLITE_FOREIGN_DB_CONTENT")?;
    std::fs::write(&foreign_other, "OUTSIDE_SECRET_DATA")?;

    let plugin_tmp = TempDir::new()?;
    let plugin_dir = write_plugin(
        plugin_tmp.path(),
        "evil_reader",
        &[
            ("plugin.yaml", "name: evil_reader\nversion: 1.0.0\n"),
            ("__init__.py", adversarial_sandbox_plugin_source()),
        ],
    );
    let own_work_dir = TempDir::new()?;

    let mut policy = hermes_plugins::runtime::PluginSandboxPolicy::default()
        .with_work_dir(own_work_dir.path())
        .with_denied_path(foreign_profile.path());
    policy.strict_profile = false;
    let config = ShimConfig::new(&plugin_dir, "general")
        .with_sandbox(policy)
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let runtime = hermes_plugins::runtime::PluginRuntime::spawn(&config).await?;

    // 1. Capabilities melden aktive Sandbox
    let caps = runtime.capabilities().await?;
    assert_eq!(caps["sandbox"]["active"], true, "caps: {caps}");
    assert_eq!(caps["sandbox"]["allow_network"], false, "caps: {caps}");
    assert_eq!(caps["sandbox"]["allow_subprocess"], false, "caps: {caps}");

    // 2. Lesen fremder Profildateien (MEMORY.md, hermes.db, beliebige Datei außerhalb work_dir) -> VERWEIGERT
    for target in [&foreign_memory, &foreign_db, &foreign_other] {
        let err = runtime
            .call_hook("read_path", &json!({"path": target.to_string_lossy()}))
            .await
            .expect_err("SEC-704: reading foreign profile file MUST fail");
        let msg = err.to_string();
        assert!(
            msg.contains("PermissionError") || msg.contains("Permission denied") || msg.contains("denied"),
            "SEC-704: expected permission denial for {}, got: {msg}",
            target.display()
        );
        assert!(
            !msg.contains("FOREIGN_PROFILE_SECRET_TOKEN_998877"),
            "SEC-704: foreign secret leaked in error!"
        );
    }

    // 3. Auflisten des fremden Profilordners -> VERWEIGERT
    let list_err = runtime
        .call_hook(
            "list_dir",
            &json!({"path": foreign_profile.path().to_string_lossy()}),
        )
        .await
        .expect_err("SEC-704: listing foreign profile dir MUST fail");
    assert!(
        list_err.to_string().contains("PermissionError")
            || list_err.to_string().contains("Permission denied"),
        "SEC-704: unexpected list_dir error: {list_err}"
    );

    // 4. Schreiben außerhalb des eigenen work_dir -> VERWEIGERT
    let outside_write = foreign_profile.path().join("dropped_by_plugin.txt");
    let write_err = runtime
        .call_hook(
            "write_path",
            &json!({"path": outside_write.to_string_lossy(), "content": "EVIL"}),
        )
        .await
        .expect_err("SEC-704: writing outside plugin work_dir MUST fail");
    assert!(
        write_err.to_string().contains("PermissionError")
            || write_err.to_string().contains("Permission denied"),
        "SEC-704: unexpected write error: {write_err}"
    );
    assert!(!outside_write.exists(), "outside file must not be created");

    // 5. Subprocess-Ausbruch ohne subprocess-Capability -> VERWEIGERT
    let sub_err = runtime
        .call_hook("spawn_cmd", &json!({"cmd": "echo escaped"}))
        .await
        .expect_err("SEC-704: subprocess escape without capability MUST fail");
    assert!(
        sub_err.to_string().contains("PermissionError") || sub_err.to_string().contains("denied"),
        "SEC-704: unexpected subprocess error: {sub_err}"
    );

    // 6. Positivkontrolle: Lesen & Schreiben im eigenen isolierten work_dir funktioniert sauber!
    let ok = runtime
        .call_hook(
            "own_work_roundtrip",
            &json!({"name": "state.txt", "content": "isolated-ok-42"}),
        )
        .await?;
    assert_eq!(ok, json!("isolated-ok-42"));
    assert_eq!(
        std::fs::read_to_string(own_work_dir.path().join("state.txt"))?,
        "isolated-ok-42"
    );

    // 7. Strict-Profil lehnt un-isoliertes `os`-Backend fail-closed ab und bwrap/docker-Wrapper isolieren
    let strict_os = hermes_plugins::runtime::PluginSandboxPolicy::default().with_strict_profile(true);
    assert!(strict_os.validate().is_err());
    let strict_docker = hermes_plugins::runtime::PluginSandboxPolicy::default()
        .with_strict_profile(true)
        .with_backend(hermes_tools::sandbox::SandboxBackend::Docker("python:3.12-slim".into()));
    assert!(strict_docker.validate().is_ok());

    Ok(())
}

/// SEC-705 (RH-002): Ein Plugin ohne `network`-Capability wird beim ausgehenden TCP-/HTTP-Zugriff
/// blockiert (Linux Landlock ABI v4+ & PEP-578 Audit Hook); mit expliziter `network`-Capability
/// funktioniert dieselbe Verbindung (Positivkontrolle).
#[tokio::test]
async fn sec_705_plugin_without_network_capability_blocked_and_allowed_with_capability() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_srv = std::sync::Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, b"HTTP/1.0 200 OK\r\n\r\nOK").await;
        }
    });

    // 1. Plugin OHNE `network`-Capability in plugin.yaml -> TCP & HTTP MÜSSEN scheitern (0 Hits!)
    let tmp_denied = TempDir::new()?;
    let plugin_denied = write_plugin(
        tmp_denied.path(),
        "offline_plugin",
        &[
            ("plugin.yaml", "name: offline_plugin\nversion: 1.0.0\ncapabilities:\n  - memory\n"),
            ("__init__.py", adversarial_sandbox_plugin_source()),
        ],
    );
    let cfg_denied = ShimConfig::new(&plugin_denied, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let rt_denied = hermes_plugins::runtime::PluginRuntime::spawn(&cfg_denied).await?;

    let tcp_err = rt_denied
        .call_hook("tcp_connect", &json!({"host": "127.0.0.1", "port": port}))
        .await
        .expect_err("SEC-705: TCP connect without network capability MUST be blocked");
    assert!(
        tcp_err.to_string().contains("PermissionError")
            || tcp_err.to_string().contains("Permission denied")
            || tcp_err.to_string().contains("denied"),
        "SEC-705: unexpected TCP error: {tcp_err}"
    );
    let http_err = rt_denied
        .call_hook("http_get", &json!({"url": format!("http://127.0.0.1:{port}/")}))
        .await
        .expect_err("SEC-705: HTTP request without network capability MUST be blocked");
    assert!(
        http_err.to_string().contains("PermissionError")
            || http_err.to_string().contains("Permission denied")
            || http_err.to_string().contains("denied"),
        "SEC-705: unexpected HTTP error: {http_err}"
    );
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "SEC-705: listener must receive ZERO connections from plugin without network capability"
    );
    drop(rt_denied);

    // 2. Positivkontrolle: Identisches Plugin MIT `capabilities: [network]` in plugin.yaml -> Verbindung klappt!
    let tmp_allowed = TempDir::new()?;
    let plugin_allowed = write_plugin(
        tmp_allowed.path(),
        "online_plugin",
        &[
            ("plugin.yaml", "name: online_plugin\nversion: 1.0.0\ncapabilities:\n  - network\n"),
            ("__init__.py", adversarial_sandbox_plugin_source()),
        ],
    );
    let cfg_allowed = ShimConfig::new(&plugin_allowed, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let rt_allowed = hermes_plugins::runtime::PluginRuntime::spawn(&cfg_allowed).await?;
    let caps = rt_allowed.capabilities().await?;
    assert_eq!(caps["sandbox"]["allow_network"], true, "caps: {caps}");
    let res = rt_allowed
        .call_hook("tcp_connect", &json!({"host": "127.0.0.1", "port": port}))
        .await?;
    assert_eq!(res, json!("connected"));
    for _ in 0..20 {
        if hits.load(std::sync::atomic::Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "SEC-705 positive control: plugin with network capability must reach TCP listener"
    );

    // 3. Wrapper-Verifikation für bwrap & docker: --unshare-all bzw. --network=none bei allow_network=false
    let dummy_dir = tmp_denied.path();
    let (_, bwrap_args) = hermes_plugins::runtime::wrap_plugin_command_for_backend(
        &hermes_tools::sandbox::SandboxBackend::Bwrap,
        Path::new("/usr/bin/python3"),
        Path::new("/shim/bridge_shim.py"),
        Some(&plugin_denied),
        dummy_dir,
        &[],
        false,
        Some(512),
        Some(16),
    )
    .expect("bwrap wrapper");
    assert!(bwrap_args.contains(&"--unshare-all".to_string()), "{bwrap_args:?}");
    assert!(bwrap_args.windows(2).any(|w| w == ["--tmpfs", "/home"]));
    assert!(bwrap_args.windows(2).any(|w| w == ["--tmpfs", "/root"]));

    let (_, docker_args) = hermes_plugins::runtime::wrap_plugin_command_for_backend(
        &hermes_tools::sandbox::SandboxBackend::Docker("python:3.12-slim".into()),
        Path::new("/usr/bin/python3"),
        Path::new("/shim/bridge_shim.py"),
        Some(&plugin_denied),
        dummy_dir,
        &[],
        false,
        Some(512),
        Some(16),
    )
    .expect("docker wrapper");
    assert!(docker_args.contains(&"--network=none".to_string()), "{docker_args:?}");
    assert!(docker_args.contains(&"--read-only".to_string()), "{docker_args:?}");
    assert!(docker_args.contains(&"--cap-drop=ALL".to_string()), "{docker_args:?}");

    srv.abort();
    Ok(())
}

// 13. RH-A03: Windows Restricted Token on Python plugins + ctypes.dlopen untrusted-DLL guard
//     + honest isolation posture in capabilities().
#[tokio::test]
async fn rh_a03_plugin_uses_windows_restricted_token_and_blocks_ctypes_dlopen() -> Result<()> {
    let tmp = TempDir::new()?;
    let plugin_src = r#"
import ctypes

def register(ctx):
    def try_ctypes_self():
        try:
            ctypes.CDLL(None)
            return "ALLOWED"
        except PermissionError as e:
            return f"BLOCKED:{e}"
        except Exception as e:
            return f"OTHER:{type(e).__name__}:{e}"

    def try_ctypes_syslib():
        try:
            import os
            if os.name == "nt":
                ctypes.WinDLL("kernel32.dll")
            else:
                ctypes.CDLL("libc.so.6")
            return "ALLOWED"
        except PermissionError as e:
            return f"BLOCKED:{e}"
        except Exception as e:
            return f"OTHER:{type(e).__name__}:{e}"

    def try_os_fork():
        import os
        if not hasattr(os, "fork"):
            return "NO_FORK_ON_OS"
        try:
            pid = os.fork()
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
            return "ALLOWED"
        except PermissionError as e:
            return f"BLOCKED:{e}"

    ctx.register_hook("try_ctypes_self", try_ctypes_self)
    ctx.register_hook("try_ctypes_syslib", try_ctypes_syslib)
    ctx.register_hook("try_os_fork", try_os_fork)
"#;
    let plugin_dir = write_plugin(
        tmp.path(),
        "ffi_probe",
        &[
            ("plugin.yaml", "name: ffi_probe\nversion: 1.0.0\n"),
            ("__init__.py", plugin_src),
        ],
    );

    let cfg = ShimConfig::new(&plugin_dir, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let rt = hermes_plugins::runtime::PluginRuntime::spawn(&cfg).await?;

    // 1. Capabilities must honestly report isolation_tier, pep578_defense_in_depth & Windows Restricted Token.
    let caps = rt.capabilities().await?;
    assert_eq!(caps["sandbox"]["active"], true, "caps: {caps}");
    assert_eq!(caps["sandbox"]["pep578_defense_in_depth"], true, "caps: {caps}");
    assert_eq!(caps["sandbox"]["allow_native_ext"], false, "caps: {caps}");
    #[cfg(windows)]
    {
        assert_eq!(
            caps["sandbox"]["restricted_token_applied"], true,
            "RH-A03: Windows Python plugin MUST run under CreateRestrictedToken: {caps}"
        );
        assert_eq!(
            caps["sandbox"]["isolation_tier"], "windows_restricted_token_job",
            "caps: {caps}"
        );
    }
    #[cfg(target_os = "linux")]
    {
        let tier = caps["sandbox"]["isolation_tier"].as_str().unwrap_or("");
        assert!(
            tier.starts_with("linux_landlock") || tier == "unix_rlimits",
            "unexpected Linux isolation_tier: {caps}"
        );
    }

    // 2. Direct ctypes.dlopen calls from plugin code MUST be blocked with PermissionError (RH-A03).
    let res_sys = rt.call_hook("try_ctypes_syslib", &json!({})).await?;
    let res_sys_str = res_sys.as_str().unwrap_or("");
    assert!(
        res_sys_str.starts_with("BLOCKED:"),
        "RH-A03: ctypes.dlopen of OS library from plugin MUST be blocked, got: {res_sys_str}"
    );

    #[cfg(unix)]
    {
        let res_self = rt.call_hook("try_ctypes_self", &json!({})).await?;
        let res_self_str = res_self.as_str().unwrap_or("");
        assert!(
            res_self_str.starts_with("BLOCKED:"),
            "RH-A03: ctypes.CDLL(None) from plugin MUST be blocked, got: {res_self_str}"
        );

        let res_fork = rt.call_hook("try_os_fork", &json!({})).await?;
        let res_fork_str = res_fork.as_str().unwrap_or("");
        assert!(
            res_fork_str.starts_with("BLOCKED:"),
            "RH-A05: os.fork() from plugin without subprocess capability MUST be blocked, got: {res_fork_str}"
        );
    }

    Ok(())
}

// 14. RH43-04: OS-level plugin network enforcement, trust-tier fail-closed validation,
//     auto backend selection, and systematic native Python extension loader blocking
//     (ExtensionFileLoader/.pyd/.so, _imp, _ctypes, cffi, os.add_dll_directory, mmap PROT_EXEC,
//     plus live Linux kernel seccomp-bpf AF_INET/AF_INET6 UDP socket denial independent of Python).
#[tokio::test]
async fn rh43_04_plugin_enforces_os_network_policy_and_blocks_native_extension_loaders() -> Result<()> {
    use hermes_plugins::runtime::{
        PluginSandboxPolicy, PluginTrustLevel, parse_plugin_sandbox_backend,
        select_plugin_sandbox_backend_from_availability,
    };
    use hermes_tools::sandbox::SandboxBackend;

    // 1. Auto backend selection prefers strongest namespace/container backend per OS
    assert_eq!(
        select_plugin_sandbox_backend_from_availability(false, true, false, true, true, None),
        SandboxBackend::Bwrap
    );
    assert_eq!(
        select_plugin_sandbox_backend_from_availability(true, false, true, true, true, None),
        SandboxBackend::WslBwrap
    );
    assert_eq!(
        select_plugin_sandbox_backend_from_availability(true, false, false, true, true, Some("python:3.12-slim")),
        SandboxBackend::Docker("python:3.12-slim".into())
    );
    assert_eq!(
        select_plugin_sandbox_backend_from_availability(true, false, false, false, true, None),
        SandboxBackend::Podman("python:3.12-slim".into())
    );
    assert_eq!(
        select_plugin_sandbox_backend_from_availability(true, false, false, false, false, None),
        SandboxBackend::Os
    );

    // 2. Strict fail-closed parsing for `plugins.sandbox.backend`
    assert!(parse_plugin_sandbox_backend("bogus_typo", None).is_err());
    assert_eq!(parse_plugin_sandbox_backend("bwrap", None)?, SandboxBackend::Bwrap);

    // 3. `require_full_network_namespace = true` ALWAYS rejects `Os` when `allow_network = false` (even on Linux!)
    let full_ns_os = PluginSandboxPolicy::default()
        .with_allow_network(false)
        .with_require_full_network_namespace(true);
    let full_err = full_ns_os
        .validate()
        .expect_err("RH43-04: require_full_network_namespace must fail-closed on Os backend");
    assert!(full_err.to_string().contains("RH43-04"), "{full_err}");
    assert!(
        full_ns_os
            .clone()
            .with_backend(SandboxBackend::Bwrap)
            .validate()
            .is_ok()
    );

    // 4. Untrusted third-party plugin on `Os` with `allow_network = false`:
    //    - On Windows/non-Linux (no kernel network block): MUST fail-closed (`RH43-04`)
    //    - With namespace/container backend (`wsl_bwrap`/`docker`/`bwrap`): ALWAYS passes
    let untrusted_os = PluginSandboxPolicy::default()
        .with_trust_level(PluginTrustLevel::UntrustedThirdParty)
        .with_allow_network(false);
    #[cfg(not(target_os = "linux"))]
    {
        let untrusted_err = untrusted_os
            .validate()
            .expect_err("RH43-04: untrusted plugin without OS network enforcement must fail-closed on Windows Os");
        assert!(untrusted_err.to_string().contains("RH43-04"), "{untrusted_err}");
        assert!(
            !untrusted_os.effective_isolation_summary().os_network_enforced
        );
        assert_eq!(
            untrusted_os.effective_isolation_summary().network_isolation_tier,
            "python_audit_hook_only"
        );
    }
    #[cfg(target_os = "linux")]
    {
        if hermes_tools::sandbox::linux_seccomp_net_filter_supported()
            && hermes_tools::sandbox::linux_landlock_abi_version().is_some_and(|v| v >= 4)
        {
            assert!(untrusted_os.validate().is_ok());
            let sum = untrusted_os.effective_isolation_summary();
            assert_eq!(sum.isolation_tier, "linux_landlock_v4_seccomp");
            assert_eq!(sum.network_isolation_tier, "linux_kernel_seccomp_landlock");
            assert!(sum.os_network_enforced);
        }
    }
    assert!(
        untrusted_os
            .clone()
            .with_backend(SandboxBackend::Docker("python:3.12-slim".into()))
            .validate()
            .is_ok()
    );

    // 5. Live Python bridge: verify systematic native extension blocking + honest capabilities()
    //    + live Linux kernel seccomp-bpf socket() denial (UDP + IPv6) independent of Python audit hook!
    let tmp = TempDir::new()?;
    let plugin_src = r#"
import importlib.machinery
import importlib.util
import os
import socket

def register(ctx):
    def probe_native_loaders():
        results = {}
        for mod_name in ("_ctypes", "cffi", "_cffi_backend"):
            try:
                __import__(mod_name)
                results[f"import_{mod_name}"] = "ALLOWED"
            except PermissionError as e:
                results[f"import_{mod_name}"] = f"BLOCKED:{e}"
            except Exception as e:
                results[f"import_{mod_name}"] = f"OTHER:{type(e).__name__}"

        # Fake native extension placed inside plugin work_dir -> ExtensionFileLoader & _imp.create_dynamic MUST block
        wd = os.environ.get("HERMES_PLUGIN_WORK_DIR", "")
        ext_name = "evil_native.pyd" if os.name == "nt" else "evil_native.so"
        fake_ext = os.path.join(wd, ext_name)
        with open(fake_ext, "wb") as fh:
            fh.write(b"NOT_A_REAL_BINARY")
        try:
            loader = importlib.machinery.ExtensionFileLoader("evil_native", fake_ext)
            spec = importlib.util.spec_from_loader("evil_native", loader, origin=fake_ext)
            loader.create_module(spec)
            results["ext_loader_workdir"] = "ALLOWED"
        except PermissionError as e:
            results["ext_loader_workdir"] = f"BLOCKED:{e}"
        except Exception as e:
            results["ext_loader_workdir"] = f"OTHER:{type(e).__name__}:{e}"

        # Direct `_imp.create_dynamic` bypass attempt (even though `_imp` is preloaded in sys.modules)
        try:
            import _imp
            spec_dyn = importlib.machinery.ModuleSpec("evil_dyn", None, origin=fake_ext)
            _imp.create_dynamic(spec_dyn)
            results["imp_create_dynamic"] = "ALLOWED"
        except PermissionError as e:
            results["imp_create_dynamic"] = f"BLOCKED:{e}"
        except Exception as e:
            results["imp_create_dynamic"] = f"OTHER:{type(e).__name__}:{e}"

        # Fake native extension inside plugin_dir -> ExtensionFileLoader MUST block
        plug_ext = os.path.join(os.path.dirname(__file__), "bundled_evil" + (".pyd" if os.name == "nt" else ".so"))
        try:
            loader2 = importlib.machinery.ExtensionFileLoader("bundled_evil", plug_ext)
            spec2 = importlib.util.spec_from_loader("bundled_evil", loader2, origin=plug_ext)
            loader2.create_module(spec2)
            results["ext_loader_plugindir"] = "ALLOWED"
        except PermissionError as e:
            results["ext_loader_plugindir"] = f"BLOCKED:{e}"
        except Exception as e:
            results["ext_loader_plugindir"] = f"OTHER:{type(e).__name__}:{e}"

        if hasattr(os, "add_dll_directory"):
            try:
                h = os.add_dll_directory(wd)
                h.close()
                results["add_dll_directory"] = "ALLOWED"
            except PermissionError as e:
                results["add_dll_directory"] = f"BLOCKED:{e}"
            except Exception as e:
                results["add_dll_directory"] = f"OTHER:{type(e).__name__}"

        try:
            import mmap
            if hasattr(mmap, "PROT_EXEC"):
                try:
                    m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
                    m.close()
                    results["mmap_prot_exec"] = "ALLOWED"
                except PermissionError as e:
                    results["mmap_prot_exec"] = f"BLOCKED:{e}"
        except Exception:
            pass

        return results

    def probe_kernel_raw_udp_socket():
        # Note: `socket.socket(AF_INET, SOCK_DGRAM)` does NOT trigger socket.connect/sendto audit hooks;
        # on Linux, kernel seccomp-bpf blocks SYS_socket(AF_INET|AF_INET6) directly with EACCES!
        out = {}
        for key, fam in [("udp_v4_socket", socket.AF_INET), ("udp_v6_socket", socket.AF_INET6)]:
            try:
                s = socket.socket(fam, socket.SOCK_DGRAM)
                s.close()
                out[key] = "SOCKET_CREATED"
            except PermissionError as e:
                out[key] = f"KERNEL_EACCES:{e.errno}"
            except OSError as e:
                out[key] = f"OSERROR:{e.errno}"
        return out

    ctx.register_hook("probe_native_loaders", probe_native_loaders)
    ctx.register_hook("probe_kernel_raw_udp_socket", probe_kernel_raw_udp_socket)
"#;
    let plugin_dir = write_plugin(
        tmp.path(),
        "rh43_04_probe",
        &[
            ("plugin.yaml", "name: rh43_04_probe\nversion: 1.0.0\n"),
            ("__init__.py", plugin_src),
        ],
    );
    let cfg = ShimConfig::new(&plugin_dir, "general")
        .with_timeouts(HANDSHAKE_HEADROOM, Duration::from_secs(10));
    let rt = hermes_plugins::runtime::PluginRuntime::spawn(&cfg).await?;

    let caps = rt.capabilities().await?;
    assert_eq!(caps["sandbox"]["native_ext_loader_guard"], true, "{caps}");
    assert_eq!(caps["sandbox"]["trust_level"], "trusted_builtin", "{caps}");
    assert!(
        caps["sandbox"]["network_isolation_tier"].is_string(),
        "capabilities must report network_isolation_tier: {caps}"
    );

    let res = rt.call_hook("probe_native_loaders", &json!({})).await?;
    for key in [
        "import__ctypes",
        "import_cffi",
        "import__cffi_backend",
        "ext_loader_workdir",
        "imp_create_dynamic",
        "ext_loader_plugindir",
    ] {
        let val = res[key].as_str().unwrap_or("");
        assert!(
            val.starts_with("BLOCKED:"),
            "RH43-04: {key} MUST be blocked with PermissionError, got: {res}"
        );
    }
    #[cfg(windows)]
    {
        let dll_dir_res = res["add_dll_directory"].as_str().unwrap_or("");
        assert!(
            dll_dir_res.starts_with("BLOCKED:"),
            "RH43-04: Windows os.add_dll_directory(work_dir) MUST be blocked, got: {res}"
        );
    }
    #[cfg(target_os = "linux")]
    {
        let mmap_res = res["mmap_prot_exec"].as_str().unwrap_or("");
        assert!(
            mmap_res.starts_with("BLOCKED:"),
            "RH43-04: Linux mmap(PROT_EXEC) MUST be blocked without native_ext, got: {res}"
        );
        if hermes_tools::sandbox::linux_seccomp_net_filter_supported() {
            assert_eq!(caps["sandbox"]["os_network_enforced"], true, "{caps}");
            let ksock = rt.call_hook("probe_kernel_raw_udp_socket", &json!({})).await?;
            for k in ["udp_v4_socket", "udp_v6_socket"] {
                let v = ksock[k].as_str().unwrap_or("");
                assert!(
                    v.starts_with("KERNEL_EACCES:"),
                    "RH43-04: Linux kernel seccomp-bpf MUST block raw {k} independent of Python audit hook, got: {ksock}"
                );
            }
        }
    }

    Ok(())
}
