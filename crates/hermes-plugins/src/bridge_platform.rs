//! WP-2.3 P2 — bridge-backed platform adapter: an upstream Python platform adapter
//! (`plugins/platforms/<name>/adapter.py`) exposed as a `hermes_platforms::PlatformAdapter`.
//!
//! The adapter process is the standard [`PluginRuntime`] (kind `platform-adapter`): one OS
//! process per platform, loaded unmodified through `python/bridge_shim.py`. Scope of this WP:
//! - **lifecycle**: the process is spawned with the upstream plugin dir + contract modules on
//!   sys.path and kept alive by a periodic keepalive request;
//! - **outbound**: [`PlatformAdapter::send`] drives a module-level callable of the loaded
//!   adapter (`call_hook` → shim module fallback); adapters without one get a clean error;
//! - **inbound**: platform events enter through the gateway's webhook ingress route
//!   (`POST /api/platforms/{platform}/events`) and are pushed into the `BotRunner` pipeline —
//!   no per-adapter receive loop is started in-process (upstream adapters start theirs only
//!   after a full `connect()` with credentials, which stays future work).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use hermes_platforms::{PlatformAdapter, PlatformMessage};
use serde_json::{Value, json};

use crate::runtime::{PluginRuntime, ShimConfig};

/// Keepalive interval for the bridge process (also bounds how long a dead process goes unnoticed).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);

/// One upstream platform adapter running in its own Python process.
pub struct BridgePlatformAdapter {
    /// `'static` name required by the trait; leaked once at construction (adapters are
    /// long-lived, one per platform).
    name_static: &'static str,
    runtime: PluginRuntime,
}

impl BridgePlatformAdapter {
    pub fn new(platform: impl Into<String>, runtime: PluginRuntime) -> Self {
        let name_static = Box::leak(platform.into().into_boxed_str());
        Self {
            name_static,
            runtime,
        }
    }

    /// Spawn the upstream adapter for `platform` from `plugin_dir` and wrap it.
    pub async fn spawn(config: &ShimConfig) -> Result<Self> {
        let runtime = PluginRuntime::spawn(config).await?;
        Ok(Self::new(
            config
                .plugin_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            runtime,
        ))
    }

    /// The `load` handshake info (discovered classes/functions of the adapter module).
    pub async fn info(&self) -> Value {
        self.runtime.info().await
    }

    /// True while the bridge process has not been observed to die.
    pub async fn is_alive(&self) -> bool {
        self.runtime.is_alive().await
    }

    /// The loaded adapter's discovered interface (classes + functions), for status views.
    pub async fn capabilities(&self) -> Result<Value> {
        Ok(self.runtime.capabilities().await?)
    }
}

#[async_trait]
impl PlatformAdapter for BridgePlatformAdapter {
    fn name(&self) -> &'static str {
        self.name_static
    }

    /// Keepalive loop: the upstream adapter's own receive loop is not started in-process (see
    /// module docs), so this just keeps the bridge process alive and healthy until the task is
    /// aborted or the process dies. Inbound messages arrive via the webhook ingress route.
    async fn run(self: Arc<Self>, _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            if !self.runtime.is_alive().await {
                tracing::warn!(
                    platform = self.name_static,
                    "Bridge-Plattform-Prozess beendet"
                );
                return;
            }
            // Cheap roundtrip that also drains any pending bridge output.
            let _ = self.runtime.capabilities().await;
            tokio::time::sleep(KEEPALIVE_INTERVAL).await;
        }
    }

    /// Outbound via the loaded adapter module: `call_hook("send", {chat_id, content})` resolves
    /// to a module-level callable when the adapter exposes one (shim platform-adapter fallback);
    /// otherwise a clean plugin error is returned.
    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let payload = json!({ "chat_id": chat_id, "content": content });
        match self.runtime.call_hook("send", &payload).await {
            Ok(value) => {
                // Accept a message id (string) or an object with one; fall back to a synthetic id.
                if let Some(id) = value.as_str().map(str::to_string) {
                    return Ok(id);
                }
                if let Some(id) = value
                    .get("message_id")
                    .and_then(Value::as_str)
                    .or_else(|| value.get("id").and_then(Value::as_str))
                {
                    return Ok(id.to_string());
                }
                Ok(format!("bridge-{}", uuid_like()))
            }
            Err(err) => Err(err.to_string()),
        }
    }

    async fn react(&self, _chat_id: &str, _message_id: &str, _emoji: &str) -> Result<(), String> {
        // Reactions are not wired through the bridge in this WP (upstream adapters expose them
        // on live instances only).
        Err("Reaktionen werden über die Bridge noch nicht unterstützt".to_string())
    }
}

/// Small synthetic id without a uuid dependency (bridge send fallbacks only).
fn uuid_like() -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos.hash(&mut hasher);
    format!("{:016x}", hasher.finish() & 0xffff_ffff)
}

/// Build the [`ShimConfig`] for one upstream platform adapter dir.
pub fn bridge_adapter_config(
    plugin_dir: impl Into<std::path::PathBuf>,
    interpreter: Option<std::path::PathBuf>,
) -> ShimConfig {
    let mut config = ShimConfig::new(plugin_dir, "platform-adapter")
        .with_timeouts(Duration::from_secs(90), Duration::from_secs(30));
    if let Some(interpreter) = interpreter {
        config = config.with_interpreter(interpreter);
    }
    config
}

/// Convenience: spawn a bridge adapter from an upstream checkout root.
pub async fn spawn_from_upstream(
    upstream_root: &std::path::Path,
    platform: &str,
    interpreter: Option<std::path::PathBuf>,
) -> Result<BridgePlatformAdapter> {
    let plugin_dir = upstream_root
        .join("plugins")
        .join("platforms")
        .join(platform);
    if !plugin_dir.is_dir() {
        anyhow::bail!("upstream platform dir not found: {}", plugin_dir.display());
    }
    let mut config = bridge_adapter_config(plugin_dir, interpreter);
    // Contract modules (gateway.*, agent.*, hermes_cli.*, pm, tools, utils) resolve from the
    // live upstream checkout; self-imports (`plugins.platforms.<name>.*`) resolve through it too.
    config = config.with_extra_sys_path(upstream_root.to_path_buf());
    let adapter = BridgePlatformAdapter::spawn(&config)
        .await
        .with_context(|| format!("bridge spawn failed for platform '{platform}'"))?;
    Ok(adapter)
}
