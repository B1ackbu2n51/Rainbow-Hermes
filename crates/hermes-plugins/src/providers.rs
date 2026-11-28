//! Provider traits for the Python plugin bridge (WP-2.2).
//!
//! Rust traits mirroring the upstream ABCs that each plugin kind implements, plus
//! [`bridge-backed implementations`](BridgeMemoryProvider) that map trait methods onto the
//! shim's JSON-RPC surface (`call_hook` / `list_tools` / `call_tool`). Method sets are minimal
//! but real — derived from what the upstream orchestrators actually call on each provider type:
//!
//! | Trait               | Upstream source (hermes-agent)                          | Called by                                        |
//! |---------------------|---------------------------------------------------------|--------------------------------------------------|
//! | [`MemoryProvider`]  | `agent/memory_provider.py` (`MemoryManager`)            | initialize → system_prompt_block / prefetch per turn, sync_turn, tool dispatch, shutdown |
//! | [`ModelProvider`]   | `providers/base.py` (`ProviderProfile`)                 | profile lookup at provider resolution (no live inference) |
//! | [`ContextEngine`]   | `agent/context_engine.py`                               | update_from_response after every LLM call; should_compress / compress per turn |
//! | [`ImageGenProvider`]| `agent/image_gen_provider.py`                           | capabilities for the tool schema; generate per image_generate call |
//! | [`DelegationProvider`] | `agent/delegation_provider.py`                        | route_task per delegate_task task                |
//!
//! Documented seams (kept narrower than upstream on purpose):
//! - `MemoryProvider`: no `queue_prefetch` / `recall_status` / optional `on_*` hooks /
//!   `backup_paths` — the Rust side drives one turn at a time and does not run the recall
//!   indicator; `sync_turn` passes only the two content fields (no `messages`/`turn_author`).
//! - `ModelProvider`: exposes profile metadata only (`profile()`); no live model listing,
//!   auth handlers or request building — those need the agent's credential resolver.
//! - `ContextEngine`: no `prune_tool_results_only`, status-message customization or
//!   `should_compress_info` reason strings; `compress` takes messages + force flag only.
//! - `ImageGenProvider`: one `generate()` call (prompt, aspect ratio, extra kwargs); the
//!   upstream edit-vs-t2i routing happens inside the plugin from those same arguments.
//! - `DelegationProvider`: no `task_parameters` / `description` / `settings` — schema
//!   extension is a prompt-build concern the Rust side does not own yet.

use std::path::Path;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::runtime::{PluginRuntime, RuntimeResult};

/// JSON-safe projection of an upstream `ProviderProfile` (what the shim reports for a loaded
/// model-provider plugin). Unknown profile fields are ignored on deserialize.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderProfileInfo {
    /// Registry name (e.g. `"lmstudio"`).
    #[serde(default)]
    pub name: String,
    /// Display name for pickers/labels.
    #[serde(default)]
    pub display_name: String,
    /// Wire protocol family (`"chat_completions"`, ...).
    #[serde(default)]
    pub api_mode: String,
    /// Alias names that resolve to this profile.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Env vars carrying credentials/endpoints for this provider.
    #[serde(default)]
    pub env_vars: Vec<String>,
    /// Fixed API base URL (empty = resolved from config/env at request time).
    #[serde(default)]
    pub base_url: String,
    /// Auth mechanism (`"api_key"` by default; oauth/external variants exist upstream).
    #[serde(default)]
    pub auth_type: String,
    /// Hidden profiles are skipped by pickers but still resolvable by name.
    #[serde(default)]
    pub hidden: bool,
}

/// Memory provider (upstream `agent/memory_provider.py::MemoryProvider`).
///
/// Lifecycle driven exactly like the upstream `MemoryManager`: initialize once per session,
/// then system_prompt_block / prefetch before a turn, sync_turn after it, tool dispatch on
/// demand, shutdown at teardown.
#[async_trait]
pub trait MemoryProvider: Send + Sync {
    /// Short identifier (e.g. `"byterover"`).
    fn name(&self) -> &str;

    /// Configured and ready? Gates activation — no network calls upstream.
    async fn is_available(&self) -> RuntimeResult<bool>;

    /// Initialize once at session start. `hermes_home` is the profile-scoped storage root
    /// (upstream contract: bind all state to it, never hardcode a home).
    async fn initialize(&self, session_id: &str, hermes_home: &Path) -> RuntimeResult<()>;

    /// Static system-prompt text (`""` = none). Recalled context goes through [`Self::prefetch`].
    async fn system_prompt_block(&self) -> RuntimeResult<String>;

    /// Formatted recall context for the upcoming turn (`""` if none).
    async fn prefetch(&self, query: &str) -> RuntimeResult<String>;

    /// Persist a completed turn (non-blocking upstream).
    async fn sync_turn(&self, user_content: &str, assistant_content: &str) -> RuntimeResult<()>;

    /// OpenAI function-calling schemas for this provider's tools (`[]` if none).
    async fn get_tool_schemas(&self) -> RuntimeResult<Vec<Value>>;

    /// Handle one of the provider's tools; returns the JSON string per the upstream ABC.
    async fn call_tool(&self, name: &str, args: &Value) -> RuntimeResult<String>;

    /// Clean shutdown — flush queues, close connections.
    async fn shutdown(&self) -> RuntimeResult<()>;
}

/// Model provider (upstream `providers/base.py::ProviderProfile`).
///
/// Seam: metadata only — no live model listing or request building (see module docs).
#[async_trait]
pub trait ModelProvider: Send + Sync {
    /// Registry name of the profile this plugin registered.
    fn name(&self) -> &str;

    /// The provider profile as reported by the shim at load time.
    async fn profile(&self) -> RuntimeResult<ProviderProfileInfo>;
}

/// Context engine (upstream `agent/context_engine.py::ContextEngine`).
#[async_trait]
pub trait ContextEngine: Send + Sync {
    /// Short identifier (e.g. `"compressor"`).
    fn name(&self) -> &str;

    /// Update tracked token usage after every LLM call (`prompt_tokens` / `completion_tokens` /
    /// `total_tokens` always present upstream).
    async fn update_from_response(&self, usage: &Value) -> RuntimeResult<()>;

    /// Whether compaction should fire this turn.
    async fn should_compress(&self, prompt_tokens: Option<u64>) -> RuntimeResult<bool>;

    /// Compact messages into a valid OpenAI-format list that fits the budget.
    async fn compress(
        &self,
        messages: &Value,
        current_tokens: Option<u64>,
        force: bool,
    ) -> RuntimeResult<Value>;
}

/// Image-generation backend (upstream `agent/image_gen_provider.py::ImageGenProvider`).
#[async_trait]
pub trait ImageGenProvider: Send + Sync {
    /// Short identifier.
    fn name(&self) -> &str;

    /// Capabilities dict (`modalities`, `max_reference_images`, ...).
    async fn capabilities(&self) -> RuntimeResult<Value>;

    /// Generate (or edit, when image refs are present in `extra`) and return the uniform
    /// success/error response dict.
    async fn generate(
        &self,
        prompt: &str,
        aspect_ratio: &str,
        extra: &Value,
    ) -> RuntimeResult<Value>;
}

/// Delegation strategy (upstream `agent/delegation_provider.py::DelegationProvider`).
#[async_trait]
pub trait DelegationProvider: Send + Sync {
    /// The `delegation.backend` value.
    fn name(&self) -> &str;

    /// Route one task to a model/provider/profile (route vocabulary in the upstream docstring).
    async fn route_task(&self, task: &Value, config: &Value) -> RuntimeResult<Value>;
}

// ---------------------------------------------------------------------------
// Bridge-backed implementations
// ---------------------------------------------------------------------------

/// [`MemoryProvider`] backed by one running plugin process.
pub struct BridgeMemoryProvider {
    runtime: PluginRuntime,
    name: String,
}

impl BridgeMemoryProvider {
    /// Wrap a loaded memory-provider runtime (the `load` handshake must have succeeded).
    pub fn new(runtime: PluginRuntime) -> Self {
        let name = runtime
            .config()
            .plugin_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self { runtime, name }
    }

    /// The underlying runtime (for capabilities/unload or direct shim calls).
    pub fn runtime(&self) -> &PluginRuntime {
        &self.runtime
    }
}

#[async_trait]
impl MemoryProvider for BridgeMemoryProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn is_available(&self) -> RuntimeResult<bool> {
        let value = self.runtime.call_hook("is_available", &json!({})).await?;
        Ok(value.as_bool().unwrap_or(false))
    }

    async fn initialize(&self, session_id: &str, hermes_home: &Path) -> RuntimeResult<()> {
        let payload =
            json!({ "session_id": session_id, "hermes_home": hermes_home.to_string_lossy() });
        self.runtime.call_hook("initialize", &payload).await?;
        Ok(())
    }

    async fn system_prompt_block(&self) -> RuntimeResult<String> {
        let value = self
            .runtime
            .call_hook("system_prompt_block", &json!({}))
            .await?;
        Ok(value.as_str().unwrap_or_default().to_string())
    }

    async fn prefetch(&self, query: &str) -> RuntimeResult<String> {
        let value = self
            .runtime
            .call_hook("prefetch", &json!({ "query": query }))
            .await?;
        Ok(value.as_str().unwrap_or_default().to_string())
    }

    async fn sync_turn(&self, user_content: &str, assistant_content: &str) -> RuntimeResult<()> {
        let payload =
            json!({ "user_content": user_content, "assistant_content": assistant_content });
        self.runtime.call_hook("sync_turn", &payload).await?;
        Ok(())
    }

    async fn get_tool_schemas(&self) -> RuntimeResult<Vec<Value>> {
        Ok(self.runtime.list_tools().await?)
    }

    async fn call_tool(&self, name: &str, args: &Value) -> RuntimeResult<String> {
        let value = self.runtime.call_tool(name, args).await?;
        // The upstream ABC returns a JSON string; pass it through verbatim when it is one.
        Ok(value
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| value.to_string()))
    }

    async fn shutdown(&self) -> RuntimeResult<()> {
        self.runtime.call_hook("shutdown", &json!({})).await?;
        Ok(())
    }
}

/// [`ModelProvider`] backed by one running plugin process.
pub struct BridgeModelProvider {
    runtime: PluginRuntime,
    name: String,
}

impl BridgeModelProvider {
    /// Wrap a loaded model-provider runtime; `name` is the profile registered at import time.
    pub fn new(runtime: PluginRuntime) -> Self {
        let config_name = runtime
            .config()
            .plugin_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self {
            runtime,
            name: config_name,
        }
    }

    /// The underlying runtime.
    pub fn runtime(&self) -> &PluginRuntime {
        &self.runtime
    }
}

#[async_trait]
impl ModelProvider for BridgeModelProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn profile(&self) -> RuntimeResult<ProviderProfileInfo> {
        let info = self.runtime.info().await;
        // The shim reports every profile the plugin registered at import time (one per plugin).
        let profiles = info
            .get("profiles")
            .and_then(Value::as_array)
            .ok_or_else(|| crate::runtime::BridgeError::PluginError {
                kind: "profile".to_string(),
                message: "model-provider plugin registered no provider profile".to_string(),
            })?;
        let first = profiles.first().cloned().unwrap_or(Value::Null);
        serde_json::from_value(first).map_err(|err| crate::runtime::BridgeError::PluginError {
            kind: "profile".to_string(),
            message: format!("provider profile not deserializable: {err}"),
        })
    }
}

/// [`ContextEngine`] backed by one running plugin process.
pub struct BridgeContextEngine {
    runtime: PluginRuntime,
    name: String,
}

impl BridgeContextEngine {
    /// Wrap a loaded context-engine runtime.
    pub fn new(runtime: PluginRuntime) -> Self {
        let name = runtime
            .config()
            .plugin_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self { runtime, name }
    }

    /// The underlying runtime.
    pub fn runtime(&self) -> &PluginRuntime {
        &self.runtime
    }
}

#[async_trait]
impl ContextEngine for BridgeContextEngine {
    fn name(&self) -> &str {
        &self.name
    }

    async fn update_from_response(&self, usage: &Value) -> RuntimeResult<()> {
        self.runtime
            .call_hook("update_from_response", &json!({ "usage": usage }))
            .await?;
        Ok(())
    }

    async fn should_compress(&self, prompt_tokens: Option<u64>) -> RuntimeResult<bool> {
        let value = self
            .runtime
            .call_hook(
                "should_compress",
                &json!({ "prompt_tokens": prompt_tokens }),
            )
            .await?;
        Ok(value.as_bool().unwrap_or(false))
    }

    async fn compress(
        &self,
        messages: &Value,
        current_tokens: Option<u64>,
        force: bool,
    ) -> RuntimeResult<Value> {
        let args =
            json!({ "messages": messages, "current_tokens": current_tokens, "force": force });
        Ok(self.runtime.call_tool("compress", &args).await?)
    }
}

/// [`ImageGenProvider`] backed by one running plugin process.
pub struct BridgeImageGenProvider {
    runtime: PluginRuntime,
    name: String,
}

impl BridgeImageGenProvider {
    /// Wrap a loaded image-gen runtime.
    pub fn new(runtime: PluginRuntime) -> Self {
        let name = runtime
            .config()
            .plugin_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self { runtime, name }
    }

    /// The underlying runtime.
    pub fn runtime(&self) -> &PluginRuntime {
        &self.runtime
    }
}

#[async_trait]
impl ImageGenProvider for BridgeImageGenProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn capabilities(&self) -> RuntimeResult<Value> {
        Ok(self.runtime.call_hook("capabilities", &json!({})).await?)
    }

    async fn generate(
        &self,
        prompt: &str,
        aspect_ratio: &str,
        extra: &Value,
    ) -> RuntimeResult<Value> {
        let mut args = json!({ "prompt": prompt, "aspect_ratio": aspect_ratio });
        if let Some(entries) = extra.as_object() {
            for (key, value) in entries {
                args[key] = value.clone();
            }
        }
        Ok(self.runtime.call_tool("generate", &args).await?)
    }
}

/// [`DelegationProvider`] backed by one running plugin process.
pub struct BridgeDelegationProvider {
    runtime: PluginRuntime,
    name: String,
}

impl BridgeDelegationProvider {
    /// Wrap a loaded delegation runtime.
    pub fn new(runtime: PluginRuntime) -> Self {
        let name = runtime
            .config()
            .plugin_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self { runtime, name }
    }

    /// The underlying runtime.
    pub fn runtime(&self) -> &PluginRuntime {
        &self.runtime
    }
}

#[async_trait]
impl DelegationProvider for BridgeDelegationProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn route_task(&self, task: &Value, config: &Value) -> RuntimeResult<Value> {
        let args = json!({ "task": task, "config": config });
        Ok(self.runtime.call_tool("route_task", &args).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_info_deserializes_from_shim_shape() {
        let value = json!({
            "name": "lmstudio",
            "display_name": "LM Studio",
            "api_mode": "chat_completions",
            "aliases": [],
            "env_vars": ["LM_API_KEY", "LM_BASE_URL"],
            "base_url": "",
            "auth_type": "api_key",
            "hidden": false,
            "some_future_field": 42
        });
        let info: ProviderProfileInfo = serde_json::from_value(value).expect("deserialize");
        assert_eq!(info.name, "lmstudio");
        assert_eq!(info.env_vars.len(), 2);
        assert!(!info.hidden);
    }

    #[test]
    fn profile_info_defaults_on_empty_object() {
        let info: ProviderProfileInfo = serde_json::from_value(json!({})).expect("deserialize");
        assert_eq!(info.name, "");
        assert!(info.aliases.is_empty());
    }
}
