//! Plugin & external-agent protocol helpers for Hermes.
//!
//! Contains the Agent Client Protocol (ACP) message format and adapter used to
//! talk to external agent clients, plus an in-memory plugin manifest registry
//! (`PluginManager`). Legacy Python plugins can additionally be loaded unmodified via the
//! [`bridge`] module (WP-0.3 spike): it spawns a vendored CPython running
//! `_bridge/bootstrap.py` and talks line-oriented JSON-RPC over stdio. The [`manifest`]
//! module (WP-2.1) parses upstream `plugin.yaml` manifests tolerantly, discovers them in a
//! plugins root directory, and classifies their kind family exactly like the upstream loader.
//! The [`runtime`] module (WP-2.2) is the full-lifecycle bridge: one OS process per plugin
//! running `python/bridge_shim.py`, with load/hook/tool/unload calls, structured errors, a
//! concurrent multi-plugin manager and crash respawn; [`providers`] maps that surface onto
//! Rust traits for the five provider kinds (memory / model / context-engine / image-gen /
//! delegation).

pub mod bridge;
pub mod bridge_platform;
pub mod manifest;
pub mod native_plugins;
pub mod platform_selection;
pub mod providers;
pub mod runtime;
pub mod selection;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Agent Client Protocol (ACP) Message Format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcpMessage {
    pub session_id: String,
    pub message_type: String, // "turn_request", "turn_response", "approval_request"
    pub payload: Value,
}

/// Stateless adapter converting between Hermes ReAct output and the ACP wire format.
pub struct AcpAdapter;

impl AcpAdapter {
    /// Wrap a model answer as an ACP "turn_response" message for `session_id`.
    /// Konvertiert eine Hermes ReAct Antwort in das ACP Standardformat
    pub fn wrap_turn_response(session_id: &str, content: &str) -> AcpMessage {
        AcpMessage {
            session_id: session_id.to_string(),
            message_type: "turn_response".to_string(),
            payload: json!({
                "role": "assistant",
                "content": content
            }),
        }
    }

    /// Extract the boolean decision from an external client's approval payload; errors if no bool "decision" field is present.
    /// Verarbeitet Approval-Requests von externen Agent-Clients
    pub fn parse_approval_decision(raw: &Value) -> Result<bool> {
        if let Some(decision) = raw.get("decision").and_then(|d| d.as_bool()) {
            Ok(decision)
        } else {
            bail!("Ungültiges ACP Approval Format")
        }
    }
}

/// Declarative description of one plugin (name, version, entry point, capabilities); stored by
/// `PluginManager`, not executed.
/// Dynamischer Plugin Loader & Storage Adapter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub entry_point: String,
    pub capabilities: Vec<String>,
}

/// In-memory registry of plugin manifests; registration is append-only and order-preserving.
pub struct PluginManager {
    plugins: Vec<PluginManifest>,
}

impl PluginManager {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            plugins: Vec::new(),
        }
    }

    /// Append a manifest to the registry.
    pub fn register_plugin(&mut self, manifest: PluginManifest) {
        self.plugins.push(manifest);
    }

    /// All registered manifests in registration order.
    pub fn list_plugins(&self) -> &[PluginManifest] {
        &self.plugins
    }
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_acp_wrap_response() {
        let acp = AcpAdapter::wrap_turn_response("session_1", "Hallo ACP");
        assert_eq!(acp.message_type, "turn_response");
        assert_eq!(acp.payload["content"], "Hallo ACP");
    }

    #[test]
    fn test_plugin_registration() {
        let mut pm = PluginManager::new();
        pm.register_plugin(PluginManifest {
            name: "test-plugin".to_string(),
            version: "1.0.0".to_string(),
            entry_point: "plugin.wasm".to_string(),
            capabilities: vec!["file_read".to_string()],
        });
        assert_eq!(pm.list_plugins().len(), 1);
    }
}
