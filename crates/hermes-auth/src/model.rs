//! WP-0.2: The pooled credential row (upstream parity with `credential_pool.py`).
//!
//! Rows are stored as plain JSON objects inside `auth.json` (`credential_pool` map).
//! Unknown keys round-trip via the flattened `extra` map, so forward-compatible
//! upstream fields survive a save/load cycle untouched.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

fn default_auth_type() -> String {
    "api_key".to_string()
}

fn default_source() -> String {
    "manual".to_string()
}

/// One credential row in the pool for a provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PooledCredential {
    /// Provider this row belongs to. Set via `new()` / at load time — NOT serialized
    /// (the owning map key is authoritative).
    #[serde(skip)]
    pub provider: String,
    /// Short unique id (first 6 hex chars of a UUIDv4).
    pub id: String,
    /// Human-readable label.
    pub label: String,
    /// "api_key" | "oauth" | ... (default "api_key").
    #[serde(default = "default_auth_type")]
    pub auth_type: String,
    /// Position in the pool (0 = highest priority); normalized to contiguous 0..n on load.
    #[serde(default)]
    pub priority: i32,
    /// Provenance: "manual", "env:<VAR>", "device_code", "oauth", ... (default "manual").
    #[serde(default = "default_source")]
    pub source: String,
    /// The API key / access token used for requests (default "").
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// "ok" | "exhausted" | "dead".
    #[serde(default)]
    pub last_status: Option<String>,
    /// Epoch seconds. For `last_status == Some("exhausted")` this holds the COOLDOWN-EXPIRY
    /// epoch (the entry is benched while `now < last_status_at`); for "dead" it records when
    /// the status was set. See `pool::CredentialPool::mark_exhausted_and_rotate`.
    #[serde(default)]
    pub last_status_at: Option<f64>,
    #[serde(default)]
    pub last_error_code: Option<i32>,
    #[serde(default)]
    pub last_error_reason: Option<String>,
    /// Human-readable error text, truncated to 300 chars at write time.
    #[serde(default)]
    pub last_error_message: Option<String>,
    /// Provider-supplied "retry after" epoch seconds (e.g. from a rate-limit response).
    #[serde(default)]
    pub last_error_reset_at: Option<f64>,
    /// Epoch seconds when the status was last cleared (`reset_status`/`reset_statuses`).
    #[serde(default)]
    pub status_cleared_at: Option<f64>,
    #[serde(default)]
    pub base_url: Option<String>,
    /// ISO-8601 expiry string of the token.
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    /// ISO-8601 timestamp of the last token refresh.
    #[serde(default)]
    pub last_refresh: Option<String>,
    #[serde(default)]
    pub inference_base_url: Option<String>,
    /// Nous-specific agent key (takes precedence over `access_token` for provider "nous").
    #[serde(default)]
    pub agent_key: Option<String>,
    #[serde(default)]
    pub agent_key_expires_at: Option<String>,
    /// Number of times this row was selected.
    #[serde(default)]
    pub request_count: u64,
    /// Per-model cooldowns: model name → expiry epoch seconds (rate-limit scoping).
    #[serde(default)]
    pub model_cooldowns: Option<HashMap<String, f64>>,
    /// Unknown/forward-compatible JSON keys — round-trip passthrough.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl PooledCredential {
    /// Creates a new row for `provider` with a fresh 6-char id and label = provider.
    pub fn new(provider: impl Into<String>) -> Self {
        let provider = provider.into();
        let id = uuid::Uuid::new_v4().simple().to_string()[..6].to_string();
        let label = provider.clone();
        Self {
            provider,
            id,
            label,
            auth_type: default_auth_type(),
            priority: 0,
            source: default_source(),
            access_token: String::new(),
            refresh_token: None,
            last_status: None,
            last_status_at: None,
            last_error_code: None,
            last_error_reason: None,
            last_error_message: None,
            last_error_reset_at: None,
            status_cleared_at: None,
            base_url: None,
            expires_at: None,
            expires_at_ms: None,
            last_refresh: None,
            inference_base_url: None,
            agent_key: None,
            agent_key_expires_at: None,
            request_count: 0,
            model_cooldowns: None,
            extra: HashMap::new(),
        }
    }

    /// The key actually used for requests. For provider "nous" the agent key takes
    /// precedence over the access token; all other providers use `access_token`.
    pub fn runtime_api_key(&self) -> &str {
        if self.provider == "nous" {
            self.agent_key.as_deref().unwrap_or(&self.access_token)
        } else {
            &self.access_token
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_sets_id_label_and_defaults() {
        let c = PooledCredential::new("anthropic");
        assert_eq!(c.provider, "anthropic");
        assert_eq!(c.label, "anthropic");
        assert_eq!(c.id.len(), 6);
        assert!(
            u32::from_str_radix(&c.id, 16).is_ok(),
            "id must be hex: {}",
            c.id
        );
        assert_eq!(c.auth_type, "api_key");
        assert_eq!(c.source, "manual");
        assert_eq!(c.access_token, "");
        assert_eq!(c.request_count, 0);
    }

    #[test]
    fn runtime_api_key_prefers_agent_key_for_nous() {
        let mut c = PooledCredential::new("nous");
        c.access_token = "fallback-token".to_string();
        assert_eq!(c.runtime_api_key(), "fallback-token");
        c.agent_key = Some("agent-key-123".to_string());
        assert_eq!(c.runtime_api_key(), "agent-key-123");

        let mut other = PooledCredential::new("openrouter");
        other.access_token = "plain".to_string();
        other.agent_key = Some("ignored".to_string());
        assert_eq!(other.runtime_api_key(), "plain");
    }

    #[test]
    fn extra_keys_roundtrip_through_json() {
        let mut c = PooledCredential::new("xai-oauth");
        c.extra
            .insert("custom_flag".to_string(), serde_json::Value::Bool(true));
        c.extra
            .insert("nested".to_string(), serde_json::json!({"a": 1}));
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v.get("custom_flag"), Some(&serde_json::Value::Bool(true)));
        // provider must NOT be serialized (skip)
        assert!(v.get("provider").is_none());

        let back: PooledCredential = serde_json::from_value(v).unwrap();
        assert_eq!(
            back.extra.get("custom_flag"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            back.extra.get("nested").and_then(|n| n.get("a")),
            Some(&serde_json::json!(1))
        );
    }
}
