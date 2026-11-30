//! WP-2.3 P2 — config-driven platform backend selection (native Rust vs Python bridge).
//!
//! The gateway can serve a chat platform either through the native Rust adapters in
//! `hermes-platforms` (telegram / discord / slack) or through the upstream Python adapter
//! loaded via the plugin bridge (`PluginRuntime`, kind `platform-adapter`). This module is
//! the single selection point:
//!
//! - explicit config key `{platform}.backend` = `"native"` | `"bridge"` wins over everything;
//! - without an explicit value, telegram / discord / slack default to **native** (unchanged
//!   behavior) and every other platform routes to the **bridge**.
//!
//! Key naming follows the upstream per-platform config sections (`telegram.enabled`,
//! `discord.bot_token`, ...), so `{platform}.backend` sits next to them.

use std::collections::HashMap;

/// Platforms with a native Rust implementation in `hermes-platforms`.
pub const NATIVE_PLATFORMS: &[&str] = &[
    "telegram",
    "discord",
    "slack",
    "matrix",
    "signal",
    "email",
    "whatsapp",
    "whatsapp_cloud",
    "teams",
    "google_chat",
    "irc",
    "line",
    "mattermost",
    "ntfy",
    "bluebubbles",
    "simplex",
];

/// The 28 upstream platform adapter directories (`plugins/platforms/*`). `homeassistant` is
/// the documented exception: its directory is empty upstream (moved to the plugin catalog in
/// Oct 2026) and has no `adapter.py`.
pub const UPSTREAM_PLATFORMS: &[&str] = &[
    "a2a",
    "bluebubbles",
    "buzz",
    "dingtalk",
    "discord",
    "email",
    "feishu",
    "google_chat",
    "homeassistant",
    "irc",
    "line",
    "matrix",
    "mattermost",
    "ntfy",
    "photon",
    "qqbot",
    "raft",
    "signal",
    "simplex",
    "slack",
    "sms",
    "teams",
    "telegram",
    "wecom",
    "weixin",
    "whatsapp",
    "whatsapp_cloud",
    "yuanbao",
];

/// Upstream platform dirs that ship a standard `adapter.py` (27 of 28 — `homeassistant` is the
/// documented exception).
pub const UPSTREAM_PLATFORMS_WITH_ADAPTER: &[&str] = &[
    "a2a",
    "bluebubbles",
    "buzz",
    "dingtalk",
    "discord",
    "email",
    "feishu",
    "google_chat",
    "irc",
    "line",
    "matrix",
    "mattermost",
    "ntfy",
    "photon",
    "qqbot",
    "raft",
    "signal",
    "simplex",
    "slack",
    "sms",
    "teams",
    "telegram",
    "wecom",
    "weixin",
    "whatsapp",
    "whatsapp_cloud",
    "yuanbao",
];

/// Which implementation serves a platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformBackend {
    /// Native Rust adapter from `hermes-platforms`.
    Native,
    /// Upstream Python adapter loaded through the plugin bridge.
    Bridge,
}

impl PlatformBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Bridge => "bridge",
        }
    }
}

/// Config key for the explicit per-platform override.
pub fn backend_key(platform: &str) -> String {
    format!("{}.backend", platform)
}

/// Selection rule (WP-2.3): an explicit `{platform}.backend` wins; otherwise
/// telegram/discord/slack default to native and every other platform routes to the bridge.
pub fn select_backend(configs: &HashMap<String, String>, platform: &str) -> PlatformBackend {
    if let Some(raw) = configs.get(&backend_key(platform)) {
        match raw.trim().to_lowercase().as_str() {
            "native" => return PlatformBackend::Native,
            "bridge" => return PlatformBackend::Bridge,
            _ => {} // unknown value: fall through to the default rule
        }
    }
    if NATIVE_PLATFORMS.contains(&platform) {
        PlatformBackend::Native
    } else {
        PlatformBackend::Bridge
    }
}

/// True when `platform` is one of the 28 upstream adapter dirs with a standard `adapter.py`.
pub fn has_upstream_adapter(platform: &str) -> bool {
    UPSTREAM_PLATFORMS_WITH_ADAPTER.contains(&platform)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn default_is_native_for_the_three_rust_platforms() {
        let empty = configs(&[]);
        for platform in NATIVE_PLATFORMS {
            assert_eq!(
                select_backend(&empty, platform),
                PlatformBackend::Native,
                "{platform}"
            );
        }
    }

    #[test]
    fn default_is_bridge_for_all_other_upstream_platforms() {
        let empty = configs(&[]);
        for platform in UPSTREAM_PLATFORMS_WITH_ADAPTER {
            if NATIVE_PLATFORMS.contains(platform) {
                continue;
            }
            assert_eq!(
                select_backend(&empty, platform),
                PlatformBackend::Bridge,
                "{platform}"
            );
        }
    }

    #[test]
    fn explicit_bridge_wins_over_native_default() {
        let cfg = configs(&[("telegram.backend", "bridge")]);
        assert_eq!(select_backend(&cfg, "telegram"), PlatformBackend::Bridge);
        // the other two stay native
        assert_eq!(select_backend(&cfg, "discord"), PlatformBackend::Native);
        assert_eq!(select_backend(&cfg, "slack"), PlatformBackend::Native);
    }

    #[test]
    fn explicit_native_wins_over_bridge_default() {
        let cfg = configs(&[("wecom.backend", "native")]);
        assert_eq!(select_backend(&cfg, "wecom"), PlatformBackend::Native);
    }

    #[test]
    fn unknown_backend_value_falls_back_to_the_default_rule() {
        let cfg = configs(&[("telegram.backend", "wasm")]);
        assert_eq!(select_backend(&cfg, "telegram"), PlatformBackend::Native);
        let cfg = configs(&[("wecom.backend", "")]);
        assert_eq!(select_backend(&cfg, "wecom"), PlatformBackend::Bridge);
    }

    #[test]
    fn upstream_adapter_inventory() {
        assert_eq!(
            UPSTREAM_PLATFORMS.len(),
            28,
            "upstream ships 28 platform dirs"
        );
        assert_eq!(
            UPSTREAM_PLATFORMS_WITH_ADAPTER.len(),
            27,
            "homeassistant has no adapter.py"
        );
        assert!(!has_upstream_adapter("homeassistant"));
        assert!(has_upstream_adapter("telegram"));
    }
}
