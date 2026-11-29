//! WP-1.2: Context-engine interface — Rust port of upstream `agent/context_engine.py` (the
//! `ContextEngine` ABC) plus the discovery/registration seam from
//! `plugins/context_engine/__init__.py`.
//!
//! Upstream, a context engine decides when/how conversation context is compacted near the token
//! limit, tracks usage, and may expose tools. The built-in ContextCompressor is the default;
//! `context.engine` in config selects an engine plugin. This port keeps the interface SMALL on
//! purpose (per the WP-1.2 brief): the lifecycle hooks that later WPs will wire into the agent
//! loop, a no-op default engine, and a registration point so real engines can be plugged in.
//!
//! Placement: `hermes-tools` (not `hermes-agent`) so future engine implementations do not need
//! to depend on the agent crate; the agent consumes the registry through this module.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use serde_json::{Value, json};

/// Upstream `ContextEngine` ABC — the contract every context engine implements.
///
/// Lifecycle (upstream): on_session_start() → per API response update_from_response() → per turn
/// should_compress()/compress() → on_session_end() at real session boundaries only (CLI exit,
/// /reset, gateway expiry), never per-turn.
pub trait ContextEngine: Send + Sync {
    /// Short identifier (e.g. 'compressor', 'lcm').
    fn name(&self) -> &str;

    /// Update tracked token usage after every LLM call. `usage` carries at least
    /// prompt_tokens / completion_tokens / total_tokens.
    fn update_from_response(&mut self, _usage: &Value);

    /// Return true if compaction should fire this turn.
    fn should_compress(&self, _prompt_tokens: Option<i64>) -> bool;

    /// Compact `messages` into a valid OpenAI-format list that fits the budget.
    /// `focus_topic` comes from manual `/compress <focus>`; `force` bypasses an engine-owned
    /// cooldown; `memory_context` is provider text for the handoff prompt.
    fn compress(
        &mut self,
        messages: Vec<Value>,
        _current_tokens: Option<i64>,
        _focus_topic: Option<&str>,
        _force: bool,
        _memory_context: &str,
    ) -> Vec<Value>;

    /// `(should_compress, reason)` — engines with block reasons (cooldowns, anti-thrashing)
    /// override this so callers can warn instead of silently skipping.
    fn should_compress_info(&self, prompt_tokens: Option<i64>) -> (bool, Option<String>) {
        (self.should_compress(prompt_tokens), None)
    }

    /// Session begins: load persisted state.
    fn on_session_start(&mut self, _session_id: &str) {}

    /// Real session boundary (CLI exit, /reset, gateway expiry) — never per-turn.
    fn on_session_end(&mut self, _session_id: &str, _messages: &[Value]) {}

    /// /new or /reset: reset per-session state (counters and token tracking).
    fn on_session_reset(&mut self) {}

    /// Status dict with the standard fields the agent loop expects.
    fn get_status(&self) -> Value {
        json!({
            "last_prompt_tokens": 0,
            "threshold_tokens": 0,
            "context_length": 0,
            "usage_percent": 0,
            "compression_count": 0,
        })
    }

    /// Tool schemas this engine exposes to the agent (default: none).
    fn get_tool_schemas(&self) -> Vec<Value> {
        vec![]
    }

    /// Handle a call to one of this engine's tools; must return a JSON string.
    fn handle_tool_call(&mut self, name: &str, _args: &Value) -> String {
        json!({ "error": format!("Unknown context engine tool: {name}") }).to_string()
    }
}

/// Default no-op engine (upstream default is the built-in ContextCompressor; this port has no
/// compressor yet — WP-2.x. The no-op keeps every lifecycle call safe and byte-identical).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopContextEngine;

impl ContextEngine for NoopContextEngine {
    fn name(&self) -> &str {
        "noop"
    }

    fn update_from_response(&mut self, _usage: &Value) {}

    fn should_compress(&self, _prompt_tokens: Option<i64>) -> bool {
        false
    }

    /// No-op compaction: the message list passes through unchanged.
    fn compress(
        &mut self,
        messages: Vec<Value>,
        _current_tokens: Option<i64>,
        _focus_topic: Option<&str>,
        _force: bool,
        _memory_context: &str,
    ) -> Vec<Value> {
        messages
    }
}

/// Registry of context engines with the active-engine pointer (upstream `context.engine` config
/// key + plugin discovery). Later WPs register real engines here; the agent loop dispatches to
/// [`ContextEngineRegistry::with_active`].
pub struct ContextEngineRegistry {
    engines: Mutex<HashMap<String, Box<dyn ContextEngine>>>,
    active: Mutex<String>,
}

impl Default for ContextEngineRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextEngineRegistry {
    /// A registry with the no-op engine registered and active (upstream's "one is always active").
    pub fn new() -> Self {
        let mut engines: HashMap<String, Box<dyn ContextEngine>> = HashMap::new();
        engines.insert("noop".to_string(), Box::<NoopContextEngine>::default());
        Self {
            engines: Mutex::new(engines),
            active: Mutex::new("noop".to_string()),
        }
    }

    /// Register (or replace) an engine by name. The registration point for later WPs.
    pub fn register(&self, name: &str, engine: Box<dyn ContextEngine>) {
        self.engines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), engine);
    }

    /// Set the active engine; false when the name is not registered.
    pub fn set_active(&self, name: &str) -> bool {
        let engines = self.engines.lock().unwrap_or_else(|e| e.into_inner());
        if engines.contains_key(name) {
            *self.active.lock().unwrap_or_else(|e| e.into_inner()) = name.to_string();
            true
        } else {
            false
        }
    }

    /// The active engine's name.
    pub fn active_name(&self) -> String {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Names of all registered engines (sorted for stable output).
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .engines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    /// Dispatch a closure to the ACTIVE engine (the seam later WPs call from the agent loop).
    pub fn with_active<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&mut dyn ContextEngine) -> R,
    {
        let name = self.active_name();
        let mut engines = self.engines.lock().unwrap_or_else(|e| e.into_inner());
        let engine = engines.get_mut(&name)?;
        Some(f(engine.as_mut()))
    }
}

/// Process-wide registration point (upstream: bundled + user plugin discovery feeding one active
/// engine). Later WPs call [`ContextEngineRegistry::register`] / `set_active` on this instance.
pub static CONTEXT_ENGINES: LazyLock<ContextEngineRegistry> =
    LazyLock::new(ContextEngineRegistry::new);

#[cfg(test)]
mod tests {
    use super::*;

    /// A test engine that compresses to a single marker message (proves dispatch reaches it).
    struct MarkerEngine;

    impl ContextEngine for MarkerEngine {
        fn name(&self) -> &str {
            "marker"
        }

        fn update_from_response(&mut self, _usage: &Value) {}

        fn should_compress(&self, prompt_tokens: Option<i64>) -> bool {
            prompt_tokens.unwrap_or(0) > 100
        }

        fn compress(
            &mut self,
            _messages: Vec<Value>,
            _current_tokens: Option<i64>,
            focus_topic: Option<&str>,
            force: bool,
            memory_context: &str,
        ) -> Vec<Value> {
            vec![json!({
                "role": "user",
                "content": format!(
                    "[MARKER compressed={} topic={:?} memory_len={}]",
                    force, focus_topic, memory_context.len()
                ),
            })]
        }

        fn get_status(&self) -> Value {
            json!({ "engine": "marker" })
        }
    }

    /// Default engine is a no-op: compress passes messages through, should_compress stays false.
    #[test]
    fn context_engine_default_noop_behavior() {
        let registry = ContextEngineRegistry::new();
        assert_eq!(registry.active_name(), "noop");
        assert_eq!(registry.names(), vec!["noop".to_string()]);

        let messages: Vec<Value> = (0..3)
            .map(|i| json!({ "role": "user", "content": format!("m{i}") }))
            .collect();
        let out = registry
            .with_active(|engine| {
                assert_eq!(engine.name(), "noop");
                engine.compress(messages.clone(), Some(999_999), None, true, "")
            })
            .expect("active engine must exist");
        assert_eq!(
            out, messages,
            "no-op compress must pass the list through unchanged"
        );

        let (should, reason) = registry
            .with_active(|e| e.should_compress_info(Some(999_999)))
            .unwrap();
        assert!(!should && reason.is_none());
    }

    /// Registering a second engine and switching to it changes dispatch (the seam works).
    #[test]
    fn context_engine_registration_changes_dispatch() {
        let registry = ContextEngineRegistry::new();
        // Before registration the name is unknown:
        assert!(!registry.set_active("marker"));

        registry.register("marker", Box::new(MarkerEngine));
        assert!(registry.set_active("marker"));
        assert_eq!(
            registry.names(),
            vec!["marker".to_string(), "noop".to_string()]
        );

        // Dispatch now reaches the marker engine:
        let out = registry
            .with_active(|engine| {
                assert_eq!(engine.name(), "marker");
                engine.compress(
                    vec![json!({ "role": "user", "content": "x" })],
                    None,
                    Some("focus"),
                    true,
                    "mem",
                )
            })
            .expect("active engine must exist");
        let content = out[0]["content"].as_str().unwrap();
        assert!(
            content.starts_with("[MARKER compressed=true topic=Some(\"focus\") memory_len=3]"),
            "{content}"
        );

        // should_compress_info reflects the registered engine:
        let (should, _) = registry
            .with_active(|e| e.should_compress_info(Some(101)))
            .unwrap();
        assert!(should);

        // Switching back restores the no-op behavior.
        assert!(registry.set_active("noop"));
        let out = registry
            .with_active(|engine| {
                engine.compress(
                    vec![json!({ "role": "user", "content": "x" })],
                    None,
                    None,
                    false,
                    "",
                )
            })
            .unwrap();
        assert_eq!(out[0]["content"], "x");
    }

    /// The process-wide registration point starts with the no-op engine active.
    #[test]
    fn context_engine_global_registry_has_default() {
        assert_eq!(CONTEXT_ENGINES.active_name(), "noop");
        let status = CONTEXT_ENGINES
            .with_active(|e| e.get_status())
            .expect("default engine");
        assert_eq!(status["compression_count"], 0);
    }
}
