use hermes_state::{StateDb, SwappedDb};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

/// Phase 2.1: Kompressions-/Compaction-Engine (Token-Budgeting + LLM-Zusammenfassung)
pub mod compression;

/// Phase 2.6: Approval-Tiefe (Pattern-Klassifikation, Yolo-Mode, Approval-Wait via Event-Bus)
pub mod approval;
/// Paket 3: Guardrail-geschützte `@`-Kontext-Mentions (`@file:...`, `@git:status`, `@git:diff`)
pub mod context_mentions;
/// Autonome Langzeit-Ziele mit Budget & unabhängigem Verifier-Gate.
pub mod goals;
/// Batch-Runner, Trajectory-Export & Eval-Harness für Multi-Task-Läufe.
pub mod eval_batch;
/// 7-Säulen-Alignment- & Harness-Verifikationssystem (Identität, Sicherheit, Delegation, Recovery, Memory, Autonomie, Stabilität).
pub mod alignment;
/// A-15e: Dynamische Slash-Command-Registry (Builtins, Plugin-Discovery, Custom-Config, Native Plugin Commands).
pub mod command_registry;
/// A-15g: Native Rust Built-in Plugin Engines (`disk_cleanup` & `security_guidance`, cycle-free inside `hermes-agent`).
pub mod native_plugins;
/// A-16: Deterministischer Rainbow Hermes Test Controller & Evaluation Engine (6 Domänen, Reproduzierbarkeit, Trends).
pub mod test_controller;
/// Wave 2A: Long-Run Endurance & Soak Harness (multi-profile concurrency, fault injection, DB restart verification).
pub mod soak_harness;
/// RL-Umgebungen, ShareGPT-Trajektorien-Export & verlustsichere Kompression.
pub mod rl_env;
/// Phase 3: Platform-Sender-Registry für `send_message` / `react_to_message`.
pub mod platform_registry;
/// Paket 3: Provider-Health & Circuit-Breaker Cooldown für automatisches Fallback-Routing
pub mod provider_health;

/// Phase 2.5: MoA-Engine (Mixture of Agents — Parallel-Multi-Model-Queries + Aggregation)
mod moa;

/// Phase 2.7: Subagenten-Delegations-Supervisor & Session-Tracking
pub mod delegation;
pub use delegation::{
    clear_session_delegation, start_delegation_supervisor, take_session_delegations,
    track_session_delegation,
};

/// Graduated loop detection and automatic recovery steering for the ReAct turn loop.
pub mod loop_guard;
/// Stage-2 untrusted-data & prompt-injection shield (surgical quarantine + canary + output taint gate).
pub mod untrusted_shield;
/// Native Rust Llama Prompt Guard 2 (86M / 22M) neural classifier for external/untrusted tool returns.
pub mod prompt_guard;

mod attachments;
mod delegation_matrix;
mod memory_extract;
mod prompt;
mod shell_session;
pub use shell_session::set_session_shell_cwd;
mod skills_runtime;
mod tool_dispatch;
mod tool_schemas;
mod turn_loop;
mod turn_runtime;

#[cfg(test)]
mod tests;

pub use attachments::{clean_generated_session_title, extract_think_blocks, record_tool_outcome};
pub use turn_loop::is_external_protocol_or_platform_session;
pub use delegation_matrix::{
    DelegationMatrixRule, default_delegation_matrix_rules, effective_delegation_matrix,
    infer_toolset_from_role, load_profile_delegation_overrides, parse_delegation_matrix,
    resolve_delegation_matrix_rule,
};
pub use memory_extract::{parse_memory_extraction_json, score_memory_candidate};
pub use prompt::{
    default_soul_for_os, filter_markdown_for_os, format_runtime_os_block,
    inject_hermes_tools_into_prompt, resolve_personality_instruction, safe_tail_lines_preview,
};
pub use skills_runtime::{
    RecordedSkillFrame, ResolvedSkillBundle, SkillLearnDraft, SkillMetadata, SkillPreloadMatch,
    SkillPreloadPlan, build_screen_learn_messages, clean_extracted_skill_markdown,
    collect_already_loaded_skills, extract_skill_description, extract_skill_from_recording,
    find_existing_skill_dir, format_active_skills_prompt, format_skill_bundle_markdown,
    infer_skill_group_from_path, normalize_skill_group_path, normalize_skill_kind,
    parse_skill_metadata, primary_skills_dir, resolve_active_skills,
    resolve_active_skills_from_roots, resolve_active_skills_with_paths,
    resolve_active_skills_with_paths_from_roots, resolve_skill_bundle_with_includes,
    select_and_preload_skills_for_turn, upsert_skill_frontmatter, validate_recorded_frames,
};
pub use tool_dispatch::{
    PermissionBlockKind, classify_permission_block, closest_tool_names, execute_tool_guarded,
    format_permission_feedback_directive, is_known_tool_name, is_tool_error_output,
    is_tool_failure, requires_elevated_manual_floor, requires_windows_os_shell_manual_floor,
    run_native_plugin_post_hooks, tool_batch_signature, validate_windows_unsafe_path,
};
pub use tool_schemas::infer_session_platform;
pub use untrusted_shield::{
    STAGE2_OUTPUT_REDACTED, STAGE2_QUARANTINE_PLACEHOLDER, TurnTaintTracker, UntrustedScanResult,
    inspect_untrusted_text, is_untrusted_data_tool, scrub_session_inbox_envelopes_in_prompt,
};
pub use prompt::sanitize_memory_prompt_block;
pub use prompt_guard::{
    DEFAULT_PROMPT_GUARD_THRESHOLD, PromptGuardAction, PromptGuardDownloadResult, PromptGuardEngine,
    PromptGuardMode, PromptGuardRuntimeConfig, PromptGuardScanReport, PromptGuardStatusReport,
    PromptGuardVariant, UntrustedSourceKind, download_prompt_guard_model, prompt_guard_status,
    scan_untrusted_tool_output, should_scan_tool_return,
};
pub use turn_loop::{
    build_parallel_task_failure, repair_dangling_tool_calls_in_api_messages,
    sanitize_final_response_text, sanitize_oob_envelope_text,
};
pub use turn_runtime::{
    AgentEventListenerGuard, CLARIFY_TIMEOUT_SECS, McpBoxFuture, McpCallToolFn, McpListToolsFn,
    McpToolBridge, SteerPayload, TurnHandle, answer_clarify, call_bridged_mcp_tool,
    cancel_clarify, compress_session_manual, emit_agent_event, is_turn_active,
    list_bridged_mcp_tools, oneshot_completion, pause_turn, pending_clarifies,
    register_agent_event_listener, register_turn, request_abort, resume_turn,
    set_agent_event_hook, set_clarify_event_hook, set_mcp_tool_bridge, steer_turn,
    steer_turn_with_options, take_session_bg_jobs, unregister_turn,
};
pub(crate) use turn_runtime::clarify_lock;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolCallRecord {
    pub name: String,
    pub input: String,
    pub output: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TurnOutput {
    pub response: String,
    pub reasoning: Option<String>,
    pub tool_calls: Vec<ToolCallRecord>,
    /// Phase 2.4: true wenn der Turn per Stop-Anfrage abgebrochen wurde (Teil-Ergebnis).
    #[serde(default)]
    pub aborted: bool,
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    /// Prompt-Token-Belegung des letzten Modell-Aufrufs (aktuelle Kontextfenster-Belegung).
    #[serde(default)]
    pub last_prompt_tokens: u64,
    #[serde(default)]
    pub api_calls: u32,
    #[serde(default)]
    pub tps: Option<f64>,
    #[serde(default)]
    pub duration_secs: Option<f64>,
    /// v0.6.3 (UI-1): SQLite row ID der finalen Assistant-Nachricht für sofortiges Nachrichten-Forking ohne Reload.
    #[serde(default)]
    pub assistant_message_id: Option<i64>,
}

impl std::ops::Deref for TurnOutput {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.response
    }
}

impl std::fmt::Display for TurnOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.response)
    }
}


pub struct AgentLoop {
    /// WP-4.5: Swappable DB-Handle — Hot-Swap des aktiven Profils bleibt für Turns wirksam
    /// (sonst schreiben Messages in die alte Profil-DB → FK-Violation).
    pub db: SwappedDb,
}

/// Per-run tool selection result (M-07 toggles + WP-1.1 set gating).
#[derive(Debug)]
pub struct RunToolSelection {
    /// Final tool schemas for the run (toggles ∩ optional Upstream-Toolset membership).
    pub tools: Vec<Value>,
    /// M-07 toggle filter — tool names passing the `toolset.*` toggles. Reused by the
    /// execution guard (`execute_tool_guarded`) so its behavior is unchanged; WP-1.1 set
    /// membership acts strictly on top of this, never replacing it.
    pub allowed_tools: std::collections::HashSet<String>,
}


impl AgentLoop {
    /// Führt ein einzelnes Werkzeug direkt durch die vollständigen Guardrails & Approval-Gates aus
    /// (genutzt vom nativen MCP-Server-Modus `hermes mcp serve`).
    pub async fn execute_single_tool(
        &self,
        session_id: &str,
        tool_name: &str,
        args: &Value,
        allowed_tools: &std::collections::HashSet<String>,
        approval_mode: &str,
    ) -> (String, String) {
        let db = self.db.current();
        let configs = db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let max_bytes = configs
            .get("tool_output.max_bytes")
            .or_else(|| configs.get("terminal.max_output_bytes"))
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(65_536);
        let yolo = configs
            .get("security.yolo_mode")
            .or_else(|| configs.get("security.yolo"))
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
        let timeout_secs = configs
            .get("security.approval_timeout")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(approval::APPROVAL_TIMEOUT_SECS);
        let args_str = args.to_string();
        let _ = db.ensure_session(session_id, "mcp", None);
        tool_dispatch::execute_tool_guarded(
            tool_name,
            &args_str,
            allowed_tools,
            max_bytes,
            approval_mode,
            &db,
            session_id,
            yolo,
            timeout_secs,
            &guardrails,
        )
        .await
    }

    /// Löst `max_tokens` aus den Einstellungen auf:
    /// - Standardmäßig (`agent.max_tokens_sync_context != "false"`) gilt `max_tokens = Kontextlänge`
    ///   (`compression.context_length` -> `model_context_length` -> `agent.ctx`).
    /// - Wenn die Kopplung deaktiviert wurde (`agent.max_tokens_sync_context == "false"`), hat der
    ///   manuell gesetzte Parameter `agent.max_tokens` Vorrang.
    pub fn resolve_max_tokens(configs: &std::collections::HashMap<String, String>) -> u32 {
        let ctx_opt = configs
            .get("compression.context_length")
            .or_else(|| configs.get("model_context_length"))
            .or_else(|| configs.get("agent.ctx"))
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&n| n >= 256);
        let explicit_max = configs
            .get("agent.max_tokens")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&n| n >= 256);
        let sync_with_ctx = configs
            .get("agent.max_tokens_sync_context")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);

        if sync_with_ctx {
            ctx_opt.or(explicit_max).unwrap_or(32768)
        } else {
            explicit_max.or(ctx_opt).unwrap_or(32768)
        }
    }

    pub fn new(db: Arc<StateDb>) -> Self {
        Self::from_swapped(SwappedDb::new(db))
    }

    /// WP-4.5: Konstruktor mit swappablem Handle (Hot-Swap-fähig).
    pub fn from_swapped(db: SwappedDb) -> Self {
        let cur_db = db.current();
        if let Ok(patterns) = cur_db.list_approved_patterns(None) {
            let pairs: Vec<(String, String)> = patterns
                .into_iter()
                .map(|p| (p.session_id, p.pattern_key))
                .collect();
            hermes_state::sync_scope_profile_db(cur_db, || {
                approval::hydrate_patterns(&pairs);
            });
        }

        Self { db }
    }

    /// Prüft, ob ein Shell-Befehl nur lesend/inspizierend ist (Fork-Patch #4 Guardrails)
    pub fn is_read_only_shell_command(&self, cmd: &str) -> bool {
        Self::check_read_only(cmd)
    }

    /// Statische Version der Read-Only-Prüfung (M-07: für das Tool-Gating in `execute_tool`)
    pub fn check_read_only(cmd: &str) -> bool {
        static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let re = RE.get_or_init(|| {
            Regex::new(
                r"(?i)^\s*(git\s+(status|diff|log|branch|show)|ls|dir|cat|head|tail|type|grep|findstr|pwd|cd|echo)\b",
            )
            .unwrap()
        });
        if cmd.contains(['\n', '\r', '\0', '>', '<', ';', '|', '&', '`', '*', '?', '[', '%', '$'])
        {
            return false;
        }
        if !re.is_match(cmd) {
            return false;
        }
        let tokens: Vec<&str> = cmd.split_whitespace().collect();
        if tokens.first().is_some_and(|t| t.eq_ignore_ascii_case("git")) {
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if sub == "branch" {
                for arg in tokens.iter().skip(2) {
                    let a = arg.to_ascii_lowercase();
                    let safe_flag = matches!(
                        a.as_str(),
                        "-a" | "--all"
                            | "-r"
                            | "--remotes"
                            | "-v"
                            | "-vv"
                            | "--verbose"
                            | "--list"
                            | "--show-current"
                            | "--merged"
                            | "--no-merged"
                            | "--contains"
                            | "--no-contains"
                            | "--points-at"
                            | "--color"
                            | "--no-color"
                            | "--abbrev"
                            | "--no-abbrev"
                            | "-q"
                            | "--quiet"
                    ) || a.starts_with("--sort=")
                        || a.starts_with("--format=")
                        || a.starts_with("--color=")
                        || a.starts_with("--abbrev=");
                    if !safe_flag {
                        return false;
                    }
                }
            } else if matches!(sub.as_str(), "diff" | "log" | "show" | "status") {
                for arg in tokens.iter().skip(2) {
                    let a = arg.to_ascii_lowercase();
                    if a == "--output"
                        || a.starts_with("--output=")
                        || a.starts_with("-o")
                        || a == "--orderfile"
                        || a.starts_with("--orderfile=")
                        || a == "--ext-diff"
                        || a == "--textconv"
                    {
                        return false;
                    }
                }
            }
        } else if tokens.first().is_some_and(|t| t.eq_ignore_ascii_case("grep")) {
            let mut prev_dir_flag = false;
            for arg in tokens.iter().skip(1) {
                let a = arg.to_ascii_lowercase();
                if prev_dir_flag {
                    if a == "recurse" {
                        return false;
                    }
                    prev_dir_flag = false;
                    continue;
                }
                if a == "-d" || a == "--directories" {
                    prev_dir_flag = true;
                    continue;
                }
                if a == "--recursive"
                    || a == "--dereference-recursive"
                    || a.starts_with("--directories=recurse")
                {
                    return false;
                }
                if arg.starts_with('-')
                    && !arg.starts_with("--")
                    && arg.len() > 1
                    && arg[1..].chars().any(|c| c == 'r' || c == 'R')
                {
                    return false;
                }
            }
        } else if tokens.first().is_some_and(|t| t.eq_ignore_ascii_case("findstr")) {
            for arg in tokens.iter().skip(1) {
                if arg.starts_with('/') || arg.starts_with('-') {
                    let flag_part = arg[1..].split(':').next().unwrap_or("");
                    let lower = flag_part.to_ascii_lowercase();
                    if lower.contains('s') || lower.contains('f') || lower.contains('g') {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// H-01: Byte-Slice an sicherer UTF-8-Grenze (verhindert Panics bei Multi-Byte-Zeichen).
    pub(crate) fn safe_preview(s: &str, max_bytes: usize) -> &str {
        if s.len() <= max_bytes {
            return s;
        }
        let mut i = max_bytes;
        while i > 0 && !s.is_char_boundary(i) {
            i -= 1;
        }
        &s[..i]
    }


    /// Phase 2.2: Löst Base-URL + API-Key für einen Provider-Namen aus der Config auf.
    pub fn resolve_provider_endpoint(
        configs: &std::collections::HashMap<String, String>,
        provider_name: &str,
    ) -> (String, Option<String>) {
        match provider_name {
            "openrouter" => (
                "https://openrouter.ai/api/v1".to_string(),
                configs
                    .get("OPENROUTER_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "deepseek" => (
                "https://api.deepseek.com/v1".to_string(),
                configs
                    .get("DEEPSEEK_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "anthropic" => (
                "https://api.anthropic.com/v1".to_string(),
                configs
                    .get("ANTHROPIC_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "openai" => (
                "https://api.openai.com/v1".to_string(),
                configs
                    .get("OPENAI_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "gemini" => (
                "https://generativelanguage.googleapis.com/v1beta/openai".to_string(),
                configs
                    .get("GEMINI_API_KEY")
                    .or_else(|| configs.get("GOOGLE_API_KEY"))
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "groq" => (
                "https://api.groq.com/openai/v1".to_string(),
                configs
                    .get("GROQ_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "mistral" => (
                "https://api.mistral.ai/v1".to_string(),
                configs
                    .get("MISTRAL_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "together" => (
                "https://api.together.xyz/v1".to_string(),
                configs
                    .get("TOGETHER_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "xai" => (
                "https://api.x.ai/v1".to_string(),
                configs
                    .get("XAI_API_KEY")
                    .or_else(|| configs.get("CUSTOM_API_KEY"))
                    .cloned(),
            ),
            "ollama" => (
                configs
                    .get("OLLAMA_BASE_URL")
                    .cloned()
                    .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string()),
                None,
            ),
            "vllm" => ("http://127.0.0.1:8000/v1".to_string(), None),
            // WP-3.3: Named custom endpoint from the CRUD store (`providers.<id>.*`).
            // Additive branch — only fires when such a config key exists (G1).
            "nous" => {
                let pool_token = hermes_auth::load_pool("nous")
                    .ok()
                    .and_then(|pool| {
                        pool.current()
                            .or_else(|| pool.entries().first())
                            .map(|c| c.runtime_api_key().to_string())
                    })
                    .filter(|s| !s.trim().is_empty());
                let (default_url, cfg_key) =
                    hermes_providers::resolve_provider_defaults(configs, "nous")
                        .unwrap_or_else(|| {
                            ("https://inference-api.nousresearch.com/v1".to_string(), None)
                        });
                (default_url, pool_token.or(cfg_key))
            }
            _ if let Some((base, key)) = Self::resolve_custom_endpoint(configs, provider_name) => {
                (base, key)
            }
            _ if let Some((base, key)) =
                hermes_providers::resolve_provider_defaults(configs, provider_name)
                    .filter(|(url, _)| !url.trim().is_empty()) =>
            {
                (base, key)
            }
            _ => (
                // LM Studio / Local fallback
                configs
                    .get("LMSTUDIO_BASE_URL")
                    .cloned()
                    .unwrap_or_else(|| "http://127.0.0.1:1234/v1".to_string()),
                configs
                    .get("CUSTOM_API_KEY")
                    .or_else(|| configs.get("OPENAI_API_KEY"))
                    .cloned(),
            ),
        }
    }

    /// Resolves primary `(provider_name, base_url, api_key)` from DB configs, applying any
    /// non-empty `custom.endpoint.url` override consistently across `run_turn` and `oneshot_completion`.
    pub fn resolve_primary_endpoint(
        configs: &std::collections::HashMap<String, String>,
    ) -> (String, String, Option<String>) {
        let provider_name = configs
            .get("model.provider")
            .cloned()
            .unwrap_or_else(|| "lmstudio".to_string())
            .to_lowercase();
        let (default_url, resolved_key) = Self::resolve_provider_endpoint(configs, &provider_name);
        let base_url = configs
            .get("custom.endpoint.url")
            .filter(|u| !u.trim().is_empty())
            .cloned()
            .unwrap_or(default_url);
        let api_key = resolved_key.filter(|k| !k.trim().is_empty());
        (provider_name, base_url, api_key)
    }

    /// Resolves the first positive integer timeout across priority-ordered config keys.
    pub fn resolve_timeout_secs(
        configs: &std::collections::HashMap<String, String>,
        keys: &[&str],
        default_secs: u64,
    ) -> u64 {
        keys.iter()
            .find_map(|k| {
                configs
                    .get(*k)
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|n| *n > 0)
            })
            .unwrap_or(default_secs)
    }

    /// WP-3.3: Löst einen benannten Custom-Endpoint aus `providers.<id>.*` auf (Base-URL + API-Key).
    /// Der Provider-Name wird case-insensitiv gegen die gespeicherten Keys verglichen
    /// (`model.provider` wird vor dem Aufruf lowercased; hand-written keys behalten ihre Case).
    pub(crate) fn resolve_custom_endpoint(
        configs: &std::collections::HashMap<String, String>,
        provider_name: &str,
    ) -> Option<(String, Option<String>)> {
        const PREFIX: &str = "providers.";
        let mut base_url: Option<String> = None;
        let mut key_env: Option<String> = None;
        let mut api_key: Option<String> = None;
        for (key, value) in configs {
            if !key.starts_with(PREFIX) {
                continue;
            }
            let rest = &key[PREFIX.len()..];
            let Some((id, field)) = rest.split_once('.') else {
                continue;
            };
            if id.is_empty() || !id.eq_ignore_ascii_case(provider_name) {
                continue;
            }
            match field {
                "base_url" => base_url = Some(value.trim().to_string()),
                "key_env" => key_env = Some(value.trim().to_string()),
                "api_key" => api_key = Some(value.clone()), // legacy hand-written entries
                _ => {}
            }
        }
        let base_url = base_url.filter(|b| !b.is_empty())?;
        // The key_env slot wins (the CRUD store's indirection); a plaintext field is the fallback.
        let resolved_key = key_env
            .and_then(|env| configs.get(&env).cloned())
            .or(api_key)
            .filter(|k| !k.trim().is_empty());
        Some((base_url, resolved_key))
    }

}
