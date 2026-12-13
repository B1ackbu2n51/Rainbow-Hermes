//! WP-1.1: Upstream-Toolsets — verbatim port of the static `TOOLSETS` registry from
//! upstream `toolsets.py` (509 lines, read-only reference).
//!
//! Scope of this module (WP-1.1):
//! - All 59 static toolset definitions with EXACT names, exact tool-name strings and
//!   descriptions (`TOOLSETS`, built once into a [`LazyLock`] registry — see
//!   [`ToolsetRegistry`]).
//! - Recursive include resolution with visited-set cycle protection
//!   ([`resolve_toolset`], mirroring upstream `resolve_toolset`).
//! - All static sets with description + resolved tool list ([`get_all_toolsets`]).
//! - Configured-toolset lookup for per-run gating (`toolset` config key, env override
//!   [`TOOLSET_ENV_VAR`]) and the fork→upstream tool-name mapping used by hermes-agent.
//!
//! Deliberately NOT ported here (documented stubs for WP-2.x): the live tool registry,
//! plugin/MCP toolset registration, aliases, `bundle_non_core_tools`, memoization and
//! profile scoping from upstream lines 252–430. The Rust port has no tool registry yet;
//! [`resolve_toolset`] therefore resolves the static view only and returns an error for
//! unknown names (upstream would fall back to plugin bundles / `[]`).
//!
//! Deviations from upstream, documented:
//! - Upstream sorts the final resolved list (`sorted(tools)`); per the WP-1.1 spec this
//!   port dedupes while PRESERVING first-seen encounter order (own tools first, then
//!   includes in declaration order). Membership semantics are identical either way.
//! - Unknown names yield `Err` instead of upstream's silent `[]`/plugin fallback.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use anyhow::Result;

/// Shared core tool list for CLI and all messaging platform bundles (upstream
/// `_HERMES_CORE_TOOLS`, verbatim — 41 tools).
pub const HERMES_CORE_TOOLS: &[&str] = &[
    "web_search",
    "web_extract",
    "terminal",
    "process_manage",
    "read_file",
    "write_file",
    "patch",
    "search_files",
    "vision_analyze",
    "image_generate",
    "skills_list",
    "skill_view",
    "skill_manage",
    // THE browser: Python over CDP (browser-harness)
    "browser_exec",
    "browser_cdp",
    "browser_dialog",
    // Rides with the browser; deferred by default (tools.tool_search.defer)
    "browser_vault",
    "text_to_speech",
    "todo_list",
    "memory",
    "session_search",
    "clarify",
    "execute_code",
    "delegate_task",
    "cronjob_manage",
    "kanban_show",
    "kanban_list",
    "kanban_complete",
    "kanban_block",
    "kanban_request_review",
    "kanban_request_changes",
    "kanban_heartbeat",
    "kanban_comment",
    "kanban_create",
    "kanban_link",
    "kanban_unblock",
    "kanban_attach",
    "kanban_attach_url",
    "kanban_attachments",
    "computer_use",
    // Service-gated connector account status and authorization links.
    "manage_connections",
];

/// Webhook payloads are untrusted third-party content: no file/system execution
/// (upstream `_HERMES_WEBHOOK_SAFE_TOOLS`).
pub const WEBHOOK_SAFE_TOOLS: &[&str] = &["web_search", "web_extract", "vision_analyze", "clarify"];

/// Upstream `_FEISHU_TOOLS`.
pub const FEISHU_TOOLS: &[&str] = &[
    "feishu_doc_read",
    "feishu_drive_list_comments",
    "feishu_drive_list_comment_replies",
    "feishu_drive_reply_comment",
    "feishu_drive_add_comment",
];

/// Upstream `_YUANBAO_TOOLS`.
pub const YUANBAO_TOOLS: &[&str] = &[
    "yb_query_group_info",
    "yb_query_group_members",
    "yb_send_dm",
    "yb_search_sticker",
    "yb_send_sticker",
];

/// One `TOOLSETS` entry (upstream `_ts(...)`; extra keys such as `posture` pass through).
#[derive(Debug, Clone)]
pub struct ToolsetSpec {
    pub description: String,
    /// Direct tools (exact upstream tool names).
    pub tools: Vec<String>,
    /// Referenced toolsets, resolved recursively.
    pub includes: Vec<String>,
    /// Upstream extra key `module` (only `hermes-yuanbao` carries one) — preserved for fidelity.
    pub module: Option<String>,
    /// Session platforms this set exists for (`onboarding`, `catalog` → "desktop");
    /// non-empty = platform-gated, excluded from the `"all"`/`"*"` span (upstream parity).
    pub platforms: Vec<String>,
    /// Upstream extra key `posture=True` (only `coding`) — preserved for fidelity.
    pub posture: bool,
}

/// The static registry: all 59 upstream toolset definitions plus their insertion order.
/// Built once (`LazyLock`) because several entries derive from computed lists
/// (`_CODING_TOOLS`, browser/kanban filters, `_bundle` = core + extras).
pub struct ToolsetRegistry {
    map: HashMap<String, ToolsetSpec>,
    /// Upstream dict insertion order (stable for CLI output and tests).
    order: Vec<&'static str>,
}

impl ToolsetRegistry {
    pub fn get(&self, name: &str) -> Option<&ToolsetSpec> {
        self.map.get(name)
    }

    /// All set names in upstream insertion order.
    pub fn names_in_order(&self) -> &[&'static str] {
        &self.order
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// All static toolsets (upstream `TOOLSETS`), built once.
pub static TOOLSETS: LazyLock<ToolsetRegistry> = LazyLock::new(build_registry);

// ── Builder helpers mirroring upstream `_ts` / `_bundle` / `_core_without` ────────────────

fn to_vec(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// Upstream `_ts(description, tools=(), includes=())`.
fn ts(description: &str, tools: Vec<String>, includes: &[&str]) -> ToolsetSpec {
    ToolsetSpec {
        description: description.to_string(),
        tools,
        includes: to_vec(includes),
        module: None,
        platforms: vec![],
        posture: false,
    }
}

/// Fork-specific core tools folded into interactive CLI & messaging bundles (without mutating
/// the 41-entry upstream `HERMES_CORE_TOOLS` constant or the 4-entry `file` set).
const BUNDLE_FORK_EXTRAS: &[&str] = &["git_status", "fs_list", "send_message", "kanban_schedule"];

/// Upstream `_bundle(description, extras=())`: the shared core tools plus fork & platform extras.
fn bundle(description: &str, extras: &[&str]) -> ToolsetSpec {
    let mut tools = to_vec(HERMES_CORE_TOOLS);
    for e in BUNDLE_FORK_EXTRAS {
        push_unique(&mut tools, e);
    }
    for e in extras {
        push_unique(&mut tools, e);
    }
    ts(description, tools, &[])
}

/// Upstream `_core_without(*excluded, kanban=True)`: core minus excluded (and, unless
/// `keep_kanban`, every `kanban_*` tool); order preserved.
fn core_without(excluded: &[&str], keep_kanban: bool) -> Vec<String> {
    HERMES_CORE_TOOLS
        .iter()
        .map(|s| s.to_string())
        .filter(|t| !excluded.contains(&t.as_str()))
        .filter(|t| keep_kanban || !t.starts_with("kanban_"))
        .collect()
}

/// Upstream `_CODING_TOOLS`: coding posture — drops messaging, tts, image_gen, cron,
/// kanban and computer-use.
static CODING_TOOLS: LazyLock<Vec<String>> = LazyLock::new(|| {
    core_without(
        &[
            "image_generate",
            "text_to_speech",
            "cronjob_manage",
            "computer_use",
        ],
        false,
    )
});

fn build_registry() -> ToolsetRegistry {
    let browser_tools: Vec<String> = HERMES_CORE_TOOLS
        .iter()
        .filter(|t| t.starts_with("browser_"))
        .map(|s| s.to_string())
        .collect();
    let mut kanban_tools: Vec<String> = HERMES_CORE_TOOLS
        .iter()
        .filter(|t| t.starts_with("kanban_"))
        .map(|s| s.to_string())
        .collect();
    // Upstream's live registry registers `kanban_schedule` under toolset="kanban"
    // even though its static _HERMES_CORE_TOOLS list omits it (tools/kanban_tools.py).
    // The fork has no live registry, so the static set includes it for membership parity.
    kanban_tools.push("kanban_schedule".to_string());

    // (name, spec) pairs in upstream dict insertion order.
    let mut entries: Vec<(&'static str, ToolsetSpec)> = vec![
        // Basic toolsets - individual tool categories
        (
            "web",
            ts(
                "Web research and content extraction tools",
                to_vec(&["web_search", "web_extract"]),
                &[],
            ),
        ),
        (
            "search",
            ts(
                "Web search only (no content extraction/scraping)",
                to_vec(&["web_search"]),
                &[],
            ),
        ),
        (
            "x_search",
            ts(
                "Search X (Twitter) posts and threads via xAI's built-in x_search Responses \
                 tool. Read-only public X discovery; use the xurl skill for authenticated X \
                 API reads and account actions. Available when xAI credentials are configured \
                 (SuperGrok OAuth or XAI_API_KEY). Off by default; enable in `hermes tools` → \
                 X (Twitter) Search.",
                to_vec(&["x_search"]),
                &[],
            ),
        ),
        (
            "vision",
            ts(
                "Image analysis and vision tools",
                to_vec(&["vision_analyze"]),
                &[],
            ),
        ),
        (
            "video",
            ts(
                "Video analysis and understanding tools (opt-in, not in default toolset)",
                to_vec(&["video_analyze"]),
                &[],
            ),
        ),
        (
            "image_gen",
            ts(
                "Creative generation tools (images)",
                to_vec(&["image_generate"]),
                &[],
            ),
        ),
        (
            "video_gen",
            ts(
                "Video generation tools. Single ``video_generate`` tool covers text-to-video \
                 (prompt only) and image-to-video (prompt + image_url), plus \
                 reference-to-video. Provider-specific edit/extend workflows may appear as \
                 separate tools. Configure via ``hermes tools`` → Video Generation.",
                to_vec(&["video_generate", "xai_video_edit", "xai_video_extend"]),
                &[],
            ),
        ),
        (
            "computer_use",
            ts(
                "Background desktop control via cua-driver (macOS/Windows/Linux) — \
                 screenshots, mouse, keyboard, scroll, drag. Does NOT steal the user's cursor \
                 or keyboard focus. Works with any tool-capable model.",
                to_vec(&["computer_use"]),
                &[],
            ),
        ),
        (
            "terminal",
            ts(
                "Terminal/command execution and process management tools",
                to_vec(&["terminal", "process_manage"]),
                &[],
            ),
        ),
        (
            "skills",
            ts(
                "Access, create, edit, and manage skill documents with specialized \
                 instructions and knowledge",
                to_vec(&["skills_list", "skill_view", "skill_manage"]),
                &[],
            ),
        ),
        // web_search belongs to `web`/`search` only (upstream comment: disabled toolsets are a
        // strict end-of-pipeline subtraction, #17309/#64503).
        (
            "browser",
            ts(
                "Browser automation: drive a real browser with Python over CDP (navigate, \
                 click, type, extract, screenshots), raw CDP, dialogs and vault logins",
                browser_tools.clone(),
                &[],
            ),
        ),
        (
            "cronjob",
            ts(
                "Cronjob management tool - create, list, update, pause, resume, remove, and \
                 trigger scheduled tasks",
                to_vec(&["cronjob_manage"]),
                &[],
            ),
        ),
        (
            "file",
            ts(
                "File manipulation tools: read, write, patch (with fuzzy matching), and \
                 search (content + files)",
                to_vec(&["read_file", "write_file", "patch", "search_files"]),
                &[],
            ),
        ),
        (
            "tts",
            ts(
                "Text-to-speech: convert text to audio with Edge TTS (free), ElevenLabs, OpenAI, or xAI",
                to_vec(&["text_to_speech"]),
                &[],
            ),
        ),
        (
            "todo",
            ts(
                "Task planning and tracking for multi-step work",
                to_vec(&["todo_list"]),
                &[],
            ),
        ),
        (
            "memory",
            ts(
                "Persistent memory across sessions (personal notes + user profile)",
                to_vec(&["memory"]),
                &[],
            ),
        ),
        (
            "context_engine",
            ts(
                "Runtime tools exposed by the active context engine",
                vec![],
                &[],
            ),
        ),
        (
            "session_search",
            ts(
                "Search and recall past conversations with summarization",
                to_vec(&["session_search"]),
                &[],
            ),
        ),
        (
            "connections",
            ts(
                "Remote connector discovery, execution, and account authorization",
                to_vec(&["manage_connections"]),
                &[],
            ),
        ),
        (
            "project",
            ts(
                "Desktop Projects — create/switch named workspaces (GUI sessions only)",
                to_vec(&["desktop_project"]),
                &[],
            ),
        ),
        (
            "bot_room",
            ts(
                "Verified text-only Group Chat turn capabilities",
                vec![],
                &[],
            ),
        ),
        // GUI-renderer affordances, enabled per desktop-sourced SESSION by the GUI gateway.
        (
            "desktop_ui",
            ts(
                "Desktop GUI affordances — in-app terminal/browser panes, pane focus, \
                 reactions, appearance (GUI sessions only)",
                to_vec(&[
                    "read_terminal",
                    "close_terminal",
                    "desktop_preview",
                    "drive_preview",
                    "annotate_preview",
                    "read_window_below",
                    "focus_pane",
                    "react_to_message",
                    "gui_tour",
                    "show_tip",
                    "set_theme",
                ]),
                &[],
            ),
        ),
    ];

    let mut onboarding = ts(
        "First-run onboarding cards; folded in only for the onboarding chat (tui_gateway/methods_onboarding.py)",
        to_vec(&["setup_beat"]),
        &[],
    );
    onboarding.platforms = vec!["desktop".to_string()];
    entries.push(("onboarding", onboarding));

    let mut catalog = ts(
        "Desktop catalog plugin/skill install requests through the approval card (GUI sessions only)",
        to_vec(&["manage_catalog"]),
        &[],
    );
    catalog.platforms = vec!["desktop".to_string()];
    entries.push(("catalog", catalog));

    entries.extend([
        ("clarify", ts("Ask the user clarifying questions (multiple-choice or open-ended)", to_vec(&["clarify"]), &[])),
        (
            "code_execution",
            ts(
                "Run Python scripts that call tools programmatically (reduces LLM round trips)",
                to_vec(&["execute_code"]),
                &[],
            ),
        ),
        (
            "delegation",
            ts("Spawn subagents with isolated context for complex subtasks", to_vec(&["delegate_task"]), &[]),
        ),
        (
            "kanban",
            ts(
                "Kanban multi-agent coordination — only active when the agent is spawned by \
                 the kanban dispatcher (HERMES_KANBAN_TASK env set). The dispatcher runs \
                 inside the gateway by default; see `kanban.dispatch_in_gateway` in \
                 config.yaml. Lets workers mark tasks done with structured handoffs, enter \
                 first-class review (request_review — not a block), return review changes, \
                 block for human input, heartbeat during long ops, comment on threads, attach \
                 files, and (for orchestrators) list, unblock, and fan out tasks.",
                kanban_tools.clone(),
                &[],
            ),
        ),
        (
            "discord",
            ts(
                "Discord read and participate tools (fetch messages, search members, create threads)",
                to_vec(&["discord"]),
                &[],
            ),
        ),
        (
            "discord_admin",
            ts(
                "Discord server management (list channels/roles, pin messages, assign roles)",
                to_vec(&["discord_admin"]),
                &[],
            ),
        ),
        ("yuanbao", ts("Yuanbao platform tools - group info, member queries, DM, stickers", to_vec(YUANBAO_TOOLS), &[])),
        ("feishu_doc", ts("Read Feishu/Lark document content", to_vec(&["feishu_doc_read"]), &[])),
        (
            "feishu_drive",
            // Upstream `_FEISHU_TOOLS[1:]` — comment operations only.
            ts(
                "Feishu/Lark document comment operations (list, reply, add)",
                to_vec(&FEISHU_TOOLS[1..]),
                &[],
            ),
        ),

        // Scenario-specific toolsets
        (
            "debugging",
            ts("Debugging and troubleshooting toolkit", to_vec(&["terminal", "process_manage"]), &["web", "file"]),
        ),
        ("safe", ts("Safe toolkit without terminal access", vec![], &["web", "vision", "image_gen"])),

        // Coding posture, auto-selected in a code workspace (agent/coding_context.py).
        {
            let mut coding_tools = CODING_TOOLS.clone();
            push_unique(&mut coding_tools, "git_status");
            push_unique(&mut coding_tools, "fs_list");
            let mut coding = ts(
                "Coding-focused toolset: files, terminal, search, web docs, skills, todo, \
                 delegate, vision, browser",
                coding_tools,
                &[],
            );
            coding.posture = true;
            ("coding", coding)
        },

        // Full Hermes toolsets (CLI + messaging platforms). All share the core tools.
        (
            "hermes-acp",
            {
                let mut acp_tools: Vec<String> = CODING_TOOLS
                    .iter()
                    .filter(|t| *t != "clarify")
                    .cloned()
                    .collect();
                push_unique(&mut acp_tools, "git_status");
                push_unique(&mut acp_tools, "fs_list");
                ts(
                    "Editor integration (VS Code, Zed, JetBrains) — coding-focused tools without \
                     messaging, audio, or clarify UI",
                    acp_tools,
                    &[],
                )
            },
        ),
        (
            "hermes-api-server",
            {
                let mut api_tools = core_without(&["text_to_speech", "clarify", "computer_use"], false);
                push_unique(&mut api_tools, "git_status");
                push_unique(&mut api_tools, "fs_list");
                ts(
                    "OpenAI-compatible API server — full agent tools accessible via HTTP (no \
                     interactive UI tools like clarify or send_message)",
                    api_tools,
                    &[],
                )
            },
        ),
        ("hermes-cli", bundle("Full interactive CLI toolset - all default tools plus cronjob management", &[])),

        // Mirrors hermes-cli; `hermes tools` platform config filters it down.
        (
            "hermes-cron",
            bundle("Default cron toolset - same core tools as hermes-cli; gated by `hermes tools`", &[]),
        ),
        (
            "hermes-telegram",
            bundle("Telegram bot toolset - full access for personal use (terminal has safety checks)", &[]),
        ),
        (
            "hermes-discord",
            bundle(
                "Discord bot toolset - full access (terminal has safety checks via dangerous \
                 command approval)",
                &["discord", "discord_admin"],
            ),
        ),
        (
            "hermes-whatsapp",
            bundle("WhatsApp bot toolset - similar to Telegram (personal messaging, more trusted)", &[]),
        ),
        (
            "hermes-slack",
            bundle("Slack bot toolset - full access for workspace use (terminal has safety checks)", &[]),
        ),
        ("hermes-signal", bundle("Signal bot toolset - encrypted messaging platform (full access)", &[])),
        (
            "hermes-bluebubbles",
            bundle(
                "BlueBubbles iMessage bot toolset - Apple iMessage via local BlueBubbles server",
                &[],
            ),
        ),
        ("hermes-email", bundle("Email bot toolset - interact with Hermes via email (IMAP/SMTP)", &["email_send", "email_read"])),
        (
            "hermes-mattermost",
            bundle("Mattermost bot toolset - self-hosted team messaging (full access)", &[]),
        ),
        ("hermes-matrix", bundle("Matrix bot toolset - decentralized encrypted messaging (full access)", &[])),
        (
            "hermes-dingtalk",
            bundle("DingTalk bot toolset - enterprise messaging platform (full access)", &[]),
        ),
        (
            "hermes-feishu",
            bundle(
                "Feishu/Lark bot toolset - enterprise messaging via Feishu/Lark (full access)",
                FEISHU_TOOLS,
            ),
        ),
        (
            "hermes-weixin",
            bundle("Weixin bot toolset - personal WeChat messaging via iLink (full access)", &[]),
        ),
        ("hermes-qqbot", bundle("QQBot toolset - QQ messaging via Official Bot API v2 (full access)", &[])),
        ("hermes-wecom", bundle("WeCom bot toolset - enterprise WeChat messaging (full access)", &[])),
        (
            "hermes-wecom-callback",
            bundle("WeCom callback toolset - enterprise self-built app messaging (full access)", &[]),
        ),
    ]);

    // Upstream `hermes-yuanbao` is a raw dict literal with an extra `module` key.
    let mut hermes_yuanbao = ts(
        "Yuanbao Bot 元宝消息平台工具集 - 群信息、成员查询、私聊、贴纸表情",
        {
            let mut tools = to_vec(HERMES_CORE_TOOLS);
            for e in BUNDLE_FORK_EXTRAS {
                push_unique(&mut tools, e);
            }
            for t in YUANBAO_TOOLS {
                push_unique(&mut tools, t);
            }
            tools
        },
        &[],
    );
    hermes_yuanbao.module = Some("tools.yuanbao_tools".to_string());
    entries.push(("hermes-yuanbao", hermes_yuanbao));

    entries.extend([
        (
            "hermes-sms",
            bundle(
                "SMS bot toolset - interact with Hermes via SMS (Twilio)",
                &["sms_send"],
            ),
        ),
        (
            "hermes-webhook",
            ts(
                "Webhook toolset - receive and process external webhook events",
                to_vec(WEBHOOK_SAFE_TOOLS),
                &[],
            ),
        ),
        (
            "hermes-gateway",
            ts(
                "Gateway toolset - union of all messaging platform tools",
                vec![],
                &[
                    "hermes-telegram",
                    "hermes-discord",
                    "hermes-whatsapp",
                    "hermes-slack",
                    "hermes-signal",
                    "hermes-bluebubbles",
                    "hermes-email",
                    "hermes-sms",
                    "hermes-mattermost",
                    "hermes-matrix",
                    "hermes-dingtalk",
                    "hermes-feishu",
                    "hermes-wecom",
                    "hermes-wecom-callback",
                    "hermes-weixin",
                    "hermes-qqbot",
                    "hermes-webhook",
                    "hermes-yuanbao",
                ],
            ),
        ),
    ]);

    let order = entries.iter().map(|(name, _)| *name).collect();
    let map = entries
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    ToolsetRegistry { map, order }
}

// ── Resolution (upstream `resolve_toolset` semantics) ──────────────────────────────────────

/// Push `tool` onto `out` unless it is already present (dedupe preserving first-seen order).
fn push_unique(out: &mut Vec<String>, tool: &str) {
    if !out.iter().any(|t| t == tool) {
        out.push(tool.to_string());
    }
}

/// Core recursive resolution over an arbitrary set of definitions.
///
/// Mirrors upstream `resolve_toolset` semantics: a single shared visited-set guards against
/// cycles AND diamond includes (a second visit yields `[]` — the tools are already collected
/// via another path). Dedupe preserves first-seen order (own tools first, then includes in
/// declaration order); unknown names yield an error.
pub fn resolve_toolset_in(name: &str, sets: &HashMap<String, ToolsetSpec>) -> Result<Vec<String>> {
    let mut visited = HashSet::new();
    resolve_into(name, sets, &mut visited)
}

fn resolve_into(
    name: &str,
    sets: &HashMap<String, ToolsetSpec>,
    visited: &mut HashSet<String>,
) -> Result<Vec<String>> {
    // Diamond include or cycle: [] silently — the tools are collected via another path.
    if !visited.insert(name.to_string()) {
        return Ok(Vec::new());
    }

    let spec = sets
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("Unbekannter Toolset: '{name}'"))?;

    let mut out: Vec<String> = Vec::new();
    for tool in &spec.tools {
        push_unique(&mut out, tool);
    }
    for included_name in &spec.includes {
        for tool in resolve_into(included_name, sets, visited)? {
            push_unique(&mut out, &tool);
        }
    }
    Ok(out)
}

/// Recursively resolve a static toolset (and its includes) to a deduped tool-name list.
///
/// `"all"`/`"*"` span every static toolset except the platform-gated ones (`onboarding`,
/// `catalog`) so new toolsets are included automatically — upstream parity. Unknown names
/// return an error with the offending name (stricter than upstream's silent fallback;
/// plugin bundles do not exist in this port yet, see WP-2.x).
pub fn resolve_toolset(name: &str) -> Result<Vec<String>> {
    if name == "all" || name == "*" {
        let mut out: Vec<String> = Vec::new();
        for ts_name in TOOLSETS.names_in_order() {
            // Platform-gated sets are only granted when a profile names them explicitly.
            if !TOOLSETS
                .get(ts_name)
                .map(|s| s.platforms.is_empty())
                .unwrap_or(true)
            {
                continue;
            }
            let mut visited = HashSet::new();
            for tool in resolve_into(ts_name, &TOOLSETS.map, &mut visited)? {
                push_unique(&mut out, &tool);
            }
        }
        return Ok(out);
    }
    resolve_toolset_in(name, &TOOLSETS.map)
}

// ── Listing (upstream `get_all_toolsets`, static view only) ────────────────────────────────

/// One toolset with its fully resolved tools (upstream `get_toolset_info` fields).
#[derive(Debug, Clone)]
pub struct ToolsetInfo {
    pub name: String,
    pub description: String,
    /// Direct tools from the static spec.
    pub direct_tools: Vec<String>,
    pub includes: Vec<String>,
    /// Fully resolved tool list (recursive, deduped).
    pub resolved_tools: Vec<String>,
    pub tool_count: usize,
    pub is_composite: bool,
}

/// All static toolsets with description + resolved tool list, in upstream insertion order.
///
/// Plugin/registry contributions are EXCLUDED — documented stub for WP-2.x (upstream merges
/// plugin-registered sets and MCP aliases here; the Rust port has no registry yet).
pub fn get_all_toolsets() -> Vec<ToolsetInfo> {
    TOOLSETS
        .names_in_order()
        .iter()
        .map(|name| {
            let spec = TOOLSETS
                .get(name)
                .expect("registry order must reference existing entries");
            // The static registry is closed: every include target exists, so resolution cannot fail.
            let resolved_tools = resolve_into(name, &TOOLSETS.map, &mut HashSet::new())
                .expect("static toolset includes are all valid");
            ToolsetInfo {
                name: (*name).to_string(),
                description: spec.description.clone(),
                direct_tools: spec.tools.clone(),
                includes: spec.includes.clone(),
                tool_count: resolved_tools.len(),
                is_composite: !spec.includes.is_empty(),
                resolved_tools,
            }
        })
        .collect()
}

/// Static toolset definition by name (None if unknown).
pub fn get_toolset(name: &str) -> Option<&'static ToolsetSpec> {
    TOOLSETS.get(name)
}

// ── Configured-toolset lookup + fork↔upstream tool mapping (per-run gating, WP-1.1) ───────

/// Config key holding the selected upstream toolset name (string).
pub const TOOLSET_CONFIG_KEY: &str = "toolset";
/// Env override for [`TOOLSET_CONFIG_KEY`] (wins over the config value when set non-empty).
pub const TOOLSET_ENV_VAR: &str = "RUSTY_HERMES_TOOLSET";

/// Pure variant of [`configured_toolset`] (testable without touching process env):
/// a non-empty `env_value` wins over the config key; empty/whitespace values are ignored.
pub fn configured_toolset_from(
    configs: &HashMap<String, String>,
    env_value: Option<&str>,
) -> Option<String> {
    if let Some(v) = env_value.map(str::trim).filter(|v| !v.is_empty()) {
        return Some(v.to_string());
    }
    configs
        .get(TOOLSET_CONFIG_KEY)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// The configured toolset name for a run: env override [`TOOLSET_ENV_VAR`], else the
/// `toolset` config key. None = no gating (default behavior unchanged).
pub fn configured_toolset(configs: &HashMap<String, String>) -> Option<String> {
    let env = std::env::var(TOOLSET_ENV_VAR).ok();
    configured_toolset_from(configs, env.as_deref())
}

/// Fork (Rust port) tool name → canonical upstream Hermes tool name.
///
/// The port renamed a few core tools; everything else maps to itself. Fork-only tools
/// (`git_status`, `fs_list`, `send_message`, `react_to_message`) have no upstream
/// counterpart and therefore never match a resolved set — when a toolset is configured
/// they are excluded (strict upstream membership semantics).
pub fn fork_tool_upstream_name(fork_name: &str) -> &str {
    match fork_name {
        "terminal_exec" => "terminal",
        "fs_read" => "read_file",
        "fs_write" => "write_file",
        "send_session_message" | "goal_manage" => "delegate_task",
        other => other,
    }
}

/// True when the fork tool belongs to a resolved upstream tool list (see
/// [`fork_tool_upstream_name`] for the mapping and exclusion semantics).
pub fn fork_tool_in_resolved_set(resolved: &[String], fork_name: &str) -> bool {
    let upstream = fork_tool_upstream_name(fork_name);
    resolved.iter().any(|t| t == upstream)
}

/// Normalize a platform identifier into its canonical lowercase snake_case key.
fn normalize_platform_name(raw: &str) -> String {
    let norm = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match norm.as_str() {
        "tui" => "cli".to_string(),
        "gui" => "desktop".to_string(),
        "gchat" => "google_chat".to_string(),
        "msteams" | "ms_teams" => "teams".to_string(),
        "lark" => "feishu".to_string(),
        _ => norm,
    }
}

/// Insert `tool` plus its canonical upstream and fork-local aliases into `set`.
fn insert_tool_with_aliases(set: &mut HashSet<String>, tool: &str) {
    let trimmed = tool.trim();
    if trimmed.is_empty() {
        return;
    }
    set.insert(trimmed.to_string());
    let upstream = fork_tool_upstream_name(trimmed);
    set.insert(upstream.to_string());
    match upstream {
        "terminal" => {
            set.insert("terminal_exec".to_string());
        }
        "read_file" => {
            set.insert("fs_read".to_string());
        }
        "write_file" => {
            set.insert("fs_write".to_string());
        }
        "delegate_task" => {
            set.insert("send_session_message".to_string());
            set.insert("goal_manage".to_string());
        }
        _ => {}
    }
}

/// Resolve the allowed tool-name filter for a runtime platform (`cli`, `desktop`, `telegram`,
/// `discord`, `slack`, `whatsapp`, `whatsapp_cloud`, `signal`, `matrix`, `email`, `sms`, `irc`,
/// `mattermost`, `teams`, `google_chat`, `line`, `ntfy`, `bluebubbles`, `simplex`, `webhook`,
/// `feishu`, `yuanbao`).
///
/// Precedence:
/// 1. `configs.get("platform.<p>.toolsets")` if set and non-empty (comma-separated list of
///    toolset names, individual tool names, or `"all"`/`"*"`).
/// 2. Canonical default platform bundle (`WEBHOOK_SAFE_TOOLS` for `webhook`, dedicated
///    `hermes-<platform>` sets, core+desktop sets for `desktop`, and `hermes-gateway` for
///    remaining messaging platforms).
///
/// Both upstream and fork tool names (e.g., `read_file` & `fs_read`, `terminal` & `terminal_exec`)
/// are included in the returned set so callers can check membership seamlessly.
pub fn resolve_platform_toolset_filter(
    platform: Option<&str>,
    configs: &HashMap<String, String>,
) -> Option<HashSet<String>> {
    let raw_platform = platform?.trim();
    if raw_platform.is_empty() {
        return None;
    }
    let p = normalize_platform_name(raw_platform);
    let config_key = format!("platform.{p}.toolsets");

    if let Some(override_spec) = configs.get(&config_key).map(String::as_str)
        && !override_spec.trim().is_empty()
    {
        let mut allowed = HashSet::new();
        for token in override_spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if token == "all" || token == "*" {
                if let Ok(all_tools) = resolve_toolset("all") {
                    for tool in all_tools {
                        insert_tool_with_aliases(&mut allowed, &tool);
                    }
                }
            } else if let Ok(resolved) = resolve_toolset(token) {
                for tool in resolved {
                    insert_tool_with_aliases(&mut allowed, &tool);
                }
            } else {
                insert_tool_with_aliases(&mut allowed, token);
            }
        }
        return Some(allowed);
    }

    let mut allowed = HashSet::new();
    match p.as_str() {
        "webhook" => {
            for tool in WEBHOOK_SAFE_TOOLS {
                insert_tool_with_aliases(&mut allowed, tool);
            }
        }
        "telegram" => {
            for tool in resolve_toolset("hermes-telegram").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "discord" => {
            for tool in resolve_toolset("hermes-discord").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "slack" => {
            for tool in resolve_toolset("hermes-slack").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "whatsapp" | "whatsapp_cloud" => {
            for tool in resolve_toolset("hermes-whatsapp").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "signal" => {
            for tool in resolve_toolset("hermes-signal").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "matrix" => {
            for tool in resolve_toolset("hermes-matrix").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "email" => {
            for tool in resolve_toolset("hermes-email").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "sms" => {
            for tool in resolve_toolset("hermes-sms").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "feishu" => {
            for tool in resolve_toolset("hermes-feishu").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "yuanbao" => {
            for tool in resolve_toolset("hermes-yuanbao").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "cli" => {
            for tool in resolve_toolset("hermes-cli").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "desktop" => {
            for set_name in ["hermes-cli", "desktop_ui", "project", "onboarding", "catalog"] {
                for tool in resolve_toolset(set_name).unwrap_or_default() {
                    insert_tool_with_aliases(&mut allowed, &tool);
                }
            }
        }
        "mattermost" => {
            for tool in resolve_toolset("hermes-mattermost").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "bluebubbles" => {
            for tool in resolve_toolset("hermes-bluebubbles").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        "irc" | "teams" | "google_chat" | "line" | "ntfy" | "simplex" => {
            for tool in resolve_toolset("hermes-gateway").unwrap_or_default() {
                insert_tool_with_aliases(&mut allowed, &tool);
            }
        }
        _ => return None,
    }

    Some(allowed)
}

/// Nischen-/Plattform-Toolsets, die im Lean-Default (`toolset` und `toolset.profile` ungesetzt)
/// standardmäßig opt-in sind, um Schema-Tokens und Tool-Verwechslungen zu reduzieren.
pub const OPT_IN_TOOLSETS: &[&str] = &[
    "feishu",
    "yuanbao",
    "discord",
    "kanban",
    "desktop_ui",
    "video_gen",
    "image_gen",
    "tts",
    "x_search",
    "computer_use",
    "email",
    "sms",
    "langflow",
];

/// Alle über 1-Klick-Presets gesteuerten Toolset-IDs (jedes Preset schaltet genau seine
/// `enabled`-Liste ein und alle übrigen IDs deterministisch aus).
pub const MANAGED_PRESET_TOOLSET_IDS: &[&str] = &[
    "filesystem",
    "edit",
    "search",
    "terminal",
    "process",
    "code",
    "git",
    "web",
    "browser",
    "vision",
    "image_gen",
    "video_gen",
    "tts",
    "x_search",
    "computer_use",
    "desktop_ui",
    "todos",
    "markdown_docs",
    "session_search",
    "memory",
    "skills",
    "delegation",
    "clarify",
    "kanban",
    "project",
    "connections",
    "platform",
    "discord",
    "feishu",
    "yuanbao",
    "email",
    "sms",
    "langflow",
];

/// Ein kuratiertes 1-Klick-Toolset-Preset für schlankes Token-Budget pro Aufgabe/Profil.
#[derive(Debug, Clone, Copy)]
pub struct ToolsetPresetSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub enabled: &'static [&'static str],
}

pub const TOOLSET_PRESETS: &[ToolsetPresetSpec] = &[
    ToolsetPresetSpec {
        id: "coding_lean",
        label: "Coding / Lean",
        description: "Schlankes Coding- & DB-Profil ohne Browser, Preview-UI oder Kanban (minimaler Turn-1-Token-Overhead).",
        enabled: &[
            "filesystem",
            "edit",
            "search",
            "terminal",
            "process",
            "code",
            "git",
            "todos",
            "session_search",
            "memory",
            "markdown_docs",
            "skills",
            "delegation",
            "clarify",
            "project",
        ],
    },
    ToolsetPresetSpec {
        id: "research_web",
        label: "Research & Web",
        description: "Coding / Lean plus Web-Suche, Browser/CDP und Vision-Bildanalyse.",
        enabled: &[
            "filesystem",
            "edit",
            "search",
            "terminal",
            "process",
            "code",
            "git",
            "web",
            "browser",
            "vision",
            "todos",
            "session_search",
            "memory",
            "markdown_docs",
            "skills",
            "delegation",
            "clarify",
            "project",
        ],
    },
    ToolsetPresetSpec {
        id: "desktop_preview",
        label: "Desktop & Preview",
        description: "Research & Web plus Desktop GUI Bridge (Preview, Annotate, Theme & Tour).",
        enabled: &[
            "filesystem",
            "edit",
            "search",
            "terminal",
            "process",
            "code",
            "git",
            "web",
            "browser",
            "vision",
            "desktop_ui",
            "todos",
            "session_search",
            "memory",
            "markdown_docs",
            "skills",
            "delegation",
            "clarify",
            "project",
        ],
    },
    ToolsetPresetSpec {
        id: "full_kanban",
        label: "Full / Kanban",
        description: "Komplettprofil inkl. Kanban-Board (15 Tools), Desktop GUI, Computer-Use, TTS & Connectors.",
        enabled: &[
            "filesystem",
            "edit",
            "search",
            "terminal",
            "process",
            "code",
            "git",
            "web",
            "browser",
            "vision",
            "tts",
            "computer_use",
            "desktop_ui",
            "todos",
            "session_search",
            "memory",
            "markdown_docs",
            "skills",
            "delegation",
            "clarify",
            "kanban",
            "project",
            "connections",
            "platform",
        ],
    },
];

pub fn find_toolset_preset(id: &str) -> Option<&'static ToolsetPresetSpec> {
    let norm = id.trim().to_ascii_lowercase();
    TOOLSET_PRESETS.iter().find(|p| p.id == norm)
}

/// Standard-Aktivierungszustand einer Toolset-Familie ohne expliziten Config-Override.
pub fn default_toolset_enabled(id: &str) -> bool {
    !OPT_IN_TOOLSETS.contains(&id)
}

/// Ermittelt, ob eine Toolset-Familie anhand von `toolset.<id>`, `toolset.profile` und
/// optionalem Upstream-`toolset` aktiv ist.
pub fn is_toolset_toggle_enabled(configs: &HashMap<String, String>, id: &str) -> bool {
    let key = format!("toolset.{id}");
    if let Some(val) = configs.get(&key) {
        let trimmed = val.trim();
        return trimmed == "true" || trimmed == "1";
    }
    let full_profile = configs
        .get("toolset.profile")
        .map(|v| v.trim().eq_ignore_ascii_case("full"))
        .unwrap_or(false);
    if full_profile || configured_toolset(configs).is_some() {
        return true;
    }
    default_toolset_enabled(id)
}

// ── Tests (parity spot-checks against upstream toolsets.py + resolution semantics) ─────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Parity: total static set count matches the upstream TOOLSETS dict (59 entries).
    #[test]
    fn static_registry_has_exactly_59_sets() {
        assert_eq!(
            TOOLSETS.len(),
            59,
            "upstream toolsets.py defines 59 static toolsets"
        );
        // Order array and map must agree.
        let order = TOOLSETS.names_in_order().to_vec();
        assert_eq!(order.len(), 59);
        for name in &order {
            assert!(
                TOOLSETS.get(name).is_some(),
                "order entry missing from map: {name}"
            );
        }
    }

    /// Parity: exact-name assertions — discriminating cases read from toolsets.py.
    #[test]
    fn exact_set_names_present_and_absent() {
        // Present (exact upstream names):
        for name in [
            "file",     // NOT "filesystem" (that is only a fork UI toggle)
            "terminal", // NOT "shell"/"cmd"
            "web",      // NOT "web_search" (a tool, not a set)
            "x_search",
            "video_gen",
            "hermes-cli",
            "hermes-gateway",
            "kanban",
        ] {
            assert!(
                TOOLSETS.get(name).is_some(),
                "expected static toolset '{name}'"
            );
        }
        // Absent (names that do NOT exist upstream):
        for name in [
            "filesystem",
            "web_search",
            "shell",
            "files",
            "browser_tools",
        ] {
            assert!(
                TOOLSETS.get(name).is_none(),
                "'{name}' must not be a toolset name"
            );
        }
    }

    /// Parity: _HERMES_CORE_TOOLS content (41 tools, required members present).
    #[test]
    fn core_tools_membership_and_count() {
        assert_eq!(HERMES_CORE_TOOLS.len(), 41);
        for tool in [
            "web_search",
            "terminal",
            "read_file",
            "write_file",
            "browser_exec",
        ] {
            assert!(
                HERMES_CORE_TOOLS.contains(&tool),
                "core tools must contain '{tool}'"
            );
        }
    }

    /// Recursion: `debugging` = own tools + includes [web, file] → the union.
    #[test]
    fn resolve_recursion_debugging_is_union_of_includes() {
        let resolved = resolve_toolset("debugging").expect("debugging must resolve");
        assert_eq!(
            resolved,
            vec![
                "terminal",
                "process_manage", // own tools first (encounter order)
                "web_search",
                "web_extract", // include: web
                "read_file",
                "write_file",
                "patch",
                "search_files", // include: file
            ]
        );
    }

    /// Recursion: `safe` = includes [web, vision, image_gen] with no own tools.
    #[test]
    fn resolve_recursion_safe() {
        let resolved = resolve_toolset("safe").expect("safe must resolve");
        assert_eq!(
            resolved,
            vec![
                "web_search",
                "web_extract",
                "vision_analyze",
                "image_generate"
            ]
        );
    }

    /// Diamond include: z is included via both x and y → collected once, order preserved.
    #[test]
    fn resolve_diamond_include_dedupes_preserving_order() {
        let mut sets = HashMap::new();
        sets.insert("z".into(), ts("z", vec!["tz".into()], &[]));
        sets.insert("x".into(), ts("x", vec!["tx".into()], &["z"]));
        sets.insert("y".into(), ts("y", vec!["ty".into()], &["z"]));
        sets.insert("d".into(), ts("d", vec![], &["x", "y"]));

        let resolved = resolve_toolset_in("d", &sets).expect("diamond must resolve");
        assert_eq!(resolved, vec!["tx", "tz", "ty"]);
    }

    /// Cycle protection: a→b→a terminates (visited-set), tools collected once each.
    #[test]
    fn resolve_cycle_terminates_via_visited_set() {
        let mut sets = HashMap::new();
        sets.insert("a".into(), ts("a", vec!["ta".into()], &["b"]));
        sets.insert("b".into(), ts("b", vec!["tb".into()], &["a"]));

        let resolved = resolve_toolset_in("a", &sets).expect("cycle must terminate");
        assert_eq!(resolved, vec!["ta", "tb"]);

        // Self-cycle: c includes itself → own tools only.
        sets.insert("c".into(), ts("c", vec!["tc".into()], &["c"]));
        let resolved = resolve_toolset_in("c", &sets).expect("self-cycle must terminate");
        assert_eq!(resolved, vec!["tc"]);
    }

    /// Unknown set name → Err with the offending name in the message.
    #[test]
    fn resolve_unknown_name_errors() {
        let err = resolve_toolset("definitely-not-a-set").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("definitely-not-a-set"),
            "error must name the set: {msg}"
        );
    }

    /// `"all"` spans every static set except platform-gated ones (onboarding, catalog).
    #[test]
    fn resolve_all_spans_static_sets_excluding_platform_gated() {
        let all = resolve_toolset("all").expect("'all' must resolve");
        assert!(all.contains(&"web_search".to_string()));
        assert!(all.contains(&"terminal".to_string()));
        // Platform-gated sets are excluded from the "all" span:
        assert!(
            !all.contains(&"setup_beat".to_string()),
            "onboarding is platform-gated"
        );
        assert!(
            !all.contains(&"manage_catalog".to_string()),
            "catalog is platform-gated"
        );
    }

    /// get_all_toolsets returns every dict key (count + name-set assertion).
    #[test]
    fn get_all_toolsets_returns_every_key() {
        let all = get_all_toolsets();
        assert_eq!(all.len(), 59, "one entry per static toolset");
        let names: Vec<&str> = all.iter().map(|i| i.name.as_str()).collect();
        for name in TOOLSETS.names_in_order() {
            assert!(
                names.contains(name),
                "missing from get_all_toolsets: {name}"
            );
        }
        // Resolved list and count must agree; composite flag reflects includes.
        for info in &all {
            assert_eq!(info.tool_count, info.resolved_tools.len());
            assert_eq!(info.is_composite, !info.includes.is_empty());
        }
        let file = all.iter().find(|i| i.name == "file").expect("file set");
        assert_eq!(file.tool_count, 4);
        assert!(file.description.contains("File manipulation tools"));
    }

    /// Configured-toolset lookup: env wins over config; empty values are ignored.
    #[test]
    fn configured_toolset_from_precedence() {
        let mut configs = HashMap::new();
        configs.insert(TOOLSET_CONFIG_KEY.to_string(), "file".to_string());

        assert_eq!(configured_toolset_from(&configs, None), Some("file".into()));
        // Env override wins:
        assert_eq!(
            configured_toolset_from(&configs, Some("web")),
            Some("web".into())
        );
        // Empty/whitespace env falls back to config; empty config → None.
        assert_eq!(
            configured_toolset_from(&configs, Some("  ")),
            Some("file".into())
        );
        let empty = HashMap::new();
        assert_eq!(configured_toolset_from(&empty, None), None);
        assert_eq!(configured_toolset_from(&empty, Some("")), None);
    }

    /// Fork→upstream mapping: renamed tools map to canonical names; others map to themselves.
    #[test]
    fn fork_tool_mapping_and_set_membership() {
        assert_eq!(fork_tool_upstream_name("terminal_exec"), "terminal");
        assert_eq!(fork_tool_upstream_name("fs_read"), "read_file");
        assert_eq!(fork_tool_upstream_name("fs_write"), "write_file");
        assert_eq!(fork_tool_upstream_name("web_search"), "web_search");

        let file_set = resolve_toolset("file").expect("file must resolve");
        assert!(fork_tool_in_resolved_set(&file_set, "fs_read"));
        assert!(fork_tool_in_resolved_set(&file_set, "patch"));
        // Fork-only tool without upstream counterpart: never a member.
        assert!(!fork_tool_in_resolved_set(&file_set, "git_status"));
    }

    /// Deepest real chain (hermes-gateway → 18 bundles) terminates and dedupes.
    #[test]
    fn resolve_deepest_real_chain_terminates_and_dedupes() {
        let resolved = resolve_toolset("hermes-gateway").expect("gateway must resolve");
        // No duplicates in the resolved list:
        let mut seen = HashSet::new();
        for tool in &resolved {
            assert!(
                seen.insert(tool.clone()),
                "duplicate tool in gateway resolution: {tool}"
            );
        }
        // Bundles contribute core tools; platform extras ride along:
        assert!(resolved.contains(&"web_search".to_string()));
        assert!(resolved.contains(&"discord".to_string()));
        assert!(resolved.contains(&"yb_send_dm".to_string()));
    }

    #[test]
    fn p1_desktop_ui_is_opt_in_and_toolset_presets_are_valid() {
        assert!(OPT_IN_TOOLSETS.contains(&"desktop_ui"));
        assert!(OPT_IN_TOOLSETS.contains(&"kanban"));
        assert!(!default_toolset_enabled("desktop_ui"));
        assert!(!default_toolset_enabled("kanban"));
        assert!(default_toolset_enabled("filesystem"));
        assert!(default_toolset_enabled("terminal"));

        assert_eq!(TOOLSET_PRESETS.len(), 4);
        for preset in TOOLSET_PRESETS {
            assert!(
                find_toolset_preset(preset.id).is_some(),
                "preset {} must be discoverable",
                preset.id
            );
            for tid in preset.enabled {
                assert!(
                    MANAGED_PRESET_TOOLSET_IDS.contains(tid),
                    "preset {} references unmanaged toolset {tid}",
                    preset.id
                );
            }
        }
        let lean = find_toolset_preset("coding_lean").expect("coding_lean preset");
        assert!(!lean.enabled.contains(&"desktop_ui"));
        assert!(!lean.enabled.contains(&"kanban"));
        assert!(!lean.enabled.contains(&"browser"));
        assert!(lean.enabled.contains(&"filesystem"));
        assert!(lean.enabled.contains(&"terminal"));

        let full = find_toolset_preset("full_kanban").expect("full_kanban preset");
        assert!(full.enabled.contains(&"kanban"));
        assert!(full.enabled.contains(&"desktop_ui"));
        assert!(find_toolset_preset("unknown_preset").is_none());
    }
}
