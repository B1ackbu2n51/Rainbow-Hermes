//! Native MCP Server Mode (`hermes mcp serve` + `POST /api/mcp/serve`).
//!
//! Exposes Rainbow Hermes tools, memory/session/skill resources, and installed
//! skills as MCP prompts over JSON-RPC 2.0 (`2024-11-05` & `2025-03-26`).
//! Supports both stdio NDJSON (for Codex/Claude Desktop/Cursor/Zed) and Streamable HTTP.

use crate::AppState;
use anyhow::Result;
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use hermes_agent::AgentLoop;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Strictly read-only curated default MCP tools (RH-005: active by default).
pub const DEFAULT_READ_ONLY_MCP_TOOLS: &[&str] = &[
    "web_search",
    "web_extract",
    "vision_analyze",
    "skills_list",
    "skill_view",
    "session_search",
    "kanban_show",
    "kanban_list",
];

/// Mutating curated MCP tools that require explicit write opt-in (`read_only = false` / `--allow-write`).
pub const DEFAULT_WRITE_MCP_TOOLS: &[&str] = &[
    "image_generate",
    "text_to_speech",
    "kanban_complete",
    "kanban_block",
    "kanban_schedule",
    "kanban_request_review",
    "kanban_request_changes",
    "kanban_comment",
    "kanban_heartbeat",
    "kanban_create",
    "kanban_unblock",
    "kanban_link",
];

/// Full curated MCP tool surface when explicit write access (`read_only = false`) is enabled.
pub const DEFAULT_EXPOSED_MCP_TOOLS: &[&str] = &[
    "web_search",
    "web_extract",
    "vision_analyze",
    "image_generate",
    "skills_list",
    "skill_view",
    "text_to_speech",
    "session_search",
    "kanban_complete",
    "kanban_block",
    "kanban_schedule",
    "kanban_request_review",
    "kanban_request_changes",
    "kanban_comment",
    "kanban_heartbeat",
    "kanban_show",
    "kanban_list",
    "kanban_create",
    "kanban_unblock",
    "kanban_link",
];

#[derive(Debug, Clone)]
pub struct McpServerOptions {
    pub toolset: Option<String>,
    pub all_tools: bool,
    pub read_only: bool,
    pub approval_mode_override: Option<String>,
    /// Optional MCP client identity for per-client toolset & write-policy scoping
    /// (`mcp.server.clients.<id>.toolset`, `mcp.server.clients.<id>.allow_write`,
    /// `mcp.server.clients.<id>.tools`, `mcp.server.clients.<id>.expose_private_resources`).
    /// Never escalates beyond server-level `read_only` or `expose_private_resources`.
    pub client_id: Option<String>,
    /// RH-006: Separate resource permission gate for private profile data (`MEMORY.md`,
    /// `USER.md`, `hermes://sessions`, `hermes://sessions/<id>`). Defaults to `false` so
    /// external MCP clients never receive private memory/session data without explicit opt-in.
    pub expose_private_resources: bool,
}

impl Default for McpServerOptions {
    fn default() -> Self {
        Self {
            toolset: None,
            all_tools: false,
            read_only: true, // RH-005: Least-privilege read-only default for both stdio and HTTP MCP
            approval_mode_override: None,
            client_id: None,
            expose_private_resources: false, // RH-006: Private memory/sessions opt-in only
        }
    }
}

/// Validates and normalizes an MCP client identifier (`[A-Za-z0-9_-]`, 1..=64 chars).
pub fn sanitize_mcp_client_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn is_read_only_exposed_tool(name: &str) -> bool {
    matches!(
        name,
        "web_search"
            | "web_extract"
            | "skills_list"
            | "skill_view"
            | "session_search"
            | "fs_list"
            | "fs_read"
            | "search_files"
            | "kanban_show"
            | "kanban_list"
            | "kanban_attachments"
            | "vision_analyze"
    )
}

/// Applies per-client MCP policy (`mcp.server.clients.<id>.*`) strictly as a narrowing layer:
/// a client policy may restrict toolsets or force `read_only = true`, but NEVER widens beyond
/// server-level `read_only = true` or a stricter server toolset.
pub fn resolve_effective_client_options(
    opts: &McpServerOptions,
    configs: &std::collections::HashMap<String, String>,
) -> McpServerOptions {
    let mut eff = opts.clone();
    let Some(cid) = opts.client_id.as_deref().and_then(sanitize_mcp_client_id) else {
        return eff;
    };
    let prefix = format!("mcp.server.clients.{cid}.");
    if let Some(allow_write_raw) = configs.get(&format!("{prefix}allow_write")) {
        let wants_write = matches!(
            allow_write_raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        );
        if !wants_write {
            eff.read_only = true;
        }
    }
    if let Some(ro_raw) = configs.get(&format!("{prefix}read_only"))
        && matches!(
            ro_raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    {
        eff.read_only = true;
    }
    if let Some(priv_raw) = configs.get(&format!("{prefix}expose_private_resources")) {
        let wants_priv = matches!(
            priv_raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        );
        if !wants_priv {
            eff.expose_private_resources = false;
        }
    }
    if let Some(client_ts) = configs
        .get(&format!("{prefix}toolset"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && eff.toolset.is_none()
    {
        eff.toolset = Some(client_ts.to_string());
        eff.all_tools = false;
    }
    eff
}

pub fn resolve_exposed_tools(opts: &McpServerOptions) -> HashSet<String> {
    let all_schemas = AgentLoop::get_tools_schema();
    let mut allowed: HashSet<String> = if opts.all_tools {
        all_schemas
            .iter()
            .filter_map(|t| t["function"]["name"].as_str().map(str::to_string))
            .collect()
    } else if let Some(ref ts) = opts.toolset {
        let resolved = hermes_tools::toolsets::resolve_toolset(ts).unwrap_or_default();
        all_schemas
            .iter()
            .filter_map(|t| t["function"]["name"].as_str())
            .filter(|name| hermes_tools::toolsets::fork_tool_in_resolved_set(&resolved, name))
            .map(str::to_string)
            .collect()
    } else if opts.read_only {
        DEFAULT_READ_ONLY_MCP_TOOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        DEFAULT_EXPOSED_MCP_TOOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };

    if opts.read_only {
        allowed.retain(|name| is_read_only_exposed_tool(name));
    }
    allowed
}

/// Intersects `resolve_exposed_tools(opts)` with DB `toolset.*` disabled toggles AND optional
/// per-client toolset/tool allowlist restrictions so disabled or unauthorized tools are never
/// advertised or callable over MCP.
pub fn resolve_exposed_tools_with_configs(
    opts: &McpServerOptions,
    configs: &std::collections::HashMap<String, String>,
) -> HashSet<String> {
    let eff = resolve_effective_client_options(opts, configs);
    let mut allowed = resolve_exposed_tools(&eff);
    // If BOTH server-level `opts.toolset` AND a per-client toolset exist, intersect them (never widen).
    if let Some(cid) = opts.client_id.as_deref().and_then(sanitize_mcp_client_id) {
        let prefix = format!("mcp.server.clients.{cid}.");
        if opts.toolset.is_some()
            && let Some(client_ts) = configs
                .get(&format!("{prefix}toolset"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        {
            let resolved = hermes_tools::toolsets::resolve_toolset(client_ts).unwrap_or_default();
            allowed.retain(|name| {
                hermes_tools::toolsets::fork_tool_in_resolved_set(&resolved, name)
            });
        }
        if let Some(explicit_tools) = configs
            .get(&format!("{prefix}tools"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let client_allow: HashSet<String> = explicit_tools
                .split(',')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect();
            allowed.retain(|name| client_allow.contains(name));
        }
    }
    let mut effective_cfg = configs.clone();
    effective_cfg
        .entry("toolset.profile".to_string())
        .or_insert_with(|| "full".to_string());
    if let Ok(selection) = AgentLoop::select_run_tools(&effective_cfg) {
        allowed.retain(|name| selection.allowed_tools.contains(name));
    }
    allowed
}

fn build_mcp_tools_list(allowed: &HashSet<String>) -> Vec<Value> {
    AgentLoop::get_tools_schema()
        .into_iter()
        .filter_map(|t| {
            let f = t.get("function")?;
            let name = f["name"].as_str()?;
            if !allowed.contains(name) {
                return None;
            }
            Some(json!({
                "name": name,
                "description": f["description"].as_str().unwrap_or(""),
                "inputSchema": f.get("parameters").cloned().unwrap_or_else(|| json!({
                    "type": "object",
                    "properties": {}
                }))
            }))
        })
        .collect()
}

/// Central MCP output redaction layer (RH-004): enforces secret and password redaction
/// across ALL MCP output paths (`resources/list`, `resources/read`, `prompts/list`,
/// `prompts/get`, `tools/call`) even when local display redaction toggles are turned off.
pub(crate) fn redact_mcp_text(
    configs: &std::collections::HashMap<String, String>,
    text: &str,
) -> String {
    let mut guardrails = hermes_tools::GuardrailConfig::from_configs(configs);
    guardrails.redact_secrets = true;
    guardrails.redact_passwords = true;
    guardrails.redact_output(text)
}

/// Resolves active skills visible to MCP, prioritizing profile-/DB-local `<db_dir>/skills`
/// ahead of global skill roots so isolated profiles and tests resolve deterministically.
fn resolve_mcp_skills(
    agent: &AgentLoop,
    configs: &std::collections::HashMap<String, String>,
) -> Vec<(String, Option<String>, Option<std::path::PathBuf>)> {
    let mut merged: std::collections::BTreeMap<String, (Option<String>, Option<std::path::PathBuf>)> =
        std::collections::BTreeMap::new();
    let db = agent.db.current();
    if let Some(db_path) = db.db_file_path()
        && let Some(parent) = db_path.parent()
    {
        let local_skills = parent.join("skills");
        if local_skills.is_dir() {
            for (name, desc, path) in hermes_agent::resolve_active_skills_with_paths_from_roots(
                configs,
                &[local_skills],
            ) {
                merged.entry(name).or_insert((desc, path));
            }
        }
    }
    for (name, desc, path) in hermes_agent::resolve_active_skills_with_paths(configs) {
        merged.entry(name).or_insert((desc, path));
    }
    merged.into_iter().map(|(n, (d, p))| (n, d, p)).collect()
}

fn list_resources(agent: &AgentLoop, opts: &McpServerOptions) -> Vec<Value> {
    let db = agent.db.current();
    let configs = db.get_all_configs().unwrap_or_default();
    let eff = resolve_effective_client_options(opts, &configs);
    let mut resources = Vec::new();
    // RH-006: Private memory & session resources are NOT exposed externally by default.
    if eff.expose_private_resources {
        resources.extend([
            json!({
                "uri": "hermes://memory/MEMORY.md",
                "name": "Agent Memory",
                "description": "Persistent cross-session agent memory notes",
                "mimeType": "text/markdown"
            }),
            json!({
                "uri": "hermes://memory/USER.md",
                "name": "User Profile Memory",
                "description": "User preferences and personal context",
                "mimeType": "text/markdown"
            }),
            json!({
                "uri": "hermes://sessions",
                "name": "Sessions Index",
                "description": "Recent Hermes sessions in StateDb",
                "mimeType": "application/json"
            }),
        ]);
    }
    for (name, desc, _) in resolve_mcp_skills(agent, &configs) {
        let safe_desc = redact_mcp_text(&configs, desc.as_deref().unwrap_or(""));
        resources.push(json!({
            "uri": format!("hermes://skills/{name}"),
            "name": format!("Skill: {name}"),
            "description": safe_desc,
            "mimeType": "text/markdown"
        }));
    }
    resources
}

fn read_resource(
    agent: &AgentLoop,
    opts: &McpServerOptions,
    uri: &str,
) -> Result<Vec<Value>, (i64, String)> {
    let db = agent.db.current();
    let configs = db.get_all_configs().unwrap_or_default();
    let eff = resolve_effective_client_options(opts, &configs);
    let root = hermes_state::StateDb::state_root_dir();
    let profile_name = db.profile_name();
    let profile_dir = db
        .db_file_path()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .or_else(|| {
            hermes_state::StateDb::profile_db_path(&profile_name)
                .parent()
                .map(|p| p.to_path_buf())
        })
        .unwrap_or_else(|| root.clone());

    match uri {
        "hermes://memory/MEMORY.md" | "hermes://memory/USER.md" => {
            if !eff.expose_private_resources {
                return Err((
                    -32001,
                    "Private MCP resource access denied (enable --expose-private-resources or mcp.server.expose_private_resources=true)".to_string(),
                ));
            }
            let fname = uri.rsplit('/').next().unwrap_or("MEMORY.md");
            // Named profiles NEVER fall back to default root MEMORY.md/USER.md (prevents cross-profile leak).
            let text = if profile_name.eq_ignore_ascii_case("default") {
                std::fs::read_to_string(profile_dir.join(fname))
                    .or_else(|_| std::fs::read_to_string(root.join(fname)))
                    .unwrap_or_default()
            } else {
                std::fs::read_to_string(profile_dir.join(fname)).unwrap_or_default()
            };
            Ok(vec![json!({
                "uri": uri,
                "mimeType": "text/markdown",
                "text": redact_mcp_text(&configs, &text)
            })])
        }
        "hermes://sessions" => {
            if !eff.expose_private_resources {
                return Err((
                    -32001,
                    "Private MCP resource access denied (enable --expose-private-resources or mcp.server.expose_private_resources=true)".to_string(),
                ));
            }
            let list = db.list_sessions().unwrap_or_default();
            let raw = serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".to_string());
            Ok(vec![json!({
                "uri": uri,
                "mimeType": "application/json",
                "text": redact_mcp_text(&configs, &raw)
            })])
        }
        s if s.starts_with("hermes://sessions/") => {
            if !eff.expose_private_resources {
                return Err((
                    -32001,
                    "Private MCP resource access denied (enable --expose-private-resources or mcp.server.expose_private_resources=true)".to_string(),
                ));
            }
            let sid = s.trim_start_matches("hermes://sessions/");
            match db.get_messages(sid) {
                Ok(msgs) => {
                    let raw =
                        serde_json::to_string_pretty(&msgs).unwrap_or_else(|_| "[]".to_string());
                    Ok(vec![json!({
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": redact_mcp_text(&configs, &raw)
                    })])
                }
                Err(e) => Err((-32002, format!("Session '{sid}' unreadable: {e}"))),
            }
        }
        s if s.starts_with("hermes://skills/") => {
            let target = s.trim_start_matches("hermes://skills/");
            for (name, _, path_opt) in resolve_mcp_skills(agent, &configs) {
                if name.eq_ignore_ascii_case(target)
                    && let Some(p) = path_opt
                    && let Ok(md) = std::fs::read_to_string(p)
                {
                    return Ok(vec![json!({
                        "uri": uri,
                        "mimeType": "text/markdown",
                        "text": redact_mcp_text(&configs, &md)
                    })]);
                }
            }
            Err((-32002, format!("Skill resource not found: {target}")))
        }
        _ => Err((-32002, format!("Unknown resource URI: {uri}"))),
    }
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

/// Processes one MCP JSON-RPC 2.0 request/notification. Returns `None` for notifications.
pub async fn handle_mcp_rpc_message(
    agent: &Arc<AgentLoop>,
    opts: &McpServerOptions,
    msg: &Value,
) -> Option<Value> {
    let method = msg["method"].as_str().unwrap_or("");
    let id_opt = msg.get("id").cloned().filter(|v| !v.is_null());
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    if method == "notifications/initialized" || id_opt.is_none() && method.starts_with("notifications/") {
        return None;
    }
    let id = id_opt.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(rpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "rainbow-hermes-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Rainbow Hermes tool, memory, session, and skills MCP server."
            }),
        )),
        "ping" => Some(rpc_ok(id, json!({}))),
        "tools/list" => {
            let configs = agent.db.current().get_all_configs().unwrap_or_default();
            let allowed = resolve_exposed_tools_with_configs(opts, &configs);
            let tools = build_mcp_tools_list(&allowed);
            Some(rpc_ok(id, json!({ "tools": tools })))
        }
        "tools/call" => {
            let tool_name = params["name"].as_str().unwrap_or("").trim();
            if tool_name.is_empty() {
                return Some(rpc_err(id, -32602, "params.name is required"));
            }
            let configs = agent.db.current().get_all_configs().unwrap_or_default();
            let allowed = resolve_exposed_tools_with_configs(opts, &configs);
            if !allowed.contains(tool_name) {
                return Some(rpc_err(
                    id,
                    -32602,
                    format!("Tool '{tool_name}' is not exposed by this MCP server"),
                ));
            }
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let cur_db = agent.db.current();
            let db_mode = cur_db
                .get_config("security.approval_mode")
                .ok()
                .flatten()
                .or_else(|| cur_db.get_config("permissions.approval_mode").ok().flatten())
                .or_else(|| cur_db.get_config("approvals.mode").ok().flatten())
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let ov_mode = opts
                .approval_mode_override
                .as_deref()
                .map(|m| m.trim().to_ascii_lowercase());
            let is_manual_like = |m: &str| {
                matches!(
                    m,
                    "manual" | "manuell" | "immer" | "always" | "ask" | "plan" | "strict"
                )
            };
            let approval_mode = if opts.read_only
                || is_manual_like(db_mode.as_str())
                || ov_mode.as_deref().is_some_and(is_manual_like)
            {
                "manual"
            } else if let Some(ref ov) = ov_mode {
                match ov.as_str() {
                    "auto" | "off" => "auto",
                    "smart" => "smart",
                    _ => "manual",
                }
            } else if !is_read_only_exposed_tool(tool_name) {
                // RH-005: Mutating MCP tool calls default to explicit manual approval unless
                // explicitly opted into another mode via approval_mode_override.
                "manual"
            } else {
                "smart"
            };
            let (_summary, raw_output) = agent
                .execute_single_tool("mcp-server", tool_name, &args, &allowed, approval_mode)
                .await;
            let output = redact_mcp_text(&configs, &raw_output);
            let is_error = output.starts_with("Fehler:")
                || output.contains("\"ok\":false")
                || output.contains("\"ok\": false");
            Some(rpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": output }],
                    "isError": is_error
                }),
            ))
        }
        "resources/list" => {
            let resources = list_resources(agent, opts);
            Some(rpc_ok(id, json!({ "resources": resources })))
        }
        "resources/read" => {
            let uri = params["uri"].as_str().unwrap_or("").trim();
            if uri.is_empty() {
                return Some(rpc_err(id, -32602, "params.uri is required"));
            }
            match read_resource(agent, opts, uri) {
                Ok(contents) => Some(rpc_ok(id, json!({ "contents": contents }))),
                Err((code, msg)) => Some(rpc_err(id, code, msg)),
            }
        }
        "prompts/list" => {
            let configs = agent.db.current().get_all_configs().unwrap_or_default();
            let prompts: Vec<Value> = resolve_mcp_skills(agent, &configs)
                .into_iter()
                .map(|(name, desc, _)| {
                    let safe_desc = redact_mcp_text(&configs, desc.as_deref().unwrap_or(""));
                    json!({
                        "name": name,
                        "description": safe_desc,
                        "arguments": []
                    })
                })
                .collect();
            Some(rpc_ok(id, json!({ "prompts": prompts })))
        }
        "prompts/get" => {
            let name = params["name"].as_str().unwrap_or("").trim();
            let configs = agent.db.current().get_all_configs().unwrap_or_default();
            for (sname, desc, path_opt) in resolve_mcp_skills(agent, &configs)
            {
                if sname.eq_ignore_ascii_case(name) {
                    let md = path_opt
                        .and_then(|p| std::fs::read_to_string(p).ok())
                        .unwrap_or_default();
                    let safe_desc = redact_mcp_text(&configs, desc.as_deref().unwrap_or(""));
                    let safe_md = redact_mcp_text(&configs, &md);
                    return Some(rpc_ok(
                        id,
                        json!({
                            "description": safe_desc,
                            "messages": [{
                                "role": "user",
                                "content": { "type": "text", "text": safe_md }
                            }]
                        }),
                    ));
                }
            }
            Some(rpc_err(id, -32602, format!("Prompt/Skill '{name}' not found")))
        }
        _ => Some(rpc_err(id, -32601, format!("Method not found: {method}"))),
    }
}

/// Runs the MCP server over generic async NDJSON streams (`tokio::io::duplex` in tests, `stdin`/`stdout` in production).
pub async fn serve_mcp_streams<R, W>(
    reader: R,
    mut writer: W,
    agent: Arc<AgentLoop>,
    opts: McpServerOptions,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            let err = serde_json::to_string(&rpc_err(Value::Null, -32700, "Parse error"))?;
            writer.write_all(err.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
            continue;
        };
        if let Some(resp) = handle_mcp_rpc_message(&agent, &opts, &msg).await {
            let encoded = serde_json::to_string(&resp)?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Starts the stdio MCP server (`hermes mcp serve`).
pub async fn run_stdio_mcp_server(agent: Arc<AgentLoop>, opts: McpServerOptions) -> Result<()> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_mcp_streams(stdin, stdout, agent, opts).await
}

/// `POST /api/mcp/serve` — Streamable HTTP MCP Server endpoint (protected by `token_gate`).
///
/// Security defaults for HTTP transport (RH-005 & RH-006):
/// - Gateway authentication MUST ALWAYS be configured and valid (fails closed with 401/403
///   even for read-only tools and local resource reads)
/// - `read_only = true` unless `mcp.server.allow_write` is explicitly `true`/`1`
/// - `expose_private_resources = false` unless `mcp.server.expose_private_resources` is `true`/`1`
/// - Optional per-client identity header `X-Hermes-Mcp-Client` narrows tools/resources per client
/// - Default `approval_mode` for HTTP writes is `"manual"` unless explicitly opted into `"smart"`
pub async fn mcp_serve_http_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(msg): Json<Value>,
) -> Response {
    let cur = state.db.current();
    let cfg_bool = |key: &str| -> bool {
        cur.get_config(key)
            .ok()
            .flatten()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
    };
    let allow_write = cfg_bool("mcp.server.allow_write");
    let all_tools = cfg_bool("mcp.server.all_tools");
    let expose_private_resources = cfg_bool("mcp.server.expose_private_resources");
    let toolset = cur
        .get_config("mcp.server.toolset")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let auth_configured = state.is_auth_configured();
    if !auth_configured {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "jsonrpc": "2.0",
                "id": msg.get("id").cloned().unwrap_or(Value::Null),
                "error": {
                    "code": -32001,
                    "message": "HTTP MCP server requires gateway authentication for all operations including read-only and resources (set HERMES_GATEWAY_TOKEN or gateway.token)"
                }
            })),
        )
            .into_response();
    }

    let client_id = headers
        .get("x-hermes-mcp-client")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_mcp_client_id);

    let http_approval_override = cur
        .get_config("mcp.server.approval_mode")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some("manual".to_string()));

    let opts = McpServerOptions {
        toolset,
        all_tools,
        read_only: !allow_write,
        approval_mode_override: http_approval_override,
        client_id,
        expose_private_resources,
    };
    let active_agent = state.active_agent();
    match handle_mcp_rpc_message(&active_agent, &opts, &msg).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_state::StateDb;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn mcp_server_duplex_initialize_tools_call_resources_and_prompts() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("hermes.db");
        let db = Arc::new(StateDb::open(&db_path)?);
        db.create_session("s1", "chat", Some("qwen3"))?;
        let agent = Arc::new(AgentLoop::new(db));

        let (client_read, server_write) = tokio::io::duplex(64 * 1024);
        let (server_read, mut client_write) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            serve_mcp_streams(
                BufReader::new(server_read),
                server_write,
                agent,
                McpServerOptions::default(),
            )
            .await
        });

        let mut reader = BufReader::new(client_read).lines();

        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n")
            .await?;
        let init: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        assert_eq!(init["result"]["serverInfo"]["name"], "rainbow-hermes-mcp");

        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await?;

        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
            .await?;
        let tools_res: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        let tools = tools_res["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "web_search"));
        assert!(tools.iter().any(|t| t["name"] == "skills_list"));
        assert!(!tools.iter().any(|t| t["name"] == "terminal_exec"), "curated mode hides terminal_exec");

        // Disallowed tool call must fail closed
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"terminal_exec\",\"arguments\":{\"cmd\":\"whoami\"}}}\n")
            .await?;
        let blocked: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        assert!(blocked.get("error").is_some(), "{blocked}");

        // Allowed tool call executes cleanly (`skills_list`)
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"skills_list\",\"arguments\":{}}}\n")
            .await?;
        let call_res: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        assert_eq!(call_res["result"]["isError"], false, "{call_res}");

        // resources/read on private hermes://sessions fails closed by default (RH-006)
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/read\",\"params\":{\"uri\":\"hermes://sessions\"}}\n")
            .await?;
        let res_read: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        assert_eq!(res_read["error"]["code"], -32001, "{res_read}");

        drop(client_write);
        server_task.await??;
        Ok(())
    }

    fn make_mcp_agent() -> (tempfile::TempDir, Arc<StateDb>, Arc<AgentLoop>) {
        let tmp = tempfile::tempdir().unwrap();
        let db = Arc::new(StateDb::open(tmp.path().join("hermes.db")).unwrap());
        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        (tmp, db, agent)
    }

    async fn spawn_mcp_http_gateway(
        db: Arc<StateDb>,
        agent: Arc<AgentLoop>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use axum::extract::ConnectInfo;
        let remote = Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote, 0);
        let router = crate::GatewayServer::create_router(state).layer(axum::middleware::from_fn(
            |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                req.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    42123,
                ))));
                next.run(req).await
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, router.into_make_service()).await;
        });
        (format!("http://127.0.0.1:{port}"), h)
    }

    #[tokio::test]
    async fn mcp_ping_returns_empty_object() {
        let (_t, _db, agent) = make_mcp_agent();
        let r = handle_mcp_rpc_message(&agent, &McpServerOptions::default(), &json!({"jsonrpc":"2.0","id":7,"method":"ping"})).await.unwrap();
        assert_eq!(r["id"], 7);
        assert_eq!(r["result"], json!({}));
    }

    #[tokio::test]
    async fn mcp_malformed_json_and_unknown_method_return_standard_codes() {
        let (_t, _db, agent) = make_mcp_agent();
        let (cr, sw) = tokio::io::duplex(16 * 1024);
        let (sr, mut cw) = tokio::io::duplex(16 * 1024);
        let srv = tokio::spawn(async move {
            serve_mcp_streams(BufReader::new(sr), sw, agent, McpServerOptions::default()).await
        });
        let mut lines = BufReader::new(cr).lines();

        cw.write_all(b"{bad\n").await.unwrap();
        let parse_err: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(parse_err["error"]["code"], -32700);

        cw.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"nonexistent/op\"}\n").await.unwrap();
        let meth_err: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(meth_err["error"]["code"], -32601);

        drop(cw);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn mcp_tools_call_validation_and_unknown_resource_or_prompt_errors() {
        let (_t, _db, agent) = make_mcp_agent();
        let opts = McpServerOptions::default();

        let empty_name = handle_mcp_rpc_message(&agent, &opts, &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}})).await.unwrap();
        assert_eq!(empty_name["error"]["code"], -32602);

        let unknown_tool = handle_mcp_rpc_message(&agent, &opts, &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"does_not_exist"}})).await.unwrap();
        assert_eq!(unknown_tool["error"]["code"], -32602);

        let res_list = handle_mcp_rpc_message(&agent, &opts, &json!({"jsonrpc":"2.0","id":3,"method":"resources/list"})).await.unwrap();
        let res_arr = res_list["result"]["resources"].as_array().unwrap();
        // RH-006: default resources/list must NOT advertise private memory/sessions
        assert!(!res_arr.iter().any(|r| {
            let u = r["uri"].as_str().unwrap_or("");
            u.starts_with("hermes://memory/") || u.starts_with("hermes://sessions")
        }));

        let bad_res = handle_mcp_rpc_message(&agent, &opts, &json!({"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"hermes://nope"}})).await.unwrap();
        assert!(bad_res.get("error").is_some());

        let prompts = handle_mcp_rpc_message(&agent, &opts, &json!({"jsonrpc":"2.0","id":5,"method":"prompts/list"})).await.unwrap();
        assert!(prompts["result"]["prompts"].is_array());

        let bad_prompt = handle_mcp_rpc_message(&agent, &opts, &json!({"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"no-such-skill"}})).await.unwrap();
        assert_eq!(bad_prompt["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn mcp_read_only_hides_and_blocks_write_tools_even_when_all_tools_enabled() {
        let (_t, _db, agent) = make_mcp_agent();
        let ro_opts = McpServerOptions {
            toolset: None,
            all_tools: true,
            read_only: true,
            approval_mode_override: None,
            ..Default::default()
        };
        let list = handle_mcp_rpc_message(&agent, &ro_opts, &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await.unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert!(!tools.iter().any(|t| t["name"] == "write_file"));
        assert!(!tools.iter().any(|t| t["name"] == "terminal_exec"));

        let blocked = handle_mcp_rpc_message(&agent, &ro_opts, &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs_write","arguments":{"path":"x.txt","content":"hi"}}})).await.unwrap();
        assert_eq!(blocked["error"]["code"], -32602);

        let rw_opts = McpServerOptions {
            toolset: None,
            all_tools: true,
            read_only: false,
            approval_mode_override: None,
            ..Default::default()
        };
        let list_rw = handle_mcp_rpc_message(&agent, &rw_opts, &json!({"jsonrpc":"2.0","id":3,"method":"tools/list"})).await.unwrap();
        let rw_tools = list_rw["result"]["tools"].as_array().unwrap();
        assert!(rw_tools.iter().any(|t| t["name"] == "fs_write"));
        assert!(rw_tools.iter().any(|t| t["name"] == "terminal_exec"));
    }

    #[tokio::test]
    async fn mcp_db_manual_approval_floor_overrides_smart_on_mutating_tool() {
        let (tmp, db, agent) = make_mcp_agent();
        db.set_config("security.approval_mode", "manual").unwrap();
        db.set_config("security.approval_timeout", "1").unwrap();
        let target = tmp.path().join("mcp_guarded.txt");

        let opts = McpServerOptions {
            toolset: None,
            all_tools: true,
            read_only: false,
            approval_mode_override: Some("smart".into()),
            ..Default::default()
        };
        let res = handle_mcp_rpc_message(
            &agent,
            &opts,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "fs_write",
                    "arguments": { "path": target.to_string_lossy(), "content": "should not write" }
                }
            }),
        )
        .await
        .unwrap();
        assert!(!target.exists(), "DB manual floor must prevent smart auto-execution: {res}");
        assert!(
            res["result"]["content"][0]["text"].as_str().unwrap_or("").contains("Freigabe")
                || res["result"]["isError"] == true,
            "{res}"
        );
    }

    #[tokio::test]
    async fn mcp_http_default_read_only_blocks_writes_and_fails_closed_without_auth() {
        let (_t, db, agent) = make_mcp_agent();
        let (base, h) = spawn_mcp_http_gateway(Arc::clone(&db), Arc::clone(&agent)).await;
        let client = reqwest::Client::new();

        // RH-006: Even default read-only HTTP MCP MUST fail closed without gateway auth (401 via router, 403 direct)
        let unauth_ro = client
            .post(format!("{base}/api/mcp/serve"))
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_ro.status(), reqwest::StatusCode::UNAUTHORIZED);
        let direct_state_ro = AppState::new(Arc::clone(&agent), Arc::clone(&db), Arc::new(crate::RemoteSessionManager::new()), 0);
        let direct_resp_ro = mcp_serve_http_handler(
            State(direct_state_ro),
            axum::http::HeaderMap::new(),
            Json(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
        )
        .await;
        assert_eq!(direct_resp_ro.status(), StatusCode::FORBIDDEN);

        // Enabling allow_write or all_tools WITHOUT gateway auth token MUST also fail closed (401 in token_gate AND 403 in direct handler)
        db.set_config("mcp.server.allow_write", "true").unwrap();
        let unauth_write = client
            .post(format!("{base}/api/mcp/serve"))
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_write.status(), reqwest::StatusCode::UNAUTHORIZED);
        let direct_state = AppState::new(Arc::clone(&agent), Arc::clone(&db), Arc::new(crate::RemoteSessionManager::new()), 0);
        let direct_resp = mcp_serve_http_handler(
            State(direct_state),
            axum::http::HeaderMap::new(),
            Json(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})),
        )
        .await;
        assert_eq!(direct_resp.status(), StatusCode::FORBIDDEN);

        db.set_config("mcp.server.allow_write", "false").unwrap();
        db.set_config("mcp.server.all_tools", "true").unwrap();
        let unauth_all = client
            .post(format!("{base}/api/mcp/serve"))
            .json(&json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_all.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Configure gateway token -> unauthenticated loopback gets 401; Bearer token gets 200 (read-only still blocks terminal_exec)
        db.set_config("gateway.token", "mcp-secret-token").unwrap();
        let no_hdr = client
            .post(format!("{base}/api/mcp/serve"))
            .json(&json!({"jsonrpc":"2.0","id":4,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(no_hdr.status(), reqwest::StatusCode::UNAUTHORIZED);

        let ro_blocked: Value = client
            .post(format!("{base}/api/mcp/serve"))
            .header(reqwest::header::AUTHORIZATION, "Bearer mcp-secret-token")
            .json(&json!({"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"terminal_exec","arguments":{"cmd":"echo hi"}}}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(ro_blocked.get("error").is_some(), "{ro_blocked}");

        let with_hdr = client
            .post(format!("{base}/api/mcp/serve"))
            .header(reqwest::header::AUTHORIZATION, "Bearer mcp-secret-token")
            .json(&json!({"jsonrpc":"2.0","id":5,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(with_hdr.status(), reqwest::StatusCode::OK);
        let body: Value = with_hdr.json().await.unwrap();
        assert!(!body["result"]["tools"].as_array().unwrap().is_empty());

        h.abort();
    }

    #[tokio::test]
    async fn mcp_notifications_initialized_returns_none() {
        let (_t, _db, agent) = make_mcp_agent();
        assert!(
            handle_mcp_rpc_message(
                &agent,
                &McpServerOptions::default(),
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            )
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn mcp_toolset_filter_restricts_exposed_tools() {
        let (_t, _db, agent) = make_mcp_agent();
        let opts = McpServerOptions {
            toolset: Some("web".into()),
            all_tools: false,
            read_only: true,
            approval_mode_override: None,
            ..Default::default()
        };
        let list = handle_mcp_rpc_message(&agent, &opts, &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await.unwrap();
        let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"web_search"));
        assert!(!names.contains(&"fs_read"));
    }

    #[tokio::test]
    async fn mcp_resources_read_empty_uri_returns_32602() {
        let (_t, _db, agent) = make_mcp_agent();
        let res = handle_mcp_rpc_message(&agent, &McpServerOptions::default(), &json!({"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}})).await.unwrap();
        assert_eq!(res["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn mcp_resources_read_memory_and_sessions_succeed() {
        let (_t, db, agent) = make_mcp_agent();
        db.create_session("sess-mcp-r", "chat", None).unwrap();
        // Default denies private resources (RH-006)
        let denied = handle_mcp_rpc_message(&agent, &McpServerOptions::default(), &json!({"jsonrpc":"2.0","id":0,"method":"resources/read","params":{"uri":"hermes://sessions"}})).await.unwrap();
        assert_eq!(denied["error"]["code"], -32001, "{denied}");

        // Explicit opt-in allows reading memory & sessions
        let opt_in = McpServerOptions {
            expose_private_resources: true,
            ..Default::default()
        };
        let mem = handle_mcp_rpc_message(&agent, &opt_in, &json!({"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"hermes://memory/MEMORY.md"}})).await.unwrap();
        assert!(mem["result"]["contents"].is_array());
        let sess = handle_mcp_rpc_message(&agent, &opt_in, &json!({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"hermes://sessions"}})).await.unwrap();
        assert!(sess["result"]["contents"][0]["text"].as_str().unwrap().contains("sess-mcp-r"));
    }

    #[tokio::test]
    async fn mcp_http_defaults_approval_mode_to_manual_floor() {
        let (tmp, db, agent) = make_mcp_agent();
        db.set_config("gateway.token", "tok-floor").unwrap();
        db.set_config("mcp.server.allow_write", "true").unwrap();
        db.set_config("mcp.server.all_tools", "true").unwrap();
        db.set_config("security.approval_timeout", "1").unwrap();
        // Notice `mcp.server.approval_mode` NOT set -> HTTP handler defaults to `manual`!
        let target = tmp.path().join("http_manual_floor.txt");
        let (base, h) = spawn_mcp_http_gateway(Arc::clone(&db), Arc::clone(&agent)).await;
        let client = reqwest::Client::new();
        let resp: Value = client
            .post(format!("{base}/api/mcp/serve"))
            .header(reqwest::header::AUTHORIZATION, "Bearer tok-floor")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "fs_write",
                    "arguments": { "path": target.to_string_lossy(), "content": "blocked" }
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!target.exists(), "HTTP default manual approval must prevent silent overwrite: {resp}");
        assert!(resp["result"]["content"][0]["text"].as_str().unwrap_or("").contains("Freigabe") || resp["result"]["isError"] == true, "{resp}");
        h.abort();
    }

    #[tokio::test]
    async fn mcp_http_enforces_manual_floor_even_when_db_has_smart_or_auto_and_recognizes_aliases() {
        let (tmp, db, agent) = make_mcp_agent();
        db.set_config("gateway.token", "tok-floor-2").unwrap();
        db.set_config("mcp.server.allow_write", "true").unwrap();
        db.set_config("mcp.server.all_tools", "true").unwrap();
        db.set_config("security.approval_timeout", "1").unwrap();

        let (base, h) = spawn_mcp_http_gateway(Arc::clone(&db), Arc::clone(&agent)).await;
        let client = reqwest::Client::new();

        for permissive in ["smart", "auto"] {
            db.set_config("security.approval_mode", permissive).unwrap();
            let target = tmp.path().join(format!("http_floor_{permissive}.txt"));
            let resp: Value = client
                .post(format!("{base}/api/mcp/serve"))
                .header(reqwest::header::AUTHORIZATION, "Bearer tok-floor-2")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "fs_write",
                        "arguments": { "path": target.to_string_lossy(), "content": "blocked" }
                    }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(
                !target.exists(),
                "HTTP MCP must enforce manual floor even when security.approval_mode={permissive}: {resp}"
            );
            assert!(
                resp["result"]["content"][0]["text"].as_str().unwrap_or("").contains("Freigabe")
                    || resp["result"]["isError"] == true,
                "{resp}"
            );
        }

        // Also verify `approvals.mode` + `"ask"`, `"plan"`, `"manuell"`, `"strict"` act as a manual floor
        db.delete_config("security.approval_mode").unwrap();
        db.delete_config("permissions.approval_mode").unwrap();
        for strict_alias in ["ask", "plan", "manuell", "strict"] {
            db.set_config("approvals.mode", strict_alias).unwrap();
            let target = tmp.path().join(format!("alias_floor_{strict_alias}.txt"));
            let opts = McpServerOptions {
                toolset: None,
                all_tools: true,
                read_only: false,
                approval_mode_override: Some("smart".into()),
                ..Default::default()
            };
            let res = handle_mcp_rpc_message(
                &agent,
                &opts,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "fs_write",
                        "arguments": { "path": target.to_string_lossy(), "content": "blocked" }
                    }
                }),
            )
            .await
            .unwrap();
            assert!(
                !target.exists(),
                "approvals.mode='{strict_alias}' must enforce manual floor: {res}"
            );
        }

        h.abort();
    }

    #[tokio::test]
    async fn mcp_http_profile_scope_runs_before_token_gate_for_target_profile() {
        use axum::extract::ConnectInfo;

        let (_tmp_def, db_default, agent_default) = make_mcp_agent();
        let (_tmp_oth, db_other, agent_other) = make_mcp_agent();
        // Default profile has neither allow_write nor gateway.token; `other` has allow_write + all_tools + token!
        db_other.set_config("mcp.server.allow_write", "true").unwrap();
        db_other.set_config("mcp.server.all_tools", "true").unwrap();
        db_other.set_config("gateway.token", "secret").unwrap();

        let remote = Arc::new(crate::RemoteSessionManager::new());
        let mut state = AppState::new(agent_default, db_default, remote, 0);
        state.api_token = None;
        let cron_other = Arc::new(crate::bots_and_cron::CronScheduler::with_persistence(Arc::clone(&db_other)));
        state.profile_pool.seed("other", Arc::clone(&db_other), Arc::clone(&agent_other), cron_other);

        let router = crate::GatewayServer::create_router(state).layer(axum::middleware::from_fn(
            |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                req.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    42124,
                ))));
                next.run(req).await
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, router.into_make_service()).await;
        });
        let base = format!("http://127.0.0.1:{port}");
        let client = reqwest::Client::new();

        // Without credentials -> 401 because profile_scope_middleware scopes `other` BEFORE token_gate!
        let unauth = client
            .post(format!("{base}/api/mcp/serve"))
            .header("X-Hermes-Profile", "other")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // With `Bearer secret` -> 200 and exposes write tools from `other` profile!
        let authed = client
            .post(format!("{base}/api/mcp/serve"))
            .header("X-Hermes-Profile", "other")
            .header(reqwest::header::AUTHORIZATION, "Bearer secret")
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(authed.status(), reqwest::StatusCode::OK);
        let body: Value = authed.json().await.unwrap();
        let tools = body["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "fs_write"), "{body}");

        h.abort();
    }

    #[tokio::test]
    async fn sec_706_mcp_prompts_get_redacts_secrets_in_skill_file_and_matches_resources_read() {
        let (tmp, db, agent) = make_mcp_agent();
        // Even if local terminal redaction toggles are explicitly disabled, the central MCP
        // redaction layer (RH-004) MUST still redact all secrets on external MCP responses.
        db.set_config("permissions.redact_api_keys", "false").unwrap();
        db.set_config("permissions.redact_passwords", "false").unwrap();
        db.set_config("security.redact_secrets", "false").unwrap();

        let skill_dir = tmp.path().join("skills").join("sec706-audit-skill");
        std::fs::create_dir_all(&skill_dir).unwrap();
        let secret_openai = "sk-proj-SEC706SyntheticOpenAIKey9876543210";
        let secret_github = "ghp_SEC706SyntheticGithubToken1234567890";
        let secret_aws = "AKIAIOSFODNN7SEC706X";
        let secret_gitlab = "glpat-SEC706SyntheticGitLabToken9999";
        let secret_bearer = "Bearer eyJhbGciOiJIUzI1NiJ9.SEC706SyntheticPayload";
        let secret_pass = "SuperSecretDbPass706!";
        let secret_pem = "MIIEowIBAAKCAQEASEC706SyntheticPrivateKey";
        let skill_md = format!(
            "---\nname: sec706-audit-skill\ndescription: Skill with leaked token {secret_openai}\n---\n\n\
             # Safe Heading\n\
             OpenAI: {secret_openai}\n\
             GitHub: {secret_github}\n\
             AWS: {secret_aws}\n\
             GitLab: {secret_gitlab}\n\
             Header: {secret_bearer}\n\
             db_password={secret_pass}\n\
             -----BEGIN RSA PRIVATE KEY-----\n{secret_pem}\n-----END RSA PRIVATE KEY-----\n\
             Benign instruction: summarize git diff cleanly.\n"
        );
        std::fs::write(skill_dir.join("SKILL.md"), &skill_md).unwrap();

        let opts = McpServerOptions::default();

        // 1. prompts/get MUST redact both description and markdown body identically to resources/read
        let prompt_res = handle_mcp_rpc_message(
            &agent,
            &opts,
            &json!({
                "jsonrpc": "2.0",
                "id": 7061,
                "method": "prompts/get",
                "params": { "name": "sec706-audit-skill" }
            }),
        )
        .await
        .unwrap();
        let prompt_desc = prompt_res["result"]["description"].as_str().unwrap_or("");
        let prompt_text = prompt_res["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap_or("");

        // 2. resources/read on the exact same skill
        let res_read = handle_mcp_rpc_message(
            &agent,
            &opts,
            &json!({
                "jsonrpc": "2.0",
                "id": 7062,
                "method": "resources/read",
                "params": { "uri": "hermes://skills/sec706-audit-skill" }
            }),
        )
        .await
        .unwrap();
        let resource_text = res_read["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or("");

        assert_eq!(
            prompt_text, resource_text,
            "prompts/get and resources/read MUST apply the exact same redaction layer (RH-004)"
        );
        assert!(
            prompt_text.contains("Benign instruction: summarize git diff cleanly."),
            "non-sensitive skill prose must remain intact: {prompt_text}"
        );
        assert!(
            !prompt_desc.contains("SEC706SyntheticOpenAIKey"),
            "prompts/get description must redact secrets: {prompt_desc}"
        );
        for leaked in [
            "SEC706SyntheticOpenAIKey",
            "SEC706SyntheticGithubToken",
            secret_aws,
            "SEC706SyntheticGitLabToken",
            "SEC706SyntheticPayload",
            secret_pass,
            secret_pem,
        ] {
            assert!(
                !prompt_text.contains(leaked),
                "prompts/get leaked secret '{leaked}': {prompt_text}"
            );
            assert!(
                !resource_text.contains(leaked),
                "resources/read leaked secret '{leaked}': {resource_text}"
            );
        }

        // 3. prompts/list and resources/list descriptions must also redact secrets
        let prompts_list = handle_mcp_rpc_message(
            &agent,
            &opts,
            &json!({"jsonrpc": "2.0", "id": 7063, "method": "prompts/list"}),
        )
        .await
        .unwrap();
        let prompts_json = serde_json::to_string(&prompts_list).unwrap();
        assert!(
            !prompts_json.contains("SEC706SyntheticOpenAIKey"),
            "prompts/list leaked secret in description: {prompts_json}"
        );

        let resources_list = handle_mcp_rpc_message(
            &agent,
            &opts,
            &json!({"jsonrpc": "2.0", "id": 7064, "method": "resources/list"}),
        )
        .await
        .unwrap();
        let resources_json = serde_json::to_string(&resources_list).unwrap();
        assert!(
            !resources_json.contains("SEC706SyntheticOpenAIKey"),
            "resources/list leaked secret in description: {resources_json}"
        );

        // 4. tools/call output also passes through central MCP redaction layer (fs_read on a file with secret)
        let secret_file = tmp.path().join("leaked_note.txt");
        std::fs::write(&secret_file, format!("token={secret_openai}\nok_line=yes\n")).unwrap();
        let rw_read_opts = McpServerOptions {
            toolset: None,
            all_tools: true,
            read_only: true,
            approval_mode_override: None,
            ..Default::default()
        };
        let call_res = handle_mcp_rpc_message(
            &agent,
            &rw_read_opts,
            &json!({
                "jsonrpc": "2.0",
                "id": 7065,
                "method": "tools/call",
                "params": {
                    "name": "fs_read",
                    "arguments": { "path": secret_file.to_string_lossy() }
                }
            }),
        )
        .await
        .unwrap();
        let call_text = call_res["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            !call_text.contains("SEC706SyntheticOpenAIKey"),
            "tools/call output must pass through central MCP redaction: {call_text}"
        );
    }

    #[tokio::test]
    async fn sec_707_mcp_default_config_blocks_mutating_tools_and_enforces_client_scoping() {
        let (tmp, db, agent) = make_mcp_agent();
        let default_opts = McpServerOptions::default();
        assert!(
            default_opts.read_only,
            "RH-005: McpServerOptions::default() MUST default to read_only = true"
        );

        // 1. Default tools/list must NOT expose ANY mutating tools (including kanban_* writes)
        let list = handle_mcp_rpc_message(
            &agent,
            &default_opts,
            &json!({"jsonrpc":"2.0","id":7071,"method":"tools/list"}),
        )
        .await
        .unwrap();
        let names: HashSet<String> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect();
        assert!(names.contains("web_search"), "{names:?}");
        assert!(names.contains("skills_list"), "{names:?}");
        assert!(names.contains("kanban_list"), "{names:?}");
        for forbidden in [
            "kanban_create",
            "kanban_complete",
            "kanban_schedule",
            "kanban_block",
            "kanban_unblock",
            "kanban_link",
            "kanban_request_review",
            "kanban_request_changes",
            "kanban_comment",
            "kanban_heartbeat",
            "image_generate",
            "text_to_speech",
            "fs_write",
            "terminal_exec",
            "patch",
        ] {
            assert!(
                !names.contains(forbidden),
                "SEC-707: default MCP config MUST NOT expose mutating tool '{forbidden}': {names:?}"
            );
        }

        // 2. Direct tools/call on mutating kanban_create fails closed under default options
        let blocked_kanban = handle_mcp_rpc_message(
            &agent,
            &default_opts,
            &json!({
                "jsonrpc": "2.0",
                "id": 7072,
                "method": "tools/call",
                "params": { "name": "kanban_create", "arguments": { "title": "unauthorized" } }
            }),
        )
        .await
        .unwrap();
        assert_eq!(blocked_kanban["error"]["code"], -32602, "{blocked_kanban}");

        // 3. Explicit write opt-in (`read_only: false`) exposes kanban_create, while mutating
        //    fs_write still defaults to manual approval floor when approval_mode_override is None
        let write_opts = McpServerOptions {
            read_only: false,
            ..Default::default()
        };
        let rw_names = resolve_exposed_tools(&write_opts);
        assert!(rw_names.contains("kanban_create"));
        assert!(rw_names.contains("kanban_complete"));

        db.set_config("security.approval_timeout", "1").unwrap();
        let target = tmp.path().join("sec707_no_silent_write.txt");
        let all_write_opts = McpServerOptions {
            all_tools: true,
            read_only: false,
            approval_mode_override: None,
            ..Default::default()
        };
        let write_res = handle_mcp_rpc_message(
            &agent,
            &all_write_opts,
            &json!({
                "jsonrpc": "2.0",
                "id": 7073,
                "method": "tools/call",
                "params": {
                    "name": "fs_write",
                    "arguments": { "path": target.to_string_lossy(), "content": "nope" }
                }
            }),
        )
        .await
        .unwrap();
        assert!(
            !target.exists(),
            "mutating MCP tools must default to manual approval when no override is set: {write_res}"
        );

        // 4. Per-client policy narrows tools cleanly AND cannot escalate past server read_only=true
        db.set_config("mcp.server.clients.ci-bot.toolset", "web").unwrap();
        db.set_config("mcp.server.clients.ci-bot.allow_write", "true").unwrap();
        let client_ro_opts = McpServerOptions {
            read_only: true,
            client_id: Some("ci-bot".to_string()),
            ..Default::default()
        };
        let configs = db.get_all_configs().unwrap_or_default();
        let scoped = resolve_exposed_tools_with_configs(&client_ro_opts, &configs);
        assert!(scoped.contains("web_search"), "{scoped:?}");
        assert!(!scoped.contains("kanban_list"), "client toolset 'web' must hide kanban_list: {scoped:?}");
        assert!(!scoped.contains("kanban_create"), "client allow_write=true must NEVER escalate server read_only=true: {scoped:?}");

        // 5. Client allow_write=false narrows a writable server down to read-only for that client
        db.set_config("mcp.server.clients.auditor.allow_write", "false").unwrap();
        let auditor_opts = McpServerOptions {
            read_only: false,
            client_id: Some("auditor".to_string()),
            ..Default::default()
        };
        let configs2 = db.get_all_configs().unwrap_or_default();
        let auditor_tools = resolve_exposed_tools_with_configs(&auditor_opts, &configs2);
        assert!(auditor_tools.contains("kanban_list"));
        assert!(!auditor_tools.contains("kanban_create"), "client allow_write=false must enforce read-only: {auditor_tools:?}");
    }

    #[tokio::test]
    async fn sec_708_mcp_resources_require_auth_and_hide_private_data_by_default_without_cross_profile_leak() {
        let (tmp, db, agent) = make_mcp_agent();
        db.create_session("sec708-private-sess", "chat", None).unwrap();
        std::fs::write(tmp.path().join("MEMORY.md"), "Private note: launch code alpha").unwrap();
        let (base, h) = spawn_mcp_http_gateway(Arc::clone(&db), Arc::clone(&agent)).await;
        let client = reqwest::Client::new();

        // 1. Unauthenticated read-only resources/list and resources/read MUST return 401
        for method in ["resources/list", "resources/read"] {
            let unauth = client
                .post(format!("{base}/api/mcp/serve"))
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 7081,
                    "method": method,
                    "params": { "uri": "hermes://memory/MEMORY.md" }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                unauth.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "SEC-708: unauthenticated {method} MUST be rejected with 401"
            );
        }

        // 2. Authenticated HTTP MCP hides private resources by default
        db.set_config("gateway.token", "sec708-token").unwrap();
        let list_res: Value = client
            .post(format!("{base}/api/mcp/serve"))
            .header(reqwest::header::AUTHORIZATION, "Bearer sec708-token")
            .json(&json!({"jsonrpc": "2.0", "id": 7082, "method": "resources/list"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let listed_uris: Vec<&str> = list_res["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["uri"].as_str())
            .collect();
        assert!(!listed_uris.contains(&"hermes://memory/MEMORY.md"), "{listed_uris:?}");
        assert!(!listed_uris.contains(&"hermes://memory/USER.md"), "{listed_uris:?}");
        assert!(!listed_uris.contains(&"hermes://sessions"), "{listed_uris:?}");

        for private_uri in [
            "hermes://memory/MEMORY.md",
            "hermes://memory/USER.md",
            "hermes://sessions",
            "hermes://sessions/sec708-private-sess",
        ] {
            let denied: Value = client
                .post(format!("{base}/api/mcp/serve"))
                .header(reqwest::header::AUTHORIZATION, "Bearer sec708-token")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 7083,
                    "method": "resources/read",
                    "params": { "uri": private_uri }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(
                denied["error"]["code"], -32001,
                "SEC-708: private URI '{private_uri}' must be denied by default: {denied}"
            );
        }

        // 3. Explicit opt-in exposes private resources to authorized clients, while per-client
        //    `expose_private_resources=false` via X-Hermes-Mcp-Client narrows that client back to denied
        db.set_config("mcp.server.expose_private_resources", "true").unwrap();
        db.set_config("mcp.server.clients.limited-reader.expose_private_resources", "false")
            .unwrap();

        let allowed_mem: Value = client
            .post(format!("{base}/api/mcp/serve"))
            .header(reqwest::header::AUTHORIZATION, "Bearer sec708-token")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 7084,
                "method": "resources/read",
                "params": { "uri": "hermes://memory/MEMORY.md" }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            allowed_mem["result"]["contents"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("launch code alpha"),
            "{allowed_mem}"
        );

        let narrowed_client: Value = client
            .post(format!("{base}/api/mcp/serve"))
            .header(reqwest::header::AUTHORIZATION, "Bearer sec708-token")
            .header("X-Hermes-Mcp-Client", "limited-reader")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 7085,
                "method": "resources/read",
                "params": { "uri": "hermes://memory/MEMORY.md" }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            narrowed_client["error"]["code"], -32001,
            "per-client expose_private_resources=false must block private resources: {narrowed_client}"
        );

        // 4. Named profile without own MEMORY.md must NEVER leak default profile's MEMORY.md
        let named_dir = tmp.path().join("profiles").join("isolated_beta");
        std::fs::create_dir_all(&named_dir).unwrap();
        let named_db = Arc::new(
            StateDb::open_for_profile("isolated_beta", named_dir.join("hermes.db")).unwrap(),
        );
        let named_agent = Arc::new(AgentLoop::new(Arc::clone(&named_db)));
        let named_mem = handle_mcp_rpc_message(
            &named_agent,
            &McpServerOptions {
                expose_private_resources: true,
                ..Default::default()
            },
            &json!({
                "jsonrpc": "2.0",
                "id": 7086,
                "method": "resources/read",
                "params": { "uri": "hermes://memory/MEMORY.md" }
            }),
        )
        .await
        .unwrap();
        let named_text = named_mem["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            named_text.is_empty(),
            "named profile without own MEMORY.md must NOT fall back to default root MEMORY.md: {named_text}"
        );

        h.abort();
    }
}
