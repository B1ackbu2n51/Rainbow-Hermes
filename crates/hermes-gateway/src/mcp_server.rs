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

/// Curated safe default tool surface for external MCP clients (mirrors upstream `hermes_tools_mcp_server.py`).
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

#[derive(Debug, Clone, Default)]
pub struct McpServerOptions {
    pub toolset: Option<String>,
    pub all_tools: bool,
    pub read_only: bool,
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

fn list_resources(agent: &AgentLoop) -> Vec<Value> {
    let db = agent.db.current();
    let mut resources = vec![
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
    ];
    let configs = db.get_all_configs().unwrap_or_default();
    for (name, desc, _) in hermes_agent::resolve_active_skills_with_paths(&configs) {
        resources.push(json!({
            "uri": format!("hermes://skills/{name}"),
            "name": format!("Skill: {name}"),
            "description": desc.unwrap_or_default(),
            "mimeType": "text/markdown"
        }));
    }
    resources
}

fn read_resource(agent: &AgentLoop, uri: &str) -> Result<Vec<Value>, (i64, String)> {
    let db = agent.db.current();
    let root = hermes_state::StateDb::state_root_dir();
    let profile_dir = hermes_state::StateDb::profile_db_path(&db.profile_name())
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| root.clone());

    match uri {
        "hermes://memory/MEMORY.md" | "hermes://memory/USER.md" => {
            let fname = uri.rsplit('/').next().unwrap_or("MEMORY.md");
            let text = std::fs::read_to_string(profile_dir.join(fname))
                .or_else(|_| std::fs::read_to_string(root.join(fname)))
                .unwrap_or_default();
            Ok(vec![json!({
                "uri": uri,
                "mimeType": "text/markdown",
                "text": text
            })])
        }
        "hermes://sessions" => {
            let list = db.list_sessions().unwrap_or_default();
            Ok(vec![json!({
                "uri": uri,
                "mimeType": "application/json",
                "text": serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".to_string())
            })])
        }
        s if s.starts_with("hermes://sessions/") => {
            let sid = s.trim_start_matches("hermes://sessions/");
            match db.get_messages(sid) {
                Ok(msgs) => Ok(vec![json!({
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(&msgs).unwrap_or_else(|_| "[]".to_string())
                })]),
                Err(e) => Err((-32002, format!("Session '{sid}' unreadable: {e}"))),
            }
        }
        s if s.starts_with("hermes://skills/") => {
            let target = s.trim_start_matches("hermes://skills/");
            let configs = db.get_all_configs().unwrap_or_default();
            for (name, _, path_opt) in hermes_agent::resolve_active_skills_with_paths(&configs) {
                if name.eq_ignore_ascii_case(target)
                    && let Some(p) = path_opt
                    && let Ok(md) = std::fs::read_to_string(p)
                {
                    return Ok(vec![json!({
                        "uri": uri,
                        "mimeType": "text/markdown",
                        "text": md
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
            let allowed = resolve_exposed_tools(opts);
            let tools = build_mcp_tools_list(&allowed);
            Some(rpc_ok(id, json!({ "tools": tools })))
        }
        "tools/call" => {
            let tool_name = params["name"].as_str().unwrap_or("").trim();
            if tool_name.is_empty() {
                return Some(rpc_err(id, -32602, "params.name is required"));
            }
            let allowed = resolve_exposed_tools(opts);
            if !allowed.contains(tool_name) {
                return Some(rpc_err(
                    id,
                    -32602,
                    format!("Tool '{tool_name}' is not exposed by this MCP server"),
                ));
            }
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let approval_mode = if opts.read_only { "manual" } else { "smart" };
            let (_summary, output) = agent
                .execute_single_tool("mcp-server", tool_name, &args, &allowed, approval_mode)
                .await;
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
            let resources = list_resources(agent);
            Some(rpc_ok(id, json!({ "resources": resources })))
        }
        "resources/read" => {
            let uri = params["uri"].as_str().unwrap_or("").trim();
            if uri.is_empty() {
                return Some(rpc_err(id, -32602, "params.uri is required"));
            }
            match read_resource(agent, uri) {
                Ok(contents) => Some(rpc_ok(id, json!({ "contents": contents }))),
                Err((code, msg)) => Some(rpc_err(id, code, msg)),
            }
        }
        "prompts/list" => {
            let configs = agent.db.current().get_all_configs().unwrap_or_default();
            let prompts: Vec<Value> = hermes_agent::resolve_active_skills_with_paths(&configs)
                .into_iter()
                .map(|(name, desc, _)| {
                    json!({
                        "name": name,
                        "description": desc.unwrap_or_default(),
                        "arguments": []
                    })
                })
                .collect();
            Some(rpc_ok(id, json!({ "prompts": prompts })))
        }
        "prompts/get" => {
            let name = params["name"].as_str().unwrap_or("").trim();
            let configs = agent.db.current().get_all_configs().unwrap_or_default();
            for (sname, desc, path_opt) in hermes_agent::resolve_active_skills_with_paths(&configs)
            {
                if sname.eq_ignore_ascii_case(name) {
                    let md = path_opt
                        .and_then(|p| std::fs::read_to_string(p).ok())
                        .unwrap_or_default();
                    return Some(rpc_ok(
                        id,
                        json!({
                            "description": desc.unwrap_or_default(),
                            "messages": [{
                                "role": "user",
                                "content": { "type": "text", "text": md }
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
pub async fn mcp_serve_http_handler(
    State(state): State<AppState>,
    Json(msg): Json<Value>,
) -> Response {
    let opts = McpServerOptions::default();
    match handle_mcp_rpc_message(&state.agent, &opts, &msg).await {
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

        // resources/list & resources/read
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/read\",\"params\":{\"uri\":\"hermes://sessions\"}}\n")
            .await?;
        let res_read: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        let text = res_read["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(text.contains("s1"), "{text}");

        drop(client_write);
        server_task.await??;
        Ok(())
    }
}
