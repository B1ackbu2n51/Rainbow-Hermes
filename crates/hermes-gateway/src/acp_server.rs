//! Native Agent Client Protocol (ACP) JSON-RPC 2.0 Server (`hermes acp`).
//!
//! Enables editors (VS Code, Zed, JetBrains) to drive Rainbow Hermes over
//! newline-delimited JSON-RPC 2.0 (`stdin`/`stdout` or in-memory duplex streams).
//! Protocol surface:
//! - `initialize`, `authenticate`
//! - `session/new`, `session/list`, `session/load`, `session/resume`, `session/fork`
//! - `session/set_mode`, `session/set_model`, `session/prompt`, `session/cancel`
//! - Outbound `session/update` notifications (`agent_thought_chunk`, `agent_message_chunk`,
//!   `tool_call`, `tool_call_update`, `usage_update`, `user_message_chunk`).

use anyhow::Result;
use hermes_agent::AgentLoop;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

#[derive(Default)]
struct AcpRuntimeState {
    sessions_cwd: HashMap<String, String>,
    session_modes: HashMap<String, String>,
    session_models: HashMap<String, String>,
    /// Shared hook registry used to forward `emit_agent_event` deltas to active ACP prompt turns.
    active_sessions: HashMap<String, mpsc::UnboundedSender<Value>>,
    /// Active prompt turn refcount per session so concurrent prompts on the same `sessionId`
    /// do not prematurely silence each other's `session/update` notifications.
    active_turn_counts: HashMap<String, usize>,
    /// Sessions that received at least one real `agent_message_chunk` delta during the active turn.
    streamed_sessions: HashSet<String>,
}

fn map_approval_mode_label(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "auto" | "off" => "auto",
        "manual" | "always" | "ask" => "manual",
        "plan" => "plan",
        _ => "smart",
    }
}

fn build_modes_state(current: &str) -> Value {
    json!({
        "currentModeId": map_approval_mode_label(current),
        "availableModes": [
            { "id": "smart", "name": "Smart Approval", "description": "Read-only auto, destructive requires approval" },
            { "id": "auto", "name": "Auto", "description": "Auto-approve tool execution within guardrails" },
            { "id": "manual", "name": "Manual", "description": "Prompt before mutating/destructive operations" },
            { "id": "plan", "name": "Plan", "description": "Plan-only mode" },
        ]
    })
}

fn build_models_state(configs: &HashMap<String, String>, override_model: Option<&str>) -> Value {
    let current = override_model
        .map(str::to_string)
        .or_else(|| configs.get("model.default").cloned())
        .or_else(|| configs.get("model").cloned())
        .unwrap_or_else(|| "default".to_string());
    let mut available = vec![json!({ "modelId": current.clone(), "name": current.clone() })];
    if let Some(fb) = configs.get("fallback_model").filter(|s| !s.trim().is_empty() && *s != &current) {
        available.push(json!({ "modelId": fb, "name": format!("{fb} (fallback)") }));
    }
    json!({
        "currentModelId": current,
        "availableModels": available
    })
}

fn extract_prompt_text_and_attachments(params: &Value) -> (String, Vec<hermes_types::Attachment>) {
    let mut texts = Vec::new();
    let mut attachments = Vec::new();
    let blocks = params["prompt"]
        .as_array()
        .or_else(|| params["content"].as_array());
    if let Some(arr) = blocks {
        for block in arr {
            let btype = block["type"].as_str().unwrap_or("");
            match btype {
                "text" => {
                    if let Some(t) = block["text"].as_str() {
                        texts.push(t.to_string());
                    }
                }
                "resource" | "resource_link" => {
                    let uri = block["resource"]["uri"]
                        .as_str()
                        .or_else(|| block["uri"].as_str())
                        .unwrap_or("");
                    let body = block["resource"]["text"]
                        .as_str()
                        .or_else(|| block["text"].as_str())
                        .unwrap_or("");
                    if !body.is_empty() {
                        texts.push(format!("[Resource: {uri}]\n{body}"));
                    } else if !uri.is_empty() {
                        texts.push(format!("[Resource: {uri}]"));
                    }
                }
                "image" => {
                    if let Some(data) = block["data"].as_str() {
                        let mime = block["mimeType"].as_str().unwrap_or("image/png");
                        attachments.push(hermes_types::Attachment {
                            name: Some("acp-image".to_string()),
                            mime: Some(mime.to_string()),
                            data_url: if data.starts_with("data:") {
                                data.to_string()
                            } else {
                                format!("data:{mime};base64,{data}")
                            },
                            text_content: None,
                            size: None,
                            local_path: None,
                        });
                    }
                }
                _ => {
                    if let Some(t) = block["text"].as_str() {
                        texts.push(t.to_string());
                    }
                }
            }
        }
    } else if let Some(s) = params["prompt"].as_str().or_else(|| params["text"].as_str()) {
        texts.push(s.to_string());
    }
    (texts.join("\n\n"), attachments)
}

fn emit_rpc_notification(tx: &mpsc::UnboundedSender<Value>, method: &str, params: Value) {
    let _ = tx.send(json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params
    }));
}

fn rpc_ok(id: Option<Value>, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result
    })
}

fn rpc_err(id: Option<Value>, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": { "code": code, "message": message.into() }
    })
}

fn agent_event_to_acp_update(ev: &Value) -> Option<(String, Value)> {
    let sid = ev["session_id"].as_str()?.to_string();
    let etype = ev["type"].as_str().unwrap_or("");
    let update = match etype {
        "assistant_delta" | "agent_delta" | "stream_delta" => {
            let delta = ev["delta"].as_str().unwrap_or("");
            if delta.is_empty() {
                return None;
            }
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": delta }
            })
        }
        "reasoning_delta" => {
            let delta = ev["delta"].as_str().unwrap_or("");
            if delta.is_empty() {
                return None;
            }
            json!({
                "sessionUpdate": "agent_thought_chunk",
                "content": { "type": "text", "text": delta }
            })
        }
        "tool_start" | "tool_call" => json!({
            "sessionUpdate": "tool_call",
            "toolCallId": ev["tool_call_id"]
                .as_str()
                .or_else(|| ev["call_id"].as_str())
                .unwrap_or("tc_0"),
            "title": ev["tool"].as_str().or_else(|| ev["name"].as_str()).unwrap_or("tool"),
            "status": "in_progress",
            "rawInput": if !ev["args"].is_null() {
                ev["args"].clone()
            } else {
                ev["args_summary"].clone()
            }
        }),
        "tool_complete" | "tool_result" => json!({
            "sessionUpdate": "tool_call_update",
            "toolCallId": ev["tool_call_id"]
                .as_str()
                .or_else(|| ev["call_id"].as_str())
                .unwrap_or("tc_0"),
            "title": ev["tool"].as_str().or_else(|| ev["name"].as_str()).unwrap_or("tool"),
            "status": if ev["is_error"].as_bool().unwrap_or(false) { "failed" } else { "completed" },
            "rawOutput": if !ev["output"].is_null() {
                ev["output"].clone()
            } else {
                ev["output_summary"].clone()
            }
        }),
        _ => return None,
    };
    Some((sid.clone(), json!({ "sessionId": sid, "update": update })))
}

/// Runs the ACP JSON-RPC 2.0 server loop over arbitrary async line streams (`tokio::io::duplex` in tests, `stdin`/`stdout` in production).
pub async fn serve_acp_streams<R, W>(reader: R, mut writer: W, agent: Arc<AgentLoop>) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let state = Arc::new(Mutex::new(AcpRuntimeState::default()));
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();

    // Forward AgentLoop runtime deltas into whichever ACP session owns that `session_id`.
    let state_for_hook = Arc::clone(&state);
    let _event_guard = hermes_agent::register_agent_event_listener(Arc::new(move |ev: Value| {
        if let Some((sid, params)) = agent_event_to_acp_update(&ev) {
            let mut guard = state_for_hook.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.active_sessions.get(&sid).cloned() {
                if params["update"]["sessionUpdate"] == "agent_message_chunk" {
                    guard.streamed_sessions.insert(sid);
                }
                emit_rpc_notification(&tx, "session/update", params);
            }
        }
    }));

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if let Ok(line) = serde_json::to_string(&msg) {
                if writer.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if writer.write_all(b"\n").await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
            }
        }
    });

    let mut lines = reader.lines();
    let mut prompt_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            let _ = out_tx.send(rpc_err(None, -32700, "Parse error"));
            continue;
        };
        let id = req.get("id").cloned();
        let method = req["method"].as_str().unwrap_or("").to_string();
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        if method == "session/prompt" {
            prompt_tasks.retain(|h| !h.is_finished());
            let agent_c = Arc::clone(&agent);
            let state_c = Arc::clone(&state);
            let tx_c = out_tx.clone();
            let handle = tokio::spawn(async move {
                let resp = handle_prompt_request(id.clone(), &params, &agent_c, &state_c, &tx_c).await;
                let _ = tx_c.send(resp);
            });
            prompt_tasks.push(handle);
            continue;
        }

        if let Some(resp) = handle_acp_sync_method(id, &method, &params, &agent, &state, &out_tx) {
            let _ = out_tx.send(resp);
        }
    }

    for t in prompt_tasks {
        let _ = t.await;
    }
    drop(_event_guard);
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

/// Runs the ACP server on process `stdin` / `stdout` (logs go strictly to `stderr`).
pub async fn run_stdio_acp_server(agent: Arc<AgentLoop>) -> Result<()> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_acp_streams(stdin, stdout, agent).await
}

fn is_acp_session_id(sid: &str) -> bool {
    sid.starts_with("acp")
}

fn db_explicitly_allows_auto(configs: &HashMap<String, String>) -> bool {
    let db_mode = configs
        .get("security.approval_mode")
        .or_else(|| configs.get("permissions.approval_mode"))
        .or_else(|| configs.get("approvals.mode"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(db_mode.as_str(), "auto" | "off")
}

fn handle_acp_sync_method(
    id: Option<Value>,
    method: &str,
    params: &Value,
    agent: &Arc<AgentLoop>,
    state: &Arc<Mutex<AcpRuntimeState>>,
    out_tx: &mpsc::UnboundedSender<Value>,
) -> Option<Value> {
    let db = agent.db.current();
    let configs = db.get_all_configs().unwrap_or_default();

    match method {
        "initialize" => Some(rpc_ok(
            id,
            json!({
                "protocolVersion": 1,
                "agentInfo": {
                    "name": "rainbow-hermes",
                    "title": "Rainbow Hermes (Rusty Hermes)",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "agentCapabilities": {
                    "loadSession": true,
                    "promptCapabilities": {
                        "image": true,
                        "embeddedContext": true
                    },
                    "sessionCapabilities": {
                        "list": {},
                        "resume": {},
                        "fork": {}
                    }
                },
                "authMethods": [
                    { "id": "configured-provider", "name": "Configured Hermes Provider", "description": "Uses configured Rainbow Hermes API key / local provider" }
                ]
            }),
        )),
        "authenticate" => {
            let (prov, base_url, _) = AgentLoop::resolve_primary_endpoint(&configs);
            Some(rpc_ok(
                id,
                json!({
                    "authenticated": true,
                    "provider": prov,
                    "endpoint": base_url
                }),
            ))
        }
        "session/new" => {
            let sid = format!("acp_{}", uuid::Uuid::new_v4().simple());
            let cwd = params["cwd"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
            let req_model = params["model"].as_str().map(str::trim).filter(|s| !s.is_empty());
            if let Err(e) = db.create_session(&sid, "acp", req_model) {
                return Some(rpc_err(id, -32000, format!("Session creation failed: {e}")));
            }
            if let Some(title) = params["title"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let _ = db.update_session_title(&sid, title);
            }
            let mode = configs
                .get("security.approval_mode")
                .cloned()
                .unwrap_or_else(|| "smart".to_string());
            {
                let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(c) = cwd {
                    g.sessions_cwd.insert(sid.clone(), c);
                }
                g.session_modes.insert(sid.clone(), mode.clone());
                if let Some(m) = req_model {
                    g.session_models.insert(sid.clone(), m.to_string());
                }
            }
            Some(rpc_ok(
                id,
                json!({
                    "sessionId": sid,
                    "modes": build_modes_state(&mode),
                    "models": build_models_state(&configs, req_model)
                }),
            ))
        }
        "session/list" => {
            let page_size = 50usize;
            let cursor: usize = params["cursor"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let sessions: Vec<_> = db
                .list_sessions()
                .unwrap_or_default()
                .into_iter()
                .filter(|s| is_acp_session_id(&s.id))
                .collect();
            let slice: Vec<Value> = sessions
                .iter()
                .skip(cursor)
                .take(page_size)
                .map(|s| {
                    let cwd = state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .sessions_cwd
                        .get(&s.id)
                        .cloned();
                    json!({
                        "sessionId": s.id,
                        "cwd": cwd,
                        "title": s.title.clone().unwrap_or_else(|| s.id.clone()),
                        "updatedAt": s.last_activity_at,
                        "messageCount": s.message_count
                    })
                })
                .collect();
            let next = if cursor + page_size < sessions.len() {
                Some((cursor + page_size).to_string())
            } else {
                None
            };
            Some(rpc_ok(
                id,
                json!({
                    "sessions": slice,
                    "nextCursor": next
                }),
            ))
        }
        "session/load" | "session/resume" => {
            let sid = params["sessionId"].as_str().unwrap_or("").trim();
            if sid.is_empty() {
                return Some(rpc_err(id, -32602, "sessionId is required"));
            }
            if !is_acp_session_id(sid) {
                return Some(rpc_err(id, -32004, format!("Session '{sid}' not found")));
            }
            let Ok(Some(summary)) = db.get_session_summary(sid) else {
                return Some(rpc_err(id, -32004, format!("Session '{sid}' not found")));
            };
            if method == "session/load"
                && let Ok(msgs) = db.get_messages(sid)
            {
                for m in msgs {
                    let update = match m.role {
                        hermes_types::Role::User => m.content.map(|t| {
                            json!({
                                "sessionUpdate": "user_message_chunk",
                                "content": { "type": "text", "text": t }
                            })
                        }),
                        hermes_types::Role::Assistant => {
                            if let Some(r) = m.reasoning
                                && !r.trim().is_empty()
                            {
                                emit_rpc_notification(
                                    out_tx,
                                    "session/update",
                                    json!({
                                        "sessionId": sid,
                                        "update": {
                                            "sessionUpdate": "agent_thought_chunk",
                                            "content": { "type": "text", "text": r }
                                        }
                                    }),
                                );
                            }
                            m.content.map(|t| {
                                json!({
                                    "sessionUpdate": "agent_message_chunk",
                                    "content": { "type": "text", "text": t }
                                })
                            })
                        }
                        _ => None,
                    };
                    if let Some(upd) = update {
                        emit_rpc_notification(
                            out_tx,
                            "session/update",
                            json!({ "sessionId": sid, "update": upd }),
                        );
                    }
                }
            }
            let mode = state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .session_modes
                .get(sid)
                .cloned()
                .unwrap_or_else(|| {
                    configs
                        .get("security.approval_mode")
                        .cloned()
                        .unwrap_or_else(|| "smart".to_string())
                });
            Some(rpc_ok(
                id,
                json!({
                    "sessionId": sid,
                    "modes": build_modes_state(&mode),
                    "models": build_models_state(&configs, summary.model.as_deref())
                }),
            ))
        }
        "session/fork" => {
            let parent_sid = params["sessionId"].as_str().unwrap_or("").trim();
            if parent_sid.is_empty() {
                return Some(rpc_err(id, -32602, "sessionId is required"));
            }
            if !is_acp_session_id(parent_sid) {
                return Some(rpc_err(
                    id,
                    -32602,
                    "sessionId must start with 'acp' (non-ACP sessions are isolated)",
                ));
            }
            let new_sid = format!("acp_{}", uuid::Uuid::new_v4().simple());
            if let Err(e) = db.create_session(&new_sid, "acp", None) {
                return Some(rpc_err(id, -32000, format!("Fork failed: {e}")));
            }
            if let Ok(msgs) = db.get_messages(parent_sid) {
                for mut m in msgs {
                    m.id = uuid::Uuid::new_v4().to_string();
                    let _ = db.append_message(&new_sid, &m);
                }
            }
            Some(rpc_ok(
                id,
                json!({
                    "sessionId": new_sid,
                    "modes": build_modes_state("smart"),
                    "models": build_models_state(&configs, None)
                }),
            ))
        }
        "session/set_mode" => {
            let sid = params["sessionId"].as_str().unwrap_or("").trim();
            let mode = params["modeId"].as_str().unwrap_or("smart").trim();
            if sid.is_empty() {
                return Some(rpc_err(id, -32602, "sessionId is required"));
            }
            if !is_acp_session_id(sid) {
                return Some(rpc_err(
                    id,
                    -32602,
                    "sessionId must start with 'acp' (non-ACP sessions are isolated)",
                ));
            }
            let mut mapped = map_approval_mode_label(mode).to_string();
            if mapped == "auto" && !db_explicitly_allows_auto(&configs) {
                mapped = "smart".to_string();
            }
            state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .session_modes
                .insert(sid.to_string(), mapped.clone());
            Some(rpc_ok(id, json!({ "modeId": mapped })))
        }
        "session/set_model" => {
            let sid = params["sessionId"].as_str().unwrap_or("").trim();
            let model = params["modelId"].as_str().unwrap_or("").trim();
            if sid.is_empty() || model.is_empty() {
                return Some(rpc_err(id, -32602, "sessionId and modelId are required"));
            }
            if !is_acp_session_id(sid) {
                return Some(rpc_err(
                    id,
                    -32602,
                    "sessionId must start with 'acp' (non-ACP sessions are isolated)",
                ));
            }
            state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .session_models
                .insert(sid.to_string(), model.to_string());
            Some(rpc_ok(id, json!({ "modelId": model })))
        }
        "session/cancel" => {
            let sid = params["sessionId"].as_str().unwrap_or("").trim();
            if !sid.is_empty() {
                if !is_acp_session_id(sid) {
                    return id.map(|i| {
                        rpc_err(
                            Some(i),
                            -32602,
                            "sessionId must start with 'acp' (non-ACP sessions are isolated)",
                        )
                    });
                }
                let _ = hermes_agent::request_abort(sid);
            }
            id.map(|i| rpc_ok(Some(i), json!({ "cancelled": true })))
        }
        _ => id.map(|i| rpc_err(Some(i), -32601, format!("Method not found: {method}"))),
    }
}

async fn handle_prompt_request(
    id: Option<Value>,
    params: &Value,
    agent: &Arc<AgentLoop>,
    state: &Arc<Mutex<AcpRuntimeState>>,
    out_tx: &mpsc::UnboundedSender<Value>,
) -> Value {
    let sid = params["sessionId"].as_str().unwrap_or("").trim().to_string();
    if sid.is_empty() {
        return rpc_err(id, -32602, "sessionId is required");
    }
    if !is_acp_session_id(&sid) {
        return rpc_err(
            id,
            -32602,
            "sessionId must start with 'acp' (non-ACP sessions are isolated)",
        );
    }
    let (prompt_text, attachments) = extract_prompt_text_and_attachments(params);
    if prompt_text.trim().is_empty() && attachments.is_empty() {
        return rpc_err(id, -32602, "prompt content is empty");
    }

    let db_configs = agent.db.current().get_all_configs().unwrap_or_default();
    let allow_auto = db_explicitly_allows_auto(&db_configs);
    let mut overrides = HashMap::new();
    {
        let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
        let was_zero = {
            let cnt = g.active_turn_counts.entry(sid.clone()).or_insert(0);
            let z = *cnt == 0;
            *cnt += 1;
            z
        };
        if was_zero {
            g.streamed_sessions.remove(&sid);
        }
        g.active_sessions.insert(sid.clone(), out_tx.clone());
        if let Some(cwd) = g.sessions_cwd.get(&sid) {
            overrides.insert("terminal.cwd".to_string(), cwd.clone());
        }
        if let Some(mode) = g.session_modes.get(&sid) {
            let effective_mode = if mode == "auto" && !allow_auto {
                "smart".to_string()
            } else {
                mode.clone()
            };
            overrides.insert("security.approval_mode".to_string(), effective_mode);
        }
        if let Some(model) = g.session_models.get(&sid) {
            overrides.insert("model.default".to_string(), model.clone());
        }
    }

    let res = agent
        .run_turn_with_overrides_and_attachments(&sid, &prompt_text, &overrides, &attachments)
        .await;

    let had_stream = {
        let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
        let remaining = match g.active_turn_counts.get_mut(&sid) {
            Some(c) if *c > 1 => {
                *c -= 1;
                *c
            }
            _ => {
                g.active_turn_counts.remove(&sid);
                0
            }
        };
        if remaining == 0 {
            g.active_sessions.remove(&sid);
            g.streamed_sessions.remove(&sid)
        } else {
            g.streamed_sessions.contains(&sid)
        }
    };

    match res {
        Ok(out) => {
            if !had_stream && !out.response.is_empty() {
                emit_rpc_notification(
                    out_tx,
                    "session/update",
                    json!({
                        "sessionId": sid,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": out.response }
                        }
                    }),
                );
            }
            if !out.response.is_empty() {
                emit_rpc_notification(
                    out_tx,
                    "session/update",
                    json!({
                        "sessionId": sid,
                        "update": {
                            "sessionUpdate": "usage_update",
                            "used": out.last_prompt_tokens,
                            "usage": {
                                "inputTokens": out.prompt_tokens,
                                "outputTokens": out.completion_tokens
                            }
                        }
                    }),
                );
            }
            rpc_ok(
                id,
                json!({
                    "stopReason": if out.aborted { "cancelled" } else { "end_turn" },
                    "usage": {
                        "inputTokens": out.prompt_tokens,
                        "outputTokens": out.completion_tokens
                    }
                }),
            )
        }
        Err(e) => rpc_err(id, -32000, format!("Prompt execution failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_state::StateDb;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    async fn spawn_mock_llm_server() -> Result<String> {
        use axum::{Router, body::Bytes, http::header, response::IntoResponse, routing::any};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let app = Router::new().fallback(any(|_body: Bytes| async {
            let sse = concat!(
                "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"Hallo \"},\"finish_reason\":null}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"vom ACP Server!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4,\"total_tokens\":14}}\n\n",
                "data: [DONE]\n\n"
            );
            ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
        }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(format!("http://127.0.0.1:{port}/v1"))
    }

    #[tokio::test]
    async fn acp_server_lifecycle_initialize_sessions_prompt_load_and_fork() -> Result<()> {
        let base_url = spawn_mock_llm_server().await?;
        let db = Arc::new(StateDb::open_in_memory()?);
        db.set_config("custom.endpoint.url", &base_url)?;
        db.set_config("model.default", "mock-acp-model")?;
        let agent = Arc::new(AgentLoop::new(db.clone()));

        let (client_read, server_write) = tokio::io::duplex(64 * 1024);
        let (server_read, mut client_write) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            serve_acp_streams(BufReader::new(server_read), server_write, agent).await
        });

        let mut reader = BufReader::new(client_read).lines();

        // 1. initialize
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":1}}\n")
            .await?;
        let init: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["agentInfo"]["name"], "rainbow-hermes");
        assert_eq!(init["result"]["agentCapabilities"]["loadSession"], true);

        // 2. session/new
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"session/new\",\"params\":{\"cwd\":\"/tmp\"}}\n")
            .await?;
        let new_sess: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        let sid = new_sess["result"]["sessionId"].as_str().unwrap().to_string();
        assert!(sid.starts_with("acp_"));

        // 3. session/set_mode + session/prompt (auto darf ohne DB-Opt-in nicht unter smart downgraden)
        client_write
            .write_all(format!("{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"session/set_mode\",\"params\":{{\"sessionId\":\"{sid}\",\"modeId\":\"auto\"}}}}\n").as_bytes())
            .await?;
        let mode_res: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        assert_eq!(mode_res["result"]["modeId"], "smart");

        client_write
            .write_all(format!("{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"session/prompt\",\"params\":{{\"sessionId\":\"{sid}\",\"prompt\":[{{\"type\":\"text\",\"text\":\"Sag Hallo\"}}]}}}}\n").as_bytes())
            .await?;

        let mut chunk_count = 0usize;
        let mut streamed_text = String::new();
        let mut prompt_reply = None;
        for _ in 0..20 {
            let line = reader.next_line().await?.unwrap();
            let msg: Value = serde_json::from_str(&line)?;
            if msg["method"] == "session/update" {
                let kind = msg["params"]["update"]["sessionUpdate"].as_str().unwrap_or("");
                if kind == "agent_message_chunk" {
                    chunk_count += 1;
                    if let Some(t) = msg["params"]["update"]["content"]["text"].as_str() {
                        streamed_text.push_str(t);
                    }
                }
            } else if msg["id"] == 4 {
                prompt_reply = Some(msg);
                break;
            }
        }
        let reply = prompt_reply.expect("prompt response received");
        assert_eq!(reply["result"]["stopReason"], "end_turn", "{reply}");
        assert!(
            chunk_count >= 2 && streamed_text.contains("Hallo vom ACP Server!"),
            "expected multi-chunk streaming agent_message_chunk notifications, got {chunk_count} chunks: {streamed_text:?}"
        );

        // 4. session/list + session/fork
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"session/list\",\"params\":{}}\n")
            .await?;
        let list_res: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        assert!(!list_res["result"]["sessions"].as_array().unwrap().is_empty());

        client_write
            .write_all(format!("{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"session/fork\",\"params\":{{\"sessionId\":\"{sid}\"}}}}\n").as_bytes())
            .await?;
        let fork_res: Value = serde_json::from_str(&reader.next_line().await?.unwrap())?;
        let forked_id = fork_res["result"]["sessionId"].as_str().unwrap();
        assert_ne!(forked_id, sid);

        drop(client_write);
        server_task.await??;
        Ok(())
    }

    async fn open_acp_duplex() -> (
        BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
        tokio::io::WriteHalf<tokio::io::DuplexStream>,
        Arc<StateDb>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        let (client_read, server_write) = tokio::io::duplex(64 * 1024);
        let (server_read, client_write) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            serve_acp_streams(BufReader::new(server_read), server_write, agent).await
        });
        let (cr, _) = tokio::io::split(client_read);
        let (_, cw) = tokio::io::split(client_write);
        (BufReader::new(cr), cw, db, task)
    }

    async fn rpc_call(
        cw: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        lines: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
        line: &str,
    ) -> Value {
        cw.write_all(line.as_bytes()).await.unwrap();
        cw.write_all(b"\n").await.unwrap();
        let resp = lines.next_line().await.unwrap().expect("RPC response");
        serde_json::from_str(&resp).unwrap()
    }

    #[tokio::test]
    async fn acp_malformed_json_returns_parse_error_32700() {
        let (r, mut cw, _db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let res = rpc_call(&mut cw, &mut lines, "{broken json").await;
        assert_eq!(res["error"]["code"], -32700);
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_unknown_method_returns_32601() {
        let (r, mut cw, _db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let res = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":9,"method":"session/nope","params":{}}"#).await;
        assert_eq!(res["id"], 9);
        assert_eq!(res["error"]["code"], -32601);
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_missing_session_id_returns_32602_across_methods() {
        let (r, mut cw, _db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        for (idx, method) in [
            "session/load",
            "session/resume",
            "session/fork",
            "session/set_mode",
            "session/set_model",
            "session/prompt",
        ]
        .iter()
        .enumerate()
        {
            let msg = json!({ "jsonrpc": "2.0", "id": idx + 1, "method": method, "params": {} }).to_string();
            let res = rpc_call(&mut cw, &mut lines, &msg).await;
            assert_eq!(res["error"]["code"], -32602, "{method}: {res}");
        }
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_load_nonexistent_session_returns_32004() {
        let (r, mut cw, _db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let res = rpc_call(
            &mut cw,
            &mut lines,
            r#"{"jsonrpc":"2.0","id":1,"method":"session/load","params":{"sessionId":"does_not_exist"}}"#,
        )
        .await;
        assert_eq!(res["error"]["code"], -32004);
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_initialize_and_authenticate_report_protocol_and_provider() {
        let (r, mut cw, db, task) = open_acp_duplex().await;
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("custom.endpoint.url", "http://127.0.0.1:11434/v1").unwrap();
        let mut lines = r.lines();

        let init = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}"#).await;
        assert_eq!(init["result"]["protocolVersion"], 1);
        assert_eq!(init["result"]["agentCapabilities"]["promptCapabilities"]["image"], true);

        let auth = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":2,"method":"authenticate","params":{}}"#).await;
        assert_eq!(auth["result"]["authenticated"], true);
        assert_eq!(auth["result"]["provider"], "custom");
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_set_mode_maps_aliases_cleanly() {
        let (r, mut cw, db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let created = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{}}"#).await;
        let sid = created["result"]["sessionId"].as_str().unwrap().to_string();

        // Without explicit DB `auto`, `auto` MUST clamp to `smart` (no downgrade below smart).
        for (raw, expected) in [("manual", "manual"), ("ask", "manual"), ("always", "manual"), ("plan", "plan"), ("auto", "smart"), ("unknown_mode", "smart")] {
            let msg = json!({"jsonrpc":"2.0","id":2,"method":"session/set_mode","params":{"sessionId":sid,"modeId":raw}}).to_string();
            let res = rpc_call(&mut cw, &mut lines, &msg).await;
            assert_eq!(res["result"]["modeId"], expected, "{raw}");
        }
        // When DB explicitly configures `auto`, `session/set_mode("auto")` is allowed.
        db.set_config("security.approval_mode", "auto").unwrap();
        let auto_msg = json!({"jsonrpc":"2.0","id":3,"method":"session/set_mode","params":{"sessionId":sid,"modeId":"auto"}}).to_string();
        let auto_res = rpc_call(&mut cw, &mut lines, &auto_msg).await;
        assert_eq!(auto_res["result"]["modeId"], "auto");
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_set_model_and_load_replays_history_and_mode() {
        let (r, mut cw, db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let created = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"title":"ACP Title"}}"#).await;
        let sid = created["result"]["sessionId"].as_str().unwrap().to_string();

        db.append_message(&sid, &hermes_types::Message {
            id: "u1".into(),
            role: hermes_types::Role::User,
            name: None,
            content: Some("Historie Frage".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        }).unwrap();
        db.append_message(&sid, &hermes_types::Message {
            id: "a1".into(),
            role: hermes_types::Role::Assistant,
            name: None,
            content: Some("Historie Antwort".into()),
            reasoning: Some("Denkschritt".into()),
            tool_calls: None,
            tool_call_id: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        }).unwrap();

        let _ = rpc_call(&mut cw, &mut lines, &json!({"jsonrpc":"2.0","id":2,"method":"session/set_mode","params":{"sessionId":sid,"modeId":"manual"}}).to_string()).await;
        let sm = rpc_call(&mut cw, &mut lines, &json!({"jsonrpc":"2.0","id":3,"method":"session/set_model","params":{"sessionId":sid,"modelId":"qwen3-coder"}}).to_string()).await;
        assert_eq!(sm["result"]["modelId"], "qwen3-coder");

        cw.write_all(json!({"jsonrpc":"2.0","id":4,"method":"session/load","params":{"sessionId":sid}}).to_string().as_bytes()).await.unwrap();
        cw.write_all(b"\n").await.unwrap();
        let mut updates = Vec::new();
        let mut load_reply = None;
        for _ in 0..10 {
            let v: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            if v["method"] == "session/update" {
                updates.push(v);
            } else if v["id"] == 4 {
                load_reply = Some(v);
                break;
            }
        }
        assert!(updates.len() >= 3, "expected user + thought + assistant replay updates: {updates:?}");
        let rep = load_reply.unwrap();
        assert_eq!(rep["result"]["modes"]["currentModeId"], "manual");
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_fork_isolates_future_messages_and_list_shows_all() {
        let (r, mut cw, db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let s1 = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{}}"#).await["result"]["sessionId"].as_str().unwrap().to_string();
        db.append_message(&s1, &hermes_types::Message {
            id: "m0".into(),
            role: hermes_types::Role::User,
            name: None,
            content: Some("Shared Root".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        }).unwrap();

        let s2 = rpc_call(&mut cw, &mut lines, &json!({"jsonrpc":"2.0","id":2,"method":"session/fork","params":{"sessionId":s1}}).to_string()).await["result"]["sessionId"].as_str().unwrap().to_string();
        assert_ne!(s1, s2);
        db.append_message(&s2, &hermes_types::Message {
            id: "m1".into(),
            role: hermes_types::Role::User,
            name: None,
            content: Some("Child Only".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        }).unwrap();
        assert_eq!(db.get_messages(&s1).unwrap().len(), 1);
        assert_eq!(db.get_messages(&s2).unwrap().len(), 2);

        let list = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":3,"method":"session/list","params":{}}"#).await;
        assert_eq!(list["result"]["sessions"].as_array().unwrap().len(), 2);
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_cancel_and_empty_prompt_validation() {
        let (r, mut cw, _db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let sid = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{}}"#).await["result"]["sessionId"].as_str().unwrap().to_string();

        let empty = rpc_call(&mut cw, &mut lines, &json!({"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"sessionId":sid,"prompt":[]}}).to_string()).await;
        assert_eq!(empty["error"]["code"], -32602);

        let cancel = rpc_call(&mut cw, &mut lines, &json!({"jsonrpc":"2.0","id":3,"method":"session/cancel","params":{"sessionId":sid}}).to_string()).await;
        assert_eq!(cancel["result"]["cancelled"], true);
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_tool_events_forward_as_tool_call_notifications() {
        use axum::{Router, body::Bytes, http::header, response::IntoResponse, routing::any};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let sample_file = tmp.path().join("acp_tool_test.txt");
        std::fs::write(&sample_file, "hello from acp tool").unwrap();
        let sample_path = sample_file.to_string_lossy().to_string();

        let call_no = Arc::new(AtomicUsize::new(0));
        let call_no_srv = Arc::clone(&call_no);
        let sample_path_srv = sample_path.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().fallback(any(move |_body: Bytes| {
            let n = call_no_srv.fetch_add(1, Ordering::SeqCst);
            let p = sample_path_srv.clone();
            async move {
                if n == 0 {
                    let args_str = json!({ "path": p }).to_string();
                    let chunk1 = json!({
                        "choices": [{
                            "delta": {
                                "role": "assistant",
                                "tool_calls": [{
                                    "index": 0,
                                    "id": "call_acp_1",
                                    "type": "function",
                                    "function": {
                                        "name": "fs_read",
                                        "arguments": args_str
                                    }
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }]
                    });
                    let sse = format!("data: {chunk1}\n\ndata: [DONE]\n\n");
                    ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
                } else {
                    let sse = concat!(
                        "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"Datei gelesen!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3,\"total_tokens\":15}}\n\n",
                        "data: [DONE]\n\n"
                    );
                    ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
                }
            }
        }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (r, mut cw, db, task) = open_acp_duplex().await;
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("custom.endpoint.url", &format!("http://127.0.0.1:{port}/v1")).unwrap();
        db.set_config("model.default", "mock-acp-tool-model").unwrap();
        let mut lines = r.lines();

        let sid = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{}}"#).await["result"]["sessionId"].as_str().unwrap().to_string();

        cw.write_all(json!({"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"sessionId":sid,"prompt":[{"type":"text","text":"Lies die Datei"}]}}).to_string().as_bytes()).await.unwrap();
        cw.write_all(b"\n").await.unwrap();

        let mut saw_tool_call = false;
        let mut saw_tool_call_update = false;
        let mut got_done = false;
        for _ in 0..40 {
            let line = lines.next_line().await.unwrap().unwrap();
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["method"] == "session/update" && v["params"]["sessionId"] == sid {
                match v["params"]["update"]["sessionUpdate"].as_str() {
                    Some("tool_call") => {
                        assert_eq!(v["params"]["update"]["title"], "fs_read");
                        saw_tool_call = true;
                    }
                    Some("tool_call_update") => {
                        assert_eq!(v["params"]["update"]["title"], "fs_read");
                        assert_eq!(v["params"]["update"]["status"], "completed");
                        saw_tool_call_update = true;
                    }
                    _ => {}
                }
            } else if v["id"] == 2 {
                got_done = true;
                break;
            }
        }
        assert!(got_done, "prompt did not finish");
        assert!(saw_tool_call, "expected genuine tool_call session/update over duplex stream");
        assert!(saw_tool_call_update, "expected genuine tool_call_update session/update over duplex stream");

        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_concurrent_sessions_over_single_stream() {
        let (r, mut cw, _db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let s1 = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/a"}}"#).await["result"]["sessionId"].as_str().unwrap().to_string();
        let s2 = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/b"}}"#).await["result"]["sessionId"].as_str().unwrap().to_string();
        assert_ne!(s1, s2);
        let l = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":3,"method":"session/list","params":{}}"#).await;
        let arr = l["result"]["sessions"].as_array().unwrap();
        assert!(arr.iter().any(|s| s["sessionId"] == s1 && s["cwd"] == "/a"));
        assert!(arr.iter().any(|s| s["sessionId"] == s2 && s["cwd"] == "/b"));
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_resume_returns_session_state_without_replaying_history() {
        let (r, mut cw, db, task) = open_acp_duplex().await;
        let mut lines = r.lines();
        let sid = rpc_call(&mut cw, &mut lines, r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{}}"#).await["result"]["sessionId"].as_str().unwrap().to_string();
        db.append_message(&sid, &hermes_types::Message {
            id: "u1".into(),
            role: hermes_types::Role::User,
            name: None,
            content: Some("Kein Replay".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        }).unwrap();
        let res = rpc_call(&mut cw, &mut lines, &json!({"jsonrpc":"2.0","id":2,"method":"session/resume","params":{"sessionId":sid}}).to_string()).await;
        assert_eq!(res["result"]["sessionId"], sid);
        assert_eq!(res["result"]["modes"]["currentModeId"], "smart");
        drop(cw);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_thought_and_resource_prompt_blocks_extract_cleanly() {
        let (text, _att) = extract_prompt_text_and_attachments(&json!({
            "prompt": [
                { "type": "text", "text": "Prüfe Datei" },
                { "type": "resource", "resource": { "uri": "file:///a.rs", "text": "fn main() {}" } }
            ]
        }));
        assert!(text.contains("Prüfe Datei"));
        assert!(text.contains("[Resource: file:///a.rs]"));
        assert!(text.contains("fn main() {}"));
    }
}
