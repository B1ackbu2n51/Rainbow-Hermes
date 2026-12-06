//! Phase 4: OpenRPC Contract-Sync gegen `apps/shared/src/gateway-contract.openrpc.json`.
//!
//! Ergänzt den JSON-RPC-2.0-Hub (`rpc.rs`) additiv und nicht-destruktiv um:
//! - Kanonisches Event-/Notification-Mapping (`map_event_to_openrpc`)
//! - Approval-, Config-, Toolset-, Skills-, Command-/Completion-, Rollback-,
//!   Cron-, MCP-, Profiles-, Projects-, Process-, Usage- & Session-Contract-Methoden.

use serde_json::{Value, json};
use tokio::sync::broadcast::Sender;

use crate::bots_and_cron::CronJob;
use crate::gateway_server::{AppState, GatewayServer};
use crate::rpc::{param_str, rpc_error, rpc_result, session_snapshot};

/// In `rpc_contract.rs` implementierte OpenRPC-Contract-Methoden (für `gateway.capabilities`).
pub const OPENRPC_CONTRACT_METHODS: &[&str] = &[
    "approval.pending",
    "approval.received",
    "approval.respond",
    "config.show",
    "commands.catalog",
    "command.resolve",
    "command.dispatch",
    "slash.exec",
    "complete.slash",
    "complete.path",
    "tools.list",
    "toolsets.list",
    "tools.show",
    "tools.configure",
    "skills.manage",
    "skills.reload",
    "session.activate",
    "session.info",
    "session.history",
    "session.usage",
    "session.steer",
    "session.redirect",
    "session.branch",
    "session.undo",
    "session.save",
    "session.cwd.set",
    "session.context_breakdown",
    "session.events.stats",
    "rollback.list",
    "rollback.diff",
    "rollback.restore",
    "cron.manage",
    "mcp.catalog",
    "mcp.servers.list",
    "mcp.servers.status",
    "mcp.servers.add",
    "mcp.servers.remove",
    "mcp.servers.test",
    "profiles.list",
    "profiles.describe",
    "projects.list",
    "projects.get",
    "projects.create",
    "projects.update",
    "projects.archive",
    "projects.set_active",
    "projects.for_cwd",
    "projects.tree",
    "agents.list",
    "process.list",
    "process.kill",
    "process.stop",
    "usage.bars",
    "system.battery",
    "pet.info",
];

// ─────────────────────────────────────────────────────────────────────────────
// Event-Bus → OpenRPC Notification-Mapping (`x-notifications`)
// ─────────────────────────────────────────────────────────────────────────────

/// Bildet interne `event_bus`-Frames auf das kanonische OpenRPC-Notification-Format ab,
/// ohne die bestehenden Rust-Eventnamen (`turn_started`, `assistant_delta`, …) zu ersetzen.
pub fn map_event_to_openrpc(raw: &Value) -> (String, Value) {
    let raw_type = raw.get("type").and_then(|v| v.as_str()).unwrap_or("unknown");
    let sid = raw.get("session_id").cloned().unwrap_or(Value::Null);

    match raw_type {
        "turn_started" | "message.start" => (
            "message.start".to_string(),
            json!({
                "session_id": sid,
                "turn_id": raw.get("turn_id").cloned().unwrap_or(Value::Null),
                "display_kind": raw.get("display_kind").cloned().unwrap_or(Value::Null),
                "text": raw.get("text").cloned().unwrap_or(Value::Null),
            }),
        ),
        "assistant_delta" | "message.delta" => {
            let text = raw
                .get("delta")
                .or_else(|| raw.get("text"))
                .cloned()
                .unwrap_or(Value::String(String::new()));
            (
                "message.delta".to_string(),
                json!({
                    "session_id": sid,
                    "text": text,
                    "rendered": raw.get("rendered").cloned().unwrap_or(Value::Null),
                    "verbose": raw.get("verbose").cloned().unwrap_or(Value::Null),
                    "turn_id": raw.get("turn_id").cloned().unwrap_or(Value::Null),
                    "segment": raw.get("segment").cloned().unwrap_or(json!(0)),
                    "offset": raw.get("offset").cloned().unwrap_or(Value::Null),
                }),
            )
        }
        "reasoning_delta" | "reasoning.delta" => {
            let delta = raw
                .get("delta")
                .or_else(|| raw.get("text"))
                .cloned()
                .unwrap_or(Value::String(String::new()));
            (
                "reasoning.delta".to_string(),
                json!({
                    "session_id": sid,
                    "delta": delta.clone(),
                    "text": delta,
                    "turn_id": raw.get("turn_id").cloned().unwrap_or(Value::Null),
                }),
            )
        }
        "message_interim" | "message.interim" => (
            "message.interim".to_string(),
            json!({
                "session_id": sid,
                "step": raw.get("step").cloned().unwrap_or(Value::Null),
                "text": raw.get("text").cloned().unwrap_or(Value::String(String::new())),
            }),
        ),
        "tool_progress" | "tool.progress" => (
            "tool.progress".to_string(),
            json!({
                "session_id": sid,
                "tool_id": raw.get("call_id").or_else(|| raw.get("tool_id")).cloned().unwrap_or(Value::Null),
                "name": raw.get("name").cloned().unwrap_or(Value::String("?".into())),
                "progress": raw.get("progress").cloned().unwrap_or(Value::Null),
                "status": raw.get("status").cloned().unwrap_or(Value::Null),
            }),
        ),
        "tool_call" | "tool.start" => (
            "tool.start".to_string(),
            json!({
                "session_id": sid,
                "tool_id": raw.get("call_id").or_else(|| raw.get("tool_id")).cloned().unwrap_or(Value::Null),
                "name": raw.get("name").cloned().unwrap_or(Value::String("?".into())),
                "args": raw.get("args").cloned().unwrap_or_else(|| json!({})),
                "args_text": raw.get("args_summary").or_else(|| raw.get("args_text")).cloned().unwrap_or(Value::Null),
                "preview": raw.get("args_summary").or_else(|| raw.get("preview")).cloned().unwrap_or(Value::Null),
            }),
        ),
        "tool_result" | "tool.complete" => (
            "tool.complete".to_string(),
            json!({
                "session_id": sid,
                "tool_id": raw.get("call_id").or_else(|| raw.get("tool_id")).cloned().unwrap_or(Value::Null),
                "name": raw.get("name").cloned().unwrap_or(Value::String("?".into())),
                "summary": raw.get("output_summary").or_else(|| raw.get("summary")).cloned().unwrap_or(Value::Null),
                "result_text": raw.get("output_summary").or_else(|| raw.get("result_text")).cloned().unwrap_or(Value::Null),
                "result": raw.get("result").cloned().unwrap_or(Value::Null),
            }),
        ),
        "turn_complete" | "message.complete" => {
            let status = if raw.get("aborted").and_then(|b| b.as_bool()).unwrap_or(false) {
                "aborted"
            } else {
                "completed"
            };
            (
                "message.complete".to_string(),
                json!({
                    "session_id": sid,
                    "text": raw.get("response").or_else(|| raw.get("text")).cloned().unwrap_or(Value::String(String::new())),
                    "reasoning": raw.get("reasoning").cloned().unwrap_or(Value::Null),
                    "status": raw.get("status").cloned().unwrap_or_else(|| json!(status)),
                    "usage": raw.get("usage").cloned().unwrap_or(Value::Null),
                }),
            )
        }
        "turn_error" | "error" => (
            "error".to_string(),
            json!({
                "session_id": sid,
                "message": raw.get("error").or_else(|| raw.get("message")).cloned().unwrap_or(Value::String("Unbekannter Fehler".into())),
            }),
        ),
        "cwd_changed" => (
            "session.info".to_string(),
            json!({
                "session_id": sid,
                "cwd": raw.get("cwd").cloned().unwrap_or(Value::Null),
            }),
        ),
        "session_title" | "session.title" => (
            "session.title".to_string(),
            json!({
                "session_id": sid,
                "title": raw.get("title").cloned().unwrap_or(Value::String(String::new())),
            }),
        ),
        "sessions_changed" | "sessions.changed" => ("sessions.changed".to_string(), json!({})),
        "skills_changed" | "skills.changed" => ("skills.changed".to_string(), json!({})),
        "cron_changed" | "cron.changed" => ("cron.changed".to_string(), json!({})),
        "projects_changed" | "projects.changed" => ("projects.changed".to_string(), json!({})),
        "pet_changed" | "pet.changed" => ("pet.changed".to_string(), raw.clone()),
        "approval_pending" => ("approval".to_string(), raw.clone()),
        "clarify_pending" => ("clarify".to_string(), raw.clone()),
        other => (other.to_string(), raw.clone()),
    }
}

/// Baut die offenen Server→Client-Requests (Approvals + Clarifies) für `session.events.since` & `session.activate`.
pub fn collect_open_requests(session_id: &str) -> Vec<Value> {
    let mut open = Vec::new();
    for ap in hermes_agent::approval::pending_approvals_for_session(session_id) {
        open.push(json!({
            "kind": "approval",
            "id": ap["id"],
            "session_id": ap["session_id"],
            "payload": ap,
        }));
    }
    for cl in hermes_agent::pending_clarifies() {
        open.push(json!({
            "kind": "clarify",
            "id": cl["id"],
            "payload": cl,
        }));
    }
    open
}

fn emit_bus_change(bus: &Sender<String>, event_type: &str, extra: Value) {
    let mut obj = match extra {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    obj.insert("type".to_string(), Value::String(event_type.to_string()));
    obj.insert(
        "timestamp".to_string(),
        Value::String(chrono::Utc::now().to_rfc3339()),
    );
    let _ = bus.send(Value::Object(obj).to_string());
}

fn projects_store_path() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("HERMES_STATE_DIR")
        && !dir.trim().is_empty()
    {
        return std::path::PathBuf::from(dir).join("projects.json");
    }
    hermes_state::StateDb::state_root_dir().join("projects.json")
}

fn is_secret_key(key: &str) -> bool {
    let u = key.to_ascii_uppercase();
    u.contains("API_KEY")
        || u.contains("TOKEN")
        || u.contains("SECRET")
        || u.contains("PASSWORD")
        || u.contains("PASS")
}

fn mask_secret(val: &str) -> String {
    let count = val.chars().count();
    if count == 0 {
        String::new()
    } else if count <= 6 {
        "••••".to_string()
    } else {
        let head: String = val.chars().take(3).collect();
        let tail: String = val.chars().skip(count.saturating_sub(3)).collect();
        format!("{head}…{tail}")
    }
}

struct SlashCmdMeta {
    name: &'static str,
    aliases: &'static [&'static str],
    category: &'static str,
    description: &'static str,
}

const SLASH_COMMANDS: &[SlashCmdMeta] = &[
    SlashCmdMeta { name: "/help", aliases: &["/?", "/commands"], category: "general", description: "Befehlsübersicht anzeigen" },
    SlashCmdMeta { name: "/new", aliases: &["/reset", "/clear"], category: "session", description: "Neue Chat-Session starten" },
    SlashCmdMeta { name: "/sessions", aliases: &["/s"], category: "session", description: "Gespeicherte Sessions öffnen oder suchen" },
    SlashCmdMeta { name: "/model", aliases: &["/m"], category: "model", description: "Aktives Modell & Provider wählen" },
    SlashCmdMeta { name: "/skills", aliases: &["/reload-skills"], category: "skills", description: "Installierte Skills prüfen & neu laden" },
    SlashCmdMeta { name: "/tools", aliases: &["/toolsets", "/t"], category: "tools", description: "Verfügbare Toolsets & Guardrails anzeigen" },
    SlashCmdMeta { name: "/status", aliases: &[], category: "session", description: "Gateway-, Provider- und Session-Status prüfen" },
    SlashCmdMeta { name: "/compress", aliases: &["/compact"], category: "session", description: "Kontext der aktuellen Session komprimieren" },
    SlashCmdMeta { name: "/undo", aliases: &["/rewind"], category: "session", description: "Letzten User-Turn rückgängig machen" },
    SlashCmdMeta { name: "/branch", aliases: &["/fork"], category: "session", description: "Session-Verzweigung anlegen" },
    SlashCmdMeta { name: "/usage", aliases: &["/topup"], category: "account", description: "Token- und Nutzungsstatistik anzeigen" },
    SlashCmdMeta { name: "/cron", aliases: &["/schedule"], category: "automation", description: "Geplante Cron-Jobs verwalten" },
    SlashCmdMeta { name: "/projects", aliases: &[], category: "workspace", description: "Projekt-Workspaces verwalten" },
    SlashCmdMeta { name: "/profiles", aliases: &[], category: "workspace", description: "Profile auflisten & beschreiben" },
    SlashCmdMeta { name: "/mcp", aliases: &[], category: "tools", description: "MCP-Server und Katalog anzeigen" },
];

fn toolset_enabled_in_db(all_cfg: &std::collections::HashMap<String, String>, name: &str) -> bool {
    hermes_tools::toolsets::is_toolset_toggle_enabled(all_cfg, name)
}

fn build_session_info_json(state: &AppState, sid: &str) -> Value {
    let all = state.db.get_all_configs().unwrap_or_default();
    let summary = state.db.get_session_summary(sid).ok().flatten();
    let provider = all
        .get("model.provider")
        .cloned()
        .unwrap_or_else(|| "lmstudio".to_string());
    let model = summary
        .as_ref()
        .and_then(|s| s.model.clone())
        .or_else(|| all.get("model").cloned())
        .unwrap_or_default();
    let cwd = all
        .get("terminal.cwd")
        .cloned()
        .unwrap_or_else(|| {
            std::env::current_dir()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default()
        });
    let active_tools: Vec<String> = hermes_tools::toolsets::get_all_toolsets()
        .into_iter()
        .filter(|ts| toolset_enabled_in_db(&all, &ts.name))
        .map(|ts| ts.name)
        .collect();
    json!({
        "session_id": sid,
        "stored_session_id": sid,
        "title": summary.as_ref().and_then(|s| s.title.clone()),
        "model": model,
        "provider": provider,
        "cwd": cwd,
        "running": state.turn_gate.is_busy(sid),
        "tools": active_tools,
        "yolo": all.get("security.yolo_mode").map(|v| v == "true").unwrap_or(false),
        "approval_mode": all.get("security.approval_mode").cloned().unwrap_or_else(|| "smart".to_string()),
        "profile_name": std::env::var("RUSTY_HERMES_PROFILE").unwrap_or_else(|_| "default".to_string()),
        "version": env!("CARGO_PKG_VERSION"),
        "desktop_contract": "openrpc-synced",
    })
}

async fn current_skills_list(state: &AppState) -> Vec<Value> {
    let axum::Json(payload) =
        GatewayServer::skills_list_handler(axum::extract::State(state.clone())).await;
    payload
        .get("skills")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// F-05: Löst die gebundene `session_id` für Approval-RPCs strikt auf:
/// explizites `params.session_id` ODER — falls die Verbindung eindeutig an genau eine Session
/// angehängt ist — diese eine Session; sonst `None` (fail-closed).
fn resolve_bound_session_id(state: &AppState, conn_id: u64, params: &Value) -> Option<String> {
    if let Some(sid) = params
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(sid.to_string());
    }
    let attached = state.rpc_hub.attached_sessions_for_conn(conn_id);
    if attached.len() == 1 {
        attached.into_iter().next()
    } else {
        None
    }
}

/// Dispatches alle OpenRPC-Contract-Methoden; liefert `None`, wenn die Methode nicht zu diesem Modul gehört.
pub async fn dispatch_contract_rpc(
    state: &AppState,
    conn_id: u64,
    id: &Value,
    method: &str,
    params: &Value,
) -> Option<String> {
    let out = match method {
        // ── Approval (F-05: strikt session-gebunden) ─────────────────────────
        "approval.pending" => {
            let Some(sid) = resolve_bound_session_id(state, conn_id, params) else {
                return Some(rpc_error(
                    id.clone(),
                    -32602,
                    "session_id required for approval.pending",
                ));
            };
            let approvals = hermes_agent::approval::pending_approvals_for_session(&sid);
            rpc_result(id.clone(), json!({ "ok": true, "approvals": approvals }))
        }
        "approval.received" => rpc_result(id.clone(), json!({ "ok": true })),
        "approval.respond" => {
            let Some(sid) = resolve_bound_session_id(state, conn_id, params) else {
                return Some(rpc_error(
                    id.clone(),
                    -32602,
                    "session_id required for approval.respond",
                ));
            };
            let req_id = params
                .get("request_id")
                .or_else(|| params.get("id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let choice = params
                .get("choice")
                .or_else(|| params.get("decision"))
                .and_then(|v| v.as_str())
                .unwrap_or("once");
            let all = params.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
            let Some(decision) = hermes_agent::approval::ApprovalDecision::parse(choice) else {
                return Some(rpc_error(
                    id.clone(),
                    -32602,
                    "approval.respond: ungültige choice (once|session|always|deny|approve|approve_pattern)",
                ));
            };
            let resolved = hermes_agent::approval::respond_approvals_for_session(
                &sid,
                req_id.as_deref(),
                decision,
                all,
            );
            rpc_result(id.clone(), json!({ "ok": resolved > 0, "resolved": resolved }))
        }

        // ── Config Show ──────────────────────────────────────────────────────
        "config.show" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let mut entries: Vec<(&String, &String)> = all.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));

            let mut model_rows = Vec::new();
            let mut security_rows = Vec::new();
            let mut env_rows = Vec::new();
            for (k, v) in entries {
                let masked = is_secret_key(k);
                let row = json!({
                    "key": k,
                    "value": if masked { mask_secret(v) } else { v.clone() },
                    "masked": masked,
                });
                if k.starts_with("model") || k.contains("endpoint") || k.contains("provider") {
                    model_rows.push(row);
                } else if k.starts_with("security.") || k.starts_with("toolset.") || masked {
                    security_rows.push(row);
                } else {
                    env_rows.push(row);
                }
            }
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "sections": [
                        { "title": "Model & Provider", "rows": model_rows },
                        { "title": "Security & Toolsets", "rows": security_rows },
                        { "title": "Environment & UI", "rows": env_rows },
                    ]
                }),
            )
        }

        // ── Tools & Toolsets (hermes_tools + state.db) ──────────────────────
        "tools.list" | "toolsets.list" => {
            let all_cfg = state.db.get_all_configs().unwrap_or_default();
            let include_tools = method == "tools.list";
            let toolsets: Vec<Value> = hermes_tools::toolsets::get_all_toolsets()
                .into_iter()
                .map(|ts| {
                    let enabled = toolset_enabled_in_db(&all_cfg, &ts.name);
                    if include_tools {
                        json!({
                            "name": ts.name,
                            "description": ts.description,
                            "enabled": enabled,
                            "tool_count": ts.tool_count,
                            "is_composite": ts.is_composite,
                            "tools": ts.resolved_tools,
                        })
                    } else {
                        json!({
                            "name": ts.name,
                            "description": ts.description,
                            "enabled": enabled,
                            "tool_count": ts.tool_count,
                            "is_composite": ts.is_composite,
                        })
                    }
                })
                .collect();
            rpc_result(id.clone(), json!({ "ok": true, "toolsets": toolsets }))
        }
        "tools.show" => {
            let all_cfg = state.db.get_all_configs().unwrap_or_default();
            let sets = hermes_tools::toolsets::get_all_toolsets();
            let mut total = 0usize;
            let sections: Vec<Value> = sets
                .into_iter()
                .map(|ts| {
                    total += ts.tool_count;
                    json!({
                        "name": ts.name,
                        "description": ts.description,
                        "enabled": toolset_enabled_in_db(&all_cfg, &ts.name),
                        "tools": ts.resolved_tools,
                    })
                })
                .collect();
            rpc_result(id.clone(), json!({ "ok": true, "sections": sections, "total": total }))
        }
        "tools.configure" => {
            let action = param_str(params, "action");
            let enable = match action.as_str() {
                "enable" => true,
                "disable" => false,
                _ => {
                    return Some(rpc_error(
                        id.clone(),
                        -32602,
                        "tools.configure: action (enable|disable) erforderlich",
                    ));
                }
            };
            let names: Vec<String> = params
                .get("names")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let known: std::collections::HashSet<String> = hermes_tools::toolsets::get_all_toolsets()
                .into_iter()
                .map(|t| t.name)
                .collect();
            let mut unknown = Vec::new();
            let mut changed = false;
            for name in &names {
                if let Some(mcp_id) = name.strip_prefix("mcp:") {
                    if crate::mcp::McpManager::toggle_server(mcp_id, enable).is_ok() {
                        changed = true;
                    } else {
                        unknown.push(name.clone());
                    }
                } else if known.contains(name) || matches!(name.as_str(), "filesystem" | "terminal" | "git" | "web" | "memory" | "developer" | "timeline") {
                    if state
                        .db
                        .set_config(&format!("toolset.{name}"), if enable { "true" } else { "false" })
                        .is_ok()
                    {
                        changed = true;
                    }
                } else {
                    unknown.push(name.clone());
                }
            }
            let all_cfg = state.db.get_all_configs().unwrap_or_default();
            let enabled_toolsets: Vec<String> = known
                .into_iter()
                .filter(|n| toolset_enabled_in_db(&all_cfg, n))
                .collect();
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "changed": changed,
                    "enabled_toolsets": enabled_toolsets,
                    "info": json!({}),
                    "missing_servers": [],
                    "reset": false,
                    "unknown": unknown,
                }),
            )
        }

        // ── Skills Manage & Reload ──────────────────────────────────────────
        "skills.manage" => {
            let action = params.get("action").and_then(|v| v.as_str()).unwrap_or("list");
            let query = param_str(params, "query");
            let list = current_skills_list(state).await;
            match action {
                "search" => {
                    let q = query.to_ascii_lowercase();
                    let results: Vec<Value> = list
                        .into_iter()
                        .filter(|s| {
                            q.is_empty()
                                || s["name"].as_str().unwrap_or("").to_ascii_lowercase().contains(&q)
                                || s["description"].as_str().unwrap_or("").to_ascii_lowercase().contains(&q)
                        })
                        .collect();
                    rpc_result(id.clone(), json!({ "ok": true, "results": results }))
                }
                "browse" => {
                    let page = params.get("page").and_then(|v| v.as_u64()).unwrap_or(1).max(1) as usize;
                    let page_size = params.get("page_size").and_then(|v| v.as_u64()).unwrap_or(20).clamp(1, 100) as usize;
                    let total = list.len();
                    let total_pages = total.div_ceil(page_size).max(1);
                    let start = (page - 1) * page_size;
                    let items: Vec<Value> = list.into_iter().skip(start).take(page_size).collect();
                    rpc_result(
                        id.clone(),
                        json!({
                            "ok": true,
                            "items": items,
                            "page": page,
                            "total_pages": total_pages,
                            "total": total,
                        }),
                    )
                }
                "inspect" => {
                    let info = list.into_iter().find(|s| s["name"].as_str() == Some(query.as_str()));
                    rpc_result(id.clone(), json!({ "ok": info.is_some(), "info": info }))
                }
                "install" => {
                    emit_bus_change(&state.event_bus, "skills_changed", json!({ "name": query }));
                    rpc_result(
                        id.clone(),
                        json!({
                            "ok": false,
                            "installed": false,
                            "name": query,
                            "message": "Remote-Install über /api/skills/hub/install ausführen",
                        }),
                    )
                }
                _ => {
                    let mut grouped: serde_json::Map<String, Value> = serde_json::Map::new();
                    let names: Vec<Value> = list
                        .iter()
                        .filter_map(|s| s["name"].as_str().map(|n| Value::String(n.to_string())))
                        .collect();
                    grouped.insert("local".to_string(), Value::Array(names));
                    rpc_result(
                        id.clone(),
                        json!({ "ok": true, "skills": grouped, "items": list }),
                    )
                }
            }
        }
        "skills.reload" => {
            let list = current_skills_list(state).await;
            let count = list.len();
            emit_bus_change(&state.event_bus, "skills_changed", json!({ "count": count }));
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "output": format!("{count} Skill(s) neu eingelesen."),
                    "result": { "added": [], "removed": [], "total": count, "skills": list },
                }),
            )
        }

        // ── Commands Catalog / Resolve / Complete / Slash ───────────────────
        "commands.catalog" => {
            let skills_raw = current_skills_list(state).await;
            let mut pairs = Vec::new();
            let mut canon = serde_json::Map::new();
            let mut commands = serde_json::Map::new();
            let mut plugin_commands = serde_json::Map::new();
            let mut categories_set: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            for cmd in SLASH_COMMANDS {
                categories_set.insert(cmd.category.to_string());
                pairs.push(json!([cmd.name, cmd.description]));
                canon.insert(cmd.name.to_string(), json!(cmd.name));
                for al in cmd.aliases {
                    canon.insert((*al).to_string(), json!(cmd.name));
                }
                commands.insert(
                    cmd.name.to_string(),
                    json!({ "category": cmd.category, "description": cmd.description, "aliases": cmd.aliases }),
                );
            }
            // A-15e: Dynamisch registrierte Commands (Builtins, Plugins, Custom Config) zusammenführen.
            let db = state.db.current();
            let plugin_dirs = GatewayServer::collect_plugin_dirs();
            let dynamic_reg = hermes_agent::command_registry::CommandRegistry::for_runtime(
                Some(&db),
                &plugin_dirs,
            );
            for spec in dynamic_reg.list() {
                let slash_name = format!("/{}", spec.name);
                let cat_str = serde_json::to_value(spec.category)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_else(|| "custom".to_string());
                categories_set.insert(cat_str.clone());
                if !commands.contains_key(&slash_name) {
                    pairs.push(json!([slash_name, spec.description]));
                    canon.insert(slash_name.clone(), json!(slash_name));
                    commands.insert(
                        slash_name.clone(),
                        json!({
                            "category": cat_str,
                            "description": spec.description,
                            "usage": spec.usage,
                            "aliases": [],
                            "source": spec.source,
                            "read_only": spec.read_only,
                            "slack_native": spec.slack_native,
                        }),
                    );
                }
                if matches!(
                    spec.source,
                    hermes_agent::command_registry::CommandSource::Plugin(_)
                        | hermes_agent::command_registry::CommandSource::CustomConfig
                ) {
                    plugin_commands.insert(
                        slash_name,
                        json!({
                            "name": spec.name,
                            "category": cat_str,
                            "description": spec.description,
                            "usage": spec.usage,
                            "source": spec.source,
                            "read_only": spec.read_only,
                        }),
                    );
                }
            }
            let mut skills_map = serde_json::Map::new();
            for s in &skills_raw {
                if let Some(n) = s["name"].as_str() {
                    skills_map.insert(n.to_string(), s.clone());
                }
            }
            let skill_count = skills_map.len();
            let categories: Vec<String> = categories_set.into_iter().collect();
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "pairs": pairs,
                    "sub": {},
                    "canon": canon,
                    "commands": commands,
                    "categories": categories,
                    "skills": skills_map,
                    "skill_count": skill_count,
                    "warning": "",
                    "plugin_discovery_error": "",
                    "plugin_commands": plugin_commands,
                }),
            )
        }
        "command.resolve" => {
            let raw = param_str(params, "name");
            let norm = if raw.starts_with('/') { raw.clone() } else { format!("/{raw}") };
            if let Some(cmd) = SLASH_COMMANDS
                .iter()
                .find(|c| c.name == norm || c.aliases.contains(&norm.as_str()))
            {
                rpc_result(
                    id.clone(),
                    json!({
                        "ok": true,
                        "canonical": cmd.name,
                        "description": cmd.description,
                        "category": cmd.category,
                    }),
                )
            } else {
                rpc_result(
                    id.clone(),
                    json!({ "ok": false, "canonical": norm, "description": "", "category": "unknown" }),
                )
            }
        }
        "command.dispatch" | "slash.exec" => {
            let raw = if method == "slash.exec" {
                param_str(params, "command")
            } else {
                param_str(params, "name")
            };
            let arg = param_str(params, "arg");
            let trimmed = raw.trim();
            let first = trimmed.split_whitespace().next().unwrap_or("");
            let cmd_name = if first.starts_with('/') { first.to_string() } else { format!("/{first}") };
            let canonical = SLASH_COMMANDS
                .iter()
                .find(|c| c.name == cmd_name || c.aliases.contains(&cmd_name.as_str()))
                .map(|c| c.name)
                .unwrap_or(cmd_name.as_str());
            match canonical {
                "/help" => {
                    let lines: Vec<String> = SLASH_COMMANDS
                        .iter()
                        .map(|c| format!("{} — {}", c.name, c.description))
                        .collect();
                    rpc_result(
                        id.clone(),
                        json!({ "ok": true, "type": "output", "name": canonical, "status": "ok", "output": lines.join("\n"), "message": "OK" }),
                    )
                }
                "/status" => {
                    let sid = param_str(params, "session_id");
                    let info = build_session_info_json(state, if sid.is_empty() { "default" } else { &sid });
                    rpc_result(
                        id.clone(),
                        json!({ "ok": true, "type": "status", "name": canonical, "status": "ok", "output": info.to_string(), "display": info }),
                    )
                }
                "/skills" => {
                    let skills = current_skills_list(state).await;
                    rpc_result(
                        id.clone(),
                        json!({ "ok": true, "type": "skills", "name": canonical, "status": "ok", "output": format!("{} Skills geladen", skills.len()), "display": skills }),
                    )
                }
                "/tools" => {
                    let sets = hermes_tools::toolsets::get_all_toolsets();
                    rpc_result(
                        id.clone(),
                        json!({ "ok": true, "type": "tools", "name": canonical, "status": "ok", "output": format!("{} Toolsets verfügbar", sets.len()) }),
                    )
                }
                _ => rpc_result(
                    id.clone(),
                    json!({
                        "ok": true,
                        "type": "client_action",
                        "name": canonical,
                        "target": arg,
                        "status": "delegated",
                        "output": format!("Befehl {canonical} erkannt"),
                    }),
                ),
            }
        }
        "complete.slash" => {
            let text = param_str(params, "text");
            let q = text.trim().to_ascii_lowercase();
            let mut items = Vec::new();
            for cmd in SLASH_COMMANDS {
                if q.is_empty() || cmd.name.starts_with(&q) || cmd.description.to_ascii_lowercase().contains(q.trim_start_matches('/')) {
                    items.push(json!({
                        "value": cmd.name,
                        "label": cmd.name,
                        "description": cmd.description,
                        "category": cmd.category,
                    }));
                }
            }
            for s in current_skills_list(state).await {
                if let Some(n) = s["name"].as_str() {
                    let slash_skill = format!("/{n}");
                    if q.is_empty() || slash_skill.to_ascii_lowercase().starts_with(&q) {
                        items.push(json!({
                            "value": slash_skill,
                            "label": n,
                            "description": s["description"].as_str().unwrap_or(""),
                            "category": "skill",
                        }));
                    }
                }
            }
            rpc_result(id.clone(), json!({ "ok": true, "items": items, "replace_from": 0 }))
        }
        "complete.path" => {
            let word = param_str(params, "word");
            let clean = word.trim_start_matches('@');
            let base_dir = {
                let c = param_str(params, "cwd");
                if !c.is_empty() && std::path::Path::new(&c).is_dir() {
                    std::path::PathBuf::from(c)
                } else {
                    std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
                }
            };
            let prefix_name = clean.to_ascii_lowercase();
            let mut items = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&base_dir) {
                for entry in rd.flatten().take(200) {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if fname.starts_with('.') {
                        continue;
                    }
                    if prefix_name.is_empty() || fname.to_ascii_lowercase().starts_with(&prefix_name) {
                        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                        let label = if is_dir { format!("{fname}/") } else { fname };
                        items.push(json!({ "value": label, "is_dir": is_dir }));
                        if items.len() >= 50 {
                            break;
                        }
                    }
                }
            }
            rpc_result(id.clone(), json!({ "ok": true, "items": items }))
        }

        // ── Sessions (OpenRPC Extensions) ───────────────────────────────────
        "session.activate" => {
            let sid = param_str(params, "session_id");
            if sid.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "session.activate: session_id erforderlich"));
            }
            if state.db.get_session_summary(&sid).ok().flatten().is_none() {
                return Some(rpc_error(id.clone(), 4064, &format!("Session nicht gefunden: {sid}")));
            }
            state.rpc_hub.attach(conn_id, &sid);
            let omit_messages = params.get("omit_messages").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut snap = session_snapshot(state, &sid).unwrap_or_else(|| json!({ "messages": [] }));
            let msgs = if omit_messages { json!([]) } else { snap["messages"].clone() };
            let msg_count = snap["messages"].as_array().map(|a| a.len()).unwrap_or(0);
            let info = build_session_info_json(state, &sid);
            let running = state.turn_gate.is_busy(&sid);
            let open_requests = collect_open_requests(&sid);
            if let Some(obj) = snap.as_object_mut() {
                obj.insert("ok".into(), json!(true));
                obj.insert("session_id".into(), json!(sid));
                obj.insert("stored_session_id".into(), json!(sid));
                obj.insert("messages".into(), msgs);
                obj.insert("message_count".into(), json!(msg_count));
                obj.insert("messages_omitted".into(), json!(omit_messages));
                obj.insert("resumed".into(), json!(true));
                obj.insert("hydrating".into(), json!(false));
                obj.insert("running".into(), json!(running));
                obj.insert("status".into(), json!(if running { "running" } else { "idle" }));
                obj.insert("info".into(), info);
                obj.insert("open_requests".into(), Value::Array(open_requests));
            }
            rpc_result(id.clone(), snap)
        }
        "session.info" => {
            let sid = param_str(params, "session_id");
            let target = if sid.is_empty() { "default" } else { sid.as_str() };
            let mut info = build_session_info_json(state, target);
            if let Some(obj) = info.as_object_mut() {
                obj.insert("ok".into(), json!(true));
            }
            rpc_result(id.clone(), info)
        }
        "session.history" => {
            let sid = param_str(params, "session_id");
            if sid.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "session.history: session_id erforderlich"));
            }
            match state.db.get_messages(&sid) {
                Ok(msgs) => {
                    let count = msgs.len();
                    let list: Vec<Value> = msgs
                        .iter()
                        .map(|m| json!({
                            "id": m.id,
                            "role": m.role,
                            "content": m.content,
                            "reasoning": m.reasoning,
                            "name": m.name,
                            "timestamp": m.timestamp.to_rfc3339(),
                        }))
                        .collect();
                    rpc_result(id.clone(), json!({ "ok": true, "count": count, "messages": list }))
                }
                Err(e) => rpc_error(id.clone(), -32603, &format!("session.history: {e}")),
            }
        }
        "session.usage" => {
            let sid = param_str(params, "session_id");
            let all = state.db.get_all_configs().unwrap_or_default();
            let model = all.get("model").cloned().unwrap_or_default();
            let msgs = if sid.is_empty() { Vec::new() } else { state.db.get_messages(&sid).unwrap_or_default() };
            let chars: usize = msgs.iter().filter_map(|m| m.content.as_ref().map(|c| c.len())).sum();
            let est_tokens = (chars / 4) as u64;
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "session_id": sid,
                    "model": model,
                    "input": est_tokens,
                    "output": 0,
                    "reasoning": 0,
                    "prompt": est_tokens,
                    "completion": 0,
                    "total": est_tokens,
                    "calls": msgs.iter().filter(|m| m.role == hermes_types::Role::Assistant).count(),
                    "compressions": 0,
                    "context_used": est_tokens,
                    "context_max": 128_000,
                    "context_percent": ((est_tokens as f64 / 128_000.0) * 100.0).min(100.0),
                    "context_source": "estimated",
                    "context_estimated": true,
                }),
            )
        }
        "session.steer" | "session.redirect" => {
            let sid = param_str(params, "session_id");
            let text = param_str(params, "text");
            if sid.is_empty() || text.is_empty() {
                return Some(rpc_error(id.clone(), -32602, &format!("{method}: session_id und text erforderlich")));
            }
            let ok = hermes_agent::steer_turn(&sid, text.clone());
            rpc_result(
                id.clone(),
                json!({ "ok": true, "status": if ok { "steered" } else { "queued" }, "steered": ok, "text": text }),
            )
        }
        "session.branch" => {
            let src_sid = param_str(params, "session_id");
            if src_sid.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "session.branch: session_id erforderlich"));
            }
            let title = param_str(params, "name");
            let new_id = if title.is_empty() {
                format!("branch-{}", chrono::Utc::now().timestamp_millis())
            } else {
                format!("{}-{}", hermes_state::StateDb::sanitize_profile_name(&title), chrono::Utc::now().timestamp_millis())
            };
            let msgs = state.db.get_messages_with_ids(&src_sid).unwrap_or_default();
            let Some((last_rowid, _)) = msgs.last() else {
                return Some(rpc_error(id.clone(), -32603, "session.branch: keine Messages vorhanden"));
            };
            match state.db.branch_session(&src_sid, &new_id, *last_rowid) {
                Ok(n) => {
                    if !title.is_empty() {
                        let _ = state.db.update_session_title(&new_id, &title);
                    }
                    emit_bus_change(&state.event_bus, "sessions_changed", json!({ "session_id": new_id }));
                    rpc_result(
                        id.clone(),
                        json!({
                            "ok": true,
                            "session_id": new_id,
                            "stored_session_id": new_id,
                            "parent": src_sid,
                            "title": if title.is_empty() { None } else { Some(title) },
                            "message_count": n,
                            "messages": [],
                            "info": build_session_info_json(state, &new_id),
                        }),
                    )
                }
                Err(e) => rpc_error(id.clone(), -32603, &format!("session.branch: {e}")),
            }
        }
        "session.undo" => {
            let sid = param_str(params, "session_id");
            if sid.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "session.undo: session_id erforderlich"));
            }
            match state.db.rewind_to_user_turn(&sid, 1) {
                Ok(removed) => rpc_result(id.clone(), json!({ "ok": true, "removed": removed })),
                Err(e) => rpc_error(id.clone(), -32603, &format!("session.undo: {e}")),
            }
        }
        "session.save" => {
            let sid = param_str(params, "session_id");
            if sid.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "session.save: session_id erforderlich"));
            }
            let msgs = state.db.get_messages(&sid).unwrap_or_default();
            let export_dir = projects_store_path()
                .parent()
                .map(|p| p.join("exports"))
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            let _ = std::fs::create_dir_all(&export_dir);
            let file_path = export_dir.join(format!("{}.json", hermes_state::StateDb::sanitize_profile_name(&sid)));
            let payload = json!({ "session_id": sid, "messages": msgs });
            match std::fs::write(&file_path, serde_json::to_string_pretty(&payload).unwrap_or_default()) {
                Ok(()) => rpc_result(id.clone(), json!({ "ok": true, "file": file_path.to_string_lossy() })),
                Err(e) => rpc_error(id.clone(), -32603, &format!("session.save: {e}")),
            }
        }
        "session.cwd.set" => {
            let sid = param_str(params, "session_id");
            let cwd = param_str(params, "cwd");
            if cwd.is_empty() || !std::path::Path::new(&cwd).is_dir() {
                return Some(rpc_error(id.clone(), -32602, "session.cwd.set: gültiges cwd erforderlich"));
            }
            let _ = state.db.set_config("terminal.cwd", &cwd);
            emit_bus_change(&state.event_bus, "cwd_changed", json!({ "session_id": sid, "cwd": cwd }));
            let mut info = build_session_info_json(state, if sid.is_empty() { "default" } else { &sid });
            if let Some(obj) = info.as_object_mut() {
                obj.insert("ok".into(), json!(true));
            }
            rpc_result(id.clone(), info)
        }
        "session.context_breakdown" => {
            let sid = param_str(params, "session_id");
            let msgs = state.db.get_messages(&sid).unwrap_or_default();
            let mut by_role: std::collections::BTreeMap<&'static str, usize> = std::collections::BTreeMap::new();
            for m in &msgs {
                let role_key = match m.role {
                    hermes_types::Role::System => "system",
                    hermes_types::Role::User => "user",
                    hermes_types::Role::Assistant => "assistant",
                    hermes_types::Role::Tool => "tool",
                };
                let est = m.content.as_ref().map(|c| c.len().div_ceil(4)).unwrap_or(0);
                *by_role.entry(role_key).or_insert(0) += est;
            }
            let total: usize = by_role.values().sum();
            let categories: Vec<Value> = by_role
                .into_iter()
                .map(|(k, tokens)| json!({ "name": k, "tokens": tokens }))
                .collect();
            let all_cfg = state.db.get_all_configs().unwrap_or_default();
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "categories": categories,
                    "context_max": 128_000,
                    "context_percent": ((total as f64 / 128_000.0) * 100.0).min(100.0),
                    "context_used": total,
                    "estimated_total": total,
                    "context_estimated": true,
                    "context_source": "estimated",
                    "model": all_cfg.get("model").cloned().unwrap_or_default(),
                    "context_files": [],
                }),
            )
        }
        "session.events.stats" => rpc_result(id.clone(), state.rpc_hub.events_stats()),

        // ── Rollback / Checkpoints ──────────────────────────────────────────
        "rollback.list" => {
            let sid = param_str(params, "session_id");
            if sid.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "rollback.list: session_id erforderlich"));
            }
            let cps = state.db.list_checkpoints(&sid).unwrap_or_default();
            rpc_result(id.clone(), json!({ "ok": true, "enabled": true, "checkpoints": cps }))
        }
        "rollback.diff" => {
            let sid = param_str(params, "session_id");
            let cps = state.db.list_checkpoints(&sid).unwrap_or_default();
            let summary = format!("{} Checkpoint(s) in Session '{sid}'", cps.len());
            rpc_result(
                id.clone(),
                json!({ "ok": true, "stat": summary, "diff": summary, "rendered": summary }),
            )
        }
        "rollback.restore" => {
            let sid = param_str(params, "session_id");
            let hash = param_str(params, "hash");
            if sid.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "rollback.restore: session_id erforderlich"));
            }
            let res = if let Ok(cp_id) = hash.parse::<i64>() {
                let owns = state
                    .db
                    .list_checkpoints(&sid)
                    .map(|l| l.iter().any(|c| c.id == cp_id))
                    .unwrap_or(false);
                if owns {
                    state.db.rewind_to_checkpoint(cp_id).map_err(|e| e.to_string())
                } else {
                    Err(format!("Checkpoint {cp_id} gehört nicht zu Session {sid}"))
                }
            } else {
                state.db.rewind_to_user_turn(&sid, 1).map_err(|e| e.to_string())
            };
            match res {
                Ok(n) => rpc_result(id.clone(), json!({ "ok": true, "success": true, "restored_to": hash, "history_removed": n })),
                Err(e) => rpc_result(id.clone(), json!({ "ok": false, "success": false, "error": e })),
            }
        }

        // ── Cron Manage ─────────────────────────────────────────────────────
        "cron.manage" => {
            let action = params.get("action").and_then(|v| v.as_str()).unwrap_or("list");
            match action {
                "create" | "add" => {
                    let name = param_str(params, "name");
                    let schedule = param_str(params, "schedule");
                    let prompt = param_str(params, "prompt");
                    if schedule.is_empty() || prompt.is_empty() {
                        return Some(rpc_error(id.clone(), -32602, "cron.manage create: schedule und prompt erforderlich"));
                    }
                    let job_id = format!("cron-{}", chrono::Utc::now().timestamp_millis());
                    let title = if name.is_empty() { job_id.clone() } else { name };
                    let next = crate::bots_and_cron::next_run_for_schedule(&schedule, chrono::Utc::now())
                        .map(|t| t.to_rfc3339());
                    let job = CronJob {
                        id: job_id.clone(),
                        title: title.clone(),
                        schedule: schedule.clone(),
                        prompt,
                        target_channel: params.get("deliver").and_then(|v| v.as_str()).unwrap_or("chat").to_string(),
                        model: None,
                        enabled: true,
                        last_run: None,
                        last_status: None,
                        last_error: None,
                        next_run: next.clone(),
                        next_run_at: next.clone(),
                    };
                    state.active_cron_scheduler().add_job(job.clone()).await;
                    emit_bus_change(&state.event_bus, "cron_changed", json!({ "job_id": job_id }));
                    rpc_result(id.clone(), json!({ "ok": true, "success": true, "job_id": job_id, "name": title, "schedule": schedule, "next_run_at": next, "job": job }))
                }
                "remove" | "delete" => {
                    let name = param_str(params, "name");
                    match state.active_cron_scheduler().delete_job(&name).await {
                        Ok(()) => {
                            emit_bus_change(&state.event_bus, "cron_changed", json!({ "removed_job": name }));
                            rpc_result(id.clone(), json!({ "ok": true, "success": true, "removed_job": name }))
                        }
                        Err(e) => rpc_result(id.clone(), json!({ "ok": false, "success": false, "error": e })),
                    }
                }
                "pause" | "resume" | "toggle" => {
                    let name = param_str(params, "name");
                    let enable = action != "pause" && params.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                    match state.active_cron_scheduler().toggle_job(&name, enable).await {
                        Ok(()) => {
                            emit_bus_change(&state.event_bus, "cron_changed", json!({ "job_id": name, "enabled": enable }));
                            rpc_result(id.clone(), json!({ "ok": true, "success": true, "name": name }))
                        }
                        Err(e) => rpc_result(id.clone(), json!({ "ok": false, "success": false, "error": e })),
                    }
                }
                _ => {
                    let include_disabled = params.get("include_disabled").and_then(|v| v.as_bool()).unwrap_or(true);
                    let jobs: Vec<CronJob> = state
                        .active_cron_scheduler()
                        .list_jobs()
                        .await
                        .into_iter()
                        .filter(|j| include_disabled || j.enabled)
                        .collect();
                    let count = jobs.len();
                    rpc_result(id.clone(), json!({ "ok": true, "success": true, "count": count, "jobs": jobs }))
                }
            }
        }

        // ── MCP ─────────────────────────────────────────────────────────────
        "mcp.catalog" => match crate::mcp_catalog::list_catalog() {
            Ok(servers) => rpc_result(id.clone(), json!({ "ok": true, "servers": servers })),
            Err(e) => rpc_error(id.clone(), -32603, &format!("mcp.catalog: {e}")),
        },
        "mcp.servers.list" | "mcp.servers.status" => {
            let servers = crate::mcp::McpManager::list_all_with_keepalive(Some(&state.mcp_keepalive));
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "servers": servers,
                    "checked_at": chrono::Utc::now().to_rfc3339(),
                }),
            )
        }
        "mcp.servers.add" => {
            let name = param_str(params, "id");
            let id_or_name = if name.is_empty() { param_str(params, "name") } else { name };
            if id_or_name.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "mcp.servers.add: id oder name erforderlich"));
            }
            let entry = crate::mcp::McpServerEntry {
                command: params.get("command").and_then(|v| v.as_str()).map(str::to_string),
                args: params.get("args").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
                env: std::collections::HashMap::new(),
                url: params.get("url").and_then(|v| v.as_str()).map(str::to_string),
                tools: None,
                headers: std::collections::HashMap::new(),
                auth: None,
                enabled: params.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
            };
            match crate::mcp::McpManager::add_or_update_server(id_or_name.clone(), entry) {
                Ok(()) => rpc_result(id.clone(), json!({ "ok": true, "id": id_or_name })),
                Err(e) => rpc_error(id.clone(), -32603, &format!("mcp.servers.add: {e}")),
            }
        }
        "mcp.servers.remove" => {
            let name = param_str(params, "id");
            let id_or_name = if name.is_empty() { param_str(params, "name") } else { name };
            match crate::mcp::McpManager::remove_server(&id_or_name) {
                Ok(()) => rpc_result(id.clone(), json!({ "ok": true, "id": id_or_name })),
                Err(e) => rpc_error(id.clone(), -32603, &format!("mcp.servers.remove: {e}")),
            }
        }
        "mcp.servers.test" => {
            let name = param_str(params, "id");
            let id_or_name = if name.is_empty() { param_str(params, "name") } else { name };
            let probe = crate::mcp::McpManager::probe_server(&id_or_name);
            rpc_result(id.clone(), probe)
        }

        // ── Profiles ────────────────────────────────────────────────────────
        "profiles.list" => {
            let axum::Json(mut payload) =
                crate::phase45_api::profiles_list_handler(axum::extract::State(state.clone()))
                    .await;
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("bot_mode_protocol".into(), json!("openrpc"));
                obj.insert("install_id".into(), json!("rusty-hermes"));
            }
            rpc_result(id.clone(), payload)
        }
        "profiles.describe" => {
            let name = param_str(params, "name");
            let target = if name.is_empty() { "default".to_string() } else { name };
            let all = state.db.get_all_configs().unwrap_or_default();
            let skills = current_skills_list(state).await;
            let toolsets: Vec<String> = hermes_tools::toolsets::get_all_toolsets()
                .into_iter()
                .filter(|t| toolset_enabled_in_db(&all, &t.name))
                .map(|t| t.name)
                .collect();
            let mcp_servers = crate::mcp::McpManager::list_all();
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "name": target,
                    "description": format!("Profil {target}"),
                    "soul": all.get("persona.soul").cloned().unwrap_or_default(),
                    "model": all.get("model").cloned().unwrap_or_default(),
                    "skills": skills,
                    "toolsets": toolsets,
                    "toolsets_pinned": false,
                    "mcp_servers": mcp_servers,
                }),
            )
        }

        // ── Projects (hermes_tools::ProjectStore) ───────────────────────────
        "projects.list" => {
            let store = hermes_tools::ProjectStore::open(&projects_store_path());
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "projects": store.list_all(false),
                    "active_id": store.active_id(),
                }),
            )
        }
        "projects.get" => {
            let ident = param_str(params, "id");
            let store = hermes_tools::ProjectStore::open(&projects_store_path());
            rpc_result(id.clone(), json!({ "ok": true, "project": store.get(&ident) }))
        }
        "projects.for_cwd" => {
            let cwd = {
                let c = param_str(params, "cwd");
                if c.is_empty() {
                    std::env::current_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
                } else {
                    c
                }
            };
            let store = hermes_tools::ProjectStore::open(&projects_store_path());
            let hit = store
                .list_all(false)
                .into_iter()
                .find(|p| p.primary_path.as_deref() == Some(cwd.as_str()));
            rpc_result(id.clone(), json!({ "ok": true, "project": hit, "cwd": cwd, "branch": null }))
        }
        "projects.tree" => {
            let store = hermes_tools::ProjectStore::open(&projects_store_path());
            let sessions = state.db.list_sessions().unwrap_or_default();
            let session_ids: Vec<String> = sessions.into_iter().map(|s| s.id).collect();
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "projects": store.list_all(false),
                    "active_id": store.active_id(),
                    "scoped_session_ids": session_ids,
                }),
            )
        }
        "projects.create" => {
            let name = param_str(params, "name");
            if name.is_empty() {
                return Some(rpc_error(id.clone(), -32602, "projects.create: name erforderlich"));
            }
            let mut store = hermes_tools::ProjectStore::open(&projects_store_path());
            let res = hermes_tools::run_desktop_project(
                &json!({ "action": "create", "name": name, "path": params.get("path") }),
                &mut store,
            );
            emit_bus_change(&state.event_bus, "projects_changed", json!({ "name": name }));
            let parsed: Value = serde_json::from_str(&res).unwrap_or_else(|_| json!({ "raw": res }));
            rpc_result(id.clone(), parsed)
        }
        "projects.update" | "projects.archive" | "projects.set_active" => {
            let pid = param_str(params, "id");
            let mut store = hermes_tools::ProjectStore::open(&projects_store_path());
            let res = match method {
                "projects.archive" => store.set_archived(&pid, params.get("archived").and_then(|v| v.as_bool()).unwrap_or(true)),
                "projects.set_active" => store.set_active_checked((!pid.is_empty()).then_some(pid.as_str())),
                _ => {
                    let name = param_str(params, "name");
                    if !name.is_empty() {
                        store.rename(&pid, &name)
                    } else {
                        Ok(())
                    }
                }
            };
            match res {
                Ok(()) => {
                    let _ = store.persist();
                    emit_bus_change(&state.event_bus, "projects_changed", json!({ "id": pid }));
                    rpc_result(id.clone(), json!({ "ok": true, "id": pid }))
                }
                Err(e) => rpc_error(id.clone(), -32602, &e),
            }
        }

        // ── Processes & Background Agents ───────────────────────────────────
        "agents.list" | "process.list" => {
            let jobs: Vec<Value> = hermes_tools::PROCESS_REGISTRY
                .list()
                .into_iter()
                .map(|j| json!({
                    "id": j.id,
                    "cmd": j.cmd,
                    "started_at": j.started_at,
                    "status": j.status.label(),
                    "finished": j.status.is_finished(),
                }))
                .collect();
            rpc_result(id.clone(), json!({ "ok": true, "processes": jobs }))
        }
        "process.kill" | "process.stop" => {
            let pid = param_str(params, "id");
            let removed = if pid.is_empty() { false } else { hermes_tools::PROCESS_REGISTRY.remove(&pid) };
            rpc_result(id.clone(), json!({ "ok": removed, "id": pid }))
        }

        // ── Usage Bars / Battery / Pet ──────────────────────────────────────
        "usage.bars" => {
            let analytics = state.db.get_usage_analytics(30).unwrap_or_else(|_| json!({}));
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "available": true,
                    "status": "local",
                    "plan_name": "Local / Custom Provider",
                    "has_topup": false,
                    "analytics": analytics,
                }),
            )
        }
        "system.battery" => rpc_result(
            id.clone(),
            json!({ "ok": true, "available": false, "percent": null, "plugged": null, "category": "unknown" }),
        ),
        "pet.info" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let slug = all.get("pet.species").cloned().unwrap_or_else(|| "owl".to_string());
            let enabled = all.get("pet.enabled").map(|v| v != "false").unwrap_or(true);
            rpc_result(
                id.clone(),
                json!({
                    "ok": true,
                    "enabled": enabled,
                    "slug": slug,
                    "displayName": match slug.as_str() {
                        "crab" => "Ferris Rust Crab",
                        "robot" => "Rusty Bot",
                        "fox" => "Kitsune Coder",
                        "cat" => "Cyber Neko Cat",
                        "dragon" => "Draco Dragon",
                        _ => "Hermes Owl",
                    },
                    "spritesheetRevision": "rust-static-1",
                }),
            )
        }

        _ => return None,
    };

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openrpc_event_mapping_maps_core_stream_events() {
        let (m1, p1) = map_event_to_openrpc(&json!({ "type": "turn_started", "session_id": "s1" }));
        assert_eq!(m1, "message.start");
        assert_eq!(p1["session_id"], "s1");

        let (m2, p2) = map_event_to_openrpc(&json!({ "type": "assistant_delta", "session_id": "s1", "delta": "hi" }));
        assert_eq!(m2, "message.delta");
        assert_eq!(p2["text"], "hi");

        let (m3, p3) = map_event_to_openrpc(&json!({ "type": "tool_call", "call_id": "c1", "name": "read_file", "args_summary": "a.rs" }));
        assert_eq!(m3, "tool.start");
        assert_eq!(p3["tool_id"], "c1");
        assert_eq!(p3["name"], "read_file");

        let (m4, p4) = map_event_to_openrpc(&json!({ "type": "tool_result", "call_id": "c1", "name": "read_file", "output_summary": "ok" }));
        assert_eq!(m4, "tool.complete");
        assert_eq!(p4["summary"], "ok");

        let (m5, p5) = map_event_to_openrpc(&json!({ "type": "turn_complete", "session_id": "s1", "response": "done", "aborted": false }));
        assert_eq!(m5, "message.complete");
        assert_eq!(p5["status"], "completed");
        assert_eq!(p5["text"], "done");

        let (m6, p6) = map_event_to_openrpc(&json!({ "type": "reasoning_delta", "session_id": "s1", "delta": "cot" }));
        assert_eq!(m6, "reasoning.delta");
        assert_eq!(p6["delta"], "cot");

        let (m7, p7) = map_event_to_openrpc(&json!({ "type": "message_interim", "session_id": "s1", "step": 1, "text": "hold on" }));
        assert_eq!(m7, "message.interim");
        assert_eq!(p7["text"], "hold on");

        let (m8, p8) = map_event_to_openrpc(&json!({ "type": "tool_progress", "session_id": "s1", "call_id": "c1", "name": "web_search", "progress": 50, "status": "fetching" }));
        assert_eq!(m8, "tool.progress");
        assert_eq!(p8["progress"], 50);
    }

    #[test]
    fn openrpc_methods_cover_contract_core_set() {
        let set: std::collections::HashSet<&str> = OPENRPC_CONTRACT_METHODS.iter().copied().collect();
        for required in [
            "approval.pending",
            "approval.respond",
            "config.show",
            "commands.catalog",
            "complete.slash",
            "tools.list",
            "toolsets.list",
            "tools.configure",
            "skills.manage",
            "skills.reload",
            "session.activate",
            "session.events.stats",
            "session.history",
            "session.undo",
            "rollback.list",
            "cron.manage",
            "mcp.catalog",
            "profiles.list",
            "projects.list",
            "system.battery",
        ] {
            assert!(set.contains(required), "missing {required} in OPENRPC_CONTRACT_METHODS");
        }
    }

    #[tokio::test]
    async fn openrpc_session_rollback_skills_mcp_profiles_smoke() {
        let _env_guard = crate::test_env::ENV_LOCK.lock().await;
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(db.clone()));
        let remote_manager = std::sync::Arc::new(crate::remote_support::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote_manager, 0);

        state.db.create_session("s_op", "rpc", None).unwrap();
        let _ = state.db.append_message(
            "s_op",
            &hermes_types::Message {
                id: "m1".into(),
                role: hermes_types::Role::User,
                content: Some("Hallo Welt".into()),
                reasoning: None,
                tool_call_id: None,
                tool_calls: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        );

        let act: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(
                &state,
                77,
                &json!({ "id": 1, "method": "session.activate", "params": { "session_id": "s_op" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(act["result"]["ok"], true);
        assert_eq!(act["result"]["message_count"], 1);
        assert!(act["result"]["info"]["tools"].is_array());

        let hist: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(
                &state,
                77,
                &json!({ "id": 2, "method": "session.history", "params": { "session_id": "s_op" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(hist["result"]["count"], 1);

        let brk: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(
                &state,
                77,
                &json!({ "id": 3, "method": "session.context_breakdown", "params": { "session_id": "s_op" } }),
            )
            .await,
        )
        .unwrap();
        assert!(brk["result"]["categories"].is_array());

        let rb: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(
                &state,
                77,
                &json!({ "id": 4, "method": "rollback.list", "params": { "session_id": "s_op" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(rb["result"]["enabled"], true);

        let sk: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(
                &state,
                77,
                &json!({ "id": 5, "method": "skills.reload", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(sk["result"]["ok"], true);

        let mcp_cat: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(&state, 77, &json!({ "id": 6, "method": "mcp.catalog" })).await,
        )
        .unwrap();
        assert_eq!(mcp_cat["result"]["servers"].as_array().unwrap().len(), 66);

        let prof: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(&state, 77, &json!({ "id": 7, "method": "profiles.describe" })).await,
        )
        .unwrap();
        assert_eq!(prof["result"]["name"], "default");

        let bars: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(&state, 77, &json!({ "id": 8, "method": "usage.bars" })).await,
        )
        .unwrap();
        assert_eq!(bars["result"]["available"], true);

        let bat: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(&state, 77, &json!({ "id": 9, "method": "system.battery" })).await,
        )
        .unwrap();
        assert_eq!(bat["result"]["ok"], true);

        let pet: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(&state, 77, &json!({ "id": 10, "method": "pet.info" })).await,
        )
        .unwrap();
        assert_eq!(pet["result"]["slug"], "owl");
        assert_eq!(pet["result"]["displayName"], "Hermes Owl");
    }

    #[tokio::test]
    async fn pet_info_maps_all_six_species_and_enabled_flag() {
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(db.clone()));
        let remote_manager = std::sync::Arc::new(crate::remote_support::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote_manager, 0);

        for (slug, expected_name) in [
            ("owl", "Hermes Owl"),
            ("crab", "Ferris Rust Crab"),
            ("cat", "Cyber Neko Cat"),
            ("robot", "Rusty Bot"),
            ("fox", "Kitsune Coder"),
            ("dragon", "Draco Dragon"),
        ] {
            state.db.set_config("pet.species", slug).unwrap();
            let res: Value = serde_json::from_str(
                &crate::rpc::dispatch_rpc(&state, 1, &json!({ "id": 1, "method": "pet.info" }))
                    .await,
            )
            .unwrap();
            assert_eq!(res["result"]["slug"], slug);
            assert_eq!(res["result"]["displayName"], expected_name);
        }

        state.db.set_config("pet.enabled", "false").unwrap();
        let off: Value = serde_json::from_str(
            &crate::rpc::dispatch_rpc(&state, 1, &json!({ "id": 2, "method": "pet.info" })).await,
        )
        .unwrap();
        assert_eq!(off["result"]["enabled"], false);
    }
}
