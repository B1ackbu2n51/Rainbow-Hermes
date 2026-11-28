//! WP-1.2: Upstream-format tool schemas for the five agent-core tools ported in this work
//! package (todo_list, session_search, desktop_project, manage_connections; context_engine is an
//! interface, not a tool). The JSON objects mirror the upstream `registry.register(schema=...)`
//! payloads verbatim so LLM-facing behavior matches; the agent loop wraps them in the fork's
//! OpenAI function-calling envelope.

use serde_json::Value;

/// Upstream `TODO_SCHEMA` (tools/todo_tool.py).
pub fn todo_list_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "todo_list",
        "description": "Track a task list for multi-step work (3+ steps). Use for complex tasks with 3+ steps or when the user provides multiple tasks. For 'all N items' tasks, enumerate every instance as its own checklist item so none are silently dropped. Call with no parameters to read the current list.\nList order is priority. Only ONE item in_progress at a time. Break large phases into subtasks via parent. Mark an item completed only after the work is verified done, never based on intent. If something fails, cancel it and add a revised item. Always returns the full current list.",
        "parameters": {
            "type": "object",
            "properties": {
                "todos": {
                    "type": "array",
                    "description": "Task items to write.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "content": {"type": "string", "description": "Task description"},
                            "status": {
                                "type": "string",
                                "enum": ["pending", "in_progress", "completed", "cancelled"]
                            },
                            "parent": {
                                "type": "string",
                                "description": "Optional id of another item, making this a nested subtask. Omit for top-level."
                            }
                        },
                        "required": ["id", "content", "status"]
                    }
                },
                "merge": {
                    "type": "boolean",
                    "description": "true: update existing items by id, add new ones. false (default): replace the entire list with a fresh plan.",
                    "default": false
                }
            },
            "required": []
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("todo_list schema is valid JSON")
}

/// Upstream `SESSION_SEARCH_SCHEMA` (tools/session_search_tool.py).
pub fn session_search_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "session_search",
        "description": "Search or read past Hermes conversations (FTS5), or scroll inside one. Four shapes, picked by args: `query` = discovery (top-N matching sessions, top result fully hydrated); `session_id` + `around_message_id` = scroll (window of messages around an anchor); `session_id` alone = read a whole session — how you resolve an `@session:<profile>/<id>` link (split on '/' into profile + id); no args = browse recent sessions. Results are actual DB messages, no LLM. Searches conversation history ONLY — when the user gave a direct source (URL, file, contact, live system), inspect that first; never conclude 'not found' from history alone. Use for questions about past conversations: 'what did we do about X', 'where did we leave Y'. When referring the user to a session, write its `link` value verbatim inline (it renders as a titled link).",
        "parameters": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query (discovery shape). Keywords, phrases, or boolean expressions to find in past sessions. Omit to browse recent sessions. Ignored when session_id + around_message_id are set (scroll shape)."
                },
                "limit": {
                    "type": "integer",
                    "description": "Discovery shape only. Max sessions to return (default 3, max 10). Bump to 5–10 when the topic likely spans several sessions and you want to pick the right one to scroll into.",
                    "default": 3
                },
                "sort": {
                    "type": "string",
                    "enum": ["newest", "oldest"],
                    "description": "Discovery shape only. Temporal bias on top of FTS5 ranking: omit for relevance-only (exploratory recall), 'newest' for \"where did we leave X\", 'oldest' for \"how did X start\"."
                },
                "detail": {
                    "type": "string",
                    "enum": ["adaptive", "full"],
                    "description": "Discovery shape only. 'adaptive' (default) fully hydrates the top-ranked result and returns only the exact anchor message for lower-ranked results. 'full' returns bookends and the complete anchored window for every result.",
                    "default": "adaptive"
                },
                "after": {
                    "type": "string",
                    "description": "Discovery shape only. Inclusive lower bound on session start time. ISO date/datetime (e.g. 2026-06-01) or relative duration (7d, 24h, 2w = within the last N). Use only when the user names a time frame. sort is a ranking bias, not a bound."
                },
                "before": {
                    "type": "string",
                    "description": "Discovery shape only. Exclusive upper bound on session start time. ISO date/datetime (a date-only value is midnight UTC that day) or relative duration (7d = older than a week). Use only when the user names a time frame."
                },
                "exclude_session_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Discovery shape only. Session ids already inspected this task. Those sessions and their lineage are omitted so a later query explores instead of repeating the same hit. Cap 20."
                },
                "session_id": {
                    "type": "string",
                    "description": "Scroll shape. Session to read inside. Use the session_id returned from a prior discovery call. Must be paired with around_message_id."
                },
                "around_message_id": {
                    "type": "integer",
                    "description": "Scroll shape. Message id to center the window on — use match_message_id from a discovery result, or any id from a prior window."
                },
                "window": {
                    "type": "integer",
                    "description": "Scroll shape only. Messages to return on each side of the anchor (anchor itself always included). Clamped to [1, 20]. Default 5.",
                    "default": 5
                },
                "role_filter": {
                    "type": "string",
                    "description": "Optional. Comma-separated roles to include. Discovery defaults to 'user,assistant' (tool output is usually noise). Pass 'user,assistant,tool' to include tool output (debugging tool behaviour) or 'tool' to search tool output only."
                },
                "profile": {
                    "type": "string",
                    "description": "Optional. Read sessions from another Hermes profile's database (read-only). Use when resolving an `@session:<profile>/<id>` link: pass the profile segment here with session_id as the id segment. Omit to use the current profile."
                }
            },
            "required": []
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("session_search schema is valid JSON")
}

/// Upstream `desktop_project` schema (tools/project_tools.py).
pub fn desktop_project_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "desktop_project",
        "description": "Create or switch desktop Projects (named workspaces). create: one and switch this chat into it — pass path to anchor it to a repo/folder (the chat's workspace moves there, the sidebar follows). switch: move this chat into an existing project by name/slug/id — the intentional way to move the session, not `cd`. list: all projects + which one this chat is in.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["create", "switch", "list"]},
                "name": {"type": "string", "description": "create: human name. switch: name, slug, or id."},
                "path": {"type": "string", "description": "create: repo/folder to anchor to."}
            },
            "required": ["action"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("desktop_project schema is valid JSON")
}

/// Upstream `MANAGE_CONNECTIONS_SCHEMA` (tools/connectors/tool.py).
pub fn manage_connections_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "manage_connections",
        "description": "Connect the user to apps. Two kinds: a hosted connector account (Gmail, Notion, ...) served through the tool gateway, and a local MCP server from the bundled catalog. Targets go in 'connectors': a bare slug or {\"name\": \"gmail\"} is a hosted connector account; {\"name\": \"linear\", \"mcp\": true} is a local MCP server. Many names exist on both sides, so the user's own words decide. Pass \"mcp\": true only when the user asks for an MCP server, a local server or an install, or when the name exists only as a catalog entry; otherwise the target is hosted. 'connect' and 'reconnect' are hosted actions; 'install', 'enable' and 'authorize' are MCP actions. A target the other side owns is refused with the call that does work. Hosted actions: 'display' (desktop only; elsewhere returns status) shows every connector and waits for Continue (300 s); put slugs to suggest in 'connectors'. Returns connected/newly_connected (+timed_out); the user saw the list, so do not repeat it. 'connect' is for an app the user names. 'status' lists connectors and whether each is connected; 'connect' starts an authorization for the given connectors; 'reconnect' checks each one and repairs only what is not connected ('force': true restarts even a working one, for an account switch). A second account of one app is 'connect' with a new 'alias': pick a short lowercase name from the user's words (e.g. 'work'), and ask the user if unsure. 'status' lists each connector's accounts; 'rename' names or renames one. Pass SEVERAL slugs in one call. In the desktop app, the terminal UI and the interactive CLI the call shows the user a card and blocks until every app is connected, skipped, or the deadline passes; the result lists each target as connected / skipped / not_connected and never carries a link. Where no card exists (a one-shot run, a scheduled job, a messaging platform) the result carries a connect_url per app for the USER to open in a browser (never open it yourself); ask them to say when they are done, then use 'status'. When a hosted connector tool call returns CONNECTION_REQUIRED, use 'connect'. MCP actions (every target must carry \"mcp\": true): 'install' adds a catalog entry, 'enable' re-enables a disabled configured server, 'authorize' runs its OAuth. They show the user an approval card and block until it settles. Never hand-edit mcp_servers config — always use this tool. After a skip or a timeout, do not re-ask on your own: continue without the app or ask in chat. A later request from the USER for that same app is not a re-ask — run it. A connected server's tools are named in the result and are callable at once through tool_describe/tool_call. Where no card exists an MCP target runs at once and the result says what happened, with a link for the user to open when one is needed. This tool can NOT disconnect, delete, or revoke an account — that is deliberately user-only. When asked, say so and direct the user to the Nous Portal (their org's Connectors page) or the desktop app.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["display", "status", "connect", "reconnect", "rename", "install", "enable", "authorize"],
                    "description": "Defaults to status. connect, reconnect and rename take hosted connector slugs only. install, enable and authorize take mcp:true targets only."
                },
                "connectors": {
                    "type": "array",
                    "items": {
                        "anyOf": [
                            {"type": "string"},
                            {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "mcp": {
                                        "type": "boolean",
                                        "description": "true = a local MCP server from the catalog; absent or false = a hosted connector account."
                                    },
                                    "alias": {
                                        "type": "string",
                                        "description": "Hosted only: the account's name. connect: a new name adds another account; reconnect: repairs that account; rename: its current name (or its label when unnamed). One aliased target per call."
                                    },
                                    "to": {
                                        "type": "string",
                                        "pattern": "^[a-z0-9][a-z0-9-]{0,31}$",
                                        "description": "rename only: the new name."
                                    }
                                },
                                "required": ["name"],
                                "additionalProperties": false
                            }
                        ]
                    },
                    "description": "Targets. REQUIRED for every action but status and display (e.g. [\"gmail\", {\"name\": \"linear\", \"mcp\": true}]); optional filter for status. A bare slug is a hosted connector, so an MCP server needs the object form with \"mcp\": true."
                },
                "force": {
                    "type": "boolean",
                    "description": "reconnect only: restart the authorization even if the app is connected (account switch)."
                }
            },
            "required": []
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("manage_connections schema is valid JSON")
}

/// All WP-1.2 tool schemas, keyed by upstream canonical name.
pub fn wp12_schemas() -> Vec<(&'static str, Value)> {
    vec![
        ("todo_list", todo_list_schema()),
        ("session_search", session_search_schema()),
        ("desktop_project", desktop_project_schema()),
        ("manage_connections", manage_connections_schema()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolsets::{get_all_toolsets, resolve_toolset};

    /// Every WP-1.2 schema is upstream-format (name/description/parameters) and the name is a
    /// member of at least one ported upstream toolset — i.e. WP-1.1 gating can see it.
    #[test]
    fn wp12_schemas_are_upstream_format_and_gated() {
        let schemas = wp12_schemas();
        assert_eq!(schemas.len(), 4);
        for (name, schema) in &schemas {
            assert_eq!(
                schema["name"].as_str().unwrap_or(""),
                *name,
                "schema name mismatch"
            );
            assert!(!schema["description"].as_str().unwrap_or("").is_empty());
            assert_eq!(schema["parameters"]["type"].as_str(), Some("object"));
            assert!(
                schema["parameters"]["properties"]
                    .as_object()
                    .map(|p| !p.is_empty())
                    .unwrap_or(false)
            );
        }

        // Gating visibility: each name resolves in at least one upstream toolset.
        let all = get_all_toolsets();
        for (name, _) in &schemas {
            let visible = all.iter().any(|info| {
                resolve_toolset(&info.name)
                    .map(|tools| tools.iter().any(|t| t == *name))
                    .unwrap_or(false)
            });
            assert!(
                visible,
                "tool '{name}' must be a member of at least one upstream toolset"
            );
        }

        // Spot-checks against the upstream registries.
        let todo = todo_list_schema();
        assert_eq!(
            todo["parameters"]["properties"]["todos"]["items"]["required"],
            serde_json::json!(["id", "content", "status"])
        );
        let mc = manage_connections_schema();
        assert_eq!(
            mc["parameters"]["properties"]["action"]["enum"]
                .as_array()
                .unwrap()
                .len(),
            8
        );
        let ss = session_search_schema();
        assert_eq!(
            ss["parameters"]["properties"]["sort"]["enum"],
            serde_json::json!(["newest", "oldest"])
        );
    }
}
