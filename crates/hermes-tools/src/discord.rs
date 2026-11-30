//! WP-1.3a: Port of upstream `tools/discord_tool.py` — Discord server introspection and
//! management via the REST API + bot token.
//!
//! Upstream semantics preserved:
//! - one action table (`_ACTION_MANIFEST`) shared by two tools: `discord` (core participation
//!   trio: fetch_messages / search_members / create_thread) and `discord_admin` (everything else);
//! - schema built per tool with the manifest block in the description, `action` enum + shared
//!   properties; MESSAGE_CONTENT note appended when capability detection says it is missing;
//! - dispatch order: token check → unknown action (with available list) → config allowlist gate
//!   (`discord.server_actions`) → required-param validation → REST call;
//! - per-guild permissions are NOT pre-checked — a call-time 403 is mapped to guidance by the
//!   upstream `_enrich_403` hints.
//!
//! Fork seams:
//! - Token: upstream `get_secret("DISCORD_BOT_TOKEN")`; fork reads env `DISCORD_BOT_TOKEN`.
//!   Missing token → clear German error (never faked results).
//! - Allowlist: upstream config.yaml `discord.server_actions` (comma string or list); fork seam
//!   is env `DISCORD_SERVER_ACTIONS` (comma-separated), same validation semantics.
//! - Capability detection (GET /applications/@me intents): the fork uses the permissive default
//!   (`detected=false`) — all actions exposed, call-time 403s mapped to guidance; the upstream
//!   disk cache + background refresh are not ported (documented).

use serde_json::{Value, json};

pub const DISCORD_TOOL_NAME: &str = "discord";
pub const DISCORD_ADMIN_TOOL_NAME: &str = "discord_admin";

const DISCORD_API_BASE: &str = "https://discord.com/api/v10";
const RESPONSE_BODY_MAX_BYTES: usize = 4 * 1024 * 1024;
const ERROR_BODY_MAX_BYTES: usize = 64 * 1024;

/// Upstream `_CHANNEL_TYPE_NAMES`.
const CHANNEL_TYPE_NAMES: [(u8, &str); 9] = [
    (0, "text"),
    (2, "voice"),
    (4, "category"),
    (5, "announcement"),
    (10, "announcement_thread"),
    (11, "public_thread"),
    (12, "private_thread"),
    (13, "stage"),
    (15, "forum"),
];

fn channel_type_name(type_id: u64) -> String {
    CHANNEL_TYPE_NAMES
        .iter()
        .find(|(id, _)| *id as u64 == type_id)
        .map(|(_, name)| name.to_string())
        .unwrap_or_else(|| format!("unknown({type_id})"))
}

/// Upstream `_ACTION_MANIFEST` (order = schema/enum order; `required` drives validation).
#[derive(Debug, Clone)]
pub struct ActionSpec {
    pub name: &'static str,
    pub required: &'static [&'static str],
    pub desc: &'static str,
}

pub const ACTION_MANIFEST: [ActionSpec; 15] = [
    ActionSpec {
        name: "list_guilds",
        required: &[],
        desc: "list servers the bot is in",
    },
    ActionSpec {
        name: "server_info",
        required: &["guild_id"],
        desc: "server details + member counts",
    },
    ActionSpec {
        name: "list_channels",
        required: &["guild_id"],
        desc: "all channels grouped by category",
    },
    ActionSpec {
        name: "channel_info",
        required: &["channel_id"],
        desc: "single channel details",
    },
    ActionSpec {
        name: "list_roles",
        required: &["guild_id"],
        desc: "roles sorted by position",
    },
    ActionSpec {
        name: "member_info",
        required: &["guild_id", "user_id"],
        desc: "lookup a specific member",
    },
    ActionSpec {
        name: "search_members",
        required: &["guild_id", "query"],
        desc: "find members by name prefix",
    },
    ActionSpec {
        name: "fetch_messages",
        required: &["channel_id"],
        desc: "recent messages; optional before/after snowflakes",
    },
    ActionSpec {
        name: "list_pins",
        required: &["channel_id"],
        desc: "pinned messages in a channel",
    },
    ActionSpec {
        name: "pin_message",
        required: &["channel_id", "message_id"],
        desc: "pin a message",
    },
    ActionSpec {
        name: "unpin_message",
        required: &["channel_id", "message_id"],
        desc: "unpin a message",
    },
    ActionSpec {
        name: "delete_message",
        required: &["channel_id", "message_id"],
        desc: "delete a message",
    },
    ActionSpec {
        name: "create_thread",
        required: &["channel_id", "name"],
        desc: "create a public thread; optional message_id anchor",
    },
    ActionSpec {
        name: "add_role",
        required: &["guild_id", "user_id", "role_id"],
        desc: "assign a role",
    },
    ActionSpec {
        name: "remove_role",
        required: &["guild_id", "user_id", "role_id"],
        desc: "remove a role",
    },
];

/// Upstream `_CORE_ACTION_NAMES` (the `discord` tool).
pub const CORE_ACTIONS: [&str; 3] = ["fetch_messages", "search_members", "create_thread"];

/// Actions for the given tool label. `discord` uses the upstream `_CORE_ACTION_NAMES` order;
/// `discord_admin` takes every remaining action in manifest (schema/enum) order.
pub fn actions_for_tool(tool_name: &str) -> Vec<&'static str> {
    match tool_name {
        DISCORD_TOOL_NAME => CORE_ACTIONS.to_vec(),
        _ => ACTION_MANIFEST
            .iter()
            .map(|a| a.name)
            .filter(|name| !CORE_ACTIONS.contains(name))
            .collect(),
    }
}

/// Upstream `_TOOL_DESCRIPTIONS`.
fn tool_descriptions(tool_name: &str) -> (&'static str, &'static str) {
    match tool_name {
        DISCORD_ADMIN_TOOL_NAME => (
            "Manage a Discord server via the REST API.",
            concat!(
                "Call list_guilds first to discover guild_ids, then list_channels for ",
                "channel_ids. Runtime errors will tell you if the bot lacks a specific ",
                "per-guild permission (e.g. MANAGE_ROLES for add_role)."
            ),
        ),
        _ => (
            "Read and participate in a Discord server.",
            concat!(
                "Use the channel_id from the current conversation context. ",
                "Use search_members to look up user IDs by name prefix."
            ),
        ),
    }
}

/// Upstream `_SCHEMA_PROPERTIES` (shared by both tools).
fn schema_properties() -> Value {
    json!({
        "guild_id": {"type": "string", "description": "Discord server (guild) ID."},
        "channel_id": {"type": "string", "description": "Discord channel ID."},
        "user_id": {"type": "string", "description": "Discord user ID."},
        "role_id": {"type": "string", "description": "Discord role ID."},
        "message_id": {"type": "string", "description": "Discord message ID."},
        "query": {"type": "string", "description": "Member name prefix to search for (search_members)."},
        "name": {"type": "string", "description": "New thread name (create_thread)."},
        "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100,
            "description": "Max results (default 50). Applies to fetch_messages, search_members."
        },
        "before": {"type": "string", "description": "Snowflake ID for reverse pagination (fetch_messages)."},
        "after": {"type": "string", "description": "Snowflake ID for forward pagination (fetch_messages)."},
        "auto_archive_duration": {
            "type": "integer",
            "enum": [60, 1440, 4320, 10080],
            "description": "Thread archive duration in minutes (create_thread, default 1440)."
        }
    })
}

/// Upstream `_build_schema`: manifest block + action enum; `None` when the action list is empty.
pub fn build_discord_schema(
    tool_name: &str,
    actions: &[&str],
    has_message_content: Option<bool>,
) -> Option<Value> {
    if actions.is_empty() {
        return None;
    }
    let manifest_block = ACTION_MANIFEST
        .iter()
        .filter(|a| actions.contains(&a.name))
        .map(|a| format!("  {}({})  — {}", a.name, a.required.join(", "), a.desc))
        .collect::<Vec<_>>()
        .join("\n");

    let mut content_note = String::new();
    let affected: Vec<&str> = ["fetch_messages", "list_pins"]
        .iter()
        .copied()
        .filter(|a| actions.contains(a))
        .collect();
    // Upstream appends the note only when detection ran and MESSAGE_CONTENT is missing.
    if !affected.is_empty() && has_message_content == Some(false) {
        content_note = format!(
            "\n\nNOTE: Bot does NOT have the MESSAGE_CONTENT privileged intent. {} will return message metadata (author, timestamps, attachments, reactions, pin state) but `content` will be empty for messages not sent as a direct mention to the bot or in DMs. Enable the intent in the Discord Developer Portal to see all content.",
            affected.join(" and ")
        );
    }

    let (lead, guidance) = tool_descriptions(tool_name);
    // The json! macro has no object-spread: merge the shared properties into one Value first.
    let mut props = schema_properties();
    props["action"] = json!({"type": "string", "enum": actions});
    Some(json!({
        "name": tool_name,
        "description": format!("{lead}\n\nAvailable actions:\n{manifest_block}\n\n{guidance}{content_note}"),
        "parameters": {
            "type": "object",
            "properties": props,
            "required": ["action"]
        }
    }))
}

/// Convenience: full `discord` (core) schema with permissive capability default.
pub fn discord_schema() -> Value {
    build_discord_schema(
        DISCORD_TOOL_NAME,
        &actions_for_tool(DISCORD_TOOL_NAME),
        None,
    )
    .expect("core actions non-empty")
}

/// Convenience: full `discord_admin` schema with permissive capability default.
pub fn discord_admin_schema() -> Value {
    build_discord_schema(
        DISCORD_ADMIN_TOOL_NAME,
        &actions_for_tool(DISCORD_ADMIN_TOOL_NAME),
        None,
    )
    .expect("admin actions non-empty")
}

// ── Token + allowlist seams ────────────────────────────────────────────────────────────────

/// Upstream `_get_bot_token` (secret scope) — fork seam: env `DISCORD_BOT_TOKEN`.
pub fn get_bot_token() -> Option<String> {
    std::env::var("DISCORD_BOT_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Upstream `check_discord_tool_requirements`.
pub fn check_discord_requirements() -> bool {
    get_bot_token().is_some()
}

/// Upstream `_load_allowed_actions_config` — fork seam: env `DISCORD_SERVER_ACTIONS`
/// (comma-separated). Unknown names are dropped; `None` = unrestricted.
pub fn load_allowed_actions() -> Option<Vec<String>> {
    let raw = std::env::var("DISCORD_SERVER_ACTIONS").ok()?;
    if raw.trim().is_empty() {
        return None;
    }
    let known: Vec<&str> = ACTION_MANIFEST.iter().map(|a| a.name).collect();
    Some(
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && known.contains(&s.as_str()))
            .collect(),
    )
}

// ── REST layer (upstream `_discord_request`) ───────────────────────────────────────────────

/// Upstream `DiscordAPIError`.
#[derive(Debug)]
pub struct DiscordApiError {
    pub status: u16,
    pub body: String,
}

impl std::fmt::Display for DiscordApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Discord API error {}: {}", self.status, self.body)
    }
}

pub(crate) fn validate_discord_api_path(path: &str) -> Result<(), DiscordApiError> {
    let lower = path.to_ascii_lowercase();
    let has_encoded_traversal = ["%2e", "%2f", "%5c", "%3f", "%23", "%00"]
        .iter()
        .any(|seq| lower.contains(seq));
    if !path.starts_with('/')
        || path.contains("..")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains('\0')
        || has_encoded_traversal
        || path.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(DiscordApiError {
            status: 400,
            body: format!("invalid Discord API path: {path}"),
        });
    }
    Ok(())
}

/// Upstream `_discord_request`: one REST call; non-2xx → [`DiscordApiError`] with bounded body.
async fn discord_request(
    client: &reqwest::Client,
    method: &str,
    path: &str,
    token: &str,
    params: &[(&str, String)],
    body: Option<&Value>,
) -> Result<Value, DiscordApiError> {
    validate_discord_api_path(path)?;
    let url = format!("{DISCORD_API_BASE}{path}");
    let mut req = match method {
        "GET" => client.get(&url),
        "POST" => client.post(&url),
        "PUT" => client.put(&url),
        "DELETE" => client.delete(&url),
        other => {
            return Err(DiscordApiError {
                status: 500,
                body: format!("unsupported method {other}"),
            });
        }
    };
    for (k, v) in params {
        req = req.query(&[(k, v.as_str())]);
    }
    let mut req = req.header("Authorization", format!("Bot {token}"));
    if let Some(b) = body {
        req = req.json(b);
    }
    let response = req.send().await.map_err(|e| DiscordApiError {
        status: 502,
        body: e.to_string(),
    })?;
    let status = response.status();
    let bytes = response.bytes().await.map_err(|e| DiscordApiError {
        status: 502,
        body: e.to_string(),
    })?;
    if !status.is_success() {
        // Upstream `_read_limited_response_body`: error bodies capped at 64 KiB.
        let text =
            String::from_utf8_lossy(&bytes[..bytes.len().min(ERROR_BODY_MAX_BYTES)]).to_string();
        return Err(DiscordApiError {
            status: status.as_u16(),
            body: text,
        });
    }
    if bytes.len() > RESPONSE_BODY_MAX_BYTES {
        return Err(DiscordApiError {
            status: 502,
            body: format!(
                "Discord API response exceeded {} bytes.",
                RESPONSE_BODY_MAX_BYTES
            ),
        });
    }
    serde_json::from_slice(&bytes).map_err(|e| DiscordApiError {
        status: 502,
        body: e.to_string(),
    })
}

// ── Result shaping (upstream helpers) ──────────────────────────────────────────────────────

fn listing(key: &str, items: Vec<Value>) -> String {
    json!({ key: items, "count": items.len() }).to_string()
}

/// Upstream `_member_summary`.
fn member_summary(m: &Value, full: bool) -> Value {
    let user = m.get("user").cloned().unwrap_or(json!({}));
    let row = json!({
        "user_id": user.get("id"),
        "username": user.get("username"),
        "display_name": user.get("global_name"),
        "nickname": m.get("nick"),
        "avatar": user.get("avatar"),
        "bot": user.get("bot").cloned().unwrap_or(json!(false)),
        "roles": m.get("roles").cloned().unwrap_or(json!([])),
        "joined_at": m.get("joined_at"),
        "premium_since": m.get("premium_since")
    });
    if full {
        row
    } else {
        let mut v = row;
        for k in ["avatar", "joined_at", "premium_since"] {
            v.as_object_mut().unwrap().remove(k);
        }
        v
    }
}

/// Upstream `_message_summary`.
fn message_summary(msg: &Value) -> Value {
    let author = msg.get("author").cloned().unwrap_or(json!({}));
    json!({
        "id": msg.get("id"),
        "content": msg.get("content").and_then(|c| c.as_str()).unwrap_or(""),
        "author": {
            "id": author.get("id"),
            "username": author.get("username"),
            "display_name": author.get("global_name"),
            "bot": author.get("bot").cloned().unwrap_or(json!(false))
        },
        "timestamp": msg.get("timestamp"),
        "edited_timestamp": msg.get("edited_timestamp"),
        "attachments": msg.get("attachments").and_then(|a| a.as_array()).map(|arr| {
            arr.iter().map(|a| json!({
                "filename": a.get("filename"),
                "url": a.get("url"),
                "size": a.get("size")
            })).collect::<Vec<_>>()
        }).unwrap_or_default(),
        "reactions": msg.get("reactions").and_then(|r| r.as_array()).map(|arr| {
            arr.iter().map(|r| json!({
                "emoji": r.get("emoji").and_then(|e| e.get("name")),
                "count": r.get("count").cloned().unwrap_or(json!(0))
            })).collect::<Vec<_>>()
        }).unwrap_or_default(),
        "pinned": msg.get("pinned").cloned().unwrap_or(json!(false))
    })
}

/// Upstream `_limit_param`: Discord caps list endpoints at 100 per page.
fn limit_param(limit: Option<&Value>, default: i64) -> String {
    let v = limit.and_then(|v| v.as_i64()).unwrap_or(default);
    (v.min(100)).to_string()
}

// ── Actions (upstream handlers, one per manifest entry) ───────────────────────────────────

async fn act_list_guilds(client: &reqwest::Client, token: &str) -> Result<String, DiscordApiError> {
    let guilds = discord_request(client, "GET", "/users/@me/guilds", token, &[], None).await?;
    Ok(listing(
        "guilds",
        guilds
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|g| {
                json!({
                    "id": g.get("id"),
                    "name": g.get("name"),
                    "icon": g.get("icon"),
                    "owner": g.get("owner").cloned().unwrap_or(json!(false)),
                    "permissions": g.get("permissions")
                })
            })
            .collect(),
    ))
}

async fn act_server_info(
    client: &reqwest::Client,
    token: &str,
    guild_id: &str,
) -> Result<String, DiscordApiError> {
    let g = discord_request(
        client,
        "GET",
        &format!("/guilds/{guild_id}"),
        token,
        &[("with_counts", "true".into())],
        None,
    )
    .await?;
    Ok(json!({
        "id": g.get("id"),
        "name": g.get("name"),
        "description": g.get("description"),
        "icon": g.get("icon"),
        "owner_id": g.get("owner_id"),
        "member_count": g.get("approximate_member_count"),
        "online_count": g.get("approximate_presence_count"),
        "features": g.get("features").cloned().unwrap_or(json!([])),
        "premium_tier": g.get("premium_tier"),
        "premium_subscription_count": g.get("premium_subscription_count"),
        "verification_level": g.get("verification_level")
    })
    .to_string())
}

async fn act_list_channels(
    client: &reqwest::Client,
    token: &str,
    guild_id: &str,
) -> Result<String, DiscordApiError> {
    // All channels grouped by category (uncategorized first), each sorted by position.
    let channels = discord_request(
        client,
        "GET",
        &format!("/guilds/{guild_id}/channels"),
        token,
        &[],
        None,
    )
    .await?;
    let list = channels.as_array().cloned().unwrap_or_default();
    let cats: Vec<Value> = list
        .iter()
        .filter(|c| c.get("type").and_then(|t| t.as_u64()) == Some(4))
        .cloned()
        .collect();

    // groups: None (uncategorized) + one per category id.
    let mut uncategorized: Vec<Value> = Vec::new();
    let mut by_category: std::collections::HashMap<String, Vec<Value>> =
        std::collections::HashMap::new();
    for c in &list {
        if c.get("type").and_then(|t| t.as_u64()) == Some(4) {
            continue; // category itself
        }
        let row = json!({
            "id": c.get("id"),
            "name": c.get("name").and_then(|n| n.as_str()).unwrap_or(""),
            "type": channel_type_name(c.get("type").and_then(|t| t.as_u64()).unwrap_or(0)),
            "position": c.get("position").cloned().unwrap_or(json!(0)),
            "topic": c.get("topic"),
            "nsfw": c.get("nsfw").cloned().unwrap_or(json!(false))
        });
        match c
            .get("parent_id")
            .and_then(|p| p.as_str())
            .map(str::to_string)
        {
            Some(pid)
                if cats
                    .iter()
                    .any(|cat| cat.get("id").and_then(|i| i.as_str()) == Some(pid.as_str())) =>
            {
                by_category.entry(pid).or_default().push(row);
            }
            _ => uncategorized.push(row),
        }
    }
    let sort_rows = |rows: &mut Vec<Value>| {
        rows.sort_by(|a, b| {
            a.get("position")
                .and_then(|p| p.as_u64())
                .unwrap_or(0)
                .cmp(&b.get("position").and_then(|p| p.as_u64()).unwrap_or(0))
        });
    };
    sort_rows(&mut uncategorized);
    for rows in by_category.values_mut() {
        sort_rows(rows);
    }

    let mut result: Vec<Value> = Vec::new();
    if !uncategorized.is_empty() {
        result.push(json!({"category": Value::Null, "channels": uncategorized}));
    }
    for cat in &cats {
        let rows = by_category
            .get(cat.get("id").and_then(|i| i.as_str()).unwrap_or(""))
            .cloned()
            .unwrap_or_default();
        result.push(json!({
            "category": {"id": cat.get("id"), "name": cat.get("name")},
            "channels": rows
        }));
    }
    let total: usize = result
        .iter()
        .map(|g| g["channels"].as_array().map(|a| a.len()).unwrap_or(0))
        .sum();
    Ok(json!({"channel_groups": result, "total_channels": total}).to_string())
}

async fn act_channel_info(
    client: &reqwest::Client,
    token: &str,
    channel_id: &str,
) -> Result<String, DiscordApiError> {
    let ch = discord_request(
        client,
        "GET",
        &format!("/channels/{channel_id}"),
        token,
        &[],
        None,
    )
    .await?;
    Ok(json!({
        "id": ch.get("id"),
        "name": ch.get("name"),
        "type": channel_type_name(ch.get("type").and_then(|t| t.as_u64()).unwrap_or(0)),
        "guild_id": ch.get("guild_id"),
        "topic": ch.get("topic"),
        "nsfw": ch.get("nsfw").cloned().unwrap_or(json!(false)),
        "position": ch.get("position"),
        "parent_id": ch.get("parent_id"),
        "rate_limit_per_user": ch.get("rate_limit_per_user").cloned().unwrap_or(json!(0)),
        "last_message_id": ch.get("last_message_id")
    })
    .to_string())
}

async fn act_list_roles(
    client: &reqwest::Client,
    token: &str,
    guild_id: &str,
) -> Result<String, DiscordApiError> {
    let roles = discord_request(
        client,
        "GET",
        &format!("/guilds/{guild_id}/roles"),
        token,
        &[],
        None,
    )
    .await?;
    let mut list = roles.as_array().cloned().unwrap_or_default();
    list.sort_by(|a, b| {
        b.get("position")
            .and_then(|p| p.as_u64())
            .unwrap_or(0)
            .cmp(&a.get("position").and_then(|p| p.as_u64()).unwrap_or(0))
    });
    Ok(listing(
        "roles",
        list.into_iter().map(|r| {
            // Upstream: `f"#{color:06x}" if color else None` (zero/absent → null).
            let color = r.get("color").and_then(|c| c.as_u64()).filter(|&v| v != 0);
            json!({
                "id": r.get("id"),
                "name": r.get("name"),
                "color": color.map(|c| format!("#{c:06x}")).map(Value::String).unwrap_or(Value::Null),
                "position": r.get("position").cloned().unwrap_or(json!(0)),
                "mentionable": r.get("mentionable").cloned().unwrap_or(json!(false)),
                "managed": r.get("managed").cloned().unwrap_or(json!(false)),
                "member_count": r.get("member_count"),
                "hoist": r.get("hoist").cloned().unwrap_or(json!(false))
            })
        }).collect(),
    ))
}

async fn act_member_info(
    client: &reqwest::Client,
    token: &str,
    guild_id: &str,
    user_id: &str,
) -> Result<String, DiscordApiError> {
    let m = discord_request(
        client,
        "GET",
        &format!("/guilds/{guild_id}/members/{user_id}"),
        token,
        &[],
        None,
    )
    .await?;
    Ok(member_summary(&m, true).to_string())
}

async fn act_search_members(
    client: &reqwest::Client,
    token: &str,
    guild_id: &str,
    query: &str,
    limit: Option<&Value>,
) -> Result<String, DiscordApiError> {
    // Name-prefix member search (requires the GUILD_MEMBERS intent).
    let params = vec![
        ("query", query.to_string()),
        ("limit", limit_param(limit, 20)),
    ];
    let members = discord_request(
        client,
        "GET",
        &format!("/guilds/{guild_id}/members/search"),
        token,
        &params,
        None,
    )
    .await?;
    Ok(listing(
        "members",
        members
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|m| member_summary(&m, false))
            .collect(),
    ))
}

async fn act_fetch_messages(
    client: &reqwest::Client,
    token: &str,
    channel_id: &str,
    limit: Option<&Value>,
    before: Option<&str>,
    after: Option<&str>,
) -> Result<String, DiscordApiError> {
    let mut params = vec![("limit", limit_param(limit, 50))];
    if let Some(b) = before.filter(|s| !s.is_empty()) {
        params.push(("before", b.to_string()));
    }
    if let Some(a) = after.filter(|s| !s.is_empty()) {
        params.push(("after", a.to_string()));
    }
    let messages = discord_request(
        client,
        "GET",
        &format!("/channels/{channel_id}/messages"),
        token,
        &params,
        None,
    )
    .await?;
    Ok(listing(
        "messages",
        messages
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|m| message_summary(&m))
            .collect(),
    ))
}

async fn act_list_pins(
    client: &reqwest::Client,
    token: &str,
    channel_id: &str,
) -> Result<String, DiscordApiError> {
    // Pinned messages (content truncated for overview).
    let messages = discord_request(
        client,
        "GET",
        &format!("/channels/{channel_id}/pins"),
        token,
        &[],
        None,
    )
    .await?;
    Ok(listing(
        "pinned_messages",
        messages
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|msg| {
                let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("");
                json!({
                    "id": msg.get("id"),
                    "content": content.chars().take(200).collect::<String>(),
                    "author": msg.get("author").and_then(|a| a.get("username")),
                    "timestamp": msg.get("timestamp")
                })
            })
            .collect(),
    ))
}

async fn act_create_thread(
    client: &reqwest::Client,
    token: &str,
    channel_id: &str,
    name: &str,
    message_id: Option<&str>,
    auto_archive_duration: i64,
) -> Result<String, DiscordApiError> {
    // Anchored to message_id when given, else standalone public thread.
    let mut body = json!({ "name": name, "auto_archive_duration": auto_archive_duration });
    let path = if let Some(mid) = message_id.filter(|s| !s.is_empty()) {
        format!("/channels/{channel_id}/messages/{mid}/threads")
    } else {
        body["type"] = json!(11); // PUBLIC_THREAD
        format!("/channels/{channel_id}/threads")
    };
    let thread = discord_request(client, "POST", &path, token, &[], Some(&body)).await?;
    Ok(
        json!({ "success": true, "thread_id": thread.get("id"), "name": thread.get("name") })
            .to_string(),
    )
}

/// Upstream `_mutation`: body-less write action with a success message.
async fn act_mutation(
    client: &reqwest::Client,
    token: &str,
    method: &str,
    path: &str,
    message: String,
) -> Result<String, DiscordApiError> {
    discord_request(client, method, path, token, &[], None).await?;
    Ok(json!({ "success": true, "message": message }).to_string())
}

// ── 403 enrichment (upstream `_enrich_403`) ────────────────────────────────────────────────

const NO_MANAGE_MESSAGES: &str = "Bot lacks MANAGE_MESSAGES permission in this channel";
const VIEW_HISTORY: &str =
    "Bot cannot view this channel (missing VIEW_CHANNEL or READ_MESSAGE_HISTORY).";
const ROLE_HIERARCHY: &str = "Either the bot lacks MANAGE_ROLES, or the target role sits higher than the bot's highest role.";

/// Upstream `_ACTION_403_HINT` + `_enrich_403`.
pub fn enrich_403(action: &str, body: &str) -> String {
    let hint = match action {
        "pin_message" => format!(
            "{NO_MANAGE_MESSAGES}. Ask the server admin to grant the bot a role that has MANAGE_MESSAGES, or a per-channel overwrite."
        ),
        "unpin_message" => NO_MANAGE_MESSAGES.to_string(),
        "delete_message" => format!("{NO_MANAGE_MESSAGES}, or cannot view the channel/message."),
        "create_thread" => "Bot lacks CREATE_PUBLIC_THREADS in this channel, or cannot view it.".to_string(),
        "add_role" => format!("{ROLE_HIERARCHY} Roles can only be assigned below the bot's own position in the role hierarchy."),
        "remove_role" => ROLE_HIERARCHY.to_string(),
        "fetch_messages" | "list_pins" => VIEW_HISTORY.to_string(),
        "channel_info" => "Bot cannot view this channel (missing VIEW_CHANNEL).".to_string(),
        "search_members" => concat!(
            "Likely missing the Server Members privileged intent — enable it in the Discord Developer Portal ",
            "under your bot's settings."
        )
        .to_string(),
        "member_info" => "Bot cannot see this guild member (missing Server Members intent or insufficient permissions).".to_string(),
        _ => String::new(),
    };
    let base = format!("Discord API 403 (forbidden) on '{action}'.");
    if hint.is_empty() {
        format!("{base} (Raw: {body})")
    } else {
        format!("{base} {hint} (Raw: {body})")
    }
}

// ── Dispatch (upstream `_run_discord_action`) ──────────────────────────────────────────────

/// Upstream `tool_error` shape with optional extras.
fn tool_error(message: &str, extra: Option<Value>) -> String {
    let mut msg = message.to_string();
    if msg.len() > 2000 {
        let mut end = 2000;
        while end > 0 && !msg.is_char_boundary(end) {
            end -= 1;
        }
        msg.truncate(end);
    }
    let mut obj = serde_json::Map::new();
    obj.insert("error".to_string(), Value::String(msg));
    if let Some(e) = extra
        && let Some(extra_obj) = e.as_object()
    {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    Value::Object(obj).to_string()
}

/// Upstream `_run_discord_action`: shared handler logic for both discord tools.
pub async fn run_discord_action(tool_label: &str, valid_actions: &[&str], args: &Value) -> String {
    let token = get_bot_token();
    run_discord_action_with_token(tool_label, valid_actions, args, token.as_deref()).await
}

/// Dispatch with an explicit token (test seam; [`run_discord_action`] resolves the env token).
pub async fn run_discord_action_with_token(
    _tool_label: &str, // Upstream logs with this label; the fork has no logging sink yet.
    valid_actions: &[&str],
    args: &Value,
    token: Option<&str>,
) -> String {
    let token = match token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => t.to_string(),
        None => {
            return tool_error(
                "DISCORD_BOT_TOKEN ist nicht konfiguriert (Discord-Bot-Token fehlt).",
                None,
            );
        }
    };

    let action = args.get("action").and_then(|a| a.as_str()).unwrap_or("");
    if !valid_actions.contains(&action) {
        return tool_error(
            &format!("Unknown action: {action}"),
            Some(json!({ "available_actions": valid_actions.to_vec() })),
        );
    }

    // Config-level allowlist gate (defense in depth).
    if let Some(allowlist) = load_allowed_actions()
        && !allowlist.iter().any(|a| a == action)
    {
        return tool_error(
            &format!(
                "Action '{action}' is disabled by config (discord.server_actions). Allowed: {}",
                if allowlist.is_empty() {
                    "<none>".to_string()
                } else {
                    allowlist.join(", ")
                }
            ),
            None,
        );
    }

    // Upstream `_HANDLER_DEFAULTS` + required-param validation.
    let s = |key: &str| {
        args.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let kwargs: std::collections::HashMap<&str, String> = [
        ("guild_id", s("guild_id")),
        ("channel_id", s("channel_id")),
        ("user_id", s("user_id")),
        ("role_id", s("role_id")),
        ("message_id", s("message_id")),
        ("query", s("query")),
        ("name", s("name")),
        ("before", s("before")),
        ("after", s("after")),
    ]
    .into_iter()
    .collect();
    let spec = ACTION_MANIFEST
        .iter()
        .find(|a| a.name == action)
        .expect("action validated");
    let missing: Vec<&str> = spec
        .required
        .iter()
        .copied()
        .filter(|p| kwargs.get(p).map(|v| v.is_empty()).unwrap_or(true))
        .collect();
    if !missing.is_empty() {
        return tool_error(
            &format!(
                "Missing required parameters for '{action}': {}",
                missing.join(", ")
            ),
            None,
        );
    }

    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(e) => return tool_error(&format!("Unexpected error: {e}"), None),
    };

    let limit = args.get("limit");
    let auto_archive = args
        .get("auto_archive_duration")
        .and_then(|v| v.as_i64())
        .unwrap_or(1440);

    let result = match action {
        "list_guilds" => act_list_guilds(&client, &token).await,
        "server_info" => act_server_info(&client, &token, &kwargs["guild_id"]).await,
        "list_channels" => act_list_channels(&client, &token, &kwargs["guild_id"]).await,
        "channel_info" => act_channel_info(&client, &token, &kwargs["channel_id"]).await,
        "list_roles" => act_list_roles(&client, &token, &kwargs["guild_id"]).await,
        "member_info" => {
            act_member_info(&client, &token, &kwargs["guild_id"], &kwargs["user_id"]).await
        }
        "search_members" => {
            act_search_members(
                &client,
                &token,
                &kwargs["guild_id"],
                &kwargs["query"],
                limit,
            )
            .await
        }
        "fetch_messages" => {
            act_fetch_messages(
                &client,
                &token,
                &kwargs["channel_id"],
                limit,
                Some(kwargs["before"].as_str()),
                Some(kwargs["after"].as_str()),
            )
            .await
        }
        "list_pins" => act_list_pins(&client, &token, &kwargs["channel_id"]).await,
        "pin_message" => {
            act_mutation(
                &client,
                &token,
                "PUT",
                &format!(
                    "/channels/{}/pins/{}",
                    kwargs["channel_id"], kwargs["message_id"]
                ),
                format!("Message {} pinned.", kwargs["message_id"]),
            )
            .await
        }
        "unpin_message" => {
            act_mutation(
                &client,
                &token,
                "DELETE",
                &format!(
                    "/channels/{}/pins/{}",
                    kwargs["channel_id"], kwargs["message_id"]
                ),
                format!("Message {} unpinned.", kwargs["message_id"]),
            )
            .await
        }
        "delete_message" => {
            act_mutation(
                &client,
                &token,
                "DELETE",
                &format!(
                    "/channels/{}/messages/{}",
                    kwargs["channel_id"], kwargs["message_id"]
                ),
                format!("Message {} deleted.", kwargs["message_id"]),
            )
            .await
        }
        "create_thread" => {
            act_create_thread(
                &client,
                &token,
                &kwargs["channel_id"],
                &kwargs["name"],
                Some(kwargs["message_id"].as_str()),
                auto_archive,
            )
            .await
        }
        "add_role" => {
            act_mutation(
                &client,
                &token,
                "PUT",
                &format!(
                    "/guilds/{}/members/{}/roles/{}",
                    kwargs["guild_id"], kwargs["user_id"], kwargs["role_id"]
                ),
                format!(
                    "Role {} added to user {}.",
                    kwargs["role_id"], kwargs["user_id"]
                ),
            )
            .await
        }
        "remove_role" => {
            act_mutation(
                &client,
                &token,
                "DELETE",
                &format!(
                    "/guilds/{}/members/{}/roles/{}",
                    kwargs["guild_id"], kwargs["user_id"], kwargs["role_id"]
                ),
                format!(
                    "Role {} removed from user {}.",
                    kwargs["role_id"], kwargs["user_id"]
                ),
            )
            .await
        }
        _ => unreachable!("action validated against manifest"),
    };

    match result {
        Ok(out) => out,
        Err(e) => {
            // Upstream: 403 → enriched guidance; other statuses → plain error text.
            if e.status == 403 {
                tool_error(&enrich_403(action, &e.body), None)
            } else {
                tool_error(&format!("Discord API error {}: {}", e.status, e.body), None)
            }
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Schema validity for both tools: names, action enums (core 3 / admin 12), required action.
    #[test]
    fn schema_shapes_match_upstream() {
        let core = discord_schema();
        assert_eq!(core["name"].as_str().unwrap(), "discord");
        let enum_core: Vec<String> = core["parameters"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            enum_core,
            vec![
                "fetch_messages".to_string(),
                "search_members".to_string(),
                "create_thread".to_string()
            ]
        );

        let admin = discord_admin_schema();
        assert_eq!(admin["name"].as_str().unwrap(), "discord_admin");
        let enum_admin: Vec<String> = admin["parameters"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(enum_admin.len(), 12);
        assert!(!enum_admin.contains(&"fetch_messages".to_string()));

        for s in [&core, &admin] {
            let required = s["parameters"]["required"].as_array().unwrap();
            assert_eq!(required, &vec![json!("action")]);
            // Manifest block is part of the description (upstream _build_schema).
            assert!(
                s["description"]
                    .as_str()
                    .unwrap()
                    .contains("Available actions:")
            );
        }

        // MESSAGE_CONTENT note only when detection says missing.
        let with_note =
            build_discord_schema(DISCORD_TOOL_NAME, &CORE_ACTIONS, Some(false)).unwrap();
        assert!(
            with_note["description"]
                .as_str()
                .unwrap()
                .contains("MESSAGE_CONTENT privileged intent")
        );
        let permissive = build_discord_schema(DISCORD_TOOL_NAME, &CORE_ACTIONS, None).unwrap();
        assert!(
            !permissive["description"]
                .as_str()
                .unwrap()
                .contains("MESSAGE_CONTENT privileged intent")
        );

        // Empty action list → None (upstream drops the tool).
        assert!(build_discord_schema(DISCORD_ADMIN_TOOL_NAME, &[], None).is_none());
    }

    static DISCORD_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// No token → clear German not-configured error.
    #[tokio::test]
    async fn unconfigured_returns_german_error() {
        let _guard = DISCORD_ENV_LOCK.lock().await;
        // SAFETY: test-only env mutation serialized via DISCORD_ENV_LOCK.
        unsafe { std::env::remove_var("DISCORD_BOT_TOKEN") };
        let out = run_discord_action(
            "discord",
            &CORE_ACTIONS,
            &json!({"action": "fetch_messages", "channel_id": "1"}),
        )
        .await;
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["error"].as_str().unwrap().contains("nicht konfiguriert"),
            "got: {out}"
        );
    }

    /// Unknown action → error with the available_actions list (upstream tool_error extra).
    #[tokio::test]
    async fn unknown_action_lists_available() {
        let _guard = DISCORD_ENV_LOCK.lock().await;
        let out = run_discord_action_with_token(
            "discord_admin",
            &actions_for_tool(DISCORD_ADMIN_TOOL_NAME),
            &json!({"action": "fly"}),
            Some("bot-test-token"),
        )
        .await;
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["error"].as_str().unwrap().contains("Unknown action: fly"),
            "got: {out}"
        );
        let available = v["available_actions"].as_array().unwrap();
        assert_eq!(available.len(), 12);
    }

    /// Missing required parameters → upstream message listing them.
    #[tokio::test]
    async fn missing_required_params() {
        let _guard = DISCORD_ENV_LOCK.lock().await;
        let out = run_discord_action_with_token(
            "discord_admin",
            &actions_for_tool(DISCORD_ADMIN_TOOL_NAME),
            &json!({"action": "add_role", "guild_id": "1"}),
            Some("bot-test-token"),
        )
        .await;
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["error"].as_str().unwrap(),
            "Missing required parameters for 'add_role': user_id, role_id"
        );
    }

    /// Config allowlist gate: a denied action is refused before any HTTP call.
    #[tokio::test]
    async fn allowlist_gate() {
        let _guard = DISCORD_ENV_LOCK.lock().await;
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                unsafe {
                    match &self.0 {
                        Some(v) => std::env::set_var("DISCORD_SERVER_ACTIONS", v),
                        None => std::env::remove_var("DISCORD_SERVER_ACTIONS"),
                    }
                }
            }
        }
        let _restore = Restore(std::env::var_os("DISCORD_SERVER_ACTIONS"));
        // SAFETY: test-only env mutation serialized via DISCORD_ENV_LOCK.
        unsafe {
            std::env::set_var(
                "DISCORD_SERVER_ACTIONS",
                "fetch_messages,unknown_action_name",
            )
        };
        let out = run_discord_action_with_token(
            "discord_admin",
            &actions_for_tool(DISCORD_ADMIN_TOOL_NAME),
            &json!({"action": "list_guilds"}),
            Some("bot-test-token"),
        )
        .await;
        unsafe { std::env::remove_var("DISCORD_SERVER_ACTIONS") };
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["error"].as_str().unwrap().contains("disabled by config"),
            "got: {out}"
        );

        // Unknown allowlist names are dropped (upstream warning semantics).
        unsafe {
            std::env::set_var(
                "DISCORD_SERVER_ACTIONS",
                "fetch_messages,unknown_action_name",
            )
        };
        let allowed = load_allowed_actions().unwrap();
        assert_eq!(allowed, vec!["fetch_messages".to_string()]);
        unsafe { std::env::remove_var("DISCORD_SERVER_ACTIONS") }
    }

    /// 403 enrichment: per-action guidance + raw body (upstream _enrich_403).
    #[test]
    fn enrich_403_guidance() {
        let msg = enrich_403("add_role", "Missing Permissions");
        assert!(
            msg.contains("Discord API 403 (forbidden) on 'add_role'."),
            "{msg}"
        );
        assert!(msg.contains("MANAGE_ROLES"), "{msg}");
        assert!(msg.contains("(Raw: Missing Permissions)"), "{msg}");

        let msg = enrich_403("list_guilds", "boom");
        assert_eq!(
            msg,
            "Discord API 403 (forbidden) on 'list_guilds'. (Raw: boom)"
        );
    }

    /// Result shaping helpers mirror upstream key sets.
    #[test]
    fn result_shaping() {
        let m = member_summary(
            &json!({"user": {"id": "1", "username": "alice", "global_name": "Alice", "bot": false, "avatar": "x"}, "nick": null, "roles": ["2"], "joined_at": "t"}),
            false,
        );
        assert_eq!(m["user_id"].as_str().unwrap(), "1");
        assert!(m.get("avatar").is_none() || m["avatar"].is_null()); // compact shape drops avatar/joined/premium

        let full = member_summary(&json!({"user": {"id": "1"}, "joined_at": "t"}), true);
        assert_eq!(full["joined_at"].as_str().unwrap(), "t");

        assert_eq!(limit_param(Some(&json!(250)), 50), "100"); // Discord page cap
        assert_eq!(limit_param(None, 50), "50");

        let msg = message_summary(
            &json!({"id": "9", "content": "hi", "author": {"id": "1", "username": "a"}, "pinned": true}),
        );
        assert_eq!(msg["id"].as_str().unwrap(), "9");
        assert_eq!(msg["pinned"].as_bool().unwrap(), true);

        assert_eq!(channel_type_name(0), "text");
        assert_eq!(channel_type_name(42), "unknown(42)");
    }

    #[test]
    fn discord_api_path_rejects_percent_encoded_traversal_whitespace_and_control_chars() {
        assert!(validate_discord_api_path("/guilds/12345/channels").is_ok());
        assert!(validate_discord_api_path("/users/@me/guilds").is_ok());

        for bad in [
            "guilds/123",
            "/channels/123/../456",
            "/channels/123/%2e%2e/users/@me",
            "/channels/123/%2E%2E%2Fadmin",
            "/channels/123%2fmessages",
            "/channels/123%5cmessages",
            "/channels/123%3flimit=1",
            "/channels/123%23frag",
            "/channels/123%00null",
            "/channels/123 /messages",
            "/channels/123\t/messages",
            "/channels/123\r\nX-Injected: 1",
            "/channels/123\0",
        ] {
            assert!(
                validate_discord_api_path(bad).is_err(),
                "validate_discord_api_path must reject: {bad:?}"
            );
        }
    }
}
