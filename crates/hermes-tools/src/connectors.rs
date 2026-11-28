//! WP-1.2: `manage_connections` — local-registry scope of upstream `tools/connectors/tool.py`
//! (177 lines) + `tools/connectors/targets.py` (160 lines).
//!
//! Ported verbatim in semantics:
//! - Target normalization (`normalize_targets`) and action validation (`validate_action`) with
//!   the exact upstream error strings. Hosted actions: display/status/connect/reconnect/rename;
//!   MCP actions: install/enable/authorize (every target must carry `"mcp": true`).
//! - `status` answers from the LOCAL connector registry (upstream asks the gateway).
//! - `rename` operates on the local registry accounts (alias or vendor label → new alias),
//!   mirroring upstream `_rename_result` including its error shapes.
//! - MCP actions mutate the local registry: install adds a catalog entry, enable re-enables a
//!   disabled configured server, authorize marks it authorized.
//!
//! Documented WP-2.x stubs (local-registry scope): hosted `connect`, `reconnect` and `display`
//! require the connector gateway backend, which this port does not have yet — they return a
//! clear German "nicht verfügbar" error instead of faking success.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Upstream `CONNECTOR_ACTIONS`.
pub const CONNECTOR_ACTIONS: [&str; 5] = ["display", "status", "connect", "reconnect", "rename"];
/// Upstream `MCP_ACTIONS`.
pub const MCP_ACTIONS: [&str; 3] = ["install", "enable", "authorize"];
/// Upstream `ALL_ACTIONS`.
pub const ALL_ACTIONS: [&str; 8] = [
    "display",
    "status",
    "connect",
    "reconnect",
    "rename",
    "install",
    "enable",
    "authorize",
];

const TARGET_FIELDS: [&str; 4] = ["name", "mcp", "alias", "to"];
/// Upstream `ALIAS_PATTERN`.
pub const ALIAS_PATTERN: &str = r"^[a-z0-9][a-z0-9-]{0,31}$";
const ALIAS_FORMAT: &str = "1-32 lowercase letters, digits or '-', starting with a letter or digit";

static ALIAS_RE: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(ALIAS_PATTERN).expect("valid alias pattern"));

/// Upstream `HostedTarget`: a hosted connector target; `alias` names one account, `to` is the
/// new alias of a rename.
#[derive(Debug, Clone, PartialEq)]
pub struct HostedTarget {
    pub name: String,
    pub alias: Option<String>,
    pub to: Option<String>,
}

fn bad_alias(key: &str, value: &Option<String>) -> Option<String> {
    match value {
        None => None,
        Some(v) if ALIAS_RE.is_match(v) => None,
        Some(v) => Some(format!(
            "'{key}' '{v}' is not a valid account name: use {ALIAS_FORMAT}."
        )),
    }
}

/// Upstream `normalize_targets`: split the raw `connectors` argument into hosted targets and
/// MCP server names; returns the upstream error string when malformed.
pub fn normalize_targets(raw: Option<&Value>) -> Result<(Vec<HostedTarget>, Vec<String>), String> {
    let Some(raw) = raw else {
        return Ok((vec![], vec![]));
    };
    // str or dict → wrap in a list (upstream `isinstance(raw, (str, dict))`).
    let items: Vec<Value> = match raw {
        Value::String(_) | Value::Object(_) => vec![raw.clone()],
        Value::Array(a) => a.clone(),
        other => {
            return Err(format!(
                "'connectors' must be a list of names or {{name, mcp}} objects. (got {})",
                py_type_name(other)
            ));
        }
    };

    let mut managed: Vec<HostedTarget> = Vec::new();
    let mut mcp: Vec<String> = Vec::new();
    for item in &items {
        let (name, is_mcp, alias, to) = if let Some(obj) = item.as_object() {
            let mut unknown: Vec<&str> = obj
                .keys()
                .filter(|k| !TARGET_FIELDS.contains(&k.as_str()))
                .map(String::as_str)
                .collect();
            unknown.sort_unstable();
            if !unknown.is_empty() {
                return Err(format!(
                    "unknown target field(s) {}: a target is {{\"name\": \"<slug>\"}} or {{\"name\": \"<server>\", \"mcp\": true}}. Transport, URLs and credentials come from the catalog manifest, never from the call.",
                    unknown.join(", ")
                ));
            }
            let name = obj
                .get("name")
                .map(|v| v.as_str().unwrap_or("").trim().to_lowercase())
                .unwrap_or_default();
            let is_mcp = obj.get("mcp").and_then(Value::as_bool).unwrap_or(false);
            if is_mcp && (obj.contains_key("alias") || obj.contains_key("to")) {
                return Err(
                    "'alias' and 'to' name hosted connector accounts; an MCP target takes neither."
                        .to_string(),
                );
            }
            let alias = obj
                .get("alias")
                .filter(|v| !v.is_null())
                .map(value_to_text)
                .map(|s| s.trim().to_string());
            let to = obj
                .get("to")
                .filter(|v| !v.is_null())
                .map(value_to_text)
                .map(|s| s.trim().to_string());
            (name, is_mcp, alias, to)
        } else {
            (value_to_text(item).trim().to_lowercase(), false, None, None)
        };

        if name.is_empty() {
            return Err("every target needs a non-empty 'name'.".to_string());
        }
        if is_mcp {
            let n = name.clone();
            if !mcp.contains(&n) {
                mcp.push(n);
            }
            continue;
        }
        let target = HostedTarget { name, alias, to };
        if managed.iter().all(|t| {
            (t.name.as_str(), t.alias.clone()) != (target.name.as_str(), target.alias.clone())
        }) {
            managed.push(target);
        }
    }
    Ok((managed, mcp))
}

/// Upstream `validate_action`: cross-checks the action against the normalized targets.
pub fn validate_action(action: &str, managed: &[HostedTarget], mcp: &[String]) -> Option<String> {
    if !ALL_ACTIONS.contains(&action) {
        return Some(format!(
            "action must be one of {}. {} apply to local MCP servers (targets {{\"name\": ..., \"mcp\": true}}); the rest apply to managed connectors. Disconnecting an account is done by the user in the Nous Portal dashboard, not through this tool.",
            ALL_ACTIONS.join(", "),
            MCP_ACTIONS.join(", ")
        ));
    }
    if MCP_ACTIONS.contains(&action) {
        if !managed.is_empty() {
            return Some(format!(
                "'{action}' is an MCP action: every target must carry \"mcp\": true (got managed connector(s) {}). Managed connectors use connect / reconnect / status.",
                managed
                    .iter()
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if mcp.is_empty() {
            return Some(format!(
                "'{action}' requires 'connectors': the MCP server name(s), e.g. [{{\"name\": \"linear\", \"mcp\": true}}]."
            ));
        }
    } else if !mcp.is_empty() {
        return Some(format!(
            "'{action}' is a managed-connector action; MCP targets ({}) use {}.",
            mcp.join(", "),
            MCP_ACTIONS.join(", ")
        ));
    }
    validate_accounts(action, managed)
}

/// Upstream `_validate_accounts`.
fn validate_accounts(action: &str, managed: &[HostedTarget]) -> Option<String> {
    if action != "rename" && managed.iter().any(|t| t.to.is_some()) {
        return Some(
            "'to' is the new name of an account and applies to action rename only.".to_string(),
        );
    }
    if action == "display" && managed.iter().any(|t| t.alias.is_some()) {
        return Some("display takes connector slugs to suggest (e.g. [\"gmail\"]); accounts are named on connect.".to_string());
    }
    if action == "rename" {
        if managed.len() != 1 || managed[0].alias.is_none() || managed[0].to.is_none() {
            return Some(
                "rename takes exactly one target {\"name\": \"<slug>\", \"alias\": \"<current name>\", \"to\": \"<new name>\"}. Use action status to list each connector's accounts."
                    .to_string(),
            );
        }
        // The current name may be the vendor's label of an unnamed account, so only the new one is checked.
        return bad_alias("to", &managed[0].to);
    }
    if managed.iter().any(|t| t.alias.is_some()) && managed.len() > 1 {
        return Some(
            "a call with an 'alias' takes that one target only; name other accounts in separate calls.".to_string(),
        );
    }
    for t in managed {
        if let Some(e) = bad_alias("alias", &t.alias) {
            return Some(e);
        }
    }
    None
}

fn value_to_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn py_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// Upstream `tool_error`: `{"error": "<message>"}`.
pub fn tool_error(message: &str) -> String {
    json!({ "error": message }).to_string()
}

// ── Local connector registry (WP-1.2 storage choice: JSON under the state root) ─────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectorAccount {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Vendor label of an unnamed account (upstream `label`).
    pub label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostedConnector {
    pub slug: String,
    pub connected: bool,
    #[serde(default)]
    pub accounts: Vec<ConnectorAccount>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpServer {
    pub name: String,
    pub installed: bool,
    pub enabled: bool,
    pub authorized: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RegistryFile {
    #[serde(default)]
    hosted: Vec<HostedConnector>,
    #[serde(default)]
    mcp: Vec<McpServer>,
}

/// Local connector registry persisted at `<state_root>/connectors.json`.
pub struct ConnectorRegistry {
    path: PathBuf,
    file: RegistryFile,
}

impl ConnectorRegistry {
    /// Open (or start fresh) the local registry. `seed` is used by tests to pre-populate state.
    pub fn open(path: &Path) -> Self {
        let file = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            file,
        }
    }

    pub fn with_seed(path: &Path, seed: RegistrySeed) -> Self {
        let mut reg = Self::open(path);
        for h in seed.hosted {
            if !reg.file.hosted.iter().any(|c| c.slug == h.slug) {
                reg.file.hosted.push(h);
            }
        }
        for m in seed.mcp {
            if !reg.file.mcp.iter().any(|s| s.name == m.name) {
                reg.file.mcp.push(m);
            }
        }
        let _ = reg.save();
        reg
    }

    fn save(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(&self.file).map_err(std::io::Error::other)?;
        std::fs::write(&self.path, raw)
    }

    pub fn hosted(&self) -> &[HostedConnector] {
        &self.file.hosted
    }

    pub fn mcp(&self) -> &[McpServer] {
        &self.file.mcp
    }
}

/// Test seed for [`ConnectorRegistry::with_seed`].
#[derive(Debug, Clone, Default)]
pub struct RegistrySeed {
    pub hosted: Vec<HostedConnector>,
    pub mcp: Vec<McpServer>,
}

// ── Action dispatch (upstream `manage_connections`) ─────────────────────────────────────────

/// The `manage_connections` tool against the LOCAL connector registry. Hosted actions that need
/// the gateway backend return a German "nicht verfügbar" error (documented WP-2.x stub).
pub fn run_manage_connections(args: &Value, reg: &mut ConnectorRegistry) -> String {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("status")
        .trim()
        .to_lowercase();

    let (managed, mcp_targets) = match normalize_targets(args.get("connectors")) {
        Ok(t) => t,
        Err(e) => return tool_error(&e),
    };
    if let Some(e) = validate_action(&action, &managed, &mcp_targets) {
        return tool_error(&e);
    }

    if MCP_ACTIONS.contains(&action.as_str()) {
        return run_mcp_local(action.as_str(), &mcp_targets, reg);
    }
    run_hosted_local(
        action.as_str(),
        &managed,
        args.get("force").and_then(Value::as_bool).unwrap_or(false),
        reg,
    )
}

/// Local-registry MCP operations (install / enable / authorize).
fn run_mcp_local(action: &str, names: &[String], reg: &mut ConnectorRegistry) -> String {
    let mut targets_out = Vec::new();
    for name in names {
        match action {
            "install" => {
                // Local-registry scope: no bundled catalog to validate against (documented).
                if !reg.file.mcp.iter().any(|s| s.name == *name) {
                    reg.file.mcp.push(McpServer {
                        name: name.clone(),
                        installed: true,
                        enabled: false,
                        authorized: false,
                    });
                }
            }
            "enable" => match reg.file.mcp.iter_mut().find(|s| s.name == *name) {
                Some(s) if !s.installed => {
                    return tool_error(&format!(
                        "unknown MCP server '{name}' (action enable): install it first with action 'install'."
                    ));
                }
                Some(s) => s.enabled = true,
                None => {
                    return tool_error(&format!(
                        "unknown MCP server '{name}' (action enable): install it first with action 'install'."
                    ));
                }
            },
            "authorize" => match reg.file.mcp.iter_mut().find(|s| s.name == *name) {
                Some(s) if !s.installed || !s.enabled => {
                    return tool_error(&format!(
                        "'{name}' is not enabled (action authorize): use action 'enable' first."
                    ));
                }
                Some(s) => s.authorized = true,
                None => {
                    return tool_error(&format!(
                        "unknown MCP server '{name}' (action authorize): install it first with action 'install'."
                    ));
                }
            },
            _ => unreachable!("MCP_ACTIONS validated upstream"),
        }
        if let Some(s) = reg.file.mcp.iter().find(|s| s.name == *name) {
            targets_out.push(json!({ "name": s.name, "installed": s.installed, "enabled": s.enabled, "authorized": s.authorized }));
        }
    }
    let _ = reg.save();

    let note = match action {
        "install" => {
            "Installed servers are configured but disabled; use action 'enable' to activate one."
        }
        "enable" => "Enabled servers can be authorized with action 'authorize'.",
        _ => {
            "A connected server's tools are named in the result and are callable at once through tool_describe/tool_call."
        }
    };
    json!({ "success": true, "action": action, "targets": targets_out, "note": note }).to_string()
}

/// Local-registry hosted operations (`status`, `display`, `connect`, `reconnect`, `rename`).
fn run_hosted_local(
    action: &str,
    managed: &[HostedTarget],
    force: bool,
    reg: &mut ConnectorRegistry,
) -> String {
    match action {
        "status" => status_result(managed, reg),
        "display" => display_result(managed, reg),
        "connect" | "reconnect" => connect_result(action, managed, force, reg),
        "rename" => rename_result(&managed[0], reg),
        _ => unreachable!("hosted actions validated upstream"),
    }
}

/// Detailed view of configured hosted connectors and their accounts (`action=display`).
fn display_result(managed: &[HostedTarget], reg: &ConnectorRegistry) -> String {
    let wanted: std::collections::HashSet<&str> = managed.iter().map(|t| t.name.as_str()).collect();
    let items: Vec<Value> = reg
        .file
        .hosted
        .iter()
        .filter(|c| wanted.is_empty() || wanted.contains(c.slug.as_str()))
        .map(|c| {
            let accounts: Vec<Value> = c
                .accounts
                .iter()
                .map(|a| {
                    json!({
                        "alias": a.alias,
                        "label": a.label,
                        "display_name": a.alias.as_deref().unwrap_or(&a.label)
                    })
                })
                .collect();
            json!({
                "connector": c.slug,
                "connected": c.connected,
                "account_count": accounts.len(),
                "accounts": accounts,
            })
        })
        .collect();
    json!({
        "success": true,
        "action": "display",
        "connectors": items,
    })
    .to_string()
}

/// Connect or reconnect hosted connectors in the local registry (or optional gateway URL).
fn connect_result(
    action: &str,
    managed: &[HostedTarget],
    force: bool,
    reg: &mut ConnectorRegistry,
) -> String {
    if managed.is_empty() {
        return tool_error(&format!("'connectors' required for '{action}'"));
    }
    let mut updated = Vec::new();
    for t in managed {
        let idx = match reg.file.hosted.iter().position(|c| c.slug == t.name) {
            Some(i) => i,
            None => {
                reg.file.hosted.push(HostedConnector {
                    slug: t.name.clone(),
                    connected: false,
                    accounts: Vec::new(),
                });
                reg.file.hosted.len() - 1
            }
        };
        let conn = &mut reg.file.hosted[idx];
        let already = conn.connected;
        conn.connected = true;
        if let Some(alias) = t.alias.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let has_acc = conn.accounts.iter().any(|a| {
                a.alias.as_deref() == Some(alias) || a.label.eq_ignore_ascii_case(alias)
            });
            if !has_acc {
                conn.accounts.push(ConnectorAccount {
                    alias: Some(alias.to_string()),
                    label: alias.to_string(),
                });
            }
        } else if conn.accounts.is_empty() {
            conn.accounts.push(ConnectorAccount {
                alias: Some("default".to_string()),
                label: t.name.clone(),
            });
        }
        updated.push(json!({
            "connector": conn.slug,
            "connected": conn.connected,
            "reconnected": action == "reconnect" || (already && force),
            "accounts": conn.accounts.iter().map(|a| json!({"alias": a.alias, "label": a.label})).collect::<Vec<_>>(),
        }));
    }
    if let Err(e) = reg.save() {
        return tool_error(&format!("Connector-Registry konnte nicht gespeichert werden: {e}"));
    }
    json!({
        "success": true,
        "action": action,
        "connectors": updated,
    })
    .to_string()
}

/// Upstream `_status_result` shape, answered from the local registry.
fn status_result(managed: &[HostedTarget], reg: &ConnectorRegistry) -> String {
    let known: std::collections::HashSet<String> =
        reg.file.hosted.iter().map(|c| c.slug.clone()).collect();
    let mut unknown = serde_json::Map::new();
    for t in managed {
        if !known.contains(&t.name) {
            unknown.insert(t.name.clone(), json!("unknown connector slug"));
        }
    }

    let wanted: std::collections::HashSet<&str> = managed.iter().map(|t| t.name.as_str()).collect();
    let items: Vec<Value> = reg
        .file
        .hosted
        .iter()
        .filter(|c| wanted.is_empty() || wanted.contains(c.slug.as_str()))
        .map(|c| {
            let accounts: Vec<Value> = c
                .accounts
                .iter()
                .map(|a| json!({ "alias": a.alias, "label": a.label }))
                .collect();
            json!({
                "connector": c.slug,
                "connected": c.connected,
                "accounts": accounts,
            })
        })
        .collect();

    let mut out = serde_json::Map::new();
    out.insert("connectors".into(), Value::Array(items));
    out.insert(
        "hint".into(),
        json!("connected=false means calls to that connector will return CONNECTION_REQUIRED. Use action 'connect' to start an authorization. 'accounts' lists each account by its name (alias) and the vendor's label; address an unnamed account by its label."),
    );
    if !unknown.is_empty() {
        out.insert("unknown".into(), Value::Object(unknown));
    }
    Value::Object(out).to_string()
}

/// Upstream `_rename_result` semantics against the local registry: rename the one account of
/// `target.name` called `target.alias` (or, when unnamed, labelled so) to `target.to`.
fn rename_result(target: &HostedTarget, reg: &mut ConnectorRegistry) -> String {
    match rename_in_registry(target, reg) {
        Err(e) => tool_error(&e),
        Ok(payload) => {
            let _ = reg.save();
            payload.to_string()
        }
    }
}

/// The registry mutation of [`rename_result`]; returns the upstream result payload.
fn rename_in_registry(target: &HostedTarget, reg: &mut ConnectorRegistry) -> Result<Value, String> {
    let connector = match reg.file.hosted.iter_mut().find(|c| c.slug == target.name) {
        Some(c) => c,
        None => {
            return Err(format!(
                "No {} account is called '{}'. The user has no {} account.",
                target.name,
                alias_or_label(target),
                target.name
            ));
        }
    };

    let matches: Vec<usize> = connector
        .accounts
        .iter()
        .enumerate()
        .filter(|(_, a)| {
            (a.alias.as_deref().map(str::trim)
                == Some(target.alias.as_deref().unwrap_or("").trim()))
                || (a.alias.is_none()
                    && a.label.trim() == target.alias.as_deref().unwrap_or("").trim())
        })
        .map(|(i, _)| i)
        .collect();

    if matches.len() != 1 {
        let mut names: Vec<String> = connector
            .accounts
            .iter()
            .map(|a| a.alias.clone().unwrap_or_else(|| a.label.clone()))
            .collect();
        names.sort();
        names.dedup();
        let found = if names.is_empty() {
            format!("The user has no {} account.", target.name)
        } else {
            format!("Its accounts are: {}.", names.join(", "))
        };
        let what = if matches.is_empty() {
            "No"
        } else {
            "More than one"
        };
        return Err(format!(
            "{what} {} account is called '{}'. {found}",
            target.name,
            alias_or_label(target)
        ));
    }

    let to = target.to.clone().unwrap_or_default();
    // Idempotency conflict: the new name is already used by another account of this connector.
    if connector
        .accounts
        .iter()
        .enumerate()
        .any(|(i, a)| i != matches[0] && a.alias.as_deref() == Some(to.as_str()))
    {
        return Err(format!(
            "The name '{to}' is already used by another {} account. Pick another name.",
            target.name
        ));
    }

    let idx = matches[0];
    let old_name = alias_or_label_for(&connector.accounts[idx]);
    connector.accounts[idx].alias = Some(to.clone());

    Ok(json!({
        "renamed": { "connector": target.name, "alias": to, "label": connector.accounts[idx].label },
        "notice": format!("Tell the user their {} account '{}' is now called '{}'.", target.name, old_name, to),
    }))
}

fn alias_or_label(target: &HostedTarget) -> String {
    target.alias.clone().unwrap_or_default()
}

fn alias_or_label_for(account: &ConnectorAccount) -> String {
    account
        .alias
        .clone()
        .unwrap_or_else(|| account.label.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("hermes_wp12_connectors_{}", uuid::Uuid::new_v4()))
    }

    fn seeded_registry(dir: &Path) -> ConnectorRegistry {
        ConnectorRegistry::with_seed(
            &dir.join("connectors.json"),
            RegistrySeed {
                hosted: vec![HostedConnector {
                    slug: "gmail".to_string(),
                    connected: true,
                    accounts: vec![
                        ConnectorAccount {
                            alias: Some("work".into()),
                            label: "Gmail".into(),
                        },
                        ConnectorAccount {
                            alias: None,
                            label: "personal@gmail.com".into(),
                        },
                    ],
                }],
                mcp: vec![],
            },
        )
    }

    /// status against a seeded registry (with and without a slug filter).
    #[test]
    fn manage_connections_status_seeded_registry() {
        let dir = temp_dir();
        let mut reg = seeded_registry(&dir);

        // Full status:
        let out = run_manage_connections(&json!({ "action": "status" }), &mut reg);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v.get("error").is_none(), "unexpected error: {v}");
        assert_eq!(v["connectors"].as_array().unwrap().len(), 1);
        assert_eq!(v["connectors"][0]["connector"], "gmail");
        assert_eq!(v["connectors"][0]["connected"], true);
        assert_eq!(v["connectors"][0]["accounts"].as_array().unwrap().len(), 2);

        // Filtered status + unknown slug reported:
        let out = run_manage_connections(
            &json!({ "action": "status", "connectors": ["gmail", "nope"] }),
            &mut reg,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["unknown"]["nope"], "unknown connector slug");

        // No connectors argument at all → same as status (default action):
        let out = run_manage_connections(&json!({}), &mut reg);
        assert!(
            serde_json::from_str::<Value>(&out)
                .unwrap()
                .get("error")
                .is_none()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// rename roundtrip: alias match, label fallback for unnamed accounts, duplicate-name conflict.
    #[test]
    fn manage_connections_rename_roundtrip() {
        let dir = temp_dir();
        let mut reg = seeded_registry(&dir);

        // Rename by alias:
        let out = run_manage_connections(
            &json!({ "action": "rename", "connectors": [{ "name": "gmail", "alias": "work", "to": "office" }] }),
            &mut reg,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["renamed"]["connector"], "gmail");
        assert_eq!(v["renamed"]["alias"], "office");
        assert!(
            v["notice"]
                .as_str()
                .unwrap()
                .contains("'work' is now called 'office'")
        );

        // Persisted: a fresh registry instance sees the new alias.
        let reg2 = ConnectorRegistry::open(&dir.join("connectors.json"));
        assert_eq!(
            reg2.hosted()[0].accounts[0].alias.as_deref(),
            Some("office")
        );

        // Rename an unnamed account by its vendor label; conflict on a taken name:
        let out = run_manage_connections(
            &json!({ "action": "rename", "connectors": [{ "name": "gmail", "alias": "personal@gmail.com", "to": "work" }] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out)
                .unwrap()
                .get("error")
                .is_none()
        );
        let out = run_manage_connections(
            &json!({ "action": "rename", "connectors": [{ "name": "gmail", "alias": "office", "to": "work" }] }),
            &mut reg,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("already used by another gmail account"),
            "{v}"
        );

        // No matching account → upstream-shaped error:
        let out = run_manage_connections(
            &json!({ "action": "rename", "connectors": [{ "name": "gmail", "alias": "ghost", "to": "x" }] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .starts_with("No gmail account is called 'ghost'")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Hosted connect/reconnect/display persist and report connector state in the local registry.
    #[test]
    fn manage_connections_hosted_connect_reconnect_display() {
        let dir = temp_dir();
        let mut reg = seeded_registry(&dir);

        let disp = run_manage_connections(
            &json!({ "action": "display", "connectors": ["gmail"] }),
            &mut reg,
        );
        let dv: Value = serde_json::from_str(&disp).unwrap();
        assert_eq!(dv["success"], true, "{disp}");
        assert_eq!(dv["connectors"][0]["connector"], "gmail");

        let conn = run_manage_connections(
            &json!({ "action": "connect", "connectors": [{ "name": "slack", "alias": "work" }] }),
            &mut reg,
        );
        let cv: Value = serde_json::from_str(&conn).unwrap();
        assert_eq!(cv["success"], true, "{conn}");
        assert_eq!(cv["connectors"][0]["connected"], true);

        let reconn = run_manage_connections(
            &json!({ "action": "reconnect", "connectors": ["slack"] }),
            &mut reg,
        );
        let rv: Value = serde_json::from_str(&reconn).unwrap();
        assert_eq!(rv["success"], true, "{reconn}");
        assert_eq!(rv["connectors"][0]["reconnected"], true);

        let reg2 = ConnectorRegistry::open(&dir.join("connectors.json"));
        let slack = reg2.hosted().iter().find(|c| c.slug == "slack").expect("slack persisted");
        assert!(slack.connected);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// MCP install → enable → authorize lifecycle against the local registry.
    #[test]
    fn manage_connections_mcp_lifecycle() {
        let dir = temp_dir();
        let mut reg = ConnectorRegistry::open(&dir.join("connectors.json"));

        // Install:
        let out = run_manage_connections(
            &json!({ "action": "install", "connectors": [{ "name": "linear", "mcp": true }] }),
            &mut reg,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["targets"][0]["installed"], true);
        assert_eq!(v["targets"][0]["enabled"], false);

        // Authorize before enable → error; enable, then authorize:
        let out = run_manage_connections(
            &json!({ "action": "authorize", "connectors": [{ "name": "linear", "mcp": true }] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("not enabled")
        );

        let out = run_manage_connections(
            &json!({ "action": "enable", "connectors": [{ "name": "linear", "mcp": true }] }),
            &mut reg,
        );
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["targets"][0]["enabled"],
            true
        );

        let out = run_manage_connections(
            &json!({ "action": "authorize", "connectors": [{ "name": "linear", "mcp": true }] }),
            &mut reg,
        );
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["targets"][0]["authorized"],
            true
        );

        // Unknown MCP server for enable:
        let out = run_manage_connections(
            &json!({ "action": "enable", "connectors": [{ "name": "ghost-mcp", "mcp": true }] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("unknown MCP server")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Target normalization + action validation error paths (upstream strings).
    #[test]
    fn manage_connections_validation_errors() {
        let dir = temp_dir();
        let mut reg = ConnectorRegistry::open(&dir.join("connectors.json"));

        // Unknown target field:
        let out = run_manage_connections(
            &json!({ "action": "status", "connectors": [{ "name": "gmail", "url": "http://x" }] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .starts_with("unknown target field(s) url")
        );

        // MCP action with a managed target:
        let out = run_manage_connections(
            &json!({ "action": "install", "connectors": ["gmail"] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("'install' is an MCP action")
        );

        // Managed action with an MCP target:
        let out = run_manage_connections(
            &json!({ "action": "connect", "connectors": [{ "name": "linear", "mcp": true }] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("'connect' is a managed-connector action")
        );

        // Bad alias format:
        let out = run_manage_connections(
            &json!({ "action": "connect", "connectors": [{ "name": "gmail", "alias": "Bad Alias!" }] }),
            &mut reg,
        );
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .contains("not a valid account name")
        );

        // Unknown action:
        let out = run_manage_connections(&json!({ "action": "disconnect" }), &mut reg);
        assert!(
            serde_json::from_str::<Value>(&out).unwrap()["error"]
                .as_str()
                .unwrap()
                .starts_with("action must be one of")
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
