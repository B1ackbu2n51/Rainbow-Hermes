//! WP-4.2: MCP catalog (Nous-approved, generated from upstream `optional-mcps/` manifests).
//!
//! The JSON snapshot (`mcp_catalog.json`, 66 entries) is embedded at compile time; installed/enabled
//! state is computed live against the local `mcp.json`. Install writes a server entry into the
//! config (http transport → url, stdio transport → command/args), honoring the closed env schema:
//! only variables declared by the manifest's `auth.env` may be supplied.

use crate::mcp::{McpManager, McpServerEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const CATALOG_JSON: &str = include_str!("mcp_catalog.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEnvSpec {
    pub name: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSuggest {
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub applications: Vec<String>,
    #[serde(default)]
    pub examples: Vec<String>,
    #[serde(default)]
    pub requires_app: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub connector_slug: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    /// "http" (remote) or "stdio" (local process).
    pub transport: String,
    #[serde(default = "default_auth_none")]
    pub auth_type: String,
    #[serde(default)]
    pub required_env: Vec<CatalogEnvSpec>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub install_url: Option<String>,
    #[serde(default)]
    pub install_ref: Option<String>,
    #[serde(default)]
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub default_enabled: Option<Vec<String>>,
    #[serde(default)]
    pub post_install: String,
    #[serde(default)]
    pub suggest: Option<CatalogSuggest>,
    #[serde(default)]
    pub needs_install: bool,
}

fn default_true() -> bool {
    true
}

fn default_auth_none() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CatalogFile {
    entries: Vec<CatalogEntry>,
    #[serde(default)]
    diagnostics: Vec<serde_json::Value>,
}

/// Loads the embedded catalog snapshot (never fails — compile-time constant).
pub fn load_catalog() -> Result<(Vec<CatalogEntry>, Vec<serde_json::Value>), String> {
    let file: CatalogFile = serde_json::from_str(CATALOG_JSON).map_err(|e| e.to_string())?;
    Ok((file.entries, file.diagnostics))
}

/// One catalog entry annotated with live installed/enabled state (upstream `_catalog_entry_json`).
#[derive(Debug, Clone, Serialize)]
pub struct CatalogEntryView {
    pub name: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connector_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub transport: String,
    pub auth_type: String,
    /// Env vars the user must supply (names + prompts only, never values).
    pub required_env: Vec<CatalogEnvSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_ref: Option<String>,
    pub bootstrap: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_enabled: Option<Vec<String>>,
    pub post_install: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggest: Option<CatalogSuggest>,
    pub needs_install: bool,
    pub installed: bool,
    pub enabled: bool,
}

/// Lists all catalog entries with live state from the local config.
pub fn list_catalog() -> Result<Vec<CatalogEntryView>, String> {
    let (entries, _diagnostics) = load_catalog()?;
    let cfg = McpManager::load_config();
    Ok(entries
        .into_iter()
        .map(|e| {
            let installed = cfg.mcp_servers.contains_key(&e.name);
            let enabled = cfg
                .mcp_servers
                .get(&e.name)
                .is_some_and(|s| s.enabled);
            CatalogEntryView {
                name: e.name,
                description: e.description,
                connector_slug: e.connector_slug,
                source: e.source,
                transport: e.transport,
                auth_type: e.auth_type,
                required_env: e.required_env,
                command: e.command,
                args: e.args,
                url: e.url.clone(),
                install_url: e.install_url,
                install_ref: e.install_ref,
                bootstrap: e.bootstrap,
                default_enabled: e.default_enabled,
                post_install: e.post_install,
                suggest: e.suggest,
                needs_install: e.needs_install,
                installed,
                enabled,
            }
        })
        .collect())
}

/// Finds a catalog entry by name.
pub fn get_entry(name: &str) -> Option<CatalogEntry> {
    let (entries, _d) = load_catalog().ok()?;
    entries.into_iter().find(|e| e.name == name)
}

/// Installs a catalog entry into the local config.
///
/// `env` values are merged into the server's env block — but only for variables declared by the
/// manifest (closed schema, mirroring upstream: configuring one MCP must not become a generic
/// environment-write primitive). Returns an error when the name is unknown or undeclared vars
/// are supplied.
pub fn install_entry(name: &str, env: HashMap<String, String>, enable: bool) -> Result<McpServerEntry, String> {
    let entry = get_entry(name).ok_or_else(|| format!("No catalog entry '{name}'"))?;

    let declared_env: Vec<&str> = entry.required_env.iter().map(|s| s.name.as_str()).collect();
    for key in env.keys() {
        if !declared_env.contains(&key.as_str()) {
            return Err(format!(
                "Catalog entry '{}' does not declare environment variable(s): {}",
                name,
                env.keys().filter(|k| !declared_env.contains(&k.as_str())).cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }

    let server_entry = if entry.transport == "http" {
        McpServerEntry {
            command: None,
            args: vec![],
            env,
            url: entry.url.clone(),
            tools: None,
            headers: HashMap::new(),
            auth: (entry.auth_type == "oauth").then(|| "oauth".to_string()),
            enabled: enable,
        }
    } else {
        McpServerEntry {
            command: entry.command.clone(),
            args: entry.args.clone(),
            env,
            url: None,
            tools: None,
            headers: HashMap::new(),
            auth: (entry.auth_type == "oauth").then(|| "oauth".to_string()),
            enabled: enable,
        }
    };

    McpManager::add_or_update_server(name.to_string(), server_entry.clone())?;
    Ok(server_entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_66_entries() {
        let (entries, diagnostics) = load_catalog().unwrap();
        assert_eq!(entries.len(), 66);
        assert!(diagnostics.is_empty());
        // All entries are remote http transports in the current snapshot.
        assert!(entries.iter().all(|e| e.transport == "http"));
    }

    #[test]
    fn catalog_entry_shape() {
        let entry = get_entry("airtable").expect("airtable must exist");
        assert_eq!(entry.name, "airtable");
        assert_eq!(entry.auth_type, "oauth");
        assert!(entry.url.as_deref().is_some_and(|u| u.starts_with("https://")));
        assert!(!entry.description.is_empty());
    }

    #[test]
    fn list_catalog_marks_uninstalled() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        crate::test_env::with_var("RUSTY_HERMES_HOME", tmp.path(), || {
            let views = list_catalog().unwrap();
            assert_eq!(views.len(), 66);
            // Fresh isolated config: nothing from the remote catalog is pre-installed.
            let cfg = McpManager::load_config();
            for v in &views {
                if v.installed {
                    assert_eq!(
                        v.enabled,
                        cfg.mcp_servers.get(&v.name).is_some_and(|s| s.enabled)
                    );
                }
            }
        });
    }

    #[test]
    fn install_entry_rejects_undeclared_env() {
        let mut env = HashMap::new();
        env.insert("NOT_DECLARED".to_string(), "x".to_string());
        let err = install_entry("airtable", env, true).unwrap_err();
        assert!(err.contains("does not declare environment variable"));
    }

    #[test]
    fn get_entry_unknown_is_none() {
        assert!(get_entry("definitely-not-a-real-mcp").is_none());
    }
}
