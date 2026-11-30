//! WP-0.2: MCP-OAuth token store (upstream keeps these OUT of the credential pool).
//!
//! One JSON file per server under `<state_root>/mcp-tokens/` (profile-aware, mirroring
//! `auth_store_path`). Server names are sanitized to a safe filename stem.

use crate::home;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Profile-aware directory holding MCP-OAuth token files.
pub fn mcp_token_dir() -> PathBuf {
    match home::active_profile() {
        Some(name) => home::state_root()
            .join("profiles")
            .join(home::sanitize_profile_name(&name))
            .join("mcp-tokens"),
        None => home::state_root().join("mcp-tokens"),
    }
}

/// Maps a server name to a safe filename stem (non-alphanumeric chars → `_`).
fn safe_server_name(name: &str) -> String {
    let out: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if out.is_empty() {
        "server".to_string()
    } else {
        out
    }
}

fn token_file_path(dir: &Path, server_name: &str) -> PathBuf {
    dir.join(format!("{}.json", safe_server_name(server_name)))
}

/// Saves MCP-OAuth tokens for `server_name` into the profile-aware token directory and
/// returns the file path. Atomic write (temp + rename), 0o600 best effort on Unix.
pub fn save_mcp_tokens(server_name: &str, tokens: &Value) -> crate::store::Result<PathBuf> {
    let dir = mcp_token_dir();
    save_mcp_tokens_in(&dir, server_name, tokens)
}

/// Path-explicit variant of `save_mcp_tokens` (used by tests/embedded callers).
pub fn save_mcp_tokens_in(
    dir: &Path,
    server_name: &str,
    tokens: &Value,
) -> crate::store::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = token_file_path(dir, server_name);
    let json = serde_json::to_string_pretty(tokens)?;

    let fname = path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("tokens.json");
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!("{fname}.tmp-{}-{seq}", std::process::id()));
    {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        let _ = f.sync_all();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp_path, &path)?;
    Ok(path)
}

/// Loads MCP-OAuth tokens for `server_name` (None when absent or unreadable).
pub fn load_mcp_tokens(server_name: &str) -> Option<Value> {
    let dir = mcp_token_dir();
    load_mcp_tokens_from(&dir, server_name)
}

/// Path-explicit variant of `load_mcp_tokens`.
fn load_mcp_tokens_from(dir: &Path, server_name: &str) -> Option<Value> {
    let raw = std::fs::read_to_string(token_file_path(dir, server_name)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Removes the MCP-OAuth token file for `server_name`; true when a file was removed.
pub fn remove_mcp_tokens(server_name: &str) -> bool {
    let dir = mcp_token_dir();
    remove_mcp_tokens_in(&dir, server_name)
}

/// Path-explicit variant of `remove_mcp_tokens`.
fn remove_mcp_tokens_in(dir: &Path, server_name: &str) -> bool {
    std::fs::remove_file(token_file_path(dir, server_name)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_server_name_maps_to_safe_stem() {
        assert_eq!(safe_server_name("My Server!"), "My_Server_");
        assert_eq!(safe_server_name("github-mcp"), "github_mcp");
        assert_eq!(safe_server_name(""), "server");
    }

    #[test]
    fn mcp_tokens_roundtrip_and_remove() {
        let dir =
            std::env::temp_dir().join(format!("hermes_auth_mcp_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let tokens = serde_json::json!({
            "access_token": "mcp-at-123",
            "refresh_token": "mcp-rt-456",
            "expires_in": 3600,
        });

        // Save (sanitized filename) → file exists.
        let path = save_mcp_tokens_in(&dir, "My Server!", &tokens).unwrap();
        assert_eq!(
            path.file_name().and_then(|f| f.to_str()),
            Some("My_Server_.json")
        );
        assert!(path.exists());

        // Load round-trips the value.
        let loaded = load_mcp_tokens_from(&dir, "My Server!").expect("tokens must load");
        assert_eq!(loaded, tokens);

        // Remove → true once, false when already gone.
        assert!(remove_mcp_tokens_in(&dir, "My Server!"));
        assert!(!remove_mcp_tokens_in(&dir, "My Server!"));
        assert!(load_mcp_tokens_from(&dir, "My Server!").is_none());

        // Unknown server → None (no error).
        assert!(load_mcp_tokens_from(&dir, "unknown-server").is_none());
    }
}
