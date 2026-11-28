//! WP-0.2: State-path helpers for the credential store (mirrors `hermes-state` conventions).
//!
//! Default state root = `%LOCALAPPDATA%\rusty-hermes` on Windows, fallback `~/.hermes`.
//! Profile mode via env `RUSTY_HERMES_PROFILE=<name>` (skipped when empty or "default")
//! nests under the root at `profiles/<NAME>`.

use std::path::PathBuf;

/// Root directory for Hermes state.
///
/// Resolution order: env `RUSTY_HERMES_HOME` override → `%LOCALAPPDATA%\rusty-hermes`
/// (Windows) → `$USERPROFILE/.hermes` / `$HOME/.hermes` fallback. The directory is
/// created if it does not exist yet (`create_dir_all`, best effort).
pub fn state_root() -> PathBuf {
    if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
        && !v.trim().is_empty()
    {
        let p = PathBuf::from(v);
        let _ = std::fs::create_dir_all(&p);
        return p;
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let mut p = PathBuf::from(local_app_data);
        p.push("rusty-hermes");
        let _ = std::fs::create_dir_all(&p);
        return p;
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let mut p = PathBuf::from(home);
        p.push(".hermes");
        let _ = std::fs::create_dir_all(&p);
        return p;
    }
    // Last resort: current working directory (keeps the API total).
    let p = PathBuf::from(".");
    let _ = std::fs::create_dir_all(&p);
    p
}

/// Active profile name from env `RUSTY_HERMES_PROFILE` — `None` when unset, empty or "default".
pub fn active_profile() -> Option<String> {
    let v = std::env::var("RUSTY_HERMES_PROFILE").ok()?;
    let t = v.trim().to_string();
    if t.is_empty() || t.eq_ignore_ascii_case("default") {
        None
    } else {
        Some(t)
    }
}

/// Sanitizes a profile name for use as a directory name (mirrors `hermes-state`).
pub fn sanitize_profile_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let out: String = out.chars().take(64).collect();
    if out.is_empty() {
        "profile".to_string()
    } else {
        out
    }
}

/// Profile-aware path of the auth store: `<root>/auth.json` or
/// `<root>/profiles/<NAME>/auth.json` in profile mode.
pub fn auth_store_path() -> PathBuf {
    match active_profile() {
        Some(name) => state_root()
            .join("profiles")
            .join(sanitize_profile_name(&name))
            .join("auth.json"),
        None => state_root().join("auth.json"),
    }
}

/// In profile mode only: the global (non-profile) `auth.json` path, when it differs from
/// the active profile-aware path. Used for read-side fallback merging in `pool::load_pool`.
pub fn global_root_auth_path() -> Option<PathBuf> {
    let _name = active_profile()?;
    let global = state_root().join("auth.json");
    if global == auth_store_path() {
        None
    } else {
        Some(global)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_profile_name_strips_unsafe_chars() {
        assert_eq!(sanitize_profile_name("work"), "work");
        assert_eq!(sanitize_profile_name("My Profile!"), "My_Profile_");
        assert_eq!(sanitize_profile_name("  "), "profile");
        assert_eq!(sanitize_profile_name("a-b_c1"), "a-b_c1");
    }

    #[test]
    fn state_root_resolves_and_creates_dir() {
        let root = state_root();
        // Whatever the environment, the resolved root must exist after the call.
        assert!(
            root.is_dir(),
            "state root should be created: {}",
            root.display()
        );
    }
}
