//! Where the store, lockfile, and installed-state file live. Port of upstream
//! `pm/paths.py` + `hermes_constants.get_default_hermes_root`, with the fork's
//! `RUSTY_HERMES_STATE_ROOT` env hook for test relocation (tests use temp
//! dirs, never real user state).

use std::path::{Path, PathBuf};

/// The default Hermes data root: `%LOCALAPPDATA%\hermes` on Windows,
/// `~/.hermes` elsewhere — unless `RUSTY_HERMES_STATE_ROOT` relocates it.
pub fn state_root() -> PathBuf {
    if let Ok(root) = std::env::var("RUSTY_HERMES_STATE_ROOT")
        && !root.trim().is_empty()
    {
        return PathBuf::from(root);
    }
    default_hermes_root()
}

/// The platform default Hermes data root (no env override).
pub fn default_hermes_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("hermes");
        }
    }
    home_dir()
        .map(|h| h.join(".hermes"))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(userprofile) = std::env::var("USERPROFILE") {
            return Some(PathBuf::from(userprofile));
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return Some(PathBuf::from(home));
        }
    }
    None
}

/// The tree this process runs from (upstream `install_root`): the executing
/// checkout. `HERMES_INSTALL_ROOT` overrides it when a steward wrapper sets it.
pub fn install_root() -> PathBuf {
    if let Ok(root) = std::env::var("HERMES_INSTALL_ROOT")
        && !root.trim().is_empty()
    {
        return PathBuf::from(root);
    }
    // The fork's checkout root: this crate lives at <repo>/crates/hermes-pm.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// THE stamp location for `project_root` (upstream `install_stamp_path`).
pub fn install_stamp_path(project_root: &Path) -> PathBuf {
    let root = if project_root.canonicalize().ok() == install_root().canonicalize().ok() {
        install_root()
    } else {
        project_root.to_path_buf()
    };
    root.join("install-stamp.json")
}

/// The lockfile path. In the fork the canonical lock lives beside this crate's
/// `lock.json` fixture; tests pass explicit paths everywhere, so this default
/// only matters for a real checkout layout.
pub fn lockfile_path() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    // <repo>/pm/lock.json when present (upstream layout), else the crate fixture.
    let repo_lock = manifest
        .ancestors()
        .nth(2)
        .map(|a| a.join("pm").join("lock.json"));
    match repo_lock {
        Some(p) if p.is_file() => p,
        _ => manifest.join("fixtures/lock.json"),
    }
}

/// The byte store root (upstream `store_root`): `HERMES_RUNTIME_DIR` override →
/// install-stamp `runtimeDir` walk → `<state root>/tools`.
pub fn store_root(project_root: &Path) -> PathBuf {
    if let Ok(override_dir) = std::env::var("HERMES_RUNTIME_DIR")
        && !override_dir.trim().is_empty()
    {
        return PathBuf::from(override_dir.clone())
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from(override_dir));
    }
    let root = project_root.to_path_buf();
    for directory in std::iter::once(root.as_path()).chain(root.ancestors().skip(1)) {
        let stamp = install_stamp_path(directory);
        if stamp.is_file()
            && let Ok(text) = std::fs::read_to_string(&stamp)
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(
                text.strip_prefix('\u{feff}').unwrap_or(&text),
            )
            && let Some(dir) = value.get("runtimeDir").and_then(|v| v.as_str())
        {
            return PathBuf::from(dir)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(dir));
        }
    }
    state_root().join("tools")
}

/// The downloader's managed partials area: machine-scoped and shared, anchored
/// to the default hermes root (upstream `partials_root`).
pub fn partials_root() -> PathBuf {
    state_root().join("cache").join("partials")
}

/// The installed-state file beside the store (upstream `facts_path`).
pub fn facts_path(project_root: &Path) -> PathBuf {
    store_root(project_root).join("facts.json")
}

/// A writable store root even when the primary store is sealed (upstream
/// `writable_store_root`): `<state root>/tools`.
pub fn writable_store_root() -> PathBuf {
    state_root().join("tools")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The state-root env hook is process-global, so these set/restore tests
    // must not run concurrently (one restoring would break the other's read).
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_env() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn state_root_honors_env_hook() {
        // The hook is process-global; set, read, restore.
        let _g = lock_env();
        let prev = std::env::var("RUSTY_HERMES_STATE_ROOT").ok();
        unsafe { std::env::set_var("RUSTY_HERMES_STATE_ROOT", "C:/fake-state-root") };
        assert_eq!(state_root(), PathBuf::from("C:/fake-state-root"));
        match prev {
            Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_STATE_ROOT", v) },
            None => unsafe { std::env::remove_var("RUSTY_HERMES_STATE_ROOT") },
        }
    }

    #[test]
    fn store_root_defaults_under_state_root() {
        let _g = lock_env();
        let prev = std::env::var("RUSTY_HERMES_STATE_ROOT").ok();
        unsafe { std::env::set_var("RUSTY_HERMES_STATE_ROOT", "C:/fake-state-root") };
        // A project root with no install-stamp.json anywhere above it.
        let store = store_root(Path::new("C:/no-such-checkout-xyz"));
        assert_eq!(store, PathBuf::from("C:/fake-state-root/tools"));
        match prev {
            Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_STATE_ROOT", v) },
            None => unsafe { std::env::remove_var("RUSTY_HERMES_STATE_ROOT") },
        }
    }
}
