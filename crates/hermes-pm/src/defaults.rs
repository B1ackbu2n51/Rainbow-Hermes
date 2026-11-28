//! Default package selection and declined-package state (port of upstream
//! `pm/defaults.py`). A bare `hermes pm install` installs every non-optional,
//! non-declined default that has an artifact for the current target.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const DECLINED_FILENAME: &str = "declined-packages.json";
/// Packages renamed/retired in favor of another (upstream `RETIRED_DEFAULTS`).
pub const RETIRED_DEFAULTS: &[(&str, &str)] = &[("agent-browser", "chromium")];

/// Map a retired name to its successor.
pub fn canonical_default_name(name: &str) -> String {
    for (old, new) in RETIRED_DEFAULTS {
        if *old == name {
            return (*new).to_string();
        }
    }
    name.to_string()
}

/// Where declined-package state lives.
pub fn declined_path(project_root: Option<&Path>) -> PathBuf {
    match project_root {
        Some(root) => root.join(DECLINED_FILENAME),
        None => crate::paths::state_root().join(DECLINED_FILENAME),
    }
}

/// The set of package names the user declined (empty when absent/corrupt).
pub fn declined(project_root: Option<&Path>) -> BTreeSet<String> {
    let path = declined_path(project_root);
    let Ok(text) = fs::read_to_string(&path) else {
        return BTreeSet::new();
    };
    serde_json::from_str::<Vec<String>>(&text)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// Record declines: `add` marks names declined, `remove` un-declines them.
pub fn record_declined(
    project_root: Option<&Path>,
    add: &[String],
    remove: &[String],
) -> std::io::Result<()> {
    let mut set = declined(project_root);
    for name in add {
        set.insert(canonical_default_name(name));
    }
    for name in remove {
        set.remove(&canonical_default_name(name));
    }
    let path = declined_path(project_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut names: Vec<String> = set.into_iter().collect();
    names.sort();
    fs::write(&path, serde_json::to_string_pretty(&names).unwrap())?;
    Ok(())
}

/// Catalog names that are defaults (upstream `default_package_names`).
pub fn default_package_names() -> Vec<String> {
    crate::packages::PACKAGES
        .iter()
        .filter(|p| p.is_default && !p.internal)
        .map(|p| p.name.to_string())
        .collect()
}

/// The packages a bare install should ensure: defaults minus declined, each
/// having an artifact for `target` (or the `"any"` fallback) in the lockfile.
pub fn default_packages(
    names: &[String],
    target: Option<&str>,
    lockfile: &crate::lock::Lockfile,
) -> Vec<String> {
    let declined = declined(None);
    names
        .iter()
        .filter(|name| {
            if declined.contains(*name) {
                return false;
            }
            match target {
                Some(t) => !lockfile.artifacts(name, t).is_empty(),
                None => true,
            }
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declined_roundtrip_and_canonicalization() {
        let dir = tempfile::tempdir().unwrap();
        assert!(declined(Some(dir.path())).is_empty());
        record_declined(Some(dir.path()), &["agent-browser".to_string()], &[]).unwrap();
        // The retired name is stored under its successor.
        let set = declined(Some(dir.path()));
        assert!(
            set.contains("chromium"),
            "retired name canonicalized: {set:?}"
        );
        record_declined(Some(dir.path()), &[], &["chromium".to_string()]).unwrap();
        assert!(declined(Some(dir.path())).is_empty());
    }

    #[test]
    fn defaults_filter_by_lock_availability() {
        let dir = tempfile::tempdir().unwrap();
        // A lockfile pinning only one default.
        let doc = serde_json::json!({
            "schema": 1,
            "packages": {
                "cua-driver": { "version": "0.1", "artifacts": { "win32-x64": { "url": "https://x/y.zip", "sha256": "a" } } }
            }
        });
        let path = dir.path().join("lock.json");
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let lockfile = crate::lock::Lockfile::new(&path);

        let names = default_package_names();
        assert!(names.contains(&"cua-driver".to_string()));
        let picked = default_packages(&names, Some("win32-x64"), &lockfile);
        assert_eq!(
            picked,
            vec!["cua-driver".to_string()],
            "only locked defaults install: {picked:?}"
        );
    }
}
