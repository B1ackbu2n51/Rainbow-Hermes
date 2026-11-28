//! Package definitions: what a package IS. No versions, no hashes — those live
//! in lock.json, written by `pm lock`. Port of upstream `pm/package.py` core.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A failed pm operation with its remedy (upstream `InstallError`).
#[derive(Debug, thiserror::Error)]
#[error("{package}: {cause} — {remedy}")]
pub struct InstallError {
    pub package: String,
    pub cause: String,
    pub remedy: String,
}

impl InstallError {
    pub fn new(package: impl Into<String>, cause: impl Into<String>) -> Self {
        let package = package.into();
        let cause = cause.into();
        Self {
            remedy: "retry, or run `hermes pm doctor`".to_string(),
            package,
            cause,
        }
    }

    pub fn with_remedy(mut self, remedy: impl Into<String>) -> Self {
        let remedy = remedy.into();
        if !remedy.is_empty() {
            self.remedy = remedy;
        }
        self
    }
}

/// A resolved package ready to run: its name and the composed environment.
pub struct Runner {
    pub name: String,
    pub env: BTreeMap<String, String>,
}

impl Runner {
    pub fn new(name: impl Into<String>, env: BTreeMap<String, String>) -> Self {
        Self {
            name: name.into(),
            env,
        }
    }
}

/// Dependents win over their dependencies for every key: diffs arrive
/// deps-first, later ones take precedence — npm's pinned shim must shadow the
/// npm bundled inside node, and a package's exports beat inherited env. `PATH`
/// values are lists of dirs, prepended (upstream `compose_env`).
pub fn compose_env(
    diffs: &[BTreeMap<String, serde_json::Value>],
    base: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = match base {
        Some(b) => b.clone(),
        None => std::env::vars().collect(),
    };
    let mut path_dirs: Vec<String> = Vec::new();
    for diff in diffs.iter().rev() {
        if let Some(value) = diff.get("PATH") {
            let dirs: Vec<String> = match value {
                serde_json::Value::Array(items) => items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
                other => vec![other.as_str().unwrap_or_default().to_string()],
            };
            // Dependents first; a dir already claimed by a dependent is dropped.
            let fresh: Vec<String> = dirs
                .into_iter()
                .filter(|d| !path_dirs.contains(d))
                .collect();
            path_dirs = fresh.into_iter().chain(path_dirs).collect();
        }
    }
    for diff in diffs {
        for (key, value) in diff {
            if key != "PATH" {
                env.insert(key.clone(), value.as_str().unwrap_or_default().to_string());
            }
        }
    }
    if !path_dirs.is_empty() {
        // Find the case-insensitive PATH key already present (Windows: Path).
        let path_key = env
            .keys()
            .find(|k| k.eq_ignore_ascii_case("PATH"))
            .cloned()
            .unwrap_or_else(|| "PATH".to_string());
        let existing = env.get(&path_key).cloned().unwrap_or_default();
        #[cfg(windows)]
        let sep = ";";
        #[cfg(not(windows))]
        let sep = ":";
        let prefix = path_dirs.join(sep);
        env.insert(
            path_key,
            if existing.is_empty() {
                prefix
            } else {
                format!("{prefix}{sep}{existing}")
            },
        );
    }
    env
}

/// A package definition (upstream `Package`). Declarative for the common case;
/// override hooks for the rest. Object-safe so the registry can hold a mix of
/// built-in definitions.
pub trait Package: Send + Sync {
    fn name(&self) -> &str;
    /// Packages installed before this one (deps-first walk order).
    fn deps(&self) -> Vec<String> {
        vec![]
    }
    /// Not part of the root closure; installed on demand.
    fn is_optional(&self) -> bool {
        false
    }
    /// An optional package the default install also carries unless declined.
    fn is_default(&self) -> bool {
        false
    }
    /// Tooling PM uses inside install/build steps — never an application root.
    fn is_internal(&self) -> bool {
        false
    }
    /// Contributes PATH dirs when installed.
    fn on_path(&self) -> bool {
        true
    }
    /// Pin-only packages (termux-docker): the lock row is the whole story.
    fn pin_only(&self) -> bool {
        false
    }
    /// "semver" or "minor": how the lockfile version labels this package.
    fn version_style(&self) -> &str {
        "semver"
    }

    /// Targets this package does NOT exist for, with the reason (upstream `gaps`).
    fn missing_reason(&self, _target: &str) -> Option<String> {
        None
    }

    /// Newest-first candidate versions for `target` — the "how do I find
    /// latest" hook for `hermes pm update`. Empty = no auto-update source.
    fn latest_versions(&self, _target: &str, _locked: Option<&str>) -> Vec<String> {
        vec![]
    }

    /// Every archive this target is built from, in extraction order.
    fn fetch_urls(&self, version: &str, target: &str) -> Result<Vec<String>, InstallError>;

    /// The store entry name for a realized pin (upstream `store_entry`).
    fn store_entry(&self, version: &str, target: &str) -> String {
        format!("{}-{}-{}", self.name(), version, target)
    }

    /// A digest the upstream already publishes, so `pm lock` does not have to
    /// stream the artifact to learn it. None → hash it.
    fn known_sha256(&self, _version: &str, _url: &str) -> Option<String> {
        None
    }

    /// Turn the verified archive into the staged tree (default: extract).
    fn unpack(&self, archive: &Path, staged: &Path, _target: &str) -> std::io::Result<()> {
        crate::store::extract(archive, staged)
    }

    /// Post-unpack fixups inside the scratch dir. Default: nothing.
    fn stage(&self, _staged: &Path, _version: &str, _target: &str) {}

    /// The package's binary inside a published entry, if it has one.
    fn binary(&self, _entry: &Path, _target: &str) -> Option<PathBuf> {
        None
    }

    /// `""` when the entry is usable on target, else why not (upstream `verify`).
    fn verify(&self, entry: &Path, target: &str) -> String {
        match self.binary(entry, target) {
            Some(binary) if !binary.is_file() => {
                format!("{} missing from {}", binary.display(), entry.display())
            }
            _ => String::new(),
        }
    }

    /// The env diff this package contributes (upstream `env`): PATH dirs for its
    /// binary when on_path.
    fn env(&self, entry: &Path, target: &str) -> BTreeMap<String, serde_json::Value> {
        let mut diff = BTreeMap::new();
        if self.on_path()
            && let Some(binary) = self.binary(entry, target)
            && let Some(parent) = binary.parent()
        {
            diff.insert(
                "PATH".to_string(),
                serde_json::json!([parent.to_string_lossy()]),
            );
        }
        diff
    }
}

/// A package that is a state (the venv): no store entry, realized by syncing.
pub trait StatePackage: Package {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_env_paths_prepend_and_dependents_win() {
        let mut dep = BTreeMap::new();
        dep.insert("PATH".to_string(), serde_json::json!(["/dep/bin"]));
        dep.insert("NODE_HOME".to_string(), serde_json::json!("/dep/node"));
        let mut dependent = BTreeMap::new();
        dependent.insert(
            "PATH".to_string(),
            serde_json::json!(["/dependent/bin", "/dep/bin"]),
        );
        dependent.insert(
            "NODE_HOME".to_string(),
            serde_json::json!("/dependent/node"),
        );

        let base: BTreeMap<String, String> =
            BTreeMap::from([("PATH".to_string(), "/existing".to_string())]);
        let env = compose_env(&[dep.clone(), dependent], Some(&base));
        // Dependent's dirs first (deduped), then the existing PATH.
        assert!(env["PATH"].starts_with("/dependent/bin"), "{}", env["PATH"]);
        assert!(!env["PATH"].contains("dep/bin/dep/bin"));
        assert_eq!(env["NODE_HOME"], "/dependent/node");

        // No base: process env is used; PATH still prepended.
        let env2 = compose_env(&[dep], None);
        assert!(env2["PATH"].starts_with("/dep/bin"));
    }

    #[test]
    fn install_error_display_shape() {
        let err = InstallError::new("uv", "not in the lockfile")
            .with_remedy("add it with `hermes pm lock --bump`");
        assert_eq!(
            err.to_string(),
            "uv: not in the lockfile — add it with `hermes pm lock --bump`"
        );
    }
}
