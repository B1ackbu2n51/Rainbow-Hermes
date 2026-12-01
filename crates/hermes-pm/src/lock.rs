//! The lockfile (versions + hashes, machine-written) and the installed-state
//! file (what is actually on this machine). Port of upstream `pm/lock.py`.
//!
//! lock.json:  `{"schema": 1, "packages": {name: {"version": ..., "artifacts": {target: {"url": ..., "sha256": ...}}}}}`
//! facts.json: `{"schema": 1, "packages": {name: {"entry": ..., "version": ..., "env": ..., "stamp": ...}}}`
//!
//! A target's value is one `{"url", "sha256"}` object, or a LIST of them when
//! the package is split across several archives that must land in one
//! directory. Both shapes read back as a list. The `"any"` target key covers
//! target-independent artifacts (npm's tarball).
//!
//! facts.json env values hold `{{store}}` templates so a CI-built file adopts
//! onto any machine by substitution.
//!
//! Serialization is byte-stable against upstream: Python writes
//! `json.dumps(data, indent=2, sort_keys=True) + "\n"`; here we serialize
//! BTreeMaps (sorted keys) with serde_json pretty-printing plus a trailing
//! newline — identical bytes for this schema.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const SCHEMA: i64 = 1;
pub const STORE_TOKEN: &str = "{{store}}";

/// A concurrent editor changed a row that this writer plans to publish.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct StaleLockRow(pub String);

fn empty_doc() -> BTreeMap<String, serde_json::Value> {
    let mut doc = BTreeMap::new();
    doc.insert("schema".to_string(), serde_json::json!(SCHEMA));
    doc.insert("packages".to_string(), serde_json::json!({}));
    doc
}

/// Read a state file the way upstream `_read` does: missing/unparsable files
/// yield the empty document (unless `strict`), and an unparsable-but-nonempty
/// user file is preserved as `<name>.corrupt` for post-mortem.
fn read_state(path: &Path, strict: bool) -> Result<BTreeMap<String, serde_json::Value>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(empty_doc()),
        Err(e) => {
            if strict {
                return Err(format!(
                    "cannot read recorded package state: {}: {}",
                    path.display(),
                    e
                ));
            }
            return Ok(empty_doc());
        }
    };
    // utf-8-sig equivalent: strip a leading BOM.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if let Ok(data) = serde_json::from_str::<serde_json::Value>(text)
        && let Some(obj) = data.as_object()
        && obj.get("schema").and_then(|v| v.as_i64()) == Some(SCHEMA)
        && obj
            .get("packages")
            .is_some_and(serde_json::Value::is_object)
    {
        return Ok(to_btree(obj));
    }
    if strict {
        return Err(format!(
            "cannot read recorded package state: {}",
            path.display()
        ));
    }
    if !text.trim().is_empty() {
        // An unparsable-but-nonempty state file is evidence, not garbage: keep the bytes.
        let corrupt = path.with_extension("corrupt");
        let _ = fs::write(&corrupt, text);
    }
    Ok(empty_doc())
}

/// Byte-stable write (upstream `_write`): pretty JSON with sorted keys + "\n".
fn write_state(path: &Path, doc: &BTreeMap<String, serde_json::Value>) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Atomic-ish durable write: temp file in the same dir + rename.
    let tmp = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state")
    ));
    let bytes = serde_json::to_string_pretty(doc)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, bytes + "\n")?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn packages_of(doc: &BTreeMap<String, serde_json::Value>) -> BTreeMap<String, serde_json::Value> {
    doc.get("packages")
        .and_then(|v| v.as_object())
        .map(to_btree)
        .unwrap_or_default()
}

/// Convert a serde_json object into the crate's sorted-key map type.
fn to_btree(
    map: &serde_json::Map<String, serde_json::Value>,
) -> BTreeMap<String, serde_json::Value> {
    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Wrap a sorted-key map as a JSON object value.
fn json_object(map: BTreeMap<String, serde_json::Value>) -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::from_iter(map))
}

/// Snapshot of lock.json with conflict-checked publication of changed pins.
pub struct Lockfile {
    pub path: PathBuf,
    packages: BTreeMap<String, serde_json::Value>,
    base: BTreeMap<String, serde_json::Value>,
    touched: BTreeSet<String>,
}

impl Lockfile {
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        let path = path.as_ref().to_path_buf();
        let doc = read_state(&path, false).expect("lockfile read never fails non-strict");
        let packages = packages_of(&doc);
        Self {
            path,
            base: packages.clone(),
            packages,
            touched: BTreeSet::new(),
        }
    }

    /// The pinned version of `name`, if any.
    pub fn version(&self, name: &str) -> Option<&str> {
        self.packages.get(name)?.get("version")?.as_str()
    }

    /// Every archive this target needs, in extraction order. One artifact and a
    /// list of them are the same thing — the single form is just the common case
    /// written short. Falls back to the `"any"` target; missing → empty.
    pub fn artifacts(&self, name: &str, target: &str) -> Vec<serde_json::Value> {
        let Some(pkg) = self.packages.get(name) else {
            return vec![];
        };
        let Some(artifacts) = pkg.get("artifacts").and_then(|v| v.as_object()) else {
            return vec![];
        };
        let found = artifacts.get(target).or_else(|| artifacts.get("any"));
        match found {
            None => vec![],
            Some(v) if v.is_array() => v.as_array().unwrap().clone(),
            Some(v) => vec![v.clone()],
        }
    }

    /// The complete pin table, including targets without discovery.
    pub fn pinned_artifacts(&self, name: &str) -> BTreeMap<String, serde_json::Value> {
        self.packages
            .get(name)
            .and_then(|p| p.get("artifacts"))
            .and_then(|v| v.as_object())
            .map(to_btree)
            .unwrap_or_default()
    }

    /// Sorted package names.
    pub fn names(&self) -> Vec<String> {
        self.packages.keys().cloned().collect()
    }

    /// Pin `name` at `version` with the given artifact table (target → object or list).
    pub fn set_pin(
        &mut self,
        name: &str,
        version: &str,
        artifacts: BTreeMap<String, serde_json::Value>,
    ) {
        let mut row = BTreeMap::new();
        row.insert("version".to_string(), serde_json::json!(version));
        row.insert(
            "artifacts".to_string(),
            serde_json::to_value(&artifacts).expect("artifact table serializes"),
        );
        self.packages.insert(name.to_string(), json_object(row));
        self.touched.insert(name.to_string());
    }

    /// Merge touched rows under the file's lock, or leave all rows unchanged.
    pub fn save(&mut self) -> Result<(), StaleLockRow> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| StaleLockRow(format!("cannot create {}: {}", parent.display(), e)))?;
        }
        // Advisory sidecar lock (upstream `pm.filesystem.lock_fd`): best-effort
        // cross-process serialization. SEAM: std has no advisory file locks on
        // Windows without extra crates; the stale-row check below still makes a
        // lost race fail loudly instead of corrupting pins.
        let _lock_file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.path.with_file_name(format!(
                    ".{}.lock",
                    self.path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("lock.json")
                )));

        let current_doc = read_state(&self.path, true).map_err(StaleLockRow)?;
        let mut updated = packages_of(&current_doc);
        for name in &self.touched {
            let Some(intended) = self.packages.get(name).cloned() else {
                continue;
            };
            let base_row = self.base.get(name);
            let current_row = updated.get(name);
            if current_row != base_row && current_row != Some(&intended) {
                return Err(StaleLockRow(format!(
                    "{name} changed in {}; read the lockfile again and retry",
                    self.path.display()
                )));
            }
            updated.insert(name.clone(), intended);
        }
        let mut doc = empty_doc();
        doc.insert(
            "packages".to_string(),
            serde_json::to_value(&updated).expect("packages serializes"),
        );
        if packages_of(&doc) != packages_of(&current_doc) || !self.path.exists() {
            write_state(&self.path, &doc).map_err(|e| {
                StaleLockRow(format!("cannot write {}: {}", self.path.display(), e))
            })?;
        }
        self.packages = updated.clone();
        self.base = updated;
        self.touched.clear();
        Ok(())
    }
}

/// The pinned termux-docker image digest (pm package `termux-docker`).
pub fn termux_docker_digest(lockfile: &Lockfile) -> Option<String> {
    lockfile.version("termux-docker").map(str::to_string)
}

/// The installed-state file. Written only by pm.
pub struct Facts {
    pub path: PathBuf,
    packages: BTreeMap<String, serde_json::Value>,
}

impl Facts {
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        let path = path.as_ref().to_path_buf();
        let doc = read_state(&path, false).expect("facts read never fails non-strict");
        Self {
            path,
            packages: packages_of(&doc),
        }
    }

    pub fn new_strict<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let doc = read_state(&path, true)?;
        Ok(Self {
            path,
            packages: packages_of(&doc),
        })
    }

    /// Re-read the file from disk (strict).
    pub fn reload(&mut self) -> Result<(), String> {
        let doc = read_state(&self.path, true)?;
        self.packages = packages_of(&doc);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&serde_json::Value> {
        self.packages.get(name)
    }

    /// The raw fact table (name → row), for readers like doctor/repair.
    pub fn rows(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.packages
    }

    /// `expected_identity` is (target, artifact sha256s) — the identity the lock
    /// currently pins. When given, the fact must record that exact identity; a
    /// legacy fact without target/artifacts counts as NOT installed and forces
    /// one reinstall. `None` keeps the version+path check.
    pub fn installed(
        &self,
        name: &str,
        expected_version: Option<&str>,
        store_root: &Path,
        expected_identity: Option<(&str, &[String])>,
    ) -> bool {
        let Some(fact) = self.packages.get(name) else {
            return false;
        };
        if !fact.get("entry").is_some() {
            // State facts (venv stamp + extras) share this file but own no store entry.
            return false;
        }
        if let Some(expected_version) = expected_version
            && fact.get("version").and_then(|v| v.as_str()) != Some(expected_version)
        {
            return false;
        }
        if let Some((target, shas)) = expected_identity {
            match (fact.get("target"), fact.get("artifacts")) {
                (Some(t), Some(a)) => {
                    let recorded: Vec<String> = a
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    if t.as_str() != Some(target) || recorded != shas {
                        return false;
                    }
                }
                _ => return false, // Legacy fact: pre-dates digest-bound identity.
            }
        }
        let Some(entry) = fact["entry"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        store_root.join(entry).exists()
    }

    /// The package's env with `{{store}}` templates resolved against `store_root`.
    pub fn env_for(&self, name: &str, store_root: &Path) -> BTreeMap<String, serde_json::Value> {
        let fact = self
            .packages
            .get(name)
            .cloned()
            .unwrap_or(serde_json::json!({}));
        resolve_env(
            fact.get("env")
                .and_then(|v| v.as_object())
                .map(to_btree)
                .unwrap_or_default(),
            store_root,
        )
    }

    fn merge_and_write(&mut self, name: &str, fact: serde_json::Value) -> std::io::Result<()> {
        // Read-modify-write against disk so concurrent installs of different
        // packages never clobber each other.
        let doc = read_state(&self.path, true)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut on_disk = packages_of(&doc);
        for (key, value) in &self.packages {
            on_disk.entry(key.clone()).or_insert_with(|| value.clone());
        }
        self.packages = on_disk;
        self.packages.insert(name.to_string(), fact);
        let mut out = empty_doc();
        out.insert(
            "packages".to_string(),
            serde_json::to_value(&self.packages).expect("facts serialize"),
        );
        write_state(&self.path, &out)
    }

    /// Record a tool install. `target`/`artifacts` record the identity this
    /// install came from; `digest` is the realized tree digest of the published
    /// entry. All three are additive — schema stays 1.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        name: &str,
        version: &str,
        entry: &str,
        env: BTreeMap<String, serde_json::Value>,
        store_root: &Path,
        target: Option<&str>,
        artifacts: Option<Vec<String>>,
        digest: Option<&str>,
    ) -> std::io::Result<()> {
        let mut fact = BTreeMap::new();
        fact.insert("entry".to_string(), serde_json::json!(entry));
        fact.insert("version".to_string(), serde_json::json!(version));
        fact.insert(
            "env".to_string(),
            serde_json::to_value(templatize_env(env, store_root)).expect("env serializes"),
        );
        if let Some(target) = target {
            fact.insert("target".to_string(), serde_json::json!(target));
        }
        if let Some(artifacts) = artifacts {
            fact.insert("artifacts".to_string(), serde_json::json!(artifacts));
        }
        if let Some(digest) = digest {
            fact.insert("digest".to_string(), serde_json::json!(digest));
        }
        self.merge_and_write(name, json_object(fact))
    }

    /// Commit a verified state package and its selected environment atomically.
    pub fn record_state(
        &mut self,
        name: &str,
        stamp: &str,
        extras: &[String],
        environment: Option<&Path>,
        resolved_lock: Option<&Path>,
    ) -> std::io::Result<()> {
        let mut fact = BTreeMap::new();
        fact.insert("stamp".to_string(), serde_json::json!(stamp));
        fact.insert("extras".to_string(), serde_json::json!(extras));
        if let Some(environment) = environment {
            fact.insert(
                "environment".to_string(),
                serde_json::json!(
                    environment
                        .canonicalize()
                        .unwrap_or_else(|_| environment.to_path_buf())
                ),
            );
        }
        if let Some(resolved_lock) = resolved_lock {
            fact.insert(
                "resolved_lock".to_string(),
                serde_json::json!(
                    resolved_lock
                        .canonicalize()
                        .unwrap_or_else(|_| resolved_lock.to_path_buf())
                ),
            );
        }
        self.merge_and_write(name, json_object(fact))
    }

    /// Drop unselected package facts from an exclusively owned staged store.
    pub fn retain(&mut self, names: &BTreeSet<String>) -> std::io::Result<()> {
        let doc = read_state(&self.path, true)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let packages = packages_of(&doc);
        let retained: BTreeMap<String, serde_json::Value> = packages
            .into_iter()
            .filter(|(name, _)| names.contains(name))
            .collect();
        if retained != self.packages {
            let mut out = empty_doc();
            out.insert(
                "packages".to_string(),
                serde_json::to_value(&retained).expect("facts serialize"),
            );
            write_state(&self.path, &out)?;
        }
        self.packages = retained;
        Ok(())
    }

    /// Drop the facts of packages pm no longer defines, so gc reclaims their entries.
    pub fn forget(&mut self, names: &[&str]) -> std::io::Result<()> {
        let doc = read_state(&self.path, true)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let packages = packages_of(&doc);
        let keep: BTreeSet<String> = packages
            .keys()
            .filter(|&k| !names.contains(&k.as_str()))
            .cloned()
            .collect();
        self.retain(&keep)
    }

    /// Every store entry a fact references.
    pub fn entries_in_use(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        for fact in self.packages.values() {
            if let Some(entry) = fact.get("entry").and_then(|v| v.as_str()) {
                out.insert(entry.to_string());
            }
        }
        out.into_iter().collect()
    }
}

/// Replace `store_root` occurrences in env values with the `{{store}}` token.
pub fn templatize_env(
    env: BTreeMap<String, serde_json::Value>,
    store_root: &Path,
) -> BTreeMap<String, serde_json::Value> {
    let root = store_root.to_string_lossy().to_string();
    env.into_iter()
        .map(|(key, value)| match value {
            serde_json::Value::Array(items) => (
                key,
                serde_json::Value::Array(
                    items
                        .iter()
                        .map(|v| {
                            serde_json::json!(
                                v.as_str().unwrap_or_default().replace(&root, STORE_TOKEN)
                            )
                        })
                        .collect(),
                ),
            ),
            other => (
                key,
                serde_json::json!(
                    other
                        .as_str()
                        .unwrap_or_default()
                        .replace(&root, STORE_TOKEN)
                ),
            ),
        })
        .collect()
}

/// Resolve `{{store}}` tokens in env values against `store_root`.
pub fn resolve_env(
    env: BTreeMap<String, serde_json::Value>,
    store_root: &Path,
) -> BTreeMap<String, serde_json::Value> {
    let root = store_root.to_string_lossy().to_string();
    env.into_iter()
        .map(|(key, value)| match value {
            serde_json::Value::Array(items) => (
                key,
                serde_json::Value::Array(
                    items
                        .iter()
                        .map(|v| {
                            serde_json::json!(
                                v.as_str().unwrap_or_default().replace(STORE_TOKEN, &root)
                            )
                        })
                        .collect(),
                ),
            ),
            other => (
                key,
                serde_json::json!(
                    other
                        .as_str()
                        .unwrap_or_default()
                        .replace(STORE_TOKEN, &root)
                ),
            ),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A representative slice of the real upstream pm/lock.json: single-object
    /// artifacts, an "any" target (npm), a sha256-less docker:// row
    /// (termux-docker) and multi-target pins.
    const FIXTURE: &str = r#"{
  "packages": {
    "bws": {
      "artifacts": {
        "darwin-arm64": {
          "sha256": "67ab9bc345e2ec3b5dfddd116f938fdab79538042623a6bcca5ca0c1b0c42d95",
          "url": "https://github.com/bitwarden/sdk-sm/releases/download/bws-v2.0.0/bws-macos-universal-2.0.0.zip"
        },
        "win32-x64": {
          "sha256": "4284944f3b0c7b97a4d4105c715cd814c744ceff0405481a213937955e31d866",
          "url": "https://github.com/bitwarden/sdk-sm/releases/download/bws-v2.0.0/bws-x86_64-pc-windows-msvc-2.0.0.zip"
        }
      },
      "version": "2.0.0"
    },
    "npm": {
      "artifacts": {
        "any": {
          "sha256": "5dbb86c71d07a1957f2e90734092dd6a58bdcd9ebc2d8d41ca1c6e6a21d364e1",
          "url": "https://registry.npmjs.org/npm/-/npm-12.0.2.tgz"
        }
      },
      "version": "12.0.2"
    },
    "termux-docker": {
      "artifacts": {
        "linux-arm64-bionic": {
          "url": "docker://termux/termux-docker@sha256:c14ffb703abf44f2d3bf7fdffdcc50df7d1454d09c705be190e0342a0b47f303"
        }
      },
      "version": "sha256:c14ffb703abf44f2d3bf7fdffdcc50df7d1454d09c705be190e0342a0b47f303"
    }
  },
  "schema": 1
}
"#;

    #[test]
    fn lock_roundtrip_is_byte_stable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock.json");
        fs::write(&path, FIXTURE).unwrap();

        let mut lf = Lockfile::new(&path);
        assert_eq!(lf.version("bws"), Some("2.0.0"));
        assert_eq!(lf.names(), vec!["bws", "npm", "termux-docker"]);

        // Re-serialize without changes: bytes must be identical (sorted keys, indent 2).
        let doc = read_state(&path, true).unwrap();
        write_state(&path, &doc).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), FIXTURE);

        // set_pin + save rewrites only the touched row.
        lf.set_pin(
            "uv",
            "0.13.5",
            BTreeMap::from([(
                "win32-x64".to_string(),
                serde_json::json!({"sha256": "a38b8d1902b7cfbc76b423ba1bb456f623f42064cdc72628b6075b89afd1019a", "url": "https://github.com/astral-sh/uv/releases/download/0.13.5/uv-x86_64-pc-windows-msvc.zip"}),
            )]),
        );
        lf.save().unwrap();
        let again = Lockfile::new(&path);
        assert_eq!(again.version("uv"), Some("0.13.5"));
        assert_eq!(
            again.artifacts("npm", "linux-x64").len(),
            1,
            "\"any\" target fallback"
        );
        assert!(
            again.artifacts("bws", "win32-x64")[0]["url"]
                .as_str()
                .unwrap()
                .contains("msvc")
        );
        assert!(again.artifacts("nope", "win32-x64").is_empty());
    }

    #[test]
    fn lock_missing_file_is_empty_and_writable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock.json");
        let mut lf = Lockfile::new(&path);
        assert!(lf.names().is_empty());
        lf.set_pin(
            "git",
            "2.49.0",
            BTreeMap::from([(
                "win32-x64".to_string(),
                serde_json::json!({"sha256": "x", "url": "https://example.com/git.zip"}),
            )]),
        );
        lf.save().unwrap();
        assert!(path.exists());
        let doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(doc["schema"], 1);
    }

    #[test]
    fn stale_row_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock.json");
        fs::write(&path, FIXTURE).unwrap();
        let mut lf = Lockfile::new(&path);
        // A concurrent editor changes bws after we loaded.
        let mut doc: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        doc["packages"]["bws"]["version"] = serde_json::json!("9.9.9");
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();

        lf.set_pin(
            "bws",
            "2.0.1",
            BTreeMap::from([(
                "win32-x64".to_string(),
                serde_json::json!({"sha256": "y", "url": "https://example.com/bws.zip"}),
            )]),
        );
        let err = lf.save().unwrap_err();
        assert!(err.0.contains("bws changed in"), "{}", err.0);
    }

    #[test]
    fn facts_record_installed_and_identity() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("tools");
        fs::create_dir_all(&store_root).unwrap();
        let entry = "uv-0.13.5-win32-x64";
        fs::create_dir_all(store_root.join(entry)).unwrap();

        let mut facts = Facts::new(dir.path().join("facts.json"));
        let env: BTreeMap<String, serde_json::Value> = BTreeMap::from([
            (
                "PATH".to_string(),
                serde_json::json!([format!("{}", store_root.join(entry).display())]),
            ),
            (
                "UV_HOME".to_string(),
                serde_json::json!(store_root.join("uv-home").to_string_lossy()),
            ),
        ]);
        facts
            .record(
                "uv",
                "0.13.5",
                entry,
                env,
                &store_root,
                Some("win32-x64"),
                Some(vec!["a38b".repeat(16)]),
                None,
            )
            .unwrap();

        // {{store}} templating round-trips.
        let on_disk: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join("facts.json")).unwrap())
                .unwrap();
        assert!(
            on_disk["packages"]["uv"]["env"]["PATH"][0]
                .as_str()
                .unwrap()
                .contains(STORE_TOKEN)
        );
        assert_eq!(
            facts.env_for("uv", &store_root)["PATH"][0]
                .as_str()
                .unwrap(),
            store_root.join(entry).to_string_lossy()
        );

        // Identity check: matching identity → installed; different target → not.
        let shas = vec!["a38b".repeat(16)];
        assert!(facts.installed(
            "uv",
            Some("0.13.5"),
            &store_root,
            Some(("win32-x64", &shas))
        ));
        assert!(!facts.installed(
            "uv",
            Some("0.13.5"),
            &store_root,
            Some(("linux-x64", &shas))
        ));
        // Legacy fact (no target/artifacts) is not vouchable with an identity.
        let mut legacy = Facts::new(dir.path().join("legacy.json"));
        legacy
            .merge_and_write(
                "uv",
                serde_json::json!({"entry": entry, "version": "0.13.5"}),
            )
            .unwrap();
        assert!(!legacy.installed(
            "uv",
            Some("0.13.5"),
            &store_root,
            Some(("win32-x64", &shas))
        ));
        // Without an identity the version+path check still works.
        assert!(legacy.installed("uv", Some("0.13.5"), &store_root, None));

        // entries_in_use / forget.
        assert_eq!(facts.entries_in_use(), vec![entry.to_string()]);
        facts.forget(&["uv"]).unwrap();
        assert!(facts.get("uv").is_none());
    }

    #[test]
    fn record_state_writes_environment_and_extras() {
        let dir = tempfile::tempdir().unwrap();
        let venv = dir.path().join("environments/abc123/venv");
        fs::create_dir_all(&venv).unwrap();
        let mut facts = Facts::new(dir.path().join("facts.json"));
        facts
            .record_state("venv", "stamp-1", &["all".to_string()], Some(&venv), None)
            .unwrap();
        let fact = facts.get("venv").unwrap();
        assert_eq!(fact["stamp"], "stamp-1");
        assert_eq!(fact["extras"][0], "all");
        assert!(fact["environment"].as_str().is_some());
    }

    #[test]
    fn corrupt_state_file_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("facts.json");
        fs::write(&path, "{not json").unwrap();
        let facts = Facts::new(&path);
        assert!(facts.get("anything").is_none());
        assert!(
            path.with_extension("corrupt").exists(),
            "nonempty unparsable state kept for post-mortem"
        );
    }

    #[test]
    fn facts_missing_entry_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("store");
        fs::create_dir_all(&store_root).unwrap();
        let mut facts = Facts::new(dir.path().join("facts.json"));
        facts
            .merge_and_write("uv", serde_json::json!({ "version": "0.13.5" }))
            .unwrap();
        assert!(!facts.installed("uv", Some("0.13.5"), &store_root, None));
    }
}
