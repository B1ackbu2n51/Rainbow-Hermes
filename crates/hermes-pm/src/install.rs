//! Install engine (port of upstream `pm/install.py`). Ensures a package is
//! published in the byte store and recorded in facts.json, dependencies first.
//! Artifacts come from lock.json (the source of truth); the catalog in
//! [`crate::packages`] supplies layout/metadata only.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::lock::{Facts, Lockfile};
use crate::package::InstallError;
use crate::packages::{Kind, PackageMeta};
use crate::store::{self, Store};

/// Everything an install needs to know about where things live.
pub struct InstallContext {
    /// The byte store root (upstream `store_root`).
    pub store_root: PathBuf,
    /// lock.json path.
    pub lockfile_path: PathBuf,
    /// facts.json path (beside the store).
    pub facts_path: PathBuf,
    /// Target triple to install for (default: current host).
    pub target: String,
}

impl InstallContext {
    pub fn new(store_root: impl Into<PathBuf>, lockfile_path: impl Into<PathBuf>) -> Self {
        let store_root = store_root.into();
        Self {
            facts_path: store_root.join("facts.json"),
            target: store::current_target(),
            store_root,
            lockfile_path: lockfile_path.into(),
        }
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }
}

/// Ensure `name` (and its dependencies) is installed for the context's target.
pub fn ensure(name: &str, ctx: &InstallContext) -> Result<(), InstallError> {
    let mut visited = BTreeSet::new();
    ensure_inner(name, ctx, &mut visited, true)
}

/// Stage `name` (and its dependencies) for a cross target without touching
/// facts.json (upstream `stage_only`): the entry is published so a payload or
/// another machine can consume it, but no install state is recorded here.
pub fn stage(name: &str, ctx: &InstallContext) -> Result<(), InstallError> {
    let mut visited = BTreeSet::new();
    ensure_inner(name, ctx, &mut visited, false)
}

fn ensure_inner(
    name: &str,
    ctx: &InstallContext,
    visited: &mut BTreeSet<String>,
    record: bool,
) -> Result<(), InstallError> {
    if !visited.insert(name.to_string()) {
        return Err(
            InstallError::new(name, "dependency cycle").with_remedy("check the package catalog")
        );
    }

    let meta = packages_lookup(name)?;
    for dep in meta.deps {
        ensure_inner(dep, ctx, visited, record)?;
    }

    let lockfile = Lockfile::new(&ctx.lockfile_path);
    let Some(version) = lockfile.version(name).map(str::to_string) else {
        return Err(InstallError::new(name, "not pinned in lock.json")
            .with_remedy("run `hermes pm update` to pin it"));
    };

    let store = Store::new(&ctx.store_root);
    let facts = Facts::new(&ctx.facts_path);
    let entry_name = format!("{name}-{version}-{}", ctx.target);
    let shas: Vec<String> = lockfile
        .artifacts(name, &ctx.target)
        .iter()
        .filter_map(|a| a.get("sha256").and_then(|v| v.as_str()).map(str::to_string))
        .collect();

    // Idempotency: recorded and the entry still exists.
    if facts.installed(
        name,
        Some(&version),
        &ctx.store_root,
        Some((&ctx.target, &shas)),
    ) {
        return Ok(());
    }

    let entry = store.entry(&entry_name);
    if entry.is_dir()
        && verify_entry(
            meta,
            &entry,
            &ctx.target,
            ctx.target == store::current_target(),
        )?
        .is_empty()
    {
        if record {
            record_fact(
                name,
                meta,
                &version,
                &entry_name,
                &ctx.store_root,
                &ctx.facts_path,
                Some(&ctx.target),
                &shas,
            )?;
        }
        return Ok(());
    }

    // Fresh install: fetch + stage + publish.
    let _lock = store.install_lock();
    let scratch = store
        .scratch()
        .map_err(|e| InstallError::new(name, e.to_string()))?;
    let staged = scratch.path().join("staged");

    match meta.kind {
        Kind::TermuxDocker => {
            // Pin-only package: record the digest in a marker entry so the
            // install is idempotent without shipping an image locally.
            fs::create_dir_all(&staged).map_err(|e| InstallError::new(name, e.to_string()))?;
            let pin = format!("termux-docker {}\n{}\n", version, shas.join("\n"));
            fs::write(staged.join(".pin"), pin)
                .map_err(|e| InstallError::new(name, e.to_string()))?;
        }
        Kind::Venv => {
            fs::create_dir_all(&staged).map_err(|e| InstallError::new(name, e.to_string()))?;
            crate::environments::create_venv(&staged)
                .map_err(|e| InstallError::new(name, format!("venv creation failed: {e}")))?;
        }
        _ => {
            let artifacts = lockfile.artifacts(name, &ctx.target);
            if artifacts.is_empty() {
                return Err(InstallError::new(name, "no artifact pinned for target")
                    .with_remedy("run `hermes pm update`"));
            }
            let maps: Vec<BTreeMap<String, serde_json::Value>> = artifacts
                .iter()
                .filter_map(|v| {
                    v.as_object()
                        .map(|o| o.iter().map(|(k, val)| (k.clone(), val.clone())).collect())
                })
                .collect();
            let archives = store.fetch_many(&maps, scratch.path(), None).map_err(|e| {
                InstallError::new(name, e.to_string())
                    .with_remedy("check network access and the pinned mirror")
            })?;

            fs::create_dir_all(&staged).map_err(|e| InstallError::new(name, e.to_string()))?;
            for (i, archive) in archives.iter().enumerate() {
                let per = scratch.path().join(format!("extract-{i}"));
                store::extract(archive, &per).map_err(|e| {
                    InstallError::new(name, format!("cannot extract {}: {e}", archive.display()))
                })?;
                if i == 0 && archives.len() == 1 {
                    move_tree(&per, &staged).map_err(|e| InstallError::new(name, e.to_string()))?;
                } else {
                    store::merge_tree(&per, &staged).map_err(|e| {
                        InstallError::new(name, format!("merging {}: {e}", archive.display()))
                    })?;
                }
            }
        }
    }

    if meta.flatten && staged.is_dir() {
        store::flatten_single_dir(&staged).map_err(|e| InstallError::new(name, e.to_string()))?;
    }

    // Stage fixups: make the entry's binaries executable on POSIX.
    chmod_binaries(meta, &staged, &ctx.target);

    let reason = verify_entry(
        meta,
        &staged,
        &ctx.target,
        ctx.target == store::current_target(),
    )?;
    if !reason.is_empty() {
        return Err(
            InstallError::new(name, format!("verification failed: {reason}"))
                .with_remedy("the pinned artifact does not match the expected layout"),
        );
    }

    let published = store
        .publish(&staged, &entry_name)
        .map_err(|e| InstallError::new(name, e.to_string()))?;
    if record {
        record_fact(
            name,
            meta,
            &version,
            &entry_name,
            &ctx.store_root,
            &ctx.facts_path,
            Some(&ctx.target),
            &shas,
        )?;
    }

    // The published entry is what the caller asked for.
    let _ = published;
    Ok(())
}

fn packages_lookup(name: &str) -> Result<&'static PackageMeta, InstallError> {
    crate::packages::resolve(name).ok_or_else(|| {
        InstallError::new(name, "unknown package").with_remedy("see `hermes pm list`")
    })
}

/// Move every top-level item of src into dst (dst must exist).
fn move_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if target.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("collision at {}", target.display()),
            ));
        }
        fs::rename(entry.path(), target)?;
    }
    Ok(())
}

/// Best-effort +x on the entry's binaries for POSIX targets. Executability is a
/// POSIX concept; on non-Unix hosts there is nothing to do (documented seam).
fn chmod_binaries(meta: &PackageMeta, staged: &Path, target: &str) {
    if target.starts_with("win32") || !staged.is_dir() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::Permissions::from_mode(0o755);
        for (key, rel) in meta.binary_rel {
            if *key == "posix" || *key == target {
                let path = staged.join(rel);
                if path.is_file() {
                    let _ = fs::set_permissions(&path, mode.clone());
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, staged);
    }
}

/// '' when the entry is usable on `target`, else why not (upstream `verify`).
/// `run_probe` gates the version-probe step: it only makes sense for entries
/// installed for the host we are running on.
pub fn verify_entry(
    meta: &PackageMeta,
    entry: &Path,
    target: &str,
    run_probe: bool,
) -> Result<String, InstallError> {
    match meta.kind {
        Kind::TermuxDocker => Ok(String::new()),
        Kind::Venv => {
            let python = crate::environments::venv_python(entry);
            if python.is_file() {
                Ok(String::new())
            } else {
                Ok(format!("interpreter missing under {}", entry.display()))
            }
        }
        _ => {
            let Some(rel) = meta.binary_rel(target) else {
                return Ok("no binary layout for this target".to_string());
            };
            let binary = entry.join(&rel);
            if !binary.is_file() {
                return Ok(format!("{} missing under {}", rel, entry.display()));
            }
            // Probe the version when declared (best effort: a probe failure is
            // reported but does not block — some binaries need a TTY).
            if run_probe && meta.probe_version && !meta.probe_args.is_empty() {
                let args: Vec<String> = meta.probe_args.iter().map(|s| s.to_string()).collect();
                match std::process::Command::new(&binary).args(&args).output() {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        return Ok(format!(
                            "version probe failed (exit {})",
                            out.status.code().unwrap_or(-1)
                        ));
                    }
                    Err(e) => return Ok(format!("version probe could not run: {e}")),
                }
            }
            Ok(String::new())
        }
    }
}

/// Write the facts row for a published entry, with `{{store}}`-templated env.
#[allow(clippy::too_many_arguments)]
fn record_fact(
    name: &str,
    meta: &PackageMeta,
    version: &str,
    entry_name: &str,
    store_root: &Path,
    facts_path: &Path,
    target: Option<&str>,
    shas: &[String],
) -> Result<(), InstallError> {
    let mut facts = Facts::new(facts_path);
    // The env diff is computed against the entry path; templatize_env rewrites
    // store_root prefixes to {{store}} so CI-built state files can be adopted.
    let entry = store_root.join(entry_name);
    let raw: BTreeMap<String, Vec<String>> = meta.env(&entry, target.unwrap_or(""));
    let env: BTreeMap<String, serde_json::Value> = raw
        .into_iter()
        .map(|(k, v)| {
            let is_path = k == "PATH";
            (
                k,
                if is_path {
                    serde_json::json!(v)
                } else {
                    serde_json::json!(v.first().cloned().unwrap_or_default())
                },
            )
        })
        .collect();
    let digest = store::tree_digest(&entry).ok();
    facts
        .record(
            name,
            version,
            entry_name,
            env,
            store_root,
            target,
            Some(shas.to_vec()),
            digest.as_deref(),
        )
        .map_err(|e| InstallError::new(name, format!("cannot record facts: {e}")))
}

/// The composed environment for a set of installed packages (deps-first order),
/// resolved against the store root — what `hermes pm env` prints and what
/// launch uses.
pub fn compose_for(names: &[String], ctx: &InstallContext) -> BTreeMap<String, String> {
    let facts = Facts::new(&ctx.facts_path);
    let mut diffs: Vec<BTreeMap<String, serde_json::Value>> = Vec::new();
    for name in names {
        if let Some(meta) = crate::packages::resolve(name)
            && let Some(version) = Lockfile::new(&ctx.lockfile_path).version(name)
        {
            let entry_name = format!("{name}-{version}-{}", ctx.target);
            let entry = ctx.store_root.join(&entry_name);
            if entry.is_dir() || facts.installed(name, None, &ctx.store_root, None) {
                diffs.push(facts.env_for(name, &ctx.store_root));
                // Keep meta for PATH ordering even when the fact has no env.
                let _ = meta;
            }
        }
    }
    crate::package::compose_env(&diffs, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as IoWrite;

    /// Build a lock.json pinning `name` to an archive served by the mock mirror.
    fn write_lock(dir: &Path, name: &str, version: &str, url: &str, sha256: &str) -> PathBuf {
        let doc = serde_json::json!({
            "schema": 1,
            "packages": {
                name: {
                    "version": version,
                    "artifacts": {
                        "win32-x64": { "url": url, "sha256": sha256 },
                        "linux-x64": { "url": url, "sha256": sha256 }
                    }
                }
            }
        });
        let path = dir.join("lock.json");
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        path
    }

    /// A zip archive with a single file at `inner_rel`.
    fn make_zip(_dir: &Path, inner_rel: &str, content: &[u8]) -> Vec<u8> {
        let mut builder = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        builder.start_file(inner_rel, options).unwrap();
        IoWrite::write_all(&mut builder, content).unwrap();
        builder.finish().unwrap().into_inner()
    }

    #[test]
    fn ensure_installs_binary_from_mock_mirror() {
        let dir = tempfile::tempdir().unwrap();
        // 'gh' expects bin/gh on posix; the archive's lone top-level dir is
        // flattened away by the catalog metadata.
        let body = make_zip(dir.path(), "gh_1/bin/gh", b"#!/bin/sh\necho gh\n");
        let mirror = crate::testmirror::MockMirror::start(body.clone());
        let sha = store::sha256_hex(&body);

        let lockfile = write_lock(dir.path(), "gh", "9.9.9-test", &mirror.url(), &sha);
        // Target linux-x64 explicitly so the test is host-independent (the
        // version probe only runs for the current host's target).
        let ctx = InstallContext::new(dir.path().join("store"), &lockfile).with_target("linux-x64");
        ensure("gh", &ctx).unwrap();

        let entry = ctx.store_root.join("gh-9.9.9-test-linux-x64");
        assert!(
            entry.join("bin/gh").is_file(),
            "flattened layout published: {}",
            entry.display()
        );
        // Facts recorded with the templated env ({{store}} path prefix).
        let facts_text = fs::read_to_string(&ctx.facts_path).unwrap();
        assert!(
            facts_text.contains("{{store}}"),
            "env is store-templated:\n{facts_text}"
        );
    }

    #[test]
    fn ensure_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let body = make_zip(dir.path(), "gh_1/bin/gh", b"#!/bin/sh\necho gh\n");
        let mirror = crate::testmirror::MockMirror::start(body.clone());
        let sha = store::sha256_hex(&body);
        let lockfile = write_lock(dir.path(), "gh", "9.9.9-test", &mirror.url(), &sha);
        let ctx = InstallContext::new(dir.path().join("store"), &lockfile).with_target("linux-x64");

        ensure("gh", &ctx).unwrap();
        let requests_before = mirror.requests.load(std::sync::atomic::Ordering::SeqCst);
        ensure("gh", &ctx).unwrap(); // second run: no downloads at all
        assert_eq!(
            mirror.requests.load(std::sync::atomic::Ordering::SeqCst),
            requests_before,
            "idempotent install must not re-download"
        );
    }

    #[test]
    fn unknown_package_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile = write_lock(
            dir.path(),
            "gh",
            "1.0",
            "https://example.com/x.zip",
            &"a".repeat(64),
        );
        let ctx = InstallContext::new(dir.path().join("store"), &lockfile);
        let err = ensure("no-such-package", &ctx).unwrap_err();
        assert!(err.cause.contains("unknown package"));
    }

    #[test]
    fn unpinned_package_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile = write_lock(
            dir.path(),
            "gh",
            "1.0",
            "https://example.com/x.zip",
            &"a".repeat(64),
        );
        let ctx = InstallContext::new(dir.path().join("store"), &lockfile);
        // 'uv' is in the catalog but not pinned in this lockfile.
        let err = ensure("uv", &ctx).unwrap_err();
        assert!(err.cause.contains("not pinned"));
    }

    #[test]
    fn deps_install_first() {
        let dir = tempfile::tempdir().unwrap();
        // npm depends on node: pin both, serve the same archive for each.
        let body_node = make_zip(dir.path(), "node_1/bin/node", b"#!/bin/sh\necho node\n");
        let mirror_node = crate::testmirror::MockMirror::start(body_node.clone());
        let sha_node = store::sha256_hex(&body_node);
        let body_npm = make_zip(dir.path(), "bin/npm", b"#!/bin/sh\necho npm\n");
        let mirror_npm = crate::testmirror::MockMirror::start(body_npm.clone());
        let sha_npm = store::sha256_hex(&body_npm);

        let doc = serde_json::json!({
            "schema": 1,
            "packages": {
                "node": { "version": "26.0.0-test", "artifacts": { "linux-x64": { "url": mirror_node.url(), "sha256": sha_node } } },
                "npm": { "version": "12.0.0-test", "artifacts": { "linux-x64": { "url": mirror_npm.url(), "sha256": sha_npm } } }
            }
        });
        let lockfile = dir.path().join("lock.json");
        fs::write(&lockfile, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

        let ctx = InstallContext::new(dir.path().join("store"), &lockfile).with_target("linux-x64");
        ensure("npm", &ctx).unwrap();
        assert!(
            ctx.store_root
                .join("node-26.0.0-test-linux-x64/bin/node")
                .is_file(),
            "dependency installed first"
        );
        assert!(
            ctx.store_root
                .join("npm-12.0.0-test-linux-x64/bin/npm")
                .is_file()
        );
    }
}
