//! High-level PM client (port of upstream `pm/client.py`): the surface other
//! Hermes components call — ensure packages, stage tool trees into an isolated
//! runtime dir, prune caches. The fork keeps this synchronous and local; no
//! worker process is needed because installs run in-process.

use std::fs;
use std::path::{Path, PathBuf};

use crate::install::{InstallContext, ensure};
use crate::package::InstallError;

/// Ensure `name` is installed and return its published store entry path.
pub fn ensure_entry(name: &str, ctx: &InstallContext) -> Result<PathBuf, InstallError> {
    crate::packages::resolve(name).ok_or_else(|| InstallError::new(name, "unknown package"))?;
    let lockfile = crate::lock::Lockfile::new(&ctx.lockfile_path);
    let Some(version) = lockfile.version(name).map(str::to_string) else {
        return Err(InstallError::new(name, "not pinned in lock.json"));
    };
    ensure(name, ctx)?;
    Ok(ctx
        .store_root
        .join(format!("{name}-{version}-{}", ctx.target)))
}

/// Copy a tree (files only, preserving relative layout).
fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    for entry in walkdir::WalkDir::new(src)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(src)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let target = dst.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(path, &target)?;
    }
    Ok(())
}

/// Ensure every name is installed and stage its entry into `out` (upstream
/// `prepare_tools`). Returns the staged root.
pub fn prepare_tools(
    names: &[String],
    out: &Path,
    ctx: &InstallContext,
) -> Result<PathBuf, InstallError> {
    fs::create_dir_all(out).map_err(|e| InstallError::new("<tools>", e.to_string()))?;
    for name in names {
        let entry = ensure_entry(name, ctx)?;
        if !entry.is_dir() {
            return Err(InstallError::new(
                name,
                format!("published entry missing: {}", entry.display()),
            ));
        }
        let target = out.join(entry.file_name().unwrap_or_default());
        copy_tree(&entry, &target).map_err(|e| InstallError::new(name, e.to_string()))?;
    }
    Ok(out.to_path_buf())
}

/// Stage already-published entries from `source_store` into `out` without any
/// network access (upstream `stage_tools`). Fails when an entry is absent.
pub fn stage_tools(
    names: &[String],
    source_store: &Path,
    out: &Path,
    ctx: &InstallContext,
) -> Result<PathBuf, InstallError> {
    fs::create_dir_all(out).map_err(|e| InstallError::new("<tools>", e.to_string()))?;
    let lockfile = crate::lock::Lockfile::new(&ctx.lockfile_path);
    for name in names {
        let Some(version) = lockfile.version(name).map(str::to_string) else {
            return Err(InstallError::new(name, "not pinned in lock.json"));
        };
        let entry_name = format!("{name}-{version}-{}", ctx.target);
        let entry = source_store.join(&entry_name);
        if !entry.is_dir() {
            return Err(InstallError::new(
                name,
                format!("entry not staged in source store: {}", entry.display()),
            )
            .with_remedy("run `hermes pm install` first"));
        }
        copy_tree(&entry, &out.join(&entry_name))
            .map_err(|e| InstallError::new(name, e.to_string()))?;
    }
    Ok(out.to_path_buf())
}

/// Prune the download cache: expired partials always; unreferenced `fetch-*`
/// archives only in CI mode (upstream `prune_cache`). Returns removed count.
pub fn prune_cache(cache_root: &Path, ci: bool) -> u64 {
    let mut removed = crate::store::collect_expired_partials(
        &crate::paths::partials_root(),
        std::time::SystemTime::now(),
    );

    if !cache_root.is_dir() {
        return removed;
    }
    // Facts reference entries by name, not fetch keys — in CI mode drop every
    // fetch-* archive whose key no facts row pins.
    let referenced: std::collections::BTreeSet<String> =
        crate::lock::Facts::new(cache_root.join("facts.json"))
            .entries_in_use()
            .into_iter()
            .collect();
    if let Ok(entries) = fs::read_dir(cache_root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if ci && name.starts_with("fetch-") && !referenced.contains(&name) {
                removed += match fs::remove_dir_all(entry.path()) {
                    Ok(()) => 1,
                    Err(_) => 0,
                };
            }
        }
    }
    removed
}

/// Result of a store sweep (upstream `_gc_store` return + partials count).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcReport {
    /// Store entries removed.
    pub removed: u64,
    /// Live store entries kept (referenced by facts).
    pub kept: u64,
    /// Expired partial files removed from the managed partials area.
    pub partials_removed: u64,
}

/// The sweep core behind `pm gc` (port of upstream `_gc_store`). Removes every
/// store entry nothing references: fetch-<sha> download-cache dirs (the raw
/// archives — needed only at install time), orphaned package versions from an
/// older lock, and expired partials. Keeps live package entries (recorded in
/// facts) and dot-dirs that are not `.staging-*` scratch leftovers of a killed
/// installer. Retired defaults' facts are dropped first so their entries become
/// reclaimable. Prints one `removing <name>` line per removed entry, like upstream.
pub fn gc(
    store: &crate::store::Store,
    facts: &mut crate::lock::Facts,
    partials_dir: &Path,
) -> GcReport {
    if !store.root.is_dir() && !partials_dir.is_dir() {
        return GcReport {
            removed: 0,
            kept: 0,
            partials_removed: 0,
        };
    }
    let mut removed = 0u64;
    let _lock = store.install_lock();

    // Retired defaults (renamed packages) no longer count as in use.
    let retired: Vec<&str> = crate::defaults::RETIRED_DEFAULTS
        .iter()
        .map(|(old, _)| *old)
        .collect();
    if !retired.is_empty() {
        let _ = facts.forget(&retired);
        let _ = facts.reload();
    }

    let keep: std::collections::BTreeSet<String> = facts.entries_in_use().into_iter().collect();
    let partials_removed =
        crate::store::collect_expired_partials(partials_dir, std::time::SystemTime::now());

    if !store.root.is_dir() {
        return GcReport {
            removed: 0,
            kept: 0,
            partials_removed,
        };
    }
    let mut items: Vec<fs::DirEntry> = fs::read_dir(&store.root)
        .map(|d| d.flatten().collect())
        .unwrap_or_default();
    items.sort_by_key(|e| e.file_name());
    for item in items {
        if !item.path().is_dir() {
            continue;
        }
        let name = item.file_name().to_string_lossy().into_owned();
        // Scratch dirs are created and removed under this same lock, so any that
        // remain belong to a killed installer. Other dot-dirs stay: .previous-*
        // is the restore point the next install of that entry consumes.
        if name.starts_with('.') && !name.starts_with(".staging-") {
            continue;
        }
        if keep.contains(&name) {
            continue;
        }
        println!("removing {name}");
        if let Ok(()) = fs::remove_dir_all(item.path()) {
            removed += 1
        }
    }
    GcReport {
        removed,
        kept: keep.len() as u64,
        partials_removed: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_with_lock(dir: &Path) -> (InstallContext, std::path::PathBuf) {
        let body = crate::store::sha256_hex(b"payload");
        let doc = serde_json::json!({
            "schema": 1,
            "packages": {
                "gh": { "version": "9.0", "artifacts": { "linux-x64": { "url": "https://example.com/gh.zip", "sha256": body } } }
            }
        });
        let lockfile = dir.join("lock.json");
        fs::write(&lockfile, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        (
            InstallContext::new(dir.join("store"), &lockfile).with_target("linux-x64"),
            lockfile,
        )
    }

    #[test]
    fn stage_tools_requires_published_entries() {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, _) = ctx_with_lock(dir.path());
        // Nothing published yet → honest failure.
        let err = stage_tools(
            &["gh".to_string()],
            &ctx.store_root,
            &dir.path().join("out"),
            &ctx,
        )
        .unwrap_err();
        assert!(err.cause.contains("not staged"));

        // Publish a fake entry → staging copies it.
        let entry = ctx.store_root.join("gh-9.0-linux-x64");
        fs::create_dir_all(entry.join("bin")).unwrap();
        fs::write(entry.join("bin/gh"), b"tool").unwrap();
        let out = stage_tools(
            &["gh".to_string()],
            &ctx.store_root,
            &dir.path().join("out"),
            &ctx,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(out.join("gh-9.0-linux-x64/bin/gh")).unwrap(),
            "tool"
        );
    }

    #[test]
    fn prune_cache_drops_unreferenced_fetches_in_ci_mode() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("store");
        fs::create_dir_all(cache.join("fetch-aaa")).unwrap();
        fs::write(cache.join("fetch-aaa/blob"), b"x").unwrap();
        // A facts row referencing a different entry keeps only that one.
        let mut facts = crate::lock::Facts::new(cache.join("facts.json"));
        facts
            .record(
                "gh",
                "9.0",
                "gh-9.0-linux-x64",
                std::collections::BTreeMap::new(),
                &cache,
                Some("linux-x64"),
                None,
                None,
            )
            .unwrap();

        assert_eq!(prune_cache(&cache, true), 1);
        assert!(!cache.join("fetch-aaa").exists());
    }

    #[test]
    fn gc_removes_unreferenced_entries_and_keeps_live_ones() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("store");
        let partials = dir.path().join("partials");
        fs::create_dir_all(&store_root).unwrap();

        // Dry run first: nothing to remove, nothing removed.
        let store = crate::store::Store::new(&store_root);
        let mut facts = crate::lock::Facts::new(store_root.join("facts.json"));
        assert_eq!(
            gc(&store, &mut facts, &partials),
            GcReport {
                removed: 0,
                kept: 0,
                partials_removed: 0
            }
        );

        // Live entry (referenced by a fact) + orphaned version + dead fetch cache.
        fs::create_dir_all(store_root.join("gh-9.0-linux-x64/bin")).unwrap();
        fs::write(store_root.join("gh-9.0-linux-x64/bin/gh"), b"tool").unwrap();
        fs::create_dir_all(store_root.join("gh-8.0-linux-x64")).unwrap(); // older lock, unreferenced
        fs::create_dir_all(store_root.join("fetch-deadbeef")).unwrap();
        fs::write(store_root.join("fetch-deadbeef/blob"), b"x").unwrap();
        // Dot-dirs: .previous-* is a restore point (kept), .staging-* is scratch (removed).
        fs::create_dir_all(store_root.join(".previous-gh-9.0-linux-x64")).unwrap();
        fs::create_dir_all(store_root.join(".staging-killed")).unwrap();
        // Loose files are never touched.
        fs::write(store_root.join("notes.txt"), b"keep me").unwrap();

        let mut facts = crate::lock::Facts::new(store_root.join("facts.json"));
        facts
            .record(
                "gh",
                "9.0",
                "gh-9.0-linux-x64",
                std::collections::BTreeMap::new(),
                &store_root,
                Some("linux-x64"),
                None,
                None,
            )
            .unwrap();

        let report = gc(&store, &mut facts, &partials);
        assert_eq!(
            report.removed, 3,
            "orphan version + fetch cache + staging scratch"
        );
        assert_eq!(report.kept, 1, "the live entry is kept");
        assert!(
            store_root.join("gh-9.0-linux-x64/bin/gh").is_file(),
            "live entry survives"
        );
        assert!(!store_root.join("gh-8.0-linux-x64").exists());
        assert!(!store_root.join("fetch-deadbeef").exists());
        assert!(!store_root.join(".staging-killed").exists());
        assert!(
            store_root.join(".previous-gh-9.0-linux-x64").is_dir(),
            "restore point stays"
        );
        assert!(store_root.join("notes.txt").is_file(), "loose files stay");

        // Second sweep is a no-op (idempotent).
        let report = gc(&store, &mut facts, &partials);
        assert_eq!(report.removed, 0);
        assert_eq!(report.kept, 1);
    }
}
