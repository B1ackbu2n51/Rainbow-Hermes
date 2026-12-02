//! Native Rust implementations of core built-in Hermes plugins (A-15g):
//! - [`disk_cleanup`]: Fail-closed ephemeral file tracker and cleaner
//! - [`security_guidance`]: Static security advisory scanner aligned with upstream `patterns.py`

pub mod disk_cleanup {
    use std::fs;
    use std::path::{Component, Path, PathBuf};

    use serde::{Deserialize, Serialize};

    /// Valid cleanup categories recognized by the tracker.
    pub const ALLOWED_CATEGORIES: &[&str] = &[
        "temp",
        "test",
        "research",
        "download",
        "chrome-profile",
        "cron-output",
        "other",
    ];

    /// Categories automatically removed during `quick()` cleanup.
    const AUTO_CLEAN_CATEGORIES: &[&str] = &["temp", "test"];

    /// Protected directory names that may NEVER be cleaned.
    const FORBIDDEN_DIRS: &[&str] = &["logs", "profiles", "skills", "plugins"];

    /// Protected file names (case-insensitive) that may NEVER be cleaned.
    const FORBIDDEN_FILENAMES: &[&str] = &[
        "soul.md",
        "agents.md",
        "memory.md",
        "user.md",
        ".env",
        "tracked.json",
    ];

    /// Protected file extensions (case-insensitive) that may NEVER be cleaned.
    const FORBIDDEN_EXTENSIONS: &[&str] = &[
        ".db",
        ".db-wal",
        ".db-shm",
        ".sqlite",
        ".sqlite3",
        ".vault",
    ];

    /// One tracked ephemeral path entry stored in `<hermes_home>/disk-cleanup/tracked.json`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct TrackedEntry {
        pub path: PathBuf,
        pub category: String,
    }

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct StoreDocument {
        #[serde(default)]
        entries: Vec<TrackedEntry>,
    }

    /// Fail-closed containment check for cleanup targets.
    ///
    /// Allows ONLY paths strictly inside:
    /// - `<hermes_home>/disk-cleanup/`
    /// - `<hermes_home>/tmp/`
    /// - `<hermes_home>/scratch/`
    /// - `<os_temp_dir>/hermes-*`
    ///
    /// Explicitly rejects `..`, symlinks, protected files (`.db`, `.db-wal`, `.db-shm`,
    /// `.sqlite`, `.vault`, `.env`, `SOUL.md`, `AGENTS.md`, `MEMORY.md`, `USER.md`, `tracked.json`),
    /// and protected directories (`logs/`, `profiles/`, `skills/`, `plugins/`).
    pub fn is_safe_cleanup_path(path: &Path, hermes_home: &Path) -> bool {
        if path.as_os_str().is_empty() || hermes_home.as_os_str().is_empty() {
            return false;
        }

        // Reject any `..` traversal component or NUL byte anywhere in the path.
        let raw_str = path.to_string_lossy();
        if raw_str.contains('\0') {
            return false;
        }
        for comp in path.components() {
            if matches!(comp, Component::ParentDir) {
                return false;
            }
        }

        // Reject forbidden directory segments anywhere in the relative/full path.
        let lower_components: Vec<String> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
                _ => None,
            })
            .collect();

        if lower_components.is_empty() {
            return false;
        }

        // Check every component for forbidden files/extensions, and check path segments
        // relative to the allowed root (plus globally for protected names).
        if let Some(last) = lower_components.last()
            && is_forbidden_filename(last)
        {
            return false;
        }
        for seg in &lower_components {
            if is_forbidden_filename(seg) {
                return false;
            }
        }

        // Check allowed roots.
        let allowed_home_roots = [
            hermes_home.join("disk-cleanup"),
            hermes_home.join("tmp"),
            hermes_home.join("scratch"),
        ];

        let matched_root: Option<PathBuf> = allowed_home_roots
            .iter()
            .find(|root| is_strictly_inside(path, root))
            .cloned()
            .or_else(|| {
                let os_tmp = std::env::temp_dir();
                find_hermes_temp_root(path, &os_tmp)
            });

        let Some(root) = matched_root else {
            return false;
        };

        // Check relative path inside root for forbidden directory names (`logs/`, `profiles/`, `skills/`, `plugins/`).
        let rel = match path.strip_prefix(&root) {
            Ok(r) => r,
            Err(_) => return false,
        };
        if rel.as_os_str().is_empty() {
            return false;
        }
        for comp in rel.components() {
            if let Component::Normal(os) = comp {
                let s = os.to_string_lossy().to_ascii_lowercase();
                if FORBIDDEN_DIRS.contains(&s.as_str()) || is_forbidden_filename(&s) {
                    return false;
                }
            }
        }

        // Symlink check: reject if target or any existing ancestor inside `root` is a symlink.
        let mut cursor = root.clone();
        if is_symlink_path(&cursor) {
            return false;
        }
        for comp in rel.components() {
            cursor.push(comp);
            if is_symlink_path(&cursor) {
                return false;
            }
        }

        // Canonical containment verification when both root and target (or its nearest existing ancestor) exist.
        if let Ok(canon_root) = fs::canonicalize(&root) {
            let mut existing = path.to_path_buf();
            while !existing.exists() {
                let Some(parent) = existing.parent() else {
                    break;
                };
                existing = parent.to_path_buf();
            }
            if existing.exists()
                && let Ok(canon_existing) = fs::canonicalize(&existing)
                && !canon_existing.starts_with(&canon_root)
            {
                return false;
            }
        }

        true
    }

    fn is_forbidden_filename(lower_name: &str) -> bool {
        if FORBIDDEN_FILENAMES.contains(&lower_name) {
            return true;
        }
        if lower_name.starts_with(".env.") {
            return true;
        }
        FORBIDDEN_EXTENSIONS
            .iter()
            .any(|ext| lower_name.ends_with(ext))
    }

    fn is_symlink_path(path: &Path) -> bool {
        fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }

    fn is_strictly_inside(path: &Path, root: &Path) -> bool {
        match path.strip_prefix(root) {
            Ok(rel) => !rel.as_os_str().is_empty(),
            Err(_) => {
                // Also support case-folded comparison on Windows when paths match by canonical root.
                if let (Ok(cr), Ok(cp)) = (fs::canonicalize(root), fs::canonicalize(path)) {
                    cp.strip_prefix(&cr)
                        .is_ok_and(|rel| !rel.as_os_str().is_empty())
                } else {
                    false
                }
            }
        }
    }

    fn find_hermes_temp_root(path: &Path, os_tmp: &Path) -> Option<PathBuf> {
        let rel = path.strip_prefix(os_tmp).ok().or_else(|| {
            let canon_tmp = fs::canonicalize(os_tmp).ok()?;
            let canon_path = fs::canonicalize(path).ok()?;
            if canon_path.starts_with(&canon_tmp) {
                // Compute using canonical paths when aliases (e.g. /var -> /private/var) differ.
                let mut comps = canon_path.strip_prefix(&canon_tmp).ok()?.components();
                if let Some(Component::Normal(first)) = comps.next() {
                    let first_str = first.to_string_lossy().to_ascii_lowercase();
                    if first_str.starts_with("hermes-") && comps.next().is_some() {
                        return Some(Path::new(""));
                    }
                }
            }
            None
        });

        // Standard lexical match first:
        if let Ok(rel_lex) = path.strip_prefix(os_tmp) {
            let mut comps = rel_lex.components();
            if let Some(Component::Normal(first)) = comps.next() {
                let first_lower = first.to_string_lossy().to_ascii_lowercase();
                if first_lower.starts_with("hermes-") && comps.next().is_some() {
                    return Some(os_tmp.join(first));
                }
            }
            return None;
        }

        // Canonical fallback (macOS /var -> /private/var, Windows 8.3 short paths):
        if rel.is_some()
            && let (Ok(canon_tmp), Ok(canon_path)) = (fs::canonicalize(os_tmp), fs::canonicalize(path))
            && let Ok(rel_canon) = canon_path.strip_prefix(&canon_tmp)
            && let Some(Component::Normal(first)) = rel_canon.components().next()
        {
            let first_lower = first.to_string_lossy().to_ascii_lowercase();
            if first_lower.starts_with("hermes-") {
                return Some(canon_tmp.join(first));
            }
        }
        None
    }

    /// Heuristically guess a cleanup category for a path.
    pub fn guess_category(path: &Path) -> Option<&'static str> {
        let lower = path.to_string_lossy().to_ascii_lowercase().replace('\\', "/");
        if lower.contains("chrome-profile")
            || lower.contains("chromium-profile")
            || lower.contains("browser-profile")
            || lower.contains("user-data-dir")
        {
            return Some("chrome-profile");
        }
        if lower.contains("cron-output")
            || lower.contains("cron_output")
            || lower.contains("/cron/")
            || lower.ends_with(".cron.log")
        {
            return Some("cron-output");
        }
        if lower.contains("download")
            || lower.ends_with(".part")
            || lower.ends_with(".crdownload")
        {
            return Some("download");
        }
        if lower.contains("research")
            || lower.contains("scrape")
            || lower.contains("corpus")
            || lower.contains("crawl")
        {
            return Some("research");
        }
        if lower.contains("/test")
            || lower.contains("test-")
            || lower.contains("test_")
            || lower.contains("_test")
            || lower.contains("-test")
            || lower.contains("fixture")
            || lower.contains("pytest")
        {
            return Some("test");
        }
        if lower.contains("/tmp/")
            || lower.contains("/temp/")
            || lower.contains("/scratch/")
            || lower.ends_with(".tmp")
            || lower.ends_with(".temp")
            || lower.ends_with(".bak")
            || lower.contains("temp-")
            || lower.contains("tmp-")
        {
            return Some("temp");
        }
        None
    }

    /// Maximum recursion depth for directory size calculation and empty-dir pruning.
    const MAX_DEPTH: usize = 32;

    fn path_size_bytes(path: &Path) -> u64 {
        path_size_bytes_bounded(path, 0)
    }

    fn path_size_bytes_bounded(path: &Path, depth: usize) -> u64 {
        if depth > MAX_DEPTH {
            return 0;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            return 0;
        };
        if meta.file_type().is_symlink() {
            return 0;
        }
        if meta.is_file() {
            return meta.len();
        }
        if meta.is_dir() {
            if depth >= MAX_DEPTH {
                return 0;
            }
            let Ok(rd) = fs::read_dir(path) else {
                return 0;
            };
            let mut total = 0u64;
            for entry in rd.flatten() {
                let child = entry.path();
                let Ok(child_meta) = fs::symlink_metadata(&child) else {
                    continue;
                };
                if child_meta.file_type().is_symlink() {
                    continue;
                }
                total = total.saturating_add(path_size_bytes_bounded(&child, depth + 1));
            }
            return total;
        }
        0
    }

    fn remove_safe_path(path: &Path, hermes_home: &Path) -> Result<u64, String> {
        if !is_safe_cleanup_path(path, hermes_home) {
            return Err(format!("refused unsafe path: {}", path.display()));
        }
        if !path.exists() {
            return Ok(0);
        }
        let bytes = path_size_bytes(path);
        let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink: {}", path.display()));
        }
        if meta.is_dir() {
            fs::remove_dir_all(path).map_err(|e| e.to_string())?;
        } else {
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
        Ok(bytes)
    }

    fn prune_empty_subdirs(root: &Path, hermes_home: &Path) -> usize {
        prune_empty_subdirs_bounded(root, hermes_home, 0)
    }

    fn prune_empty_subdirs_bounded(root: &Path, hermes_home: &Path, depth: usize) -> usize {
        if depth >= MAX_DEPTH {
            return 0;
        }
        let Ok(root_meta) = fs::symlink_metadata(root) else {
            return 0;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return 0;
        }
        let Ok(rd) = fs::read_dir(root) else {
            return 0;
        };
        let mut removed = 0;
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if is_safe_cleanup_path(&p, hermes_home) {
                removed += prune_empty_subdirs_bounded(&p, hermes_home, depth + 1);
                if fs::read_dir(&p).is_ok_and(|mut it| it.next().is_none())
                    && fs::remove_dir(&p).is_ok()
                {
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Persistent store of tracked ephemeral paths at `<hermes_home>/disk-cleanup/tracked.json`.
    #[derive(Debug, Clone)]
    pub struct DiskCleanupStore {
        hermes_home: PathBuf,
        store_path: PathBuf,
        entries: Vec<TrackedEntry>,
    }

    impl DiskCleanupStore {
        /// Load the store from `<hermes_home>/disk-cleanup/tracked.json` (empty if absent).
        pub fn load(hermes_home: &Path) -> Self {
            let store_path = hermes_home.join("disk-cleanup").join("tracked.json");
            let entries = fs::read_to_string(&store_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<StoreDocument>(&raw).ok())
                .map(|doc| doc.entries)
                .unwrap_or_default();
            Self {
                hermes_home: hermes_home.to_path_buf(),
                store_path,
                entries,
            }
        }

        /// Persist tracked entries to `<hermes_home>/disk-cleanup/tracked.json`.
        pub fn save(&self) -> std::io::Result<()> {
            if let Some(parent) = self.store_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let doc = StoreDocument {
                entries: self.entries.clone(),
            };
            let json = serde_json::to_string_pretty(&doc)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            fs::write(&self.store_path, json)
        }

        /// Return the backing JSON store path.
        pub fn store_path(&self) -> &Path {
            &self.store_path
        }

        /// Inspect all currently tracked entries.
        pub fn entries(&self) -> &[TrackedEntry] {
            &self.entries
        }

        /// Track a path under a validated category. Fails closed if the path is unsafe
        /// or the category is not in [`ALLOWED_CATEGORIES`].
        pub fn track(&mut self, path: &Path, category: &str) -> Result<(), String> {
            let cat = category.trim().to_ascii_lowercase();
            if !ALLOWED_CATEGORIES.contains(&cat.as_str()) {
                return Err(format!(
                    "invalid category '{category}'; allowed: {}",
                    ALLOWED_CATEGORIES.join(", ")
                ));
            }
            if !is_safe_cleanup_path(path, &self.hermes_home) {
                return Err(format!(
                    "refused to track unsafe cleanup path: {}",
                    path.display()
                ));
            }
            if let Some(existing) = self.entries.iter_mut().find(|e| e.path == path) {
                existing.category = cat;
            } else {
                self.entries.push(TrackedEntry {
                    path: path.to_path_buf(),
                    category: cat,
                });
            }
            self.save().map_err(|e| format!("failed to persist store: {e}"))
        }

        /// Stop tracking `path`. Returns `true` if an entry was removed.
        pub fn forget(&mut self, path: &Path) -> bool {
            let before = self.entries.len();
            self.entries.retain(|e| e.path != path);
            let removed = self.entries.len() < before;
            if removed {
                let _ = self.save();
            }
            removed
        }

        /// Human-readable status summary of all tracked paths.
        pub fn status(&self) -> String {
            if self.entries.is_empty() {
                return "disk-cleanup: no tracked paths.".to_string();
            }
            let mut total_bytes = 0u64;
            let mut lines = vec![format!(
                "disk-cleanup: {} tracked item(s):",
                self.entries.len()
            )];
            for entry in &self.entries {
                let exists = entry.path.exists();
                let size = if exists {
                    path_size_bytes(&entry.path)
                } else {
                    0
                };
                total_bytes = total_bytes.saturating_add(size);
                let state = if exists { "present" } else { "missing" };
                lines.push(format!(
                    "- [{}] {} ({} bytes, {})",
                    entry.category,
                    entry.path.display(),
                    size,
                    state
                ));
            }
            lines.push(format!("total: {total_bytes} bytes"));
            lines.join("\n")
        }

        /// Preview what `quick()` would delete without removing any files.
        pub fn dry_run(&self) -> String {
            let mut auto_items = Vec::new();
            let mut prompt_items = Vec::new();
            let mut reclaimable = 0u64;

            for entry in &self.entries {
                if !entry.path.exists() || !is_safe_cleanup_path(&entry.path, &self.hermes_home) {
                    continue;
                }
                let size = path_size_bytes(&entry.path);
                if AUTO_CLEAN_CATEGORIES.contains(&entry.category.as_str()) {
                    reclaimable = reclaimable.saturating_add(size);
                    auto_items.push(format!(
                        "- [auto:{}] {} ({} bytes)",
                        entry.category,
                        entry.path.display(),
                        size
                    ));
                } else {
                    prompt_items.push(format!(
                        "- [prompt:{}] {} ({} bytes)",
                        entry.category,
                        entry.path.display(),
                        size
                    ));
                }
            }

            let mut out = vec![format!(
                "disk-cleanup dry-run: {} auto-cleanable ({} bytes), {} prompt-required.",
                auto_items.len(),
                reclaimable,
                prompt_items.len()
            )];
            out.extend(auto_items);
            out.extend(prompt_items);
            out.join("\n")
        }

        /// Delete safe auto-clean entries (`temp`, `test`) and prune empty safe directories.
        pub fn quick(&mut self) -> String {
            let mut removed_count = 0usize;
            let mut freed_bytes = 0u64;
            let mut skipped_unsafe = 0usize;
            let mut remaining = Vec::with_capacity(self.entries.len());

            for entry in self.entries.drain(..) {
                if AUTO_CLEAN_CATEGORIES.contains(&entry.category.as_str()) {
                    if !is_safe_cleanup_path(&entry.path, &self.hermes_home) {
                        skipped_unsafe += 1;
                        remaining.push(entry);
                        continue;
                    }
                    if !entry.path.exists() {
                        continue;
                    }
                    match remove_safe_path(&entry.path, &self.hermes_home) {
                        Ok(bytes) => {
                            removed_count += 1;
                            freed_bytes = freed_bytes.saturating_add(bytes);
                        }
                        Err(_) => {
                            skipped_unsafe += 1;
                            remaining.push(entry);
                        }
                    }
                } else {
                    remaining.push(entry);
                }
            }
            self.entries = remaining;

            let mut empty_dirs_removed = 0usize;
            for subdir in ["tmp", "scratch", "disk-cleanup"] {
                let root = self.hermes_home.join(subdir);
                if !is_symlink_path(&root) && root.is_dir() {
                    empty_dirs_removed += prune_empty_subdirs(&root, &self.hermes_home);
                }
            }
            let _ = self.save();

            format!(
                "disk-cleanup quick: removed {removed_count} item(s), pruned {empty_dirs_removed} empty dir(s), freed {freed_bytes} bytes (skipped unsafe: {skipped_unsafe})."
            )
        }

        /// Run `quick()` and report remaining prompt-required items for manual review.
        pub fn deep(&mut self) -> String {
            let quick_report = self.quick();
            let mut prompt_lines = Vec::new();
            for entry in &self.entries {
                if !AUTO_CLEAN_CATEGORIES.contains(&entry.category.as_str()) {
                    let size = if entry.path.exists() {
                        path_size_bytes(&entry.path)
                    } else {
                        0
                    };
                    prompt_lines.push(format!(
                        "- [prompt-required:{}] {} ({} bytes)",
                        entry.category,
                        entry.path.display(),
                        size
                    ));
                }
            }
            if prompt_lines.is_empty() {
                format!("{quick_report}\ndisk-cleanup deep: no prompt-required items remaining.")
            } else {
                format!(
                    "{quick_report}\ndisk-cleanup deep: {} prompt-required item(s) awaiting confirmation:\n{}",
                    prompt_lines.len(),
                    prompt_lines.join("\n")
                )
            }
        }
    }

    /// Execute a `/disk-cleanup` slash command (`status`, `dry-run`, `quick`, `deep`, `track`, `forget`).
    pub fn execute_slash_command(args: &[&str], hermes_home: &Path) -> String {
        let mut store = DiskCleanupStore::load(hermes_home);
        let sub = args.first().copied().unwrap_or("status");
        match sub {
            "status" => store.status(),
            "dry-run" | "dry_run" | "preview" => store.dry_run(),
            "quick" => store.quick(),
            "deep" => store.deep(),
            "track" => {
                let Some(raw_path) = args.get(1) else {
                    return "usage: /disk-cleanup track <path> [category]".to_string();
                };
                let p = Path::new(raw_path);
                let cat = args
                    .get(2)
                    .copied()
                    .or_else(|| guess_category(p))
                    .unwrap_or("other");
                match store.track(p, cat) {
                    Ok(()) => format!("tracked {} as [{cat}]", p.display()),
                    Err(err) => format!("error: {err}"),
                }
            }
            "forget" => {
                let Some(raw_path) = args.get(1) else {
                    return "usage: /disk-cleanup forget <path>".to_string();
                };
                let p = Path::new(raw_path);
                if store.forget(p) {
                    format!("forgot {}", p.display())
                } else {
                    format!("not tracked: {}", p.display())
                }
            }
            other => format!(
                "unknown disk-cleanup subcommand '{other}'. Available: status, dry-run, quick, deep, track, forget"
            ),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        struct CleanupDir(PathBuf);
        impl Drop for CleanupDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn recursive_walkers_enforce_max_depth_cap() {
            let full_id = uuid::Uuid::new_v4().simple().to_string();
            let home = std::env::temp_dir().join(format!("np_{}", &full_id[..8]));
            let tmp = home.join("tmp");
            fs::create_dir_all(&tmp).unwrap();
            let _cleanup = CleanupDir(home.clone());

            // Shallow file at depth 1 (counted) vs deep file beyond MAX_DEPTH=32 (skipped).
            fs::write(tmp.join("shallow.bin"), b"1234567").unwrap();
            let mut deep_file_dir = tmp.clone();
            for _ in 0..(MAX_DEPTH + 2) {
                deep_file_dir.push("d");
            }
            fs::create_dir_all(&deep_file_dir).unwrap();
            fs::write(deep_file_dir.join("leaf.bin"), vec![b'x'; 100]).unwrap();
            assert_eq!(
                path_size_bytes(&tmp),
                7,
                "path_size_bytes must stop recursion at MAX_DEPTH={MAX_DEPTH}"
            );

            // Shallow empty tree (pruned) vs deep empty tree exceeding MAX_DEPTH (bounded).
            let shallow_empty = tmp.join("ok").join("sub");
            fs::create_dir_all(&shallow_empty).unwrap();
            let mut deep_empty = tmp.clone();
            for _ in 0..(MAX_DEPTH + 2) {
                deep_empty.push("e");
            }
            fs::create_dir_all(&deep_empty).unwrap();

            let pruned = prune_empty_subdirs(&tmp, &home);
            assert_eq!(
                pruned, 2,
                "only shallow empty dirs within MAX_DEPTH should be pruned"
            );
            assert!(!tmp.join("ok").exists());
            assert!(
                deep_empty.exists(),
                "dirs past MAX_DEPTH must not be recursively descended"
            );
        }
    }
}

pub mod security_guidance {
    use std::collections::BTreeSet;

    use serde::{Deserialize, Serialize};
    use serde_json::Value;

    /// One actionable security finding emitted by the native security-guidance scanner.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SecurityAdvisory {
        pub rule_id: String,
        pub severity: String,
        pub title: String,
        pub detail: String,
        pub remediation: String,
    }

    const JS_EXTS: &[&str] = &[
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte",
    ];
    const DOC_EXTS: &[&str] = &[".md", ".mdx", ".txt", ".rst", ".json", ".yaml", ".yml"];

    fn is_js_file(hint: Option<&str>) -> bool {
        hint.is_some_and(|h| {
            let lower = h.to_ascii_lowercase();
            JS_EXTS.iter().any(|ext| lower.ends_with(ext))
        })
    }

    fn is_doc_file(hint: Option<&str>) -> bool {
        hint.is_some_and(|h| {
            let lower = h.to_ascii_lowercase();
            DOC_EXTS.iter().any(|ext| lower.ends_with(ext))
        })
    }

    fn is_github_workflow_path(hint: Option<&str>) -> bool {
        hint.is_some_and(|h| {
            let norm = h.replace('\\', "/").to_ascii_lowercase();
            norm.contains(".github/workflows/")
                && (norm.ends_with(".yml") || norm.ends_with(".yaml"))
        })
    }

    fn is_ident_or_dot(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
    }

    fn is_ident_char(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    /// Match a bare function call like `eval(` or `exec(` without a preceding identifier char or `.`
    /// (mirrors upstream regex `(?<![a-zA-Z0-9_\.])eval\(` so `model.eval()` does NOT match).
    fn contains_bare_call(content: &str, name: &str) -> bool {
        let needle = format!("{name}(");
        let bytes = content.as_bytes();
        let mut offset = 0;
        while let Some(pos) = content[offset..].find(&needle) {
            let abs = offset + pos;
            let preceded_ok = abs == 0 || !is_ident_or_dot(bytes[abs - 1]);
            if preceded_ok {
                return true;
            }
            offset = abs + needle.len();
        }
        false
    }

    /// Match `<prefix><ws>(` with word boundary before `prefix`.
    fn contains_word_call(content: &str, prefix: &str) -> bool {
        let bytes = content.as_bytes();
        let mut offset = 0;
        while let Some(pos) = content[offset..].find(prefix) {
            let abs = offset + pos;
            let start_ok = abs == 0 || !is_ident_char(bytes[abs - 1]);
            if start_ok {
                let rest = &content[abs + prefix.len()..];
                let trimmed = rest.trim_start_matches([' ', '\t']);
                if trimmed.starts_with('(') {
                    return true;
                }
            }
            offset = abs + prefix.len();
        }
        false
    }

    fn has_subprocess_shell_true(content: &str) -> bool {
        for line in content.lines() {
            let has_call = [
                "subprocess.run(",
                "subprocess.call(",
                "subprocess.Popen(",
                "subprocess.check_output(",
                "subprocess.check_call(",
            ]
            .iter()
            .any(|p| line.contains(p));
            if has_call && has_shell_true_arg(line) {
                return true;
            }
        }
        false
    }

    fn has_shell_true_arg(line: &str) -> bool {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        compact.contains("shell=True")
    }

    fn has_go_exec_shell(content: &str) -> bool {
        for line in content.lines() {
            if let Some(pos) = line.find("exec.Command(") {
                let tail = line[pos + "exec.Command(".len()..].trim_start();
                if tail.starts_with("\"sh\"")
                    || tail.starts_with("\"bash\"")
                    || tail.starts_with("\"/bin/sh\"")
                    || tail.starts_with("\"/bin/bash\"")
                {
                    return true;
                }
            }
        }
        false
    }

    fn has_unsafe_yaml_load(content: &str) -> bool {
        for line in content.lines() {
            if contains_word_call(line, "yaml.unsafe_load") || line.contains(".yaml_unsafe_load(") {
                return true;
            }
            if contains_word_call(line, "yaml.load") {
                // Safe if SafeLoader / CSafeLoader / BaseLoader is specified on the same line.
                if !(line.contains("SafeLoader")
                    || line.contains("CSafeLoader")
                    || line.contains("BaseLoader"))
                {
                    return true;
                }
            }
        }
        false
    }

    fn has_unsafe_pickle_or_deser(content: &str) -> bool {
        for pat in [
            "pickle.load",
            "pickle.loads",
            "pickle.Unpickler",
            "cPickle.load",
            "cPickle.loads",
            "cloudpickle.load",
            "cloudpickle.loads",
            "dill.load",
            "dill.loads",
            "marshal.load",
            "marshal.loads",
            "shelve.open",
            "joblib.load",
            "pd.read_pickle",
            "pandas.read_pickle",
            "pkl_load",
        ] {
            if contains_word_call(content, pat) {
                return true;
            }
        }
        for line in content.lines() {
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if (compact.contains("np.load(") || compact.contains("numpy.load("))
                && compact.contains("allow_pickle=True")
            {
                return true;
            }
            if (contains_word_call(line, "torch.load") || line.contains(".torch_load("))
                && !compact.contains("weights_only=True")
            {
                return true;
            }
        }
        false
    }

    fn has_xss_sink(content: &str) -> bool {
        let needles = [
            "dangerouslySetInnerHTML",
            "document.write(",
            ".innerHTML =",
            ".innerHTML=",
            ".outerHTML =",
            ".outerHTML=",
            ".insertAdjacentHTML(",
        ];
        needles.iter().any(|n| content.contains(n))
    }

    fn has_sql_injection(content: &str) -> bool {
        for line in content.lines() {
            let upper = line.to_ascii_uppercase();
            let has_sql_verb = upper.contains("SELECT ")
                || upper.contains("INSERT INTO ")
                || upper.contains("UPDATE ")
                || upper.contains("DELETE FROM ");
            if !has_sql_verb {
                continue;
            }
            // Look for string interpolation or concatenation in a SQL query line.
            let has_interp = (line.contains("f\"") || line.contains("f'")) && line.contains('{')
                || (line.contains('`') && line.contains("${"))
                || (line.contains("format!(") && line.contains("{}"))
                || (line.contains("\" + ") || line.contains(" + \"") || line.contains("' + "))
                || (line.contains("%s") && line.contains(" % "));
            if has_interp {
                return true;
            }
        }
        false
    }

    fn has_disabled_tls(content: &str) -> bool {
        for line in content.lines() {
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("verify=False")
                || compact.contains("rejectUnauthorized:false")
                || compact.contains("InsecureSkipVerify:true")
                || compact.contains("NODE_TLS_REJECT_UNAUTHORIZED=0")
                || compact.contains("NODE_TLS_REJECT_UNAUTHORIZED=\"0\"")
                || compact.contains("NODE_TLS_REJECT_UNAUTHORIZED='0'")
                || compact.contains("danger_accept_invalid_certs(true)")
                || compact.contains("ssl._create_unverified_context")
                || compact.contains("check_hostname=False")
            {
                return true;
            }
        }
        false
    }

    fn has_hardcoded_secret(content: &str) -> bool {
        if content.contains("-----BEGIN PRIVATE KEY-----")
            || content.contains("-----BEGIN RSA PRIVATE KEY-----")
            || content.contains("-----BEGIN EC PRIVATE KEY-----")
            || content.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
            || content.contains("-----BEGIN DSA PRIVATE KEY-----")
        {
            return true;
        }
        // Check well-known token prefixes with realistic payload lengths.
        for token in content.split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '`' | '=')
        }) {
            if token.len() == 20
                && token.starts_with("AKIA")
                && token[4..]
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return true;
            }
            if token.starts_with("ghp_")
                && token.len() >= 24
                && token[4..].bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return true;
            }
            if (token.starts_with("sk-proj-") || token.starts_with("sk-live-") || token.starts_with("sk-"))
                && token.len() >= 24
                && token[3..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return true;
            }
            if (token.starts_with("xoxb-")
                || token.starts_with("xoxp-")
                || token.starts_with("xoxa-"))
                && token.len() >= 16
                && token[5..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return true;
            }
        }
        false
    }

    fn has_world_writable_permissions(content: &str) -> bool {
        for line in content.lines() {
            if line.contains("0o777") {
                return true;
            }
            let lower = line.to_ascii_lowercase();
            if lower.contains("chmod")
                && (lower.contains(" 777")
                    || lower.contains(" 0777")
                    || lower.contains(" a+rwx"))
            {
                return true;
            }
        }
        false
    }

    /// All built-in rule IDs and titles supported by [`scan_content_for_advisories`].
    pub const BUILTIN_RULES: &[(&str, &str, &str)] = &[
        (
            "github_actions_workflow",
            "high",
            "GitHub Actions workflow injection risk",
        ),
        (
            "command_injection_js",
            "high",
            "Node.js shell command execution sink",
        ),
        (
            "command_injection_python",
            "high",
            "Python shell command execution sink",
        ),
        (
            "command_injection_go",
            "high",
            "Go exec.Command shell interpreter sink",
        ),
        (
            "dynamic_code_execution",
            "high",
            "Dynamic code evaluation (eval / exec / new Function)",
        ),
        (
            "unsafe_deserialization",
            "critical",
            "Unsafe deserialization (pickle / yaml.load / torch.load)",
        ),
        (
            "xss_sink",
            "high",
            "Cross-Site Scripting (XSS) DOM injection sink",
        ),
        (
            "sql_injection",
            "high",
            "SQL query built with string interpolation or concatenation",
        ),
        (
            "tls_verification_disabled",
            "high",
            "TLS certificate verification disabled",
        ),
        (
            "hardcoded_secret",
            "critical",
            "Hardcoded private key or API secret token detected",
        ),
        (
            "world_writable_permissions",
            "medium",
            "World-writable file permissions (chmod 777 / 0o777)",
        ),
    ];

    /// Scan arbitrary code/command text with an optional file path hint and return deduplicated advisories.
    pub fn scan_content_for_advisories(
        content: &str,
        file_hint: Option<&str>,
    ) -> Vec<SecurityAdvisory> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();

        let mut push = |rule_id: &str, severity: &str, title: &str, detail: &str, remediation: &str| {
            if seen.insert(rule_id.to_string()) {
                out.push(SecurityAdvisory {
                    rule_id: rule_id.to_string(),
                    severity: severity.to_string(),
                    title: title.to_string(),
                    detail: detail.to_string(),
                    remediation: remediation.to_string(),
                });
            }
        };

        // 1. GitHub Actions workflow injection
        let has_gha_untrusted_expr = content.contains("${{ github.event.")
            || content.contains("${{github.event.")
            || content.contains("${{ github.head_ref");
        if is_github_workflow_path(file_hint) || (content.contains("run:") && has_gha_untrusted_expr)
        {
            push(
                "github_actions_workflow",
                "high",
                "GitHub Actions workflow injection risk",
                "Interpolating untrusted GitHub event fields directly into `run:` steps allows shell injection.",
                "Bind expressions to step `env:` variables and reference them quoted (e.g. `\"$TITLE\"`).",
            );
        }

        // 2. JS/TS command injection (`child_process.exec`, `execSync(`, bare `exec(` in JS files)
        if content.contains("child_process.exec")
            || content.contains("execSync(")
            || (is_js_file(file_hint) && contains_bare_call(content, "exec"))
        {
            push(
                "command_injection_js",
                "high",
                "Node.js shell command execution sink",
                "Using `child_process.exec` or `execSync` passes commands through a shell and risks command injection.",
                "Use `execFile` or `spawn` with an explicit argument array and `shell: false`.",
            );
        }

        // 3. Python command injection (`os.system`, `subprocess(..., shell=True)`)
        if contains_word_call(content, "os.system")
            || content.contains("from os import system")
            || has_subprocess_shell_true(content)
        {
            push(
                "command_injection_python",
                "high",
                "Python shell command execution sink",
                "Calling `os.system()` or `subprocess` with `shell=True` invokes a shell and enables command injection.",
                "Pass an argument list to `subprocess.run([...])` with `shell=False`.",
            );
        }

        // 4. Go exec.Command shell injection
        if has_go_exec_shell(content) {
            push(
                "command_injection_go",
                "high",
                "Go exec.Command shell interpreter sink",
                "Invoking `exec.Command(\"sh\"|\"bash\", \"-c\", ...)` allows command injection via interpolated inputs.",
                "Invoke the target executable directly with separate arguments via `exec.Command(bin, arg1, arg2)`.",
            );
        }

        // 5. Dynamic code evaluation (`eval(`, `exec(`, `new Function`)
        let has_eval = !is_doc_file(file_hint) && contains_bare_call(content, "eval");
        let has_py_exec = !is_doc_file(file_hint)
            && !is_js_file(file_hint)
            && contains_bare_call(content, "exec");
        let has_new_fn = content.contains("new Function(") || content.contains("new Function (");
        if has_eval || has_py_exec || has_new_fn {
            push(
                "dynamic_code_execution",
                "high",
                "Dynamic code evaluation (eval / exec / new Function)",
                "Evaluating dynamically constructed code strings exposes arbitrary code execution.",
                "Use structured parsers (`JSON.parse`, `ast.literal_eval`) or explicit dispatch tables instead.",
            );
        }

        // 6. Unsafe deserialization (pickle, yaml.load, torch.load, marshal, shelve)
        if has_unsafe_pickle_or_deser(content) || has_unsafe_yaml_load(content) {
            push(
                "unsafe_deserialization",
                "critical",
                "Unsafe deserialization (pickle / yaml.load / torch.load)",
                "Deserializing untrusted pickle, YAML, or PyTorch payloads without safe loaders permits arbitrary code execution.",
                "Use `json.loads`, `yaml.safe_load`, or `torch.load(..., weights_only=True)`.",
            );
        }

        // 7. XSS sinks
        if has_xss_sink(content) {
            push(
                "xss_sink",
                "high",
                "Cross-Site Scripting (XSS) DOM injection sink",
                "Assigning raw HTML via `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write` risks XSS.",
                "Use `textContent` / safe DOM APIs or sanitize HTML with DOMPurify before rendering.",
            );
        }

        // 8. SQL string interpolation / concatenation
        if has_sql_injection(content) {
            push(
                "sql_injection",
                "high",
                "SQL query built with string interpolation or concatenation",
                "Interpolating or concatenating variables into SQL statements enables SQL injection.",
                "Use parameterized queries / bind placeholders (`?`, `$1`, `:name`).",
            );
        }

        // 9. Disabled TLS verification
        if has_disabled_tls(content) {
            push(
                "tls_verification_disabled",
                "high",
                "TLS certificate verification disabled",
                "Disabling TLS verification (`verify=False`, `danger_accept_invalid_certs`, `rejectUnauthorized: false`) exposes traffic to MITM attacks.",
                "Keep TLS verification enabled and configure a trusted CA bundle for custom certificates.",
            );
        }

        // 10. Hardcoded secret or private key
        if has_hardcoded_secret(content) {
            push(
                "hardcoded_secret",
                "critical",
                "Hardcoded private key or API secret token detected",
                "Embedding credentials or private keys in source code or commands risks credential leakage.",
                "Load secrets from environment variables or a secret manager (`hermes-auth` vault / `bws`).",
            );
        }

        // 11. World-writable permissions
        if has_world_writable_permissions(content) {
            push(
                "world_writable_permissions",
                "medium",
                "World-writable file permissions (chmod 777 / 0o777)",
                "Granting `0o777` / `chmod 777` allows any local user to modify or execute files.",
                "Use least-privilege permissions such as `0o600` for secrets/files or `0o755` for shared executables.",
            );
        }

        out
    }

    /// Inspect an agent tool call payload (`write_file`, `fs_write`, `patch`, `terminal`, `terminal_exec`, `execute_code`).
    pub fn scan_tool_call(tool_name: &str, args: &Value) -> Vec<SecurityAdvisory> {
        let supported = matches!(
            tool_name,
            "write_file" | "fs_write" | "patch" | "terminal" | "terminal_exec" | "execute_code"
        );
        if !supported {
            return Vec::new();
        }

        let file_hint = args
            .get("path")
            .or_else(|| args.get("file_path"))
            .or_else(|| args.get("filename"))
            .and_then(Value::as_str);

        let mut combined = String::new();
        for key in [
            "content",
            "new_string",
            "replacement",
            "patch",
            "diff",
            "command",
            "cmd",
            "code",
            "script",
        ] {
            if let Some(s) = args.get(key).and_then(Value::as_str) {
                if !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(s);
            }
        }

        if combined.is_empty() && file_hint.is_none() {
            return Vec::new();
        }
        scan_content_for_advisories(&combined, file_hint)
    }

    /// Format a human-readable warning banner from a slice of advisories (`None` if empty).
    pub fn format_advisory_banner(advisories: &[SecurityAdvisory]) -> Option<String> {
        if advisories.is_empty() {
            return None;
        }
        let mut lines = vec![format!(
            "⚠️ Security Guidance ({} advisory/advisories):",
            advisories.len()
        )];
        for adv in advisories {
            lines.push(format!(
                "- [{}] {} ({}): {} Remediation: {}",
                adv.severity.to_ascii_uppercase(),
                adv.title,
                adv.rule_id,
                adv.detail,
                adv.remediation
            ));
        }
        Some(lines.join("\n"))
    }

    /// Execute a `/security-guidance` slash command (`status`, `rules`, `scan <text>`).
    pub fn execute_slash_command(args: &[&str]) -> String {
        let sub = args.first().copied().unwrap_or("status");
        match sub {
            "status" => format!(
                "security-guidance: active (native Rust engine, {} built-in rules).",
                BUILTIN_RULES.len()
            ),
            "rules" => {
                let mut lines = vec![format!(
                    "security-guidance rules ({}):",
                    BUILTIN_RULES.len()
                )];
                for (id, sev, title) in BUILTIN_RULES {
                    lines.push(format!("- [{sev}] {id}: {title}"));
                }
                lines.join("\n")
            }
            "scan" => {
                if args.len() < 2 {
                    return "usage: /security-guidance scan <snippet>".to_string();
                }
                let text = args[1..].join(" ");
                let findings = scan_content_for_advisories(&text, None);
                format_advisory_banner(&findings)
                    .unwrap_or_else(|| "security-guidance: no security advisories found.".to_string())
            }
            other => format!(
                "unknown security-guidance subcommand '{other}'. Available: status, rules, scan <text>"
            ),
        }
    }
}
