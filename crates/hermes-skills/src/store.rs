//! Local skills store: disk-backed skill directory + index-cache management.
//!
//! Skills are stored under `HERMES_HOME/skills/` (profile-aware). The index-cache
//! mirrors the upstream structure: JSON arrays per source in `skills/index-cache/`.

use crate::types::*;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use tracing::{debug, info};

/// Default directory name for skills storage.
pub const SKILLS_DIR_NAME: &str = "skills";
/// Directory name for index-cache files.
pub const INDEX_CACHE_DIR: &str = "index-cache";
/// Directory name for archived skills.
pub const ARCHIVE_DIR: &str = ".archive";

/// The local skills store — manages installed skills and the index cache.
pub struct SkillsStore {
    /// Base path (HERMES_HOME/skills).
    base_path: PathBuf,
}

impl SkillsStore {
    /// Create a new store rooted at `base_path` (typically HERMES_HOME/skills).
    pub fn new(base_path: impl Into<PathBuf>) -> Self {
        let base = base_path.into();
        // Ensure directories exist.
        let _ = std::fs::create_dir_all(&base);
        let cache_dir = base.join(INDEX_CACHE_DIR);
        let _ = std::fs::create_dir_all(&cache_dir);
        let archive_dir = base.join(ARCHIVE_DIR);
        let _ = std::fs::create_dir_all(&archive_dir);

        Self { base_path: base }
    }

    /// Returns the base path for skills.
    pub fn base_path(&self) -> &Path {
        &self.base_path
    }

    /// List all installed/local skills from disk.
    pub fn list_skills(&self) -> Result<Vec<LocalSkill>> {
        let mut skills = Vec::new();

        if !self.base_path.exists() {
            return Ok(skills);
        }

        for entry in self.base_path.read_dir().context("read skills dir")? {
            let entry = entry.context("read dir entry")?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();

            // Skip hidden dirs (except .archive which we track).
            if name_str.starts_with('.') && name_str != ARCHIVE_DIR {
                continue;
            }

            let skill_path = entry.path();
            if !skill_path.is_dir() {
                continue;
            }

            // Check for SKILL.md.
            let skill_md = skill_path.join("SKILL.md");
            if !skill_md.exists() {
                continue;
            }

            let description = self.read_skill_description(&skill_path);
            skills.push(LocalSkill {
                name: name_str.to_string(),
                path: skill_path.to_string_lossy().to_string(),
                description,
                enabled: None, // Will be set by the gateway handler from config.
                provenance: Some(SkillProvenance::Agent),
                usage: 0,
            });
        }

        skills.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(skills)
    }

    /// Read the first meaningful line from SKILL.md as description.
    fn read_skill_description(&self, skill_path: &Path) -> String {
        let skill_md = skill_path.join("SKILL.md");
        if let Ok(content) = std::fs::read_to_string(&skill_md) {
            for line in content.lines().take(15) {
                let trimmed = line.trim();
                if let Some(stripped) = trimmed.strip_prefix("# ") {
                    return stripped.trim().to_string();
                }
                if trimmed.starts_with("description:") || trimmed.starts_with("Description:") {
                    return trimmed["description:".len()..].trim().to_string();
                }
            }
        }
        String::new()
    }

    /// Get the content of an installed skill's SKILL.md.
    pub fn get_skill_content(&self, name: &str) -> Result<Option<(String, PathBuf)>> {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('\0')
            || Path::new(trimmed).is_absolute()
        {
            anyhow::bail!("Ungültiger Skill-Name '{}'", name);
        }
        let skill_path = self.base_path.join(trimmed);
        if !skill_path.is_dir() {
            return Ok(None);
        }
        if let (Ok(canon_base), Ok(canon_skill)) = (
            std::fs::canonicalize(&self.base_path),
            std::fs::canonicalize(&skill_path),
        ) && !canon_skill.starts_with(&canon_base)
        {
            anyhow::bail!("Skill-Pfad außerhalb des Stores abgelehnt: '{}'", name);
        }

        let skill_md = skill_path.join("SKILL.md");
        if !skill_md.exists() {
            return Ok(Some((String::new(), skill_md)));
        }

        let content = std::fs::read_to_string(&skill_md)
            .with_context(|| format!("read SKILL.md for '{}'", name))?;
        Ok(Some((content, skill_md)))
    }

    /// Create a new local skill (POST /api/skills).
    pub fn create_skill(&self, name: &str, content: &str) -> Result<PathBuf> {
        let sanitized = require_sanitized_name(name)?;
        let skill_path = self.base_path.join(&sanitized);

        std::fs::create_dir_all(&skill_path)
            .with_context(|| format!("create skill dir '{}'", sanitized))?;

        let skill_md = skill_path.join("SKILL.md");
        std::fs::write(&skill_md, content)
            .with_context(|| format!("write SKILL.md for '{}'", sanitized))?;

        info!(skill = %sanitized, "created local skill");
        Ok(skill_md)
    }

    /// Update the content of an installed skill (PUT /api/skills/content).
    pub fn update_skill_content(&self, name: &str, content: &str) -> Result<()> {
        let sanitized = require_sanitized_name(name)?;
        let skill_md = self.base_path.join(&sanitized).join("SKILL.md");

        if !skill_md.exists() {
            anyhow::bail!("Skill '{}' not found", name);
        }

        std::fs::write(&skill_md, content)
            .with_context(|| format!("update SKILL.md for '{}'", sanitized))?;

        info!(skill = %sanitized, "updated skill content");
        Ok(())
    }

    /// Uninstall a local skill (remove its directory).
    pub fn uninstall_skill(&self, name: &str) -> Result<()> {
        let sanitized = require_sanitized_name(name)?;
        let skill_path = self.base_path.join(&sanitized);

        if !skill_path.exists() {
            anyhow::bail!("Skill '{}' not found", name);
        }

        std::fs::remove_dir_all(&skill_path)
            .with_context(|| format!("remove skill dir '{}'", sanitized))?;

        info!(skill = %sanitized, "uninstalled local skill");
        Ok(())
    }

    /// Archive a skill (move to .archive/).
    pub fn archive_skill(&self, name: &str) -> Result<PathBuf> {
        let sanitized = require_sanitized_name(name)?;
        let src = self.base_path.join(&sanitized);
        let archive_dir = self.base_path.join(ARCHIVE_DIR);

        if !src.exists() {
            anyhow::bail!("Skill '{}' not found", name);
        }

        // Use timestamp to avoid collisions.
        let archived_name = format!(
            "{}-{}",
            sanitized,
            chrono::Utc::now().format("%Y%m%d%H%M%S")
        );
        let dest = archive_dir.join(&archived_name);

        std::fs::rename(&src, &dest)
            .with_context(|| format!("archive skill '{}' to '{}'", sanitized, archived_name))?;

        info!(skill = %sanitized, "archived skill");
        Ok(dest)
    }

    /// Restore an archived skill (move back from .archive/).
    pub fn restore_skill(&self, name: &str) -> Result<()> {
        let sanitized = require_sanitized_name(name)?;
        let archive_dir = self.base_path.join(ARCHIVE_DIR);
        let prefix = format!("{}-", sanitized);

        // Find exact archived timestamp entry `<sanitized>-<digits>` (avoids colliding e.g. `foo-bar-*` for `foo`).
        let archived = if let Ok(entries) = archive_dir.read_dir() {
            entries.filter_map(|e| e.ok()).find(|e| {
                let fname = e.file_name();
                let s = fname.to_string_lossy();
                s.strip_prefix(&prefix)
                    .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
            })
        } else {
            None
        };

        let Some(entry) = archived else {
            anyhow::bail!("Archived skill '{}' not found", name);
        };

        let src = entry.path();
        let dest = self.base_path.join(&sanitized);

        std::fs::rename(&src, &dest)
            .with_context(|| format!("restore skill '{}' from archive", sanitized))?;

        info!(skill = %sanitized, "restored archived skill");
        Ok(())
    }

    /// Write index-cache entries for a source (mirrors upstream structure).
    pub fn write_index_cache(&self, source_id: &str, entries: &[IndexCacheEntry]) -> Result<()> {
        let safe_source = validate_source_id(source_id)?;
        let cache_file = self
            .base_path
            .join(INDEX_CACHE_DIR)
            .join(format!("{}.json", safe_source));

        let json = serde_json::to_string_pretty(entries).context("serialize index cache")?;

        std::fs::write(&cache_file, json)
            .with_context(|| format!("write index-cache for '{}'", source_id))?;

        debug!(source = %source_id, entries = entries.len(), "wrote index cache");
        Ok(())
    }

    /// Read index-cache entries for a source. Returns empty vec if not found.
    pub fn read_index_cache(&self, source_id: &str) -> Result<Vec<IndexCacheEntry>> {
        let safe_source = validate_source_id(source_id)?;
        let cache_file = self
            .base_path
            .join(INDEX_CACHE_DIR)
            .join(format!("{}.json", safe_source));

        if !cache_file.exists() {
            return Ok(Vec::new());
        }

        let content = std::fs::read_to_string(&cache_file)
            .with_context(|| format!("read index-cache for '{}'", source_id))?;

        serde_json::from_str(&content).context("parse index cache")
    }

    /// Scan the local skills directory and update the index cache.
    pub fn scan_and_update_cache(&self, source_id: &str) -> Result<Vec<IndexCacheEntry>> {
        let mut entries = Vec::new();

        for skill in self.list_skills()? {
            entries.push(IndexCacheEntry {
                name: skill.name.clone(),
                description: skill.description,
                source: source_id.to_string(),
                identifier: Some(format!("{}/{}", source_id, skill.name)),
                trust_level: None,
                repo: None,
                tags: vec![],
            });
        }

        self.write_index_cache(source_id, &entries)?;
        Ok(entries)
    }

    /// Install a skill bundle from a resolved adapter result.
    pub fn install_bundle(&self, meta: &SkillMeta, bundle: &SkillBundle) -> Result<PathBuf> {
        let sanitized = sanitize_name(&meta.name);
        if sanitized.is_empty() {
            anyhow::bail!("Skill-Name darf nicht leer sein");
        }
        let skill_path = self.base_path.join(&sanitized);

        std::fs::create_dir_all(&skill_path)
            .with_context(|| format!("create skill dir '{}'", sanitized))?;
        let canon_root = std::fs::canonicalize(&skill_path)
            .unwrap_or_else(|_| skill_path.clone());

        // Write all files from the bundle (strict path-traversal guard).
        for (rel_path, content) in &bundle.files {
            if !crate::guard::is_safe_bundle_rel_path(rel_path) {
                anyhow::bail!(
                    "Unsicherer relativer Dateipfad im Skill-Bundle abgelehnt: '{}'",
                    rel_path
                );
            }
            let norm = rel_path.replace('\\', "/");
            let file_path = skill_path.join(&norm);
            if let Some(parent) = file_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create parent dir for '{}'", rel_path))?;
                if let Ok(canon_parent) = std::fs::canonicalize(parent)
                    && !canon_parent.starts_with(&canon_root)
                {
                    anyhow::bail!(
                        "Zielpfad liegt außerhalb des Skill-Verzeichnisses: '{}'",
                        rel_path
                    );
                }
            }
            std::fs::write(&file_path, content)
                .with_context(|| format!("write file '{}' in skill '{}'", rel_path, sanitized))?;
        }

        // Persist lightweight origin metadata so `hub update` knows where to re-resolve from.
        let origin_meta = serde_json::json!({
            "name": sanitized,
            "source": meta.source,
            "identifier": meta.identifier,
            "repo": meta.repo,
            "installed_at": chrono::Utc::now().to_rfc3339(),
        });
        let _ = std::fs::write(
            skill_path.join(".hub-origin.json"),
            serde_json::to_string_pretty(&origin_meta).unwrap_or_default(),
        );

        info!(skill = %sanitized, source = %meta.source, "installed skill from hub");
        Ok(skill_path)
    }

    /// Reads recorded `.hub-origin.json` metadata if a skill was installed from a hub source.
    pub fn read_hub_origin_identifier(&self, name: &str) -> Option<String> {
        let sanitized = sanitize_name(name);
        let p = self.base_path.join(&sanitized).join(".hub-origin.json");
        let raw = std::fs::read_to_string(p).ok()?;
        let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
        val["identifier"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

/// Validates and sanitizes a skill name, rejecting empty / traversal / underscore-only names.
fn require_sanitized_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || Path::new(trimmed).is_absolute()
    {
        anyhow::bail!("Ungültiger Skill-Name '{}'", name);
    }
    let sanitized = sanitize_name(trimmed);
    if sanitized.is_empty() || sanitized.chars().all(|c| c == '_') {
        anyhow::bail!("Ungültiger Skill-Name '{}'", name);
    }
    Ok(sanitized)
}

/// Validates an index-cache `source_id` so it cannot escape `index-cache/`.
fn validate_source_id(source_id: &str) -> Result<&str> {
    let s = source_id.trim();
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
        || s.contains('\0')
    {
        anyhow::bail!("Ungültige Source-ID '{}'", source_id);
    }
    Ok(s)
}

/// Sanitize a skill name for filesystem use.
fn sanitize_name(name: &str) -> String {
    name.trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

// ── WP-7.1b: Store CRUD / index-cache behavior tests (tempdir-isolated) ───────────────────────

#[cfg(test)]
mod store_tests {
    use super::*;

    fn entry(name: &str, source: &str) -> IndexCacheEntry {
        IndexCacheEntry {
            name: name.to_string(),
            description: format!("desc of {name}"),
            source: source.to_string(),
            identifier: Some(format!("{source}/{name}")),
            trust_level: None,
            repo: None,
            tags: vec![],
        }
    }

    /// create_skill + list_skills + get_skill_content roundtrip; Description-Extraktion aus
    /// `# Title` und `description:`-Zeilen; Nicht-Skill-Einträge (Datei, Dir ohne SKILL.md) werden ignoriert.
    #[test]
    fn store_create_list_get_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SkillsStore::new(dir.path());

        store.create_skill("alpha-skill", "# Alpha Skill\n\ndoes alpha things")?;
        store.create_skill(
            "beta skill!", // unsanitized input → sanitized on disk
            "---\ndescription: Beta does beta things\n---\n",
        )?;

        // Störfaktoren: lockere Datei + Dir ohne SKILL.md.
        std::fs::write(dir.path().join("loose.txt"), "not a skill")?;
        std::fs::create_dir_all(dir.path().join("no-skill-md"))?;

        let skills = store.list_skills()?;
        assert_eq!(skills.len(), 2, "genau die 2 Skills mit SKILL.md erwartet: {skills:?}");
        // Sortiert nach Name.
        assert_eq!(skills[0].name, "alpha-skill");
        assert_eq!(skills[1].name, "beta_skill_", "Name muss sanitized sein ('!' → '_')");
        assert_eq!(skills[0].description, "Alpha Skill", "# Title wird als Description gelesen");
        assert_eq!(
            skills[1].description,
            "Beta does beta things",
            "description:-Zeile wird als Description gelesen"
        );

        let (content, path) = store.get_skill_content("alpha-skill")?.expect("Skill existiert");
        assert_eq!(content, "# Alpha Skill\n\ndoes alpha things");
        assert!(path.ends_with("SKILL.md"));
        assert!(store.get_skill_content("does-not-exist")?.is_none());

        Ok(())
    }

    /// update_skill_content ersetzt den Inhalt; bei unbekanntem Skill Fehler. uninstall_skill
    /// entfernt das Verzeichnis; zweiter Versuch fehlerhaft.
    #[test]
    fn store_update_and_uninstall() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SkillsStore::new(dir.path());

        store.create_skill("upd-skill", "# v1\n")?;
        store.update_skill_content("upd-skill", "# v2\n")?;
        let (content, _) = store.get_skill_content("upd-skill")?.expect("Skill existiert");
        assert_eq!(content, "# v2\n", "Update muss den Inhalt ersetzen");

        let err = store.update_skill_content("ghost-skill", "x").unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");

        store.uninstall_skill("upd-skill")?;
        assert!(!dir.path().join("upd-skill").exists(), "Skill-Dir muss weg sein");
        let err = store.uninstall_skill("upd-skill").unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");

        Ok(())
    }

    /// archive_skill verschiebt nach .archive/<name>-<ts>; restore_skill bringt es zurück;
    /// Restore ohne Archiv-Eintrag fehlerhaft.
    #[test]
    fn store_archive_restore_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SkillsStore::new(dir.path());

        store.create_skill("arch-skill", "# Arch\n")?;
        let dest = store.archive_skill("arch-skill")?;
        assert!(dest.exists(), "Archiv-Ziel muss existieren");
        assert!(
            dest.file_name().unwrap().to_string_lossy().starts_with("arch-skill-"),
            "Archiv-Name muss Prefix + Zeitstempel haben: {}",
            dest.display()
        );
        assert!(!dir.path().join("arch-skill").exists(), "Original muss weg sein");
        let skills = store.list_skills()?;
        assert!(skills.iter().all(|s| s.name != "arch-skill"), "Archiviertes Skill wird nicht gelistet");

        // Restore: Prefix-Match im Archiv.
        store.restore_skill("arch-skill")?;
        let (content, _) = store.get_skill_content("arch-skill")?.expect("Skill wieder da");
        assert_eq!(content, "# Arch\n", "Inhalt muss über Archive/Restore erhalten bleiben");

        // Nichts mehr im Archiv → Fehler.
        let err = store.restore_skill("arch-skill").unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");

        Ok(())
    }

    /// install_bundle schreibt alle Bundle-Dateien (inkl. verschachtelter Pfade) auf die Platte;
    /// das Skill wird danach von list_skills gefunden.
    #[test]
    fn store_install_bundle_nested_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SkillsStore::new(dir.path());

        let mut files = std::collections::HashMap::new();
        files.insert("SKILL.md".to_string(), "# Bundle Skill\n".to_string());
        files.insert(
            "scripts/run.sh".to_string(),
            "#!/bin/sh\necho hi\n".to_string(),
        );
        let bundle = SkillBundle {
            name: "bundle-skill".to_string(),
            description: Some("bundled".to_string()),
            source: Some("mock".to_string()),
            identifier: Some("mock/bundle-skill".to_string()),
            files,
        };
        let meta = SkillMeta {
            name: "bundle skill".to_string(), // unsanitized → sanitized on disk
            description: "bundled".to_string(),
            source: "mock".to_string(),
            identifier: Some("mock/bundle-skill".to_string()),
            trust_level: None,
            repo: None,
            tags: vec![],
        };

        let path = store.install_bundle(&meta, &bundle)?;
        assert_eq!(path.file_name().unwrap().to_string_lossy(), "bundle_skill");
        assert_eq!(
            std::fs::read_to_string(path.join("SKILL.md"))?,
            "# Bundle Skill\n"
        );
        assert_eq!(
            std::fs::read_to_string(path.join("scripts").join("run.sh"))?,
            "#!/bin/sh\necho hi\n",
            "verschachtelte Pfade müssen angelegt werden"
        );

        let skills = store.list_skills()?;
        assert!(skills.iter().any(|s| s.name == "bundle_skill"));
        assert_eq!(
            store.read_hub_origin_identifier("bundle_skill").as_deref(),
            Some("mock/bundle-skill")
        );

        // Path-Traversal-Bundle muss hart abgelehnt werden.
        let mut bad_files = std::collections::HashMap::new();
        bad_files.insert("../escape.txt".to_string(), "pwned".to_string());
        let bad_bundle = SkillBundle {
            name: "bad".to_string(),
            description: None,
            source: Some("mock".to_string()),
            identifier: Some("mock/bad".to_string()),
            files: bad_files,
        };
        let bad_meta = SkillMeta {
            name: "bad".to_string(),
            description: "bad".to_string(),
            source: "mock".to_string(),
            identifier: Some("mock/bad".to_string()),
            trust_level: None,
            repo: None,
            tags: vec![],
        };
        let err = store.install_bundle(&bad_meta, &bad_bundle).unwrap_err();
        assert!(err.to_string().contains("Unsicherer relativer Dateipfad"), "{err}");

        Ok(())
    }

    /// Index-Cache: write/read-Roundtrip, fehlende Source → leer, scan_and_update_cache baut
    /// Einträge aus den lokalen Skills (identifier = <source>/<name>).
    #[test]
    fn store_index_cache_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SkillsStore::new(dir.path());

        // Fehlende Source → leerer Vec (kein Fehler).
        assert!(store.read_index_cache("missing-source")?.is_empty());

        let entries = vec![entry("cache-skill", "local")];
        store.write_index_cache("local", &entries)?;
        let read_back = store.read_index_cache("local")?;
        assert_eq!(read_back.len(), 1);
        assert_eq!(read_back[0].name, "cache-skill");
        assert_eq!(read_back[0].identifier.as_deref(), Some("local/cache-skill"));

        // Scan: lokale Skills → Cache-Einträge mit korrektem identifier.
        store.create_skill("scan-a", "# A\n")?;
        store.create_skill("scan-b", "# B\n")?;
        let scanned = store.scan_and_update_cache("local")?;
        assert_eq!(scanned.len(), 2, "beide lokalen Skills erwartet: {scanned:?}");
        for e in &scanned {
            assert_eq!(e.source, "local");
            let expected = format!("local/{}", e.name);
            assert_eq!(e.identifier.as_deref(), Some(expected.as_str()));
        }
        // Cache-Datei existiert und ist parsebar.
        let cache_file = dir.path().join(INDEX_CACHE_DIR).join("local.json");
        assert!(cache_file.exists());
        assert_eq!(store.read_index_cache("local")?.len(), 2);

        Ok(())
    }

    #[test]
    fn store_blocks_empty_uninstall_wipe_traversal_and_prefix_collision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SkillsStore::new(dir.path());
        assert_eq!(store.base_path(), dir.path());

        store.create_skill("foo", "# Foo\n")?;
        store.create_skill("foo-bar", "# FooBar\n")?;

        // Empty / dot / slash inputs MUST fail instead of wiping base_path or reading parent dirs
        for bad in ["", "   ", ".", "..", "../outside", "sub/skill", "..\\win"] {
            assert!(store.create_skill(bad, "# x").is_err(), "create should reject {bad:?}");
            assert!(store.uninstall_skill(bad).is_err(), "uninstall should reject {bad:?}");
            assert!(store.get_skill_content(bad).is_err(), "get_skill_content should reject {bad:?}");
            assert!(store.write_index_cache(bad, &[]).is_err(), "write_index_cache should reject {bad:?}");
            assert!(store.read_index_cache(bad).is_err(), "read_index_cache should reject {bad:?}");
        }
        assert!(store.get_skill_content("foo")?.is_some(), "valid skill must NOT have been wiped");

        // Archiving `foo-bar` must NOT satisfy restore("foo")
        store.archive_skill("foo-bar")?;
        assert!(store.restore_skill("foo").is_err());
        store.restore_skill("foo-bar")?;
        assert!(store.get_skill_content("foo-bar")?.is_some());
        Ok(())
    }
}
