use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactItem {
    pub id: String,
    pub name: String,
    pub path: String,
    pub kind: String, // "markdown", "code", "images", "documents", "links", "other"
    pub size_bytes: u64,
    pub size_formatted: String,
    pub modified: String,
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

pub struct ArtifactsManager;

impl ArtifactsManager {
    /// Liefert das primäre beschreibbare `artifacts`-Verzeichnis (test-override-sicher).
    pub fn primary_artifacts_dir() -> PathBuf {
        if let Ok(v) = std::env::var("HERMES_RUST_DIR") {
            return PathBuf::from(v).join("artifacts");
        }
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME").or_else(|_| std::env::var("HERMES_HOME")) {
            return PathBuf::from(v).join("artifacts");
        }
        if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local_appdata)
                .join("rusty-hermes")
                .join("artifacts");
        }
        std::env::temp_dir().join("rusty-hermes-artifacts")
    }

    /// Speichert eine generierte View (HTML/SVG/Mermaid/Markdown/Code) unter `<artifacts>/generated/`.
    pub fn save_generated(
        title: Option<&str>,
        kind: Option<&str>,
        ext: Option<&str>,
        content: &str,
        db: Option<&hermes_state::StateDb>,
    ) -> Result<ArtifactItem, String> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err("Leerer Artefakt-Inhalt".to_string());
        }
        let clean_ext = Self::sanitize_generated_ext(ext, kind, trimmed);
        let derived_title = title
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .or_else(|| Self::extract_title_hint(trimmed, clean_ext));
        let slug = Self::slugify_title(derived_title.as_deref().unwrap_or("view"));
        let hash8 = format!("{:08x}", stable_hash(trimmed) & 0xffff_ffff);
        let gen_dir = Self::primary_artifacts_dir().join("generated");
        fs::create_dir_all(&gen_dir).map_err(|e| e.to_string())?;
        let dest = gen_dir.join(format!("{slug}-{hash8}.{clean_ext}"));

        let already_same = fs::read_to_string(&dest).ok().as_deref() == Some(content);
        if !already_same {
            fs::write(&dest, content).map_err(|e| e.to_string())?;
        }

        if let Some(db) = db {
            let mut dismissed = Self::load_dismissed_set(db);
            let path_s = dest.to_string_lossy().to_string();
            let norm = normalize_artifact_key(&path_s);
            if dismissed.remove(&path_s) || dismissed.remove(&norm) {
                Self::save_dismissed_set(db, &dismissed);
            }
        }

        let mut item = Self::item_from_path(&dest)
            .ok_or_else(|| "Gespeichertes Artefakt konnte nicht gelesen werden".to_string())?;
        if let Some(t) = derived_title {
            let suffix = format!(".{clean_ext}");
            if !t.is_empty() && !t.ends_with(&suffix) {
                item.name = format!("{t}.{clean_ext}");
            }
        }
        item.source = Some("generated".to_string());
        Ok(item)
    }

    /// v0.5.18: Übernimmt eine vom Nutzer bewusst ausgewählte Sandbox-Datei (Text oder Binär, z. B.
    /// HTML/SVG/PNG/PDF/CSV/PY/ZIP) symlink-sicher unter `<artifacts>/sandbox-exports/` in die Artefakte.
    pub fn save_sandbox_export_bytes(
        orig_name: &str,
        title: Option<&str>,
        bytes: &[u8],
        db: Option<&hermes_state::StateDb>,
    ) -> Result<ArtifactItem, String> {
        if bytes.is_empty() {
            return Err("Leere Sandbox-Datei kann nicht als Artefakt gespeichert werden.".to_string());
        }
        let raw_ext = std::path::Path::new(orig_name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let safe_ext: &str = match raw_ext.as_str() {
            "html" | "htm" => "html",
            "svg" => "svg",
            "mmd" | "mermaid" => "mmd",
            "md" | "markdown" => "md",
            "txt" | "log" => "txt",
            "json" => "json",
            "csv" => "csv",
            "xml" => "xml",
            "yaml" | "yml" => "yaml",
            "toml" => "toml",
            "js" | "mjs" => "js",
            "ts" => "ts",
            "css" => "css",
            "py" => "py",
            "rs" => "rs",
            "sh" => "sh",
            "ps1" => "ps1",
            "sql" => "sql",
            "png" => "png",
            "jpg" | "jpeg" => "jpg",
            "webp" => "webp",
            "gif" => "gif",
            "pdf" => "pdf",
            "docx" => "docx",
            "xlsx" => "xlsx",
            "pptx" => "pptx",
            "zip" => "zip",
            _ => "txt",
        };
        let raw_stem = title
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .or_else(|| {
                std::path::Path::new(orig_name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("sandbox-datei");
        let slug = Self::slugify_title(raw_stem);
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let hash8 = format!("{:08x}", h & 0xffff_ffff);
        let base_dir = Self::primary_artifacts_dir();
        if let Ok(bm) = fs::symlink_metadata(&base_dir)
            && (hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&base_dir, &bm) || !bm.is_dir())
        {
            return Err("Artefakte-Basisverzeichnis ist ein Symlink/Junction.".to_string());
        }
        let export_dir = base_dir.join("sandbox-exports");
        if let Ok(em) = fs::symlink_metadata(&export_dir)
            && (hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&export_dir, &em) || !em.is_dir())
        {
            return Err("sandbox-exports ist ein Symlink/Junction.".to_string());
        }
        fs::create_dir_all(&export_dir).map_err(|e| e.to_string())?;
        let em_after = fs::symlink_metadata(&export_dir).map_err(|e| e.to_string())?;
        if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&export_dir, &em_after)
            || !em_after.is_dir()
        {
            return Err("sandbox-exports ist kein reguläres Verzeichnis.".to_string());
        }
        if let (Ok(bc), Ok(ec)) = (fs::canonicalize(&base_dir), fs::canonicalize(&export_dir))
            && !ec.starts_with(&bc)
        {
            return Err("sandbox-exports verlässt das Artefakte-Verzeichnis.".to_string());
        }
        let dest = export_dir.join(format!("{slug}-{hash8}.{safe_ext}"));
        hermes_tools::file_ops::write_file_no_symlink(&dest, bytes, false)
            .map_err(|e| format!("Artefakt konnte nicht gespeichert werden: {e}"))?;

        if let Some(db) = db {
            let mut dismissed = Self::load_dismissed_set(db);
            let path_s = dest.to_string_lossy().to_string();
            let norm = normalize_artifact_key(&path_s);
            if dismissed.remove(&path_s) || dismissed.remove(&norm) {
                Self::save_dismissed_set(db, &dismissed);
            }
        }

        let mut item = Self::item_from_path(&dest)
            .ok_or_else(|| "Gespeichertes Sandbox-Artefakt konnte nicht gelesen werden".to_string())?;
        item.source = Some("sandbox".to_string());
        Ok(item)
    }

    fn sanitize_generated_ext(ext: Option<&str>, kind: Option<&str>, content: &str) -> &'static str {
        let raw = ext
            .unwrap_or("")
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        match raw.as_str() {
            "html" | "htm" => return "html",
            "svg" => return "svg",
            "mmd" | "mermaid" => return "mmd",
            "md" | "markdown" => return "md",
            "txt" => return "txt",
            "json" => return "json",
            "js" => return "js",
            "css" => return "css",
            "py" => return "py",
            "rs" => return "rs",
            _ => {}
        }
        match kind.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "html" => "html",
            "svg" => "svg",
            "mermaid" => "mmd",
            "markdown" => "md",
            _ if looks_like_html_fragment(content) => "html",
            _ if content.trim_start().to_ascii_lowercase().starts_with("<svg") => "svg",
            _ => "txt",
        }
    }

    fn extract_title_hint(content: &str, ext: &str) -> Option<String> {
        static HTML_TITLE_RE: OnceLock<Regex> = OnceLock::new();
        static MD_H1_RE: OnceLock<Regex> = OnceLock::new();
        if ext == "html" {
            let re = HTML_TITLE_RE.get_or_init(|| {
                Regex::new(r"(?is)<title>\s*([^<]{1,80}?)\s*</title>").expect("valid regex")
            });
            if let Some(cap) = re.captures(content) {
                let t = cap[1].trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        } else if ext == "md" {
            let re = MD_H1_RE
                .get_or_init(|| Regex::new(r"(?m)^#\s+(.{1,80})$").expect("valid regex"));
            if let Some(cap) = re.captures(content) {
                let t = cap[1].trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
        None
    }

    fn slugify_title(raw: &str) -> String {
        let mut slug = String::new();
        let mut prev_dash = false;
        for ch in raw.chars() {
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_alphanumeric() {
                slug.push(lower);
                prev_dash = false;
            } else if matches!(ch, ' ' | '-' | '_' | '.') && !slug.is_empty() && !prev_dash {
                slug.push('-');
                prev_dash = true;
            }
            if slug.len() >= 40 {
                break;
            }
        }
        let cleaned = slug.trim_matches('-').to_string();
        if cleaned.is_empty() {
            "view".to_string()
        } else {
            cleaned
        }
    }

    /// L-02: Suchverzeichnisse ohne harten Maschinenpfad als Erstes (Env-Variablen + Exe-relativ),
    /// bekannte Projekt-Pfade nur noch als Existenz-prüfte Fallback-Kandidaten.
    pub fn search_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        let has_test_override = std::env::var_os("HERMES_RUST_DIR").is_some()
            || std::env::var_os("RUSTY_HERMES_HOME").is_some()
            || std::env::var_os("HERMES_HOME").is_some();

        if let Ok(v) = std::env::var("HERMES_RUST_DIR") {
            let base = PathBuf::from(&v);
            dirs.push(base.join("artifacts"));
            dirs.push(base.join("media"));
            dirs.push(base.join("screenshots"));
            dirs.push(base.join("workspace"));
        }
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME").or_else(|_| std::env::var("HERMES_HOME")) {
            let home = PathBuf::from(&v);
            dirs.push(home.join("artifacts"));
            dirs.push(home.join("media"));
            dirs.push(home.join("screenshots"));
            dirs.push(home.join("workspace"));
        }
        if !has_test_override {
            if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") {
                let app_home = PathBuf::from(local_appdata).join("rusty-hermes");
                let app_artifacts = app_home.join("artifacts");
                let _ = fs::create_dir_all(&app_artifacts);
                dirs.push(app_artifacts);
                dirs.push(app_home.join("media"));
                dirs.push(app_home.join("screenshots"));
                dirs.push(app_home.join("workspace"));
            }
            if let Some(user_home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
                for base_name in [".hermes", ".rusty-hermes"] {
                    let home = PathBuf::from(&user_home).join(base_name);
                    dirs.push(home.join("artifacts"));
                    dirs.push(home.join("media"));
                    dirs.push(home.join("screenshots"));
                }
            }
            let preview_dir = std::env::temp_dir().join("hermes-html-previews");
            if preview_dir.exists() {
                dirs.push(preview_dir);
            }
        }

        // Dedup (canonicalisiert, wo möglich)
        let mut seen: Vec<PathBuf> = Vec::new();
        let mut out = Vec::new();
        for d in dirs {
            if !d.exists() {
                continue;
            }
            let canon = std::fs::canonicalize(&d).unwrap_or_else(|_| d.clone());
            if !seen.contains(&canon) {
                seen.push(canon);
                out.push(d);
            }
        }
        out
    }

    /// H-02: Prüft, ob ein Pfad innerhalb der erlaubten Artefakt-Wurzeln liegt.
    pub fn is_within_allowed_roots(p: &Path) -> bool {
        let canon = match p.canonicalize() {
            Ok(c) => c,
            Err(_) => return false,
        };
        Self::search_dirs().iter().any(|root| {
            root.canonicalize()
                .map(|rc| canon.starts_with(rc))
                .unwrap_or(false)
        })
    }

    fn load_registered_paths(db: &hermes_state::StateDb) -> HashSet<String> {
        db.get_config("artifacts.registered_paths")
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
            .unwrap_or_default()
            .into_iter()
            .collect()
    }

    fn save_registered_paths(db: &hermes_state::StateDb, set: &HashSet<String>) {
        let mut list: Vec<&String> = set.iter().collect();
        list.sort();
        match serde_json::to_string(&list) {
            Ok(raw) => {
                if let Err(e) = db.set_config("artifacts.registered_paths", &raw) {
                    tracing::warn!("artifacts: Konnte artifacts.registered_paths nicht speichern: {e}");
                }
            }
            Err(e) => {
                tracing::warn!("artifacts: Konnte artifacts.registered_paths nicht serialisieren: {e}");
            }
        }
    }

    /// Erlaubt Lesen/Öffnen entweder innerhalb von `search_dirs()` oder für explizit aus Sessions registrierte lokale Pfade.
    pub fn is_allowed_for_read(p: &Path, db: Option<&hermes_state::StateDb>) -> bool {
        if Self::is_within_allowed_roots(p) {
            return true;
        }
        let Some(db) = db else {
            return false;
        };
        let Ok(canon) = p.canonicalize() else {
            return false;
        };
        let key = normalize_artifact_key(&canon.to_string_lossy());
        Self::load_registered_paths(db).contains(&key)
    }

    /// Listet alle Artefakte aus den erlaubten Verzeichnissen auf
    pub fn list() -> Vec<ArtifactItem> {
        Self::list_in_dirs(&Self::search_dirs())
    }

    /// Listet alle Artefakte aus einer expliziten Verzeichnisliste auf (mit Symlink- & Zyklenschutz).
    pub fn list_in_dirs(dirs: &[PathBuf]) -> Vec<ArtifactItem> {
        let mut items = Vec::new();

        for dir in dirs.iter().cloned() {
            // Root-Verzeichnisse (Projekt-Root): nur direkte Markdown-Dateien scannen
            let is_root_like = !dir.ends_with("artifacts")
                && !dir.ends_with("docs")
                && !dir.ends_with("media")
                && !dir.ends_with("screenshots")
                && !dir.ends_with("workspace");
            if is_root_like {
                if let Ok(entries) = fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        let Ok(meta) = fs::symlink_metadata(&path) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                        if meta.is_file() {
                            let ext = path
                                .extension()
                                .and_then(|s| s.to_str())
                                .unwrap_or("")
                                .to_lowercase();
                            if ext == "md"
                                && let Some(item) = Self::item_from_path(&path)
                            {
                                items.push(item);
                            }
                        }
                    }
                }
            } else {
                // In Unterverzeichnissen rekursiv scannen — A-18: Zyklenschutz + Symlink-Skip
                let mut visited: HashSet<PathBuf> = HashSet::new();
                if let Ok(canon_root) = fs::canonicalize(&dir) {
                    visited.insert(canon_root);
                }
                let mut stack = vec![dir];
                while let Some(current) = stack.pop() {
                    if let Ok(entries) = fs::read_dir(&current) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            let Ok(meta) = fs::symlink_metadata(&path) else {
                                continue;
                            };
                            if meta.file_type().is_symlink() {
                                continue;
                            }
                            if meta.is_dir() {
                                let dirname = path
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .to_string();
                                if !dirname.starts_with('.')
                                    && dirname != "target"
                                    && dirname != "node_modules"
                                    && let Ok(canon) = fs::canonicalize(&path)
                                    && visited.insert(canon)
                                {
                                    stack.push(path);
                                }
                            } else if meta.is_file()
                                && let Some(item) = Self::item_from_path(&path)
                            {
                                items.push(item);
                            }
                        }
                    }
                }
            }
        }

        // M-05: Deduplication funktioniert nur auf sortierten Daten — erst nach Pfad sortieren,
        // dedupen und dann wieder in der gewünschten Anzeige-Reihenfolge (neueste zuerst) sortieren.
        items.sort_by(|a, b| a.path.cmp(&b.path));
        items.dedup_by(|a, b| a.path == b.path);
        items.sort_by(|a, b| b.modified.cmp(&a.modified));
        items
    }

    fn load_dismissed_set(db: &hermes_state::StateDb) -> HashSet<String> {
        db.get_config("artifacts.dismissed")
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
            .unwrap_or_default()
            .into_iter()
            .collect()
    }

    fn save_dismissed_set(db: &hermes_state::StateDb, set: &HashSet<String>) {
        let mut list: Vec<&String> = set.iter().collect();
        list.sort();
        match serde_json::to_string(&list) {
            Ok(raw) => {
                if let Err(e) = db.set_config("artifacts.dismissed", &raw) {
                    tracing::warn!("artifacts: Konnte artifacts.dismissed nicht speichern: {e}");
                }
            }
            Err(e) => {
                tracing::warn!("artifacts: Konnte artifacts.dismissed nicht serialisieren: {e}");
            }
        }
    }

    fn is_item_dismissed(item: &ArtifactItem, dismissed: &HashSet<String>) -> bool {
        if dismissed.is_empty() {
            return false;
        }
        if dismissed.contains(&item.path) || dismissed.contains(&normalize_artifact_key(&item.path)) {
            return true;
        }
        if let Some(u) = &item.url
            && dismissed.contains(u)
        {
            return true;
        }
        dismissed.contains(&item.id)
    }

    /// Kombiniert Datei-Artefakte mit aus Sessions indizierten MEDIA-/Link-/Datei-Artefakten.
    pub fn list_with_db(db: Option<&hermes_state::StateDb>) -> Vec<ArtifactItem> {
        let mut items = Self::list();
        let Some(db) = db else {
            return items;
        };
        let dismissed = Self::load_dismissed_set(db);

        let session_items = Self::collect_from_db(db, 40);
        let mut by_key: HashMap<String, usize> = HashMap::new();
        for (idx, item) in items.iter().enumerate() {
            by_key.insert(normalize_artifact_key(&item.path), idx);
        }

        for s_item in session_items {
            let key = if let Some(u) = &s_item.url {
                u.clone()
            } else {
                normalize_artifact_key(&s_item.path)
            };
            if let Some(&existing_idx) = by_key.get(&key) {
                if items[existing_idx].session_id.is_none() {
                    items[existing_idx].session_id = s_item.session_id;
                    items[existing_idx].session_title = s_item.session_title;
                }
            } else {
                by_key.insert(key, items.len());
                items.push(s_item);
            }
        }

        items.retain(|it| !Self::is_item_dismissed(it, &dismissed));
        items.sort_by(|a, b| b.modified.cmp(&a.modified));
        items
    }

    /// Extrahiert MEDIA:-Tags, Markdown-Links/-Bilder, http(s)-URLs, eingebettete HTML/SVG-Views und lokale Dateipfade aus Sessions.
    pub fn collect_from_db(db: &hermes_state::StateDb, max_sessions: usize) -> Vec<ArtifactItem> {
        static MD_LINK_RE: OnceLock<Regex> = OnceLock::new();
        static URL_RE: OnceLock<Regex> = OnceLock::new();
        static MEDIA_RE: OnceLock<Regex> = OnceLock::new();
        static FENCE_RE: OnceLock<Regex> = OnceLock::new();
        static WIN_PATH_RE: OnceLock<Regex> = OnceLock::new();
        static POSIX_PATH_RE: OnceLock<Regex> = OnceLock::new();

        let md_re = MD_LINK_RE
            .get_or_init(|| Regex::new(r#"!?\[([^\]]*)\]\(([^)\s]+)\)"#).expect("valid regex"));
        let url_re = URL_RE
            .get_or_init(|| Regex::new(r#"https?://[^\s<>"'`)\]]+"#).expect("valid regex"));
        let media_re = MEDIA_RE
            .get_or_init(|| Regex::new(r#"(?m)MEDIA:([^\r\n]+)"#).expect("valid regex"));
        let fence_re = FENCE_RE.get_or_init(|| {
            Regex::new(r#"(?is)```(html|htm|svg)\s*\r?\n([\s\S]*?)```"#).expect("valid regex")
        });
        let win_path_re = WIN_PATH_RE.get_or_init(|| {
            Regex::new(r#"(?i)([A-Z]:\\[^\s<>"'`)\]]+\.(?:html|htm|svg|pdf|png|jpg|jpeg|webp))"#)
                .expect("valid regex")
        });
        let posix_path_re = POSIX_PATH_RE.get_or_init(|| {
            Regex::new(r#"(?i)(/(?:[^\s<>"'`)\]/]+/)+[^\s<>"'`)\]/]+\.(?:html|htm|svg|pdf|png|jpg|jpeg|webp))"#)
                .expect("valid regex")
        });

        let Ok(sessions) = db.list_sessions() else {
            return Vec::new();
        };

        let dismissed = Self::load_dismissed_set(db);
        let mut registered = Self::load_registered_paths(db);
        let mut registered_dirty = false;
        let configs = db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let gen_dir = Self::primary_artifacts_dir().join("generated");

        let mut out = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        for sess in sessions.into_iter().take(max_sessions) {
            let Ok(messages) = db.get_messages(&sess.id) else {
                continue;
            };
            let sess_title = sess
                .title
                .clone()
                .filter(|t| !t.trim().is_empty())
                .or_else(|| {
                    Some(format!(
                        "Session {}",
                        sess.id.chars().take(8).collect::<String>()
                    ))
                });
            let fallback_time = chrono::DateTime::from_timestamp_millis(
                (sess.last_activity_at * 1000.0) as i64,
            )
            .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "Unbekannt".to_string());

            for msg in messages {
                let Some(content) = msg.content.as_deref() else {
                    continue;
                };

                // 1) MEDIA:<pfad-oder-url>
                for cap in media_re.captures_iter(content) {
                    let target = cap[1].trim().trim_matches('"').trim_matches('\'');
                    Self::push_extracted_target(
                        target,
                        None,
                        "session_media",
                        &sess.id,
                        sess_title.as_deref(),
                        &fallback_time,
                        &mut seen,
                        &mut out,
                    );
                }

                // 2) Markdown links/images ![alt](target) oder [label](target)
                for cap in md_re.captures_iter(content) {
                    let label = cap[1].trim();
                    let target = cap[2].trim();
                    Self::push_extracted_target(
                        target,
                        (!label.is_empty()).then_some(label),
                        "session_markdown",
                        &sess.id,
                        sess_title.as_deref(),
                        &fallback_time,
                        &mut seen,
                        &mut out,
                    );
                }

                // 3) Standalone URLs
                for m in url_re.find_iter(content) {
                    let raw = m.as_str().trim_end_matches(['.', ',', ';', ':']);
                    if seen.insert(raw.to_string()) {
                        let name = raw
                            .rsplit('/')
                            .find(|s| !s.is_empty())
                            .unwrap_or(raw)
                            .chars()
                            .take(64)
                            .collect::<String>();
                        out.push(ArtifactItem {
                            id: format!("{:x}", stable_hash(raw)),
                            name,
                            path: raw.to_string(),
                            kind: "links".to_string(),
                            size_bytes: 0,
                            size_formatted: "Link".to_string(),
                            modified: fallback_time.clone(),
                            snippet: Some(raw.to_string()),
                            mime_type: Some("text/uri-list".to_string()),
                            source: Some("session_link".to_string()),
                            session_id: Some(sess.id.clone()),
                            session_title: sess_title.clone(),
                            url: Some(raw.to_string()),
                        });
                    }
                }

                // 4) Inline ```html / ```svg Code-Blöcke aus Assistenten-Antworten materialisieren
                if matches!(msg.role, hermes_types::Role::Assistant) {
                    for cap in fence_re.captures_iter(content) {
                        let lang = cap[1].to_ascii_lowercase();
                        let code = cap[2].trim();
                        if code.len() < 40 {
                            continue;
                        }
                        let is_svg = lang == "svg";
                        if is_svg && !code.to_ascii_lowercase().contains("<svg") {
                            continue;
                        }
                        if !is_svg && !looks_like_html_fragment(code) {
                            continue;
                        }
                        let ext = if is_svg { "svg" } else { "html" };
                        let title_hint = Self::extract_title_hint(code, ext)
                            .or_else(|| sess_title.clone())
                            .unwrap_or_else(|| {
                                format!("chat-{}", sess.id.chars().take(8).collect::<String>())
                            });
                        let slug = Self::slugify_title(&title_hint);
                        let hash8 = format!("{:08x}", stable_hash(code) & 0xffff_ffff);
                        let dest = gen_dir.join(format!("{slug}-{hash8}.{ext}"));
                        let key = normalize_artifact_key(&dest.to_string_lossy());
                        if dismissed.contains(&key)
                            || dismissed.contains(&dest.to_string_lossy().to_string())
                        {
                            continue;
                        }
                        if !dest.exists() {
                            let _ = fs::create_dir_all(&gen_dir);
                            let _ = fs::write(&dest, code);
                        }
                        if seen.insert(key)
                            && let Some(mut item) = Self::item_from_path(&dest)
                        {
                            item.source = Some(if is_svg {
                                "session_svg".to_string()
                            } else {
                                "session_html".to_string()
                            });
                            item.session_id = Some(sess.id.clone());
                            item.session_title = sess_title.clone();
                            out.push(item);
                        }
                    }
                }

                // 5) Direkte lokale Dateipfade (Windows `C:\...` & POSIX `/...`) (*.html, *.svg, *.pdf, Bilder) in Nachrichten
                let mut local_candidates: Vec<&str> = Vec::new();
                for cap in win_path_re.captures_iter(content) {
                    if let Some(m) = cap.get(1) {
                        local_candidates.push(m.as_str());
                    }
                }
                for cap in posix_path_re.captures_iter(content) {
                    if let Some(m) = cap.get(1) {
                        let valid_prefix = m.start() == 0
                            || content[..m.start()]
                                .chars()
                                .next_back()
                                .is_some_and(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '`'));
                        if valid_prefix {
                            local_candidates.push(m.as_str());
                        }
                    }
                }
                for cand in local_candidates {
                    let raw = cand.trim_end_matches(['.', ',', ';', ':']);
                    let p = Path::new(raw);
                    if !p.is_file() {
                        continue;
                    }
                    if crate::is_unsafe_unc_or_device_path(p) || guardrails.path_blocked(raw) {
                        continue;
                    }
                    let key = normalize_artifact_key(raw);
                    if dismissed.contains(&key) || dismissed.contains(raw) {
                        continue;
                    }
                    if let Ok(canon) = p.canonicalize() {
                        let canon_str = canon.to_string_lossy();
                        let stripped = canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str);
                        if guardrails.path_blocked(&canon_str) || guardrails.path_blocked(stripped) {
                            continue;
                        }
                        let canon_key = normalize_artifact_key(&canon_str);
                        if dismissed.contains(&canon_key) {
                            continue;
                        }
                        if !Self::is_within_allowed_roots(p) && registered.insert(canon_key) {
                            registered_dirty = true;
                        }
                    }
                    if seen.insert(key)
                        && let Some(mut item) = Self::item_from_path(p)
                    {
                        item.source = Some("session_file".to_string());
                        item.session_id = Some(sess.id.clone());
                        item.session_title = sess_title.clone();
                        out.push(item);
                    }
                }
            }
        }

        if registered_dirty {
            Self::save_registered_paths(db, &registered);
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn push_extracted_target(
        target: &str,
        label: Option<&str>,
        source: &str,
        session_id: &str,
        session_title: Option<&str>,
        fallback_time: &str,
        seen: &mut HashSet<String>,
        out: &mut Vec<ArtifactItem>,
    ) {
        if target.is_empty() || target.starts_with('#') || target.starts_with("javascript:") {
            return;
        }
        if target.starts_with("http://") || target.starts_with("https://") {
            let clean = target.trim_end_matches(['.', ',', ';']);
            if seen.insert(clean.to_string()) {
                let kind = infer_kind_from_name(clean);
                out.push(ArtifactItem {
                    id: format!("{:x}", stable_hash(clean)),
                    name: label
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            clean
                                .rsplit('/')
                                .find(|s| !s.is_empty())
                                .unwrap_or(clean)
                                .chars()
                                .take(64)
                                .collect()
                        }),
                    path: clean.to_string(),
                    kind: if kind == "other" { "links".to_string() } else { kind },
                    size_bytes: 0,
                    size_formatted: "Link".to_string(),
                    modified: fallback_time.to_string(),
                    snippet: Some(clean.to_string()),
                    mime_type: Some("text/uri-list".to_string()),
                    source: Some(source.to_string()),
                    session_id: Some(session_id.to_string()),
                    session_title: session_title.map(str::to_string),
                    url: Some(clean.to_string()),
                });
            }
            return;
        }

        let cleaned = target.strip_prefix("file:///").or_else(|| target.strip_prefix("file://")).unwrap_or(target);
        let p = Path::new(cleaned);
        if p.exists() && Self::is_within_allowed_roots(p) {
            let key = normalize_artifact_key(&p.to_string_lossy());
            if seen.insert(key)
                && let Some(mut item) = Self::item_from_path(p)
            {
                item.source = Some(source.to_string());
                item.session_id = Some(session_id.to_string());
                item.session_title = session_title.map(str::to_string);
                out.push(item);
            }
        }
    }

    pub fn item_from_path(path: &Path) -> Option<ArtifactItem> {
        let meta = fs::metadata(path).ok()?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        let name = path.file_name()?.to_string_lossy().to_string();

        let kind = infer_kind_from_ext(&ext);
        let mime_type = mime_from_ext(&ext).map(str::to_string);

        let size_bytes = meta.len();
        let size_formatted = if size_bytes < 1024 {
            format!("{} B", size_bytes)
        } else if size_bytes < 1024 * 1024 {
            format!("{:.1} KB", size_bytes as f64 / 1024.0)
        } else {
            format!("{:.1} MB", size_bytes as f64 / (1024.0 * 1024.0))
        };

        let modified = meta
            .modified()
            .ok()
            .and_then(|m| {
                chrono::DateTime::<chrono::Utc>::from(m)
                    .format("%Y-%m-%d %H:%M")
                    .to_string()
                    .into()
            })
            .unwrap_or_else(|| "Unbekannt".to_string());

        const MAX_SNIPPET_FILE_BYTES: u64 = 16 * 1024 * 1024;
        let snippet = if (kind == "markdown" || kind == "code" || ext == "svg")
            && size_bytes <= MAX_SNIPPET_FILE_BYTES
        {
            fs::read_to_string(path)
                .ok()
                .map(|s| s.lines().take(6).collect::<Vec<&str>>().join("\n"))
        } else {
            None
        };

        Some(ArtifactItem {
            // L-05: Stabiler Hash (FNV-1a) statt prozess-zufälligem DefaultHasher — IDs bleiben über Runs erhalten.
            id: format!("{:x}", stable_hash(&path.to_string_lossy())),
            name,
            path: path.to_string_lossy().to_string(),
            kind: kind.to_string(),
            size_bytes,
            size_formatted,
            modified,
            snippet,
            mime_type,
            source: Some("disk".to_string()),
            session_id: None,
            session_title: None,
            url: None,
        })
    }

    pub fn read_content(path_str: &str) -> Result<String, String> {
        Self::read_content_with_db(path_str, None)
    }

    pub fn read_content_with_db(
        path_str: &str,
        db: Option<&hermes_state::StateDb>,
    ) -> Result<String, String> {
        let p = Path::new(path_str);
        if !p.exists() {
            return Err("Datei existiert nicht".to_string());
        }
        // H-02: Nur Dateien innerhalb der erlaubten Artefakt-Wurzeln oder registrierter Session-Pfade lesen
        if !Self::is_allowed_for_read(p, db) {
            return Err("Pfad liegt außerhalb der erlaubten Artefakt-Verzeichnisse".to_string());
        }

        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if let Ok(meta) = fs::metadata(p)
            && meta.len() > MAX_PREVIEW_BYTES
        {
            return Err(format!(
                "Datei zu groß für Inline-Vorschau ({} MB > {} MB)",
                meta.len() / 1024 / 1024,
                MAX_PREVIEW_BYTES / 1024 / 1024
            ));
        }
        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "pdf"
        ) {
            // M-04: Echte Base64-Vorschau für Rasterbilder + PDFs
            let bytes = fs::read(p).map_err(|e| e.to_string())?;
            if bytes.len() as u64 > MAX_PREVIEW_BYTES {
                return Err(format!(
                    "Datei zu groß für Inline-Vorschau ({} MB > {} MB)",
                    bytes.len() / 1024 / 1024,
                    MAX_PREVIEW_BYTES / 1024 / 1024
                ));
            }
            let mime = mime_from_ext(&ext).unwrap_or("application/octet-stream");
            Ok(format!("data:{};base64,{}", mime, base64_encode(&bytes)))
        } else {
            fs::read_to_string(p).map_err(|e| e.to_string())
        }
    }

    /// Schreibt HTML-Vorschau in `<primary_artifacts_dir>/generated/` (damit sie bei Artefakten erscheint) und öffnet sie optional im Browser.
    pub fn open_temp_html(html: &str, open_browser: bool) -> Result<String, String> {
        let gen_dir = Self::primary_artifacts_dir().join("generated");
        fs::create_dir_all(&gen_dir).map_err(|e| e.to_string())?;
        let title_hint = Self::extract_title_hint(html, "html");
        let slug = Self::slugify_title(title_hint.as_deref().unwrap_or("preview"));
        let filename = format!("{slug}-{:08x}.html", stable_hash(html) & 0xffff_ffff);
        let path = gen_dir.join(filename);
        fs::write(&path, html).map_err(|e| e.to_string())?;
        if open_browser {
            #[cfg(target_os = "windows")]
            {
                let mut cmd = std::process::Command::new("explorer");
                cmd.arg(&path);
                hermes_tools::sandbox::spawn_detached_child(&mut cmd)
                    .map_err(|e| e.to_string())?;
            }
            #[cfg(target_os = "macos")]
            {
                let _ = std::process::Command::new("open").arg(&path).spawn();
            }
            #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
            {
                let _ = std::process::Command::new("xdg-open").arg(&path).spawn();
            }
        }
        Ok(path.to_string_lossy().to_string())
    }

    pub fn open_external(path_str: &str) -> Result<(), String> {
        Self::open_external_with_db(path_str, None)
    }

    pub fn open_external_with_db(
        path_str: &str,
        db: Option<&hermes_state::StateDb>,
    ) -> Result<(), String> {
        let p = Path::new(path_str);
        if !p.exists() {
            return Err("Datei existiert nicht".to_string());
        }
        // H-02: Nur Dateien innerhalb der erlaubten Artefakt-Wurzeln oder registrierter Session-Pfade öffnen
        if !Self::is_allowed_for_read(p, db) {
            return Err("Pfad liegt außerhalb der erlaubten Artefakt-Verzeichnisse".to_string());
        }

        #[cfg(target_os = "windows")]
        {
            let mut cmd = std::process::Command::new("explorer");
            cmd.arg(p);
            hermes_tools::sandbox::spawn_detached_child(&mut cmd)
                .map_err(|e| e.to_string())?;
        }
        // L-03: Nicht-Windows-Fallback (best effort)
        #[cfg(not(target_os = "windows"))]
        {
            let _ = std::process::Command::new("xdg-open").arg(p).spawn();
        }

        Ok(())
    }

    pub fn delete(path_str: &str) -> Result<(), String> {
        Self::delete_with_db(path_str, None)
    }

    pub fn delete_with_db(
        path_str: &str,
        db: Option<&hermes_state::StateDb>,
    ) -> Result<(), String> {
        let trimmed = path_str.trim();
        if trimmed.is_empty() {
            return Err("Leerer Artefakt-Pfad".to_string());
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            if let Some(db) = db {
                let mut dismissed = Self::load_dismissed_set(db);
                dismissed.insert(trimmed.to_string());
                Self::save_dismissed_set(db, &dismissed);
                return Ok(());
            }
            return Err("Link-Artefakt benötigt DB-Kontext zum Ausblenden".to_string());
        }

        let p = Path::new(trimmed);
        if p.exists() {
            // H-02: Nur Dateien innerhalb der erlaubten Artefakt-Wurzeln löschen;
            // extern registrierte Session-Dateien nur aus der Artefakt-Liste ausblenden!
            if Self::is_within_allowed_roots(p) {
                fs::remove_file(p).map_err(|e| e.to_string())?;
                if let Some(db) = db {
                    let mut dismissed = Self::load_dismissed_set(db);
                    dismissed.insert(normalize_artifact_key(trimmed));
                    dismissed.insert(trimmed.to_string());
                    Self::save_dismissed_set(db, &dismissed);
                }
                return Ok(());
            } else if let Some(db) = db
                && Self::is_allowed_for_read(p, Some(db))
            {
                let mut registered = Self::load_registered_paths(db);
                let norm = normalize_artifact_key(trimmed);
                registered.remove(&norm);
                if let Ok(canon) = p.canonicalize() {
                    registered.remove(&normalize_artifact_key(&canon.to_string_lossy()));
                }
                Self::save_registered_paths(db, &registered);

                let mut dismissed = Self::load_dismissed_set(db);
                dismissed.insert(norm);
                dismissed.insert(trimmed.to_string());
                Self::save_dismissed_set(db, &dismissed);
                return Ok(());
            } else {
                return Err("Pfad liegt außerhalb der erlaubten Artefakt-Verzeichnisse".to_string());
            }
        }

        if let Some(db) = db {
            let mut dismissed = Self::load_dismissed_set(db);
            dismissed.insert(normalize_artifact_key(trimmed));
            dismissed.insert(trimmed.to_string());
            Self::save_dismissed_set(db, &dismissed);
            return Ok(());
        }
        Err("Datei existiert nicht".to_string())
    }

    /// Löscht alle lokalen Artefakt-Dateien in den erlaubten Verzeichnissen und blendet Session-Links / externe Pfade aus.
    pub fn clear_all_with_db(db: Option<&hermes_state::StateDb>) -> Result<usize, String> {
        let current = Self::list_with_db(db);
        let count = current.len();
        let mut dismissed = db.map(Self::load_dismissed_set).unwrap_or_default();
        for item in &current {
            if let Some(u) = &item.url {
                dismissed.insert(u.clone());
            }
            dismissed.insert(item.path.clone());
            dismissed.insert(normalize_artifact_key(&item.path));
            let p = Path::new(&item.path);
            if p.is_file() && Self::is_within_allowed_roots(p) {
                let _ = fs::remove_file(p);
            }
        }
        if let Some(db) = db {
            Self::save_registered_paths(db, &HashSet::new());
            Self::save_dismissed_set(db, &dismissed);
        }
        Ok(count)
    }
}

/// M-04: Maximale Größe für Bild-Vorschauen (Bytes) — größere Dateien werden nicht inline geladen.
const MAX_PREVIEW_BYTES: u64 = 10 * 1024 * 1024;

/// M-04: Einfacher Base64-Encoder (ohne externe Dependency) für Bildvorschauen.
fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[(n >> 18 & 63) as usize] as char);
        out.push(CHARS[(n >> 12 & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(CHARS[(n >> 6 & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(CHARS[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// L-05: FNV-1a 64-Bit — deterministisch über Prozesse hinweg (DefaultHasher ist prozess-zufällig).
fn stable_hash(s: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn normalize_artifact_key(p: &str) -> String {
    Path::new(p)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(p))
        .to_string_lossy()
        .replace('\\', "/")
        .to_lowercase()
}

fn looks_like_html_fragment(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.contains("<!doctype html")
        || lower.contains("<html")
        || lower.contains("<body")
        || lower.contains("<div")
        || lower.contains("<table")
        || lower.contains("<canvas")
        || lower.contains("<style")
        || lower.contains("<script")
        || lower.contains("<section")
        || lower.contains("<main")
        || lower.contains("<h1")
}

fn infer_kind_from_ext(ext: &str) -> &'static str {
    match ext {
        "md" | "markdown" | "txt" => "markdown",
        "rs" | "py" | "js" | "jsx" | "ts" | "tsx" | "json" | "toml" | "yaml" | "yml" | "ps1"
        | "bat" | "sh" | "html" | "htm" | "css" | "sql" | "xml" => "code",
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "bmp" | "ico" => "images",
        "pdf" | "doc" | "docx" | "odt" | "rtf" | "csv" | "xlsx" => "documents",
        _ => "other",
    }
}

fn infer_kind_from_name(name_or_url: &str) -> String {
    let clean = name_or_url.split(['?', '#']).next().unwrap_or(name_or_url);
    let ext = clean
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    infer_kind_from_ext(&ext).to_string()
}

fn mime_from_ext(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "md" | "markdown" => "text/markdown",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" => "application/json",
        "txt" => "text/plain",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_types::{Message, Role};

    #[test]
    fn test_base64_encode() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn test_stable_hash_deterministic() {
        assert_eq!(stable_hash("abc"), stable_hash("abc"));
        assert_ne!(stable_hash("abc"), stable_hash("abd"));
    }

    #[test]
    fn test_svg_and_pdf_and_root_guard() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let artifacts_dir = tmp.path().join("artifacts");
        fs::create_dir_all(&artifacts_dir).unwrap();

        let svg_path = artifacts_dir.join("diagram.svg");
        fs::write(&svg_path, "<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"5\"/></svg>").unwrap();

        let pdf_path = artifacts_dir.join("report.pdf");
        fs::write(&pdf_path, b"%PDF-1.4 mock").unwrap();

        let outside_dir = tempfile::tempdir().unwrap();
        let outside = outside_dir.path().join("secret.txt");
        fs::write(&outside, "secret").unwrap();

        crate::test_env::with_var("HERMES_RUST_DIR", tmp.path(), || {
            let items = ArtifactsManager::list();
            let svg_item = items.iter().find(|i| i.name == "diagram.svg").unwrap();
            assert_eq!(svg_item.kind, "images");
            assert_eq!(svg_item.mime_type.as_deref(), Some("image/svg+xml"));

            let svg_content = ArtifactsManager::read_content(&svg_item.path).unwrap();
            assert!(svg_content.contains("<svg"), "SVG wird als UTF-8-Text geliefert");

            let pdf_item = items.iter().find(|i| i.name == "report.pdf").unwrap();
            assert_eq!(pdf_item.kind, "documents");
            let pdf_content = ArtifactsManager::read_content(&pdf_item.path).unwrap();
            assert!(pdf_content.starts_with("data:application/pdf;base64,"));

            assert!(ArtifactsManager::read_content(&outside.to_string_lossy()).is_err());
        });
    }

    #[test]
    fn test_collect_from_db_extracts_media_links_and_local_files() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let media_dir = tmp.path().join("media");
        fs::create_dir_all(&media_dir).unwrap();
        let shot = media_dir.join("preview.png");
        fs::write(&shot, b"\x89PNG\r\n\x1a\n").unwrap();

        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.create_session("sess-art-1", "desktop", Some("test-model")).unwrap();
        let body = format!(
            "Hier ist das Ergebnis:\nMEDIA:{}\nSiehe auch [Doku](https://example.org/docs/guide.html) und https://rust-lang.org/",
            shot.display()
        );
        let msg = Message {
            id: "m1".to_string(),
            role: Role::Assistant,
            content: Some(body),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("sess-art-1", &msg).unwrap();

        crate::test_env::with_var("RUSTY_HERMES_HOME", tmp.path(), || {
            let items = ArtifactsManager::list_with_db(Some(&db));
            let shot_item = items.iter().find(|i| i.name == "preview.png").unwrap();
            assert_eq!(shot_item.session_id.as_deref(), Some("sess-art-1"));
            assert_eq!(shot_item.kind, "images");

            assert!(
                items.iter().any(|i| i.url.as_deref() == Some("https://example.org/docs/guide.html")),
                "Markdown-URL sollte extrahiert werden"
            );
            assert!(
                items.iter().any(|i| i.url.as_deref() == Some("https://rust-lang.org/")),
                "Freistehende URL sollte extrahiert werden"
            );
        });
    }

    #[test]
    fn test_save_generated_and_extract_html_and_external_file() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let ext_dir = tempfile::tempdir().unwrap();
        let ext_html = ext_dir.path().join("wetter-solingen.html");
        fs::write(&ext_html, "<html><title>Wetter Solingen</title><body><h1>Solingen</h1></body></html>").unwrap();

        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.create_session("sess-html-1", "desktop", Some("test-model")).unwrap();
        let msg = Message {
            id: "m-html".to_string(),
            role: Role::Assistant,
            content: Some(format!(
                "Fertig! Gespeichert unter {}.\n\n```html\n<!doctype html><html><head><title>Dashboard</title></head><body><div>OK</div></body></html>\n```",
                ext_html.display()
            )),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("sess-html-1", &msg).unwrap();

        crate::test_env::with_var("RUSTY_HERMES_HOME", tmp.path(), || {
            let saved = ArtifactsManager::save_generated(
                Some("Mein View"),
                Some("html"),
                Some("html"),
                "<html><title>Mein View</title><body><p>Hallo</p></body></html>",
                Some(&db),
            )
            .unwrap();
            assert_eq!(saved.kind, "code");
            assert!(Path::new(&saved.path).exists());

            let items = ArtifactsManager::list_with_db(Some(&db));
            assert!(items.iter().any(|i| i.path == saved.path));
            assert!(
                items.iter().any(|i| i.source.as_deref() == Some("session_html")),
                "Inline HTML codeblock should be materialized into artifacts"
            );
            let ext_item = items
                .iter()
                .find(|i| i.name == "wetter-solingen.html")
                .expect("External Windows .html path from session should appear in artifacts");

            let loaded = ArtifactsManager::read_content_with_db(&ext_item.path, Some(&db)).unwrap();
            assert!(loaded.contains("Wetter Solingen"));

            // Deleting an external registered file must dismiss it without deleting user's file on disk
            ArtifactsManager::delete_with_db(&ext_item.path, Some(&db)).unwrap();
            assert!(ext_html.exists(), "External user file must never be deleted from disk");
            let items_after = ArtifactsManager::list_with_db(Some(&db));
            assert!(!items_after.iter().any(|i| i.name == "wetter-solingen.html"));
        });
    }
}
