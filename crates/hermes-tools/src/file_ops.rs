//! Phase 1: Datei-Tools für den Agenten — Parität zum Original-Hermes.
//!
//! - [`search_files`]: Content-Suche (Regex) und Dateisuche (Glob), pure Rust (walkdir + regex).
//! - [`patch_file`]: Fuzzy Find-&-Replace mit Eindeutigkeitsregel (exakt → whitespace-normalisiert).

use anyhow::{Context, Result, anyhow};
use std::path::Path;

/// v0.5.13 (Audit C2/H8): Öffnet eine reguläre Datei schreibend ohne Symlinks zu folgen
/// (`O_NOFOLLOW` auf Unix + `symlink_metadata`-Prüfung auf allen Plattformen).
/// Bei `create_new_only = true` wird `create_new(true)` atomar erzwungen (TOCTOU-sicher).
pub fn write_file_no_symlink(
    path: &Path,
    data: &[u8],
    create_new_only: bool,
) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(path, &meta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Schreibzugriff auf Symlink/Junction blockiert",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Zielpfad ist keine reguläre Datei",
            ));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if create_new_only {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Geöffnetes Schreibziel ist keine reguläre Datei",
        ));
    }
    file.write_all(data)?;
    file.flush()
}

/// v0.5.13 (Audit H8/H10): Öffnet eine reguläre Datei lesend ohne Symlinks zu folgen
/// (`O_NOFOLLOW` auf Unix + `symlink_metadata`-Prüfung + Handle-Regular-File-Check).
pub fn open_file_read_no_symlink(path: &Path) -> std::io::Result<std::fs::File> {
    let meta = std::fs::symlink_metadata(path)?;
    if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(path, &meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Lesezugriff über Symlink/Junction blockiert",
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Quellpfad ist keine reguläre Datei",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Geöffnete Quelldatei ist keine reguläre Datei",
        ));
    }
    Ok(file)
}

/// v0.5.18 (Audit HIGH-3): Entfernt eine reguläre Datei unterhalb `root` anhand validierter
/// relativer Pfadsegmente ohne Symlink-/Junction-Verfolgung (TOCTOU-arm: unter Unix per
/// `openat(O_DIRECTORY | O_NOFOLLOW)` + `unlinkat`, unter Windows mit komponentenweiser
/// Reparse-Point-Prüfung & kanonischem Eltern-Check).
pub fn remove_file_under_root_no_symlink(root: &Path, rel_segments: &[&str]) -> std::io::Result<()> {
    if rel_segments.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Relativer Dateipfad darf nicht leer sein",
        ));
    }
    for &seg in rel_segments {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains(['/', '\\', '\0', ':', '\r', '\n'])
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || crate::guardrails::GuardrailConfig::is_windows_reserved_device_segment(seg)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Ungültiges Pfadsegment beim Löschen",
            ));
        }
    }
    let root_meta = std::fs::symlink_metadata(root)?;
    if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(root, &root_meta)
        || !root_meta.is_dir()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Root-Verzeichnis ist Symlink/Junction oder kein Ordner",
        ));
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        struct OwnedFd(libc::c_int);
        impl Drop for OwnedFd {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        libc::close(self.0);
                    }
                }
            }
        }
        let root_c = CString::new(root.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL im Root-Pfad")
        })?;
        let raw_root = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_root < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut dir_fd = OwnedFd(raw_root);
        let (parents, leaf_slice) = rel_segments.split_at(rel_segments.len() - 1);
        for &seg in parents {
            let seg_c = CString::new(seg.as_bytes()).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL im Segment")
            })?;
            let next_raw = unsafe {
                libc::openat(
                    dir_fd.0,
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                return Err(std::io::Error::last_os_error());
            }
            dir_fd = OwnedFd(next_raw);
        }
        let leaf_c = CString::new(leaf_slice[0].as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL im Dateinamen")
        })?;
        // Prüfen, dass das Ziel kein Symlink/Verzeichnis ist (`fstatat(..., AT_SYMLINK_NOFOLLOW)`).
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd.0, leaf_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Ziel ist keine reguläre Datei",
            ));
        }
        if unsafe { libc::unlinkat(dir_fd.0, leaf_c.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        let root_canon = std::fs::canonicalize(root)?;
        let mut cur = root.to_path_buf();
        let (parents, leaf_slice) = rel_segments.split_at(rel_segments.len() - 1);
        for &seg in parents {
            cur.push(seg);
            let m = std::fs::symlink_metadata(&cur)?;
            if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(&cur, &m) || !m.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Zwischenordner ist Symlink/Junction",
                ));
            }
        }
        let parent_canon = std::fs::canonicalize(&cur)?;
        if !parent_canon.starts_with(&root_canon) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Elternpfad liegt außerhalb des Root-Verzeichnisses",
            ));
        }
        let target = parent_canon.join(leaf_slice[0]);
        let meta = std::fs::symlink_metadata(&target)?;
        if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(&target, &meta) || !meta.is_file()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Ziel ist ein Symlink/Junction oder keine reguläre Datei",
            ));
        }
        std::fs::remove_file(&target)
    }
}

/// Verzeichnisse, die bei der Suche übersprungen (und per `.filter_entry` direkt geprunt)
/// werden — verhindert minutenlange Scans über Build-/Binary-/Graph-Ordner (v0.6.0).
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".vs",
    ".idea",
    ".diff",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    ".tox",
    "node_modules",
    "target",
    "__pycache__",
    "dist",
    "build",
    "coverage",
    "bin",
    "obj",
    "release",
    "debug",
    "packages",
    "testresults",
    "graphify-out",
    "vendor",
    "deploy",
];

/// Maximale Dateigröße für `search_files` (target='content'): 5 MiB (verhindert Hänger/OOM bei Logs & DBs).
const MAX_SEARCH_CONTENT_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Offensichtlich binäre Dateiendungen, die im Content-Modus ohne `open()` übersprungen werden.
const SKIP_BINARY_EXTS: &[&str] = &[
    "dll", "exe", "pdb", "obj", "lib", "so", "dylib", "a", "o", "class", "jar", "zip", "7z",
    "rar", "gz", "tar", "nupkg", "msi", "iso", "db", "sqlite", "sqlite3", "db-wal", "db-shm",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "mp3", "mp4", "wav", "avi", "mov", "pdf",
    "woff", "woff2", "ttf", "otf", "eot",
];

fn is_skipped_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SKIP_DIRS.iter().any(|&d| d == lower)
}

fn has_skipped_binary_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            let low = ext.to_ascii_lowercase();
            SKIP_BINARY_EXTS.iter().any(|&b| b == low)
        })
}

/// Wandelt einen einfachen Glob (`*`, `?`) in eine case-insensitive Regex um (v0.6.2).
fn glob_to_regex(glob: &str) -> String {
    let mut re = String::with_capacity(glob.len() + 12);
    re.push_str("(?i)^");
    for c in glob.chars() {
        match c {
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c if ".+^$()[]{}|\\".contains(c) => {
                re.push('\\');
                re.push(c);
            }
            c => re.push(c),
        }
    }
    re.push('$');
    re
}

/// Wandelt einen Ausschluss-Glob (`**`, `*`, `?` oder bloßen Ordner-/Dateinamen) in eine
/// case-insensitive Regex für relative Pfade (`a/b/c`) bzw. einzelne Pfadsegmente um.
fn compile_exclude_patterns(patterns: &[String]) -> Vec<regex::Regex> {
    let mut compiled = Vec::new();
    for raw in patterns.iter().take(32) {
        let p = raw.trim().replace('\\', "/");
        let p = p.trim_start_matches("./").trim_matches('/');
        if p.is_empty() {
            continue;
        }
        let has_slash = p.contains('/');
        let has_glob = p.contains('*') || p.contains('?');
        let regex_str = if !has_slash && !has_glob {
            // Bloßer Ordner-/Dateiname (z. B. "Deploy"): matcht Segment überall im Pfad
            let esc = regex::escape(p);
            format!(r"(?i)^(?:.*/)?{esc}(?:/.*)?$")
        } else {
            let mut body = String::with_capacity(p.len() * 2 + 16);
            let chars: Vec<char> = p.chars().collect();
            let mut i = 0usize;
            while i < chars.len() {
                if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '*' {
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        body.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        body.push_str(".*");
                        i += 2;
                    }
                } else {
                    match chars[i] {
                        '*' => body.push_str("[^/]*"),
                        '?' => body.push_str("[^/]"),
                        c if ".+^$()[]{}|\\".contains(c) => {
                            body.push('\\');
                            body.push(c);
                        }
                        c => body.push(c),
                    }
                    i += 1;
                }
            }
            if has_slash {
                // `Deploy/**` soll sowohl das Verzeichnis `Deploy` selbst (für Dir-Pruning) als auch Kinder matchen
                if let Some(dir_prefix) = p.strip_suffix("/**")
                    && !dir_prefix.is_empty()
                    && !dir_prefix.contains('*')
                    && !dir_prefix.contains('?')
                {
                    let esc = regex::escape(dir_prefix);
                    format!(r"(?i)^(?:.*/)?{esc}(?:/.*)?$")
                } else {
                    format!(r"(?i)^(?:.*/)?{body}$")
                }
            } else {
                format!(r"(?i)^(?:.*/)?{body}(?:/.*)?$")
            }
        };
        if let Ok(re) = regex::Regex::new(&regex_str) {
            compiled.push(re);
        }
    }
    compiled
}

fn matches_any_exclude(rel_path_slash: &str, name: &str, excludes: &[regex::Regex]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    excludes
        .iter()
        .any(|re| re.is_match(rel_path_slash) || re.is_match(name))
}

/// Zentriert ein max. 300 Zeichen langes Zeilen-Snippet um den ersten Regex-Treffer, damit
/// Treffer am Ende langer Zeilen nicht abgeschnitten werden.
fn extract_match_centered_snippet(line: &str, match_byte_start: usize) -> String {
    const MAX_SNIPPET_CHARS: usize = 300;
    let total_chars = line.chars().count();
    if total_chars <= MAX_SNIPPET_CHARS {
        return line.trim_end().to_string();
    }
    let safe_byte = if line.is_char_boundary(match_byte_start) {
        match_byte_start
    } else {
        0
    };
    let match_char_idx = line[..safe_byte].chars().count();
    if match_char_idx < 200 {
        let head: String = line.chars().take(MAX_SNIPPET_CHARS).collect();
        return format!("{}…", head.trim_end());
    }
    let start_char = match_char_idx.saturating_sub(80);
    let end_char = (start_char + MAX_SNIPPET_CHARS).min(total_chars);
    let slice: String = line
        .chars()
        .skip(start_char)
        .take(end_char.saturating_sub(start_char))
        .collect();
    let suffix = if end_char < total_chars { "…" } else { "" };
    format!("…{}{}", slice.trim_end(), suffix)
}

/// Standard-Wall-Clock-Timeout für `search_files` (verhindert 10-Minuten-Hänger in Riesen-Bäumen).
pub const DEFAULT_SEARCH_TIMEOUT_SECS: u64 = 45;

/// Erweiterte Such-Optionen (Ausschluss-Globs, Case-Insensitivity & Wall-Clock-Timeout)
/// für [`search_files_with_guardrails_ext`].
#[derive(Debug, Clone)]
pub struct SearchExtOptions {
    pub exclude: Vec<String>,
    pub timeout: Option<std::time::Duration>,
    pub case_insensitive: bool,
}

impl Default for SearchExtOptions {
    fn default() -> Self {
        Self {
            exclude: Vec::new(),
            timeout: Some(std::time::Duration::from_secs(DEFAULT_SEARCH_TIMEOUT_SECS)),
            case_insensitive: false,
        }
    }
}

/// Prüft, ob rohe Dateibytes binär zu sein scheinen (NUL-Byte in den ersten 8 KB).
fn looks_binary_bytes(raw: &[u8]) -> bool {
    raw[..raw.len().min(8192)].contains(&0)
}

/// Phase 1: Such-Optionen für [`search_files`].
pub struct SearchOptions {
    /// Regex (Content-Modus) oder Glob (Files-Modus).
    pub pattern: String,
    /// "content" oder "files".
    pub target: &'static str,
    /// Basisverzeichnis (Standard ".").
    pub path: String,
    /// Optionaler Dateiname-Glob-Filter im Content-Modus (z. B. "*.rs").
    pub file_glob: Option<String>,
    /// Maximale Trefferzahl (Default 50).
    pub limit: usize,
}

/// Führt eine Datei-/Content-Suche aus und liefert ein formatiertes Ergebnis.
pub fn search_files(opts: &SearchOptions) -> Result<String> {
    let default_guard =
        crate::guardrails::GuardrailConfig::from_configs(&std::collections::HashMap::new());
    search_files_with_guardrails(opts, &default_guard)
}

/// Wie [`search_files`], aber mit expliziter [`GuardrailConfig`] aus der aktiven Laufzeitkonfiguration.
pub fn search_files_with_guardrails(
    opts: &SearchOptions,
    guard: &crate::guardrails::GuardrailConfig,
) -> Result<String> {
    search_files_with_guardrails_ext(opts, &SearchExtOptions::default(), guard)
}

/// Erweiterte Suche mit Ausschluss-Globs (`exclude`) und optionalem Wall-Clock-Timeout (Teilergebnisse).
pub fn search_files_with_guardrails_ext(
    opts: &SearchOptions,
    ext: &SearchExtOptions,
    guard: &crate::guardrails::GuardrailConfig,
) -> Result<String> {
    let trimmed = opts.path.trim();
    let target_for_guard = if trimmed.is_empty() { "." } else { trimmed };
    // Audit F4: Strikte Host-Pfad-Prüfung (verhindert virtuelle Präfix-Reinterpretation,
    // z. B. wenn `project_dir == "/shared"` oder ein Caller rohes `"/sandbox/..."` übergibt).
    guard
        .read_allowed_host(target_for_guard)
        .map_err(|e| anyhow!("{e}"))?;

    let resolved_base: std::path::PathBuf = if !target_for_guard.is_empty()
        && !Path::new(target_for_guard).is_absolute()
        && !target_for_guard.starts_with('/')
        && !target_for_guard.starts_with('\\')
        && !(target_for_guard.len() >= 2 && target_for_guard.as_bytes()[1] == b':')
    {
        if let Some(ref proj) = guard.project_dir {
            Path::new(proj).join(target_for_guard)
        } else {
            std::path::PathBuf::from(target_for_guard)
        }
    } else {
        std::path::PathBuf::from(target_for_guard)
    };
    let base = resolved_base.as_path();
    if !base.exists() {
        return Err(anyhow!("Pfad existiert nicht: {}", opts.path));
    }

    let excludes = compile_exclude_patterns(&ext.exclude);
    let deadline = ext.timeout.map(|d| std::time::Instant::now() + d);
    let timeout_secs = ext
        .timeout
        .map(|d| d.as_secs().max(1))
        .unwrap_or(DEFAULT_SEARCH_TIMEOUT_SECS);

    if opts.target == "files" {
        search_files_mode(opts, base, guard, &excludes, deadline, timeout_secs)
    } else {
        search_content_mode(
            opts,
            base,
            guard,
            &excludes,
            deadline,
            timeout_secs,
            ext.case_insensitive,
        )
    }
}

fn search_files_mode(
    opts: &SearchOptions,
    base: &Path,
    guard: &crate::guardrails::GuardrailConfig,
    excludes: &[regex::Regex],
    deadline: Option<std::time::Instant>,
    timeout_secs: u64,
) -> Result<String> {
    let re = regex::Regex::new(&glob_to_regex(&opts.pattern))
        .with_context(|| format!("Ungültiges Glob-Pattern: {}", opts.pattern))?;
    let mut hits: Vec<String> = Vec::new();
    let mut limit_reached = false;
    let mut timed_out = false;
    let mut visited = 0usize;
    for entry in walkdir::WalkDir::new(base)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            let rel_slash = e
                .path()
                .strip_prefix(base)
                .unwrap_or_else(|_| e.path())
                .to_string_lossy()
                .replace('\\', "/");
            if e.file_type().is_dir() && is_skipped_dir_name(&name) {
                return false;
            }
            if matches_any_exclude(&rel_slash, &name, excludes) {
                return false;
            }
            true
        })
        .filter_map(|e| e.ok())
    {
        visited += 1;
        if visited.is_multiple_of(64)
            && deadline.is_some_and(|dl| std::time::Instant::now() >= dl)
        {
            timed_out = true;
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        // v0.6.2 (P0.1): Erst billigen Dateinamen-Glob prüfen, dann teures Win32 canonicalize/read_allowed_host
        // nur auf echten Kandidaten ausführen — identische Security, <50ms statt 45s-Timeout.
        if !re.is_match(&name) {
            continue;
        }
        if guard.read_allowed_host(&p.to_string_lossy()).is_err() {
            continue;
        }
        let rel = p.strip_prefix(base).unwrap_or(p);
        if hits.len() >= opts.limit {
            limit_reached = true;
            break;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let display_path = if rel_str.is_empty() { name.clone() } else { rel_str };
        hits.push(display_path);
    }
    if hits.is_empty() {
        if timed_out {
            return Ok(format!(
                "[Timeout nach {}s — Teilergebnisse (0 Treffer); grenze path/exclude weiter ein]\nKeine Dateien gefunden für Pattern '{}' unter '{}'",
                timeout_secs, opts.pattern, opts.path
            ));
        }
        let mut msg = format!(
            "Keine Dateien gefunden für Pattern '{}' unter '{}'",
            opts.pattern, opts.path
        );
        if opts.pattern.contains('|')
            || opts.pattern.contains('(')
            || opts.pattern.contains('$')
            || opts.pattern.contains('^')
        {
            msg.push_str(
                " (Hinweis: target='files' nutzt einfache Dateinamen-Globs wie '*Foo*.cs' ohne Regex-Metazeichen '|', '(', '^', '$' — für Regex-Suche im Dateiinhalt bitte target='content' verwenden.)",
            );
        }
        Ok(msg)
    } else {
        let mut out = String::new();
        if timed_out {
            out.push_str(&format!(
                "[Timeout nach {}s — Teilergebnisse ({} Datei(en)); grenze path/exclude weiter ein]\n",
                timeout_secs,
                hits.len()
            ));
        } else if limit_reached {
            out.push_str(&format!(
                "[Limit {} erreicht — weitere Dateien abgeschnitten — nutze engeren Pfad/exclude oder höheres limit]\n",
                opts.limit
            ));
        }
        out.push_str(&format!(
            "{} Datei(en) gefunden (Pattern: {}):\n",
            hits.len(),
            opts.pattern
        ));
        for h in &hits {
            out.push_str(&format!("- {}\n", h));
        }
        Ok(out.trim_end().to_string())
    }
}

fn search_content_mode(
    opts: &SearchOptions,
    base: &Path,
    guard: &crate::guardrails::GuardrailConfig,
    excludes: &[regex::Regex],
    deadline: Option<std::time::Instant>,
    timeout_secs: u64,
    case_insensitive: bool,
) -> Result<String> {
    let re = regex::RegexBuilder::new(&opts.pattern)
        .case_insensitive(case_insensitive)
        .build()
        .with_context(|| format!("Ungültiges Regex-Pattern: {}", opts.pattern))?;
    let ci_probe_re = if !case_insensitive && opts.pattern.chars().any(char::is_alphabetic) {
        regex::RegexBuilder::new(&opts.pattern)
            .case_insensitive(true)
            .build()
            .ok()
    } else {
        None
    };
    let glob_re = opts
        .file_glob
        .as_deref()
        .map(|g| regex::Regex::new(&glob_to_regex(g)))
        .transpose()
        .context("Ungültiger file_glob")?;

    let mut hits: Vec<(String, String)> = Vec::new(); // (datei, zeile)
    let mut skipped_large_files: usize = 0;
    let mut ci_only_hits: usize = 0;
    let mut timed_out = false;
    let mut visited = 0usize;

    for entry in walkdir::WalkDir::new(base)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            let rel_slash = e
                .path()
                .strip_prefix(base)
                .unwrap_or_else(|_| e.path())
                .to_string_lossy()
                .replace('\\', "/");
            if e.file_type().is_dir() && is_skipped_dir_name(&name) {
                return false;
            }
            if matches_any_exclude(&rel_slash, &name, excludes) {
                return false;
            }
            true
        })
        .filter_map(|e| e.ok())
    {
        visited += 1;
        if visited.is_multiple_of(32)
            && deadline.is_some_and(|dl| std::time::Instant::now() >= dl)
        {
            timed_out = true;
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        // v0.6.2 (P0.1): Glob-, Binär- und Größenfilter VOR read_allowed_host ausführen,
        // damit Win32-Canonicalize nur für wirklich lesbare Textkandidaten aufgerufen wird.
        if let Some(g) = &glob_re
            && !g.is_match(&name)
        {
            continue;
        }
        if has_skipped_binary_ext(p) {
            continue;
        }
        if entry
            .metadata()
            .is_ok_and(|m| m.len() > MAX_SEARCH_CONTENT_FILE_BYTES)
        {
            if guard.read_allowed_host(&p.to_string_lossy()).is_ok() {
                skipped_large_files += 1;
            }
            continue;
        }
        if guard.read_allowed_host(&p.to_string_lossy()).is_err() {
            continue;
        }
        let Ok(raw_bytes) = std::fs::read(p) else {
            continue;
        };
        if looks_binary_bytes(&raw_bytes) {
            continue;
        }
        let content = match String::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(e) => crate::ToolExecutor::decode_windows_console_bytes(&e.into_bytes()),
        };
        let rel = p.strip_prefix(base).unwrap_or(p);
        let rel_raw = rel.to_string_lossy().replace('\\', "/");
        let rel_str = if rel_raw.is_empty() {
            if name.is_empty() {
                p.to_string_lossy().replace('\\', "/")
            } else {
                name.clone()
            }
        } else {
            rel_raw
        };
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = re.find(line) {
                if hits.len() >= opts.limit {
                    let files = distinct_file_count(&hits);
                    return Ok(format!(
                        "[Limit {} erreicht — weitere Treffer abgeschnitten]\n{} Treffer in {} Datei(en):\n{}",
                        opts.limit,
                        hits.len(),
                        files,
                        hits.iter()
                            .map(|(f, l)| format!("{}:{}", f, l))
                            .collect::<Vec<_>>()
                            .join("\n")
                    ));
                }
                let snippet = extract_match_centered_snippet(line, m.start());
                hits.push((rel_str.clone(), format!("{}:{}", idx + 1, snippet)));
            } else if hits.is_empty()
                && ci_only_hits < 100
                && let Some(ref ci_re) = ci_probe_re
                && ci_re.is_match(line)
            {
                ci_only_hits += 1;
            }
        }
    }

    let skipped_note = if skipped_large_files > 0 {
        format!(
            "\n[Hinweis: {} Datei(en) > 5 MiB übersprungen — bei Bedarf gezielt mit fs_read(offset/limit) prüfen]",
            skipped_large_files
        )
    } else {
        String::new()
    };
    let ci_note = if hits.is_empty() && !timed_out && ci_only_hits > 0 {
        format!(
            "\n[Hinweis: 0 exakte Treffer, aber {}{} Treffer bei ignorierter Groß-/Kleinschreibung — setze case_insensitive=true]",
            ci_only_hits,
            if ci_only_hits >= 100 { "+" } else { "" }
        )
    } else {
        String::new()
    };
    if hits.is_empty() {
        if timed_out {
            return Ok(format!(
                "[Timeout nach {}s — Teilergebnisse (0 Treffer); grenze path/file_glob/exclude weiter ein]\nKeine Treffer für Pattern '{}' unter '{}'{}",
                timeout_secs, opts.pattern, opts.path, skipped_note
            ));
        }
        Ok(format!(
            "Keine Treffer für Pattern '{}' unter '{}'{}{}",
            opts.pattern, opts.path, skipped_note, ci_note
        ))
    } else {
        let files = distinct_file_count(&hits);
        let mut out = String::new();
        if timed_out {
            out.push_str(&format!(
                "[Timeout nach {}s — Teilergebnisse ({} Treffer); grenze path/file_glob/exclude weiter ein]\n",
                timeout_secs,
                hits.len()
            ));
        }
        out.push_str(&format!("{} Treffer in {} Datei(en):\n", hits.len(), files));
        for (f, l) in &hits {
            out.push_str(f);
            out.push(':');
            out.push_str(l);
            out.push('\n');
        }
        if !skipped_note.is_empty() {
            out.push_str(skipped_note.trim_start_matches('\n'));
        }
        Ok(out.trim_end().to_string())
    }
}

/// Zählt die Anzahl der distinct Dateien in einer (file, line)-Hit-Liste.
fn distinct_file_count(hits: &[(String, String)]) -> usize {
    let mut count = 0usize;
    let mut last: Option<&str> = None;
    for (f, _) in hits {
        if last != Some(f.as_str()) {
            count += 1;
            last = Some(f.as_str());
        }
    }
    count
}

/// Normalisiert Zeilenenden inkl. Bereinigung doppelter `\r\r\n`-Sequenzen ohne Zeilenverdopplung (v0.6.2, O(N) Single-Pass).
pub fn sanitize_line_endings(text: &str, use_crlf: bool) -> String {
    let mut lf = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            while chars.peek() == Some(&'\r') {
                chars.next();
            }
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            lf.push('\n');
        } else {
            lf.push(c);
        }
    }
    if use_crlf {
        let mut out = String::with_capacity(lf.len() + lf.len() / 16);
        for c in lf.chars() {
            if c == '\n' {
                out.push_str("\r\n");
            } else {
                out.push(c);
            }
        }
        out
    } else {
        lf
    }
}

fn normalize_line_endings(text: &str, use_crlf: bool) -> String {
    sanitize_line_endings(text, use_crlf)
}

/// Erkennt versehentliche LLM-Token-Degeneration (` *** ` außerhalb von Strings/Kommentaren)
/// in Quellcode-Dateien (z. B. C#, Rust, Python, JS/TS — niemals Markdown/XML/JSON/Text),
/// bevor kaputter Code auf die Festplatte geschrieben wird.
pub fn detect_code_token_degeneration(path: &str, content: &str) -> Option<String> {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_code_ext = matches!(
        ext.as_str(),
        "cs" | "rs"
            | "py"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "java"
            | "kt"
            | "go"
            | "cpp"
            | "cc"
            | "cxx"
            | "c"
            | "h"
            | "hpp"
            | "swift"
            | "php"
            | "rb"
    );
    if !is_code_ext || !content.contains("***") {
        return None;
    }
    let uses_hash_comments = matches!(ext.as_str(), "py" | "rb");
    let mut in_block_comment = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || (uses_hash_comments && trimmed.starts_with('#'))
        {
            if trimmed.starts_with("/*") && !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        // String-Literale und Zeilenkommentare entfernen, um nur echten Code zu prüfen
        let mut stripped = String::with_capacity(raw_line.len());
        let bytes = raw_line.as_bytes();
        let mut i = 0usize;
        let mut in_sq = false;
        let mut in_dq = false;
        while i < bytes.len() {
            let b = bytes[i];
            if !in_sq && !in_dq {
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    break;
                }
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    if !raw_line[i + 2..].contains("*/") {
                        in_block_comment = true;
                    }
                    break;
                }
                if uses_hash_comments && b == b'#' {
                    break;
                }
            }
            if b == b'\'' && !in_dq {
                let escaped = i > 0 && bytes[i - 1] == b'\\';
                if !escaped {
                    in_sq = !in_sq;
                    stripped.push(' ');
                    i += 1;
                    continue;
                }
            } else if b == b'"' && !in_sq {
                let escaped = i > 0 && bytes[i - 1] == b'\\';
                if !escaped {
                    in_dq = !in_dq;
                    stripped.push(' ');
                    i += 1;
                    continue;
                }
            }
            if !in_sq && !in_dq {
                if let Some(ch) = raw_line[i..].chars().next() {
                    stripped.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            } else {
                i += 1;
            }
        }
        // Genau 3 Sterne als eigenständiges Operator-Token (` *** `, nicht `****` und nicht `**`)
        if let Some(pos) = stripped.find(" *** ") {
            let before_star = pos > 0 && stripped.as_bytes()[pos - 1] == b'*';
            let after_star = stripped.as_bytes().get(pos + 5) == Some(&b'*');
            if !before_star && !after_star {
                let preview: String = trimmed.chars().take(120).collect();
                return Some(format!(
                    "Fehler: Verdächtiges Token-Degenerationsmuster (`***` außerhalb von Strings/Kommentaren in Zeile {}) in Code-Datei '{}' erkannt: `{}`. Bitte prüfe die Syntax (z. B. fehlendes Schlüsselwort wie `in`, `if`, `out`, `var`) und wiederhole den Schreibvorgang sauber.",
                    idx + 1,
                    path,
                    preview
                ));
            }
        }
    }
    None
}

// ─────────────────────────────── patch_file ───────────────────────────────

/// Schreibt Text atomar über eine temporäre Datei im selben Verzeichnis + `sync_all` + `rename`
/// (verhindert halbgeschriebene/korrupte Dateien bei Absturz; Rust `std::fs::rename` nutzt unter
/// Windows `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` und ersetzt bestehende Ziele atomar).
fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    use std::io::Write as _;

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = dir.join(format!(
        ".hermes-patch-tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    let write_res: std::io::Result<()> = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow::Error::from(e))
            .with_context(|| format!("Schreiben fehlgeschlagen: {}", path.display()));
    }

    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp_path, meta.permissions());
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow::Error::from(e))
            .with_context(|| format!("Schreiben fehlgeschlagen: {}", path.display()));
    }
    Ok(())
}

/// Normalisiert eine Zeile: trimmen + interne Whitespace-Läufe zu einem Leerzeichen.
fn normalize_line(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Wie [`patch_file`], aber mit expliziter [`GuardrailConfig`] (`write_allowed`-Prüfung
/// sowie relative Pfadauflösung gegen `guard.project_dir`).
pub fn patch_file_with_guardrails(
    path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
    guard: &crate::guardrails::GuardrailConfig,
) -> Result<String> {
    let trimmed = path.trim();
    // Audit F4: Strikte Host-Pfad-Prüfung ohne erneute virtuelle Präfix-Interpretation.
    guard
        .write_allowed_host(trimmed)
        .map_err(|e| anyhow!("{e}"))?;
    let resolved: std::path::PathBuf = if !trimmed.is_empty()
        && !Path::new(trimmed).is_absolute()
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('\\')
        && !(trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
    {
        if let Some(ref proj) = guard.project_dir {
            Path::new(proj).join(trimmed)
        } else {
            std::path::PathBuf::from(trimmed)
        }
    } else {
        std::path::PathBuf::from(trimmed)
    };
    let resolved_str = resolved.to_string_lossy();
    patch_file(&resolved_str, old_string, new_string, replace_all)
}

/// Erstellt eine kompakte, 1-basierte Zeilen-Vorschau (3–7 Zeilen, max. ~420 Zeichen) rund um die
/// erste gepatchte Stelle, damit das Modell den neuen Stand exakt im Kontext behält.
fn format_patch_context_preview(updated: &str, start_line_1based: usize, new_line_count: usize) -> String {
    let lines: Vec<&str> = updated.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let total = lines.len();
    let first_idx = start_line_1based.saturating_sub(1).min(total - 1);
    let span = new_line_count.clamp(1, 5);
    let ctx_start = first_idx.saturating_sub(1);
    let ctx_end = (first_idx + span + 1).min(total);
    let mut preview = format!(" (Zeile {}–{}):\n", first_idx + 1, (first_idx + span).min(total));
    let mut chars_used = preview.len();
    for (i, line) in lines[ctx_start..ctx_end].iter().enumerate() {
        let ln = ctx_start + i + 1;
        let clipped: String = line.chars().take(120).collect();
        let entry = format!("  {}|{}\n", ln, clipped);
        if chars_used + entry.len() > 460 && i > 0 {
            preview.push_str("  …\n");
            break;
        }
        chars_used += entry.len();
        preview.push_str(&entry);
    }
    preview.trim_end().to_string()
}

/// Phase 1: Fuzzy Find-&-Replace in einer Datei.
///
/// Strategie: 1) exakter Match, 2) whitespace-normalisierter Zeilen-Match.
/// Ohne `replace_all` muss genau eine Stelle gefunden werden (sonst Fehler mit Hinweis).
pub fn patch_file(
    path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Result<String> {
    if old_string.trim().is_empty() {
        return Err(anyhow!("old_string darf nicht leer sein"));
    }
    let content =
        std::fs::read_to_string(path).with_context(|| format!("Datei nicht lesbar: {}", path))?;
    if content.contains('\0') {
        return Err(anyhow!(
            "Binärdatei — patch_file unterstützt nur Text: {}",
            path
        ));
    }

    // Dateiformat-Treue: bestehende CRLF- vs. LF-Zeilenenden automatisch erhalten (UTF-8-BOM bleibt unangetastet).
    let is_crlf = content.contains("\r\n");
    let new_normalized = normalize_line_endings(new_string, is_crlf);

    // 1) Exakter Match (inkl. automatischem CRLF-Abgleich für Windows-Dateien)
    let exact_target: Option<String> = if content.contains(old_string) {
        Some(old_string.to_string())
    } else if is_crlf {
        let crlf_old = normalize_line_endings(old_string, true);
        if crlf_old != old_string && content.contains(&crlf_old) {
            Some(crlf_old)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(ref matched_old) = exact_target {
        let exact_count = content.matches(matched_old.as_str()).count();
        if !replace_all && exact_count > 1 {
            return Err(anyhow!(
                "old_string kommt {}× vor — bitte mehr Kontext liefern oder replace_all=true setzen",
                exact_count
            ));
        }
        let first_byte_pos = content.find(matched_old.as_str()).unwrap_or(0);
        let first_line_1based = content[..first_byte_pos].bytes().filter(|&b| b == b'\n').count() + 1;
        let new_line_count = new_normalized.lines().count().max(1);
        let replaced = content.replace(matched_old.as_str(), &new_normalized);
        atomic_write_text(Path::new(path), &replaced)?;
        let preview = format_patch_context_preview(&replaced, first_line_1based, new_line_count);
        return Ok(format!(
            "Patch erfolgreich: {} Stelle(n) ersetzt in '{}'{}",
            if replace_all {
                exact_count.to_string()
            } else {
                "1".to_string()
            },
            path,
            preview
        ));
    }

    // 2) Fuzzy-Match (whitespace-normalisiert, Zeilen-basiert)
    let file_lines: Vec<&str> = content.lines().collect();
    // Normalisierte Zeilen (leere bleiben erhalten — nur Rand-Blank-Zeilen werden ignoriert)
    let mut old_norm: Vec<String> = old_string.lines().map(normalize_line).collect();
    while old_norm.first().is_some_and(|s| s.is_empty()) {
        old_norm.remove(0);
    }
    while old_norm.last().is_some_and(|s| s.is_empty()) {
        old_norm.pop();
    }
    if old_norm.is_empty() {
        return Err(anyhow!(
            "old_string nicht gefunden (exakt oder fuzzy). Prüfe, ob der Text wirklich in '{}' vorkommt.",
            path
        ));
    }

    let file_norm: Vec<String> = file_lines.iter().map(|l| normalize_line(l)).collect();
    let mut matches: Vec<(usize, usize)> = Vec::new(); // (start_idx, end_idx_exclusive)
    if !old_norm.is_empty() && old_norm.len() <= file_norm.len() {
        let mut i = 0usize;
        while i + old_norm.len() <= file_norm.len() {
            if file_norm[i..i + old_norm.len()] == old_norm[..] {
                matches.push((i, i + old_norm.len()));
                if replace_all {
                    i += old_norm.len();
                    continue;
                }
            }
            i += 1;
        }
    }

    // v0.6.2 (P1.8b): Sekundärer Fallback für Dateien mit mehrfachen Leerzeilen-Blöcken
    // (z. B. nach externem \r\r\n-Editor-Bug): aufeinanderfolgende Leerzeilen kollabieren,
    // nur zulässig ab >= 2 nicht-leeren Ankerzeilen und eindeutigem Treffer (oder replace_all).
    if matches.is_empty() {
        let old_non_empty = old_norm.iter().filter(|l| !l.is_empty()).count();
        if old_non_empty >= 2 {
            let mut old_collapsed: Vec<&str> = Vec::with_capacity(old_norm.len());
            for l in &old_norm {
                if l.is_empty() && old_collapsed.last().is_some_and(|prev| prev.is_empty()) {
                    continue;
                }
                old_collapsed.push(l.as_str());
            }
            // (norm_line, orig_first_idx, orig_last_idx_exclusive)
            let mut file_collapsed: Vec<(&str, usize, usize)> = Vec::with_capacity(file_norm.len());
            for (idx, l) in file_norm.iter().enumerate() {
                if l.is_empty()
                    && let Some(last) = file_collapsed.last_mut()
                    && last.0.is_empty()
                {
                    last.2 = idx + 1;
                    continue;
                }
                file_collapsed.push((l.as_str(), idx, idx + 1));
            }
            if !old_collapsed.is_empty() && old_collapsed.len() <= file_collapsed.len() {
                let mut collapsed_hits: Vec<(usize, usize)> = Vec::new();
                let mut i = 0usize;
                while i + old_collapsed.len() <= file_collapsed.len() {
                    let ok = old_collapsed
                        .iter()
                        .enumerate()
                        .all(|(k, exp)| file_collapsed[i + k].0 == *exp);
                    if ok {
                        let orig_start = file_collapsed[i].1;
                        let orig_end = file_collapsed[i + old_collapsed.len() - 1].2;
                        collapsed_hits.push((orig_start, orig_end));
                        if replace_all {
                            i += old_collapsed.len();
                            continue;
                        }
                    }
                    i += 1;
                }
                if replace_all || collapsed_hits.len() == 1 {
                    matches = collapsed_hits;
                }
            }
        }
    }

    if matches.is_empty() {
        // v0.6.2 (P1.8a): Diagnose der ersten abweichenden Zeile anhand des längsten Präfix-Ankers
        let mut best_anchor: Option<(usize, usize)> = None; // (file_start_idx, matched_prefix_len)
        if let Some(first_old) = old_norm.first().filter(|s| !s.is_empty()) {
            for i in 0..file_norm.len() {
                if &file_norm[i] != first_old {
                    continue;
                }
                let mut k = 1usize;
                while k < old_norm.len()
                    && i + k < file_norm.len()
                    && file_norm[i + k] == old_norm[k]
                {
                    k += 1;
                }
                if best_anchor.is_none_or(|(_, best_k)| k > best_k) {
                    best_anchor = Some((i, k));
                }
            }
        }
        if let Some((anchor_idx, matched_k)) = best_anchor
            && matched_k < old_norm.len()
        {
            let div_file_idx = anchor_idx + matched_k;
            let actual_line: String = file_lines
                .get(div_file_idx)
                .copied()
                .unwrap_or("<EOF>")
                .trim()
                .chars()
                .take(120)
                .collect();
            let expected_line: String = old_norm[matched_k].chars().take(120).collect();
            return Err(anyhow!(
                "old_string nicht gefunden (exakt oder fuzzy). Bester Anker ab Zeile {} ({}/{} Zeilen identisch), erste Abweichung in Zeile {}: Datei=\"{}\", old_string=\"{}\"",
                anchor_idx + 1,
                matched_k,
                old_norm.len(),
                div_file_idx + 1,
                actual_line,
                expected_line
            ));
        }
        return Err(anyhow!(
            "old_string nicht gefunden (exakt oder fuzzy). Erster Teil des gesuchten Texts: \"{}…\"",
            old_string
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(80)
                .collect::<String>()
        ));
    }
    if !replace_all && matches.len() > 1 {
        return Err(anyhow!(
            "Fuzzy-Match an {} Stellen gefunden — bitte mehr Kontext liefern oder replace_all=true setzen",
            matches.len()
        ));
    }

    // Exakte Byte-Spans pro Zeile aus `split_inclusive('\n')` berechnen — stabil bei CRLF (`\r\n`)
    // und Mehrbyte-UTF-8-Zeichen (keine Byte-Shift-Korruption / Char-Boundary-Panics).
    let mut line_spans: Vec<(usize, usize)> = Vec::with_capacity(file_lines.len());
    let mut offset = 0usize;
    for raw_line in content.split_inclusive('\n') {
        let mut end = offset + raw_line.len();
        if end > offset && content.as_bytes()[end - 1] == b'\n' {
            end -= 1;
        }
        if end > offset && content.as_bytes()[end - 1] == b'\r' {
            end -= 1;
        }
        line_spans.push((offset, end));
        offset += raw_line.len();
    }

    // v0.6.2 (P1.8b): Ausgangs-Einrückung der ersten nicht-leeren `old_string`-Zeile für relatives Rebasing.
    let old_base_indent: String = old_string
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| {
            l.chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect()
        })
        .unwrap_or_default();
    let eol = if is_crlf { "\r\n" } else { "\n" };

    // Von hinten nach vorn ersetzen, damit Offsets stabil bleiben.
    let mut new_content = content.clone();
    for (start, end) in matches.iter().rev() {
        let start_idx = (*start).min(line_spans.len().saturating_sub(1));
        let end_line_idx = (*end).saturating_sub(1).min(line_spans.len().saturating_sub(1));
        let start_byte = line_spans[start_idx].0;
        let end_byte = line_spans[end_line_idx].1;
        let file_indent: String = file_lines[*start..(*end).min(file_lines.len())]
            .iter()
            .find(|l| !l.trim().is_empty())
            .or_else(|| file_lines.get(*start))
            .map(|l| {
                l.chars()
                    .take_while(|c| *c == ' ' || *c == '\t')
                    .collect()
            })
            .unwrap_or_default();
        let replacement = if !file_indent.is_empty() && file_indent != old_base_indent {
            if old_base_indent.is_empty()
                && !new_normalized.contains('\n')
                && !new_normalized.starts_with(char::is_whitespace)
            {
                format!("{}{}", file_indent, new_normalized)
            } else {
                let pure_tab_file = file_indent.chars().all(|c| c == '\t');
                let rebased: Vec<String> = new_normalized
                    .split('\n')
                    .map(|raw_l| {
                        let l = raw_l.strip_suffix('\r').unwrap_or(raw_l);
                        if l.trim().is_empty() {
                            return String::new();
                        }
                        if !old_base_indent.is_empty()
                            && let Some(rest) = l.strip_prefix(&old_base_indent)
                        {
                            if pure_tab_file {
                                let leading_spaces =
                                    rest.bytes().take_while(|&b| b == b' ').count();
                                if leading_spaces >= 4 && leading_spaces % 4 == 0 {
                                    let extra_tabs = "\t".repeat(leading_spaces / 4);
                                    return format!(
                                        "{file_indent}{extra_tabs}{}",
                                        &rest[leading_spaces..]
                                    );
                                }
                            }
                            format!("{file_indent}{rest}")
                        } else if old_base_indent.is_empty() {
                            format!("{file_indent}{l}")
                        } else {
                            l.to_string()
                        }
                    })
                    .collect();
                rebased.join(eol)
            }
        } else {
            new_normalized.clone()
        };
        if new_content.is_char_boundary(start_byte)
            && new_content.is_char_boundary(end_byte)
            && start_byte <= end_byte
        {
            new_content.replace_range(start_byte..end_byte, &replacement);
        }
    }

    atomic_write_text(Path::new(path), &new_content)?;
    let first_line_1based = matches.first().map(|(s, _)| s + 1).unwrap_or(1);
    let new_line_count = new_normalized.lines().count().max(1);
    let preview = format_patch_context_preview(&new_content, first_line_1based, new_line_count);
    Ok(format!(
        "Patch erfolgreich (fuzzy-Match): {} Stelle(n) ersetzt in '{}'{}",
        matches.len(),
        path,
        preview
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Eindeutiges Temp-Verzeichnis für Tests (ohne uuid-Dependency).
    fn temp_dir() -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("hermes_test_{}_{}", std::process::id(), nanos))
    }

    #[test]
    fn test_glob_to_regex() {
        let re = regex::Regex::new(&glob_to_regex("*.rs")).unwrap();
        assert!(re.is_match("main.rs"));
        assert!(!re.is_match("main.rst"));
        assert!(!re.is_match("sub/main.rs")); // [^/]* — kein Slash
    }

    #[test]
    fn test_search_content_mode() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "hello world\nfoo bar\n").unwrap();
        std::fs::write(dir.join("b.txt"), "baz foo\n").unwrap();

        let out = search_files(&SearchOptions {
            pattern: "foo".into(),
            target: "content",
            path: dir.to_string_lossy().to_string(),
            file_glob: None,
            limit: 50,
        })
        .unwrap();
        assert!(out.contains("a.txt:2"));
        assert!(out.contains("b.txt:1"));

        let out = search_files(&SearchOptions {
            pattern: "*.txt".into(),
            target: "files",
            path: dir.to_string_lossy().to_string(),
            file_glob: None,
            limit: 50,
        })
        .unwrap();
        assert!(out.contains("a.txt"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_patch_exact_and_fuzzy() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f.txt");
        std::fs::write(&p, "line one\n  line   two with spaces  \nline three\n").unwrap();

        // Exakt
        let out = patch_file(p.to_str().unwrap(), "line one", "LINE ONE", false).unwrap();
        assert!(out.contains("1 Stelle"));

        // Fuzzy (Whitespace normalisiert)
        let out = patch_file(
            p.to_str().unwrap(),
            "line two with spaces",
            "TWO FIXED",
            false,
        )
        .unwrap();
        assert!(out.contains("fuzzy"));
        let content = std::fs::read_to_string(&p).unwrap();
        assert!(content.contains("TWO FIXED"));

        // Mehrdeutig ohne replace_all → Fehler
        std::fs::write(&p, "dup\ndup\n").unwrap();
        let err = patch_file(p.to_str().unwrap(), "dup", "x", false).unwrap_err();
        assert!(err.to_string().contains("2×"));

        // replace_all
        let out = patch_file(p.to_str().unwrap(), "dup", "x", true).unwrap();
        assert!(out.contains("2 Stelle(n)"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_patch_fuzzy_crlf_and_multibyte_utf8_offsets() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("utf8_crlf.txt");
        // Prefix contains multi-byte German umlauts & 4-byte emoji + CRLF line endings
        let original = "Kopfzeile: äöüß 🚀 日本語\r\n  erste   Zeile   mit  Ümlauten  \r\nFußzeile ✓\r\n";
        std::fs::write(&p, original).unwrap();

        let out = patch_file(
            p.to_str().unwrap(),
            "erste Zeile mit Ümlauten",
            "ERSETZT 🎯",
            false,
        )
        .unwrap();
        assert!(out.contains("fuzzy"), "expected fuzzy match: {out}");

        let updated = std::fs::read_to_string(&p).unwrap();
        assert!(updated.contains("Kopfzeile: äöüß 🚀 日本語"), "{updated}");
        assert!(updated.contains("ERSETZT 🎯"), "{updated}");
        assert!(updated.contains("Fußzeile ✓"), "{updated}");
        assert!(!updated.contains("erste   Zeile"), "{updated}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_patch_fuzzy_longer_than_file_no_panic() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("short.txt");
        std::fs::write(&p, "only one line\n").unwrap();
        let err = patch_file(
            p.to_str().unwrap(),
            "line one\nline two\nline three\nline four\n",
            "x",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("nicht gefunden"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_files_with_guardrails_enforces_read_allowed_and_relative_project_dir() {
        let root = temp_dir();
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join("sub")).unwrap();
        std::fs::write(proj.join("sub").join("inside.txt"), "needle_ok\n").unwrap();

        let mut cfg_map = std::collections::HashMap::new();
        cfg_map.insert("permissions.sandbox_mode".into(), "project".into());
        cfg_map.insert("terminal.cwd".into(), proj.to_string_lossy().into_owned());
        let guard = crate::guardrails::GuardrailConfig::from_configs(&cfg_map);

        // Relative path resolves against guard.project_dir
        let ok = search_files_with_guardrails(
            &SearchOptions {
                pattern: "needle_ok".into(),
                target: "content",
                path: "sub".into(),
                file_glob: None,
                limit: 10,
            },
            &guard,
        )
        .unwrap();
        assert!(ok.contains("inside.txt:1"), "{ok}");

        // Blocked path and outside-sandbox path fail closed before filesystem probing
        let blocked_err = search_files_with_guardrails(
            &SearchOptions {
                pattern: "*".into(),
                target: "files",
                path: "/home/alice/.ssh".into(),
                file_glob: None,
                limit: 10,
            },
            &guard,
        )
        .unwrap_err();
        assert!(blocked_err.to_string().contains("gesperrt"), "{blocked_err}");

        // Audit F4: Host-only validation rejects unresolved virtual prefixes like '/sandbox/x'
        let sb_dir = root.join("sess_sb");
        std::fs::create_dir_all(&sb_dir).unwrap();
        let guard_sb = guard.clone().with_session_sandbox_dir(sb_dir.to_str());
        assert!(
            search_files_with_guardrails(
                &SearchOptions {
                    pattern: "*".into(),
                    target: "files",
                    path: "/sandbox".into(),
                    file_glob: None,
                    limit: 10,
                },
                &guard_sb,
            )
            .is_err(),
            "Audit F4: search_files_with_guardrails must not treat literal '/sandbox' as virtual path"
        );
        assert!(
            patch_file_with_guardrails("/sandbox/evil.txt", "a", "b", false, &guard_sb).is_err(),
            "Audit F4: patch_file_with_guardrails must not treat literal '/sandbox/evil.txt' as virtual path"
        );

        let escape_err = search_files_with_guardrails(
            &SearchOptions {
                pattern: "*".into(),
                target: "files",
                path: if cfg!(windows) { r"C:\Windows\System32".into() } else { "/etc".into() },
                file_glob: None,
                limit: 10,
            },
            &guard,
        )
        .unwrap_err();
        assert!(
            escape_err.to_string().contains("blockiert") || escape_err.to_string().contains("gesperrt"),
            "{escape_err}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v054_search_files_single_file_and_files_regex_hint() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let csproj = dir.join("Demo.csproj");
        std::fs::write(
            &csproj,
            "<Project>\n  <LangVersion>5</LangVersion>\n  <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n</Project>\n",
        )
        .unwrap();

        let out = search_files(&SearchOptions {
            pattern: "LangVersion|TreatWarningsAsErrors".into(),
            target: "content",
            path: csproj.to_string_lossy().into_owned(),
            file_glob: None,
            limit: 20,
        })
        .unwrap();
        assert!(out.contains("2 Treffer in 1 Datei(en):"), "got: {out}");
        assert!(out.contains("Demo.csproj:2:"), "got: {out}");
        assert!(out.contains("Demo.csproj:3:"), "got: {out}");

        let hint = search_files(&SearchOptions {
            pattern: "NotifyRetrieved|parsedData".into(),
            target: "files",
            path: dir.to_string_lossy().into_owned(),
            file_glob: None,
            limit: 20,
        })
        .unwrap();
        assert!(hint.contains("target='content'"), "expected content hint, got: {hint}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v054_patch_file_preserves_crlf_and_utf8_bom() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("busDocCustom.cs");
        let original = "\u{feff}public class Demo\r\n{\r\n    int a = 1;\r\n    int b = 2;\r\n}\r\n";
        std::fs::write(&f, original).unwrap();

        let res = patch_file(
            &f.to_string_lossy(),
            "    int a = 1;\n    int b = 2;",
            "    int a = 10;\n    int b = 20;\n    int c = 30;",
            false,
        )
        .unwrap();
        assert!(res.contains("Patch erfolgreich"), "{res}");

        let updated = std::fs::read_to_string(&f).unwrap();
        assert!(updated.starts_with('\u{feff}'), "UTF-8 BOM must be preserved");
        assert!(
            updated.contains("    int a = 10;\r\n    int b = 20;\r\n    int c = 30;\r\n"),
            "CRLF line endings must be preserved, got: {:?}",
            updated
        );
        assert!(
            !updated.replace("\r\n", "").contains('\n'),
            "No stray bare LF should be introduced into CRLF file"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v054_detect_code_token_degeneration_catches_stars_without_false_positives() {
        // Catches Python `in` degeneration and C# `out` degeneration
        let bad_py = detect_code_token_degeneration(
            "check.py",
            "for l in lines:\n    if 'error' *** l:\n        print(l)\n",
        );
        assert!(bad_py.is_some(), "must detect `***` degeneration in Python code");

        let bad_cs = detect_code_token_degeneration(
            "EInvoiceParser.cs",
            "decimal val;\nif (decimal.TryParse(s, *** val)) { }\n",
        );
        assert!(bad_cs.is_some(), "must detect `***` degeneration in C# code");

        // Ignores Markdown, strings, comments, C pointer-to-pointer, and ****REDACTED****
        assert_eq!(
            detect_code_token_degeneration("README.md", "Text *** bold italic *** text\n"),
            None
        );
        assert_eq!(
            detect_code_token_degeneration("demo.cs", "// *** Hinweis ***\nvar s = \"a *** b\";\n"),
            None
        );
        assert_eq!(
            detect_code_token_degeneration("demo.c", "void f(char ***argv) {}\n"),
            None
        );
        assert_eq!(
            detect_code_token_degeneration("demo.py", "x = 2 ** 3\n# *** comment\n"),
            None
        );
    }

    #[test]
    fn v059_patch_file_atomic_write_and_guardrails() {
        let root = temp_dir();
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join("sub")).unwrap();
        let file = proj.join("sub").join("app.txt");
        std::fs::write(&file, "alpha\n  beta   spaced  \ngamma\n").unwrap();

        let mut cfg_map = std::collections::HashMap::new();
        cfg_map.insert("permissions.sandbox_mode".into(), "project".into());
        cfg_map.insert("terminal.cwd".into(), proj.to_string_lossy().into_owned());
        let ro_guard = crate::guardrails::GuardrailConfig::from_configs(&cfg_map);
        assert!(
            patch_file_with_guardrails("sub/app.txt", "alpha", "ALPHA", false, &ro_guard).is_err(),
            "default RO sandbox must block workspace patch"
        );
        let guard = ro_guard.with_workspace_writable(true);

        // Relative path inside project_dir succeeds (exact + fuzzy) and leaves no temp files
        let out1 =
            patch_file_with_guardrails("sub/app.txt", "alpha", "ALPHA", false, &guard).unwrap();
        assert!(out1.contains("Patch erfolgreich"), "{out1}");
        let out2 =
            patch_file_with_guardrails("sub/app.txt", "beta spaced", "BETA", false, &guard)
                .unwrap();
        assert!(out2.contains("fuzzy"), "{out2}");
        let final_body = std::fs::read_to_string(&file).unwrap();
        assert!(final_body.contains("ALPHA"), "{final_body}");
        assert!(final_body.contains("BETA"), "{final_body}");
        assert!(final_body.contains("gamma"), "{final_body}");

        let leftovers: Vec<_> = std::fs::read_dir(proj.join("sub"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".hermes-patch-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files may remain: {leftovers:?}");

        // Blocked path and outside-sandbox path fail closed before disk I/O
        let blocked = patch_file_with_guardrails("/home/alice/.ssh/config", "a", "b", false, &guard)
            .unwrap_err();
        assert!(blocked.to_string().contains("gesperrt"), "{blocked}");

        let outside_path = if cfg!(windows) {
            r"C:\Windows\System32\drivers\etc\hosts"
        } else {
            "/etc/hosts"
        };
        let outside =
            patch_file_with_guardrails(outside_path, "a", "b", false, &guard).unwrap_err();
        assert!(
            outside.to_string().contains("blockiert") || outside.to_string().contains("gesperrt"),
            "{outside}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v060_search_files_prunes_build_dirs_and_skips_large_files() {
        let root = std::env::temp_dir().join(format!(
            "hermes_v060_search_prune_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("obj")).unwrap();
        std::fs::create_dir_all(root.join("graphify-out")).unwrap();
        std::fs::write(root.join("src/main.cs"), "public class TargetNeedle {}\n").unwrap();
        std::fs::write(root.join("bin/artifact.cs"), "TargetNeedle in bin\n").unwrap();
        std::fs::write(root.join("obj/gen.cs"), "TargetNeedle in obj\n").unwrap();
        std::fs::write(root.join("graphify-out/graph.json"), "TargetNeedle in graph\n").unwrap();
        // Create a >5 MiB text file that must be skipped cleanly
        let huge = "x".repeat(5 * 1024 * 1024 + 1024) + "\nTargetNeedle in huge\n";
        std::fs::write(root.join("src/huge.log"), huge).unwrap();

        let mut cfg = std::collections::HashMap::new();
        cfg.insert("permissions.sandbox_mode".to_string(), "project".to_string());
        cfg.insert("terminal.cwd".to_string(), root.to_string_lossy().into_owned());
        let guard = crate::guardrails::GuardrailConfig::from_configs(&cfg);

        let res = search_files_with_guardrails(
            &SearchOptions {
                pattern: "TargetNeedle".to_string(),
                target: "content",
                path: ".".to_string(),
                file_glob: None,
                limit: 50,
            },
            &guard,
        )
        .unwrap();
        assert!(res.contains("src/main.cs"), "{res}");
        assert!(!res.contains("bin/artifact.cs"), "bin/ must be pruned: {res}");
        assert!(!res.contains("obj/gen.cs"), "obj/ must be pruned: {res}");
        assert!(!res.contains("graphify-out"), "graphify-out/ must be pruned: {res}");
        assert!(!res.contains("huge.log"), ">5 MiB file must be skipped: {res}");
        assert!(res.contains("5 MiB übersprungen"), "footer must note skipped large file: {res}");

        // Explicitly searching directly inside `bin` (depth 0) must still work
        let res_bin = search_files_with_guardrails(
            &SearchOptions {
                pattern: "TargetNeedle".to_string(),
                target: "content",
                path: "bin".to_string(),
                file_glob: None,
                limit: 50,
            },
            &guard,
        )
        .unwrap();
        assert!(res_bin.contains("artifact.cs"), "explicit depth-0 search in bin/ must work: {res_bin}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v061_search_exclude_globs_match_centered_snippet_files_limit_and_patch_preview() {
        let root = temp_dir();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("generated")).unwrap();
        let long_line = format!("{}SPECIAL_LATE_TOKEN_99{}", "A".repeat(420), "B".repeat(120));
        std::fs::write(root.join("src/keep.cs"), format!("line1\n{long_line}\nline3\n")).unwrap();
        std::fs::write(root.join("src/other.cs"), "line1\n").unwrap();
        std::fs::write(root.join("src/skip.dataset"), "SPECIAL_LATE_TOKEN_99\n").unwrap();
        std::fs::write(root.join("generated/auto.cs"), "SPECIAL_LATE_TOKEN_99\n").unwrap();

        let mut cfg = std::collections::HashMap::new();
        cfg.insert("permissions.sandbox_mode".to_string(), "project".to_string());
        cfg.insert("terminal.cwd".to_string(), root.to_string_lossy().into_owned());
        let guard = crate::guardrails::GuardrailConfig::from_configs(&cfg);

        // 1. Exclude globs prune `generated/` dir and `*.dataset` file + center snippet around late match
        let out = search_files_with_guardrails_ext(
            &SearchOptions {
                pattern: "SPECIAL_LATE_TOKEN_99".to_string(),
                target: "content",
                path: ".".to_string(),
                file_glob: None,
                limit: 20,
            },
            &SearchExtOptions {
                exclude: vec!["*.dataset".to_string(), "generated".to_string()],
                timeout: None,
                case_insensitive: false,
            },
            &guard,
        )
        .unwrap();
        assert!(out.contains("src/keep.cs:2:"), "{out}");
        assert!(out.contains("SPECIAL_LATE_TOKEN_99"), "match-centered snippet must contain late match: {out}");
        assert!(out.contains('…'), "match-centered snippet should show ellipsis on long line: {out}");
        assert!(!out.contains("skip.dataset"), "*.dataset must be excluded: {out}");
        assert!(!out.contains("generated"), "generated/ must be pruned: {out}");

        // 2. target="files" limit banner explicitly flags truncation
        let lim = search_files_with_guardrails_ext(
            &SearchOptions {
                pattern: "*.cs".to_string(),
                target: "files",
                path: ".".to_string(),
                file_glob: None,
                limit: 1,
            },
            &SearchExtOptions {
                exclude: vec!["generated".to_string()],
                timeout: None,
                case_insensitive: false,
            },
            &guard,
        )
        .unwrap();
        assert!(
            lim.contains("[Limit 1 erreicht — weitere Dateien abgeschnitten"),
            "files mode limit banner missing: {lim}"
        );

        // 3. patch_file appends 1-based numbered post-patch context lines
        let patched_path = root.join("src/keep.cs");
        let p_out = patch_file(patched_path.to_str().unwrap(), "line1", "line1_updated", false).unwrap();
        assert!(p_out.contains("1|line1_updated"), "patch preview must include 1-based line numbers: {p_out}");
        assert!(p_out.contains("2|"), "patch preview must include neighboring context line: {p_out}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v062_search_files_case_insensitive_hint_and_deploy_skip() {
        let root = temp_dir();
        let _ = std::fs::create_dir_all(root.join("src"));
        let _ = std::fs::create_dir_all(root.join("Deploy"));
        std::fs::write(
            root.join("src/OrderHelper.CS"),
            "public class OrderHelper { void GetZugFerdVersionByHybrid() {} }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Deploy/copied.cs"),
            "public class Copied { void GetZugFerdVersionByHybrid() {} }\n",
        )
        .unwrap();

        let guard = crate::guardrails::GuardrailConfig {
            project_dir: Some(root.to_string_lossy().into_owned()),
            sandbox_mode: "project".to_string(),
            ..Default::default()
        };

        // 1. target="files" uses case-insensitive glob and skips Deploy/
        let f_out = search_files_with_guardrails_ext(
            &SearchOptions {
                pattern: "*.cs".to_string(),
                target: "files",
                path: ".".to_string(),
                file_glob: None,
                limit: 20,
            },
            &SearchExtOptions::default(),
            &guard,
        )
        .unwrap();
        assert!(f_out.contains("OrderHelper.CS"), "case-insensitive glob must match .CS: {f_out}");
        assert!(!f_out.contains("Deploy"), "Deploy/ directory must be skipped: {f_out}");

        // 2. target="content" default case-sensitive reports 0 hits + CI hint
        let miss_out = search_files_with_guardrails_ext(
            &SearchOptions {
                pattern: "GetZugferdVersionByHybrid".to_string(),
                target: "content",
                path: ".".to_string(),
                file_glob: Some("*.cs".to_string()),
                limit: 20,
            },
            &SearchExtOptions::default(),
            &guard,
        )
        .unwrap();
        assert!(miss_out.contains("Keine Treffer"), "{miss_out}");
        assert!(
            miss_out.contains("case_insensitive=true"),
            "0-hit content search must emit case-insensitive hint when CI matches exist: {miss_out}"
        );

        // 3. case_insensitive=true finds the match immediately
        let ci_out = search_files_with_guardrails_ext(
            &SearchOptions {
                pattern: "GetZugferdVersionByHybrid".to_string(),
                target: "content",
                path: ".".to_string(),
                file_glob: Some("*.cs".to_string()),
                limit: 20,
            },
            &SearchExtOptions {
                case_insensitive: true,
                ..Default::default()
            },
            &guard,
        )
        .unwrap();
        assert!(ci_out.contains("GetZugFerdVersionByHybrid"), "{ci_out}");
        assert!(!ci_out.contains("Deploy"), "{ci_out}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v062_patch_file_diagnostic_line_diff_tab_rebase_and_blank_collapse() {
        let root = temp_dir();
        let _ = std::fs::create_dir_all(&root);

        // 1. Diagnostic first-diverging-line error
        let f_diag = root.join("diag.cs");
        std::fs::write(&f_diag, "void Foo()\n{\n    if (zaehlg != null)\n        return;\n}\n")
            .unwrap();
        let err = patch_file(
            f_diag.to_str().unwrap(),
            "void Foo()\n{\n    if (zaohlg != null)\n        return;\n}",
            "void Foo() {}",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("Bester Anker ab Zeile 1"), "{err}");
        assert!(err.contains("erste Abweichung in Zeile 3"), "{err}");
        assert!(err.contains("zaehlg") && err.contains("zaohlg"), "{err}");

        // 2. Fuzzy tab-indentation rebasing (`\t\t` file vs `\t` + 4 spaces in patch)
        let f_tab = root.join("tabs.cs");
        std::fs::write(
            &f_tab,
            "class C\r\n{\r\n\t\tpublic void Open()\r\n\t\t{\r\n\t\t\tRun();\r\n\t\t}\r\n}\r\n",
        )
        .unwrap();
        let tab_res = patch_file(
            f_tab.to_str().unwrap(),
            "\tpublic void Open()\n\t{\n\t    Run();\n\t}",
            "\tpublic void Open()\n\t{\n\t    Guard();\n\t    Run();\n\t}",
            false,
        )
        .unwrap();
        assert!(tab_res.contains("fuzzy-Match"), "{tab_res}");
        let tab_after = std::fs::read_to_string(&f_tab).unwrap();
        assert!(tab_after.contains("\t\tpublic void Open()\r\n"), "{tab_after:?}");
        assert!(tab_after.contains("\t\t\tGuard();\r\n"), "4-space relative indent inside tab file must rebase to tabs: {tab_after:?}");

        // 3. Multi-blank-line collapse fallback
        let f_blank = root.join("blanks.cs");
        std::fs::write(&f_blank, "try\r\n\r\n\r\n\r\n{\r\n\r\n\r\n    Save();\r\n}\r\n").unwrap();
        let blank_res = patch_file(
            f_blank.to_str().unwrap(),
            "try\n\n{\n\n    Save();\n}",
            "try\n{\n    SaveGuarded();\n}",
            false,
        )
        .unwrap();
        assert!(blank_res.contains("Patch erfolgreich"), "{blank_res}");
        assert!(std::fs::read_to_string(&f_blank).unwrap().contains("SaveGuarded();"));

        // 4. sanitize_line_endings collapses double CR (`\r\r\n`) without doubling newlines
        assert_eq!(sanitize_line_endings("a\r\r\nb\r\r\nc", false), "a\nb\nc");
        assert_eq!(sanitize_line_endings("a\r\r\nb\nc", true), "a\r\nb\r\nc");

        let _ = std::fs::remove_dir_all(&root);
    }
}
