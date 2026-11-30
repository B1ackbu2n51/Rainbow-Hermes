//! Phase 1: Datei-Tools für den Agenten — Parität zum Original-Hermes.
//!
//! - [`search_files`]: Content-Suche (Regex) und Dateisuche (Glob), pure Rust (walkdir + regex).
//! - [`patch_file`]: Fuzzy Find-&-Replace mit Eindeutigkeitsregel (exakt → whitespace-normalisiert).

use anyhow::{Context, Result, anyhow};
use std::path::Path;

/// Verzeichnisse, die bei der Suche übersprungen werden (Build-/Abhängigkeits-Junk).
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "__pycache__",
    "dist",
    "build",
    ".venv",
    "venv",
    ".tox",
    "coverage",
    ".idea",
];

/// Wandelt einen einfachen Glob (`*`, `?`) in eine Regex um.
fn glob_to_regex(glob: &str) -> String {
    let mut re = String::with_capacity(glob.len() + 8);
    re.push('^');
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

/// Prüft, ob eine Datei binär zu sein scheint (NUL-Byte in den ersten 8 KB).
fn looks_binary(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return true;
    };
    let mut buf = [0u8; 8192];
    match f.read(&mut buf) {
        Ok(n) => buf[..n].contains(&0),
        Err(_) => false,
    }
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
    let trimmed = opts.path.trim();
    let target_for_guard = if trimmed.is_empty() { "." } else { trimmed };
    guard
        .read_allowed(target_for_guard)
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

    if opts.target == "files" {
        search_files_mode(opts, base, guard)
    } else {
        search_content_mode(opts, base, guard)
    }
}

fn search_files_mode(
    opts: &SearchOptions,
    base: &Path,
    guard: &crate::guardrails::GuardrailConfig,
) -> Result<String> {
    let re = regex::Regex::new(&glob_to_regex(&opts.pattern))
        .with_context(|| format!("Ungültiges Glob-Pattern: {}", opts.pattern))?;
    let mut hits: Vec<String> = Vec::new();
    for entry in walkdir::WalkDir::new(base)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if guard.read_allowed(&p.to_string_lossy()).is_err() {
            continue;
        }
        // Junk-Verzeichnisse überspringen
        let rel = p.strip_prefix(base).unwrap_or(p);
        if rel
            .components()
            .any(|c| SKIP_DIRS.contains(&c.as_os_str().to_string_lossy().as_ref()))
        {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if re.is_match(&name) {
            hits.push(rel.to_string_lossy().replace('\\', "/"));
            if hits.len() >= opts.limit {
                break;
            }
        }
    }
    if hits.is_empty() {
        Ok(format!(
            "Keine Dateien gefunden für Pattern '{}' unter '{}'",
            opts.pattern, opts.path
        ))
    } else {
        let mut out = format!(
            "{} Datei(en) gefunden (Pattern: {}):\n",
            hits.len(),
            opts.pattern
        );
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
) -> Result<String> {
    let re = regex::Regex::new(&opts.pattern)
        .with_context(|| format!("Ungültiges Regex-Pattern: {}", opts.pattern))?;
    let glob_re = opts
        .file_glob
        .as_deref()
        .map(|g| regex::Regex::new(&glob_to_regex(g)))
        .transpose()
        .context("Ungültiger file_glob")?;

    let mut hits: Vec<(String, String)> = Vec::new(); // (datei, zeile)

    for entry in walkdir::WalkDir::new(base)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if guard.read_allowed(&p.to_string_lossy()).is_err() {
            continue;
        }
        let rel = p.strip_prefix(base).unwrap_or(p);
        if rel
            .components()
            .any(|c| SKIP_DIRS.contains(&c.as_os_str().to_string_lossy().as_ref()))
        {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if let Some(g) = &glob_re
            && !g.is_match(&name)
        {
            continue;
        }
        if looks_binary(p) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(p) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        for (idx, line) in content.lines().enumerate() {
            if re.is_match(line) {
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
                let snippet: String = line.chars().take(300).collect();
                hits.push((
                    rel_str.clone(),
                    format!("{}:{}", idx + 1, snippet.trim_end()),
                ));
            }
        }
    }

    if hits.is_empty() {
        Ok(format!(
            "Keine Treffer für Pattern '{}' unter '{}'",
            opts.pattern, opts.path
        ))
    } else {
        let files = distinct_file_count(&hits);
        let mut out = format!("{} Treffer in {} Datei(en):\n", hits.len(), files);
        for (f, l) in &hits {
            out.push_str(f);
            out.push(':');
            out.push_str(l);
            out.push('\n');
        }
        Ok(out.trim_end().to_string())
    }
}

/// Zählt die Anzahl der distinct Dateien in einer (file, line)-Hit-Liste.
fn distinct_file_count(hits: &[(String, String)]) -> usize {
    let mut count = 0usize;
    let mut last = String::new();
    for (f, _) in hits {
        if f != &last {
            count += 1;
            last = f.clone();
        }
    }
    count
}

// ─────────────────────────────── patch_file ───────────────────────────────

/// Normalisiert eine Zeile: trimmen + interne Whitespace-Läufe zu einem Leerzeichen.
fn normalize_line(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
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

    // 1) Exakter Match
    let exact_count = content.matches(old_string).count();
    if exact_count > 0 {
        if !replace_all && exact_count > 1 {
            return Err(anyhow!(
                "old_string kommt {}× vor — bitte mehr Kontext liefern oder replace_all=true setzen",
                exact_count
            ));
        }
        let replaced = content.replace(old_string, new_string);
        std::fs::write(path, &replaced)
            .with_context(|| format!("Schreiben fehlgeschlagen: {}", path))?;
        return Ok(format!(
            "Patch erfolgreich: {} Stelle(n) ersetzt in '{}'",
            if replace_all {
                exact_count.to_string()
            } else {
                "1".to_string()
            },
            path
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
        for i in 0..=file_norm.len() - old_norm.len() {
            if file_norm[i..i + old_norm.len()] == old_norm[..] {
                matches.push((i, i + old_norm.len()));
            }
        }
    }

    if matches.is_empty() {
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

    // Von hinten nach vorn ersetzen, damit Offsets stabil bleiben.
    let mut new_content = content.clone();
    for (start, end) in matches.iter().rev() {
        let start_idx = (*start).min(line_spans.len().saturating_sub(1));
        let end_line_idx = (*end).saturating_sub(1).min(line_spans.len().saturating_sub(1));
        let start_byte = line_spans[start_idx].0;
        let end_byte = line_spans[end_line_idx].1;
        // Indentation der ersten Match-Zeile erhalten, wenn new_string keine eigene mitbringt
        let indent: String = file_lines[*start]
            .chars()
            .take_while(|c| c.is_whitespace())
            .collect();
        let replacement = if !indent.is_empty() && !new_string.starts_with(char::is_whitespace) {
            format!("{}{}", indent, new_string)
        } else {
            new_string.to_string()
        };
        if new_content.is_char_boundary(start_byte)
            && new_content.is_char_boundary(end_byte)
            && start_byte <= end_byte
        {
            new_content.replace_range(start_byte..end_byte, &replacement);
        }
    }

    std::fs::write(path, &new_content)
        .with_context(|| format!("Schreiben fehlgeschlagen: {}", path))?;
    Ok(format!(
        "Patch erfolgreich (fuzzy-Match): {} Stelle(n) ersetzt in '{}'",
        matches.len(),
        path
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
}
