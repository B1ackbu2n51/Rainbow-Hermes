use std::collections::HashMap;

pub fn primary_skills_dir() -> std::path::PathBuf {
    if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v.trim()).join("skills");
    }
    if let Ok(v) = std::env::var("HERMES_SKILLS_DIR")
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v.trim());
    }
    if let Ok(v) = std::env::var("LOCALAPPDATA")
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v.trim()).join("rusty-hermes").join("skills");
    }
    if let Ok(v) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v.trim()).join(".hermes").join("skills");
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside_exe = dir.join("skills");
        if beside_exe.is_dir() {
            return beside_exe;
        }
    }
    std::path::PathBuf::from("skills")
}

pub(crate) fn default_skill_roots() -> Vec<std::path::PathBuf> {
    let mut raw = Vec::new();
    if let Ok(v) = std::env::var("RUSTY_HERMES_HOME") {
        raw.push(std::path::PathBuf::from(v).join("skills"));
    }
    if let Ok(v) = std::env::var("LOCALAPPDATA") {
        raw.push(std::path::PathBuf::from(v).join("rusty-hermes").join("skills"));
    } else if let Ok(v) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        raw.push(std::path::PathBuf::from(v).join(".hermes").join("skills"));
    }
    if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
        raw.push(std::path::PathBuf::from(v));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        raw.push(dir.join("skills"));
    }
    #[cfg(unix)]
    if std::env::var("RUSTY_HERMES_HOME")
        .ok()
        .is_none_or(|v| v.trim().is_empty())
    {
        raw.push(std::path::PathBuf::from(
            "/usr/share/rusty-hermes/default-state/skills",
        ));
    }
    raw.push(std::path::PathBuf::from("skills"));

    let mut seen = Vec::new();
    let mut roots = Vec::new();
    for p in raw {
        let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if !seen.contains(&canon) {
            seen.push(canon);
            roots.push(p);
        }
    }
    roots
}

/// Strukturierte YAML-Metadaten einer `SKILL.md` für OS-Filterung und frühes Skill-Matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillMetadata {
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub related_skills: Vec<String>,
    pub platforms: Vec<String>,
}

impl SkillMetadata {
    /// `true`, wenn der Skill keine `platforms`-Einschränkung hat oder zum aktuellen OS passt.
    pub fn is_compatible_with_os(&self, target_os: &str) -> bool {
        if self.platforms.is_empty() {
            return true;
        }
        let norm_os = match target_os.trim().to_ascii_lowercase().as_str() {
            "darwin" | "osx" => "macos",
            other => other,
        }
        .to_string();
        self.platforms.iter().any(|p| {
            let lower = p.trim().to_ascii_lowercase();
            let pn = match lower.as_str() {
                "darwin" | "osx" => "macos",
                "win" | "win32" => "windows",
                other => other,
            };
            pn == norm_os || pn == "all" || pn == "any"
        })
    }
}

fn parse_yaml_inline_or_block_list(lines: &[&str], start_idx: usize, inline_rest: &str) -> Vec<String> {
    let mut items = Vec::new();
    let trimmed = inline_rest.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        for part in inner.split(',') {
            let clean = part.trim().trim_matches('"').trim_matches('\'').trim();
            if !clean.is_empty() {
                items.push(clean.to_string());
            }
        }
        return items;
    }
    if !trimmed.is_empty() {
        let clean = trimmed.trim_matches('"').trim_matches('\'').trim();
        if !clean.is_empty() {
            items.push(clean.to_string());
        }
        return items;
    }
    let mut i = start_idx + 1;
    while i < lines.len() {
        let raw = lines[i];
        let t = raw.trim();
        if t.is_empty() {
            i += 1;
            continue;
        }
        if let Some(item) = t.strip_prefix("- ") {
            let clean = item.trim().trim_matches('"').trim_matches('\'').trim();
            if !clean.is_empty() {
                items.push(clean.to_string());
            }
            i += 1;
        } else {
            break;
        }
    }
    items
}

/// Parst YAML-Frontmatter (`description`, `tags`, `related_skills`, `platforms`) aus einer `SKILL.md`.
pub fn parse_skill_metadata(content: &str) -> SkillMetadata {
    let mut meta = SkillMetadata::default();
    let mut lines = content.lines();
    let first = lines.next().map(str::trim).unwrap_or("");
    if first == "---" {
        let mut frontmatter = Vec::new();
        for line in &mut lines {
            if line.trim() == "---" {
                break;
            }
            frontmatter.push(line);
        }
        let mut idx = 0;
        while idx < frontmatter.len() {
            let trimmed = frontmatter[idx].trim();
            if let Some(rest) = trimmed.strip_prefix("description:") {
                let inline = rest.trim();
                if inline == ">" || inline == "|" || inline == ">-" || inline == "|-" || inline.is_empty() {
                    let mut parts = Vec::new();
                    idx += 1;
                    while idx < frontmatter.len() {
                        let raw_line = frontmatter[idx];
                        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
                            let t = raw_line.trim();
                            if !t.is_empty() {
                                parts.push(t);
                            }
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                    if !parts.is_empty() {
                        meta.description = Some(parts.join(" ").chars().take(600).collect());
                    }
                    continue;
                } else {
                    let unquoted = inline.trim_matches('"').trim_matches('\'').trim();
                    if !unquoted.is_empty() {
                        meta.description = Some(unquoted.chars().take(600).collect());
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("tags:") {
                meta.tags
                    .extend(parse_yaml_inline_or_block_list(&frontmatter, idx, rest));
            } else if let Some(rest) = trimmed.strip_prefix("related_skills:") {
                meta.related_skills
                    .extend(parse_yaml_inline_or_block_list(&frontmatter, idx, rest));
            } else if let Some(rest) = trimmed.strip_prefix("platforms:") {
                meta.platforms
                    .extend(parse_yaml_inline_or_block_list(&frontmatter, idx, rest));
            }
            idx += 1;
        }
        if meta.description.is_none() {
            for line in lines {
                let t = line.trim();
                if !t.is_empty() {
                    meta.description = Some(
                        t.trim_start_matches('#')
                            .trim()
                            .chars()
                            .take(240)
                            .collect(),
                    );
                    break;
                }
            }
        }
        return meta;
    }

    meta.description = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("---"))
        .map(|l| l.trim_start_matches('#').trim().chars().take(240).collect());
    meta
}

/// Extrahiert die echte Beschreibung aus einer SKILL.md (unterstützt ein- und mehrzeilige YAML-Frontmatter
/// `description: >` / `description: |` sowie Markdown-Fallback nach dem Frontmatter-Block).
pub fn extract_skill_description(content: &str) -> Option<String> {
    parse_skill_metadata(content).description
}

fn collect_skill_dirs_limited(
    dir: &std::path::Path,
    depth: usize,
    out: &mut Vec<(String, Option<String>, std::path::PathBuf)>,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let dir_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if dir_name.starts_with('.') {
            continue;
        }
        subdirs.push((dir_name.to_string(), path));
    }
    // Deterministische Reihenfolge + Breadth-First pro Ebene:
    // Top-Level-Skills (`<root>/<name>/SKILL.md`) gewinnen immer vor älteren Kopien in Unterordnern.
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut nested_dirs: Vec<std::path::PathBuf> = Vec::new();
    for (dir_name, path) in subdirs {
        let skill_md = path.join("SKILL.md");
        if skill_md.is_file() {
            let meta = std::fs::read_to_string(&skill_md)
                .ok()
                .map(|content| parse_skill_metadata(&content))
                .unwrap_or_default();
            if meta.is_compatible_with_os(std::env::consts::OS) {
                out.push((dir_name, meta.description, skill_md));
            }
        } else {
            nested_dirs.push(path);
        }
    }
    for nested in nested_dirs {
        collect_skill_dirs_limited(&nested, depth + 1, out);
    }
}

pub fn resolve_active_skills_with_paths_from_roots(
    configs: &HashMap<String, String>,
    roots: &[std::path::PathBuf],
) -> Vec<(String, Option<String>, Option<std::path::PathBuf>)> {
    let mut map: std::collections::BTreeMap<String, (Option<String>, Option<std::path::PathBuf>)> =
        std::collections::BTreeMap::new();

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut found = Vec::new();
        collect_skill_dirs_limited(root, 0, &mut found);
        for (name, desc, md_path) in found {
            let cfg_key = format!("skill.{name}.enabled");
            let enabled = configs.get(&cfg_key).map(|v| v != "false").unwrap_or(true);
            if enabled {
                map.entry(name).or_insert((desc, Some(md_path)));
            }
        }
    }

    for (k, v) in configs {
        if let Some(rest) = k.strip_prefix("skill.").and_then(|s| s.strip_suffix(".enabled"))
            && v == "true"
        {
            map.entry(rest.to_string()).or_insert((None, None));
        }
    }

    map.into_iter().map(|(n, (d, p))| (n, d, p)).collect()
}

/// Ermittelt alle aktiven Skills: standardmäßig alle gefundenen Skills (außer explizit `false`)
/// plus zusätzliche in der Config mit `skill.<name>.enabled = "true"` aktivierte Einträge.
pub fn resolve_active_skills_from_roots(
    configs: &HashMap<String, String>,
    roots: &[std::path::PathBuf],
) -> Vec<(String, Option<String>)> {
    resolve_active_skills_with_paths_from_roots(configs, roots)
        .into_iter()
        .map(|(n, d, _)| (n, d))
        .collect()
}

pub fn resolve_active_skills(configs: &HashMap<String, String>) -> Vec<(String, Option<String>)> {
    resolve_active_skills_from_roots(configs, &default_skill_roots())
}

pub fn resolve_active_skills_with_paths(
    configs: &HashMap<String, String>,
) -> Vec<(String, Option<String>, Option<std::path::PathBuf>)> {
    resolve_active_skills_with_paths_from_roots(configs, &default_skill_roots())
}

fn truncate_skill_description(desc: &str, max_chars: usize) -> String {
    let collapsed: String = desc.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let cut: String = collapsed.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{}…", cut.trim_end())
    }
}

/// Formatiert aktive Skills kompakt für den System-Prompt:
/// - Kanonische Top-Level-Skills (`<basis>/<name>/SKILL.md`) verzichten auf den redundanten
///   `[<name>/SKILL.md]`-Pfad (da `skill_view(name)` genügt),
/// - verschachtelte/externe Skills behalten ihren kompakten Pfadhinweis,
/// - Beschreibungen werden auf max. 110 Zeichen gekürzt, um Turn-1-Tokens zu sparen.
pub fn format_active_skills_prompt(
    canonical_skills_dir: &std::path::Path,
    active_skills: &[(String, Option<String>, Option<std::path::PathBuf>)],
) -> String {
    if active_skills.is_empty() {
        return String::new();
    }
    let mut out = format!(
        "\n\nAKTIVE SKILLS (Basis: `{}`):\nBei passender Anfrage SOFORT per `skill_view(name)` laden (NICHT per Dateisuche):\n",
        canonical_skills_dir.display()
    );
    for (name, desc, path_opt) in active_skills {
        let path_str = path_opt
            .as_ref()
            .and_then(|p| match p.strip_prefix(canonical_skills_dir) {
                Ok(rel) => {
                    let rel_norm = rel.to_string_lossy().replace('\\', "/");
                    let canonical_rel = format!("{name}/SKILL.md");
                    if rel_norm == canonical_rel {
                        None
                    } else {
                        Some(format!(" [{rel_norm}]"))
                    }
                }
                Err(_) => Some(format!(" [{}]", p.display())),
            })
            .unwrap_or_default();
        if let Some(d) = desc.as_deref().filter(|s| !s.trim().is_empty()) {
            let short = truncate_skill_description(d, 110);
            out.push_str(&format!("- **{name}**{path_str}: {short}\n"));
        } else {
            out.push_str(&format!("- **{name}**{path_str}\n"));
        }
    }
    out.push_str(&format!(
        "WICHTIG (`skill-creator`): Neue/bearbeitete Skills IMMER unter `{}\\<name>\\SKILL.md` anlegen (nie `~/.hermes/skills` oder `/tmp`).",
        canonical_skills_dir.display()
    ));
    out
}

/// Ein automatisch erkannter Skill-Treffer für die frühe Turn-Vorauswahl.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillPreloadMatch {
    pub name: String,
    pub path: std::path::PathBuf,
    pub score: i32,
    pub matched_terms: Vec<String>,
}

/// Ergebnis der automatischen Skill-Vorauswahl vor dem ersten Modell-Call eines Turns.
#[derive(Debug, Clone, Default)]
pub struct SkillPreloadPlan {
    /// Direkt vorgeladene Skills `(Treffer, gekürzter SKILL.md-Inhalt)`.
    pub preloaded: Vec<(SkillPreloadMatch, String)>,
    /// Weitere passende Skills, die als kompakte Empfehlung für `skill_view` genannt werden.
    pub recommended: Vec<SkillPreloadMatch>,
    /// Fertiger Kontextblock (wird KV-Cache-freundlich an die aktuelle User-Nachricht in `api_messages` angehängt).
    pub prompt_block: String,
}

fn is_skill_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "der"
            | "die"
            | "das"
            | "und"
            | "oder"
            | "für"
            | "fuer"
            | "mit"
            | "von"
            | "aus"
            | "bei"
            | "ein"
            | "eine"
            | "einer"
            | "einem"
            | "einen"
            | "eines"
            | "ist"
            | "sind"
            | "war"
            | "wird"
            | "werden"
            | "wie"
            | "was"
            | "wer"
            | "hier"
            | "dort"
            | "bitte"
            | "auch"
            | "noch"
            | "aber"
            | "nicht"
            | "keine"
            | "kein"
            | "alle"
            | "jede"
            | "jeder"
            | "auf"
            | "zum"
            | "zur"
            | "nach"
            | "über"
            | "ueber"
            | "unter"
            | "wenn"
            | "dann"
            | "kann"
            | "kannst"
            | "soll"
            | "muss"
            | "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "that"
            | "this"
            | "into"
            | "your"
            | "you"
            | "are"
            | "use"
            | "using"
            | "when"
            | "work"
            | "working"
            | "via"
            | "new"
            | "all"
            | "any"
            | "only"
            | "skill"
            | "skills"
            | "aufruf"
            | "anfrage"
            | "anfragen"
            | "arbeit"
            | "aufgabe"
            | "projekt"
            | "datei"
            | "dateien"
            | "pfad"
            | "system"
            | "tool"
            | "tools"
            | "code"
            | "guide"
            | "helper"
            | "agent"
            | "hermes"
    )
}

/// Zerlegt Text (inkl. CamelCase, Buchstabe↔Ziffer-Grenzen wie `TimeLine13`, Pfade
/// `D:\mycode\TLCustom`, Bindestriche) in normalisierte Such-Tokens plus gezielte technische
/// Synonyme (z. B. `v13` ↔ `13`, `anpassung` → `customizing`).
fn tokenize_for_skill_match(text: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    // CamelCase-Grenzen (`TLCustom` -> `TL Custom`) und Buchstabe↔Ziffer-Grenzen
    // (`TimeLine13` -> `TimeLine 13`, `eInvoice13` -> `eInvoice 13`) sauber auftrennen
    let chars: Vec<char> = text.chars().collect();
    let mut camel_buf = String::with_capacity(text.len() + 16);
    let mut alnum_buf = String::with_capacity(text.len() + 16);
    for (i, &c) in chars.iter().enumerate() {
        if i > 0 {
            let prev = chars[i - 1];
            if c.is_uppercase() && prev.is_lowercase() {
                camel_buf.push(' ');
            }
            if (prev.is_alphabetic() && c.is_ascii_digit())
                || (prev.is_ascii_digit() && c.is_alphabetic())
            {
                alnum_buf.push(' ');
                camel_buf.push(' ');
            }
        }
        camel_buf.push(c);
        alnum_buf.push(c);
    }

    for raw_seg in [text, alnum_buf.as_str(), camel_buf.as_str()] {
        for piece in raw_seg.split(|c: char| !c.is_alphanumeric()) {
            let t = piece.trim().to_ascii_lowercase();
            if t.len() < 2 || is_skill_stopword(&t) {
                continue;
            }
            out.insert(t.clone());
            // Kompakte Domain-Normalisierungen (DE/EN & Versions-Aliase)
            if t == "v13" || t == "tl13" {
                out.insert("13".to_string());
                if t == "tl13" {
                    out.insert("timeline".to_string());
                }
            } else if t == "v15" || t == "tl15" {
                out.insert("15".to_string());
                if t == "tl15" {
                    out.insert("timeline".to_string());
                }
            } else if t.starts_with("anpassung") || t.contains("customiz") || t == "tlcustom" {
                out.insert("customizing".to_string());
                out.insert("customization".to_string());
                out.insert("custom".to_string());
                if t == "tlcustom" {
                    out.insert("timeline".to_string());
                }
            } else if t.contains("rechnung") || t == "zugferd" || t == "xrechnung" || t == "einvoice" {
                out.insert("einvoice".to_string());
                out.insert("zugferd".to_string());
            } else if t == "maske" || t == "masken" || t == "fenster" || t == "xaml" || t.starts_with("wnd") {
                out.insert("xaml".to_string());
                out.insert("ui".to_string());
            } else if t == "datenbank" || t == "sqlanywhere" || t == "sybase" {
                out.insert("sql".to_string());
                out.insert("anywhere".to_string());
            } else if t.starts_with("bus") && t.len() >= 5 {
                out.insert("bo".to_string());
            } else if t == "strukturanalyse" || t == "graphify" || t == "knowledgebase" {
                out.insert("strukturanalyse".to_string());
                out.insert("graph".to_string());
            }
        }
    }
    out
}

/// Ermittelt aus den aktuellen `api_messages`, welche Skills in dieser Session bereits per
/// `skill_view` oder `[AUTO-SKILL-PRELOAD: ...]` in den aktiven Kontext geladen wurden.
pub fn collect_already_loaded_skills(api_messages: &[serde_json::Value]) -> std::collections::HashSet<String> {
    let mut loaded = std::collections::HashSet::new();
    for msg in api_messages {
        if let Some(tcs) = msg.get("tool_calls").and_then(|v| v.as_array()) {
            for tc in tcs {
                let fn_name = tc
                    .get("function")
                    .and_then(|f| f.get("name"))
                    .and_then(|n| n.as_str())
                    .unwrap_or("");
                if fn_name == "skill_view"
                    && let Some(raw_args) = tc
                        .get("function")
                        .and_then(|f| f.get("arguments"))
                        .and_then(|a| a.as_str())
                    && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw_args)
                    && let Some(name) = parsed.get("name").and_then(|n| n.as_str())
                {
                    let clean = name.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        loaded.insert(clean);
                    }
                }
            }
        }
        let scan_text = |s: &str, set: &mut std::collections::HashSet<String>| {
            let mut rest = s;
            while let Some(pos) = rest.find("[AUTO-SKILL-PRELOAD:") {
                let after = &rest[pos + "[AUTO-SKILL-PRELOAD:".len()..];
                if let Some(end) = after.find(']') {
                    let name = after[..end].trim().to_ascii_lowercase();
                    if !name.is_empty() {
                        set.insert(name);
                    }
                    rest = &after[end + 1..];
                } else {
                    break;
                }
            }
        };
        if let Some(s) = msg.get("content").and_then(|c| c.as_str()) {
            scan_text(s, &mut loaded);
        } else if let Some(arr) = msg.get("content").and_then(|c| c.as_array()) {
            for part in arr {
                if let Some(s) = part.get("text").and_then(|t| t.as_str()) {
                    scan_text(s, &mut loaded);
                }
            }
        }
    }
    loaded
}

/// Wählt vor dem ersten Modell-Call eines Turns automatisch die am besten passenden Skills aus
/// und lädt deren `SKILL.md` kompakt vor (budgetiert, ohne bereits geladene Skills zu duplizieren).
pub fn select_and_preload_skills_for_turn(
    user_prompt: &str,
    workspace_cwd: Option<&str>,
    active_skills: &[(String, Option<String>, Option<std::path::PathBuf>)],
    already_loaded: &std::collections::HashSet<String>,
    max_preload: usize,
) -> SkillPreloadPlan {
    if max_preload == 0 || active_skills.is_empty() || user_prompt.trim().is_empty() {
        return SkillPreloadPlan::default();
    }

    let prompt_lower = user_prompt.to_ascii_lowercase();
    let combined_query = match workspace_cwd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cwd) => format!("{user_prompt} {cwd}"),
        None => user_prompt.to_string(),
    };
    let query_tokens = tokenize_for_skill_match(&combined_query);
    if query_tokens.is_empty() {
        return SkillPreloadPlan::default();
    }

    let mentions_v13 = query_tokens.contains("v13")
        || prompt_lower.contains("13.0")
        || (query_tokens.contains("timeline") && query_tokens.contains("13"));
    let mentions_v15 = query_tokens.contains("v15")
        || prompt_lower.contains("15.0")
        || (query_tokens.contains("timeline") && query_tokens.contains("15"));

    let mut scored: Vec<SkillPreloadMatch> = Vec::new();
    for (name, desc_opt, path_opt) in active_skills {
        let name_lower = name.trim().to_ascii_lowercase();
        if name_lower.is_empty() || already_loaded.contains(&name_lower) {
            continue;
        }
        let Some(md_path) = path_opt.as_ref().filter(|p| p.is_file()) else {
            continue;
        };
        let raw_content = match std::fs::read_to_string(md_path) {
            Ok(c) if !c.trim().is_empty() => c,
            _ => continue,
        };
        let meta = parse_skill_metadata(&raw_content);
        if !meta.is_compatible_with_os(std::env::consts::OS) {
            continue;
        }

        let mut score: i32 = 0;
        let mut matched_terms: Vec<String> = Vec::new();
        let mut push_term = |t: &str| {
            if !matched_terms.iter().any(|x| x == t) {
                matched_terms.push(t.to_string());
            }
        };

        // 1. Direkter Skill-Name oder `/skill-name` im Prompt
        if prompt_lower.contains(&format!("/{name_lower}")) || prompt_lower.contains(&name_lower) {
            score += 100;
            push_term(&name_lower);
        }

        // 2. Versions-Schutz (V13 vs. V15 nicht kreuzweise mischen)
        let is_v13_skill = name_lower.contains("-13") || name_lower.ends_with("13");
        let is_v15_skill = name_lower.contains("-15") || name_lower.ends_with("15");
        if (mentions_v13 && !mentions_v15 && is_v15_skill)
            || (mentions_v15 && !mentions_v13 && is_v13_skill)
        {
            score -= 60;
        }

        // 3. Token-Treffer im Skill-Namen
        let name_tokens: Vec<String> = name_lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| s.len() >= 2 && !is_skill_stopword(s))
            .map(String::from)
            .collect();
        let mut name_hits = 0usize;
        for nt in &name_tokens {
            if query_tokens.contains(nt) {
                score += 18;
                name_hits += 1;
                push_term(nt);
            }
        }
        if !name_tokens.is_empty() && name_hits == name_tokens.len() {
            score += 20;
        }

        // 4. Treffer auf YAML-Tags
        for tag in &meta.tags {
            let tag_tokens = tokenize_for_skill_match(tag);
            if !tag_tokens.is_empty() && tag_tokens.iter().any(|tt| query_tokens.contains(tt)) {
                score += 15;
                push_term(&tag.to_ascii_lowercase());
            }
        }

        // 5. Treffer auf YAML-Beschreibung (inkl. Trigger-Klauseln wie `Aufruf bei ...`)
        let desc_text = meta.description.as_deref().or(desc_opt.as_deref()).unwrap_or("");
        if !desc_text.is_empty() {
            let desc_tokens = tokenize_for_skill_match(desc_text);
            let mut desc_bonus = 0i32;
            for dt in desc_tokens {
                if dt.len() >= 4 && query_tokens.contains(&dt) {
                    desc_bonus += 6;
                    push_term(&dt);
                    if desc_bonus >= 30 {
                        break;
                    }
                }
            }
            score += desc_bonus;
        }

        // Mindest-Schwelle gegen Fehlalarme bei generischen Chats ("Hallo", "Wie spät?")
        if score >= 22 {
            scored.push(SkillPreloadMatch {
                name: name.clone(),
                path: md_path.clone(),
                score,
                matched_terms,
            });
        }
    }

    if scored.is_empty() {
        return SkillPreloadPlan::default();
    }

    scored.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.name.cmp(&b.name)));

    const MAX_CHARS_PER_SKILL: usize = 5500;
    let max_total_chars: usize = max_preload.saturating_mul(4800).clamp(9500, 32000);

    let mut plan = SkillPreloadPlan::default();
    let mut used_chars = 0usize;
    for candidate in scored {
        if plan.preloaded.len() < max_preload
            && used_chars < max_total_chars
            && let Ok(raw) = std::fs::read_to_string(&candidate.path)
        {
            let remaining = max_total_chars.saturating_sub(used_chars);
            let budget = remaining.min(MAX_CHARS_PER_SKILL);
            if budget >= 400 {
                let trimmed = raw.trim();
                let char_count = trimmed.chars().count();
                let snippet = if char_count <= budget {
                    trimmed.to_string()
                } else {
                    let cut: String = trimmed.chars().take(budget).collect();
                    format!(
                        "{cut}\n… [gekürzt — vollständige Anleitung bei Bedarf via `skill_view(name=\"{}\")`]",
                        candidate.name
                    )
                };
                used_chars += snippet.chars().count();
                plan.preloaded.push((candidate, snippet));
                continue;
            }
        }
        if plan.recommended.len() < 4 {
            plan.recommended.push(candidate);
        }
    }

    if plan.preloaded.is_empty() && plan.recommended.is_empty() {
        return plan;
    }

    let mut block = String::from(
        "<!-- AUTOMATISCHE SKILL-VORAUSWAHL: Relevante installierte Skills wurden für diese Aufgabe frühzeitig geladen — befolge deren Workflows und Werkzeuge direkt, bevor du eigene Skripte baust. -->\n",
    );
    for (m, body) in &plan.preloaded {
        block.push_str(&format!(
            "\n[AUTO-SKILL-PRELOAD: {}] (Pfad: `{}` | Match: {})\n{}\n[/AUTO-SKILL-PRELOAD]\n",
            m.name,
            m.path.display(),
            m.matched_terms.join(", "),
            body
        ));
    }
    if !plan.recommended.is_empty() {
        let names: Vec<String> = plan
            .recommended
            .iter()
            .map(|r| format!("`{}`", r.name))
            .collect();
        block.push_str(&format!(
            "\nWeitere potenziell passende Skills (bei Bedarf sofort per `skill_view` laden): {}.\n",
            names.join(", ")
        ));
    }
    plan.prompt_block = block;
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_skill_description_and_resolve_from_roots_respect_config_flags() {
        let folded = "---\nname: demo\ndescription: >\n  First line\n  second line.\n---\n# Heading\nBody";
        assert_eq!(
            extract_skill_description(folded).as_deref(),
            Some("First line second line.")
        );

        let fallback = "# Plain Skill\n\nThis paragraph describes the skill.\n";
        assert_eq!(
            extract_skill_description(fallback).as_deref(),
            Some("Plain Skill")
        );

        let tmp_dir = std::env::temp_dir().join(format!("hermes_skills_rt_{}", uuid::Uuid::new_v4().simple()));
        let enabled_dir = tmp_dir.join("alpha");
        let disabled_dir = tmp_dir.join("beta");
        std::fs::create_dir_all(&enabled_dir).unwrap();
        std::fs::create_dir_all(&disabled_dir).unwrap();
        std::fs::write(enabled_dir.join("SKILL.md"), "---\ndescription: Alpha helper\n---\n# Alpha\n").unwrap();
        std::fs::write(disabled_dir.join("SKILL.md"), "---\ndescription: Beta helper\n---\n# Beta\n").unwrap();

        let mut cfgs = HashMap::new();
        cfgs.insert("skill.beta.enabled".into(), "false".into());
        let resolved = resolve_active_skills_with_paths_from_roots(&cfgs, std::slice::from_ref(&tmp_dir));
        let names: Vec<&str> = resolved.iter().map(|(n, _, _)| n.as_str()).collect();
        assert!(names.contains(&"alpha"), "{names:?}");
        assert!(!names.contains(&"beta"), "{names:?}");

        let prompt = format_active_skills_prompt(&tmp_dir, &resolved);
        assert!(prompt.contains("- **alpha**: Alpha helper"), "{prompt}");
        assert!(
            !prompt.contains("[alpha/SKILL.md]"),
            "canonical top-level skill should omit redundant [name/SKILL.md] path: {prompt}"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn top_level_skill_wins_deterministically_over_nested_duplicate() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "hermes_skills_prio_{}",
            uuid::Uuid::new_v4().simple()
        ));
        // "archive" sorts alphabetically before "my-skill"; breadth-first discovery
        // must still give the top-level skill deterministic precedence.
        let nested_dir = tmp_dir.join("archive").join("my-skill");
        let top_dir = tmp_dir.join("my-skill");
        std::fs::create_dir_all(&nested_dir).unwrap();
        std::fs::create_dir_all(&top_dir).unwrap();
        std::fs::write(
            nested_dir.join("SKILL.md"),
            "---\ndescription: Old archived copy\n---\n# Old\n",
        )
        .unwrap();
        std::fs::write(
            top_dir.join("SKILL.md"),
            "---\ndescription: Current top-level copy\n---\n# Current\n",
        )
        .unwrap();

        let resolved =
            resolve_active_skills_with_paths_from_roots(&HashMap::new(), std::slice::from_ref(&tmp_dir));
        let entry = resolved
            .iter()
            .find(|(n, _, _)| n == "my-skill")
            .expect("my-skill must be resolved");
        assert_eq!(entry.1.as_deref(), Some("Current top-level copy"));
        assert_eq!(entry.2.as_deref(), Some(top_dir.join("SKILL.md").as_path()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn v053_early_skill_matcher_selects_v13_avoids_v15_and_skips_generic_chat() {
        let tmp = std::env::temp_dir().join(format!(
            "hermes_skill_match_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mk_skill = |name: &str, body: &str| {
            let dir = tmp.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let p = dir.join("SKILL.md");
            std::fs::write(&p, body).unwrap();
            (name.to_string(), extract_skill_description(body), Some(p))
        };

        let skills = vec![
            mk_skill(
                "timeline-13-customizing",
                "---\nname: timeline-13-customizing\ndescription: \"Customizing und Anpassungen fuer TimeLine E3 V13.\"\nmetadata:\n  hermes:\n    tags: [timeline, v13, customizing, anpassung]\n---\n# TimeLine 13 Customizing\nImmer zuerst tl_slice.py nutzen.\n",
            ),
            mk_skill(
                "timeline-13-coding",
                "---\nname: timeline-13-coding\ndescription: \"Coding- und Architekturarbeit an TimeLine V13: Knowledgebase zuerst lesen.\"\n---\n# TimeLine 13 Coding\nErst KB konsultieren.\n",
            ),
            mk_skill(
                "timeline-15-coding",
                "---\nname: timeline-15-coding\ndescription: \"Coding- und Architekturarbeit an TimeLine V15.\"\n---\n# TimeLine 15 Coding\nNur fuer V15.\n",
            ),
            mk_skill(
                "timeline-einvoice-13",
                "---\nname: timeline-einvoice-13\ndescription: \"TimeLine E3 V13 eInvoice und ZUGFeRD Implementierung.\"\n---\n# eInvoice V13\nZUGFeRD Anleitung.\n",
            ),
        ];

        let empty_loaded = std::collections::HashSet::new();

        // 1. Generische Begrüßung darf KEINEN Skill vorladen (keine Fehlalarme)
        let generic = select_and_preload_skills_for_turn(
            "Hallo, wie spät ist es?",
            None,
            &skills,
            &empty_loaded,
            2,
        );
        assert!(generic.preloaded.is_empty(), "unexpected preload: {:?}", generic.preloaded);

        // 2. TimeLine V13 Anpassung lädt sofort V13-Skills, schließt V15 aus
        let plan = select_and_preload_skills_for_turn(
            "D:\\mycode\\TLCustom\\Avcii hier liegen 2 Anpassungsverzeichnisse für TimeLine E3 V13",
            Some(r"D:\mycode\TLCustom\Avcii"),
            &skills,
            &empty_loaded,
            2,
        );
        let preloaded_names: Vec<&str> = plan.preloaded.iter().map(|(m, _)| m.name.as_str()).collect();
        assert_eq!(preloaded_names.len(), 2, "expected 2 preloaded skills: {:?}", preloaded_names);
        assert!(preloaded_names.contains(&"timeline-13-customizing"), "{preloaded_names:?}");
        assert!(!preloaded_names.contains(&"timeline-15-coding"), "V15 must not match V13 prompt: {preloaded_names:?}");
        assert!(plan.prompt_block.contains("[AUTO-SKILL-PRELOAD: timeline-13-customizing]"));

        // 3. Bereits geladene Skills werden nicht erneut vorgeladen
        let fake_msgs = vec![serde_json::json!({
            "role": "user",
            "content": plan.prompt_block
        })];
        let already = collect_already_loaded_skills(&fake_msgs);
        assert!(already.contains("timeline-13-customizing"));
        let second = select_and_preload_skills_for_turn(
            "Bitte ZUGFeRD eInvoice für TimeLine V13 prüfen",
            Some(r"D:\mycode\TLCustom\Avcii"),
            &skills,
            &already,
            2,
        );
        let second_names: Vec<&str> = second.preloaded.iter().map(|(m, _)| m.name.as_str()).collect();
        assert!(second_names.contains(&"timeline-einvoice-13"), "{second_names:?}");
        assert!(!second_names.contains(&"timeline-13-customizing"), "must not duplicate already-loaded skill: {second_names:?}");

        // 4. Zusammengeschriebenes "TimeLine13" (Buchstabe↔Ziffer-Grenze) trifft sofort V13-Skills
        //    und lädt mit max_preload=3 auch 3 passende Skills gleichzeitig vor.
        let joined_v13 = select_and_preload_skills_for_turn(
            "kannst du die readme lesen, die TimeLine13 skills laden und eInvoice ZUGFeRD zum laufen bringen",
            None,
            &skills,
            &empty_loaded,
            3,
        );
        let joined_names: Vec<&str> = joined_v13.preloaded.iter().map(|(m, _)| m.name.as_str()).collect();
        assert_eq!(joined_names.len(), 3, "max_preload=3 must preload 3 matching V13 skills: {joined_names:?}");
        assert!(
            joined_names.iter().all(|n| n.contains("13")),
            "TimeLine13 must only select V13 skills, got: {joined_names:?}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
