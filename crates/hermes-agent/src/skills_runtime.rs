use std::collections::HashMap;

pub fn primary_skills_dir() -> std::path::PathBuf {
    if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v).join("skills");
    }
    if let Ok(v) = std::env::var("HERMES_SKILLS_DIR")
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v);
    }
    if let Ok(v) = std::env::var("LOCALAPPDATA")
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v).join("rusty-hermes").join("skills");
    }
    if let Ok(v) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
        && !v.trim().is_empty()
    {
        return std::path::PathBuf::from(v).join(".hermes").join("skills");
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

/// Extrahiert die echte Beschreibung aus einer SKILL.md (unterstützt ein- und mehrzeilige YAML-Frontmatter
/// `description: >` / `description: |` sowie Markdown-Fallback nach dem Frontmatter-Block).
pub fn extract_skill_description(content: &str) -> Option<String> {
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
                        let joined = parts.join(" ");
                        return Some(joined.chars().take(320).collect());
                    }
                } else {
                    let unquoted = inline.trim_matches('"').trim_matches('\'').trim();
                    if !unquoted.is_empty() {
                        return Some(unquoted.chars().take(320).collect());
                    }
                }
            }
            idx += 1;
        }
        // Fallback: erste nicht-leere Zeile NACH dem schließenden `---`
        for line in lines {
            let t = line.trim();
            if !t.is_empty() {
                return Some(t.trim_start_matches('#').trim().chars().take(240).collect());
            }
        }
        return None;
    }

    content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("---"))
        .map(|l| l.trim_start_matches('#').trim().chars().take(240).collect())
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
        let skill_md = path.join("SKILL.md");
        if skill_md.is_file() {
            let desc = std::fs::read_to_string(&skill_md)
                .ok()
                .and_then(|content| extract_skill_description(&content));
            out.push((dir_name.to_string(), desc, skill_md));
        } else {
            collect_skill_dirs_limited(&path, depth + 1, out);
        }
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

/// Formatiert aktive Skills kompakt (Relativpfad unter `canonical_skills_dir`, gekürzte
/// Beschreibung max. 140 Zeichen), um System-Prompt-Tokens bei großen Skill-Katalogen zu sparen.
pub fn format_active_skills_prompt(
    canonical_skills_dir: &std::path::Path,
    active_skills: &[(String, Option<String>, Option<std::path::PathBuf>)],
) -> String {
    if active_skills.is_empty() {
        return String::new();
    }
    let mut out = format!(
        "\n\nAKTIVE SKILLS (Basis: `{}`):\nWenn eine Anfrage zu einem Skill passt, lies SOFORT dessen Anleitung per `skill_view` (Parameter `name`) oder `fs_read` (Relativpfade beziehen sich direkt auf die Basis; NICHT per Get-ChildItem suchen):\n",
        canonical_skills_dir.display()
    );
    for (name, desc, path_opt) in active_skills {
        let path_str = path_opt
            .as_ref()
            .map(|p| match p.strip_prefix(canonical_skills_dir) {
                Ok(rel) => format!(" [{}]", rel.to_string_lossy().replace('\\', "/")),
                Err(_) => format!(" [{}]", p.display()),
            })
            .unwrap_or_default();
        if let Some(d) = desc.as_deref().filter(|s| !s.trim().is_empty()) {
            let short = truncate_skill_description(d, 140);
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
        assert!(prompt.contains("alpha/SKILL.md"));
        assert!(prompt.contains("Alpha helper"));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
