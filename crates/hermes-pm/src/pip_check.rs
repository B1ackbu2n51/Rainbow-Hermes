//! `uv pip check` incompatibility filtering (port of upstream `pm/pip_check.py`).
//! A `[tool.uv] override-dependencies` entry replaces a requirement during
//! resolution, but the installed distribution still declares the original — so
//! uv reports it as incompatible. A report line is *expected* exactly when it
//! names an overridden dependency installed at the locked version; everything
//! else still fails.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Normalize a package name (PEP 503).
pub fn normalize(name: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            if !prev_sep && !out.is_empty() {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.extend(c.to_lowercase().collect::<Vec<char>>());
            prev_sep = false;
        }
    }
    out
}

pub type LockManifestOverrides = Vec<BTreeMap<String, String>>;
pub type LockPackageVersions = Vec<(String, String)>;

/// Manifest overrides ({name, specifier?, marker?}) and (name, version)
/// packages from uv.lock text. Hand-rolled TOML-lite: the lock format is a
/// stable subset we parse with line-oriented rules (no new crates).
pub fn parse_lock(text: &str) -> (LockManifestOverrides, LockPackageVersions) {
    static RE_KV: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re_kv = RE_KV.get_or_init(|| {
        regex::Regex::new(r#"(?m)(\w+)\s*=\s*"([^"]*)""#).expect("static regex")
    });
    let mut in_manifest = false;
    let mut in_overrides = false;
    let mut overrides: Vec<BTreeMap<String, String>> = vec![];
    let mut current_table: Option<BTreeMap<String, String>> = None;
    let mut packages: Vec<(String, String)> = vec![];
    let mut package_name: Option<String> = None;

    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim();

        if trimmed == "[manifest]" {
            in_manifest = true;
            in_overrides = false;
            continue;
        }
        if trimmed.starts_with('[') && trimmed != "[[package]]" {
            // Any other table ends the manifest section.
            if in_manifest && !trimmed.starts_with("[manifest") {
                in_manifest = false;
                in_overrides = false;
            }
            continue;
        }

        if in_manifest {
            if trimmed == "overrides = [" {
                in_overrides = true;
                current_table = Some(BTreeMap::new());
                continue;
            }
            if in_overrides {
                // uv writes one inline table per array element:
                // `{ name = "...", specifier = "..." },` (multiline tables are
                // tolerated too). A '{' starts a new table; collect every
                // key="value" pair on the line into it.
                if trimmed.contains('{') && current_table.is_none() {
                    current_table = Some(BTreeMap::new());
                }
                for caps in re_kv.captures_iter(trimmed) {
                    if let Some(t) = current_table.as_mut() {
                        t.insert(caps[1].to_string(), caps[2].to_string());
                    }
                }
                // A closing brace ends the table; ']' ends the array.
                if trimmed.contains('}')
                    && let Some(t) = current_table.take()
                {
                    overrides.push(t);
                }
                if trimmed.contains(']') {
                    in_overrides = false;
                }
            }
        }

        // [[package]] tables: name/version pairs.
        if trimmed == "[[package]]" {
            package_name = None;
            continue;
        }
        if let Some((k, v)) = split_key_value(trimmed) {
            match k.as_str() {
                "name" => package_name = unquote(&v),
                "version" => {
                    if let (Some(name), Some(version)) = (package_name.clone(), unquote(&v)) {
                        packages.push((name, version));
                    }
                }
                _ => {}
            }
        }
    }

    (overrides, packages)
}

fn split_key_value(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once('=')?;
    let k = k.trim();
    if !k
        .chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric() || c == '_')
        .unwrap_or(false)
    {
        return None;
    }
    Some((k.to_string(), v.to_string()))
}

fn unquote(value: &str) -> Option<String> {
    let value = value.trim();
    if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
        Some(value[1..value.len() - 1].to_string())
    } else {
        None
    }
}

/// The lock's manifest overrides as requirement lines for `uv pip install --overrides`.
pub fn override_requirements(lock: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(lock).map_err(|e| e.to_string())?;
    let (entries, _) = parse_lock(&text);
    let mut lines = Vec::new();
    for entry in entries {
        let allowed: BTreeSet<&str> = ["name", "specifier", "marker"].into_iter().collect();
        if !entry.keys().all(|k| allowed.contains(k.as_str())) || !entry.contains_key("name") {
            return Err(format!("unsupported uv.lock override: {:?}", entry));
        }
        let mut line = format!(
            "{}{}",
            entry["name"],
            entry.get("specifier").map(String::as_str).unwrap_or("")
        );
        if let Some(marker) = entry.get("marker") {
            line.push_str(" ; ");
            line.push_str(marker);
        }
        lines.push(line);
    }
    Ok(lines)
}

/// Locked versions of every dependency the lock's manifest overrides.
pub fn overridden_versions(lock: &Path) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let text = std::fs::read_to_string(lock).map_err(|e| e.to_string())?;
    let (entries, packages) = parse_lock(&text);
    let overridden: BTreeSet<String> = entries
        .iter()
        .filter_map(|e| e.get("name"))
        .map(|n| normalize(n))
        .collect();
    let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, version) in packages {
        if overridden.contains(&normalize(&name)) {
            versions
                .entry(normalize(&name))
                .or_default()
                .insert(version);
        }
    }
    Ok(versions)
}

/// The report lines *lock* does not account for. `None` when the report cannot
/// be read line by line (no lines, or uv's "Found N" total missing/different).
pub fn unexpected_incompatibilities(
    report: &str,
    lock: Option<&Path>,
) -> Result<Option<Vec<String>>, String> {
    let re_line =
        regex::Regex::new(r"^The package `[^`]+` requires ").map_err(|e| e.to_string())?;
    let re_found = regex::Regex::new(r"(?m)^Found (\d+) incompatibilit(?:y|ies)$")
        .map_err(|e| e.to_string())?;

    let lines: Vec<String> = report
        .lines()
        .map(str::trim)
        .filter(|l| re_line.is_match(l))
        .map(str::to_owned)
        .collect();
    let Some(found) = re_found
        .captures(report)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok())
    else {
        return Ok(None);
    };
    if lines.is_empty() || found != lines.len() {
        return Ok(None);
    }

    let Some(lock) = lock else {
        return Ok(Some(lines));
    };
    if !lock.is_file() {
        return Ok(Some(lines));
    }
    let expected = overridden_versions(lock)?;
    let re_mismatch = regex::Regex::new(
        r"^The package `[^`]+` requires `([A-Za-z0-9][A-Za-z0-9._-]*)[^`]*`, but `([^`]+)` is installed$",
    )
    .map_err(|e| e.to_string())?;

    let mut unexpected = Vec::new();
    for line in &lines {
        if let Some(caps) = re_mismatch.captures(line.trim()) {
            let dep = normalize(&caps[1]);
            let installed = caps[2].to_string();
            match expected.get(&dep) {
                Some(versions) if versions.contains(&installed) => {} // explained by the lock
                _ => unexpected.push(line.clone()),
            }
        } else {
            unexpected.push(line.clone());
        }
    }
    Ok(Some(unexpected))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 1
[manifest]
overrides = [
    { name = "pillow", specifier = "==13.0.0" },
    { name = "requests", specifier = ">=2", marker = "python_version >= '3.9'" },
]

[[package]]
name = "browser-harness"
version = "1.0.0"

[[package]]
name = "pillow"
version = "13.0.0"

[[package]]
name = "requests"
version = "2.32.0"
"#;

    const LOCK_MULTILINE: &str = r#"
[manifest]
overrides = [
    {
        name = "pillow",
        specifier = "==13.0.0",
    },
]

[[package]]
name = "pillow"
version = "13.0.0"
"#;

    #[test]
    fn parses_overrides_and_packages() {
        let (overrides, packages) = parse_lock(LOCK);
        assert_eq!(overrides.len(), 2);
        assert_eq!(overrides[0].get("name").map(String::as_str), Some("pillow"));
        assert_eq!(
            overrides[0].get("specifier").map(String::as_str),
            Some("==13.0.0")
        );
        assert_eq!(
            overrides[1].get("marker").map(String::as_str),
            Some("python_version >= '3.9'")
        );
        let names: Vec<&str> = packages.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["browser-harness", "pillow", "requests"]);

        // Multiline tables (older uv versions) parse identically.
        let (overrides2, _) = parse_lock(LOCK_MULTILINE);
        assert_eq!(overrides2.len(), 1);
        assert_eq!(
            overrides2[0].get("name").map(String::as_str),
            Some("pillow")
        );
    }

    #[test]
    fn override_requirements_lines() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("uv.lock");
        std::fs::write(&lock, LOCK).unwrap();
        assert_eq!(
            override_requirements(&lock).unwrap(),
            vec![
                "pillow==13.0.0".to_string(),
                "requests>=2 ; python_version >= '3.9'".to_string()
            ]
        );
    }

    #[test]
    fn expected_incompatibility_is_filtered() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("uv.lock");
        std::fs::write(&lock, LOCK).unwrap();
        let report = "The package `browser-harness` requires `pillow==12.3.0`, but `13.0.0` is installed\nFound 1 incompatibility\n";
        assert_eq!(
            unexpected_incompatibilities(report, Some(&lock)).unwrap(),
            Some(vec![])
        );

        // A different version than the lock explains → unexpected. Upstream
        // returns the individual report lines (not the "Found N" summary).
        let report = "The package `browser-harness` requires `pillow==12.3.0`, but `9.9.9` is installed\nFound 1 incompatibility\n";
        assert_eq!(
            unexpected_incompatibilities(report, Some(&lock)).unwrap(),
            Some(vec![
                "The package `browser-harness` requires `pillow==12.3.0`, but `9.9.9` is installed"
                    .to_string()
            ])
        );

        // Truncated report (no Found line) → None: caller fails on raw output.
        let report =
            "The package `browser-harness` requires `pillow==12.3.0`, but `9.9.9` is installed\n";
        assert_eq!(
            unexpected_incompatibilities(report, Some(&lock)).unwrap(),
            None
        );
    }

    #[test]
    fn name_normalization() {
        assert_eq!(normalize("Pillow__X.Y-Z"), "pillow-x-y-z");
        assert_eq!(normalize("zope.interface"), "zope-interface");
    }
}
