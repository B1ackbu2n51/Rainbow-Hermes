//! Plugin selection state (port of upstream `pm/plugins_state.py`). The fork
//! keeps plugin homes under `<state root>/plugins`; each home may carry a
//! config.json with enabled/disabled members. Selection is read from those
//! configs plus an explicit override list, in stable order.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Where plugin homes live (upstream `dependency_homes`).
pub fn dependency_homes() -> Vec<PathBuf> {
    vec![crate::paths::state_root().join("plugins")]
}

/// The config file of one plugin home.
fn config_path(home: &Path) -> PathBuf {
    home.join("config.json")
}

/// Read a plugin home's selection (enabled/disabled members). Missing or
/// corrupt configs yield an empty selection, never an error (upstream policy).
pub fn read_home_selection(home: &Path) -> Option<BTreeMap<String, serde_json::Value>> {
    let path = config_path(home);
    let Ok(text) = fs::read_to_string(&path) else {
        return None;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| {
            v.as_object()
                .map(|o| o.iter().map(|(k, val)| (k.clone(), val.clone())).collect())
        })
}

/// Enabled member names from a config object.
pub fn enabled_from_config(config: &BTreeMap<String, serde_json::Value>) -> Vec<String> {
    let mut out = match config.get("enabled") {
        Some(v) if v.is_array() => v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .map(str::to_string)
            .collect::<Vec<_>>(),
        _ => vec![],
    };
    out.sort();
    out.dedup();
    out
}

/// Disabled member names from a config object.
pub fn disabled_from_config(config: &BTreeMap<String, serde_json::Value>) -> BTreeSet<String> {
    match config.get("disabled") {
        Some(v) if v.is_array() => v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .map(str::to_string)
            .collect(),
        _ => BTreeSet::new(),
    }
}

/// A plugin directory is "parked" when its config marks it parked (upstream `_parked`).
pub fn parked(_plugin_dir: &Path, config: &BTreeMap<String, serde_json::Value>) -> bool {
    config
        .get("parked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// The ordered enabled plugins across all homes (upstream `enabled_plugins_ordered`).
/// Explicit `enabled`/`disabled` overrides win over the configs.
pub fn enabled_plugins_ordered(
    homes: &[PathBuf],
    proposed_home: Option<&Path>,
    enabled: Option<&[String]>,
    disabled: Option<&[String]>,
) -> Vec<(String, PathBuf)> {
    let mut result: Vec<(String, PathBuf)> = vec![];
    for home in homes
        .iter()
        .map(PathBuf::as_path)
        .chain(proposed_home.iter().copied())
    {
        if !home.is_dir() {
            continue;
        }
        let Some(config) = read_home_selection(home) else {
            continue;
        };
        if parked(home, &config) {
            continue;
        }
        let disabled_set: BTreeSet<String> = match disabled {
            Some(list) => list.iter().cloned().collect(),
            None => disabled_from_config(&config),
        };
        for name in enabled_from_config(&config) {
            if !is_safe_plugin_segment(&name) || disabled_set.contains(&name) {
                continue;
            }
            let dir = home.join(&name);
            if dir.is_dir() && !result.iter().any(|(n, _)| n == &name) {
                result.push((name, dir));
            }
        }
    }

    // Explicit enabled list: append any not already present (in given order).
    if let Some(list) = enabled {
        for name in list {
            if is_safe_plugin_segment(name) && !result.iter().any(|(n, _)| n == name) {
                for home in homes
                    .iter()
                    .map(PathBuf::as_path)
                    .chain(proposed_home.iter().copied())
                {
                    let dir = home.join(name);
                    if dir.is_dir() {
                        result.push((name.clone(), dir));
                        break;
                    }
                }
            }
        }
    }
    result
}

fn is_safe_plugin_segment(name: &str) -> bool {
    let t = name.trim();
    if t.is_empty()
        || t == "."
        || t == ".."
        || t.contains("..")
        || t.contains('/')
        || t.contains('\\')
        || t.contains(':')
        || t.contains('\0')
        || Path::new(t).is_absolute()
    {
        return false;
    }
    let mut comps = Path::new(t).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

/// Write a plugin home's config (enabled/disabled lists), creating the file.
pub fn write_home_selection(
    home: &Path,
    enabled: &[String],
    disabled: &[String],
) -> std::io::Result<()> {
    fs::create_dir_all(home)?;
    let doc = serde_json::json!({ "enabled": enabled, "disabled": disabled });
    fs::write(
        config_path(home),
        serde_json::to_string_pretty(&doc).unwrap(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_roundtrip_and_ordering() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("plugins");
        fs::create_dir_all(home.join("alpha")).unwrap();
        fs::create_dir_all(home.join("beta")).unwrap();

        write_home_selection(&home, &["beta".to_string(), "alpha".to_string()], &[]).unwrap();
        let ordered = enabled_plugins_ordered(std::slice::from_ref(&home), None, None, None);
        // Config order is sorted for stability: alpha before beta.
        assert_eq!(
            ordered.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );

        // Disabled override removes a plugin.
        let ordered = enabled_plugins_ordered(
            std::slice::from_ref(&home),
            None,
            None,
            Some(&["alpha".to_string()]),
        );
        assert_eq!(ordered.len(), 1);
        assert_eq!(ordered[0].0, "beta");

        // Explicit enabled list appends in given order.
        let ordered = enabled_plugins_ordered(
            std::slice::from_ref(&home),
            None,
            Some(&["gamma".to_string()]),
            None,
        );
        assert_eq!(
            ordered.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );
    }

    #[test]
    fn parked_home_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("plugins");
        fs::create_dir_all(home.join("alpha")).unwrap();
        write_home_selection(&home, &["alpha".to_string()], &[]).unwrap();
        // Mark parked.
        let path = config_path(&home);
        let text = fs::read_to_string(&path).unwrap();
        let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        doc.as_object_mut()
            .unwrap()
            .insert("parked".to_string(), serde_json::json!(true));
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

        assert!(enabled_plugins_ordered(std::slice::from_ref(&home), None, None, None).is_empty());
    }

    #[test]
    fn corrupt_config_yields_no_selection() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("plugins");
        fs::create_dir_all(&home).unwrap();
        fs::write(config_path(&home), "{ not json").unwrap();
        assert!(read_home_selection(&home).is_none());
    }

    #[test]
    fn traversal_plugin_names_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("plugins");
        fs::create_dir_all(home.join("valid")).unwrap();
        write_home_selection(
            &home,
            &[
                "../evil".to_string(),
                "sub\\bad".to_string(),
                "C:drive_rel".to_string(),
                "/root_abs".to_string(),
                "valid".to_string(),
            ],
            &[],
        )
        .unwrap();
        let ordered = enabled_plugins_ordered(std::slice::from_ref(&home), None, None, None);
        assert_eq!(
            ordered.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["valid"]
        );
    }
}
