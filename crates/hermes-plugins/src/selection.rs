//! Gemeinsame persistierte Plugin-Auswahl (`plugin-state.json`) und Install-Metadaten
//! (`.install-metadata.json`), geteilt zwischen CLI (`hermes plugins`) und Gateway (`/api/plugins/*`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub fn plugins_home() -> PathBuf {
    let base = if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
        && !v.trim().is_empty()
    {
        PathBuf::from(v)
    } else if let Ok(v) = std::env::var("RUSTY_HERMES_STATE_ROOT")
        && !v.trim().is_empty()
    {
        PathBuf::from(v)
    } else if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data).join("rusty-hermes")
    } else if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        PathBuf::from(home).join(".hermes")
    } else {
        return PathBuf::from(".");
    };

    if let Ok(profile) = std::env::var("RUSTY_HERMES_PROFILE") {
        let name = profile.trim().to_string();
        if !name.is_empty() && !name.eq_ignore_ascii_case("default") {
            return base.join("profiles").join(sanitize_profile_name(&name));
        }
    }
    base
}

fn sanitize_profile_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let out: String = out.chars().take(64).collect();
    if out.is_empty() {
        "profile".to_string()
    } else {
        out
    }
}

pub fn plugins_dir() -> PathBuf {
    let dir = plugins_home().join("plugins");
    fs::create_dir_all(&dir).ok();
    dir
}

pub fn is_safe_plugin_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && !trimmed.contains("..")
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

const STATE_VERSION: u32 = 1;

fn default_state_version() -> u32 {
    STATE_VERSION
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PluginSelection {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default)]
    pub enabled: Vec<String>,
    #[serde(default)]
    pub disabled: Vec<String>,
}

impl PluginSelection {
    pub fn path() -> PathBuf {
        plugins_home().join("plugin-state.json")
    }

    pub fn load() -> Self {
        let path = Self::path();
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str::<PluginSelection>(text.strip_prefix('\u{feff}').unwrap_or(&text))
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &json).with_context(|| format!("could not write {}", tmp.display()))?;
        fs::rename(&tmp, &path).with_context(|| format!("could not replace {}", path.display()))?;
        Ok(())
    }

    pub fn apply(&mut self, key: &str, name: &str, enable: bool) {
        let (target, removed): (&mut Vec<String>, &mut Vec<String>) = if enable {
            (&mut self.enabled, &mut self.disabled)
        } else {
            (&mut self.disabled, &mut self.enabled)
        };
        target.push(key.to_string());
        removed.retain(|entry| entry != key && entry != name);
        for list in [&mut self.enabled, &mut self.disabled] {
            let set: BTreeSet<&str> = list.iter().map(String::as_str).collect();
            *list = set.into_iter().map(String::from).collect();
        }
    }

    pub fn is_explicitly_disabled(&self, key: &str, name: &str) -> bool {
        self.disabled.iter().any(|e| e == key || e == name)
    }

    pub fn is_explicitly_enabled(&self, key: &str, name: &str) -> bool {
        !self.is_explicitly_disabled(key, name)
            && self.enabled.iter().any(|e| e == key || e == name)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InstallRecord {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub installed_at: Option<String>,
}

pub fn install_metadata_path() -> PathBuf {
    plugins_dir().join(".install-metadata.json")
}

pub fn load_install_metadata() -> BTreeMap<String, InstallRecord> {
    let path = install_metadata_path();
    let Ok(text) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    serde_json::from_str::<BTreeMap<String, InstallRecord>>(
        text.strip_prefix('\u{feff}').unwrap_or(&text),
    )
    .unwrap_or_default()
}

pub fn save_install_metadata(meta: &BTreeMap<String, InstallRecord>) -> Result<()> {
    let path = install_metadata_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(meta)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &json).with_context(|| format!("could not write {}", tmp.display()))?;
    fs::rename(&tmp, &path).with_context(|| format!("could not replace {}", path.display()))?;
    Ok(())
}
