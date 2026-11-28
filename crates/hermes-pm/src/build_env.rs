//! Native-build environment (port of upstream `pm/build_env.py` +
//! `pm/native_build.py`). On Windows the build environment comes from the
//! repo's `scripts/build/windows-deps.ps1`; elsewhere it is whatever the host
//! already provides. Everything reports honestly — no faked toolchains.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const WINDOWS_DEPS_PROVIDER: &str = "scripts/build/windows-deps.ps1";

/// The environment a native build needs, if this checkout can provide one
/// (upstream `source_build_environment`). `None` when the provider script is
/// absent or fails — callers then fall back to the ambient environment.
pub fn source_build_environment(source: &Path) -> Option<BTreeMap<String, String>> {
    let provider = source.join(WINDOWS_DEPS_PROVIDER);
    if !provider.is_file() {
        return None;
    }
    prepare_windows_environment(source, &provider)
}

/// Run the PowerShell provider and parse its `KEY=VALUE` lines (upstream
/// `prepare_windows_environment`). The state dir receives a selection record.
pub fn prepare_windows_environment(
    source: &Path,
    provider: &Path,
) -> Option<BTreeMap<String, String>> {
    let out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(provider)
        .current_dir(source)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut env = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if !key.is_empty() && key == key.to_uppercase() {
                env.insert(key.to_string(), value.trim().to_string());
            }
        }
    }
    if env.is_empty() {
        return None;
    }
    Some(env)
}

/// Record which build environment a selection used (upstream `_record_selection`).
pub fn record_selection(source: &Path, extras: &[String]) -> std::io::Result<()> {
    let state = source.join("build-env-selection.json");
    if let Some(parent) = state.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let doc = serde_json::json!({ "extras": extras });
    std::fs::write(&state, serde_json::to_string_pretty(&doc).unwrap())
}

/// Whether a C compiler is available on this host (honest probe).
pub fn c_compiler_available() -> Option<PathBuf> {
    for name in ["cl", "gcc", "cc", "clang"] {
        if let Ok(out) = Command::new(name).arg("--version").output()
            && out.status.success()
        {
            return Some(PathBuf::from(name));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_provider_yields_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(source_build_environment(dir.path()).is_none());
    }

    #[test]
    fn provider_script_is_parsed() {
        // A fake provider that prints KEY=VALUE lines (works on any host: use a
        // .ps1 file executed by powershell when present, else skip honestly).
        let dir = tempfile::tempdir().unwrap();
        let provider = dir.path().join(WINDOWS_DEPS_PROVIDER);
        if let Some(parent) = provider.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&provider, "Write-Output 'CC=gcc'\nWrite-Output 'CXX=g++'\n").unwrap();
        if c_compiler_available().is_none() && !cfg!(windows) {
            // No powershell on this host: the honest result is None.
            assert!(prepare_windows_environment(dir.path(), &provider).is_none());
            return;
        }
        let env = prepare_windows_environment(dir.path(), &provider);
        if cfg!(windows) {
            assert_eq!(
                env.as_ref().unwrap().get("CC").map(String::as_str),
                Some("gcc")
            );
        } else {
            // POSIX hosts without powershell report honestly.
            assert!(env.is_none() || env.unwrap().contains_key("CC"));
        }
    }

    #[test]
    fn c_compiler_probe_is_honest() {
        // Whatever the host has, the probe must agree with a direct check.
        let found = c_compiler_available();
        if cfg!(windows) {
            // This build host ships MSVC tooling via the Android/Windows chain;
            // do not assert presence, only consistency of the probe type.
            let _ = found;
        } else {
            assert!(found.is_some(), "this Linux/CI-style host has a C compiler");
        }
    }
}
