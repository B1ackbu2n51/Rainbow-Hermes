//! Plugin declarations (port of upstream `pm/plugin_declarations.py`). A
//! plugin directory may declare its Python requirements in a manifest file;
//! the fork reads them to decide what an environment must provide.

use std::fs;
use std::path::{Path, PathBuf};

/// The native manifest filename inside a plugin dir (upstream `native_manifest_file`).
pub const NATIVE_MANIFEST: &str = "plugin.native.json";

/// Find the native manifest in a plugin directory, if present.
pub fn native_manifest_file(plugin_dir: &Path) -> Option<PathBuf> {
    let path = plugin_dir.join(NATIVE_MANIFEST);
    path.is_file().then_some(path)
}

/// Read and validate a native manifest (upstream `read_native_manifest`).
pub fn read_native_manifest(path: &Path) -> Result<serde_json::Value, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("invalid manifest JSON: {e}"))
}

/// A versioned manifest must declare `schema` == 1 (upstream `manifest_version_error`).
pub fn manifest_version_error(manifest: &serde_json::Value, name: &str) -> Option<String> {
    let schema = manifest.get("schema").and_then(|v| v.as_i64());
    match schema {
        Some(1) => None,
        other => Some(format!(
            "plugin '{name}' manifest has unsupported schema: {other:?}"
        )),
    }
}

/// A plugin's Python declaration (upstream `PythonDeclaration`).
#[derive(Debug, Clone, Default)]
pub struct PythonDeclaration {
    pub name: String,
    /// Requirement strings the environment must satisfy.
    pub requirements: Vec<String>,
    /// Requirements that are explicitly unsupported on this platform.
    pub unsupported: Vec<String>,
}

/// Split requirement specs into applicable vs unsupported (upstream helpers).
pub fn split_requirements(
    specs: &[String],
    unsupported_markers: &[&str],
) -> (Vec<String>, Vec<String>) {
    let mut applicable = vec![];
    let mut unsupported = vec![];
    for spec in specs {
        if unsupported_markers.iter().any(|m| spec.contains(m)) {
            unsupported.push(spec.clone());
        } else {
            applicable.push(spec.clone());
        }
    }
    (applicable, unsupported)
}

/// Read a plugin's Python declaration from its manifest (upstream `read_python_declaration`).
pub fn read_python_declaration(plugin_dir: &Path) -> Result<PythonDeclaration, String> {
    let Some(path) = native_manifest_file(plugin_dir) else {
        return Ok(PythonDeclaration::default());
    };
    let manifest = read_native_manifest(&path)?;
    if let Some(err) = manifest_version_error(
        &manifest,
        plugin_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("?"),
    ) {
        return Err(err);
    }
    let python = manifest.get("python");
    Ok(PythonDeclaration {
        name: python
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_default(),
        requirements: python
            .and_then(|p| p.get("requirements"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        unsupported: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip_and_version_gate() {
        let dir = tempfile::tempdir().unwrap();
        let plugin = dir.path().join("my-plugin");
        fs::create_dir_all(&plugin).unwrap();
        assert!(native_manifest_file(&plugin).is_none());

        let doc = serde_json::json!({ "schema": 1, "python": { "name": "my_plugin", "requirements": ["requests>=2"] } });
        fs::write(
            plugin.join(NATIVE_MANIFEST),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();

        let decl = read_python_declaration(&plugin).unwrap();
        assert_eq!(decl.name, "my_plugin");
        assert_eq!(decl.requirements, vec!["requests>=2".to_string()]);

        // A wrong schema version is a hard error.
        let bad = serde_json::json!({ "schema": 9 });
        assert!(manifest_version_error(&bad, "x").is_some());
    }

    #[test]
    fn requirement_splitting() {
        let specs = vec!["a==1".to_string(), "b[win]==2".to_string()];
        let (applicable, unsupported) = split_requirements(&specs, &["[win]"]);
        assert_eq!(applicable, vec!["a==1".to_string()]);
        assert_eq!(unsupported, vec!["b[win]==2".to_string()]);
    }
}
