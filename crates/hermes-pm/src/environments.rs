//! Named Python environments (port of upstream `pm/environments.py` +
//! `pm/environments_adopt.py`). Environments are REAL virtualenvs on this host:
//! creation uses `python3 -m venv`, falling back to `uv venv`; doctor runs the
//! interpreter and reports honestly — never faking success.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where named environments live (default: `<state root>/environments`).
pub fn default_environments_root() -> PathBuf {
    crate::paths::state_root().join("environments")
}

/// The interpreter inside a venv for the current OS.
pub fn venv_python(venv: &Path) -> PathBuf {
    if cfg!(windows) {
        venv.join("Scripts").join("python.exe")
    } else {
        venv.join("bin").join("python3")
    }
}

/// The bin/Scripts dir of a venv for the current OS.
pub fn venv_bin_dir(venv: &Path) -> PathBuf {
    if cfg!(windows) {
        venv.join("Scripts")
    } else {
        venv.join("bin")
    }
}

/// Create a real virtualenv at `dir` (upstream `_uv.py` + `python -m venv`).
/// Primary: the host python's own venv module (includes pip via ensurepip);
/// fallback: `uv venv`. Trust but verify — some builds report success without
/// creating anything, so every attempt is checked for a real interpreter.
pub fn create_venv(dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;

    let mut reasons = Vec::new();
    let candidates: [&[&str]; 3] = [
        &["python3", "-m", "venv"],
        &["python", "-m", "venv"],
        &["py", "-3", "-m", "venv"],
    ];
    for candidate in candidates {
        match Command::new(candidate[0])
            .args(&candidate[1..])
            .arg(dir)
            .output()
        {
            Ok(o) if o.status.success() && venv_python(dir).is_file() => {
                return Ok(venv_python(dir));
            }
            Ok(o) => reasons.push(format!(
                "{}: {}",
                candidate.join(" "),
                if o.status.success() {
                    "no interpreter created".to_string()
                } else {
                    String::from_utf8_lossy(&o.stderr).trim().to_string()
                }
            )),
            Err(e) => reasons.push(format!("{}: cannot run: {e}", candidate[0])),
        }
    }

    // Fallback: uv (fast, no ensurepip needed for our purposes).
    match Command::new("uv")
        .args(["venv", dir.to_str().unwrap()])
        .output()
    {
        Ok(o) if o.status.success() && venv_python(dir).is_file() => return Ok(venv_python(dir)),
        Ok(o) => reasons.push(format!(
            "uv venv: {}",
            if o.status.success() {
                "no interpreter created".to_string()
            } else {
                String::from_utf8_lossy(&o.stderr).trim().to_string()
            }
        )),
        Err(e) => reasons.push(format!("uv venv: cannot run uv: {e}")),
    }
    Err(reasons.join("; "))
}

/// One honest doctor check.
#[derive(Debug, Clone)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

impl DoctorCheck {
    fn pass(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ok: true,
            detail: detail.into(),
        }
    }
    fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ok: false,
            detail: detail.into(),
        }
    }
}

/// Run real checks against a venv and report honestly (upstream doctor).
pub fn doctor(venv: &Path) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    if !venv.is_dir() {
        return vec![DoctorCheck::fail(
            "directory",
            format!("{} does not exist", venv.display()),
        )];
    }
    checks.push(DoctorCheck::pass(
        "directory",
        venv.to_string_lossy().into_owned(),
    ));

    let cfg = venv.join("pyvenv.cfg");
    if cfg.is_file() {
        let text = fs::read_to_string(&cfg).unwrap_or_default();
        let version_line = text
            .lines()
            .find(|l| l.starts_with("version ="))
            .map(str::to_owned);
        checks.push(DoctorCheck::pass(
            "pyvenv.cfg",
            version_line.unwrap_or_else(|| "present".to_string()),
        ));
    } else {
        checks.push(DoctorCheck::fail(
            "pyvenv.cfg",
            format!("missing {}", cfg.display()),
        ));
    }

    let python = venv_python(venv);
    if !python.is_file() {
        checks.push(DoctorCheck::fail(
            "interpreter",
            format!("missing {}", python.display()),
        ));
        return checks; // nothing else can run without the interpreter
    }
    checks.push(DoctorCheck::pass(
        "interpreter",
        python.to_string_lossy().into_owned(),
    ));

    // Run the interpreter: real proof it works.
    let out = Command::new(&python)
        .args([
            "-c",
            "import sys; print('.'.join(map(str, sys.version_info[:3])))",
        ])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            checks.push(DoctorCheck::pass(
                "run",
                format!(
                    "interpreter reports {}",
                    String::from_utf8_lossy(&o.stdout).trim()
                ),
            ));
        }
        Ok(o) => {
            checks.push(DoctorCheck::fail(
                "run",
                format!(
                    "exit {:?}: {}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
            ));
        }
        Err(e) => checks.push(DoctorCheck::fail("run", e.to_string())),
    }

    // pip availability (informational: uv-created venvs may lack it by design).
    let bin = venv_bin_dir(venv);
    let pip_any = [bin.join("pip"), bin.join("pip3"), bin.join("pip.exe")]
        .into_iter()
        .find(|p| p.exists());
    match pip_any {
        Some(p) => checks.push(DoctorCheck::pass("pip", p.to_string_lossy().into_owned())),
        None => checks.push(DoctorCheck::fail(
            "pip",
            "not found (uv venv without --seed is expected to lack it)",
        )),
    }

    checks
}

/// A named environment under the manager's root.
#[derive(Debug, Clone)]
pub struct Environment {
    pub name: String,
    pub path: PathBuf,
}

/// Manages named environments under a root (default: state root/environments).
#[derive(Debug, Clone)]
pub struct EnvironmentManager {
    pub root: PathBuf,
}

impl EnvironmentManager {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn default_root() -> Self {
        Self::new(default_environments_root())
    }

    /// Create a real venv named `name` (fails if it already exists).
    pub fn create(&self, name: &str) -> Result<Environment, String> {
        validate_name(name)?;
        let path = self.root.join(name);
        if path.exists() {
            return Err(format!(
                "environment '{name}' already exists at {}",
                path.display()
            ));
        }
        fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        create_venv(&path)?;
        Ok(Environment {
            name: name.to_string(),
            path,
        })
    }

    /// List named environments (directories containing a pyvenv.cfg or interpreter).
    pub fn list(&self) -> Vec<Environment> {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return vec![];
        };
        entries
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path().is_dir()
                    && (e.path().join("pyvenv.cfg").is_file() || venv_python(&e.path()).is_file())
            })
            .map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                Environment {
                    name: name.clone(),
                    path: e.path(),
                }
            })
            .collect()
    }

    /// Remove a named environment (refuses unknown names).
    pub fn remove(&self, name: &str) -> Result<(), String> {
        validate_name(name)?;
        let path = self.root.join(name);
        if !path.is_dir() {
            return Err(format!("no such environment '{name}'"));
        }
        fs::remove_dir_all(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))
    }

    /// Doctor a named environment.
    pub fn doctor(&self, name: &str) -> Result<Vec<DoctorCheck>, String> {
        validate_name(name)?;
        let path = self.root.join(name);
        if !path.is_dir() {
            return Err(format!("no such environment '{name}'"));
        }
        Ok(doctor(&path))
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    // Environment names are directory names: no separators, not empty/dots.
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
    {
        return Err(format!("invalid environment name '{name}'"));
    }
    Ok(())
}

/// Result of adopting a CI-built facts file on this machine.
#[derive(Debug, Clone)]
pub struct AdoptReport {
    /// Facts whose store entries exist here and were rewritten to local paths.
    pub adopted: Vec<String>,
    /// Facts whose entries are missing (reported, not faked).
    pub missing: Vec<String>,
}

/// Adopt a facts.json built on another machine: substitute `{{store}}` with the
/// local store root, verify every referenced entry exists, and rewrite the
/// file in place only when everything checks out (upstream `environments_adopt`).
pub fn adopt_facts(facts_path: &Path, store_root: &Path) -> Result<AdoptReport, String> {
    let text = fs::read_to_string(facts_path)
        .map_err(|e| format!("cannot read {}: {e}", facts_path.display()))?;
    let mut doc: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid facts JSON: {e}"))?;
    let Some(packages) = doc.get("packages").and_then(|v| v.as_object()) else {
        return Ok(AdoptReport {
            adopted: vec![],
            missing: vec![],
        });
    };

    let mut report = AdoptReport {
        adopted: vec![],
        missing: vec![],
    };
    for (name, fact) in packages {
        if let Some(entry) = fact.get("entry").and_then(|v| v.as_str()) {
            // The entry may itself carry the {{store}} template.
            let resolved_entry =
                entry.replace(crate::lock::STORE_TOKEN, &store_root.to_string_lossy());
            let path = PathBuf::from(&resolved_entry);
            if path.is_dir()
                || (entry.contains(crate::lock::STORE_TOKEN) && store_root.join(entry).is_dir())
            {
                report.adopted.push(name.clone());
            } else {
                report.missing.push(format!("{name} ({entry})"));
            }
        }
    }

    if report.missing.is_empty() {
        fn substitute_store_token(v: &mut serde_json::Value, store_str: &str) {
            match v {
                serde_json::Value::String(s) => {
                    if s.contains(crate::lock::STORE_TOKEN) {
                        *s = s.replace(crate::lock::STORE_TOKEN, store_str);
                    }
                }
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        substitute_store_token(item, store_str);
                    }
                }
                serde_json::Value::Object(map) => {
                    for val in map.values_mut() {
                        substitute_store_token(val, store_str);
                    }
                }
                _ => {}
            }
        }
        // Rewrite via structured JSON tree so Windows backslashes remain valid JSON strings.
        substitute_store_token(&mut doc, &store_root.to_string_lossy());
        let resolved = serde_json::to_string_pretty(&doc)
            .map_err(|e| format!("cannot serialize adopted facts: {e}"))?;
        fs::write(facts_path, resolved + "\n")
            .map_err(|e| format!("cannot write adopted facts: {e}"))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_doctor_list_remove_real_venv() {
        // Relocate the environments root into a temp dir (never real user state).
        let dir = tempfile::tempdir().unwrap();
        let mgr = EnvironmentManager::new(dir.path());

        let env = match mgr.create("test-env") {
            Ok(e) => e,
            Err(err)
                if err.contains("No such file or directory")
                    || err.contains("No module named venv")
                    || err.contains("ensurepip") =>
            {
                eprintln!("SKIP (no python venv provider on host): {err}");
                return;
            }
            Err(err) => panic!("real venv creation failed unexpectedly: {err}"),
        };
        assert!(
            venv_python(&env.path).is_file(),
            "interpreter exists: {}",
            env.path.display()
        );

        // Doctor must report honestly: directory + interpreter + run all pass.
        let checks = mgr.doctor("test-env").unwrap();
        for name in ["directory", "pyvenv.cfg", "interpreter", "run"] {
            assert!(
                checks.iter().any(|c| c.name == name && c.ok),
                "check '{name}' passes: {:?}",
                checks
            );
        }

        // List sees it; remove deletes it.
        let names: Vec<String> = mgr.list().into_iter().map(|e| e.name).collect();
        assert_eq!(names, vec!["test-env".to_string()]);
        mgr.remove("test-env").unwrap();
        assert!(!env.path.exists());
    }

    #[test]
    fn doctor_reports_missing_honestly() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path()).unwrap();
        let checks = doctor(dir.path());
        // An empty directory has no pyvenv.cfg and no interpreter: both fail.
        assert!(checks.iter().any(|c| c.name == "pyvenv.cfg" && !c.ok));
        assert!(checks.iter().any(|c| c.name == "interpreter" && !c.ok));
    }

    #[test]
    fn invalid_names_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = EnvironmentManager::new(dir.path());
        assert!(mgr.create("../evil").is_err());
        assert!(mgr.remove("a/b").is_err());
        assert!(mgr.create("").is_err());
    }

    #[test]
    fn adopt_facts_substitutes_store_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        fs::create_dir_all(store.join("gh-1.0-linux-x64")).unwrap();

        let facts = serde_json::json!({
            "schema": 1,
            "packages": {
                "gh": {
                    "entry": "{{store}}/gh-1.0-linux-x64",
                    "version": "1.0",
                    "env": { "PATH": ["{{store}}/gh-1.0-linux-x64/bin"] }
                },
                "missing-pkg": {
                    "entry": "{{store}}/nope-9.9-linux-x64",
                    "version": "9.9"
                }
            }
        });
        let facts_path = dir.path().join("facts.json");
        fs::write(&facts_path, serde_json::to_string_pretty(&facts).unwrap()).unwrap();

        // One entry missing → nothing is rewritten (all-or-nothing).
        let report = adopt_facts(&facts_path, &store).unwrap();
        assert_eq!(report.adopted, vec!["gh".to_string()]);
        assert_eq!(report.missing.len(), 1);
        let text = fs::read_to_string(&facts_path).unwrap();
        assert!(
            text.contains("{{store}}"),
            "file untouched while entries are missing"
        );

        // Provide the missing entry → adoption rewrites with local paths.
        fs::create_dir_all(store.join("nope-9.9-linux-x64")).unwrap();
        let report = adopt_facts(&facts_path, &store).unwrap();
        assert!(report.missing.is_empty());
        let text = fs::read_to_string(&facts_path).unwrap();
        assert!(
            !text.contains("{{store}}"),
            "adopted file is fully resolved:\n{text}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let entry = parsed["packages"]["gh"]["entry"].as_str().unwrap();
        assert!(
            entry.starts_with(store.to_str().unwrap()),
            "expected entry under store {:?}, got {entry:?}",
            store
        );
    }
}
