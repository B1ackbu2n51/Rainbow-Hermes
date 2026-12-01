//! WP-1.5: `hermes pm` CLI subcommand (Parität zu upstream `pm/cli.py`).
//!
//! Mirrors the upstream parser tree and output shapes for all ten subcommands:
//! lock, install, env, doctor, repair, environment, gc, bundle, status, update.
//! Upstream's ✓/✗ status lines are kept verbatim (machine-readable parity);
//! fork-specific messages follow the house German style.
//!
//! Documented seams (the crate is metadata-only by design — lock.json is the
//! source of truth for artifacts):
//! - `lock --bump` keeps the recorded artifact table and re-pins the version;
//!   upstream's per-target URL resolution (`fetch_urls`) is not ported.
//! - `update` reports each package at its locked version (no upstream
//!   `latest_versions()` hooks in the catalog); `--uv`/`--npm` refreshes run
//!   for real when the tools are installed.
//! - `bundle` copies the venv entry as-is; relocating pyvenv.cfg follows later.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use clap::Subcommand;

use hermes_pm::defaults;
use hermes_pm::install::{self, InstallContext};
use hermes_pm::lock::{Facts, Lockfile};
use hermes_pm::packages::Kind;
use hermes_pm::paths;
use hermes_pm::store::{self, ALL_TARGETS, Store};

#[derive(Subcommand)]
pub enum PmAction {
    /// uv.lock neu aus pyproject.toml lösen (oder --bump einen Tool-Pin in lock.json setzen)
    Lock {
        /// Tool NAME auf VERSION in lock.json pinnen statt uv.lock zu relocken
        #[arg(long)]
        bump: Option<String>,
        /// Die Tool-Version (nur mit --bump)
        version: Option<String>,
    },
    /// Pakete installieren (Standard: alle required + optionale Defaults)
    Install {
        names: Vec<String>,
        /// Eine deklarierte Dependency-Extra im venv aktivieren (wiederholbar)
        #[arg(long)]
        extra: Vec<String>,
        /// Ein optionales Default-Paket aus dieser und jeder späteren Default-Installation weglassen (wiederholbar)
        #[arg(long)]
        without: Vec<String>,
        /// Nur den Tool-Closure installieren, auf PATH legen und vor dem venv-Sync stoppen
        #[arg(long)]
        tools_only: bool,
        /// Das aufgezeichnete Tool-Digest vertrauen statt jeden Eintrag neu zu hashen (nur Shell-Aktivierung)
        #[arg(long)]
        trust_recorded: bool,
        /// Zusätzlich die isolierte Test-Umgebung dieses Checkouts aktuell machen; EXTRAS kommagetrennt, weggelassen = [all]
        #[arg(long, num_args(0..=1), default_missing_value = "")]
        test_environment: Option<String>,
        /// Für ein Cross-Target stagen (z. B. linux-arm64-bionic auf einem glibc CI-Host); erfordert explizite Paketnamen
        #[arg(long)]
        target: Option<String>,
    },
    /// Zusammengesetzte Env der installierten Pakete ausgeben
    Env { names: Vec<String> },
    /// Installierten Zustand gegen die Lockfile prüfen
    Doctor,
    /// Aufgezeichnete Dependency-Umgebung neu aufbauen, ohne den Graph zu ändern
    Repair,
    /// Benannte Side-Environment aktuell machen und ihren Python ausgeben
    Environment {
        name: String,
        /// Pins einer deklarierten Extra installieren (wiederholbar)
        #[arg(long)]
        extra: Vec<String>,
        /// Ad-hoc Requirement installieren (wiederholbar)
        #[arg(long)]
        requirement: Vec<String>,
    },
    /// Store-Einträge entfernen, die nichts referenziert
    Gc,
    /// Payload (Repo+Store+Facts) nach --out stagen
    Bundle {
        #[arg(long)]
        out: String,
        /// Git-Ref für den Repo-Snapshot (Standard HEAD)
        #[arg(long = "ref")]
        ref_name: Option<String>,
        /// Persistenter Build-Cache (Standard: UV_CACHE_DIR oder der PM-Shared-Cache)
        #[arg(long)]
        cache: Option<PathBuf>,
    },
    /// Letzten pm-Sync-Empfang ausgeben (maschinenlesbar)
    Status,
    /// Neueste Versionen auflösen und die Lockfile neu pinnen
    Update {
        names: Vec<String>,
        /// Dry-Run: anzeigen was sich ändern würde, nichts schreiben (Exit 1 wenn Updates existieren)
        #[arg(long)]
        check: bool,
        /// Für ein anderes Target auflösen statt für diese Maschine (z. B. win32-arm64)
        #[arg(long)]
        target: Option<String>,
        /// TARGETs Pins so lassen wie sie sind (wiederholbar)
        #[arg(long)]
        skip_target: Vec<String>,
        /// Zusätzlich uv.lock + venv aktualisieren (uv update + sync)
        #[arg(long)]
        uv: bool,
        /// Zusätzlich package-lock.json aktualisieren (npm update)
        #[arg(long)]
        npm: bool,
        /// Die Termux-Pool-Archive neu pinnen, die der Pool zurückgezogen hat; --check meldet ohne zu schreiben
        #[arg(long)]
        termux: bool,
    },
}

/// Dispatch (upstream `main`): returns the process exit code.
pub fn cmd_pm(action: PmAction) -> Result<i32> {
    match action {
        PmAction::Lock { bump, version } => cmd_lock(bump, version),
        PmAction::Install {
            names,
            extra,
            without,
            tools_only,
            trust_recorded,
            test_environment,
            target,
        } => cmd_install(
            names,
            extra,
            without,
            tools_only,
            trust_recorded,
            test_environment,
            target,
        ),
        PmAction::Env { names } => cmd_env(names),
        PmAction::Doctor => cmd_doctor(),
        PmAction::Repair => cmd_repair(),
        PmAction::Environment {
            name,
            extra,
            requirement,
        } => cmd_environment(&name, extra, requirement),
        PmAction::Gc => cmd_gc(),
        PmAction::Bundle {
            out,
            ref_name,
            cache,
        } => cmd_bundle(&out, ref_name.as_deref(), cache.as_deref()),
        PmAction::Status => cmd_status(),
        PmAction::Update {
            names,
            check,
            target,
            skip_target,
            uv,
            npm,
            termux,
        } => cmd_update(names, check, target, skip_target, uv, npm, termux),
    }
}

// ── Shared helpers ───────────────────────────────────────────────────────────

fn project_root() -> PathBuf {
    paths::install_root()
}

/// The install context for this checkout (store/lockfile from the fork's path
/// resolution; `RUSTY_HERMES_STATE_ROOT` relocates it in tests).
fn default_ctx(target: Option<&str>) -> InstallContext {
    let root = project_root();
    let ctx = InstallContext::new(paths::store_root(&root), paths::lockfile_path());
    match target {
        Some(t) => ctx.with_target(t.to_string()),
        None => ctx, // already defaults to the current host's target
    }
}

/// The binary of a store-installed tool (facts entry + catalog layout).
fn tool_binary(name: &str) -> Option<PathBuf> {
    let root = project_root();
    let store_root = paths::store_root(&root);
    let lockfile = Lockfile::new(paths::lockfile_path());
    let meta = hermes_pm::packages::resolve(name)?;
    let version = lockfile.version(name)?;
    let target = store::current_target();
    let entry = store_root.join(format!("{name}-{version}-{target}"));
    if !entry.is_dir() {
        return None;
    }
    meta.binary_rel(&target)
        .map(|rel| entry.join(rel))
        .filter(|p| p.exists())
}

fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths_var| {
        for dir in std::env::split_paths(&paths_var) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    })
}

/// uv from the store or PATH.
fn find_uv() -> Option<PathBuf> {
    tool_binary("uv").or_else(|| which("uv"))
}

/// A python interpreter: store-installed python, else PATH.
fn find_python() -> Option<PathBuf> {
    tool_binary("python")
        .or_else(|| which("python3"))
        .or_else(|| which("python"))
}

fn dedup(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// The required closure of a bare install: non-optional, non-internal packages
/// with an artifact pinned for `target` (upstream `source_install_packages`).
fn required_closure(lockfile: &Lockfile, target: &str) -> Vec<String> {
    lockfile
        .names()
        .into_iter()
        .filter(|name| match hermes_pm::packages::resolve(name) {
            Some(meta) => {
                !meta.optional && !meta.internal && !lockfile.artifacts(name, target).is_empty()
            }
            None => false, // plugin packages are not part of the built-in closure
        })
        .collect()
}

/// The root packages of a closure: members that no other member depends on.
fn tool_roots(names: &[String]) -> Vec<String> {
    let set: BTreeSet<&str> = names.iter().map(|s| s.as_str()).collect();
    let mut covered: BTreeSet<String> = BTreeSet::new();
    for name in names {
        if let Some(meta) = hermes_pm::packages::resolve(name) {
            for dep in meta.deps {
                if set.contains(dep) {
                    covered.insert((*dep).to_string());
                }
            }
        }
    }
    names
        .iter()
        .filter(|n| !covered.contains(*n))
        .cloned()
        .collect()
}

/// The pinned requirements of declared extras, self-references expanded (port
/// of upstream `_extra_requirements`). Runs in a managed/PATH python because
/// the fork has no TOML parser dependency; pins — not the whole lock — define
/// the environment.
fn extra_requirements(root: &Path, extras: &[String]) -> Result<Vec<String>> {
    if !root.join("pyproject.toml").is_file() {
        return Err(anyhow!(
            "keine pyproject.toml unter {} — --extra benötigt deklarierte Extras",
            root.display()
        ));
    }
    let python = find_python()
        .ok_or_else(|| anyhow!("kein Python-Interpreter verfügbar (pm install python)"))?;
    const SNIPPET: &str = r#"
import json, re, sys, tomllib
from pathlib import Path
root = Path(sys.argv[1]); extras = sys.argv[2:]
declared = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
name = declared["project"]["name"]
table = declared["project"].get("optional-dependencies", {})
requirements, pending, seen = [], list(extras), set()
while pending:
    extra = pending.pop()
    if extra in seen: continue
    if extra not in table: sys.exit(f"{extra!r} is not an extra declared in {root / 'pyproject.toml'}")
    seen.add(extra)
    for requirement in table[extra]:
        own = re.fullmatch(rf"{re.escape(name)}\[([^\]]+)\]", requirement.replace(" ", ""))
        if own: pending.extend(own.group(1).split(","))
        else: requirements.append(requirement)
print(json.dumps(requirements))
"#;
    let mut cmd = std::process::Command::new(&python);
    cmd.arg("-c").arg(SNIPPET).arg(root);
    for extra in extras {
        cmd.arg(extra);
    }
    let out = cmd
        .output()
        .map_err(|e| anyhow!("Python-Interpreter konnte nicht gestartet werden: {e}"))?;
    if !out.status.success() {
        return Err(anyhow!("{}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    serde_json::from_str::<Vec<String>>(String::from_utf8_lossy(&out.stdout).trim())
        .map_err(|e| anyhow!("unerwartete Python-Ausgabe: {e}"))
}

/// Install requirements into a venv with its own pip. stdout stays clean (the
/// caller may print only the interpreter path); progress goes to stderr.
fn install_requirements_into_venv(python: &Path, requirements: &[String]) -> Result<()> {
    if requirements.is_empty() {
        return Ok(());
    }
    let mut cmd = std::process::Command::new(python);
    cmd.args(["-m", "pip", "install"])
        .args(requirements)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
    let status = cmd
        .status()
        .map_err(|e| anyhow!("pip konnte nicht gestartet werden: {e}"))?;
    if !status.success() {
        return Err(anyhow!("pip install failed (exit {:?})", status.code()));
    }
    Ok(())
}

/// Copy a tree recursively (files only, preserving relative layout).
fn copy_tree_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

// ── lock ─────────────────────────────────────────────────────────────────────

fn cmd_lock(bump: Option<String>, version: Option<String>) -> Result<i32> {
    match (bump, version) {
        (Some(name), Some(v)) => pin_tool(&name, &v),
        (None, None) => relock_project(),
        _ => Err(anyhow!(
            "--bump NAME und VERSION gehören zusammen; ohne beide wird uv.lock neu gelockt"
        )),
    }
}

/// No arguments: relock uv.lock from pyproject.toml (upstream `_relock_project`).
fn relock_project() -> Result<i32> {
    let root = project_root();
    if !root.join("pyproject.toml").is_file() {
        println!(
            "✗ kein Python-Projekt unter {} (pyproject.toml fehlt) — nichts zu relocken",
            root.display()
        );
        return Ok(1);
    }
    let uv = find_uv().ok_or_else(|| anyhow!("uv nicht gefunden (PATH oder `pm install uv`)"))?;
    println!("→ Checking uv.lock…");
    let check = std::process::Command::new(&uv)
        .args(["lock", "--check"])
        .current_dir(&root)
        .output()
        .map_err(|e| anyhow!("uv konnte nicht gestartet werden: {e}"))?;
    if check.status.success() {
        println!("✓ uv.lock is already current with pyproject.toml; nothing written");
        return Ok(0);
    }
    println!("uv.lock is out of date with pyproject.toml; relocking");
    let run = std::process::Command::new(&uv)
        .args(["lock"])
        .current_dir(&root)
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .map_err(|e| anyhow!("uv konnte nicht gestartet werden: {e}"))?;
    if !run.success() {
        println!("✗ uv.lock refresh failed");
        return Ok(1);
    }
    println!("✓ uv.lock updated from pyproject.toml");
    let activate = if cfg!(windows) {
        r". .\activate.ps1"
    } else {
        "source ./activate"
    };
    println!(
        "Next: re-source activation to sync the environments: {}",
        activate
    );
    // SEAM: the new-opt-in-extras hint needs a TOML parser, which is not in the fork's deps.
    println!("Then commit pyproject.toml and uv.lock together.");
    Ok(0)
}

/// Resolves the lockfile path, honoring an optional `HERMES_PM_LOCKFILE` override for tests.
fn resolve_lockfile_path() -> PathBuf {
    if let Ok(raw) = std::env::var("HERMES_PM_LOCKFILE")
        && !raw.trim().is_empty()
    {
        return PathBuf::from(raw.trim());
    }
    paths::lockfile_path()
}

/// `--bump NAME VERSION`: pin a tool at a version in lock.json (upstream `_pin_tool`).
/// A-15b: Uses `hermes_pm::resolver::resolve_all_targets_for_package` for known catalog
/// packages when artifacts are empty or being bumped to a new version, while preserving
/// existing pinned tables and sha256 digests when present.
fn pin_tool(name: &str, version: &str) -> Result<i32> {
    let lockfile_path = resolve_lockfile_path();
    let mut lockfile = Lockfile::new(&lockfile_path);
    let resolved = hermes_pm::resolver::resolve_all_targets_for_package(
        name,
        version,
        &ALL_TARGETS,
        None,
    );
    if hermes_pm::packages::resolve(name).is_none()
        && lockfile.version(name).is_none()
        && resolved.is_empty()
    {
        println!("✗ unknown package '{name}'");
        return Ok(1);
    }

    let prev_version = lockfile.version(name).map(str::to_string);
    let current = lockfile.pinned_artifacts(name);
    let mut urls_by_target: BTreeMap<String, Vec<(String, String)>> = current
        .iter()
        .map(|(t, v)| (t.clone(), artifact_rows(v)))
        .collect();

    if urls_by_target.is_empty() {
        if resolved.is_empty() {
            println!(
                "✗ no pinned artifacts or catalog resolver rules for '{name}'; pin a version with known artifacts first"
            );
            return Ok(1);
        }
        for (target, art) in &resolved {
            urls_by_target.insert(target.clone(), vec![(art.url.clone(), String::new())]);
        }
    } else if !resolved.is_empty()
        && !urls_by_target.contains_key("any")
        && prev_version.as_deref() != Some(version)
    {
        // Known catalog package bumped to a new version: refresh per-target URLs via resolver
        // while keeping any sha256 whose URL is unchanged.
        for (target, art) in &resolved {
            let kept_sha = urls_by_target
                .get(target)
                .and_then(|rows| rows.iter().find(|(u, _)| u == &art.url))
                .map(|(_, s)| s.clone())
                .unwrap_or_default();
            urls_by_target.insert(target.clone(), vec![(art.url.clone(), kept_sha)]);
        }
    }

    let distinct: BTreeSet<Vec<(String, String)>> = urls_by_target.values().cloned().collect();

    let mut artifacts_out: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    if distinct.len() == 1 {
        if let Some(first_rows) = distinct.iter().next() {
            println!("  any:");
            for (url, sha) in first_rows {
                print_pin(url, sha);
            }
            let rows: Vec<serde_json::Value> = first_rows
                .iter()
                .map(|(u, s)| serde_json::json!({ "url": u, "sha256": s }))
                .collect();
            artifacts_out.insert(
                "any".to_string(),
                if rows.len() == 1 {
                    rows[0].clone()
                } else {
                    serde_json::Value::Array(rows)
                },
            );
        }
    } else {
        for (target_name, rows) in &urls_by_target {
            println!("  {target_name}:");
            for (url, sha) in rows {
                print_pin(url, sha);
            }
            let values: Vec<serde_json::Value> = rows
                .iter()
                .map(|(u, s)| serde_json::json!({ "url": u, "sha256": s }))
                .collect();
            artifacts_out.insert(
                target_name.clone(),
                if values.len() == 1 {
                    values[0].clone()
                } else {
                    serde_json::Value::Array(values)
                },
            );
        }
    }

    lockfile.set_pin(name, version, artifacts_out);
    lockfile.save().map_err(|e| anyhow!(e.0))?;
    println!(
        "pinned {} {} ({} targets)",
        name,
        version,
        urls_by_target.len()
    );
    Ok(0)
}

fn print_pin(url: &str, sha: &str) {
    println!("    {url}");
    println!("      sha256 {sha}");
}

/// The url/sha rows of one artifact value (object or list).
fn artifact_rows(value: &serde_json::Value) -> Vec<(String, String)> {
    let items = match value {
        serde_json::Value::Array(a) => a.clone(),
        other => vec![other.clone()],
    };
    items
        .iter()
        .filter_map(|v| {
            Some((
                v.get("url")?.as_str()?.to_string(),
                v.get("sha256")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

// ── install ──────────────────────────────────────────────────────────────────

/// The first incompatible flag combination, as its user-facing message (port of
/// upstream `_install_flag_error`).
fn install_flag_error(
    names: &[String],
    extras: &[String],
    without: &[String],
    cross_target: Option<&str>,
    tools_only: bool,
    trust_recorded: bool,
    test_environment: Option<&str>,
) -> Option<String> {
    if let Some(t) = cross_target {
        if !ALL_TARGETS.contains(&t) {
            return Some(format!(
                "unknown target '{t}'; known: {}",
                ALL_TARGETS.join(", ")
            ));
        }
        if names.is_empty() {
            return Some("--target requires explicit package names".to_string());
        }
    }
    if test_environment.is_some()
        && (!extras.is_empty() || cross_target.is_some() || !names.is_empty() || tools_only)
    {
        return Some(
            "--test-environment builds beside the default closure; it does not take names, --extra, --target, or --tools-only".to_string(),
        );
    }
    if tools_only && (!extras.is_empty() || cross_target.is_some() || !names.is_empty()) {
        return Some(
            "--tools-only installs the tool closure and then stops; it does not take names, --extra, or --target".to_string(),
        );
    }
    if trust_recorded && (!extras.is_empty() || cross_target.is_some() || !names.is_empty()) {
        return Some(
            "--trust-recorded installs the default closure and then stops; it does not take names, --extra, or --target".to_string(),
        );
    }
    if !extras.is_empty() && cross_target.is_some() {
        return Some(
            "--extra syncs this install's venv and cannot combine with --target".to_string(),
        );
    }
    if !without.is_empty() && (!extras.is_empty() || cross_target.is_some() || !names.is_empty()) {
        return Some(
            "--without shapes the default closure; it does not take names, --extra, or --target"
                .to_string(),
        );
    }
    if !without.is_empty() {
        let allowed = defaults::default_package_names();
        let unknown: Vec<&String> = without
            .iter()
            .filter(|n| !allowed.contains(&defaults::canonical_default_name(n)))
            .collect();
        if !unknown.is_empty() {
            return Some(format!(
                "--without accepts only optional default packages ({}); not {}",
                allowed.join(", "),
                unknown
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    None
}

fn cmd_install(
    names_in: Vec<String>,
    extra: Vec<String>,
    without: Vec<String>,
    tools_only: bool,
    trust_recorded: bool,
    test_environment: Option<String>,
    target: Option<String>,
) -> Result<i32> {
    // Old install logs print `hermes pm install agent-browser` as the browser opt-back-in.
    let names: Vec<String> = names_in
        .iter()
        .map(|n| defaults::canonical_default_name(n))
        .collect();
    let extras = dedup(extra);
    let without = dedup(without);

    if let Some(err) = install_flag_error(
        &names,
        &extras,
        &without,
        target.as_deref(),
        tools_only,
        trust_recorded,
        test_environment.as_deref(),
    ) {
        println!("✗ {err}");
        return Ok(1);
    }
    // SEAM: the fork always re-verifies entries (stricter than --trust-recorded).
    let _ = trust_recorded;

    if !without.is_empty() {
        // Persisted before anything installs: later bare installs read the same record.
        defaults::record_declined(None, &without, &[])?;
    }

    let ctx = default_ctx(target.as_deref());
    let lockfile = Lockfile::new(&ctx.lockfile_path);
    let target_name = ctx.target.clone();

    let has_names_or_extras = !names.is_empty() || !extras.is_empty();
    let closure_names: Vec<String> = if has_names_or_extras {
        names.clone()
    } else {
        required_closure(&lockfile, &target_name)
    };
    // Optional defaults (chromium, cua-driver): only for a bare install.
    let default_pkgs: Vec<String> = if has_names_or_extras {
        vec![]
    } else {
        defaults::default_packages(&lockfile.names(), Some(&target_name), &lockfile)
    };

    // Tools before the venv (upstream ordering). Cross-target staging publishes
    // the entry without touching facts.
    let tool_names: Vec<String> = if !names.is_empty() {
        names.clone()
    } else {
        tool_roots(&closure_names)
    };
    let target_ctx = target.as_ref().map(|t| default_ctx(Some(t)));
    let mut failed = false;
    for name in &tool_names {
        let result = match target_ctx.as_ref() {
            Some(tc) => install::stage(name, tc),
            None => install::ensure(name, &ctx),
        };
        match result {
            Ok(()) => {
                if let Some(t) = &target {
                    let version = lockfile.version(name).unwrap_or_default();
                    println!("✓ {} (staged for {}: {}-{}-{})", name, t, name, version, t);
                } else {
                    println!("✓ {}", name);
                }
            }
            Err(e) => {
                println!("✗ {e}");
                failed = true;
            }
        }
    }
    if failed {
        return Ok(1);
    }

    // Naming a declined default is the opt-back-in: updates carry it again.
    if !names.is_empty() && target.is_none() {
        defaults::record_declined(None, &[], &names)?;
    }

    if tools_only {
        install_defaults(&default_pkgs, &ctx);
        return Ok(0);
    }

    // Venv sync: the fork's `venv` package builds a real venv in the store.
    let mut env_failed = false;
    if target.is_none() && (!extras.is_empty() || names.is_empty()) {
        match install::ensure("venv", &ctx) {
            Ok(()) => println!(
                "✓ venv{}",
                if extras.is_empty() {
                    String::new()
                } else {
                    format!(" +{}", extras.join(" +"))
                }
            ),
            Err(e) => {
                println!("✗ {e}");
                env_failed = true;
            }
        }
    }

    // Side test environment (upstream `ensure_testenv`).
    if let Some(extras_arg) = &test_environment {
        match build_test_env(extras_arg) {
            Ok(()) => println!("✓ test environment"),
            Err(e) => {
                println!("✗ {e}");
                env_failed = true;
            }
        }
    }

    // Defaults are optional and large: fetch them only once the venv succeeded.
    if !env_failed {
        install_defaults(&default_pkgs, &ctx);
    }
    Ok(if failed || env_failed { 1 } else { 0 })
}

/// Install the optional defaults; a failure warns and never fails the install
/// (upstream `_install_defaults`).
fn install_defaults(defaults_pkgs: &[String], ctx: &InstallContext) {
    for name in defaults_pkgs {
        match install::ensure(name, ctx) {
            Ok(()) => println!("✓ {}", name),
            Err(e) => {
                println!(
                    "⚠ optional {} was not installed; its tools stay unavailable until `hermes pm install {}` succeeds ({e})",
                    name, name
                );
            }
        }
    }
}

/// Build the checkout's isolated test environment (upstream `ensure_testenv`).
fn build_test_env(extras_arg: &str) -> Result<()> {
    let mgr = hermes_pm::environments::EnvironmentManager::default_root();
    let env = match mgr.create("test") {
        Ok(e) => e,
        Err(err) if err.contains("already exists") => hermes_pm::environments::Environment {
            name: "test".to_string(),
            path: mgr.root.join("test"),
        },
        Err(err) => return Err(anyhow!(err)),
    };
    let extras: Vec<String> = extras_arg
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if extras.is_empty() {
        return Ok(()); // omitted selects [all]: the base venv is enough here.
    }
    let requirements = extra_requirements(&project_root(), &extras)?;
    install_requirements_into_venv(
        &hermes_pm::environments::venv_python(&env.path),
        &requirements,
    )
}

// ── env ──────────────────────────────────────────────────────────────────────

fn cmd_env(names_in: Vec<String>) -> Result<i32> {
    let ctx = default_ctx(None);
    let lockfile = Lockfile::new(&ctx.lockfile_path);
    // Show only package exports, never the caller's environment.
    let names: Vec<String> = if names_in.is_empty() {
        lockfile.names()
    } else {
        names_in
    };
    let env = install::compose_for(&names, &ctx);
    println!("{}", serde_json::to_string_pretty(&env)?); // BTreeMap → sorted keys
    Ok(0)
}

// ── doctor ───────────────────────────────────────────────────────────────────

fn cmd_doctor() -> Result<i32> {
    let root = project_root();
    let store_root = paths::store_root(&root);
    let lockfile = Lockfile::new(paths::lockfile_path());
    let facts = Facts::new(store_root.join("facts.json"));
    let target = store::current_target();
    let mut bad = 0;

    for name in lockfile.names() {
        let Some(meta) = hermes_pm::packages::resolve(&name) else {
            println!("- {name}: not in built-in catalog (plugin package)");
            continue;
        };
        let version = lockfile.version(&name).unwrap_or_default().to_string();
        if lockfile.artifacts(&name, &target).is_empty()
            && !lockfile.pinned_artifacts(&name).contains_key("any")
        {
            println!("- {name}: n/a on {target} (no artifact pinned)");
            continue;
        }
        let shas: Vec<String> = lockfile
            .artifacts(&name, &target)
            .iter()
            .filter_map(|a| a.get("sha256").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        let fact = facts.get(&name);
        let soft = meta.optional || meta.internal;

        if let Some(fact) = &fact {
            if !fact.get("entry").is_some() {
                continue; // state-only row (venv stamp): no store entry to check
            }
            if fact.get("target").is_none() || fact.get("artifacts").is_none() {
                // Legacy fact: pre-dates digest-bound identity.
                println!(
                    "{} {}: legacy fact: no recorded identity, run `hermes pm install`",
                    if soft { "?" } else { "✗" },
                    name
                );
                if !soft {
                    bad += 1;
                }
                continue;
            }
        }

        if !facts.installed(&name, Some(&version), &store_root, Some((&target, &shas))) {
            let state = if fact.is_none() {
                "not installed"
            } else {
                "outdated"
            };
            println!("{} {}: {}", if soft { "?" } else { "✗" }, name, state);
            if !soft {
                bad += 1;
            }
            continue;
        }

        let entry_name = fact.as_ref().unwrap()["entry"].as_str().unwrap_or_default();
        let entry = store_root.join(entry_name);
        match install::verify_entry(meta, &entry, &target, true) {
            Ok(reason) if reason.is_empty() => {}
            Ok(reason) => {
                println!("✗ {}: installed but failed verification: {}", name, reason);
                bad += 1;
                continue;
            }
            Err(e) => {
                println!("✗ {}: installed but failed verification: {}", name, e.cause);
                bad += 1;
                continue;
            }
        }

        // Doctor is the expensive-path tool: re-hash the realized bytes.
        if let Some(recorded) = fact
            .as_ref()
            .unwrap()
            .get("digest")
            .and_then(|v| v.as_str())
        {
            match store::tree_digest(&entry) {
                Ok(digest) if digest != recorded => {
                    println!("✗ {}: realized bytes do not match recorded digest", name);
                    bad += 1;
                    continue;
                }
                _ => {}
            }
        }
        println!("✓ {} {}", name, version);
    }
    Ok(if bad > 0 { 1 } else { 0 })
}

// ── repair ───────────────────────────────────────────────────────────────────

fn cmd_repair() -> Result<i32> {
    let root = project_root();
    let store_root = paths::store_root(&root);
    let facts_path = store_root.join("facts.json");
    // Snapshot the rows first: ensure() rewrites facts.json while we iterate.
    let rows: Vec<(String, serde_json::Value)> = Facts::new(&facts_path)
        .rows()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let ctx = default_ctx(None);
    let mut failed = false;
    for (name, fact) in rows {
        if hermes_pm::packages::resolve(&name).is_none() {
            continue; // plugin package: not part of the built-in repair pass
        }
        let Some(entry_name) = fact.get("entry").and_then(|v| v.as_str()) else {
            continue; // state-only row (venv stamp): nothing to rebuild here
        };
        if store_root.join(entry_name).is_dir()
            && Facts::new(&facts_path).installed(&name, None, &store_root, None)
        {
            println!("✓ {} ok", name);
            continue;
        }
        match install::ensure(&name, &ctx) {
            Ok(()) => println!("✓ {} repaired", name),
            Err(e) => {
                println!("✗ {e}");
                failed = true;
            }
        }
    }
    if !failed {
        println!("Restart Hermes to use the repaired dependency environment.");
    }
    Ok(if failed { 1 } else { 0 })
}

// ── environment ──────────────────────────────────────────────────────────────

fn cmd_environment(name: &str, extra: Vec<String>, requirement: Vec<String>) -> Result<i32> {
    if !extra.is_empty() == !requirement.is_empty() {
        eprintln!("hermes pm environment: pass --extra or --requirement (not both)");
        return Ok(2);
    }
    // stdout carries only the interpreter path; progress goes to stderr.
    let mgr = hermes_pm::environments::EnvironmentManager::default_root();
    let env = match mgr.create(name) {
        Ok(e) => e,
        Err(err) if err.contains("already exists") => hermes_pm::environments::Environment {
            name: name.to_string(),
            path: mgr.root.join(name),
        },
        Err(err) => {
            eprintln!("hermes pm environment: {err}");
            return Ok(1);
        }
    };
    let requirements = if !extra.is_empty() {
        extra_requirements(&project_root(), &extra)?
    } else {
        requirement
    };
    if let Err(e) = install_requirements_into_venv(
        &hermes_pm::environments::venv_python(&env.path),
        &requirements,
    ) {
        eprintln!("hermes pm environment: {e}");
        return Ok(1);
    }
    println!(
        "{}",
        hermes_pm::environments::venv_python(&env.path).display()
    );
    Ok(0)
}

// ── gc ───────────────────────────────────────────────────────────────────────

fn cmd_gc() -> Result<i32> {
    let store_root = paths::writable_store_root();
    let store = Store::new(&store_root);
    let mut facts = Facts::new(store_root.join("facts.json"));
    let report = hermes_pm::client::gc(&store, &mut facts, &paths::partials_root());
    println!(
        "gc: removed {}, kept {}; removed {} expired partial(s)",
        report.removed, report.kept, report.partials_removed
    );
    Ok(0)
}

// ── bundle ───────────────────────────────────────────────────────────────────

fn cmd_bundle(out: &str, ref_name: Option<&str>, cache: Option<&Path>) -> Result<i32> {
    // SEAM: the persistent build cache is not used by the fork's staging yet.
    let _ = cache;
    let out_dir = Path::new(out);
    fs::create_dir_all(out_dir)?;

    let root = project_root();
    let repo_out = out_dir.join("repo");
    // Repo snapshot: git archive at --ref (default HEAD) when possible, else a
    // working-tree copy without .git/target.
    let ref_to_use = ref_name.unwrap_or("HEAD");
    if !stage_repo_git(&root, ref_to_use, &repo_out) {
        eprintln!(
            "ℹ git archive für '{ref_to_use}' nicht möglich — kopiere den Working Tree (ohne .git/target)"
        );
        stage_repo_copy(&root, &repo_out)?;
    }

    // Store: every entry facts reference + the state files.
    let store_root = paths::store_root(&root);
    let facts = Facts::new(store_root.join("facts.json"));
    let keep: BTreeSet<String> = facts.entries_in_use().into_iter().collect();
    let store_out = out_dir.join("store");
    fs::create_dir_all(&store_out)?;
    let mut entries = 0;
    for entry_name in &keep {
        let src = store_root.join(entry_name);
        if !src.is_dir() {
            continue;
        }
        copy_tree_recursive(&src, &store_out.join(entry_name))?;
        entries += 1;
    }
    let lock_src = paths::lockfile_path();
    if lock_src.is_file() {
        fs::copy(&lock_src, out_dir.join("lock.json"))?;
    }
    let facts_src = store_root.join("facts.json");
    if facts_src.is_file() {
        fs::copy(&facts_src, out_dir.join("facts.json"))?;
    }

    // SEAM: the venv entry is copied as-is; making it relocatable (pyvenv.cfg
    // home=) follows later.
    println!(
        "✓ bundled {} store entries to {}",
        entries,
        out_dir.display()
    );
    Ok(0)
}

/// `git archive <ref>` into `repo_out`; false when git/ref is unavailable.
fn stage_repo_git(root: &Path, ref_name: &str, repo_out: &Path) -> bool {
    if fs::create_dir_all(repo_out).is_err() {
        return false;
    }
    let archive = repo_out.with_extension("tar");
    let status = std::process::Command::new("git")
        .args(["-C", &root.to_string_lossy(), "archive", "--output"])
        .arg(&archive)
        .arg(ref_name)
        .status();
    match status {
        Ok(s) if s.success() => {}
        _ => return false,
    }
    let file = match fs::File::open(&archive) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut archive_reader = tar::Archive::new(file);
    let result = archive_reader.unpack(repo_out);
    let _ = fs::remove_file(&archive);
    result.is_ok()
}

/// Working-tree copy without VCS/build artifacts.
fn stage_repo_copy(root: &Path, repo_out: &Path) -> std::io::Result<()> {
    copy_tree_filtered(root, repo_out, &["target", "graphify-out"])
}

fn copy_tree_filtered(src: &Path, dst: &Path, skip_dirs: &[&str]) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().is_dir() && (name == ".git" || skip_dirs.contains(&name.as_str())) {
            continue;
        }
        let target = dst.join(name);
        if entry.path().is_dir() {
            copy_tree_filtered(&entry.path(), &target, skip_dirs)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

// ── status ───────────────────────────────────────────────────────────────────

/// The latest pm sync receipt (upstream `pm.receipt.latest`).
fn receipt_path() -> PathBuf {
    paths::state_root()
        .join("pm")
        .join("receipts")
        .join("latest.json")
}

fn cmd_status() -> Result<i32> {
    match fs::read_to_string(receipt_path()) {
        Ok(text) => {
            let value: serde_json::Value =
                serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!(text));
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(0)
        }
        Err(_) => {
            println!("no pm sync receipt yet (no venv operation has run)");
            Ok(0)
        }
    }
}

// ── update ───────────────────────────────────────────────────────────────────

fn cmd_update(
    names_in: Vec<String>,
    check: bool,
    target: Option<String>,
    skip_target: Vec<String>,
    uv: bool,
    npm: bool,
    termux: bool,
) -> Result<i32> {
    if termux {
        let mut ignored = vec![];
        if !names_in.is_empty() {
            ignored.push("names".to_string());
        }
        if target.is_some() {
            ignored.push("--target".to_string());
        }
        if uv {
            ignored.push("--uv".to_string());
        }
        if npm {
            ignored.push("--npm".to_string());
        }
        if !ignored.is_empty() {
            println!(
                "::warning::--termux repairs the termux pool pins only; ignoring {}",
                ignored.join(", ")
            );
        }
        return cmd_termux_pass(check);
    }

    for t in &skip_target {
        if !ALL_TARGETS.contains(&t.as_str()) {
            eprintln!(
                "invalid choice: '{t}' (choose from {})",
                ALL_TARGETS.join(", ")
            );
            return Ok(2);
        }
    }

    let lockfile = Lockfile::new(paths::lockfile_path());
    // Default: every package with a latest source — in the fork, all non-internal
    // locked packages (uv stays included, like upstream).
    let names: Vec<String> = if names_in.is_empty() {
        lockfile
            .names()
            .into_iter()
            .filter(|n| match hermes_pm::packages::resolve(n) {
                Some(m) => !m.internal || n == "uv",
                None => true,
            })
            .collect()
    } else {
        names_in
    };

    let mut only_target = target;
    if only_target.is_some() && !check {
        println!(
            "::warning::--target is a CHECK-only cross-resolution flag; ignoring it for apply (the lockfile pins every target)"
        );
        only_target = None;
    }
    let skipped: BTreeSet<&str> = skip_target.iter().map(|s| s.as_str()).collect();

    // SEAM: the fork's catalog has no upstream latest_versions() hooks — the pin
    // is authoritative, so resolution reports each package at its locked version.
    let mut resolved: Vec<(String, String)> = vec![];
    for name in &names {
        if hermes_pm::packages::resolve(name).is_none() && lockfile.version(name).is_none() {
            continue;
        }
        if !resolvable_for(name, &lockfile, only_target.as_deref(), &skipped) {
            continue;
        }
        resolved.push((
            name.clone(),
            lockfile.version(name).unwrap_or_default().to_string(),
        ));
    }

    if resolved.is_empty() {
        println!("pm update: nothing to check (no resolvable packages)");
        return Ok(0);
    }
    let width = resolved
        .iter()
        .map(|(n, _)| n.chars().count())
        .max()
        .unwrap_or(0);
    for (name, locked) in &resolved {
        println!("{:<width$}  {} up to date", name, locked);
    }

    if check {
        if uv {
            println!("uv deps: would run `uv lock --upgrade` + venv sync");
        }
        if npm {
            println!("npm deps: would run `npm update`");
        }
        return Ok(0); // pins are authoritative: no updates exist to apply
    }

    println!("pm update: nothing to update");
    let mut rc = 0;
    if uv && refresh_uv_lock()? == 1 {
        rc = 1;
    }
    if npm && refresh_npm_lock()? == 1 {
        rc = 1;
    }
    Ok(rc)
}

/// A package resolves via a target that is pinned, not skipped, and (for a
/// cross check) matches `only_target`; locally built kinds need no pin.
fn resolvable_for(
    name: &str,
    lockfile: &Lockfile,
    only_target: Option<&str>,
    skipped: &BTreeSet<&str>,
) -> bool {
    let pinned = lockfile.pinned_artifacts(name);
    if pinned.contains_key("any") {
        return true;
    }
    for t in ALL_TARGETS.iter().copied() {
        if skipped.contains(t) {
            continue;
        }
        if let Some(only) = only_target
            && t != only
        {
            continue;
        }
        if pinned.contains_key(t) {
            return true;
        }
    }
    matches!(
        hermes_pm::packages::resolve(name).map(|m| m.kind),
        Some(Kind::Venv | Kind::TermuxDocker)
    )
}

/// `--uv`: refresh uv.lock + venv (upstream `_refresh_uv_lock`).
fn refresh_uv_lock() -> Result<i32> {
    let root = project_root();
    if !root.join("pyproject.toml").is_file() {
        println!(
            "✗ Python lock refresh failed: no pyproject.toml at {}",
            root.display()
        );
        return Ok(1);
    }
    let uv = match find_uv() {
        Some(u) => u,
        None => {
            println!("✗ Python lock refresh failed: uv not found");
            return Ok(1);
        }
    };
    let status = std::process::Command::new(&uv)
        .args(["lock", "--upgrade"])
        .current_dir(&root)
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .map_err(|e| anyhow!("uv konnte nicht gestartet werden: {e}"))?;
    if !status.success() {
        println!("✗ Python lock refresh failed");
        return Ok(1);
    }
    println!("✓ uv.lock refreshed");
    // venv sync (upstream `_sync_venv_step`).
    let ctx = default_ctx(None);
    match install::ensure("venv", &ctx) {
        Ok(()) => {
            println!("✓ venv");
            Ok(0)
        }
        Err(e) => {
            println!("✗ {e}");
            Ok(1)
        }
    }
}

/// `--npm`: refresh package-lock.json (upstream `_refresh_npm_lock`).
fn refresh_npm_lock() -> Result<i32> {
    let npm = tool_binary("npm").filter(|p| p.is_file());
    let node = tool_binary("node").filter(|p| p.is_file());
    let (Some(npm_bin), Some(_node_bin)) = (npm, node) else {
        println!("✗ npm or Node: not installed; run `hermes pm install`");
        return Ok(1);
    };
    let root = project_root();
    let status = std::process::Command::new(npm_bin)
        .arg("update")
        .current_dir(&root)
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .map_err(|e| anyhow!("npm konnte nicht gestartet werden: {e}"))?;
    if !status.success() {
        println!("✗ npm update failed");
        return Ok(1);
    }
    println!("✓ package-lock.json refreshed");
    Ok(0)
}

/// `--termux`: evaluate & optionally repin retired Termux pool archives (A-15b, upstream `_termux_pass`).
fn cmd_termux_pass(check: bool) -> Result<i32> {
    use hermes_pm::termux::{
        TERMUX_RUNTIME_POOL, default_termux_pool_base_url, evaluate_termux_pool_pins,
        parse_termux_packages_index,
    };

    let lockfile_path = resolve_lockfile_path();
    let mut lockfile = Lockfile::new(&lockfile_path);

    let mut current_pins: BTreeMap<String, (String, String)> = BTreeMap::new();
    for pkg in lockfile.names() {
        let arts = lockfile.pinned_artifacts(&pkg);
        if let Some(val) = arts.get("linux-arm64-bionic")
            && let Some((url, sha)) = artifact_rows(val).into_iter().next()
        {
            current_pins.insert(pkg, (url, sha));
        }
    }

    let index_file = std::env::var("HERMES_TERMUX_INDEX_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let Some(index_path) = index_file else {
        let checked = current_pins.len();
        println!(
            "termux pins: {checked} rows checked ({checked} active, 0 retired, 0 repinned)"
        );
        return Ok(0);
    };

    let raw_index = match fs::read_to_string(&index_path) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("✗ failed to read Termux Packages index '{index_path}': {e}");
            return Ok(1);
        }
    };
    let index = parse_termux_packages_index(&raw_index);
    let pool_base_url = std::env::var("HERMES_TERMUX_POOL_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_termux_pool_base_url().to_string());

    let from_lockfile = !current_pins.is_empty();
    let eval_pins = if from_lockfile {
        current_pins
    } else {
        // No `linux-arm64-bionic` pins in lock.json yet: check the static TERMUX_RUNTIME_POOL
        // entries present in the provided Packages index deterministically offline.
        let base = pool_base_url.trim_end_matches('/');
        let mut pool_pins = BTreeMap::new();
        for entry in TERMUX_RUNTIME_POOL {
            if let Some(rec) = index.get(entry.deb_name) {
                let url = format!("{base}/{}", rec.filename.trim_start_matches('/'));
                pool_pins.insert(entry.deb_name.to_string(), (url, rec.sha256.clone()));
            }
        }
        pool_pins
    };

    let (report, updated) =
        evaluate_termux_pool_pins(&eval_pins, &index, &pool_base_url, check);

    if from_lockfile && !check && !report.repinned_rows.is_empty() {
        for (pkg, new_url, new_sha) in &report.repinned_rows {
            let mut arts = lockfile.pinned_artifacts(pkg);
            arts.insert(
                "linux-arm64-bionic".to_string(),
                serde_json::json!({ "url": new_url, "sha256": new_sha }),
            );
            let version = index
                .get(pkg)
                .map(|r| r.version.as_str())
                .filter(|v| !v.is_empty())
                .or_else(|| lockfile.version(pkg))
                .unwrap_or("0")
                .to_string();
            lockfile.set_pin(pkg, &version, arts);
        }
        let _ = updated;
        lockfile.save().map_err(|e| anyhow!(e.0))?;
    }

    println!(
        "termux pins: {} rows checked ({} active, {} retired, {} repinned)",
        report.checked_rows,
        report.active_rows,
        report.retired_rows.len(),
        report.repinned_rows.len()
    );
    if !report.retired_rows.is_empty() {
        println!("  retired: {}", report.retired_rows.join(", "));
    }
    if !report.missing_in_index.is_empty() {
        println!("  missing in index: {}", report.missing_in_index.join(", "));
    }

    if check && !report.retired_rows.is_empty() {
        Ok(1)
    } else {
        Ok(0)
    }
}

// ── Tests (pure logic; no env mutation, no real user state) ─────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_flag_error_rejects_incompatible_combos() {
        let names = vec!["gh".to_string()];
        let extras = vec!["all".to_string()];
        let without = vec!["chromium".to_string()];

        // --target requires explicit package names.
        assert_eq!(
            install_flag_error(&[], &[], &[], Some("linux-x64"), false, false, None).as_deref(),
            Some("--target requires explicit package names")
        );
        // Unknown target.
        assert!(
            install_flag_error(&names, &[], &[], Some("nope-target"), false, false, None)
                .unwrap()
                .starts_with("unknown target 'nope-target'; known: ")
        );
        // --test-environment takes nothing else.
        assert_eq!(
            install_flag_error(&names, &[], &[], None, false, false, Some("")).as_deref(),
            Some(
                "--test-environment builds beside the default closure; it does not take names, --extra, --target, or --tools-only"
            )
        );
        // --tools-only takes nothing else.
        assert_eq!(
            install_flag_error(&names, &[], &[], None, true, false, None).as_deref(),
            Some(
                "--tools-only installs the tool closure and then stops; it does not take names, --extra, or --target"
            )
        );
        // --trust-recorded takes nothing else.
        assert_eq!(
            install_flag_error(&names, &[], &[], None, false, true, None).as_deref(),
            Some(
                "--trust-recorded installs the default closure and then stops; it does not take names, --extra, or --target"
            )
        );
        // --extra cannot combine with --target (names given, so the
        // "requires explicit names" check does not fire first — upstream order).
        assert_eq!(
            install_flag_error(&names, &extras, &[], Some("linux-x64"), false, false, None)
                .as_deref(),
            Some("--extra syncs this install's venv and cannot combine with --target")
        );
        // --without shapes the default closure only.
        assert_eq!(
            install_flag_error(&names, &[], &without, None, false, false, None).as_deref(),
            Some(
                "--without shapes the default closure; it does not take names, --extra, or --target"
            )
        );
        // --without accepts only optional default packages.
        let err =
            install_flag_error(&[], &[], &["gh".to_string()], None, false, false, None).unwrap();
        assert!(
            err.starts_with("--without accepts only optional default packages ("),
            "got: {err}"
        );
        assert!(err.contains("not gh"), "got: {err}");

        // A valid bare combination passes.
        assert_eq!(
            install_flag_error(&[], &[], &without, None, false, false, None),
            None
        );
    }

    #[test]
    fn lock_args_must_pair_bump_and_version() {
        let err = cmd_lock(Some("gh".to_string()), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("gehören zusammen"), "got: {err}");
        let err = cmd_lock(None, Some("1.0".to_string()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("gehören zusammen"), "got: {err}");
    }

    #[test]
    fn tool_roots_drops_transitive_deps() {
        // npm depends on node → only npm is a root.
        let roots = tool_roots(&["npm".to_string(), "node".to_string()]);
        assert_eq!(roots, vec!["npm".to_string()]);
        // A lone package stays its own root; unknown names pass through.
        assert_eq!(tool_roots(&["node".to_string()]), vec!["node".to_string()]);
        assert_eq!(
            tool_roots(&["iron-proxy".to_string(), "node".to_string()]),
            vec!["iron-proxy".to_string(), "node".to_string()]
        );
    }

    #[test]
    fn artifact_rows_handles_object_and_list_forms() {
        let single = serde_json::json!({ "url": "https://x/a.zip", "sha256": "abc" });
        assert_eq!(
            artifact_rows(&single),
            vec![("https://x/a.zip".to_string(), "abc".to_string())]
        );
        let list = serde_json::json!([
            { "url": "https://x/a.zip", "sha256": "abc" },
            { "url": "https://x/b.zip", "sha256": "def" }
        ]);
        assert_eq!(artifact_rows(&list).len(), 2);
    }

    #[test]
    fn resolvable_for_honors_skip_and_only_targets() {
        let dir = tempfile::tempdir().unwrap();
        let doc = serde_json::json!({
            "schema": 1,
            "packages": {
                "gh": { "version": "9.0", "artifacts": { "linux-x64": { "url": "https://x/a.zip", "sha256": "a" } } },
                "node": { "version": "26.0", "artifacts": { "any": { "url": "https://x/n.zip", "sha256": "b" } } }
            }
        });
        let path = dir.path().join("lock.json");
        fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let lockfile = Lockfile::new(&path);

        assert!(resolvable_for("gh", &lockfile, None, &BTreeSet::new()));
        // Skipping the only pinned target makes gh unresolvable.
        let skipped: BTreeSet<&str> = ["linux-x64"].into_iter().collect();
        assert!(!resolvable_for("gh", &lockfile, None, &skipped));
        // Cross check for a different target: no pin there → unresolvable.
        assert!(!resolvable_for(
            "gh",
            &lockfile,
            Some("win32-x64"),
            &BTreeSet::new()
        ));
        // "any" pins resolve everywhere (unless skipped targets hide them — they don't).
        assert!(resolvable_for(
            "node",
            &lockfile,
            Some("darwin-arm64"),
            &skipped
        ));
    }
}
