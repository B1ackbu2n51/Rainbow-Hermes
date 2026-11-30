//! WP-2.4: `hermes plugins` CLI subcommand (Parität zu upstream `hermes_cli/plugins_cmd*.py`).
//!
//! Five actions, all with real effects:
//! - `list`: discovers installed plugins via manifest discovery over HERMES_HOME/plugins plus
//!   configured plugin roots; prints a stable table of name/kind/version/status/source.
//! - `install <source>`: local directory (recursive copy) or git URL (shell-out `git clone`,
//!   repo convention G9 — no git2 dependency). Lands in HERMES_HOME/plugins/<name>, parses the
//!   manifest and registers the provenance in the install metadata. Re-installs update in place
//!   (code replaced, enabled-state preserved — upstream: "replaces the plugin's code, never the
//!   user's state").
//! - `enable <name>` / `disable <name>`: toggle persisted selection; an explicit disable wins
//!   over enable (upstream `_plugin_status` precedence).
//! - `info <name>`: full manifest dump + kind classification + status + provenance.
//!
//! ## State model (profile-aware, mirrors the upstream storage layout)
//!
//! Upstream stores the selection in config.yaml (`plugins.enabled` / `plugins.disabled`) and the
//! install provenance in `<HERMES_HOME>/plugins/.install-metadata.json`. This fork has no
//! config.yaml; the selection lives in a clean JSON store with identical list semantics:
//!
//! - `<home>/plugin-state.json`:
//!   ```json
//!   { "version": 1, "enabled": ["<key-or-name>", ...], "disabled": ["<key-or-name>", ...] }
//!   ```
//!   `disabled` is an explicit deny-list that wins over the `enabled` allow-list (upstream).
//! - `<home>/plugins/.install-metadata.json` (upstream record shape, fork adds `installed_at`):
//!   `{ "<plugin-name>": { "source": "...", "revision": null | "<sha>", "pinned": false,
//!     "installed_at": "<rfc3339>" } }`
//!
//! `<home>` is the profile-aware HERMES_HOME: env `RUSTY_HERMES_HOME` → env
//! `RUSTY_HERMES_STATE_ROOT` (the fork's test-relocation hook) → `%LOCALAPPDATA%\rusty-hermes`
//! (Windows) / `~/.hermes`; `RUSTY_HERMES_PROFILE=<name>` nests under `profiles/<NAME>`
//! (mirrors hermes-auth::home). Configured plugin roots: config key `plugins.roots`
//! (comma-separated paths in the state DB) and env `RUSTY_HERMES_PLUGIN_ROOTS` (path-list
//! separator), both additive to the primary plugins dir.
//!
//! ## Status semantics (upstream `_plugin_status`)
//!
//! explicit disable → "disabled"; allow-list hit (name or key) → "enabled"; default-on user
//! model providers (flat `kind: model-provider` under the root, or any child of
//! `model-providers/`) → "enabled"; otherwise "not enabled". Plugins are opt-in by default.
//!
//! ## Documented seam — WP-4.6 (dashboard/desktop anbindung)
//!
//! The gateway's `/api/plugins/*` handlers and the desktop plugin hub will consume this same
//! state model; they currently serve config-based stubs. When WP-4.6 lands, point them at
//! [`PluginSelection`] / [`load_install_metadata`] here (or move both into hermes-plugins if a
//! third consumer appears).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use colored::*;
use hermes_plugins::manifest::{self, PluginKind};
use hermes_plugins::selection::{
    InstallRecord, PluginSelection, load_install_metadata, plugins_dir, save_install_metadata,
};
#[cfg(test)]
use hermes_plugins::selection::{install_metadata_path, plugins_home};
use hermes_state::StateDb;

// ── Subcommands (German user-facing strings per G3) ───────────────────────────

#[derive(Subcommand)]
pub enum PluginsAction {
    /// Installierte Plugins auflisten (Name/Typ/Version/Status/Quelle)
    List,
    /// Plugin installieren: lokales Verzeichnis oder Git-URL
    Install {
        /// Quelle: Pfad zu einem lokalen Plugin-Verzeichnis oder eine Git-URL
        source: String,
        /// Zusätzlich direkt aktivieren (Standard: installiert aber inaktiv — Plugins sind opt-in)
        #[arg(long)]
        enable: bool,
    },
    /// Plugin aktivieren (erlaubte Liste; hebt ein Deaktivieren auf)
    Enable { name: String },
    /// Plugin deaktivieren (explizites Deaktivieren gewinnt über die erlaubte Liste)
    Disable { name: String },
    /// Vollständige Manifest-Ansicht + Typ-Klassifikation + Status eines Plugins
    Info { name: String },
}

/// Dispatch: returns the process exit code.
pub fn cmd_plugins(db: &StateDb, action: PluginsAction) -> Result<i32> {
    match action {
        PluginsAction::List => cmd_list(db),
        PluginsAction::Install { source, enable } => cmd_install(&source, enable),
        PluginsAction::Enable { name } => cmd_toggle(db, &name, true),
        PluginsAction::Disable { name } => cmd_toggle(db, &name, false),
        PluginsAction::Info { name } => cmd_info(db, &name),
    }
}

// Auswahl-Zustand (`PluginSelection`) und Install-Registry (`InstallRecord`, `plugins_home`,
// `plugins_dir`) werden direkt aus `hermes_plugins::selection` geteilt (CLI & Gateway).

// ── Discovery + status (upstream `_discover_all_plugins` / `_plugin_status`) ──

/// One discovered plugin row for the table.
struct PluginRow {
    /// Manifest name (registry display name).
    name: String,
    /// Upstream registry key: `cat/name` for category plugins, manifest name otherwise.
    key: String,
    version: String,
    kind: PluginKind,
    status: &'static str,
    /// Provenance label: "git" (cloned), "local" (copied) or "dir" (untracked directory).
    source: String,
    dir: PathBuf,
    manifest: hermes_plugins::manifest::PluginManifest,
}

/// All plugin roots to scan: the primary plugins dir first, then configured roots
/// (config key `plugins.roots` comma-separated + env `RUSTY_HERMES_PLUGIN_ROOTS`).
fn plugin_roots(db: &StateDb) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = vec![plugins_dir()];

    if let Ok(Some(value)) = db.get_config("plugins.roots") {
        for part in value.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                roots.push(PathBuf::from(trimmed));
            }
        }
    }
    if let Ok(value) = std::env::var("RUSTY_HERMES_PLUGIN_ROOTS") {
        for path in std::env::split_paths(&value) {
            roots.push(path);
        }
    }

    // Dedupe (canonical where possible), keep only existing directories, primary first.
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let canonical = root.canonicalize().unwrap_or_else(|_| root.clone());
        if seen.insert(canonical) {
            out.push(root);
        }
    }
    out
}

/// Upstream `_default_on` for user plugins: a model provider is active without an allow-list
/// entry when it sits flat under the plugins root declaring `kind: model-provider`, or anywhere
/// under the dedicated `model-providers/` category.
fn is_default_on(kind: PluginKind, rel_dir: &str) -> bool {
    if kind != PluginKind::ModelProvider {
        return false;
    }
    match rel_dir.split('/').collect::<Vec<_>>().as_slice() {
        [_] => true,                    // flat under the root (kind declared in the manifest)
        ["model-providers", _] => true, // dedicated category dir
        _ => false,
    }
}

/// Upstream `_plugin_status`: explicit disable wins, then the allow-list, then default-on.
fn plugin_status(
    name: &str,
    key: &str,
    selection: &PluginSelection,
    kind: PluginKind,
    rel_dir: &str,
) -> &'static str {
    let names = [name, key];
    if names
        .iter()
        .any(|n| selection.disabled.iter().any(|e| *e == *n))
    {
        return "disabled";
    }
    if names
        .iter()
        .any(|n| selection.enabled.iter().any(|e| *e == *n))
    {
        return "enabled";
    }
    if is_default_on(kind, rel_dir) {
        return "enabled";
    }
    "not enabled"
}

/// Discover all plugins across the configured roots (first root wins on key collisions).
fn discover_all(db: &StateDb) -> Vec<PluginRow> {
    let selection = PluginSelection::load();
    let metadata = load_install_metadata();
    let mut rows: BTreeMap<String, PluginRow> = BTreeMap::new();

    for root in plugin_roots(db) {
        let discovery = manifest::discover_plugins(&root);
        for error in &discovery.errors {
            eprintln!("{} {}", "⚠".yellow(), format!("{error}").yellow());
        }
        for plugin in discovery.plugins {
            if rows.contains_key(&plugin.key) {
                continue; // first root wins (primary plugins dir has priority)
            }
            let kind = plugin.kind();
            let status = plugin_status(
                &plugin.manifest.name,
                &plugin.key,
                &selection,
                kind,
                &plugin.rel_dir,
            );
            // Provenance from the install registry: git installs carry a revision.
            let source = metadata
                .get(&plugin.manifest.name)
                .or_else(|| metadata.get(&plugin.key))
                .map(|record| {
                    if record.revision.is_some() {
                        "git"
                    } else {
                        "local"
                    }
                })
                .unwrap_or("dir")
                .to_string();
            let dir = plugin
                .path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default();
            rows.insert(
                plugin.key.clone(),
                PluginRow {
                    name: plugin.manifest.name.clone(),
                    key: plugin.key.clone(),
                    version: plugin.manifest.version.clone(),
                    kind,
                    status,
                    source,
                    dir,
                    manifest: plugin.manifest,
                },
            );
        }
    }

    let mut out: Vec<PluginRow> = rows.into_values().collect();
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

/// Upstream `_find_plugin_entry`: exact key or manifest name first; then the bare leaf of a
/// category key (`web/exa` → `exa`) only when unique. Never guesses between two candidates.
fn find_plugin<'a>(rows: &'a [PluginRow], name: &str) -> Option<&'a PluginRow> {
    if let Some(row) = rows.iter().find(|r| r.name == name || r.key == name) {
        return Some(row);
    }
    let leaf_matches: Vec<&PluginRow> = rows
        .iter()
        .filter(|r| r.key.split('/').next_back() == Some(name))
        .collect();
    (leaf_matches.len() == 1).then(|| leaf_matches[0])
}

// ── Actions ───────────────────────────────────────────────────────────────────

fn cmd_list(db: &StateDb) -> Result<i32> {
    let rows = discover_all(db);
    if rows.is_empty() {
        println!("{}", "Keine Plugins installiert.".yellow());
        println!(
            "{}",
            "Installieren mit: hermes plugins install <pfad|git-url>".dimmed()
        );
        return Ok(0);
    }

    // Stable table: fixed column order, widths computed from the content.
    let headers = ["Name", "Typ", "Version", "Status", "Quelle"];
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r.name.clone(),
                r.kind.as_str().to_string(),
                if r.version.is_empty() {
                    "-".into()
                } else {
                    r.version.clone()
                },
                r.status.to_string(),
                r.source.clone(),
            ]
        })
        .collect();

    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in &cells {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let header_line: Vec<String> = headers
        .iter()
        .zip(widths.iter())
        .map(|(h, w)| format!("{h:<w$}"))
        .collect();
    println!("{}", "Plugins:".bold());
    println!("  {}", header_line.join("  ").trim_end());
    for row in &cells {
        let line: Vec<String> = row
            .iter()
            .zip(widths.iter())
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        println!("  {}", line.join("  ").trim_end());
    }

    println!();
    println!(
        "{}",
        "Aktivieren/Deaktivieren: hermes plugins enable/disable <name>".dimmed()
    );
    println!(
        "{}",
        "Plugins sind standardmäßig inaktiv — nur 'enabled' Plugins werden geladen.".dimmed()
    );
    Ok(0)
}

/// Whether the source string is a git URL (upstream `_URL_SCHEMES` + owner/repo shorthand).
fn is_git_source(source: &str) -> bool {
    let s = source.trim();
    if s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with("git@")
        || s.starts_with("ssh://")
        || s.starts_with("file://")
    {
        return true;
    }
    if s.contains(".git") {
        return true;
    }
    // owner/repo shorthand (upstream): exactly two plain path segments ("." / ".." don't count).
    let parts: Vec<&str> = s
        .split('/')
        .filter(|p| !p.is_empty() && *p != "." && *p != "..")
        .collect();
    parts.len() == 2
        && parts.iter().all(|p| {
            p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

/// Repo name from a git URL (last path segment without `.git`), for the manifest-name fallback.
fn repo_name_from_url(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let last = trimmed.rsplit(['/', ':']).next().unwrap_or(trimmed);
    last.strip_suffix(".git")
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "plugin".into())
}

/// Recursive directory copy (std-only; rejects symlinks via `fs::symlink_metadata`).
fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    let src_meta = fs::symlink_metadata(src)
        .with_context(|| format!("Quellverzeichnis nicht lesbar: {}", src.display()))?;
    if src_meta.file_type().is_symlink() {
        bail!(
            "Symlink als Plugin-Quelle ist aus Sicherheitsgründen nicht erlaubt: {}",
            src.display()
        );
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst)
        && dst_meta.file_type().is_symlink()
    {
        bail!(
            "Symlink am Plugin-Zielpfad ist nicht erlaubt: {}",
            dst.display()
        );
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            bail!(
                "Symlink im Plugin-Verzeichnis blockiert: {}",
                path.display()
            );
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_all(&path, &target)?;
        } else if meta.is_file() {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

/// Shell-out `git clone` (repo convention G9 — no git2 dependency). Captures output so a
/// failure can be reported with the git stderr tail. GIT_TERMINAL_PROMPT=0 keeps non-interactive
/// runs from hanging on credential prompts.
fn run_git_clone(source: &str, dest: &Path) -> Result<()> {
    let trimmed = source.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        bail!("Ungültige Git-Quelle '{source}'");
    }
    let out = std::process::Command::new("git")
        .args(["clone", "--", trimmed, &dest.to_string_lossy()])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("git nicht gefunden — Git muss für Git-URL-Installationen installiert sein.")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = stderr.lines().take(5).collect();
        bail!(
            "git clone fehlgeschlagen für '{source}': {}",
            tail.join(" | ")
        );
    }
    Ok(())
}

/// Best-effort `git rev-parse HEAD` of a fresh clone (the recorded revision, upstream parity).
fn git_head_revision(repo: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

/// Read the manifest from a staged plugin directory (plugin.yaml / plugin.yml), if present.
fn read_staged_manifest(dir: &Path) -> Option<hermes_plugins::manifest::PluginManifest> {
    let dir_name = dir.file_name()?.to_str()?;
    for file in ["plugin.yaml", "plugin.yml"] {
        let path = dir.join(file);
        if let Ok(text) = fs::read_to_string(&path) {
            return manifest::parse_manifest_text(&text, dir_name)
                .ok()
                .map(|parsed| parsed.manifest);
        }
    }
    None
}

/// Upstream `_sanitize_plugin_name` (install paths): strictly `[A-Za-z0-9._-]`, no leading `.`/`-`, no `..`.
fn sanitize_install_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || name.starts_with('-')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!(
            "Ungültiger Plugin-Name: '{name}' (erlaubt sind nur [A-Za-z0-9._-] ohne führenden '.' oder '-')"
        );
    }
    Ok(name.to_string())
}

fn cmd_install(source: &str, enable: bool) -> Result<i32> {
    let source = source.trim().to_string();
    if source.is_empty() {
        eprintln!(
            "{} {}",
            "✖".red(),
            "Ungültige Plugin-Quelle: leere Angabe.".red()
        );
        return Ok(1);
    }

    let plugins_dir = plugins_dir();
    let is_git = !Path::new(&source).is_dir() && is_git_source(&source);

    // Stage the plugin tree (git clone into a temp dir under the plugins dir; local dirs are
    // copied in place below after the name is known). The revision must be captured while the
    // staging clone still exists at its original path.
    let staging: Option<PathBuf> = if is_git {
        println!("{}", format!("Klone {source}...").dimmed());
        let tmp = plugins_dir.join(format!(".install-{}", uuid::Uuid::new_v4().simple()));
        run_git_clone(&source, &tmp)?;
        Some(tmp)
    } else if Path::new(&source).is_dir() {
        None
    } else {
        eprintln!(
            "{} {}",
            "✖".red(),
            format!(
                "Ungültige Plugin-Quelle: '{source}' (lokales Verzeichnis oder Git-URL erwartet)."
            )
            .red()
        );
        return Ok(1);
    };

    let revision = staging.as_ref().and_then(|t| git_head_revision(t));

    let staged_dir = staging.clone().unwrap_or_else(|| PathBuf::from(&source));
    let scan = hermes_skills::guard::scan_skill_dir(
        &staged_dir,
        if is_git { "community" } else { "local" },
    );
    if scan.verdict == hermes_skills::guard::GuardVerdict::Dangerous {
        if let Some(tmp) = &staging {
            fs::remove_dir_all(tmp).ok();
        }
        eprintln!(
            "{} {}",
            "✖".red(),
            format!(
                "Security-Guard blockiert Plugin-Installation ({} kritische Befunde).",
                scan.findings.len()
            )
            .red()
        );
        return Ok(1);
    }
    let manifest_opt = read_staged_manifest(&staged_dir);

    // Name: manifest name → repo/dir fallback (upstream `_install_plugin_core`).
    let fallback_name = if is_git {
        repo_name_from_url(&source)
    } else {
        Path::new(&source)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "plugin".into())
    };
    let name = manifest_opt
        .as_ref()
        .filter(|m| !m.name.trim().is_empty())
        .map(|m| m.name.clone())
        .unwrap_or(fallback_name);
    let name = match sanitize_install_name(&name) {
        Ok(n) => n,
        Err(err) => {
            if let Some(tmp) = &staging {
                fs::remove_dir_all(tmp).ok();
            }
            eprintln!("{} {}", "✖".red(), err.to_string().red());
            return Ok(1);
        }
    };

    // Idempotent re-install: replace the code in place, keep the user's selection state.
    let target = plugins_dir.join(&name);
    if target.exists() {
        fs::remove_dir_all(&target).with_context(|| {
            format!("could not remove existing plugin dir {}", target.display())
        })?;
    }

    match &staging {
        Some(tmp) => {
            // Same volume (both under the plugins dir): rename, fall back to copy.
            if fs::rename(tmp, &target).is_err() {
                copy_dir_all(tmp, &target)?;
                fs::remove_dir_all(tmp).ok();
            }
        }
        None => {
            copy_dir_all(Path::new(&source), &target)?;
        }
    }

    if manifest_opt.is_none() {
        eprintln!(
            "{} {}",
            "⚠".yellow(),
            format!("{name} enthält kein plugin.yaml — es ist möglicherweise kein gültiges Hermes-Plugin.").yellow()
        );
    }

    // Register provenance (upstream `.install-metadata.json` record shape).
    let mut metadata = load_install_metadata();
    metadata.insert(
        name.clone(),
        InstallRecord {
            source: source.clone(),
            revision,
            pinned: false,
            installed_at: Some(chrono::Utc::now().to_rfc3339()),
        },
    );
    save_install_metadata(&metadata)?;

    let version = manifest_opt
        .as_ref()
        .map(|m| m.version.clone())
        .filter(|v| !v.is_empty());
    println!(
        "{} Installiert: {} v{} (Quelle: {source})",
        "✔".green(),
        name.bold(),
        version.unwrap_or_default()
    );

    if enable {
        let mut selection = PluginSelection::load();
        selection.apply(&name, &name, true);
        selection.save()?;
        println!("{} Plugin aktiviert: {}", "✔".green(), name.bold());
    } else {
        println!(
            "{}",
            format!(
                "ℹ Plugin ist installiert, aber nicht aktiviert — 'hermes plugins enable {name}'."
            )
            .dimmed()
        );
    }
    Ok(0)
}

fn cmd_toggle(db: &StateDb, name: &str, enable: bool) -> Result<i32> {
    let rows = discover_all(db);
    let Some(row) = find_plugin(&rows, name) else {
        eprintln!(
            "{} {}",
            "✖".red(),
            format!("Unbekanntes Plugin: '{name}'").red()
        );
        eprintln!("{}", "Verfügbare Plugins: hermes plugins list".dimmed());
        return Ok(1);
    };

    let mut selection = PluginSelection::load();
    // Persist the canonical key (upstream `_apply_activation`), purging aliases from the other.
    selection.apply(&row.key, &row.name, enable);
    selection.save()?;

    println!(
        "{} {}: {}",
        "✔".green(),
        if enable {
            "Plugin aktiviert"
        } else {
            "Plugin deaktiviert"
        },
        row.name.bold()
    );
    Ok(0)
}

fn cmd_info(db: &StateDb, name: &str) -> Result<i32> {
    let rows = discover_all(db);
    let Some(row) = find_plugin(&rows, name) else {
        eprintln!(
            "{} {}",
            "✖".red(),
            format!("Unbekanntes Plugin: '{name}'").red()
        );
        eprintln!("{}", "Verfügbare Plugins: hermes plugins list".dimmed());
        return Ok(1);
    };

    let version_suffix = if row.version.is_empty() {
        String::new()
    } else {
        format!(" {}", format!("v{}", row.version).dimmed())
    };
    println!("{}{version_suffix}", row.name.bold());
    if !row.manifest.description.trim().is_empty() {
        println!("{}", row.manifest.description.trim());
    }
    println!("Status:   {}", row.status);
    println!("Typ:      {}", row.kind.as_str());
    println!("Quelle:   {} ({})", row.dir.display(), row.source);

    // Provenance from the install registry, when tracked.
    let metadata = load_install_metadata();
    if let Some(record) = metadata.get(&row.name).or_else(|| metadata.get(&row.key)) {
        if !record.source.is_empty() {
            println!("Installiert von:  {}", record.source);
        }
        if let Some(revision) = &record.revision {
            println!(
                "Revision:   {}",
                revision.chars().take(12).collect::<String>()
            );
        }
        if let Some(at) = &record.installed_at {
            println!("Installiert am: {at}");
        }
    }

    println!("{}", "Manifest:".bold());
    println!("{}", serde_json::to_string_pretty(&row.manifest)?);
    Ok(0)
}

// ── Unit tests (state store roundtrip, corrupt-file handling, helpers) ────────

#[cfg(test)]
mod tests {
    use super::*;

    struct EnvGuard {
        // Held for the whole test so concurrent tests across hermes-cli never observe each other's env.
        _lock: tokio::sync::MutexGuard<'static, ()>,
        prev_home: Option<String>,
        prev_root: Option<String>,
        prev_profile: Option<String>,
    }

    impl EnvGuard {
        fn set(home: &std::path::Path) -> Self {
            let lock = crate::test_env::ENV_LOCK.blocking_lock();
            let guard = Self {
                _lock: lock,
                prev_home: std::env::var("RUSTY_HERMES_HOME").ok(),
                prev_root: std::env::var("RUSTY_HERMES_STATE_ROOT").ok(),
                prev_profile: std::env::var("RUSTY_HERMES_PROFILE").ok(),
            };
            unsafe {
                std::env::set_var("RUSTY_HERMES_HOME", home);
                std::env::remove_var("RUSTY_HERMES_STATE_ROOT");
                std::env::remove_var("RUSTY_HERMES_PROFILE");
            }
            guard
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.prev_home {
                    Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
                    None => std::env::remove_var("RUSTY_HERMES_HOME"),
                }
                match &self.prev_root {
                    Some(v) => std::env::set_var("RUSTY_HERMES_STATE_ROOT", v),
                    None => std::env::remove_var("RUSTY_HERMES_STATE_ROOT"),
                }
                match &self.prev_profile {
                    Some(v) => std::env::set_var("RUSTY_HERMES_PROFILE", v),
                    None => std::env::remove_var("RUSTY_HERMES_PROFILE"),
                }
            }
        }
    }

    #[test]
    fn selection_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _g = EnvGuard::set(dir.path());

        let mut sel = PluginSelection::default();
        sel.apply("web/firecrawl", "web-firecrawl", true);
        sel.save().expect("save");

        let loaded = PluginSelection::load();
        assert_eq!(loaded, sel);
        assert_eq!(loaded.enabled, vec!["web/firecrawl".to_string()]);
        assert!(loaded.disabled.is_empty());

        // Flipping to disabled purges the allow-list entry (upstream _apply_activation).
        let mut flipped = loaded;
        flipped.apply("web/firecrawl", "web-firecrawl", false);
        flipped.save().expect("save");
        let reloaded = PluginSelection::load();
        assert_eq!(reloaded.disabled, vec!["web/firecrawl".to_string()]);
        assert!(reloaded.enabled.is_empty());
    }

    #[test]
    fn selection_corrupt_file_degrades_to_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _g = EnvGuard::set(dir.path());

        fs::write(PluginSelection::path(), "{ not valid json !!").expect("write corrupt file");
        let loaded = PluginSelection::load(); // must not panic or error
        assert_eq!(loaded, PluginSelection::default());

        // A subsequent save overwrites the corrupt bytes with a clean document.
        let mut sel = PluginSelection::default();
        sel.apply("alpha", "alpha", true);
        sel.save().expect("save");
        let reloaded: PluginSelection =
            serde_json::from_str(&fs::read_to_string(PluginSelection::path()).unwrap()).unwrap();
        assert_eq!(reloaded.enabled, vec!["alpha".to_string()]);
    }

    #[test]
    fn selection_non_object_root_degrades_to_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _g = EnvGuard::set(dir.path());

        fs::write(PluginSelection::path(), "[1, 2, 3]").expect("write non-object root");
        assert_eq!(PluginSelection::load(), PluginSelection::default());
    }

    #[test]
    fn install_metadata_roundtrip_and_corrupt_handling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _g = EnvGuard::set(dir.path());

        // Corrupt registry degrades to empty.
        fs::write(install_metadata_path(), "%%%").expect("write corrupt file");
        assert!(load_install_metadata().is_empty());

        let mut map: BTreeMap<String, InstallRecord> = BTreeMap::new();
        map.insert(
            "demo".to_string(),
            InstallRecord {
                source: "https://example.com/demo.git".into(),
                revision: Some("abc123def456".into()),
                pinned: false,
                installed_at: Some("2026-01-01T00:00:00Z".into()),
            },
        );
        save_install_metadata(&map).expect("save");

        let loaded = load_install_metadata();
        assert_eq!(
            loaded.get("demo").unwrap().revision.as_deref(),
            Some("abc123def456")
        );
    }

    #[test]
    fn sanitize_install_name_rejects_traversal_and_separators() {
        assert_eq!(sanitize_install_name("my-plugin").unwrap(), "my-plugin");
        assert_eq!(sanitize_install_name("Plugin_1.2").unwrap(), "Plugin_1.2");
        assert!(sanitize_install_name("").is_err());
        assert!(sanitize_install_name(".").is_err());
        assert!(sanitize_install_name("..").is_err());
        assert!(sanitize_install_name(".hidden").is_err());
        assert!(sanitize_install_name("-flag").is_err());
        assert!(sanitize_install_name("foo..bar").is_err());
        assert!(sanitize_install_name("C:ads").is_err());
        assert!(sanitize_install_name("bad:stream").is_err());
        assert!(sanitize_install_name("bad\x07ctrl").is_err());
        assert!(sanitize_install_name("../escape").is_err());
        assert!(sanitize_install_name("a/b").is_err());
        assert!(sanitize_install_name("a\\b").is_err());
    }

    #[test]
    fn copy_dir_all_copies_regular_files_and_rejects_symlinks() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("sub")).unwrap();
        fs::write(src.path().join("sub").join("ok.txt"), "hello").unwrap();
        copy_dir_all(src.path(), &dst.path().join("copied")).unwrap();
        assert_eq!(
            fs::read_to_string(dst.path().join("copied").join("sub").join("ok.txt")).unwrap(),
            "hello"
        );

        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "nope").unwrap();
        let link = src.path().join("leak.txt");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&secret, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&secret, &link).is_ok();
        if linked {
            let err = copy_dir_all(src.path(), &dst.path().join("blocked")).unwrap_err();
            assert!(err.to_string().contains("Symlink"));
        }
    }

    #[test]
    fn is_git_source_classification() {
        // URL schemes and git@ forms.
        assert!(is_git_source("https://github.com/owner/repo.git"));
        assert!(is_git_source("git@github.com:owner/repo.git"));
        assert!(is_git_source("file:///C:/x/bare.git"));
        assert!(is_git_source("ssh://git@example.com/x/y"));
        // owner/repo shorthand (upstream).
        assert!(is_git_source("owner/repo"));
        // Plain local paths are NOT git sources.
        assert!(!is_git_source(r"C:\plugins\my-plugin"));
        assert!(!is_git_source("./local-dir"));
        assert!(!is_git_source("single-segment"));
    }

    #[test]
    fn status_precedence_and_default_on() {
        let mut sel = PluginSelection::default();
        // Explicit disable wins over the allow-list (upstream).
        sel.apply("alpha", "alpha", true);
        assert_eq!(
            plugin_status("alpha", "alpha", &sel, PluginKind::General, "alpha"),
            "enabled"
        );
        sel.apply("alpha", "alpha", false);
        assert_eq!(
            plugin_status("alpha", "alpha", &sel, PluginKind::General, "alpha"),
            "disabled"
        );

        // Allow-list hit → enabled.
        let mut on = PluginSelection::default();
        on.apply("beta", "beta", true);
        assert_eq!(
            plugin_status("beta", "beta", &on, PluginKind::General, "beta"),
            "enabled"
        );

        // Default-on: flat model provider under the root; category child of model-providers/.
        let empty = PluginSelection::default();
        assert_eq!(
            plugin_status("mp", "mp", &empty, PluginKind::ModelProvider, "mp"),
            "enabled"
        );
        assert_eq!(
            plugin_status(
                "mp2",
                "model-providers/mp2",
                &empty,
                PluginKind::ModelProvider,
                "model-providers/mp2"
            ),
            "enabled"
        );
        // A general plugin stays opt-in.
        assert_eq!(
            plugin_status("g", "g", &empty, PluginKind::General, "g"),
            "not enabled"
        );
    }

    #[test]
    fn find_plugin_exact_then_unique_leaf() {
        let row = |name: &str, key: &str| PluginRow {
            name: name.into(),
            key: key.into(),
            version: "1".into(),
            kind: PluginKind::General,
            status: "not enabled",
            source: "dir".into(),
            dir: PathBuf::new(),
            manifest: Default::default(),
        };
        let rows = vec![row("web-firecrawl", "web/firecrawl"), row("exa", "web/exa")];

        assert_eq!(
            find_plugin(&rows, "web/firecrawl").unwrap().name,
            "web-firecrawl"
        ); // exact key
        assert_eq!(find_plugin(&rows, "web-firecrawl").is_some(), true); // manifest name
        assert_eq!(find_plugin(&rows, "exa").unwrap().key, "web/exa"); // unique leaf
        assert!(find_plugin(&rows, "nope").is_none());
    }

    #[test]
    fn plugins_home_profile_nesting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _g = EnvGuard::set(dir.path());
        unsafe { std::env::set_var("RUSTY_HERMES_PROFILE", "work") };
        assert_eq!(plugins_home(), dir.path().join("profiles").join("work"));

        // "default" is not a profile (mirrors hermes-auth).
        unsafe { std::env::set_var("RUSTY_HERMES_PROFILE", "default") };
        assert_eq!(plugins_home(), dir.path());
    }
}
