//! WP-6.2 — Ops-CLI: 13 subcommands ported from the upstream Python CLI
//! (`browser`, `worktree`, `egress`, `pause`, `resume`, `webhook`, `peer`,
//! `portal`, `project`, `hooks`, `pairing`, `console`, `skin`).
//!
//! Design rules (WP-6.2):
//! * Every subcommand either wraps a real fork backend (StateDb, ProjectStore,
//!   PairingStore, gateway REST routes, git shell-out) or is an HONEST seam:
//!   it prints why the capability is not available in the Rust fork and exits
//!   non-zero. No fake success (G1).
//! * Upstream subaction names/flags are preserved; help strings are German.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{CommandFactory, Subcommand};
use colored::*;
use hermes_state::StateDb;
use serde_json::{json, Value};

// ─────────────────────────────── shared helpers ──────────────────────────────

/// HERMES_HOME-Auflösung (gleiche Regel wie `hermes_gateway::pairing`):
/// `RUSTY_HERMES_HOME`, sonst `%LOCALAPPDATA%\rusty-hermes`.
pub fn hermes_home() -> PathBuf {
    if let Ok(p) = std::env::var("RUSTY_HERMES_HOME") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("rusty-hermes");
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let primary = PathBuf::from(&home).join(".hermes");
            let legacy = PathBuf::from(&home).join(".rusty-hermes");
            if !primary.exists() && legacy.exists() {
                return legacy;
            }
            return primary;
        }
    }
    PathBuf::from(".")
}

/// State-Root-Auflösung (gleiche Regel wie `wp12_state_root` in hermes-agent):
/// `RUSTY_HERMES_STATE_ROOT`, sonst der Default-State-Root des aktiven Profils.
pub fn state_root() -> PathBuf {
    if let Ok(p) = std::env::var("RUSTY_HERMES_STATE_ROOT") {
        return PathBuf::from(p);
    }
    hermes_state::StateDb::state_root_dir()
}

/// JSON-Datei lesen (None bei Fehlern/fehlender Datei).
fn read_json(path: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// JSON-Datei schreiben inkl. Parent-Dirs (atomar genug für CLI-Zwecke).
fn write_json(path: &Path, value: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut s = serde_json::to_string_pretty(value)?;
    s.push('\n');
    std::fs::write(path, s).with_context(|| format!("could not write {}", path.display()))?;
    Ok(())
}

/// Case-insensitive Pfad-Normalisierung (Windows-Host: `\\?\`-Prefixe vermeiden).
fn normcase(p: &str) -> String {
    p.replace('\\', "/").to_lowercase()
}

// ─────────────────────────────── pause / resume (ESTOP) ──────────────────────

/// StateDb-Key für den globalen Not-Aus-Schalter.
const PAUSE_KEY: &str = "pause.active";

/// Aktiver Pause-Zustand → `Some((Zeitstempel, Grund))`.
pub fn estop_state(db: &StateDb) -> Option<(String, String)> {
    let raw = db.get_config(PAUSE_KEY).ok().flatten()?;
    if raw.trim().is_empty() {
        return None;
    }
    let v: Value = serde_json::from_str(&raw).ok()?;
    Some((
        v["at"].as_str()?.to_string(),
        v["reason"].as_str().unwrap_or("").to_string(),
    ))
}

/// Pause setzen (Not-Aus): Kanban-Dispatch + Cron-Jobs werden übersprungen.
pub fn set_estop(db: &StateDb, reason: Option<String>) -> Result<()> {
    let at = chrono::Utc::now().to_rfc3339();
    let v = json!({ "at": at, "reason": reason.unwrap_or_default() });
    db.set_config(PAUSE_KEY, &v.to_string())?;
    Ok(())
}

/// Pause aufheben. `true`, wenn tatsächlich etwas aktiv war.
pub fn clear_estop(db: &StateDb) -> Result<bool> {
    let was = estop_state(db).is_some();
    db.set_config(PAUSE_KEY, "")?;
    Ok(was)
}

// ─────────────────────────────── git shell-out (worktree) ────────────────────

/// Ergebnis eines Git-Aufrufs.
struct GitOut {
    code: i32,
    stdout: String,
    stderr: String,
}

impl GitOut {
    fn ok(&self) -> bool {
        self.code == 0
    }
    /// Fehlermeldung aus stderr (oder stdout bei leerem stderr).
    fn err_text(&self) -> String {
        let s = if self.stderr.trim().is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        s.lines().next().unwrap_or("").trim().to_string()
    }
}

/// Git aufrufen (Hardening-Ansatz von WP-4.3 `git_review.rs`): kein interaktiver
/// Terminal-Prompt, keine fsmonitor/clean-Filter-Side-Effekte, argv als Vektor
/// (keine Shell). `cwd` = Arbeitsverzeichnis für den Aufruf.
fn git_run(args: &[&str], cwd: Option<&Path>) -> GitOut {
    let mut cmd = std::process::Command::new("git");
    // Hardening: keine Prompt-Loops, keine fsmonitor/clean-Filter (GHSA-7x36-Klasse).
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_CONFIG_GLOBAL")
        .args(["-c", "core.fsmonitor=false"])
        .args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    match cmd.output() {
        Ok(o) => GitOut {
            code: o.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&o.stdout).to_string(),
            stderr: String::from_utf8_lossy(&o.stderr).to_string(),
        },
        Err(e) => GitOut {
            code: 1,
            stdout: String::new(),
            stderr: e.to_string(),
        },
    }
}

/// `git -C <dir> <args>` Kurzform.
fn git_in(dir: &Path, args: &[&str]) -> GitOut {
    git_run(args, Some(dir))
}

// ─────────────────────────────── browser (close-profile) ─────────────────────

#[derive(Subcommand)]
pub enum BrowserAction {
    /// Schließt den Browser, der dein echtes Profil sperrt — ohne Rückfrage.
    /// Nur mit explicit user OK: unsaved tabs are lost.
    CloseProfile {
        /// Override the detected default browser (chrome/edge/brave/brave-origin/chromium)
        #[arg(long)]
        browser: Option<String>,
    },
}

/// Kanal-spezifische Default-Browser-ProgIds → nicht schließbar (honest seam).
const UNSUPPORTED_CHANNEL: &str = "channel-browser";

struct BrowserSpec {
    key: &'static str,
    /// LOCALAPPDATA-Relativpfad des echten Profils.
    win_profile: &'static [&'static str],
    bins: &'static [&'static str],
}

const BROWSERS: &[BrowserSpec] = &[
    BrowserSpec {
        key: "chrome",
        win_profile: &["Google", "Chrome", "User Data"],
        bins: &["chrome.exe", "chrome"],
    },
    BrowserSpec {
        key: "chromium",
        win_profile: &["Chromium", "User Data"],
        bins: &["chromium.exe", "chromium"],
    },
    BrowserSpec {
        key: "brave",
        win_profile: &["BraveSoftware", "Brave-Browser", "User Data"],
        bins: &["brave.exe", "brave"],
    },
    BrowserSpec {
        key: "brave-origin",
        win_profile: &["BraveSoftware", "Brave-Origin", "User Data"],
        bins: &["brave-origin.exe", "brave-origin"],
    },
    BrowserSpec {
        key: "edge",
        win_profile: &["Microsoft", "Edge", "User Data"],
        bins: &["msedge.exe", "msedge"],
    },
];

/// ProgId-Präfix → Browser-Key (Reihenfolge = Präzedenz).
const PROGID_MAP: &[(&str, &str)] = &[
    ("chromehtml", "chrome"),
    ("chromiumhtm", "chromium"),
    ("braveohtml", "brave-origin"),
    ("bravehtml", "brave"),
    ("msedgehtm", "edge"),
];

/// Kanal-ProgIds (Beta/Dev/Canary/Nightly) → unsupported channel.
const CHANNEL_PROGIDS: &[&str] = &[
    "chromebhtml",
    "chromedhtml",
    "chromesshtml",
    "chromecanaryhtml",
    "msedgebhtml",
    "msedgedhtml",
    "msedgechtml",
    "bravebetahtml",
    "bravenightlyhtml",
    "braveobhtml",
    "braveodhtml",
    "braveoshtm",
];

/// Default-Chromium-Browser über die Windows-Registry ermitteln (ProgId für https).
fn detect_default_chromium() -> Option<String> {
    #[cfg(windows)]
    {
        for sub in ["UserChoiceLatest", "UserChoice"] {
            let key = format!(
                r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\{sub}"
            );
            let out = std::process::Command::new("reg")
                .args(["query", &key, "/v", "ProgId"])
                .output();
            if let Ok(o) = out
                && o.status.success() {
                    // Letzte Zeile: "    ProgId    REG_SZ    <value>"
                    for line in String::from_utf8_lossy(&o.stdout).lines().rev() {
                        let t = line.trim();
                        if t.is_empty() || !t.starts_with("ProgId") {
                            continue;
                        }
                        let progid: String = t.split_whitespace().skip(2).collect::<Vec<_>>().join("");
                        if progid.is_empty() {
                            break;
                        }
                        let low = progid.to_lowercase();
                        if CHANNEL_PROGIDS.iter().any(|c| low.starts_with(c)) {
                            return Some(UNSUPPORTED_CHANNEL.to_string());
                        }
                        return PROGID_MAP
                            .iter()
                            .find(|(p, _)| low.starts_with(p))
                            .map(|(_, k)| (*k).to_string());
                    }
                }
        }
    }
    #[cfg(not(windows))]
    {
        // Nicht-Windows: kein Registry-Mechanismus → ehrlich "nicht erkannt".
        let _ = PROGID_MAP;
    }
    None
}

/// Echter Profil-Data-Dir des Browsers (LOCALAPPDATA-basiert).
fn real_profile_data_dir(spec: &BrowserSpec) -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")?;
    let mut p = PathBuf::from(local);
    for seg in spec.win_profile {
        p = p.join(seg);
    }
    Some(p)
}

/// Letztes genutztes Profil aus `Local State` (Default-Fallback).
fn last_used_profile(src: &Path) -> String {
    if let Some(v) = read_json(&src.join("Local State"))
        && let Some(p) = v["profile"]["last_used"].as_str() {
            return p.to_string();
        }
    "Default".to_string()
}

/// Ist das Profil noch gesperrt? (Cookies-Datei nicht lesbar → ja.)
fn profile_is_locked(src: &Path, profile: &str) -> bool {
    for sub in ["Network/Cookies", "Cookies"] {
        let p = src.join(profile).join(sub);
        if p.exists() {
            match std::fs::File::open(&p) {
                Ok(_) => return false, // lesbar → nicht gesperrt
                Err(e) => {
                    // Sharing-Violation/Permission → gesperrt.
                    let _ = e;
                    return true;
                }
            }
        }
    }
    // Keine Cookies-Datei gefunden → SingletonLock als Fallback-Signal.
    src.join(profile).join("SingletonLock").exists()
}

/// Alle laufenden Prozesse (PID, Name, CommandLine) via PowerShell-CIM.
fn list_processes() -> Result<Vec<(u32, String, Option<String>)>> {
    let ps = r#"Get-CimInstance Win32_Process | Select-Object -Property ProcessId,Name,CommandLine | ConvertTo-Json"#;
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .output()
        .context("could not run powershell (Get-CimInstance)")?;
    if !out.status.success() {
        bail!(
            "process scan failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let v: Value = serde_json::from_str(text.trim()).unwrap_or(Value::Null);
    let arr = match v {
        Value::Array(a) => a,
        Value::Object(_) => vec![v], // einzelner Prozess
        _ => return Ok(Vec::new()),
    };
    Ok(arr
        .into_iter()
        .filter_map(|p| {
            Some((
                p["ProcessId"].as_u64()? as u32,
                p["Name"].as_str()?.to_lowercase(),
                p["CommandLine"].as_str().map(str::to_string),
            ))
        })
        .collect())
}

/// `taskkill /PID <pid> /T /F` (Prozessbaum).
fn kill_tree(pid: u32) -> bool {
    std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `browser close-profile`: echten Profil-Browser schließen (upstream-Parität).
pub fn cmd_browser(action: BrowserAction) -> Result<i32> {
    match action {
        BrowserAction::CloseProfile { browser } => {
            #[cfg(not(windows))]
            {
                let _ = browser;
                bail!(
                    "browser close-profile is only supported on Windows hosts (process scan + taskkill)"
                );
            }
            #[cfg(windows)]
            {
            let key = match browser.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(k) => k.to_lowercase(),
                None => detect_default_chromium()
                    .ok_or_else(|| anyhow!("No supported Chromium default browser detected."))?,
            };
            if key == UNSUPPORTED_CHANNEL {
                bail!(
                    "Your default browser is a channel build (Beta/Dev/Canary/Nightly) — \
                     close-profile only supports stable profiles. Pass --browser <name> to override."
                );
            }
            let spec = BROWSERS
                .iter()
                .find(|b| b.key == key)
                .ok_or_else(|| anyhow!("unknown browser '{key}' (expected one of: chrome, chromium, brave, brave-origin, edge)"))?;
            let src = real_profile_data_dir(spec)
                .ok_or_else(|| anyhow!("LOCALAPPDATA is not set — cannot locate the profile dir."))?;

            // Prozesse finden, deren CommandLine das echte Profil-Data-Dir enthält.
            let procs = list_processes()?;
            let needle = normcase(&src.to_string_lossy());
            let mut matched: Vec<(u32, String)> = Vec::new();
            for (pid, name, cmdline) in &procs {
                if !spec.bins.iter().any(|b| name == b || name.ends_with(b)) {
                    continue;
                }
                if let Some(cl) = cmdline
                    && normcase(cl).contains(&needle) {
                        matched.push((*pid, name.clone()));
                    }
            }

            if matched.is_empty() {
                println!(
                    "{} no browser process is holding {}",
                    "✓".green(),
                    src.display().to_string().cyan()
                );
                return Ok(0);
            }

            let mut killed = 0usize;
            for (pid, name) in &matched {
                if kill_tree(*pid) {
                    println!("killed {} ({})", name.bold(), pid);
                    killed += 1;
                } else {
                    println!(
                        "{} could not kill {} ({}) — try closing it manually",
                        "✗".red(),
                        name,
                        pid
                    );
                }
            }

            // Auf Lock-Freigabe warten (max. ~15 s).
            let profile = last_used_profile(&src);
            let mut released = false;
            for _ in 0..30 {
                if !profile_is_locked(&src, &profile) {
                    released = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }

            if killed > 0 && released {
                println!(
                    "{} closed {} process(es); profile lock released.",
                    "✓".green(),
                    killed
                );
                Ok(0)
            } else if killed > 0 {
                println!(
                    "{} killed {} process(es), but the profile is still locked — \
                     retry in a moment or close it manually.",
                    "✗".red(),
                    killed
                );
                Ok(1)
            } else {
                Ok(1)
            }
            }
        }
    }
}

// ─────────────────────────────── worktree (audit / prune / restore) ─────────

#[derive(Subcommand)]
pub enum WorktreeAction {
    /// Classify all trees: age, size, verdict, reason (default action)
    #[command(alias = "ls", alias = "audit")]
    List {
        /// Repository to audit (default: current git repo)
        #[arg(long)]
        repo: Option<String>,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Only reap trees older than N days (reapable-but-younger are kept)
        #[arg(long)]
        older_than: Option<f64>,
    },
    /// Remove safe trees and delete fully merged local branches
    Prune {
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        older_than: Option<f64>,
        /// Show what would be removed without removing anything
        #[arg(long)]
        dry_run: bool,
        /// Only remove worktrees (keep all branches)
        #[arg(long)]
        trees_only: bool,
        /// Only delete merged local branches (keep all trees)
        #[arg(long)]
        branches_only: bool,
    },
    /// Recreate an archived worktree (tracked, staged, untracked files)
    Restore {
        /// Archive name or tree name (see `hermes worktree list`)
        name: String,
        /// Target path (default: original location from the archive meta)
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        repo: Option<String>,
    },
}

/// Verdicts (upstream `worktree_gc` vocabulary).
const VERDICT_KEEP: &str = "keep";
const VERDICT_REAP: &str = "reap";
const VERDICT_REAP_ARCHIVE: &str = "reap-archive";
const VERDICT_REAP_KEEP_BRANCH: &str = "reap-keep-branch";

#[derive(Clone)]
struct TreeRecord {
    name: String,
    path: PathBuf,
    branch: Option<String>,
    age_days: f64,
    size_mb: Option<u64>,
    verdict: &'static str,
    reason: String,
    untracked: Vec<String>,
}

#[derive(Clone)]
struct BranchRecord {
    name: String,
    verdict: &'static str, // "delete" | "keep"
    reason: String,
}

/// `--repo` oder das aktuelle Git-Repo auflösen.
fn resolve_repo_root(repo: &Option<String>) -> Result<PathBuf> {
    if let Some(r) = repo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(r);
        std::fs::canonicalize(&p).with_context(|| format!("repo path not found: {}", p.display()))?;
        return Ok(p);
    }
    let out = git_run(&["rev-parse", "--show-toplevel"], None);
    if !out.ok() {
        bail!("Not inside a git repository (or pass --repo <path>).");
    }
    Ok(PathBuf::from(out.stdout.trim()))
}

/// Merge-Basis-Ref: `origin/HEAD`, sonst origin/main, sonst origin/master.
fn merge_base_ref(repo_root: &Path) -> Option<String> {
    let out = git_in(
        repo_root,
        &["symbolic-ref", "refs/remotes/origin/HEAD"],
    );
    if out.ok() {
        let refname = out.stdout.trim().to_string();
        if let Some(short) = refname.strip_prefix("refs/remotes/") {
            return Some(short.to_string());
        }
    }
    for cand in ["origin/main", "origin/master"] {
        let out = git_in(repo_root, &["show-ref", "--verify", &format!("refs/remotes/{cand}")]);
        if out.ok() {
            return Some(cand.to_string());
        }
    }
    None
}

/// Remote-Branchen → HEAD-Sha (None wenn offline/fehlend).
fn remote_branch_heads(repo_root: &Path) -> Option<HashMap<String, String>> {
    let out = git_in(repo_root, &["ls-remote", "--heads", "origin"]);
    if !out.ok() {
        return None;
    }
    let mut map = HashMap::new();
    for line in out.stdout.lines() {
        let mut it = line.splitn(2, '\t');
        let sha = it.next()?.trim().to_string();
        let refname = it.next()?.trim();
        if let Some(branch) = refname.strip_prefix("refs/heads/") {
            map.insert(branch.to_string(), sha);
        }
    }
    Some(map)
}

/// Hat der Tree Commits, die auf keinem Remote sind?
fn has_unpushed(tree: &Path) -> bool {
    let out = git_in(tree, &["rev-list", "--count", "HEAD", "--not", "--remotes"]);
    match out.stdout.trim().parse::<u64>() {
        Ok(n) => n > 0,
        Err(_) => false, // unverifizierbar → nicht als unpushed behandeln
    }
}

/// Sind alle Commits des Trees patch-äquivalent upstream (git cherry)?
fn all_merged_upstream(tree: &Path, upstream: Option<&str>) -> bool {
    let Some(up) = upstream else { return false };
    let out = git_in(tree, &["cherry", up, "HEAD"]);
    if !out.ok() {
        return false;
    }
    out.stdout.lines().all(|l| l.trim_start().starts_with('-'))
}

/// Ist der aktuelle Branch exakt (gleicher SHA) auf dem Remote?
fn branch_pushed_exact(tree: &Path, remote_heads: Option<&HashMap<String, String>>) -> bool {
    let Some(heads) = remote_heads else { return false };
    let branch_out = git_in(tree, &["branch", "--show-current"]);
    if !branch_out.ok() || branch_out.stdout.trim().is_empty() {
        return false; // detached → kein Branch zum Abgleichen
    }
    let branch = branch_out.stdout.trim();
    let sha_out = git_in(tree, &["rev-parse", "HEAD"]);
    if !sha_out.ok() {
        return false;
    }
    heads.get(branch).map(|s| s == sha_out.stdout.trim()).unwrap_or(false)
}

/// Untracked-Dateien (Pfade aus `git status --porcelain`).
fn untracked_files(tree: &Path) -> Vec<String> {
    let out = git_in(tree, &["status", "--porcelain"]);
    if !out.ok() {
        return Vec::new();
    }
    out.stdout
        .lines()
        .filter(|l| l.starts_with("??"))
        .map(|l| l.trim_start().trim_start_matches('?').trim().to_string())
        .collect()
}

/// Gibt es uncommitted TRACKED Änderungen?
fn tracked_dirty(tree: &Path) -> bool {
    let out = git_in(tree, &["status", "--porcelain"]);
    if !out.ok() {
        return false;
    }
    out.stdout.lines().any(|l| !l.starts_with("??"))
}

/// Praktischer Port von `worktree_retention.removal_blocker`:
/// gecheckte Submodule, eingebettete Repos, per-Worktree-Refs → blockiert.
fn removal_blocked(tree: &Path) -> Option<String> {
    // 1) Gecheckte Submodule (.gitmodules + nicht-leerer Modulordner).
    if let Ok(modules_raw) = std::fs::read_to_string(tree.join(".gitmodules")) {
        for line in modules_raw.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("path")
                && let Some(p) = rest.split('=').nth(1).map(str::trim) {
                    let dir = tree.join(p);
                    if dir.is_dir() && std::fs::read_dir(&dir).map(|mut d| d.next().is_some()).unwrap_or(false) {
                        return Some(format!("checked-out submodule '{p}'"));
                    }
                }
        }
    }
    // 2) Eingebettetes Repository unter untracked Dateien (begrenzter Walk).
    let mut entries = 0u32;
    if let Ok(mut stack) = std::fs::read_dir(tree) {
        while let Some(Ok(entry)) = stack.next() {
            entries += 1;
            if entries > 50_000 {
                return Some("could not verify the tree is safe to remove (entry cap)".into());
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".git" || name == "target" || name == "node_modules" || name == "__pycache__" {
                continue; // eigene Git-Dir / Build-Artefakte ignorieren
            }
            let p = entry.path();
            if p.is_dir() && (p.join(".git").exists()) {
                return Some(format!("embedded repository {} cannot be archived", name));
            }
        }
    }
    // 3) Per-Worktree-Refs im Gitdir des Trees.
    let gitdir = tree.join(".git");
    if let Ok(raw) = std::fs::read_to_string(&gitdir)
        && let Some(rest) = raw.trim().strip_prefix("gitdir:") {
            let refs_dir = PathBuf::from(rest.trim()).join("refs");
            if refs_dir.is_dir() && std::fs::read_dir(&refs_dir).map(|mut d| d.next().is_some()).unwrap_or(false) {
                return Some("per-worktree ref holds commits no branch has".into());
            }
        }
    None
}

/// Verzeichnisgröße in MB (best-effort, mit Eintrags- & Tiefen-Cap, ohne Symlink-Verfolgung).
fn dir_size_mb(dir: &Path) -> Option<u64> {
    const MAX_DEPTH: usize = 32;
    let mut total = 0u64;
    let mut entries = 0u32;
    fn walk(dir: &Path, depth: usize, total: &mut u64, entries: &mut u32) -> bool {
        if depth >= MAX_DEPTH {
            return true;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return true };
        for e in rd.flatten() {
            *entries += 1;
            if *entries > 200_000 {
                return false; // Cap → None ("?")
            }
            let p = e.path();
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                if !walk(&p, depth + 1, total, entries) {
                    return false;
                }
            } else if md.is_file() {
                *total += md.len();
            }
        }
        true
    }
    if !walk(dir, 0, &mut total, &mut entries) {
        return None;
    }
    Some(total / (1024 * 1024))
}

/// Alter eines Verzeichnisses in Tagen (mtime-basiert).
fn dir_age_days(dir: &Path) -> f64 {
    let Ok(md) = std::fs::metadata(dir) else { return 0.0 };
    let Ok(mtime) = md.modified() else { return 0.0 };
    let secs = mtime.elapsed().map(|d| d.as_secs_f64()).unwrap_or(0.0);
    secs / 86_400.0
}

/// Klassifiziere einen einzelnen Tree (upstream-Verdict-Logik).
fn classify_tree(
    name: &str,
    path: &Path,
    upstream: Option<&str>,
    remote_heads: Option<&HashMap<String, String>>,
) -> (&'static str, String, Vec<String>) {
    // Kanban-Task-Trees gehören dem kanban-gc (upstream: ^t_[0-9a-f]+$).
    if name.len() > 2 && name.starts_with("t_") && name[2..].chars().all(|c| c.is_ascii_hexdigit()) {
        return (VERDICT_KEEP, "kanban task tree (owned by kanban gc)".into(), Vec::new());
    }
    if tracked_dirty(path) {
        return (VERDICT_KEEP, "uncommitted tracked changes (real work)".into(), Vec::new());
    }
    let untracked = untracked_files(path);
    let has_unpushed = has_unpushed(path);
    let all_merged = all_merged_upstream(path, upstream);
    if has_unpushed && !all_merged {
        if !branch_pushed_exact(path, remote_heads) {
            return (VERDICT_KEEP, "unpushed commits not found upstream".into(), untracked);
        }
        let note = if untracked.is_empty() {
            String::new()
        } else {
            format!("; {} untracked file(s) will be archived", untracked.len())
        };
        return (
            VERDICT_REAP_KEEP_BRANCH,
            format!("pushed to origin (open-PR lane); branch kept{note}"),
            untracked,
        );
    }
    if let Some(blocked) = removal_blocked(path) {
        return (VERDICT_KEEP, blocked, untracked);
    }
    if !untracked.is_empty() {
        return (
            VERDICT_REAP_ARCHIVE,
            format!("merged/pushed; {} untracked file(s) will be archived", untracked.len()),
            untracked,
        );
    }
    (VERDICT_REAP, "clean and fully merged/pushed".into(), untracked)
}

/// Audit aller Trees unter `<repo>/.worktrees`.
fn audit_worktrees(repo_root: &Path, older_than: Option<f64>) -> Vec<TreeRecord> {
    let wt_dir = repo_root.join(".worktrees");
    if !wt_dir.is_dir() {
        return Vec::new();
    }
    let upstream = merge_base_ref(repo_root);
    let heads = remote_branch_heads(repo_root);
    let mut records = Vec::new();
    let Ok(rd) = std::fs::read_dir(&wt_dir) else { return Vec::new() };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let branch_out = git_in(&path, &["branch", "--show-current"]);
        let branch = if branch_out.ok() && !branch_out.stdout.trim().is_empty() {
            Some(branch_out.stdout.trim().to_string())
        } else {
            None
        };
        let (verdict, reason, untracked) = classify_tree(&name, &path, upstream.as_deref(), heads.as_ref());
        let age = dir_age_days(&path);
        // older_than-Gate: nur reife Trees reifen.
        let (final_verdict, final_reason) = match (older_than, verdict) {
            (Some(days), VERDICT_REAP | VERDICT_REAP_ARCHIVE | VERDICT_REAP_KEEP_BRANCH) if age < days => {
                (VERDICT_KEEP, format!("reapable but only {age:.1}d old (--older-than {days})"))
            }
            _ => (verdict, reason),
        };
        let size = dir_size_mb(&path);
        records.push(TreeRecord {
            name,
            path,
            branch,
            age_days: age,
            size_mb: size,
            verdict: final_verdict,
            reason: final_reason,
            untracked,
        });
    }
    records.sort_by(|a, b| a.name.cmp(&b.name));
    records
}

/// Externe Worktrees (außerhalb `.worktrees/`), inkl. fehlender/gesperrter.
struct ExternalTree {
    path: PathBuf,
    branch: Option<String>,
    detached_sha: Option<String>,
    locked: bool,
    missing: bool,
}

fn audit_external_trees(repo_root: &Path) -> Vec<ExternalTree> {
    let out = git_in(repo_root, &["worktree", "list", "--porcelain"]);
    if !out.ok() {
        return Vec::new();
    }
    let mut trees = Vec::new();
    // current: (path, branch, head_sha, locked) — detached-Flag wird aus HEAD+Abwesenheit von branch abgeleitet.
    let mut current: Option<(PathBuf, Option<String>, Option<String>, bool)> = None;
    for line in out.stdout.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            if let Some((path, branch, sha, locked)) = current.take() {
                trees.push(ExternalTree { path, branch, detached_sha: sha, locked, missing: false });
            }
            current = Some((PathBuf::from(p), None, None, false));
        } else if let Some(h) = line.strip_prefix("HEAD ") {
            if let Some(c) = current.as_mut() {
                c.2 = Some(h.trim().chars().take(10).collect());
            }
        } else if let Some(b) = line.strip_prefix("branch ") {
            if let Some(c) = current.as_mut() {
                c.1 = Some(b.trim().trim_start_matches("refs/heads/").to_string());
            }
        } else if line == "locked"
            && let Some(c) = current.as_mut() {
                c.3 = true;
            }
    }
    if let Some((path, branch, sha, locked)) = current {
        trees.push(ExternalTree { path, branch, detached_sha: sha, locked, missing: false });
    }
    // HEAD-Sha nur als "detached" anzeigen, wenn kein Branch gesetzt ist.
    for t in &mut trees {
        if t.branch.is_some() {
            t.detached_sha = None;
        }
    }
    // Haupt-Root + interne .worktrees/ ausschließen.
    let internal_prefix = normcase(&repo_root.join(".worktrees").to_string_lossy());
    let main = normcase(&repo_root.to_string_lossy());
    trees.retain(|t| {
        let p = normcase(&t.path.to_string_lossy());
        p != main && !p.starts_with(&internal_prefix)
    });
    // Missing-Status neu bestimmen (Pfad existiert nicht).
    for t in &mut trees {
        if !t.missing {
            t.missing = !t.path.exists();
        }
    }
    trees
}

/// Lokale Branches klassifizieren (merged → delete, sonst keep mit Grund).
fn audit_branches(repo_root: &Path) -> Vec<BranchRecord> {
    let upstream = match merge_base_ref(repo_root) {
        Some(u) => u,
        None => return Vec::new(), // ohne Remote-Basis keine Merge-Entscheidung
    };
    let list_out = git_in(repo_root, &["branch", "--format=%(refname:short)"]);
    if !list_out.ok() {
        return Vec::new();
    }
    let branches: Vec<String> = list_out.stdout.lines().map(str::to_string).collect();

    // Aktive Branches (in Worktrees gecheckt) schützen.
    let active: std::collections::HashSet<String> = audit_external_trees(repo_root)
        .iter()
        .filter_map(|t| t.branch.clone())
        .chain(std::iter::once({
            let o = git_in(repo_root, &["branch", "--show-current"]);
            if o.ok() && !o.stdout.trim().is_empty() { Some(o.stdout.trim().to_string()) } else { None }
        }).flatten())
        .collect();

    let merged_out = git_in(repo_root, &["branch", "--merged", &upstream, "--format=%(refname:short)"]);
    let merged: std::collections::HashSet<String> = if merged_out.ok() {
        merged_out.stdout.lines().map(str::to_string).collect()
    } else {
        std::collections::HashSet::new()
    };

    let mut records = Vec::new();
    for b in &branches {
        if active.contains(b) || b == "main" || b == "master" {
            records.push(BranchRecord { name: b.clone(), verdict: VERDICT_KEEP, reason: "protected or checked out".into() });
            continue;
        }
        if merged.contains(b) {
            records.push(BranchRecord { name: b.clone(), verdict: "delete", reason: format!("fully merged into {upstream}") });
            continue;
        }
        let ahead_out = git_in(repo_root, &["rev-list", "--count", &format!("{upstream}..{b}")]);
        let ahead = ahead_out.stdout.trim().parse::<u64>().unwrap_or(0);
        if ahead == 0 {
            records.push(BranchRecord { name: b.clone(), verdict: "delete", reason: format!("no commits beyond {upstream}") });
            continue;
        }
        if ahead > 50 {
            records.push(BranchRecord { name: b.clone(), verdict: VERDICT_KEEP, reason: format!("{ahead} commits ahead (stale-base lane)") });
            continue;
        }
        let cherry_out = git_in(repo_root, &["cherry", &upstream, b]);
        if cherry_out.ok() && cherry_out.stdout.lines().all(|l| l.trim_start().starts_with('-')) {
            records.push(BranchRecord { name: b.clone(), verdict: "delete", reason: format!("all commits patch-equivalent to {upstream}") });
        } else {
            records.push(BranchRecord { name: b.clone(), verdict: VERDICT_KEEP, reason: format!("{ahead} unique commit(s) not upstream") });
        }
    }
    records
}

/// Verdict → JSON (für --json).
fn tree_record_json(r: &TreeRecord) -> Value {
    json!({
        "name": r.name,
        "path": r.path.to_string_lossy(),
        "branch": r.branch,
        "age_days": (r.age_days * 10.0).round() / 10.0,
        "size_mb": r.size_mb,
        "verdict": r.verdict,
        "reason": r.reason,
    })
}

/// `worktree list` — Tabelle oder JSON.
fn print_tree_table(records: &[TreeRecord], externals: &[ExternalTree]) {
    if records.is_empty() && externals.is_empty() {
        println!("No worktrees found.");
        return;
    }
    for r in records {
        let size = match r.size_mb { Some(mb) => format!("{mb} MB"), None => "?".into() };
        let branch = r.branch.as_deref().unwrap_or("(detached)").to_string();
        println!(
            "{:<24} {:>8}  {:<10} {:<32} {}: {}",
            r.name.bold(),
            format!("{}d", (r.age_days * 10.0).round() / 10.0),
            size,
            branch.dimmed(),
            r.verdict.yellow(),
            r.reason
        );
    }
    for t in externals {
        let state = if t.missing { "missing".red().to_string() } else if t.locked { "locked".yellow().to_string() } else { String::new() };
        let refinfo = match (&t.branch, &t.detached_sha) {
            (Some(b), _) => b.clone(),
            (_, Some(sha)) => format!("detached@{sha}"),
            _ => "(unknown)".into(),
        };
        println!(
            "{:<24} {:>8}  {:<10} {:<32} external{state}",
            t.path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| t.path.display().to_string()).bold(),
            "-".dimmed(),
            "-".dimmed(),
            refinfo.dimmed()
        );
    }
}

/// Archiv-Verzeichnis (Fork: `HERMES_HOME/worktree-archive`).
fn archive_root() -> PathBuf {
    hermes_home().join("worktree-archive")
}

/// Untracked-Dateien eines Trees in ein Verzeichnis kopieren (überspringt Symlinks).
fn copy_untracked(tree: &Path, dest: &Path) -> Result<()> {
    std::fs::create_dir_all(dest)?;
    for rel in untracked_files(tree) {
        let src = tree.join(&rel);
        let Ok(meta) = std::fs::symlink_metadata(&src) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if meta.is_dir() {
            copy_dir_recursive(&src, &target)?;
        } else if meta.is_file() {
            std::fs::copy(&src, &target)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dest: &Path) -> Result<()> {
    copy_dir_recursive_inner(src, dest, 0)
}

fn copy_dir_recursive_inner(src: &Path, dest: &Path, depth: usize) -> Result<()> {
    const MAX_DEPTH: usize = 32;
    if depth >= MAX_DEPTH {
        return Ok(());
    }
    std::fs::create_dir_all(dest)?;
    for e in std::fs::read_dir(src)?.flatten() {
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_recursive_inner(&p, &dest.join(e.file_name()), depth + 1)?;
        } else if meta.is_file() {
            std::fs::copy(&p, dest.join(e.file_name()))?;
        }
    }
    Ok(())
}

/// Snapshot eines entfernten Trees: meta.json + head.bundle + untracked/.
fn snapshot_tree(repo_root: &Path, record: &TreeRecord) -> Option<PathBuf> {
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let dir = archive_root().join(format!("{}-{}", record.name, stamp));
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    // HEAD-Bundle (alle erreichbaren Objekte).
    let bundle = dir.join("head.bundle");
    let out = git_in(&record.path, &["bundle", "create", &bundle.to_string_lossy(), "HEAD"]);
    if !out.ok() {
        return None;
    }
    // Untracked-Dateien.
    if !record.untracked.is_empty() && copy_untracked(&record.path, &dir.join("untracked")).is_err() {
        return None;
    }
    let meta = json!({
        "name": record.name,
        "original_path": record.path.to_string_lossy(),
        "branch": record.branch,
        "repo_root": repo_root.to_string_lossy(),
        "created_at": chrono::Utc::now().to_rfc3339(),
    });
    if write_json(&dir.join("meta.json"), &meta).is_err() {
        return None;
    }
    Some(dir)
}

/// `worktree prune` — Trees + Branches (mit Snapshot für Restore).
fn run_prune(
    repo_root: &Path,
    records: &[TreeRecord],
    branches: &[BranchRecord],
    dry_run: bool,
    trees_only: bool,
    branches_only: bool,
) -> Vec<String> {
    let mut actions = Vec::new();
    if !trees_only {
        for r in records.iter().filter(|r| matches!(r.verdict, VERDICT_REAP | VERDICT_REAP_ARCHIVE | VERDICT_REAP_KEEP_BRANCH)) {
            if dry_run {
                actions.push(format!("would remove {} ({})", r.name, r.reason));
                continue;
            }
            // Snapshot vor dem Entfernen (Restore-Fähigkeit).
            let _snapshot = snapshot_tree(repo_root, r);
            git_in(&r.path, &["worktree", "unlock", &r.path.to_string_lossy()]); // Fehler unterdrücken
            let out = git_run(&["-C", &repo_root.to_string_lossy(), "worktree", "remove", "--force", &r.path.to_string_lossy()], None);
            if !out.ok() {
                actions.push(format!("failed to remove {}: {}", r.name, out.err_text()));
                continue;
            }
            let mut msg = format!("removed {}", r.name);
            if r.verdict == VERDICT_REAP_KEEP_BRANCH {
                if let Some(b) = &r.branch {
                    msg.push_str(&format!(" (branch {b} kept — pushed open-PR lane)"));
                }
            } else if let Some(b) = &r.branch
                && b != "main" && b != "master" {
                    git_run(&["-C", &repo_root.to_string_lossy(), "branch", "-D", b], None);
                    msg.push_str(&format!(" + branch {}", b));
                }
            actions.push(msg);
        }
    }
    if !branches_only {
        for br in branches.iter().filter(|b| b.verdict == "delete") {
            if dry_run {
                actions.push(format!("would delete branch {} ({})", br.name, br.reason));
                continue;
            }
            let out = git_run(&["-C", &repo_root.to_string_lossy(), "branch", "-D", &br.name], None);
            if out.ok() {
                actions.push(format!("deleted branch {}", br.name));
            } else {
                actions.push(format!("failed to delete branch {}: {}", br.name, out.err_text()));
            }
        }
    }
    // Stale-Registrierungen aufräumen.
    git_run(&["-C", &repo_root.to_string_lossy(), "worktree", "prune"], None);
    actions
}

/// `worktree restore` — aus dem Fork-Archiv (meta.json + head.bundle).
fn run_restore(name: &str, path_opt: Option<String>, repo_arg: Option<String>) -> Result<()> {
    let root = archive_root();
    if !root.is_dir() {
        bail!("No worktree archives found ({} does not exist).", root.display());
    }
    // Archiv finden: exakter Name im meta.json, sonst Präfix-Match.
    let mut candidates: Vec<(PathBuf, Value)> = Vec::new();
    for entry in std::fs::read_dir(&root)?.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let meta_path = dir.join("meta.json");
        if let Some(meta) = read_json(&meta_path) {
            let meta_name = meta["name"].as_str().unwrap_or("");
            if meta_name == name || entry.file_name().to_string_lossy().starts_with(name) {
                candidates.push((dir, meta));
            }
        }
    }
    if candidates.is_empty() {
        bail!("No archive found for '{name}'.");
    }
    // Neuestes wählen.
    candidates.sort_by(|a, b| {
        a.1["created_at"].as_str().unwrap_or("").cmp(b.1["created_at"].as_str().unwrap_or(""))
    });
    let (archive_dir, meta) = candidates.pop().unwrap();

    let repo_root: PathBuf = if let Some(r) = repo_arg {
        std::fs::canonicalize(PathBuf::from(r)).with_context(|| "repo path not found")?
    } else {
        let p = meta["repo_root"].as_str().map(PathBuf::from).unwrap_or_default();
        if p.exists() {
            p
        } else {
            resolve_repo_root(&None)?
        }
    };

    let target: PathBuf = match path_opt {
        Some(p) => PathBuf::from(p),
        None => meta["original_path"].as_str().map(PathBuf::from).unwrap_or_else(|| repo_root.join(".worktrees").join(name)),
    };

    // HEAD aus dem Bundle holen.
    let out = git_in(&repo_root, &["fetch", &archive_dir.join("head.bundle").to_string_lossy(), "HEAD"]);
    if !out.ok() {
        bail!("Could not fetch archive bundle: {}", out.err_text());
    }
    // Detached Worktree anlegen.
    let t = target.to_string_lossy().to_string();
    let out = git_run(&["-C", &repo_root.to_string_lossy(), "worktree", "add", "--detach", &t, "FETCH_HEAD"], None);
    if !out.ok() {
        bail!("Could not create worktree at {}: {}", target.display(), out.err_text());
    }
    // Branch wiederherstellen (wenn möglich).
    let mut branch_note = String::new();
    if let Some(branch) = meta["branch"].as_str().filter(|b| !b.is_empty()) {
        let exists = git_in(&repo_root, &["show-ref", "--verify", &format!("refs/heads/{branch}")]).ok();
        if !exists && branch != "main" && branch != "master" {
            // Branch neu am HEAD des Targets anlegen.
            let head_out = git_in(&target, &["rev-parse", "HEAD"]);
            if head_out.ok() {
                let sha = head_out.stdout.trim();
                let out2 = git_run(&["-C", &repo_root.to_string_lossy(), "branch", branch, sha], None);
                if out2.ok() {
                    let _ = git_in(&target, &["switch", branch]);
                    branch_note = format!(" (branch {} restored)", branch);
                } else {
                    branch_note = format!(" (detached — create a branch with: git switch -c {branch})");
                }
            }
        } else if exists {
            let _ = git_in(&target, &["switch", "--ignore-other-worktrees", branch]);
            branch_note = format!(" (checked out existing branch {})", branch);
        }
    }
    // Untracked-Dateien zurückkopieren.
    let untracked_dir = archive_dir.join("untracked");
    if untracked_dir.is_dir() {
        let _ = copy_dir_recursive(&untracked_dir, &target);
    }
    println!(
        "{} Restored {} at {}{}",
        "✓".green(),
        name.bold(),
        target.display().to_string().cyan(),
        branch_note.dimmed()
    );
    Ok(())
}

/// `worktree`-Dispatch.
pub fn cmd_worktree(action: WorktreeAction) -> Result<i32> {
    match action {
        WorktreeAction::List { repo, json, older_than } => {
            let root = resolve_repo_root(&repo)?;
            let records = audit_worktrees(&root, older_than);
            let externals = audit_external_trees(&root);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "worktrees": records.iter().map(tree_record_json).collect::<Vec<_>>(),
                        "external": externals.iter().map(|t| json!({
                            "path": t.path.to_string_lossy(),
                            "branch": t.branch,
                            "detached_sha": t.detached_sha,
                            "locked": t.locked,
                            "missing": t.missing,
                        })).collect::<Vec<_>>(),
                    }))?
                );
            } else {
                print_tree_table(&records, &externals);
            }
            Ok(0)
        }
        WorktreeAction::Prune { repo, json, older_than, dry_run, trees_only, branches_only } => {
            if trees_only && branches_only {
                bail!("--trees-only and --branches-only are mutually exclusive.");
            }
            let root = resolve_repo_root(&repo)?;
            let records = audit_worktrees(&root, older_than);
            let branches = audit_branches(&root);
            let actions = run_prune(&root, &records, &branches, dry_run, trees_only, branches_only);
            if json {
                println!("{}", serde_json::to_string_pretty(&json!({ "actions": actions }))?);
            } else if actions.is_empty() {
                println!("Nothing to prune — all worktrees and branches are in use or unmerged.");
            } else {
                for a in &actions {
                    println!("{}", a);
                }
            }
            Ok(0)
        }
        WorktreeAction::Restore { name, path, repo } => {
            run_restore(&name, path, repo)?;
            Ok(0)
        }
    }
}

// ─────────────────────────────── egress (iron-proxy) ────────────────────────

#[derive(Subcommand)]
pub enum EgressAction {
    /// Install the iron-proxy binary + config into HERMES_HOME
    Install {
        /// Overwrite an existing installation without asking
        #[arg(long)]
        force: bool,
    },
    /// One-shot setup: install + Bitwarden tokens (if available) + start
    Setup {
        #[arg(long)]
        tunnel_port: Option<u16>,
        #[arg(long)]
        from_bitwarden: bool,
        #[arg(long)]
        no_bitwarden: bool,
        #[arg(long)]
        rotate_tokens: bool,
        #[arg(long)]
        restart: bool,
    },
    /// Start the egress proxy daemon (foreground)
    Start,
    /// Stop a running egress proxy daemon
    Stop,
    /// Restart the egress proxy daemon
    Restart,
    /// Reload config without dropping connections
    Reload,
    /// Show egress integration status
    Status {
        /// Include token values in the output (masked by default)
        #[arg(long)]
        show_tokens: bool,
    },
    /// Disable the egress integration (clears proxy.* config)
    Disable,
    /// Print the generated proxy.yaml path
    Config,
}

/// `egress` — iron-proxy credential-injection firewall.
///
/// HONEST SEAM (WP-6.2): The Rust fork has no iron-proxy binary/daemon. All
/// lifecycle actions report that fact and exit non-zero; `status` reports the
/// real config state, `disable` really clears the proxy.* keys.
pub fn cmd_egress(db: &StateDb, action: EgressAction) -> Result<i32> {
    match action {
        EgressAction::Status { show_tokens } => {
            let enabled = db.get_config("proxy.enabled").ok().flatten();
            let on = matches!(enabled.as_deref(), Some(v) if v == "true" || v == "1");
            println!("Egress (iron-proxy) status:");
            println!("  integration : {}", if on { "enabled".green() } else { "disabled".dimmed() });
            println!("  binary      : not installed (not available in the Rust fork)");
            println!("  daemon      : stopped");
            let mappings = db.get_config("proxy.mappings").ok().flatten();
            if show_tokens && mappings.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
                println!("  mappings    : {}", mappings.unwrap());
            } else {
                println!("  mappings    : none configured");
            }
            println!(
                "{}",
                "note: iron-proxy is not available in the Rust fork (WP-6.2 seam) — \
                 lifecycle commands are no-ops with honest status."
                    .dimmed()
            );
            Ok(0)
        }
        EgressAction::Disable => {
            let mut removed = 0usize;
            for key in ["proxy.enabled", "proxy.mappings", "proxy.tunnel_port", "proxy.tokens"] {
                if db.get_config(key).ok().flatten().is_some() {
                    db.set_config(key, "")?;
                    removed += 1;
                }
            }
            if removed > 0 {
                println!("{} egress integration disabled ({} config key(s) cleared).", "✓".green(), removed);
            } else {
                println!("egress is already disabled.");
            }
            Ok(0)
        }
        EgressAction::Config => {
            let path = hermes_home().join("iron-proxy").join("proxy.yaml");
            eprintln!(
                "✗ proxy.yaml has not been generated — iron-proxy is not available in the Rust fork (WP-6.2 seam). \
                 Expected location: {}",
                path.display()
            );
            Ok(1)
        }
        EgressAction::Install { force: _ } => {
            eprintln!("✗ iron-proxy is not available in the Rust fork (WP-6.2 seam): no binary to install.");
            Ok(1)
        }
        EgressAction::Setup { .. } => {
            eprintln!("✗ iron-proxy is not available in the Rust fork (WP-6.2 seam): setup requires the proxy daemon.");
            Ok(1)
        }
        EgressAction::Start | EgressAction::Stop | EgressAction::Restart | EgressAction::Reload => {
            eprintln!("✗ iron-proxy is not available in the Rust fork (WP-6.2 seam): no daemon to control.");
            Ok(1)
        }
    }
}

// ─────────────────────────────── pause / resume (ESTOP) ──────────────────────

/// `pause` — globaler Not-Aus (ESTOP): Kanban-Dispatch + Cron-Jobs werden übersprungen.
pub fn cmd_pause(db: &StateDb, reason: Option<String>) -> Result<()> {
    let already = estop_state(db).is_some();
    set_estop(db, reason)?;
    let detail = estop_state(db)
        .map(|(_, r)| if r.is_empty() { String::new() } else { format!(" — reason: {r}") })
        .unwrap_or_default();
    println!(
        "{} {}{}",
        "⏸".yellow(),
        if already { "Still paused" } else { "Hermes paused" },
        detail
    );
    println!("    state key: pause.active (StateDb)");
    println!(
        "    Cron dispatch, kanban dispatch, and new gateway turns are on hold. \
         In-flight work keeps running."
    );
    println!("    Run `hermes resume` to lift the pause.");
    Ok(())
}

/// `resume` — Pause aufheben.
pub fn cmd_resume(db: &StateDb) -> Result<()> {
    let was = clear_estop(db)?;
    if was {
        println!("{} Hermes resumed — dispatch picks up on the next tick.", "▶".green());
    } else {
        println!("Hermes is not paused (no active pause).");
    }
    Ok(())
}

// ─────────────────────────────── webhook (subscriptions) ─────────────────────

#[derive(Subcommand)]
pub enum WebhookAction {
    /// Subscribe a named route to agent prompts (POST /api/webhooks/<name>)
    Subscribe {
        /// Route name: [a-z0-9_-]
        name: String,
        /// Prompt the agent runs when the webhook fires
        prompt: String,
        /// Human description shown in `webhook list`
        #[arg(long)]
        description: Option<String>,
        /// Comma-separated event filter (e.g. "push,pull_request"); empty = all events
        #[arg(long)]
        events: Option<String>,
        /// Comma-separated skills to load for the run
        #[arg(long)]
        skills: Option<String>,
        /// Also deliver the result to a chat
        #[arg(long)]
        deliver: bool,
        /// Chat id for --deliver
        #[arg(long)]
        deliver_chat_id: Option<i64>,
        /// Explicit secret (default: generated)
        #[arg(long)]
        secret: Option<String>,
    },
    /// List webhook subscriptions
    List,
    /// Remove a subscription by name
    Remove { name: String },
    /// Send a signed test event to a subscription's route
    Test {
        name: String,
        /// JSON payload (default: minimal GitHub push event)
        #[arg(long)]
        payload: Option<String>,
    },
}

const WEBHOOK_SUBS_KEY: &str = "webhook_subscriptions";
const WEBHOOK_ROUTES_KEY: &str = "webhook_routes";

fn load_webhook_subs(db: &StateDb) -> Vec<Value> {
    db.get_config(WEBHOOK_SUBS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

fn save_webhook_subs(db: &StateDb, subs: &[Value]) -> Result<()> {
    db.set_config(WEBHOOK_SUBS_KEY, &serde_json::to_string(subs)?)?;
    // Gateway-Ingress-Spiegel (Name → Secret), damit /api/webhooks/{route} validiert.
    let mut routes = serde_json::Map::new();
    for s in subs {
        if let (Some(name), Some(secret)) = (s["name"].as_str(), s["secret"].as_str()) {
            routes.insert(name.to_string(), json!({ "secret": secret }));
        }
    }
    db.set_config(WEBHOOK_ROUTES_KEY, &serde_json::to_string(&Value::Object(routes))?)?;
    Ok(())
}

/// Gateway-Port (config `gateway.port`, Default 8808).
fn gateway_port(db: &StateDb) -> u16 {
    db.get_config("gateway.port")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(8808)
}

/// `webhook`-Dispatch.
pub async fn cmd_webhook(db: &StateDb, action: WebhookAction) -> Result<i32> {
    match action {
        WebhookAction::Subscribe { name, prompt, description, events, skills, deliver, deliver_chat_id, secret } => {
            let name = name.trim().to_lowercase();
            if !name.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
                || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
            {
                bail!("invalid webhook name '{name}' (expected [a-z0-9_-], starting alphanumeric)");
            }
            let mut subs = load_webhook_subs(db);
            if subs.iter().any(|s| s["name"].as_str() == Some(name.as_str())) {
                bail!("Subscription '{}' already exists.", name);
            }
            // Secret: explizit, sonst neu generiert (64 hex chars — url-safe).
            let secret = match secret {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => format!(
                    "{}{}",
                    uuid::Uuid::new_v4().simple(),
                    uuid::Uuid::new_v4().simple()
                ),
            };
            let events: Vec<String> = events
                .map(|e| e.split(',').map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            let skills: Option<Vec<String>> = skills.map(|s| {
                s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>()
            });
            subs.push(json!({
                "name": name,
                "prompt": prompt,
                "description": description,
                "events": events,
                "skills": skills,
                "deliver": deliver,
                "deliver_chat_id": deliver_chat_id,
                "secret": secret,
            }));
            save_webhook_subs(db, &subs)?;
            let url = format!("http://127.0.0.1:{}/api/webhooks/{}", gateway_port(db), name);
            println!("{} Subscribed webhook '{}'", "✓".green(), name.bold());
            println!("  URL:     {}", url.cyan());
            if !events.is_empty() {
                println!("  events:  {}", events.join(", ").dimmed());
            }
            Ok(0)
        }
        WebhookAction::List => {
            let subs = load_webhook_subs(db);
            if subs.is_empty() {
                println!("No webhook subscriptions.");
                return Ok(0);
            }
            for s in &subs {
                let name = s["name"].as_str().unwrap_or("?");
                println!("◆ {}", name.bold());
                if let Some(d) = s["description"].as_str()
                    && !d.is_empty() {
                        println!("    {}", d.dimmed());
                    }
                println!(
                    "    URL:     http://127.0.0.1:{}/api/webhooks/{}",
                    gateway_port(db),
                    name
                );
                let events = s["events"].as_array().map(|a| {
                    a.iter()
                        .filter_map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                });
                if let Some(e) = events.filter(|e| !e.is_empty()) {
                    println!("    events:  {}", e);
                }
                if s["deliver"].as_bool().unwrap_or(false) { println!(
                    "    deliver: chat #{}",
                    s["deliver_chat_id"].as_i64().unwrap_or(0)
                ) }
            }
            Ok(0)
        }
        WebhookAction::Remove { name } => {
            let mut subs = load_webhook_subs(db);
            let before = subs.len();
            subs.retain(|s| s["name"].as_str() != Some(name.trim()));
            if subs.len() == before {
                bail!("No subscription named '{}'.", name.trim());
            }
            save_webhook_subs(db, &subs)?;
            println!("{} Removed webhook '{}'", "✓".green(), name.trim().bold());
            Ok(0)
        }
        WebhookAction::Test { name, payload } => {
            let subs = load_webhook_subs(db);
            let sub = subs
                .iter()
                .find(|s| s["name"].as_str() == Some(name.trim()))
                .ok_or_else(|| anyhow!("No subscription named '{}'.", name.trim()))?;
            let secret = sub["secret"].as_str().unwrap_or("");
            let payload: String = match payload {
                Some(p) => p,
                None => json!({
                    "ref": "refs/heads/main",
                    "after": uuid::Uuid::new_v4().simple().to_string(),
                    "repository": { "full_name": "hermes/test" },
                })
                .to_string(),
            };
            let url = format!("http://127.0.0.1:{}/api/webhooks/{}", gateway_port(db), name.trim());
            let client = reqwest::Client::new();
            let resp = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("X-GitHub-Event", "test")
                .header(
                    "X-Hub-Signature-256",
                    format!("sha256={}", hermes_gateway::webhooks::hex_hmac_sha256(secret, payload.as_bytes())),
                )
                .body(payload)
                .send()
                .await;
            match resp {
                Ok(r) => {
                    let status = r.status();
                    let body = r.text().await.unwrap_or_default();
                    if status.is_success() {
                        println!("{} test event accepted by gateway (HTTP {})", "✓".green(), status.as_u16());
                        if !body.trim().is_empty() {
                            println!("{}", body.trim().dimmed());
                        }
                        Ok(0)
                    } else {
                        eprintln!("✗ gateway rejected the test event (HTTP {}): {}", status.as_u16(), body.trim());
                        Ok(1)
                    }
                }
                Err(e) => {
                    eprintln!(
                        "✗ could not reach the gateway at {} — is it running? ({})",
                        url, e
                    );
                    Ok(1)
                }
            }
        }
    }
}

// ─────────────────────────────── peer (bot-to-bot DMs) ──────────────────────

#[derive(Subcommand)]
pub enum PeerAction {
    /// Register a peer bot (name + gateway URL, optional key/note)
    Add {
        name: String,
        url: String,
        /// API key for the peer's gateway (stored in .env as HERMES_PEER_<NAME>_KEY)
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// List registered peers
    List,
    /// Remove a registered peer (and its stored key)
    Remove { name: String },
    /// Send a synchronous DM to a peer bot (POST /api/chat)
    Dm {
        /// Target: <peer> or <peer>/<profile>
        target: String,
        message: Vec<String>,
        /// Raw JSON body override instead of {"session_id","prompt"}
        #[arg(long)]
        json: bool,
    },
    /// Start an async run on a peer (Runs-API)
    Run {
        target: String,
        prompt: Vec<String>,
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Show status of a peer run
    Status { run_id: String },
    /// Stop a peer run
    Stop { run_id: String },
}

const PEERS_KEY: &str = "bot_peers";

fn load_peers(db: &StateDb) -> serde_json::Map<String, Value> {
    db.get_config(PEERS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save_peers(db: &StateDb, peers: &serde_json::Map<String, Value>) -> Result<()> {
    db.set_config(PEERS_KEY, &serde_json::to_string(&Value::Object(peers.clone()))?)?;
    Ok(())
}

/// Peer-Name validieren (upstream: ^[a-z0-9][a-z0-9_-]{0,63}$).
fn validate_peer_name(name: &str) -> Result<()> {
    let ok = !name.is_empty() && name.len() <= 64
        && name.chars().next().map(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).unwrap_or(false)
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !ok {
        bail!("invalid peer name '{name}' (expected [a-z0-9][a-z0-9_-]{{0,63}})");
    }
    Ok(())
}

fn env_key_for(name: &str) -> String {
    format!("HERMES_PEER_{}_KEY", name.to_uppercase().replace('-', "_"))
}

/// .env-Key setzen (upsert).
fn set_env_key(key: &str, value: &str) -> Result<()> {
    let path = hermes_gateway::env_api::env_file_path();
    let mut entries: Vec<(String, String)> = hermes_gateway::env_api::parse_env_file(&path)
        .into_iter()
        .filter_map(|l| match l {
            hermes_gateway::env_api::EnvLine::Var(k, v) => Some((k, v)),
            _ => None,
        })
        .collect();
    if let Some(e) = entries.iter_mut().find(|e| e.0 == key) {
        e.1 = value.to_string();
    } else {
        entries.push((key.to_string(), value.to_string()));
    }
    hermes_gateway::env_api::save_env_file(&path, &entries)?;
    Ok(())
}

fn remove_env_key(key: &str) {
    let path = hermes_gateway::env_api::env_file_path();
    let _ = hermes_gateway::env_api::remove_env_file_key(&path, key);
}

/// Peer-URL auflösen (inkl. optionaler /p/<profile>-Sektion).
fn resolve_peer(db: &StateDb, target: &str) -> Result<(String, String)> {
    let mut parts = target.splitn(2, '/');
    let name = parts.next().unwrap_or("").trim();
    let profile = parts.next().map(str::trim).filter(|s| !s.is_empty());
    let peers = load_peers(db);
    let entry = peers.get(name).ok_or_else(|| anyhow!("unknown peer '{name}' (see `hermes peer list`)"))?;
    let url = entry["url"].as_str().unwrap_or("").trim_end_matches('/').to_string();
    match profile {
        Some(p) => Ok((format!("{url}/p/{p}"), name.to_string())),
        None => Ok((url, name.to_string())),
    }
}

fn peer_key(_db: &StateDb, name: &str) -> Option<String> {
    let path = hermes_gateway::env_api::env_file_path();
    hermes_gateway::env_api::parse_env_file(&path).into_iter().find_map(|l| match l {
        hermes_gateway::env_api::EnvLine::Var(k, v) if k == env_key_for(name) => Some(v),
        _ => None,
    })
}

/// `peer`-Dispatch.
pub async fn cmd_peer(db: &StateDb, action: PeerAction) -> Result<i32> {
    match action {
        PeerAction::Add { name, url, key, note } => {
            let name = name.trim().to_lowercase();
            validate_peer_name(&name)?;
            if !url.starts_with("http://") && !url.starts_with("https://") {
                bail!("peer URL must start with http:// or https://");
            }
            let mut peers = load_peers(db);
            let existed = peers.contains_key(&name);
            peers.insert(
                name.clone(),
                json!({ "url": url.trim_end_matches('/'), "note": note }),
            );
            save_peers(db, &peers)?;
            if let Some(k) = key {
                set_env_key(&env_key_for(&name), k.trim())?;
            }
            println!(
                "{} {} peer '{}' → {}",
                if existed { "updated" } else { "registered" },
                "✓".green(),
                name.bold(),
                url.cyan()
            );
            Ok(0)
        }
        PeerAction::List => {
            let peers = load_peers(db);
            if peers.is_empty() {
                println!("No peers registered.");
                return Ok(0);
            }
            for (name, entry) in &peers {
                let url = entry["url"].as_str().unwrap_or("?");
                let key_state = match peer_key(db, name) {
                    Some(_) => "key set".green().to_string(),
                    None => "no key".yellow().to_string(),
                };
                let note = entry["note"].as_str().map(|n| format!("  {}", n.dimmed())).unwrap_or_default();
                println!("{:<16} {:<40} {}{}", name.bold(), url, key_state, note);
            }
            Ok(0)
        }
        PeerAction::Remove { name } => {
            let mut peers = load_peers(db);
            if peers.remove(&name).is_none() {
                bail!("unknown peer '{}'", name);
            }
            save_peers(db, &peers)?;
            remove_env_key(&env_key_for(&name));
            println!("{} removed peer '{}'", "✓".green(), name.bold());
            Ok(0)
        }
        PeerAction::Dm { target, message, json: raw_json } => {
            let (base, name) = resolve_peer(db, &target)?;
            let key = match peer_key(db, &name) {
                Some(k) if !k.is_empty() => k,
                _ => bail!("no API key set for peer '{}' (use `hermes peer add --key …`)", name),
            };
            let body: String = if raw_json {
                message.join(" ")
            } else {
                json!({ "session_id": "bot_chat", "prompt": message.join(" ") }).to_string()
            };
            let url = format!("{}/api/chat", base);
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(600))
                .build()?;
            let resp = client.post(&url).bearer_auth(key).body(body).send().await;
            match resp {
                Ok(r) => {
                    let status = r.status();
                    let text = r.text().await.unwrap_or_default();
                    if !status.is_success() {
                        eprintln!("✗ peer '{}' returned HTTP {}: {}", name, status.as_u16(), text.trim());
                        return Ok(1);
                    }
                    // Antwort-Text extrahieren (JSON mit response/text-Feld), sonst rohes JSON.
                    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                    match v.get("response").or_else(|| v.get("text")).and_then(|x| x.as_str()) {
                        Some(s) => println!("{}", s),
                        None => println!("{}", text.trim()),
                    }
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("✗ could not reach peer '{}' at {} ({})", name, url, e);
                    Ok(1)
                }
            }
        }
        PeerAction::Run { target, prompt, session_id } => {
            let (base, name) = resolve_peer(db, &target)?;
            let key = peer_key(db, &name);
            let prompt_text = prompt.join(" ");
            if prompt_text.trim().is_empty() {
                bail!("prompt darf nicht leer sein");
            }
            let url = format!("{}/api/runs", base);
            let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30)).build()?;
            let mut req = client.post(&url).json(&json!({
                "prompt": prompt_text,
                "session_id": session_id,
            }));
            if let Some(k) = key.filter(|s| !s.is_empty()) {
                req = req.bearer_auth(k);
            }
            match req.send().await {
                Ok(r) => {
                    let status = r.status();
                    let text = r.text().await.unwrap_or_default();
                    if !status.is_success() {
                        eprintln!("✗ peer '{}' returned HTTP {}: {}", name, status.as_u16(), text.trim());
                        return Ok(1);
                    }
                    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                    if let Some(rid) = v["id"].as_str().or_else(|| v["run"]["id"].as_str()) {
                        // Run->Peer-Zuordnung speichern, damit status/stop nur mit run_id funktionieren.
                        let mut map = db
                            .get_config("peer_runs")
                            .ok()
                            .flatten()
                            .and_then(|raw| serde_json::from_str::<serde_json::Map<String, Value>>(&raw).ok())
                            .unwrap_or_default();
                        map.insert(rid.to_string(), json!({ "base": base, "peer": name }));
                        let _ = db.set_config("peer_runs", &Value::Object(map).to_string());
                        println!("{} Run gestartet auf '{}': {} (Status: {})", "✓".green(), name, rid.bold(), v["status"].as_str().unwrap_or("running"));
                    } else {
                        println!("{}", text.trim());
                    }
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("✗ could not reach peer '{}' at {} ({})", name, url, e);
                    Ok(1)
                }
            }
        }
        PeerAction::Status { ref run_id } | PeerAction::Stop { ref run_id } => {
            let is_stop = matches!(action, PeerAction::Stop { .. });
            let map = db
                .get_config("peer_runs")
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_str::<serde_json::Map<String, Value>>(&raw).ok())
                .unwrap_or_default();
            let (base, key) = if let Some(entry) = map.get(run_id.as_str()) {
                let b = entry["base"].as_str().unwrap_or("").to_string();
                let pname = entry["peer"].as_str().unwrap_or("");
                (b, peer_key(db, pname))
            } else {
                let port = db
                    .get_config("gateway.port")
                    .ok()
                    .flatten()
                    .and_then(|v| v.trim().parse::<u16>().ok())
                    .filter(|p| *p > 0)
                    .unwrap_or(8808);
                (
                    format!("http://127.0.0.1:{port}"),
                    std::env::var("HERMES_GATEWAY_TOKEN").ok().filter(|s| !s.trim().is_empty()),
                )
            };
            let url = if is_stop {
                format!("{}/api/runs/{}/cancel", base.trim_end_matches('/'), run_id)
            } else {
                format!("{}/api/runs/{}", base.trim_end_matches('/'), run_id)
            };
            let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build()?;
            let mut req = if is_stop { client.post(&url) } else { client.get(&url) };
            if let Some(k) = key.filter(|s| !s.is_empty()) {
                req = req.bearer_auth(k);
            }
            match req.send().await {
                Ok(r) => {
                    let status = r.status();
                    let text = r.text().await.unwrap_or_default();
                    if !status.is_success() {
                        eprintln!("✗ HTTP {}: {}", status.as_u16(), text.trim());
                        return Ok(1);
                    }
                    println!("{}", text.trim());
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("✗ Anfrage an {} fehlgeschlagen: {}", url, e);
                    Ok(1)
                }
            }
        }
    }
}

// ─────────────────────────────── portal (Nous Portal) ────────────────────────

#[derive(Subcommand)]
pub enum PortalAction {
    /// Show Portal auth + Tool Gateway routing summary
    Info,
    /// Alias for `portal info`
    #[command(hide = true)]
    Status,
    /// Start the Nous device-code login (requires a running gateway)
    Login,
    /// Open the Nous Portal in your browser
    Open,
    /// Show the Tool Gateway catalog with routing state
    Tools,
}

/// Statische Tool-Gateway-Katalogeinträge (upstream `portal_cli._CATALOG`).
const PORTAL_CATALOG: &[(&str, &str)] = &[
    ("Web search & extract", "Nous-managed"),
    ("Image generation", "FAL"),
    ("Text-to-speech", "OpenAI TTS"),
    ("Browser automation", "Browser Use"),
    ("Cloud terminal", "Modal"),
];

const NOUS_PORTAL_URL: &str = "https://portal.nousresearch.com";

/// Nous-Auth lokal prüfen (Credential-Pool, ohne Netzwerk — wie upstream `get_nous_auth_status_local`).
fn nous_logged_in() -> bool {
    matches!(hermes_auth::load_pool("nous"), Ok(pool) if pool.has_credentials())
}

fn print_tool_gateway(db: &StateDb) {
    let logged = nous_logged_in() || std::env::var("NOUS_API_KEY").is_ok_and(|v| !v.trim().is_empty());
    let configs = db.get_all_configs().unwrap_or_default();
    let has_cfg = |k: &str, env_k: &str| {
        configs.get(k).is_some_and(|v| !v.trim().is_empty())
            || std::env::var(env_k).is_ok_and(|v| !v.trim().is_empty())
    };
    println!("\n  {}", "Tool Gateway".magenta());
    println!("  {}", "──────────────".dimmed());
    for (label, partner) in PORTAL_CATALOG {
        let partner_ready = match *partner {
            "FAL" => has_cfg("FAL_KEY", "FAL_KEY"),
            "OpenAI TTS" => has_cfg("OPENAI_API_KEY", "OPENAI_API_KEY"),
            "Browser Use" => has_cfg("BROWSER_USE_API_KEY", "BROWSER_USE_API_KEY") || has_cfg("BROWSERBASE_API_KEY", "BROWSERBASE_API_KEY"),
            "Modal" => has_cfg("terminal.modal_endpoint", "MODAL_SANDBOX_ENDPOINT"),
            _ => false,
        };
        let state = if partner_ready {
            "configured (direct key)".green().to_string()
        } else if logged {
            "active via Nous Portal".cyan().to_string()
        } else {
            "not configured".dimmed().to_string()
        };
        println!("  {:<24}  partner: {:<14} {}", label, partner.dimmed(), state);
    }
}

/// `portal`-Dispatch.
pub async fn cmd_portal(db: &StateDb, action: PortalAction) -> Result<i32> {
    match action {
        PortalAction::Info | PortalAction::Status => {
            println!("\n  {}", "Nous Portal".magenta());
            println!("  {}", "───────────".dimmed());
            let logged = nous_logged_in();
            println!(
                "  Auth:    {}",
                if logged { "✓ logged in".green() } else { "✗ not logged in".red() }
            );
            println!("  Portal:  {}", NOUS_PORTAL_URL.cyan());
            let provider = db.get_config("model.provider").ok().flatten();
            match provider.as_deref() {
                Some("nous") => println!("  Model:   {} using Nous as inference provider", "✓".green()),
                Some(p) if !p.is_empty() => println!("  Model:   provider = {}", p.dimmed()),
                _ => println!("  Model:   not set (run `hermes portal login` to use Nous)",),
            }
            print_tool_gateway(db);
            Ok(0)
        }
        PortalAction::Open => {
            let url = NOUS_PORTAL_URL;
            println!("{}", url.cyan());
            #[cfg(windows)]
            {
                let ok = std::process::Command::new("cmd")
                    .args(["/c", "start", "", url])
                    .spawn()
                    .map(|mut c| c.wait().map(|s| s.success()).unwrap_or(false))
                    .unwrap_or(false);
                if !ok {
                    eprintln!("✗ Could not launch a browser — open the URL manually.");
                    return Ok(1);
                }
            }
            #[cfg(not(windows))]
            {
                let ok = std::process::Command::new("xdg-open").arg(url).spawn().is_ok();
                if !ok {
                    eprintln!("✗ Could not launch a browser — open the URL manually.");
                    return Ok(1);
                }
            }
            Ok(0)
        }
        PortalAction::Tools => {
            print_tool_gateway(db);
            Ok(0)
        }
        PortalAction::Login => {
            let port = gateway_port(db);
            let base = format!("http://127.0.0.1:{port}", );
            let client = reqwest::Client::new();
            let gw_token = crate::system_cli::resolve_gateway_token(db);
            // Gateway erreichbar?
            let mut probe_req = client.get(format!("{base}/api/status"));
            if let Some(ref tok) = gw_token {
                probe_req = probe_req.bearer_auth(tok);
            }
            let probe = probe_req.send().await;
            if probe.is_err() {
                eprintln!(
                    "✗ gateway is not reachable at {} — start it first (`hermes gateway`) to run the device-code login.",
                    base
                );
                return Ok(1);
            }
            let mut start_req = client.post(format!("{base}/api/providers/oauth/nous/start"));
            if let Some(ref tok) = gw_token {
                start_req = start_req.bearer_auth(tok);
            }
            let resp = start_req.send().await;
            let v: Value = match resp {
                Ok(r) => r.json::<Value>().await.unwrap_or(Value::Null),
                Err(e) => {
                    eprintln!("✗ could not start the device-code flow ({e})");
                    return Ok(1);
                }
            };
            let session_id = v["session_id"].as_str().unwrap_or("");
            if session_id.is_empty() {
                eprintln!("✗ unexpected gateway response: {}", serde_json::to_string(&v).unwrap_or_default());
                return Ok(1);
            }
            println!(
                "Open {} and enter code {}",
                v["verification_url"].as_str().unwrap_or(NOUS_PORTAL_URL).cyan(),
                v["user_code"].as_str().unwrap_or("?").bold()
            );
            // Pollen bis success/failed/expired (max. ~5 min).
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                if std::time::Instant::now() > deadline {
                    eprintln!("✗ login timed out (no confirmation within 5 minutes).");
                    return Ok(1);
                }
                let mut poll_req =
                    client.get(format!("{base}/api/providers/oauth/nous/poll/{session_id}"));
                if let Some(ref tok) = gw_token {
                    poll_req = poll_req.bearer_auth(tok);
                }
                let poll = poll_req.send().await;
                let pv: Value = match poll {
                    Ok(r) => r.json::<Value>().await.unwrap_or(Value::Null),
                    Err(_) => continue, // Gateway kurzzeitig weg → weiterpollen
                };
                match pv["status"].as_str().unwrap_or("pending") {
                    "success" => {
                        db.set_config("model.provider", "nous")?;
                        println!(
                            "{} Nous Portal login complete — model.provider set to 'nous'.",
                            "✓".green()
                        );
                        return Ok(0);
                    }
                    s if s == "failed" || s == "expired" || s == "cancelled" => {
                        eprintln!("✗ device-code flow ended: {}", s);
                        return Ok(1);
                    }
                    _ => {} // pending → weiter
                }
            }
        }
    }
}

// ─────────────────────────────── project (ProjectStore) ─────────────────────

#[derive(Subcommand)]
pub enum ProjectAction {
    /// Create a new project
    Create {
        name: String,
        /// Folder(s) to attach (repeatable; first becomes primary unless --primary is set)
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Explicit primary folder
        #[arg(long)]
        primary: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        icon: Option<String>,
        #[arg(long)]
        color: Option<String>,
        /// Bind a kanban board slug
        #[arg(long)]
        board: Option<String>,
    },
    /// List projects (archived only with --all)
    List {
        #[arg(long)]
        all: bool,
    },
    /// Show project details
    Show { project: String },
    /// Add a folder to a project
    AddFolder {
        project: String,
        path: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        primary: bool,
    },
    /// Remove a folder from a project
    RemoveFolder { project: String, path: String },
    /// Rename a project (slug stays stable)
    Rename { project: String, new_name: String },
    /// Set the primary folder of a project
    SetPrimary { project: String, path: String },
    /// Set (or clear with no argument) the active project
    Use { project: Option<String> },
    /// Archive a project (kept on disk, hidden from list)
    Archive { project: String },
    /// Restore an archived project
    Restore { project: String },
    /// Bind (or unbind with empty slug) a kanban board to a project
    BindBoard { project: String, board_slug: Option<String> },
}

fn open_project_store() -> hermes_tools::ProjectStore {
    let path = state_root().join("projects.json");
    hermes_tools::ProjectStore::open(&path)
}

/// Projekt auflösen oder Fehler.
fn resolve_project(store: &hermes_tools::ProjectStore, ident: &str) -> Result<hermes_tools::Project> {
    store.get(ident).ok_or_else(|| anyhow!("no such project '{ident}'"))
}

/// `project`-Dispatch (wraps hermes-tools ProjectStore — WP-1.2 backend).
pub fn cmd_project(db: &StateDb, action: ProjectAction) -> Result<i32> {
    let _ = db; // State-Root kommt über state_root(); DB nur für Signatur-Parität.
    match action {
        ProjectAction::Create { name, paths, primary, description, icon, color, board } => {
            let mut store = open_project_store();
            let p = store.create_full(
                &name,
                &paths,
                primary,
                description,
                icon,
                color,
                board,
            );
            store.persist()?;
            println!(
                "{} Created project {} ({})",
                "✓".green(),
                p.slug.bold(),
                p.id.dimmed()
            );
            if !p.folders.is_empty() {
                for f in &p.folders {
                    let mark = if f.is_primary { "*" } else { " " };
                    println!("  {mark} {}", f.path);
                }
            }
            Ok(0)
        }
        ProjectAction::List { all } => {
            let store = open_project_store();
            let projects = store.list_all(all);
            if projects.is_empty() {
                println!("No projects.");
                return Ok(0);
            }
            let active_id = store.active_id().map(str::to_string);
            for p in &projects {
                let marker = if Some(&p.id) == active_id.as_ref() { "*" } else { " " };
                let folders = if p.folders.is_empty() {
                    String::new()
                } else {
                    format!(" [{} folder(s)]", p.folders.len())
                };
                let archived = if p.archived { "  (archived)".dimmed().to_string() } else { String::new() };
                println!("{marker} {:<16} {}{}{}", p.slug.bold(), p.name, folders.dimmed(), archived);
            }
            match active_id.as_deref() {
                Some(id) => {
                    let slug = projects.iter().find(|p| p.id == id).map(|p| p.slug.clone()).unwrap_or_else(|| id.to_string());
                    println!("\nactive: {}", slug.green());
                }
                None => println!("\nactive: (none)",),
            }
            Ok(0)
        }
        ProjectAction::Show { project } => {
            let store = open_project_store();
            let p = resolve_project(&store, &project)?;
            println!("{}", p.name.bold());
            println!("  slug:      {}", p.slug);
            println!("  id:        {}", p.id.dimmed());
            if let Some(d) = &p.description {
                println!("  desc:      {}", d);
            }
            if !p.folders.is_empty() {
                println!("  folders:");
                for f in &p.folders {
                    let mark = if f.is_primary { "*" } else { " " };
                    let label = f.label.as_deref().map(|l| format!(" ({l})")).unwrap_or_default();
                    println!("    {mark} {}{}", f.path, label.dimmed());
                }
            }
            if let Some(b) = &p.board_slug {
                println!("  board:     {}", b);
            }
            if p.archived {
                println!("{}", "  archived:  yes".yellow());
            }
            Ok(0)
        }
        ProjectAction::AddFolder { project, path, label, primary } => {
            let mut store = open_project_store();
            let p = resolve_project(&store, &project)?;
            let canon = store.add_folder(&p.id, &path, label, primary).map_err(|e| anyhow!(e))?;
            println!("{} added {} to {}", "✓".green(), canon.cyan(), p.slug.bold());
            Ok(0)
        }
        ProjectAction::RemoveFolder { project, path } => {
            let mut store = open_project_store();
            let p = resolve_project(&store, &project)?;
            match store.remove_folder(&p.id, &path).map_err(|e| anyhow!(e))? {
                true => println!("{} removed {} from {}", "✓".green(), path.cyan(), p.slug.bold()),
                false => bail!("folder '{}' is not part of project '{}'", path, p.slug),
            }
            Ok(0)
        }
        ProjectAction::Rename { project, new_name } => {
            let mut store = open_project_store();
            let p = resolve_project(&store, &project)?;
            store.rename(&p.id, &new_name).map_err(|e| anyhow!(e))?;
            println!("{} renamed {} → {}", "✓".green(), p.slug.bold(), new_name);
            Ok(0)
        }
        ProjectAction::SetPrimary { project, path } => {
            let mut store = open_project_store();
            let p = resolve_project(&store, &project)?;
            match store.set_primary(&p.id, &path).map_err(|e| anyhow!(e))? {
                true => println!("{} primary folder of {} → {}", "✓".green(), p.slug.bold(), path.cyan()),
                false => bail!("folder '{}' is not part of project '{}'", path, p.slug),
            }
            Ok(0)
        }
        ProjectAction::Use { project } => {
            let mut store = open_project_store();
            match &project {
                Some(ident) => {
                    let p = resolve_project(&store, ident)?;
                    store.set_active_checked(Some(&p.id)).map_err(|e| anyhow!(e))?;
                    println!("{} active project → {}", "✓".green(), p.slug.bold());
                }
                None => {
                    store.set_active_checked(None).map_err(|e| anyhow!(e))?;
                    println!("active project cleared.");
                }
            }
            Ok(0)
        }
        ProjectAction::Archive { project } => {
            let mut store = open_project_store();
            let p = resolve_project(&store, &project)?;
            store.set_archived(&p.id, true).map_err(|e| anyhow!(e))?;
            println!("{} archived {}", "✓".green(), p.slug.bold());
            Ok(0)
        }
        ProjectAction::Restore { project } => {
            let mut store = open_project_store();
            let p = resolve_project(&store, &project)?;
            if !p.archived {
                bail!("project '{}' is not archived", p.slug);
            }
            store.set_archived(&p.id, false).map_err(|e| anyhow!(e))?;
            println!("{} restored {}", "✓".green(), p.slug.bold());
            Ok(0)
        }
        ProjectAction::BindBoard { project, board_slug } => {
            let mut store = open_project_store();
            let p = resolve_project(&store, &project)?;
            store.set_board(&p.id, board_slug.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)).map_err(|e| anyhow!(e))?;
            match board_slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(slug) => println!("{} bound board {} to {}", "✓".green(), slug.cyan(), p.slug.bold()),
                None => println!("{} unbound board from {}", "✓".green(), p.slug.bold()),
            }
            Ok(0)
        }
    }
}

// ─────────────────────────────── hooks (shell-script hooks) ──────────────────

#[derive(Subcommand)]
pub enum HooksAction {
    /// List configured shell hooks + consent state
    List,
    /// Approve consent (allowlist entry) for an event and exact command string
    Approve {
        /// Hook event name (e.g. pre_tool_call)
        event: String,
        /// Exact command string to allowlist
        command: String,
    },
    /// Fire a synthetic event through the matching hooks (dry run)
    Test {
        /// Hook event name (e.g. pre_tool_call)
        event: String,
        /// Tool name for tool-scoped events / matcher filtering
        #[arg(long = "for-tool")]
        for_tool: Option<String>,
        /// JSON payload file instead of the synthetic default
        #[arg(long)]
        payload_file: Option<std::path::PathBuf>,
    },
    /// Revoke consent (allowlist entries) for an exact command string
    Revoke { command: String },
    /// Check hook scripts exist and consents are current
    Doctor,
}

/// Valide Hook-Events (upstream `plugins.VALID_HOOKS`).
const VALID_HOOKS: &[&str] = &[
    "pre_tool_call",
    "post_tool_call",
    "transform_terminal_output",
    "transform_tool_result",
    "transform_llm_output",
    "pre_llm_call",
    "post_llm_call",
    "on_stream_start",
    "on_stream_delta",
    "on_stream_end",
    "on_interim_message",
    "pre_verify",
    "pre_api_request",
    "post_api_request",
    "api_request_error",
    "pre_auxiliary_call",
    "post_auxiliary_call",
    "transform_api_error_classification",
    "on_session_start",
    "on_session_end",
    "on_session_finalize",
    "on_session_reset",
    "on_session_delete",
    "on_skill_lifecycle",
    "subagent_start",
    "subagent_stop",
    "pre_gateway_dispatch",
    "post_gateway_admission",
    "agent_loop_stopped",
    "pre_approval_request",
    "post_approval_response",
    "on_human_input_request",
    "on_human_input_resolved",
];

const HOOKS_KEY: &str = "shell_hooks";
const ALLOWLIST_FILE: &str = "shell-hooks-allowlist.json";

/// Default-Hook-Timeout (upstream `DEFAULT_TIMEOUT_SECONDS`).
const DEFAULT_HOOK_TIMEOUT_S: u64 = 60;
const MAX_HOOK_TIMEOUT_S: u64 = 300;

fn load_hooks(db: &StateDb) -> Vec<Value> {
    db.get_config(HOOKS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

fn allowlist_path() -> std::path::PathBuf {
    hermes_home().join(ALLOWLIST_FILE)
}

fn load_allowlist() -> Vec<Value> {
    read_json(&allowlist_path())
        .and_then(|v| v["entries"].as_array().cloned())
        .unwrap_or_default()
}

fn save_allowlist(entries: &[Value]) -> Result<()> {
    write_json(&allowlist_path(), &json!({ "entries": entries }))
}

fn is_allowlisted(event: &str, command: &str) -> bool {
    load_allowlist().iter().any(|e| e["event"].as_str() == Some(event) && e["command"].as_str() == Some(command))
}

/// `hooks`-Dispatch.
///
/// HONEST SEAM (WP-6.2): The Rust fork has no in-process hook EXECUTION engine yet —
/// definitions, consent and doctor are real; `test` runs the shell commands directly
/// with a synthetic payload (same contract as upstream), but live agent turns do not
/// fire hooks yet.
pub fn cmd_hooks(db: &StateDb, action: HooksAction) -> Result<i32> {
    match action {
        HooksAction::List => {
            let hooks = load_hooks(db);
            if hooks.is_empty() {
                println!("No shell hooks configured.");
            } else {
                for h in &hooks {
                    let event = h["event"].as_str().unwrap_or("?");
                    let command = h["command"].as_str().unwrap_or("?");
                    let consent = if is_allowlisted(event, command) {
                        "✓ allowlisted".green().to_string()
                    } else {
                        "✗ not approved".yellow().to_string()
                    };
                    println!("  {:<28} {} {}", event.bold(), command, consent);
                }
            }
            // Outbound-Webhooks (Fork-Backend `webhooks.outbound`) als Kontext.
            if let Some(outbound) = db.get_config("webhooks.outbound").ok().flatten() {
                println!("\n  outbound webhooks: {}", outbound.dimmed());
            }
            Ok(0)
        }
        HooksAction::Approve { event, command } => {
            if !VALID_HOOKS.contains(&event.as_str()) {
                bail!(
                    "unknown hook event '{event}' (expected one of: {})",
                    VALID_HOOKS.join(", ")
                );
            }
            if command.trim().is_empty() {
                bail!("hook command must not be empty");
            }
            let mut entries = load_allowlist();
            let already = entries.iter().any(|e| {
                e["event"].as_str() == Some(event.as_str())
                    && e["command"].as_str() == Some(command.as_str())
            });
            if !already {
                entries.push(json!({
                    "event": event,
                    "command": command,
                    "approved_at": chrono::Utc::now().to_rfc3339(),
                }));
                save_allowlist(&entries)?;
            }
            println!(
                "{} approved hook '{}' for event '{}'",
                "✓".green(),
                command.bold(),
                event.cyan()
            );
            Ok(0)
        }
        HooksAction::Test { event, for_tool, payload_file } => {
            if !VALID_HOOKS.contains(&event.as_str()) {
                bail!(
                    "unknown hook event '{event}' (expected one of: {})",
                    VALID_HOOKS.join(", ")
                );
            }
            let hooks = load_hooks(db);
            let matching: Vec<&Value> = hooks
                .iter()
                .filter(|h| h["event"].as_str() == Some(event.as_str()))
                .filter(|h| {
                    for_tool.as_deref().map(|t| h["matcher"].as_str() == Some(t)).unwrap_or(true)
                })
                .collect();
            if matching.is_empty() {
                println!("No hooks match event '{}' ({}).", event, for_tool.map(|t| format!("for-tool={t}")).unwrap_or_default());
                return Ok(0);
            }
            let payload: String = match payload_file {
                Some(p) => std::fs::read_to_string(&p).with_context(|| format!("could not read {}", p.display()))?,
                None => {
                    let mut v = json!({ "session_id": "hook-test" });
                    if matches!(event.as_str(), "pre_tool_call" | "post_tool_call") {
                        v["tool_name"] = json!(for_tool.unwrap_or_else(|| "terminal".into()));
                    }
                    v.to_string()
                }
            };
            let mut failures = 0usize;
            for h in &matching {
                let command = h["command"].as_str().unwrap_or("");
                if command.is_empty() {
                    continue;
                }
                if !is_allowlisted(&event, command) {
                    eprintln!(
                        "⚠ Übersprungen (nicht allowlisted): {} — erst mit `hermes hooks approve` freigeben.",
                        command
                    );
                    continue;
                }
                let timeout_s = h["timeout"].as_u64().map(|t| t.clamp(1, MAX_HOOK_TIMEOUT_S)).unwrap_or(DEFAULT_HOOK_TIMEOUT_S);
                println!("→ {}", command.bold());
                #[cfg(windows)]
                let mut cmd = std::process::Command::new("cmd");
                #[cfg(not(windows))]
                let mut cmd = std::process::Command::new("sh");
                #[cfg(windows)]
                cmd.args(["/C", command]);
                #[cfg(not(windows))]
                cmd.args(["-c", command]);
                use std::io::Write as _;
                let child = cmd
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn();
                match child {
                    Ok(mut c) => {
                        if let Some(mut si) = c.stdin.take() {
                            let _ = si.write_all(payload.as_bytes());
                        }
                        // Einfaches Timeout via try_wait-Polling.
                        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_s);
                        loop {
                            match c.try_wait() {
                                Ok(Some(status)) => {
                                    if status.success() {
                                        println!("  ✓ ok");
                                    } else {
                                        eprintln!("  ✗ exit code {}", status.code().unwrap_or(-1));
                                        failures += 1;
                                    }
                                    break;
                                }
                                Ok(None) => {
                                    if std::time::Instant::now() > deadline {
                                        let _ = c.kill();
                                        eprintln!("  ✗ timed out after {timeout_s}s");
                                        failures += 1;
                                        break;
                                    }
                                    std::thread::sleep(std::time::Duration::from_millis(50));
                                }
                                Err(e) => {
                                    eprintln!("  ✗ wait failed: {e}");
                                    failures += 1;
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("  ✗ spawn failed: {e}");
                        failures += 1;
                    }
                }
            }
            if failures > 0 {
                println!("\\n{}", format!("{} hook(s) failed.", failures).red());
                Ok(1)
            } else {
                println!("\n✓ all matching hooks ran.");
                Ok(0)
            }
        }
        HooksAction::Revoke { command } => {
            let entries = load_allowlist();
            let before = entries.len();
            let kept: Vec<Value> = entries.into_iter().filter(|e| e["command"].as_str() != Some(command.as_str())).collect();
            if kept.len() == before {
                bail!("no allowlisted hook matches command '{command}'");
            }
            save_allowlist(&kept)?;
            println!(
                "{} revoked {} consent(s) for '{}'",
                "✓".green(),
                before - kept.len(),
                command.bold()
            );
            Ok(0)
        }
        HooksAction::Doctor => {
            let hooks = load_hooks(db);
            if hooks.is_empty() {
                println!("No shell hooks configured — nothing to check.");
                return Ok(0);
            }
            let mut problems = 0usize;
            for h in &hooks {
                let event = h["event"].as_str().unwrap_or("?");
                let command = h["command"].as_str().unwrap_or("");
                if !VALID_HOOKS.contains(&event) {
                    println!("✗ {:<28} unknown event", event);
                    problems += 1;
                    continue;
                }
                // Skript-Existenz: erster Token als Pfad prüfen (wenn absolut/relativ).
                let first = command.split_whitespace().next().unwrap_or("");
                let script_missing = !first.is_empty()
                    && (first.contains('/') || first.contains('\\') || first.ends_with(".sh") || first.ends_with(".py"))
                    && !Path::new(first).exists();
                if script_missing {
                    println!("✗ {:<28} script not found: {}", event, command);
                    problems += 1;
                    continue;
                }
                let consent = is_allowlisted(event, command);
                if consent {
                    println!("✓ {:<28} {} (allowlisted)", event, command.dimmed());
                } else {
                    println!("✗ {:<28} {} — not approved", event, command);
                    problems += 1;
                }
            }
            if problems == 0 {
                println!("\n✓ all hooks look healthy.");
                Ok(0)
            } else {
                println!("\\n{}", format!("{} problem(s) found.", problems).red());
                Ok(1)
            }
        }
    }
}

// ─────────────────────────────── pairing (DM pairing codes) ─────────────────

#[derive(Subcommand)]
pub enum PairingAction {
    /// List pending + approved pairings
    List,
    /// Approve a pending pairing by code
    Approve { platform: String, code: String },
    /// Revoke an approved user
    Revoke { platform: String, user_id: String },
    /// Clear all pending requests (optionally per platform)
    ClearPending { platform: Option<String> },
}

/// `pairing`-Dispatch (wraps hermes-gateway PairingStore — WP-4.4 backend).
pub fn cmd_pairing(action: PairingAction) -> Result<i32> {
    let store = hermes_gateway::pairing::PairingStore::new(hermes_home().join("pairing"));
    match action {
        PairingAction::List => {
            let pending = store.list_pending(None);
            let approved = store.list_approved(None);
            if pending.is_empty() && approved.is_empty() {
                println!("No pairings (pending or approved).");
                return Ok(0);
            }
            if !pending.is_empty() {
                println!("{}", "Pending:".bold());
                for p in &pending {
                    println!(
                        "  {:<12} {:<24} {} ({})",
                        p["platform"].as_str().unwrap_or("?"),
                        p["user_id"].as_str().unwrap_or("?"),
                        p["user_name"].as_str().unwrap_or("").dimmed(),
                        p["code"].as_str().unwrap_or("?").bold()
                    );
                }
            }
            if !approved.is_empty() {
                println!("{}", "Approved:".bold());
                for a in &approved {
                    println!(
                        "  {:<12} {:<24} {}",
                        a["platform"].as_str().unwrap_or("?"),
                        a["user_id"].as_str().unwrap_or("?"),
                        a["user_name"].as_str().unwrap_or("").dimmed()
                    );
                }
            }
            Ok(0)
        }
        PairingAction::Approve { platform, code } => match store.approve_code(&platform, &code) {
            Some(rec) => {
                println!(
                    "{} approved {}@{}",
                    "✓".green(),
                    rec["user_id"].as_str().unwrap_or("?").bold(),
                    platform.dimmed()
                );
                Ok(0)
            }
            None => {
                eprintln!(
                    "Pairing request or code '{code}' not found or expired for platform '{platform}'. \
                     Run `hermes pairing list` to see pending requests."
                );
                Ok(1)
            }
        },
        PairingAction::Revoke { platform, user_id } => {
            if store.revoke(&platform, &user_id) {
                println!("{} revoked {}@{}", "✓".green(), user_id.bold(), platform.dimmed());
                Ok(0)
            } else {
                eprintln!("No approved pairing for {user_id}@{platform}.");
                Ok(1)
            }
        }
        PairingAction::ClearPending { platform } => {
            let n = store.clear_pending(platform.as_deref());
            if n == 0 {
                println!("No pending requests to clear.");
            } else {
                println!("{} cleared {} pending request(s).", "✓".green(), n);
            }
            Ok(0)
        }
    }
}

// ─────────────────────────────── console (safe command console) ──────────────

/// Sammelt Plugin-Verzeichnisse für dynamische Command-Registry-Discovery in der Konsole.
fn console_plugin_dirs(db: &StateDb) -> Vec<PathBuf> {
    let mut dirs = vec![hermes_home().join("plugins")];
    let sel_dir = hermes_plugins::selection::plugins_dir();
    if !dirs.contains(&sel_dir) {
        dirs.push(sel_dir);
    }
    if let Ok(Some(value)) = db.get_config("plugins.roots") {
        for part in value.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
    }
    let repo_plugins = PathBuf::from("plugins");
    if repo_plugins.is_dir() && !dirs.contains(&repo_plugins) {
        dirs.push(repo_plugins);
    }
    dirs
}

/// `console` — dynamisches Kommando- & Agent-REPL (A-15e).
///
/// Kombiniert die dynamische `CommandRegistry` (Builtins, Plugin-Kommandos, Custom-Config),
/// native Rust-Plugin-Kommandos (`disk-cleanup`, `security-guidance`), die portierten CLI-Befehle
/// (mutierende Aktionen verlangen Bestätigung) sowie interaktive Agent-Turns via `ask <prompt>`.
pub async fn cmd_console(
    db: &StateDb,
) -> Result<()> {
    use hermes_agent::command_registry::{CommandRegistry, CommandSource};

    let plugin_dirs = console_plugin_dirs(db);
    let registry = CommandRegistry::for_runtime(Some(db), &plugin_dirs);

    println!("{}", "Hermes console — type `help` for commands, `ask <prompt>` for agent turns, `exit` to quit.".magenta());
    loop {
        print!("hermes> ");
        std::io::stdout().flush()?;
        let mut raw = String::new();
        // Blocking-Read: für ein CLI-REPL akzeptabel (kein Agent-Turn läuft parallel).
        let n = std::io::stdin().read_line(&mut raw)?;
        if n == 0 {
            break; // EOF → sauberes Beenden
        }
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let lower_line = line.to_lowercase();
        match lower_line.as_str() {
            "exit" | "quit" | "/exit" | "/quit" => break,
            "help" | "/help" => {
                let mut builtins: Vec<String> = Vec::new();
                let mut plugins: Vec<String> = Vec::new();
                let mut custom: Vec<String> = Vec::new();
                for spec in registry.console_commands() {
                    let item = format!("{} ({})", spec.name, spec.usage);
                    match &spec.source {
                        CommandSource::Builtin => builtins.push(item),
                        CommandSource::Plugin(_) | CommandSource::Skill(_) => plugins.push(item),
                        CommandSource::CustomConfig => custom.push(item),
                    }
                }
                println!("  cli commands: status, doctor, sessions, config, cron, mcp, skills, tools, memory, pairing, webhook, project, ask <prompt>, help, exit");
                println!("  builtin ({}): {}", builtins.len(), builtins.join(", "));
                if !plugins.is_empty() {
                    println!("  plugin  ({}): {}", plugins.len(), plugins.join(", "));
                }
                if !custom.is_empty() {
                    println!("  custom  ({}): {}", custom.len(), custom.join(", "));
                }
                println!("  (mutating actions ask for confirmation)");
                continue;
            }
            _ => {}
        }
        let mut tokens: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        if tokens.is_empty() {
            continue;
        }
        let raw_root = tokens.remove(0);
        let root = raw_root.trim_start_matches('/').to_ascii_lowercase();

        // Read-only-Prüfung: CLI-Subcommand-Matrix + dynamische CommandRegistry.
        let cli_read_only = matches!(
            (root.as_str(), tokens.first().map(String::as_str)),
            ("status", _) | ("doctor", _) | ("ask", _)
                | ("sessions", Some("list" | "show" | "search"))
                | ("config", Some("get" | "list"))
                | ("cron", Some("list" | "history"))
                | ("mcp", Some("list" | "probe"))
                | ("skills", Some("list"))
                | ("tools", Some("list"))
                | ("memory", Some("show"))
                | ("pairing", Some("list"))
                | ("webhook", Some("list"))
                | ("project", Some("list" | "show"))
                | ("disk-cleanup", Some("status" | "dry-run") | None)
                | ("security-guidance", _)
        );
        let is_cli_group = matches!(
            root.as_str(),
            "sessions" | "config" | "cron" | "mcp" | "skills" | "tools" | "memory" | "pairing" | "webhook" | "project"
        );
        let read_only = if is_cli_group {
            cli_read_only
        } else {
            cli_read_only || registry.get(&root).is_some_and(|c| c.read_only)
        };
        if !read_only {
            print!("Run `hermes {}`? [y/N] ", line);
            std::io::stdout().flush()?;
            let mut ans = String::new();
            std::io::stdin().read_line(&mut ans)?;
            if !matches!(ans.trim().to_lowercase().as_str(), "y" | "yes") {
                println!("aborted.");
                continue;
            }
        }

        // 1. Interaktiver Agent-Turn via `ask <prompt>` / `/ask <prompt>`.
        if root == "ask" {
            let prompt = tokens.join(" ");
            if prompt.trim().is_empty() {
                eprintln!("{}", "usage: ask <prompt>".yellow());
                continue;
            }
            let agent = hermes_agent::AgentLoop::new(std::sync::Arc::new(db.clone()));
            match agent.run_turn("console", &prompt).await {
                Ok(out) => println!("{}", out.response),
                Err(e) => eprintln!("{}", format!("error: {e:#}").red()),
            }
            continue;
        }

        // 2. Native Rust-Plugin-Kommandos (`disk-cleanup`, `security-guidance`).
        let arg_refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        if let Some(output) = CommandRegistry::execute_native_command(&root, &arg_refs, &hermes_home()) {
            println!("{output}");
            continue;
        }

        // 3. Dispatch auf die bestehenden cmd_*-Funktionen (main.rs, pub(crate)).
        let result: Result<()> = match root.as_str() {
            "status" => crate::cmd_status(db).await,
            "doctor" => crate::cmd_doctor(db).await,
            "sessions" => {
                let a = parse_console_sub::<crate::SessionsAction>("sessions", &tokens)?;
                crate::cmd_sessions(db, a)
            }
            "config" => {
                let a = parse_console_sub::<crate::ConfigAction>("config", &tokens)?;
                crate::cmd_config(db, a)
            }
            "cron" => {
                let a = parse_console_sub::<crate::CronAction>("cron", &tokens)?;
                crate::cmd_cron(std::sync::Arc::new(StateDb::open_default()?), a).await
            }
            "mcp" => {
                let a = parse_console_sub::<crate::McpAction>("mcp", &tokens)?;
                crate::cmd_mcp(std::sync::Arc::new(db.clone()), a).await
            }
            "skills" => {
                let a = parse_console_sub::<crate::SkillsAction>("skills", &tokens)?;
                crate::cmd_skills(db, a).await
            }
            "tools" => {
                let a = parse_console_sub::<crate::ToolsAction>("tools", &tokens)?;
                crate::cmd_tools(db, a)
            }
            "memory" => {
                let a = parse_console_sub::<crate::MemoryAction>("memory", &tokens)?;
                crate::cmd_memory(a)
            }
            "pairing" => {
                let a = parse_console_sub::<PairingAction>("pairing", &tokens)?;
                if cmd_pairing(a)? != 0 {
                    anyhow::bail!("command failed");
                }
                Ok(())
            }
            "webhook" => {
                let a = parse_console_sub::<WebhookAction>("webhook", &tokens)?;
                if cmd_webhook(db, a).await? != 0 {
                    anyhow::bail!("command failed");
                }
                Ok(())
            }
            "project" => {
                let a = parse_console_sub::<ProjectAction>("project", &tokens)?;
                if cmd_project(db, a)? != 0 {
                    anyhow::bail!("command failed");
                }
                Ok(())
            }
            other => bail!("unknown console command '{other}' (type `help`)"),
        };
        if let Err(e) = result {
            eprintln!("{}", format!("error: {e:#}").red());
        }
    }
    println!("bye.");
    Ok(())
}

/// Clap-Parsing eines Subcommand-Enums aus Konsolen-Tokens.
/// Nutzt den Command-Baum des Top-Level-`Cli`, um die exakte Subcommand-Definition zu finden.
fn parse_console_sub<T>(name: &str, tokens: &[String]) -> Result<T>
where
    T: clap::FromArgMatches,
{
    let full = crate::Cli::command();
    let sub = full
        .get_subcommands()
        .find(|c| c.get_name() == name)
        .ok_or_else(|| anyhow!("unknown command '{name}'"))?;
    let cloned = sub.clone();
    let matches = cloned.try_get_matches_from(tokens.iter().cloned())?;
    Ok(T::from_arg_matches(&matches)?)
}

// ─────────────────────────────── skin (TUI/chat skins) ───────────────────────

#[derive(Subcommand)]
pub enum SkinAction {
    /// List available skins (built-in + user) and the active one
    List,
    /// Select the active skin (stored in config `display.skin`)
    Use { name: String },
    /// Set a single color of a skin; built-ins are forked into `<name>-custom`
    Set {
        key: String,
        value: String,
        /// Target skin (default: active)
        #[arg(long)]
        skin: Option<String>,
    },
}

/// WP-6.2: Built-in skin palettes (ported verbatim from upstream `skin_engine._BUILTIN_SKINS`).
#[allow(dead_code)] // light_colors/tool_prefix: ported für spätere Skin-Rendering-Parität
pub struct BuiltinSkin { pub name: &'static str, pub description: &'static str, pub colors: &'static [(&'static str, &'static str)], pub light_colors: &'static [(&'static str, &'static str)], pub tool_prefix: &'static str }


pub const SKIN_DEFAULT_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#CD7F32"),
    ("banner_title", "#FFD700"),
    ("banner_accent", "#FFBF00"),
    ("banner_dim", "#B8860B"),
    ("banner_text", "#FFF8DC"),
    ("ui_accent", "#FFBF00"),
    ("ui_label", "#DAA520"),
    ("ui_ok", "#4caf50"),
    ("ui_error", "#ef5350"),
    ("ui_warn", "#ffa726"),
    ("prompt", "#FFF8DC"),
    ("input_rule", "#CD7F32"),
    ("response_border", "#FFD700"),
    ("status_bar_bg", "#1a1a2e"),
    ("status_bar_text", "#C0C0C0"),
    ("status_bar_strong", "#FFD700"),
    ("status_bar_dim", "#8A7A4A"),
    ("status_bar_good", "#8FBC8F"),
    ("status_bar_warn", "#FFD700"),
    ("status_bar_bad", "#FF8C00"),
    ("status_bar_critical", "#FF6B6B"),
    ("session_label", "#DAA520"),
    ("session_border", "#8B8682"),
    ("completion_menu_bg", "#1a1a2e"),
    ("completion_menu_current_bg", "#333355"),
    ("selection_bg", "#3a3a55"),
    ("shell_dollar", "#4dabf7"),
    ("voice_status_bg", "#1a1a2e"),
];

pub const SKIN_DEFAULT_LIGHT: &[(&str, &str)] = &[
    ("banner_title", "#C8961E"),
    ("banner_accent", "#D89B04"),
    ("banner_dim", "#B8860B"),
    ("banner_text", "#5C4718"),
    ("ui_accent", "#D89B04"),
    ("ui_label", "#A97E10"),
    ("ui_ok", "#2E7D32"),
    ("ui_error", "#C62828"),
    ("ui_warn", "#D97706"),
    ("prompt", "#5C4718"),
    ("response_border", "#C8961E"),
    ("session_label", "#A97E10"),
    ("status_bar_text", "#6F6F6F"),
    ("status_bar_strong", "#C8961E"),
    ("status_bar_dim", "#9A8A5A"),
    ("status_bar_good", "#2E7D32"),
    ("status_bar_warn", "#C8961E"),
    ("status_bar_bad", "#C2410C"),
    ("status_bar_critical", "#B91C1C"),
    ("shell_dollar", "#1E6FC0"),
    ("completion_menu_bg", "#F5F5F5"),
    ("completion_menu_current_bg", "#E0D1BF"),
    ("selection_bg", "#D4E4F7"),
    ("status_bar_bg", "#F5F5F5"),
    ("voice_status_bg", "#F5F5F5"),
];

pub const SKIN_ARES_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#A93333"),
    ("banner_title", "#C7A96B"),
    ("banner_accent", "#DD4A3A"),
    ("banner_dim", "#905151"),
    ("banner_text", "#F1E6CF"),
    ("ui_accent", "#DD4A3A"),
    ("ui_label", "#C7A96B"),
    ("ui_ok", "#4caf50"),
    ("ui_error", "#ef5350"),
    ("ui_warn", "#ffa726"),
    ("prompt", "#F1E6CF"),
    ("input_rule", "#A93333"),
    ("response_border", "#C7A96B"),
    ("status_bar_bg", "#2A1212"),
    ("status_bar_text", "#F1E6CF"),
    ("status_bar_strong", "#C7A96B"),
    ("status_bar_dim", "#756054"),
    ("status_bar_good", "#7BC96F"),
    ("status_bar_warn", "#C7A96B"),
    ("status_bar_bad", "#DD4A3A"),
    ("status_bar_critical", "#EF5350"),
    ("session_label", "#C7A96B"),
    ("session_border", "#6E584B"),
    ("completion_menu_bg", "#2A1212"),
    ("completion_menu_current_bg", "#5C221D"),
    ("selection_bg", "#692620"),
    ("shell_dollar", "#DD4A3A"),
    ("voice_status_bg", "#2A1212"),
];

pub const SKIN_ARES_LIGHT: &[(&str, &str)] = &[
];

pub const SKIN_MONO_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#5E5E5E"),
    ("banner_title", "#e6edf3"),
    ("banner_accent", "#aaaaaa"),
    ("banner_dim", "#606060"),
    ("banner_text", "#c9d1d9"),
    ("ui_accent", "#aaaaaa"),
    ("ui_label", "#888888"),
    ("ui_ok", "#888888"),
    ("ui_error", "#cccccc"),
    ("ui_warn", "#999999"),
    ("prompt", "#c9d1d9"),
    ("input_rule", "#606060"),
    ("response_border", "#aaaaaa"),
    ("status_bar_bg", "#1F1F1F"),
    ("status_bar_text", "#C9D1D9"),
    ("status_bar_strong", "#E6EDF3"),
    ("status_bar_dim", "#777777"),
    ("status_bar_good", "#B5B5B5"),
    ("status_bar_warn", "#AAAAAA"),
    ("status_bar_bad", "#D0D0D0"),
    ("status_bar_critical", "#F0F0F0"),
    ("session_label", "#888888"),
    ("session_border", "#5E5E5E"),
    ("completion_menu_bg", "#1F1F1F"),
    ("completion_menu_current_bg", "#464646"),
    ("selection_bg", "#505050"),
    ("shell_dollar", "#aaaaaa"),
    ("voice_status_bg", "#1F1F1F"),
];

pub const SKIN_MONO_LIGHT: &[(&str, &str)] = &[
];

pub const SKIN_SLATE_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#4169e1"),
    ("banner_title", "#7eb8f6"),
    ("banner_accent", "#8EA8FF"),
    ("banner_dim", "#545E6B"),
    ("banner_text", "#c9d1d9"),
    ("ui_accent", "#7eb8f6"),
    ("ui_label", "#8EA8FF"),
    ("ui_ok", "#63D0A6"),
    ("ui_error", "#F7A072"),
    ("ui_warn", "#e6a855"),
    ("prompt", "#c9d1d9"),
    ("input_rule", "#4169e1"),
    ("response_border", "#7eb8f6"),
    ("status_bar_bg", "#151C2F"),
    ("status_bar_text", "#C9D1D9"),
    ("status_bar_strong", "#7EB8F6"),
    ("status_bar_dim", "#5D6672"),
    ("status_bar_good", "#63D0A6"),
    ("status_bar_warn", "#E6A855"),
    ("status_bar_bad", "#F7A072"),
    ("status_bar_critical", "#FF7A7A"),
    ("session_label", "#7eb8f6"),
    ("session_border", "#545E6B"),
    ("completion_menu_bg", "#151C2F"),
    ("completion_menu_current_bg", "#324867"),
    ("selection_bg", "#3A5375"),
    ("shell_dollar", "#7eb8f6"),
    ("voice_status_bg", "#151C2F"),
];

pub const SKIN_SLATE_LIGHT: &[(&str, &str)] = &[
];

pub const SKIN_DAYLIGHT_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#2563EB"),
    ("banner_title", "#0F172A"),
    ("banner_accent", "#1D4ED8"),
    ("banner_dim", "#475569"),
    ("banner_text", "#111827"),
    ("ui_accent", "#2563EB"),
    ("ui_label", "#0F766E"),
    ("ui_ok", "#15803D"),
    ("ui_error", "#B91C1C"),
    ("ui_warn", "#B45309"),
    ("prompt", "#111827"),
    ("input_rule", "#6E94BE"),
    ("response_border", "#2563EB"),
    ("status_bar_bg", "#E5EDF8"),
    ("status_bar_text", "#111827"),
    ("status_bar_strong", "#2563EB"),
    ("status_bar_dim", "#838890"),
    ("status_bar_good", "#15803D"),
    ("status_bar_warn", "#B45309"),
    ("status_bar_bad", "#B45309"),
    ("status_bar_critical", "#B91C1C"),
    ("session_label", "#1D4ED8"),
    ("session_border", "#64748B"),
    ("completion_menu_bg", "#F8FAFC"),
    ("completion_menu_current_bg", "#DBEAFE"),
    ("completion_menu_meta_bg", "#EEF2FF"),
    ("completion_menu_meta_current_bg", "#BFDBFE"),
    ("selection_bg", "#D3E0FB"),
    ("shell_dollar", "#2563EB"),
    ("voice_status_bg", "#E5EDF8"),
];

pub const SKIN_DAYLIGHT_LIGHT: &[(&str, &str)] = &[
];

pub const SKIN_WARM_LIGHTMODE_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#8B6914"),
    ("banner_title", "#5C3D11"),
    ("banner_accent", "#8B4513"),
    ("banner_dim", "#8B7355"),
    ("banner_text", "#2C1810"),
    ("ui_accent", "#8B4513"),
    ("ui_label", "#5C3D11"),
    ("ui_ok", "#2E7D32"),
    ("ui_error", "#C62828"),
    ("ui_warn", "#E65100"),
    ("prompt", "#2C1810"),
    ("input_rule", "#8B6914"),
    ("response_border", "#8B6914"),
    ("status_bar_bg", "#F5F0E8"),
    ("status_bar_text", "#2C1810"),
    ("status_bar_strong", "#8B4513"),
    ("status_bar_dim", "#8A8F98"),
    ("status_bar_good", "#2E7D32"),
    ("status_bar_warn", "#E65100"),
    ("status_bar_bad", "#DA4D00"),
    ("status_bar_critical", "#C62828"),
    ("session_label", "#5C3D11"),
    ("session_border", "#A0845C"),
    ("completion_menu_bg", "#F5EFE0"),
    ("completion_menu_current_bg", "#E8DCC8"),
    ("completion_menu_meta_bg", "#F0E8D8"),
    ("completion_menu_meta_current_bg", "#DFCFB0"),
    ("selection_bg", "#E8DAD0"),
    ("shell_dollar", "#8B4513"),
    ("voice_status_bg", "#F5F0E8"),
];

pub const SKIN_WARM_LIGHTMODE_LIGHT: &[(&str, &str)] = &[
];

pub const SKIN_POSEIDON_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#2A6FB9"),
    ("banner_title", "#A9DFFF"),
    ("banner_accent", "#5DB8F5"),
    ("banner_dim", "#44638F"),
    ("banner_text", "#EAF7FF"),
    ("ui_accent", "#5DB8F5"),
    ("ui_label", "#A9DFFF"),
    ("ui_ok", "#4caf50"),
    ("ui_error", "#ef5350"),
    ("ui_warn", "#ffa726"),
    ("prompt", "#EAF7FF"),
    ("input_rule", "#2A6FB9"),
    ("response_border", "#5DB8F5"),
    ("status_bar_bg", "#0F2440"),
    ("status_bar_text", "#EAF7FF"),
    ("status_bar_strong", "#A9DFFF"),
    ("status_bar_dim", "#52708A"),
    ("status_bar_good", "#6ED7B0"),
    ("status_bar_warn", "#5DB8F5"),
    ("status_bar_bad", "#3576BC"),
    ("status_bar_critical", "#D94F4F"),
    ("session_label", "#A9DFFF"),
    ("session_border", "#496884"),
    ("completion_menu_bg", "#0F2440"),
    ("completion_menu_current_bg", "#254D73"),
    ("selection_bg", "#2A587F"),
    ("shell_dollar", "#5DB8F5"),
    ("voice_status_bg", "#0F2440"),
];

pub const SKIN_POSEIDON_LIGHT: &[(&str, &str)] = &[
];

pub const SKIN_SISYPHUS_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#B7B7B7"),
    ("banner_title", "#F5F5F5"),
    ("banner_accent", "#E7E7E7"),
    ("banner_dim", "#5C5C5C"),
    ("banner_text", "#D3D3D3"),
    ("ui_accent", "#E7E7E7"),
    ("ui_label", "#D3D3D3"),
    ("ui_ok", "#919191"),
    ("ui_error", "#E7E7E7"),
    ("ui_warn", "#B7B7B7"),
    ("prompt", "#F5F5F5"),
    ("input_rule", "#656565"),
    ("response_border", "#B7B7B7"),
    ("status_bar_bg", "#202020"),
    ("status_bar_text", "#D3D3D3"),
    ("status_bar_strong", "#F5F5F5"),
    ("status_bar_dim", "#6D6D6D"),
    ("status_bar_good", "#B7B7B7"),
    ("status_bar_warn", "#D3D3D3"),
    ("status_bar_bad", "#E7E7E7"),
    ("status_bar_critical", "#F5F5F5"),
    ("session_label", "#919191"),
    ("session_border", "#656565"),
    ("completion_menu_bg", "#202020"),
    ("completion_menu_current_bg", "#585858"),
    ("selection_bg", "#666666"),
    ("shell_dollar", "#E7E7E7"),
    ("voice_status_bg", "#202020"),
];

pub const SKIN_SISYPHUS_LIGHT: &[(&str, &str)] = &[
];

pub const SKIN_CHARIZARD_COLORS: &[(&str, &str)] = &[
    ("banner_border", "#C75B1D"),
    ("banner_title", "#FFD39A"),
    ("banner_accent", "#F29C38"),
    ("banner_dim", "#C58A45"),
    ("banner_text", "#FFF0D4"),
    ("ui_accent", "#F29C38"),
    ("ui_label", "#FFD39A"),
    ("ui_ok", "#4caf50"),
    ("ui_error", "#ef5350"),
    ("ui_warn", "#ffa726"),
    ("prompt", "#FFF0D4"),
    ("input_rule", "#C75B1D"),
    ("response_border", "#F29C38"),
    ("status_bar_bg", "#2B160E"),
    ("status_bar_text", "#FFF0D4"),
    ("status_bar_strong", "#FFD39A"),
    ("status_bar_dim", "#826144"),
    ("status_bar_good", "#6BCB77"),
    ("status_bar_warn", "#F29C38"),
    ("status_bar_bad", "#E2832B"),
    ("status_bar_critical", "#EF5350"),
    ("session_label", "#FFD39A"),
    ("session_border", "#7B593A"),
    ("completion_menu_bg", "#0B0503"),
    ("completion_menu_current_bg", "#4A1B07"),
    ("completion_menu_meta_bg", "#120806"),
    ("completion_menu_meta_current_bg", "#5A260D"),
    ("selection_bg", "#5A260D"),
    ("shell_dollar", "#F29C38"),
    ("voice_status_bg", "#2B160E"),
];

pub const SKIN_CHARIZARD_LIGHT: &[(&str, &str)] = &[
];

pub const BUILTIN_SKINS: &[BuiltinSkin] = &[    BuiltinSkin { name: "default", description: "Classic Hermes — gold and kawaii", colors: SKIN_DEFAULT_COLORS, light_colors: SKIN_DEFAULT_LIGHT, tool_prefix: "┊" },
    BuiltinSkin { name: "ares", description: "War-god theme — crimson and bronze", colors: SKIN_ARES_COLORS, light_colors: SKIN_ARES_LIGHT, tool_prefix: "╎" },
    BuiltinSkin { name: "mono", description: "Monochrome — clean grayscale", colors: SKIN_MONO_COLORS, light_colors: SKIN_MONO_LIGHT, tool_prefix: "┊" },
    BuiltinSkin { name: "slate", description: "Cool blue — developer-focused", colors: SKIN_SLATE_COLORS, light_colors: SKIN_SLATE_LIGHT, tool_prefix: "┊" },
    BuiltinSkin { name: "daylight", description: "Light theme for bright terminals with dark text and cool blue accents", colors: SKIN_DAYLIGHT_COLORS, light_colors: SKIN_DAYLIGHT_LIGHT, tool_prefix: "│" },
    BuiltinSkin { name: "warm-lightmode", description: "Warm light mode — dark brown/gold text for light terminal backgrounds", colors: SKIN_WARM_LIGHTMODE_COLORS, light_colors: SKIN_WARM_LIGHTMODE_LIGHT, tool_prefix: "┊" },
    BuiltinSkin { name: "poseidon", description: "Ocean-god theme — deep blue and seafoam", colors: SKIN_POSEIDON_COLORS, light_colors: SKIN_POSEIDON_LIGHT, tool_prefix: "│" },
    BuiltinSkin { name: "sisyphus", description: "Sisyphean theme — austere grayscale with persistence", colors: SKIN_SISYPHUS_COLORS, light_colors: SKIN_SISYPHUS_LIGHT, tool_prefix: "│" },
    BuiltinSkin { name: "charizard", description: "Volcanic theme — burnt orange and ember", colors: SKIN_CHARIZARD_COLORS, light_colors: SKIN_CHARIZARD_LIGHT, tool_prefix: "│" },
];

/// User-Skin-Verzeichnis.
fn user_skins_dir() -> PathBuf {
    hermes_home().join("skins")
}

/// Minimaler YAML-Leser für Skin-Dateien (Top-Level `key: value` + `colors:`-Block).
fn parse_user_skin(path: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(path).ok()?;
    let mut name = String::new();
    let mut description = String::new();
    let mut colors: BTreeMap<String, String> = BTreeMap::new();
    let mut in_colors = false;
    for line in raw.lines() {
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        let t = line.trim();
        if !indented {
            in_colors = false;
            if let Some((k, v)) = t.split_once(':') {
                match k.trim() {
                    "name" => name = v.trim().to_string(),
                    "description" => description = v.trim().trim_matches('"').to_string(),
                    "colors" => in_colors = true,
                    _ => {}
                }
            }
        } else if in_colors
            && let Some((k, v)) = t.split_once(':') {
                colors.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
            }
    }
    if name.is_empty() {
        name = path.file_stem()?.to_str()?.to_string();
    }
    Some(json!({
        "name": name,
        "description": description,
        "colors": colors.iter().map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>(),
    }))
}

fn write_user_skin(name: &str, spec: &Value) -> Result<()> {
    let dir = user_skins_dir();
    std::fs::create_dir_all(&dir)?;
    let mut out = String::new();
    out.push_str(&format!("name: {}\n", name));
    if let Some(d) = spec["description"].as_str() {
        out.push_str(&format!("description: \"{d}\"\n"));
    }
    out.push_str("colors:\n");
    if let Some(arr) = spec["colors"].as_array() {
        for c in arr {
            if let (Some(k), Some(v)) = (c[0].as_str(), c[1].as_str()) {
                out.push_str(&format!("  {k}: \"{v}\"\n"));
            }
        }
    }
    std::fs::write(dir.join(format!("{name}.yaml")), out)?;
    Ok(())
}

/// Alle bekannten Skins: (name, description, source, colors).
type SkinRecord = (String, String, &'static str, Vec<(String, String)>);
fn all_skins() -> Vec<SkinRecord> {
    let mut out = Vec::new();
    for s in BUILTIN_SKINS {
        out.push((s.name.to_string(), s.description.to_string(), "builtin", s.colors.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()));
    }
    if let Ok(rd) = std::fs::read_dir(user_skins_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if (p.extension().and_then(|x| x.to_str()) == Some("yaml") || p.extension().and_then(|x| x.to_str()) == Some("yml"))
                && let Some(v) = parse_user_skin(&p) {
                    out.push((
                        v["name"].as_str().unwrap_or("").to_string(),
                        v["description"].as_str().unwrap_or("").to_string(),
                        "user",
                        v["colors"].as_array().map(|a| a.iter().filter_map(|c| Some((c[0].as_str()?.to_string(), c[1].as_str()?.to_string()))).collect()).unwrap_or_default(),
                    ));
                }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn active_skin_name(db: &StateDb) -> String {
    db.get_config("display.skin").ok().flatten().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "default".into())
}

/// `skin`-Dispatch.
pub fn cmd_skin(db: &StateDb, action: SkinAction) -> Result<i32> {
    match action {
        SkinAction::List => {
            let active = active_skin_name(db);
            println!("{}", "Available skins:".bold());
            for (name, desc, source, _) in all_skins() {
                let marker = if name == active { "*" } else { " " };
                println!("{marker} {:<16} {:<8} {}", name.bold(), format!("[{source}]").dimmed(), desc.dimmed());
            }
            println!(
                "\nactive: {}  ({})",
                active.green(),
                "the Rust TUI currently renders with its built-in theme — skin selection is stored but not yet applied (WP-6.2 seam)"
                    .dimmed()
            );
            Ok(0)
        }
        SkinAction::Use { name } => {
            let known = all_skins().iter().any(|s| s.0 == name);
            if !known {
                bail!("unknown skin '{name}' (see `hermes skin list`)");
            }
            db.set_config("display.skin", &name)?;
            println!(
                "{} active skin → {}  ({})",
                "✓".green(),
                name.bold(),
                "stored in config — the Rust TUI applies its built-in theme until skin rendering is ported (WP-6.2 seam)"
                    .dimmed()
            );
            Ok(0)
        }
        SkinAction::Set { key, value, skin } => {
            if !value.starts_with('#') || !value[1..].chars().all(|c| c.is_ascii_hexdigit()) || !(3..=7).contains(&value.len()) {
                bail!("invalid color '{value}' (expected #RGB or #RRGGBB)");
            }
            let target = skin.unwrap_or_else(|| active_skin_name(db));
            // Palette des Ziels laden (builtin oder user).
            let spec = all_skins().into_iter().find(|s| s.0 == target);
            let mut colors: BTreeMap<String, String> = match &spec {
                Some((_, _, source, cols)) => {
                    if *source == "user" {
                        // User-Skin neu parsen (frische Farben).
                        parse_user_skin(&user_skins_dir().join(format!("{target}.yaml")))
                            .and_then(|v| v["colors"].as_array().cloned())
                            .map(|a| a.iter().filter_map(|c| Some((c[0].as_str()?.to_string(), c[1].as_str()?.to_string()))).collect())
                            .unwrap_or_default()
                    } else {
                        cols.iter().cloned().collect()
                    }
                }
                None => bail!("unknown skin '{target}' (see `hermes skin list`)"),
            };
            colors.insert(key.clone(), value.clone());
            // Builtin → Fork in `<name>-custom` (upstream-Verhalten: volle Palette behalten).
            let final_name = match &spec {
                Some((_, _, "builtin", _)) => format!("{target}-custom"),
                _ => target.clone(),
            };
            let desc = spec.as_ref().map(|s| s.1.clone()).unwrap_or_default();
            write_user_skin(
                &final_name,
                &json!({
                    "name": final_name,
                    "description": if desc.is_empty() { format!("custom fork of {target}") } else { desc },
                    "colors": colors.iter().map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>(),
                }),
            )?;
            db.set_config("display.skin", &final_name)?;
            println!(
                "{} set {} = {} on skin {}",
                "✓".green(),
                key.bold(),
                value.cyan(),
                final_name.bold()
            );
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_test_skips_unapproved_command_and_runs_allowlisted() {
        let _lock = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let _guard = crate::test_env::EnvGuard::set_isolated(tmp.path());

        let unapproved_marker = tmp.path().join("unapproved.flag");
        let approved_marker = tmp.path().join("approved.flag");
        let bad_cmd = format!("echo bad > {}", unapproved_marker.display());
        let good_cmd = format!("echo good > {}", approved_marker.display());

        let db = StateDb::open_in_memory().unwrap();
        db.set_config(
            HOOKS_KEY,
            &json!([
                { "event": "pre_tool_call", "command": bad_cmd },
                { "event": "pre_tool_call", "command": good_cmd }
            ])
            .to_string(),
        )
        .unwrap();

        save_allowlist(&[json!({ "event": "pre_tool_call", "command": good_cmd })]).unwrap();

        let code = cmd_hooks(
            &db,
            HooksAction::Test {
                event: "pre_tool_call".into(),
                for_tool: None,
                payload_file: None,
            },
        )
        .unwrap();
        assert_eq!(code, 0);
        assert!(
            !unapproved_marker.exists(),
            "non-allowlisted hook command must never execute"
        );
        assert!(
            approved_marker.exists(),
            "allowlisted hook command must execute cleanly"
        );

        // M-5: `hermes hooks approve` writes shell-hooks-allowlist.json end-to-end and rejects invalid events
        assert!(
            cmd_hooks(
                &db,
                HooksAction::Approve {
                    event: "not_a_valid_event".into(),
                    command: "echo hi".into(),
                }
            )
            .is_err()
        );
        assert!(
            cmd_hooks(
                &db,
                HooksAction::Approve {
                    event: "pre_tool_call".into(),
                    command: "   ".into(),
                }
            )
            .is_err()
        );
        assert_eq!(
            cmd_hooks(
                &db,
                HooksAction::Approve {
                    event: "pre_tool_call".into(),
                    command: bad_cmd.clone(),
                }
            )
            .unwrap(),
            0
        );
        assert!(is_allowlisted("pre_tool_call", &bad_cmd));
        // Idempotent duplicate approve does not duplicate entries
        assert_eq!(
            cmd_hooks(
                &db,
                HooksAction::Approve {
                    event: "pre_tool_call".into(),
                    command: bad_cmd.clone(),
                }
            )
            .unwrap(),
            0
        );
        assert_eq!(
            load_allowlist()
                .iter()
                .filter(|e| e["command"].as_str() == Some(bad_cmd.as_str()))
                .count(),
            1
        );
        assert_eq!(
            cmd_hooks(
                &db,
                HooksAction::Revoke {
                    command: bad_cmd.clone(),
                }
            )
            .unwrap(),
            0
        );
        assert!(!is_allowlisted("pre_tool_call", &bad_cmd));
    }

    #[test]
    fn skin_set_validates_hex_colors_and_creates_custom_fork() {
        let _lock = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let _guard = crate::test_env::EnvGuard::set_isolated(tmp.path());

        let db = StateDb::open_in_memory().unwrap();
        assert!(
            cmd_skin(
                &db,
                SkinAction::Set {
                    key: "accent".into(),
                    value: "not-hex".into(),
                    skin: None,
                }
            )
            .is_err()
        );
        assert_eq!(
            cmd_skin(
                &db,
                SkinAction::Set {
                    key: "accent".into(),
                    value: "#38bdf8".into(),
                    skin: Some("default".into()),
                }
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.get_config("display.skin").unwrap().as_deref(),
            Some("default-custom")
        );
    }
}
