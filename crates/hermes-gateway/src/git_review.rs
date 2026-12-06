//! Git-Review-Suite — Port von Upstream `hermes_cli/web_routers/git.py` + `web_git.py`.
//!
//! Die Desktop-Coding-Rail und das Review-Pane laufen lokal in Electron; ein Remote-Gateway
//! spiegelt sie hier, damit auf dem korrekten Dateisystem operiert wird. Shell-Out an das
//! System-`git` (und `gh` für PRs). Reads degradieren bei Nicht-Repos zu null/leer;
//! Mutations werfen → 400 mit Detail.
//!
//! Parity-Anmerkungen:
//! - gh-auth-Probe wird 5 min gecacht (`refresh=true` umgeht); Upstreams geteilter
//!   In-Flight-Probe-Task ist vereinfacht auf einen globalen Lock ("nur ein `gh` läuft").
//! - `safe.directory`-Re-Injection aus der User-Global-Config (Upstream) wird nicht
//!   portiert — interne Git-Calls laufen hier immer als Repo-Besitzer.
//! - `record_worktree_repo` schreibt `<HERMES_HOME>/worktrees.json` (best-effort, nie panic).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::AppState;

const GIT_TIMEOUT_SECS: u64 = 30;
const GH_TIMEOUT_SECS: u64 = 30;
const GH_AUTH_TTL: Duration = Duration::from_secs(300);
/// How much of a failed gh command's stderr rides into the surfaced error.
const GH_ERR_TAIL_CHARS: usize = 400;
const UNTRACKED_LINE_MAX_BYTES: u64 = 1024 * 1024;
const UNTRACKED_SCAN_CAP: usize = 500;
const COMMIT_CONTEXT_DIFF_MAX_CHARS: usize = 120_000;
const COMMIT_CONTEXT_UNTRACKED_MAX: usize = 80;
const TRUNK_BRANCHES: [&str; 2] = ["main", "master"];
const PR_QUERY_BRANCH_CHUNK: usize = 50;
const PR_QUERY_BRANCH_CAP: usize = 300;
const PR_NODE_FIELDS: &str = "number state isDraft isCrossRepository title url headRefName";

// ─────────────── Subprocess layer (port of `_subprocess_compat`) ───────────────

fn devnull() -> &'static str {
    if cfg!(windows) {
        "NUL"
    } else {
        "/dev/null"
    }
}

/// Environment for internal git invocations that must never prompt (port of
/// `noninteractive_git_env`): config injection dropped, global/system blanked,
/// pagers/editors/hooks/fsmonitor/credential sinks disabled, ssh pinned to BatchMode.
pub fn git_env() -> HashMap<String, String> {
    let mut env: HashMap<String, String> = std::env::vars().collect();
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("GCM_INTERACTIVE".into(), "Never".into());
    // Drop caller-supplied config injection; the GIT_CONFIG_COUNT block is rebuilt below.
    env.retain(|k, _| k != "GIT_CONFIG_PARAMETERS" && !k.starts_with("GIT_CONFIG_"));
    let nul = devnull().to_string();
    env.insert("GIT_CONFIG_GLOBAL".into(), nul.clone());
    env.insert("GIT_CONFIG_SYSTEM".into(), nul);
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert("GIT_PAGER".into(), "cat".into());
    env.insert("PAGER".into(), "cat".into());
    env.insert("GIT_EDITOR".into(), "true".into());

    let overrides: Vec<(&str, String)> = vec![
        ("credential.helper", String::new()),
        ("core.askPass", String::new()),
        ("core.fsmonitor", "false".into()),
        ("core.untrackedCache", "false".into()),
        ("core.hooksPath", devnull().to_string()),
        ("core.pager", "cat".into()),
        ("core.editor", "true".into()),
        ("sequence.editor", "true".into()),
        ("diff.external", String::new()),
        // ssh bypasses stdin=DEVNULL and opens /dev/tty directly — BatchMode makes it fail
        // instead of prompting; a working ssh-agent still succeeds.
        ("core.sshCommand", "ssh -o BatchMode=yes".into()),
    ];
    env.insert("GIT_CONFIG_COUNT".into(), overrides.len().to_string());
    for (i, (k, v)) in overrides.iter().enumerate() {
        env.insert(format!("GIT_CONFIG_KEY_{i}"), (*k).to_string());
        env.insert(format!("GIT_CONFIG_VALUE_{i}"), v.clone());
    }
    env
}

const DIFF_RENDERING: [&str; 4] = ["diff", "show", "log", "blame"];
/// Options that consume the following token, so it is never mistaken for the subcommand.
const VALUE_OPTS: [&str; 6] = ["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"];

/// `--no-ext-diff --no-textconv` right after a diff-rendering subcommand (port of
/// `harden_git_argv`) — closes the attacker-named attribute-driver class env cannot reach.
fn harden_git_argv(args: &[String]) -> Vec<String> {
    let out = args.to_vec();
    let mut i = 0;
    while i < out.len() {
        let tok = &out[i];
        if VALUE_OPTS.contains(&tok.as_str()) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        if DIFF_RENDERING.contains(&tok.as_str()) {
            let mut res: Vec<String> = out[..=i].to_vec();
            res.push("--no-ext-diff".into());
            res.push("--no-textconv".into());
            res.extend_from_slice(&out[i + 1..]);
            return res;
        }
        return out; // first non-option token is a non-diff subcommand
    }
    out
}

pub struct ProcOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Non-interactive subprocess (stdin nulled) with a wall-clock timeout.
/// `None` when the process could not run at all or timed out (upstream: TimeoutExpired → None).
fn run_cmd(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<String, String>,
    timeout_secs: u64,
) -> Option<ProcOutput> {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().ok()?;
    let mut out_pipe = child.stdout.take()?;
    let mut err_pipe = child.stderr.take()?;
    let out_h = std::thread::spawn(move || {
        use std::io::Read;
        let mut s = String::new();
        let _ = out_pipe.read_to_string(&mut s);
        s
    });
    let err_h = std::thread::spawn(move || {
        use std::io::Read;
        let mut s = String::new();
        let _ = err_pipe.read_to_string(&mut s);
        s
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(_) => return None,
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let stdout = out_h.join().unwrap_or_default();
    let stderr = err_h.join().unwrap_or_default();
    Some(ProcOutput {
        code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

/// `(returncode, stdout, stderr)` of `git` in `cwd`; never fails on non-zero exit.
pub fn git(cwd: &Path, args: &[&str]) -> ProcOutput {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match run_cmd("git", &harden_git_argv(&argv), cwd, &git_env(), GIT_TIMEOUT_SECS) {
        Some(p) => p,
        None => ProcOutput {
            code: 1,
            stdout: String::new(),
            stderr: "git invocation failed".into(),
        },
    }
}

/// stdout of a git command, or "" on any failure.
fn git_out(cwd: &Path, args: &[&str]) -> String {
    let p = git(cwd, args);
    if p.code == 0 {
        p.stdout
    } else {
        String::new()
    }
}

/// Stripped stdout of a single-value git query ("" on failure).
fn git_line(cwd: &Path, args: &[&str]) -> String {
    git_out(cwd, args).trim().to_string()
}

/// Run a git mutation, failing with stderr on non-zero exit.
fn git_ok(cwd: &Path, args: &[&str]) -> Result<(), String> {
    let p = git(cwd, args);
    if p.code != 0 {
        Err(p.stderr.trim().to_string())
    } else {
        Ok(())
    }
}

fn is_dir(cwd: &Path) -> bool {
    cwd.is_dir()
}

/// `git status --porcelain=v2 [-z]` with extra args.
fn status_z(cwd: &Path, extra: &[&str]) -> (i32, String) {
    let mut args: Vec<&str> = vec!["status", "--porcelain=v2"];
    args.extend_from_slice(extra);
    args.push("-z");
    let p = git(cwd, &args);
    (p.code, p.stdout)
}

fn origin_head(cwd: &Path) -> String {
    git_line(
        cwd,
        &["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"],
    )
}

fn origin_head_abbrev(cwd: &Path) -> String {
    git_line(cwd, &["rev-parse", "--abbrev-ref", "origin/HEAD"])
}

fn ref_exists(cwd: &Path, ref_name: &str) -> bool {
    git(cwd, &["rev-parse", "--verify", "--quiet", ref_name]).code == 0
}

// ─────────────── Shared helpers (port of `web_git.py`) ───────────────

/// `old => new` (and `dir/{old => new}/f`) → the NEW path, so a row addresses the real file.
fn resolve_rename_path(raw: &str) -> String {
    let path = raw.trim();
    if !path.contains(" => ") {
        return path.to_string();
    }
    if let Some((head, rest)) = path.split_once('{')
        && let Some((inner, suffix)) = rest.split_once('}')
        && let Some((_, to)) = inner.split_once(" => ")
    {
        return format!("{head}{to}{suffix}").replace("//", "/");
    }
    path.split(" => ").last().unwrap_or(path).trim().to_string()
}

/// `git diff --numstat` → {path: (added, removed)}; binary files (`-`) → 0.
fn numstat(cwd: &Path, args: &[&str]) -> HashMap<String, (i64, i64)> {
    let mut counts = HashMap::new();
    let mut full: Vec<&str> = vec!["diff", "--numstat"];
    full.extend_from_slice(args);
    for line in git_out(cwd, &full).lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 3 {
            let parse = |p: &str| -> i64 {
                if p == "-" {
                    0
                } else {
                    p.parse().unwrap_or(0)
                }
            };
            counts.insert(resolve_rename_path(parts[2]), (parse(parts[0]), parse(parts[1])));
        }
    }
    counts
}

/// Line count of an untracked file (+N for new files in the review tree). Binary/oversized → 0.
fn untracked_insertions(cwd: &Path, rel: &str) -> i64 {
    let target = cwd.join(rel);
    if !target.is_file() {
        return 0;
    }
    let Ok(meta) = target.metadata() else {
        return 0;
    };
    if meta.len() > UNTRACKED_LINE_MAX_BYTES {
        return 0;
    }
    let Ok(data) = std::fs::read(&target) else {
        return 0;
    };
    if data.contains(&0u8) {
        return 0;
    }
    let lines = data.iter().filter(|&&b| b == b'\n').count() as i64;
    if !data.is_empty() && !data.ends_with(b"\n") {
        lines + 1
    } else {
        lines
    }
}

/// Merge-base with the remote default branch for "all branch changes".
fn branch_base(cwd: &Path) -> Option<String> {
    let head = origin_head_abbrev(cwd);
    let mut candidates: Vec<String> = vec![];
    if !head.is_empty() {
        candidates.push(head);
    }
    for b in ["origin/main", "origin/master", "main", "master"] {
        candidates.push(b.to_string());
    }
    for ref_name in &candidates {
        let mb = git_line(cwd, &["merge-base", "HEAD", ref_name]);
        if !mb.is_empty() {
            return Some(mb);
        }
    }
    None
}

/// The repo's trunk name ("main"/"master"/…), preferring origin/HEAD.
fn default_branch_name(cwd: &Path) -> Option<String> {
    let head = origin_head_abbrev(cwd);
    if !head.is_empty() && head != "origin/HEAD" {
        return Some(head.rsplit('/').next().unwrap_or(&head).to_string());
    }
    for ref_name in [
        "refs/heads/main",
        "refs/heads/master",
        "refs/remotes/origin/main",
        "refs/remotes/origin/master",
    ] {
        if ref_exists(cwd, ref_name) {
            return Some(ref_name.rsplit('/').next().unwrap_or_default().to_string());
        }
    }
    None
}

// ── porcelain v2 status parsing ───────────────

/// (tag, xy, path) per changed file from porcelain-v2 `-z` output, skipping branch headers and
/// rename/copy origin-path records.
fn walk_entries(raw: &str) -> Vec<(String, String, String)> {
    let mut out = vec![];
    let records: Vec<&str> = raw.split('\0').collect();
    let mut i = 0;
    while i < records.len() {
        let rec = records[i];
        let tag = rec.chars().next().unwrap_or_default().to_string();
        match tag.as_str() {
            "?" => {
            let name = rec.split_once(' ').map(|(_, n)| n).unwrap_or("");
            out.push(("?".into(), "??".into(), name.to_string()));
        },
            "u" => {
                let parts: Vec<&str> = rec.splitn(11, ' ').collect();
                if parts.len() >= 11 {
                    out.push(("u".into(), parts[1].to_string(), parts.last().unwrap().to_string()));
                }
            }
            "1" | "2" => {
                let maxsplit = if tag == "1" { 9 } else { 10 }; // python split(" ", 8|9) → 9|10 parts
                let parts: Vec<&str> = rec.splitn(maxsplit, ' ').collect();
                let path = resolve_rename_path(parts.last().unwrap_or(&""));
                if tag == "2" {
                    i += 1; // rename/copy: the origin path is the next NUL record — skip it
                }
                out.push((tag.clone(), parts.get(1).copied().unwrap_or_default().to_string(), path));
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// A tracked entry whose index (staged) code is set.
fn entry_staged(tag: &str, xy: &str) -> bool {
    matches!(tag, "1" | "2") && !matches!(xy.chars().next(), Some('.' | '?'))
}

fn classify(tag: &str, xy: &str, path: String) -> Value {
    let y = xy.chars().nth(1).unwrap_or('.');
    json!({
        "path": path,
        "staged": entry_staged(tag, xy),
        "unstaged": tag == "?" || (matches!(tag, "1" | "2") && !matches!(y, '.' | '?')),
        "untracked": tag == "?",
        "conflicted": tag == "u",
    })
}

fn status_letter(tag: &str, xy: &str) -> String {
    if matches!(tag, "?" | "u") {
        return tag.to_uppercase();
    }
    let mut code = xy.chars().next().unwrap_or('.');
    if code == '.' && xy.len() > 1 {
        code = xy.chars().nth(1).unwrap_or('.');
    }
    (if code == '.' { 'M' } else { code }).to_string().to_uppercase()
}

// ─────────────── Coding rail ───────────────

/// Compact working-tree status for the coding rail. `None` on a non-repo.
pub fn repo_status(cwd: &Path) -> Option<Value> {
    if !is_dir(cwd) {
        return None;
    }
    let (code, raw) = status_z(cwd, &["--branch"]);
    if code != 0 {
        return None;
    }

    let mut branch: Option<String> = None;
    let mut detached = false;
    let (mut ahead, mut behind) = (0i64, 0i64);
    for rec in raw.split('\0') {
        if let Some(head) = rec.strip_prefix("# branch.head ") {
            detached = head == "(detached)";
            branch = if detached { None } else { Some(head.to_string()) };
        } else if let Some(ab) = rec.strip_prefix("# branch.ab ") {
            for tok in ab.split_whitespace().skip(2) {
                if let Some(n) = tok.strip_prefix('+') {
                    ahead = n.parse().unwrap_or(0);
                } else if let Some(n) = tok.strip_prefix('-') {
                    behind = n.parse().unwrap_or(0);
                }
            }
        }
    }

    let files: Vec<Value> = walk_entries(&raw)
        .into_iter()
        .map(|(t, xy, path)| classify(&t, &xy, path))
        .collect();
    // +/- vs HEAD, then fold in untracked insertions (`git diff HEAD` ignores them, so a
    // new-file-only turn would read +0); bounded scan.
    let counts = numstat(cwd, &["HEAD"]);
    let mut added: i64 = counts.values().map(|(a, _)| *a).sum();
    for f in files.iter().take(UNTRACKED_SCAN_CAP) {
        if f["untracked"].as_bool() == Some(true) {
            added += untracked_insertions(cwd, f["path"].as_str().unwrap_or(""));
        }
    }
    let removed: i64 = counts.values().map(|(_, r)| *r).sum();
    let count_flag = |flag: &str| files.iter().filter(|f| f[flag].as_bool() == Some(true)).count();

    Some(json!({
        "branch": branch,
        "defaultBranch": default_branch_name(cwd),
        "detached": detached,
        "ahead": ahead,
        "behind": behind,
        "staged": count_flag("staged"),
        "unstaged": count_flag("unstaged"),
        "untracked": count_flag("untracked"),
        "conflicted": count_flag("conflicted"),
        "changed": files.len(),
        "added": added,
        "removed": removed,
        "files": files.iter().take(200).cloned().collect::<Vec<_>>(),
    }))
}

// ─────────────── Review pane ───────────────

/// Sorted rows; untracked rows with no counts get their insertion count filled in.
fn review_result(cwd: &Path, files: &mut Vec<Value>, base: Option<String>) -> Value {
    files.sort_by(|a, b| a["path"].as_str().unwrap_or("").cmp(b["path"].as_str().unwrap_or("")));
    for file in files.iter_mut() {
        if file["status"] == "?" && file["added"] == 0 && file["removed"] == 0 {
            file["added"] = json!(untracked_insertions(cwd, file["path"].as_str().unwrap_or("")));
        }
    }
    json!({ "files": files, "base": base })
}

/// Reject option-injection refs (leading `-`) or control/NUL characters.
fn is_safe_git_ref(r: &str) -> bool {
    let t = r.trim();
    !t.is_empty()
        && !t.starts_with('-')
        && !t.contains('\0')
        && !t.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Changed files for a scope. Mirrors the Electron reviewList shapes.
pub fn review_list(cwd: &Path, scope: &str, base_ref: Option<&str>) -> Value {
    if !is_dir(cwd) {
        return json!({ "files": [], "base": null });
    }
    if matches!(scope, "branch" | "lastTurn") {
        let base = if scope == "branch" {
            branch_base(cwd)
        } else {
            base_ref.filter(|r| is_safe_git_ref(r)).map(str::to_string)
        };
        let Some(base) = base.filter(|b| is_safe_git_ref(b)) else {
            return json!({ "files": [], "base": null });
        };
        let rng = if scope == "branch" { format!("{base}...HEAD") } else { base.clone() };
        let mut files: Vec<Value> = numstat(cwd, &[rng.as_str()])
            .into_iter()
            .map(|(path, (a, r))| json!({ "path": path, "added": a, "removed": r, "status": "M", "staged": false }))
            .collect();
        if scope == "lastTurn" {
            let seen: std::collections::HashSet<String> = files.iter().filter_map(|f| f["path"].as_str()).map(str::to_string).collect();
            for (tag, _xy, path) in walk_entries(&status_z(cwd, &[]).1) {
                if tag == "?" && !seen.contains(&path) {
                    files.push(json!({ "path": path, "added": 0, "removed": 0, "status": "?", "staged": false }));
                }
            }
        }
        return review_result(cwd, &mut files, Some(base));
    }

    let (code, raw) = status_z(cwd, &[]);
    if code != 0 {
        return json!({ "files": [], "base": null });
    }
    let staged = numstat(cwd, &["--cached"]);
    let unstaged = numstat(cwd, &[]);
    let mut files: Vec<Value> = vec![];
    for (tag, xy, path) in walk_entries(&raw) {
        let (sa, sr) = staged.get(&path).copied().unwrap_or((0, 0));
        let (ua, ur) = unstaged.get(&path).copied().unwrap_or((0, 0));
        files.push(json!({
            "path": path,
            "added": sa + ua,
            "removed": sr + ur,
            "status": status_letter(&tag, &xy),
            "staged": entry_staged(&tag, &xy),
        }));
    }
    review_result(cwd, &mut files, None)
}

/// Synthesized all-add diff for an untracked file (`--no-index` exits non-zero by design).
fn all_add_diff(cwd: &Path, file_path: &str) -> String {
    let rel = Path::new(file_path);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::Prefix(_)))
    {
        return String::new();
    }
    let joined = cwd.join(rel);
    let (Ok(canon_cwd), Ok(canon_file)) = (cwd.canonicalize(), joined.canonicalize()) else {
        return String::new();
    };
    if !canon_file.starts_with(&canon_cwd) || !canon_file.is_file() {
        return String::new();
    }
    let guard = hermes_tools::GuardrailConfig::from_configs(&HashMap::new());
    if guard.path_blocked(&canon_file.to_string_lossy()) {
        return String::new();
    }
    git(cwd, &["diff", "--no-index", "--", devnull(), file_path]).stdout
}

/// Non-strict path resolution (upstream `Path.resolve()` without strict=True).
fn resolve_non_strict(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// Literal Git pathspecs still expand directories, including deleted ones.
fn single_file_diff(cwd: &Path, args: &[&str], file_path: &str) -> Result<String, String> {
    let literal = format!(":(literal){file_path}");
    let mut na: Vec<String> = vec!["diff".into()];
    for a in args {
        na.push(a.to_string());
    }
    na.extend(["--no-renames".to_string(), "--name-only".to_string(), "-z".to_string(), "--".to_string(), literal.clone()]);
    let ns: Vec<&str> = na.iter().map(|s| s.as_str()).collect();
    let names = git_out(cwd, &ns);
    if names.is_empty() {
        return Ok(String::new());
    }
    let root = PathBuf::from(git_line(cwd, &["rev-parse", "--show-toplevel"]));
    let target = resolve_non_strict(&cwd.join(file_path));
    for name in names.split('\0').filter(|n| !n.is_empty()) {
        if resolve_non_strict(&root.join(name)) != target {
            return Err("Expected a single file, not a directory".into());
        }
    }
    let mut da: Vec<String> = vec!["diff".into()];
    for a in args {
        da.push(a.to_string());
    }
    da.extend(["--no-renames".to_string(), "--".to_string(), literal]);
    let ds: Vec<&str> = da.iter().map(|s| s.as_str()).collect();
    Ok(git_out(cwd, &ds))
}

pub fn review_diff(cwd: &Path, file_path: &str, scope: &str, base_ref: Option<&str>, staged: bool) -> String {
    if !is_dir(cwd) {
        return String::new();
    }
    match scope {
        "branch" => {
            let Some(base) = branch_base(cwd) else {
                return String::new();
            };
            let rng = format!("{base}...HEAD");
            single_file_diff(cwd, &[rng.as_str()], file_path).unwrap_or_default()
        }
        "lastTurn" => match base_ref.filter(|s| is_safe_git_ref(s)) {
            Some(ref_name) => single_file_diff(cwd, &[ref_name], file_path).unwrap_or_default(),
            None => String::new(),
        },
        _ if staged => single_file_diff(cwd, &["--cached"], file_path).unwrap_or_default(),
        _ => {
            let worktree = single_file_diff(cwd, &[], file_path).unwrap_or_default();
            if !worktree.trim().is_empty() {
                worktree
            } else {
                all_add_diff(cwd, file_path)
            }
        }
    }
}

/// Working-tree-vs-HEAD diff for one file (the preview's diff view). Unlike review_diff, never
/// all-adds a clean tracked file; only a genuinely untracked one.
pub fn file_diff_vs_head(cwd: &Path, file_path: &str) -> String {
    if !is_dir(cwd) {
        return String::new();
    }
    let literal = format!(":(literal){file_path}");
    let head = single_file_diff(cwd, &["HEAD"], file_path).unwrap_or_default();
    if !head.trim().is_empty() {
        return head;
    }
    let status = git_out(cwd, &["status", "--porcelain", "--", literal.as_str()]);
    if status.trim_start().starts_with("??") {
        all_add_diff(cwd, file_path)
    } else {
        String::new()
    }
}

pub fn review_stage(cwd: &Path, file_path: Option<&str>) -> Result<(), String> {
    match file_path {
        Some(f) => git_ok(cwd, &["add", "--", f]),
        None => git_ok(cwd, &["add", "-A"]),
    }?;
    Ok(())
}

pub fn review_unstage(cwd: &Path, file_path: Option<&str>) -> Result<(), String> {
    match file_path {
        Some(f) => git_ok(cwd, &["reset", "-q", "HEAD", "--", f]),
        None => git_ok(cwd, &["reset", "-q", "HEAD"]),
    }
}

/// Discard changes back to the committed state (restore tracked, remove untracked).
pub fn review_revert(cwd: &Path, file_path: Option<&str>) -> Result<(), String> {
    let target = match file_path {
        Some(f) => f.to_string(),
        None => ".".to_string(),
    };
    git(cwd, &["checkout", "HEAD", "--", target.as_str()]); // best-effort (untracked-only → no-op)
    git_ok(cwd, &["clean", "-fd", "--", target.as_str()])
}

pub fn review_rev_parse(cwd: &Path, ref_name: Option<&str>) -> Option<String> {
    let r = match ref_name.filter(|s| !s.is_empty()) {
        Some(r) if is_safe_git_ref(r) => r.to_string(),
        Some(_) => return None,
        None => "HEAD".to_string(),
    };
    let sha = git_line(cwd, &["rev-parse", "--verify", r.as_str()]);
    if sha.is_empty() { None } else { Some(sha) }
}

fn has_staged(raw: &str) -> bool {
    walk_entries(raw).iter().any(|(tag, xy, _)| entry_staged(tag, xy))
}

static IDENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*) <([^<>]*)> -?\d+ [+-]\d{4}$").unwrap());

/// Carry Git's effective identity into an otherwise isolated commit (port of `_review_commit_env`).
fn review_commit_env(cwd: &Path) -> Result<HashMap<String, String>, String> {
    let base: HashMap<String, String> = std::env::vars().collect();
    let mut env = git_env();
    // Only read-only `git var` queries see the original config files.
    let mut probe_env = env.clone();
    for key in ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"] {
        match base.get(key) {
            Some(v) => {
                probe_env.insert(key.to_string(), v.clone());
            }
            None => {
                probe_env.remove(key);
            }
        }
    }
    for role in ["AUTHOR", "COMMITTER"] {
        let var = format!("GIT_{role}_IDENT");
        let argv = vec!["var".to_string(), var];
        let Some(proc) = run_cmd("git", &argv, cwd, &probe_env, 5) else {
            return Err("git identity lookup failed".into());
        };
        if proc.code != 0 {
            return Err(proc.stderr.trim().to_string());
        }
        let caps = IDENT_RE
            .captures(proc.stdout.trim())
            .ok_or_else(|| "git returned an invalid commit identity".to_string())?;
        env.insert(format!("GIT_{role}_NAME"), caps[1].to_string());
        env.insert(format!("GIT_{role}_EMAIL"), caps[2].to_string());
    }
    Ok(env)
}

/// Commit the working tree; stage everything first when nothing is staged.
pub fn review_commit(cwd: &Path, message: &str, push: bool) -> Result<(), String> {
    let env = review_commit_env(cwd)?;
    if !has_staged(&status_z(cwd, &[]).1) {
        git_ok(cwd, &["add", "-A"])?;
    }
    let argv = vec!["commit".to_string(), "-m".to_string(), message.to_string()];
    let Some(proc) = run_cmd("git", &harden_git_argv(&argv), cwd, &env, GIT_TIMEOUT_SECS) else {
        return Err("git commit failed".into());
    };
    if proc.code != 0 {
        return Err(proc.stderr.trim().to_string());
    }
    if push {
        review_push(cwd)?;
    }
    Ok(())
}

fn do_review_push(cwd: &Path) -> Result<(), String> {
    let upstream = git_line(cwd, &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"]);
    if !upstream.is_empty() {
        return git_ok(cwd, &["push"]);
    }
    let branch = git_line(cwd, &["rev-parse", "--abbrev-ref", "HEAD"]);
    if !branch.is_empty() && branch != "HEAD" {
        git_ok(cwd, &["push", "-u", "origin", branch.as_str()])
    } else {
        Ok(())
    }
}

pub fn review_push(cwd: &Path) -> Result<(), String> {
    do_review_push(cwd)
}

/// Diff of what WILL commit + recent subjects, for drafting a commit message.
pub fn review_commit_context(cwd: &Path) -> Value {
    let (code, raw) = if is_dir(cwd) { status_z(cwd, &[]) } else { (1, String::new()) };
    if code != 0 {
        return json!({ "diff": "", "recent": "" });
    }
    let entries = walk_entries(&raw);
    let args: Vec<&str> = if has_staged(&raw) { vec!["diff", "--cached"] } else { vec!["diff", "HEAD"] };
    let diff = git_out(cwd, &args);
    if diff.len() > COMMIT_CONTEXT_DIFF_MAX_CHARS {
        let cut = diff.floor_char_boundary(COMMIT_CONTEXT_DIFF_MAX_CHARS);
        let omitted = diff.len() - cut;
        return json!({
            "diff": format!("{}\n# diff truncated: {omitted} bytes omitted\n", &diff[..cut]),
            "recent": git_line(cwd, &["log", "-n", "10", "--pretty=format:%s"]),
        });
    }
    let mut out = diff;
    let untracked: Vec<String> = entries.iter().filter(|(tag, _, _)| tag == "?").map(|(_, _, p)| p.clone()).collect();
    if !untracked.is_empty() {
        let visible = &untracked[..untracked.len().min(COMMIT_CONTEXT_UNTRACKED_MAX)];
        out.push_str("\n# New (untracked) files:\n");
        for p in visible {
            out.push_str(&format!("#   {p}\n"));
        }
        if untracked.len() > visible.len() {
            out.push_str(&format!("#   ... {} more omitted\n", untracked.len() - visible.len()));
        }
    }
    json!({ "diff": out, "recent": git_line(cwd, &["log", "-n", "10", "--pretty=format:%s"]) })
}

// ─────────────── Ship flow (gh) ───────────────

fn which_gh() -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        for name in ["gh.exe", "gh"] {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// `(ok, stdout, stderr)` of `gh` in `cwd`. Never fails on non-zero exit — the caller decides.
fn gh(cwd: &Path, args: &[&str]) -> (bool, String, String) {
    let Some(gh_bin) = which_gh() else {
        return (false, String::new(), String::new());
    };
    let mut env = git_env();
    // GH_PROMPT_DISABLED: gh's documented kill-switch for interactive prompts.
    env.insert("GH_PROMPT_DISABLED".into(), "1".into());
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match run_cmd(gh_bin.to_str().unwrap_or("gh"), &argv, cwd, &env, GH_TIMEOUT_SECS) {
        Some(p) => (p.code == 0, p.stdout, p.stderr),
        None => (false, String::new(), String::new()),
    }
}

/// Parsed JSON stdout of a successful gh call, else `None`.
fn gh_json(cwd: &Path, args: &[&str]) -> Option<Value> {
    let (ok, out, _stderr) = gh(cwd, args);
    if !ok {
        return None;
    }
    serde_json::from_str(&out).ok()
}

/// gh availability/auth + this branch's PR. `ghReady` false when gh missing/unauthed.
pub fn review_ship_info(cwd: &Path) -> Value {
    if !is_dir(cwd) || !gh(cwd, &["auth", "status"]).0 {
        return json!({ "ghReady": false, "pr": null });
    }
    let pr = gh_json(cwd, &["pr", "view", "--json", "url,state,number"]);
    if let Some(pr) = pr && pr.get("url").and_then(|v| v.as_str()).is_some() {
        return json!({
            "ghReady": true,
            "pr": { "url": pr["url"], "state": pr.get("state"), "number": pr.get("number") },
        });
    }
    json!({ "ghReady": true, "pr": null })
}

/// GraphQL asks per branch so the answer can't be crowded out like a `gh pr list` page.
fn pr_query(owner: &str, name: &str, branches: &[String], numbers: &[i64]) -> String {
    let mut fields: Vec<String> = branches
        .iter()
        .enumerate()
        .map(|(i, branch)| {
            format!(
                "b{}: pullRequests(headRefName: {}, first: 5, orderBy: {{field: CREATED_AT, direction: DESC}}) {{ nodes {{ {} }} }}",
                i,
                serde_json::to_string(branch).unwrap_or_else(|_| "\"\"".into()),
                PR_NODE_FIELDS
            )
        })
        .collect();
    // A PR recovered from a transcript is known by number; asking directly also yields its branch.
    fields.extend(numbers.iter().enumerate().map(|(i, n)| {
        format!("n{i}: pullRequest(number: {n}) {{ {PR_NODE_FIELDS} }}")
    }));
    let owner_q = serde_json::to_string(owner).unwrap_or_else(|_| "\"\"".into());
    let name_q = serde_json::to_string(name).unwrap_or_else(|_| "\"\"".into());
    format!(
        "query {{ repository(owner: {owner_q}, name: {name_q}) {{\n{}\n}} }}",
        fields.join("\n")
    )
}

fn pr_payload(pr: &Value) -> Value {
    json!({
        "branch": pr.get("headRefName").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
        "draft": pr.get("isDraft").and_then(|v| v.as_bool()).unwrap_or(false),
        "number": pr.get("number").and_then(|v| v.as_i64()).unwrap_or(0),
        "state": pr.get("state").and_then(|v| v.as_str()).unwrap_or_default().to_lowercase(),
        "title": pr.get("title").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
        "url": pr.get("url").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
    })
}

/// The PR a GraphQL alias resolved to. Asked-by-number (`n<i>`) → ours by construction;
/// by-branch lookups only count own-repo nodes (fork PRs share our branch namespace).
fn own_pr(key: &str, field: &Value) -> Option<Value> {
    if key.starts_with('n') {
        return Some(field.clone());
    }
    field
        .get("nodes")?
        .as_array()?
        .iter()
        .find(|n| n.is_object() && !n.get("isCrossRepository").and_then(|v| v.as_bool()).unwrap_or(false))
        .cloned()
}

/// PRs on the given branches (plus any asked for by number) — queried per branch rather than
/// paging the repo's newest PRs and hoping ours are in the page.
pub fn review_pr_list(cwd: &Path, branches: &[String], numbers: Option<&[i64]>) -> Value {
    let not_ready = json!({ "ghReady": false, "prs": [] });
    if !is_dir(cwd) {
        return not_ready;
    }
    // Dedup preserving order.
    let mut wanted: Vec<String> = vec![];
    for b in branches.iter().filter(|b| !b.is_empty()) {
        if !wanted.contains(b) {
            wanted.push(b.clone());
        }
    }
    wanted.truncate(PR_QUERY_BRANCH_CAP);
    let mut by_number: Vec<i64> = vec![];
    for n in numbers.unwrap_or(&[]).iter().copied().filter(|n| *n != 0) {
        if !by_number.contains(&n) {
            by_number.push(n);
        }
    }
    by_number.truncate(PR_QUERY_BRANCH_CAP);
    if wanted.is_empty() && by_number.is_empty() {
        return not_ready;
    }

    let (repo_ok, repo_out, _repo_err) = gh(cwd, &["repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"]);
    let trimmed = repo_out.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        // gh missing, unauthenticated, or no GitHub remote — all "nothing to badge".
        return not_ready;
    };
    if !repo_ok || owner.is_empty() || name.is_empty() {
        return not_ready;
    }

    let mut prs: Vec<Value> = vec![];
    let step = PR_QUERY_BRANCH_CHUNK;
    let mut chunks: Vec<(Vec<String>, Vec<i64>)> = vec![];
    for i in (0..wanted.len()).step_by(step) {
        chunks.push((wanted[i..(i + step).min(wanted.len())].to_vec(), vec![]));
    }
    for i in (0..by_number.len()).step_by(step) {
        chunks.push((vec![], by_number[i..(i + step).min(by_number.len())].to_vec()));
    }
    for (branch_chunk, number_chunk) in &chunks {
        // A failed/malformed chunk drops its branches; the rest still resolve.
        let query = pr_query(owner, name, branch_chunk, number_chunk);
        let data = gh_json(cwd, &["api", "graphql", "-f", format!("query={query}").as_str()]);
        let Some(repository) = data.and_then(|d| d.get("data").cloned()).and_then(|d| d.get("repository").cloned()) else { continue };
        for (key, field) in repository.as_object().unwrap_or(&serde_json::Map::new()) {
            let Some(pr) = own_pr(key, field) else { continue };
            if pr.get("headRefName").and_then(|v| v.as_str()).is_some() {
                prs.push(pr_payload(&pr));
            }
        }
    }
    json!({ "ghReady": true, "prs": prs })
}

/// Create a PR for the current branch (push first), letting gh fill title/body.
pub fn review_create_pr(cwd: &Path) -> Result<String, String> {
    let _ = do_review_push(cwd); // best-effort; create-pr surfaces its own error
    let (created, out, err) = gh(cwd, &["pr", "create", "--fill"]);
    if !created {
        // Keep the generic fallback only for the case where gh reported nothing.
        let detail = err.trim().chars().rev().take(GH_ERR_TAIL_CHARS).collect::<Vec<_>>();
        let detail: String = detail.into_iter().rev().collect();
        return Err(format!("gh pr create failed: {}", if detail.is_empty() { "is gh installed and authenticated?" } else { &detail }));
    }
    let url = out.trim().lines().rev().find(|l| !l.trim().is_empty()).unwrap_or_default().to_string();
    Ok(url)
}

// ─────────────── Worktrees & branches ───────────────

/// `git worktree list --porcelain` → one dict per tree (main tree first).
pub fn worktree_list(cwd: &Path) -> Vec<Value> {
    let mut trees: Vec<Value> = vec![];
    for line in git_out(cwd, &["worktree", "list", "--porcelain"]).lines() {
        if let Some(path) = line.strip_prefix("worktree ") {
            trees.push(json!({
                "path": path.trim(),
                "branch": null,
                "isMain": trees.is_empty(),
                "detached": false,
                "locked": false,
            }));
        } else if let Some(last) = trees.last_mut() {
            if let Some(b) = line.strip_prefix("branch ") {
                last["branch"] = json!(b.trim().replacen("refs/heads/", "", 1));
            } else if line == "detached" {
                last["detached"] = json!(true);
            } else if line.starts_with("locked") {
                last["locked"] = json!(true);
            }
        }
    }
    trees
}

fn main_root(cwd: &Path) -> PathBuf {
    let trees = worktree_list(cwd);
    trees.first().and_then(|t| t["path"].as_str()).map(PathBuf::from).unwrap_or_else(|| cwd.to_path_buf())
}

const BRANCH_SANITIZERS: [(&str, &str); 6] = [
    (r"\s+", "-"),
    (r"[^\w./-]", ""),
    (r"-{2,}", "-"),
    (r"/{2,}", "/"),
    (r"\.{2,}", "."),
    (r"^[-./]+|[-./]+$", ""),
];

fn sanitize_branch(name: &str) -> String {
    static SANITIZERS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
        BRANCH_SANITIZERS
            .iter()
            .filter_map(|(pat, repl)| Regex::new(pat).ok().map(|re| (re, *repl)))
            .collect()
    });
    let mut value = name.to_string();
    for (re, repl) in SANITIZERS.iter() {
        value = re.replace_all(&value, *repl).into_owned();
    }
    value
}

/// Fetch `<remote>/<branch>` by explicit refspec; true when the fetch succeeded. A tag-pinned
/// narrow clone maps only the tag in `remote.<remote>.fetch`, so a by-name fetch writes
/// FETCH_HEAD without creating the tracking ref — the `+` is load-bearing.
fn fetch_tracking_ref(root: &Path, remote: &str, branch: &str) -> bool {
    let refspec = format!("+refs/heads/{branch}:refs/remotes/{remote}/{branch}");
    git(root, &["fetch", remote, refspec.as_str()]).code == 0
}

fn slugify(name: &str) -> String {
    static RE_NON_ALNUM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[^a-z0-9]+").expect("valid regex"));
    static RE_EDGES: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^-+|-+$").expect("valid regex"));
    let mut slug = RE_NON_ALNUM
        .replace_all(&name.trim().to_lowercase(), "-")
        .to_string();
    slug = RE_EDGES.replace_all(&slug, "").to_string();
    if slug.len() > 40 {
        slug.truncate(40);
    }
    let slug = slug.trim_end_matches('-').to_string();
    if slug.is_empty() { "work".into() } else { slug }
}

fn default_branch(cwd: &Path) -> String {
    let head = origin_head(cwd).replacen("origin/", "", 1);
    if !head.is_empty() {
        return head;
    }
    let cfg = git_line(cwd, &["config", "--get", "init.defaultBranch"]);
    if !cfg.is_empty() {
        return cfg;
    }
    for b in TRUNK_BRANCHES {
        if !git_line(cwd, &["show-ref", "--verify", format!("refs/heads/{b}").as_str()]).is_empty() {
            return b.to_string();
        }
    }
    String::new()
}

/// A new project folder may not be a repo (or has no commit to branch from); init it with a
/// root commit so worktrees just work. No-op for a committed repo.
fn ensure_repo(cwd: &Path) -> Result<(), String> {
    let inside = git_line(cwd, &["rev-parse", "--is-inside-work-tree"]);
    let needs_root = if inside != "true" {
        git_ok(cwd, &["init"])?;
        true
    } else {
        !ref_exists(cwd, "HEAD")
    };
    if needs_root {
        git_ok(
            cwd,
            &[
                "-c",
                "user.email=hermes@localhost",
                "-c",
                "user.name=Hermes",
                "commit",
                "--allow-empty",
                "-m",
                "Initial commit",
            ],
        )?;
    }
    Ok(())
}

fn unique_dir(base: &str) -> String {
    if !Path::new(base).exists() {
        return base.to_string();
    }
    let mut n = 2i64;
    loop {
        let cand = format!("{base}-{n}");
        if !Path::new(&cand).exists() {
            return cand;
        }
        n += 1;
    }
}

/// The remote a ref belongs to ("origin" for "origin/main"), or "" when not a remote-tracking ref.
fn remote_of_ref(cwd: &Path, name: &str) -> String {
    if !name.contains('/') || git(cwd, &["show-ref", "--verify", "--quiet", format!("refs/remotes/{name}").as_str()]).code != 0 {
        return String::new();
    }
    name.split('/').next().unwrap_or_default().to_string()
}

/// Check out an existing local or remote-tracking branch into a worktree (or switch the main
/// tree when it IS the trunk). "origin/feature" is a remote-tracking ref — create a local
/// branch of the same short name tracking it, like `git switch feature` does.
fn worktree_for_existing(root: &Path, raw_name: &str) -> Result<Value, String> {
    let requested = sanitize_branch(raw_name);
    if requested.is_empty() {
        return Err("Branch name is required.".into());
    }
    let mut remote = remote_of_ref(root, &requested);
    let mut fetched = false;
    if remote.is_empty() && requested.contains('/') && !ref_exists(root, format!("refs/heads/{requested}").as_str()) {
        // A tag-pinned narrow clone has no tracking ref for any branch: when the remote carries
        // the branch, fetching it creates the ref; otherwise keep the local-branch reading.
        let Some((maybe_remote, maybe_branch)) = requested.split_once('/') else { return Err("Branch name is required.".into()) };
        if !git_line(root, &["remote", "get-url", maybe_remote]).is_empty() && fetch_tracking_ref(root, maybe_remote, maybe_branch) {
            remote = maybe_remote.to_string();
            fetched = true;
        }
    }
    let existing = if !remote.is_empty() { requested.split_once('/').map(|(_, b)| b.to_string()).unwrap_or(requested.clone()) } else { requested.clone() };
    if remote.is_empty() && existing == default_branch(root) {
        git_ok(root, &["switch", existing.as_str()])?;
        return Ok(json!({ "path": root.to_string_lossy(), "branch": existing, "repoRoot": root.to_string_lossy() }));
    }
    let target = unique_dir(&root.join(".worktrees").join(slugify(&existing)).to_string_lossy());
    if !remote.is_empty() {
        // Best-effort freshness: on failure (offline, branch gone) the last known ref is still there.
        fetched = fetched || fetch_tracking_ref(root, &remote, &existing);
        let add_args = ["worktree", "add", "--track", "-b", existing.as_str(), target.as_str(), requested.as_str()];
        if git(root, &add_args).code != 0 {
            // `--track` needs remote.<remote>.fetch to map the ref back; a narrow clone maps only
            // its tag. Branch untracked, then wire upstream — but only for a branch the fetch proved exists.
            let plain = ["worktree", "add", "-b", existing.as_str(), target.as_str(), requested.as_str()];
            git_ok(root, &plain)?;
            if fetched {
                git(root, &["remote", "set-branches", "--add", remote.as_str(), existing.as_str()]);
                let upstream = format!("--set-upstream-to={requested}");
                git(root, &["branch", upstream.as_str(), existing.as_str()]);
            }
        }
    } else {
        git_ok(root, &["worktree", "add", target.as_str(), existing.as_str()])?;
    }
    Ok(json!({ "path": target, "branch": existing, "repoRoot": root.to_string_lossy() }))
}

/// Remember *repo_root* as a repo with Hermes-made worktrees. Never raises.
fn record_worktree_repo(repo_root: &Path) {
    let Some(real) = repo_root.canonicalize().ok() else { return };
    let home = std::env::var("RUSTY_HERMES_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("LOCALAPPDATA").map(|p| PathBuf::from(p).join("rusty-hermes")).unwrap_or_default()
        });
    let path = home.join("worktrees.json");
    let mut repos: Vec<String> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("repos").cloned())
        .and_then(|r| r.as_array().cloned())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    // Prune non-existent repos, dedup.
    let mut kept: Vec<String> = vec![];
    for r in repos.drain(..) {
        if Path::new(&r).exists() && !kept.contains(&r) {
            kept.push(r);
        }
    }
    let real_s = real.to_string_lossy().to_string();
    if kept.contains(&real_s) {
        return;
    }
    kept.push(real_s);
    let _ = std::fs::create_dir_all(&home);
    let _ = std::fs::write(&path, serde_json::json!({ "version": 1, "repos": kept }).to_string());
}

/// Add a worktree (new branch or existing-branch checkout). `options`: name/branch/base/existingBranch.
pub fn worktree_add(cwd: &Path, options: &Value) -> Result<Value, String> {
    ensure_repo(cwd)?;
    let root = main_root(cwd);

    if let Some(existing) = options.get("existingBranch").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        let result = worktree_for_existing(&root, existing)?;
        if result["path"].as_str() != Some(root.to_string_lossy().as_ref()) {
            record_worktree_repo(&root); // a new checkout, not a switch of the main tree
        }
        return Ok(result);
    }

    let name = options.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let slug = match name {
        Some(n) => slugify(n),
        None => {
            // 4 pseudo-random bytes as hex (upstream: os.urandom(4).hex())
            use std::hash::{Hash, Hasher};
            let mut hs = std::collections::hash_map::DefaultHasher::new();
            std::process::id().hash(&mut hs);
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .hash(&mut hs);
            let buf = ((hs.finish() % (u32::MAX as u64)) as u32).to_le_bytes();
            slugify(&format!("work-{}", hex_of(&buf)))
        }
    };
    let branch_opt = options.get("branch").and_then(|v| v.as_str()).unwrap_or("");
    let branch = {
        let s = sanitize_branch(branch_opt);
        if s.is_empty() {
            format!("hermes/{slug}")
        } else if !is_safe_git_ref(&s) {
            return Err("Invalid branch name".into());
        } else {
            s
        }
    };
    let target = unique_dir(&root.join(".worktrees").join(slug.clone()).to_string_lossy());

    let mut args: Vec<String> = vec!["worktree".into(), "add".into(), "-b".into(), branch.clone(), target.clone()];
    if let Some(base) = options.get("base").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        if !is_safe_git_ref(base) {
            return Err("Invalid base ref".into());
        }
        // Fetch just that branch so a stale remote-tracking ref is fresh; fetch failures are ignored.
        if let Some(remote_branch) = base.strip_prefix("origin/") {
            // `base` comes straight from the API — inside a refspec a glob would fetch every branch:
            // only fetch valid branch names.
            if git(&root, &["check-ref-format", "--branch", remote_branch]).code == 0 {
                fetch_tracking_ref(&root, "origin", remote_branch);
            }
            // Branching off a remote-tracking ref auto-wires upstream; the user wants standalone local.
            args.push("--no-track".into());
        }
        args.push(base.to_string());
    }
    let argv: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let p = git(&root, &argv);
    if p.code != 0 {
        if !p.stderr.to_lowercase().contains("already exists") {
            return Err(p.stderr.trim().to_string());
        }
        git_ok(&root, &["worktree", "add", "--", target.as_str(), branch.as_str()])?;
    }
    record_worktree_repo(&root);
    Ok(json!({ "path": target, "branch": branch, "repoRoot": root.to_string_lossy() }))
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn worktree_remove(cwd: &Path, worktree_path: &str, force: bool) -> Result<String, String> {
    if worktree_path.trim().is_empty() || worktree_path.trim().starts_with('-') || worktree_path.contains('\0') {
        return Err("Invalid worktree path".into());
    }
    let root = main_root(cwd);
    if force {
        git_ok(&root, &["worktree", "remove", "--force", "--", worktree_path])?;
    } else {
        git_ok(&root, &["worktree", "remove", "--", worktree_path])?;
    }
    Ok(worktree_path.to_string())
}

/// Non-empty `for-each-ref` lines, newest commit first.
fn ref_names(cwd: &Path, patterns: &[&str], fmt: &str) -> Vec<String> {
    let fmt_arg = format!("--format={fmt}");
    let mut args: Vec<&str> = vec!["for-each-ref", fmt_arg.as_str(), "--sort=-committerdate"];
    args.extend_from_slice(patterns);
    git_out(cwd, &args).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()
}

/// Branches for the convert-a-branch picker: local heads first, then remote-tracking refs with
/// no local head yet (a teammate's branch without a manual checkout).
pub fn branch_list(cwd: &Path) -> Vec<Value> {
    let locals = ref_names(cwd, &["refs/heads"], "%(refname:short)");
    if locals.is_empty() {
        return vec![];
    }
    let path_by_branch: HashMap<String, String> = worktree_list(cwd)
        .iter()
        .filter_map(|t| t["branch"].as_str().map(|b| (b.to_string(), t["path"].as_str().unwrap_or_default().to_string())))
        .collect();
    let trunk = default_branch(cwd);
    let local_set: std::collections::HashSet<String> = locals.iter().cloned().collect();
    // "origin/HEAD" is a symbolic alias, not a branch; a remote branch tracked locally is
    // reachable via its head (checking out the remote ref detaches).
    let remotes: Vec<String> = ref_names(cwd, &["refs/remotes"], "%(refname:short)")
        .into_iter()
        .filter(|name| !name.ends_with("/HEAD") && !local_set.contains(name.rsplit('/').next().unwrap_or_default()))
        .collect();

    let mut rows: Vec<Value> = locals
        .iter()
        .map(|name| {
            json!({
                "name": name,
                "checkedOut": path_by_branch.contains_key(name),
                "isDefault": !trunk.is_empty() && *name == trunk,
                "isRemote": false,
                "worktreePath": path_by_branch.get(name),
            })
        })
        .collect();
    rows.extend(remotes.iter().map(|name| {
        json!({ "name": name, "checkedOut": false, "isDefault": false, "isRemote": true, "worktreePath": null })
    }));
    rows
}

pub fn branch_switch(cwd: &Path, branch: &str) -> Result<String, String> {
    let target = sanitize_branch(branch);
    if target.is_empty() || !is_safe_git_ref(&target) {
        return Err("Valid branch name is required.".into());
    }
    git_ok(cwd, &["switch", target.as_str()])?;
    Ok(target)
}

/// Local heads + remote-tracking refs for the base-branch picker; the remote default
/// (origin/HEAD) is flagged so the UI can preselect it.
pub fn base_branch_list(cwd: &Path) -> Vec<Value> {
    let lines = ref_names(
        cwd,
        &["refs/heads", "refs/remotes"],
        "%(refname:short)\t%(committerdate:iso)",
    );
    if lines.is_empty() {
        return vec![];
    }
    // origin/HEAD when a remote exists; else the local default so a no-remote repo still flags its trunk.
    let mut default = origin_head(cwd);
    if default.is_empty() {
        default = default_branch(cwd);
    }
    lines
        .iter()
        .map(|line| line.split('\t').next().unwrap_or_default())
        .filter(|name| !name.is_empty())
        .map(|name| {
            json!({ "name": name, "isRemote": name.starts_with("origin/"), "isDefault": !default.is_empty() && *name == default })
        })
        .collect()
}

// ─────────────── API layer (port of `web_routers/git.py`) ───────────────

/// Hardened API path (compact port of upstream `_fs_path`): rejects empty/NUL/blocked paths,
/// resolves `file:` URLs and Git-Bash-style `/x/...` paths on Windows.
fn git_path(raw: &str, db: &hermes_state::StateDb) -> Result<PathBuf, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("Path is required".to_string());
    }
    if raw.contains('\0') {
        return Err("Invalid path".to_string());
    }
    let mut s = raw.to_string();
    if s == "."
        && let Ok(Some(configured_cwd)) = db.get_config("terminal.cwd")
    {
        let trimmed_cwd = configured_cwd.trim();
        if !trimmed_cwd.is_empty() && Path::new(trimmed_cwd).is_dir() {
            s = trimmed_cwd.to_string();
        }
    }
    if let Some(rest) = s.strip_prefix("file:") {
        let rest = rest.trim_start_matches('/');
        if cfg!(windows) && rest.len() >= 2 && rest.as_bytes()[1] == b':' {
            s = rest.to_string();
        } else {
            s = format!("/{}", rest);
        }
    } else if cfg!(windows)
        && s.starts_with('/')
        && !s.starts_with("//")
        && s.len() >= 2
        && s.as_bytes()[1].is_ascii_alphabetic()
    {
        // MEDIA links can reuse Git Bash paths; native Path would read /c/ as C:\c\.
        if let Some(drive) = s.chars().nth(1) {
            s = format!("{}:{}", drive.to_uppercase(), &s[2..]);
        }
    }
    let candidate = PathBuf::from(&s);
    if crate::is_unsafe_unc_or_device_path(&candidate) {
        return Err("UNC/device paths are blocked by security guardrails".to_string());
    }
    let configs = db.get_all_configs().unwrap_or_default();
    let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
    let canon_blocked = std::fs::canonicalize(&candidate).ok().is_some_and(|cp| {
        let cs = cp.to_string_lossy();
        let stripped = cs.strip_prefix(r"\\?\").unwrap_or(&cs);
        guardrails.path_blocked(&cs) || guardrails.path_blocked(stripped)
    });
    if guardrails.path_blocked(&s) || canon_blocked {
        return Err("Path is blocked by security guardrails".to_string());
    }
    Ok(candidate)
}

fn bad_request(detail: String) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": detail }))).into_response()
}

/// Run a blocking git op off the event loop; map a failed mutation to 400.
async fn git_op<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

// ── GET routes ──

#[derive(Deserialize)]
pub struct PathQuery {
    path: String,
}

pub async fn git_status_route(State(state): State<AppState>, Query(q): Query<PathQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || Ok(repo_status(Path::new(&cwd)))).await {
        Ok(v) => Json(v.unwrap_or(Value::Null)).into_response(),
        Err(_) => Json(Value::Null).into_response(),
    }
}

#[derive(Clone)]
struct GhAuthCacheEntry {
    ts: Instant,
    payload: Value,
}
static GH_AUTH_CACHE: OnceLock<Mutex<Option<GhAuthCacheEntry>>> = OnceLock::new();
/// Only one `gh auth status` runs at a time (upstream's shared probe task, simplified).
static GH_PROBE_LOCK: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

fn probe_gh_auth() -> Value {
    let Some(gh_bin) = which_gh() else {
        return json!({ "available": false, "authenticated": false });
    };
    let mut env = git_env();
    env.insert("GH_PROMPT_DISABLED".into(), "1".into());
    let argv = vec!["auth".to_string(), "status".to_string()];
    match run_cmd(gh_bin.to_str().unwrap_or("gh"), &argv, Path::new("."), &env, 10) {
        Some(p) => json!({ "available": true, "authenticated": p.code == 0 }),
        None => json!({ "available": true, "authenticated": false }),
    }
}

#[derive(Deserialize)]
pub struct GhAuthQuery {
    refresh: Option<bool>,
}

/// `{"available", "authenticated"}` for the `gh` CLI; cached 5 min (`refresh=true` bypasses).
pub async fn gh_auth_status_route(Query(q): Query<GhAuthQuery>) -> Response {
    let refresh = q.refresh.unwrap_or(false);
    if !refresh
        && let Some(c) = GH_AUTH_CACHE.get().and_then(|m| m.lock().ok()).and_then(|g| g.clone())
        && c.ts.elapsed() < GH_AUTH_TTL
    {
        return Json(c.payload).into_response();
    }
    let _guard = GH_PROBE_LOCK.lock().await;
    let payload = tokio::task::spawn_blocking(probe_gh_auth)
        .await
        .unwrap_or_else(|_| json!({ "available": false, "authenticated": false }));
    if let Some(slot) = GH_AUTH_CACHE.get() && let Ok(mut g) = slot.lock() {
        *g = Some(GhAuthCacheEntry { ts: Instant::now(), payload: payload.clone() });
    }
    Json(payload).into_response()
}

pub async fn git_worktrees_route(State(state): State<AppState>, Query(q): Query<PathQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || Ok(worktree_list(Path::new(&cwd)))).await {
        Ok(trees) => Json(json!({ "worktrees": trees })).into_response(),
        Err(_) => Json(json!({ "worktrees": [] })).into_response(),
    }
}

pub async fn git_branches_route(State(state): State<AppState>, Query(q): Query<PathQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || Ok(branch_list(Path::new(&cwd)))).await {
        Ok(b) => Json(json!({ "branches": b })).into_response(),
        Err(_) => Json(json!({ "branches": [] })).into_response(),
    }
}

pub async fn git_base_branches_route(State(state): State<AppState>, Query(q): Query<PathQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || Ok(base_branch_list(Path::new(&cwd)))).await {
        Ok(b) => Json(json!({ "branches": b })).into_response(),
        Err(_) => Json(json!({ "branches": [] })).into_response(),
    }
}

#[derive(Deserialize)]
pub struct ReviewListQuery {
    path: String,
    scope: Option<String>,
    base: Option<String>,
}

pub async fn git_review_list_route(State(state): State<AppState>, Query(q): Query<ReviewListQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    let scope = q.scope.unwrap_or_else(|| "uncommitted".into());
    match git_op(move || Ok(review_list(Path::new(&cwd), &scope, q.base.as_deref()))).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => Json(json!({ "files": [], "base": null })).into_response(),
    }
}

#[derive(Deserialize)]
pub struct ReviewDiffQuery {
    path: String,
    file: String,
    scope: Option<String>,
    base: Option<String>,
    staged: Option<bool>,
}

pub async fn git_review_diff_route(State(state): State<AppState>, Query(q): Query<ReviewDiffQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    let file = q.file;
    let scope = q.scope.unwrap_or_else(|| "uncommitted".into());
    match git_op(move || Ok(review_diff(Path::new(&cwd), &file, &scope, q.base.as_deref(), q.staged.unwrap_or(false))))
        .await
    {
        Ok(d) => Json(json!({ "diff": d })).into_response(),
        Err(e) => bad_request(e),
    }
}

#[derive(Deserialize)]
pub struct FileDiffQuery {
    path: String,
    file: String,
}

pub async fn git_file_diff_route(State(state): State<AppState>, Query(q): Query<FileDiffQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    let file = q.file;
    match git_op(move || Ok(file_diff_vs_head(Path::new(&cwd), &file))).await {
        Ok(d) => Json(json!({ "diff": d })).into_response(),
        Err(_) => Json(json!({ "diff": "" })).into_response(),
    }
}

pub async fn git_commit_context_route(State(state): State<AppState>, Query(q): Query<PathQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || Ok(review_commit_context(Path::new(&cwd)))).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => Json(json!({ "diff": "", "recent": "" })).into_response(),
    }
}

#[derive(Deserialize)]
pub struct RevParseQuery {
    path: String,
    ref_name: Option<String>,
}

pub async fn git_rev_parse_route(State(state): State<AppState>, Query(q): Query<RevParseQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || Ok(review_rev_parse(Path::new(&cwd), q.ref_name.as_deref()))).await {
        Ok(sha) => Json(json!({ "sha": sha })).into_response(),
        Err(_) => Json(json!({ "sha": null })).into_response(),
    }
}

pub async fn git_ship_info_route(State(state): State<AppState>, Query(q): Query<PathQuery>) -> Response {
    let cwd = match git_path(&q.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || Ok(review_ship_info(Path::new(&cwd)))).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => Json(json!({ "ghReady": false, "pr": null })).into_response(),
    }
}

// ── POST routes ──

#[derive(Deserialize)]
pub struct GitPathBody {
    path: String,
}

#[derive(Deserialize)]
pub struct GitFileBody {
    path: String,
    file: Option<String>,
}

#[derive(Deserialize)]
pub struct GitCommitBody {
    path: String,
    message: String,
    #[serde(default)]
    push: bool,
}

#[derive(Deserialize)]
pub struct GitPrListBody {
    path: String,
    branches: Option<Vec<String>>,
    numbers: Option<Vec<i64>>,
}

#[derive(Deserialize)]
pub struct GitWorktreeAddBody {
    path: String,
    name: Option<String>,
    branch: Option<String>,
    base: Option<String>,
    #[serde(rename = "existingBranch")]
    existing_branch: Option<String>,
}

#[derive(Deserialize)]
pub struct GitWorktreeRemoveBody {
    path: String,
    #[serde(rename = "worktreePath")]
    worktree_path: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct GitBranchSwitchBody {
    path: String,
    branch: String,
}

pub async fn git_pr_list_route(State(state): State<AppState>, Json(body): Json<GitPrListBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    let branches = body.branches.unwrap_or_default();
    let numbers = body.numbers;
    match git_op(move || Ok(review_pr_list(Path::new(&cwd), &branches, numbers.as_deref()))).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => Json(json!({ "ghReady": false, "prs": [] })).into_response(),
    }
}

pub async fn git_stage_route(State(state): State<AppState>, Json(body): Json<GitFileBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || review_stage(Path::new(&cwd), body.file.as_deref())).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_unstage_route(State(state): State<AppState>, Json(body): Json<GitFileBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || review_unstage(Path::new(&cwd), body.file.as_deref())).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_revert_route(State(state): State<AppState>, Json(body): Json<GitFileBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || review_revert(Path::new(&cwd), body.file.as_deref())).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_commit_route(State(state): State<AppState>, Json(body): Json<GitCommitBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || review_commit(Path::new(&cwd), &body.message, body.push)).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_push_route(State(state): State<AppState>, Json(body): Json<GitPathBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || review_push(Path::new(&cwd))).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_create_pr_route(State(state): State<AppState>, Json(body): Json<GitPathBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || review_create_pr(Path::new(&cwd))).await {
        Ok(url) => Json(json!({ "url": url })).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_worktree_add_route(State(state): State<AppState>, Json(body): Json<GitWorktreeAddBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    let options = json!({
        "name": body.name,
        "branch": body.branch,
        "base": body.base,
        "existingBranch": body.existing_branch,
    });
    match git_op(move || worktree_add(Path::new(&cwd), &options)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_worktree_remove_route(State(state): State<AppState>, Json(body): Json<GitWorktreeRemoveBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || worktree_remove(Path::new(&cwd), &body.worktree_path, body.force)).await {
        Ok(p) => Json(json!({ "removed": p })).into_response(),
        Err(e) => bad_request(e),
    }
}

pub async fn git_branch_switch_route(State(state): State<AppState>, Json(body): Json<GitBranchSwitchBody>) -> Response {
    let cwd = match git_path(&body.path, &state.db.current()) { Ok(p) => p, Err(e) => return bad_request(e) };
    match git_op(move || branch_switch(Path::new(&cwd), &body.branch)).await {
        Ok(b) => Json(json!({ "branch": b })).into_response(),
        Err(e) => bad_request(e),
    }
}

/// All 21 git routes (upstream `web_routers/git.py` inventory).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/git/status", get(git_status_route))
        .route("/api/git/gh-auth", get(gh_auth_status_route))
        .route("/api/git/worktrees", get(git_worktrees_route))
        .route("/api/git/branches", get(git_branches_route))
        .route("/api/git/base-branches", get(git_base_branches_route))
        .route("/api/git/review/list", get(git_review_list_route))
        .route("/api/git/review/diff", get(git_review_diff_route))
        // Backward-compat alias for the pre-WP-4.3 `/api/git/diff` stub (now structured).
        .route("/api/git/diff", get(git_review_diff_route))
        .route("/api/git/file-diff", get(git_file_diff_route))
        .route("/api/git/review/commit-context", get(git_commit_context_route))
        .route("/api/git/review/rev-parse", get(git_rev_parse_route))
        .route("/api/git/review/ship-info", get(git_ship_info_route))
        .route("/api/git/review/pr-list", post(git_pr_list_route))
        .route("/api/git/review/stage", post(git_stage_route))
        .route("/api/git/review/unstage", post(git_unstage_route))
        .route("/api/git/review/revert", post(git_revert_route))
        .route("/api/git/review/commit", post(git_commit_route))
        .route("/api/git/review/push", post(git_push_route))
        .route("/api/git/review/create-pr", post(git_create_pr_route))
        .route("/api/git/worktree/add", post(git_worktree_add_route))
        .route("/api/git/worktree/remove", post(git_worktree_remove_route))
        .route("/api/git/branch/switch", post(git_branch_switch_route))
}

// ─────────────── Tests (against a temporary test repo) ───────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Fresh temp dir (unique per test run).
    fn tmp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("hermes_git_review_{}_{}_{n}", std::process::id(), tag));
        let _ = std::fs::create_dir_all(&d);
        d
    }

    fn git_in(cwd: &Path, args: &[&str]) -> (i32, String) {
        let p = git(cwd, args);
        (p.code, format!("{}{}", p.stdout, p.stderr))
    }

    /// Init a repo with an identity + one committed file.
    fn init_repo(dir: &Path) {
        std::fs::write(dir.join("a.txt"), "line1\nline2\n").unwrap();
        git_in(
            dir,
            &[
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=Test",
                "init",
                "-q",
            ],
        );
        git_in(dir, &["config", "user.email", "test@example.com"]);
        git_in(dir, &["config", "user.name", "Test"]);
        git_in(dir, &["add", "-A"]);
        let (code, out) = git_in(
            dir,
            &[
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=Test",
                "commit",
                "-q",
                "-m",
                "initial commit",
            ],
        );
        assert_eq!(code, 0, "init commit failed: {out}");
    }

    fn commit_file(dir: &Path, name: &str, content: &str) {
        std::fs::write(dir.join(name), content).unwrap();
        git_in(dir, &["add", "-A"]);
        let (code, out) = git_in(
            dir,
            &[
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=Test",
                "commit",
                "-q",
                "-m",
                &format!("add {name}"),
            ],
        );
        assert_eq!(code, 0, "commit failed: {out}");
    }

    #[test]
    fn repo_status_parses_branch_and_files() {
        let dir = tmp_dir("status");
        init_repo(&dir);
        // Modify tracked + add untracked.
        std::fs::write(dir.join("a.txt"), "line1\nline2\nline3\n").unwrap();
        std::fs::write(dir.join("new.txt"), "x\ny\nz\n").unwrap();

        let st = repo_status(&dir).expect("status on a repo");
        assert!(st["branch"].is_string(), "branch: {st}");
        assert_eq!(st["changed"], 2, "two changed files: {st}");
        assert_eq!(st["untracked"], 1);
        // +1 (a.txt) + 3 (new.txt untracked insertions).
        assert_eq!(st["added"], 4, "added counts: {st}");

        let paths: Vec<&str> = st["files"].as_array().unwrap().iter().filter_map(|f| f["path"].as_str()).collect();
        assert!(paths.contains(&"a.txt"));
        assert!(paths.contains(&"new.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repo_status_none_on_non_repo() {
        let dir = tmp_dir("nonrepo");
        assert!(repo_status(&dir).is_none());
        let missing = dir.join("does-not-exist");
        assert!(repo_status(&missing).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn review_list_uncommitted_staged_and_unstaged() {
        let dir = tmp_dir("reviewlist");
        init_repo(&dir);
        commit_file(&dir, "b.txt", "one\ntwo\n");
        // Staged change.
        std::fs::write(dir.join("a.txt"), "line1\nline2\nSTAGED\n").unwrap();
        git_in(&dir, &["add", "a.txt"]);
        // Unstaged change in another file.
        std::fs::write(dir.join("b.txt"), "one\ntwo\nthree\n").unwrap();

        let list = review_list(&dir, "uncommitted", None);
        let files = list["files"].as_array().unwrap();
        assert_eq!(files.len(), 2, "{list}");
        let a = files.iter().find(|f| f["path"] == "a.txt").unwrap();
        assert_eq!(a["staged"], true);
        assert_eq!(a["added"], 1);
        let b = files.iter().find(|f| f["path"] == "b.txt").unwrap();
        assert_eq!(b["staged"], false);
        assert_eq!(b["added"], 1);
        // Sorted by path.
        assert_eq!(files[0]["path"], "a.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn review_diff_modified_and_untracked_all_add() {
        let dir = tmp_dir("reviewdiff");
        init_repo(&dir);
        std::fs::write(dir.join("a.txt"), "line1\nCHANGED\n").unwrap();
        std::fs::write(dir.join("brand-new.txt"), "alpha\nbeta\ngamma\n").unwrap();

        let d = review_diff(&dir, "a.txt", "uncommitted", None, false);
        assert!(d.contains("+CHANGED"), "diff: {d}");

        // Untracked file → synthesized all-add diff.
        let d2 = review_diff(&dir, "brand-new.txt", "uncommitted", None, false);
        assert!(d2.contains("+alpha") && d2.contains("+gamma"), "all-add diff: {d2}");

        // Clean tracked file → empty (file-diff never all-adds).
        let d3 = file_diff_vs_head(&dir, "a.txt");
        assert!(!d3.trim().is_empty());
        commit_file(&dir, "clean.txt", "stable\n");
        assert_eq!(file_diff_vs_head(&dir, "clean.txt"), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_unstage_revert_roundtrip() {
        let dir = tmp_dir("stageroundtrip");
        init_repo(&dir);
        std::fs::write(dir.join("a.txt"), "line1\nMODIFIED\n").unwrap();

        review_stage(&dir, Some("a.txt")).unwrap();
        assert_eq!(git_line(&dir, &["diff", "--cached", "--name-only"]), "a.txt");

        review_unstage(&dir, Some("a.txt")).unwrap();
        assert_eq!(git_out(&dir, &["diff", "--cached", "--name-only"]), "");

        // Revert tracked change back to committed state.
        review_revert(&dir, Some("a.txt")).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "line1\nline2\n");

        // Revert untracked file → removed.
        std::fs::write(dir.join("junk.txt"), "bye\n").unwrap();
        review_revert(&dir, Some("junk.txt")).unwrap();
        assert!(!dir.join("junk.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_context_diff_and_recent() {
        let dir = tmp_dir("commitctx");
        init_repo(&dir);
        commit_file(&dir, "b.txt", "x\ny\n");
        std::fs::write(dir.join("b.txt"), "x\ny\npending\n").unwrap();

        std::fs::write(dir.join("c.txt"), "brand-new\n").unwrap();
        let ctx = review_commit_context(&dir);
        assert!(ctx["diff"].as_str().unwrap_or("").contains("+pending"), "{ctx}");
        assert!(ctx["recent"].as_str().unwrap_or("").contains("add b.txt"), "{ctx}");
        // Untracked section present.
        assert!(ctx["diff"].as_str().unwrap_or("").contains("# New (untracked) files:"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rev_parse_head_is_sha() {
        let dir = tmp_dir("revparse");
        init_repo(&dir);
        let sha = review_rev_parse(&dir, None).expect("HEAD sha");
        assert_eq!(sha.len(), 40);
        assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
        // Explicit ref.
        let head_ref = git_line(&dir, &["rev-parse", "--abbrev-ref", "HEAD"]);
        assert_eq!(review_rev_parse(&dir, Some(head_ref.as_str())).as_deref(), Some(sha.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn branch_list_switch_and_base_branches() {
        let dir = tmp_dir("branches");
        init_repo(&dir);
        git_in(&dir, &["branch", "feature-x"]);

        let branches = branch_list(&dir);
        assert!(branches.iter().any(|b| b["name"] == "feature-x"), "{branches:?}");
        // The current (main) tree's branch is checkedOut.
        let cur = git_line(&dir, &["rev-parse", "--abbrev-ref", "HEAD"]);
        assert!(branches.iter().filter(|b| b["name"] == cur).all(|b| b["checkedOut"] == true));

        let switched = branch_switch(&dir, "feature-x").unwrap();
        assert_eq!(switched, "feature-x");
        assert_eq!(git_line(&dir, &["rev-parse", "--abbrev-ref", "HEAD"]), "feature-x");

        // Sanitization: whitespace + illegal chars.
        let s = sanitize_branch("my  branch//name..x!!");
        assert!(!s.contains(' ') && !s.contains("//") && !s.contains(".."), "{s}");

        let base = base_branch_list(&dir);
        assert!(base.iter().any(|b| b["name"] == "feature-x"));
        assert!(base.iter().all(|b| b["isRemote"] == false)); // no remote in this repo
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_add_remove_roundtrip() {
        let dir = tmp_dir("worktrees");
        init_repo(&dir);

        let res = worktree_add(
            &dir,
            &json!({ "name": "wt-test", "branch": "hermes/wt-test" }),
        )
        .unwrap();
        let wt_path = PathBuf::from(res["path"].as_str().unwrap());
        assert!(wt_path.is_dir(), "worktree dir exists: {res}");
        assert_eq!(res["branch"], "hermes/wt-test");
        // The worktree shows up in the list.
        let trees = worktree_list(&dir);
        let norm = |v: &Value| v.as_str().unwrap_or("").replace('\\', "/");
        assert!(trees.iter().any(|t| norm(&t["path"]) == norm(&res["path"])), "{trees:?}");

        let removed = worktree_remove(&dir, wt_path.to_str().unwrap(), false).unwrap();
        assert_eq!(Path::new(&removed), wt_path.as_path());
        assert!(!wt_path.exists(), "worktree dir gone after remove");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worktree_add_existing_branch_switches_main_tree() {
        let dir = tmp_dir("wtexisting");
        init_repo(&dir);
        git_in(&dir, &["branch", "trunk-alt"]);
        // Switching to a non-default existing branch creates a worktree checkout.
        let res = worktree_add(&dir, &json!({ "existingBranch": "trunk-alt" })).unwrap();
        assert_eq!(res["branch"], "trunk-alt");
        let wt_path = PathBuf::from(res["path"].as_str().unwrap());
        assert!(wt_path.is_dir(), "{res}");
        worktree_remove(&dir, res["path"].as_str().unwrap(), true).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_to_bare_remote_and_commit_with_push() {
        let base = tmp_dir("push");
        // Bare "origin".
        let origin = base.join("origin.git");
        std::fs::create_dir_all(&origin).unwrap();
        git_in(&origin, &["init", "-q", "--bare"]);

        let repo = base.join("work");
        std::fs::create_dir_all(&repo).unwrap();
        init_repo(&repo);
        git_in(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        commit_file(&repo, "feature.txt", "feat\n");

        // Push the current branch (no upstream yet → push -u origin <branch>).
        review_push(&repo).expect("push succeeds");
        let cur = git_line(&repo, &["rev-parse", "--abbrev-ref", "HEAD"]);
        assert_eq!(git_in(&origin, &["rev-parse", "--verify", format!("refs/heads/{cur}").as_str()]).0, 0);

        // review_commit with push=true stages + commits + pushes.
        std::fs::write(repo.join("more.txt"), "more\n").unwrap();
        review_commit(&repo, "second commit", true).expect("commit+push");
        let (code, out) = git_in(&origin, &["log", "--oneline", "-1"]);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("second commit"), "{out}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pr_payload_and_query_shape() {
        // PR-Payload-Assert: the GraphQL → payload mapping is deterministic.
        let node = json!({
            "number": 42, "state": "OPEN", "isDraft": true, "isCrossRepository": false,
            "title": "My PR", "url": "https://github.com/o/r/pull/42", "headRefName": "feature-x"
        });
        let payload = pr_payload(&node);
        assert_eq!(payload["number"], 42);
        assert_eq!(payload["state"], "open"); // lowercased
        assert_eq!(payload["draft"], true);
        assert_eq!(payload["branch"], "feature-x");
        assert_eq!(payload["title"], "My PR");

        // own_pr: by-number aliases are ours; by-branch skips cross-repo nodes.
        let cross = json!({ "nodes": [json!({"isCrossRepository": true, "headRefName": "main"})] });
        assert!(own_pr("b0", &cross).is_none());
        let own = json!({ "nodes": [json!({"isCrossRepository": false, "headRefName": "feature-x"}), null] });
        assert_eq!(own_pr("b0", &own).unwrap()["headRefName"], "feature-x");
        assert_eq!(own_pr("n1", &node).unwrap()["number"], 42);

        // Query builder: per-branch aliases + by-number fields.
        let q = pr_query("owner", "repo", &["b1".into(), "b2".into()], &[7]);
        assert!(q.contains("b0: pullRequests(headRefName: \"b1\""), "{q}");
        assert!(q.contains("b1: pullRequests(headRefName: \"b2\""), "{q}");
        assert!(q.contains("n0: pullRequest(number: 7)"), "{q}");
    }

    #[test]
    fn ship_info_degrades_without_gh() {
        let dir = tmp_dir("shipinfo");
        init_repo(&dir);
        let info = review_ship_info(&dir);
        assert!(info.get("ghReady").is_some());
        if which_gh().is_none() {
            // Hermetic: no gh on PATH → not ready.
            assert_eq!(info["ghReady"], false, "{info}");
            assert!(info["pr"].is_null());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_path_hardening() {
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        // Empty / NUL rejected.
        assert!(git_path("", &db).is_err());
        assert!(git_path("   ", &db).is_err());
        assert!(git_path("a\0b", &db).is_err());
        // Relative paths pass through untouched.
        let p = git_path("some/repo", &db).unwrap();
        assert_eq!(p, PathBuf::from("some/repo"));
        #[cfg(not(windows))]
        {
            // POSIX absolute path passes through (no MSYS conversion off-Windows).
            let p = git_path("/some/repo", &db).unwrap();
            assert_eq!(p, PathBuf::from("/some/repo"));
        }
        #[cfg(windows)]
        {
            // Git Bash style: /c/Users/x → C:\Users\x
            let p = git_path("/c/Users/example/proj", &db).unwrap();
            assert!(p.to_string_lossy().starts_with("C:"), "{p:?}");
        }
    }

    #[test]
    fn git_path_dot_uses_configured_terminal_cwd() {
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        let dir = tmp_dir("dot_cwd");
        db.set_config("terminal.cwd", &dir.to_string_lossy()).unwrap();
        let resolved = git_path(".", &db).unwrap();
        assert_eq!(resolved, dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn harden_git_argv_inserts_driver_flags() {
        // diff-rendering subcommand gets the flags right after it.
        let args: Vec<String> = ["diff", "HEAD", "--stat"].iter().map(|s| s.to_string()).collect();
        let hardened = harden_git_argv(&args);
        assert_eq!(hardened, vec!["diff", "--no-ext-diff", "--no-textconv", "HEAD", "--stat"]);

        // Non-diff subcommand unchanged.
        let args: Vec<String> = ["status", "-s"].iter().map(|s| s.to_string()).collect();
        assert_eq!(harden_git_argv(&args), args);

        // Value options are not mistaken for the subcommand (-c diff=x).
        let args: Vec<String> = ["-c", "diff.external=evil", "log"].iter().map(|s| s.to_string()).collect();
        let hardened = harden_git_argv(&args);
        assert_eq!(hardened[3], "--no-ext-diff");
    }

    #[test]
    fn resolve_rename_path_forms() {
        assert_eq!(resolve_rename_path("plain.txt"), "plain.txt");
        assert_eq!(resolve_rename_path("old.txt => new.txt"), "new.txt");
        assert_eq!(resolve_rename_path("dir/{old => new}/f.txt"), "dir/new/f.txt");
    }

    #[test]
    fn review_list_branch_scope_needs_base() {
        let dir = tmp_dir("branchscope");
        init_repo(&dir);
        // No remote + no main/master merge-base candidate → empty (degrades, not an error).
        let list = review_list(&dir, "branch", None);
        assert!(list["files"].is_array());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
