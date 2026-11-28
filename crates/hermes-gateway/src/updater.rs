//! WP-4.5 — `hermes update` (Git-Kanal) mit Pre-Update-Backup + Dryrun.
//! Upstream-Parität: hermes_cli/update_cmd.py (1985 Zeilen, Git/Docker/Nix-Kanäle, Fleet-Planning).
//! Portierter Scope: Git-Kanal (fetch → ff-only merge), timestampiertes Backup der getrackten
//! Dateien vor dem Update, Dryrun-Bericht. Docker-/Nix-Kanäle sind dokumentierte Deferrals
//! (liefern einen expliziten Status statt zu crashen).

use axum::extract::{Json, State};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Git-Aufruf im Working Tree; liefert trimmed stdout oder eine Fehlermeldung.
fn git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| format!("git nicht ausführbar: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "git {} fehlgeschlagen ({}): {}",
            args.first().copied().unwrap_or(""),
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Git-Working-Tree auflösen: Config `update.repo_path` > Parent der aktuellen Exe.
fn resolve_repo(db: &hermes_state::StateDb) -> Result<PathBuf, String> {
    if let Some(p) = db.get_config("update.repo_path").ok().flatten() {
        return Ok(PathBuf::from(p));
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.to_path_buf()))
        .ok_or_else(|| "Kein Update-Ziel: setze Config 'update.repo_path' (Git-Working-Tree)".to_string())
}

/// Getrackte Dateien vor dem Update nach `<root>/backups/update-<ts>/` kopieren + Manifest.
fn make_backup(repo: &Path) -> Result<PathBuf, String> {
    let files = git(repo, &["ls-files"])?;
    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let root = hermes_state::StateDb::profiles_root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let backup_dir = root.join("backups").join(format!("update-{}", ts));
    std::fs::create_dir_all(&backup_dir).map_err(|e| format!("Backup-Dir: {}", e))?;

    let mut copied = 0usize;
    for line in files.lines() {
        let rel = Path::new(line);
        let src = repo.join(rel);
        if !src.is_file() {
            continue;
        }
        let dst = backup_dir.join(rel);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        if std::fs::copy(&src, &dst).is_ok() {
            copied += 1;
        }
    }
    let head = git(repo, &["rev-parse", "HEAD"]).unwrap_or_default();
    let manifest = json!({
        "created": chrono::Utc::now().to_rfc3339(),
        "repo": repo.display().to_string(),
        "commit_before_update": head,
        "files_backed_up": copied,
    });
    std::fs::write(backup_dir.join("manifest.json"), manifest.to_string())
        .map_err(|e| format!("Manifest: {}", e))?;
    Ok(backup_dir)
}

/// Kernlogik (testbar ohne HTTP): Git-Kanal mit Backup + Dryrun.
pub fn run_update(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let channel = db
        .get_config("update.channel")
        .ok()
        .flatten()
        .unwrap_or_else(|| "git".to_string());
    match channel.as_str() {
        "git" => git_channel(db, dry_run),
        "docker" | "nix" => json!({
            "ok": false,
            "channel": channel,
            "error": format!(
                "Kanal '{}' wird in diesem Port nicht unterstützt (dokumentiertes Deferral — Upstream update_cmd.py).",
                channel
            ),
        }),
        other => json!({
            "ok": false,
            "channel": other,
            "error": "Unbekannter Update-Kanal.",
        }),
    }
}

fn git_channel(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let repo = match resolve_repo(db) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    if git(&repo, &["rev-parse", "--is-inside-work-tree"]).is_err() {
        return json!({ "ok": false, "error": format!("{} ist kein Git-Working-Tree.", repo.display()) });
    }
    let branch = match git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"]) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    if branch == "HEAD" {
        return json!({ "ok": false, "error": "Detached HEAD — Update-Kanal Git benötigt einen Branch." });
    }
    if let Err(e) = git(&repo, &["fetch", "origin"]) {
        return json!({ "ok": false, "error": e });
    }
    let remote_ref = format!("origin/{}", branch);
    let behind: u32 = git(&repo, &["rev-list", &format!("HEAD..{}", remote_ref), "--count"])
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if behind == 0 {
        return json!({ "ok": true, "channel": "git", "updated": false, "reason": "already up to date" });
    }
    let from = git(&repo, &["rev-parse", "--short", "HEAD"]).unwrap_or_default();
    if dry_run {
        let files_changed = git(&repo, &["diff", "--name-only", "HEAD", &remote_ref])
            .ok()
            .map(|s| s.lines().count())
            .unwrap_or(0);
        return json!({
            "ok": true,
            "channel": "git",
            "dry_run": true,
            "would_update": behind,
            "files_changed": files_changed,
            "from": from,
        });
    }
    // Backup VOR dem Update (Rollback-Punkt).
    let backup_dir = match make_backup(&repo) {
        Ok(d) => d,
        Err(e) => return json!({ "ok": false, "error": format!("Backup fehlgeschlagen: {}", e) }),
    };
    let local_changes_policy = db
        .get_config("updates.non_interactive_local_changes")
        .ok()
        .flatten()
        .unwrap_or_else(|| "stash".to_string())
        .to_ascii_lowercase();
    let is_dirty = !git(&repo, &["status", "--porcelain"])
        .unwrap_or_default()
        .is_empty();
    let mut local_action: Option<&str> = None;
    if is_dirty {
        if local_changes_policy == "discard" {
            let _ = git(&repo, &["reset", "--hard", "HEAD"]);
            local_action = Some("discarded");
        } else {
            let _ = git(&repo, &["stash", "push", "-u", "-m", "hermes-auto-update"]);
            local_action = Some("stashed");
        }
    }
    if let Err(e) = git(&repo, &["merge", "--ff-only", &remote_ref]) {
        return json!({
            "ok": false,
            "error": e,
            "backup_dir": backup_dir.display().to_string(),
            "local_changes_action": local_action,
        });
    }
    let to = git(&repo, &["rev-parse", "--short", "HEAD"]).unwrap_or_default();
    json!({
        "ok": true,
        "channel": "git",
        "updated": true,
        "from": from,
        "to": to,
        "commits": behind,
        "backup_dir": backup_dir.display().to_string(),
        "local_changes_action": local_action,
    })
}

/// POST /api/update/run {dry_run?} — `hermes update` (Upstream-CLI-Parität).
pub async fn update_run_handler(
    State(state): State<crate::gateway_server::AppState>,
    Json(req): Json<Value>,
) -> Json<Value> {
    let dry_run = req.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
    Json(run_update(&state.db, dry_run))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_state::StateDb;
    use std::process::Command as C;

    fn gitc(dir: &Path, args: &[&str]) -> String {
        let out = C::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Bare Remote + Clone als Working Tree; liefert (remote, worktree).
    fn make_git_install(tmp: &Path) -> (PathBuf, PathBuf) {
        let remote = tmp.join("remote.git");
        std::fs::create_dir_all(&remote).unwrap();
        gitc(&remote, &["init", "--bare", "-b", "main", "."]);

        // Seed-Commit im Remote via temporärem Clone.
        let seed = tmp.join("seed");
        C::new("git").arg("clone").arg(&remote).arg(&seed).output().unwrap();
        std::fs::write(seed.join("app.txt"), "v1\n").unwrap();
        gitc(&seed, &["add", "-A"]);
        gitc(
            &seed,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-m",
                "v1",
            ],
        );
        gitc(&seed, &["push", "origin", "main"]);

        let work = tmp.join("install");
        C::new("git").arg("clone").arg(&remote).arg(&work).output().unwrap();
        (remote, work)
    }

    /// Datei lesen + CRLF→LF normalisieren (Git autocrlf auf Windows).
    fn read_norm(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap().replace('\r', "")
    }

    #[test]
    fn update_dry_run_and_apply() {
        let tmp = tempfile::tempdir().unwrap();
        let (remote, work) = make_git_install(tmp.path());

        // Upstream-Commit im Remote erzeugen.
        let seed2 = tmp.path().join("seed2");
        C::new("git").arg("clone").arg(&remote).arg(&seed2).output().unwrap();
        std::fs::write(seed2.join("app.txt"), "v2\n").unwrap();
        gitc(
            &seed2,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-am",
                "v2",
            ],
        );
        gitc(&seed2, &["push", "origin", "main"]);

        let db = StateDb::open_in_memory().unwrap();
        db.set_config("update.repo_path", work.to_string_lossy().as_ref()).ok();

        // 1) Dryrun: meldet ausstehendes Update, ändert nichts.
        let dry = run_update(&db, true);
        assert_eq!(dry["ok"], true);
        assert_eq!(dry["dry_run"], true);
        assert_eq!(dry["would_update"], 1);
        assert_eq!(dry["files_changed"], 1);
        assert_eq!(read_norm(&work.join("app.txt")), "v1\n");

        // 2) Real run: ff-only merge + Backup mit altem Inhalt.
        let res = run_update(&db, false);
        assert_eq!(res["ok"], true, "update failed: {}", res);
        assert_eq!(res["updated"], true);
        assert_eq!(res["commits"], 1);
        assert_eq!(read_norm(&work.join("app.txt")), "v2\n");

        let backup_dir = PathBuf::from(res["backup_dir"].as_str().unwrap());
        assert!(backup_dir.is_dir(), "Backup-Dir fehlt");
        assert_eq!(
            read_norm(&backup_dir.join("app.txt")),
            "v1\n",
            "Backup muss den PRE-Update-Stand enthalten"
        );
        let manifest: Value = serde_json::from_str(&std::fs::read_to_string(backup_dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["files_backed_up"], 1);

        // 3) Zweiter Run: already up to date.
        let again = run_update(&db, false);
        assert_eq!(again["ok"], true);
        assert_eq!(again["updated"], false);
    }

    #[test]
    fn update_docker_channel_is_documented_deferral() {
        let db = StateDb::open_in_memory().unwrap();
        db.set_config("update.channel", "docker").ok();
        let res = run_update(&db, true);
        assert_eq!(res["ok"], false);
        assert!(res["error"].as_str().unwrap().contains("nicht unterstützt"));
    }

    #[test]
    fn update_non_git_target_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let db = StateDb::open_in_memory().unwrap();
        db.set_config("update.repo_path", tmp.path().to_string_lossy().as_ref()).ok();
        let res = run_update(&db, true);
        assert_eq!(res["ok"], false);
        assert!(res["error"].as_str().unwrap().contains("kein Git-Working-Tree"));
    }
}
