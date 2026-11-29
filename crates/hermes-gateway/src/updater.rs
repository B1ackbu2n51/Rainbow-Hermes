//! WP-4.5 — `hermes update` (GitHub Releases + Git-Kanal) mit Pre-Update-Backup & Dryrun.
//!
//! Standard-Repository: `https://github.com/B1ackbu2n51/Rainbow-Hermes`.
//! - `github`-Kanal: Prüft GitHub Releases, vergleicht SemVer, lädt den passenden Plattform-Installer
//!   herunter, verifiziert `SHA256SUMS.txt` (sofern vorhanden), sichert `hermes.db` und startet den Installer.
//! - `git`-Kanal: `fetch origin` → `merge --ff-only` mit Pre-Update-Backup.
//! - `auto` (Default): Nutzt `git`, wenn `update.repo_path` gesetzt ist oder die Binary in einem
//!   Git-Working-Tree liegt; andernfalls `github` (ideal für Installer-Installationen).

use axum::extract::{Json, State};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_GITHUB_REPO: &str = "B1ackbu2n51/Rainbow-Hermes";
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

/// Extrahiert das erste `X.Y.Z`-SemVer-Tripel aus einem Tag-/Release-Namen
/// (z. B. `"Rainbow-Hermes-Rust-V0.2.2"` -> `(0, 2, 2)`, `"v0.2.4"` -> `(0, 2, 4)`).
pub fn extract_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if !bytes[i].is_ascii_digit() {
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_digit() {
            continue;
        }
        let rest = &raw[i..];
        let mut parts = rest.split('.');
        let major_s = parts.next()?;
        let minor_s = parts.next()?;
        let patch_raw = parts.next()?;
        let patch_digits: String = patch_raw
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if major_s.is_empty()
            || minor_s.is_empty()
            || patch_digits.is_empty()
            || !major_s.chars().all(|c| c.is_ascii_digit())
            || !minor_s.chars().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        if let (Ok(maj), Ok(min), Ok(pat)) = (
            major_s.parse::<u64>(),
            minor_s.parse::<u64>(),
            patch_digits.parse::<u64>(),
        ) {
            return Some((maj, min, pat));
        }
    }
    None
}

/// Validiert & normalisiert `owner/repo` (akzeptiert auch `https://github.com/owner/repo(.git)`).
pub fn validate_github_repo(raw: &str) -> Result<String, String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://github.com/")
        .trim_start_matches("http://github.com/")
        .trim_end_matches('/')
        .trim_end_matches(".git");
    if trimmed.is_empty() {
        return Ok(DEFAULT_GITHUB_REPO.to_string());
    }
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err("Ungültiges GitHub-Repository (erwartet 'owner/repo')".to_string());
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    if !valid_part(owner) || !valid_part(repo) || repo.contains('/') {
        return Err(format!("Ungültiges GitHub-Repository: '{}'", trimmed));
    }
    Ok(format!("{}/{}", owner, repo))
}

/// Wählt das passende Installer-Asset für `target_os` (`"windows"` | `"linux"`) und Variante (`want_tl`).
pub fn select_release_asset<'a>(
    assets: &'a [Value],
    target_os: &str,
    want_tl: bool,
) -> Option<&'a Value> {
    let candidates: Vec<&Value> = assets
        .iter()
        .filter(|a| {
            let Some(name) = a["name"].as_str() else {
                return false;
            };
            let lower = name.to_ascii_lowercase();
            match target_os {
                "windows" => lower.starts_with("hermes-installer") && lower.ends_with(".exe"),
                "linux" => {
                    lower.starts_with("hermes-installer-linux-x86_64") && !lower.ends_with(".deb")
                }
                _ => false,
            }
        })
        .collect();

    if candidates.is_empty() {
        return None;
    }

    candidates
        .iter()
        .copied()
        .find(|a| {
            let lower = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
            let is_tl = lower.contains("-tl");
            is_tl == want_tl
        })
        .or_else(|| candidates.first().copied())
}

/// Prüft einen berechneten SHA-256-Hex-Digest gegen den Inhalt einer `SHA256SUMS.txt`.
pub fn verify_sha256sums(sums_text: &str, asset_name: &str, actual_hex: &str) -> Option<bool> {
    let target = asset_name.trim();
    let actual_norm = actual_hex.trim().to_ascii_lowercase();
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        let clean_file = file.trim_start_matches('*');
        if clean_file == target && hash.len() == 64 {
            return Some(hash.to_ascii_lowercase() == actual_norm);
        }
    }
    None
}

fn is_allowed_download_url(url: &str, api_base: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.starts_with("https://github.com/")
        || trimmed.starts_with("https://objects.githubusercontent.com/")
        || trimmed.starts_with("https://release-assets.githubusercontent.com/")
        || trimmed.starts_with("https://api.github.com/")
    {
        return true;
    }
    let base_prefix = api_base.trim_end_matches('/');
    !base_prefix.is_empty() && trimmed.starts_with(base_prefix)
}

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
    if let Some(p) = db
        .get_config("update.repo_path")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Ok(PathBuf::from(p));
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.to_path_buf()))
        .ok_or_else(|| {
            "Kein Update-Ziel: setze Config 'update.repo_path' (Git-Working-Tree)".to_string()
        })
}

fn state_root_dir() -> PathBuf {
    hermes_state::StateDb::profiles_root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Getrackte Dateien vor dem Update nach `<root>/backups/update-<ts>/` kopieren + Manifest.
fn make_backup(repo: &Path) -> Result<PathBuf, String> {
    let files = git(repo, &["ls-files"])?;
    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let backup_dir = state_root_dir().join("backups").join(format!("update-{}", ts));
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

fn backup_db_snapshot() -> Option<String> {
    let root = state_root_dir();
    let db_path = root.join("hermes.db");
    if !db_path.is_file() {
        return None;
    }
    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let backup_dir = root.join("backups").join(format!("update-{}", ts));
    std::fs::create_dir_all(&backup_dir).ok()?;
    std::fs::copy(&db_path, backup_dir.join("hermes.db")).ok()?;
    Some(backup_dir.display().to_string())
}

fn resolve_effective_channel(db: &hermes_state::StateDb) -> String {
    let raw = db
        .get_config("update.channel")
        .ok()
        .flatten()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match raw.as_str() {
        "git" | "github" | "docker" | "nix" => raw,
        "" | "auto" => {
            let has_explicit_repo_path = db
                .get_config("update.repo_path")
                .ok()
                .flatten()
                .is_some_and(|s| !s.trim().is_empty());
            if has_explicit_repo_path {
                return "git".to_string();
            }
            if let Ok(exe) = std::env::current_exe()
                && let Some(dir) = exe.parent()
                && git(dir, &["rev-parse", "--is-inside-work-tree"]).is_ok()
            {
                return "git".to_string();
            }
            "github".to_string()
        }
        other => other.to_string(),
    }
}

/// Kernlogik (synchron für CLI/Tests): GitHub Releases, Git-Kanal oder dokumentiertes Deferral.
pub fn run_update(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let channel = resolve_effective_channel(db);
    match channel.as_str() {
        "git" => git_channel(db, dry_run),
        "github" => {
            let db_clone = db.clone();
            std::thread::spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return json!({ "ok": false, "channel": "github", "error": "Tokio-Runtime konnte nicht gestartet werden." });
                };
                rt.block_on(github_channel_async(&db_clone, dry_run))
            })
            .join()
            .unwrap_or_else(|_| json!({ "ok": false, "channel": "github", "error": "Update-Thread fehlgeschlagen." }))
        }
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

/// Asynchrone Update-Ausführung (direkt vom Gateway-Handler genutzt).
pub async fn run_update_async(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let channel = resolve_effective_channel(db);
    match channel.as_str() {
        "github" => github_channel_async(db, dry_run).await,
        _ => run_update(db, dry_run),
    }
}

async fn github_channel_async(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let raw_repo = db
        .get_config("update.github_repo")
        .ok()
        .flatten()
        .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string());
    let repo = match validate_github_repo(&raw_repo) {
        Ok(r) => r,
        Err(e) => return json!({ "ok": false, "channel": "github", "error": e }),
    };
    let api_base = db
        .get_config("update.github_api_base")
        .ok()
        .flatten()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE.to_string());
    let want_tl = db
        .get_config("update.variant")
        .ok()
        .flatten()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("tl"));
    let token = db
        .get_config("update.github_token")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("GITHUB_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });

    let client = match reqwest::Client::builder()
        .user_agent(format!("rusty-hermes/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(120))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return json!({ "ok": false, "channel": "github", "repo": repo, "error": e.to_string() });
        }
    };

    let build_req = |url: &str| {
        let mut req = client
            .get(url)
            .header("Accept", "application/vnd.github+json");
        if let Some(ref tok) = token {
            req = req.bearer_auth(tok.trim());
        }
        req
    };

    let latest_url = format!("{}/repos/{}/releases/latest", api_base, repo);
    let resp = match build_req(&latest_url).send().await {
        Ok(r) => r,
        Err(e) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("GitHub-API nicht erreichbar: {}", e)
            });
        }
    };

    let release: Value = if resp.status() == reqwest::StatusCode::NOT_FOUND {
        let list_url = format!("{}/repos/{}/releases", api_base, repo);
        let list_resp = match build_req(&list_url).send().await {
            Ok(r) => r,
            Err(e) => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": format!("GitHub-Releases-Liste nicht erreichbar: {}", e)
                });
            }
        };
        if !list_resp.status().is_success() {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("GitHub Releases API HTTP {}", list_resp.status())
            });
        }
        let arr: Vec<Value> = list_resp.json().await.unwrap_or_default();
        let picked = arr
            .iter()
            .find(|r| r["draft"].as_bool() != Some(true) && r["prerelease"].as_bool() != Some(true))
            .or_else(|| arr.iter().find(|r| r["draft"].as_bool() != Some(true)))
            .cloned();
        match picked {
            Some(v) => v,
            None => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": format!("Keine veröffentlichten Releases für {} gefunden.", repo)
                });
            }
        }
    } else if !resp.status().is_success() {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": format!("GitHub Releases API HTTP {}", resp.status())
        });
    } else {
        match resp.json::<Value>().await {
            Ok(v) => v,
            Err(e) => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": format!("Ungültige GitHub-Release-Antwort: {}", e)
                });
            }
        }
    };

    let tag = release["tag_name"].as_str().unwrap_or("").to_string();
    let release_name = release["name"].as_str().unwrap_or(&tag).to_string();
    let release_url = release["html_url"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| format!("https://github.com/{}/releases", repo));

    let current_ver_str = env!("CARGO_PKG_VERSION");
    let current_sem = extract_semver(current_ver_str).unwrap_or((0, 0, 0));
    let latest_sem = extract_semver(&tag).or_else(|| extract_semver(&release_name));
    let latest_ver_str = latest_sem
        .map(|(a, b, c)| format!("{a}.{b}.{c}"))
        .unwrap_or_else(|| tag.clone());
    let update_available = latest_sem.is_some_and(|l| l > current_sem);

    let assets = release["assets"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let selected_asset = select_release_asset(assets, std::env::consts::OS, want_tl);
    let asset_name = selected_asset
        .and_then(|a| a["name"].as_str())
        .map(String::from);
    let asset_size = selected_asset.and_then(|a| a["size"].as_u64());
    let download_url = selected_asset
        .and_then(|a| a["browser_download_url"].as_str())
        .map(String::from);

    if dry_run || !update_available {
        return json!({
            "ok": true,
            "channel": "github",
            "repo": repo,
            "dry_run": dry_run,
            "updated": false,
            "update_available": update_available,
            "current_version": current_ver_str,
            "latest_version": latest_ver_str,
            "tag": tag,
            "release_url": release_url,
            "asset_name": asset_name,
            "asset_size": asset_size,
            "download_url": download_url,
            "reason": if update_available { "update available" } else { "already up to date" },
        });
    }

    let (Some(dl_url), Some(a_name)) = (download_url, asset_name) else {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "tag": tag,
            "release_url": release_url,
            "error": format!("Kein passendes Installer-Asset für OS '{}' im Release '{}' gefunden.", std::env::consts::OS, tag)
        });
    };

    if !is_allowed_download_url(&dl_url, &api_base) {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": format!("Download-URL abgelehnt (nicht vertrauenswürdiger Host): {}", dl_url)
        });
    }

    let backup_dir = backup_db_snapshot();
    let dl_resp = match build_req(&dl_url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("Asset-Download HTTP {}", r.status())
            });
        }
        Err(e) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("Asset-Download fehlgeschlagen: {}", e)
            });
        }
    };
    let bytes = match dl_resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("Download-Stream fehlgeschlagen: {}", e)
            });
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256_hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let safe_name = Path::new(&a_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hermes-installer");
    let updates_dir = state_root_dir().join("updates");
    if let Err(e) = std::fs::create_dir_all(&updates_dir) {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": format!("Update-Ordner nicht erstellbar: {}", e)
        });
    }
    let dest_path = updates_dir.join(safe_name);
    if let Err(e) = std::fs::write(&dest_path, &bytes) {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": format!("Installer konnte nicht gespeichert werden: {}", e)
        });
    }

    let mut checksum_verified: Option<bool> = None;
    if let Some(sums_url) = assets
        .iter()
        .find(|a| a["name"].as_str() == Some("SHA256SUMS.txt"))
        .and_then(|a| a["browser_download_url"].as_str())
        && is_allowed_download_url(sums_url, &api_base)
        && let Ok(s_resp) = build_req(sums_url).send().await
        && s_resp.status().is_success()
        && let Ok(sums_txt) = s_resp.text().await
    {
        checksum_verified = verify_sha256sums(&sums_txt, safe_name, &sha256_hex);
        if checksum_verified == Some(false) {
            let _ = std::fs::remove_file(&dest_path);
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("SHA-256-Prüfung fehlgeschlagen für '{}' (Datei gelöscht).", safe_name),
                "sha256": sha256_hex,
            });
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dest_path, std::fs::Permissions::from_mode(0o755));
    }

    let no_launch = db
        .get_config("update.no_launch")
        .ok()
        .flatten()
        .is_some_and(|v| v.trim() == "true" || v.trim() == "1")
        || std::env::var("HERMES_UPDATE_NO_LAUNCH").as_deref() == Ok("1");
    let launched = if no_launch {
        false
    } else {
        Command::new(&dest_path).spawn().is_ok()
    };

    json!({
        "ok": true,
        "channel": "github",
        "repo": repo,
        "updated": true,
        "launched": launched,
        "from": current_ver_str,
        "to": latest_ver_str,
        "tag": tag,
        "release_url": release_url,
        "asset_name": safe_name,
        "downloaded_path": dest_path.display().to_string(),
        "sha256": sha256_hex,
        "checksum_verified": checksum_verified,
        "backup_dir": backup_dir,
    })
}

fn git_channel(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let repo = match resolve_repo(db) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    if git(&repo, &["rev-parse", "--is-inside-work-tree"]).is_err() {
        return json!({
            "ok": false,
            "error": format!("{} ist kein Git-Working-Tree.", repo.display())
        });
    }
    let branch = match git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"]) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    if branch == "HEAD" {
        return json!({
            "ok": false,
            "error": "Detached HEAD — Update-Kanal Git benötigt einen Branch."
        });
    }
    if git(&repo, &["remote", "get-url", "origin"]).is_err() {
        let gh_repo = db
            .get_config("update.github_repo")
            .ok()
            .flatten()
            .and_then(|s| validate_github_repo(&s).ok())
            .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string());
        let remote_url = format!("https://github.com/{}.git", gh_repo);
        if let Err(e) = git(&repo, &["remote", "add", "origin", &remote_url]) {
            return json!({ "ok": false, "error": e });
        }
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

/// POST /api/update/run {dry_run?, channel?, github_repo?, repo_path?, save_config?}
pub async fn update_run_handler(
    State(state): State<crate::gateway_server::AppState>,
    Json(req): Json<Value>,
) -> Json<Value> {
    let dry_run = req.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
    let save_cfg = req
        .get("save_config")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if save_cfg {
        let db = state.db.current();
        if let Some(ch) = req.get("channel").and_then(|v| v.as_str()) {
            let _ = db.set_config("update.channel", ch.trim());
        }
        if let Some(gh) = req.get("github_repo").and_then(|v| v.as_str()) {
            let _ = db.set_config("update.github_repo", gh.trim());
        }
        if let Some(rp) = req.get("repo_path").and_then(|v| v.as_str()) {
            let _ = db.set_config("update.repo_path", rp.trim());
        }
    }
    let db = state.db.current();
    Json(run_update_async(&db, dry_run).await)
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
        assert!(
            out.status.success(),
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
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
    fn extract_semver_and_asset_selection_cover_rainbow_hermes_tags() {
        assert_eq!(extract_semver("Rainbow-Hermes-Rust-V0.2.2"), Some((0, 2, 2)));
        assert_eq!(extract_semver("v0.2.4"), Some((0, 2, 4)));
        assert_eq!(extract_semver("no-version"), None);
        assert_eq!(
            validate_github_repo("https://github.com/B1ackbu2n51/Rainbow-Hermes.git").unwrap(),
            "B1ackbu2n51/Rainbow-Hermes"
        );
        assert!(validate_github_repo("../evil/repo").is_err());

        let assets = vec![
            json!({ "name": "hermes-installer-v0.2.4.exe", "size": 100 }),
            json!({ "name": "hermes-installer-v0.2.4-TL.exe", "size": 110 }),
            json!({ "name": "hermes-installer-linux-x86_64-v0.2.4", "size": 200 }),
            json!({ "name": "rusty-hermes_0.2.4_amd64.deb", "size": 50 }),
        ];
        assert_eq!(
            select_release_asset(&assets, "windows", false).unwrap()["name"],
            "hermes-installer-v0.2.4.exe"
        );
        assert_eq!(
            select_release_asset(&assets, "windows", true).unwrap()["name"],
            "hermes-installer-v0.2.4-TL.exe"
        );
        assert_eq!(
            select_release_asset(&assets, "linux", false).unwrap()["name"],
            "hermes-installer-linux-x86_64-v0.2.4"
        );
    }

    #[tokio::test]
    async fn github_channel_dry_run_download_and_sha256_verification() {
        use axum::routing::get;

        let _env_guard = crate::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let payload = b"fake-installer-binary-v9.9.9".to_vec();
        let mut h = Sha256::new();
        h.update(&payload);
        let good_hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();

        let asset_name = if cfg!(windows) {
            "hermes-installer-v9.9.9.exe"
        } else {
            "hermes-installer-linux-x86_64-v9.9.9"
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let sums_good = format!("{good_hex}  {asset_name}\n");
        let sums_bad = format!(
            "{}  {asset_name}\n",
            "0".repeat(64)
        );
        let sums_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let sums_flag_srv = std::sync::Arc::clone(&sums_flag);
        let payload_srv = payload.clone();
        let base_srv = base.clone();
        let asset_srv = asset_name.to_string();

        let app = axum::Router::new()
            .route(
                "/repos/B1ackbu2n51/Rainbow-Hermes/releases/latest",
                get(move || {
                    let base_srv = base_srv.clone();
                    let asset_srv = asset_srv.clone();
                    async move {
                        Json(json!({
                            "tag_name": "Rainbow-Hermes-Rust-V9.9.9",
                            "name": "V9.9.9",
                            "html_url": format!("{base_srv}/releases/V9.9.9"),
                            "assets": [
                                {
                                    "name": asset_srv,
                                    "size": 28,
                                    "browser_download_url": format!("{base_srv}/dl/{asset_srv}")
                                },
                                {
                                    "name": "SHA256SUMS.txt",
                                    "size": 90,
                                    "browser_download_url": format!("{base_srv}/dl/SHA256SUMS.txt")
                                }
                            ]
                        }))
                    }
                }),
            )
            .route(
                &format!("/dl/{asset_name}"),
                get(move || {
                    let p = payload_srv.clone();
                    async move { p }
                }),
            )
            .route(
                "/dl/SHA256SUMS.txt",
                get(move || {
                    let good = sums_good.clone();
                    let bad = sums_bad.clone();
                    let flag = std::sync::Arc::clone(&sums_flag_srv);
                    async move {
                        if flag.load(std::sync::atomic::Ordering::SeqCst) {
                            good
                        } else {
                            bad
                        }
                    }
                }),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let old_home = std::env::var_os("RUSTY_HERMES_HOME");
        unsafe { std::env::set_var("RUSTY_HERMES_HOME", tmp.path()) };

        let db = StateDb::open_in_memory().unwrap();
        db.set_config("update.channel", "github").unwrap();
        db.set_config("update.github_api_base", &base).unwrap();
        db.set_config("update.no_launch", "true").unwrap();

        let dry = run_update_async(&db, true).await;
        assert_eq!(dry["ok"], true, "{dry}");
        assert_eq!(dry["channel"], "github");
        assert_eq!(dry["update_available"], true);
        assert_eq!(dry["latest_version"], "9.9.9");

        let real = run_update_async(&db, false).await;
        assert_eq!(real["ok"], true, "{real}");
        assert_eq!(real["updated"], true);
        assert_eq!(real["checksum_verified"], true);
        assert_eq!(real["launched"], false);
        assert!(Path::new(real["downloaded_path"].as_str().unwrap()).is_file());

        // Mismatch must fail and delete the file
        sums_flag.store(false, std::sync::atomic::Ordering::SeqCst);
        let bad_res = run_update_async(&db, false).await;
        assert_eq!(bad_res["ok"], false, "{bad_res}");
        assert!(bad_res["error"].as_str().unwrap().contains("SHA-256"));

        match old_home {
            Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_HOME", v) },
            None => unsafe { std::env::remove_var("RUSTY_HERMES_HOME") },
        }
        srv.abort();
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
