//! WP-4.5 — `hermes update` (GitHub Releases + Git-Kanal) mit Pre-Update-Backup & Dryrun.
//!
//! Standard-Repository: `https://github.com/B1ackbu2n51/Rainbow-Hermes`.
//! - `github`-Kanal: Prüft GitHub Releases, vergleicht SemVer, verifiziert **fail-closed**
//!   `SHA256SUMS.txt` sowie standardmäßig die Ed25519-Signatur `SHA256SUMS.txt.sig`
//!   (`update.require_signature`, Default `true`), lädt den Plattform-Installer herunter,
//!   legt ein DB-Backup an und **stellt den Installer nur bereit (Staging, kein Autostart)**.
//!   Der Start erfordert eine explizite Bestätigung über `POST /api/update/launch { "confirm": true }`
//!   mit erneuter SHA-256-Prüfung (TOCTOU-Schutz).
//! - `git`-Kanal: `fetch origin` → `merge --ff-only` mit Pre-Update-Backup.
//! - `auto` (Default): Nutzt `git`, wenn `update.repo_path` gesetzt ist oder die Binary in einem
//!   Git-Working-Tree liegt; andernfalls `github` (ideal für Installer-Installationen).

use axum::extract::{Json, State};
use base64::Engine;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{LazyLock, Mutex};

pub const DEFAULT_GITHUB_REPO: &str = "B1ackbu2n51/Rainbow-Hermes";
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
pub const DEFAULT_DOCKER_IMAGE: &str = "ghcr.io/b1ackbu2n51/rainbow-hermes:latest";
pub const DEFAULT_NIX_FLAKE_REF: &str = "github:B1ackbu2n51/Rainbow-Hermes#default";
/// Standard Ed25519 Release-Public-Key (32 Bytes, Base64, generiert via `hermes-dev-tools sign-keygen`).
/// Kann in eigenen Builds über `HERMES_RELEASE_SIGNING_PUBKEY` / `HERMES_UPDATE_SIGNING_PUBKEY` überschrieben werden.
pub const DEFAULT_RELEASE_SIGNING_PUBKEY_B64: &str =
    "R8ZLdDhT5UAf7ojpB3Aazecx55CnujRA58vJamu6Z/k=";
const MAX_INSTALLER_DOWNLOAD_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone)]
struct StagedInstaller {
    path: PathBuf,
    asset_name: String,
    sha256: String,
}

/// Prozess-interner Staging-Speicher (niemals aus beschreibbarer SQLite-Config `configs` geladen,
/// damit keine Config-Mutation einen ungeprüften Installer einschleusen kann).
static STAGED_INSTALLER: LazyLock<Mutex<Option<StagedInstaller>>> =
    LazyLock::new(|| Mutex::new(None));

fn decode_b64_or_hex(raw: &str, expected_len: usize, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} ist leer"));
    }
    if trimmed.len() == expected_len * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Vec::with_capacity(expected_len);
        for pair in trimmed.as_bytes().as_chunks::<2>().0 {
            let s = std::str::from_utf8(pair).map_err(|_| format!("{label}: ungültiges Hex"))?;
            let byte = u8::from_str_radix(s, 16)
                .map_err(|_| format!("{label}: ungültiges Hex-Byte"))?;
            out.push(byte);
        }
        return Ok(out);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(|e| format!("{label}: ungültige Base64-/Hex-Kodierung ({e})"))?;
    if decoded.len() != expected_len {
        return Err(format!(
            "{label}: unerwartete Länge ({} Bytes, erwartet {} Bytes)",
            decoded.len(),
            expected_len
        ));
    }
    Ok(decoded)
}

/// Verifiziert eine abgetrennte Ed25519-Signatur (`SHA256SUMS.txt.sig`) über `message`.
pub fn verify_ed25519_signature(
    message: &[u8],
    sig_text: &str,
    pubkey_b64_or_hex: &str,
) -> Result<(), String> {
    let pubkey_bytes = decode_b64_or_hex(pubkey_b64_or_hex, 32, "Ed25519 Public-Key")?;
    let sig_bytes = decode_b64_or_hex(sig_text, 64, "Ed25519 Signatur")?;
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey_bytes);
    verifier
        .verify(message, &sig_bytes)
        .map_err(|_| "Ed25519-Signaturprüfung für SHA256SUMS.txt fehlgeschlagen".to_string())
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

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

fn is_loopback_base(base: &str) -> bool {
    let b = base.trim().to_ascii_lowercase();
    b.starts_with("http://127.0.0.1:")
        || b.starts_with("http://localhost:")
        || b.starts_with("http://[::1]:")
}

fn is_github_official_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("https://github.com/")
        || trimmed.starts_with("https://objects.githubusercontent.com/")
        || trimmed.starts_with("https://release-assets.githubusercontent.com/")
        || trimmed.starts_with("https://api.github.com/")
}

fn is_allowed_download_url(url: &str, api_base: &str) -> bool {
    let trimmed = url.trim();
    if is_github_official_url(trimmed) {
        return true;
    }
    let base_prefix = api_base.trim_end_matches('/');
    !base_prefix.is_empty() && is_loopback_base(base_prefix) && trimmed.starts_with(base_prefix)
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
        "docker" => docker_channel(db, dry_run),
        "nix" => nix_channel(db, dry_run),
        other => json!({
            "ok": false,
            "channel": other,
            "error": "Unbekannter Update-Kanal.",
        }),
    }
}

/// Asynchrone Update-Ausführung (direkt vom Gateway-Handler genutzt).
/// A-14: Blockierende Kanäle (`git`, `docker`, `nix`) laufen auf `spawn_blocking` mit 180s-Timeout.
pub async fn run_update_async(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let channel = resolve_effective_channel(db);
    match channel.as_str() {
        "github" => github_channel_async(db, dry_run).await,
        "git" | "docker" | "nix" => {
            let db_clone = db.clone();
            let ch_label = channel.clone();
            match tokio::time::timeout(
                std::time::Duration::from_secs(180),
                tokio::task::spawn_blocking(move || run_update(&db_clone, dry_run)),
            )
            .await
            {
                Ok(Ok(val)) => val,
                Ok(Err(e)) => json!({
                    "ok": false,
                    "channel": ch_label,
                    "error": format!("Update-Worker fehlgeschlagen: {e}"),
                }),
                Err(_) => json!({
                    "ok": false,
                    "channel": ch_label,
                    "error": "Update-Timeout nach 180 Sekunden überschritten.",
                }),
            }
        }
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
    // Sicherheitskritische Update-Endpunkte nicht aus beschreibbarer SQLite-Config übernehmen
    // (nur Env `HERMES_UPDATE_API_BASE` oder Test-Overrides auf Loopback).
    let api_base = std::env::var("HERMES_UPDATE_API_BASE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty() && (is_github_official_url(&format!("{s}/")) || is_loopback_base(s)))
        .or_else(|| {
            if cfg!(test) {
                db.get_config("update.github_api_base")
                    .ok()
                    .flatten()
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty() && is_loopback_base(s))
            } else {
                None
            }
        })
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
        // GITHUB_TOKEN niemals an Dritt-Hosts senden — nur an offizielle api.github.com-Endpunkte.
        if let Some(ref tok) = token
            && url.trim().starts_with("https://api.github.com/")
        {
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

    // Fail-closed: SHA256SUMS.txt MUSS im Release vorhanden und abrufbar sein.
    let Some(sums_url) = assets
        .iter()
        .find(|a| a["name"].as_str() == Some("SHA256SUMS.txt"))
        .and_then(|a| a["browser_download_url"].as_str())
    else {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "tag": tag,
            "error": "Release abgelehnt (Fail-Closed): Pflicht-Asset 'SHA256SUMS.txt' fehlt."
        });
    };
    if !is_allowed_download_url(sums_url, &api_base) {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": format!("SHA256SUMS-URL abgelehnt (nicht vertrauenswürdiger Host): {}", sums_url)
        });
    }
    let read_bounded = |mut resp: reqwest::Response, max_bytes: usize, label: &'static str| async move {
        if let Some(len) = resp.content_length()
            && len > max_bytes as u64
        {
            return Err(format!(
                "{label} ist leer oder zu groß (Content-Length {len} > {max_bytes} Bytes)."
            ));
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("{label} konnte nicht gelesen werden: {e}"))?
        {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!(
                    "{label} ist leer oder zu groß (überschreitet {max_bytes} Bytes)."
                ));
            }
            out.extend_from_slice(&chunk);
        }
        Ok::<Vec<u8>, String>(out)
    };

    let sums_bytes = match build_req(sums_url).send().await {
        Ok(r) if r.status().is_success() => match read_bounded(r, 2 * 1024 * 1024, "SHA256SUMS.txt").await {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": "Release abgelehnt (Fail-Closed): SHA256SUMS.txt ist leer oder zu groß."
                });
            }
            Err(e) => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": format!("Release abgelehnt (Fail-Closed): {e}")
                });
            }
        },
        Ok(r) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("SHA256SUMS.txt Download HTTP {} (Fail-Closed).", r.status())
            });
        }
        Err(e) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("SHA256SUMS.txt Download fehlgeschlagen (Fail-Closed): {}", e)
            });
        }
    };
    let sums_txt = match std::str::from_utf8(&sums_bytes) {
        Ok(s) => s,
        Err(_) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": "Release abgelehnt: SHA256SUMS.txt ist kein gültiges UTF-8."
            });
        }
    };

    // Fail-closed Ed25519-Signaturprüfung: in Produktion immer aktiv (nicht über beschreibbare
    // SQLite-Config abschaltbar; nur explizite Dev-Env auf Loopback erlaubt unsigned).
    let allow_unsigned_dev = is_loopback_base(&api_base)
        && std::env::var("HERMES_UPDATE_ALLOW_UNSIGNED_DEV")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
    let require_sig = !allow_unsigned_dev;
    let mut signature_verified = false;
    if require_sig {
        let Some(sig_url) = assets
            .iter()
            .find(|a| a["name"].as_str() == Some("SHA256SUMS.txt.sig"))
            .and_then(|a| a["browser_download_url"].as_str())
        else {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "tag": tag,
                "error": "Release abgelehnt (Fail-Closed): Ed25519-Signatur 'SHA256SUMS.txt.sig' fehlt."
            });
        };
        if !is_allowed_download_url(sig_url, &api_base) {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("Signatur-URL abgelehnt (nicht vertrauenswürdiger Host): {}", sig_url)
            });
        }
        let sig_txt = match build_req(sig_url).send().await {
            Ok(r) if r.status().is_success() => match read_bounded(r, 16 * 1024, "SHA256SUMS.txt.sig").await {
                Ok(b) if !b.is_empty() => match String::from_utf8(b) {
                    Ok(t) => t,
                    Err(_) => {
                        return json!({
                            "ok": false,
                            "channel": "github",
                            "repo": repo,
                            "error": "Release abgelehnt: SHA256SUMS.txt.sig ist kein gültiges UTF-8."
                        });
                    }
                },
                Ok(_) => {
                    return json!({
                        "ok": false,
                        "channel": "github",
                        "repo": repo,
                        "error": "Release abgelehnt (Fail-Closed): SHA256SUMS.txt.sig ist leer."
                    });
                }
                Err(e) => {
                    return json!({
                        "ok": false,
                        "channel": "github",
                        "repo": repo,
                        "error": format!("Release abgelehnt (Fail-Closed): {e}")
                    });
                }
            },
            Ok(r) => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": format!("SHA256SUMS.txt.sig Download HTTP {} (Fail-Closed).", r.status())
                });
            }
            Err(e) => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": format!("SHA256SUMS.txt.sig Download fehlgeschlagen: {}", e)
                });
            }
        };
        let pubkey = std::env::var("HERMES_RELEASE_SIGNING_PUBKEY")
            .ok()
            .or_else(|| std::env::var("HERMES_UPDATE_SIGNING_PUBKEY").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if cfg!(test) {
                    db.get_config("update.signing_pubkey")
                        .ok()
                        .flatten()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| DEFAULT_RELEASE_SIGNING_PUBKEY_B64.to_string());
        if let Err(err) = verify_ed25519_signature(&sums_bytes, &sig_txt, &pubkey) {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "tag": tag,
                "error": format!("Release abgelehnt (Fail-Closed): {}", err)
            });
        }
        signature_verified = true;
    }

    let safe_name = Path::new(&a_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hermes-installer");
    if verify_sha256sums(sums_txt, safe_name, &"0".repeat(64)).is_none() {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "tag": tag,
            "error": format!("Release abgelehnt (Fail-Closed): Asset '{}' ist nicht in SHA256SUMS.txt gelistet.", safe_name)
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
    let mut bytes: Vec<u8> = Vec::new();
    let mut dl_resp = dl_resp;
    loop {
        match dl_resp.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > MAX_INSTALLER_DOWNLOAD_BYTES {
                    return json!({
                        "ok": false,
                        "channel": "github",
                        "repo": repo,
                        "error": "Installer-Download abgelehnt: überschreitet Größenlimit."
                    });
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                return json!({
                    "ok": false,
                    "channel": "github",
                    "repo": repo,
                    "error": format!("Download-Stream fehlgeschlagen: {}", e)
                });
            }
        }
    }
    if bytes.is_empty() {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": "Installer-Download abgelehnt: Datei ist leer."
        });
    }

    let sha256_hex = sha256_hex_bytes(&bytes);
    match verify_sha256sums(sums_txt, safe_name, &sha256_hex) {
        Some(true) => {}
        Some(false) => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("SHA-256-Prüfung fehlgeschlagen für '{}' (Datei verworfen).", safe_name),
                "sha256": sha256_hex,
            });
        }
        None => {
            return json!({
                "ok": false,
                "channel": "github",
                "repo": repo,
                "error": format!("Release abgelehnt (Fail-Closed): Asset '{}' ist nicht in SHA256SUMS.txt gelistet.", safe_name),
                "sha256": sha256_hex,
            });
        }
    }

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
    let part_path = updates_dir.join(format!("{safe_name}.part"));
    if let Err(e) = std::fs::write(&part_path, &bytes) {
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": format!("Installer konnte nicht gespeichert werden: {}", e)
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Nicht ausführbar bis zur expliziten Nutzerbestätigung via POST /api/update/launch.
        let _ = std::fs::set_permissions(&part_path, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = std::fs::rename(&part_path, &dest_path) {
        let _ = std::fs::remove_file(&part_path);
        return json!({
            "ok": false,
            "channel": "github",
            "repo": repo,
            "error": format!("Installer konnte nicht atomar bereitgestellt werden: {}", e)
        });
    }

    *STAGED_INSTALLER
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(StagedInstaller {
        path: dest_path.clone(),
        asset_name: safe_name.to_string(),
        sha256: sha256_hex.clone(),
    });

    json!({
        "ok": true,
        "channel": "github",
        "repo": repo,
        "updated": false,
        "staged": true,
        "launched": false,
        "requires_confirmation": true,
        "from": current_ver_str,
        "to": latest_ver_str,
        "tag": tag,
        "release_url": release_url,
        "asset_name": safe_name,
        "downloaded_path": dest_path.display().to_string(),
        "sha256": sha256_hex,
        "checksum_verified": true,
        "signature_verified": signature_verified,
        "backup_dir": backup_dir,
    })
}

/// Startet einen zuvor verifizierten & bereitgestellten Installer erst nach expliziter
/// Nutzerbestätigung (`confirm == true`) und erneuter SHA-256-Prüfung (TOCTOU-Schutz).
pub fn launch_staged_update(db: &hermes_state::StateDb, confirm: bool) -> Value {
    if !confirm {
        return json!({
            "ok": false,
            "error": "Explizite Bestätigung erforderlich ({\"confirm\": true})."
        });
    }
    let staged = match STAGED_INSTALLER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        Some(s) => s,
        None => {
            return json!({
                "ok": false,
                "error": "Kein geprüfter Installer bereitgestellt. Bitte zuerst ein Update herunterladen."
            });
        }
    };
    let clear_staged = || {
        *STAGED_INSTALLER
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    };
    let expected_sha = staged.sha256.as_str();
    let asset_name = staged.asset_name.as_str();
    let updates_dir = state_root_dir().join("updates");
    let Ok(canon_updates) = std::fs::canonicalize(&updates_dir) else {
        return json!({ "ok": false, "error": "Update-Verzeichnis existiert nicht." });
    };
    let staged_path = staged.path;
    let Ok(link_meta) = std::fs::symlink_metadata(&staged_path) else {
        clear_staged();
        return json!({ "ok": false, "error": "Bereitgestellter Installer nicht mehr vorhanden." });
    };
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        clear_staged();
        return json!({ "ok": false, "error": "Start abgelehnt: Staged-Pfad ist keine reguläre Datei." });
    }
    let Ok(canon_path) = std::fs::canonicalize(&staged_path) else {
        return json!({ "ok": false, "error": "Staged-Pfad konnte nicht kanonisiert werden." });
    };
    if canon_path.parent() != Some(canon_updates.as_path()) {
        clear_staged();
        return json!({
            "ok": false,
            "error": "Start abgelehnt: Staged-Installer liegt außerhalb des Update-Verzeichnisses."
        });
    }

    // TOCTOU-Schutz: Datei unmittelbar vor dem Start erneut hashen.
    let bytes = match std::fs::read(&canon_path) {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "ok": false,
                "error": format!("Staged-Installer nicht lesbar: {}", e)
            });
        }
    };
    let actual_sha = sha256_hex_bytes(&bytes);
    if actual_sha != expected_sha.to_ascii_lowercase() {
        let _ = std::fs::remove_file(&canon_path);
        clear_staged();
        return json!({
            "ok": false,
            "error": "TOCTOU-Integritätsfehler: Datei wurde nach der Prüfung verändert (gelöscht).",
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) =
            std::fs::set_permissions(&canon_path, std::fs::Permissions::from_mode(0o755))
        {
            return json!({
                "ok": false,
                "error": format!("Ausführungsrechte (0755) konnten nicht gesetzt werden: {}", e)
            });
        }
    }

    let no_launch = db
        .get_config("update.no_launch")
        .ok()
        .flatten()
        .is_some_and(|v| v.trim() == "true" || v.trim() == "1")
        || std::env::var("HERMES_UPDATE_NO_LAUNCH").as_deref() == Ok("1");

    let existing_install_dir: Option<PathBuf> = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .filter(|dir| {
            let s = dir.to_string_lossy().to_ascii_lowercase();
            !s.contains("\\target\\")
                && !s.contains("/target/")
                && s != "/usr/bin"
                && s != "/bin"
        });

    let launched = if no_launch {
        false
    } else {
        let mut cmd = Command::new(&canon_path);
        if let Some(ref dir) = existing_install_dir {
            #[cfg(windows)]
            {
                cmd.args(["--gui", "--dir"]).arg(dir);
            }
            #[cfg(not(windows))]
            {
                cmd.args(["--cli", "--no-extras", "--dir"]).arg(dir);
            }
        }
        match hermes_tools::sandbox::spawn_detached_child(&mut cmd) {
            Ok(_) => true,
            Err(e) => {
                return json!({
                    "ok": false,
                    "error": format!("Installer konnte nicht gestartet werden: {}", e)
                });
            }
        }
    };

    clear_staged();
    let _ = db.record_audit_event(
        None,
        "updater",
        if launched { "launch" } else { "verified_no_launch" },
        None,
        None,
        &format!("Staged Installer {} (sha256={}) bestätigt", asset_name, actual_sha),
    );

    json!({
        "ok": true,
        "launched": launched,
        "verified_ready": true,
        "asset_name": asset_name,
        "path": canon_path.display().to_string(),
        "sha256": actual_sha,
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

/// Validiert eine OCI-/Docker-Image-Referenz (verhindert CLI-Flag-Injektion und Steuerzeichen).
pub fn validate_docker_image(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Ungültige Docker-Image-Referenz (leer oder > 256 Zeichen).".to_string());
    }
    if trimmed.starts_with('-')
        || trimmed.starts_with('.')
        || trimmed.starts_with('/')
        || trimmed.starts_with(':')
        || trimmed.contains("..")
    {
        return Err("Ungültiges Docker-Image-Format (unerlaubter Präfix oder Pfadsegment).".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | ':' | '@' | '-'))
        || !trimmed.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return Err("Docker-Image enthält unerlaubte Zeichen (nur [A-Za-z0-9._/:@-]).".to_string());
    }
    Ok(trimmed.to_string())
}

fn resolve_docker_runtime(db: &hermes_state::StateDb) -> Result<String, String> {
    if let Ok(env_bin) = std::env::var("HERMES_DOCKER_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() {
            if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
                return Err("Ungültiger HERMES_DOCKER_BIN-Pfad.".to_string());
            }
            return Ok(trimmed.to_string());
        }
    }
    let configured = db
        .get_config("update.docker_runtime")
        .ok()
        .flatten()
        .unwrap_or_else(|| "docker".to_string())
        .trim()
        .to_ascii_lowercase();
    match configured.as_str() {
        "" | "docker" => Ok("docker".to_string()),
        "podman" => Ok("podman".to_string()),
        other => Err(format!(
            "Nicht unterstützte Container-Runtime '{other}' (erlaubt: docker, podman)."
        )),
    }
}

fn inspect_docker_image_id(runtime: &str, image: &str) -> Option<String> {
    let out = Command::new(runtime)
        .args(["image", "inspect", "--format", "{{.Id}}", image])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if id.is_empty() { None } else { Some(id) }
}

fn docker_channel(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let raw_image = db
        .get_config("update.docker_image")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("HERMES_DOCKER_IMAGE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_DOCKER_IMAGE.to_string());
    let image = match validate_docker_image(&raw_image) {
        Ok(img) => img,
        Err(e) => return json!({ "ok": false, "channel": "docker", "error": e }),
    };
    let runtime = match resolve_docker_runtime(db) {
        Ok(rt) => rt,
        Err(e) => return json!({ "ok": false, "channel": "docker", "error": e }),
    };

    let docker_available = Command::new(&runtime)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let current_image_id = if docker_available {
        inspect_docker_image_id(&runtime, &image)
    } else {
        None
    };

    if dry_run {
        return json!({
            "ok": true,
            "channel": "docker",
            "dry_run": true,
            "image": image,
            "runtime": runtime,
            "docker_available": docker_available,
            "current_image_id": current_image_id,
            "command": format!("{runtime} pull {image}"),
        });
    }

    let backup_dir = backup_db_snapshot();
    let pull_out = match Command::new(&runtime).args(["pull", &image]).output() {
        Ok(o) => o,
        Err(e) => {
            return json!({
                "ok": false,
                "channel": "docker",
                "image": image,
                "runtime": runtime,
                "backup_dir": backup_dir,
                "error": format!("Container-Runtime '{runtime}' konnte nicht gestartet werden: {e}"),
            });
        }
    };
    let stdout = String::from_utf8_lossy(&pull_out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&pull_out.stderr).trim().to_string();
    if !pull_out.status.success() {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("Exit-Code {:?}", pull_out.status.code())
        };
        return json!({
            "ok": false,
            "channel": "docker",
            "image": image,
            "runtime": runtime,
            "backup_dir": backup_dir,
            "error": format!("{runtime} pull fehlgeschlagen: {detail}"),
        });
    }

    let new_image_id = inspect_docker_image_id(&runtime, &image);
    let updated = new_image_id.as_deref() != current_image_id.as_deref()
        || current_image_id.is_none();
    json!({
        "ok": true,
        "channel": "docker",
        "updated": updated,
        "image": image,
        "runtime": runtime,
        "from": current_image_id,
        "to": new_image_id,
        "backup_dir": backup_dir,
        "stdout": stdout,
    })
}

/// Validiert eine Nix-Flake-Referenz (verhindert CLI-Flag-Injektion, Shell-Metazeichen und `..`-Traversal).
/// Erlaubt:
/// - `github:<owner>/<repo>[/<ref>][#<attr>]`
/// - `path:<dir>[#<attr>]`
/// - Lokales Verzeichnis mit `flake.nix` (optional mit `#<attr>`)
pub fn validate_nix_flake_ref(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("Ungültige Nix-Flake-Referenz (leer oder > 512 Zeichen).".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Ungültige Nix-Flake-Referenz (führendes '-' nicht erlaubt).".to_string());
    }
    if trimmed.contains("..") {
        return Err("Ungültige Nix-Flake-Referenz ('..' Pfad-Traversal nicht erlaubt).".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '\0' | ';' | '|' | '&' | '`' | '$' | '(' | ')' | '\n' | '\r' | '<' | '>' | '\'' | '"'
            )
    }) {
        return Err("Ungültige Nix-Flake-Referenz (Leer- oder Shell-Sonderzeichen enthalten).".to_string());
    }

    let (base, attr_opt) = match trimmed.split_once('#') {
        Some((b, a)) => (b, Some(a)),
        None => (trimmed, None),
    };
    if let Some(attr) = attr_opt
        && (attr.is_empty()
            || attr.contains('#')
            || !attr
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
    {
        return Err(format!("Ungültiges Flake-Attribut '#{attr}'."));
    }

    if let Some(rest) = base.strip_prefix("github:") {
        let mut segs = rest.split('/');
        let owner = segs.next().unwrap_or("");
        let repo = segs.next().unwrap_or("");
        let valid_ident = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        };
        if !valid_ident(owner) || !valid_ident(repo) {
            return Err(format!("Ungültige GitHub-Flake-Referenz: '{trimmed}'."));
        }
        for ref_part in segs {
            if !valid_ident(ref_part) {
                return Err(format!("Ungültiges GitHub-Flake-Ref-Segment: '{ref_part}'."));
            }
        }
        return Ok(trimmed.to_string());
    }

    if let Some(dir) = base.strip_prefix("path:") {
        if dir.is_empty() || crate::is_unsafe_unc_or_device_path(Path::new(dir)) {
            return Err(format!("Ungültiger Nix-path:-Flake-Pfad: '{trimmed}'."));
        }
        return Ok(trimmed.to_string());
    }

    let local_dir = Path::new(base);
    if !crate::is_unsafe_unc_or_device_path(local_dir) && local_dir.join("flake.nix").is_file() {
        return Ok(trimmed.to_string());
    }

    Err(format!(
        "Ungültige Nix-Flake-Referenz '{trimmed}' (erwartet github:<owner>/<repo>, path:<dir> oder lokales Flake-Verzeichnis mit flake.nix)."
    ))
}

fn run_cmd_with_timeout(
    bin: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{bin} nicht ausführbar: {e}"))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!("{bin} Timeout nach {}s überschritten.", timeout.as_secs()));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("{bin} Prozessfehler: {e}"));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn resolve_nix_binary() -> Result<String, String> {
    if let Ok(env_bin) = std::env::var("HERMES_NIX_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() {
            if trimmed.contains('\0')
                || trimmed.contains('\n')
                || trimmed.contains('\r')
                || crate::is_unsafe_unc_or_device_path(Path::new(trimmed))
            {
                return Err("Ungültiger HERMES_NIX_BIN-Pfad.".to_string());
            }
            let p = Path::new(trimmed);
            if !p.is_file() {
                return Err(format!("HERMES_NIX_BIN existiert nicht oder ist keine Datei: '{trimmed}'"));
            }
            return Ok(trimmed.to_string());
        }
    }
    Ok("nix".to_string())
}

fn resolve_nix_flake_ref(db: &hermes_state::StateDb) -> Result<String, String> {
    if let Some(raw) = db
        .get_config("update.nix_flake")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return validate_nix_flake_ref(&raw);
    }
    if let Some(rp) = db
        .get_config("update.repo_path")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        && Path::new(&rp).join("flake.nix").is_file()
    {
        return validate_nix_flake_ref(&rp);
    }
    Ok(DEFAULT_NIX_FLAKE_REF.to_string())
}

fn extract_flake_revision(meta: &Value) -> Option<String> {
    meta.get("revision")
        .and_then(|v| v.as_str())
        .or_else(|| meta.get("locked").and_then(|l| l.get("rev")).and_then(|v| v.as_str()))
        .map(str::to_string)
}

/// A-15d: Echter Nix-Runtime-Updater (`nix flake metadata` + `nix profile upgrade`/`install`).
pub fn nix_channel(db: &hermes_state::StateDb, dry_run: bool) -> Value {
    let flake_ref = match resolve_nix_flake_ref(db) {
        Ok(r) => r,
        Err(e) => return json!({ "ok": false, "channel": "nix", "error": e }),
    };

    let nix_bin = match resolve_nix_binary() {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "ok": false,
                "channel": "nix",
                "nix_available": false,
                "flake_ref": flake_ref,
                "error": e,
            });
        }
    };

    let ver_ok = run_cmd_with_timeout(&nix_bin, &["--version"], std::time::Duration::from_secs(10))
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ver_ok {
        return json!({
            "ok": false,
            "channel": "nix",
            "nix_available": false,
            "flake_ref": flake_ref,
            "error": "Nix CLI ('nix') ist auf diesem System nicht installiert oder nicht ausführbar.",
        });
    }

    let meta_out = run_cmd_with_timeout(
        &nix_bin,
        &["flake", "metadata", "--json", &flake_ref],
        std::time::Duration::from_secs(60),
    );
    let (meta_ok, meta_json, meta_err) = match meta_out {
        Ok(o) if o.status.success() => {
            let parsed = serde_json::from_slice::<Value>(&o.stdout).unwrap_or_else(|_| json!({}));
            (true, parsed, String::new())
        }
        Ok(o) => (
            false,
            json!({}),
            String::from_utf8_lossy(&o.stderr).trim().to_string(),
        ),
        Err(e) => (false, json!({}), e),
    };
    let revision = extract_flake_revision(&meta_json);

    let profile_list_json: Value = run_cmd_with_timeout(
        &nix_bin,
        &["profile", "list", "--json"],
        std::time::Duration::from_secs(30),
    )
    .ok()
    .filter(|o| o.status.success())
    .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
    .unwrap_or_else(|| json!({}));
    let profile_entries = profile_list_json
        .get("elements")
        .cloned()
        .unwrap_or(profile_list_json.clone());

    if dry_run {
        if !meta_ok {
            return json!({
                "ok": false,
                "channel": "nix",
                "dry_run": true,
                "nix_available": true,
                "flake_ref": flake_ref,
                "profile_entries": profile_entries,
                "error": format!("nix flake metadata fehlgeschlagen: {meta_err}"),
            });
        }
        return json!({
            "ok": true,
            "channel": "nix",
            "dry_run": true,
            "nix_available": true,
            "flake_ref": flake_ref,
            "revision": revision,
            "profile_entries": profile_entries,
        });
    }

    let backup_path = backup_db_snapshot();

    // Wenn bereits im Nix-Profil vorhanden → `nix profile upgrade`, sonst `nix profile install`.
    let existing_entry = profile_entries.as_object().and_then(|map| {
        map.iter()
            .find(|(k, v)| {
                let kl = k.to_ascii_lowercase();
                kl.contains("hermes")
                    || v.to_string().to_ascii_lowercase().contains("rainbow-hermes")
            })
            .map(|(k, _)| k.clone())
    });

    let apply_res = if let Some(ref entry_name) = existing_entry {
        match run_cmd_with_timeout(
            &nix_bin,
            &["profile", "upgrade", entry_name],
            std::time::Duration::from_secs(120),
        ) {
            Ok(o) if o.status.success() => Ok(o),
            _ => run_cmd_with_timeout(
                &nix_bin,
                &["profile", "install", &flake_ref],
                std::time::Duration::from_secs(120),
            ),
        }
    } else {
        run_cmd_with_timeout(
            &nix_bin,
            &["profile", "install", &flake_ref],
            std::time::Duration::from_secs(120),
        )
    };

    match apply_res {
        Ok(o) if o.status.success() => {
            let _ = db.set_config("update.last_channel", "nix");
            let _ = db.set_config("update.last_updated_at", &chrono::Utc::now().to_rfc3339());
            json!({
                "ok": true,
                "channel": "nix",
                "dry_run": false,
                "nix_available": true,
                "flake_ref": flake_ref,
                "revision": revision,
                "backup_path": backup_path,
                "stdout": String::from_utf8_lossy(&o.stdout).trim().to_string(),
            })
        }
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            json!({
                "ok": false,
                "channel": "nix",
                "dry_run": false,
                "nix_available": true,
                "flake_ref": flake_ref,
                "backup_path": backup_path,
                "error": format!("nix profile Update fehlgeschlagen: {detail}"),
            })
        }
        Err(e) => json!({
            "ok": false,
            "channel": "nix",
            "dry_run": false,
            "nix_available": true,
            "flake_ref": flake_ref,
            "backup_path": backup_path,
            "error": e,
        }),
    }
}

/// POST /api/update/run {dry_run?, channel?, github_repo?, nix_flake?, repo_path?, save_config?}
pub async fn update_run_handler(
    State(state): State<crate::gateway_server::AppState>,
    Json(req): Json<Value>,
) -> Json<Value> {
    let dry_run = req.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
    let save_cfg = req
        .get("save_config")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let db = state.db.current();
    let configs = db.get_all_configs().unwrap_or_default();
    let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);

    // A-11: Alle übergebenen Parameter strikt validieren, BEVOR irgendetwas gespeichert oder ausgeführt wird.
    let validated_channel = if let Some(ch_raw) = req.get("channel").and_then(|v| v.as_str()) {
        let ch = ch_raw.trim().to_ascii_lowercase();
        if !matches!(ch.as_str(), "git" | "github" | "docker" | "nix") {
            return Json(json!({
                "ok": false,
                "error": format!("Ungültiger Update-Kanal '{ch}' (erlaubt: git, github, docker, nix)."),
            }));
        }
        Some(ch)
    } else {
        None
    };

    let validated_github_repo = if let Some(gh_raw) = req.get("github_repo").and_then(|v| v.as_str()) {
        match validate_github_repo(gh_raw) {
            Ok(valid) => Some(valid),
            Err(e) => return Json(json!({ "ok": false, "error": e })),
        }
    } else {
        None
    };

    let validated_nix_flake = if let Some(nf_raw) = req.get("nix_flake").and_then(|v| v.as_str()) {
        match validate_nix_flake_ref(nf_raw) {
            Ok(valid) => Some(valid),
            Err(e) => return Json(json!({ "ok": false, "error": e })),
        }
    } else {
        None
    };

    let validated_repo_path = if let Some(rp_raw) = req.get("repo_path").and_then(|v| v.as_str()) {
        let rp = rp_raw.trim();
        let rp_path = Path::new(rp);
        if rp.is_empty() || crate::is_unsafe_unc_or_device_path(rp_path) {
            return Json(json!({
                "ok": false,
                "error": "Ungültiger repo_path (leer oder UNC-/Device-Pfad).",
            }));
        }
        let canon_blocked = std::fs::canonicalize(rp_path).ok().is_some_and(|cp| {
            let s = cp.to_string_lossy();
            let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
            guardrails.path_blocked(&s) || guardrails.path_blocked(stripped)
        });
        if guardrails.path_blocked(rp) || canon_blocked {
            return Json(json!({
                "ok": false,
                "error": format!("repo_path ist durch Sicherheits-Guardrails gesperrt: {rp}"),
            }));
        }
        if !rp_path.join(".git").exists() {
            return Json(json!({
                "ok": false,
                "error": format!("repo_path ist kein gültiges Git-Repository (.git fehlt): {rp}"),
            }));
        }
        Some(rp.to_string())
    } else {
        None
    };

    if save_cfg {
        if let Some(ref ch) = validated_channel {
            let _ = db.set_config("update.channel", ch);
        }
        if let Some(ref gh) = validated_github_repo {
            let _ = db.set_config("update.github_repo", gh);
        }
        if let Some(ref nf) = validated_nix_flake {
            let _ = db.set_config("update.nix_flake", nf);
        }
        if let Some(ref rp) = validated_repo_path {
            let _ = db.set_config("update.repo_path", rp);
        }
    }

    Json(run_update_async(&db, dry_run).await)
}

/// POST /api/update/launch { confirm: true } — startet erst nach Bestätigung und TOCTOU-SHA-256-Re-Check.
pub async fn update_launch_handler(
    State(state): State<crate::gateway_server::AppState>,
    Json(req): Json<Value>,
) -> Json<Value> {
    let confirm = req.get("confirm").and_then(|v| v.as_bool()).unwrap_or(false);
    let db = state.db.current();
    Json(launch_staged_update(&db, confirm))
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
        C::new("git")
            .current_dir(tmp)
            .arg("clone")
            .arg(&remote)
            .arg(&seed)
            .output()
            .unwrap();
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
        C::new("git")
            .current_dir(tmp)
            .arg("clone")
            .arg(&remote)
            .arg(&work)
            .output()
            .unwrap();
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
    async fn github_channel_fail_closed_ed25519_staging_and_toctou_launch() {
        use axum::routing::get;
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::sync::atomic::{AtomicU8, Ordering};

        let _env_guard = crate::test_env::ENV_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let payload = b"fake-installer-binary-v9.9.9".to_vec();
        let good_hex = sha256_hex_bytes(&payload);

        let asset_name = if cfg!(windows) {
            "hermes-installer-v9.9.9.exe"
        } else {
            "hermes-installer-linux-x86_64-v9.9.9"
        };

        // Real Ed25519 keypair + valid & forged signatures
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());

        let sums_good = format!("{good_hex}  {asset_name}\n");
        let sums_unlisted = format!("{good_hex}  some-other-file.bin\n");
        let sums_bad = format!("{}  {asset_name}\n", "0".repeat(64));

        let sig_good = base64::engine::general_purpose::STANDARD.encode(kp.sign(sums_good.as_bytes()).as_ref());
        let sig_unlisted = base64::engine::general_purpose::STANDARD.encode(kp.sign(sums_unlisted.as_bytes()).as_ref());
        let sig_bad = base64::engine::general_purpose::STANDARD.encode(kp.sign(sums_bad.as_bytes()).as_ref());
        let sig_forged = base64::engine::general_purpose::STANDARD.encode([0xAAu8; 64]);

        // mode:
        // 0 = valid sums + valid sig
        // 1 = missing SHA256SUMS.txt asset
        // 2 = missing SHA256SUMS.txt.sig asset
        // 3 = valid sums + forged sig
        // 4 = signed sums without this asset listed
        // 5 = signed sums with mismatched SHA-256
        let mode = std::sync::Arc::new(AtomicU8::new(0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let mode_rel = std::sync::Arc::clone(&mode);
        let mode_sums = std::sync::Arc::clone(&mode);
        let mode_sig = std::sync::Arc::clone(&mode);
        let payload_srv = payload.clone();
        let base_srv = base.clone();
        let asset_srv = asset_name.to_string();

        let app = axum::Router::new()
            .route(
                "/repos/B1ackbu2n51/Rainbow-Hermes/releases/latest",
                get(move || {
                    let base_srv = base_srv.clone();
                    let asset_srv = asset_srv.clone();
                    let m = mode_rel.load(Ordering::SeqCst);
                    async move {
                        let mut assets = vec![json!({
                            "name": asset_srv,
                            "size": 28,
                            "browser_download_url": format!("{base_srv}/dl/{asset_srv}")
                        })];
                        if m != 1 {
                            assets.push(json!({
                                "name": "SHA256SUMS.txt",
                                "size": 90,
                                "browser_download_url": format!("{base_srv}/dl/SHA256SUMS.txt")
                            }));
                        }
                        if m != 2 {
                            assets.push(json!({
                                "name": "SHA256SUMS.txt.sig",
                                "size": 90,
                                "browser_download_url": format!("{base_srv}/dl/SHA256SUMS.txt.sig")
                            }));
                        }
                        Json(json!({
                            "tag_name": "Rainbow-Hermes-Rust-V9.9.9",
                            "name": "V9.9.9",
                            "html_url": format!("{base_srv}/releases/V9.9.9"),
                            "assets": assets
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
                    let g = sums_good.clone();
                    let u = sums_unlisted.clone();
                    let b = sums_bad.clone();
                    let m = mode_sums.load(Ordering::SeqCst);
                    async move {
                        match m {
                            4 => u,
                            5 => b,
                            6 => "A".repeat(2 * 1024 * 1024 + 128),
                            _ => g,
                        }
                    }
                }),
            )
            .route(
                "/dl/SHA256SUMS.txt.sig",
                get(move || {
                    let g = sig_good.clone();
                    let u = sig_unlisted.clone();
                    let b = sig_bad.clone();
                    let f = sig_forged.clone();
                    let m = mode_sig.load(Ordering::SeqCst);
                    async move {
                        match m {
                            3 => f,
                            4 => u,
                            5 => b,
                            7 => "S".repeat(16 * 1024 + 64),
                            _ => g,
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
        db.set_config("update.signing_pubkey", &pub_b64).unwrap();
        db.set_config("update.no_launch", "true").unwrap();

        // 1. Dry-run discovers update
        let dry = run_update_async(&db, true).await;
        assert_eq!(dry["ok"], true, "{dry}");
        assert_eq!(dry["update_available"], true);
        assert_eq!(dry["latest_version"], "9.9.9");

        // 2. Fail-closed when SHA256SUMS.txt is missing
        mode.store(1, Ordering::SeqCst);
        let res_no_sums = run_update_async(&db, false).await;
        assert_eq!(res_no_sums["ok"], false, "{res_no_sums}");
        assert!(res_no_sums["error"].as_str().unwrap().contains("SHA256SUMS.txt"));

        // 3. Fail-closed when SHA256SUMS.txt.sig is missing (default require_signature=true)
        mode.store(2, Ordering::SeqCst);
        let res_no_sig = run_update_async(&db, false).await;
        assert_eq!(res_no_sig["ok"], false, "{res_no_sig}");
        assert!(res_no_sig["error"].as_str().unwrap().contains("SHA256SUMS.txt.sig"));

        // 4. Fail-closed on forged Ed25519 signature
        mode.store(3, Ordering::SeqCst);
        let res_forged = run_update_async(&db, false).await;
        assert_eq!(res_forged["ok"], false, "{res_forged}");
        assert!(res_forged["error"].as_str().unwrap().contains("Ed25519"));

        // 5. Fail-closed when asset is unlisted in signed SHA256SUMS.txt
        mode.store(4, Ordering::SeqCst);
        let res_unlisted = run_update_async(&db, false).await;
        assert_eq!(res_unlisted["ok"], false, "{res_unlisted}");
        assert!(res_unlisted["error"].as_str().unwrap().contains("nicht in SHA256SUMS.txt"));

        // 6. Fail-closed on SHA-256 mismatch
        mode.store(5, Ordering::SeqCst);
        let res_bad_sha = run_update_async(&db, false).await;
        assert_eq!(res_bad_sha["ok"], false, "{res_bad_sha}");
        assert!(res_bad_sha["error"].as_str().unwrap().contains("SHA-256"));

        // 6b. Fail-closed bounded streaming read on oversized SHA256SUMS.txt (> 2 MiB) & SHA256SUMS.txt.sig (> 16 KiB)
        mode.store(6, Ordering::SeqCst);
        let res_big_sums = run_update_async(&db, false).await;
        assert_eq!(res_big_sums["ok"], false, "{res_big_sums}");
        assert!(res_big_sums["error"].as_str().unwrap().contains("SHA256SUMS.txt"));

        mode.store(7, Ordering::SeqCst);
        let res_big_sig = run_update_async(&db, false).await;
        assert_eq!(res_big_sig["ok"], false, "{res_big_sig}");
        assert!(res_big_sig["error"].as_str().unwrap().contains("SHA256SUMS.txt.sig"));

        // 7. Valid signed release stages ONLY (no auto-launch)
        mode.store(0, Ordering::SeqCst);
        let staged = run_update_async(&db, false).await;
        assert_eq!(staged["ok"], true, "{staged}");
        assert_eq!(staged["staged"], true);
        assert_eq!(staged["launched"], false);
        assert_eq!(staged["requires_confirmation"], true);
        assert_eq!(staged["checksum_verified"], true);
        assert_eq!(staged["signature_verified"], true);
        let staged_path = PathBuf::from(staged["downloaded_path"].as_str().unwrap());
        assert!(staged_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm = std::fs::metadata(&staged_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(perm, 0o600, "staged installer must not be executable before confirmation");
        }

        // 8. Launch without confirm=true is rejected
        let no_confirm = launch_staged_update(&db, false);
        assert_eq!(no_confirm["ok"], false);

        // 9. TOCTOU tamper between stage and launch is detected and file deleted
        std::fs::write(&staged_path, b"tampered-after-stage").unwrap();
        let toctou = launch_staged_update(&db, true);
        assert_eq!(toctou["ok"], false, "{toctou}");
        assert!(toctou["error"].as_str().unwrap().contains("TOCTOU"));
        assert!(!staged_path.exists(), "tampered file must be deleted");

        // 10. Re-stage cleanly and confirm launch (no_launch=true verifies ready without spawning)
        let staged2 = run_update_async(&db, false).await;
        assert_eq!(staged2["ok"], true, "{staged2}");
        let confirmed = launch_staged_update(&db, true);
        assert_eq!(confirmed["ok"], true, "{confirmed}");
        assert_eq!(confirmed["verified_ready"], true);

        match old_home {
            Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_HOME", v) },
            None => unsafe { std::env::remove_var("RUSTY_HERMES_HOME") },
        }
        srv.abort();
    }

    #[test]
    fn update_dry_run_and_apply() {
        let _env_guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        crate::test_env::with_var("RUSTY_HERMES_HOME", tmp.path(), || {
            let (remote, work) = make_git_install(tmp.path());

            // Upstream-Commit im Remote erzeugen.
            let seed2 = tmp.path().join("seed2");
            C::new("git")
                .current_dir(tmp.path())
                .arg("clone")
                .arg(&remote)
                .arg(&seed2)
                .output()
                .unwrap();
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
        });
    }

    #[test]
    fn update_docker_and_nix_channels_validate_and_execute() {
        let _env_guard = crate::test_env::ENV_LOCK.blocking_lock();
        let db = StateDb::open_in_memory().unwrap();
        db.set_config("update.channel", "docker").ok();
        db.set_config("update.docker_image", "ghcr.io/b1ackbu2n51/rainbow-hermes:v0.2.5")
            .ok();
        let res = run_update(&db, true);
        assert_eq!(res["ok"], true, "Docker dry_run sollte strukturiert gelingen: {res}");
        assert_eq!(res["channel"], "docker");
        assert_eq!(res["dry_run"], true);
        assert_eq!(res["image"], "ghcr.io/b1ackbu2n51/rainbow-hermes:v0.2.5");
        assert!(res["command"]
            .as_str()
            .unwrap()
            .contains("pull ghcr.io/b1ackbu2n51/rainbow-hermes:v0.2.5"));

        // Ungültige Images (Flag-Injektion / Shell-Zeichen) fail-closed ablehnen.
        db.set_config("update.docker_image", "--privileged;rm").ok();
        let bad = run_update(&db, true);
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["channel"], "docker");

        // Ungültige Runtime in Config ablehnen.
        db.set_config("update.docker_image", DEFAULT_DOCKER_IMAGE).ok();
        db.set_config("update.docker_runtime", "sh").ok();
        let bad_rt = run_update(&db, true);
        assert_eq!(bad_rt["ok"], false);

        // A-15d: Nix-Flake-Validator & Nix-Kanal-Ausführung
        assert!(validate_nix_flake_ref("github:B1ackbu2n51/Rainbow-Hermes#default").is_ok());
        assert!(validate_nix_flake_ref("github:owner/repo/v1.0.0#pkg").is_ok());
        assert!(validate_nix_flake_ref("-flag").is_err());
        assert!(validate_nix_flake_ref("github:owner/repo;rm -rf /").is_err());
        assert!(validate_nix_flake_ref("path:../escape").is_err());

        // Fehlende Nix-Binary über HERMES_NIX_BIN -> strukturiertes nix_available=false
        db.set_config("update.channel", "nix").ok();
        db.set_config("update.nix_flake", "github:B1ackbu2n51/Rainbow-Hermes#default")
            .ok();
        let missing_bin = PathBuf::from("nonexistent_nix_cli_12345.exe");
        let nix_missing = crate::test_env::with_var("HERMES_NIX_BIN", &missing_bin, || {
            run_update(&db, true)
        });
        assert_eq!(nix_missing["ok"], false);
        assert_eq!(nix_missing["channel"], "nix");
        assert_eq!(nix_missing["nix_available"], false);

        // Deterministisches Mock-Nix-Skript für dry_run=true und dry_run=false
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let mock_nix = {
            let p = tmp.path().join("mock_nix.cmd");
            std::fs::write(
                &p,
                "@echo off\r\n\
if \"%1\"==\"--version\" (echo nix 2.24.0 & exit /b 0)\r\n\
if \"%1\"==\"flake\" (echo {\"revision\":\"abc1234567890\"} & exit /b 0)\r\n\
if \"%1\"==\"profile\" (\r\n\
  if \"%2\"==\"list\" (echo {\"elements\":{\"rainbow-hermes\":{\"active\":true}}} & exit /b 0)\r\n\
  echo upgraded ok & exit /b 0\r\n\
)\r\n\
exit /b 1\r\n",
            )
            .unwrap();
            p
        };
        #[cfg(not(windows))]
        let mock_nix = {
            use std::os::unix::fs::PermissionsExt;
            let p = tmp.path().join("mock_nix.sh");
            std::fs::write(
                &p,
                "#!/bin/sh\n\
case \"$1\" in\n\
  --version) echo 'nix 2.24.0'; exit 0 ;;\n\
  flake) echo '{\"revision\":\"abc1234567890\"}'; exit 0 ;;\n\
  profile) if [ \"$2\" = \"list\" ]; then echo '{\"elements\":{\"rainbow-hermes\":{\"active\":true}}}'; else echo 'upgraded ok'; fi; exit 0 ;;\n\
esac\n\
exit 1\n",
            )
            .unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        let dry_res = crate::test_env::with_var("HERMES_NIX_BIN", &mock_nix, || {
            run_update(&db, true)
        });
        assert_eq!(dry_res["ok"], true, "Nix dry-run mit Mock: {dry_res}");
        assert_eq!(dry_res["channel"], "nix");
        assert_eq!(dry_res["dry_run"], true);
        assert_eq!(dry_res["revision"], "abc1234567890");
        assert!(dry_res["profile_entries"]["rainbow-hermes"].is_object());

        let apply_res = crate::test_env::with_var("HERMES_NIX_BIN", &mock_nix, || {
            run_update(&db, false)
        });
        assert_eq!(apply_res["ok"], true, "Nix upgrade mit Mock: {apply_res}");
        assert_eq!(apply_res["channel"], "nix");
        assert_eq!(apply_res["dry_run"], false);
        assert_eq!(apply_res["revision"], "abc1234567890");
        assert_eq!(
            db.get_config("update.last_channel").unwrap().as_deref(),
            Some("nix")
        );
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
