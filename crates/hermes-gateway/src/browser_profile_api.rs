//! WP-8.2b — Browser Real-Profile-Panel (Status + Snapshot Create/Reset).
//!
//! Upstream-Parität: `browser-real-profile-panel.tsx` (Toggle "Use My Real Browser
//! Profile" + Snapshot-Sandbox). Portierter Scope für den Rust-Fork:
//! - `GET  /api/browser/profile` — Status: erkanntes echtes Profil (Edge/Chrome),
//!   Snapshot-Zustand, aktive User-Data-Dir-Override.
//! - `POST /api/browser/profile/snapshot {action:"create"|"reset"}` — kopiert das
//!   echte Browser-Profil in eine Sandbox unter `<HERMES_HOME>/browser_profiles/`
//!   (Cache-Dirs werden übersprungen) bzw. entfernt sie wieder.
//!
//! Wiring: Solange `RUSTY_HERMES_BROWSER_USER_DATA_DIR` auf den Snapshot zeigt,
//! starten neue Browser-Sessions (`hermes-tools::BrowserSession`) mit dem echten
//! Profil statt einer frischen Temp-Dir (siehe `browser_session.rs`).

use std::path::{Path, PathBuf};

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

/// Env-Variablen-Name für die User-Data-Dir-Override (gelesen von `BrowserSession::launch`).
pub const BROWSER_PROFILE_ENV_VAR: &str = "RUSTY_HERMES_BROWSER_USER_DATA_DIR";

/// HERMES_HOME-Auflösung (gleiche Regel wie pairing.rs): `RUSTY_HERMES_HOME` oder Default.
fn hermes_home() -> PathBuf {
    std::env::var("RUSTY_HERMES_HOME")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var("LOCALAPPDATA")
                .ok()
                .map(|p| PathBuf::from(p).join("rusty-hermes"))
                .unwrap_or_else(|| PathBuf::from("."))
        })
}

/// Erkanntes echtes Browser-Profil.
#[derive(Debug, Clone)]
pub struct RealProfile {
    pub browser: String, // "edge" | "chrome"
    pub data_dir: PathBuf,
}

/// Erkennt das User-Data-Dir von Edge/Chrome unter `%LOCALAPPDATA%`.
/// `preferred`: Some("edge")|Some("chrome") erzwingt die Wahl; None = Auto (Edge zuerst).
pub fn detect_real_profile(preferred: Option<&str>) -> Option<RealProfile> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    let edge = PathBuf::from(&local).join("Microsoft").join("Edge").join("User Data");
    let chrome = PathBuf::from(&local).join("Google").join("Chrome").join("User Data");
    let mut candidates: Vec<RealProfile> = vec![
        RealProfile { browser: "edge".into(), data_dir: edge },
        RealProfile { browser: "chrome".into(), data_dir: chrome },
    ];
    if let Some(p) = preferred.map(|s| s.to_ascii_lowercase()) {
        // Exakte Treffer zuerst, dann alphabetisch — sort_by (keine geliehenen Keys).
        candidates.sort_by(|a, b| {
            a.browser.ne(&p).cmp(&b.browser.ne(&p)).then_with(|| a.browser.cmp(&b.browser))
        });
    }
    candidates.into_iter().find(|c| c.data_dir.is_dir())
}

/// Snapshot-Verzeichnis unter `<HERMES_HOME>/browser_profiles/<browser>-snapshot`.
pub fn snapshot_path(browser: &str) -> PathBuf {
    hermes_home().join("browser_profiles").join(format!("{browser}-snapshot"))
}

/// Cache-/Temp-Dirs, die beim Snapshot-Kopieren übersprungen werden (groß, regenerierbar).
const SKIP_DIRS: &[&str] = &["Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "ShaderCache", "Crashpad", "Session Storage"];

/// Kopiert `src` nach `dst` (rekursiv, Cache-Dirs & Symlinks übersprungen, max. Tiefe 32). Liefert (Dateien, Bytes).
pub fn copy_snapshot(src: &Path, dst: &Path) -> Result<(usize, u64), String> {
    if !src.is_dir() {
        return Err(format!("Quell-Profil {} existiert nicht", src.display()));
    }
    std::fs::create_dir_all(dst).map_err(|e| format!("Snapshot-Dir: {e}"))?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    copy_dir(src, dst, &mut files, &mut bytes, 0)?;
    Ok((files, bytes))
}

fn copy_dir(
    src: &Path,
    dst: &Path,
    files: &mut usize,
    bytes: &mut u64,
    depth: usize,
) -> Result<(), String> {
    const MAX_DEPTH: usize = 32;
    if depth >= MAX_DEPTH {
        return Ok(());
    }
    for entry in std::fs::read_dir(src).map_err(|e| format!("{}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let from = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&from) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue; // Symlinks/Junctions überspringen (Schutz vor Symlink-Zyklen).
        }
        let to = dst.join(&name);
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue; // Cache → überspringen (Snapshot bleibt klein & schnell).
            }
            std::fs::create_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
            copy_dir(&from, &to, files, bytes, depth + 1)?;
        } else if ft.is_file() {
            // Lock-Dateien (Browser läuft) überspringen — ehrlich statt Fehler.
            if name.endswith_lockfile() {
                continue;
            }
            let len = meta.len();
            std::fs::copy(&from, &to).map_err(|e| format!("{}: {e}", from.display()))?;
            *files += 1;
            *bytes += len;
        }
    }
    Ok(())
}

trait LockfileExt {
    fn endswith_lockfile(&self) -> bool;
}
impl LockfileExt for str {
    fn endswith_lockfile(&self) -> bool {
        let lower = self.to_ascii_lowercase();
        lower == "lock" || lower.ends_with(".lock") || lower == "devtoolsactiveport"
    }
}

/// Manifest-Info eines bestehenden Snapshots (None wenn kein Snapshot vorhanden).
fn snapshot_info(browser: &str) -> Value {
    let path = snapshot_path(browser);
    if !path.is_dir() {
        return json!({ "exists": false, "path": path.display().to_string() });
    }
    let manifest = std::fs::read_to_string(path.join("manifest.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    json!({
        "exists": true,
        "path": path.display().to_string(),
        "created_at": manifest.as_ref().and_then(|m| m.get("created_at").cloned()),
        "source": manifest.as_ref().and_then(|m| m.get("source").cloned()),
        "files": manifest.as_ref().and_then(|m| m.get("files").cloned()),
        "bytes": manifest.as_ref().and_then(|m| m.get("bytes").cloned()),
    })
}

/// GET /api/browser/profile — Status für das Real-Profile-Panel.
pub async fn browser_profile_status(State(state): State<crate::gateway_server::AppState>) -> Json<Value> {
    let db = state.db.current();
    let enabled = db
        .get_config("browser.use_real_profile")
        .ok()
        .flatten()
        .map(|v| v == "true" || v.eq_ignore_ascii_case("1"))
        .unwrap_or(false);
    let preferred = db
        .get_config("browser.real_browser")
        .ok()
        .flatten()
        .filter(|v| !v.trim().is_empty());

    let detected = detect_real_profile(preferred.as_deref()).map(|p| {
        json!({ "browser": p.browser, "data_dir": p.data_dir.display().to_string(), "exists": true })
    });

    // Snapshot-Info: bevorzugtes/erkanntes Browser, sonst beide prüfen.
    let snapshot = match &detected {
        Some(d) => snapshot_info(d.get("browser").and_then(Value::as_str).unwrap_or("edge")),
        None => {
            if snapshot_path("edge").is_dir() {
                snapshot_info("edge")
            } else {
                snapshot_info("chrome")
            }
        }
    };

    let active_override = hermes_tools::browser_session::get_user_data_dir_override()
        .map(|p| p.display().to_string());

    Json(json!({
        "ok": true,
        "enabled": enabled,
        "preferred_browser": preferred.as_deref(),
        "detected": detected,
        "snapshot": snapshot,
        "active_user_data_dir": active_override,
        "env_var": BROWSER_PROFILE_ENV_VAR,
    }))
}

#[derive(serde::Deserialize)]
pub struct SnapshotRequest {
    pub action: String, // "create" | "reset" | "activate" | "deactivate"
}

/// Kernlogik von "activate" (testbar ohne HTTP): löst das Ziel-User-Data-Dir auf —
/// bevorzugt existierenden Snapshot, sonst Live-Profil. `has_snapshot` kennzeichnet die Quelle.
pub fn resolve_activate_target(preferred: Option<&str>) -> Result<(PathBuf, bool), String> {
    let profile = detect_real_profile(preferred).ok_or_else(|| {
        "Kein unterstütztes Browser-Profil gefunden (Edge/Chrome User Data fehlt unter %LOCALAPPDATA%)."
            .to_string()
    })?;
    let snap = snapshot_path(&profile.browser);
    let has_snapshot = snap.is_dir();
    Ok((if has_snapshot { snap } else { profile.data_dir }, has_snapshot))
}

/// POST /api/browser/profile/snapshot — Snapshot erstellen oder zurücksetzen.
pub async fn browser_profile_snapshot(
    State(state): State<crate::gateway_server::AppState>,
    Json(req): Json<SnapshotRequest>,
) -> Json<Value> {
    let db = state.db.current();
    match req.action.as_str() {
        "create" => {
            let preferred = db.get_config("browser.real_browser").ok().flatten().filter(|v| !v.trim().is_empty());
            let profile = match detect_real_profile(preferred.as_deref()) {
                Some(p) => p,
                None => {
                    return Json(json!({
                        "ok": false,
                        "error": "Kein unterstütztes Browser-Profil gefunden (Edge/Chrome User Data fehlt unter %LOCALAPPDATA%)."
                    }))
                }
            };
            let dst = snapshot_path(&profile.browser);
            // Vorherigen Snapshot ersetzen.
            if dst.is_dir() {
                let _ = std::fs::remove_dir_all(&dst);
            }
            match copy_snapshot(&profile.data_dir, &dst) {
                Ok((files, bytes)) => {
                    let manifest = json!({
                        "created_at": chrono::Utc::now().to_rfc3339(),
                        "source": profile.data_dir.display().to_string(),
                        "browser": profile.browser,
                        "files": files,
                        "bytes": bytes,
                    });
                    let _ = std::fs::write(dst.join("manifest.json"), serde_json::to_string_pretty(&manifest).unwrap_or_default());

                    // Override aktivieren, wenn Real-Profile-Modus an ist (thread-sicher ohne set_var UB).
                    let enabled = db.get_config("browser.use_real_profile").ok().flatten().map(|v| v == "true" || v.eq_ignore_ascii_case("1")).unwrap_or(false);
                    if enabled {
                        hermes_tools::browser_session::set_user_data_dir_override(Some(dst.clone()));
                    } else {
                        hermes_tools::browser_session::set_user_data_dir_override(None);
                    }
                    Json(json!({
                        "ok": true,
                        "browser": profile.browser,
                        "files": files,
                        "bytes": bytes,
                        "snapshot_path": dst.display().to_string(),
                        "active_user_data_dir": hermes_tools::browser_session::get_user_data_dir_override().map(|p| p.display().to_string()),
                    }))
                }
                Err(e) => Json(json!({ "ok": false, "error": e })),
            }
        }
        "reset" => {
            let mut removed_any = false;
            for browser in ["edge", "chrome"] {
                let p = snapshot_path(browser);
                if p.is_dir() && std::fs::remove_dir_all(&p).is_ok() {
                    removed_any = true;
                }
            }
            hermes_tools::browser_session::set_user_data_dir_override(None);
            Json(json!({ "ok": true, "removed": removed_any }))
        }
        // WP-8.2b: Toggle-Aktionen für das Real-Profile-Panel (SPA): Override aktivieren/
        // deaktivieren OHNE Snapshot-Kopie — bevorzugt existierenden Snapshot, sonst Live-Profil.
        "activate" => {
            let preferred = db.get_config("browser.real_browser").ok().flatten().filter(|v| !v.trim().is_empty());
            match resolve_activate_target(preferred.as_deref()) {
                Err(e) => Json(json!({ "ok": false, "error": e })),
                Ok((target, has_snapshot)) => {
                    hermes_tools::browser_session::set_user_data_dir_override(Some(target.clone()));
                    Json(json!({
                        "ok": true,
                        "source": if has_snapshot { "snapshot" } else { "live-profile" },
                        "active_user_data_dir": target.display().to_string(),
                    }))
                }
            }
        }
        "deactivate" => {
            hermes_tools::browser_session::set_user_data_dir_override(None);
            Json(json!({ "ok": true, "active_user_data_dir": null }))
        }
        other => Json(json!({ "ok": false, "error": format!("Unbekannte Aktion '{other}' (erwartet: create | reset | activate | deactivate)") })),
    }
}

pub fn routes() -> Router<crate::gateway_server::AppState> {
    Router::new()
        .route("/api/browser/profile", get(browser_profile_status))
        .route("/api/browser/profile/snapshot", post(browser_profile_snapshot))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_real_profile_finds_fake_edge_and_chrome() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let local = tmp.path();
        std::fs::create_dir_all(local.join("Microsoft/Edge/User Data")).unwrap();
        std::fs::create_dir_all(local.join("Google/Chrome/User Data")).unwrap();

        crate::test_env::with_var("LOCALAPPDATA", local, || {
            // Auto: Edge zuerst.
            let auto = detect_real_profile(None).expect("Auto-Detection");
            assert_eq!(auto.browser, "edge");
            // Bevorzugt Chrome.
            let chrome = detect_real_profile(Some("chrome")).expect("Chrome bevorzugt");
            assert_eq!(chrome.browser, "chrome");
            assert!(chrome.data_dir.ends_with("User Data"));
        });

        // Leeres LOCALAPPDATA → ehrlich None.
        let empty = tempfile::tempdir().unwrap();
        crate::test_env::with_var("LOCALAPPDATA", empty.path(), || {
            assert!(detect_real_profile(None).is_none());
        });
    }

    #[test]
    fn copy_snapshot_copies_files_and_skips_cache_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("User Data");
        std::fs::create_dir_all(src.join("Default")).unwrap();
        std::fs::create_dir_all(src.join("Cache")).unwrap();
        std::fs::write(src.join("Local State"), b"{}").unwrap();
        std::fs::write(src.join("Default/Cookies"), b"cookie-data").unwrap();
        std::fs::write(src.join("Cache/data_0"), b"cache-bytes-should-be-skipped").unwrap();

        let dst = tmp.path().join("snapshot");
        let (files, bytes) = copy_snapshot(&src, &dst).expect("copy");
        assert_eq!(files, 2); // Local State + Default/Cookies
        assert_eq!(bytes, 2 + "cookie-data".len() as u64);
        assert!(!dst.join("Cache").exists(), "Cache-Dir muss übersprungen werden");
        assert!(dst.join("Default/Cookies").is_file());

        // Fehlende Quelle → ehrlicher Fehler.
        assert!(copy_snapshot(&tmp.path().join("missing"), &tmp.path().join("x")).is_err());
    }

    #[test]
    fn copy_snapshot_skips_lockfiles() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("User Data");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("Lock"), b"locked").unwrap();
        std::fs::write(src.join("DevToolsActivePort"), b"9222\n").unwrap();
        std::fs::write(src.join("Local State"), b"{}").unwrap();

        let dst = tmp.path().join("snapshot");
        let (files, _) = copy_snapshot(&src, &dst).expect("copy");
        assert_eq!(files, 1); // nur Local State
    }

    #[test]
    fn activate_prefers_existing_snapshot_else_live_profile() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("hermes-home");
        let local = tmp.path().join("local-app");
        std::fs::create_dir_all(&home_dir).unwrap();
        std::fs::create_dir_all(local.join("Microsoft/Edge/User Data")).unwrap();

        crate::test_env::with_var("RUSTY_HERMES_HOME", &home_dir, || {
            crate::test_env::with_var("LOCALAPPDATA", &local, || {
                // Kein Snapshot → ehrlich Live-Profil.
                let (target, has_snap) = resolve_activate_target(None).expect("activate");
                assert!(!has_snap);
                assert_eq!(target, local.join("Microsoft/Edge/User Data"));

                // Mit Snapshot → Snapshot gewinnt.
                let snap = snapshot_path("edge");
                std::fs::create_dir_all(&snap).unwrap();
                let (target2, has_snap2) = resolve_activate_target(None).expect("activate");
                assert!(has_snap2);
                assert_eq!(target2, snap);
            });
        });
    }

    #[test]
    fn activate_without_profile_is_honest_error() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let empty = tempfile::tempdir().unwrap();
        crate::test_env::with_var("RUSTY_HERMES_HOME", empty.path(), || {
            crate::test_env::with_var("LOCALAPPDATA", empty.path(), || {
                let err = resolve_activate_target(None).expect_err("muss fehlschlagen");
                assert!(err.contains("Kein unterstütztes Browser-Profil"), "got: {err}");
            });
        });
    }

    #[test]
    fn copy_snapshot_caps_recursion_depth() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("deep_src");
        let mut cur = src.clone();
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(cur.join("top.txt"), b"ok").unwrap();
        for i in 0..35 {
            cur = cur.join(format!("d{i}"));
            std::fs::create_dir_all(&cur).unwrap();
        }
        std::fs::write(cur.join("too_deep.txt"), b"skip").unwrap();

        let dst = tmp.path().join("deep_dst");
        let (files, _) = copy_snapshot(&src, &dst).expect("copy should cap depth cleanly");
        assert_eq!(files, 1, "only top.txt within MAX_DEPTH should be copied");
        assert!(dst.join("top.txt").is_file());
    }
}
