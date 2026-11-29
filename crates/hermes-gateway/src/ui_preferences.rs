//! WP-4.6 — `/api/ui-preferences`: UI-Einstellungs-Store der Maschine (Upstream:
//! hermes_cli/web_routers/ui_preferences.py + hermes_cli/ui_preferences.py).
//! JSON-Dokument mit Directory-Lock; `null` löscht einen Key, `seed=true` fügt nur fehlende
//! Keys hinzu (niemals überschreiben/löschen).

use axum::extract::{Json, State};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const STORE_NAME: &str = "ui-preferences.json";
const KEY_PREFIXES: &[&str] = &["hermes.desktop.", "hermes-desktop-", "hermes-onboarding-"];
const MAX_KEY_CHARS: usize = 256;
const MAX_VALUE_CHARS: usize = 256 * 1024;
const MAX_KEYS: usize = 512;
const MAX_TOTAL_CHARS: usize = 2 * 1024 * 1024;
const LOCK_WAIT_MS: u64 = 3000;
const LOCK_STALE_S: f64 = 10.0;

/// Wurzel des Stores: Profil-Home (`<root>/profiles/<name>`) → `<root>`; sonst das Home selbst.
pub fn store_path() -> PathBuf {
    let root = hermes_state::StateDb::profiles_root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    root.join(STORE_NAME)
}

fn lock_dir_for(path: &Path) -> PathBuf {
    path.with_extension("lock")
}

/// Directory-Lock mit Owner-Token + Stale-Break (Upstream-Parität).
struct StoreLock {
    dir: PathBuf,
    token: String,
}

impl StoreLock {
    fn acquire(path: &Path) -> Result<Self, String> {
        let dir = lock_dir_for(path);
        let token = format!(
            "{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(LOCK_WAIT_MS);
        loop {
            if std::fs::create_dir(&dir).is_ok() {
                if std::fs::write(dir.join("owner"), &token).is_ok() {
                    return Ok(Self { dir, token });
                }
                let _ = std::fs::remove_dir_all(&dir);
                return Err("preferences store is unreadable: owner write failed".into());
            }
            // Stale-Break: fremdes Lock älter als LOCK_STALE_S → übernehmen.
            if std::fs::metadata(&dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs_f64() > LOCK_STALE_S)
                .unwrap_or(false)
            {
                let _ = std::fs::remove_dir_all(&dir);
                continue;
            }
            if std::time::Instant::now() >= deadline {
                return Err("preferences store is locked by another writer".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// True, wenn das Lock immer noch uns gehört (Upstream `still_ours`).
    fn still_ours(&self) -> bool {
        std::fs::read_to_string(self.dir.join("owner"))
            .map(|t| t == self.token)
            .unwrap_or(false)
    }

    fn release(&self) {
        if self.still_ours() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        self.release();
    }
}

/// `(snapshot, corrupt)` — fehlende Datei = leerer Store; unparseable = corrupt (frische Generation).
fn read(path: &Path) -> Result<(Value, bool), String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((json!({ "exists": false, "revision": 0, "values": {} }), false))
        }
        Err(e) => return Err(format!("preferences store is unreadable: {}", e)),
    };
    let doc: Value = match serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) {
        Ok(d) if d.is_object() => d,
        _ => return Ok((json!({ "exists": false, "revision": 0, "values": {} }), true)),
    };
    let revision = doc.get("revision").and_then(|v| v.as_u64()).unwrap_or(0) as u64;
    let generation = doc
        .get("generation")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    // Sanitize: nur String→String-Paare behalten.
    let values: serde_json::Map<String, Value> = doc
        .get("values")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), json!(s))))
                .collect()
        })
        .unwrap_or_default();
    Ok((
        json!({ "exists": true, "revision": revision, "values": values, "generation": generation }),
        false,
    ))
}

fn validate(changes: &serde_json::Map<String, Value>) -> Result<(), String> {
    for (key, value) in changes {
        if !KEY_PREFIXES.iter().any(|p| key.starts_with(p)) || key.len() > MAX_KEY_CHARS {
            return Err(format!("unsupported preference key: {}", key));
        }
        if let Some(s) = value.as_str() {
            if s.len() > MAX_VALUE_CHARS {
                return Err(format!("unsupported value for {}", key));
            }
        } else if !value.is_null() {
            return Err(format!("unsupported value for {}", key));
        }
    }
    Ok(())
}

fn merge(current: &Value, changes: &serde_json::Map<String, Value>, seed: bool) -> Value {
    let mut values = current["values"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for (key, value) in changes {
        if seed {
            // Erstkontakt des Clients: nur fehlende Keys füllen.
            if let Some(s) = value.as_str() {
                values.entry(key.clone()).or_insert_with(|| json!(s));
            }
        } else if value.is_null() {
            values.remove(key);
        } else if let Some(s) = value.as_str() {
            values.insert(key.clone(), json!(s));
        }
    }
    Value::Object(values)
}

/// Merge + persist; liefert das resultierende Snapshot (Upstream `write_preferences`).
pub fn write_preferences(
    changes: &serde_json::Map<String, Value>,
    seed: bool,
) -> Result<Value, (StatusCode, String)> {
    write_preferences_at(&store_path(), changes, seed)
}

/// Pfad-injizierbarer Kern (Test-Isolation).
pub fn write_preferences_at(
    path: &Path,
    changes: &serde_json::Map<String, Value>,
    seed: bool,
) -> Result<Value, (StatusCode, String)> {
    validate(changes).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    let lock = StoreLock::acquire(path).map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    let (current, corrupt) = read(path).map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;

    let values = merge(&current, changes, seed);
    if values.as_object().map(|m| m.len()).unwrap_or(0) > MAX_KEYS {
        return Err((StatusCode::BAD_REQUEST, "preferences store is full".into()));
    }
    let total: usize = values
        .as_object()
        .map(|m| m.iter().map(|(k, v)| k.len() + v.as_str().map(|s| s.len()).unwrap_or(0)).sum())
        .unwrap_or(0);
    if total > MAX_TOTAL_CHARS {
        return Err((StatusCode::BAD_REQUEST, "preferences store is full".into()));
    }

    let cur_values = current["values"].clone();
    if values == cur_values && (current["exists"] == true || values.as_object().map(|m| m.is_empty()).unwrap_or(true)) {
        return Ok(current);
    }
    let revision = current["revision"].as_u64().unwrap_or(0) + 1;
    let generation = if current["generation"].as_str().unwrap_or("").is_empty() {
        uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
    } else {
        current["generation"].as_str().unwrap_or("").to_string()
    };
    if !lock.still_ours() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "preferences store lock was taken over".into()));
    }
    if corrupt {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let _ = std::fs::copy(path, path.with_file_name(format!("{}.corrupt-{}", STORE_NAME, ts)));
    }
    // Atomares Schreiben: Temp + rename.
    let tmp = path.with_extension("json.tmp");
    let doc = json!({ "version": 1, "generation": generation, "revision": revision, "values": values });
    let serialized = serde_json::to_string_pretty(&doc)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("preferences serialize failed: {e}")))?;
    std::fs::write(&tmp, serialized)
        .and_then(|_| std::fs::rename(&tmp, path))
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, format!("preferences store write failed: {}", e)))?;
    Ok(json!({ "exists": true, "revision": revision, "values": values, "generation": generation }))
}

/// GET /api/ui-preferences — Snapshot des Stores.
pub async fn get_ui_preferences() -> Result<Json<Value>, (StatusCode, String)> {
    tokio::task::spawn_blocking(|| {
        let path = store_path();
        read(&path)
            .map(|(snap, _)| Json(snap))
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("task join error: {e}")))?
}

/// PATCH /api/ui-preferences — {values: {key: string|null}, seed?: bool}.
pub async fn patch_ui_preferences(
    State(_state): State<crate::gateway_server::AppState>,
    Json(req): Json<Value>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let values = req.get("values").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let seed = req.get("seed").and_then(|v| v.as_bool()).unwrap_or(false);
    tokio::task::spawn_blocking(move || write_preferences(&values, seed).map(Json))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("task join error: {e}")))?
}

pub fn routes() -> axum::Router<crate::gateway_server::AppState> {
    use axum::routing::{get, patch};
    axum::Router::new()
        .route("/api/ui-preferences", get(get_ui_preferences))
        .route(
            "/api/ui-preferences",
            patch(patch_ui_preferences),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_preferences_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(STORE_NAME);

        // Leerer Store.
        let (snap, corrupt) = read(&path).unwrap();
        assert_eq!(snap["exists"], false);
        assert!(!corrupt);

        // Set + Read.
        let mut changes = serde_json::Map::new();
        changes.insert("hermes.desktop.theme".into(), json!("dark"));
        let res = write_preferences_at(&path, &changes, false).unwrap();
        assert_eq!(res["values"]["hermes.desktop.theme"], "dark");
        assert_eq!(res["revision"], 1);

        // Seed überschreibt nicht.
        let mut seed_changes = serde_json::Map::new();
        seed_changes.insert("hermes.desktop.theme".into(), json!("light"));
        seed_changes.insert("hermes-desktop-lang".into(), json!("de"));
        let res2 = write_preferences_at(&path, &seed_changes, true).unwrap();
        assert_eq!(res2["values"]["hermes.desktop.theme"], "dark", "Seed darf nicht überschreiben");
        assert_eq!(res2["values"]["hermes-desktop-lang"], "de");

        // Null löscht.
        let mut del = serde_json::Map::new();
        del.insert("hermes-desktop-lang".into(), json!(null));
        let res3 = write_preferences_at(&path, &del, false).unwrap();
        assert!(res3["values"].get("hermes-desktop-lang").is_none());

        // Ungültiges Prefix wird abgewiesen.
        let mut bad = serde_json::Map::new();
        bad.insert("evil.key".into(), json!("x"));
        assert!(write_preferences_at(&path, &bad, false).is_err());
    }

    #[test]
    fn ui_preferences_corrupt_file_is_preserved() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(STORE_NAME);
        std::fs::write(&path, "{ not json").unwrap();
        let (snap, corrupt) = read(&path).unwrap();
        assert!(corrupt);
        assert_eq!(snap["exists"], false);

        let mut changes = serde_json::Map::new();
        changes.insert("hermes.desktop.theme".into(), json!("dark"));
        write_preferences_at(&path, &changes, false).unwrap();
        // Corrupt-Datei wurde beiseitegelegt (Name: <store>.corrupt-<ts>).
        let prefix = format!("{}.corrupt-", STORE_NAME);
        assert!(
            std::fs::read_dir(tmp.path())
                .map(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with(&prefix)))
                .unwrap_or(false),
            "Corrupt-Backup fehlt"
        );
    }
}
