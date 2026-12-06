//! WP-4.4 — DM-Pairing: Code-basierte Freigabe neuer Nutzer auf Messaging-Plattformen.
//!
//! Port von upstream `gateway/pairing.py` (`PairingStore`) und `hermes_cli/pairing.py`
//! (CLI-Flow list/approve/revoke). Sicherheitsmodell (OWASP + NIST SP 800-63-4):
//! 8-Zeichen-Codes aus einem 32-char-eindeutigen Alphabet (keine I/L/O/0/1) via CSPRNG,
//! 1-h-Stichhaltigkeit, max. 3 Pending-Codes pro Plattform, Codes werden nur als
//! SHA-256(salt || code)-Hash auf Disk gespeichert.
//!
//! Storage unter `<HERMES_HOME>/pairing/`: `pending/<platform>.json`, `approved/<platform>.json`.

use std::path::{Path, PathBuf};

use axum::extract::{ConnectInfo, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// 32-char-eindeutiges Alphabet (upstream `ALPHABET`).
const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CODE_LENGTH: usize = 8;
const MAX_PENDING_PER_PLATFORM: usize = 3;
/// Code-Stichhaltigkeit in Sekunden (upstream: 1 h).
pub const CODE_TTL_SECS: f64 = 3600.0;

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// HERMES_HOME-Auflösung (gleiche Regel wie lib.rs): `RUSTY_HERMES_HOME` oder Default.
pub fn hermes_home() -> PathBuf {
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

pub struct PairingStore {
    dir: PathBuf,
}

impl PairingStore {
    pub fn new(dir: PathBuf) -> Self {
        let s = Self { dir };
        std::fs::create_dir_all(s.dir.join("pending")).ok();
        std::fs::create_dir_all(s.dir.join("approved")).ok();
        s
    }

    /// Test-/Ops-Helfer: Basisverzeichnis.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Validiert einen Plattformnamen strikt gegen Path-Traversal (`^[a-z0-9_-]{1,32}$`).
    pub fn is_valid_platform_name(platform: &str) -> bool {
        !platform.is_empty()
            && platform.len() <= 32
            && platform
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    }

    fn sanitize_platform_filename(platform: &str) -> Option<String> {
        let low = platform.trim().to_ascii_lowercase();
        Self::is_valid_platform_name(&low).then_some(low)
    }

    fn pending_path(&self, platform: &str) -> Option<PathBuf> {
        let safe = Self::sanitize_platform_filename(platform)?;
        Some(self.dir.join("pending").join(format!("{safe}.json")))
    }

    fn approved_path(&self, platform: &str) -> Option<PathBuf> {
        let safe = Self::sanitize_platform_filename(platform)?;
        Some(self.dir.join("approved").join(format!("{safe}.json")))
    }

    /// Lädt die Pending-Datei; ungültige/fehlende Dateien → leeres Schema.
    fn load_pending(&self, platform: &str) -> Value {
        let Some(path) = self.pending_path(platform) else {
            return json!({ "salt": "", "entries": {} });
        };
        let raw = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
        match raw {
            Some(v) if v.get("entries").map(Value::is_object).unwrap_or(false) => v,
            _ => json!({ "salt": "", "entries": {} }),
        }
    }

    fn save_pending(&self, platform: &str, data: &Value) {
        let Some(path) = self.pending_path(platform) else {
            return;
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let _ = std::fs::write(path, serde_json::to_string_pretty(data).unwrap_or_default());
    }

    fn load_approved(&self, platform: &str) -> Value {
        let Some(path) = self.approved_path(platform) else {
            return json!({});
        };
        let raw = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
        match raw {
            Some(v) if v.is_object() => v,
            _ => json!({}),
        }
    }

    fn save_approved(&self, platform: &str, data: &Value) {
        let Some(path) = self.approved_path(platform) else {
            return;
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let _ = std::fs::write(path, serde_json::to_string_pretty(data).unwrap_or_default());
    }

    /// Entfernt abgelaufene Pending-Codes (upstream `_cleanup_expired`).
    fn cleanup_expired(&self, platform: &str) -> Value {
        let mut pending = self.load_pending(platform);
        let now = now_secs();
        if let Some(entries) = pending.get_mut("entries").and_then(Value::as_object_mut) {
            entries.retain(|_, e| e.get("expires_at").and_then(Value::as_f64).unwrap_or(0.0) > now);
        }
        self.save_pending(platform, &pending);
        pending
    }

    /// Erzeugt einen 8-char-Pairing-Code (upstream `generate_code`).
    /// None bei Rate-Limit/Max-Pending — hier: max. MAX_PENDING_PER_PLATFORM pro Plattform.
    pub fn generate_code(&self, platform: &str, user_id: &str, user_name: &str) -> Option<String> {
        let platform = Self::sanitize_platform_filename(platform)?;
        let mut pending = self.cleanup_expired(&platform);

        // Per-Datei-Salt sicherstellen — VOR dem mutablen Borrow der Entries.
        if pending.get("salt").and_then(Value::as_str).unwrap_or("").is_empty() {
            pending["salt"] = Value::String(uuid::Uuid::new_v4().to_string());
        }
        let salt = pending.get("salt").and_then(Value::as_str).unwrap_or("").to_string();

        let entries = pending.get_mut("entries").and_then(Value::as_object_mut)?;
        if entries.len() >= MAX_PENDING_PER_PLATFORM {
            return None;
        }

        // Uniform CSPRNG via `ring::rand::SystemRandom` (256 % 32 == 0 → no modulo bias, no UUIDv4 version/variant bias).
        let mut bytes = [0u8; CODE_LENGTH];
        {
            use ring::rand::{SecureRandom, SystemRandom};
            if SystemRandom::new().fill(&mut bytes).is_err() {
                let u1 = uuid::Uuid::new_v4();
                let u2 = uuid::Uuid::new_v4();
                let raw = [
                    u1.as_bytes()[0],
                    u1.as_bytes()[1],
                    u1.as_bytes()[2],
                    u1.as_bytes()[3],
                    u1.as_bytes()[4],
                    u1.as_bytes()[5],
                    u2.as_bytes()[0],
                    u2.as_bytes()[1],
                ];
                bytes.copy_from_slice(&raw[..CODE_LENGTH]);
            }
        }
        let code: String = (0..CODE_LENGTH).map(|i| ALPHABET[bytes[i] as usize % 32] as char).collect();

        // Codes nur als Hash auf Disk.
        let mut hash_input = Vec::with_capacity(salt.len() + CODE_LENGTH);
        hash_input.extend_from_slice(salt.as_bytes());
        hash_input.extend_from_slice(code.as_bytes());

        let now = now_secs();
        entries.insert(
            user_id.to_string(),
            json!({
                "code_hash": sha256_hex(&hash_input),
                "user_name": user_name,
                "created_at": now,
                "expires_at": now + CODE_TTL_SECS,
            }),
        );
        self.save_pending(&platform, &pending);
        Some(code)
    }

    /// Prüft einen Code und bewegt den Nutzer in die Approved-Liste (upstream `approve_code`).
    pub fn approve_code(&self, platform: &str, code: &str) -> Option<Value> {
        let mut pending = self.cleanup_expired(platform);
        let salt = pending.get("salt").and_then(Value::as_str).unwrap_or("").to_string();
        let entries = pending.get_mut("entries")?.as_object_mut()?;

        // Hash des eingegebenen Codes gegen alle Einträge vergleichen.
        let provided_hash = {
            let mut input = Vec::with_capacity(salt.len() + code.len());
            input.extend_from_slice(salt.as_bytes());
            input.extend_from_slice(code.trim().as_bytes());
            sha256_hex(&input)
        };

        let matched = entries.iter().find(|(_, e)| {
            e.get("code_hash").and_then(Value::as_str).is_some_and(|h| crate::webhooks::ct_eq(h, &provided_hash))
        })?;
        // Tiefe Kopie — Tuple-Clone würde nur die Referenzen kopieren.
        let (user_id, entry) = (matched.0.clone(), matched.1.clone());

        // Approved-Liste aktualisieren.
        let mut approved = self.load_approved(platform);
        if let Some(obj) = approved.as_object_mut() {
            obj.insert(
                user_id.clone(),
                json!({
                    "user_name": entry.get("user_name").cloned().unwrap_or(Value::Null),
                    "approved_at": now_secs(),
                }),
            );
        }
        self.save_approved(platform, &approved);

        // Pending-Eintrag entfernen.
        entries.remove(&user_id);
        self.save_pending(platform, &pending);

        Some(json!({
            "platform": platform,
            "user_id": user_id,
            "user_name": entry.get("user_name").cloned().unwrap_or(Value::Null),
        }))
    }

    /// Listet Pending-Codes (ohne Hashes) — optional pro Plattform gefiltert.
    pub fn list_pending(&self, platform: Option<&str>) -> Vec<Value> {
        let now = now_secs();
        self.platforms(platform, "pending")
            .into_iter()
            .flat_map(|p| {
                let pending = self.load_pending(&p);
                let entries = pending.get("entries").and_then(Value::as_object).cloned().unwrap_or_default();
                entries.into_iter().filter_map(move |(user_id, e)| {
                    if e.get("expires_at").and_then(Value::as_f64).unwrap_or(0.0) <= now {
                        return None; // abgelaufen → nicht listen
                    }
                    Some(json!({
                        "platform": p,
                        "user_id": user_id,
                        "user_name": e.get("user_name").cloned().unwrap_or(Value::Null),
                        "created_at": e.get("created_at").cloned().unwrap_or(Value::Null),
                        "expires_at": e.get("expires_at").cloned().unwrap_or(Value::Null),
                    }))
                })
            })
            .collect()
    }

    /// Löscht Pending-Codes; gibt die Anzahl zurück (upstream `clear_pending`).
    pub fn clear_pending(&self, platform: Option<&str>) -> usize {
        let mut count = 0;
        for p in self.platforms(platform, "pending") {
            let pending = self.load_pending(&p);
            let n = pending.get("entries").and_then(Value::as_object).map(|e| e.len()).unwrap_or(0);
            if n > 0 {
                count += n;
                self.save_pending(&p, &json!({ "salt": "", "entries": {} }));
            }
        }
        count
    }

    /// Prüft, ob ein Nutzer auf einer Plattform freigegeben ist (upstream `is_approved`).
    pub fn is_approved(&self, platform: &str, user_id: &str) -> bool {
        self.load_approved(platform).get(user_id).is_some()
    }

    /// Listet freigegebene Nutzer — optional pro Plattform gefiltert.
    pub fn list_approved(&self, platform: Option<&str>) -> Vec<Value> {
        self.platforms(platform, "approved")
            .into_iter()
            .flat_map(|p| {
                let approved = self.load_approved(&p);
                let obj = approved.as_object().cloned().unwrap_or_default();
                obj.into_iter().map(move |(user_id, e)| {
                    json!({
                        "platform": p,
                        "user_id": user_id,
                        "user_name": e.get("user_name").cloned().unwrap_or(Value::Null),
                        "approved_at": e.get("approved_at").cloned().unwrap_or(Value::Null),
                    })
                })
            })
            .collect()
    }

    /// Entfernt einen Nutzer aus der Approved-Liste (upstream `revoke`). True, wenn gefunden.
    pub fn revoke(&self, platform: &str, user_id: &str) -> bool {
        let mut approved = self.load_approved(platform);
        if let Some(obj) = approved.as_object_mut() && obj.remove(user_id).is_some() {
            self.save_approved(platform, &approved);
            return true;
        }
        false
    }

    /// Plattformen mit einer Datei `<platform>.json` im Store-Verzeichnis *dir_name*.
    fn platforms(&self, platform: Option<&str>, dir_name: &str) -> Vec<String> {
        let Some(p) = platform else {
            return std::fs::read_dir(self.dir.join(dir_name))
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .filter_map(|e| e.file_name().to_str()?.strip_suffix(".json").map(String::from))
                        .collect()
                })
                .unwrap_or_default();
        };
        let Some(safe_p) = Self::sanitize_platform_filename(p) else {
            return Vec::new();
        };
        let dir = self.dir.join(dir_name);
        if dir.join(format!("{safe_p}.json")).exists() {
            vec![safe_p]
        } else {
            Vec::new()
        }
    }
}

// ─────────────── HTTP-Routen (Dashboard-Parität zum CLI-Flow) ───────────────

#[derive(serde::Deserialize)]
struct PlatformQuery {
    platform: Option<String>,
}

#[derive(serde::Deserialize)]
struct ApproveBody {
    platform: String,
    code: String,
}

#[derive(serde::Deserialize)]
struct RevokeBody {
    platform: String,
    user_id: String,
}

fn store() -> PairingStore {
    PairingStore::new(hermes_home().join("pairing"))
}

/// GET /api/pairing/pending — Pending-Codes aus File-Store + SQLite `platform_pairing` (ohne Hashes).
async fn pairing_pending_handler(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    Query(q): Query<PlatformQuery>,
) -> Json<Value> {
    let mut pending = store().list_pending(q.platform.as_deref());
    let mut seen: std::collections::HashSet<(String, String)> = pending
        .iter()
        .filter_map(|v| {
            Some((
                v["platform"].as_str()?.to_ascii_lowercase(),
                v["user_id"].as_str()?.to_string(),
            ))
        })
        .collect();
    if let Ok(db_rows) = state.db.list_pending_pairings(q.platform.as_deref()) {
        for r in db_rows {
            let key = (r.platform.to_ascii_lowercase(), r.user_id.clone());
            if seen.insert(key) {
                pending.push(json!({
                    "platform": r.platform,
                    "user_id": r.user_id,
                    "user_name": r.username,
                    "code": r.code,
                    "created_at": r.created_at,
                    "expires_at": r.created_at + hermes_state::PAIRING_CODE_TTL_SECS,
                    "source": "sqlite"
                }));
            }
        }
    }
    Json(json!({ "ok": true, "pending": pending }))
}

/// GET /api/pairing/approved — freigegebene Nutzer aus File-Store + SQLite `platform_pairing`.
async fn pairing_approved_handler(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    Query(q): Query<PlatformQuery>,
) -> Json<Value> {
    let mut approved = store().list_approved(q.platform.as_deref());
    let mut seen: std::collections::HashSet<(String, String)> = approved
        .iter()
        .filter_map(|v| {
            Some((
                v["platform"].as_str()?.to_ascii_lowercase(),
                v["user_id"].as_str()?.to_string(),
            ))
        })
        .collect();
    if let Ok(db_rows) = state.db.list_approved_pairings(q.platform.as_deref()) {
        for r in db_rows {
            let key = (r.platform.to_ascii_lowercase(), r.user_id.clone());
            if seen.insert(key) {
                approved.push(json!({
                    "platform": r.platform,
                    "user_id": r.user_id,
                    "user_name": r.username,
                    "approved_at": r.created_at,
                    "source": "sqlite"
                }));
            }
        }
    }
    Json(json!({ "ok": true, "approved": approved }))
}

/// POST /api/pairing/approve — Code einlösen (File-Store + SQLite `platform_pairing`),
/// geschützt durch Per-IP-Rate-Limiting (`AuthRateLimiter`: 429 nach 10 Fehlversuchen / 60s).
async fn pairing_approve_handler(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    extensions: axum::http::Extensions,
    Json(body): Json<ApproveBody>,
) -> Response {
    let peer_ip = extensions
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if let Some(retry_after) = state.auth_rate_limit_retry_after(peer_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", retry_after.to_string())],
            Json(json!({
                "ok": false,
                "error": format!("Zu viele fehlgeschlagene Pairing-Versuche. Bitte in {retry_after}s erneut versuchen."),
                "retry_after_secs": retry_after
            })),
        )
            .into_response();
    }
    if let Some(user) = store().approve_code(&body.platform, &body.code) {
        state.clear_auth_failures(peer_ip);
        // A-19: File-Store-Freigabe auch in SQLite `platform_pairing` spiegeln (kein Split-Brain).
        let uid = user["user_id"].as_str().unwrap_or("").trim();
        let uname = user["user_name"].as_str();
        let plat = user["platform"].as_str().unwrap_or(&body.platform).trim();
        if !uid.is_empty() && !plat.is_empty() {
            let db = state.db.current();
            if !db.is_platform_user_paired(plat, uid).unwrap_or(false)
                && let Ok(rec) = db.get_or_create_pairing_code(plat, uid, uid, uname)
            {
                let _ = db.approve_pairing_code_for_platform(&rec.code, Some(plat));
            }
        }
        let _ = state.event_bus.send(
            json!({
                "type": "platform_pairing_approved",
                "platform": body.platform,
                "user_id": user["user_id"],
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        return Json(json!({ "ok": true, "user": user })).into_response();
    }
    let req_plat = body.platform.trim();
    let expected_plat = (!req_plat.is_empty()).then_some(req_plat);
    if let Ok(Some(rec)) = state
        .db
        .approve_pairing_code_for_platform(&body.code, expected_plat)
    {
        state.clear_auth_failures(peer_ip);
        let _ = state.event_bus.send(
            json!({
                "type": "platform_pairing_approved",
                "platform": rec.platform,
                "user_id": rec.user_id,
                "code": rec.code,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        return Json(json!({
            "ok": true,
            "user": {
                "platform": rec.platform,
                "user_id": rec.user_id,
                "user_name": rec.username,
                "approved_at": rec.created_at
            }
        }))
        .into_response();
    }
    state.record_auth_failure(peer_ip);
    if !req_plat.is_empty()
        && let Ok(pending_rows) = state.db.list_pending_pairings(None)
        && pending_rows
            .iter()
            .any(|r| r.code.eq_ignore_ascii_case(body.code.trim()) && !r.platform.eq_ignore_ascii_case(req_plat))
    {
        return Json(json!({ "ok": false, "error": "platform mismatch for pairing code" })).into_response();
    }
    Json(json!({ "ok": false, "error": "invalid or expired code" })).into_response()
}

/// POST /api/pairing/revoke — Nutzer in File-Store + SQLite entziehen.
async fn pairing_revoke_handler(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    Json(body): Json<RevokeBody>,
) -> Json<Value> {
    let file_revoked = store().revoke(&body.platform, &body.user_id);
    let db_revoked = state
        .db
        .revoke_platform_pairing(&body.platform, &body.user_id)
        .unwrap_or(false);
    let revoked = file_revoked || db_revoked;
    if revoked {
        let _ = state.event_bus.send(
            json!({
                "type": "platform_pairing_revoked",
                "platform": body.platform,
                "user_id": body.user_id,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
    }
    Json(json!({ "ok": true, "revoked": revoked }))
}

/// Alle WP-4.4-Pairing-Routen (State wird nicht benötigt — Handler lesen den Store direkt).
pub fn routes() -> Router<crate::AppState> {
    Router::<crate::AppState>::new()
        .route("/api/pairing/pending", get(pairing_pending_handler))
        .route("/api/pairing/approved", get(pairing_approved_handler))
        .route("/api/pairing/approve", post(pairing_approve_handler))
        .route("/api/pairing/revoke", post(pairing_revoke_handler))
}

// ─────────────── Tests ───────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_store(tag: &str) -> (PairingStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!("pairing-test-{tag}-{}", uuid::Uuid::new_v4()));
        let store = PairingStore::new(dir.clone());
        (store, dir)
    }

    fn cleanup(dir: &Path) {
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn code_lifecycle_generate_approve() {
        let (store, dir) = tmp_store("lifecycle");
        // Code-Format: 8 Zeichen aus dem Alphabet.
        let code = store.generate_code("telegram", "12345", "Alice").unwrap();
        assert_eq!(code.len(), CODE_LENGTH);
        assert!(code.chars().all(|c| ALPHABET.contains(&(c as u8))));

        // Pending gelistet (ohne Hash).
        let pending = store.list_pending(Some("telegram"));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["user_id"], "12345");
        assert!(!serde_json::to_string(&pending[0]).unwrap().contains("code_hash"));

        // Noch nicht freigegeben.
        assert!(!store.is_approved("telegram", "12345"));

        // Falscher Code → None.
        let wrong = if code == "AAAAAAAA" { "BBBBBBBB" } else { "AAAAAAAA" };
        assert!(store.approve_code("telegram", wrong).is_none());

        // Richtiger Code → Approved + aus Pending entfernt.
        let user = store.approve_code("telegram", &code).unwrap();
        assert_eq!(user["user_id"], "12345");
        assert_eq!(user["user_name"], "Alice");
        assert!(store.is_approved("telegram", "12345"));
        assert!(store.list_pending(Some("telegram")).is_empty());

        // Approved gelistet.
        let approved = store.list_approved(Some("telegram"));
        assert_eq!(approved.len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn max_pending_per_platform() {
        let (store, dir) = tmp_store("maxpending");
        for i in 0..MAX_PENDING_PER_PLATFORM {
            assert!(store.generate_code("discord", &format!("u{i}"), "").is_some());
        }
        // Viertes über dem Limit → None.
        assert!(store.generate_code("discord", "overflow", "").is_none());
        cleanup(&dir);
    }

    #[test]
    fn expired_codes_are_cleaned() {
        let (store, dir) = tmp_store("expiry");
        // Pending-Datei mit abgelaufenem Eintrag direkt schreiben.
        let now = now_secs();
        store.save_pending(
            "slack",
            &json!({
                "salt": "somesalt",
                "entries": {
                    "u1": { "code_hash": "x", "user_name": "", "created_at": now - 7200.0, "expires_at": now - 3600.0 }
                }
            }),
        );
        assert!(store.list_pending(Some("slack")).is_empty(), "expired code listed");
        // Nach Cleanup darf wieder ein Code erzeugt werden (Limit frei).
        assert!(store.generate_code("slack", "u2", "").is_some());
        cleanup(&dir);
    }

    #[test]
    fn revoke_removes_approved() {
        let (store, dir) = tmp_store("revoke");
        store.approve_code("telegram", &store.generate_code("telegram", "999", "Bob").unwrap()).unwrap();
        assert!(store.is_approved("telegram", "999"));
        assert!(store.revoke("telegram", "999"));
        assert!(!store.is_approved("telegram", "999"));
        // Zweiter Revoke → False.
        assert!(!store.revoke("telegram", "999"));
        cleanup(&dir);
    }

    #[test]
    fn platform_filtering_and_multi_platform() {
        let (store, dir) = tmp_store("multi");
        store.generate_code("telegram", "t1", "").unwrap();
        store.generate_code("discord", "d1", "").unwrap();
        assert_eq!(store.list_pending(None).len(), 2);
        assert_eq!(store.list_pending(Some("telegram")).len(), 1);
        assert_eq!(store.clear_pending(Some("discord")), 1);
        assert_eq!(store.list_pending(None).len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn codes_are_hashed_on_disk() {
        let (store, dir) = tmp_store("hashed");
        let code = store.generate_code("telegram", "h1", "").unwrap();
        // Roher Code darf nicht in der Pending-Datei vorkommen.
        let raw = std::fs::read_to_string(store.dir().join("pending").join("telegram.json")).unwrap();
        assert!(!raw.contains(&code), "plaintext code found on disk");
        assert!(raw.contains("code_hash"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn pairing_approve_handler_preserves_pending_code_on_platform_mismatch() {
        let _guard = crate::test_env::ENV_LOCK.lock().await;
        let (file_store, dir) = tmp_store("mismatch");
        let code_file = file_store.generate_code("telegram", "u_file", "Alice").unwrap();
        assert!(file_store.approve_code("discord", &code_file).is_none());
        assert_eq!(file_store.list_pending(Some("telegram")).len(), 1);
        assert!(file_store.approve_code("telegram", &code_file).is_some());
        cleanup(&dir);

        let home = tempfile::tempdir().unwrap();
        struct RestoreHome(Option<std::ffi::OsString>);
        impl Drop for RestoreHome {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_HOME", v) },
                    None => unsafe { std::env::remove_var("RUSTY_HERMES_HOME") },
                }
            }
        }
        let _restore = RestoreHome(std::env::var_os("RUSTY_HERMES_HOME"));
        unsafe { std::env::set_var("RUSTY_HERMES_HOME", home.path()) };

        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let rec = db
            .get_or_create_pairing_code("telegram", "u_sql", "chat_sql", Some("Bob"))
            .unwrap();
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let app_state = crate::AppState::new(agent, std::sync::Arc::clone(&db), remote, 8808);

        let bad_http = pairing_approve_handler(
            axum::extract::State(app_state.clone()),
            axum::http::Extensions::new(),
            Json(ApproveBody {
                platform: "discord".to_string(),
                code: rec.code.clone(),
            }),
        )
        .await;
        assert_eq!(bad_http.status(), StatusCode::OK);
        let bad_bytes = axum::body::to_bytes(bad_http.into_body(), 16 * 1024).await.unwrap();
        let bad_resp: Value = serde_json::from_slice(&bad_bytes).unwrap();
        assert_eq!(bad_resp["ok"], false, "{bad_resp}");
        assert!(
            bad_resp["error"]
                .as_str()
                .is_some_and(|e| e.contains("mismatch")),
            "{bad_resp}"
        );
        // Pending code must NOT have been consumed or marked approved by mismatching attempt.
        let pending = db.list_pending_pairings(Some("telegram")).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].code, rec.code);

        let ok_http = pairing_approve_handler(
            axum::extract::State(app_state),
            axum::http::Extensions::new(),
            Json(ApproveBody {
                platform: "telegram".to_string(),
                code: rec.code.clone(),
            }),
        )
        .await;
        assert_eq!(ok_http.status(), StatusCode::OK);
        let ok_bytes = axum::body::to_bytes(ok_http.into_body(), 16 * 1024).await.unwrap();
        let ok_resp: Value = serde_json::from_slice(&ok_bytes).unwrap();
        assert_eq!(ok_resp["ok"], true, "{ok_resp}");
        assert!(db.is_platform_user_paired("telegram", "u_sql").unwrap());
    }

    #[tokio::test]
    async fn pairing_approve_rate_limits_after_repeated_failures() {
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let app_state = crate::AppState::new(agent, db, remote, 8808);
        let make_ext = || {
            let mut ext = axum::http::Extensions::new();
            ext.insert(ConnectInfo(std::net::SocketAddr::from(([198, 51, 100, 42], 54321))));
            ext
        };

        for _ in 0..10 {
            let resp = pairing_approve_handler(
                axum::extract::State(app_state.clone()),
                make_ext(),
                Json(ApproveBody {
                    platform: "telegram".to_string(),
                    code: "ZZZZ9999".to_string(),
                }),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        let limited = pairing_approve_handler(
            axum::extract::State(app_state),
            make_ext(),
            Json(ApproveBody {
                platform: "telegram".to_string(),
                code: "ZZZZ9999".to_string(),
            }),
        )
        .await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().get("retry-after").is_some());
    }
}
