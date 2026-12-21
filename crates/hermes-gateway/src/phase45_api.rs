//! Phase 4/5 API-Erweiterungen:
//! - Profiles (pro-Profile-Isolation via separate DBs + Registry)
//! - OpenAI-kompatible /v1-API (chat/completions mit Idempotency, models)
//! - Session-Extras: FTS-Suche, Branching, Message-Löschung, Import
//! - Maintenance: FTS-Reindex, Integritätsstatus

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use hermes_state::StateDb;

// ─────────────────────────── Phase 4.1: Profiles ───────────────────────────

fn registry_path() -> std::path::PathBuf {
    let root = StateDb::profiles_root();
    match root.parent().map(|p| p.to_path_buf()) {
        Some(parent) => parent.join("profiles.json"),
        None => root.join("profiles.json"),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ProfileEntry {
    name: String,
    #[serde(default)]
    created_at: f64,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct ProfileRegistry {
    #[serde(default = "default_active")]
    active: String,
    #[serde(default)]
    profiles: Vec<ProfileEntry>,
}

fn default_active() -> String {
    "default".to_string()
}

/// Stufe 3: Alle bekannten Profilnamen inkl. "default", deren Profil-DB existiert.
pub fn list_existing_profile_names() -> Vec<String> {
    let mut out = vec!["default".to_string()];
    for p in load_registry().profiles {
        if StateDb::profile_db_path(&p.name).exists() && !out.contains(&p.name) {
            out.push(p.name);
        }
    }
    out
}

fn load_registry() -> ProfileRegistry {
    std::fs::read_to_string(registry_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_registry(reg: &ProfileRegistry) -> Result<(), String> {
    let path = registry_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    serde_json::to_string_pretty(reg)
        .map_err(|e| e.to_string())
        .and_then(|s| std::fs::write(&path, s).map_err(|e| e.to_string()))
}

fn profile_dir(name: &str) -> Option<std::path::PathBuf> {
    StateDb::profile_db_path(name)
        .parent()
        .map(|p| p.to_path_buf())
}

/// Globale Persona-/Agent-Datei (`RUSTY_HERMES_HOME` → `LOCALAPPDATA/rusty-hermes` → `HOME/.hermes`).
fn resolve_global_memory_file(fname: &str) -> Option<std::path::PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(rh) = std::env::var("RUSTY_HERMES_HOME")
        && !rh.trim().is_empty()
    {
        candidates.push(std::path::PathBuf::from(rh.trim()).join(fname));
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA")
        && !local_app.trim().is_empty()
    {
        candidates.push(
            std::path::PathBuf::from(local_app.trim())
                .join("rusty-hermes")
                .join(fname),
        );
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
        && !home.trim().is_empty()
    {
        candidates.push(
            std::path::PathBuf::from(home.trim())
                .join(".hermes")
                .join(fname),
        );
    }
    candidates.into_iter().find(|c| c.is_file())
}

/// Aktuell aufgelöste Persona-/Kontextdatei (Globale User-Daten → Exe-Verz.) — zum Kopieren in neue Profile.
fn resolve_current_memory_file(fname: &str) -> Option<std::path::PathBuf> {
    if let Some(p) = resolve_global_memory_file(fname) {
        return Some(p);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(p) = exe.parent()
    {
        let cand = p.join(fname);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[derive(Deserialize)]
pub struct ProfileNameReq {
    name: String,
}

#[derive(Deserialize)]
pub struct ProfileRenameReq {
    name: String,
    new_name: String,
}

/// GET /api/profiles — Profil-Liste (default + Registry) mit DB-Pfaden und Active-Flag.
pub async fn profiles_list_handler(State(state): State<AppState>) -> Json<Value> {
    let reg = load_registry();
    let active = state.db.current().profile_name();

    let mut list: Vec<Value> = vec![json!({
        "name": "default",
        "is_default": true,
        "active": active.eq_ignore_ascii_case("default"),
        "db_path": StateDb::default_db_path().to_string_lossy(),
        "exists": StateDb::default_db_path().exists(),
        "has_soul": resolve_global_memory_file("SOUL.md").is_some(),
        "has_agents": resolve_global_memory_file("AGENTS.md").is_some(),
        "has_user": resolve_global_memory_file("USER.md").is_some(),
        "has_memory": resolve_global_memory_file("MEMORY.md").is_some(),
    })];

    for entry in &reg.profiles {
        let db_path = StateDb::profile_db_path(&entry.name);
        let dir = profile_dir(&entry.name);
        let has_file = |fname: &str| dir.as_ref().is_some_and(|d| d.join(fname).is_file());
        list.push(json!({
            "name": entry.name,
            "is_default": false,
            "active": active == entry.name,
            "db_path": db_path.to_string_lossy(),
            "exists": db_path.exists(),
            "has_soul": has_file("SOUL.md"),
            "has_agents": has_file("AGENTS.md"),
            "has_user": has_file("USER.md"),
            "has_memory": has_file("MEMORY.md"),
            "created_at": entry.created_at,
        }));
    }

    Json(json!({ "ok": true, "active": active, "profiles": list }))
}

/// Legt ein Profil an (Verzeichnis + isolierte DB + Registry-Eintrag) und hängt die aktuelle
/// Persona (SOUL.md / MEMORY.md / USER.md / AGENTS.md) als Kopie an. Liefert die angehängten Dateinamen zurück.
fn ensure_profile(name: &str) -> Result<Vec<String>, String> {
    let db_path = StateDb::profile_db_path(name);
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Verzeichnis konnte nicht angelegt werden: {}", e))?;
    }
    StateDb::open(&db_path)
        .map_err(|e| format!("Profile-DB konnte nicht initialisiert werden: {}", e))?;
    let mut soul_attached = Vec::new();
    if let Some(dir) = profile_dir(name) {
        for fname in ["SOUL.md", "MEMORY.md", "USER.md", "AGENTS.md"] {
            if let Some(src) = resolve_current_memory_file(fname)
                && std::fs::copy(&src, dir.join(fname)).is_ok()
            {
                soul_attached.push(fname.to_string());
            }
        }
    }
    let mut reg2 = load_registry();
    reg2.profiles.push(ProfileEntry {
        name: name.to_string(),
        created_at: chrono::Utc::now().timestamp_millis() as f64 / 1000.0,
    });
    save_registry(&reg2)?;
    Ok(soul_attached)
}

/// POST /api/profiles {name} — neues Profil anlegen (isolierte DB).
pub async fn profiles_create_handler(Json(req): Json<ProfileNameReq>) -> Json<Value> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Json(
            json!({ "ok": false, "error": "Profil-Name darf nicht leer sein (max. 64 Zeichen)." }),
        );
    }
    if name.eq_ignore_ascii_case("default") {
        return Json(
            json!({ "ok": false, "error": "\"default\" ist der reservierte Standard-Profilname." }),
        );
    }
    let reg = load_registry();
    if reg
        .profiles
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case(&name))
    {
        return Json(
            json!({ "ok": false, "error": format!("Profil existiert bereits: {}", name) }),
        );
    }
    match ensure_profile(&name) {
        Ok(soul_attached) => {
            Json(json!({ "ok": true, "name": name, "soul_attached": soul_attached }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

/// POST /api/profiles/rename {name,new_name} — Profil umbenennen (Verzeichnis + Registry).
pub async fn profiles_rename_handler(
    State(state): State<AppState>,
    Json(req): Json<ProfileRenameReq>,
) -> Json<Value> {
    let name = req.name.trim().to_string();
    let current_active = state.db.current().profile_name();
    if name.eq_ignore_ascii_case(&current_active) {
        return Json(
            json!({ "ok": false, "error": "Aktives Profil kann nicht umbenannt werden — bitte zuerst wechseln." }),
        );
    }
    let new_name = req.new_name.trim().to_string();
    if new_name.is_empty() || new_name.len() > 64 || new_name.eq_ignore_ascii_case("default") {
        return Json(
            json!({ "ok": false, "error": "Ungültiger neuer Profil-Name (nicht leer, max. 64 Zeichen, nicht \"default\")." }),
        );
    }
    if name.eq_ignore_ascii_case(&new_name) {
        return Json(json!({ "ok": false, "error": "Neuer Name ist identisch mit dem alten." }));
    }
    let reg = load_registry();
    if !reg.profiles.iter().any(|p| p.name == name) {
        return Json(json!({ "ok": false, "error": format!("Profil nicht gefunden: {}", name) }));
    }
    if reg
        .profiles
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case(&new_name))
    {
        return Json(
            json!({ "ok": false, "error": format!("Ziel-Profil existiert bereits: {}", new_name) }),
        );
    }
    let old_dir = match profile_dir(&name) {
        Some(d) => d,
        None => {
            return Json(
                json!({ "ok": false, "error": "Profil-Verzeichnis konnte nicht ermittelt werden." }),
            );
        }
    };
    let new_dir = match StateDb::profile_db_path(&new_name)
        .parent()
        .map(|p| p.to_path_buf())
    {
        Some(d) => d,
        None => {
            return Json(
                json!({ "ok": false, "error": "Ziel-Verzeichnis konnte nicht ermittelt werden." }),
            );
        }
    };
    if new_dir.exists() {
        return Json(
            json!({ "ok": false, "error": format!("Ziel-Verzeichnis existiert bereits: {}", new_dir.display()) }),
        );
    }
    if let Err(e) = std::fs::rename(&old_dir, &new_dir) {
        return Json(json!({ "ok": false, "error": format!("Umbenennen fehlgeschlagen: {}", e) }));
    }
    let mut reg2 = load_registry();
    for p in reg2.profiles.iter_mut() {
        if p.name == name {
            p.name = new_name.clone();
        }
    }
    match save_registry(&reg2) {
        Ok(()) => Json(json!({ "ok": true, "name": new_name })),
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

/// POST /api/profiles/delete {name} — Profil löschen (Verzeichnis + Registry).
pub async fn profiles_delete_handler(
    State(state): State<AppState>,
    Json(req): Json<ProfileNameReq>,
) -> Json<Value> {
    let name = req.name.trim().to_string();
    if name.eq_ignore_ascii_case("default") {
        return Json(
            json!({ "ok": false, "error": "Das Standard-Profil kann nicht gelöscht werden." }),
        );
    }
    let reg = load_registry();
    let active = state.db.current().profile_name();
    if name.eq_ignore_ascii_case(&active) || name.eq_ignore_ascii_case(&reg.active) {
        return Json(
            json!({ "ok": false, "error": "Aktives Profil kann nicht gelöscht werden — bitte zuerst wechseln." }),
        );
    }
    if !reg.profiles.iter().any(|p| p.name == name) {
        return Json(json!({ "ok": false, "error": format!("Profil nicht gefunden: {}", name) }));
    }
    if let Some(dir) = profile_dir(&name)
        && dir.exists()
        && let Err(e) = std::fs::remove_dir_all(&dir)
    {
        return Json(
            json!({ "ok": false, "error": format!("Profil-Verzeichnis konnte nicht gelöscht werden: {}", e) }),
        );
    }
    let _ = hermes_tools::GuardrailConfig::remove_profile_attachment_dir(&name);
    let _ = hermes_tools::GuardrailConfig::remove_profile_sandbox_dir(&name);
    let mut reg2 = load_registry();
    reg2.profiles.retain(|p| p.name != name);
    match save_registry(&reg2) {
        Ok(()) => Json(json!({ "ok": true, "deleted": name })),
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

/// POST /api/profiles/switch {name} — aktives Profil wechseln.
/// Der Prozess re-execs sich selbst mit RUSTY_HERMES_PROFILE=<name> (gleiche Argumente),
/// damit die neue Instanz die isolierte Profile-DB auf demselben Port öffnet.
pub async fn profiles_switch_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ProfileNameReq>,
) -> Json<Value> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Json(json!({ "ok": false, "error": "Ungültiger Profil-Name." }));
    }
    let mut created_now = Vec::new();
    if !name.eq_ignore_ascii_case("default") {
        let reg = load_registry();
        let known = reg.profiles.iter().any(|p| p.name == name);
        let db_exists = StateDb::profile_db_path(&name).exists();
        if !known || !db_exists {
            // Auto-Anlage (wie POST /api/profiles): unbekanntes Profil wird inkl. Persona-Kopie
            // erstellt, damit der Switch sofort wirksam ist — statt mit "Profil nicht verfügbar" abzubrechen.
            match ensure_profile(&name) {
                Ok(attached) => created_now = attached,
                Err(e) => return Json(json!({ "ok": false, "error": e })),
            }
        }
    }
    let mut reg = load_registry();
    reg.active = name.clone();
    if let Err(e) = save_registry(&reg) {
        return Json(json!({ "ok": false, "error": e }));
    }
    // WP-4.5 / Desktop: Default = Hot-Swap der aktiven Profil-DB ohne Neustart
    // (nur explizites multiplex_profiles="false" erzwingt Re-Exec).
    let client_scoped = headers
        .get("x-hermes-profile")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty());
    let multiplex = state
        .db
        .get_config("multiplex_profiles")
        .ok()
        .flatten()
        .as_deref()
        != Some("false");
    if client_scoped {
        let canonical_name = crate::profile_pool::ProfileRuntimePool::canonical_name(&name);
        match state.profile_pool.get_or_open(&canonical_name) {
            Ok(_) => {
                let _ = state.event_bus.send(
                    json!({
                        "type": "profile_switched",
                        "profile": canonical_name,
                        "scope": "client",
                        "timestamp": chrono::Utc::now().to_rfc3339(),
                    })
                    .to_string(),
                );
                return Json(
                    json!({ "ok": true, "switching_to": canonical_name, "restart": false, "mode": "multiplex",
                            "created": !created_now.is_empty(), "soul_attached": created_now }),
                );
            }
            Err(e) => {
                return Json(json!({ "ok": false, "error": format!("Profil-DB konnte nicht geöffnet werden: {}", e) }));
            }
        }
    }
    if multiplex {
        let (canonical_name, db_path) = if name.eq_ignore_ascii_case("default") {
            ("default".to_string(), StateDb::default_db_path())
        } else {
            (name.clone(), StateDb::profile_db_path(&name))
        };
        match StateDb::open_for_profile(&canonical_name, &db_path) {
            Ok(new_db) => {
                let new_arc = std::sync::Arc::new(new_db);
                state.db.swap(new_arc.clone());
                state.agent.db.swap(new_arc);
                let _ = state.profile_pool.get_or_open(&canonical_name);
                let _ = state.event_bus.send(
                    json!({
                        "type": "profile_switched",
                        "profile": canonical_name,
                        "timestamp": chrono::Utc::now().to_rfc3339(),
                    })
                    .to_string(),
                );
                return Json(
                    json!({ "ok": true, "switching_to": canonical_name, "restart": false, "mode": "hot",
                            "created": !created_now.is_empty(), "soul_attached": created_now }),
                );
            }
            Err(e) => {
                return Json(json!({ "ok": false, "error": format!("Profil-DB konnte nicht geöffnet werden: {}", e) }));
            }
        }
    }
    // Re-Exec: gleiche Exe + Argumente, Profil via Env. Das bestehende UI-Fenster bleibt offen
    // (RUSTY_HERMES_NO_BROWSER=1), die alte Instanz beendet sich kurz nach der Antwort.
    match std::env::current_exe() {
        Ok(exe) => {
            let mut cmd = std::process::Command::new(&exe);
            for arg in std::env::args().skip(1) {
                cmd.arg(arg);
            }
            cmd.env("RUSTY_HERMES_PROFILE", &name);
            cmd.env("RUSTY_HERMES_NO_BROWSER", "1");
            if let Err(e) = hermes_tools::sandbox::spawn_detached_child(&mut cmd) {
                return Json(
                    json!({ "ok": false, "error": format!("Neustart fehlgeschlagen: {}", e) }),
                );
            }
        }
        Err(e) => {
            return Json(
                json!({ "ok": false, "error": format!("current_exe nicht verfügbar: {}", e) }),
            );
        }
    }
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        std::process::exit(0);
    });
    Json(
        json!({ "ok": true, "switching_to": name, "restart": true, "created": !created_now.is_empty(), "soul_attached": created_now }),
    )
}

// ─────────────── Phase 5: OpenAI-kompatible API (/v1) ──────────────────────

/// Grobe Token-Schätzung (≈4 Zeichen/Token) — für das usage-Feld der /v1-Antworten.
fn est_tokens(s: &str) -> u32 {
    (s.chars().count() as f64 / 4.0).ceil() as u32
}

fn openai_error(status: StatusCode, etype: &str, msg: &str) -> Response {
    let body =
        json!({ "error": { "message": msg, "type": etype, "code": status.as_u16().to_string() } });
    (status, Json(body)).into_response()
}

fn extract_openai_user_content(content: Option<&Value>) -> (String, Vec<hermes_types::Attachment>) {
    let Some(val) = content else {
        return (String::new(), Vec::new());
    };
    if let Some(s) = val.as_str() {
        return (s.to_string(), Vec::new());
    }
    let Some(parts) = val.as_array() else {
        return (String::new(), Vec::new());
    };
    let mut texts: Vec<String> = Vec::new();
    let mut attachments: Vec<hermes_types::Attachment> = Vec::new();
    for p in parts {
        match p.get("type").and_then(|t| t.as_str()) {
            Some("text") => {
                if let Some(t) = p.get("text").and_then(|v| v.as_str())
                    && !t.is_empty()
                {
                    texts.push(t.to_string());
                }
            }
            Some("image_url") => {
                if let Some(url) = p
                    .get("image_url")
                    .and_then(|u| u.get("url"))
                    .and_then(|v| v.as_str())
                    .or_else(|| p.get("image_url").and_then(|v| v.as_str()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    attachments.push(hermes_types::Attachment {
                        name: None,
                        mime: None,
                        data_url: url.to_string(),
                        ..Default::default()
                    });
                }
            }
            _ => {}
        }
    }
    (texts.join("\n"), attachments)
}

/// POST /v1/chat/completions — OpenAI-kompatibler Endpoint.
/// - `messages`: Array; der Prompt ist die letzte User-Message.
/// - `hermes_session_id` (Extension): Session-Kontinuität über Requests hinweg.
/// - `idempotency_key` (Body) oder Header `Idempotency-Key`: Replay gespeicherter Antwort.
/// - `stream: true`: SSE-Chunks (Lean-Port: Batch-Turn als Chunk-Sequenz, kein Token-Streaming).
pub async fn openai_chat_completions_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    // 1. Prompt extrahieren (letzte User-Message)
    let messages = match req.get("messages").and_then(|m| m.as_array()) {
        Some(m) if !m.is_empty() => m.clone(),
        _ => {
            return openai_error(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Feld 'messages' ist erforderlich (nicht-leeres Array).",
            );
        }
    };
    let last_user_content = messages
        .iter()
        .rev()
        .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
        .and_then(|m| m.get("content"));
    let (prompt, attachments) = extract_openai_user_content(last_user_content);
    if prompt.trim().is_empty() && attachments.is_empty() {
        return openai_error(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "Keine User-Message mit Content in 'messages' gefunden.",
        );
    }

    let model = req
        .get("model")
        .and_then(|m| m.as_str())
        .map(str::to_string);
    let stream = req.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    let session_id = req
        .get("hermes_session_id")
        .and_then(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("v1-{}", uuid::Uuid::new_v4()));

    // 2. Idempotency (Header oder Body-Feld)
    let idem_key = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            req.get("idempotency_key")
                .and_then(|s| s.as_str())
                .map(str::to_string)
        });

    if let Some(key) = &idem_key {
        match state.db.get_idempotent_response(key) {
            Ok(Some(stored)) => {
                let mut resp = Response::new(axum::body::Body::from(stored));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static("application/json"),
                );
                resp.headers_mut().insert(
                    "X-Idempotent-Replayed",
                    header::HeaderValue::from_static("true"),
                );
                return resp.into_response();
            }
            Ok(None) => {}
            Err(e) => {
                return openai_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "api_error",
                    &format!("Idempotency-Lookup fehlgeschlagen: {}", e),
                );
            }
        }
    }

    // 3. Turn ausführen (Session anlegen falls nicht existent)
    let _ = state.db.create_session(&session_id, "openai-api", None);
    let created = chrono::Utc::now().timestamp();
    let model_name = match model {
        Some(m) => m,
        None => state
            .db
            .get_config("model")
            .ok()
            .flatten()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| "hermes".to_string()),
    };

    if stream {
        use axum::body::Bytes;
        let id = format!("chatcmpl-{}", session_id);
        let mut rx_bus = state.event_bus.subscribe();
        let (done_tx, mut done_rx) =
            tokio::sync::oneshot::channel::<Result<hermes_agent::TurnOutput, String>>();
        {
            let state_bg = state.clone();
            let sid = session_id.clone();
            let prompt_bg = prompt.clone();
            let atts_bg = attachments.clone();
            let scoped_db = hermes_state::current_scoped_profile_db();
            tokio::spawn(async move {
                let work = async move {
                    let res = state_bg
                        .active_agent()
                        .run_turn_with_attachments(&sid, &prompt_bg, &atts_bg)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = done_tx.send(res);
                };
                if let Some(db) = scoped_db {
                    hermes_state::scope_profile_db(db, work).await;
                } else {
                    work.await;
                }
            });
        }

        let (frame_tx, frame_rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let sid_pump = session_id.clone();
        let model_pump = model_name.clone();
        let id_pump = id.clone();
        tokio::spawn(async move {
            let mk_chunk = |delta: Value, finish: Option<&str>| -> Bytes {
                let payload = json!({
                    "id": id_pump,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model_pump,
                    "choices": [{
                        "index": 0,
                        "delta": delta,
                        "finish_reason": finish
                    }]
                });
                Bytes::from(format!("data: {}\n\n", payload))
            };
            let _ = frame_tx.send(mk_chunk(json!({ "role": "assistant", "content": "" }), None));
            let mut emitted_content = false;
            let mut finish_reason = "stop";
            loop {
                tokio::select! {
                    biased;
                    _ = frame_tx.closed() => {
                        let _ = hermes_agent::request_abort(&sid_pump);
                        return;
                    }
                    msg = rx_bus.recv() => {
                        match msg {
                            Ok(raw) => {
                                if let Ok(ev) = serde_json::from_str::<Value>(&raw)
                                    && ev.get("session_id").and_then(|s| s.as_str()) == Some(sid_pump.as_str())
                                {
                                    match ev.get("type").and_then(|t| t.as_str()) {
                                        Some("assistant_delta") => {
                                            if let Some(d) = ev.get("delta").and_then(|v| v.as_str())
                                                && !d.is_empty()
                                            {
                                                emitted_content = true;
                                                if frame_tx.send(mk_chunk(json!({ "content": d }), None)).is_err() {
                                                    let _ = hermes_agent::request_abort(&sid_pump);
                                                    return;
                                                }
                                            }
                                        }
                                        Some("reasoning_delta") => {
                                            if let Some(d) = ev.get("delta").and_then(|v| v.as_str())
                                                && !d.is_empty()
                                                && frame_tx.send(mk_chunk(json!({ "reasoning_content": d }), None)).is_err()
                                            {
                                                let _ = hermes_agent::request_abort(&sid_pump);
                                                return;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(_) => break,
                        }
                    }
                    done = &mut done_rx => {
                        while let Ok(raw) = rx_bus.try_recv() {
                            if let Ok(ev) = serde_json::from_str::<Value>(&raw)
                                && ev.get("session_id").and_then(|s| s.as_str()) == Some(sid_pump.as_str())
                                && ev.get("type").and_then(|t| t.as_str()) == Some("assistant_delta")
                                && let Some(d) = ev.get("delta").and_then(|v| v.as_str())
                                && !d.is_empty()
                            {
                                emitted_content = true;
                                let _ = frame_tx.send(mk_chunk(json!({ "content": d }), None));
                            }
                        }
                        match done {
                            Ok(Ok(turn)) => {
                                if !emitted_content && !turn.response.is_empty() {
                                    let _ = frame_tx.send(mk_chunk(json!({ "content": turn.response }), None));
                                }
                            }
                            Ok(Err(err_msg)) => {
                                finish_reason = "error";
                                let err_payload = json!({
                                    "error": {
                                        "message": err_msg,
                                        "type": "api_error",
                                        "code": "500"
                                    }
                                });
                                let _ = frame_tx.send(Bytes::from(format!("data: {}\n\n", err_payload)));
                            }
                            Err(_) => {
                                finish_reason = "error";
                            }
                        }
                        break;
                    }
                }
            }
            let _ = frame_tx.send(mk_chunk(json!({}), Some(finish_reason)));
            let _ = frame_tx.send(Bytes::from_static(b"data: [DONE]\n\n"));
        });

        let body_stream = futures_util::stream::unfold(frame_rx, |mut rx| async move {
            rx.recv()
                .await
                .map(|bytes| (Ok::<_, std::convert::Infallible>(bytes), rx))
        });
        let mut resp = Response::new(axum::body::Body::from_stream(body_stream));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-cache"),
        );
        if let Ok(hv) = header::HeaderValue::from_str(&session_id) {
            resp.headers_mut().insert("X-Hermes-Session-Id", hv);
        }
        return resp;
    }

    let turn = match state
        .active_agent()
        .run_turn_with_attachments(&session_id, &prompt, &attachments)
        .await
    {
        Ok(t) => t,
        Err(e) => {
            return openai_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "api_error",
                &format!("Agent-Turn fehlgeschlagen: {}", e),
            );
        }
    };

    // 4. OpenAI-Antwort bauen
    let content = turn.response.clone();
    let completion_tokens = est_tokens(&content);
    let prompt_tokens = est_tokens(&prompt);

    let resp_body = json!({
        "id": format!("chatcmpl-{}", session_id),
        "object": "chat.completion",
        "created": created,
        "model": model_name,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens
        }
    });

    if let Some(key) = &idem_key {
        let _ = state
            .db
            .store_idempotent_response(key, Some(&session_id), &resp_body.to_string());
    }

    let mut resp = Json(resp_body).into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert("X-Hermes-Session-Id", hv);
    }
    resp
}

/// GET /v1/models — konfigurierte Modelle als OpenAI-Liste.
pub async fn openai_models_handler(State(state): State<AppState>) -> Json<Value> {
    let mut models: Vec<String> = vec![];
    if let Ok(Some(m)) = state.db.get_config("model")
        && !m.trim().is_empty()
    {
        models.push(m);
    }
    if let Ok(Some(f)) = state.db.get_config("fallback_model")
        && !f.trim().is_empty()
        && !models.contains(&f)
    {
        models.push(f);
    }
    if models.is_empty() {
        models.push("hermes".to_string());
    }
    Json(json!({
        "object": "list",
        "data": models.iter().map(|m| json!({
            "id": m, "object": "model", "created": 0, "owned_by": "rusty-hermes"
        })).collect::<Vec<_>>()
    }))
}

// ─────────────── Phase 4: Session-Extras & Maintenance ─────────────────────

#[derive(Deserialize)]
pub struct SearchQuery {
    q: String,
    #[serde(default)]
    limit: Option<i64>,
}

/// GET /api/sessions/search?q=&limit= — Hybrid-Suche (FTS5 + optionale Vektor-Embeddings via RRF).
pub async fn sessions_search_handler(
    State(state): State<AppState>,
    Query(q): Query<SearchQuery>,
) -> Json<Value> {
    let query_text = q.q.trim();
    if query_text.is_empty() {
        return Json(json!({ "ok": false, "error": "Suchbegriff darf nicht leer sein." }));
    }
    let limit = q.limit.unwrap_or(20).clamp(1, 200);
    let configs = state.db.get_all_configs().unwrap_or_default();
    let embed_model = configs
        .get("memory.embedding_model")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(String::from);

    let mut query_vec: Option<Vec<f32>> = None;
    let mut mode = "fts5";
    if let Some(model) = embed_model {
        let base_url = configs
            .get("memory.embedding_base_url")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                configs
                    .get("LMSTUDIO_BASE_URL")
                    .or_else(|| configs.get("OLLAMA_BASE_URL"))
                    .or_else(|| configs.get("custom.endpoint.url"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "http://127.0.0.1:1234/v1".to_string());
        let api_key = configs
            .get("OPENAI_API_KEY")
            .or_else(|| configs.get("CUSTOM_API_KEY"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client = hermes_providers::InferenceProvider::new_with_timeout(base_url, api_key, 8);
        if let Ok(vec) = client.embed_text(&model, query_text).await
            && !vec.is_empty()
        {
            query_vec = Some(vec);
            mode = "hybrid";
        }
    }

    let result = if let Some(ref vec) = query_vec {
        state
            .db
            .hybrid_search_messages(query_text, Some(vec.as_slice()), limit as usize)
    } else {
        state.db.search_messages_with_roles(query_text, None, limit)
    };
    match result {
        Ok(hits) => Json(json!({
            "ok": true,
            "mode": mode,
            "results": hits.iter().map(|h| json!({
                "message_id": h.id,
                "session_id": h.session_id,
                "role": h.role,
                "tool_name": h.tool_name,
                "timestamp": h.timestamp,
                "snippet": h.snippet,
            })).collect::<Vec<_>>()
        })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize)]
pub struct BranchReq {
    pub message_id: i64,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

/// POST /api/sessions/{id}/branch {message_id, title?, model?} — neue Session als Zweig bis zur Message.
pub async fn sessions_branch_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<BranchReq>,
) -> Json<Value> {
    let new_id = format!("{}-b{}", id, chrono::Utc::now().timestamp_millis());
    match state.db.fork_session_with_options(
        &id,
        &new_id,
        Some(req.message_id),
        req.title.as_deref(),
        req.model.as_deref(),
    ) {
        Ok((copied, title)) => {
            let _ = state.event_bus.send(
                json!({
                    "type": "sessions_changed",
                    "session_id": new_id,
                    "parent_session_id": id,
                })
                .to_string(),
            );
            Json(json!({
                "ok": true,
                "session_id": new_id,
                "parent_session_id": id,
                "title": title,
                "messages_copied": copied,
                "copied_messages": copied,
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// DELETE /api/sessions/{id}/messages/{mid} — Message deaktivieren (soft delete).
pub async fn session_delete_message_handler(
    State(state): State<AppState>,
    Path((id, mid)): Path<(String, i64)>,
) -> Json<Value> {
    match state.db.deactivate_messages(&id, &[mid]) {
        Ok(n) => Json(json!({ "ok": true, "deactivated": n })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize)]
pub struct ImportReq {
    path: String,
}

#[derive(Deserialize, Default)]
pub struct SessionExportQuery {
    pub format: Option<String>,
    pub include_tools: Option<bool>,
    pub include_reasoning: Option<bool>,
    pub redact: Option<bool>,
    pub message_id: Option<i64>,
}

/// Optionen für den gemeinsamen Session-Export (REST, JSON-RPC und Offline-CLI).
#[derive(Debug, Clone)]
pub struct SessionExportOptions {
    pub format: String,
    pub include_tools: bool,
    pub include_reasoning: bool,
    pub redact: bool,
}

impl Default for SessionExportOptions {
    fn default() -> Self {
        Self {
            format: "md".to_string(),
            include_tools: true,
            include_reasoning: false,
            redact: true,
        }
    }
}

/// v0.5.18 (Audit MEDIUM-2): Entfernt eingebettete `<think>...</think>`-, `<thought>...</thought>`-
/// und `<reasoning>...</reasoning>`-Blöcke (sowie verwaiste schließende `</think>`-Präfixe aus
/// Chat-Templates) aus dem Export-Text, wenn `include_reasoning == false` — schützt dabei
/// Markdown-Codeblöcke (```` ``` ```` / `~~~`) und Inline-Code-Spans (`` `<think>` ``) vollständig.
pub fn strip_inline_thinking_for_export(raw: &str) -> String {
    const PAIRS: [(&str, &str); 3] = [
        ("<think>", "</think>"),
        ("<thought>", "</thought>"),
        ("<reasoning>", "</reasoning>"),
    ];
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut at_line_start = true;
    let mut fence: Option<(u8, usize)> = None;
    let mut inline_ticks: usize = 0;

    fn starts_with_ignore_ascii_case(haystack: &[u8], pos: usize, needle: &str) -> bool {
        let nb = needle.as_bytes();
        haystack
            .get(pos..pos + nb.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(nb))
    }

    while i < len {
        // 1. Fenced-Codeblock-Tracking am Zeilenanfang (bis zu 3 führende Leerzeichen)
        if inline_ticks == 0 && at_line_start {
            let mut ws = i;
            let mut spaces = 0usize;
            while ws < len && bytes[ws] == b' ' && spaces < 3 {
                ws += 1;
                spaces += 1;
            }
            if ws < len && (bytes[ws] == b'`' || bytes[ws] == b'~') {
                let ch = bytes[ws];
                let mut cnt = 0usize;
                while ws + cnt < len && bytes[ws + cnt] == ch {
                    cnt += 1;
                }
                if cnt >= 3 {
                    let line_end = raw[i..]
                        .find('\n')
                        .map(|off| i + off + 1)
                        .unwrap_or(len);
                    match fence {
                        None => {
                            fence = Some((ch, cnt));
                            out.push_str(&raw[i..line_end]);
                            i = line_end;
                            at_line_start = true;
                            continue;
                        }
                        Some((fch, fcnt))
                            if fch == ch
                                && cnt >= fcnt
                                && raw[ws + cnt..line_end].trim().is_empty() =>
                        {
                            fence = None;
                            out.push_str(&raw[i..line_end]);
                            i = line_end;
                            at_line_start = true;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Innerhalb eines Fenced-Codeblocks: Zeile unverändert übernehmen
        if fence.is_some() {
            let line_end = raw[i..]
                .find('\n')
                .map(|off| i + off + 1)
                .unwrap_or(len);
            out.push_str(&raw[i..line_end]);
            i = line_end;
            at_line_start = true;
            continue;
        }

        // 2. Inline-Backtick-Spans schützen (`` `<think>` ``)
        if bytes[i] == b'`' {
            let mut cnt = 0usize;
            while i + cnt < len && bytes[i + cnt] == b'`' {
                cnt += 1;
            }
            if inline_ticks == 0 {
                inline_ticks = cnt;
            } else if cnt == inline_ticks {
                inline_ticks = 0;
            }
            out.push_str(&raw[i..i + cnt]);
            i += cnt;
            at_line_start = false;
            continue;
        }

        if inline_ticks == 0 && bytes[i] == b'<' {
            // 3a. Reguläre `<think>...</think>`-Blöcke
            let mut matched_open: Option<(&str, &str)> = None;
            for &pair in &PAIRS {
                if starts_with_ignore_ascii_case(bytes, i, pair.0) {
                    matched_open = Some(pair);
                    break;
                }
            }
            if let Some((open, close)) = matched_open {
                let mut scan = i + open.len();
                let mut found_end: Option<usize> = None;
                while scan + close.len() <= len {
                    if starts_with_ignore_ascii_case(bytes, scan, close) {
                        found_end = Some(scan + close.len());
                        break;
                    }
                    scan += 1;
                }
                if let Some(end) = found_end {
                    i = end;
                    at_line_start = i == 0 || bytes[i - 1] == b'\n';
                    continue;
                }
                // Nicht geschlossener `<think>`-Block außerhalb von Code: Rest abschneiden
                break;
            }

            // 3b. Verwaistes schließendes `</think>` (z. B. Chat-Template hat `<think>` implizit geöffnet)
            let mut matched_close_len: Option<usize> = None;
            for &(_, close) in &PAIRS {
                if starts_with_ignore_ascii_case(bytes, i, close) {
                    matched_close_len = Some(close.len());
                    break;
                }
            }
            if let Some(clen) = matched_close_len {
                out.clear();
                i += clen;
                at_line_start = true;
                continue;
            }
        }

        // Reguläres UTF-8-Zeichen übernehmen
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        at_line_start = ch == '\n';
        i += ch.len_utf8();
    }

    while out.contains("\n\n\n") {
        out = out.replace("\n\n\n", "\n\n");
    }
    out.trim().to_string()
}

/// Strenges HTML-Escaping für den selbsttragenden HTML5-Session-Export (Zero-XSS).
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn normalize_export_newlines(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\r', "\n")
}

fn is_exportable_compaction_summary(m: &hermes_types::Message) -> bool {
    if m.role != hermes_types::Role::System {
        return false;
    }
    let trimmed = m.content.as_deref().map(str::trim).unwrap_or("");
    trimmed.starts_with("[CONTEXT-COMPACTION]")
        || trimmed.starts_with("[MICRO-COMPACTION]")
        || trimmed.starts_with("[CONTEXT-CHECKPOINT")
}

fn condense_leading_path_for_slug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let bytes = trimmed.as_bytes();
    let is_win_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let is_posix_abs = trimmed.starts_with('/') && trimmed[1..].contains('/');
    if !is_win_drive && !is_posix_abs {
        return trimmed.to_string();
    }
    let (path_part, rest_part) = match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };
    let segs: Vec<&str> = path_part
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && !(s.len() == 2 && s.ends_with(':')))
        .collect();
    let tail = if segs.len() >= 2 {
        format!("{}-{}", segs[segs.len() - 2], segs[segs.len() - 1])
    } else if let Some(last) = segs.last() {
        (*last).to_string()
    } else {
        String::new()
    };
    if rest_part.is_empty() {
        tail
    } else if tail.is_empty() {
        rest_part.to_string()
    } else {
        format!("{tail} {rest_part}")
    }
}

fn sanitize_export_slug(raw: &str) -> String {
    let condensed = condense_leading_path_for_slug(raw);
    let mut s = String::with_capacity(condensed.len() + 8);
    for c in condensed.chars() {
        match c {
            'ä' => s.push_str("ae"),
            'ö' => s.push_str("oe"),
            'ü' => s.push_str("ue"),
            'ß' => s.push_str("ss"),
            'Ä' => s.push_str("Ae"),
            'Ö' => s.push_str("Oe"),
            'Ü' => s.push_str("Ue"),
            c if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') => s.push(c),
            c if c.is_whitespace() || matches!(c, '/' | '\\' | ':' | '.' | ',' | ';') => {
                s.push('-')
            }
            _ => s.push('_'),
        }
    }
    while s.contains("--") || s.contains("__") || s.contains("-_") || s.contains("_-") {
        s = s
            .replace("--", "-")
            .replace("__", "_")
            .replace("-_", "-")
            .replace("_-", "-");
    }
    let trimmed = s.trim_matches(|c| c == '-' || c == '_');
    if trimmed.is_empty() {
        "chat".to_string()
    } else {
        let taken: String = trimmed.chars().take(42).collect();
        let cleaned = taken.trim_matches(|c| c == '-' || c == '_');
        if cleaned.is_empty() {
            "chat".to_string()
        } else {
            cleaned.to_string()
        }
    }
}

fn short_session_export_tag(session_id: &str) -> String {
    let alnum: Vec<char> = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if alnum.len() > 6 {
        alnum[alnum.len() - 6..].iter().collect()
    } else {
        alnum.into_iter().collect()
    }
}

fn strip_export_timestamp_for_dedup(raw: &str, ext: &str) -> String {
    match ext {
        "md" => raw
            .lines()
            .filter(|l| !l.starts_with("- **Exportiert:** "))
            .collect::<Vec<_>>()
            .join("\n"),
        "txt" => raw
            .lines()
            .filter(|l| !l.starts_with("Exportiert : "))
            .collect::<Vec<_>>()
            .join("\n"),
        "json" => raw
            .lines()
            .filter(|l| !l.trim_start().starts_with("\"exported_at\":"))
            .collect::<Vec<_>>()
            .join("\n"),
        "html" => {
            if let Some(start) = raw.find("<span>Exportiert:")
                && let Some(end_rel) = raw[start..].find("</span>")
            {
                let mut out = String::with_capacity(raw.len());
                out.push_str(&raw[..start]);
                out.push_str("<span>Exportiert:</span>");
                out.push_str(&raw[start + end_rel + "</span>".len()..]);
                return out;
            }
            raw.to_string()
        }
        "rtf" => {
            if let Some(start) = raw.find("|  Exportiert: ") {
                let after = start + "|  Exportiert: ".len();
                if let Some(utc_rel) = raw[after..].find(" UTC") {
                    let mut out = String::with_capacity(raw.len());
                    out.push_str(&raw[..after]);
                    out.push_str(&raw[after + utc_rel + " UTC".len()..]);
                    return out;
                }
            }
            raw.to_string()
        }
        _ => raw.to_string(),
    }
}

/// Escapet beliebigen UTF-8-Text sicher für RTF 1.5 (inkl. Umlaute & Unicode via `\uN?`).
fn escape_rtf(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 64);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '{' => out.push_str(r"\{"),
            '}' => out.push_str(r"\}"),
            '\r' => {}
            '\n' => out.push_str("\\line\n"),
            '\t' => out.push_str(r"\tab "),
            c if c.is_ascii() && (c as u32) >= 0x20 => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for &unit in c.encode_utf16(&mut buf).iter() {
                    let signed = unit as i16;
                    out.push_str(&format!(r"\u{signed}?"));
                }
            }
        }
    }
    out
}

/// Gemeinsamer Session-Export (`md` | `markdown` | `json` | `html` | `txt` | `rtf`) mit optionaler
/// Tool-/Reasoning-Filterung und Secret-Redaction (`GuardrailConfig::default().redact_output`).
pub fn build_session_export(
    db: &StateDb,
    id: &str,
    opts: &SessionExportOptions,
) -> Result<Value, String> {
    build_session_export_filtered(db, id, opts, None)
}

/// Exportiert die gesamte Session oder gezielt eine einzelne Nachricht (`message_id = Some(rowid)`)
/// in `md`, `html`, `txt`, `rtf` oder `json`.
pub fn build_session_export_filtered(
    db: &StateDb,
    id: &str,
    opts: &SessionExportOptions,
    message_id: Option<i64>,
) -> Result<Value, String> {
    let raw_fmt = opts.format.trim().to_ascii_lowercase();
    let format = match raw_fmt.as_str() {
        "" | "md" | "markdown" => "md",
        "json" => "json",
        "html" => "html",
        "txt" | "text" => "txt",
        "rtf" | "word" | "doc" => "rtf",
        other => {
            return Err(format!(
                "Nicht unterstütztes Export-Format '{}' (erlaubt: md, html, txt, rtf, json)",
                other
            ));
        }
    };

    let mut messages = db.get_messages_with_ids(id).map_err(|e| e.to_string())?;
    if let Some(target_mid) = message_id {
        messages.retain(|(rid, _)| *rid == target_mid);
        if messages.is_empty() {
            return Err(format!(
                "Nachricht #{target_mid} wurde in Session '{id}' nicht gefunden."
            ));
        }
    }
    let metas = db.get_session_message_metas(id).unwrap_or_default();
    let runtime_deltas = db.get_session_runtime_deltas(id).unwrap_or_default();
    let turn_in_progress = hermes_agent::is_turn_active(id) && message_id.is_none();
    let session_summary = db.get_session_summary(id).ok().flatten();
    let title = session_summary
        .as_ref()
        .and_then(|s| s.title.clone())
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| format!("Session {}", id));
    let parent_session_id = session_summary
        .as_ref()
        .and_then(|s| s.parent_session_id.clone())
        .filter(|p| !p.trim().is_empty());
    let (sess_in_tok, sess_out_tok, last_pt, sess_api_calls) = db
        .get_session_token_details(id)
        .unwrap_or((0, 0, 0, 0));
    let (in_tok, out_tok, api_calls) = if let Some(mid) = message_id {
        if let Some(mt) = metas.get(&mid) {
            let pt = mt.prompt_tokens.unwrap_or(0).max(0);
            let ct = mt.completion_tokens.unwrap_or(0).max(0);
            let calls = if pt > 0 || ct > 0 { 1 } else { 0 };
            (pt, ct, calls)
        } else {
            (0, 0, 0)
        }
    } else {
        (sess_in_tok, sess_out_tok, sess_api_calls)
    };
    let slug = sanitize_export_slug(&title);
    let sid6 = short_session_export_tag(id);
    let file_base = match (sid6.is_empty(), message_id) {
        (true, Some(mid)) => format!("hermes-{slug}-msg-{mid}"),
        (true, None) => format!("hermes-{slug}"),
        (false, Some(mid)) => format!("hermes-{slug}-{sid6}-msg-{mid}"),
        (false, None) => format!("hermes-{slug}-{sid6}"),
    };
    let exported_at = chrono::Utc::now();
    let fork_started_at = if parent_session_id.is_some() && message_id.is_none() {
        db.get_session_started_at(id).ok().flatten()
    } else {
        None
    };
    let fork_divider_row_id: Option<i64> = fork_started_at.and_then(|fork_ts| {
        let mut saw_pre_fork = false;
        for (row_id, m) in &messages {
            if !opts.include_tools && m.role == hermes_types::Role::Tool {
                continue;
            }
            if m.role == hermes_types::Role::System && !is_exportable_compaction_summary(m) {
                continue;
            }
            let msg_ts = m.timestamp.timestamp_millis() as f64 / 1000.0;
            if msg_ts < fork_ts {
                saw_pre_fork = true;
            } else if saw_pre_fork {
                return Some(*row_id);
            }
        }
        None
    });
    let fork_ts_label: Option<String> = fork_started_at.and_then(|ts| {
        chrono::DateTime::<chrono::Utc>::from_timestamp_millis((ts * 1000.0) as i64)
            .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
    });

    let guard = hermes_tools::GuardrailConfig::default();
    let maybe_redact = |raw: &str| -> String {
        if opts.redact {
            guard.redact_output(raw)
        } else {
            raw.to_string()
        }
    };
    let clean_text = |raw: &str| -> String {
        let stripped = hermes_tools::ToolExecutor::sanitize_tool_text_output(raw);
        maybe_redact(&normalize_export_newlines(&stripped))
    };

    if format == "txt" {
        let mut txt = String::with_capacity(2048);
        txt.push_str(&format!("{title}\n"));
        txt.push_str(&format!("{}\n", "=".repeat(title.chars().count().clamp(12, 72))));
        txt.push_str(&format!("Session-ID : {id}\n"));
        if let Some(mid) = message_id {
            txt.push_str(&format!("Nachricht  : #{mid}\n"));
        }
        txt.push_str(&format!(
            "Exportiert : {}\n",
            exported_at.format("%Y-%m-%d %H:%M:%S UTC")
        ));
        if turn_in_progress {
            txt.push_str("Hinweis    : Export während laufendem Turn erstellt — noch streamende Antworten fehlen ggf.\n");
        }
        txt.push('\n');
        for (row_id, m) in &messages {
            if !opts.include_tools && m.role == hermes_types::Role::Tool {
                continue;
            }
            let is_compaction = is_exportable_compaction_summary(m);
            if m.role == hermes_types::Role::System && !is_compaction {
                continue;
            }
            if fork_divider_row_id == Some(*row_id) {
                let fts = fork_ts_label.as_deref().unwrap_or("unbekannt");
                let pid = parent_session_id.as_deref().unwrap_or("");
                txt.push_str(&format!(
                    "========== 🔀 Fork-Punkt ({fts}, Basis: {pid}) ==========\n\n"
                ));
            }
            let ts = m.timestamp.format("%Y-%m-%d %H:%M:%S UTC");
            let role_label = match m.role {
                hermes_types::Role::User => "NUTZER",
                hermes_types::Role::Assistant => "HERMES",
                hermes_types::Role::Tool => "TOOL",
                hermes_types::Role::System => "KOMPRESSION",
            };
            txt.push_str(&format!("[{role_label} | {ts}]\n"));
            if m.role == hermes_types::Role::Assistant
                && opts.include_reasoning
                && let Some(r) = m.reasoning.as_deref().filter(|s| !s.trim().is_empty())
            {
                txt.push_str("--- Denkprozess ---\n");
                txt.push_str(&clean_text(r.trim()));
                txt.push_str("\n-------------------\n");
            }
            if m.role == hermes_types::Role::User
                && let Some(atts) = &m.attachments
                && !atts.is_empty()
            {
                let stubs: Vec<String> = atts
                    .iter()
                    .map(|a| {
                        let aname = clean_text(a.name.as_deref().unwrap_or("Anhang"));
                        let amime = clean_text(a.mime.as_deref().unwrap_or("unbekannt"));
                        let asize = a
                            .size
                            .map(|b| format!(", {} KiB", b.div_ceil(1024)))
                            .unwrap_or_default();
                        format!("[Anhang: {} ({}{})]", aname, amime, asize)
                    })
                    .collect();
                txt.push_str(&format!("{}\n", stubs.join(" · ")));
            }
            if let Some(c) = m.content.as_deref().filter(|s| !s.trim().is_empty()) {
                let cleaned = if m.role == hermes_types::Role::Assistant && !opts.include_reasoning {
                    strip_inline_thinking_for_export(c)
                } else {
                    c.trim().to_string()
                };
                if !cleaned.is_empty() {
                    txt.push_str(&clean_text(&cleaned));
                    txt.push('\n');
                }
            }
            if m.role == hermes_types::Role::Assistant
                && opts.include_tools
                && let Some(tcs) = &m.tool_calls
                && !tcs.is_empty()
            {
                let names: Vec<&str> = tcs.iter().map(|tc| tc.function.name.as_str()).collect();
                txt.push_str(&format!("Werkzeuge: {}\n", names.join(", ")));
            }
            if let Some(mt) = metas.get(row_id)
                && let Some(ref model_name) = mt.model
            {
                txt.push_str(&format!("Modell: {model_name}\n"));
            }
            txt.push_str("\n----------------------------------------\n\n");
        }
        return Ok(json!({
            "ok": true,
            "format": "txt",
            "session_id": id,
            "message_id": message_id,
            "filename": format!("{file_base}.txt"),
            "turn_in_progress": turn_in_progress,
            "content": txt,
        }));
    }

    if format == "rtf" {
        let mut rtf = String::with_capacity(4096);
        rtf.push_str("{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0 Segoe UI;}{\\f1 Consolas;}}\n");
        rtf.push_str("\\f0\\fs22\n");
        rtf.push_str(&format!("{{\\b\\fs30 {}}}\\par\n", escape_rtf(&title)));
        rtf.push_str(&format!(
            "{{\\fs18 Session-ID: {}  |  Exportiert: {}{}}}\\par\\par\n",
            escape_rtf(id),
            exported_at.format("%Y-%m-%d %H:%M:%S UTC"),
            message_id.map(|m| format!("  |  Nachricht #{m}")).unwrap_or_default()
        ));
        if turn_in_progress {
            rtf.push_str(
                "{\\i Hinweis: Export waehrend laufendem Turn erstellt -- noch streamende Antworten fehlen ggf.}\\par\\par\n",
            );
        }
        for (row_id, m) in &messages {
            if !opts.include_tools && m.role == hermes_types::Role::Tool {
                continue;
            }
            let is_compaction = is_exportable_compaction_summary(m);
            if m.role == hermes_types::Role::System && !is_compaction {
                continue;
            }
            if fork_divider_row_id == Some(*row_id) {
                let fts = fork_ts_label.as_deref().unwrap_or("unbekannt");
                let pid = parent_session_id.as_deref().unwrap_or("");
                rtf.push_str(&format!(
                    "{{\\b\\i --- Fork-Punkt ({}, Basis: {}) ---}}\\par\\par\n",
                    escape_rtf(fts),
                    escape_rtf(pid)
                ));
            }
            let ts = m.timestamp.format("%Y-%m-%d %H:%M:%S UTC");
            let role_label = match m.role {
                hermes_types::Role::User => "Nutzer",
                hermes_types::Role::Assistant => "Hermes",
                hermes_types::Role::Tool => "Tool",
                hermes_types::Role::System => "Kontext-Zusammenfassung",
            };
            rtf.push_str(&format!(
                "{{\\b {} ({})}}\\par\n",
                escape_rtf(role_label),
                ts
            ));
            if m.role == hermes_types::Role::Assistant
                && opts.include_reasoning
                && let Some(r) = m.reasoning.as_deref().filter(|s| !s.trim().is_empty())
            {
                rtf.push_str(&format!(
                    "{{\\i\\fs19 [Denkprozess]\\line {}}}\\par\n",
                    escape_rtf(&clean_text(r.trim()))
                ));
            }
            if m.role == hermes_types::Role::User
                && let Some(atts) = &m.attachments
                && !atts.is_empty()
            {
                let stubs: Vec<String> = atts
                    .iter()
                    .map(|a| {
                        let aname = clean_text(a.name.as_deref().unwrap_or("Anhang"));
                        let amime = clean_text(a.mime.as_deref().unwrap_or("unbekannt"));
                        let asize = a
                            .size
                            .map(|b| format!(", {} KiB", b.div_ceil(1024)))
                            .unwrap_or_default();
                        format!("[Anhang: {} ({}{})]", aname, amime, asize)
                    })
                    .collect();
                rtf.push_str(&format!("{{\\i {}}}\\par\n", escape_rtf(&stubs.join(" · "))));
            }
            if let Some(c) = m.content.as_deref().filter(|s| !s.trim().is_empty()) {
                let cleaned = if m.role == hermes_types::Role::Assistant && !opts.include_reasoning {
                    strip_inline_thinking_for_export(c)
                } else {
                    c.trim().to_string()
                };
                if !cleaned.is_empty() {
                    rtf.push_str(&format!("{}\\par\n", escape_rtf(&clean_text(&cleaned))));
                }
            }
            if let Some(mt) = metas.get(row_id)
                && let Some(ref model_name) = mt.model
            {
                rtf.push_str(&format!(
                    "{{\\fs17\\i Modell: {}}}\\par\n",
                    escape_rtf(model_name)
                ));
            }
            rtf.push_str("\\par\n");
        }
        rtf.push_str("}\n");
        return Ok(json!({
            "ok": true,
            "format": "rtf",
            "session_id": id,
            "message_id": message_id,
            "filename": format!("{file_base}.rtf"),
            "turn_in_progress": turn_in_progress,
            "content": rtf,
        }));
    }

    if format == "json" {
        let export_msgs: Vec<Value> = messages
            .iter()
            .filter(|(_, m)| opts.include_tools || m.role != hermes_types::Role::Tool)
            .map(|(row_id, m)| {
                let meta = metas.get(row_id);
                let content = m.content.as_deref().map(|raw| {
                    let cleaned =
                        if m.role == hermes_types::Role::Assistant && !opts.include_reasoning {
                            strip_inline_thinking_for_export(raw)
                        } else {
                            raw.to_string()
                        };
                    maybe_redact(&cleaned)
                });
                let reasoning = if opts.include_reasoning {
                    m.reasoning.as_deref().map(maybe_redact)
                } else {
                    None
                };
                let tool_calls = if opts.include_tools {
                    m.tool_calls.as_ref().map(|tcs| {
                        tcs.iter()
                            .map(|tc| hermes_types::ToolCall {
                                id: tc.id.clone(),
                                call_type: tc.call_type.clone(),
                                function: hermes_types::FunctionCall {
                                    name: tc.function.name.clone(),
                                    arguments: maybe_redact(&tc.function.arguments),
                                },
                            })
                            .collect::<Vec<_>>()
                    })
                } else {
                    None
                };
                let attachments_json = m.attachments.as_ref().map(|atts| {
                    atts.iter()
                        .map(|a| {
                            json!({
                                "name": a.name.as_deref().map(clean_text),
                                "mime": a.mime.as_deref().map(clean_text),
                                "size": a.size,
                            })
                        })
                        .collect::<Vec<_>>()
                });
                let rt_delta = runtime_deltas.get(&m.id).map(|d| clean_text(d));
                json!({
                    "row_id": row_id,
                    "id": m.id,
                    "role": m.role,
                    "content": content,
                    "attachments": attachments_json,
                    "runtime_delta": rt_delta,
                    "reasoning": reasoning,
                    "tool_calls": tool_calls,
                    "tool_call_id": if opts.include_tools { m.tool_call_id.clone() } else { None },
                    "tool_name": if opts.include_tools { m.name.clone() } else { None },
                    "timestamp": m.timestamp.to_rfc3339(),
                    "model": meta.and_then(|mt| mt.model.clone()),
                    "prompt_tokens": meta.and_then(|mt| mt.prompt_tokens),
                    "completion_tokens": meta.and_then(|mt| mt.completion_tokens),
                    "tps": meta.and_then(|mt| mt.tps),
                })
            })
            .collect();
        let export_last_pt = if message_id.is_some() { in_tok } else { last_pt };
        let mut payload = json!({
            "session_id": id,
            "title": title,
            "version": env!("CARGO_PKG_VERSION"),
            "turn_in_progress": turn_in_progress,
            "exported_at": exported_at.to_rfc3339(),
            "usage": {
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "total_tokens": in_tok.saturating_add(out_tok),
                "last_prompt_tokens": export_last_pt,
                "api_calls": api_calls,
            },
            "messages": export_msgs,
        });
        if let Some(ref pid) = parent_session_id
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("parent_session_id".to_string(), Value::String(pid.clone()));
        }
        let content =
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
        return Ok(json!({
            "ok": true,
            "format": "json",
            "session_id": id,
            "message_id": message_id,
            "filename": format!("{file_base}.json"),
            "turn_in_progress": turn_in_progress,
            "content": content,
        }));
    }

    if format == "html" {
        let mut html = String::with_capacity(4096);
        let safe_title = escape_html(&title);
        let safe_sid = escape_html(id);
        let exported_str = escape_html(&exported_at.format("%Y-%m-%d %H:%M:%S UTC").to_string());
        html.push_str("<!DOCTYPE html>\n<html lang=\"de\">\n<head>\n<meta charset=\"utf-8\">\n");
        html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        html.push_str(&format!("<title>{safe_title} — Hermes Export</title>\n"));
        html.push_str(
            "<style>\n\
:root { color-scheme: light dark; --bg: #f8fafc; --fg: #0f172a; --card: #ffffff; --border: #e2e8f0; --muted: #475569; --accent: #2563eb; --code-bg: #f1f5f9; --badge-user: #dbeafe; --badge-user-fg: #1d4ed8; --badge-asst: #ede9fe; --badge-asst-fg: #6d28d9; --badge-tool: #dcfce7; --badge-tool-fg: #15803d; }\n\
@media (prefers-color-scheme: dark) { :root { --bg: #0b1120; --fg: #e2e8f0; --card: #111827; --border: #1f2937; --muted: #94a3b8; --accent: #60a5fa; --code-bg: #1e293b; --badge-user: #1e3a8a; --badge-user-fg: #bfdbfe; --badge-asst: #3b0764; --badge-asst-fg: #ddd6fe; --badge-tool: #14532d; --badge-tool-fg: #bbf7d0; } }\n\
* { box-sizing: border-box; }\n\
body { margin: 0; padding: 24px; background: var(--bg); color: var(--fg); font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.55; }\n\
.wrap { max-width: 920px; margin: 0 auto; }\n\
header { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 20px; }\n\
header h1 { margin: 0 0 10px 0; font-size: 1.35rem; }\n\
.meta-grid { display: flex; flex-wrap: wrap; gap: 12px 20px; font-size: 0.88rem; color: var(--muted); }\n\
.meta-grid code { background: var(--code-bg); padding: 1px 6px; border-radius: 4px; color: var(--fg); }\n\
.msg { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 18px; margin-bottom: 14px; }\n\
.msg-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 8px; }\n\
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }\n\
.badge-user { background: var(--badge-user); color: var(--badge-user-fg); }\n\
.badge-assistant { background: var(--badge-asst); color: var(--badge-asst-fg); }\n\
.badge-tool { background: var(--badge-tool); color: var(--badge-tool-fg); }\n\
.badge-system { background: var(--code-bg); color: var(--muted); }\n\
.ts { font-size: 0.8rem; color: var(--muted); }\n\
.content { white-space: pre-wrap; word-break: break-word; }\n\
details { margin-top: 10px; border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; background: var(--code-bg); }\n\
details summary { cursor: pointer; font-weight: 600; font-size: 0.88rem; }\n\
pre { margin: 8px 0 0 0; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.85rem; }\n\
.msg-foot { margin-top: 10px; font-size: 0.8rem; color: var(--muted); }\n\
.fork-divider { margin: 18px 0; padding: 8px 14px; border: 1px dashed var(--accent); border-radius: 8px; background: var(--code-bg); color: var(--accent); font-size: 0.85rem; font-weight: 600; text-align: center; }\n\
</style>\n</head>\n<body>\n<div class=\"wrap\">\n<header>\n",
        );
        html.push_str(&format!("<h1>{safe_title}</h1>\n<div class=\"meta-grid\">\n"));
        html.push_str(&format!(
            "<span>Rainbow Hermes: <code>v{}</code></span>\n",
            env!("CARGO_PKG_VERSION")
        ));
        html.push_str(&format!("<span>Session-ID: <code>{safe_sid}</code></span>\n"));
        if let Some(mid) = message_id {
            html.push_str(&format!("<span>Nachricht: <code>#{mid}</code></span>\n"));
        }
        if let Some(ref pid) = parent_session_id {
            html.push_str(&format!(
                "<span>Parent-Session: <code>{}</code></span>\n",
                escape_html(pid)
            ));
        }
        html.push_str(&format!("<span>Exportiert: {exported_str}</span>\n"));
        html.push_str(&format!(
            "<span>Nutzung: {} in / {} out ({} tok &middot; {} API-Calls)</span>\n",
            in_tok,
            out_tok,
            in_tok.saturating_add(out_tok),
            api_calls
        ));
        html.push_str("</div>\n</header>\n<main>\n");
        if turn_in_progress {
            html.push_str(
                "<div class=\"fork-divider\">&#x26A0;&#xFE0F; Hinweis: Export w&auml;hrend eines laufenden Turns erstellt &mdash; noch streamende Antworten sind ggf. noch nicht enthalten.</div>\n",
            );
        }

        for (row_id, m) in &messages {
            if !opts.include_tools && m.role == hermes_types::Role::Tool {
                continue;
            }
            let is_compaction = is_exportable_compaction_summary(m);
            if m.role == hermes_types::Role::System && !is_compaction {
                continue;
            }
            if fork_divider_row_id == Some(*row_id) {
                let fts = escape_html(fork_ts_label.as_deref().unwrap_or("unbekannt"));
                let pid = escape_html(parent_session_id.as_deref().unwrap_or(""));
                html.push_str(&format!(
                    "<div class=\"fork-divider\">&#x1F500; Fork-Punkt &middot; {fts} (ab hier neuer Verlauf, Basis: <code>{pid}</code>)</div>\n"
                ));
            }
            let ts = escape_html(&m.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string());
            let meta = metas.get(row_id);
            let (badge_cls, role_label) = match m.role {
                hermes_types::Role::User => ("badge-user", "Nutzer"),
                hermes_types::Role::Assistant => ("badge-assistant", "Hermes"),
                hermes_types::Role::Tool => ("badge-tool", "Tool"),
                hermes_types::Role::System => ("badge-system", "Kompression"),
            };
            html.push_str("<article class=\"msg\">\n");
            html.push_str(&format!(
                "<div class=\"msg-head\"><span class=\"badge {badge_cls}\">{role_label}</span><span class=\"ts\">{ts}</span></div>\n"
            ));
            match m.role {
                hermes_types::Role::User => {
                    if let Some(atts) = &m.attachments
                        && !atts.is_empty()
                    {
                        let badges: Vec<String> = atts
                            .iter()
                            .map(|a| {
                                let aname = escape_html(&clean_text(
                                    a.name.as_deref().unwrap_or("Anhang"),
                                ));
                                let amime = escape_html(&clean_text(
                                    a.mime.as_deref().unwrap_or("unbekannt"),
                                ));
                                let asize = a
                                    .size
                                    .map(|b| format!(", {} KiB", b.div_ceil(1024)))
                                    .unwrap_or_default();
                                format!(
                                    "<span class=\"badge badge-tool\">&#x1F4CE; {aname} ({amime}{asize})</span>"
                                )
                            })
                            .collect();
                        html.push_str(&format!(
                            "<div class=\"meta-grid\" style=\"margin-bottom:8px;\">{}</div>\n",
                            badges.join(" ")
                        ));
                    }
                    if let Some(c) = m.content.as_deref() {
                        let safe = escape_html(&clean_text(c.trim()));
                        html.push_str(&format!("<div class=\"content\">{safe}</div>\n"));
                    }
                    if let Some(delta_raw) = runtime_deltas.get(&m.id) {
                        let safe_d = escape_html(&clean_text(delta_raw.trim()));
                        html.push_str(&format!(
                            "<details><summary>&#x1F510; Laufzeit-/Berechtigungs-Update</summary><pre>{safe_d}</pre></details>\n"
                        ));
                    }
                }
                hermes_types::Role::Assistant => {
                    if opts.include_reasoning
                        && let Some(r) = m.reasoning.as_deref().filter(|s| !s.trim().is_empty())
                    {
                        let safe_r = escape_html(&clean_text(r.trim()));
                        html.push_str(&format!(
                            "<details><summary>Denkprozess / CoT</summary><pre>{safe_r}</pre></details>\n"
                        ));
                    }
                    if let Some(c) = m.content.as_deref().filter(|s| !s.trim().is_empty()) {
                        let cleaned = if !opts.include_reasoning {
                            strip_inline_thinking_for_export(c)
                        } else {
                            c.trim().to_string()
                        };
                        if !cleaned.is_empty() {
                            let safe_c = escape_html(&clean_text(&cleaned));
                            html.push_str(&format!("<div class=\"content\">{safe_c}</div>\n"));
                        }
                    }
                    if opts.include_tools
                        && let Some(tcs) = &m.tool_calls
                        && !tcs.is_empty()
                    {
                        let names: Vec<String> = tcs
                            .iter()
                            .map(|tc| escape_html(&tc.function.name))
                            .collect();
                        html.push_str(&format!(
                            "<details><summary>Werkzeug-Aufrufe ({}): {}</summary>",
                            tcs.len(),
                            names.join(", ")
                        ));
                        for tc in tcs {
                            let safe_name = escape_html(&tc.function.name);
                            let safe_args = escape_html(&clean_text(&tc.function.arguments));
                            html.push_str(&format!("<pre>{safe_name}({safe_args})</pre>"));
                        }
                        html.push_str("</details>\n");
                    }
                    if let Some(mt) = meta {
                        let mut parts = Vec::new();
                        if let Some(pt) = mt.prompt_tokens {
                            let ct = mt.completion_tokens.unwrap_or(0);
                            parts.push(format!("{} in / {} out tok", pt, ct));
                        }
                        if let Some(tps_val) = mt.tps {
                            parts.push(format!("{:.1} tok/s", tps_val));
                        }
                        if let Some(ref model_name) = mt.model {
                            parts.push(escape_html(model_name));
                        }
                        if !parts.is_empty() {
                            html.push_str(&format!(
                                "<div class=\"msg-foot\">{}</div>\n",
                                parts.join(" &middot; ")
                            ));
                        }
                    }
                }
                hermes_types::Role::Tool => {
                    let tname = escape_html(m.name.as_deref().unwrap_or("tool"));
                    let safe_out =
                        escape_html(&clean_text(m.content.as_deref().unwrap_or("").trim()));
                    html.push_str(&format!(
                        "<details><summary>Tool-Ergebnis: {tname}</summary><pre>{safe_out}</pre></details>\n"
                    ));
                }
                hermes_types::Role::System => {
                    if let Some(c) = m.content.as_deref().filter(|s| !s.trim().is_empty()) {
                        let safe_c = escape_html(&clean_text(c.trim()));
                        html.push_str(&format!(
                            "<details open><summary>Kontext-Zusammenfassung</summary><div class=\"content\">{safe_c}</div></details>\n"
                        ));
                    }
                }
            }
            html.push_str("</article>\n");
        }
        html.push_str("</main>\n</div>\n</body>\n</html>\n");
        return Ok(json!({
            "ok": true,
            "format": "html",
            "session_id": id,
            "message_id": message_id,
            "filename": format!("{file_base}.html"),
            "turn_in_progress": turn_in_progress,
            "content": html,
        }));
    }

    // Audit M-8: Case-insensitiver Schutz gegen </details>-Ausbruch + dynamische Fence-Länge + HTML/MD-Escaping.
    static RE_CLOSE_DETAILS: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)</\s*details\s*>").unwrap());
    let esc_details = |s: &str| -> String {
        RE_CLOSE_DETAILS.replace_all(s, "&lt;/details&gt;").into_owned()
    };
    let esc_inline_meta = |s: &str| -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace(['\r', '\n'], " ")
            .replace(['[', ']', '`'], "_")
    };
    let dynamic_backtick_fence = |body: &str| -> String {
        let mut max_run = 2usize;
        let mut cur = 0usize;
        for b in body.bytes() {
            if b == b'`' {
                cur += 1;
                if cur > max_run {
                    max_run = cur;
                }
            } else {
                cur = 0;
            }
        }
        "`".repeat(max_run + 1)
    };
    let mut md = String::new();
    md.push_str(&format!("# {}\n\n", title));
    md.push_str(&format!("- **Rainbow Hermes:** `v{}`\n", env!("CARGO_PKG_VERSION")));
    md.push_str(&format!("- **Session-ID:** `{}`\n", id));
    if let Some(mid) = message_id {
        md.push_str(&format!("- **Nachricht:** `#{}`\n", mid));
    }
    if let Some(ref pid) = parent_session_id {
        md.push_str(&format!("- **Parent-Session:** `{}`\n", pid));
    }
    md.push_str(&format!(
        "- **Exportiert:** {}\n- **Nutzung gesamt:** {} in / {} out ({} tok · {} API-Calls)\n\n",
        exported_at.format("%Y-%m-%d %H:%M:%S UTC"),
        in_tok,
        out_tok,
        in_tok.saturating_add(out_tok),
        api_calls
    ));
    if turn_in_progress {
        md.push_str(
            "> ⚠️ **Hinweis:** Export während eines laufenden Turns erstellt — noch streamende Antworten sind ggf. noch nicht enthalten.\n\n",
        );
    }
    md.push_str("---\n\n");
    for (row_id, m) in &messages {
        let is_compaction = is_exportable_compaction_summary(m);
        if m.role == hermes_types::Role::System && !is_compaction {
            continue;
        }
        if fork_divider_row_id == Some(*row_id) {
            let fts = fork_ts_label.as_deref().unwrap_or("unbekannt");
            let pid = parent_session_id.as_deref().unwrap_or("");
            md.push_str(&format!(
                "---\n\n### 🔀 Fork-Punkt · *{fts}* (ab hier neuer Verlauf, Basis: `{pid}`)\n\n---\n\n"
            ));
        }
        let ts = m.timestamp.format("%Y-%m-%d %H:%M:%S UTC");
        let meta = metas.get(row_id);
        match m.role {
            hermes_types::Role::User => {
                md.push_str(&format!("## 👤 Nutzer · *{}*\n\n", ts));
                if let Some(atts) = &m.attachments
                    && !atts.is_empty()
                {
                    let stubs: Vec<String> = atts
                        .iter()
                        .map(|a| {
                            let aname = esc_inline_meta(&clean_text(a.name.as_deref().unwrap_or("Anhang")));
                            let amime = esc_inline_meta(&clean_text(a.mime.as_deref().unwrap_or("unbekannt")));
                            let asize = a
                                .size
                                .map(|b| format!(", {} KiB", b.div_ceil(1024)))
                                .unwrap_or_default();
                            format!("[📎 Anhang: {} ({}{})]", aname, amime, asize)
                        })
                        .collect();
                    md.push_str(&stubs.join(" · "));
                    md.push_str("\n\n");
                }
                if let Some(c) = &m.content {
                    md.push_str(&clean_text(c.trim()));
                    md.push_str("\n\n");
                }
                if let Some(delta_raw) = runtime_deltas.get(&m.id) {
                    let safe_delta = esc_details(&clean_text(delta_raw.trim()));
                    let fence = dynamic_backtick_fence(&safe_delta);
                    md.push_str(&format!(
                        "<details>\n<summary>🔐 Laufzeit-/Berechtigungs-Update</summary>\n\n{fence}text\n{safe_delta}\n{fence}\n\n</details>\n\n"
                    ));
                }
            }
            hermes_types::Role::Assistant => {
                md.push_str(&format!("## ☤ Hermes · *{}*\n\n", ts));
                if opts.include_reasoning
                    && let Some(r) = m.reasoning.as_deref().filter(|s| !s.trim().is_empty())
                {
                    md.push_str("<details>\n<summary>🧠 Denkprozess / CoT</summary>\n\n");
                    md.push_str(&esc_details(&clean_text(r.trim())));
                    md.push_str("\n\n</details>\n\n");
                }
                if let Some(c) = m.content.as_deref().filter(|s| !s.trim().is_empty()) {
                    let cleaned = if !opts.include_reasoning {
                        strip_inline_thinking_for_export(c)
                    } else {
                        c.trim().to_string()
                    };
                    if !cleaned.is_empty() {
                        md.push_str(&clean_text(&cleaned));
                        md.push_str("\n\n");
                    }
                }
                if opts.include_tools
                    && let Some(tcs) = &m.tool_calls
                    && !tcs.is_empty()
                {
                    const MAX_EXPORT_TOOL_ARGS_CHARS: usize = 32_768;
                    let mut deferred_details: Vec<String> = Vec::new();
                    md.push_str("**Aufgerufene Werkzeuge:**\n");
                    for tc in tcs {
                        let safe_tool = esc_inline_meta(&tc.function.name);
                        let raw_args = tc.function.arguments.trim();
                        let red_args = clean_text(raw_args);
                        let red_chars = red_args.chars().count();
                        let compact: String = red_args
                            .replace('\n', " ")
                            .chars()
                            .take(180)
                            .collect();
                        let suffix = if red_chars > 180 { "…" } else { "" };
                        if compact.is_empty() || compact == "{}" {
                            md.push_str(&format!("- `{}`\n", safe_tool));
                        } else {
                            md.push_str(&format!(
                                "- `{}` — `{}{}`\n",
                                safe_tool,
                                compact.replace('`', "'"),
                                suffix
                            ));
                            if red_chars > 180 || red_args.contains('\n') {
                                let formatted_args = if (red_args.starts_with('{') || red_args.starts_with('['))
                                    && let Ok(parsed_v) = serde_json::from_str::<Value>(&red_args)
                                    && let Ok(pretty) = serde_json::to_string_pretty(&parsed_v)
                                {
                                    pretty
                                } else {
                                    red_args
                                };
                                let bounded_args = if formatted_args.chars().count() > MAX_EXPORT_TOOL_ARGS_CHARS {
                                    let head: String = formatted_args
                                        .chars()
                                        .take(MAX_EXPORT_TOOL_ARGS_CHARS)
                                        .collect();
                                    format!("{head}\n… [gekürzt bei {MAX_EXPORT_TOOL_ARGS_CHARS} Zeichen]")
                                } else {
                                    formatted_args
                                };
                                let safe_body = esc_details(&bounded_args);
                                let fence = dynamic_backtick_fence(&safe_body);
                                deferred_details.push(format!(
                                    "<details>\n<summary>📋 Vollständige Tool-Argumente: {safe_tool}</summary>\n\n{fence}json\n{safe_body}\n{fence}\n\n</details>\n\n"
                                ));
                            }
                        }
                    }
                    md.push('\n');
                    for block in deferred_details {
                        md.push_str(&block);
                    }
                }
                if let Some(mt) = meta {
                    let mut badges = Vec::new();
                    if let Some(pt) = mt.prompt_tokens {
                        let ct = mt.completion_tokens.unwrap_or(0);
                        badges.push(format!("🪙 {} in / {} out", pt, ct));
                    }
                    if let Some(tps_val) = mt.tps {
                        badges.push(format!("⚡ {:.1} tok/s", tps_val));
                    }
                    if let Some(ref model_name) = mt.model {
                        badges.push(format!("🤖 {}", model_name));
                    }
                    if !badges.is_empty() {
                        md.push_str(&format!("*{}*\n\n", badges.join(" · ")));
                    }
                }
            }
            hermes_types::Role::Tool => {
                if !opts.include_tools {
                    continue;
                }
                let tname = esc_inline_meta(m.name.as_deref().unwrap_or("tool"));
                let cleaned_out = clean_text(m.content.as_deref().unwrap_or("").trim());
                let (lang, formatted_out) = if (cleaned_out.starts_with('{') || cleaned_out.starts_with('['))
                    && let Ok(parsed_v) = serde_json::from_str::<Value>(&cleaned_out)
                    && let Ok(pretty) = serde_json::to_string_pretty(&parsed_v)
                {
                    ("json", pretty)
                } else {
                    ("text", cleaned_out)
                };
                let redacted_out = esc_details(&formatted_out);
                let fence = dynamic_backtick_fence(&redacted_out);
                md.push_str(&format!(
                    "<details>\n<summary>🛠️ Tool-Ergebnis: {}</summary>\n\n{fence}{lang}\n{}\n{fence}\n\n</details>\n\n",
                    tname, redacted_out
                ));
            }
            hermes_types::Role::System => {
                if let Some(c) = m.content.as_deref().filter(|s| !s.trim().is_empty()) {
                    let body = esc_details(&clean_text(c.trim()));
                    md.push_str(&format!(
                        "## 🗜️ Kontext-Zusammenfassung · *{ts}*\n\n<details>\n<summary>Komprimierter Verlauf (Compaction-Summary)</summary>\n\n{body}\n\n</details>\n\n"
                    ));
                }
            }
        }
    }
    Ok(json!({
        "ok": true,
        "format": "md",
        "session_id": id,
        "message_id": message_id,
        "filename": format!("{file_base}.md"),
        "turn_in_progress": turn_in_progress,
        "content": md,
    }))
}

/// GET /api/sessions/{id}/export?format=md|markdown|json|html|txt|rtf&message_id=<rowid>&include_tools=true&include_reasoning=false&redact=true
pub async fn sessions_export_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<SessionExportQuery>,
) -> Json<Value> {
    let opts = SessionExportOptions {
        format: q.format.unwrap_or_else(|| "md".to_string()),
        include_tools: q.include_tools.unwrap_or(true),
        include_reasoning: q.include_reasoning.unwrap_or(false),
        redact: q.redact.unwrap_or(true),
    };
    let db = state.db.current();
    match build_session_export_filtered(&db, &id, &opts, q.message_id) {
        Ok(val) => Json(val),
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

fn is_unsafe_export_dir(path_str: &str, guardrails: &hermes_tools::GuardrailConfig) -> bool {
    if path_str.contains("..") || path_str.chars().any(|c| c.is_control()) {
        return true;
    }
    if guardrails.path_blocked(path_str) {
        return true;
    }
    let norm = path_str.replace('\\', "/").to_ascii_lowercase();
    let sensitive_fragments = [
        "/start menu/programs/startup",
        "/autostart",
        "/.ssh",
        "/windows/system32",
        "/windows/syswow64",
        "/program files",
        "/etc/",
        "/usr/",
    ];
    if norm == "/etc" || norm == "/usr" || sensitive_fragments.iter().any(|f| norm.contains(f)) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path_str) {
        let canon_s = canon.to_string_lossy();
        if guardrails.path_blocked(&canon_s) {
            return true;
        }
        let canon_norm = canon_s.replace('\\', "/").to_ascii_lowercase();
        if sensitive_fragments.iter().any(|f| canon_norm.contains(f)) {
            return true;
        }
    }
    false
}

fn resolve_chat_export_dir(db: &hermes_state::StateDb) -> std::path::PathBuf {
    let configs = db.get_all_configs().unwrap_or_default();
    let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
    if let Some(custom) = configs.get("sessions.export_dir") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() && !is_unsafe_export_dir(trimmed, &guardrails) {
            return std::path::PathBuf::from(trimmed);
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from);
    if let Some(h) = home {
        let downloads = h.join("Downloads");
        if downloads.is_dir() {
            return downloads.join("Rainbow-Hermes-Exports");
        }
    }
    hermes_state::StateDb::state_root_dir().join("exports")
}

fn sanitize_export_filename(raw: &str, fallback_ext: &str) -> String {
    let safe_ext = match fallback_ext.trim().to_ascii_lowercase().as_str() {
        "html" => "html",
        "json" => "json",
        "txt" => "txt",
        "rtf" => "rtf",
        _ => "md",
    };
    let base = std::path::Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' | ',' | ';'
                )
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() || trimmed.contains("..") {
        return format!("hermes-chat.{safe_ext}");
    }
    let stem = std::path::Path::new(trimmed)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains(".."))
        .unwrap_or("hermes-chat");
    format!("{stem}.{safe_ext}")
}

/// POST /api/sessions/{id}/export/save?format=md|html|json — schreibt den Export direkt in den
/// bekannten Export-Ordner (`Downloads\Rainbow-Hermes-Exports` bzw. `sessions.export_dir`) und liefert den echten Zielpfad.
pub async fn sessions_export_save_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<SessionExportQuery>,
) -> Json<Value> {
    let fmt = q.format.unwrap_or_else(|| "md".to_string());
    let opts = SessionExportOptions {
        format: fmt.clone(),
        include_tools: q.include_tools.unwrap_or(true),
        include_reasoning: q.include_reasoning.unwrap_or(false),
        redact: q.redact.unwrap_or(true),
    };
    let db = state.db.current();
    let exported = match build_session_export_filtered(&db, &id, &opts, q.message_id) {
        Ok(val) => val,
        Err(e) => return Json(json!({ "ok": false, "error": e })),
    };
    let content = exported["content"].as_str().unwrap_or("");
    let ext = exported["format"].as_str().unwrap_or("md");
    let safe_name = sanitize_export_filename(exported["filename"].as_str().unwrap_or(""), ext);
    let export_dir = resolve_chat_export_dir(&db);
    if let Err(e) = std::fs::create_dir_all(&export_dir) {
        return Json(json!({
            "ok": false,
            "error": format!("Export-Ordner konnte nicht erstellt werden ({}): {e}", export_dir.display())
        }));
    }
    let dir_canon = match std::fs::canonicalize(&export_dir) {
        Ok(p) => p,
        Err(e) => {
            return Json(json!({
                "ok": false,
                "error": format!("Export-Ordner konnte nicht aufgelöst werden: {e}")
            }));
        }
    };
    let stem = std::path::Path::new(&safe_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("hermes-chat");
    let file_ext = std::path::Path::new(&safe_name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or(ext);
    let mut final_name = safe_name.clone();
    let mut target_path = dir_canon.join(&final_name);
    let mut reused_unchanged = false;
    let mut reused_bytes = content.len();
    let new_normalized = strip_export_timestamp_for_dedup(content, ext);
    let mut suffix = 2u32;
    while (target_path.exists() || std::fs::symlink_metadata(&target_path).is_ok()) && suffix < 10_000 {
        if target_path.parent() == Some(dir_canon.as_path())
            && let Ok(mut f) = hermes_tools::file_ops::open_file_read_no_symlink(&target_path)
        {
            use std::io::Read;
            let mut existing_text = String::new();
            if f.read_to_string(&mut existing_text).is_ok()
                && strip_export_timestamp_for_dedup(&existing_text, ext) == new_normalized
            {
                reused_unchanged = true;
                reused_bytes = existing_text.len();
                break;
            }
        }
        final_name = format!("{stem}-{suffix}.{file_ext}");
        target_path = dir_canon.join(&final_name);
        suffix += 1;
    }
    if target_path.parent() != Some(dir_canon.as_path())
        || (!reused_unchanged && std::fs::symlink_metadata(&target_path).is_ok())
    {
        return Json(json!({
            "ok": false,
            "error": "Export-Zielpfad verletzt Verzeichnis-Eingrenzung oder existiert bereits."
        }));
    }
    // Audit M-3: Bei unverändertem Inhalt bestehende Datei nicht erneut überschreiben (Zero-TOCTOU);
    // neue Export-Dateien ausschließlich atomar mit `create_new(true)` + `O_NOFOLLOW` anlegen.
    if !reused_unchanged
        && let Err(e) =
            hermes_tools::file_ops::write_file_no_symlink(&target_path, content.as_bytes(), true)
    {
        return Json(json!({
            "ok": false,
            "error": format!("Export konnte nicht geschrieben werden ({}): {e}", target_path.display())
        }));
    }
    let display_path = export_dir.join(&final_name);
    Json(json!({
        "ok": true,
        "format": ext,
        "session_id": id,
        "filename": final_name,
        "saved_path": display_path.to_string_lossy(),
        "export_dir": export_dir.to_string_lossy(),
        "bytes": if reused_unchanged { reused_bytes } else { content.len() },
        "reused_unchanged": reused_unchanged,
        "turn_in_progress": exported["turn_in_progress"].as_bool().unwrap_or(false),
    }))
}

#[derive(Deserialize, Default)]
pub struct ExportOpenDirReq {
    #[serde(default)]
    pub filename: Option<String>,
}

/// POST /api/sessions/export/open-dir — öffnet ausschließlich den konfigurierten Export-Ordner
/// (oder markiert eine verifizierte Datei darin) im System-Dateimanager (kein beliebiger Host-Pfad).
pub async fn sessions_export_open_dir_handler(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Json<Value> {
    let req: ExportOpenDirReq = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ExportOpenDirReq::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let db = state.db.current();
    let export_dir = resolve_chat_export_dir(&db);
    if let Err(e) = std::fs::create_dir_all(&export_dir) {
        return Json(json!({ "ok": false, "error": format!("Export-Ordner nicht verfügbar: {e}") }));
    }
    let dir_canon = match std::fs::canonicalize(&export_dir) {
        Ok(p) => p,
        Err(e) => return Json(json!({ "ok": false, "error": e.to_string() })),
    };
    let selected_file = req
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && !s.contains(['/', '\\', '\0', ',', ';'])
                && !s.chars().any(|c| c.is_control())
                && !s.contains("..")
        })
        .and_then(|fname| {
            let cand = dir_canon.join(fname);
            std::fs::canonicalize(&cand)
                .ok()
                .filter(|c| c.is_file() && c.parent() == Some(dir_canon.as_path()))
        });

    #[cfg(target_os = "windows")]
    let spawn_res = {
        let strip_unc = |p: &std::path::Path| -> String {
            let s = p.to_string_lossy().to_string();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        };
        let mut cmd = std::process::Command::new("explorer.exe");
        if let Some(ref file) = selected_file {
            cmd.arg(format!("/select,{}", strip_unc(file)));
        } else {
            cmd.arg(strip_unc(&dir_canon));
        }
        hermes_tools::sandbox::spawn_detached_child(&mut cmd)
    };
    #[cfg(target_os = "macos")]
    let spawn_res = {
        let mut cmd = std::process::Command::new("open");
        if let Some(ref file) = selected_file {
            cmd.arg("-R").arg(file);
        } else {
            cmd.arg(&dir_canon);
        }
        cmd.spawn()
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let spawn_res = std::process::Command::new("xdg-open").arg(&dir_canon).spawn();

    match spawn_res {
        Ok(_) => Json(json!({
            "ok": true,
            "export_dir": export_dir.to_string_lossy(),
            "selected_file": selected_file.as_ref().map(|p| p.to_string_lossy().to_string()),
        })),
        Err(e) => Json(json!({
            "ok": false,
            "error": format!("Dateimanager konnte nicht gestartet werden: {e}"),
            "export_dir": export_dir.to_string_lossy(),
        })),
    }
}

/// POST /api/sessions/import {path} — Sessions aus einer anderen state.db importieren.
pub async fn sessions_import_handler(
    State(state): State<AppState>,
    Json(req): Json<ImportReq>,
) -> Json<Value> {
    let p = std::path::PathBuf::from(&req.path);
    if !p.exists() {
        return Json(
            json!({ "ok": false, "error": format!("Datei existiert nicht: {}", req.path) }),
        );
    }
    match state.db.import_from_state_db(&p) {
        Ok(n) => Json(json!({ "ok": true, "imported_sessions": n })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// POST /api/maintenance/reindex — FTS5-Index neu aufbauen.
pub async fn maintenance_reindex_handler(State(state): State<AppState>) -> Json<Value> {
    match state.db.reindex_messages_fts() {
        Ok(()) => Json(json!({ "ok": true, "reindexed": true })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// GET /api/maintenance/status — Integritätsbericht + Zähler.
pub async fn maintenance_status_handler(State(state): State<AppState>) -> Json<Value> {
    let report = state
        .db
        .check_integrity()
        .unwrap_or_else(|e| format!("Integritätscheck fehlgeschlagen: {}", e));
    let sessions = state.db.session_count().unwrap_or(0);
    Json(json!({ "ok": true, "report": report, "session_count": sessions }))
}

// ─────────────────────────── Paket 2: Security & Audit API ───────────────────────────

#[derive(Deserialize, Default)]
pub struct SystemLogsQuery {
    pub limit: Option<usize>,
    pub level: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct ApprovalPatternsQuery {
    pub session_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct ApprovalPatternsClearReq {
    pub session_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct SecurityAuditQuery {
    pub limit: Option<usize>,
    pub category: Option<String>,
}

#[derive(Deserialize)]
pub struct SecretsMigrateReq {
    pub encrypt: bool,
}

/// GET /api/approvals/patterns — Liste persistierter `approve_pattern`-Einträge.
pub async fn approvals_patterns_list_handler(
    State(state): State<AppState>,
    Query(q): Query<ApprovalPatternsQuery>,
) -> Json<Value> {
    match state.db.list_approved_patterns(q.session_id.as_deref()) {
        Ok(patterns) => Json(json!({ "ok": true, "patterns": patterns })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// DELETE /api/approvals/patterns/{id} — Einzelnes persistentes Approval-Pattern widerrufen.
pub async fn approvals_patterns_delete_handler(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Json<Value> {
    match state.db.remove_approved_pattern(id) {
        Ok(Some(rec)) => {
            hermes_agent::approval::forget_pattern(&rec.session_id, &rec.pattern_key);
            let _ = state.db.record_audit_event(
                Some(&rec.session_id),
                "approval",
                "pattern_revoked",
                Some(&rec.tool_name),
                None,
                &format!("Widerrufen: {}", rec.pattern_key),
            );
            hermes_state::runtime_log::append_log(
                "INFO",
                "security",
                &format!("Approval-Pattern widerrufen (#{}): {}", id, rec.pattern_key),
            );
            Json(json!({ "ok": true, "removed": true }))
        }
        Ok(None) => Json(json!({ "ok": true, "removed": false })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// POST /api/approvals/patterns/clear — Alle Patterns (optional pro Session) widerrufen.
pub async fn approvals_patterns_clear_handler(
    State(state): State<AppState>,
    Json(req): Json<ApprovalPatternsClearReq>,
) -> Json<Value> {
    let sid = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match state.db.clear_approved_patterns(sid) {
        Ok(removed) => {
            hermes_agent::approval::clear_session_patterns(sid);
            let _ = state.db.record_audit_event(
                sid,
                "approval",
                "patterns_cleared",
                None,
                None,
                &format!("{} persistente Approval-Patterns widerrufen", removed),
            );
            hermes_state::runtime_log::append_log(
                "INFO",
                "security",
                &format!("{} persistente Approval-Patterns widerrufen", removed),
            );
            Json(json!({ "ok": true, "removed": removed }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// GET /api/security/audit — Audit-Ereignisse (Guardrails, Approvals, isoliertes Terminal, DPAPI).
pub async fn security_audit_handler(
    State(state): State<AppState>,
    Query(q): Query<SecurityAuditQuery>,
) -> Json<Value> {
    let limit = q.limit.unwrap_or(100);
    match state.db.list_audit_events(limit, q.category.as_deref()) {
        Ok(events) => Json(json!({ "ok": true, "events": events })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

fn secrets_backend_name() -> &'static str {
    if cfg!(windows) {
        "windows-dpapi"
    } else {
        "chacha20-poly1305-aead"
    }
}

/// GET /api/security/secrets/status — Status der At-Rest-Verschlüsselung (DPAPI / AEAD).
pub async fn security_secrets_status_handler(State(state): State<AppState>) -> Json<Value> {
    match state.db.secrets_encryption_status() {
        Ok(st) => Json(json!({
            "ok": true,
            "backend": secrets_backend_name(),
            "supported": st.supported,
            "enabled": st.enabled,
            "encrypted_config_keys": st.encrypted_config_keys,
            "plaintext_sensitive_keys": st.plaintext_sensitive_keys,
            "encrypted_vault_items": st.encrypted_vault_items,
            "plaintext_vault_items": st.plaintext_vault_items,
        })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// POST /api/security/secrets/migrate — Secrets/Vault atomar ver- oder entschlüsseln.
pub async fn security_secrets_migrate_handler(
    State(state): State<AppState>,
    Json(req): Json<SecretsMigrateReq>,
) -> Json<Value> {
    match state.db.migrate_secrets_encryption(req.encrypt) {
        Ok(migrated) => {
            let action = if req.encrypt {
                "secrets_encryption_enabled"
            } else {
                "secrets_encryption_disabled"
            };
            let _ = state.db.record_audit_event(
                None,
                "security",
                action,
                None,
                None,
                &format!("{} Secrets/Vault-Einträge migriert ({})", migrated, secrets_backend_name()),
            );
            hermes_state::runtime_log::append_log(
                "INFO",
                "security",
                &format!("At-Rest Secrets Migration ({} / {}): {} Einträge", action, secrets_backend_name(), migrated),
            );
            let status = state.db.secrets_encryption_status().unwrap_or_default();
            Json(json!({
                "ok": true,
                "backend": secrets_backend_name(),
                "migrated": migrated,
                "supported": status.supported,
                "enabled": status.enabled,
                "encrypted_config_keys": status.encrypted_config_keys,
                "plaintext_sensitive_keys": status.plaintext_sensitive_keys,
                "encrypted_vault_items": status.encrypted_vault_items,
                "plaintext_vault_items": status.plaintext_vault_items,
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// GET /api/providers/health — Aktueller Circuit-Breaker- & Fehlerstatus aller (Provider, Modell)-Paare.
pub async fn providers_health_handler() -> Json<Value> {
    Json(json!({
        "ok": true,
        "providers": hermes_agent::provider_health::snapshot(),
    }))
}

/// POST /api/providers/health/reset — Setzt alle aktiven Provider-Cooldowns zurück.
pub async fn providers_health_reset_handler() -> Json<Value> {
    let cleared = hermes_agent::provider_health::reset_all();
    hermes_state::runtime_log::append_log(
        "INFO",
        "provider",
        &format!("Provider-Circuit-Breaker zurückgesetzt ({cleared} Einträge)"),
    );
    Json(json!({ "ok": true, "cleared": cleared }))
}

// ─────────────────────────── Paket 4: Wartung & System-Diagnose ───────────────────────────

fn probe_binary_version(program: &str, arg: &str) -> Value {
    let mut cmd = std::process::Command::new(program);
    cmd.arg(arg);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let line = stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .find(|s| !s.is_empty())
                .map(|s| s.chars().take(100).collect::<String>());
            json!({
                "available": out.status.success() || line.is_some(),
                "version": line,
            })
        }
        Err(_) => json!({
            "available": false,
            "version": Value::Null,
        }),
    }
}

/// GET /api/maintenance/diagnostics — Umfassender System-, DB-, Secrets-, Provider- & Tool-Status.
pub async fn maintenance_diagnostics_handler(State(state): State<AppState>) -> Json<Value> {
    let tools = tokio::task::spawn_blocking(|| {
        let mut py = probe_binary_version("python", "--version");
        if py.get("available").and_then(|v| v.as_bool()) != Some(true) {
            let py3 = probe_binary_version("python3", "--version");
            if py3.get("available").and_then(|v| v.as_bool()) == Some(true) {
                py = py3;
            }
        }
        json!({
            "git": probe_binary_version("git", "--version"),
            "python": py,
            "docker": probe_binary_version("docker", "--version"),
            "ssh": probe_binary_version("ssh", "-V"),
            "node": probe_binary_version("node", "--version"),
        })
    })
    .await
    .unwrap_or_else(|_| json!({}));

    let db_stats = state.db.maintenance_stats().ok();
    let secrets = state.db.secrets_encryption_status().ok().map(|st| {
        json!({
            "backend": secrets_backend_name(),
            "supported": st.supported,
            "enabled": st.enabled,
            "encrypted_config_keys": st.encrypted_config_keys,
            "plaintext_sensitive_keys": st.plaintext_sensitive_keys,
            "encrypted_vault_items": st.encrypted_vault_items,
            "plaintext_vault_items": st.plaintext_vault_items,
        })
    });
    let providers_health = hermes_agent::provider_health::snapshot();
    let log_path = hermes_state::runtime_log::log_file_path();
    let log_size_bytes = log_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);

    Json(json!({
        "ok": true,
        "db": db_stats,
        "secrets": secrets,
        "providers_health": providers_health,
        "tools": tools,
        "log_file": log_path.map(|p| p.display().to_string()),
        "log_size_bytes": log_size_bytes,
    }))
}

/// POST /api/maintenance/optimize — WAL-Checkpoint, VACUUM, PRAGMA optimize & FTS5-Rebuild.
pub async fn maintenance_optimize_handler(State(state): State<AppState>) -> Json<Value> {
    match state.db.optimize_database() {
        Ok(mut report) => {
            if let Err(e) = state.db.reindex_messages_fts() {
                report.push_str(&format!(" (FTS-Warnung: {e})"));
            } else {
                report.push_str(" FTS5-Index neu aufgebaut.");
            }
            let _ = state.db.record_audit_event(
                None,
                "maintenance",
                "optimize",
                None,
                None,
                &report,
            );
            hermes_state::runtime_log::append_log("INFO", "maintenance", &report);
            Json(json!({
                "ok": true,
                "report": report,
                "db": state.db.maintenance_stats().ok(),
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// POST /api/maintenance/backup — Erstellt konsistentes Online-Backup via `VACUUM INTO`.
pub async fn maintenance_backup_handler(State(state): State<AppState>) -> Json<Value> {
    match state.db.backup_default_snapshot() {
        Ok((path, size_bytes)) => {
            let detail = format!("Backup erstellt: {} ({} Bytes)", path.display(), size_bytes);
            let _ = state.db.record_audit_event(
                None,
                "maintenance",
                "backup",
                None,
                None,
                &detail,
            );
            hermes_state::runtime_log::append_log("INFO", "maintenance", &detail);
            Json(json!({
                "ok": true,
                "path": path.display().to_string(),
                "size_bytes": size_bytes,
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

// ─────────────── Tests ───────────────

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{FutureExt, StreamExt};

    /// Grobe Token-Schätzung: ≈4 Zeichen/Token, aufgerundet.
    #[test]
    fn est_tokens_rounds_up_per_four_chars() {
        assert_eq!(est_tokens(""), 0);
        assert_eq!(est_tokens("abcd"), 1);
        assert_eq!(est_tokens("abcde"), 2); // 5 Zeichen → 2 Tokens
        assert_eq!(est_tokens(&"a".repeat(40)), 10);
    }

    /// OpenAI-Fehler-Shape: Status + {error:{message,type,code}}.
    #[test]
    fn openai_error_shape() {
        let resp = openai_error(StatusCode::BAD_REQUEST, "invalid_request_error", "Feld fehlt.");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // Body ist Json — über axum-Body-Extraktion prüfen.
        let chunks: Vec<axum::body::Bytes> = resp
            .into_body()
            .into_data_stream()
            .map(|b| b.expect("body chunk"))
            .collect()
            .now_or_never()
            .expect("sync body");
        let body_bytes: Vec<u8> = chunks.into_iter().flatten().collect();
        let v: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(v["error"]["type"], "invalid_request_error");
        assert_eq!(v["error"]["message"], "Feld fehlt.");
        assert_eq!(v["error"]["code"], "400");
    }

    /// Registry-Defaults: abgeleiteter Default ist leer; serde-Default füllt active="default"
    /// (#[serde(default = "default_active")]) — so liest load_registry() eine leere Datei.
    #[test]
    fn registry_defaults_without_file() {
        let reg = ProfileRegistry::default();
        assert!(reg.active.is_empty());
        assert!(reg.profiles.is_empty());

        // Serde-Default: {} → active="default" (Verhalten, das load_registry() nutzt).
        let from_serde: ProfileRegistry = serde_json::from_str("{}").unwrap();
        assert_eq!(from_serde.active, "default");
        assert!(from_serde.profiles.is_empty());
    }

    /// Registry-Roundtrip: speichern → laden liefert dieselbe Struktur (Active + Einträge).
    #[test]
    fn registry_save_load_roundtrip() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        // profiles_root() liest LOCALAPPDATA (Windows) bzw. HOME — beide isolieren.
        let old_local = std::env::var_os("LOCALAPPDATA");
        let old_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("LOCALAPPDATA", tmp.path());
            std::env::set_var("HOME", tmp.path());
        }

        let mut reg = ProfileRegistry {
            active: "testprofil".to_string(),
            ..Default::default()
        };
        reg.profiles.push(ProfileEntry { name: "testprofil".into(), created_at: 1234.0 });
        save_registry(&reg).expect("save");

        let loaded = load_registry();
        assert_eq!(loaded.active, "testprofil");
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles[0].name, "testprofil");
        assert_eq!(loaded.profiles[0].created_at, 1234.0);

        unsafe {
            match old_local { Some(v) => std::env::set_var("LOCALAPPDATA", v), None => std::env::remove_var("LOCALAPPDATA") }
            match old_home { Some(v) => std::env::set_var("HOME", v), None => std::env::remove_var("HOME") }
        }
    }

    /// Profil-Namen werden für Dateisysteme saniert (keine Sonderzeichen, max. 64).
    #[test]
    fn sanitize_profile_name_strips_special_chars() {
        assert_eq!(StateDb::sanitize_profile_name("my profile"), "my_profile");
        assert_eq!(StateDb::sanitize_profile_name("a/b\\c:d"), "a_b_c_d");
        let long = StateDb::sanitize_profile_name(&"x".repeat(100));
        assert_eq!(long.len(), 64);
    }

    #[tokio::test]
    async fn session_export_handler_outputs_md_and_json_with_meta() {
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.create_session("exp_s1", "chat", Some("qwen3")).unwrap();
        db.set_session_title_if_empty("exp_s1", "Export Demo").unwrap();
        let u_msg = hermes_types::Message {
            id: "u1".into(),
            role: hermes_types::Role::User,
            content: Some("Bitte fassen".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("exp_s1", &u_msg).unwrap();
        let a_msg = hermes_types::Message {
            id: "a1".into(),
            role: hermes_types::Role::Assistant,
            content: Some("Hier ist die Zusammenfassung.".into()),
            reasoning: Some("Kurze Prüfung".into()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let row_id = db.append_message("exp_s1", &a_msg).unwrap();
        db.set_message_meta(
            row_id,
            &hermes_state::MessageMeta {
                model: Some("qwen3-27b".into()),
                prompt_tokens: Some(400),
                completion_tokens: Some(80),
                tps: Some(45.2),
            },
        )
        .unwrap();

        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote, 0);

        let Json(md_res) = sessions_export_handler(
            State(state.clone()),
            Path("exp_s1".into()),
            Query(SessionExportQuery {
                format: Some("md".into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(md_res["ok"], true);
        assert_eq!(md_res["format"], "md");
        assert!(md_res["filename"].as_str().unwrap().ends_with(".md"));
        let md = md_res["content"].as_str().unwrap();
        assert!(md.contains("# Export Demo"), "{md}");
        assert!(md.contains("400 in / 80 out"), "{md}");
        assert!(md.contains("qwen3-27b"), "{md}");

        let Json(json_res) = sessions_export_handler(
            State(state),
            Path("exp_s1".into()),
            Query(SessionExportQuery {
                format: Some("json".into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(json_res["ok"], true);
        assert_eq!(json_res["format"], "json");
        let parsed: Value = serde_json::from_str(json_res["content"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["messages"][1]["prompt_tokens"], 400);
        assert_eq!(parsed["messages"][1]["model"], "qwen3-27b");
    }

    #[tokio::test]
    async fn security_endpoints_cover_patterns_audit_and_secrets_status() {
        let db = std::sync::Arc::new(StateDb::open_in_memory().unwrap());
        db.add_approved_pattern("s_sec", "terminal_exec::cargo check", "terminal_exec", "cargo check")
            .unwrap();
        db.record_audit_event(
            Some("s_sec"),
            "guardrail",
            "blocked",
            Some("terminal_exec"),
            Some("dangerous"),
            "blocked rm -rf",
        )
        .unwrap();
        db.set_config("OPENAI_API_KEY", "sk-sec-test-123").unwrap();

        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote, 0);

        let Json(pats) = approvals_patterns_list_handler(
            State(state.clone()),
            Query(ApprovalPatternsQuery { session_id: Some("s_sec".into()) }),
        )
        .await;
        assert_eq!(pats["ok"], true);
        let pat_arr = pats["patterns"].as_array().unwrap();
        assert_eq!(pat_arr.len(), 1);
        let pat_id = pat_arr[0]["id"].as_i64().unwrap();

        let Json(del_res) =
            approvals_patterns_delete_handler(State(state.clone()), Path(pat_id)).await;
        assert_eq!(del_res["removed"], true);

        let Json(audit_res) = security_audit_handler(
            State(state.clone()),
            Query(SecurityAuditQuery { limit: Some(20), category: None }),
        )
        .await;
        assert_eq!(audit_res["ok"], true);
        assert!(audit_res["events"].as_array().unwrap().len() >= 2);

        let Json(st0) = security_secrets_status_handler(State(state.clone())).await;
        assert_eq!(st0["ok"], true);
        assert_eq!(st0["plaintext_sensitive_keys"], 1);
        let expected_backend = if cfg!(windows) {
            "windows-dpapi"
        } else {
            "chacha20-poly1305-aead"
        };
        assert_eq!(st0["backend"], expected_backend);

        let Json(mig_on) = security_secrets_migrate_handler(
            State(state.clone()),
            Json(SecretsMigrateReq { encrypt: true }),
        )
        .await;
        assert_eq!(mig_on["ok"], true);
        assert_eq!(mig_on["enabled"], true);
        assert_eq!(mig_on["encrypted_config_keys"], 1);
        assert_eq!(mig_on["backend"], expected_backend);

        let Json(mig_off) = security_secrets_migrate_handler(
            State(state),
            Json(SecretsMigrateReq { encrypt: false }),
        )
        .await;
        assert_eq!(mig_off["ok"], true);
        assert_eq!(mig_off["enabled"], false);
        assert_eq!(mig_off["plaintext_sensitive_keys"], 1);
        assert_eq!(mig_off["backend"], expected_backend);
    }

    #[tokio::test]
    async fn providers_health_endpoints_report_and_reset_circuit_state() {
        hermes_agent::provider_health::record_failure("test_gw_ph", "model_gw", "http 503");
        hermes_agent::provider_health::record_failure("test_gw_ph", "model_gw", "http 503");
        let Json(snap) = providers_health_handler().await;
        assert_eq!(snap["ok"], true);
        let list = snap["providers"].as_array().unwrap();
        let entry = list
            .iter()
            .find(|p| p["provider"] == "test_gw_ph" && p["model"] == "model_gw")
            .expect("circuit entry recorded");
        assert_eq!(entry["state"], "open");
        assert_eq!(entry["consecutive_failures"], 2);

        let Json(res) = providers_health_reset_handler().await;
        assert_eq!(res["ok"], true);
        assert!(res["cleared"].as_u64().unwrap() >= 1);

        let Json(after) = providers_health_handler().await;
        assert!(
            after["providers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p["provider"] != "test_gw_ph")
        );
    }

    #[tokio::test]
    async fn maintenance_diagnostics_optimize_and_backup_handlers_work() {
        let db = std::sync::Arc::new(StateDb::open_in_memory().unwrap());
        db.create_session("s_diag", "chat", Some("qwen3")).unwrap();
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote, 0);

        let Json(diag) = maintenance_diagnostics_handler(State(state.clone())).await;
        assert_eq!(diag["ok"], true);
        assert_eq!(diag["db"]["integrity"], "ok");
        assert_eq!(diag["db"]["session_count"], 1);
        assert!(diag["tools"].is_object());
        assert!(diag["secrets"].is_object());

        let Json(opt) = maintenance_optimize_handler(State(state)).await;
        assert_eq!(opt["ok"], true);
        assert!(opt["report"].as_str().unwrap().contains("SQLite optimiert"));
        assert!(opt["report"].as_str().unwrap().contains("FTS5"));
    }

    #[test]
    fn audit01_export_dir_and_filename_reject_unsafe_targets_and_metachars() {
        let db = StateDb::open_in_memory().unwrap();
        for unsafe_dir in [
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            r"C:\Windows\System32",
            r"C:\Users\alice\.ssh",
            "/etc/cron.d",
            r"C:\safe\..\Windows",
        ] {
            db.set_config("sessions.export_dir", unsafe_dir).unwrap();
            let resolved = resolve_chat_export_dir(&db);
            assert_ne!(
                resolved,
                std::path::PathBuf::from(unsafe_dir),
                "Audit-01: unsafe sessions.export_dir '{unsafe_dir}' must fall back to default"
            );
        }

        assert_eq!(
            sanitize_export_filename("evil,name;cmd.exe", "md"),
            "evilnamecmd.md"
        );
        assert_eq!(
            sanitize_export_filename("../../secret.bat", "json"),
            "secret.json"
        );
        assert_eq!(sanitize_export_filename("...\0\n", "html"), "hermes-chat.html");
        assert_eq!(sanitize_export_filename("antwort.txt", "txt"), "antwort.txt");
        assert_eq!(sanitize_export_filename("bericht.rtf", "rtf"), "bericht.rtf");
    }

    #[tokio::test]
    async fn single_message_export_supports_md_html_txt_rtf_and_json_with_redaction() {
        let db = std::sync::Arc::new(StateDb::open_in_memory().unwrap());
        db.ensure_session("exp_msg_1", "desktop", Some("single-test")).unwrap();
        let m1 = hermes_types::Message {
            id: "u1".into(),
            role: hermes_types::Role::User,
            content: Some("Bitte fasse zusammen.".into()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            reasoning: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let m2 = hermes_types::Message {
            id: "a1".into(),
            role: hermes_types::Role::Assistant,
            content: Some("Hier ist die Lösung mit Umlauten äöü und Geheimnis sk-ant-api03-secret12345678901234567890.".into()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            reasoning: Some("Kurzer Gedankengang.".into()),
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let _r1 = db.append_message("exp_msg_1", &m1).unwrap();
        let r2 = db.append_message("exp_msg_1", &m2).unwrap();

        for (fmt, marker) in [
            ("md", "Hier ist die Lösung"),
            ("html", "<!DOCTYPE html>"),
            ("txt", "[HERMES |"),
            ("rtf", "{\\rtf1\\ansi"),
            ("json", "\"messages\""),
        ] {
            let res = build_session_export_filtered(
                &db,
                "exp_msg_1",
                &SessionExportOptions {
                    format: fmt.to_string(),
                    include_tools: true,
                    include_reasoning: true,
                    redact: true,
                },
                Some(r2),
            )
            .expect("single-message export must succeed");
            assert_eq!(res["format"], fmt);
            assert_eq!(res["message_id"], r2);
            let fname = res["filename"].as_str().unwrap_or("");
            assert!(fname.ends_with(&format!("-msg-{r2}.{fmt}")), "unexpected filename: {fname}");
            let body = res["content"].as_str().unwrap_or("");
            assert!(body.contains(marker), "missing marker {marker} in {fmt}: {body}");
            assert!(!body.contains("Bitte fasse zusammen"), "must export only target message in {fmt}");
            assert!(!body.contains("sk-ant-api03-secret"), "must redact secret in {fmt}");
        }
    }

    #[test]
    fn v0518_export_defaults_to_without_thinking_and_strips_inline_think_blocks() {
        assert!(!SessionExportOptions::default().include_reasoning);

        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.create_session("exp_think_1", "desktop", Some("qwen4")).unwrap();
        let msg = hermes_types::Message {
            id: "a-think".into(),
            role: hermes_types::Role::Assistant,
            content: Some("<think>Geheime Zwischenüberlegung</think>\n\nHier ist die klare Antwort.\n\n<thought>Noch ein Gedanke</thought>Fertig.".into()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            reasoning: Some("Separates Reasoning-Feld".into()),
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let r1 = db.append_message("exp_think_1", &msg).unwrap();

        // Default (include_reasoning: false) omits both `reasoning` field and inline `<think>`/`<thought>` across all 5 formats
        for fmt in ["md", "html", "txt", "rtf", "json"] {
            let res = build_session_export_filtered(
                &db,
                "exp_think_1",
                &SessionExportOptions {
                    format: fmt.to_string(),
                    ..Default::default()
                },
                Some(r1),
            )
            .expect("export without thinking must succeed");
            let body = res["content"].as_str().unwrap_or("");
            assert!(body.contains("Hier ist die klare Antwort."), "missing answer in {fmt}: {body}");
            assert!(!body.contains("Separates Reasoning-Feld"), "reasoning leaked in {fmt}: {body}");
            assert!(!body.contains("Geheime Zwischenüberlegung"), "inline <think> leaked in {fmt}: {body}");
            assert!(!body.contains("Noch ein Gedanke"), "inline <thought> leaked in {fmt}: {body}");
        }

        // Explicit opt-in (include_reasoning: true) preserves reasoning
        let with_think = build_session_export_filtered(
            &db,
            "exp_think_1",
            &SessionExportOptions {
                format: "md".to_string(),
                include_tools: true,
                include_reasoning: true,
                redact: true,
            },
            Some(r1),
        )
        .unwrap();
        let body = with_think["content"].as_str().unwrap_or("");
        assert!(body.contains("Separates Reasoning-Feld"));
        assert!(body.contains("Hier ist die klare Antwort."));

        // Audit MEDIUM-2: Code blocks and inline backtick spans discussing `<think>` must remain intact,
        // while orphan closing `</think>` outside code strips leading template reasoning cleanly.
        let code_sample = "Nutze `<think>` Tags:\n```html\n<think>beispiel im codeblock\n```\nFertig.";
        assert_eq!(strip_inline_thinking_for_export(code_sample), code_sample);
        let orphan_sample = "Versteckte Template-Überlegung\n</think>\nEigentliche Antwort.";
        assert_eq!(strip_inline_thinking_for_export(orphan_sample), "Eigentliche Antwort.");
    }

    #[tokio::test]
    async fn v061_export_compaction_summary_collapsible_tool_args_fork_divider_clean_slug_and_dedup_save() {
        // 1. Slug condensation + German umlaut transliteration + clean boundary trim
        let slug_path = sanitize_export_slug(r"D:\Projects\AcmeCorp\CustomApp\acme-module Merge");
        assert!(
            slug_path.contains("CustomApp-acme-module"),
            "leading drive path should condense to last 2 segments: {slug_path}"
        );
        assert!(!slug_path.starts_with("D_"), "drive letter noise should be removed: {slug_path}");
        let slug_umlaut = sanitize_export_slug("Bitte für vollständigen Audit — Test");
        assert!(
            slug_umlaut.contains("fuer-vollstaendigen-Audit"),
            "umlauts should transliterate cleanly: {slug_umlaut}"
        );
        assert!(
            !slug_umlaut.ends_with('-') && !slug_umlaut.ends_with('_'),
            "slug must not end with dash/underscore: {slug_umlaut}"
        );

        // 2. Parent + Fork session with compaction summary, deactivated row, CRLF, and long tool args
        let tmp = tempfile::tempdir().unwrap();
        let db = std::sync::Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("sessions.export_dir", &tmp.path().to_string_lossy()).unwrap();
        db.create_session("parent_v061", "desktop", Some("qwen4")).unwrap();
        db.update_session_title("parent_v061", "Acme Prüfung").unwrap();
        let earlier = chrono::Utc::now() - chrono::Duration::seconds(30);
        let r_deleted = db
            .append_message(
                "parent_v061",
                &hermes_types::Message {
                    id: "u_del".into(),
                    role: hermes_types::Role::User,
                    content: Some("SECRET_USER_DELETED_NEVER_LEAK".into()),
                    reasoning: None,
                    tool_calls: None,
                    tool_call_id: None,
                    name: None,
                    attachments: None,
                    timestamp: earlier,
                },
            )
            .unwrap();
        db.deactivate_messages("parent_v061", &[r_deleted]).unwrap();
        db.append_message(
            "parent_v061",
            &hermes_types::Message {
                id: "sys_comp".into(),
                role: hermes_types::Role::System,
                content: Some("[CONTEXT-COMPACTION]\r\nWichtige Zusammenfassung Zeile 1\r\nZeile 2".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: earlier + chrono::Duration::seconds(1),
            },
        )
        .unwrap();
        let long_arg = serde_json::json!({ "path": "C:/demo/a.cs", "patch": "X".repeat(260) }).to_string();
        db.append_message(
            "parent_v061",
            &hermes_types::Message {
                id: "a_pre".into(),
                role: hermes_types::Role::Assistant,
                content: Some("Vor Fork\r\nZeile 2".into()),
                reasoning: None,
                tool_calls: Some(vec![hermes_types::ToolCall {
                    id: "tc_1".into(),
                    call_type: "function".into(),
                    function: hermes_types::FunctionCall {
                        name: "patch".into(),
                        arguments: long_arg,
                    },
                }]),
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: earlier + chrono::Duration::seconds(2),
            },
        )
        .unwrap();

        let fork_id = "fork_v061_abc123".to_string();
        db.fork_session_with_options(
            "parent_v061",
            &fork_id,
            None,
            Some("Acme Prüfung Fork"),
            None,
        )
        .unwrap();
        db.append_message(
            &fork_id,
            &hermes_types::Message {
                id: "u_post".into(),
                role: hermes_types::Role::User,
                content: Some("Nach dem Fork weiter".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now() + chrono::Duration::seconds(2),
            },
        )
        .unwrap();

        let md_val = build_session_export_filtered(
            &db,
            &fork_id,
            &SessionExportOptions {
                format: "md".into(),
                include_tools: true,
                include_reasoning: false,
                redact: true,
            },
            None,
        )
        .unwrap();
        let md = md_val["content"].as_str().unwrap();
        assert!(md.contains("Wichtige Zusammenfassung Zeile 1"), "compaction summary must render in MD: {md}");
        assert!(!md.contains("SECRET_USER_DELETED_NEVER_LEAK"), "deactivated row must never leak");
        assert!(!md.contains('\r'), "CRLF/CR must be normalized in MD export");
        assert!(md.contains("Vollständige Tool-Argumente: patch"), "long tool args must emit collapsible details: {md}");
        assert!(md.contains("Fork-Punkt"), "forked session must render Fork-Punkt divider: {md}");
        let fname = md_val["filename"].as_str().unwrap();
        let sid6 = short_session_export_tag(&fork_id);
        assert!(fname.contains(&format!("-{sid6}.md")), "filename should contain 6-char session tag: {fname}");

        for fmt in ["html", "txt", "rtf"] {
            let v = build_session_export_filtered(
                &db,
                &fork_id,
                &SessionExportOptions {
                    format: fmt.into(),
                    include_tools: true,
                    include_reasoning: false,
                    redact: true,
                },
                None,
            )
            .unwrap();
            let body = v["content"].as_str().unwrap();
            assert!(body.contains("Wichtige Zusammenfassung"), "compaction summary missing in {fmt}");
            assert!(body.contains("Fork-Punkt"), "Fork-Punkt divider missing in {fmt}");
            assert!(!body.contains("SECRET_USER_DELETED_NEVER_LEAK"), "deactivated row leaked in {fmt}");
        }

        // 3. Duplicate-save suppression reuses unchanged file in place and increments `-2` when content changes
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, db.clone(), remote, 0);

        let Json(save1) = sessions_export_save_handler(
            State(state.clone()),
            Path(fork_id.clone()),
            Query(SessionExportQuery { format: Some("md".into()), ..Default::default() }),
        )
        .await;
        assert_eq!(save1["ok"], true, "{save1}");
        assert_eq!(save1["reused_unchanged"], false, "{save1}");

        let Json(save2) = sessions_export_save_handler(
            State(state.clone()),
            Path(fork_id.clone()),
            Query(SessionExportQuery { format: Some("md".into()), ..Default::default() }),
        )
        .await;
        assert_eq!(save2["ok"], true, "{save2}");
        assert_eq!(save2["reused_unchanged"], true, "{save2}");
        assert_eq!(save2["filename"], save1["filename"], "unchanged export must reuse same file");

        db.append_message(
            &fork_id,
            &hermes_types::Message {
                id: "u_post_2".into(),
                role: hermes_types::Role::User,
                content: Some("Neue Nachricht erzeugt neue Datei".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now() + chrono::Duration::seconds(3),
            },
        )
        .unwrap();
        let Json(save3) = sessions_export_save_handler(
            State(state),
            Path(fork_id),
            Query(SessionExportQuery { format: Some("md".into()), ..Default::default() }),
        )
        .await;
        assert_eq!(save3["ok"], true, "{save3}");
        assert_eq!(save3["reused_unchanged"], false, "{save3}");
        assert_ne!(save3["filename"], save1["filename"], "changed content must create new -2 file");
    }

    #[test]
    fn v062_export_html_renders_attachments_runtime_deltas_and_single_msg_tokens() {
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        let sid = "sess-v062-export-001";
        db.ensure_session(sid, "chat", Some("qwen4")).unwrap();
        db.update_session_title(sid, "Acme Export Parity").unwrap();
        db.record_session_usage(sid, "qwen4", 12000, 800).unwrap();

        let u_row = db
            .append_message(
                sid,
                &hermes_types::Message {
                    id: "u-exp-1".into(),
                    role: hermes_types::Role::User,
                    content: Some("Prüfe Anhang\0\0\0mit NULs".into()),
                    reasoning: None,
                    tool_calls: None,
                    tool_call_id: None,
                    name: None,
                    attachments: Some(vec![hermes_types::Attachment {
                        name: Some("screen_01.png".into()),
                        mime: Some("image/png".into()),
                        size: Some(4096),
                        data_url: String::new(),
                        text_content: None,
                        local_path: None,
                    }]),
                    timestamp: chrono::Utc::now(),
                },
            )
            .unwrap();
        let _ = u_row;
        db.save_message_runtime_delta(sid, "u-exp-1", "[RUNTIME-UPDATE]\n- Live-PC / Lease: Stufe 1 AKTIV")
            .unwrap();
        let a_row = db
            .append_message(
                sid,
                &hermes_types::Message {
                    id: "a-exp-1".into(),
                    role: hermes_types::Role::Assistant,
                    content: Some("Alles ok".into()),
                    reasoning: None,
                    tool_calls: None,
                    tool_call_id: None,
                    name: None,
                    attachments: None,
                    timestamp: chrono::Utc::now() + chrono::Duration::seconds(1),
                },
            )
            .unwrap();
        db.set_message_meta(
            a_row,
            &hermes_state::MessageMeta {
                model: Some("qwen4".into()),
                prompt_tokens: Some(500),
                completion_tokens: Some(42),
                tps: Some(38.0),
            },
        )
        .unwrap();

        let opts_html = SessionExportOptions {
            format: "html".into(),
            include_tools: true,
            include_reasoning: false,
            redact: false,
        };
        let html_exp = build_session_export_filtered(&db, sid, &opts_html, None).unwrap();
        let html_body = html_exp["content"].as_str().unwrap();
        assert!(html_body.contains("screen_01.png"), "HTML export must render attachments: {html_body}");
        assert!(html_body.contains("Laufzeit-/Berechtigungs-Update"), "HTML export must render runtime deltas: {html_body}");
        assert!(html_body.contains("Rainbow Hermes:"), "HTML export must include version header: {html_body}");
        assert!(!html_body.contains('\0'), "HTML export must strip raw NUL bytes");

        // Single-message export uses per-message token stats (500 in / 42 out), NOT full-session 12000/800
        let single_html =
            build_session_export_filtered(&db, sid, &opts_html, Some(a_row)).unwrap();
        let single_body = single_html["content"].as_str().unwrap();
        assert!(single_body.contains("500 in / 42 out"), "single-msg export must use per-message tokens: {single_body}");
        assert!(!single_body.contains("12000 in"), "single-msg export must not print session totals: {single_body}");

        // Subfolder -> project-root promotion via .sln marker
        let tmp = tempfile::tempdir().unwrap();
        let repo_root = tmp.path().join("acme_solution");
        let sub_dir = repo_root.join("Fibu");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(repo_root.join("Acme.sln"), "Microsoft Visual Studio Solution File").unwrap();
        let g = hermes_tools::GuardrailConfig::default();
        let promoted = crate::gateway_server::GatewayServer::promote_candidate_to_project_root(
            &g,
            &sub_dir.to_string_lossy(),
        );
        assert!(
            promoted.to_ascii_lowercase().ends_with("acme_solution"),
            "subfolder under .sln root must promote to project root, got: {promoted}"
        );
    }

    #[test]
    fn v063_markdown_export_defers_tool_details_pretty_prints_json_and_fences_runtime_update() {
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        let sid = "sess-v063-md-export";
        db.ensure_session(sid, "chat", Some("qwen4")).unwrap();
        db.append_message(
            sid,
            &hermes_types::Message {
                id: "u-md-1".into(),
                role: hermes_types::Role::User,
                content: Some("Teste Export".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )
        .unwrap();
        db.save_message_runtime_delta(sid, "u-md-1", "[RUNTIME-UPDATE]\n- Lease aktiv")
            .unwrap();

        let long_args = serde_json::json!({
            "action": "spawn",
            "role": "lesen",
            "goal": "A".repeat(220)
        })
        .to_string();
        db.append_message(
            sid,
            &hermes_types::Message {
                id: "a-md-1".into(),
                role: hermes_types::Role::Assistant,
                content: Some("Starte Tools".into()),
                reasoning: None,
                tool_calls: Some(vec![
                    hermes_types::ToolCall {
                        id: "tc-1".into(),
                        call_type: "function".into(),
                        function: hermes_types::FunctionCall {
                            name: "delegate_task".into(),
                            arguments: long_args,
                        },
                    },
                    hermes_types::ToolCall {
                        id: "tc-2".into(),
                        call_type: "function".into(),
                        function: hermes_types::FunctionCall {
                            name: "fs_list".into(),
                            arguments: r#"{"path":"/sandbox"}"#.into(),
                        },
                    },
                ]),
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now() + chrono::Duration::seconds(1),
            },
        )
        .unwrap();
        db.append_message(
            sid,
            &hermes_types::Message {
                id: "t-md-1".into(),
                role: hermes_types::Role::Tool,
                content: Some(r#"{"ok":true,"status":"queued","delegation_id":"del-1"}"#.into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: Some("tc-1".into()),
                name: Some("delegate_task".into()),
                attachments: None,
                timestamp: chrono::Utc::now() + chrono::Duration::seconds(2),
            },
        )
        .unwrap();

        let opts = SessionExportOptions {
            format: "md".into(),
            include_tools: true,
            include_reasoning: false,
            redact: false,
        };
        let exp = build_session_export_filtered(&db, sid, &opts, None).unwrap();
        let md = exp["content"].as_str().unwrap();

        // 1) [RUNTIME-UPDATE] fenced in ```text
        assert!(
            md.contains("```text\n[RUNTIME-UPDATE]"),
            "runtime delta must be wrapped in ```text fence: {md}"
        );
        // 2) Both `- tool` bullets appear BEFORE the deferred `<details>` tool-arg block
        let pos_bullet_1 = md.find("- `delegate_task`").expect("first tool bullet");
        let pos_bullet_2 = md.find("- `fs_list`").expect("second tool bullet");
        let pos_details = md
            .find("<summary>📋 Vollständige Tool-Argumente: delegate_task</summary>")
            .expect("deferred tool arg details");
        assert!(
            pos_bullet_1 < pos_bullet_2 && pos_bullet_2 < pos_details,
            "tool-arg <details> must appear AFTER all tool bullets: {md}"
        );
        // 3) JSON tool result pretty-printed inside ```json fence
        assert!(
            md.contains("```json\n{\n"),
            "JSON tool output must be pretty-printed in ```json fence: {md}"
        );
    }
}
