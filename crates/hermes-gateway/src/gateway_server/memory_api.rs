use super::{AppState, GatewayServer};
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use super::types::{MemoryQuery, MemorySaveRequest};

impl GatewayServer {
    /// H-02: Reduziert einen Memory-Dateizugriff auf eine strenge Allowlist bekannter Persona-/Memory-Dateien.
    pub(super) fn sanitize_memory_filename(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
            return None;
        }
        match trimmed {
            "MEMORY.md" | "SOUL.md" | "USER.md" | "AGENTS.md" | "CLAUDE.md" | "TOOLS.md"
            | "IDENTITY.md" | "HEARTBEAT.md" => Some(trimmed.to_string()),
            _ => None,
        }
    }

    pub(super) fn default_memory_template(file: &str) -> String {
        match file {
            "SOUL.md" => "# Hermes — Agent Soul & Operational Directives\n\nDu bist Hermes, ein autonomer AI Coding Agent in 100% nativem Rust.".to_string(),
            "AGENTS.md" => "# Agent-Regeln (AGENTS.md)\n\n<!-- Definiere hier allgemeine Arbeitsanweisungen, Coding-Standards und Tool-Präferenzen für dieses Profil oder global. -->\n".to_string(),
            "USER.md" => "# Benutzerprofil (USER.md)\n\n<!-- Notiere hier dauerhafte Präferenzen, Name/Rolle, bevorzugte Sprache und Kontext über den Benutzer. -->\n".to_string(),
            _ => "# Langzeitgedächtnis (MEMORY.md)\n\n- Projekt: Rusty Hermes ☤\n- Ziel: 100% Rust-Parität\n- Architektur: Axum Gateway + Embedded SPA + SQLite WAL".to_string(),
        }
    }

    pub(super) fn global_memory_dirs() -> Vec<std::path::PathBuf> {
        let mut dirs = Vec::new();
        if let Ok(rh) = std::env::var("RUSTY_HERMES_HOME")
            && !rh.trim().is_empty()
        {
            dirs.push(std::path::PathBuf::from(rh.trim()));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA")
            && !local_app.trim().is_empty()
        {
            let p = std::path::PathBuf::from(local_app.trim()).join("rusty-hermes");
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        if let Ok(user_home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
            && !user_home.trim().is_empty()
        {
            let p = std::path::PathBuf::from(user_home.trim()).join(".hermes");
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        dirs
    }

    pub(super) async fn memory_get_handler(
        State(state): State<AppState>,
        Query(query): Query<MemoryQuery>,
    ) -> Json<serde_json::Value> {
        let raw_file = query.file.unwrap_or_else(|| "MEMORY.md".to_string());
        // H-02: Nur reine Dateinamen erlaubt — verhindert beliebiges Datei-Lesen über den API-Pfad.
        let target_file = match Self::sanitize_memory_filename(&raw_file) {
            Some(f) => f,
            None => {
                return Json(
                    json!({ "ok": false, "error": "Ungültiger Dateiname für Memory-Zugriff" }),
                );
            }
        };
        let current_db = state.db.current();
        let active_profile = current_db.profile_name();
        let profile_target = current_db.profile_file(&target_file);
        let global_dirs = Self::global_memory_dirs();
        let default_save_path = profile_target
            .clone()
            .or_else(|| global_dirs.first().map(|d| d.join(&target_file)))
            .unwrap_or_else(|| std::path::PathBuf::from(&target_file));

        let workspace_candidate = || -> Option<std::path::PathBuf> {
            if !matches!(target_file.as_str(), "AGENTS.md" | "CLAUDE.md") {
                return None;
            }
            let ws = current_db
                .get_config("terminal.cwd")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && std::path::Path::new(s).is_dir())
                .map(std::path::PathBuf::from)
                .or_else(|| std::env::current_dir().ok())?;
            Some(ws.join(&target_file))
        };

        let mut found_content: Option<String> = None;
        let mut scope = "template";
        let mut exists = false;
        let mut resolved_path = default_save_path.clone();

        if let Some(ref p) = profile_target {
            if p.is_file()
                && let Ok(content) = std::fs::read_to_string(p)
            {
                found_content = Some(content);
                scope = "profile";
                exists = true;
                resolved_path = p.clone();
            } else {
                for dir in &global_dirs {
                    let cand = dir.join(&target_file);
                    if cand.is_file()
                        && let Ok(content) = std::fs::read_to_string(&cand)
                        && !content.trim().is_empty()
                    {
                        found_content = Some(content);
                        scope = "inherited";
                        exists = false;
                        resolved_path = cand;
                        break;
                    }
                }
                if found_content.is_none()
                    && let Some(cand) = workspace_candidate()
                    && cand.is_file()
                    && let Ok(content) = std::fs::read_to_string(&cand)
                    && !content.trim().is_empty()
                {
                    found_content = Some(content);
                    scope = "workspace";
                    exists = false;
                    resolved_path = cand;
                }
            }
        } else {
            for dir in &global_dirs {
                let cand = dir.join(&target_file);
                if cand.is_file()
                    && let Ok(content) = std::fs::read_to_string(&cand)
                {
                    found_content = Some(content);
                    scope = "global";
                    exists = true;
                    resolved_path = cand;
                    break;
                }
            }
            if found_content.is_none()
                && let Some(cand) = workspace_candidate()
                && cand.is_file()
                && let Ok(content) = std::fs::read_to_string(&cand)
                && !content.trim().is_empty()
            {
                found_content = Some(content);
                scope = "workspace";
                exists = true;
                resolved_path = cand;
            }
        }

        let content = found_content.unwrap_or_else(|| Self::default_memory_template(&target_file));
        Json(json!({
            "ok": true,
            "file": target_file,
            "content": content,
            "profile": active_profile,
            "scope": scope,
            "exists": exists,
            "path": resolved_path.to_string_lossy().to_string(),
            "save_path": default_save_path.to_string_lossy().to_string(),
        }))
    }

    pub(super) async fn memory_save_handler(
        State(state): State<AppState>,
        Json(req): Json<MemorySaveRequest>,
    ) -> Json<serde_json::Value> {
        // H-02: Sanitizing + Schreibschutz auf die bekannten Hermes-Datenverzeichnisse (früher beliebiger Pfad)
        let file = match Self::sanitize_memory_filename(&req.file) {
            Some(f) => f,
            None => {
                return Json(
                    json!({ "ok": false, "error": "Ungültiger Dateiname für Memory-Save" }),
                );
            }
        };
        let current_db = state.db.current();
        let active_profile = current_db.profile_name();

        // Aktives Profil: SOUL.md/AGENTS.md/USER.md/MEMORY.md gehört zum Profil (profiles/<active>/).
        if let Some(profile_dest) = current_db.profile_file(&file) {
            if let Some(parent) = profile_dest.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            match hermes_tools::memory::write_memory_file_atomic(&profile_dest, &req.content) {
                Ok(()) => {
                    let dest_str = profile_dest.to_string_lossy().to_string();
                    return Json(json!({
                        "ok": true,
                        "file": file,
                        "profile": active_profile,
                        "path": dest_str,
                        "message": format!("{} im aktiven Profil gespeichert.", file),
                        "paths": [dest_str]
                    }));
                }
                Err(e) => {
                    return Json(
                        json!({ "ok": false, "error": format!("Profil-Datei konnte nicht geschrieben werden: {}", e) }),
                    );
                }
            }
        }

        let mut written: Vec<String> = Vec::new();
        for dir in Self::global_memory_dirs() {
            let _ = std::fs::create_dir_all(&dir);
            let dest = dir.join(&file);
            if hermes_tools::memory::write_memory_file_atomic(&dest, &req.content).is_ok() {
                written.push(dest.to_string_lossy().to_string());
                break;
            }
        }

        if written.is_empty() {
            return Json(
                json!({ "ok": false, "error": "Kein schreibbares Hermes-Datenverzeichnis gefunden" }),
            );
        }
        let primary_path = written.first().cloned().unwrap_or_default();
        Json(json!({
            "ok": true,
            "file": file,
            "profile": active_profile,
            "path": primary_path,
            "message": format!("{} erfolgreich gespeichert.", file),
            "paths": written
        }))
    }

}
