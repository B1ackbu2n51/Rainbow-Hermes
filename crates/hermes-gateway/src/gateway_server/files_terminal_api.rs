use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use super::types::{
    DirQuery, ExecRequest, FileQuery, FileWriteRequest, PickFolderRequest, SetCwdRequest,
    SetSessionCwdRequest, WorkspacesUpdateRequest,
};

impl GatewayServer {
    pub(super) async fn terminal_exec_handler(
        State(state): State<AppState>,
        Json(req): Json<ExecRequest>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        if let Some(reason) = guardrails.destructive_block_reason(&req.cmd) {
            return Json(json!({
                "ok": false,
                "output": reason,
                "code": -1
            }));
        }
        if let Some(reason) = guardrails.command_blocked_path_reason(&req.cmd) {
            return Json(json!({
                "ok": false,
                "output": reason,
                "code": -1
            }));
        }
        if let Some(ref d) = req.dir
            && !d.trim().is_empty()
            && guardrails.path_blocked(d)
        {
            return Json(json!({
                "ok": false,
                "output": format!("Pfad ist gesperrt (permissions.blocked_paths): {}", d),
                "code": -1
            }));
        }
        let backend = hermes_tools::sandbox::SandboxBackend::from_configs(&configs);
        let limits = hermes_tools::sandbox::SandboxLimits::from_configs(&configs);
        match hermes_tools::ToolExecutor::execute_sandboxed_command(
            &req.cmd,
            req.dir.as_deref(),
            &backend,
            &limits,
            hermes_tools::DEFAULT_TIMEOUT_SECS,
        )
        .await
        {
            // M-02: Echter Exit-Code statt immer 0 + Secret-Redaction im Output
            Ok(out) => Json(json!({
                "ok": out.exit_code == 0,
                "output": guardrails.redact_output(&out.output),
                "code": out.exit_code
            })),
            Err(e) => Json(json!({
                "ok": false,
                "output": format!("Fehler bei Befehlsausführung: {}", e),
                "code": -1
            })),
        }
    }

    fn record_workspace_audit(
        state: &AppState,
        session_id: Option<&str>,
        action: &str,
        detail: &str,
    ) {
        if let Err(e) = state.db.current().record_audit_event(
            session_id,
            "workspace",
            action,
            None,
            Some("mutating"),
            detail,
        ) {
            hermes_state::runtime_log::append_log(
                "WARN",
                "audit",
                &format!(
                    "Workspace-Audit-Eintrag fehlgeschlagen (action='{action}', session={session_id:?}): {e}"
                ),
            );
        }
    }

    pub(super) async fn files_list_handler(
        State(state): State<AppState>,
        Query(query): Query<DirQuery>,
    ) -> Json<serde_json::Value> {
        let root = match query.path.as_deref().map(str::trim) {
            None | Some("") | Some(".") => Self::effective_global_cwd_and_extras(&state).0,
            Some(p) => {
                let path_obj = std::path::Path::new(p);
                if path_obj.is_absolute() {
                    p.to_string()
                } else {
                    std::path::PathBuf::from(Self::effective_global_cwd_and_extras(&state).0)
                        .join(path_obj)
                        .to_string_lossy()
                        .to_string()
                }
            }
        };
        let root_path = std::path::Path::new(&root);
        if crate::is_unsafe_unc_or_device_path(root_path) {
            return Json(json!({
                "ok": false,
                "error": format!("UNC-/Device-Pfad nicht erlaubt: {}", root),
                "entries": []
            }));
        }
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let canon_blocked = std::fs::canonicalize(root_path).ok().is_some_and(|cp| {
            let s = cp.to_string_lossy();
            let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
            guardrails.path_blocked(&s) || guardrails.path_blocked(stripped)
        });
        if guardrails.path_blocked(&root) || canon_blocked {
            return Json(json!({
                "ok": false,
                "error": format!("Pfad ist gesperrt (permissions.blocked_paths): {}", root),
                "entries": []
            }));
        }
        let mut entries = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&root) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let is_dir = entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                entries.push(json!({
                    "name": name,
                    "is_dir": is_dir,
                    "size": size
                }));
            }
        }
        Json(json!({ "entries": entries }))
    }

    pub(super) async fn files_read_handler(
        State(state): State<AppState>,
        Query(query): Query<FileQuery>,
    ) -> Json<serde_json::Value> {
        let raw_path = if query.path.trim().to_ascii_lowercase().starts_with("file:") {
            hermes_tools::desktop_ui::local_fs_path(&query.path)
                .unwrap_or_else(|| std::path::PathBuf::from(&query.path))
        } else {
            std::path::PathBuf::from(&query.path)
        };
        let resolved_path = if raw_path.is_absolute() || crate::is_unsafe_unc_or_device_path(&raw_path) {
            raw_path
        } else {
            std::path::PathBuf::from(Self::effective_global_cwd_and_extras(&state).0).join(raw_path)
        };
        if crate::is_unsafe_unc_or_device_path(&resolved_path) {
            return Json(json!({
                "ok": false,
                "error": format!("UNC-/Device-Pfad nicht erlaubt: {}", resolved_path.display())
            }));
        }
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let resolved_str = resolved_path.to_string_lossy();
        let canon_blocked = std::fs::canonicalize(&resolved_path).ok().is_some_and(|cp| {
            let s = cp.to_string_lossy();
            let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
            guardrails.path_blocked(&s) || guardrails.path_blocked(stripped)
        });
        if guardrails.path_blocked(&resolved_str) || canon_blocked {
            return Json(json!({
                "ok": false,
                "error": format!("Pfad ist gesperrt (permissions.blocked_paths): {}", resolved_str)
            }));
        }
        // H-01: Bounded Read (max. 1 MB + 4 Bytes für saubere UTF-8-Grenze statt unbegrenztem read_to_string)
        const MAX_PREVIEW_BYTES: usize = 1_048_576;
        let mut file = match std::fs::File::open(&resolved_path) {
            Ok(f) => f,
            Err(e) => return Json(json!({ "ok": false, "error": e.to_string() })),
        };
        let mut buf = Vec::new();
        {
            use std::io::Read;
            if let Err(e) = file.by_ref().take((MAX_PREVIEW_BYTES + 4) as u64).read_to_end(&mut buf) {
                return Json(json!({ "ok": false, "error": e.to_string() }));
            }
        }
        if buf.len() > MAX_PREVIEW_BYTES {
            let mut end = MAX_PREVIEW_BYTES;
            while end > 0 && (buf[end] & 0xC0) == 0x80 {
                end -= 1;
            }
            buf.truncate(end);
        }
        let clipped = String::from_utf8_lossy(&buf).into_owned();
        let mtime_ms = std::fs::metadata(&resolved_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64);
        Json(json!({ "ok": true, "content": clipped, "mtime_ms": mtime_ms }))
    }

    pub(super) async fn files_write_handler(
        State(state): State<AppState>,
        Json(req): Json<FileWriteRequest>,
    ) -> Json<serde_json::Value> {
        let raw_target = std::path::PathBuf::from(&req.path);
        if crate::is_unsafe_unc_or_device_path(&raw_target) {
            return Json(json!({
                "ok": false,
                "error": format!("UNC-/Device-Pfad nicht erlaubt: {}", req.path)
            }));
        }
        let target = if raw_target.is_absolute() {
            raw_target
        } else {
            let base_dir = req
                .session_id
                .as_deref()
                .and_then(|sid| state.db.get_session_cwd(sid).ok().flatten())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Self::effective_global_cwd_and_extras(&state).0);
            std::path::PathBuf::from(base_dir).join(raw_target)
        };
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let path_or_stripped_blocked = |cp: &std::path::Path| -> bool {
            let s = cp.to_string_lossy();
            let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
            guardrails.path_blocked(&s) || guardrails.path_blocked(stripped)
        };
        let canon_target_blocked = std::fs::canonicalize(&target)
            .ok()
            .is_some_and(|cp| path_or_stripped_blocked(&cp));
        let canon_parent_blocked = {
            let mut cur = target.parent();
            let mut tail: Vec<std::ffi::OsString> = target
                .file_name()
                .map(|f| vec![f.to_os_string()])
                .unwrap_or_default();
            let mut blocked = false;
            while let Some(p) = cur {
                if let Ok(cp) = std::fs::canonicalize(p) {
                    if path_or_stripped_blocked(&cp) {
                        blocked = true;
                    } else {
                        let mut full = cp;
                        for part in tail.iter().rev() {
                            full.push(part);
                        }
                        if path_or_stripped_blocked(&full) {
                            blocked = true;
                        }
                    }
                    break;
                }
                if let Some(name) = p.file_name() {
                    tail.push(name.to_os_string());
                }
                cur = p.parent();
            }
            blocked
        };
        if guardrails.path_blocked(&req.path) || canon_target_blocked || canon_parent_blocked {
            return Json(json!({
                "ok": false,
                "error": format!("Pfad ist gesperrt (permissions.blocked_paths): {}", req.path)
            }));
        }
        let mut allowed_roots = ArtifactsManager::search_dirs();
        if let Ok(cwd) = std::env::current_dir() {
            allowed_roots.push(cwd);
        }
        if let Ok(Some(cfg_cwd)) = state.db.get_config("terminal.cwd") {
            allowed_roots.push(std::path::PathBuf::from(cfg_cwd));
        }
        if let Ok(Some(raw_ws)) = state.db.get_config("terminal.workspace_dirs") {
            for extra in hermes_tools::guardrails::parse_workspace_dirs(&raw_ws) {
                allowed_roots.push(std::path::PathBuf::from(extra));
            }
        }
        if let Some(ref sid) = req.session_id
            && let Ok(Some(scwd)) = state.db.get_session_cwd(sid)
        {
            allowed_roots.push(std::path::PathBuf::from(scwd));
        }
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME") {
            allowed_roots.push(std::path::PathBuf::from(v));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            allowed_roots.push(std::path::PathBuf::from(local_app).join("rusty-hermes"));
        }
        if let Ok(h) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            allowed_roots.push(std::path::PathBuf::from(h).join(".hermes"));
        }

        if !crate::canonical_path_within(&target, &allowed_roots) {
            return Json(json!({
                "ok": false,
                "error": "Pfad liegt außerhalb der erlaubten Arbeitsverzeichnisse."
            }));
        }

        if let Some(expected_ms) = req.expected_mtime_ms
            && let Ok(meta) = std::fs::metadata(&target)
            && let Ok(mod_t) = meta.modified()
            && let Ok(dur) = mod_t.duration_since(std::time::UNIX_EPOCH)
        {
            let current_ms = dur.as_millis() as u64;
            if current_ms.abs_diff(expected_ms) > 1500 {
                return Json(json!({
                    "ok": false,
                    "conflict": true,
                    "current_mtime_ms": current_ms,
                    "error": "Datei wurde zwischenzeitlich extern geändert."
                }));
            }
        }

        if let Some(parent) = target.parent()
            && !parent.exists()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            return Json(json!({ "ok": false, "error": e.to_string() }));
        }

        match std::fs::write(&target, &req.content) {
            Ok(_) => {
                let mtime_ms = std::fs::metadata(&target)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64);
                Json(json!({
                    "ok": true,
                    "path": target.to_string_lossy().to_string(),
                    "mtime_ms": mtime_ms
                }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    fn validate_workspace_dir_candidate(
        guardrails: &hermes_tools::GuardrailConfig,
        raw_path: &str,
    ) -> Result<String, String> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() || trimmed.contains(['\0', '\n', '\r']) {
            return Err("Bitte einen gültigen Verzeichnispfad angeben.".to_string());
        }
        let target = std::path::Path::new(trimmed);
        if crate::is_unsafe_unc_or_device_path(target) {
            return Err(format!("UNC-/Device-Pfad nicht erlaubt: {trimmed}"));
        }
        if guardrails.path_blocked(trimmed) {
            return Err(format!(
                "Pfad ist gesperrt (permissions.blocked_paths): {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_attachments_root(trimmed) {
            return Err(format!(
                "Chat-Anhangsverzeichnis (/attachments) oder ein Überordner davon darf nicht als Arbeitsverzeichnis freigegeben werden: {trimmed}"
            ));
        }
        if !target.exists() || !target.is_dir() {
            return Err(format!(
                "Pfad '{trimmed}' existiert nicht oder ist kein Verzeichnis."
            ));
        }
        let canon = target
            .canonicalize()
            .map(|p| p.to_string_lossy().replace(r"\\?\", ""))
            .map_err(|e| format!("Pfad '{trimmed}' konnte nicht kanonisiert werden: {e}"))?;
        if guardrails.path_blocked(&canon) {
            return Err(format!(
                "Kanonisches Ziel ist gesperrt (permissions.blocked_paths): {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_attachments_root(&canon) {
            return Err(format!(
                "Kanonisches Ziel überlappt das isolierte Chat-Anhangsverzeichnis (/attachments): {trimmed}"
            ));
        }
        Ok(canon)
    }

    fn effective_global_cwd_and_extras(state: &AppState) -> (String, Vec<String>, Vec<String>) {
        let current = std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| ".".to_string());
        let configured = state
            .db
            .get_config("terminal.cwd")
            .unwrap_or(None)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let effective = configured.unwrap_or(current);
        let extra_dirs = state
            .db
            .get_config("terminal.workspace_dirs")
            .unwrap_or(None)
            .map(|raw| hermes_tools::guardrails::parse_workspace_dirs(&raw))
            .unwrap_or_default();
        let mut all_dirs = vec![effective.clone()];
        for d in &extra_dirs {
            if !all_dirs.iter().any(|e| e.eq_ignore_ascii_case(d)) {
                all_dirs.push(d.clone());
            }
        }
        (effective, extra_dirs, all_dirs)
    }

    pub(super) async fn cwd_get_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let (effective, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
        Json(json!({
            "ok": true,
            "cwd": effective,
            "exists": std::path::Path::new(&effective).exists(),
            "extra_dirs": extra_dirs,
            "all_dirs": all_dirs,
        }))
    }

    pub(super) async fn cwd_set_handler(
        State(state): State<AppState>,
        Json(req): Json<SetCwdRequest>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let canon = match Self::validate_workspace_dir_candidate(&guardrails, &req.cwd) {
            Ok(c) => c,
            Err(err) => {
                return Json(json!({
                    "ok": false,
                    "error": err
                }));
            }
        };

        // v0.5.8 (V-01): Niemals prozessglobales `std::env::set_current_dir` auf der Multi-Thread-
        // Tokio-Runtime aufrufen — das globale Standard-Arbeitsverzeichnis wird race-frei in StateDb
        // persistiert und explizit an Tool-/Dateihandler weitergereicht.
        if let Err(e) = state.db.set_config("terminal.cwd", &canon) {
            return Json(json!({
                "ok": false,
                "error": format!("Konnte Arbeitsverzeichnis nicht speichern: {}", e)
            }));
        }
        Self::record_workspace_audit(
            &state,
            None,
            "cwd_set",
            &format!("Globales Arbeitsverzeichnis gesetzt: {canon}"),
        );
        let (_, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
        let _ = state.event_bus.send(
            json!({
                "type": "cwd_changed",
                "cwd": canon,
                "extra_dirs": extra_dirs,
                "all_dirs": all_dirs,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        Json(json!({
            "ok": true,
            "cwd": canon,
            "extra_dirs": extra_dirs,
            "all_dirs": all_dirs,
            "message": format!("Arbeitsverzeichnis erfolgreich auf '{}' gesetzt.", canon)
        }))
    }

    /// v0.5.7: `GET /api/system/workspaces` — Primäres + alle allgemein freigegebenen Arbeitsverzeichnisse.
    pub(super) async fn workspaces_get_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let (cwd, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
        Json(json!({
            "ok": true,
            "cwd": cwd,
            "extra_dirs": extra_dirs,
            "all_dirs": all_dirs,
        }))
    }

    /// v0.5.7: `POST /api/system/workspaces` — Mehrfachauswahl allgemeiner Arbeitsverzeichnisse
    /// (add / remove / set / set_primary), strikt gegen `blocked_paths`, UNC/Device & `is_dir()` validiert.
    pub(super) async fn workspaces_update_handler(
        State(state): State<AppState>,
        Json(req): Json<WorkspacesUpdateRequest>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let (_, mut extra_dirs, _) = Self::effective_global_cwd_and_extras(&state);
        let action = req.action.trim().to_ascii_lowercase();

        match action.as_str() {
            "add" => {
                let mut candidates = Vec::new();
                if let Some(p) = req.path.as_deref() {
                    candidates.push(p.to_string());
                }
                if let Some(ps) = req.paths {
                    candidates.extend(ps);
                }
                if candidates.is_empty() {
                    return Json(json!({
                        "ok": false,
                        "error": "Bitte mindestens einen Verzeichnispfad angeben."
                    }));
                }
                for cand in candidates {
                    let canon = match Self::validate_workspace_dir_candidate(&guardrails, &cand) {
                        Ok(c) => c,
                        Err(e) => return Json(json!({ "ok": false, "error": e })),
                    };
                    if !extra_dirs.iter().any(|e| e.eq_ignore_ascii_case(&canon)) {
                        extra_dirs.push(canon);
                    }
                }
            }
            "remove" => {
                let target = req.path.as_deref().unwrap_or("").trim();
                let target_norm =
                    hermes_tools::GuardrailConfig::normalize_path(target).to_ascii_lowercase();
                extra_dirs.retain(|d| {
                    hermes_tools::GuardrailConfig::normalize_path(d).to_ascii_lowercase()
                        != target_norm
                });
            }
            "set" => {
                let list = req.paths.unwrap_or_default();
                let mut next = Vec::new();
                for cand in list {
                    let canon = match Self::validate_workspace_dir_candidate(&guardrails, &cand) {
                        Ok(c) => c,
                        Err(e) => return Json(json!({ "ok": false, "error": e })),
                    };
                    if !next.iter().any(|e: &String| e.eq_ignore_ascii_case(&canon)) {
                        next.push(canon);
                    }
                }
                extra_dirs = next;
            }
            "set_primary" => {
                let raw = req.path.as_deref().unwrap_or("");
                let canon = match Self::validate_workspace_dir_candidate(&guardrails, raw) {
                    Ok(c) => c,
                    Err(e) => return Json(json!({ "ok": false, "error": e })),
                };
                // v0.5.8 (V-01): Kein prozessglobales `set_current_dir`; atomar in StateDb persistieren.
                if let Err(e) = state.db.set_config("terminal.cwd", &canon) {
                    return Json(json!({
                        "ok": false,
                        "error": format!("Konnte Arbeitsverzeichnis nicht speichern: {e}")
                    }));
                }
            }
            other => {
                return Json(json!({
                    "ok": false,
                    "error": format!("Unbekannte Aktion '{other}' (erlaubt: add, remove, set, set_primary).")
                }));
            }
        }

        let serialized = serde_json::to_string(&extra_dirs).unwrap_or_else(|_| "[]".to_string());
        if let Err(e) = state.db.set_config("terminal.workspace_dirs", &serialized) {
            return Json(json!({
                "ok": false,
                "error": format!("Konnte Arbeitsverzeichnisse nicht speichern: {e}")
            }));
        }
        let (cwd, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
        Self::record_workspace_audit(
            &state,
            None,
            &format!("workspaces_{action}"),
            &format!("cwd={cwd}; extra_dirs={}", extra_dirs.join(", ")),
        );
        let _ = state.event_bus.send(
            json!({
                "type": "workspaces_changed",
                "cwd": cwd,
                "extra_dirs": extra_dirs,
                "all_dirs": all_dirs,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        Json(json!({
            "ok": true,
            "cwd": cwd,
            "extra_dirs": extra_dirs,
            "all_dirs": all_dirs,
        }))
    }

    /// v0.5.7: `GET /api/sessions/{id}/cwd` — Effektives Arbeitsverzeichnis eines Chats (Session-Override oder geerbter Standard).
    pub(super) async fn session_cwd_get_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
    ) -> Json<serde_json::Value> {
        let (global_cwd, extra_dirs, _) = Self::effective_global_cwd_and_extras(&state);
        let session_cwd = state
            .db
            .get_session_cwd(&session_id)
            .ok()
            .flatten()
            .filter(|p| std::path::Path::new(p).is_dir());
        let inherited = session_cwd.is_none();
        let effective_cwd = session_cwd.clone().unwrap_or_else(|| global_cwd.clone());
        Json(json!({
            "ok": true,
            "session_id": session_id,
            "session_cwd": session_cwd,
            "global_cwd": global_cwd,
            "effective_cwd": effective_cwd,
            "inherited": inherited,
            "extra_dirs": extra_dirs,
        }))
    }

    /// v0.5.7: `POST /api/sessions/{id}/cwd` — Weist einem Chat ein eigenes Arbeitsverzeichnis zu
    /// (Option A: Chat-Ordner + allgemein freigegebene Extra-Workspaces) oder setzt auf Standard zurück (`cwd: null/""`).
    pub(super) async fn session_cwd_set_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
        Json(req): Json<SetSessionCwdRequest>,
    ) -> Json<serde_json::Value> {
        let (global_cwd, extra_dirs, _) = Self::effective_global_cwd_and_extras(&state);
        let raw_opt = req
            .cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(raw) = raw_opt {
            let configs = state.db.get_all_configs().unwrap_or_default();
            let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
            let canon = match Self::validate_workspace_dir_candidate(&guardrails, raw) {
                Ok(c) => c,
                Err(e) => return Json(json!({ "ok": false, "error": e })),
            };
            let _ = state.db.ensure_session(&session_id, "desktop", None);
            if let Err(e) = state.db.update_session_cwd(&session_id, &canon) {
                return Json(json!({
                    "ok": false,
                    "error": format!("Konnte Chat-Arbeitsverzeichnis nicht speichern: {e}")
                }));
            }
            hermes_agent::set_session_shell_cwd(&session_id, Some(&canon));
            Self::record_workspace_audit(
                &state,
                Some(&session_id),
                "session_cwd_set",
                &format!("Chat-Arbeitsverzeichnis gesetzt: {canon}"),
            );
            let _ = state.event_bus.send(
                json!({
                    "type": "session_cwd_changed",
                    "session_id": session_id,
                    "session_cwd": canon,
                    "effective_cwd": canon,
                    "inherited": false,
                    "global_cwd": global_cwd,
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string(),
            );
            Json(json!({
                "ok": true,
                "session_id": session_id,
                "session_cwd": canon,
                "effective_cwd": canon,
                "inherited": false,
                "global_cwd": global_cwd,
                "extra_dirs": extra_dirs,
            }))
        } else {
            let _ = state.db.clear_session_cwd(&session_id);
            hermes_agent::set_session_shell_cwd(&session_id, None);
            Self::record_workspace_audit(
                &state,
                Some(&session_id),
                "session_cwd_cleared",
                &format!("Chat-Arbeitsverzeichnis zurückgesetzt auf globalen Standard ({global_cwd})"),
            );
            let _ = state.event_bus.send(
                json!({
                    "type": "session_cwd_changed",
                    "session_id": session_id,
                    "session_cwd": serde_json::Value::Null,
                    "effective_cwd": global_cwd,
                    "inherited": true,
                    "global_cwd": global_cwd,
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string(),
            );
            Json(json!({
                "ok": true,
                "session_id": session_id,
                "session_cwd": serde_json::Value::Null,
                "effective_cwd": global_cwd,
                "inherited": true,
                "global_cwd": global_cwd,
                "extra_dirs": extra_dirs,
            }))
        }
    }

    /// v0.5.7: `POST /api/system/pick-folder` — Öffnet nativen OS-Ordnerauswahl-Dialog (Windows/Linux)
    /// nicht-blockierend auf einem Worker-Thread und validiert die Auswahl gegen `blocked_paths`.
    pub(super) async fn pick_folder_handler(
        State(state): State<AppState>,
        Json(req): Json<PickFolderRequest>,
    ) -> Json<serde_json::Value> {
        let initial_dir = req
            .initial_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && std::path::Path::new(s).is_dir())
            .map(ToString::to_string);
        let title = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Arbeitsverzeichnis wählen")
            .replace(['\'', '"', '`', '$', '\r', '\n', '\0'], "");

        let picked = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let init_ps = initial_dir
                    .as_deref()
                    .map(|p| {
                        let safe = p.replace('\'', "''");
                        format!("$dlg.SelectedPath = '{safe}';")
                    })
                    .unwrap_or_default();
                let script = format!(
                    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
                     Add-Type -AssemblyName System.Windows.Forms; \
                     $owner = New-Object System.Windows.Forms.Form; $owner.TopMost = $true; \
                     $dlg = New-Object System.Windows.Forms.FolderBrowserDialog; \
                     $dlg.Description = '{title}'; $dlg.UseDescriptionForTitle = $true; \
                     $dlg.ShowNewFolderButton = $true; {init_ps} \
                     if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {{ \
                       Write-Output $dlg.SelectedPath \
                     }}; $owner.Dispose()"
                );
                let out = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", &script])
                    .creation_flags(0x0800_0000)
                    .output()
                    .map_err(|e| format!("Ordner-Dialog fehlgeschlagen: {e}"))?;
                if !out.status.success() {
                    return Ok(None);
                }
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if text.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(text))
                }
            }
            #[cfg(not(windows))]
            {
                if let Ok(out) = std::process::Command::new("zenity")
                    .args(["--file-selection", "--directory", "--title", &title])
                    .output()
                    && out.status.success()
                {
                    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Ok((!text.is_empty()).then_some(text));
                }
                if let Ok(out) = std::process::Command::new("kdialog")
                    .args([
                        "--getexistingdirectory",
                        initial_dir.as_deref().unwrap_or("."),
                        "--title",
                        &title,
                    ])
                    .output()
                    && out.status.success()
                {
                    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Ok((!text.is_empty()).then_some(text));
                }
                Err("Kein nativer Ordner-Dialog (zenity/kdialog) installiert — bitte Pfad direkt eingeben.".to_string())
            }
        })
        .await;

        match picked {
            Ok(Ok(Some(raw))) => {
                let configs = state.db.get_all_configs().unwrap_or_default();
                let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
                match Self::validate_workspace_dir_candidate(&guardrails, &raw) {
                    Ok(canon) => Json(json!({ "ok": true, "path": canon, "cancelled": false })),
                    Err(e) => Json(json!({ "ok": false, "error": e, "cancelled": false })),
                }
            }
            Ok(Ok(None)) => Json(json!({ "ok": true, "path": serde_json::Value::Null, "cancelled": true })),
            Ok(Err(e)) => Json(json!({ "ok": false, "error": e, "unsupported": true })),
            Err(e) => Json(json!({ "ok": false, "error": format!("Dialog-Thread abgebrochen: {e}") })),
        }
    }

}
