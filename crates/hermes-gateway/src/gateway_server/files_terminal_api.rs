use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use super::types::{DirQuery, ExecRequest, FileQuery, FileWriteRequest, SetCwdRequest};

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

    pub(super) async fn files_list_handler(
        State(state): State<AppState>,
        Query(query): Query<DirQuery>,
    ) -> Json<serde_json::Value> {
        let root = query.path.unwrap_or_else(|| ".".to_string());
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
        let resolved_path = if query.path.trim().to_ascii_lowercase().starts_with("file:") {
            hermes_tools::desktop_ui::local_fs_path(&query.path)
                .unwrap_or_else(|| std::path::PathBuf::from(&query.path))
        } else {
            std::path::PathBuf::from(&query.path)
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
        let target = std::path::PathBuf::from(&req.path);
        if crate::is_unsafe_unc_or_device_path(&target) {
            return Json(json!({
                "ok": false,
                "error": format!("UNC-/Device-Pfad nicht erlaubt: {}", req.path)
            }));
        }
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

    pub(super) async fn cwd_get_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let current = std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| ".".to_string());
        let configured = state.db.get_config("terminal.cwd").unwrap_or(None);
        let effective = configured.unwrap_or(current);
        Json(json!({
            "ok": true,
            "cwd": effective,
            "exists": std::path::Path::new(&effective).exists()
        }))
    }

    pub(super) async fn cwd_set_handler(
        State(state): State<AppState>,
        Json(req): Json<SetCwdRequest>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        if guardrails.path_blocked(&req.cwd) {
            return Json(json!({
                "ok": false,
                "error": format!("Pfad ist gesperrt (permissions.blocked_paths): {}", req.cwd)
            }));
        }
        let target = std::path::Path::new(&req.cwd);
        if !target.exists() || !target.is_dir() {
            return Json(json!({
                "ok": false,
                "error": format!("Pfad '{}' existiert nicht oder ist kein Verzeichnis.", req.cwd)
            }));
        }

        match std::env::set_current_dir(target) {
            Ok(_) => {
                let canon = target
                    .canonicalize()
                    .map(|p| p.to_string_lossy().replace(r"\\?\", ""))
                    .unwrap_or_else(|_| req.cwd.clone());
                let _ = state.db.set_config("terminal.cwd", &canon);
                let _ = state.event_bus.send(
                    json!({
                        "type": "cwd_changed",
                        "cwd": canon,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
                Json(json!({
                    "ok": true,
                    "cwd": canon,
                    "message": format!("Arbeitsverzeichnis erfolgreich auf '{}' gesetzt.", canon)
                }))
            }
            Err(e) => Json(json!({
                "ok": false,
                "error": format!("Konnte Arbeitsverzeichnis nicht wechseln: {}", e)
            })),
        }
    }

}
