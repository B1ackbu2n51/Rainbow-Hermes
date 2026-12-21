use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use super::types::{
    DirQuery, ExecRequest, FileQuery, FileWriteRequest, PickFolderRequest,
    SandboxFileDownloadQuery, SandboxFileRelRequest, SandboxPromoteRequest, SetCwdRequest,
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
        let db_cur = state.db.current();
        let configs = db_cur.get_all_configs().unwrap_or_default();
        let profile_name = db_cur.profile_name();
        let sess_id_clean = query
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let sess_cwd = sess_id_clean
            .and_then(|sid| db_cur.get_session_cwd(sid).ok().flatten())
            .filter(|p| std::path::Path::new(p).is_dir());
        let primary_sk = hermes_tools::GuardrailConfig::primary_skills_dir();
        let mut guardrails = hermes_tools::GuardrailConfig::from_configs(&configs)
            .with_session_workspace(sess_cwd.as_deref())
            .with_skills_dir(primary_sk.as_deref().and_then(|p| p.to_str()));
        if let Some(sid) = sess_id_clean {
            let own_att = hermes_tools::GuardrailConfig::session_attachment_dir(&profile_name, sid);
            let own_sb = hermes_tools::GuardrailConfig::session_sandbox_dir(&profile_name, sid);
            guardrails = guardrails
                .with_session_attachments_dir(own_att.to_str())
                .with_session_sandbox_dir(own_sb.to_str());
            if !hermes_agent::is_external_protocol_or_platform_session(sid) {
                let lease_st = hermes_state::sync_scope_profile_db(Arc::clone(&db_cur), || {
                    hermes_agent::approval::live_lease_status(sid)
                });
                if lease_st.lease_active {
                    if lease_st.lease_scope == hermes_agent::approval::LeaseScope::FullHost.as_str()
                    {
                        guardrails.sandbox_mode = "unrestricted".to_string();
                        guardrails.sandbox_workspace_readonly = false;
                        guardrails.workspace_lease_only = false;
                    } else if lease_st.lease_scope
                        == hermes_agent::approval::LeaseScope::Workspace.as_str()
                    {
                        guardrails.sandbox_workspace_readonly = false;
                        guardrails.workspace_lease_only = true;
                    }
                }
            }
        }
        let raw_trimmed = query.path.trim();
        let resolved_path = match guardrails.resolve_virtual_path(raw_trimmed, false) {
            Ok(Some(virt_real)) => virt_real,
            Ok(None) => {
                let raw_path = if raw_trimmed.to_ascii_lowercase().starts_with("file:") {
                    hermes_tools::desktop_ui::local_fs_path(raw_trimmed)
                        .unwrap_or_else(|| std::path::PathBuf::from(raw_trimmed))
                } else {
                    std::path::PathBuf::from(raw_trimmed)
                };
                if raw_path.is_absolute() || crate::is_unsafe_unc_or_device_path(&raw_path) {
                    raw_path
                } else {
                    let base = sess_cwd
                        .clone()
                        .unwrap_or_else(|| Self::effective_global_cwd_and_extras(&state).0);
                    std::path::PathBuf::from(base).join(raw_path)
                }
            }
            Err(e) => {
                return Json(json!({ "ok": false, "error": e }));
            }
        };
        if crate::is_unsafe_unc_or_device_path(&resolved_path) {
            return Json(json!({
                "ok": false,
                "error": format!("UNC-/Device-Pfad nicht erlaubt: {}", resolved_path.display())
            }));
        }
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
        // Audit H10 + F4: Konsistente Host-Guardrail-Prüfung (`read_allowed_host`, keine zweite
        // virtuelle Pfad-Interpretation) + Symlink-Abwehr + O_NOFOLLOW-Dateilesung für ALLE Pfade.
        if let Err(e) = guardrails.read_allowed_host(&resolved_str) {
            return Json(json!({ "ok": false, "error": e }));
        }
        for root in [
            guardrails.session_sandbox_dir.as_deref(),
            guardrails.parent_sandbox_dir.as_deref(),
            guardrails.session_attachments_dir.as_deref(),
            guardrails.parent_attachments_dir.as_deref(),
            guardrails.skills_dir.as_deref(),
            guardrails.always_mount_dir.as_deref(),
            guardrails.project_dir.as_deref(),
        ]
        .into_iter()
        .flatten()
        .chain(guardrails.extra_workspace_dirs.iter().map(String::as_str))
        {
            if hermes_tools::GuardrailConfig::path_within_root(
                &hermes_tools::GuardrailConfig::normalize_path(&resolved_str),
                &hermes_tools::GuardrailConfig::normalize_path(root),
            ) && hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(&resolved_str, root)
            {
                return Json(json!({
                    "ok": false,
                    "error": format!("Symlink-Ausbruch blockiert: {}", resolved_str)
                }));
            }
        }
        // H-01 + H10: Bounded & Symlink-geschütztes Read (max. 1 MB + 4 Bytes für saubere UTF-8-Grenze)
        const MAX_PREVIEW_BYTES: usize = 1_048_576;
        let mut file = match hermes_tools::file_ops::open_file_read_no_symlink(&resolved_path) {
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
        let mut clipped = String::from_utf8_lossy(&buf).into_owned();
        let wants_bundle = query
            .bundle_preview
            .as_deref()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
        if wants_bundle
            && resolved_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "html" | "htm"))
        {
            clipped = hermes_tools::desktop_ui::bundle_local_html_for_preview(
                &clipped,
                &resolved_path,
                &guardrails,
            );
        }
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
        if hermes_tools::GuardrailConfig::is_broad_forbidden_workspace_root(trimmed) {
            return Err(format!(
                "Breite Laufwerks- oder Systemwurzel darf nicht als Arbeitsverzeichnis oder Immer-Mount freigegeben werden: {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_attachments_root(trimmed) {
            return Err(format!(
                "Chat-Anhangsverzeichnis (/attachments) oder ein Überordner davon darf nicht als Arbeitsverzeichnis freigegeben werden: {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_sandboxes_root(trimmed) {
            return Err(format!(
                "Session-Sandbox-Verzeichnis (/sandboxes) oder ein Überordner davon darf nicht als Arbeitsverzeichnis freigegeben werden: {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_skills_root(trimmed) {
            return Err(format!(
                "Skill-Verzeichnis (/skills) oder ein Überordner davon darf nicht als Arbeitsverzeichnis freigegeben werden: {trimmed}"
            ));
        }
        let Ok(meta) = std::fs::symlink_metadata(target) else {
            return Err(format!(
                "Pfad '{trimmed}' existiert nicht oder ist kein Verzeichnis."
            ));
        };
        if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(target, &meta) || !meta.is_dir() {
            return Err(format!(
                "Pfad '{trimmed}' ist ein Symlink/Junction oder kein gültiges Verzeichnis."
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
        if hermes_tools::GuardrailConfig::is_broad_forbidden_workspace_root(&canon) {
            return Err(format!(
                "Kanonisches Ziel ist eine unzulässige breite System-/Laufwerkswurzel: {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_attachments_root(&canon) {
            return Err(format!(
                "Kanonisches Ziel überlappt das isolierte Chat-Anhangsverzeichnis (/attachments): {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_sandboxes_root(&canon) {
            return Err(format!(
                "Kanonisches Ziel überlappt das isolierte Session-Sandbox-Verzeichnis (/sandboxes): {trimmed}"
            ));
        }
        if hermes_tools::GuardrailConfig::path_overlaps_any_skills_root(&canon) {
            return Err(format!(
                "Kanonisches Ziel überlappt das schreibgeschützte Skill-Verzeichnis (/skills): {trimmed}"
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
        let db_cur = state.db.current();
        let configs = db_cur.get_all_configs().unwrap_or_default();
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
        // Audit Round-2 NEW-L2 + F-3: Verwaiste `terminal.sandbox_writable_dirs`-Einträge atomar
        // zusammen mit `terminal.cwd` bereinigen und Persistenzfehler niemals still verschlucken.
        let extra_dirs: Vec<String> = configs
            .get("terminal.workspace_dirs")
            .map(|raw| hermes_tools::guardrails::parse_workspace_dirs(raw))
            .unwrap_or_default();
        let mut all_dirs = vec![canon.clone()];
        for d in &extra_dirs {
            if !all_dirs.iter().any(|e| e.eq_ignore_ascii_case(d)) {
                all_dirs.push(d.clone());
            }
        }
        let allowed_norms: Vec<String> = all_dirs
            .iter()
            .map(|d| {
                hermes_tools::GuardrailConfig::canonical_or_normalized(d).to_ascii_lowercase()
            })
            .collect();
        let mut pruned_writable = guardrails.sandbox_writable_dirs.clone();
        pruned_writable.retain(|w| {
            let wn =
                hermes_tools::GuardrailConfig::canonical_or_normalized(w).to_ascii_lowercase();
            allowed_norms.iter().any(|a| a == &wn)
        });
        let persist_res = if pruned_writable.len() != guardrails.sandbox_writable_dirs.len() {
            let ser_w = serde_json::to_string(&pruned_writable).unwrap_or_else(|_| "[]".to_string());
            db_cur.set_configs_atomic(&[
                ("terminal.cwd", canon.as_str()),
                ("terminal.sandbox_writable_dirs", ser_w.as_str()),
            ])
        } else {
            db_cur.set_config("terminal.cwd", &canon)
        };
        if let Err(e) = persist_res {
            tracing::warn!("cwd_set: Konnte Arbeitsverzeichnis/Sandbox-Schreibrechte nicht speichern: {e}");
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

    /// v0.5.7 + v0.5.13: `GET /api/system/workspaces` — Primäres + alle allgemein freigegebenen
    /// Arbeitsverzeichnisse inkl. Per-Ordner-Schreibrechten (Sandbox) & optionalem Immer-Mount.
    pub(super) async fn workspaces_get_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let (cwd, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
        let configs = state.db.current().get_all_configs().unwrap_or_default();
        let g = hermes_tools::GuardrailConfig::from_configs(&configs);
        Json(json!({
            "ok": true,
            "cwd": cwd,
            "extra_dirs": extra_dirs,
            "all_dirs": all_dirs,
            "workspace_readonly_default": g.sandbox_workspace_readonly,
            "writable_dirs": g.sandbox_writable_dirs,
            "always_mount_dir": g.always_mount_dir,
            "always_mount_mode": g.always_mount_mode,
        }))
    }

    /// v0.6.2 (P0.5d): Prüft für einen erkannten Unterordner (z. B. `...\Projekt\Fibu`), ob innerhalb
    /// von max. 2 Eltern-Ebenen ein eindeutiger Projekt-/Solution-Root (`.sln`, `.git`, `Cargo.toml`,
    /// `package.json`, `pyproject.toml`, `Config\TLAppContent.xml`) liegt — und validiert diesen
    /// streng gegen `validate_workspace_dir_candidate` (niemals Laufwerks-/Home-Wurzeln oder Symlinks).
    pub(crate) fn promote_candidate_to_project_root(
        guardrails: &hermes_tools::GuardrailConfig,
        canon_dir: &str,
    ) -> String {
        let has_project_marker = |dir: &std::path::Path| -> bool {
            if dir.join(".git").exists()
                || dir.join("Cargo.toml").is_file()
                || dir.join("package.json").is_file()
                || dir.join("pyproject.toml").is_file()
                || dir.join("Config").join("TLAppContent.xml").is_file()
            {
                return true;
            }
            if let Ok(rd) = std::fs::read_dir(dir) {
                for e in rd.flatten().take(128) {
                    if e.file_name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .ends_with(".sln")
                    {
                        return true;
                    }
                }
            }
            false
        };
        let start = std::path::Path::new(canon_dir);
        if has_project_marker(start) {
            return canon_dir.to_string();
        }
        let mut cur = start;
        for _ in 0..2 {
            let Some(parent) = cur.parent() else {
                break;
            };
            if parent.parent().is_none() {
                break;
            }
            if std::fs::symlink_metadata(parent)
                .is_ok_and(|m| hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(parent, &m))
            {
                break;
            }
            let parent_str = parent.to_string_lossy().into_owned();
            // Audit LOW-4: Zuerst gegen Guardrails/blocked_paths prüfen, bevor `read_dir` auf `parent` läuft!
            let Ok(valid_parent) = Self::validate_workspace_dir_candidate(guardrails, &parent_str)
            else {
                break;
            };
            if has_project_marker(parent) {
                return valid_parent;
            }
            cur = parent;
        }
        canon_dir.to_string()
    }

    /// v0.5.7 + v0.5.13: `POST /api/system/workspaces` — Mehrfachauswahl allgemeiner Arbeitsverzeichnisse
    /// (`add` / `remove` / `set` / `set_primary` / `set_writable` / `set_always_mount`),
    /// strikt gegen `blocked_paths`, UNC/Device, Symlinks & `is_dir()` validiert.
    pub(super) async fn workspaces_update_handler(
        State(state): State<AppState>,
        Json(req): Json<WorkspacesUpdateRequest>,
    ) -> Json<serde_json::Value> {
        let db_cur = state.db.current();
        let configs = db_cur.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let (cur_cwd_initial, mut extra_dirs, _) = Self::effective_global_cwd_and_extras(&state);
        let mut writable_dirs = guardrails.sandbox_writable_dirs.clone();
        let mut writable_dirs_dirty = false;
        let mut auto_added: Vec<String> = Vec::new();
        let mut auto_already_covered: Vec<String> = Vec::new();
        let mut auto_skipped: Vec<String> = Vec::new();
        let action = req.action.trim().to_ascii_lowercase();

        let paths_same = |a: &str, b: &str| -> bool {
            let an = hermes_tools::GuardrailConfig::canonical_or_normalized(a);
            let bn = hermes_tools::GuardrailConfig::canonical_or_normalized(b);
            #[cfg(windows)]
            {
                an.eq_ignore_ascii_case(&bn)
            }
            #[cfg(not(windows))]
            {
                an == bn
            }
        };

        let is_covered_by_roots = |canon: &str, primary: &str, extras: &[String]| -> bool {
            let cn = hermes_tools::GuardrailConfig::canonical_or_normalized(canon);
            std::iter::once(primary)
                .chain(extras.iter().map(String::as_str))
                .filter(|r| !r.trim().is_empty())
                .any(|root| {
                    let rn = hermes_tools::GuardrailConfig::canonical_or_normalized(root);
                    hermes_tools::GuardrailConfig::path_within_root(&cn, &rn)
                })
        };

        let mut auto_readonly_disabled = false;
        match action.as_str() {
            "check_dirs" => {
                let mut raw_candidates = Vec::new();
                if let Some(p) = req.path.as_deref() {
                    raw_candidates.push(p.to_string());
                }
                if let Some(ps) = req.paths {
                    raw_candidates.extend(ps);
                }
                let mut candidates: Vec<String> = Vec::new();
                let mut pairs: Vec<serde_json::Value> = Vec::new();
                let mut already_covered: Vec<String> = Vec::new();
                if !guardrails.sandbox_workspace_readonly || guardrails.sandbox_mode == "unrestricted" {
                    return Json(json!({
                        "ok": true,
                        "candidates": candidates,
                        "pairs": pairs,
                        "already_covered": already_covered,
                        "auto_readonly_disabled": true,
                        "workspace_readonly_default": guardrails.sandbox_workspace_readonly,
                    }));
                }
                for cand in raw_candidates.into_iter().take(8) {
                    let Ok(raw_canon) = Self::validate_workspace_dir_candidate(&guardrails, &cand) else {
                        continue;
                    };
                    let canon = Self::promote_candidate_to_project_root(&guardrails, &raw_canon);
                    if is_covered_by_roots(&canon, &cur_cwd_initial, &extra_dirs) {
                        if !already_covered.iter().any(|e| paths_same(e, &canon)) {
                            already_covered.push(canon);
                        }
                        continue;
                    }
                    pairs.push(json!({ "raw": cand, "canonical": canon }));
                    if !candidates.iter().any(|e| paths_same(e, &canon)) {
                        candidates.push(canon);
                    }
                }
                return Json(json!({
                    "ok": true,
                    "candidates": candidates,
                    "pairs": pairs,
                    "already_covered": already_covered,
                    "auto_readonly_disabled": false,
                    "workspace_readonly_default": guardrails.sandbox_workspace_readonly,
                }));
            }
            "add_readonly_auto" => {
                let mut raw_candidates = Vec::new();
                if let Some(p) = req.path.as_deref() {
                    raw_candidates.push(p.to_string());
                }
                if let Some(ps) = req.paths {
                    raw_candidates.extend(ps);
                }
                // Audit H-01: Fail-Closed — Auto-Add nur erlaubt, wenn Sandbox-Standard tatsächlich
                // schreibgeschützt (RO) ist; niemals stillschweigend RW-Projektordner erzeugen.
                if !guardrails.sandbox_workspace_readonly || guardrails.sandbox_mode == "unrestricted" {
                    auto_readonly_disabled = true;
                    auto_skipped.extend(raw_candidates.into_iter().take(8));
                    let (cwd, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
                    return Json(json!({
                        "ok": true,
                        "added": auto_added,
                        "already_covered": auto_already_covered,
                        "skipped": auto_skipped,
                        "auto_readonly_disabled": auto_readonly_disabled,
                        "cwd": cwd,
                        "extra_dirs": extra_dirs,
                        "all_dirs": all_dirs,
                        "workspace_readonly_default": guardrails.sandbox_workspace_readonly,
                        "writable_dirs": guardrails.sandbox_writable_dirs,
                        "always_mount_dir": guardrails.always_mount_dir,
                        "always_mount_mode": guardrails.always_mount_mode,
                    }));
                }
                let dismissed_norms: Vec<String> = req
                    .dismissed_paths
                    .unwrap_or_default()
                    .into_iter()
                    .take(64)
                    .filter_map(|d| {
                        let t = d.trim();
                        if t.is_empty() {
                            None
                        } else {
                            Some(hermes_tools::GuardrailConfig::canonical_or_normalized(t))
                        }
                    })
                    .collect();
                const MAX_AUTO_WORKSPACE_DIRS: usize = 32;
                let mut first_valid_root_for_session: Option<String> = None;
                for cand in raw_candidates.into_iter().take(8) {
                    let raw_canon = match Self::validate_workspace_dir_candidate(&guardrails, &cand) {
                        Ok(c) => c,
                        Err(_) => {
                            auto_skipped.push(cand);
                            continue;
                        }
                    };
                    let canon = Self::promote_candidate_to_project_root(&guardrails, &raw_canon);
                    if dismissed_norms.iter().any(|d| paths_same(d, &canon) || paths_same(d, &raw_canon)) {
                        auto_skipped.push(canon);
                        continue;
                    }
                    if is_covered_by_roots(&canon, &cur_cwd_initial, &extra_dirs) {
                        if first_valid_root_for_session.is_none() {
                            first_valid_root_for_session = Some(canon.clone());
                        }
                        if !auto_already_covered.iter().any(|e| paths_same(e, &canon)) {
                            auto_already_covered.push(canon);
                        }
                        continue;
                    }
                    if extra_dirs.len() >= MAX_AUTO_WORKSPACE_DIRS {
                        auto_skipped.push(canon);
                        continue;
                    }
                    if first_valid_root_for_session.is_none() {
                        first_valid_root_for_session = Some(canon.clone());
                    }
                    if !extra_dirs.iter().any(|e| paths_same(e, &canon)) {
                        extra_dirs.push(canon.clone());
                        auto_added.push(canon);
                    }
                }
                // v0.6.2 (P0.5d + Audit LOW-4): In frischen interaktiven Chat-Sessions ohne gesetztes `sessions.cwd`
                // nur tatsächlich aktive/abgedeckte Projekt-Roots binden (keine Cap-übersprungenen Ordner, keine Cron/Kanban/Goal/Subagent/External-Sessions).
                if let Some(ref sid_raw) = req.session_id
                    && let Some(ref bound_root) = first_valid_root_for_session
                {
                    let sid = sid_raw.trim();
                    let sid_low = sid.to_ascii_lowercase();
                    let is_non_interactive_local = sid_low.starts_with("subagent_")
                        || sid_low.starts_with("cron")
                        || sid_low.starts_with("kanban")
                        || sid_low.starts_with("goal");
                    if !sid.is_empty()
                        && !is_non_interactive_local
                        && !hermes_agent::is_external_protocol_or_platform_session(sid)
                    {
                        let _ = db_cur.set_session_cwd_if_empty(sid, bound_root);
                    }
                }
                if auto_added.is_empty() {
                    let (cwd, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
                    return Json(json!({
                        "ok": true,
                        "added": auto_added,
                        "already_covered": auto_already_covered,
                        "skipped": auto_skipped,
                        "auto_readonly_disabled": false,
                        "cwd": cwd,
                        "extra_dirs": extra_dirs,
                        "all_dirs": all_dirs,
                        "workspace_readonly_default": guardrails.sandbox_workspace_readonly,
                        "writable_dirs": guardrails.sandbox_writable_dirs,
                        "always_mount_dir": guardrails.always_mount_dir,
                        "always_mount_mode": guardrails.always_mount_mode,
                    }));
                }
            }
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
                writable_dirs.retain(|d| {
                    hermes_tools::GuardrailConfig::normalize_path(d).to_ascii_lowercase()
                        != target_norm
                });
                writable_dirs_dirty = true;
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
                // Audit H5: Entfernte Verzeichnisse auch aus `terminal.sandbox_writable_dirs` bereinigen.
                let (cur_cwd, _, _) = Self::effective_global_cwd_and_extras(&state);
                let allowed_norms: Vec<String> = std::iter::once(cur_cwd)
                    .chain(extra_dirs.iter().cloned())
                    .map(|d| {
                        hermes_tools::GuardrailConfig::canonical_or_normalized(&d)
                            .to_ascii_lowercase()
                    })
                    .collect();
                writable_dirs.retain(|w| {
                    let wn = hermes_tools::GuardrailConfig::canonical_or_normalized(w)
                        .to_ascii_lowercase();
                    allowed_norms.iter().any(|a| a == &wn)
                });
                writable_dirs_dirty = true;
            }
            "set_primary" => {
                let raw = req.path.as_deref().unwrap_or("");
                let canon = match Self::validate_workspace_dir_candidate(&guardrails, raw) {
                    Ok(c) => c,
                    Err(e) => return Json(json!({ "ok": false, "error": e })),
                };
                // Audit Round-2 NEW-L2 + F-3: Primärverzeichnis und bereinigte `sandbox_writable_dirs`
                // atomar persistieren (kein prozessglobales `set_current_dir`, kein stilles Verschlucken).
                let allowed_norms: Vec<String> = std::iter::once(canon.clone())
                    .chain(extra_dirs.iter().cloned())
                    .map(|d| {
                        hermes_tools::GuardrailConfig::canonical_or_normalized(&d)
                            .to_ascii_lowercase()
                    })
                    .collect();
                writable_dirs.retain(|w| {
                    let wn = hermes_tools::GuardrailConfig::canonical_or_normalized(w)
                        .to_ascii_lowercase();
                    allowed_norms.iter().any(|a| a == &wn)
                });
                let ser_w = serde_json::to_string(&writable_dirs).unwrap_or_else(|_| "[]".to_string());
                if let Err(e) = db_cur.set_configs_atomic(&[
                    ("terminal.cwd", canon.as_str()),
                    ("terminal.sandbox_writable_dirs", ser_w.as_str()),
                ]) {
                    tracing::warn!("workspaces set_primary: Persistenz fehlgeschlagen: {e}");
                    return Json(json!({
                        "ok": false,
                        "error": format!("Konnte Arbeitsverzeichnis nicht speichern: {e}")
                    }));
                }
            }
            "set_writable" => {
                let raw = req.path.as_deref().unwrap_or("");
                let canon = match Self::validate_workspace_dir_candidate(&guardrails, raw) {
                    Ok(c) => c,
                    Err(e) => return Json(json!({ "ok": false, "error": e })),
                };
                let make_writable = req.writable.unwrap_or(false);
                let canon_norm =
                    hermes_tools::GuardrailConfig::canonical_or_normalized(&canon)
                        .to_ascii_lowercase();
                // Audit H5: `set_writable(true)` darf NUR bereits konfigurierte Arbeitsverzeichnisse
                // (`terminal.cwd` oder `terminal.workspace_dirs`) schreibbar schalten — niemals beliebige Pfade!
                if make_writable {
                    let (_, _, all_configured) = Self::effective_global_cwd_and_extras(&state);
                    let is_configured = all_configured.iter().any(|d| {
                        hermes_tools::GuardrailConfig::canonical_or_normalized(d)
                            .to_ascii_lowercase()
                            == canon_norm
                    });
                    if !is_configured {
                        return Json(json!({
                            "ok": false,
                            "error": "Schreibrecht in der Sandbox kann nur für bereits konfigurierte Arbeitsverzeichnisse aktiviert werden."
                        }));
                    }
                }
                writable_dirs.retain(|d| {
                    hermes_tools::GuardrailConfig::canonical_or_normalized(d)
                        .to_ascii_lowercase()
                        != canon_norm
                });
                if make_writable {
                    writable_dirs.push(canon);
                }
                let ser_w = serde_json::to_string(&writable_dirs).unwrap_or_else(|_| "[]".to_string());
                if let Err(e) = db_cur.set_config("terminal.sandbox_writable_dirs", &ser_w) {
                    tracing::warn!("workspaces set_writable: Persistenz fehlgeschlagen: {e}");
                    return Json(json!({
                        "ok": false,
                        "error": format!("Konnte Sandbox-Schreibrechte nicht speichern: {e}")
                    }));
                }
            }
            "set_always_mount" => {
                let mode = hermes_tools::guardrails::parse_always_mount_mode(
                    req.mode.as_deref().unwrap_or("off"),
                );
                if mode == "off" {
                    let clear_dir = req
                        .path
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(str::is_empty);
                    let off_res = if clear_dir {
                        db_cur.set_configs_atomic(&[
                            ("terminal.sandbox_always_mount_mode", "off"),
                            ("terminal.sandbox_always_mount_dir", ""),
                        ])
                    } else {
                        db_cur.set_config("terminal.sandbox_always_mount_mode", "off")
                    };
                    if let Err(e) = off_res {
                        tracing::warn!("workspaces set_always_mount(off): Persistenz fehlgeschlagen: {e}");
                        return Json(json!({
                            "ok": false,
                            "error": format!("Konnte Immer-Mount nicht deaktivieren: {e}")
                        }));
                    }
                } else {
                    let raw = req
                        .path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or(guardrails.always_mount_dir.as_deref())
                        .unwrap_or("");
                    if raw.is_empty() {
                        return Json(json!({
                            "ok": false,
                            "error": "Bitte zuerst ein Verzeichnis für den Immer-Mount wählen."
                        }));
                    }
                    let canon = match Self::validate_workspace_dir_candidate(&guardrails, raw) {
                        Ok(c) => c,
                        Err(e) => return Json(json!({ "ok": false, "error": e })),
                    };
                    if hermes_tools::GuardrailConfig::path_overlaps_any_attachments_root(&canon)
                        || hermes_tools::GuardrailConfig::path_overlaps_any_sandboxes_root(&canon)
                        || hermes_tools::GuardrailConfig::path_overlaps_any_skills_root(&canon)
                    {
                        return Json(json!({
                            "ok": false,
                            "error": "Immer-Mount darf nicht mit /attachments, /sandboxes oder /skills überlappen."
                        }));
                    }
                    if let Err(e) = db_cur.set_configs_atomic(&[
                        ("terminal.sandbox_always_mount_dir", canon.as_str()),
                        ("terminal.sandbox_always_mount_mode", mode),
                    ]) {
                        tracing::warn!("workspaces set_always_mount({mode}): Persistenz fehlgeschlagen: {e}");
                        return Json(json!({
                            "ok": false,
                            "error": format!("Konnte Immer-Mount nicht speichern: {e}")
                        }));
                    }
                }
            }
            other => {
                return Json(json!({
                    "ok": false,
                    "error": format!("Unbekannte Aktion '{other}' (erlaubt: add, add_readonly_auto, check_dirs, remove, set, set_primary, set_writable, set_always_mount).")
                }));
            }
        }

        if matches!(action.as_str(), "add" | "add_readonly_auto" | "remove" | "set") {
            let serialized = serde_json::to_string(&extra_dirs).unwrap_or_else(|_| "[]".to_string());
            let save_res = if writable_dirs_dirty {
                let ser_w = serde_json::to_string(&writable_dirs).unwrap_or_else(|_| "[]".to_string());
                db_cur.set_configs_atomic(&[
                    ("terminal.workspace_dirs", serialized.as_str()),
                    ("terminal.sandbox_writable_dirs", ser_w.as_str()),
                ])
            } else {
                db_cur.set_config("terminal.workspace_dirs", &serialized)
            };
            if let Err(e) = save_res {
                tracing::warn!("workspaces_{action}: Persistenz fehlgeschlagen: {e}");
                return Json(json!({
                    "ok": false,
                    "error": format!("Konnte Arbeitsverzeichnisse nicht speichern: {e}")
                }));
            }
        }
        let (cwd, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
        let refreshed_cfg = db_cur.get_all_configs().unwrap_or_default();
        let refreshed_g = hermes_tools::GuardrailConfig::from_configs(&refreshed_cfg);
        Self::record_workspace_audit(
            &state,
            None,
            &format!("workspaces_{action}"),
            &format!(
                "cwd={cwd}; extra_dirs={}; writable_dirs={}; always_mount={}({})",
                extra_dirs.join(", "),
                refreshed_g.sandbox_writable_dirs.join(", "),
                refreshed_g.always_mount_dir.as_deref().unwrap_or(""),
                refreshed_g.always_mount_mode
            ),
        );
        let _ = state.event_bus.send(
            json!({
                "type": "workspaces_changed",
                "cwd": cwd,
                "extra_dirs": extra_dirs,
                "all_dirs": all_dirs,
                "workspace_readonly_default": refreshed_g.sandbox_workspace_readonly,
                "writable_dirs": refreshed_g.sandbox_writable_dirs,
                "always_mount_dir": refreshed_g.always_mount_dir,
                "always_mount_mode": refreshed_g.always_mount_mode,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        Json(json!({
            "ok": true,
            "added": auto_added,
            "already_covered": auto_already_covered,
            "skipped": auto_skipped,
            "auto_readonly_disabled": auto_readonly_disabled,
            "cwd": cwd,
            "extra_dirs": extra_dirs,
            "all_dirs": all_dirs,
            "workspace_readonly_default": refreshed_g.sandbox_workspace_readonly,
            "writable_dirs": refreshed_g.sandbox_writable_dirs,
            "always_mount_dir": refreshed_g.always_mount_dir,
            "always_mount_mode": refreshed_g.always_mount_mode,
        }))
    }

    /// v0.5.13: `GET /api/sessions/{id}/sandbox-files` — Listet alle Dateien im isolierten
    /// Session-Sandbox-Ordner (`/sandbox`) für direkte Iframe-Vorschau, Download & Übernahme.
    pub(super) async fn session_sandbox_files_list_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
    ) -> Json<serde_json::Value> {
        let db_cur = state.db.current();
        if db_cur.get_session_summary(&session_id).ok().flatten().is_none() {
            return Json(json!({
                "ok": false,
                "error": "Session im aktiven Profil nicht gefunden.",
                "files": []
            }));
        }
        let profile_name = db_cur.profile_name();
        let sb_dir = hermes_tools::GuardrailConfig::session_sandbox_dir(&profile_name, &session_id);
        let mut files: Vec<serde_json::Value> = Vec::new();
        if let Ok(meta) = std::fs::symlink_metadata(&sb_dir)
            && !hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&sb_dir, &meta)
            && meta.is_dir()
        {
            let base_real =
                hermes_tools::GuardrailConfig::canonical_or_normalized(&sb_dir.to_string_lossy());
            Self::collect_sandbox_dir_entries(&sb_dir, &base_real, &sb_dir, 0, 200, &mut files);
            files.sort_by(|a, b| {
                b["mtime_ms"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["mtime_ms"].as_u64().unwrap_or(0))
            });
        }
        Json(json!({
            "ok": true,
            "session_id": session_id,
            "sandbox_dir": sb_dir.to_string_lossy(),
            "files": files,
        }))
    }

    /// v0.5.13: `POST /api/sessions/{id}/sandbox-files/promote` — Kopiert eine vom Nutzer geprüfte
    /// Datei bewusst aus `/sandbox/<rel>` in das aktive Projektverzeichnis der Session (strict
    /// Traversal-, Symlink-, `blocked_paths`- & Overwrite-Schutz + Audit-Log).
    pub(super) async fn session_sandbox_files_promote_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
        Json(req): Json<SandboxPromoteRequest>,
    ) -> Json<serde_json::Value> {
        if hermes_agent::is_external_protocol_or_platform_session(&session_id) {
            return Json(json!({
                "ok": false,
                "error": "Externe Protokoll- und Plattform-Sessions dürfen keine Sandbox-Dateien ins Host-Projekt übernehmen."
            }));
        }
        let db_cur = state.db.current();
        if db_cur.get_session_summary(&session_id).ok().flatten().is_none() {
            return Json(json!({
                "ok": false,
                "error": "Session im aktiven Profil nicht gefunden."
            }));
        }
        let profile_name = db_cur.profile_name();
        let configs = db_cur.get_all_configs().unwrap_or_default();
        let sess_cwd = db_cur
            .get_session_cwd(&session_id)
            .ok()
            .flatten()
            .filter(|p| std::path::Path::new(p).is_dir());
        let target_project = sess_cwd
            .clone()
            .unwrap_or_else(|| Self::effective_global_cwd_and_extras(&state).0);
        let sb_dir = hermes_tools::GuardrailConfig::session_sandbox_dir(&profile_name, &session_id);
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs)
            .with_session_workspace(Some(&target_project))
            .with_session_sandbox_dir(sb_dir.to_str());

        let clean_rel = req
            .rel_path
            .trim()
            .trim_start_matches("/sandbox/")
            .trim_start_matches("\\sandbox\\")
            .trim_start_matches(['/', '\\']);
        if clean_rel.is_empty() {
            return Json(json!({ "ok": false, "error": "rel_path darf nicht leer sein." }));
        }
        let src_path = match guardrails
            .resolve_virtual_sandbox_path(&format!("/sandbox/{clean_rel}"), false)
        {
            Ok(Some(p)) => p,
            Ok(None) => {
                return Json(json!({ "ok": false, "error": "Ungültiger Sandbox-Dateipfad." }));
            }
            Err(e) => return Json(json!({ "ok": false, "error": e })),
        };
        if hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
            &src_path.to_string_lossy(),
            &sb_dir.to_string_lossy(),
        ) {
            return Json(json!({
                "ok": false,
                "error": "Symlink/Junction im Sandbox-Pfad blockiert."
            }));
        }
        const MAX_PROMOTE_BYTES: u64 = 32 * 1024 * 1024;
        // Audit H8: Quell-Handle symlinksicher (O_NOFOLLOW) öffnen und gebunden lesen (kein Größen-/Symlink-TOCTOU).
        let mut src_file = match hermes_tools::file_ops::open_file_read_no_symlink(&src_path) {
            Ok(f) => f,
            Err(_) => {
                return Json(json!({
                    "ok": false,
                    "error": "Sandbox-Datei nicht gefunden oder kein reguläres, symlink-freies File."
                }));
            }
        };
        let mut promoted_bytes: Vec<u8> = Vec::new();
        {
            use std::io::Read;
            if let Err(e) = src_file
                .by_ref()
                .take(MAX_PROMOTE_BYTES + 1)
                .read_to_end(&mut promoted_bytes)
            {
                return Json(json!({
                    "ok": false,
                    "error": format!("Sandbox-Datei konnte nicht gelesen werden: {e}")
                }));
            }
        }
        if promoted_bytes.len() as u64 > MAX_PROMOTE_BYTES {
            return Json(json!({
                "ok": false,
                "error": "Sandbox-Datei überschreitet das Übernahme-Limit von 32 MiB."
            }));
        }

        let target_rel_raw = req
            .target_rel_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(clean_rel);
        if target_rel_raw.contains(['\0', '\r', '\n', ':'])
            || target_rel_raw.starts_with(['/', '\\'])
        {
            return Json(json!({
                "ok": false,
                "error": "Zielpfad muss ein sicherer relativer Pfad im Projektverzeichnis sein."
            }));
        }
        let mut dest_segments: Vec<&str> = Vec::new();
        for seg in target_rel_raw.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Json(json!({
                    "ok": false,
                    "error": "Pfad-Traversal ('..') im Zielpfad blockiert."
                }));
            }
            // Audit H8: Windows-Trailing-Dot/Space (`.env.` → `.env`) und reservierte DOS-Gerätenamen blockieren!
            if seg.ends_with('.') || seg.ends_with(' ') {
                return Json(json!({
                    "ok": false,
                    "error": format!("Zielpfad-Segment mit abschließendem Punkt/Leerzeichen blockiert: '{seg}'")
                }));
            }
            let stem = seg.split('.').next().unwrap_or(seg).trim().to_ascii_uppercase();
            if matches!(
                stem.as_str(),
                "CON"
                    | "PRN"
                    | "AUX"
                    | "NUL"
                    | "COM1"
                    | "COM2"
                    | "COM3"
                    | "COM4"
                    | "COM5"
                    | "COM6"
                    | "COM7"
                    | "COM8"
                    | "COM9"
                    | "LPT1"
                    | "LPT2"
                    | "LPT3"
                    | "LPT4"
                    | "LPT5"
                    | "LPT6"
                    | "LPT7"
                    | "LPT8"
                    | "LPT9"
            ) {
                return Json(json!({
                    "ok": false,
                    "error": format!("Reservierter Gerätename im Zielpfad blockiert: '{seg}'")
                }));
            }
            dest_segments.push(seg);
        }
        if dest_segments.is_empty() {
            return Json(json!({ "ok": false, "error": "Zielpfad ungültig." }));
        }
        let proj_root = std::path::PathBuf::from(&target_project);
        let Ok(proj_meta) = std::fs::symlink_metadata(&proj_root) else {
            return Json(json!({ "ok": false, "error": "Ziel-Projektverzeichnis existiert nicht." }));
        };
        if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&proj_root, &proj_meta)
            || !proj_meta.is_dir()
        {
            return Json(json!({ "ok": false, "error": "Ziel-Projektverzeichnis ist ungültig." }));
        }
        let mut dest_path = proj_root.clone();
        for seg in &dest_segments {
            dest_path.push(seg);
            if let Ok(m) = std::fs::symlink_metadata(&dest_path)
                && hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&dest_path, &m)
            {
                return Json(json!({
                    "ok": false,
                    "error": "Symlink/Junction im Zielpfad des Projektverzeichnisses blockiert."
                }));
            }
        }
        if crate::is_unsafe_unc_or_device_path(&dest_path) {
            return Json(json!({
                "ok": false,
                "error": "UNC-/Device-Zielpfad blockiert."
            }));
        }
        let proj_real =
            hermes_tools::GuardrailConfig::canonical_or_normalized(&proj_root.to_string_lossy());
        let dest_str = dest_path.to_string_lossy().into_owned();
        let dest_real = hermes_tools::GuardrailConfig::canonical_or_normalized(&dest_str);
        if guardrails.path_blocked(&dest_str)
            || guardrails.path_blocked(&dest_real)
            || hermes_tools::GuardrailConfig::path_overlaps_any_attachments_root(&dest_real)
            || hermes_tools::GuardrailConfig::path_overlaps_any_sandboxes_root(&dest_real)
            || hermes_tools::GuardrailConfig::path_overlaps_any_skills_root(&dest_real)
            || !hermes_tools::GuardrailConfig::path_within_root(&dest_real, &proj_real)
            || hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
                &dest_str,
                &proj_root.to_string_lossy(),
            )
        {
            return Json(json!({
                "ok": false,
                "error": "Zielpfad ist gesperrt oder liegt außerhalb des Projektverzeichnisses."
            }));
        }
        if let Some(parent) = dest_path.parent()
            && !parent.exists()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            return Json(json!({
                "ok": false,
                "error": format!("Zielordner konnte nicht erstellt werden: {e}")
            }));
        }
        if hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
            &dest_str,
            &proj_root.to_string_lossy(),
        ) {
            return Json(json!({
                "ok": false,
                "error": "Symlink im Zielpfad des Projektverzeichnisses blockiert."
            }));
        }
        // Audit H8: Atomare, symlink-geschützte Zielschreibung (`create_new(!overwrite)` + O_NOFOLLOW).
        match hermes_tools::file_ops::write_file_no_symlink(
            &dest_path,
            &promoted_bytes,
            !req.overwrite,
        ) {
            Ok(()) => {
                let bytes = promoted_bytes.len() as u64;
                Self::record_workspace_audit(
                    &state,
                    Some(&session_id),
                    "sandbox_file_promoted",
                    &format!(
                        "/sandbox/{} -> {} ({bytes} Bytes)",
                        clean_rel,
                        dest_path.display()
                    ),
                );
                Json(json!({
                    "ok": true,
                    "bytes": bytes,
                    "dest_path": dest_path.to_string_lossy(),
                    "dest_rel": dest_segments.join("/"),
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && !req.overwrite => {
                Json(json!({
                    "ok": false,
                    "exists": true,
                    "error": format!(
                        "Zieldatei existiert bereits im Projekt ({}). Mit overwrite=true überschreiben.",
                        dest_segments.join("/")
                    )
                }))
            }
            Err(e) => Json(json!({
                "ok": false,
                "error": format!("Übernahme fehlgeschlagen: {e}")
            })),
        }
    }

    /// v0.5.18: `GET /api/artifacts/sandbox-files` — Aggregiert Sandbox-Dateien aller Sessions
    /// des aktiven Profils für den eigenen Tab `🧪 Sandbox-Dateien` in der Artefakte-Ansicht
    /// (strikt profil-isoliert, symlink-frei, read-only).
    pub(super) async fn artifacts_sandbox_files_list_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let db_cur = state.db.current();
        let profile_name = db_cur.profile_name();
        let sessions = db_cur.list_sessions().unwrap_or_default();
        let mut all_files: Vec<serde_json::Value> = Vec::new();
        const MAX_TOTAL_FILES: usize = 300;
        for sess in sessions.into_iter().take(60) {
            if all_files.len() >= MAX_TOTAL_FILES {
                break;
            }
            let sb_dir =
                hermes_tools::GuardrailConfig::session_sandbox_dir(&profile_name, &sess.id);
            let Ok(meta) = std::fs::symlink_metadata(&sb_dir) else {
                continue;
            };
            if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&sb_dir, &meta) || !meta.is_dir() {
                continue;
            }
            let base_real =
                hermes_tools::GuardrailConfig::canonical_or_normalized(&sb_dir.to_string_lossy());
            let sess_title = sess
                .title
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or(&sess.id)
                .to_string();
            let mut per_sess: Vec<serde_json::Value> = Vec::new();
            Self::collect_sandbox_dir_entries(&sb_dir, &base_real, &sb_dir, 0, 80, &mut per_sess);
            for mut item in per_sess {
                if all_files.len() >= MAX_TOTAL_FILES {
                    break;
                }
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("session_id".to_string(), json!(sess.id));
                    obj.insert("session_title".to_string(), json!(sess_title));
                }
                all_files.push(item);
            }
        }
        all_files.sort_by(|a, b| {
            b["mtime_ms"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["mtime_ms"].as_u64().unwrap_or(0))
        });
        Json(json!({
            "ok": true,
            "profile": profile_name,
            "total": all_files.len(),
            "files": all_files,
        }))
    }

    fn collect_sandbox_dir_entries(
        base: &std::path::Path,
        base_real: &str,
        cur: &std::path::Path,
        depth: usize,
        max_files: usize,
        out: &mut Vec<serde_json::Value>,
    ) {
        if depth > 4 || out.len() >= max_files {
            return;
        }
        let Ok(rd) = std::fs::read_dir(cur) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if out.len() >= max_files {
                break;
            }
            let p = entry.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            // Audit HIGH-1: Sowohl Symlinks als auch Windows-NTFS-Junctions/Reparse-Points
            // blockieren + kanonisches Containment unter `base_real` erzwingen.
            if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&p, &m) {
                continue;
            }
            let p_real =
                hermes_tools::GuardrailConfig::canonical_or_normalized(&p.to_string_lossy());
            if !hermes_tools::GuardrailConfig::path_within_root(&p_real, base_real) {
                continue;
            }
            if m.is_dir() {
                Self::collect_sandbox_dir_entries(base, base_real, &p, depth + 1, max_files, out);
            } else if m.is_file()
                && let Ok(rel) = p.strip_prefix(base)
            {
                let rel_slash = rel.to_string_lossy().replace('\\', "/");
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&rel_slash)
                    .to_string();
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let previewable = matches!(
                    ext.as_str(),
                    "html"
                        | "htm"
                        | "svg"
                        | "md"
                        | "markdown"
                        | "mmd"
                        | "mermaid"
                        | "json"
                        | "js"
                        | "mjs"
                        | "ts"
                        | "css"
                        | "txt"
                        | "csv"
                        | "xml"
                        | "yaml"
                        | "yml"
                        | "py"
                        | "rs"
                        | "sh"
                        | "ps1"
                        | "sql"
                        | "toml"
                );
                let mtime_ms = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                out.push(json!({
                    "name": name,
                    "rel_path": rel_slash,
                    "virtual_path": format!("/sandbox/{rel_slash}"),
                    "size": m.len(),
                    "ext": ext,
                    "mtime_ms": mtime_ms,
                    "previewable": previewable,
                }));
            }
        }
    }

    /// v0.5.18: `POST /api/sessions/{id}/sandbox-files/to-artifact` — Übernimmt eine Datei aus
    /// `/sandbox/<rel>` bewusst in die dauerhafte Artefakte-Galerie (`<artifacts>/sandbox-exports/`).
    pub(super) async fn session_sandbox_files_to_artifact_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
        Json(req): Json<SandboxFileRelRequest>,
    ) -> Json<serde_json::Value> {
        if hermes_agent::is_external_protocol_or_platform_session(&session_id) {
            return Json(json!({
                "ok": false,
                "error": "Externe Protokoll- und Plattform-Sessions dürfen keine Sandbox-Dateien als Artefakt speichern."
            }));
        }
        let db_cur = state.db.current();
        if db_cur.get_session_summary(&session_id).ok().flatten().is_none() {
            return Json(json!({
                "ok": false,
                "error": "Session im aktiven Profil nicht gefunden."
            }));
        }
        let profile_name = db_cur.profile_name();
        let configs = db_cur.get_all_configs().unwrap_or_default();
        let sb_dir = hermes_tools::GuardrailConfig::session_sandbox_dir(&profile_name, &session_id);
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs)
            .with_session_sandbox_dir(sb_dir.to_str());
        let clean_rel = req
            .rel_path
            .trim()
            .trim_start_matches("/sandbox/")
            .trim_start_matches("\\sandbox\\")
            .trim_start_matches(['/', '\\']);
        if clean_rel.is_empty() {
            return Json(json!({ "ok": false, "error": "rel_path darf nicht leer sein." }));
        }
        let src_path = match guardrails
            .resolve_virtual_sandbox_path(&format!("/sandbox/{clean_rel}"), false)
        {
            Ok(Some(p)) => p,
            Ok(None) => return Json(json!({ "ok": false, "error": "Ungültiger Sandbox-Dateipfad." })),
            Err(e) => return Json(json!({ "ok": false, "error": e })),
        };
        if hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
            &src_path.to_string_lossy(),
            &sb_dir.to_string_lossy(),
        ) {
            return Json(json!({
                "ok": false,
                "error": "Symlink im Sandbox-Pfad blockiert."
            }));
        }
        const MAX_ARTIFACT_BYTES: u64 = 32 * 1024 * 1024;
        let mut src_file = match hermes_tools::file_ops::open_file_read_no_symlink(&src_path) {
            Ok(f) => f,
            Err(_) => {
                return Json(json!({
                    "ok": false,
                    "error": "Sandbox-Datei nicht gefunden oder kein reguläres, symlink-freies File."
                }));
            }
        };
        let mut bytes: Vec<u8> = Vec::new();
        {
            use std::io::Read;
            if let Err(e) = src_file
                .by_ref()
                .take(MAX_ARTIFACT_BYTES + 1)
                .read_to_end(&mut bytes)
            {
                return Json(json!({
                    "ok": false,
                    "error": format!("Sandbox-Datei konnte nicht gelesen werden: {e}")
                }));
            }
        }
        if bytes.len() as u64 > MAX_ARTIFACT_BYTES {
            return Json(json!({
                "ok": false,
                "error": "Sandbox-Datei überschreitet das Artefakt-Limit von 32 MiB."
            }));
        }
        let orig_name = src_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sandbox-datei");
        match crate::artifacts::ArtifactsManager::save_sandbox_export_bytes(
            orig_name,
            req.title.as_deref(),
            &bytes,
            Some(&db_cur),
        ) {
            Ok(item) => {
                Self::record_workspace_audit(
                    &state,
                    Some(&session_id),
                    "sandbox_to_artifact",
                    &format!("/sandbox/{clean_rel} -> {} ({} Bytes)", item.path, bytes.len()),
                );
                Json(json!({ "ok": true, "artifact": item }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e })),
        }
    }

    /// v0.5.18: `POST /api/sessions/{id}/sandbox-files/delete` — Löscht gezielt eine Datei
    /// innerhalb des isolierten Session-Sandbox-Ordners (Symlink- & Traversal-geschützt).
    pub(super) async fn session_sandbox_files_delete_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
        Json(req): Json<SandboxFileRelRequest>,
    ) -> Json<serde_json::Value> {
        if hermes_agent::is_external_protocol_or_platform_session(&session_id) {
            return Json(json!({
                "ok": false,
                "error": "Externe Protokoll- und Plattform-Sessions dürfen keine Sandbox-Dateien löschen."
            }));
        }
        let db_cur = state.db.current();
        if db_cur.get_session_summary(&session_id).ok().flatten().is_none() {
            return Json(json!({
                "ok": false,
                "error": "Session im aktiven Profil nicht gefunden."
            }));
        }
        let profile_name = db_cur.profile_name();
        let configs = db_cur.get_all_configs().unwrap_or_default();
        let sb_dir = hermes_tools::GuardrailConfig::session_sandbox_dir(&profile_name, &session_id);
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs)
            .with_session_sandbox_dir(sb_dir.to_str());
        let clean_rel = req
            .rel_path
            .trim()
            .trim_start_matches("/sandbox/")
            .trim_start_matches("\\sandbox\\")
            .trim_start_matches(['/', '\\']);
        if clean_rel.is_empty() {
            return Json(json!({ "ok": false, "error": "rel_path darf nicht leer sein." }));
        }
        let src_path = match guardrails
            .resolve_virtual_sandbox_path(&format!("/sandbox/{clean_rel}"), true)
        {
            Ok(Some(p)) => p,
            Ok(None) => return Json(json!({ "ok": false, "error": "Ungültiger Sandbox-Dateipfad." })),
            Err(e) => return Json(json!({ "ok": false, "error": e })),
        };
        if hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
            &src_path.to_string_lossy(),
            &sb_dir.to_string_lossy(),
        ) {
            return Json(json!({
                "ok": false,
                "error": "Symlink im Sandbox-Pfad blockiert."
            }));
        }
        let rel_segments: Vec<&str> = clean_rel
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        match hermes_tools::file_ops::remove_file_under_root_no_symlink(&sb_dir, &rel_segments) {
            Ok(()) => {
                Self::record_workspace_audit(
                    &state,
                    Some(&session_id),
                    "sandbox_file_deleted",
                    &format!("/sandbox/{clean_rel}"),
                );
                Json(json!({ "ok": true, "deleted": clean_rel }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Json(json!({ "ok": false, "error": "Sandbox-Datei nicht gefunden." }))
            }
            Err(e) => Json(json!({
                "ok": false,
                "error": format!("Sandbox-Datei konnte nicht gelöscht werden: {e}")
            })),
        }
    }

    /// v0.5.18: `GET /api/sessions/{id}/sandbox-files/download?rel_path=...` — Sicherer Download
    /// einer Datei aus `/sandbox` (Text & Binär, `O_NOFOLLOW`, `nosniff`, `attachment`).
    pub(super) async fn session_sandbox_files_download_handler(
        State(state): State<AppState>,
        axum::extract::Path(session_id): axum::extract::Path<String>,
        Query(q): Query<SandboxFileDownloadQuery>,
    ) -> axum::response::Response {
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;

        if hermes_agent::is_external_protocol_or_platform_session(&session_id) {
            return (StatusCode::FORBIDDEN, "Externer Session-Download blockiert").into_response();
        }
        let db_cur = state.db.current();
        if db_cur.get_session_summary(&session_id).ok().flatten().is_none() {
            return (StatusCode::NOT_FOUND, "Session im aktiven Profil nicht gefunden")
                .into_response();
        }
        let profile_name = db_cur.profile_name();
        let configs = db_cur.get_all_configs().unwrap_or_default();
        let sb_dir = hermes_tools::GuardrailConfig::session_sandbox_dir(&profile_name, &session_id);
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs)
            .with_session_sandbox_dir(sb_dir.to_str());
        let clean_rel = q
            .rel_path
            .trim()
            .trim_start_matches("/sandbox/")
            .trim_start_matches("\\sandbox\\")
            .trim_start_matches(['/', '\\']);
        if clean_rel.is_empty() {
            return (StatusCode::BAD_REQUEST, "rel_path erforderlich").into_response();
        }
        let Ok(Some(src_path)) =
            guardrails.resolve_virtual_sandbox_path(&format!("/sandbox/{clean_rel}"), false)
        else {
            return (StatusCode::BAD_REQUEST, "Ungültiger Sandbox-Pfad").into_response();
        };
        if hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
            &src_path.to_string_lossy(),
            &sb_dir.to_string_lossy(),
        ) {
            return (StatusCode::FORBIDDEN, "Symlink im Sandbox-Pfad blockiert").into_response();
        }
        const MAX_DOWNLOAD_BYTES: u64 = 32 * 1024 * 1024;
        let Ok(mut f) = hermes_tools::file_ops::open_file_read_no_symlink(&src_path) else {
            return (StatusCode::NOT_FOUND, "Sandbox-Datei nicht gefunden").into_response();
        };
        let mut bytes: Vec<u8> = Vec::new();
        {
            use std::io::Read;
            if f.by_ref()
                .take(MAX_DOWNLOAD_BYTES + 1)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return (StatusCode::INTERNAL_SERVER_ERROR, "Lesefehler").into_response();
            }
        }
        if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
            return (StatusCode::PAYLOAD_TOO_LARGE, "Datei größer als 32 MiB").into_response();
        }
        let raw_name = src_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sandbox-file");
        let safe_name: String = raw_name
            .chars()
            .filter(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ')
            })
            .collect();
        let final_name = if safe_name.trim().is_empty() {
            "sandbox-file".to_string()
        } else {
            safe_name.trim().to_string()
        };
        let mut resp = (StatusCode::OK, bytes).into_response();
        let headers = resp.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{final_name}\"")) {
            headers.insert(header::CONTENT_DISPOSITION, cd);
        }
        resp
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
            let db_cur = state.db.current();
            let configs = db_cur.get_all_configs().unwrap_or_default();
            let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
            let canon = match Self::validate_workspace_dir_candidate(&guardrails, raw) {
                Ok(c) => c,
                Err(e) => return Json(json!({ "ok": false, "error": e })),
            };
            let _ = db_cur.ensure_session(&session_id, "desktop", None);
            if let Err(e) = db_cur.update_session_cwd(&session_id, &canon) {
                return Json(json!({
                    "ok": false,
                    "error": format!("Konnte Chat-Arbeitsverzeichnis nicht speichern: {e}")
                }));
            }
            hermes_agent::set_session_shell_cwd(&session_id, Some(&canon));

            // v0.5.24: Eingegebenen Chat-Ordner automatisch auch zu den aktuellen Projektordnern
            // hinzufügen — im Sandbox-Modus strikt Nur Lesen (RO), niemals automatisch in writable_dirs.
            let mut next_extras = extra_dirs.clone();
            let canon_norm = hermes_tools::GuardrailConfig::canonical_or_normalized(&canon);
            let already_listed = std::iter::once(global_cwd.as_str())
                .chain(next_extras.iter().map(String::as_str))
                .filter(|r| !r.trim().is_empty())
                .any(|root| {
                    let rn = hermes_tools::GuardrailConfig::canonical_or_normalized(root);
                    #[cfg(windows)]
                    {
                        rn.eq_ignore_ascii_case(&canon_norm)
                    }
                    #[cfg(not(windows))]
                    {
                        rn == canon_norm
                    }
                });
            let mut added_to_workspaces = false;
            if !already_listed && next_extras.len() < 64 {
                next_extras.push(canon.clone());
                let serialized =
                    serde_json::to_string(&next_extras).unwrap_or_else(|_| "[]".to_string());
                match db_cur.set_config("terminal.workspace_dirs", &serialized) {
                    Ok(()) => {
                        added_to_workspaces = true;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "session_cwd_set: Konnte Projektordner nicht in terminal.workspace_dirs übernehmen: {e}"
                        );
                    }
                }
            }
            let (global_cwd, extra_dirs, all_dirs) = Self::effective_global_cwd_and_extras(&state);
            let refreshed_cfg = db_cur.get_all_configs().unwrap_or_default();
            let refreshed_g = hermes_tools::GuardrailConfig::from_configs(&refreshed_cfg);

            Self::record_workspace_audit(
                &state,
                Some(&session_id),
                "session_cwd_set",
                &format!(
                    "Chat-Arbeitsverzeichnis gesetzt: {canon} (added_to_workspaces_ro={added_to_workspaces})"
                ),
            );
            if added_to_workspaces {
                let _ = state.event_bus.send(
                    json!({
                        "type": "workspaces_changed",
                        "cwd": global_cwd,
                        "extra_dirs": extra_dirs,
                        "all_dirs": all_dirs,
                        "workspace_readonly_default": refreshed_g.sandbox_workspace_readonly,
                        "writable_dirs": refreshed_g.sandbox_writable_dirs,
                        "always_mount_dir": refreshed_g.always_mount_dir,
                        "always_mount_mode": refreshed_g.always_mount_mode,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
            }
            let _ = state.event_bus.send(
                json!({
                    "type": "session_cwd_changed",
                    "session_id": session_id,
                    "session_cwd": canon,
                    "effective_cwd": canon,
                    "inherited": false,
                    "global_cwd": global_cwd,
                    "extra_dirs": extra_dirs,
                    "all_dirs": all_dirs,
                    "added_to_workspaces": added_to_workspaces,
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
                "cwd": global_cwd,
                "global_cwd": global_cwd,
                "extra_dirs": extra_dirs,
                "all_dirs": all_dirs,
                "added_to_workspaces": added_to_workspaces,
                "workspace_readonly_default": refreshed_g.sandbox_workspace_readonly,
                "writable_dirs": refreshed_g.sandbox_writable_dirs,
                "always_mount_dir": refreshed_g.always_mount_dir,
                "always_mount_mode": refreshed_g.always_mount_mode,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn test_state() -> AppState {
        let db = Arc::new(hermes_state::StateDb::open_in_memory().expect("in-memory StateDb"));
        let agent = Arc::new(hermes_agent::AgentLoop::new(db.clone()));
        let remote_manager = Arc::new(crate::remote_support::RemoteSessionManager::new());
        AppState::new(agent, db, remote_manager, 0)
    }

    #[tokio::test]
    async fn f3_workspaces_update_and_cwd_set_persist_and_prune_writable_dirs_atomically() {
        let _env_guard = crate::test_env::ENV_LOCK.lock().await;
        let state = test_state();
        let root = std::env::temp_dir().join(format!(
            "hermes-f3-ws-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let dir_a = root.join("proj_a");
        let dir_b = root.join("proj_b");
        let dir_c = root.join("proj_c");
        let dir_shared = root.join("shared_mount");
        for d in [&dir_a, &dir_b, &dir_c, &dir_shared] {
            std::fs::create_dir_all(d).unwrap();
        }
        let a_str = dir_a.to_string_lossy().to_string();
        let b_str = dir_b.to_string_lossy().to_string();
        let c_str = dir_c.to_string_lossy().to_string();
        let shared_str = dir_shared.to_string_lossy().to_string();

        // 1. Set primary CWD to dir_a and add dir_b as workspace
        let Json(r1) = GatewayServer::cwd_set_handler(
            State(state.clone()),
            Json(SetCwdRequest { cwd: a_str.clone() }),
        )
        .await;
        assert_eq!(r1["ok"], true, "cwd_set failed: {r1}");

        let Json(r2) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "add".into(),
                path: Some(b_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r2["ok"], true, "workspace add failed: {r2}");

        // 2. set_writable allows configured dir_b, rejects unconfigured dir_c
        let Json(r_ok_rw) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "set_writable".into(),
                path: Some(b_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: Some(true),
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_ok_rw["ok"], true);
        assert_eq!(r_ok_rw["writable_dirs"].as_array().unwrap().len(), 1);

        let Json(r_bad_rw) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "set_writable".into(),
                path: Some(c_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: Some(true),
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_bad_rw["ok"], false, "unconfigured dir must be rejected for set_writable");

        // 3. Removing dir_b atomically prunes it from terminal.sandbox_writable_dirs
        let Json(r_rem) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "remove".into(),
                path: Some(b_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_rem["ok"], true);
        assert!(r_rem["writable_dirs"].as_array().unwrap().is_empty());

        // 4. Mark dir_a writable, then switch primary via set_primary to dir_c -> dir_a must be pruned
        let Json(r_a_rw) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "set_writable".into(),
                path: Some(a_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: Some(true),
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_a_rw["ok"], true);
        assert_eq!(r_a_rw["writable_dirs"].as_array().unwrap().len(), 1);

        let Json(r_prim) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "set_primary".into(),
                path: Some(c_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_prim["ok"], true);
        assert!(
            r_prim["writable_dirs"].as_array().unwrap().is_empty(),
            "set_primary must atomically prune old primary from writable_dirs: {r_prim}"
        );

        // 4b. Mark dir_c writable, then switch via cwd_set_handler back to dir_a -> dir_c must be pruned atomically
        let Json(r_c_rw) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "set_writable".into(),
                path: Some(c_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: Some(true),
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_c_rw["ok"], true);
        assert_eq!(r_c_rw["writable_dirs"].as_array().unwrap().len(), 1);

        let Json(r_cwd_prune) = GatewayServer::cwd_set_handler(
            State(state.clone()),
            Json(SetCwdRequest { cwd: a_str.clone() }),
        )
        .await;
        assert_eq!(r_cwd_prune["ok"], true);
        let Json(r_ws_after) = GatewayServer::workspaces_get_handler(State(state.clone())).await;
        assert!(
            r_ws_after["writable_dirs"].as_array().unwrap().is_empty(),
            "cwd_set_handler must atomically prune old primary from writable_dirs: {r_ws_after}"
        );

        // 5. set_always_mount ro -> off clears cleanly
        let Json(r_am_ro) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "set_always_mount".into(),
                path: Some(shared_str.clone()),
                paths: None,
                dismissed_paths: None,
                writable: None,
                mode: Some("ro".into()),
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_am_ro["ok"], true);
        assert_eq!(r_am_ro["always_mount_mode"], "ro");

        let Json(r_am_off) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "set_always_mount".into(),
                path: Some(String::new()),
                paths: None,
                dismissed_paths: None,
                writable: None,
                mode: Some("off".into()),
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_am_off["ok"], true);
        assert_eq!(r_am_off["always_mount_mode"], "off");
        assert!(
            r_am_off["always_mount_dir"].is_null()
                || r_am_off["always_mount_dir"].as_str().unwrap_or("").is_empty()
        );

        // 6. Unknown action fails closed
        let Json(r_unk) = GatewayServer::workspaces_update_handler(
            State(state),
            Json(WorkspacesUpdateRequest {
                action: "drop_all".into(),
                path: None,
                paths: None,
                dismissed_paths: None,
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_unk["ok"], false);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn v0524_auto_readonly_folder_add_check_dirs_and_session_cwd_sync() {
        let _env_guard = crate::test_env::ENV_LOCK.lock().await;
        let state = test_state();
        let root = std::env::temp_dir().join(format!(
            "hermes-v0524-ws-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let dir_primary = root.join("primary_proj");
        let dir_sub = dir_primary.join("nested_sub");
        let dir_auto = root.join("auto_detected_proj");
        let dir_chat = root.join("chat_dedicated_proj");
        let file_not_dir = root.join("plain_file.txt");
        for d in [&dir_primary, &dir_sub, &dir_auto, &dir_chat] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(&file_not_dir, "hello").unwrap();

        let p_str = dir_primary.to_string_lossy().to_string();
        let sub_str = dir_sub.to_string_lossy().to_string();
        let auto_str = dir_auto.to_string_lossy().to_string();
        let chat_str = dir_chat.to_string_lossy().to_string();
        let file_str = file_not_dir.to_string_lossy().to_string();

        let Json(r_prim) = GatewayServer::cwd_set_handler(
            State(state.clone()),
            Json(SetCwdRequest { cwd: p_str.clone() }),
        )
        .await;
        assert_eq!(r_prim["ok"], true);

        // 1. check_dirs: validates dir_auto, marks dir_sub as already_covered, ignores file & nonexistent without mutating DB
        let Json(r_chk) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "check_dirs".into(),
                path: None,
                paths: Some(vec![
                    auto_str.clone(),
                    sub_str.clone(),
                    file_str.clone(),
                    root.join("does_not_exist").to_string_lossy().to_string(),
                ]),
                dismissed_paths: None,
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_chk["ok"], true);
        assert_eq!(r_chk["candidates"].as_array().unwrap().len(), 1);
        assert_eq!(r_chk["pairs"].as_array().unwrap().len(), 1);
        assert_eq!(r_chk["already_covered"].as_array().unwrap().len(), 1);
        assert!(
            state
                .db
                .current()
                .get_config("terminal.workspace_dirs")
                .unwrap()
                .is_none(),
            "check_dirs must be strictly read-only"
        );

        // 1b. add_readonly_auto honors dismissed_paths even when candidate is a non-canonical raw variant
        let dir_dismissed = root.join("dismissed_proj");
        std::fs::create_dir_all(&dir_dismissed).unwrap();
        let dismissed_canon = dir_dismissed
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .replace(r"\\?\", "");
        let non_canonical_raw = format!(
            "{0}{1}..{1}dismissed_proj",
            dir_primary.to_string_lossy(),
            std::path::MAIN_SEPARATOR
        );
        let Json(r_dism) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "add_readonly_auto".into(),
                path: None,
                paths: Some(vec![non_canonical_raw]),
                dismissed_paths: Some(vec![dismissed_canon]),
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_dism["ok"], true);
        assert!(
            r_dism["added"].as_array().unwrap().is_empty(),
            "dismissed canonical folder must not be bypassed via non-canonical raw path: {r_dism}"
        );

        // 2. add_readonly_auto: adds dir_auto to terminal.workspace_dirs as strictly RO (never in writable_dirs)
        let Json(r_auto) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "add_readonly_auto".into(),
                path: None,
                paths: Some(vec![auto_str.clone(), sub_str.clone(), file_str.clone()]),
                dismissed_paths: None,
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_auto["ok"], true);
        assert_eq!(r_auto["added"].as_array().unwrap().len(), 1);
        assert_eq!(r_auto["already_covered"].as_array().unwrap().len(), 1);
        assert_eq!(r_auto["workspace_readonly_default"], true);
        assert!(
            r_auto["writable_dirs"].as_array().unwrap().is_empty(),
            "auto-added folder must stay strictly Read-Only in Sandbox"
        );

        // 3. session_cwd_set_handler: assigns chat folder AND adds it to terminal.workspace_dirs as RO
        let Json(r_sess) = GatewayServer::session_cwd_set_handler(
            State(state.clone()),
            axum::extract::Path("sess-v0524-test".to_string()),
            Json(SetSessionCwdRequest {
                cwd: Some(chat_str.clone()),
            }),
        )
        .await;
        assert_eq!(r_sess["ok"], true);
        assert_eq!(r_sess["added_to_workspaces"], true);
        assert_eq!(r_sess["workspace_readonly_default"], true);
        assert!(
            r_sess["writable_dirs"].as_array().unwrap().is_empty(),
            "session_cwd auto-sync must stay strictly Read-Only in Sandbox"
        );
        let extras = r_sess["extra_dirs"].as_array().unwrap();
        assert_eq!(extras.len(), 2, "expected dir_auto + dir_chat in extra_dirs: {r_sess}");

        // 4. Fail-closed: if permissions.sandbox_workspace_readonly=false, add_readonly_auto refuses to silently mount RW
        state
            .db
            .current()
            .set_config("permissions.sandbox_workspace_readonly", "false")
            .unwrap();
        let dir_rw_blocked = root.join("should_not_auto_mount_rw");
        std::fs::create_dir_all(&dir_rw_blocked).unwrap();
        let Json(r_fc) = GatewayServer::workspaces_update_handler(
            State(state.clone()),
            Json(WorkspacesUpdateRequest {
                action: "add_readonly_auto".into(),
                path: None,
                paths: Some(vec![dir_rw_blocked.to_string_lossy().to_string()]),
                dismissed_paths: None,
                writable: None,
                mode: None,
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r_fc["ok"], true);
        assert_eq!(r_fc["auto_readonly_disabled"], true);
        assert!(
            r_fc["added"].as_array().unwrap().is_empty(),
            "add_readonly_auto must fail-closed when sandbox_workspace_readonly is false: {r_fc}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
