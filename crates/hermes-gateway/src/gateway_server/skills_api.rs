use super::{AppState, GatewayServer};
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::{Value, json};
use super::types::{
    SkillDeleteRequest, SkillDetailsQuery, SkillGroupToggleRequest, SkillImportRequest,
    SkillLearnFromRecordingRequest, SkillSaveRequest, SkillToggleRequest,
};

/// Durchsucht ein Verzeichnis rekursiv nach Skills mit SKILL.md
pub fn walkdir_skills(base: &std::path::Path) -> Vec<(String, String, String)> {
    let mut results = Vec::new();
    let mut stack = vec![(base.to_path_buf(), 0usize)];
    // L-06: Visited-Set (canonicalisierte Pfade) verhindert Endlosschleifen bei Symlink-Zyklen
    let mut visited: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::new();

    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 {
            continue;
        }
        if let Ok(canon) = std::fs::canonicalize(&dir)
            && !visited.insert(canon)
        {
            continue; // bereits besucht (Symlink-Zyklus oder Duplikat)
        }

        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();

                let low = name.to_ascii_lowercase();
                if name == "AGENTS.md"
                    || name.starts_with('.')
                    || matches!(
                        low.as_str(),
                        "target"
                            | "node_modules"
                            | "scripts"
                            | "references"
                            | "assets"
                            | "templates"
                            | "examples"
                            | "__pycache__"
                    )
                {
                    continue;
                }

                // Audit MEDIUM-03: Symlinks & Windows-NTFS-Junctions überspringen.
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&path, &meta) {
                    continue;
                }

                if meta.is_dir() {
                    let skill_md = path.join("SKILL.md");
                    if skill_md.is_file()
                        && std::fs::symlink_metadata(&skill_md)
                            .map(|m| !hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&skill_md, &m))
                            .unwrap_or(false)
                    {
                        let mut desc = format!("Skill: {}", name);
                        if let Ok(content) = std::fs::read_to_string(&skill_md)
                            && let Some(extracted) = hermes_agent::extract_skill_description(&content)
                        {
                            desc = extracted;
                        }
                        results.push((name, path.to_string_lossy().to_string(), desc));
                    }
                    // Audit HIGH-03: Immer in Unterverzeichnisse absteigen (bis Tiefe 4), damit
                    // Sub-Skills unterhalb einer Gruppen-SKILL.md nicht unsichtbar bleiben.
                    stack.push((path, depth + 1));
                }
            }
        }
    }
    results
}

impl GatewayServer {
    pub async fn skills_list_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let configs = state.db.current().get_all_configs().unwrap_or_default();
        let mut skills = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for (base, provenance) in crate::skill_root_candidates() {
            if !base.exists() {
                continue;
            }

            // 1. Rekursiver Scan für verschachtelte Skills (z.B. devops/sdlc-review/SKILL.md)
            let walker = walkdir_skills(&base);
            for (name, path, desc) in walker {
                if !seen.contains(&name) {
                    seen.insert(name.clone());
                    let cfg_key = format!("skill.{}.enabled", name);
                    let enabled = configs.get(&cfg_key).map(|v| v != "false").unwrap_or(true);
                    let dir_path = std::path::Path::new(&path);
                    let md_raw = std::fs::read_to_string(dir_path.join("SKILL.md")).unwrap_or_default();
                    let meta = hermes_agent::parse_skill_metadata(&md_raw);
                    let group = meta
                        .group
                        .or_else(|| hermes_agent::infer_skill_group_from_path(&base, dir_path));
                    let rel_path = dir_path
                        .strip_prefix(&base)
                        .ok()
                        .map(|r| r.to_string_lossy().replace('\\', "/"));
                    skills.push(json!({
                        "name": name,
                        "path": path,
                        "rel_path": rel_path,
                        "description": desc,
                        "enabled": enabled,
                        "provenance": provenance,
                        "group": group,
                        "kind": meta.kind,
                        "includes": meta.includes,
                        "tags": meta.tags,
                        "editable": true
                    }));
                }
            }
        }
        skills.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Json(json!({ "ok": true, "count": skills.len(), "skills": skills }))
    }

    pub(super) async fn skills_toggle_handler(
        State(state): State<AppState>,
        Json(req): Json<SkillToggleRequest>,
    ) -> Json<serde_json::Value> {
        let cfg_key = format!("skill.{}.enabled", req.name);
        let val = if req.enabled { "true" } else { "false" };
        if let Err(e) = state.db.current().set_config(&cfg_key, val) {
            return Json(json!({ "ok": false, "error": e.to_string() }));
        }

        Json(json!({
            "ok": true,
            "name": req.name,
            "enabled": req.enabled,
            "message": format!("Skill '{}' wurde {}", req.name, if req.enabled { "aktiviert" } else { "deaktiviert" })
        }))
    }

    pub(super) async fn skills_toggle_group_handler(
        State(state): State<AppState>,
        Json(req): Json<SkillGroupToggleRequest>,
    ) -> Json<serde_json::Value> {
        let Some(norm_group) = hermes_agent::normalize_skill_group_path(&req.group) else {
            return Json(json!({
                "ok": false,
                "error": "Ungültiger Gruppenpfad."
            }));
        };
        let norm_lower = norm_group.to_ascii_lowercase();
        let prefix = format!("{norm_lower}/");
        let mut seen = std::collections::HashSet::new();
        let mut matched_names: Vec<String> = Vec::new();
        for (base, _) in crate::skill_root_candidates() {
            if !base.exists() {
                continue;
            }
            for (name, path, _) in walkdir_skills(&base) {
                if !seen.insert(name.clone()) {
                    continue;
                }
                let dir_path = std::path::Path::new(&path);
                let md_raw = std::fs::read_to_string(dir_path.join("SKILL.md")).unwrap_or_default();
                let meta = hermes_agent::parse_skill_metadata(&md_raw);
                let grp = meta
                    .group
                    .or_else(|| hermes_agent::infer_skill_group_from_path(&base, dir_path));
                if let Some(g) = grp {
                    let gl = g.to_ascii_lowercase();
                    if gl == norm_lower || gl.starts_with(&prefix) {
                        matched_names.push(name);
                    }
                }
            }
        }
        let val = if req.enabled { "true" } else { "false" };
        let pairs: Vec<(String, String)> = matched_names
            .iter()
            .map(|n| (format!("skill.{n}.enabled"), val.to_string()))
            .collect();
        let pair_refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if let Err(e) = state.db.current().set_configs_atomic(&pair_refs) {
            return Json(json!({ "ok": false, "error": e.to_string() }));
        }
        let _ = state.event_bus.send(
            json!({
                "type": "skills_changed",
                "group": norm_group,
                "enabled": req.enabled,
                "count": matched_names.len(),
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        Json(json!({
            "ok": true,
            "group": norm_group,
            "enabled": req.enabled,
            "count": matched_names.len(),
            "skills": matched_names,
        }))
    }

    pub(super) async fn skills_details_handler(
        State(state): State<AppState>,
        Query(query): Query<SkillDetailsQuery>,
    ) -> Json<serde_json::Value> {
        let name = query.name.trim().to_string();
        if name.is_empty() {
            return Json(json!({ "ok": false, "error": "Skill-Name fehlt" }));
        }
        let hub_guard = state.skills_hub.lock().await;
        let store_hit = {
            let store = hub_guard.store.lock().unwrap_or_else(|e| e.into_inner());
            store.get_skill_content(&name).ok().flatten()
        };
        drop(hub_guard);

        if let Some((content, md_path)) = store_hit {
            let dir_p = md_path.parent().unwrap_or(md_path.as_path());
            let dir_path = dir_p.to_string_lossy().to_string();
            let meta = hermes_agent::parse_skill_metadata(&content);
            let group = meta.group.or_else(|| {
                crate::skill_root_candidates()
                    .iter()
                    .find_map(|(base, _)| hermes_agent::infer_skill_group_from_path(base, dir_p))
            });
            let desc = meta.description.unwrap_or_default();
            return Json(json!({
                "ok": true,
                "name": name,
                "path": dir_path,
                "description": desc,
                "group": group,
                "kind": meta.kind,
                "includes": meta.includes,
                "content": content,
                "provenance": "hub",
                "editable": true
            }));
        }

        for (base, provenance) in crate::skill_root_candidates() {
            if !base.exists() {
                continue;
            }
            for entry in walkdir_skills(&base) {
                if entry.0 == name {
                    let skill_path = std::path::Path::new(&entry.1);
                    let skill_md = skill_path.join("SKILL.md");
                    let content = if skill_md.exists() {
                        std::fs::read_to_string(&skill_md).unwrap_or_default()
                    } else {
                        format!(
                            "# Skill: {}\n\nKeine detaillierte SKILL.md Dokumentation vorhanden.",
                            name
                        )
                    };
                    let meta = hermes_agent::parse_skill_metadata(&content);
                    let group = meta
                        .group
                        .or_else(|| hermes_agent::infer_skill_group_from_path(&base, skill_path));
                    return Json(json!({
                        "ok": true,
                        "name": name,
                        "path": entry.1,
                        "description": entry.2,
                        "group": group,
                        "kind": meta.kind,
                        "includes": meta.includes,
                        "content": content,
                        "provenance": provenance,
                        "editable": true
                    }));
                }
            }
        }

        Json(json!({ "ok": false, "error": "Skill nicht gefunden" }))
    }

    pub(super) async fn skills_save_handler(
        State(state): State<AppState>,
        Json(req): Json<SkillSaveRequest>,
    ) -> Json<serde_json::Value> {
        let name = req.name.trim();
        if name.is_empty() || req.content.trim().is_empty() {
            return Json(json!({
                "ok": false,
                "error": "Name und SKILL.md-Inhalt dürfen nicht leer sein."
            }));
        }

        let sanitized: String = name
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        if sanitized.is_empty()
            || sanitized == "."
            || sanitized == ".."
            || hermes_tools::GuardrailConfig::is_windows_reserved_device_segment(&sanitized)
        {
            return Json(json!({
                "ok": false,
                "error": "Ungültiger oder reservierter Skill-Name."
            }));
        }
        let root_dirs: Vec<std::path::PathBuf> = crate::skill_root_candidates()
            .into_iter()
            .map(|(p, _)| p)
            .collect();

        let norm_group = if let Some(ref g) = req.group
            && !g.trim().is_empty()
        {
            match hermes_agent::normalize_skill_group_path(g) {
                Some(ng) if hermes_skills::guard::is_safe_bundle_rel_path(&ng) => Some(ng),
                _ => {
                    return Json(json!({
                        "ok": false,
                        "error": "Ungültiger Gruppenpfad (nur max. 3 Ebenen, kein '..' oder versteckte Ordner)."
                    }));
                }
            }
        } else {
            None
        };
        let norm_kind = req
            .kind
            .as_deref()
            .and_then(hermes_agent::normalize_skill_kind);
        let includes_opt: Option<Vec<String>> = req.includes.clone().map(|list| {
            list.into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        });

        let primary_root = root_dirs
            .first()
            .cloned()
            .unwrap_or_else(|| std::path::PathBuf::from("skills"));

        let target_dir = if let Some(ref custom_path) = req.path {
            let p = std::path::PathBuf::from(custom_path);
            if crate::canonical_path_within(&p, &root_dirs) {
                p
            } else {
                return Json(json!({
                    "ok": false,
                    "error": "Zielpfad liegt außerhalb erlaubter Skill-Verzeichnisse."
                }));
            }
        } else if let Some((existing, _)) = crate::find_skill_dir_in_roots(name) {
            if !crate::canonical_path_within(&existing, &root_dirs) {
                return Json(json!({
                    "ok": false,
                    "error": "Bestehender Skill-Pfad liegt außerhalb erlaubter Skill-Verzeichnisse."
                }));
            }
            existing
        } else if let Some(ref grp) = norm_group {
            primary_root.join(grp).join(&sanitized)
        } else {
            primary_root.join(&sanitized)
        };

        let kind_patch: Option<&str> = match req.kind.as_deref() {
            Some(raw) if raw.trim().is_empty() => Some(""),
            Some(_) => norm_kind.as_deref(),
            None => None,
        };
        let group_patch: Option<&str> = match req.group.as_deref() {
            Some(raw) if raw.trim().is_empty() => Some(""),
            Some(_) => norm_group.as_deref(),
            None => None,
        };
        let final_content = if kind_patch.is_some()
            || group_patch.is_some()
            || includes_opt.is_some()
        {
            hermes_agent::upsert_skill_frontmatter(
                &req.content,
                &sanitized,
                kind_patch,
                group_patch,
                includes_opt.as_deref(),
            )
        } else {
            req.content.clone()
        };

        let guard_findings = hermes_skills::guard::scan_text("SKILL.md", &final_content);
        let guard_verdict = hermes_skills::guard::determine_verdict(&guard_findings);
        if guard_verdict == hermes_skills::guard::GuardVerdict::Dangerous
            && !req.force.unwrap_or(false)
        {
            return Json(json!({
                "ok": false,
                "blocked": true,
                "verdict": guard_verdict.gateway_label(),
                "findings": guard_findings.iter().map(|f| f.to_scan_finding()).collect::<Vec<_>>(),
                "error": "SKILL.md durch skills_guard blockiert (kritische Befunde; force=true zum Überschreiben)"
            }));
        }

        // Audit R2-MEDIUM-01: Case-insensitive & kanonische Symlink-/NTFS-Junction-Prüfung über
        // ALLE existierenden Elternkomponenten von `target_dir` aufwärts bis zur gematchten Skill-Wurzel
        // (unabhängig von Laufwerks-/Pfad-Casing oder `\`/`/`-Mix unter Windows).
        let canon_roots: Vec<std::path::PathBuf> = root_dirs
            .iter()
            .filter_map(|r| std::fs::canonicalize(r).ok())
            .collect();
        let mut reached_root = false;
        for anc in target_dir.ancestors() {
            if let Ok(meta) = std::fs::symlink_metadata(anc) {
                if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(anc, &meta) {
                    return Json(json!({
                        "ok": false,
                        "error": "Skill-Zielverzeichnis, Gruppenordner oder Wurzel darf kein Symlink/Junction sein."
                    }));
                }
                if let Ok(canon_anc) = std::fs::canonicalize(anc)
                    && canon_roots.iter().any(|cr| cr == &canon_anc)
                {
                    reached_root = true;
                    break;
                }
            }
        }
        // Fallback-Prüfung, falls die Ziel-Wurzel selbst erst neu angelegt wird.
        if !reached_root
            && std::fs::symlink_metadata(&primary_root)
                .map(|m| hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&primary_root, &m))
                .unwrap_or(false)
        {
            return Json(json!({
                "ok": false,
                "error": "Skill-Wurzelverzeichnis darf kein Symlink oder NTFS-Junction sein."
            }));
        }
        if let Err(e) = std::fs::create_dir_all(&target_dir) {
            return Json(json!({ "ok": false, "error": e.to_string() }));
        }
        let skill_md = target_dir.join("SKILL.md");
        if std::fs::symlink_metadata(&skill_md)
            .map(|m| hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&skill_md, &m))
            .unwrap_or(false)
        {
            return Json(json!({
                "ok": false,
                "error": "SKILL.md darf kein Symlink/Junction sein."
            }));
        }
        if let Err(e) = std::fs::write(&skill_md, &final_content) {
            return Json(json!({ "ok": false, "error": e.to_string() }));
        }

        let _ = state.event_bus.send(
            json!({
                "type": "skills_changed",
                "name": name,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );

        Json(json!({
            "ok": true,
            "name": name,
            "path": target_dir.to_string_lossy().to_string(),
            "content": final_content,
            "message": format!("Skill '{}' gespeichert ({})", name, skill_md.display())
        }))
    }

    /// Feature 3 (v0.5.21): Analysiert Bildschirm-Keyframes + optionales Sprachkommentar-Transkript
    /// mit dem Vision-/Multimodal-Modell und liefert einen prüfbaren `SKILL.md`-Entwurf (inkl. `skills_guard`-Check).
    pub(super) async fn skills_learn_from_recording_handler(
        State(state): State<AppState>,
        Json(req): Json<SkillLearnFromRecordingRequest>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        use axum::http::StatusCode;

        let frames: Vec<hermes_agent::RecordedSkillFrame> = req
            .frames
            .into_iter()
            .map(|f| hermes_agent::RecordedSkillFrame {
                data_url: f.data_url,
                timestamp_ms: f.timestamp_ms,
                note: f.note,
            })
            .collect();
        if let Err(msg) = hermes_agent::validate_recorded_frames(&frames) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": msg })));
        }

        let configs = state.db.current().get_all_configs().unwrap_or_default();
        match hermes_agent::extract_skill_from_recording(
            &configs,
            &frames,
            req.transcript.as_deref(),
            req.goal.as_deref(),
            req.suggested_name.as_deref(),
            req.group.as_deref(),
            req.kind.as_deref(),
            req.model.as_deref(),
        )
        .await
        {
            Ok(draft) => {
                let findings = hermes_skills::guard::scan_text("SKILL.md", &draft.content);
                let verdict = hermes_skills::guard::determine_verdict(&findings);
                (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "name": draft.name,
                        "group": draft.group,
                        "kind": draft.kind,
                        "model": draft.model,
                        "frames_used": draft.frames_used,
                        "content": draft.content,
                        "guard_verdict": verdict.gateway_label(),
                        "guard_findings": findings.iter().map(|f| f.to_scan_finding()).collect::<Vec<_>>(),
                    })),
                )
            }
            Err(err) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": err })),
            ),
        }
    }

    pub(super) async fn skills_delete_handler(
        State(state): State<AppState>,
        Json(req): Json<SkillDeleteRequest>,
    ) -> Json<serde_json::Value> {
        let name = req.name.trim();
        if name.is_empty() {
            return Json(json!({ "ok": false, "error": "Skill-Name fehlt." }));
        }
        let archive = req.archive.unwrap_or(false);

        let hub_guard = state.skills_hub.lock().await;
        let hub_done = if archive {
            hub_guard
                .store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .archive_skill(name)
                .map(|p| p.to_string_lossy().to_string())
        } else {
            hub_guard
                .store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .uninstall_skill(name)
                .map(|_| String::new())
        };
        drop(hub_guard);

        if let Ok(info) = hub_done {
            let _ = state.event_bus.send(
                json!({ "type": "skills_changed", "name": name }).to_string(),
            );
            return Json(json!({
                "ok": true,
                "name": name,
                "archived": archive,
                "archive_path": if info.is_empty() { Value::Null } else { json!(info) }
            }));
        }

        let Some((dir, _)) = crate::find_skill_dir_in_roots(name) else {
            return Json(json!({
                "ok": false,
                "error": format!("Skill '{}' nicht gefunden.", name)
            }));
        };
        let root_dirs: Vec<std::path::PathBuf> = crate::skill_root_candidates()
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        if !crate::canonical_path_within(&dir, &root_dirs) {
            return Json(json!({
                "ok": false,
                "error": "Pfad liegt außerhalb der Skill-Wurzeln."
            }));
        }

        if archive {
            let Some(parent) = dir.parent() else {
                return Json(json!({ "ok": false, "error": "Ungültiges Skill-Verzeichnis." }));
            };
            let arch_dir = parent.join(".archive");
            if let Err(e) = std::fs::create_dir_all(&arch_dir) {
                return Json(json!({ "ok": false, "error": e.to_string() }));
            }
            let dest = arch_dir.join(dir.file_name().unwrap_or_default());
            if dest.exists() {
                let _ = std::fs::remove_dir_all(&dest);
            }
            if let Err(e) = std::fs::rename(&dir, &dest) {
                return Json(json!({ "ok": false, "error": e.to_string() }));
            }
            let _ = state.event_bus.send(
                json!({ "type": "skills_changed", "name": name }).to_string(),
            );
            Json(json!({
                "ok": true,
                "name": name,
                "archived": true,
                "archive_path": dest.to_string_lossy().to_string()
            }))
        } else {
            match std::fs::remove_dir_all(&dir) {
                Ok(_) => {
                    let _ = state.event_bus.send(
                        json!({ "type": "skills_changed", "name": name }).to_string(),
                    );
                    Json(json!({ "ok": true, "name": name, "archived": false }))
                }
                Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
            }
        }
    }

    pub(super) async fn skills_import_handler(
        State(state): State<AppState>,
        Json(req): Json<SkillImportRequest>,
    ) -> Json<serde_json::Value> {
        if req.name.trim().is_empty() {
            return Json(json!({ "ok": false, "error": "Skill-Name darf nicht leer sein" }));
        }
        let configs = state.db.get_all_configs().unwrap_or_default();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let force = req.force.unwrap_or(false);
        if let Some(ref source) = req.source_path {
            if guardrails.path_blocked(source) {
                return Json(json!({
                    "ok": false,
                    "error": format!("Quellpfad ist durch Sicherheits-Guardrails gesperrt: {}", source)
                }));
            }
            let src_path = std::path::Path::new(source);
            if src_path.is_dir()
                && let Ok(entries) = std::fs::read_dir(src_path)
            {
                for entry in entries.flatten() {
                    if guardrails.path_blocked(&entry.path().to_string_lossy()) {
                        return Json(json!({
                            "ok": false,
                            "error": format!("Quellverzeichnis enthält gesperrte Datei: {}", entry.path().display())
                        }));
                    }
                }
            }
            let scan = hermes_skills::guard::scan_skill_dir(src_path, "community");
            let (allowed, _, reason) = hermes_skills::guard::should_allow_install(&scan, force);
            if !allowed {
                return Json(json!({
                    "ok": false,
                    "blocked": true,
                    "verdict": scan.verdict.gateway_label(),
                    "findings": scan.findings.iter().map(|f| f.to_scan_finding()).collect::<Vec<_>>(),
                    "error": reason
                }));
            }
        }
        if let Some(ref content) = req.content {
            let mut bundle = hermes_skills::SkillBundle {
                name: req.name.trim().to_string(),
                ..Default::default()
            };
            bundle.files.insert("SKILL.md".to_string(), content.clone());
            let scan = hermes_skills::guard::scan_skill_bundle(&bundle, Some("community"));
            let (allowed, _, reason) = hermes_skills::guard::should_allow_install(&scan, force);
            if !allowed {
                return Json(json!({
                    "ok": false,
                    "blocked": true,
                    "verdict": scan.verdict.gateway_label(),
                    "findings": scan.findings.iter().map(|f| f.to_scan_finding()).collect::<Vec<_>>(),
                    "error": reason
                }));
            }
        }
        let sanitized_name = req
            .name
            .trim()
            .replace(|c: char| !c.is_alphanumeric() && c != '-' && c != '_', "_");
        let mut targets = Vec::new();
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
            && !v.trim().is_empty()
        {
            targets.push(std::path::PathBuf::from(v).join("skills").join(&sanitized_name));
        } else if let Ok(local_app) = std::env::var("LOCALAPPDATA")
            && !local_app.trim().is_empty()
        {
            targets.push(
                std::path::PathBuf::from(local_app)
                    .join("rusty-hermes")
                    .join("skills")
                    .join(&sanitized_name),
            );
        } else {
            targets.push(
                hermes_state::StateDb::state_root_dir()
                    .join("skills")
                    .join(&sanitized_name),
            );
        }

        let mut installed_at = Vec::new();
        for target in &targets {
            let _ = std::fs::create_dir_all(target);
            if let Some(ref source) = req.source_path {
                let src_path = std::path::Path::new(source);
                if src_path.is_file() {
                    let dest = target.join("SKILL.md");
                    let _ = std::fs::copy(src_path, dest);
                } else if src_path.is_dir()
                    && let Ok(entries) = std::fs::read_dir(src_path)
                {
                    for entry in entries.flatten() {
                        let file_name = entry.file_name();
                        let dest = target.join(file_name);
                        let _ = std::fs::copy(entry.path(), dest);
                    }
                }
            }
            if let Some(ref content) = req.content {
                let dest = target.join("SKILL.md");
                let _ = std::fs::write(dest, content);
            }
            installed_at.push(target.to_string_lossy().to_string());
        }

        Json(json!({
            "ok": true,
            "message": format!("Skill '{}' erfolgreich importiert!", sanitized_name),
            "name": sanitized_name,
            "paths": installed_at
        }))
    }

}
