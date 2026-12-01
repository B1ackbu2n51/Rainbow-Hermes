use super::{AppState, GatewayServer};
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::{Value, json};
use super::types::{SkillDeleteRequest, SkillDetailsQuery, SkillImportRequest, SkillSaveRequest, SkillToggleRequest};

/// Durchsucht ein Verzeichnis rekursiv nach Skills mit SKILL.md
pub fn walkdir_skills(base: &std::path::Path) -> Vec<(String, String, String)> {
    let mut results = Vec::new();
    let mut stack = vec![base.to_path_buf()];
    // L-06: Visited-Set (canonicalisierte Pfade) verhindert Endlosschleifen bei Symlink-Zyklen
    let mut visited: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::new();

    while let Some(dir) = stack.pop() {
        if let Ok(canon) = std::fs::canonicalize(&dir)
            && !visited.insert(canon)
        {
            continue; // bereits besucht (Symlink-Zyklus oder Duplikat)
        }

        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();

                if name == "AGENTS.md"
                    || name.starts_with('.')
                    || name == "target"
                    || name == "node_modules"
                {
                    continue;
                }

                if path.is_dir() {
                    let skill_md = path.join("SKILL.md");
                    if skill_md.exists() {
                        let mut desc = format!("Skill: {}", name);
                        if let Ok(content) = std::fs::read_to_string(&skill_md)
                            && let Some(extracted) = hermes_agent::extract_skill_description(&content)
                        {
                            desc = extracted;
                        }
                        results.push((name, path.to_string_lossy().to_string(), desc));
                    } else {
                        stack.push(path);
                    }
                }
            }
        }
    }
    results
}

impl GatewayServer {
    pub async fn skills_list_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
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
                    skills.push(json!({
                        "name": name,
                        "path": path,
                        "description": desc,
                        "enabled": enabled,
                        "provenance": provenance,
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
        let _ = state.db.set_config(&cfg_key, val);

        Json(json!({
            "ok": true,
            "name": req.name,
            "enabled": req.enabled,
            "message": format!("Skill '{}' wurde {}", req.name, if req.enabled { "aktiviert" } else { "deaktiviert" })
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
            let dir_path = md_path
                .parent()
                .unwrap_or(md_path.as_path())
                .to_string_lossy()
                .to_string();
            let desc = hermes_agent::extract_skill_description(&content)
                .unwrap_or_default();
            return Json(json!({
                "ok": true,
                "name": name,
                "path": dir_path,
                "description": desc,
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
                    return Json(json!({
                        "ok": true,
                        "name": name,
                        "path": entry.1,
                        "description": entry.2,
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
        let root_dirs: Vec<std::path::PathBuf> = crate::skill_root_candidates()
            .into_iter()
            .map(|(p, _)| p)
            .collect();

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
            existing
        } else {
            let primary = root_dirs
                .into_iter()
                .next()
                .unwrap_or_else(|| std::path::PathBuf::from("skills"));
            primary.join(&sanitized)
        };

        let guard_findings = hermes_skills::guard::scan_text("SKILL.md", &req.content);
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

        if std::fs::symlink_metadata(&target_dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Json(json!({
                "ok": false,
                "error": "Skill-Zielverzeichnis darf kein Symlink sein."
            }));
        }
        if let Err(e) = std::fs::create_dir_all(&target_dir) {
            return Json(json!({ "ok": false, "error": e.to_string() }));
        }
        let skill_md = target_dir.join("SKILL.md");
        if !std::fs::symlink_metadata(&skill_md)
            .map(|m| !m.file_type().is_symlink())
            .unwrap_or(true)
        {
            return Json(json!({
                "ok": false,
                "error": "SKILL.md darf kein Symlink sein."
            }));
        }
        if let Err(e) = std::fs::write(&skill_md, &req.content) {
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
            "message": format!("Skill '{}' gespeichert ({})", name, skill_md.display())
        }))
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
