//! WP-1.2: Desktop Projects — port of upstream `tools/project_tools.py` (187 lines) on top of
//! the semantics of `hermes_cli/projects_db.py`.
//!
//! Upstream semantics mirrored 1:1:
//! - One action enum (`create` / `switch` / `list`) instead of three tools.
//! - `create`: name required; an existing project that already owns the given folder is reused
//!   (idempotent create — duplicated projects render N identical sidebar subtrees, #75820);
//!   otherwise a new project is minted (`p_<hex>` id, slugified + uniquified name) and becomes
//!   active. Duplicate names are allowed; the slug gets `-2`, `-3`, ... suffixes.
//! - `switch`: exact id/slug/name first, then case-insensitive slug/name; unknown → error.
//! - `list`: all projects plus which one is active (`active_id`).
//!
//! Deviations from upstream, documented:
//! - Storage: upstream uses a per-profile SQLite `projects.db`; this port persists a single
//!   JSON file under the state root (`<state_root>/projects.json`) per the WP-1.2 brief.
//! - The GUI workspace callback (`set_project_workspace_callback` / task re-anchoring) has no
//!   fork counterpart yet (WP-2.x); create/switch always move the profile-global active pointer,
//!   which matches upstream's CLI/messaging behavior.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// One folder of a project (upstream `projects_db.ProjectFolder`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectFolder {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub is_primary: bool,
}

/// One named workspace (upstream `Project`, reduced to the fields the tools expose).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub slug: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_path: Option<String>,
    pub created_at: f64,
    // ── WP-6.2 (additive): upstream `projects_db` fields for the full CLI surface. ──
    /// Alle Ordner des Projekts (erster = primary). Legacy-Dateien ohne Feld → leer.
    #[serde(default)]
    pub folders: Vec<ProjectFolder>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Gebundenes Kanban-Board (upstream `board_slug`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub board_slug: Option<String>,
    /// Archivierte Projekte bleiben erhalten, tauchen aber nicht in der Standard-Liste auf.
    #[serde(default)]
    pub archived: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ProjectsFile {
    active_id: Option<String>,
    projects: Vec<Project>,
}

/// Named-workspace store persisted at `<state_root>/projects.json`.
pub struct ProjectStore {
    path: PathBuf,
    file: ProjectsFile,
}

impl ProjectStore {
    /// Open (or start fresh) the project registry at `path`.
    pub fn open(path: &Path) -> Self {
        let file = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            file,
        }
    }

    fn save(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(&self.file).map_err(std::io::Error::other)?;
        std::fs::write(&self.path, raw)
    }

    fn find_by_primary_path(&self, path: &str) -> Option<&Project> {
        let key = normcase(path);
        self.file
            .projects
            .iter()
            .find(|p| p.primary_path.as_deref().map(normcase).as_deref() == Some(key.as_str()))
    }

    /// Upstream `_unique_slug`: candidate or `candidate-2`, `-3` ... if taken.
    fn unique_slug(&self, candidate: &str) -> String {
        let mut n = 1;
        let mut slug = candidate.to_string();
        while self.file.projects.iter().any(|p| p.slug == slug) {
            n += 1;
            let suffix = format!("-{n}");
            let cut: String = candidate.chars().take(64 - suffix.len()).collect();
            slug = cut.trim_end_matches(['-', '_']).to_string() + &suffix;
        }
        slug
    }

    fn create_project(&mut self, name: &str, primary_path: Option<String>) -> Project {
        let id = format!("p_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let slug = self.unique_slug(&slugify(name));
        let project = Project {
            id,
            slug,
            name: name.to_string(),
            primary_path: primary_path.clone(),
            created_at: now_ts(),
            folders: match &primary_path {
                Some(p) => vec![ProjectFolder {
                    path: p.clone(),
                    label: None,
                    is_primary: true,
                }],
                None => Vec::new(),
            },
            description: None,
            icon: None,
            color: None,
            board_slug: None,
            archived: false,
        };
        self.file.projects.push(project.clone());
        project
    }

    // ── WP-6.2 (additive): full upstream `projects_db` surface for the CLI ─────────────

    /// Alle Projekte (archivierte nur bei `include_archived`).
    pub fn list_all(&self, include_archived: bool) -> Vec<Project> {
        self.file
            .projects
            .iter()
            .filter(|p| include_archived || !p.archived)
            .cloned()
            .collect()
    }

    /// Projekt nach id/slug/name auflösen (upstream `get_project`-Semantik via [`resolve`]).
    pub fn get(&self, ident: &str) -> Option<Project> {
        self.resolve(ident)
    }

    /// Ordner hinzufügen; existiert der Pfad bereits (normalisiert), wird er nicht dupliziert.
    /// Gibt den kanonischen (abgespeicherten) Pfad zurück.
    pub fn add_folder(&mut self, project_id: &str, path: &str, label: Option<String>, is_primary: bool) -> Result<String, String> {
        let Some(p) = self.file.projects.iter_mut().find(|p| p.id == project_id) else {
            return Err(format!("no such project: {project_id}"));
        };
        let canon = abspath(path);
        if !is_primary && p.folders.iter().any(|f| normcase(&f.path) == normcase(&canon)) {
            return Ok(canon); // idempotent (upstream `add_folder` dedupe)
        }
        if is_primary {
            for f in &mut p.folders {
                f.is_primary = false;
            }
            p.primary_path = Some(canon.clone());
        }
        p.folders.push(ProjectFolder { path: canon.clone(), label, is_primary });
        self.save().map_err(|e| e.to_string())?;
        Ok(canon)
    }

    /// Ordner entfernen (True bei Erfolg). Primary-Entfernung setzt `primary_path` auf den
    /// nächsten verbleibenden Ordner (upstream-Verhalten).
    pub fn remove_folder(&mut self, project_id: &str, path: &str) -> Result<bool, String> {
        let Some(p) = self.file.projects.iter_mut().find(|p| p.id == project_id) else {
            return Err(format!("no such project: {project_id}"));
        };
        let key = normcase(path);
        let before = p.folders.len();
        let removed_primary = p
            .folders
            .iter()
            .any(|f| normcase(&f.path) == key && f.is_primary);
        p.folders.retain(|f| normcase(&f.path) != key);
        if p.folders.len() == before {
            return Ok(false);
        }
        if removed_primary {
            let next = p.folders.first().map(|f| f.path.clone());
            p.primary_path = next;
        }
        self.save().map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Projekt umbenennen (Slug bleibt stabil, wie upstream).
    pub fn rename(&mut self, project_id: &str, name: &str) -> Result<(), String> {
        let Some(p) = self.file.projects.iter_mut().find(|p| p.id == project_id) else {
            return Err(format!("no such project: {project_id}"));
        };
        p.name = name.to_string();
        self.save().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Primary-Ordner setzen (Pfad muss bereits Teil des Projekts sein).
    pub fn set_primary(&mut self, project_id: &str, path: &str) -> Result<bool, String> {
        let Some(p) = self.file.projects.iter_mut().find(|p| p.id == project_id) else {
            return Err(format!("no such project: {project_id}"));
        };
        let key = normcase(path);
        if !p.folders.iter().any(|f| normcase(&f.path) == key) {
            return Ok(false);
        }
        for f in &mut p.folders {
            f.is_primary = normcase(&f.path) == key;
        }
        let canon = p
            .folders
            .iter()
            .find(|f| normcase(&f.path) == key)
            .map(|f| f.path.clone())
            .unwrap_or_else(|| path.to_string());
        p.primary_path = Some(canon);
        self.save().map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Projekt archivieren bzw. wiederherstellen (upstream `archive_project`/`restore_project`).
    pub fn set_archived(&mut self, project_id: &str, archived: bool) -> Result<(), String> {
        let Some(p) = self.file.projects.iter_mut().find(|p| p.id == project_id) else {
            return Err(format!("no such project: {project_id}"));
        };
        p.archived = archived;
        if archived && self.file.active_id.as_deref() == Some(project_id) {
            self.file.active_id = None; // aktiver Zeiger verwaist nicht (upstream)
        }
        self.save().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Kanban-Board binden/entbinden (leerer Slug = unbind).
    pub fn set_board(&mut self, project_id: &str, board_slug: Option<String>) -> Result<(), String> {
        let Some(p) = self.file.projects.iter_mut().find(|p| p.id == project_id) else {
            return Err(format!("no such project: {project_id}"));
        };
        p.board_slug = board_slug.filter(|s| !s.trim().is_empty());
        self.save().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Persist current state to disk (WP-6.2: public alias for internal save).
    pub fn persist(&self) -> std::io::Result<()> {
        self.save()
    }

    /// Aktives Projekt setzen (None = clear). Unknown ids are an error.
    pub fn set_active_checked(&mut self, project_id: Option<&str>) -> Result<(), String> {
        match project_id {
            None => {
                self.set_active(None);
                self.save().map_err(|e| e.to_string())?;
            }
            Some(id) => {
                if !self.file.projects.iter().any(|p| p.id == id) {
                    return Err(format!("no such project: {id}"));
                }
                self.set_active(Some(id));
                self.save().map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// Beschreibung setzen (None = clear).
    pub fn set_description(&mut self, project_id: &str, description: Option<String>) -> Result<(), String> {
        let Some(p) = self.file.projects.iter_mut().find(|p| p.id == project_id) else {
            return Err(format!("no such project: {project_id}"));
        };
        p.description = description;
        self.save().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Projekt mit vollen Attributen anlegen (upstream `create_project`-Semantik).
    #[allow(clippy::too_many_arguments)]
    pub fn create_full(
        &mut self,
        name: &str,
        folders: &[String],
        primary_path: Option<String>,
        description: Option<String>,
        icon: Option<String>,
        color: Option<String>,
        board_slug: Option<String>,
    ) -> Project {
        let id = format!("p_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let slug = self.unique_slug(&slugify(name));
        // Ordner kanonisieren; primary = explizit angegeben, sonst erster Ordner.
        let canon: Vec<String> = folders.iter().map(|f| abspath(f)).collect();
        let primary = match primary_path {
            Some(p) => Some(abspath(&p)),
            None => canon.first().cloned(),
        };
        let mut project_folders: Vec<ProjectFolder> = canon
            .iter()
            .map(|path| ProjectFolder {
                path: path.clone(),
                label: None,
                is_primary: Some(path) == primary.as_ref(),
            })
            .collect();
        if let (Some(p), false) = (&primary, project_folders.iter().any(|f| f.is_primary)) {
            // Primary-Pfad war kein Ordner → als eigenen Eintrag ergänzen.
            project_folders.insert(0, ProjectFolder { path: p.clone(), label: None, is_primary: true });
        }
        let project = Project {
            id,
            slug,
            name: name.to_string(),
            primary_path: primary.clone(),
            created_at: now_ts(),
            folders: project_folders,
            description,
            icon,
            color,
            board_slug: board_slug.filter(|s| !s.trim().is_empty()),
            archived: false,
        };
        self.file.projects.push(project.clone());
        project
    }

    fn set_active(&mut self, project_id: Option<&str>) {
        self.file.active_id = project_id.map(str::to_string);
    }

    /// Upstream `_resolve`: exact id/slug/name first, then case-insensitive slug/name.
    fn resolve(&self, token: &str) -> Option<Project> {
        let token = token.trim();
        if token.is_empty() {
            return None;
        }
        for proj in &self.file.projects {
            if token == proj.id || token == proj.slug || proj.name == token {
                return Some(proj.clone());
            }
        }
        let low = token.to_lowercase();
        self.file
            .projects
            .iter()
            .find(|p| p.slug.to_lowercase() == low || p.name.to_lowercase() == low)
            .cloned()
    }

    pub fn active_id(&self) -> Option<&str> {
        self.file.active_id.as_deref()
    }
}

/// Upstream `_slugify`: best-effort slug from a human name.
fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for c in name.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(c);
        } else {
            pending_dash = true;
        }
    }
    let s: String = out.chars().take(64).collect();
    let s = s.trim_matches(['-', '_']).to_string();
    if s.is_empty() {
        "project".to_string()
    } else {
        s
    }
}

/// Case/separator-normalized comparison key (upstream `_primary_path_key` via `os.path.normcase`).
fn normcase(path: &str) -> String {
    path.replace('\\', "/").to_lowercase()
}

/// Upstream `os.path.abspath(os.path.expanduser(folder))` — no existence check.
fn abspath(folder: &str) -> String {
    let expanded = expand_user(folder);
    if Path::new(&expanded).is_absolute() {
        expanded
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(&expanded).to_string_lossy().to_string(),
            Err(_) => expanded,
        }
    }
}

fn expand_user(p: &str) -> String {
    if p == "~" {
        home_dir().unwrap_or_default()
    } else if let Some(rest) = p.strip_prefix("~/") {
        format!("{}/{}", home_dir().unwrap_or_default(), rest)
    } else {
        p.to_string()
    }
}

fn home_dir() -> Option<String> {
    std::env::var("USERPROFILE")
        .ok()
        .or_else(|| std::env::var("HOME").ok())
}

fn now_ts() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Upstream `_activated`: the JSON returned after a successful create/switch.
fn activated(proj: &Project) -> String {
    json!({
        "success": true,
        "id": proj.id,
        "slug": proj.slug,
        "name": proj.name,
        "primary_path": proj.primary_path,
    })
    .to_string()
}

/// The `desktop_project` tool (upstream `_handle_project`): one action enum for the three
/// project operations. Returns upstream-format JSON (`success` + payload or `error`).
pub fn run_desktop_project(args: &Value, store: &mut ProjectStore) -> String {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    match action {
        "list" => project_list(store),
        "create" => project_create(
            store,
            args.get("name").and_then(Value::as_str).unwrap_or(""),
            args.get("path").and_then(Value::as_str),
        ),
        "switch" => project_switch(
            store,
            args.get("name").and_then(Value::as_str).unwrap_or(""),
        ),
        _ => json!({ "success": false, "error": "action must be one of: create, switch, list." })
            .to_string(),
    }
}

/// Upstream `project_list`: all projects + which one is active.
fn project_list(store: &ProjectStore) -> String {
    let active = store.active_id().map(str::to_string);
    json!({
        "active_id": active,
        "projects": store.file.projects.iter().map(|p| json!({
            "id": p.id,
            "slug": p.slug,
            "name": p.name,
            "primary_path": p.primary_path,
            "active": Some(&p.id) == active.as_ref(),
        })).collect::<Vec<_>>(),
    })
    .to_string()
}

/// Upstream `project_create`: idempotent per folder; duplicate names allowed (slug uniquified).
fn project_create(store: &mut ProjectStore, name: &str, path: Option<&str>) -> String {
    let name = name.trim();
    if name.is_empty() {
        return json!({ "success": false, "error": "name is required" }).to_string();
    }
    let folder = path.map(str::trim).filter(|p| !p.is_empty()).map(abspath);

    let mut result: Option<Project> = None;
    if let Some(ref f) = folder {
        // Idempotent create: the folder already belongs to a project — reuse it.
        if let Some(existing) = store.find_by_primary_path(f).cloned() {
            result = Some(existing)
        }
    }
    if result.is_none() {
        let proj = store.create_project(name, folder.clone());
        result = Some(proj);
    }
    // CLI/messaging behavior: switch through the profile-global pointer.
    if let Some(ref proj) = result {
        store.set_active(Some(&proj.id));
        let _ = store.save();
    }
    match result {
        Some(proj) => activated(&proj),
        None => json!({ "success": false, "error": "project vanished after create" }).to_string(),
    }
}

/// Upstream `project_switch`: move into an existing project by name/slug/id.
fn project_switch(store: &mut ProjectStore, token: &str) -> String {
    match store.resolve(token) {
        None => json!({ "success": false, "error": format!("no project matching '{token}'") })
            .to_string(),
        Some(proj) => {
            store.set_active(Some(&proj.id));
            let _ = store.save();
            activated(&proj)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("hermes_wp12_projects_{}", uuid::Uuid::new_v4()))
    }

    /// create + list + switch roundtrip.
    #[test]
    fn project_create_list_switch_roundtrip() {
        let dir = temp_dir();
        let mut store = ProjectStore::open(&dir.join("projects.json"));

        // Create with a path:
        let out = run_desktop_project(
            &json!({ "action": "create", "name": "My Repo", "path": "/tmp/some/repo" }),
            &mut store,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["name"], "My Repo");
        assert_eq!(v["slug"], "my-repo");
        let id = v["id"].as_str().unwrap().to_string();

        // List shows it as active:
        let out = run_desktop_project(&json!({ "action": "list" }), &mut store);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["active_id"], id);
        assert_eq!(v["projects"].as_array().unwrap().len(), 1);
        assert_eq!(v["projects"][0]["active"], true);

        // Create a second project and switch back by name:
        run_desktop_project(&json!({ "action": "create", "name": "Other" }), &mut store);
        let out = run_desktop_project(
            &json!({ "action": "switch", "name": "My Repo" }),
            &mut store,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["id"], id);

        // Switch by slug (case-insensitive) also works; unknown name errors:
        run_desktop_project(&json!({ "action": "switch", "name": "OTHER" }), &mut store);
        let out = run_desktop_project(&json!({ "action": "switch", "name": "nope" }), &mut store);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
        assert_eq!(v["error"], "no project matching 'nope'");

        // Invalid action:
        let out = run_desktop_project(&json!({ "action": "destroy" }), &mut store);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["error"],
            "action must be one of: create, switch, list."
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Duplicate-name behavior per upstream: same name → new project with uniquified slug;
    /// same folder → idempotent reuse of the existing project.
    #[test]
    fn project_duplicate_name_and_folder_behavior() {
        let dir = temp_dir();
        let mut store = ProjectStore::open(&dir.join("projects.json"));

        run_desktop_project(&json!({ "action": "create", "name": "Dup" }), &mut store);
        let out = run_desktop_project(&json!({ "action": "create", "name": "Dup" }), &mut store);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["slug"], "dup-2", "duplicate name gets a -2 slug suffix");

        // Same folder again → the FIRST project is reused (idempotent create):
        let first = run_desktop_project(
            &json!({ "action": "create", "name": "Anchored", "path": "/tmp/anchored" }),
            &mut store,
        );
        let first_id: String = serde_json::from_str::<Value>(&first).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let out = run_desktop_project(
            &json!({ "action": "create", "name": "Anchored Again", "path": "/tmp/anchored" }),
            &mut store,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["id"], first_id, "existing folder reuses its project");
        assert_eq!(v["name"], "Anchored", "the original name is kept");

        // Empty name → error:
        let out = run_desktop_project(&json!({ "action": "create", "name": "  " }), &mut store);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["error"],
            "name is required"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Persistence across two store instances (same file path).
    #[test]
    fn project_persists_across_store_instances() {
        let dir = temp_dir();
        let path = dir.join("projects.json");

        let mut a = ProjectStore::open(&path);
        run_desktop_project(&json!({ "action": "create", "name": "Persisted" }), &mut a);

        // A second instance (new process) sees the project and the active pointer:
        let mut b = ProjectStore::open(&path);
        let out = run_desktop_project(&json!({ "action": "list" }), &mut b);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["projects"].as_array().unwrap().len(), 1);
        assert_eq!(v["active_id"], v["projects"][0]["id"]);

        std::fs::remove_dir_all(&dir).ok();
    }
}
