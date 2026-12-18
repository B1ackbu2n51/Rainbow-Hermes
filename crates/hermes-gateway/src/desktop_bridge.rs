//! Gateway-Bridge zwischen `hermes_tools::desktop_ui` (Agent-Tools wie `desktop_preview`,
//! `drive_preview`, `read_preview`, `read_terminal`, `set_theme`, `gui_tour`) und dem
//! Desktop-Event-Bus + Preview-Snapshot-Store.

use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::broadcast;

/// Callback registered by `hermes-desktop` so the SPA can invoke native desktop shell actions
/// over authenticated loopback HTTP (`/api/desktop/*`) without exposing `window.__TAURI__`.
pub type DesktopBridgeFn = Arc<dyn Fn(&str, Value) -> Result<Value, String> + Send + Sync>;

static DESKTOP_SHELL_BRIDGE: RwLock<Option<DesktopBridgeFn>> = RwLock::new(None);
static DESKTOP_EVENT_TX: RwLock<Option<broadcast::Sender<String>>> = RwLock::new(None);

/// Emits a typed `desktop_ui` event onto the authenticated gateway event bus (used by
/// `hermes-desktop` for native menu actions and deep-link delivery without `WebviewWindow::eval`).
pub fn emit_shell_event(event: &str, payload: &Value) -> bool {
    let tx = DESKTOP_EVENT_TX
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(tx) = tx else {
        return false;
    };
    tx.send(
        json!({
            "type": "desktop_ui",
            "event": event,
            "sid": "desktop-shell",
            "payload": payload,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        })
        .to_string(),
    )
    .is_ok()
}

/// Registers the native desktop shell bridge callback for `/api/desktop/*` routes.
pub fn register_desktop_bridge(handler: DesktopBridgeFn) {
    let mut slot = DESKTOP_SHELL_BRIDGE
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *slot = Some(handler);
}

/// Clears any registered native desktop shell bridge callback (primarily for isolated tests).
pub fn clear_desktop_bridge() {
    let mut slot = DESKTOP_SHELL_BRIDGE
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *slot = None;
}

/// Invokes the registered desktop shell bridge if present.
pub fn invoke_desktop_bridge(action: &str, payload: Value) -> Option<Result<Value, String>> {
    let handler = {
        let slot = DESKTOP_SHELL_BRIDGE
            .read()
            .unwrap_or_else(|e| e.into_inner());
        slot.as_ref().map(Arc::clone)
    }?;
    Some(handler(action, payload))
}

fn map_bridge_result(res: Option<Result<Value, String>>, fallback: Value) -> Json<Value> {
    match res {
        None => Json(fallback),
        Some(Ok(mut val)) => {
            if let Some(obj) = val.as_object_mut() {
                obj.entry("ok".to_string()).or_insert(Value::Bool(true));
                Json(val)
            } else {
                Json(json!({ "ok": true, "result": val }))
            }
        }
        Some(Err(err)) => Json(json!({ "ok": false, "error": err })),
    }
}

async fn invoke_desktop_bridge_async(
    action: &'static str,
    payload: Value,
) -> Option<Result<Value, String>> {
    // Offload native shell calls (e.g. WebView2 window creation) onto Tokio's blocking pool
    // so HTTP bridge requests never stall Tokio's async worker threads.
    tokio::task::spawn_blocking(move || invoke_desktop_bridge(action, payload))
        .await
        .unwrap_or_else(|e| Some(Err(format!("Desktop-Bridge-Task fehlgeschlagen: {e}"))))
}

/// `POST /api/desktop/window/open` — requests opening a native auxiliary desktop window.
pub async fn desktop_window_open_handler(Json(body): Json<Value>) -> Json<Value> {
    map_bridge_result(
        invoke_desktop_bridge_async("open_aux_window", body).await,
        json!({ "ok": false, "fallback": true }),
    )
}

/// `POST /api/desktop/window/close` — requests closing a native auxiliary desktop window.
pub async fn desktop_window_close_handler(Json(body): Json<Value>) -> Json<Value> {
    map_bridge_result(
        invoke_desktop_bridge_async("close_aux_window", body).await,
        json!({ "ok": false, "fallback": true }),
    )
}

/// `POST /api/desktop/quick-relay` — relays a quick-prompt payload to the native desktop shell.
pub async fn desktop_quick_relay_handler(Json(body): Json<Value>) -> Json<Value> {
    map_bridge_result(
        invoke_desktop_bridge_async("relay_quick_prompt", body).await,
        json!({ "ok": false, "fallback": true }),
    )
}

/// `GET /api/desktop/info` — reports native shell metadata (or headless gateway-http fallback).
pub async fn desktop_info_handler() -> Json<Value> {
    map_bridge_result(
        invoke_desktop_bridge_async("get_desktop_info", json!({})).await,
        json!({ "ok": true, "native_shell": "gateway-http" }),
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreviewSnapshot {
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub active_view: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub lines: Vec<String>,
    #[serde(default)]
    pub terminal_lines: Vec<String>,
    #[serde(default)]
    pub terminal_session_id: Option<String>,
    #[serde(default)]
    pub theme: Option<Value>,
    #[serde(default)]
    pub updated_at: f64,
}

#[derive(Debug, Default)]
pub struct GatewayDesktopState {
    pub snapshot: Mutex<PreviewSnapshot>,
}

impl GatewayDesktopState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn get_snapshot(&self) -> PreviewSnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn update_snapshot(&self, patch: PreviewSnapshotPatch) -> PreviewSnapshot {
        let mut snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(open) = patch.open {
            snap.open = open;
        }
        if let Some(view) = patch.active_view {
            snap.active_view = Some(view);
        }
        if let Some(title) = patch.title {
            snap.title = Some(title);
        }
        if let Some(url) = patch.url {
            snap.url = if url.is_empty() { None } else { Some(url) };
        }
        if let Some(language) = patch.language {
            snap.language = Some(language);
        }
        if let Some(content) = patch.content {
            if snap.lines.is_empty() || patch.lines.is_none() {
                snap.lines = content.lines().map(str::to_string).collect();
            }
            snap.content = Some(content);
        }
        if let Some(lines) = patch.lines {
            snap.lines = lines;
        }
        if let Some(terminal_lines) = patch.terminal_lines {
            snap.terminal_lines = terminal_lines;
            snap.terminal_session_id = patch
                .terminal_session_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        } else if let Some(tsid) = patch.terminal_session_id {
            let next_sid = Some(tsid.trim().to_string()).filter(|s| !s.is_empty());
            // Audit HIGH-4: Bei Session-Wechsel ohne neue Terminal-Zeilen alten Puffer leeren
            // (verhindert Relabeling des Terminal-Puffers von Session A auf Session B!).
            if next_sid != snap.terminal_session_id {
                snap.terminal_lines.clear();
            }
            snap.terminal_session_id = next_sid;
        }
        snap.updated_at = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        snap.clone()
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct PreviewSnapshotPatch {
    pub open: Option<bool>,
    pub active_view: Option<String>,
    pub title: Option<String>,
    pub url: Option<String>,
    pub language: Option<String>,
    pub content: Option<String>,
    pub lines: Option<Vec<String>>,
    pub terminal_lines: Option<Vec<String>>,
    #[serde(default)]
    pub terminal_session_id: Option<String>,
}

pub struct GatewayDesktopBridge {
    state: Arc<GatewayDesktopState>,
    tx: broadcast::Sender<String>,
    db: Option<hermes_state::SwappedDb>,
    pty_registry: Option<Arc<crate::pty_api::PtyRegistry>>,
}

impl GatewayDesktopBridge {
    /// Loads text/HTML/SVG/Markdown content for a local preview target so `preview.open`
    /// renders local dashboards in the sandboxed iframe and `desktop_preview(read)` has lines.
    pub fn load_local_preview_file(target: &str) -> Option<(String, String, String)> {
        Self::load_local_preview_file_with_context(None, None, target)
    }

    /// v0.5.13: Session- & DB-bewusste Auflösung für lokale Preview-Ziele (`/sandbox/...`,
    /// `/shared/...`, `/workspace/...`, `/workspaces/N/...`, `/attachments/...`, relative Pfade
    /// gegen `session_cwd` / `terminal.cwd`, sowie echte DB-`blocked_paths`- & Session-Isolation).
    pub fn load_local_preview_file_with_context(
        db_opt: Option<&hermes_state::SwappedDb>,
        session_id: Option<&str>,
        target: &str,
    ) -> Option<(String, String, String)> {
        const MAX_LOCAL_PREVIEW_BYTES: u64 = 2 * 1024 * 1024;
        let stripped = target.split(&['?', '#'][..]).next().unwrap_or(target).trim();
        let mut guardrails = if let Some(sw_db) = db_opt {
            let db_cur = sw_db.current();
            let configs = db_cur.get_all_configs().unwrap_or_default();
            let sess_cwd = session_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|sid| db_cur.get_session_cwd(sid).ok().flatten())
                .filter(|p| std::path::Path::new(p).is_dir());
            let primary_sk = hermes_tools::GuardrailConfig::primary_skills_dir();
            let mut g = hermes_tools::GuardrailConfig::from_configs(&configs)
                .with_session_workspace(sess_cwd.as_deref())
                .with_skills_dir(primary_sk.as_deref().and_then(|p| p.to_str()));
            if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
                let prof = db_cur.profile_name();
                let att = hermes_tools::GuardrailConfig::session_attachment_dir(&prof, sid);
                let sb = hermes_tools::GuardrailConfig::session_sandbox_dir(&prof, sid);
                g = g
                    .with_session_attachments_dir(att.to_str())
                    .with_session_sandbox_dir(sb.to_str());
            }
            g
        } else {
            hermes_tools::GuardrailConfig::default()
        };
        if let Some(ref pdir) = guardrails.project_dir
            && pdir.trim().is_empty()
        {
            guardrails.project_dir = None;
        }
        let resolved = match guardrails.resolve_virtual_path(stripped, false) {
            Ok(Some(vp)) => vp,
            Ok(None) => {
                let path = hermes_tools::desktop_ui::local_fs_path(stripped)?;
                if path.is_relative() {
                    if let Some(ref base) = guardrails.project_dir {
                        std::path::Path::new(base).join(&path)
                    } else {
                        std::env::current_dir().map(|c| c.join(&path)).unwrap_or(path)
                    }
                } else {
                    path
                }
            }
            Err(_) => return None,
        };
        let resolved_str = resolved.to_string_lossy();
        if crate::is_unsafe_unc_or_device_path(&resolved) {
            return None;
        }
        let resolved_real = hermes_tools::GuardrailConfig::canonical_or_normalized(&resolved_str);
        if guardrails.path_blocked(&resolved_str) || guardrails.path_blocked(&resolved_real) {
            return None;
        }
        // Audit C1 + F4: Nach `resolve_virtual_path` strikt als Host-Pfad via `read_allowed_host` prüfen,
        // damit `desktop_preview(open|read)` niemals beliebige Host-Dateien liest oder virtuell re-interpretiert.
        if guardrails.read_allowed_host(&resolved_str).is_err() {
            return None;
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
                return None;
            }
        }
        let mut file = hermes_tools::file_ops::open_file_read_no_symlink(&resolved).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_LOCAL_PREVIEW_BYTES {
            return None;
        }
        let ext = resolved
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let (kind, lang) = match ext.as_str() {
            "html" | "htm" => ("html", "html"),
            "svg" => ("svg", "svg"),
            "md" | "markdown" => ("markdown", "markdown"),
            "json" | "js" | "mjs" | "ts" | "css" | "txt" | "csv" | "xml" | "yaml" | "yml"
            | "py" | "rs" | "sh" | "ps1" | "sql" | "toml" => ("code", ext.as_str()),
            _ => return None,
        };
        let mut buf = Vec::new();
        {
            use std::io::Read;
            file.by_ref()
                .take(MAX_LOCAL_PREVIEW_BYTES + 1)
                .read_to_end(&mut buf)
                .ok()?;
        }
        if buf.len() as u64 > MAX_LOCAL_PREVIEW_BYTES {
            return None;
        }
        let content = String::from_utf8(buf).ok()?;
        Some((kind.to_string(), lang.to_string(), content))
    }

    pub fn install(state: Arc<GatewayDesktopState>, tx: broadcast::Sender<String>) {
        Self::install_with_db_and_pty(state, tx, None, None);
    }

    pub fn install_with_db(
        state: Arc<GatewayDesktopState>,
        tx: broadcast::Sender<String>,
        db: Option<hermes_state::SwappedDb>,
    ) {
        Self::install_with_db_and_pty(state, tx, db, None);
    }

    pub fn install_with_db_and_pty(
        state: Arc<GatewayDesktopState>,
        tx: broadcast::Sender<String>,
        db: Option<hermes_state::SwappedDb>,
        pty_registry: Option<Arc<crate::pty_api::PtyRegistry>>,
    ) {
        *DESKTOP_EVENT_TX
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(tx.clone());
        let emitter_state = Arc::clone(&state);
        let emitter_tx = tx.clone();
        let emitter_db = db.clone();
        hermes_tools::desktop_ui::set_desktop_emitter(Some(Arc::new(
            move |sid: &str, event: &str, payload: &Value| {
                let mut emit_payload = payload.clone();
                {
                    let mut snap = emitter_state
                        .snapshot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    match event {
                        "preview.open" => {
                            snap.open = true;
                            let url_str = payload
                                .get("url")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .unwrap_or("");
                            if !url_str.is_empty() {
                                snap.url = Some(url_str.to_string());
                            }
                            if let Some(title) = payload
                                .get("title")
                                .or_else(|| payload.get("label"))
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                snap.title = Some(title.to_string());
                                if emit_payload
                                    .get("title")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .unwrap_or("")
                                    .is_empty()
                                {
                                    emit_payload["title"] = Value::String(title.to_string());
                                }
                            }
                            if let Some(content) = payload.get("content").and_then(|v| v.as_str()) {
                                snap.content = Some(content.to_string());
                                snap.lines = content.lines().map(str::to_string).collect();
                            } else if !url_str.is_empty()
                                && let Some((kind, lang, content)) =
                                    Self::load_local_preview_file_with_context(
                                        emitter_db.as_ref(),
                                        Some(sid),
                                        url_str,
                                    )
                            {
                                snap.language = Some(lang.clone());
                                snap.lines = content.lines().map(str::to_string).collect();
                                snap.content = Some(content.clone());
                                emit_payload["kind"] = Value::String(kind);
                                emit_payload["language"] = Value::String(lang);
                                // Keep WS event payload bounded; larger files fall back to /api/preview/snapshot.
                                if content.len() <= 512 * 1024 {
                                    emit_payload["content"] = Value::String(content);
                                }
                            }
                        }
                        "preview.close" => {
                            snap.open = false;
                            snap.url = None;
                        }
                        _ => {}
                    }
                    snap.updated_at = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
                }
                let _ = emitter_tx.send(
                    json!({
                        "type": "desktop_ui",
                        "event": event,
                        "sid": sid,
                        "payload": emit_payload,
                        "timestamp": chrono::Utc::now().to_rfc3339(),
                    })
                    .to_string(),
                );
            },
        )));

        let bridge = Arc::new(Self {
            state,
            tx,
            db,
            pty_registry,
        });
        hermes_tools::desktop_ui::set_desktop_ui_bridge(Some(bridge));
    }

    fn slice_lines(lines: &[String], start: i64, count: i64) -> String {
        let total = lines.len();
        if total == 0 {
            return String::new();
        }
        let s = start.max(0) as usize;
        let c = count.max(1) as usize;
        if s >= total {
            return String::new();
        }
        let end = (s + c).min(total);
        lines[s..end].join("\n")
    }
}

impl hermes_tools::desktop_ui::DesktopUiBridge for GatewayDesktopBridge {
    fn act(&self, payload: &Value) -> Result<Option<String>, String> {
        let _ = self.tx.send(
            json!({
                "type": "desktop_ui",
                "event": "preview.act",
                "payload": payload,
                "timestamp": chrono::Utc::now().to_rfc3339(),
            })
            .to_string(),
        );
        let snap = self.state.get_snapshot();
        if !snap.open && snap.url.is_none() && snap.content.is_none() {
            return Ok(None);
        }
        Ok(Some(
            json!({
                "ok": true,
                "url": snap.url,
                "title": snap.title,
                "line_count": snap.lines.len(),
                "action": payload.get("action").cloned().unwrap_or(Value::Null),
            })
            .to_string(),
        ))
    }

    fn read_terminal_pane(&self, start: i64, count: i64) -> Result<Option<String>, String> {
        self.read_terminal_pane_for_session(None, start, count)
    }

    /// v0.6.2 (P1.6): Session-isolierte Terminal-Inspektion — verhindert Cross-Session-Leaks
    /// sowie Zugriffe aus Subagenten oder externen Protokoll-Sessions.
    fn read_terminal_pane_for_session(
        &self,
        session_id: Option<&str>,
        start: i64,
        count: i64,
    ) -> Result<Option<String>, String> {
        let caller_sid = match session_id {
            Some(raw) => {
                let t = raw.trim();
                // Audit HIGH-4: Leere/Whitespace-`Some("")` muss Fail-Closed ablehnen (kein Wildcard-Leak!)
                if t.is_empty() {
                    return Ok(None);
                }
                Some(t)
            }
            None => None,
        };
        if let Some(sid) = caller_sid
            && (sid.to_ascii_lowercase().starts_with("subagent_")
                || hermes_agent::is_external_protocol_or_platform_session(sid))
        {
            return Ok(None);
        }
        let snap = self.state.get_snapshot();
        let snap_matches_caller = !snap.terminal_lines.is_empty()
            && match caller_sid {
                Some(sid) => snap.terminal_session_id.as_deref() == Some(sid),
                None => true,
            };
        let lines = if snap_matches_caller {
            snap.terminal_lines
        } else if let Some(pty_lines) = self
            .pty_registry
            .as_ref()
            .and_then(|reg| reg.read_latest_session_lines_for_chat(caller_sid))
        {
            pty_lines
        } else {
            return Ok(None);
        };
        let text = Self::slice_lines(&lines, start, count);
        Ok(Some(
            json!({
                "ok": true,
                "total_lines": lines.len(),
                "start": start.max(0),
                "text": text,
            })
            .to_string(),
        ))
    }

    fn read_preview_pane(&self, start: i64, count: i64) -> Result<Option<String>, String> {
        self.read_preview_pane_target(None, start, count)
    }

    fn read_preview_pane_target(
        &self,
        url: Option<&str>,
        start: i64,
        count: i64,
    ) -> Result<Option<String>, String> {
        self.read_preview_pane_target_for_session(None, url, start, count)
    }

    fn read_preview_pane_target_for_session(
        &self,
        session_id: Option<&str>,
        url: Option<&str>,
        start: i64,
        count: i64,
    ) -> Result<Option<String>, String> {
        let is_restricted_caller = session_id.is_some_and(|sid| {
            sid.starts_with("subagent_")
                || hermes_agent::is_external_protocol_or_platform_session(sid)
        });
        let snap = self.state.get_snapshot();
        if let Some(target) = url.map(str::trim).filter(|s| !s.is_empty()) {
            let matches_active = !is_restricted_caller
                && snap
                    .url
                    .as_deref()
                    .map(|u| u.eq_ignore_ascii_case(target))
                    .unwrap_or(false);
            if !matches_active {
                if let Some((_, _, content)) = Self::load_local_preview_file_with_context(
                    self.db.as_ref(),
                    session_id,
                    target,
                ) {
                    let lines: Vec<String> = content.lines().map(str::to_string).collect();
                    let text = Self::slice_lines(&lines, start, count);
                    let title = std::path::Path::new(target)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(target);
                    return Ok(Some(
                        json!({
                            "ok": true,
                            "url": target,
                            "title": title,
                            "total_lines": lines.len(),
                            "start": start.max(0),
                            "text": text,
                        })
                        .to_string(),
                    ));
                }
                // Audit Round-2 NEW-H1: Wenn eine explizite URL nicht geladen werden darf/kann,
                // NIEMALS auf den globalen Preview-Snapshot eines anderen Chats zurückfallen!
                return Ok(None);
            }
        }
        if is_restricted_caller {
            return Ok(None);
        }
        if !snap.open && snap.lines.is_empty() && snap.url.is_none() {
            return Ok(None);
        }
        let text = Self::slice_lines(&snap.lines, start, count);
        Ok(Some(
            json!({
                "ok": true,
                "url": snap.url,
                "title": snap.title,
                "total_lines": snap.lines.len(),
                "start": start.max(0),
                "text": text,
            })
            .to_string(),
        ))
    }

    fn read_window_below(&self) -> Result<Option<String>, String> {
        let snap = self.state.get_snapshot();
        Ok(Some(
            json!({
                "ok": true,
                "title": "Hermes Desktop",
                "active_view": snap.active_view,
                "preview_open": snap.open,
                "preview_url": snap.url,
            })
            .to_string(),
        ))
    }

    fn set_theme_apply(&self, values: &Value) -> Value {
        {
            let mut snap = self
                .state
                .snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            snap.theme = Some(values.clone());
            snap.updated_at = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        }
        let _ = self.tx.send(
            json!({
                "type": "desktop_ui",
                "event": "theme.apply",
                "payload": values,
                "timestamp": chrono::Utc::now().to_rfc3339(),
            })
            .to_string(),
        );
        json!({ "success": true, "applied": values })
    }

    fn tour_action(&self, fields: &Value) -> Result<Option<String>, String> {
        let _ = self.tx.send(
            json!({
                "type": "desktop_ui",
                "event": "tour.action",
                "payload": fields,
                "timestamp": chrono::Utc::now().to_rfc3339(),
            })
            .to_string(),
        );
        Ok(Some(json!({ "ok": true, "fields": fields }).to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_tools::desktop_ui::DesktopUiBridge;

    static BRIDGE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn snapshot_patch_and_bridge_read_roundtrip() {
        let state = GatewayDesktopState::new();
        let (tx, mut rx) = broadcast::channel(16);
        let bridge = GatewayDesktopBridge {
            state: Arc::clone(&state),
            tx,
            db: None,
            pty_registry: None,
        };

        state.update_snapshot(PreviewSnapshotPatch {
            open: Some(true),
            active_view: Some("chat".to_string()),
            title: Some("Demo Page".to_string()),
            url: Some("https://example.local".to_string()),
            content: Some("line0\nline1\nline2".to_string()),
            terminal_lines: Some(vec!["$ cargo check".to_string(), "Finished".to_string()]),
            ..Default::default()
        });

        let preview = bridge.read_preview_pane(1, 2).unwrap().unwrap();
        // Audit Round-2 NEW-H1: Explicit unknown URL or subagent caller must NEVER fall through to global snap!
        assert!(
            bridge
                .read_preview_pane_target_for_session(
                    Some("main_chat"),
                    Some("https://other.invalid"),
                    0,
                    10,
                )
                .unwrap()
                .is_none(),
            "explicit unloaded URL must return None rather than leaking active preview snap"
        );
        assert!(
            bridge
                .read_preview_pane_target_for_session(
                    Some("subagent_child_1"),
                    Some("https://example.local"),
                    0,
                    10,
                )
                .unwrap()
                .is_none(),
            "subagent caller must never read parent global preview snap"
        );
        let pv: Value = serde_json::from_str(&preview).unwrap();
        assert_eq!(pv["total_lines"], 3);
        assert_eq!(pv["text"], "line1\nline2");

        let term = bridge.read_terminal_pane(0, 1).unwrap().unwrap();
        let tv: Value = serde_json::from_str(&term).unwrap();
        assert_eq!(tv["text"], "$ cargo check");

        let theme_res = bridge.set_theme_apply(&json!({ "accent": "#f59e0b" }));
        assert_eq!(theme_res["success"], true);

        let evt = rx.try_recv().unwrap();
        assert!(evt.contains("theme.apply"));
    }

    #[test]
    fn preview_open_local_html_populates_snapshot_and_event_payload() {
        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let html_path = tmp.path().join("weather.html");
        std::fs::write(&html_path, "<!doctype html><html><body><h1>Solingen</h1></body></html>")
            .unwrap();

        let state = GatewayDesktopState::new();
        let (tx, mut rx) = broadcast::channel(16);
        GatewayDesktopBridge::install(Arc::clone(&state), tx);

        let res = hermes_tools::desktop_ui::run_desktop_preview(&json!({
            "action": "open",
            "url": html_path.to_string_lossy().to_string(),
            "label": "Wetter Solingen",
        }));
        hermes_tools::desktop_ui::set_desktop_emitter(None);
        hermes_tools::desktop_ui::set_desktop_ui_bridge(None);

        let res_v: Value = serde_json::from_str(&res).unwrap();
        assert_eq!(res_v["success"], true);

        let snap = state.get_snapshot();
        assert!(snap.open);
        assert_eq!(snap.title.as_deref(), Some("Wetter Solingen"));
        assert!(snap.content.as_deref().unwrap_or("").contains("Solingen"));

        let evt: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(evt["type"], "desktop_ui");
        assert_eq!(evt["event"], "preview.open");
        assert_eq!(evt["payload"]["title"], "Wetter Solingen");
        assert_eq!(evt["payload"]["kind"], "html");
        assert!(evt["payload"]["content"].as_str().unwrap_or("").contains("Solingen"));
    }

    #[test]
    fn preview_read_with_explicit_url_reads_target_instead_of_overwritten_snapshot() {
        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let sol_path = tmp.path().join("wetter-solingen.html");
        let roe_path = tmp.path().join("wetter-roermond.html");
        std::fs::write(&sol_path, "<title>Wetter Solingen</title>\n<h1>Solingen</h1>").unwrap();
        std::fs::write(&roe_path, "<title>Wetter Roermond</title>\n<h1>Roermond</h1>").unwrap();

        let state = GatewayDesktopState::new();
        let (tx, _rx) = broadcast::channel(16);
        GatewayDesktopBridge::install(Arc::clone(&state), tx);

        let _ = hermes_tools::desktop_ui::run_desktop_preview(&json!({
            "action": "open",
            "url": sol_path.to_string_lossy().to_string(),
            "label": "Solingen",
        }));
        let _ = hermes_tools::desktop_ui::run_desktop_preview(&json!({
            "action": "open",
            "url": roe_path.to_string_lossy().to_string(),
            "label": "Roermond",
        }));

        let read_sol = hermes_tools::desktop_ui::run_desktop_preview(&json!({
            "action": "read",
            "url": sol_path.to_string_lossy().to_string(),
            "start": 0,
            "count": 2,
        }));
        hermes_tools::desktop_ui::set_desktop_emitter(None);
        hermes_tools::desktop_ui::set_desktop_ui_bridge(None);

        let parsed: Value = serde_json::from_str(&read_sol).unwrap();
        assert!(parsed["text"].as_str().unwrap_or("").contains("Solingen"));
        assert!(!parsed["text"].as_str().unwrap_or("").contains("Roermond"));
    }

    #[test]
    fn v062_read_terminal_pane_isolates_across_chat_sessions() {
        let state = GatewayDesktopState::new();
        let (tx, _rx) = broadcast::channel(16);
        let bridge = GatewayDesktopBridge {
            state: Arc::clone(&state),
            tx,
            db: None,
            pty_registry: None,
        };
        state.update_snapshot(PreviewSnapshotPatch {
            terminal_lines: Some(vec!["SECRET_FROM_SESSION_A".to_string()]),
            terminal_session_id: Some("sess-a".to_string()),
            ..Default::default()
        });
        // Same session sees its own terminal lines
        let own = bridge
            .read_terminal_pane_for_session(Some("sess-a"), 0, 5)
            .unwrap()
            .expect("owning session must read its terminal lines");
        assert!(own.contains("SECRET_FROM_SESSION_A"), "{own}");
        // Different session MUST NOT see Session A's terminal lines
        assert!(
            bridge
                .read_terminal_pane_for_session(Some("sess-b"), 0, 5)
                .unwrap()
                .is_none(),
            "different chat session must never read another session's terminal pane"
        );
        // Subagents (case-insensitive), empty session_id & external protocol sessions are blocked fail-closed
        assert!(
            bridge
                .read_terminal_pane_for_session(Some("subagent_123"), 0, 5)
                .unwrap()
                .is_none()
        );
        assert!(
            bridge
                .read_terminal_pane_for_session(Some("SUBAGENT_123"), 0, 5)
                .unwrap()
                .is_none()
        );
        assert!(
            bridge
                .read_terminal_pane_for_session(Some("   "), 0, 5)
                .unwrap()
                .is_none(),
            "Audit HIGH-4: empty session_id must fail closed"
        );
        assert!(
            bridge
                .read_terminal_pane_for_session(Some("telegram:999"), 0, 5)
                .unwrap()
                .is_none()
        );
        // Audit HIGH-4: Relabeling terminal_session_id without new terminal_lines must clear stale lines
        state.update_snapshot(PreviewSnapshotPatch {
            terminal_lines: None,
            terminal_session_id: Some("sess-b".to_string()),
            ..Default::default()
        });
        assert!(
            bridge
                .read_terminal_pane_for_session(Some("sess-b"), 0, 5)
                .unwrap()
                .is_none(),
            "Audit HIGH-4: relabeling session_id must clear previous session's terminal_lines"
        );
    }
}
