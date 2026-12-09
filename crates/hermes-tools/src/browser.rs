//! WP-1.3b (run B): browser tool suite on top of [`crate::browser_session`].
//!
//! Four tools, registered under their canonical upstream names:
//! - `browser_exec` — action dispatch driving a real headless Chrome (navigate / goto_url,
//!   wait_for_load, page_info, js eval, fill_input, click_at_xy, capture_screenshot, close).
//!   Sessions are keyed by id (`"default"` when omitted) and launched lazily on first use.
//! - `browser_cdp` — raw CDP escape hatch against the active session's tab connection.
//! - `browser_dialog` — accept/dismiss native JS dialogs captured via
//!   `Page.javascriptDialogOpening`; a clear German error (never fake success) when no dialog
//!   is pending.
//! - `browser_vault` — fill stored credentials from hermes-auth into the current page's form
//!   fields; result JSON never contains secret values.
//!
//! Upstream reference: `tools/browser_use_cli.py`, `tools/browser_cdp_tool.py`,
//! `tools/browser_dialog_tool.py`, `tools/browser_vault_tool.py`. The fork's `browser_exec` is
//! an action-dispatch tool (upstream runs Python over CDP); action names and result JSON
//! shapes mirror the upstream helper surface (`new_tab`/`goto_url` → navigate/goto_url, etc.).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use crate::browser_session::{BrowserSession, PendingDialog};

/// Default session id (upstream: the shared default browser session).
pub const DEFAULT_SESSION_ID: &str = "default";

// ── Session registry ────────────────────────────────────────────────────────────────

/// Maximum number of browser sessions retained concurrently in the process registry.
pub const MAX_BROWSER_SESSIONS: usize = 8;
/// Idle timeout after which untouched browser sessions are evicted and closed.
pub const BROWSER_SESSION_IDLE_TTL: Duration = Duration::from_secs(30 * 60);

struct SessionEntry {
    session: Arc<tokio::sync::Mutex<BrowserSession>>,
    last_used_at: std::time::Instant,
}

/// Session registry. The outer std mutex is only held for entry lookups (never across an await);
/// each session itself sits behind a tokio mutex so tool futures can hold a session across
/// awaits and stay `Send` (required by `tokio::spawn` in the agent loop).
static BROWSER_SESSIONS: LazyLock<Mutex<HashMap<String, SessionEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Read-only snapshot of a registered session (for tests and diagnostics).
#[derive(Debug, Clone)]
pub struct BrowserSessionSnapshot {
    pub launched: bool,
    pub debug_port: Option<u16>,
    pub user_data_dir: Option<PathBuf>,
    pub cloud_provider: Option<String>,
    pub cloud_session_id: Option<String>,
}

/// Snapshot of the session with the given id (None when unregistered).
pub async fn session_snapshot(id: &str) -> Option<BrowserSessionSnapshot> {
    let entry = BROWSER_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id)?
        .session
        .clone();
    let s = entry.lock().await;
    Some(BrowserSessionSnapshot {
        launched: s.is_launched(),
        debug_port: s.debug_port(),
        user_data_dir: s.user_data_dir().map(Path::to_path_buf),
        cloud_provider: s.cloud_provider().map(str::to_string),
        cloud_session_id: s.cloud_session_id().map(str::to_string),
    })
}

fn get_or_create_session_in(
    sessions: &mut HashMap<String, SessionEntry>,
    session_id: &str,
    now: std::time::Instant,
    max_sessions: usize,
    idle_ttl: Duration,
) -> (
    Arc<tokio::sync::Mutex<BrowserSession>>,
    Vec<Arc<tokio::sync::Mutex<BrowserSession>>>,
) {
    let mut evicted: Vec<Arc<tokio::sync::Mutex<BrowserSession>>> = Vec::new();

    // 1. Evict all sessions that exceeded idle_ttl.
    let expired_keys: Vec<String> = sessions
        .iter()
        .filter(|(_, entry)| now.saturating_duration_since(entry.last_used_at) >= idle_ttl)
        .map(|(k, _)| k.clone())
        .collect();
    for key in expired_keys {
        if let Some(entry) = sessions.remove(&key) {
            evicted.push(entry.session);
        }
    }

    // 2. Existing session: refresh last_used_at and return it.
    if let Some(entry) = sessions.get_mut(session_id) {
        entry.last_used_at = now;
        return (entry.session.clone(), evicted);
    }

    // 3. New session: enforce bounded cap by evicting least-recently-used session(s).
    let cap = max_sessions.max(1);
    while sessions.len() >= cap {
        let lru_key = sessions
            .iter()
            .min_by(|(ka, ea), (kb, eb)| {
                ea.last_used_at
                    .cmp(&eb.last_used_at)
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(k, _)| k.clone());
        let Some(key) = lru_key else {
            break;
        };
        if let Some(entry) = sessions.remove(&key) {
            evicted.push(entry.session);
        }
    }

    let created = Arc::new(tokio::sync::Mutex::new(BrowserSession::new(session_id)));
    sessions.insert(
        session_id.to_string(),
        SessionEntry {
            session: created.clone(),
            last_used_at: now,
        },
    );
    (created, evicted)
}

fn close_evicted_sessions(evicted: Vec<Arc<tokio::sync::Mutex<BrowserSession>>>) {
    for session_arc in evicted {
        let needs_async_close = match session_arc.try_lock() {
            Ok(mut guard) => {
                if !guard.is_launched() {
                    false
                } else if tokio::runtime::Handle::try_current().is_ok() {
                    true
                } else {
                    let _ = guard.close();
                    false
                }
            }
            Err(_) => true,
        };
        if needs_async_close
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let mut s = session_arc.lock().await;
                let _ = s.close();
            });
        }
    }
}

/// Gets (or lazily creates) the session with the given id, enforcing `MAX_BROWSER_SESSIONS`
/// and `BROWSER_SESSION_IDLE_TTL`. The registry lock is held only for the entry lookup —
/// never across an await point, so tool futures stay `Send`.
fn get_or_create_session(session_id: &str) -> Arc<tokio::sync::Mutex<BrowserSession>> {
    let (session, evicted) = {
        let mut sessions = BROWSER_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
        get_or_create_session_in(
            &mut sessions,
            session_id,
            std::time::Instant::now(),
            MAX_BROWSER_SESSIONS,
            BROWSER_SESSION_IDLE_TTL,
        )
    };
    if !evicted.is_empty() {
        close_evicted_sessions(evicted);
    }
    session
}

/// Removes a session from the registry (after closing it). Test/diagnostic hook.
pub fn forget_session(id: &str) {
    BROWSER_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(id);
}

// ── Result helpers (upstream-style JSON: {"success": bool, ...}) ────────────────────

fn err_json(error: impl std::fmt::Display) -> String {
    json!({ "success": false, "error": format!("{error}") }).to_string()
}

// ── Schemas (upstream format; the agent wraps them in its function-calling envelope) ─

/// Upstream-format schema for `browser_exec` (fork variant: action dispatch over CDP).
pub fn browser_exec_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "browser_exec",
        "description": "Drive a real headless Chrome via CDP on this host. Actions: navigate/goto_url (open a URL in the session tab), wait_for_load (wait until document.readyState=complete, bounded by timeout_s; fails with a hint when a JS dialog blocks the page), page_info (title/url/readyState of the current page), js (evaluate a JS expression and return its value — wrap function bodies as (() => {...})()), fill_input (focus an element by CSS selector and type text into it), click_at_xy (left-click at viewport coordinates), capture_screenshot (PNG: base64 + saved path under a temp dir), close (kill the session's Chrome). The session is launched lazily on first use; reuse the same 'session' name across related calls. Login walls: never guess credentials — use browser_vault if present, otherwise stop and ask.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["navigate", "goto_url", "wait_for_load", "page_info", "js", "fill_input", "click_at_xy", "capture_screenshot", "close"],
                    "description": "The action to perform"
                },
                "url": { "type": "string", "description": "Target URL (navigate/goto_url)" },
                "expression": { "type": "string", "description": "JS expression for action=js" },
                "selector": { "type": "string", "description": "CSS selector for action=fill_input" },
                "text": { "type": "string", "description": "Text to type (action=fill_input; 'value' is accepted as an alias)" },
                "x": { "type": "number", "description": "Viewport x coordinate (click_at_xy)" },
                "y": { "type": "number", "description": "Viewport y coordinate (click_at_xy)" },
                "timeout_s": { "type": "integer", "default": 15, "description": "Max seconds for wait_for_load (default 15, max 120)" },
                "session": { "type": "string", "description": "Named isolated browser session; omit for the shared 'default' session" }
            },
            "required": ["action"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("browser_exec schema is valid JSON")
}

/// Upstream-format schema for `browser_cdp` (tools/browser_cdp_tool.py, trimmed to the fork's
/// single-connection session model: no target_id/frame_id routing — calls go to the active tab).
pub fn browser_cdp_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "browser_cdp",
        "description": "Send a raw Chrome DevTools Protocol (CDP) command to the active browser session's tab. Escape hatch for operations the other browser tools don't cover. Browser-level methods (Target.*, Browser.*) and page-level methods (Page.*, Runtime.*, DOM.*, Input.*) both work on the same connection. Requires an already-launched session — call browser_exec first.",
        "parameters": {
            "type": "object",
            "properties": {
                "method": { "type": "string", "description": "CDP method name, e.g. 'Target.getTargets', 'Runtime.evaluate'" },
                "params": { "type": "object", "additionalProperties": true, "description": "Method-specific parameters as a JSON object ({} when none)" },
                "timeout_s": { "type": "number", "default": 30, "description": "Timeout in seconds (default 30, max 300)" }
            },
            "required": ["method"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("browser_cdp schema is valid JSON")
}

/// Upstream-format schema for `browser_dialog` (tools/browser_dialog_tool.py).
pub fn browser_dialog_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "browser_dialog",
        "description": "Accept or dismiss a native JS dialog (alert/confirm/prompt) blocking the page. When a page is blocked by a native dialog, call this tool with action='accept' or action='dismiss'. For prompt dialogs pass prompt_text to supply the response string (ignored for alert/confirm/beforeunload). If more than one dialog is queued, pass dialog_id from the candidate ids listed in the error. Requires an already-launched session — call browser_exec first.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["accept", "dismiss"],
                    "description": "'accept' clicks OK / returns the prompt text. 'dismiss' clicks Cancel / returns null from prompt(). For beforeunload dialogs: accept allows navigation, dismiss keeps the page."
                },
                "prompt_text": { "type": "string", "description": "Response string for a prompt() dialog. Ignored for other types. Defaults to empty string." },
                "dialog_id": { "type": "string", "description": "Specific dialog to respond to (candidate ids are listed when multiple dialogs are queued)." }
            },
            "required": ["action"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("browser_dialog schema is valid JSON")
}

/// Upstream-format schema for `browser_vault` (tools/browser_vault_tool.py) backed by
/// hermes-auth: list, fill, save_login, enter_code, unlock, status, inspect, and delete are all implemented.
pub fn browser_vault_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "browser_vault",
        "description": "Manage and fill saved logins/2FA codes from the Hermes credential pool (hermes-auth) on the CURRENT browser page. Secrets never enter the conversation. Actions: list (saved credentials as handles), fill (handle or host: write stored identifier/password into form fields), save_login (save host/username/password or capture from the active page), enter_code (fill a 2FA/OTP verification code into the active page), unlock (verify/unlock the credential store), status (store path and saved credential count), inspect (safe non-secret metadata for handle or host), delete (remove saved credential by handle or host).",
        "parameters": {
            "type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["list", "fill", "save_login", "enter_code", "unlock", "status", "inspect", "delete"] },
                "handle": { "type": "string", "description": "fill/inspect/delete: a handle (credential id) from list." },
                "host": { "type": "string", "description": "fill/save_login/inspect/delete: target host or provider key." },
                "url": { "type": "string", "description": "save_login: optional URL for the login." },
                "label": { "type": "string", "description": "save_login: optional human-readable label." },
                "username": { "type": "string", "description": "save_login/delete: optional username/email (read from page form on save_login if omitted)." },
                "password": { "type": "string", "description": "save_login: optional password (read from page form if omitted)." },
                "code": { "type": "string", "description": "enter_code: 2FA/OTP verification code to enter on the current page." },
                "session": { "type": "string", "description": "Browser session to target; omit for 'default'." }
            },
            "required": ["action"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("browser_vault schema is valid JSON")
}

// ── browser_exec ─────────────────────────────────────────────────────────────────────

const EXEC_ACTIONS: &[&str] = &[
    "navigate",
    "goto_url",
    "wait_for_load",
    "page_info",
    "js",
    "fill_input",
    "click_at_xy",
    "capture_screenshot",
    "close",
];

/// Runs one `browser_exec` action. Returns the result JSON string (never panics).
pub async fn run_browser_exec(args: &Value) -> String {
    let empty = HashMap::new();
    run_browser_exec_with_configs(args, &empty).await
}

/// Runs one `browser_exec` action using SQLite/env `configs` for cloud/remote browser routing.
pub async fn run_browser_exec_with_configs(
    args: &Value,
    configs: &HashMap<String, String>,
) -> String {
    let session_id = args
        .get("session")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_SESSION_ID);
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");

    if !EXEC_ACTIONS.contains(&action) {
        return err_json(format!(
            "Unbekannte action: {action} (erlaubt: {})",
            EXEC_ACTIONS.join(", ")
        ));
    }

    let session_arc = get_or_create_session(session_id);
    let mut session = session_arc.lock().await;

    if action != "close" {
        if action == "navigate" || action == "goto_url" {
            let url = args.get("url").and_then(Value::as_str).unwrap_or("");
            if url.is_empty() {
                return err_json(format!("Fehler: 'url' fehlt für action={action}"));
            }
        } else if action == "js"
            && args.get("expression").and_then(Value::as_str).unwrap_or("").is_empty()
        {
            return err_json("Fehler: 'expression' fehlt für action=js");
        } else if action == "fill_input"
            && (args.get("selector").and_then(Value::as_str).unwrap_or("").is_empty()
                || args
                    .get("text")
                    .or_else(|| args.get("value"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty())
        {
            return err_json("Fehler: 'selector' und 'text' fehlen für action=fill_input");
        } else if action == "click_at_xy"
            && (args.get("x").and_then(Value::as_f64).is_none()
                || args.get("y").and_then(Value::as_f64).is_none())
        {
            return err_json("Fehler: 'x' und 'y' fehlen für action=click_at_xy");
        }
        if let Err(e) = session.ensure_launched_with_configs(configs).await {
            return err_json(e);
        }
    }

    match action {
        "navigate" | "goto_url" => {
            let url = args.get("url").and_then(Value::as_str).unwrap_or("");
            if url.is_empty() {
                return err_json(format!("Fehler: 'url' fehlt für action={action}"));
            }
            match session.navigate(url).await {
                Ok(_) => json!({ "success": true, "url": url, "session": session_id }).to_string(),
                Err(e) => err_json(e),
            }
        }

        "wait_for_load" => {
            let timeout_s = args.get("timeout_s").and_then(Value::as_u64).unwrap_or(15).clamp(1, 120);
            let deadline = std::time::Instant::now() + Duration::from_secs(timeout_s);
            loop {
                match session.eval_js_value("document.readyState").await {
                    Ok(Value::String(state)) if state == "complete" => {
                        return json!({ "success": true, "readyState": "complete", "session": session_id }).to_string();
                    }
                    Ok(other) => {
                        let hint = if !session.pending_dialogs().is_empty() {
                            " — Hinweis: ein JavaScript-Dialog ist offen (browser_dialog nutzen)."
                        } else {
                            ""
                        };
                        if std::time::Instant::now() > deadline {
                            return err_json(format!(
                                "Seite nach {}s nicht vollständig geladen (readyState={other}){hint}",
                                timeout_s
                            ));
                        }
                    }
                    Err(_) => {
                        // Navigation may still be in flight — keep polling until the deadline.
                        if std::time::Instant::now() > deadline {
                            return err_json(format!("Seite nach {}s nicht vollständig geladen (readyState unbestimmt)", timeout_s));
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }

        "page_info" => match session.eval_js_value("JSON.stringify({title: document.title, url: location.href, readyState: document.readyState})").await {
            Ok(Value::String(raw)) => match serde_json::from_str::<Value>(&raw) {
                Ok(info) => json!({
                    "success": true,
                    "title": info.get("title"),
                    "url": info.get("url"),
                    "readyState": info.get("readyState"),
                    "session": session_id
                })
                .to_string(),
                Err(e) => err_json(format!("page_info: ungültige JS-Antwort ({e})")),
            },
            Ok(other) => json!({ "success": true, "raw": other, "session": session_id }).to_string(),
            Err(e) => err_json(e),
        },

        "js" => {
            let expression = args.get("expression").and_then(Value::as_str).unwrap_or("");
            if expression.is_empty() {
                return err_json("Fehler: 'expression' fehlt für action=js");
            }
            match session.eval_js_value(expression).await {
                Ok(value) => json!({ "success": true, "result": value, "session": session_id }).to_string(),
                Err(e) => err_json(e),
            }
        }

        "fill_input" => {
            let selector = args.get("selector").and_then(Value::as_str).unwrap_or("");
            let text = args
                .get("text")
                .or_else(|| args.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if selector.is_empty() || text.is_empty() {
                return err_json("Fehler: 'selector' und 'text' fehlen für action=fill_input");
            }
            // Probe: locate the element, scroll it into view, focus it, report its center.
            let sel_literal = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into());
            let probe = format!(
                r#"(() => {{ const el = document.querySelector({sel_literal}); if (!el) return null; try {{ el.scrollIntoView({{block:'center'}}); }} catch (e) {{}} try {{ el.focus(); }} catch (e) {{}} const r = el.getBoundingClientRect(); return JSON.stringify({{x: r.x + r.width/2, y: r.y + r.height/2}}); }})()"#
            );
            let coords = match session.eval_js_value(&probe).await {
                Ok(Value::Null) => return err_json(format!("Element nicht gefunden für Selector: {selector}")),
                Ok(Value::String(raw)) => match serde_json::from_str::<Value>(&raw) {
                    Ok(c) => c,
                    Err(e) => return err_json(format!("fill_input: ungültige Probe-Antwort ({e})")),
                },
                Ok(other) => return err_json(format!("fill_input: unerwartete Probe-Antwort ({other})")),
                Err(e) => return err_json(e),
            };
            let x = coords.get("x").and_then(Value::as_f64).unwrap_or(0.0);
            let y = coords.get("y").and_then(Value::as_f64).unwrap_or(0.0);
            if let Err(e) = session.click(x, y).await {
                return err_json(e);
            }
            match session.type_text(text).await {
                Ok(()) => json!({ "success": true, "selector": selector, "chars": text.chars().count(), "session": session_id }).to_string(),
                Err(e) => err_json(e),
            }
        }

        "click_at_xy" => {
            let x = args.get("x").and_then(Value::as_f64);
            let y = args.get("y").and_then(Value::as_f64);
            match (x, y) {
                (Some(x), Some(y)) => match session.click(x, y).await {
                    Ok(()) => json!({ "success": true, "x": x, "y": y, "session": session_id }).to_string(),
                    Err(e) => err_json(e),
                },
                _ => err_json("Fehler: 'x' und 'y' fehlen für action=click_at_xy"),
            }
        }

        "capture_screenshot" => {
            let bytes = match session.screenshot().await {
                Ok(b) => b,
                Err(e) => return err_json(e),
            };
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let dir = std::env::temp_dir().join("hermes-browser-screenshots");
            let safe_sid: String = session_id
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(48)
                .collect();
            let safe_sid = if safe_sid.is_empty() {
                "default".to_string()
            } else {
                safe_sid
            };
            let path = match std::fs::create_dir_all(&dir).map(|_| {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                dir.join(format!("{safe_sid}-{ts}.png"))
            }) {
                Ok(p) => p,
                Err(e) => return err_json(format!("Screenshot-Verzeichnis nicht verfügbar: {e}")),
            };
            if let Err(e) = std::fs::write(&path, &bytes) {
                return err_json(format!("Screenshot konnte nicht gespeichert werden: {e}"));
            }
            json!({
                "success": true,
                "path": path.to_string_lossy(),
                "base64": STANDARD.encode(&bytes),
                "bytes": bytes.len(),
                "session": session_id
            })
            .to_string()
        }

        "close" => {
            let port = session.debug_port();
            let cloud_info = session
                .cloud_provider()
                .zip(session.cloud_session_id())
                .map(|(p, sid)| (p.to_string(), sid.to_string()));
            match session.close() {
                Ok(()) => {
                    BROWSER_SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).remove(session_id); // drop the (now un-launched) registry entry
                    drop(session);
                    if let Some((provider, sid)) = cloud_info
                        && let Err(e) = crate::cloud_browser::close_cloud_browser_session(
                            &provider, &sid, configs,
                        )
                        .await
                    {
                        tracing::warn!(
                            "browser_exec[close]: Cloud-Browser-Close fehlgeschlagen ({provider}/{sid}): {e}"
                        );
                    }
                    json!({ "success": true, "session": session_id, "debug_port": port }).to_string()
                }
                Err(e) => err_json(e),
            }
        }

        _ => unreachable!("action validated above"),
    }
}

// ── browser_cdp ──────────────────────────────────────────────────────────────────────

/// Runs one raw CDP command on the active session's tab. Returns the result JSON string.
pub async fn run_browser_cdp(args: &Value) -> String {
    let method = args.get("method").and_then(Value::as_str).unwrap_or("");
    if method.is_empty() {
        return err_json("Fehler: 'method' fehlt");
    }
    let params = match args.get("params") {
        None => json!({}),
        Some(p) if p.is_object() => p.clone(),
        Some(_) => return err_json("Fehler: 'params' muss ein JSON-Objekt sein"),
    };
    let timeout_s = args
        .get("timeout_s")
        .and_then(Value::as_f64)
        .unwrap_or(30.0)
        .clamp(1.0, 300.0);

    let session_id = args
        .get("session")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_SESSION_ID);
    let session_arc = get_or_create_session(session_id);
    let mut session = session_arc.lock().await;

    if !session.is_launched() {
        return err_json(
            "Kein Browser-Session aktiv. Rufe zuerst browser_exec auf, um eine Session zu starten.",
        );
    }
    match tokio::time::timeout(
        Duration::from_secs_f64(timeout_s),
        session.send_raw(method, params),
    )
    .await
    {
        Ok(Ok(result)) => {
            json!({ "success": true, "method": method, "result": result }).to_string()
        }
        Ok(Err(e)) => err_json(e),
        Err(_) => err_json(format!(
            "CDP-Aufruf nach {}s abgelaufen (Timeout)",
            timeout_s as u64
        )),
    }
}

// ── browser_dialog ───────────────────────────────────────────────────────────────────

/// Answers a pending native JS dialog on the active session. Returns the result JSON string.
pub async fn run_browser_dialog(args: &Value) -> String {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
    if !matches!(action, "accept" | "dismiss") {
        return err_json(format!(
            "Unbekannte action: {action} (erlaubt: accept, dismiss)"
        ));
    }
    let prompt_text = args
        .get("prompt_text")
        .and_then(Value::as_str)
        .unwrap_or("");
    let dialog_id = args.get("dialog_id").and_then(Value::as_str);
    let session_id = args
        .get("session")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_SESSION_ID);

    let session_arc = get_or_create_session(session_id);
    let mut session = session_arc.lock().await;

    if !session.is_launched() {
        return err_json(
            "Kein Browser-Session aktiv. Rufe zuerst browser_exec auf, um eine Session zu starten.",
        );
    }

    // Give a just-opened dialog up to 5s to arrive in the event queue (generous on loaded hosts).
    let _ = session.wait_for_dialog(Duration::from_secs(5)).await;
    let dialogs: Vec<PendingDialog> = session.pending_dialogs().to_vec();
    if dialogs.is_empty() {
        return err_json(
            "Kein offenes JavaScript-Dialog gefunden. browser_dialog wirkt nur, wenn eine Seite durch alert()/confirm()/prompt() blockiert ist.",
        );
    }

    let chosen: &PendingDialog = match dialog_id {
        Some(id) => match dialogs.iter().find(|d| d.id == id) {
            Some(d) => d,
            None => {
                return err_json(format!(
                    "Kein Dialog mit id '{id}' in der Warteschlange. Kandidaten: {}",
                    dialogs
                        .iter()
                        .map(|d| d.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        },
        None if dialogs.len() == 1 => &dialogs[0],
        None => {
            return err_json(format!(
                "Mehrere Dialogs in der Warteschlange — dialog_id angeben. Kandidaten: {}",
                dialogs
                    .iter()
                    .map(|d| d.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    };

    let accept = action == "accept";
    match session
        .send_raw(
            "Page.handleJavaScriptDialog",
            json!({ "accept": accept, "promptText": prompt_text }),
        )
        .await
    {
        Ok(_) => {
            session.remove_dialog(&chosen.id);
            json!({
                "success": true,
                "action": action,
                "dialog": { "id": chosen.id, "message": chosen.message, "type": chosen.dialog_type }
            })
            .to_string()
        }
        Err(e) => err_json(e),
    }
}

// ── browser_vault ────────────────────────────────────────────────────────────────────

/// Loads all credential rows from the active hermes-auth store as (provider, row).
fn load_all_credentials() -> anyhow::Result<Vec<(String, hermes_auth::PooledCredential)>> {
    let path = hermes_auth::auth_store_path();
    let store = hermes_auth::AuthStore::load(&path)?;
    let mut out: Vec<(String, hermes_auth::PooledCredential)> = Vec::new();
    for (provider, rows) in &store.credential_pool {
        for row in rows {
            if let Ok(mut cred) =
                serde_json::from_value::<hermes_auth::PooledCredential>(row.clone())
            {
                cred.provider = provider.clone();
                out.push((provider.clone(), cred));
            }
        }
    }
    // Stable output order for `list`.
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
    Ok(out)
}

/// The identifier value of a credential (username/email/login), if stored.
fn credential_username(cred: &hermes_auth::PooledCredential) -> Option<String> {
    for key in ["username", "email", "login"] {
        if let Some(v) = cred.extra.get(key).and_then(Value::as_str)
            && !v.is_empty()
        {
            return Some(v.to_string());
        }
    }
    None
}

fn extract_normalized_vault_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = reqwest::Url::parse(trimmed).ok()?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return None;
        }
        let h = crate::guardrails::GuardrailConfig::normalize_url_host(parsed.host_str()?);
        return (!h.is_empty()).then_some(h);
    }
    if trimmed.contains('@') || trimmed.contains(char::is_whitespace) {
        return None;
    }
    let authority = trimmed.split(['/', '?', '#']).next().unwrap_or("");
    let host_part = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let h = crate::guardrails::GuardrailConfig::normalize_url_host(host_part);
    (!h.is_empty()).then_some(h)
}

/// Shared exact host/URL/label matcher across `browser_vault` `fill`, `inspect`, and `delete`.
/// Prevents substring false-positives such as `evil-example.com` matching `host="example.com"`.
pub(crate) fn vault_entry_matches_query_host(
    provider: &str,
    host_field: Option<&str>,
    url_field: Option<&str>,
    label_field: &str,
    query_host: &str,
) -> bool {
    let q_trimmed = query_host.trim();
    if q_trimmed.is_empty() {
        return false;
    }
    if let Some(q_host) = extract_normalized_vault_host(q_trimmed) {
        if extract_normalized_vault_host(provider).as_deref() == Some(q_host.as_str()) {
            return true;
        }
        if host_field
            .and_then(extract_normalized_vault_host)
            .as_deref()
            == Some(q_host.as_str())
        {
            return true;
        }
        if url_field
            .and_then(|u| reqwest::Url::parse(u.trim()).ok())
            .filter(|u| u.username().is_empty() && u.password().is_none())
            .and_then(|u| u.host_str().map(crate::guardrails::GuardrailConfig::normalize_url_host))
            .as_deref()
            == Some(q_host.as_str())
        {
            return true;
        }
    }
    let clean_label = label_field.trim().trim_end_matches('.');
    let clean_query = q_trimmed.trim_end_matches('.');
    !clean_label.is_empty() && clean_label.eq_ignore_ascii_case(clean_query)
}

fn vault_cred_matches_query_host(
    provider: &str,
    cred: &hermes_auth::PooledCredential,
    query_host: &str,
) -> bool {
    vault_entry_matches_query_host(
        provider,
        cred.extra.get("host").and_then(Value::as_str),
        cred.extra.get("url").and_then(Value::as_str),
        &cred.label,
        query_host,
    )
}

/// Verifies whether the active browser page hostname matches a credential's stored host/URL/provider
/// (strict suffix match on dot-boundary to prevent cross-origin credential exfiltration).
pub(crate) fn vault_credential_matches_page_host(
    cred: &hermes_auth::PooledCredential,
    page_host: &str,
) -> bool {
    let page = crate::guardrails::GuardrailConfig::normalize_url_host(page_host);
    if page.is_empty() {
        return false;
    }
    let host_matches = |expected_raw: &str| -> bool {
        let Some(exp_host) = extract_normalized_vault_host(expected_raw) else {
            return false;
        };
        page == exp_host || page.ends_with(&format!(".{exp_host}"))
    };
    if let Some(h) = cred.extra.get("host").and_then(Value::as_str)
        && host_matches(h)
    {
        return true;
    }
    if let Some(u) = cred.extra.get("url").and_then(Value::as_str)
        && host_matches(u)
    {
        return true;
    }
    if host_matches(&cred.provider) {
        return true;
    }
    false
}

/// Runs one `browser_vault` action. Returns the result JSON string (never contains secrets).
pub async fn run_browser_vault(args: &Value) -> String {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
    match action {
        "list" => {
            let creds = match load_all_credentials() {
                Ok(c) => c,
                Err(e) => return err_json(format!("Credential-Store nicht lesbar: {e}")),
            };
            // Handles + labels only — secret fields (access_token & co.) never leave the store.
            let items: Vec<Value> = creds
                .iter()
                .map(|(provider, c)| json!({ "handle": c.id, "label": c.label, "provider": provider }))
                .collect();
            json!({ "success": true, "count": items.len(), "credentials": items }).to_string()
        }

        "fill" => {
            let session_id = args
                .get("session")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_SESSION_ID);
            let handle = args.get("handle").and_then(Value::as_str).unwrap_or("");
            let host = args.get("host").and_then(Value::as_str).unwrap_or("");

            if handle.is_empty() && host.is_empty() {
                return err_json("Fehler: 'handle' oder 'host' angeben für action=fill");
            }

            let creds = match load_all_credentials() {
                Ok(c) => c,
                Err(e) => return err_json(format!("Credential-Store nicht lesbar: {e}")),
            };
            let selected = if !handle.is_empty() {
                creds
                    .iter()
                    .find(|(_, c)| c.id == handle)
                    .map(|(p, c)| (p.clone(), c.clone()))
            } else {
                creds
                    .iter()
                    .find(|(p, c)| vault_cred_matches_query_host(p, c, host))
                    .map(|(p, c)| (p.clone(), c.clone()))
            };
            let Some((provider, cred)) = selected else {
                return err_json(format!(
                    "Kein Credential gefunden (handle={handle}, host={host}). Rufe browser_vault action=list auf."
                ));
            };

            let username = credential_username(&cred);
            let password = if cred.access_token.is_empty() {
                None
            } else {
                Some(cred.access_token.clone())
            };
            if username.is_none() && password.is_none() {
                return err_json(format!(
                    "Credential '{}' hat keinen zu füllenden Wert (kein Benutzer-/Passwortfeld gespeichert)",
                    cred.label
                ));
            }

            let session_arc = get_or_create_session(session_id);
            let mut session = session_arc.lock().await;
            if !session.is_launched() {
                return err_json(
                    "Kein Browser-Session aktiv. Rufe zuerst browser_exec auf, um eine Session zu starten.",
                );
            }

            // Security (Cross-Origin Vault Exfiltration Guard): prüfen, ob die aktive Seite
            // zur Domain/Host des gewählten Credentials passt, bevor Passwörter injiziert werden.
            let page_host = session
                .eval_js_value("String(window.location.hostname || '').toLowerCase()")
                .await
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            if !vault_credential_matches_page_host(&cred, &page_host) {
                return err_json(format!(
                    "Sicherheitsblock: Credential '{}' (Provider '{}') passt nicht zur aktuellen Seiten-Domain '{}' (Cross-Origin-Autofill verweigert).",
                    cred.label, provider, if page_host.is_empty() { "<leer>" } else { &page_host }
                ));
            }

            // Fill JS: set values via the native setter + input/change events so frameworks pick them up.
            let user_literal = serde_json::to_string(username.as_deref().unwrap_or(""))
                .unwrap_or_else(|_| "\"\"".into());
            let pass_literal = serde_json::to_string(password.as_deref().unwrap_or(""))
                .unwrap_or_else(|_| "\"\"".into());
            let script = format!(
                r#"(() => {{
                    const user = {user_literal}; const pass = {pass_literal};
                    function setVal(el, v) {{
                        try {{
                            const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
                            const desc = Object.getOwnPropertyDescriptor(proto, 'value');
                            if (desc && typeof desc.set === 'function') {{ desc.set.call(el, v); }} else {{ el.value = v; }}
                        }} catch (e) {{ try {{ el.value = v; }} catch (e2) {{}} }}
                        el.dispatchEvent(new Event('input', {{bubbles: true}}));
                        el.dispatchEvent(new Event('change', {{bubbles: true}}));
                    }}
                    let filledUser = false, filledPass = false;
                    const passEl = document.querySelector('input[type="password"]');
                    if (passEl && pass) {{ setVal(passEl, pass); filledPass = true; }}
                    const inputs = Array.from(document.querySelectorAll('input'));
                    const userEl = inputs.find(el => el.type === 'email') || inputs.find(el => /user|e?mail|login/i.test(String(el.name || '') + ' ' + String(el.id || '')));
                    if (userEl && user) {{ setVal(userEl, user); filledUser = true; }}
                    return JSON.stringify({{filled_user: filledUser, filled_password: filledPass}});
                }})()"#
            );

            let raw = match session.eval_js_value(&script).await {
                Ok(v) => v,
                Err(e) => return err_json(e),
            };
            let parsed: Value = match serde_json::from_str::<Value>(raw.as_str().unwrap_or("")) {
                Ok(p) => p,
                Err(_) => json!({}),
            };
            let filled_user = parsed
                .get("filled_user")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let filled_pass = parsed
                .get("filled_password")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let filled_fields = usize::from(filled_user) + usize::from(filled_pass);

            if filled_fields == 0 {
                return err_json(format!(
                    "Keine passenden Formularfelder auf der Seite gefunden (Credential '{}', Provider '{provider}')",
                    cred.label
                ));
            }
            // Result carries handles/labels only — never the secret values.
            json!({
                "success": true,
                "filled_fields": filled_fields,
                "handle": cred.id,
                "label": cred.label,
                "provider": provider
            })
            .to_string()
        }

        "save_login" => {
            let session_id = args
                .get("session")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_SESSION_ID);
            let mut host = args.get("host").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let mut url = args.get("url").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let label_arg = args.get("label").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let mut username = args
                .get("username")
                .or_else(|| args.get("email"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut password = args.get("password").and_then(Value::as_str).unwrap_or("").to_string();

            if (username.is_empty() || password.is_empty() || host.is_empty())
                && let Ok(mut session) = get_or_create_session(session_id).try_lock()
                && session.is_launched()
            {
                let extract_js = r#"(() => {
                    const p = document.querySelector('input[type="password"]')?.value || '';
                    const inputs = Array.from(document.querySelectorAll('input'));
                    const uEl = inputs.find(el => el.type === 'email')
                        || inputs.find(el => /user|e?mail|login/i.test(String(el.name || '') + ' ' + String(el.id || '')))
                        || inputs.find(el => el.type === 'text');
                    const u = uEl ? (uEl.value || '') : '';
                    return JSON.stringify({ url: location.href || '', host: location.hostname || '', username: u, password: p });
                })()"#;
                if let Ok(raw) = session.eval_js_value(extract_js).await
                    && let Ok(v) = serde_json::from_str::<Value>(raw.as_str().unwrap_or(""))
                {
                    if url.is_empty() {
                        url = v.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                    }
                    if host.is_empty() {
                        host = v.get("host").and_then(Value::as_str).unwrap_or("").to_string();
                    }
                    if username.is_empty() {
                        username = v.get("username").and_then(Value::as_str).unwrap_or("").to_string();
                    }
                    if password.is_empty() {
                        password = v.get("password").and_then(Value::as_str).unwrap_or("").to_string();
                    }
                }
            }

            if host.is_empty() && !url.is_empty() {
                host = url
                    .split("://")
                    .nth(1)
                    .unwrap_or(&url)
                    .split(['/', ':', '?'])
                    .next()
                    .unwrap_or("")
                    .to_string();
            }
            if host.is_empty() {
                return err_json("Fehler: 'host'/'url' fehlt für save_login (oder aktive Browser-Session öffnen).");
            }
            if username.is_empty() && password.is_empty() {
                return err_json("Fehler: 'username' oder 'password' fehlt für save_login (weder übergeben noch im Formular gefunden).");
            }

            let provider_key = host.to_lowercase();
            let path = hermes_auth::auth_store_path();
            let _lock = match hermes_auth::StoreLock::acquire(&path) {
                Ok(l) => l,
                Err(e) => return err_json(format!("Credential-Store-Lock fehlgeschlagen: {e}")),
            };
            let mut store = match hermes_auth::AuthStore::load(&path) {
                Ok(s) => s,
                Err(e) => return err_json(format!("Credential-Store nicht lesbar: {e}")),
            };

            let mut cred = hermes_auth::PooledCredential::new(&provider_key);
            cred.label = if label_arg.is_empty() { host.clone() } else { label_arg };
            cred.auth_type = "browser_login".to_string();
            cred.source = "manual".to_string();
            cred.access_token = password;
            if !username.is_empty() {
                cred.extra.insert("username".to_string(), Value::String(username.clone()));
            }
            if !url.is_empty() {
                cred.extra.insert("url".to_string(), Value::String(url.clone()));
            }
            cred.extra.insert("host".to_string(), Value::String(host.clone()));

            let bucket = store.credential_pool.entry(provider_key.clone()).or_default();
            let mut replaced = false;
            if !username.is_empty() {
                for existing in bucket.iter_mut() {
                    if existing.get("username").and_then(Value::as_str) == Some(username.as_str()) {
                        cred.id = existing
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or(&cred.id)
                            .to_string();
                        if let Ok(val) = serde_json::to_value(&cred) {
                            *existing = val;
                        }
                        replaced = true;
                        break;
                    }
                }
            }
            if !replaced && let Ok(val) = serde_json::to_value(&cred) {
                bucket.push(val);
            }
            if let Err(e) = store.save(&path) {
                return err_json(format!("Credential-Store konnte nicht gespeichert werden: {e}"));
            }
            json!({
                "success": true,
                "action": "save_login",
                "handle": cred.id,
                "label": cred.label,
                "provider": provider_key,
                "updated": replaced
            })
            .to_string()
        }

        "enter_code" => {
            let session_id = args
                .get("session")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_SESSION_ID);
            let code = args.get("code").and_then(Value::as_str).unwrap_or("").trim();
            if code.is_empty() {
                return err_json("Fehler: 'code' fehlt für action=enter_code.");
            }
            let session_arc = get_or_create_session(session_id);
            let mut session = session_arc.lock().await;
            if !session.is_launched() {
                return err_json(
                    "Kein Browser-Session aktiv. Rufe zuerst browser_exec auf, um eine Session zu starten.",
                );
            }
            let code_literal = serde_json::to_string(code).unwrap_or_else(|_| "\"\"".into());
            let script = format!(
                r#"(() => {{
                    const code = {code_literal};
                    function setVal(el, v) {{
                        try {{
                            const proto = window.HTMLInputElement.prototype;
                            const desc = Object.getOwnPropertyDescriptor(proto, 'value');
                            if (desc && typeof desc.set === 'function') {{ desc.set.call(el, v); }} else {{ el.value = v; }}
                        }} catch (e) {{ el.value = v; }}
                        el.dispatchEvent(new Event('input', {{bubbles: true}}));
                        el.dispatchEvent(new Event('change', {{bubbles: true}}));
                    }}
                    const otpEl = document.querySelector('input[autocomplete="one-time-code"]')
                        || Array.from(document.querySelectorAll('input')).find(el => /otp|code|token|2fa|totp|verify|pin/i.test(String(el.name || '') + ' ' + String(el.id || '') + ' ' + String(el.placeholder || '')));
                    if (otpEl && (!otpEl.maxLength || otpEl.maxLength <= 0 || otpEl.maxLength >= code.length)) {{
                        setVal(otpEl, code);
                        return JSON.stringify({{ filled_fields: 1 }});
                    }}
                    const boxes = Array.from(document.querySelectorAll('input[maxlength="1"]'));
                    if (boxes.length >= code.length && code.length > 1) {{
                        for (let i = 0; i < code.length; i++) setVal(boxes[i], code[i]);
                        return JSON.stringify({{ filled_fields: code.length }});
                    }}
                    return JSON.stringify({{ filled_fields: 0 }});
                }})()"#
            );
            let raw = match session.eval_js_value(&script).await {
                Ok(v) => v,
                Err(e) => return err_json(e),
            };
            let filled = serde_json::from_str::<Value>(raw.as_str().unwrap_or(""))
                .ok()
                .and_then(|v| v.get("filled_fields").and_then(Value::as_u64))
                .unwrap_or(0);
            if filled == 0 {
                return err_json("Kein passendes 2FA/OTP-Eingabefeld auf der Seite gefunden.");
            }
            json!({ "success": true, "action": "enter_code", "filled_fields": filled }).to_string()
        }

        "unlock" => {
            let path = hermes_auth::auth_store_path();
            if !path.exists() {
                let store = hermes_auth::AuthStore::empty();
                if let Err(e) = store.save(&path) {
                    return err_json(format!("Credential-Store konnte nicht initialisiert werden: {e}"));
                }
            }
            let creds = match load_all_credentials() {
                Ok(c) => c,
                Err(e) => return err_json(format!("Credential-Store nicht lesbar: {e}")),
            };
            json!({
                "success": true,
                "action": "unlock",
                "unlocked": true,
                "credential_count": creds.len()
            })
            .to_string()
        }

        "status" => {
            let path = hermes_auth::auth_store_path();
            let exists = path.exists();
            let count = if exists {
                match load_all_credentials() {
                    Ok(c) => c.len(),
                    Err(e) => return err_json(format!("Credential-Store nicht lesbar: {e}")),
                }
            } else {
                0
            };
            json!({
                "success": true,
                "action": "status",
                "exists": exists,
                "unlocked": true,
                "credential_count": count,
                "store_path": path.display().to_string()
            })
            .to_string()
        }

        "inspect" => {
            let handle = args.get("handle").and_then(Value::as_str).unwrap_or("").trim();
            let host = args.get("host").and_then(Value::as_str).unwrap_or("").trim();
            if handle.is_empty() && host.is_empty() {
                return err_json("Fehler: 'handle' oder 'host' angeben für action=inspect.");
            }
            let creds = match load_all_credentials() {
                Ok(c) => c,
                Err(e) => return err_json(format!("Credential-Store nicht lesbar: {e}")),
            };
            let selected = if !handle.is_empty() {
                creds.into_iter().find(|(_, c)| c.id == handle)
            } else {
                creds
                    .into_iter()
                    .find(|(p, c)| vault_cred_matches_query_host(p, c, host))
            };
            let Some((provider, cred)) = selected else {
                return err_json(format!(
                    "Kein Credential gefunden (handle={handle}, host={host}). Rufe browser_vault action=list auf."
                ));
            };
            json!({
                "success": true,
                "action": "inspect",
                "handle": cred.id,
                "label": cred.label,
                "provider": provider,
                "username": credential_username(&cred),
                "url": cred.extra.get("url").and_then(Value::as_str),
                "host": cred.extra.get("host").and_then(Value::as_str),
                "auth_type": cred.auth_type,
                "has_password": !cred.access_token.is_empty()
            })
            .to_string()
        }

        "delete" => {
            let handle = args.get("handle").and_then(Value::as_str).unwrap_or("").trim();
            let host = args.get("host").and_then(Value::as_str).unwrap_or("").trim();
            let username_filter = args
                .get("username")
                .or_else(|| args.get("email"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if handle.is_empty() && host.is_empty() {
                return err_json("Fehler: 'handle' oder 'host' angeben für action=delete.");
            }
            let path = hermes_auth::auth_store_path();
            if !path.exists() {
                return err_json("Credential-Store existiert noch nicht (keine Einträge zum Löschen).");
            }
            let _lock = match hermes_auth::StoreLock::acquire(&path) {
                Ok(l) => l,
                Err(e) => return err_json(format!("Credential-Store-Lock fehlgeschlagen: {e}")),
            };
            let mut store = match hermes_auth::AuthStore::load(&path) {
                Ok(s) => s,
                Err(e) => return err_json(format!("Credential-Store nicht lesbar: {e}")),
            };
            let mut removed = 0usize;
            for (provider, rows) in store.credential_pool.iter_mut() {
                let before = rows.len();
                rows.retain(|row| {
                    let id_match = !handle.is_empty()
                        && row.get("id").and_then(Value::as_str) == Some(handle);
                    if !handle.is_empty() {
                        return !id_match;
                    }
                    let row_host = row.get("host").and_then(Value::as_str);
                    let row_url = row.get("url").and_then(Value::as_str);
                    let row_label = row.get("label").and_then(Value::as_str).unwrap_or("");
                    let host_match =
                        vault_entry_matches_query_host(provider, row_host, row_url, row_label, host);
                    if !host_match {
                        return true;
                    }
                    if let Some(u) = username_filter {
                        let row_user = row
                            .get("username")
                            .or_else(|| row.get("email"))
                            .or_else(|| row.get("login"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        return !row_user.eq_ignore_ascii_case(u);
                    }
                    false
                });
                removed += before.saturating_sub(rows.len());
            }
            store.credential_pool.retain(|_, rows| !rows.is_empty());
            if removed == 0 {
                return err_json(format!(
                    "Kein passendes Credential zum Löschen gefunden (handle={handle}, host={host})."
                ));
            }
            if let Err(e) = store.save(&path) {
                return err_json(format!("Credential-Store konnte nicht gespeichert werden: {e}"));
            }
            json!({
                "success": true,
                "action": "delete",
                "removed": removed
            })
            .to_string()
        }

        other => err_json(format!(
            "Unbekannte action: {other} (erlaubt: list, fill, save_login, enter_code, unlock, status, inspect, delete)"
        )),
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_session::{chrome_available, resolve_chrome_path};

    /// Percent-encodes an HTML document into a `data:text/html` URL (no external deps).
    fn data_url(html: &str) -> String {
        let mut out = String::from("data:text/html,");
        for b in html.bytes() {
            match b {
                b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'.'
                | b'!'
                | b'*'
                | b'\''
                | b'('
                | b')' => out.push(b as char),
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }

    fn parse(out: &str) -> Value {
        serde_json::from_str(out).unwrap_or_else(|e| panic!("tool result is not JSON ({e}): {out}"))
    }

    /// True when a real Chrome can be launched on this host (E2E gate).
    fn chrome_present() -> bool {
        let p = resolve_chrome_path();
        if p == std::path::Path::new("chrome") {
            return false; // bare PATH lookup — not asserted in tests
        }
        p.exists() && chrome_available()
    }

    /// RAII guard for process-global env vars; holds crate-wide [`crate::tts::VOICE_ENV_LOCK`]
    /// so parallel `browser`, `audio`, and `tts` tests never race on `RUSTY_HERMES_HOME`.
    struct EnvGuard {
        key: &'static str,
        old: Option<String>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }
    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            // Recover from poisoning (a panicking holder must not wedge the rest of the suite).
            let lock = crate::tts::VOICE_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let old = std::env::var(key).ok();
            // SAFETY: guarded by VOICE_ENV_LOCK — no other thread mutates this key concurrently.
            unsafe { std::env::set_var(key, value) };
            Self {
                key,
                old,
                _lock: lock,
            }
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: same as above — restore/remove on the owning thread at test end.
            match &self.old {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    // ── Unit tests (no Chrome required) ────────────────────────────────────────────

    #[test]
    fn browser_schemas_have_valid_shape() {
        for schema in [
            browser_exec_schema(),
            browser_cdp_schema(),
            browser_dialog_schema(),
            browser_vault_schema(),
        ] {
            assert!(schema["name"].as_str().is_some_and(|n| !n.is_empty()));
            assert!(!schema["description"].as_str().unwrap_or("").is_empty());
            assert_eq!(schema["parameters"]["type"], "object");
            let props = schema["parameters"]["properties"]
                .as_object()
                .expect("parameters.properties must be an object");
            assert!(!props.is_empty(), "{}: empty properties", schema["name"]);
        }
    }

    #[tokio::test]
    async fn browser_exec_unknown_action_errors_without_launching() {
        let out = run_browser_exec(&json!({ "action": "teleport" })).await;
        let v = parse(&out);
        assert_eq!(v["success"], false);
        assert!(
            v["error"]
                .as_str()
                .unwrap_or("")
                .contains("Unbekannte action"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn browser_dialog_without_session_errors_in_german() {
        let out =
            run_browser_dialog(&json!({ "action": "accept", "session": "no-such-session-xyz" }))
                .await;
        let v = parse(&out);
        assert_eq!(v["success"], false, "must never fake success: {out}");
        assert!(
            v["error"]
                .as_str()
                .unwrap_or("")
                .contains("Kein Browser-Session aktiv"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn browser_cdp_without_session_errors() {
        let out = run_browser_cdp(
            &json!({ "method": "Target.getTargets", "session": "no-such-session-xyz" }),
        )
        .await;
        let v = parse(&out);
        assert_eq!(v["success"], false, "{out}");
        assert!(
            v["error"]
                .as_str()
                .unwrap_or("")
                .contains("Kein Browser-Session aktiv"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn browser_vault_list_empty_store() {
        let tmp = std::env::temp_dir().join(format!("hermes-vault-empty-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let _guard = EnvGuard::set("RUSTY_HERMES_HOME", tmp.to_str().unwrap());

        let out = run_browser_vault(&json!({ "action": "list" })).await;
        let v = parse(&out);
        assert_eq!(v["success"], true, "{out}");
        assert_eq!(v["count"], 0);
        assert!(v["credentials"].as_array().unwrap().is_empty());

        std::fs::remove_dir_all(&tmp).ok();
    }

    #[tokio::test]
    async fn browser_vault_save_login_unlock_and_enter_code() {
        let tmp = std::env::temp_dir().join(format!("hermes-vault-rw-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let _guard = EnvGuard::set("RUSTY_HERMES_HOME", tmp.to_str().unwrap());

        let unlock_out = run_browser_vault(&json!({ "action": "unlock" })).await;
        let uv = parse(&unlock_out);
        assert_eq!(uv["success"], true, "{unlock_out}");
        assert_eq!(uv["unlocked"], true);

        let save_out = run_browser_vault(&json!({
            "action": "save_login",
            "host": "example.org",
            "username": "alice@example.org",
            "password": "super-secret-value"
        }))
        .await;
        let sv = parse(&save_out);
        assert_eq!(sv["success"], true, "{save_out}");
        assert!(!save_out.contains("super-secret-value"), "secret must never leak");

        let list_out = run_browser_vault(&json!({ "action": "list" })).await;
        let lv = parse(&list_out);
        assert_eq!(lv["count"], 1, "{list_out}");

        // enter_code without an active session returns clean German error.
        let code_out = run_browser_vault(&json!({
            "action": "enter_code",
            "code": "123456",
            "session": "no-such-session-xyz"
        }))
        .await;
        let cv = parse(&code_out);
        assert_eq!(cv["success"], false, "{code_out}");

        std::fs::remove_dir_all(&tmp).ok();
    }

    #[tokio::test]
    async fn browser_vault_status_inspect_and_delete() {
        let tmp = std::env::temp_dir().join(format!("hermes-vault-sid-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let _guard = EnvGuard::set("RUSTY_HERMES_HOME", tmp.to_str().unwrap());

        let st0 = parse(&run_browser_vault(&json!({ "action": "status" })).await);
        assert_eq!(st0["success"], true);
        assert_eq!(st0["credential_count"], 0);

        let save = parse(
            &run_browser_vault(&json!({
                "action": "save_login",
                "host": "git.example.com",
                "username": "dev@example.com",
                "password": "my-ultra-secret-password"
            }))
            .await,
        );
        assert_eq!(save["success"], true);

        let inspect_raw = run_browser_vault(&json!({
            "action": "inspect",
            "host": "git.example.com"
        }))
        .await;
        assert!(!inspect_raw.contains("my-ultra-secret-password"), "secret must never appear in inspect output");
        let iv = parse(&inspect_raw);
        assert_eq!(iv["success"], true);
        assert_eq!(iv["username"], "dev@example.com");
        assert_eq!(iv["has_password"], true);

        let del = parse(
            &run_browser_vault(&json!({
                "action": "delete",
                "host": "git.example.com"
            }))
            .await,
        );
        assert_eq!(del["success"], true);
        assert_eq!(del["removed"], 1);

        let lv = parse(&run_browser_vault(&json!({ "action": "list" })).await);
        assert_eq!(lv["count"], 0);

        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn vault_credential_host_check_blocks_cross_origin_and_empty_pages() {
        let mut cred = hermes_auth::PooledCredential::new("example.com");
        cred.label = "Login".to_string();
        cred.extra
            .insert("host".to_string(), json!("login.example.com"));
        cred.extra
            .insert("url".to_string(), json!("https://example.com/signin"));

        // Same host & valid subdomain match
        assert!(vault_credential_matches_page_host(&cred, "example.com"));
        assert!(vault_credential_matches_page_host(&cred, "login.example.com"));
        assert!(vault_credential_matches_page_host(&cred, "app.login.example.com"));

        // Evil lookalike domain, unrelated domain, and empty (data:/about:blank) host are blocked
        assert!(!vault_credential_matches_page_host(&cred, "evil-example.com"));
        assert!(!vault_credential_matches_page_host(&cred, "example.com.attacker.tld"));
        assert!(!vault_credential_matches_page_host(&cred, "attacker.test"));
        assert!(!vault_credential_matches_page_host(&cred, ""));
        assert!(!vault_credential_matches_page_host(&cred, "   "));
    }

    // ── REAL E2E against headless Chrome (skip gracefully when chrome.exe is absent) ─

    #[tokio::test]
    async fn e2e_navigate_evaluate_fill_screenshot_close() {
        if !chrome_present() {
            eprintln!("SKIP: chrome.exe not found — browser E2E tests skipped");
            return;
        }
        let session = "e2e-main";
        forget_session(session);

        // 1) navigate (lazy launch of headless Chrome).
        let html = r#"<html><head><title>WP-1.3b E2E</title></head><body><input id="name" type="text"></body></html>"#;
        let out = run_browser_exec(
            &json!({ "action": "navigate", "url": data_url(html), "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");

        // 2) wait_for_load.
        let out = run_browser_exec(
            &json!({ "action": "wait_for_load", "timeout_s": 30, "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");

        // 3) page_info: title matches.
        let v =
            parse(&run_browser_exec(&json!({ "action": "page_info", "session": session })).await);
        assert_eq!(v["title"].as_str(), Some("WP-1.3b E2E"), "{v}");

        // 4) js eval: document.title matches.
        let v = parse(
            &run_browser_exec(
                &json!({ "action": "js", "expression": "document.title", "session": session }),
            )
            .await,
        );
        assert_eq!(v["result"].as_str(), Some("WP-1.3b E2E"), "{v}");

        // 5) fill_input via the tool's fill path, then verify the value in-page.
        let out = run_browser_exec(&json!({ "action": "fill_input", "selector": "#name", "text": "Hermes Rust", "session": session })).await;
        assert_eq!(parse(&out)["success"], true, "{out}");
        let v = parse(
            &run_browser_exec(&json!({ "action": "js", "expression": "document.querySelector('#name').value", "session": session })).await,
        );
        assert_eq!(v["result"].as_str(), Some("Hermes Rust"), "{v}");

        // 6) click_at_xy (harmless viewport corner).
        let out = run_browser_exec(
            &json!({ "action": "click_at_xy", "x": 5, "y": 5, "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");

        // 7) capture_screenshot: PNG magic + saved path under a temp dir.
        let v = parse(
            &run_browser_exec(&json!({ "action": "capture_screenshot", "session": session })).await,
        );
        assert_eq!(v["success"], true, "{v}");
        assert!(
            v["bytes"].as_u64().unwrap_or(0) > 100,
            "screenshot too small: {v}"
        );
        let path = v["path"].as_str().expect("screenshot path");
        let on_disk = std::fs::read(path).expect("screenshot file must exist on disk");
        assert_eq!(
            &on_disk[0..4],
            &[0x89, b'P', b'N', b'G'],
            "PNG magic bytes expected"
        );

        // 8) close kills the process: port closes and user-data-dir is removed.
        let snap = session_snapshot(session)
            .await
            .expect("session registered before close");
        assert!(snap.launched);
        let (port, dir) = (
            snap.debug_port.expect("debug port"),
            snap.user_data_dir.expect("user-data-dir"),
        );
        let out = run_browser_exec(&json!({ "action": "close", "session": session })).await;
        assert_eq!(parse(&out)["success"], true, "{out}");

        // The DevTools TCP endpoint must stop accepting connections (process tree gone).
        let devtools_addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let open = std::net::TcpStream::connect_timeout(
                &devtools_addr,
                std::time::Duration::from_millis(300),
            )
            .is_ok();
            if !open || std::time::Instant::now() > deadline {
                assert!(
                    !open,
                    "DevTools port {port} still open after close — chrome.exe not killed"
                );
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        // Give the OS a moment to release files, then the temp dir must be gone.
        for _ in 0..40 {
            if !dir.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        assert!(
            !dir.exists(),
            "user-data-dir must be removed after close: {}",
            dir.display()
        );
    }

    #[tokio::test]
    async fn e2e_dialog_accept_then_dismiss() {
        if !chrome_present() {
            eprintln!("SKIP: chrome.exe not found — browser E2E tests skipped");
            return;
        }
        let session = "e2e-dialog";
        forget_session(session);

        // Run 1: alert on load → event arrives → accept works.
        let html = "<html><body><script>alert('hallo e2e')</script></body></html>";
        let out = run_browser_exec(
            &json!({ "action": "navigate", "url": data_url(html), "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");

        let out = run_browser_dialog(&json!({ "action": "accept", "session": session })).await;
        let v = parse(&out);
        assert_eq!(v["success"], true, "{v}");
        assert_eq!(v["dialog"]["message"].as_str(), Some("hallo e2e"), "{v}");
        assert_eq!(v["dialog"]["type"].as_str(), Some("alert"), "{v}");

        // Accepting unblocks the page: load now completes.
        let out = run_browser_exec(
            &json!({ "action": "wait_for_load", "timeout_s": 30, "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");

        // Run 2: second alert → dismiss works.
        let out = run_browser_exec(
            &json!({ "action": "navigate", "url": data_url(html), "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");
        let out = run_browser_dialog(&json!({ "action": "dismiss", "session": session })).await;
        let v = parse(&out);
        assert_eq!(v["success"], true, "{v}");
        assert_eq!(v["dialog"]["message"].as_str(), Some("hallo e2e"), "{v}");

        // No pending dialog → clear German error, never fake success.
        let out = run_browser_dialog(&json!({ "action": "accept", "session": session })).await;
        let v = parse(&out);
        assert_eq!(v["success"], false, "must not fake success: {v}");
        assert!(
            v["error"]
                .as_str()
                .unwrap_or("")
                .contains("Kein offenes JavaScript-Dialog"),
            "{v}"
        );

        let _ = run_browser_exec(&json!({ "action": "close", "session": session })).await;
    }

    #[tokio::test]
    async fn e2e_vault_fill_sets_fields_without_leaking_secrets() {
        if !chrome_present() {
            eprintln!("SKIP: chrome.exe not found — browser E2E tests skipped");
            return;
        }
        const SECRET: &str = "TESTPROBE_secret_pw_9f8e7d6c5b4a";
        const USERNAME: &str = "TESTPROBE_user";

        // Isolate the credential store in a temp home (process-global env, RAII restore).
        let tmp_home =
            std::env::temp_dir().join(format!("hermes-vault-e2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_home).unwrap();
        let _guard = EnvGuard::set("RUSTY_HERMES_HOME", tmp_home.to_str().unwrap());

        // Seed a TESTPROBE_-prefixed credential.
        let store_path = hermes_auth::auth_store_path();
        assert!(
            store_path.starts_with(&tmp_home),
            "env override must take effect: {}",
            store_path.display()
        );
        let mut cred = hermes_auth::PooledCredential::new("testprobe.example");
        cred.label = "TESTPROBE_login".to_string();
        cred.access_token = SECRET.to_string();
        cred.extra.insert("username".to_string(), json!(USERNAME));
        let cred_id = cred.id.clone();
        hermes_auth::pool::write_credential_pool_at(
            &store_path,
            "testprobe.example",
            vec![cred],
            &[],
        )
        .expect("seed credential");

        // list: handle visible, secrets NOT.
        let out = run_browser_vault(&json!({ "action": "list" })).await;
        let v = parse(&out);
        assert_eq!(v["success"], true, "{v}");
        assert!(v["count"].as_u64().unwrap_or(0) >= 1, "{v}");
        let handles: Vec<&Value> = v["credentials"].as_array().unwrap().iter().collect();
        assert!(
            handles
                .iter()
                .any(|h| h["handle"] == cred_id && h["label"] == "TESTPROBE_login"),
            "{v}"
        );
        assert!(
            !out.contains(SECRET),
            "list must not leak the password: {out}"
        );
        assert!(
            !out.contains(USERNAME),
            "list must not leak the username: {out}"
        );

        // fill against a real Chrome page hosted on 127.0.0.1 so same-origin vs cross-origin
        // autofill checks are genuinely exercised.
        let html = "<html><body><form><input name=\"username\" type=\"text\"><input name=\"password\" type=\"password\"></form></body></html>";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for _ in 0..4 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        html.len(),
                        html
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let session = "e2e-vault";
        forget_session(session);
        let out = run_browser_exec(
            &json!({ "action": "navigate", "url": format!("http://127.0.0.1:{port}/login"), "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");
        let out = run_browser_exec(
            &json!({ "action": "wait_for_load", "timeout_s": 30, "session": session }),
        )
        .await;
        assert_eq!(parse(&out)["success"], true, "{out}");

        // Cross-origin fill (`testprobe.example` credential on `127.0.0.1` page) MUST be rejected.
        let blocked = parse(
            &run_browser_vault(
                &json!({ "action": "fill", "host": "testprobe.example", "session": session }),
            )
            .await,
        );
        assert_eq!(blocked["success"], false, "cross-origin fill must be blocked: {blocked}");

        // Same-origin credential (`127.0.0.1`) succeeds without leaking secrets.
        let mut local_cred = hermes_auth::PooledCredential::new("127.0.0.1");
        local_cred.label = "LOCAL_login".to_string();
        local_cred.access_token = SECRET.to_string();
        local_cred.extra.insert("username".to_string(), json!(USERNAME));
        let local_cred_id = local_cred.id.clone();
        hermes_auth::pool::write_credential_pool_at(
            &store_path,
            "127.0.0.1",
            vec![local_cred],
            &[],
        )
        .expect("seed local credential");

        let out = run_browser_vault(
            &json!({ "action": "fill", "host": "127.0.0.1", "session": session }),
        )
        .await;
        let v = parse(&out);
        assert_eq!(v["success"], true, "{v}");
        assert!(v["filled_fields"].as_u64().unwrap_or(0) >= 1, "{v}");
        assert!(
            !out.contains(SECRET),
            "fill result must not leak the password: {out}"
        );
        assert!(
            !out.contains(USERNAME),
            "fill result must not leak the username: {out}"
        );

        // Verify the field values were actually set in the page.
        let v = parse(
            &run_browser_exec(&json!({
                "action": "js",
                "expression": "JSON.stringify({u: document.querySelector('input[name=username]').value, p: document.querySelector('input[type=password]').value})",
                "session": session
            })).await,
        );
        let fields: Value =
            serde_json::from_str(v["result"].as_str().expect("fields JSON")).unwrap();
        assert_eq!(fields["u"].as_str(), Some(USERNAME), "{v}");
        assert_eq!(fields["p"].as_str(), Some(SECRET), "{v}");

        // Cleanup: remove the seeded credentials, close the session, drop the temp home.
        hermes_auth::pool::write_credential_pool_at(
            &store_path,
            "testprobe.example",
            vec![],
            &[cred_id],
        )
        .expect("cleanup credential");
        hermes_auth::pool::write_credential_pool_at(
            &store_path,
            "127.0.0.1",
            vec![],
            &[local_cred_id],
        )
        .expect("cleanup local credential");
        srv.abort();
        let _ = run_browser_exec(&json!({ "action": "close", "session": session })).await;
        std::fs::remove_dir_all(&tmp_home).ok();
    }

    #[tokio::test]
    async fn browser_exec_with_configs_launches_cloud_browserbase_cdp_and_releases_on_close() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) Mock CDP WebSocket server
        let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_listener.local_addr().unwrap().port();
        let cdp_methods = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let cdp_srv = std::sync::Arc::clone(&cdp_methods);
        tokio::spawn(async move {
            while let Ok((stream, _)) = ws_listener.accept().await {
                let log = std::sync::Arc::clone(&cdp_srv);
                tokio::spawn(async move {
                    if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                        let (mut tx, mut rx) = ws.split();
                        while let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(txt))) = rx.next().await {
                            if let Ok(req) = serde_json::from_str::<Value>(txt.as_ref()) {
                                let id = req["id"].as_u64().unwrap_or(1);
                                let method = req["method"].as_str().unwrap_or("").to_string();
                                log.lock().await.push(method.clone());
                                let result = if method == "Runtime.evaluate" {
                                    json!({ "result": { "type": "string", "value": "cloud-js-ok" } })
                                } else if method == "Page.navigate" {
                                    json!({ "frameId": "f1" })
                                } else {
                                    json!({})
                                };
                                let reply = json!({ "id": id, "result": result }).to_string();
                                let _ = tx.send(tokio_tungstenite::tungstenite::Message::text(reply)).await;
                            }
                        }
                    }
                });
            }
        });

        // 2) Mock Browserbase REST API (create session -> returns ws://127.0.0.1:{ws_port}; close -> logs release)
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_reqs = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let http_srv = std::sync::Arc::clone(&http_reqs);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = http_listener.accept().await {
                let log = std::sync::Arc::clone(&http_srv);
                let ws_url = format!("ws://127.0.0.1:{ws_port}/devtools/browser/bb1");
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break raw.len(); }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
                    };
                    let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                    let cl = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    }).unwrap_or(0);
                    while raw.len() < hdr_end + cl {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break; }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    log.lock().await.push(head.lines().next().unwrap_or("").to_string());
                    let body = json!({ "id": "bb_e2e_1", "connectUrl": ws_url }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let mut cfgs = std::collections::HashMap::new();
        cfgs.insert("browser.backend".into(), "browserbase".into());
        cfgs.insert("browser.allow_private_endpoints".into(), "true".into());
        cfgs.insert("BROWSERBASE_API_KEY".into(), "bb-e2e-key".into());
        cfgs.insert("browser.browserbase_api_url".into(), format!("http://127.0.0.1:{http_port}"));

        let sid = format!("cloud-e2e-{}", uuid::Uuid::new_v4().simple());
        forget_session(&sid);

        let nav = parse(&run_browser_exec_with_configs(
            &json!({"action":"navigate","url":"https://example.org","session":sid}),
            &cfgs,
        ).await);
        assert_eq!(nav["success"], true, "{nav}");

        let js = parse(&run_browser_exec_with_configs(
            &json!({"action":"js","expression":"'ok'","session":sid}),
            &cfgs,
        ).await);
        assert_eq!(js["success"], true, "{js}");
        assert_eq!(js["result"], "cloud-js-ok");

        let closed = parse(&run_browser_exec_with_configs(
            &json!({"action":"close","session":sid}),
            &cfgs,
        ).await);
        assert_eq!(closed["success"], true, "{closed}");

        let methods = cdp_methods.lock().await;
        assert!(methods.contains(&"Page.navigate".to_string()));
        assert!(methods.contains(&"Runtime.evaluate".to_string()));

        let reqs = http_reqs.lock().await;
        assert!(reqs.iter().any(|r| r.contains("POST /v1/sessions ")));
        assert!(reqs.iter().any(|r| r.contains("POST /v1/sessions/bb_e2e_1 ")));
    }

    #[tokio::test]
    async fn browser_vault_delete_by_host_ignores_substring_lookalikes() {
        let tmp = std::env::temp_dir().join(format!("hermes-vault-del-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let _guard = EnvGuard::set("RUSTY_HERMES_HOME", tmp.to_str().unwrap());

        let u = parse(&run_browser_vault(&json!({ "action": "unlock" })).await);
        assert_eq!(u["success"], true, "{u}");

        let s1 = parse(
            &run_browser_vault(&json!({
                "action": "save_login",
                "host": "example.com",
                "username": "alice@example.com",
                "password": "p1"
            }))
            .await,
        );
        assert_eq!(s1["success"], true, "{s1}");

        let s2 = parse(
            &run_browser_vault(&json!({
                "action": "save_login",
                "host": "evil-example.com",
                "username": "bob@evil-example.com",
                "password": "p2"
            }))
            .await,
        );
        assert_eq!(s2["success"], true, "{s2}");

        let del = parse(&run_browser_vault(&json!({ "action": "delete", "host": "example.com" })).await);
        assert_eq!(del["success"], true, "{del}");

        let list = parse(&run_browser_vault(&json!({ "action": "list" })).await);
        let creds = list["credentials"].as_array().unwrap();
        assert_eq!(creds.len(), 1, "expected only evil-example.com to remain: {list}");
        let handle = creds[0]["handle"].as_str().unwrap();
        let insp = parse(&run_browser_vault(&json!({ "action": "inspect", "handle": handle })).await);
        assert_eq!(insp["host"], "evil-example.com", "{insp}");

        // inspect and fill with host="example.com" must ALSO reject evil-example.com (shared exact matcher)
        let insp_miss = parse(&run_browser_vault(&json!({ "action": "inspect", "host": "example.com" })).await);
        assert_eq!(insp_miss["success"], false, "evil-example.com must not match inspect host=example.com: {insp_miss}");
        let fill_miss = parse(&run_browser_vault(&json!({ "action": "fill", "host": "example.com" })).await);
        assert_eq!(fill_miss["success"], false, "evil-example.com must not match fill host=example.com: {fill_miss}");

        // Exact match with trailing dot or uppercase works
        let insp_exact = parse(&run_browser_vault(&json!({ "action": "inspect", "host": "EVIL-EXAMPLE.COM." })).await);
        assert_eq!(insp_exact["success"], true, "{insp_exact}");

        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn v059_browser_session_registry_enforces_cap_and_idle_ttl() {
        let mut sessions: HashMap<String, SessionEntry> = HashMap::new();
        let t0 = std::time::Instant::now();

        // Populate up to MAX_BROWSER_SESSIONS with monotonically increasing timestamps.
        for i in 0..MAX_BROWSER_SESSIONS {
            let now = t0 + Duration::from_secs(i as u64);
            let (_, evicted) = get_or_create_session_in(
                &mut sessions,
                &format!("s{i}"),
                now,
                MAX_BROWSER_SESSIONS,
                BROWSER_SESSION_IDLE_TTL,
            );
            assert!(evicted.is_empty());
        }
        assert_eq!(sessions.len(), MAX_BROWSER_SESSIONS);

        // Touch s0 so s1 becomes the LRU session.
        let t_touch = t0 + Duration::from_secs(100);
        let (_, evicted) = get_or_create_session_in(
            &mut sessions,
            "s0",
            t_touch,
            MAX_BROWSER_SESSIONS,
            BROWSER_SESSION_IDLE_TTL,
        );
        assert!(evicted.is_empty());

        // Inserting one more session enforces MAX_BROWSER_SESSIONS and evicts LRU (s1).
        let (_, evicted) = get_or_create_session_in(
            &mut sessions,
            "s_new",
            t_touch + Duration::from_secs(1),
            MAX_BROWSER_SESSIONS,
            BROWSER_SESSION_IDLE_TTL,
        );
        assert_eq!(sessions.len(), MAX_BROWSER_SESSIONS);
        assert_eq!(evicted.len(), 1);
        assert!(sessions.contains_key("s0"));
        assert!(sessions.contains_key("s_new"));
        assert!(!sessions.contains_key("s1"));

        // Advancing past BROWSER_SESSION_IDLE_TTL evicts all stale idle sessions.
        let t_expired = t_touch + BROWSER_SESSION_IDLE_TTL + Duration::from_secs(5);
        let (_, expired_evicted) = get_or_create_session_in(
            &mut sessions,
            "s_fresh",
            t_expired,
            MAX_BROWSER_SESSIONS,
            BROWSER_SESSION_IDLE_TTL,
        );
        assert_eq!(expired_evicted.len(), MAX_BROWSER_SESSIONS);
        assert_eq!(sessions.len(), 1);
        assert!(sessions.contains_key("s_fresh"));
    }
}
