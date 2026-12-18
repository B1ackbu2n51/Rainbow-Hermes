//! WP-1.3a: Desktop GUI tools — the upstream `desktop_ui` toolset (GUI sessions only).
//!
//! Ports of `tools/desktop_ui.py`, `preview_tool.py` (+ `open_preview_tool.py` /
//! `close_preview_tool.py` / `read_preview_tool.py`), `drive_preview_tool.py`,
//! `read_terminal_tool.py`, `set_theme_tool.py`, `annotate_preview_tool.py`,
//! `read_window_tool.py`, `focus_pane_tool.py`, `tip_tool.py`, `tour_tool.py` and
//! `close_terminal_tool.py`. Tool names, schemas, validation order and error strings are
//! upstream-verbatim.
//!
//! Fork seams (the desktop renderer / gateway bridge does not exist in the fork yet):
//! - [`set_desktop_emitter`] — upstream `desktop_ui.set_emitter`: window-level event sink
//!   `(sid, event, payload)` for `preview.open`/`preview.close`/`pane.reveal`/`tip.show`.
//! - [`set_desktop_ui_bridge`] — the gateway blocking-prompt bridge callbacks
//!   (`preview.act`, `terminal.read`, `preview.read`, `window.read`, theme apply, tour).
//! - [`crate::PROCESS_REGISTRY::request_close_terminal`] + its `on_close` sink.
//! - [`set_desktop_display_settings`] — upstream `desktop_ui.user_enabled` config source
//!   (`display.<setting>`), used by the tips/tours check_fns.
//!
//! With no emitter/bridge installed every tool reports its upstream "only available in the
//! Hermes desktop app" error — never a fake success.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

// ── Upstream `tools/desktop_ui.py` bridge ────────────────────────────────────────────────

/// Upstream `_emit`: `(sid, event, payload)` sink installed by the desktop gateway.
pub type DesktopEmitter = Arc<dyn Fn(&str, &str, &Value) + Send + Sync>;

static EMITTER: Mutex<Option<DesktopEmitter>> = Mutex::new(None);

/// Upstream `desktop_ui.set_emitter` — install (or clear with `None`) the renderer-event sink.
pub fn set_desktop_emitter(emitter: Option<DesktopEmitter>) {
    *EMITTER.lock().unwrap_or_else(|e| e.into_inner()) = emitter;
}

/// Upstream `desktop_ui.available()` — true when running under the desktop app (an emitter is wired).
pub fn desktop_ui_available() -> bool {
    EMITTER.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Session env lookup (upstream `gateway.session_context.get_session_env` → process environment).
fn session_env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

/// Upstream `_SESSION_SCOPED_EVENTS`: routed by `HERMES_SESSION_ID`, not the window identity.
const SESSION_SCOPED_EVENTS: [&str; 1] = ["message.reaction"];

/// Upstream `desktop_ui.emit` — route `event` to the window owning the current turn.
/// `Ok(false)` when no emitter is installed; `Err` when the sink raised (upstream Exception).
pub fn emit(event: &str, payload: &Value) -> Result<bool, String> {
    emit_for_session(None, event, payload)
}

/// v0.5.13 (Audit H1): Wie [`emit`], überträgt jedoch optional eine explizite `session_id`
/// direkt aus dem Tool-Dispatch (statt auf eine nicht gesetzte Prozess-Umgebungsvariable
/// `HERMES_UI_SESSION_ID` zu vertrauen).
pub fn emit_for_session(
    explicit_session_id: Option<&str>,
    event: &str,
    payload: &Value,
) -> Result<bool, String> {
    let Some(emitter) = EMITTER.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
        return Ok(false);
    };
    let sid = explicit_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if SESSION_SCOPED_EVENTS.contains(&event) {
                let s = session_env("HERMES_SESSION_ID");
                if s.is_empty() {
                    session_env("HERMES_UI_SESSION_ID")
                } else {
                    s
                }
            } else {
                session_env("HERMES_UI_SESSION_ID")
            }
        });
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        emitter(&sid, event, payload)
    }))
    .map_err(|p| {
        p.downcast_ref::<String>()
            .cloned()
            .unwrap_or_else(|| "emitter panicked".to_string())
    })
    .map(|_| true)
}

/// Upstream `registry.tool_error`: `{"error": <bounded message>, **extra}` — the error body is
/// bounded so a raw exception can't bloat history across retries. No `success` key upstream.
const MAX_TOOL_ERROR_CHARS: usize = 2048;
const TOOL_ERROR_TRUNCATION_MARKER: &str = "… [truncated]";

fn bound_error_text(text: &str) -> String {
    if text.chars().count() <= MAX_TOOL_ERROR_CHARS {
        return text.to_string();
    }
    let mut out: String = text.chars().take(MAX_TOOL_ERROR_CHARS).collect();
    out.push_str(TOOL_ERROR_TRUNCATION_MARKER);
    out
}

/// Upstream `registry.tool_error(message, **extra)` with upstream key order (error first).
pub fn tool_error(message: &str, extra: Option<Value>) -> String {
    let mut out = format!("{{\"error\":{}", json!(bound_error_text(message)));
    if let Some(e) = extra.as_ref().and_then(|v| v.as_object()) {
        for (k, v) in e {
            out.push_str(&format!(",{}:{}", json!(k), v));
        }
    }
    out.push('}');
    out
}

/// Upstream `desktop_ui.emit_or_error`: emit; on sink failure `tool_error(fail_prefix + exc)`,
/// with no emitter the `desktop_only` error, else `result` as JSON.
pub fn emit_or_error(
    event: &str,
    payload: Value,
    fail_prefix: &str,
    desktop_only: &str,
    result: Value,
) -> String {
    emit_or_error_for_session(None, event, payload, fail_prefix, desktop_only, result)
}

pub fn emit_or_error_for_session(
    explicit_session_id: Option<&str>,
    event: &str,
    payload: Value,
    fail_prefix: &str,
    desktop_only: &str,
    result: Value,
) -> String {
    match emit_for_session(explicit_session_id, event, &payload) {
        Err(e) => tool_error(&format!("{fail_prefix}{e}"), None),
        Ok(true) => result.to_string(),
        Ok(false) => tool_error(desktop_only, None),
    }
}

/// Upstream `desktop_ui.passthrough_json`: desktop answers with a JSON object; pass it through,
/// else wrap the raw text.
pub fn passthrough_json(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) => v.to_string(),
        Err(_) => json!({ "text": raw }).to_string(),
    }
}

// ── Upstream `desktop_ui.user_enabled` (check_fn config source) ──────────────────────────

/// The renderer mirrors the Appearance switches onto the connected gateway's config; the fork
/// seam is a process-global value shaped like that config (`{"display": {...}}`).
static DISPLAY_SETTINGS: Mutex<Option<Value>> = Mutex::new(None);

pub fn set_desktop_display_settings(config: Option<Value>) {
    *DISPLAY_SETTINGS
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = config;
}

/// Upstream `desktop_ui.user_enabled(setting, default)` — read `display.<setting>`; unreadable
/// config or missing key → `default` so a shipped-on feature does not vanish on a read error.
pub fn user_enabled(setting: &str, default: bool) -> bool {
    let Some(display) = DISPLAY_SETTINGS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .and_then(|v| v.get("display").cloned())
        .and_then(|d| d.as_object().cloned())
    else {
        return default;
    };
    match display.get(setting) {
        Some(Value::Bool(b)) => *b,
        // Upstream `bool(display.get(setting))`: present-and-null is false, anything else truthy.
        Some(v) if v.is_null() => false,
        Some(_) => true,
        None => default,
    }
}

/// Upstream `check_tips_enabled` (Settings → Appearance switch; on unless turned off).
pub fn check_tips_enabled() -> bool {
    user_enabled("in_app_tips", true)
}

/// Upstream `check_tours_enabled`.
pub fn check_tours_enabled() -> bool {
    user_enabled("in_app_tours", true)
}

// ── Gateway blocking-prompt bridge (per-tool injected callbacks upstream) ────────────────

/// The desktop renderer round-trips. Upstream injects one callback per tool via the gateway's
/// blocking-prompt bridge; the fork exposes them as one trait on a process-global seam.
/// `Ok(None)` = no GUI window answered (upstream falsy answer); `Err` = the bridge raised.
pub trait DesktopUiBridge: Send + Sync {
    /// `preview.act` round-trip — drive_preview / annotate_preview payloads.
    fn act(&self, payload: &Value) -> Result<Option<String>, String>;
    /// `terminal.read` round-trip (read_terminal).
    fn read_terminal_pane(&self, start: i64, count: i64) -> Result<Option<String>, String>;
    /// v0.6.2 (P1.6): Session-isolierte `terminal.read`-Variante (verhindert Cross-Session-Leaks).
    fn read_terminal_pane_for_session(
        &self,
        _session_id: Option<&str>,
        start: i64,
        count: i64,
    ) -> Result<Option<String>, String> {
        self.read_terminal_pane(start, count)
    }
    /// `preview.read` round-trip (desktop_preview action=read; agent-level callback upstream).
    fn read_preview_pane(&self, start: i64, count: i64) -> Result<Option<String>, String>;
    /// `preview.read` with optional target `url` so reading an earlier preview tab works too.
    fn read_preview_pane_target(
        &self,
        _url: Option<&str>,
        start: i64,
        count: i64,
    ) -> Result<Option<String>, String> {
        self.read_preview_pane(start, count)
    }
    /// v0.5.13 (Audit C1/H1): Session-gebundene `preview.read`-Variante mit voller DB- & Guardrail-Prüfung.
    fn read_preview_pane_target_for_session(
        &self,
        _session_id: Option<&str>,
        url: Option<&str>,
        start: i64,
        count: i64,
    ) -> Result<Option<String>, String> {
        self.read_preview_pane_target(url, start, count)
    }
    /// `window.read` round-trip (read_window_below).
    fn read_window_below(&self) -> Result<Option<String>, String>;
    /// set_theme apply/picker — the renderer answers with what it applied (a JSON object).
    fn set_theme_apply(&self, values: &Value) -> Value;
    /// `tour.request`/`tour.respond` round-trip (gui_tour).
    fn tour_action(&self, fields: &Value) -> Result<Option<String>, String>;
}

static BRIDGE: Mutex<Option<Arc<dyn DesktopUiBridge>>> = Mutex::new(None);

pub fn set_desktop_ui_bridge(bridge: Option<Arc<dyn DesktopUiBridge>>) {
    *BRIDGE.lock().unwrap_or_else(|e| e.into_inner()) = bridge;
}

fn active_bridge() -> Option<Arc<dyn DesktopUiBridge>> {
    BRIDGE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Python `int()` coercion for window/scroll args: ints, floats (truncated) and numeric strings.
fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => {
            let t = s.trim();
            t.parse::<i64>()
                .ok()
                .or_else(|| t.parse::<f64>().ok().map(|f| f as i64))
        }
        _ => None,
    }
}

// ── Upstream `open_preview_tool.py` helpers (shared by desktop_preview open/close) ───────

static RE_LOCALHOST: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
static RE_DOMAIN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

/// Upstream `_normalize_target`: coax a bare host/domain into a fetchable URL; leave paths and
/// explicit schemes alone. `www.cnn.com` → `https://www.cnn.com`; `localhost:3000` → `http://…`.
pub fn normalize_target(raw: &str) -> String {
    let v = raw.trim().trim_matches('`').trim();
    if v.is_empty()
        || v.contains("://")
        || v.starts_with('/')
        || v.starts_with("./")
        || v.starts_with("../")
        || v.starts_with('~')
        || v.starts_with("file:")
    {
        return v.to_string();
    }
    let re_local = RE_LOCALHOST.get_or_init(|| {
        regex::Regex::new(r"^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(:\d+)?(/|$)")
            .expect("valid localhost regex")
    });
    if re_local.is_match(v) {
        return format!("http://{v}");
    }
    let re_domain = RE_DOMAIN.get_or_init(|| {
        regex::Regex::new(r"^[\w.-]+\.[a-z]{2,}(:\d+)?(/.*)?$").expect("valid domain regex")
    });
    if re_domain.is_match(v) {
        return format!("https://{v}");
    }
    v.to_string()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && (b[i + 1].is_ascii_hexdigit())
            && (b[i + 2].is_ascii_hexdigit())
        {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b[i]));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn expand_user_path(raw: &str) -> std::path::PathBuf {
    if let Some(rest) = raw.strip_prefix('~')
        && let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
    {
        return std::path::PathBuf::from(format!("{home}{rest}"));
    }
    std::path::PathBuf::from(raw)
}

/// Upstream `_local_fs_path`: filesystem path for local targets; None for http(s) URLs.
pub fn local_fs_path(target: &str) -> Option<std::path::PathBuf> {
    let raw = target.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        // Only `file:` URLs map to the filesystem (upstream urlparse scheme check).
        if !scheme.eq_ignore_ascii_case("file") {
            return None;
        }
        let (netloc, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if netloc.is_empty() && path.is_empty() {
            return None;
        }
        let mut p = percent_decode(path);
        if !netloc.is_empty() && !netloc.eq_ignore_ascii_case("localhost") {
            p = format!("//{netloc}{p}");
        } else if cfg!(windows) && p.len() >= 3 && p.starts_with('/') && p.as_bytes()[2] == b':' {
            // file:///C:/x → C:/x (upstream os.name == "nt" branch).
            p = p[1..].to_string();
        }
        return (!p.is_empty()).then(|| std::path::PathBuf::from(p));
    }
    Some(expand_user_path(raw))
}

/// Upstream `_is_existing_directory`: reject only when we positively observe an existing directory.
fn is_existing_directory(target: &str) -> bool {
    match local_fs_path(target) {
        Some(path) => path.is_dir(), // Rust is_dir() is false on stat errors, like the upstream OSError branch.
        None => false,
    }
}

// ── Tool implementations (upstream-verbatim semantics) ───────────────────────────────────

/// Upstream `preview_tool.py` — the `desktop_preview` tool: open / close / read actions.
pub fn run_desktop_preview(args: &Value) -> String {
    run_desktop_preview_for_session(None, args)
}

/// v0.5.13 (Audit C1/H1): Session-gebundene Variante von [`run_desktop_preview`], die `session_id`
/// explizit an Emitter (`preview.open`/`preview.close`) und Bridge (`read_preview_pane_target_for_session`)
/// durchreicht.
pub fn run_desktop_preview_for_session(session_id: Option<&str>, args: &Value) -> String {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    match action {
        "open" => {
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let label = args.get("label").and_then(|v| v.as_str()).unwrap_or("");
            let target = normalize_target(url);
            if target.is_empty() {
                return tool_error(
                    "url is required — a web URL (https://…), a localhost dev server, or a file path to show in the preview pane.",
                    None,
                );
            }
            if is_existing_directory(&target) {
                return tool_error(
                    &format!(
                        "directories are not previewable — pass a file path or a URL. {target} is a directory."
                    ),
                    None,
                );
            }
            let label = label.trim();
            emit_or_error_for_session(
                session_id,
                "preview.open",
                json!({ "url": target, "label": label }),
                "Failed to open the preview pane: ",
                "The preview pane is only available in the Hermes desktop app.",
                json!({ "success": true, "url": target, "label": label }),
            )
        }
        "close" => {
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let target = normalize_target(url);
            emit_or_error_for_session(
                session_id,
                "preview.close",
                json!({ "url": target }),
                "Failed to close the preview: ",
                "The preview pane is only available in the Hermes desktop app.",
                // Upstream `preview_close`: closed = target or "all".
                json!({ "success": true, "closed": if target.is_empty() { "all" } else { target.as_str() } }),
            )
        }
        // read: upstream dispatches at agent level with the injected callback; the fork routes it
        // through the same bridge seam (read_preview_tool.py).
        "read" => {
            const ERRS: (&str, &str, &str, &str) = (
                "read_preview is only available in the Hermes desktop app.",
                "start and count must be integers.",
                "Failed to read the preview pane: ",
                "No preview tab answered: no page is loaded (call open_preview first), or the bridge timed out. If the pane IS open, the desktop app may be older than this backend — update it and retry.",
            );
            let Some(bridge) = active_bridge() else {
                return tool_error(ERRS.0, None);
            };
            let mut kw: Vec<(String, i64)> = Vec::new();
            for (key, raw, floor) in [
                ("start", args.get("start"), 0i64),
                ("count", args.get("count"), 1),
            ] {
                if let Some(v) = raw {
                    match py_int(v) {
                        Some(n) => kw.push((key.to_string(), n.max(floor))),
                        None => return tool_error(ERRS.1, None),
                    }
                }
            }
            let start = kw
                .iter()
                .find(|(k, _)| k == "start")
                .map(|(_, v)| *v)
                .unwrap_or(0);
            let count = kw
                .iter()
                .find(|(k, _)| k == "count")
                .map(|(_, v)| *v)
                .unwrap_or(1);
            let target_url = args
                .get("url")
                .and_then(|v| v.as_str())
                .map(normalize_target)
                .filter(|s| !s.is_empty());
            match bridge.read_preview_pane_target_for_session(
                session_id,
                target_url.as_deref(),
                start,
                count,
            ) {
                Ok(Some(raw)) if !raw.is_empty() => passthrough_json(&raw),
                Ok(_) => tool_error(ERRS.3, None),
                Err(e) => tool_error(&format!("{}{e}", ERRS.2), None),
            }
        }
        _ => tool_error("action must be one of: open, close, read.", None),
    }
}

/// Upstream `drive_preview_tool.py` — interact with the in-app browser / preview pane page.
pub fn run_drive_preview(args: &Value) -> String {
    const ACTIONS: [&str; 10] = [
        "elements", "click", "hover", "type", "scroll", "press", "strobe", "back", "forward",
        "reload",
    ];
    const SCROLL_TO: [&str; 2] = ["top", "bottom"];
    const NEEDS_TARGET: [&str; 4] = ["click", "hover", "type", "press"];

    let Some(bridge) = active_bridge() else {
        return tool_error(
            "drive_preview is only available in the Hermes desktop app.",
            None,
        );
    };
    let verb = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !ACTIONS.contains(&verb.as_str()) {
        return tool_error(
            &format!("action must be one of: {}.", ACTIONS.join(", ")),
            None,
        );
    }
    let ref_ = args
        .get("ref")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let selector = args
        .get("selector")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if NEEDS_TARGET.contains(&verb.as_str()) && ref_.is_none() && selector.is_none() {
        return tool_error(
            &format!(
                "{verb} needs a ref from action='elements' (e.g. 'btn-sign-in') or a CSS selector."
            ),
            None,
        );
    }
    let text = args.get("text");
    if verb == "type" && text.is_none() {
        return tool_error("type needs the text to enter.", None);
    }
    let key = args
        .get("key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if verb == "press" && key.is_none() {
        return tool_error("press needs a key, e.g. 'Enter' or 'Escape'.", None);
    }
    let to = args
        .get("to")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if let Some(t) = to
        && !SCROLL_TO.contains(&t)
    {
        return tool_error(
            &format!("to must be one of: {}.", SCROLL_TO.join(", ")),
            None,
        );
    }

    // Upstream field order (dict comprehension keeps it): action, ref, selector, text, key, submit,
    // full, to, allow_shortcut, amount, max — None omitted. JSON object key order is not part of
    // the wire contract; the renderer parses by name.
    let mut payload = json!({});
    if let Some(o) = payload.as_object_mut() {
        o.insert("action".into(), json!(verb));
        for (k, v) in [
            ("ref", ref_.map(Value::from)),
            ("selector", selector.map(Value::from)),
            ("text", text.cloned()),
            ("key", key.map(Value::from)),
            ("submit", args.get("submit").cloned()),
            ("full", args.get("full").cloned()),
            ("to", to.map(Value::from)),
            ("allow_shortcut", args.get("allow_shortcut").cloned()),
        ] {
            if let Some(v) = v {
                o.insert(k.into(), v);
            }
        }
        // Upstream handler maps args["max"] → wire field "max" (internal param name `limit`).
        for (k, raw_key) in [("amount", "amount"), ("max", "max")] {
            if let Some(raw) = args.get(raw_key) {
                match py_int(raw) {
                    Some(n) => {
                        o.insert(k.into(), json!(n));
                    }
                    None => return tool_error("amount and max must be integers.", None),
                }
            }
        }
    }

    let raw = match bridge.act(&payload) {
        Ok(r) => r,
        Err(e) => return tool_error(&format!("Failed to act on the in-app browser: {e}"), None),
    };
    match raw {
        Some(raw) if !raw.is_empty() => passthrough_json(&raw),
        _ => tool_error(
            "No GUI window answered with a page: no preview tab is open. Open a page with open_preview first. If the pane IS open, the desktop app may be older than this backend — its bridge-unavailable error names that case.",
            None,
        ),
    }
}

/// Upstream `read_terminal_tool.py` — read the in-app terminal pane (xterm.js buffer).
pub fn run_read_terminal(args: &Value) -> String {
    run_read_terminal_for_session(args, None)
}

/// v0.6.2 (P1.6): Session-isolierte Variante von [`run_read_terminal`], damit niemals
/// Terminal-Ausgaben aus anderen Chat-Sessions oder von Subagenten gelesen werden.
pub fn run_read_terminal_for_session(args: &Value, session_id: Option<&str>) -> String {
    const ERRS: (&str, &str, &str, &str) = (
        "read_terminal is only available in the Hermes desktop app.",
        "start_line and count must be integers.",
        "Failed to read terminal: ",
        "No in-app terminal answered for this session: nothing is open for this chat, or the bridge timed out. Do NOT use read_terminal for file/repo inspection — use fs_read/fs_list/search_files or terminal_exec instead.",
    );
    let Some(bridge) = active_bridge() else {
        return tool_error(ERRS.0, None);
    };
    let mut kw: Vec<(String, i64)> = Vec::new();
    for (key, raw, floor) in [
        ("start", args.get("start_line"), 0i64),
        ("count", args.get("count"), 1),
    ] {
        if let Some(v) = raw {
            match py_int(v) {
                Some(n) => kw.push((key.to_string(), n.max(floor))),
                None => return tool_error(ERRS.1, None),
            }
        }
    }
    let start = kw
        .iter()
        .find(|(k, _)| k == "start")
        .map(|(_, v)| *v)
        .unwrap_or(0);
    let count = kw
        .iter()
        .find(|(k, _)| k == "count")
        .map(|(_, v)| *v)
        .unwrap_or(1);
    match bridge.read_terminal_pane_for_session(session_id, start, count) {
        Ok(Some(raw)) if !raw.is_empty() => passthrough_json(&raw),
        Ok(_) => tool_error(ERRS.3, None),
        Err(e) => tool_error(&format!("{}{e}", ERRS.2), None),
    }
}

/// Upstream `set_theme_tool.py` — accent / mode / layout or a picker card.
pub fn run_set_theme(args: &Value) -> String {
    const ACCENT_SWATCHES: [&str; 8] = [
        "mono", "green", "cyan", "nous", "violet", "pink", "red", "orange",
    ];
    const THEME_ACCENT: &str = "theme";
    const MODES: [&str; 3] = ["light", "dark", "system"];
    const PICKERS: [&str; 2] = ["accent", "layout"];

    let Some(bridge) = active_bridge() else {
        return tool_error(
            "set_theme is only available in the Hermes desktop app.",
            None,
        );
    };
    // Upstream: values = non-empty stripped strings among accent/mode/layout.
    let mut values = json!({});
    for k in ["accent", "mode", "layout"] {
        if let Some(v) = args
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            values[k] = Value::from(v);
        }
    }

    if let Some(picker) = args.get("picker").and_then(|v| v.as_str()) {
        if !PICKERS.contains(&picker) {
            return tool_error(
                &format!("picker must be one of: {}.", PICKERS.join(", ")),
                None,
            );
        }
        if values.as_object().map(|o| o.len()).unwrap_or(0) > 0 {
            return tool_error(
                "picker shows a card for the user to choose; pass picker alone, without values.",
                None,
            );
        }
        // Upstream `json.dumps(callback({"picker": picker}))`.
        return bridge
            .set_theme_apply(&json!({ "picker": picker }))
            .to_string();
    }

    if values.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        return tool_error(
            "Pass at least one of accent, mode or layout, or picker to let the user choose.",
            None,
        );
    }
    // Upstream validation errors are JSON dicts (NOT tool_error): {"success": false, "error", "available"}.
    if let Some(mode) = values.get("mode").and_then(|v| v.as_str())
        && !MODES.contains(&mode)
    {
        return json!({
            "success": false,
            "error": format!("Unknown mode '{mode}'."),
            "available": MODES.to_vec(),
        })
        .to_string();
    }
    if let Some(accent) = values.get("accent").and_then(|v| v.as_str()) {
        let hex_ok = regex::Regex::new(r"^#[0-9a-fA-F]{6}$")
            .map(|re| re.is_match(accent))
            .unwrap_or(false);
        if !(ACCENT_SWATCHES.contains(&accent) || accent == THEME_ACCENT || hex_ok) {
            let mut available: Vec<String> =
                ACCENT_SWATCHES.iter().map(|s| s.to_string()).collect();
            available.push(THEME_ACCENT.to_string());
            return json!({
                "success": false,
                "error": format!("Unknown accent '{accent}': use a swatch id, 'theme' or #rrggbb."),
                "available": available,
            })
            .to_string();
        }
    }
    // Upstream `json.dumps(callback(values))` — the renderer answers with what it applied.
    bridge.set_theme_apply(&values).to_string()
}

/// Upstream `annotate_preview_tool.py` — lasting element marks in the in-app browser.
pub fn run_annotate_preview(args: &Value) -> String {
    const ACTIONS: [&str; 4] = ["add", "hold", "remove", "clear"];
    // Renderer verbs keyed by ours; `clear` is `unpin` with no target = all of them.
    const WIRE: [(&str, &str); 4] = [
        ("add", "pin"),
        ("hold", "hold"),
        ("remove", "unpin"),
        ("clear", "unpin"),
    ];

    let Some(bridge) = active_bridge() else {
        return tool_error(
            "annotate_preview is only available in the Hermes desktop app.",
            None,
        );
    };
    let verb = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("add")
        .trim()
        .to_lowercase();
    if !ACTIONS.contains(&verb.as_str()) {
        return tool_error(
            &format!("action must be one of: {}.", ACTIONS.join(", ")),
            None,
        );
    }
    let ref_ = args
        .get("ref")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let selector = args
        .get("selector")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if (verb == "add" || verb == "remove") && ref_.is_none() && selector.is_none() {
        return tool_error(
            &format!(
                "{verb} needs a ref from drive_preview action='elements' (e.g. 'btn-sign-in') or a CSS selector."
            ),
            None,
        );
    }

    let targeted = !matches!(verb.as_str(), "clear" | "hold");
    let mut payload = json!({});
    if let Some(o) = payload.as_object_mut() {
        o.insert(
            "action".into(),
            Value::from(
                WIRE.iter()
                    .find(|(a, _)| *a == verb)
                    .map(|(_, w)| *w)
                    .unwrap_or("pin"),
            ),
        );
        if targeted {
            if let Some(r) = ref_ {
                o.insert("ref".into(), Value::from(r));
            }
            if let Some(s) = selector {
                o.insert("selector".into(), Value::from(s));
            }
        }
        if let Some(label) = args
            .get("label")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            o.insert("text".into(), Value::from(label));
        }
    }

    let raw = match bridge.act(&payload) {
        Ok(r) => r,
        Err(e) => return tool_error(&format!("Failed to annotate the in-app browser: {e}"), None),
    };
    match raw {
        Some(raw) if !raw.is_empty() => passthrough_json(&raw),
        _ => tool_error(
            "No GUI window answered with a page: no preview tab is open. Open a page with open_preview first. If the pane IS open, the desktop app may be older than this backend — its bridge-unavailable error names that case.",
            None,
        ),
    }
}

/// Upstream `read_window_tool.py` — identify the OS window beneath the Hermes window.
pub fn run_read_window_below(_args: &Value) -> String {
    const ERRS: (&str, &str, &str, &str) = (
        "read_window_below is only available in the Hermes desktop app.",
        "",
        "Failed to read the window below: ",
        "Could not determine the window underneath (the desktop app did not answer, or window enumeration is unavailable on this system).",
    );
    let Some(bridge) = active_bridge() else {
        return tool_error(ERRS.0, None);
    };
    match bridge.read_window_below() {
        Ok(Some(raw)) if !raw.is_empty() => passthrough_json(&raw),
        Ok(_) => tool_error(ERRS.3, None),
        Err(e) => tool_error(&format!("{}{e}", ERRS.2), None),
    }
}

/// Upstream `focus_pane_tool.py` — reveal/focus a desktop pane (`pane.reveal`).
pub fn run_focus_pane(args: &Value) -> String {
    const PANES: [&str; 5] = ["chat", "files", "terminal", "review", "sessions"];
    let name = args
        .get("pane")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !PANES.contains(&name.as_str()) {
        return tool_error(&format!("pane must be one of: {}.", PANES.join(", ")), None);
    }
    emit_or_error(
        "pane.reveal",
        json!({ "pane": name }),
        &format!("Failed to focus the {name} pane: "),
        "Pane focus is only available in the Hermes desktop app.",
        json!({ "success": true, "pane": name }),
    )
}

/// Upstream `tip_tool.py` — one arrow bubble anchored to a selector (fire-and-forget).
pub fn run_show_tip(args: &Value) -> String {
    const SIDES: [&str; 4] = ["top", "right", "bottom", "left"];
    let text = args
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let selector = args
        .get("selector")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if text.is_empty() {
        return tool_error("tip needs text — the one line the bubble says.", None);
    }
    if selector.is_empty() {
        return tool_error(
            "tip needs a selector to point at. Call tour(action='targets') to see what's on screen and prefer a target reporting stable: true.",
            None,
        );
    }
    let title = args
        .get("title")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let side = args
        .get("side")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if let Some(s) = side
        && !SIDES.contains(&s)
    {
        return tool_error(&format!("side must be one of: {}.", SIDES.join(", ")), None);
    }

    let mut payload = json!({ "selector": selector, "text": text });
    if let Some(o) = payload.as_object_mut() {
        for (k, v) in [("title", title), ("side", side)] {
            if let Some(v) = v {
                o.insert(k.into(), Value::from(v));
            }
        }
    }

    match emit("tip.show", &payload) {
        Err(e) => tool_error(&format!("Failed to show the tip: {e}"), None),
        Ok(false) => tool_error("tip is only available in the Hermes desktop app.", None),
        Ok(true) => json!({ "success": true, "selector": selector }).to_string(),
    }
}

/// Upstream `tour_tool.py` — guided tour (highlight + narrate UI elements).
pub fn run_gui_tour(args: &Value) -> String {
    const ACTIONS: [&str; 6] = ["targets", "show", "start", "next", "prev", "stop"];
    const SURFACES: [&str; 2] = ["app", "preview"];
    const SIDES: [&str; 4] = ["top", "right", "bottom", "left"];
    // Upstream `tour_presets.TourPreset`: quick | full.
    const PRESETS: [&str; 2] = ["quick", "full"];

    let Some(bridge) = active_bridge() else {
        return tool_error("tour is only available in the Hermes desktop app.", None);
    };
    let verb = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !ACTIONS.contains(&verb.as_str()) {
        return tool_error(
            &format!("action must be one of: {}.", ACTIONS.join(", ")),
            None,
        );
    }
    let where_ = args
        .get("surface")
        .and_then(|v| v.as_str())
        .unwrap_or("app")
        .trim()
        .to_lowercase();
    if !SURFACES.contains(&where_.as_str()) {
        return tool_error(
            &format!("surface must be one of: {}.", SURFACES.join(", ")),
            None,
        );
    }
    let side = args
        .get("side")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if let Some(s) = side
        && !SIDES.contains(&s)
    {
        return tool_error(&format!("side must be one of: {}.", SIDES.join(", ")), None);
    }
    let preset = args
        .get("preset")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if let Some(p) = preset
        && !PRESETS.contains(&p)
    {
        return tool_error(
            &format!("preset must be one of: {}.", PRESETS.join(", ")),
            None,
        );
    }
    let steps = args.get("steps");
    if preset.is_some() && steps.is_some() {
        return tool_error(
            "preset picks a built-in tour; pass steps or preset, not both.",
            None,
        );
    }
    // Every highlighted moment needs something to point at or something to say.
    let selector = args
        .get("selector")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let title = args
        .get("title")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let text = args
        .get("text")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if verb == "show" && selector.is_none() && title.is_none() && text.is_none() {
        return tool_error(
            "show needs a selector (and/or title/text for the popover).",
            None,
        );
    }
    // start without steps is the app's built-in tour, which only exists on the app surface.
    if verb == "start" && steps.is_none() && where_ != "app" {
        return tool_error(
            "The built-in tour runs on surface='app'; pass steps for a preview tour.",
            None,
        );
    }
    if let Some(steps) = steps {
        // Upstream validates the array only when start carries steps.
        if verb == "start" {
            let arr = match steps.as_array() {
                Some(a) if !a.is_empty() => a,
                _ => {
                    return tool_error(
                        "start needs a non-empty steps array, or no steps for the built-in tour.",
                        None,
                    );
                }
            };
            for (i, step) in arr.iter().enumerate() {
                let Some(obj) = step.as_object() else {
                    return tool_error(&format!("steps[{i}] must be an object."), None);
                };
                let has_any = ["selector", "title", "text"].iter().any(|k| {
                    obj.get(*k)
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
                });
                if !has_any {
                    return tool_error(
                        &format!("steps[{i}] needs a selector and/or title/text."),
                        None,
                    );
                }
            }
        }
    }

    // Upstream field order: action, surface, selector, title, text, side, steps, step_index, preset.
    let mut fields = json!({});
    if let Some(o) = fields.as_object_mut() {
        o.insert("action".into(), Value::from(verb));
        o.insert("surface".into(), Value::from(where_));
        for (k, v) in [
            ("selector", selector),
            ("title", title),
            ("text", text),
            ("side", side),
            ("preset", preset),
        ] {
            if let Some(v) = v {
                o.insert(k.into(), Value::from(v));
            }
        }
        for (k, raw_key) in [("steps", "steps"), ("step_index", "step_index")] {
            // Upstream passes both through verbatim (no int coercion on step_index).
            if let Some(raw) = args.get(raw_key) {
                o.insert(k.into(), raw.clone());
            }
        }
    }

    let raw = match bridge.tour_action(&fields) {
        Ok(r) => r,
        Err(e) => return tool_error(&format!("Tour action failed: {e}"), None),
    };
    match raw {
        Some(raw) if !raw.is_empty() => passthrough_json(&raw),
        _ => tool_error(
            "The tour request timed out, or no GUI window answered. For surface='preview' open a page in the preview pane first.",
            None,
        ),
    }
}

/// Upstream `close_terminal_tool.py` — close a read-only terminal tab WITHOUT killing the process.
pub fn run_close_terminal(args: &Value) -> String {
    let pid = args
        .get("process_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if pid.is_empty() {
        return tool_error(
            "process_id is required (the background process whose tab to close).",
            None,
        );
    }
    crate::PROCESS_REGISTRY
        .request_close_terminal(pid)
        .to_string()
}

// ── Schemas (upstream-verbatim) ───────────────────────────────────────────────────────────

/// Upstream `preview_tool.PREVIEW_SCHEMA`.
pub fn desktop_preview_schema() -> Value {
    json!({
        "name": "desktop_preview",
        "description": "Open, close, or read the preview pane beside the chat. open: show a web URL (bare domains fine), a localhost dev server, or a file path (HTML renders live) — opens for the current window only. close: dismiss the whole pane, or one tab via url. read: what the pane currently shows — returns {kind, url, title, text, start, end, total_chars}; a Browser tab's text is the rendered page's visible text, paged with start/count (char offsets); a file tab answers identity only (read the file with read_file).",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["open", "close", "read"]},
                "url": {
                    "type": "string",
                    "description": "open: the target. close: one tab (omit for the whole pane)."
                },
                "label": {"type": "string", "description": "open: optional tab label."},
                "start": {"type": "integer", "description": "read: 0-indexed char offset."},
                "count": {"type": "integer", "description": "read: chars to return (capped per read)."}
            },
            "required": ["action"]
        }
    })
}

/// Upstream `drive_preview_tool.ACT_PREVIEW_SCHEMA`.
pub fn drive_preview_schema() -> Value {
    json!({
        "name": "drive_preview",
        "description": "Use the desktop preview-pane page: log in, fill forms, click through flows. It is the page `desktop_preview` opens. ALWAYS start with action='elements' — it inventories clickable/typable things as refs ('btn-sign-in') with role/label/value; act by ref, not guessed selectors. Refs survive re-renders and only die on navigation (you'll be told they're stale — call elements again). After the first full inventory, actions answer with a DELTA: 'added' in full, 'changed' as ref + moved fields, 'removed'/'rebound' as ref lists ('rebound' needs nothing from you — the ref already follows the rebuilt element). Anything unmentioned is unchanged; do not re-read to check. Input is real (pointer travels, hover menus open). Actions: elements, click, hover (park the pointer — opens dropdowns before clicking in), type (submit=true also presses Enter), scroll, press, strobe (visual flourish only — one call runs a multi-second burst; never loop it), back/forward/reload. Moves draw live and fade; annotate_preview leaves a lasting mark. A printable press on body/html is refused unless allow_shortcut is true. Page text only: desktop_preview action=read. Separate automated browser: browser_* tools.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["elements", "click", "hover", "type", "scroll", "press", "strobe", "back", "forward", "reload"], "description": "Start with 'elements'."},
                "ref": {"type": "string", "description": "Element ref from an earlier elements call."},
                "selector": {"type": "string", "description": "CSS selector fallback. Prefer ref."},
                "text": {"type": "string", "description": "type: the text."},
                "submit": {"type": "boolean", "description": "type: press Enter + submit the form after."},
                "key": {"type": "string", "description": "press: key name ('Enter', 'Escape', 'ArrowDown')."},
                "allow_shortcut": {"type": "boolean", "description": "press: allow a printable key on body/html. Off by default."},
                "amount": {"type": "integer", "description": "scroll: pixels (negative = up; default ~one screen)."},
                "to": {"type": "string", "enum": ["top", "bottom"], "description": "scroll: jump to top/bottom instead."},
                "max": {"type": "integer", "description": "elements: cap the inventory."},
                "full": {"type": "boolean", "description": "elements: full re-read instead of a delta. Rarely needed."}
            },
            "required": ["action"]
        }
    })
}

/// Upstream `read_terminal_tool.READ_TERMINAL_SCHEMA`.
pub fn read_terminal_schema() -> Value {
    json!({
        "name": "read_terminal",
        "description": "Liest ausschließlich das vom Nutzer geöffnete GUI-Terminal-Panel (xterm.js) der AKTUELLEN Session. NUR aufrufen, wenn der Nutzer ausdrücklich auf sein geöffnetes In-App-Terminal verweist — NIEMALS für Datei-/Repo-Inspektion oder eigene Shell-Befehle nutzen (dafür immer fs_read/fs_list/search_files bzw. terminal_exec verwenden!). No args = visible screen + total_lines; page scrollback with start_line (0 = oldest) + count.",
        "parameters": {
            "type": "object",
            "properties": {
                "start_line": {"type": "integer", "description": "0-indexed first line (0 = oldest). Omit for the visible screen."},
                "count": {"type": "integer", "description": "Lines to read from start_line. Defaults to the visible row count."}
            }
        }
    })
}

/// Upstream `set_theme_tool.SET_THEME_SCHEMA`.
pub fn set_theme_schema() -> Value {
    const ACCENT_SWATCHES: [&str; 8] = [
        "mono", "green", "cyan", "nous", "violet", "pink", "red", "orange",
    ];
    const SIMPLE_LAYOUTS: [&str; 2] = ["sidebar-left", "sidebar-right"];
    const ADVANCED_LAYOUTS: [&str; 5] = ["default", "basic", "focus", "terminal-deck", "quad"];
    json!({
        "name": "set_theme",
        "description": "Change how the Hermes desktop app looks: accent colour, light/dark mode, layout. Pass the values to apply them now; the result says what was applied. Pass picker instead to show the user an accent or layout picker card in the chat and wait for their pick. To reveal ONE pane, use focus_pane instead.",
        "parameters": {
            "type": "object",
            "properties": {
                "accent": {
                    "type": "string",
                    "description": format!("A swatch id ({}), 'theme' for the theme's own accent, or a hex colour '#rrggbb'.", ACCENT_SWATCHES.join(", "))
                },
                "mode": {"type": "string", "enum": ["light", "dark", "system"]},
                "layout": {
                    "type": "string",
                    "description": format!("Layout preset id. Simple mode: {}. Advanced mode: {}. The user's saved layouts by id.", SIMPLE_LAYOUTS.join(", "), ADVANCED_LAYOUTS.join(", "))
                },
                "picker": {"type": "string", "enum": ["accent", "layout"], "description": "Show that picker card and wait for the user (up to 5 minutes). Pass it alone."}
            }
        }
    })
}

/// Upstream `annotate_preview_tool.ANNOTATE_PREVIEW_SCHEMA`.
pub fn annotate_preview_schema() -> Value {
    json!({
        "name": "annotate_preview",
        "description": "Highlight preview-pane elements with lasting marks (drive_preview's fade). Point at findings, flag what you're about to change, keep your place. Use the refs from drive_preview action='elements'. add: outline one element (optional short label — a word or two, drawn on the page). hold: freeze the whole visible field, every element outlined and named. remove/clear: take one/all down. Marks follow their element on scroll; navigation clears them.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["add", "hold", "remove", "clear"], "description": "Defaults to 'add'."},
                "ref": {"type": "string", "description": "Ref from drive_preview elements."},
                "selector": {"type": "string", "description": "CSS selector fallback. Prefer ref."},
                "label": {"type": "string", "description": "Optional caption, e.g. 'cheapest'."}
            },
            "required": []
        }
    })
}

/// Upstream `read_window_tool.READ_WINDOW_BELOW_SCHEMA`.
pub fn read_window_below_schema() -> Value {
    json!({
        "name": "read_window_below",
        "description": "Identify the app window behind the Hermes desktop window. NUR aufrufen, wenn der Nutzer ausdrücklich nach dem aktiven Fenster hinter Hermes fragt (NICHT ohne Anlass während Code-/Datei-Analysen aufrufen!). Metadata only; never captures pixels.",
        "parameters": {"type": "object", "properties": {}}
    })
}

/// Upstream `focus_pane_tool` inline schema.
pub fn focus_pane_schema() -> Value {
    json!({
        "name": "focus_pane",
        "description": "Show a desktop pane: chat, files, terminal, review (git diff) or sessions. Use when the user asks to see one; for URLs/files use desktop_preview.",
        "parameters": {
            "type": "object",
            "properties": {
                "pane": {"type": "string", "enum": ["chat", "files", "terminal", "review", "sessions"], "description": "Which pane to reveal."}
            },
            "required": ["pane"]
        }
    })
}

/// Upstream `tip_tool.TIP_SCHEMA`.
pub fn show_tip_schema() -> Value {
    json!({
        "name": "show_tip",
        "description": "Point at one desktop UI element with a small arrow bubble (no dimming or tour). For when a sentence is clearer with a finger on its subject. Get selectors from tour(action='targets'), prefer stable:true, never guess. One tip at a time (new replaces last); say the same thing in chat too — the bubble is a pointer, not the message. Sparingly: a bubble every turn stops being read.",
        "parameters": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "The one-sentence bubble text."},
                "selector": {"type": "string", "description": "Selector from tour targets."},
                "title": {"type": "string", "description": "Optional heading."},
                "side": {"type": "string", "enum": ["top", "right", "bottom", "left"], "description": "Omit for 'top'; flips at screen edges."}
            },
            "required": ["text", "selector"]
        }
    })
}

/// Upstream `tour_tool.TOUR_SCHEMA`.
pub fn gui_tour_schema() -> Value {
    const SIDES: [&str; 4] = ["top", "right", "bottom", "left"];
    json!({
        "name": "gui_tour",
        "description": "Run a guided desktop GUI tour: dim the screen, highlight elements, add popovers. Surfaces: 'app' (Hermes itself) or 'preview' (the page in the preview pane). A general look around the app is ONE call: action='start' with no steps runs the app's built-in tour (preset 'quick' or 'full', default full). For a custom tour, call action='targets' first — prefer targets marked stable:true (their selectors survive re-renders); re-scan if one stops matching. Then narrate with action='show' (one highlight per call, replaces the last — pair each with a chat message) or hand over with action='start' + steps (user gets Next/Prev; 'next'/'prev' also page it). 'stop' clears. Use for how-does-X-work / where-is-Y walkthroughs.",
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["targets", "show", "start", "next", "prev", "stop"], "description": "start alone runs the built-in tour; targets first for custom steps."},
                "surface": {"type": "string", "enum": ["app", "preview"], "description": "'app' (default) or 'preview'."},
                "selector": {"type": "string", "description": "show: selector from targets (prefer stable). Omit = centered narration."},
                "title": {"type": "string", "description": "show: popover title."},
                "text": {"type": "string", "description": "show: popover body."},
                "side": {"type": "string", "enum": SIDES, "description": "show: popover side; omit to auto-place."},
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "selector": {"type": "string", "description": "Element to highlight; omit = centered narration."},
                            "title": {"type": "string", "description": "Popover title."},
                            "text": {"type": "string", "description": "Popover body."},
                            "side": {"type": "string", "enum": SIDES, "description": "Popover side; omit to auto-place."}
                        }
                    },
                    "description": "start: ordered steps; omit for the built-in tour."
                },
                "preset": {"type": "string", "enum": ["quick", "full"], "description": "start without steps: 'quick' (four essentials) or 'full'."},
                "step_index": {"type": "integer", "description": "start: 0-indexed first step."}
            },
            "required": ["action"]
        }
    })
}

/// Upstream `close_terminal_tool.CLOSE_TERMINAL_SCHEMA`.
pub fn close_terminal_schema() -> Value {
    json!({
        "name": "close_terminal",
        "description": "Hide a background process's desktop terminal tab; the process keeps running. Tabs mirror terminal(background=true) runs. This does NOT kill the process — it only drops the tab/view; the output keeps buffering and the user can reopen it from the status stack. Use it to tidy up when a background process's live terminal is no longer worth showing. To actually stop the process, use process(action='kill') instead.",
        "parameters": {
            "type": "object",
            "properties": {
                "process_id": {
                    "type": "string",
                    "description": "The background process's session id (from terminal(background=true) output or process(action='list')) whose tab should be closed."
                }
            },
            "required": ["process_id"]
        }
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake bridge recording the last payload per round-trip.
    struct FakeBridge {
        act_payload: Mutex<Option<Value>>,
        tour_fields: Mutex<Option<Value>>,
        theme_values: Mutex<Option<Value>>,
        terminal_kw: Mutex<Option<(i64, i64)>>,
        preview_kw: Mutex<Option<(i64, i64)>>,
        window_called: Mutex<bool>,
        answer: Mutex<String>,
    }

    impl FakeBridge {
        fn new() -> Self {
            Self {
                act_payload: Mutex::new(None),
                tour_fields: Mutex::new(None),
                theme_values: Mutex::new(None),
                terminal_kw: Mutex::new(None),
                preview_kw: Mutex::new(None),
                window_called: Mutex::new(false),
                answer: Mutex::new(r#"{"ok": true}"#.to_string()),
            }
        }
    }

    impl DesktopUiBridge for FakeBridge {
        fn act(&self, payload: &Value) -> Result<Option<String>, String> {
            *self.act_payload.lock().expect("lock") = Some(payload.clone());
            Ok(Some(self.answer.lock().expect("lock").clone()))
        }
        fn read_terminal_pane(&self, start: i64, count: i64) -> Result<Option<String>, String> {
            *self.terminal_kw.lock().expect("lock") = Some((start, count));
            Ok(Some(self.answer.lock().expect("lock").clone()))
        }
        fn read_preview_pane(&self, start: i64, count: i64) -> Result<Option<String>, String> {
            *self.preview_kw.lock().expect("lock") = Some((start, count));
            Ok(Some(self.answer.lock().expect("lock").clone()))
        }
        fn read_window_below(&self) -> Result<Option<String>, String> {
            *self.window_called.lock().expect("lock") = true;
            Ok(Some(self.answer.lock().expect("lock").clone()))
        }
        fn set_theme_apply(&self, values: &Value) -> Value {
            *self.theme_values.lock().expect("lock") = Some(values.clone());
            json!({ "success": true, "applied": values })
        }
        fn tour_action(&self, fields: &Value) -> Result<Option<String>, String> {
            *self.tour_fields.lock().expect("lock") = Some(fields.clone());
            Ok(Some(self.answer.lock().expect("lock").clone()))
        }
    }

    /// Serializes tests that mutate process-wide desktop UI globals (emitter/bridge/on_close);
    /// without it, parallel `cargo test` threads race on the shared state.
    static TEST_GLOBALS_LOCK: Mutex<()> = Mutex::new(());

    fn lock_test_globals() -> std::sync::MutexGuard<'static, ()> {
        // Recover across a poisoned lock so one panicking test cannot cascade-fail the rest.
        TEST_GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// All 10 schemas carry upstream name/description/parameters with the expected required lists.
    #[test]
    fn schemas_match_upstream() {
        let cases: [(&Value, &str, Vec<&str>); 10] = [
            (&desktop_preview_schema(), "desktop_preview", vec!["action"]),
            (&drive_preview_schema(), "drive_preview", vec!["action"]),
            (&read_terminal_schema(), "read_terminal", vec![]),
            (&set_theme_schema(), "set_theme", vec![]),
            (&annotate_preview_schema(), "annotate_preview", vec![]),
            (&read_window_below_schema(), "read_window_below", vec![]),
            (&focus_pane_schema(), "focus_pane", vec!["pane"]),
            (&show_tip_schema(), "show_tip", vec!["text", "selector"]),
            (&gui_tour_schema(), "gui_tour", vec!["action"]),
            (
                &close_terminal_schema(),
                "close_terminal",
                vec!["process_id"],
            ),
        ];
        for (schema, name, required) in &cases {
            assert_eq!(schema["name"].as_str().unwrap(), *name);
            assert!(
                schema["description"]
                    .as_str()
                    .map(|d| !d.is_empty())
                    .unwrap_or(false),
                "description for {name}"
            );
            assert_eq!(
                schema["parameters"]["type"].as_str().unwrap(),
                "object",
                "parameters.type for {name}"
            );
            let req: Vec<String> = schema["parameters"]
                .get("required")
                .and_then(|r| r.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                req,
                required.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                "required for {name}"
            );
        }
        // Enum spot-checks (upstream-verbatim).
        let dp = desktop_preview_schema();
        assert_eq!(
            dp["parameters"]["properties"]["action"]["enum"],
            json!(["open", "close", "read"])
        );
        let fp = focus_pane_schema();
        assert_eq!(
            fp["parameters"]["properties"]["pane"]["enum"],
            json!(["chat", "files", "terminal", "review", "sessions"])
        );
    }

    /// No emitter / no bridge → upstream desktop-only errors, never fake success.
    #[test]
    fn no_emitter_or_bridge_returns_desktop_only_errors() {
        let _g = lock_test_globals();
        set_desktop_emitter(None);
        set_desktop_ui_bridge(None);

        let out = run_desktop_preview(&json!({"action": "open", "url": "https://x.dev"}));
        assert!(
            out.contains("The preview pane is only available in the Hermes desktop app."),
            "got: {out}"
        );
        let out = run_focus_pane(&json!({"pane": "chat"}));
        assert!(
            out.contains("Pane focus is only available in the Hermes desktop app."),
            "got: {out}"
        );
        let out = run_show_tip(&json!({"text": "hi", "selector": "#x"}));
        assert!(
            out.contains("tip is only available in the Hermes desktop app."),
            "got: {out}"
        );

        for (name, args) in [
            ("drive_preview", json!({"action": "elements"})),
            ("read_terminal", json!({})),
            ("set_theme", json!({"mode": "dark"})),
            ("annotate_preview", json!({"ref": "r1"})),
            ("read_window_below", json!({})),
            ("gui_tour", json!({"action": "targets"})),
        ] {
            let out = match name {
                "drive_preview" => run_drive_preview(&args),
                "read_terminal" => run_read_terminal(&args),
                "set_theme" => run_set_theme(&args),
                "annotate_preview" => run_annotate_preview(&args),
                "read_window_below" => run_read_window_below(&args),
                _ => run_gui_tour(&args),
            };
            assert!(
                out.contains("only available in the Hermes desktop app."),
                "{name}: got: {out}"
            );
        }

        // close_terminal without an on_close sink (upstream request_close_terminal error).
        let out = run_close_terminal(&json!({"process_id": "p1"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"].as_str().unwrap(), "error");
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("close_terminal is only available in the Hermes desktop app.")
        );

        // Validation errors fire before the bridge check (upstream order).
        let out = run_desktop_preview(&json!({"action": "bogus"}));
        assert_eq!(
            out,
            r#"{"error":"action must be one of: open, close, read."}"#
        );
        let out = run_focus_pane(&json!({}));
        assert!(out.contains("pane must be one of:"), "got: {out}");
    }

    /// With an emitter installed: success envelopes + correct event routing by session env.
    #[test]
    fn emitter_success_paths_and_session_routing() {
        let _g = lock_test_globals();
        let captured = Arc::new(Mutex::new(Vec::<(String, String, Value)>::new()));
        let cap = captured.clone();
        set_desktop_emitter(Some(Arc::new(move |sid, event, payload| {
            cap.lock()
                .expect("lock")
                .push((sid.to_string(), event.to_string(), payload.clone()));
        })));

        // Window-level events route by HERMES_UI_SESSION_ID.
        unsafe { std::env::set_var("HERMES_UI_SESSION_ID", "ui-window-42") };
        let out = run_desktop_preview(&json!({"action": "open", "url": "www.cnn.com"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["url"].as_str().unwrap(), "https://www.cnn.com"); // bare domain normalized

        let out = run_focus_pane(&json!({"pane": "files"}));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["pane"],
            json!("files")
        );

        let out = run_show_tip(&json!({"text": "Look here", "selector": "#btn", "side": "bottom"}));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["success"].as_bool(),
            Some(true)
        );

        unsafe { std::env::remove_var("HERMES_UI_SESSION_ID") };

        let events = captured.lock().expect("lock").clone();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].1, "preview.open");
        assert_eq!(events[0].2["url"], json!("https://www.cnn.com"));
        assert_eq!(events[0].0, "ui-window-42"); // routed by HERMES_UI_SESSION_ID
        assert_eq!(events[1].1, "pane.reveal");
        assert_eq!(events[2].1, "tip.show");
        assert_eq!(events[2].2["side"], json!("bottom"));

        set_desktop_emitter(None);
    }

    /// drive_preview: validation order + payload passthrough through the bridge.
    #[test]
    fn drive_preview_validation_and_dispatch() {
        let _g = lock_test_globals();
        let fake = Arc::new(FakeBridge::new());
        set_desktop_ui_bridge(Some(fake.clone()));

        assert!(run_drive_preview(&json!({"action": "warp"})).contains("action must be one of:"));
        assert!(
            run_drive_preview(&json!({"action": "click"}))
                .contains("needs a ref from action='elements'")
        );
        assert!(
            run_drive_preview(&json!({"action": "type", "ref": "r1"}))
                .contains("type needs the text to enter.")
        );
        assert!(
            run_drive_preview(&json!({"action": "press", "ref": "r1"}))
                .contains("press needs a key")
        );
        assert!(
            run_drive_preview(&json!({"action": "scroll", "to": "middle"}))
                .contains("to must be one of: top, bottom.")
        );
        assert!(
            run_drive_preview(&json!({"action": "elements", "amount": "abc"}))
                .contains("amount and max must be integers.")
        );

        let out = run_drive_preview(&json!({
            "action": "type", "ref": "email", "text": "a@b.c", "submit": true, "max": 25
        }));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ok"].as_bool(),
            Some(true)
        ); // passthrough of the bridge answer
        let payload = fake.act_payload.lock().expect("lock").clone().unwrap();
        assert_eq!(payload["action"], json!("type"));
        assert_eq!(payload["ref"], json!("email"));
        assert_eq!(payload["text"], json!("a@b.c"));
        assert_eq!(payload["submit"].as_bool(), Some(true));
        assert_eq!(payload["max"].as_i64(), Some(25)); // limit → max rename (upstream)
        assert!(payload.get("selector").is_none());

        set_desktop_ui_bridge(None);
    }

    /// set_theme: validation errors are JSON dicts; valid values reach the bridge verbatim.
    #[test]
    fn set_theme_validation_and_apply() {
        let _g = lock_test_globals();
        let fake = Arc::new(FakeBridge::new());
        set_desktop_ui_bridge(Some(fake.clone()));

        // Unknown mode → upstream JSON dict (NOT tool_error), with the available list.
        let out = run_set_theme(&json!({"mode": "neon"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(false));
        assert_eq!(v["error"].as_str().unwrap(), "Unknown mode 'neon'.");
        assert_eq!(v["available"], json!(["light", "dark", "system"]));

        // Unknown accent → JSON dict with swatches + theme.
        let out = run_set_theme(&json!({"accent": "chartreuse"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(false));
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .starts_with("Unknown accent 'chartreuse'")
        );
        assert_eq!(v["available"][0].as_str().unwrap(), "mono");
        assert_eq!(v["available"][8].as_str().unwrap(), "theme");

        // picker + values conflict; unknown picker.
        assert!(
            run_set_theme(&json!({"picker": "accent", "mode": "dark"}))
                .contains("pass picker alone, without values.")
        );
        assert!(
            run_set_theme(&json!({"picker": "layout2"}))
                .contains("picker must be one of: accent, layout.")
        );

        // Valid values → bridge answer passed through; hex accent accepted.
        let out = run_set_theme(&json!({"accent": "#10b981", "mode": "dark"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        let sent = fake.theme_values.lock().expect("lock").clone().unwrap();
        assert_eq!(sent, json!({"accent": "#10b981", "mode": "dark"}));

        set_desktop_ui_bridge(None);
    }

    /// close_terminal: sink wiring + upstream result shapes.
    #[test]
    fn close_terminal_flow() {
        let _g = lock_test_globals();
        assert!(run_close_terminal(&json!({})).contains("process_id is required"));

        let closed = Arc::new(Mutex::new(Vec::<String>::new()));
        let c2 = closed.clone();
        crate::PROCESS_REGISTRY.set_on_close(Some(Arc::new(move |_job, id| {
            c2.lock().expect("lock").push(id.to_string());
            Ok(())
        })));

        let out = run_close_terminal(&json!({"process_id": "sess-7"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"].as_str().unwrap(), "ok");
        assert_eq!(v["closed"].as_str().unwrap(), "sess-7");
        assert!(
            v["note"]
                .as_str()
                .unwrap()
                .contains("The process was not killed")
        );
        assert_eq!(
            closed.lock().expect("lock").clone(),
            vec!["sess-7".to_string()]
        );

        crate::PROCESS_REGISTRY.set_on_close(None);
    }

    /// gui_tour: validation order + field passthrough; read_terminal/read_window_below round-trips.
    #[test]
    fn tour_and_read_pane_round_trips() {
        let _g = lock_test_globals();
        let fake = Arc::new(FakeBridge::new());
        set_desktop_ui_bridge(Some(fake.clone()));

        assert!(run_gui_tour(&json!({"action": "teleport"})).contains("action must be one of:"));
        assert!(
            run_gui_tour(&json!({"action": "show", "surface": "web"}))
                .contains("surface must be one of: app, preview.")
        );
        assert!(
            run_gui_tour(&json!({"action": "start", "preset": "quick", "steps": [{}]}))
                .contains("pass steps or preset, not both")
        );
        assert!(run_gui_tour(&json!({"action": "show"})).contains("show needs a selector"));
        assert!(
            run_gui_tour(&json!({"action": "start", "surface": "preview"}))
                .contains("The built-in tour runs on surface='app'")
        );
        assert!(
            run_gui_tour(&json!({"action": "start", "steps": []}))
                .contains("non-empty steps array")
        );
        assert!(
            run_gui_tour(&json!({"action": "start", "steps": ["nope"]}))
                .contains("steps[0] must be an object.")
        );
        assert!(
            run_gui_tour(&json!({"action": "start", "steps": [{"side": "top"}]}))
                .contains("steps[0] needs a selector and/or title/text.")
        );

        let out = run_gui_tour(&json!({
            "action": "show", "surface": "app", "selector": "#save", "title": "Save", "text": "Saves the file.", "side": "bottom"
        }));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ok"].as_bool(),
            Some(true)
        );
        let fields = fake.tour_fields.lock().expect("lock").clone().unwrap();
        assert_eq!(fields["action"], json!("show"));
        assert_eq!(fields["surface"], json!("app"));
        assert_eq!(fields["selector"], json!("#save"));
        assert_eq!(fields["side"], json!("bottom"));

        // read_terminal: floors + passthrough; non-integer args rejected.
        let out = run_read_terminal(&json!({"start_line": -5, "count": 0}));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ok"].as_bool(),
            Some(true)
        );
        assert_eq!(*fake.terminal_kw.lock().expect("lock"), Some((0, 1))); // max(floor, n)
        assert!(
            run_read_terminal(&json!({"start_line": "abc"}))
                .contains("start_line and count must be integers.")
        );

        // read_window_below: no args, passthrough of the native enumeration answer.
        let out = run_read_window_below(&json!({}));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ok"].as_bool(),
            Some(true)
        );
        assert!(*fake.window_called.lock().expect("lock"));

        // desktop_preview action=read through the bridge.
        let out = run_desktop_preview(&json!({"action": "read", "start": 10, "count": 5}));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ok"].as_bool(),
            Some(true)
        );
        assert_eq!(*fake.preview_kw.lock().expect("lock"), Some((10, 5)));

        set_desktop_ui_bridge(None);
    }

    #[test]
    fn local_fs_path_rejects_http_and_decodes_file_urls() {
        assert_eq!(local_fs_path("https://example.com/a.html"), None);
        assert_eq!(local_fs_path("http://127.0.0.1:8080"), None);
        let decoded = local_fs_path("file:///tmp/my%20dash.html").unwrap();
        assert!(decoded.to_string_lossy().contains("my dash.html"));
    }
}
