//! WP-8.1: Native desktop shell for Hermes Desktop (Tauri v2 / WebView2).
//!
//! Responsibilities:
//! - `acquire_single_instance`: named-mutex single-instance guard; a second launch signals the
//!   running instance to focus its window and exits itself (manual approach — no plugin needed,
//!   works on the windows-gnu toolchain without extra native deps).
//! - `webview2_runtime_installed`: registry probe for the Evergreen WebView2 runtime. If it is
//!   missing we fall back to the standalone browser `--app` window so the app still works.
//! - `run_native_window`: builds the Tauri app, creates the main window at the gateway URL and
//!   runs the event loop on the main thread while the tokio runtime keeps serving HTTP.
//!   WP-8.3b: also installs a minimal native app menu (reload/about/quit) and — when fed with an
//!   attention channel — flashes the taskbar button on turn completion (`flash_window`).
//! - `register_deep_link_protocol` / `stage_deep_link`: per-user `hermes://` protocol registration
//!   plus the pending-link relay; staged links are delivered to the SPA by the focus-watcher thread.
//! - `launch_standalone_window`: the pre-WP-8.1 browser fallback (kept as-is).

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

// Needed for AppHandle::get_webview_window (Manager trait).
use tauri::{Emitter, Manager};

/// Zustand für Tauri-IPC-Commands und Deep-Link-Übergabe ohne JS-eval.
pub struct DesktopShellState {
    pub gateway_url: String,
    pending_deep_link: std::sync::Mutex<Option<(String, String)>>,
}

impl DesktopShellState {
    pub fn new(gateway_url: String) -> Self {
        Self {
            gateway_url,
            pending_deep_link: std::sync::Mutex::new(None),
        }
    }

    pub fn stage_link(&self, route: String, query: String) {
        if let Ok(mut guard) = self.pending_deep_link.lock() {
            *guard = Some((route, query));
        }
    }

    pub fn take_link(&self) -> Option<(String, String)> {
        self.pending_deep_link.lock().ok().and_then(|mut g| g.take())
    }
}

/// Geometrie & URL-Route für eigenständige Multi-Window-Surfaces (`?win=...`).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AuxWindowSpec {
    pub label: &'static str,
    pub title: &'static str,
    pub query: &'static str,
    pub width: f64,
    pub height: f64,
    pub focusable: bool,
    pub always_on_top: bool,
}

/// Reine Zuordnung der Auxiliary-Window-Arten (unit-testbar).
pub fn aux_window_spec(kind: &str) -> Option<AuxWindowSpec> {
    match kind.trim() {
        "quick-entry" | "quick" => Some(AuxWindowSpec {
            label: "quick-entry",
            title: "Hermes Quick Entry",
            query: "win=quick",
            width: 640.0,
            height: 240.0,
            focusable: true,
            always_on_top: true,
        }),
        "pet-overlay" | "overlay" | "pet" => Some(AuxWindowSpec {
            label: "pet-overlay",
            title: "Hermes Begleiter",
            query: "win=overlay",
            width: 260.0,
            height: 260.0,
            focusable: true,
            always_on_top: true,
        }),
        "wake-indicator" | "wake" => Some(AuxWindowSpec {
            label: "wake-indicator",
            title: "Hermes Agent Aktiv",
            query: "win=wake",
            width: 300.0,
            height: 68.0,
            focusable: false,
            always_on_top: true,
        }),
        "lm-monitor" | "monitor" => Some(AuxWindowSpec {
            label: "lm-monitor",
            title: "Hermes — LM Studio Monitor",
            query: "win=monitor",
            width: 1120.0,
            height: 760.0,
            focusable: true,
            always_on_top: false,
        }),
        _ => None,
    }
}

fn open_aux_window_inner(
    app: &tauri::AppHandle,
    gateway_url: &str,
    kind: &str,
) -> Result<bool, String> {
    let spec = aux_window_spec(kind)
        .ok_or_else(|| format!("Unbekanntes Auxiliary-Fenster: {kind}"))?;
    if let Some(existing) = app.get_webview_window(spec.label) {
        let _ = existing.show();
        let _ = existing.unminimize();
        if spec.focusable {
            let _ = existing.set_focus();
        }
        return Ok(true);
    }
    let sep = if gateway_url.contains('?') { '&' } else { '?' };
    let target_url = format!("{gateway_url}{sep}{}", spec.query);
    let parsed = url::Url::parse(&target_url).map_err(|e| format!("Ungültige URL: {e}"))?;
    let is_standalone_tool = spec.label == "lm-monitor";
    let mut builder = tauri::WebviewWindowBuilder::new(
        app,
        spec.label,
        tauri::WebviewUrl::External(parsed),
    )
    .disable_drag_drop_handler()
    .title(spec.title)
    .inner_size(spec.width, spec.height)
    .background_color(tauri::window::Color(15, 23, 42, 255))
    .always_on_top(spec.always_on_top)
    .skip_taskbar(!is_standalone_tool)
    .decorations(is_standalone_tool)
    .resizable(is_standalone_tool)
    .focused(spec.focusable);
    if spec.label == "quick-entry" || is_standalone_tool {
        builder = builder.center();
    }
    let win = builder
        .build()
        .map_err(|e| format!("Fenster konnte nicht geöffnet werden: {e}"))?;
    if !is_standalone_tool {
        let win_clone = win.clone();
        let app_clone = app.clone();
        let is_quick = spec.label == "quick-entry";
        win.on_window_event(move |event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = win_clone.hide();
                if is_quick
                    && let Some(main_win) = app_clone.get_webview_window("main")
                {
                    let _ = main_win.set_focus();
                }
            }
        });
    }
    Ok(true)
}

#[tauri::command]
fn hermes_get_desktop_info(
    app: tauri::AppHandle,
    state: tauri::State<'_, DesktopShellState>,
) -> serde_json::Value {
    let windows: Vec<String> = app.webview_windows().keys().cloned().collect();
    serde_json::json!({
        "ok": true,
        "native_shell": "tauri-v2",
        "platform": std::env::consts::OS,
        "gateway_url": state.gateway_url,
        "windows": windows,
    })
}

#[tauri::command]
fn hermes_take_pending_deep_link(state: tauri::State<'_, DesktopShellState>) -> Option<serde_json::Value> {
    state
        .take_link()
        .map(|(route, query)| serde_json::json!({ "route": route, "query": query }))
}

#[tauri::command]
async fn hermes_open_aux_window(
    app: tauri::AppHandle,
    state: tauri::State<'_, DesktopShellState>,
    kind: String,
) -> Result<bool, String> {
    // Async command: WebView2 window creation MUST NOT block Tauri's main GUI thread on Windows.
    let gateway_url = state.gateway_url.clone();
    tauri::async_runtime::spawn_blocking(move || open_aux_window_inner(&app, &gateway_url, &kind))
        .await
        .map_err(|e| format!("Fenster-Task abgebrochen: {e}"))?
}

fn close_aux_window_inner(app: &tauri::AppHandle, kind: &str) -> Result<bool, String> {
    let spec = aux_window_spec(kind)
        .ok_or_else(|| format!("Unbekanntes Auxiliary-Fenster: {kind}"))?;
    if let Some(w) = app.get_webview_window(spec.label) {
        let _ = w.hide();
        if matches!(spec.label, "quick-entry" | "pet-overlay" | "wake-indicator") {
            if spec.label == "quick-entry"
                && let Some(main_win) = app.get_webview_window("main")
            {
                let _ = main_win.set_focus();
            }
            // Nur verstecken statt synchronem WebView2-Teardown: verhindert das weiße Geister-Fenster
            // auf Windows und macht das erneute Öffnen sofortig.
            return Ok(true);
        }
        let app_clone = app.clone();
        let label = spec.label.to_string();
        let _ = app.run_on_main_thread(move || {
            if let Some(win) = app_clone.get_webview_window(&label)
                && win.close().is_err()
            {
                let _ = win.destroy();
            }
        });
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
async fn hermes_close_aux_window(app: tauri::AppHandle, kind: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || close_aux_window_inner(&app, &kind))
        .await
        .map_err(|e| format!("Fenster-Close-Task abgebrochen: {e}"))?
}

#[tauri::command]
fn hermes_relay_quick_prompt(
    app: tauri::AppHandle,
    prompt: String,
    target: String,
) -> Result<(), String> {
    app.emit_to(
        "main",
        "hermes:quick-entry:submit",
        serde_json::json!({ "prompt": prompt, "target": target }),
    )
    .map_err(|e| e.to_string())?;
    if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.show();
        let _ = main_win.unminimize();
    }
    Ok(())
}

/// Raw Win32 handle that is safe to move across threads (kernel handles are process-wide and
/// may be used from any thread). Access via `get()` — direct field access inside a closure would
/// trigger disjoint capture of the raw pointer itself (edition 2021+), losing Send.
pub struct RawHandle(*mut std::ffi::c_void);
unsafe impl Send for RawHandle {}

impl RawHandle {
    fn get(&self) -> *mut std::ffi::c_void {
        self.0
    }
}

// ── Windows FFI (raw kernel32/advapi32 — no extra crate dependencies) ────────────────────────

#[cfg(windows)]
mod win {
    #![allow(non_snake_case, non_camel_case_types)]
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;

    pub type Handle = *mut c_void;

    // NOTE (windows-gnu/mingw): kernel32 + advapi32 symbols below resolve via the transitive
    // link attributes of our Tauri dependency tree — this worked before WP-8.3b and must stay
    // that way. user32 is NOT transitively linked, so FlashWindowExW lives in its own attributed
    // extern block (empty #[link] blocks emit no -l on this toolchain).

    unsafe extern "system" {
        pub fn CreateMutexW(
            lp_mutex_attributes: *const c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> Handle;
        pub fn CreateEventW(
            lp_event_attributes: *const c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;
        pub fn SetEvent(h_event: Handle) -> i32;
        pub fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        pub fn GetLastError() -> u32;
        pub fn RegOpenKeyExW(
            hkey: Handle,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Handle,
        ) -> u32;
        pub fn RegCloseKey(hkey: Handle) -> u32;
        pub fn RegQueryValueExW(
            hkey: Handle,
            lp_value_name: *const u16,
            lp_reserved: *mut c_void,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> u32;
        // WP-8.3b: deep-link protocol registration + pending-link relay (per-user HKCU, no admin).
        pub fn RegCreateKeyExW(
            hkey: Handle,
            lp_sub_key: *const u16,
            ul_reserved: u32,
            lp_class: *const u16, // NULL = keine Key-Klasse (vor dwOptions! — 9-Parameter-API)
            dw_options: u32,      // REG_OPTION_NON_VOLATILE = 0
            sam_desired: u32,
            lp_security_attributes: *const c_void, // NULL für Registry-Zugriff
            phk_result: *mut Handle,
            lpdw_disposition: *mut u32,
        ) -> i32;
        pub fn RegSetValueExW(
            hkey: Handle,
            lp_value_name: *const u16,
            ul_reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> u32;
        pub fn RegDeleteValueW(hkey: Handle, lp_value_name: *const u16) -> u32;
        // WP-8.3b: runtime symbol resolution for the taskbar flash (see `flash_window` — this host's
        // mingw-w64 ships an incomplete user32 import library, so FlashWindowExW cannot be linked).
        pub fn GetModuleHandleW(lp_module_name: *const u16) -> Handle;
        pub fn LoadLibraryW(lp_lib_name: *const u16) -> Handle;
        pub fn FreeLibrary(h_lib_module: Handle) -> i32;
        // ACHTUNG: GetProcAddress erwartet einen ANSI-Exportnamen (LPCSTR), keine Wide-Zeichenfolge —
        // ein UTF-16-Puffer würde beim ersten NUL abgebrochen werden und nie auflösen.
        pub fn GetProcAddress(h_module: Handle, lp_proc_name: *const u8) -> *mut c_void;
    }

    pub const ERROR_ALREADY_EXISTS: u32 = 183;
    pub const WAIT_OBJECT_0: u32 = 0x0000_0000;
    pub const WAIT_TIMEOUT: u32 = 0x0000_0102;
    pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
    pub const HKEY_LOCAL_MACHINE: Handle = 0x8000_0002usize as *mut c_void;
    pub const HKEY_CURRENT_USER: Handle = 0x8000_0001usize as *mut c_void;
    pub const KEY_READ: u32 = 0x0002_0019;
    pub const KEY_SET_VALUE: u32 = 0x0002;
    pub const REG_SZ: u32 = 1;

    /// UTF-16 encode a string with trailing NUL (for wide Win32 APIs).
    pub fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
}

// ── Single instance (named mutex + focus-request event) ──────────────────────────────────────

/// Keeps the single-instance mutex alive for the process lifetime (the kernel releases the
/// named objects on process exit, which is exactly when we want the lock to go away).
pub struct SingleInstanceGuard {
    #[allow(dead_code)]
    mutex: *mut std::ffi::c_void,
    /// Auto-reset event that second launches signal to ask us to focus our window.
    pub focus_event: *mut std::ffi::c_void,
}

/// Try to become the single running instance.
///
/// Returns `Err(())` when another instance already runs — in that case the focus-request event
/// has been signaled so the first instance raises its window, and this process should exit.
pub fn acquire_single_instance() -> Result<SingleInstanceGuard, ()> {
    #[cfg(windows)]
    {
        let mutex_name = win::to_wide("Global\\HermesDesktop.SingleInstance");
        let mutex = unsafe { win::CreateMutexW(std::ptr::null(), 1, mutex_name.as_ptr()) };
        if mutex.is_null() {
            // Cannot enforce single-instance (e.g. restricted environment) — continue without it.
            return Ok(SingleInstanceGuard {
                mutex: std::ptr::null_mut(),
                focus_event: std::ptr::null_mut(),
            });
        }
        let already_running = unsafe { win::GetLastError() } == win::ERROR_ALREADY_EXISTS;

        let event_name = win::to_wide("Global\\HermesDesktop.FocusRequest");
        // Auto-reset, initially unsignaled. CreateEventW opens the existing event when present.
        let focus_event = unsafe { win::CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr()) };

        if already_running {
            // Ask the running instance to focus its window, then bail out.
            if !focus_event.is_null() {
                unsafe { win::SetEvent(focus_event) };
            }
            return Err(());
        }
        Ok(SingleInstanceGuard { mutex, focus_event })
    }
    #[cfg(not(windows))]
    {
        // Single-instance enforcement is Windows-only (named mutexes). Other platforms: no-op.
        Ok(SingleInstanceGuard {
            mutex: std::ptr::null_mut(),
            focus_event: std::ptr::null_mut(),
        })
    }
}

/// Spawn a background thread that waits for focus requests and invokes `on_focus`.
/// WP-8.3b: additionally calls `on_idle` on every 500 ms tick without a pending signal — used to
/// poll the staged deep-link relay, which also covers cold starts where nobody signals the event.
#[cfg(windows)]
pub fn spawn_focus_watcher(
    focus_event: RawHandle,
    mut on_focus: impl FnMut() + Send + 'static,
    mut on_idle: impl FnMut() + Send + 'static,
) {
    if focus_event.get().is_null() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("hermes-focus-watcher".into())
        .spawn(move || {
            loop {
                // Auto-reset event: a signal wakes us exactly once.
                let status = unsafe { win::WaitForSingleObject(focus_event.get(), 500) };
                if status == win::WAIT_OBJECT_0 {
                    on_focus();
                } else if status == win::WAIT_TIMEOUT {
                    on_idle(); // WP-8.3b: deep-link relay poll (no focus request this tick).
                } else if status == win::WAIT_FAILED {
                    break;
                }
            }
        });
}

#[cfg(not(windows))]
pub fn spawn_focus_watcher(
    _focus_event: RawHandle,
    _on_focus: impl FnMut() + Send + 'static,
    _on_idle: impl FnMut() + Send + 'static,
) {
}

// ── WP-8.3b: Deep links (rusty-hermes://) — protocol registration + pending-link relay ───────

/// Parse a `rusty-hermes://` (or `rusty_hermes://`) deep link into `(route, raw_query)` for the
/// SPA hook (`window.__hermesDeepLink(route, query)`). Does not claim `hermes://`, keeping the
/// upstream Python/Electron Hermes protocol completely separate;
/// e.g. `rusty-hermes://chat?session=abc&new=1` → `("chat", "session=abc&new=1")`.
pub fn parse_deep_link(link: &str) -> Option<(String, String)> {
    let rest = link
        .strip_prefix("rusty-hermes://")
        .or_else(|| link.strip_prefix("rusty_hermes://"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    // Route host up to the first '?' or '/'; everything after '?' is the raw query.
    let (host, query) = match rest.find(['?', '/']) {
        Some(i) => (&rest[..i], rest[i..].trim_start_matches('?')),
        None => (rest, ""),
    };
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some((host.to_string(), query.to_string()))
}

/// Idempotently register the `rusty-hermes://` protocol for the current user (HKCU — no admin rights).
/// Points the command handler at our own executable with `%1`.
#[cfg(windows)]
pub fn register_deep_link_protocol() {
    let exe = match std::env::current_exe() {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => {
            eprintln!("⚠ Deep-Link-Registrierung übersprungen (Exe-Pfad unbekannt: {e}).");
            return;
        }
    };
    let mut hkey = std::ptr::null_mut();
    let mut disposition = 0u32;
    let sub_key = win::to_wide(r"Software\Classes\rusty-hermes");
    let created = unsafe {
        win::RegCreateKeyExW(
            win::HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,                // Reserved
            std::ptr::null(), // lpClass: NULL
            0,                // dwOptions: REG_OPTION_NON_VOLATILE
            win::KEY_READ | win::KEY_SET_VALUE,
            std::ptr::null(), // lpSecurityAttributes: NULL
            &mut hkey,
            &mut disposition,
        ) == 0
            && !hkey.is_null()
    };
    if created {
        // Nicht-destruktiv: eine vorhandene Registrierung einer ANDEREN Anwendung bleibt unverändert —
        // wir übernehmen das Protokoll nur, wenn es frei ist oder bereits auf unsere Exe zeigt.
        let existing_cmd = read_default_value(r"Software\Classes\rusty-hermes\shell\open\command");
        // Let-Chain (Edition 2024): fremde Registrierung → Guard.
        if let Some(existing) = &existing_cmd
            && !existing.is_empty()
            && !existing
                .to_lowercase()
                .contains(&exe.replace('\\', "/").to_lowercase())
            && !existing.to_lowercase().contains(&exe.to_lowercase())
        {
            println!(
                "ℹ Deep-Link-Protokoll rusty-hermes:// ist bereits durch eine andere Anwendung registriert ({}). Bestehende Zuordnung bleibt unverändert.",
                existing
            );
            let _ = unsafe { win::RegCloseKey(hkey) };
            return;
        }
        let set = |name: &str, value: &str| -> bool {
            let v_name = win::to_wide(name);
            let v_data = win::to_wide(value); // includes trailing NUL
            unsafe {
                win::RegSetValueExW(
                    hkey,
                    v_name.as_ptr(),
                    0,
                    win::REG_SZ,
                    v_data.as_ptr() as *const u8,
                    (v_data.len() * 2) as u32,
                ) == 0
            }
        };
        let _ = set("", "URL:Rusty Hermes Deep Link"); // human-readable protocol label
        let _ = set("URL Protocol", "");
    } else {
        eprintln!("⚠ Deep-Link-Registrierung fehlgeschlagen (Registry-Key nicht erstellbar).");
        return;
    }
    if unsafe { win::RegCloseKey(hkey) } != 0 {
        // Best effort — the values below still succeed via a fresh open.
    }

    let mut hopen = std::ptr::null_mut();
    let sub_open = win::to_wide(r"Software\Classes\rusty-hermes\shell\open\command");
    let opened = unsafe {
        win::RegCreateKeyExW(
            win::HKEY_CURRENT_USER,
            sub_open.as_ptr(),
            0,                // Reserved
            std::ptr::null(), // lpClass: NULL
            0,                // dwOptions: REG_OPTION_NON_VOLATILE
            win::KEY_READ | win::KEY_SET_VALUE,
            std::ptr::null(), // lpSecurityAttributes: NULL
            &mut hopen,
            &mut disposition,
        ) == 0
            && !hopen.is_null()
    };
    if opened {
        let command = format!("\"{exe}\" \"%1\"");
        let v_name = win::to_wide(""); // default value: the command line
        let v_data = win::to_wide(&command);
        let ok = unsafe {
            win::RegSetValueExW(
                hopen,
                v_name.as_ptr(),
                0,
                win::REG_SZ,
                v_data.as_ptr() as *const u8,
                (v_data.len() * 2) as u32,
            ) == 0
        };
        let _ = unsafe { win::RegCloseKey(hopen) };
        println!(
            "✔ Deep-Link-Protokoll rusty-hermes:// registriert ({}).",
            if ok { "OK" } else { "teilweise" }
        );
    }
}

#[cfg(not(windows))]
pub fn register_deep_link_protocol() {}

/// Read a key's default REG_SZ value under HKCU — `None` when absent or not a string.
#[cfg(windows)]
fn read_default_value(key_path: &str) -> Option<String> {
    let mut hkey = std::ptr::null_mut();
    let sub_key = win::to_wide(key_path);
    if unsafe {
        win::RegOpenKeyExW(
            win::HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,
            win::KEY_READ,
            &mut hkey,
        )
    } != 0
        || hkey.is_null()
    {
        return None;
    }
    let v_name = win::to_wide(""); // Default-Wert
    let mut size = 8192u32;
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        win::RegQueryValueExW(
            hkey,
            v_name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            &mut size,
        ) == 0
    };
    let _ = unsafe { win::RegCloseKey(hkey) };
    if !ok || size == 0 {
        return None;
    }
    // REG_SZ: wide bytes; trailing NUL-Paare streichen.
    let mut end = size as usize;
    while end >= 2 && buf[end - 1] == 0 && buf[end - 2] == 0 {
        end -= 2;
    }
    if end == 0 {
        return None;
    }
    // Wide-Bytes korrekt paarisweise decodieren (je Codepoint 2 Bytes nacheinander).
    let wide: Vec<u16> = (0..end / 2)
        .map(|i| u16::from_le_bytes([buf[2 * i], buf[2 * i + 1]]))
        .collect();
    Some(String::from_utf16_lossy(&wide))
}

/// Stage a deep link for the running first instance via a per-user registry value.
/// The first instance's shell watcher polls this key and clears it after delivery —
/// so the same path covers both "second launch relay" and "cold start with link arg".
#[cfg(windows)]
pub fn stage_deep_link(link: &str) {
    let mut hkey = std::ptr::null_mut();
    let mut disposition = 0u32;
    let sub_key = win::to_wide(r"Software\Hermes Desktop");
    if unsafe {
        win::RegCreateKeyExW(
            win::HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,                // Reserved
            std::ptr::null(), // lpClass: NULL
            0,                // dwOptions: REG_OPTION_NON_VOLATILE
            win::KEY_READ | win::KEY_SET_VALUE,
            std::ptr::null(), // lpSecurityAttributes: NULL
            &mut hkey,
            &mut disposition,
        ) != 0
    } || hkey.is_null()
    {
        return;
    }
    let v_name = win::to_wide("PendingDeepLink");
    let v_data = win::to_wide(link);
    unsafe {
        win::RegSetValueExW(
            hkey,
            v_name.as_ptr(),
            0,
            win::REG_SZ,
            v_data.as_ptr() as *const u8,
            (v_data.len() * 2) as u32,
        );
        let _ = win::RegCloseKey(hkey);
    }
}

#[cfg(not(windows))]
pub fn stage_deep_link(_link: &str) {}

/// Read and clear the staged deep link (called by the shell watcher every tick).
#[cfg(windows)]
fn take_pending_deep_link() -> Option<String> {
    let mut hkey = std::ptr::null_mut();
    let sub_key = win::to_wide(r"Software\Hermes Desktop");
    // WICHTIG: KEY_SET_VALUE ist Pflicht — RegDeleteValueW schlägt auf reinen READ-Handles mit
    // ERROR_ACCESS_DENIED fehl (Probe-verifiziert), und der Wert würde sonst JEDEM Watcher-Tick
    // erneut abgeholt und geliefert.
    if unsafe {
        win::RegOpenKeyExW(
            win::HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,
            win::KEY_READ | win::KEY_SET_VALUE,
            &mut hkey,
        )
    } != 0
        || hkey.is_null()
    {
        return None;
    }
    let v_name = win::to_wide("PendingDeepLink");
    let mut size = 8192u32;
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        win::RegQueryValueExW(
            hkey,
            v_name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            &mut size,
        ) == 0
    };
    let value = if ok {
        // REG_SZ: wide bytes; strip a trailing NUL pair if present.
        let mut end = size as usize;
        while end >= 2 && buf[end - 1] == 0 && buf[end - 2] == 0 {
            end -= 2;
        }
        // Wide-Bytes korrekt paarisweise decodieren (je Codepoint 2 Bytes nacheinander).
        let wide: Vec<u16> = (0..end / 2)
            .map(|i| u16::from_le_bytes([buf[2 * i], buf[2 * i + 1]]))
            .collect();
        String::from_utf16_lossy(&wide)
    } else {
        String::new()
    };
    if !value.is_empty() {
        // rc gecheckt: fehlgeschlagene Deletion würde sonst im nächsten Tick erneut ausliefern.
        let deleted = unsafe { win::RegDeleteValueW(hkey, v_name.as_ptr()) } == 0;
        if !deleted {
            eprintln!(
                "⚠ PendingDeepLink konnte nicht gelöscht werden — Link bleibt bis zum nächsten Cleanup bestehen."
            );
        }
    }
    let _ = unsafe { win::RegCloseKey(hkey) };
    (!value.is_empty()).then_some(value)
}

#[cfg(not(windows))]
fn take_pending_deep_link() -> Option<String> {
    None
}

/// Deliver a staged deep link into the SPA via Tauri IPC events + authenticated gateway event bus
/// (works with `withGlobalTauri: false` and never invokes `WebviewWindow::eval`), while staging
/// the link in `DesktopShellState` for cold-start pickup.
fn deliver_deep_link(handle: &tauri::AppHandle, link: &str) {
    let Some((route, query)) = parse_deep_link(link) else {
        eprintln!("⚠ Unbekanntes Deep-Link-Format (ignoriert): {link}");
        return;
    };
    if let Some(state) = handle.try_state::<DesktopShellState>() {
        state.stage_link(route.clone(), query.clone());
    }
    if let Some(main_win) = handle.get_webview_window("main") {
        let _ = main_win.show();
        let _ = main_win.unminimize();
        let _ = main_win.set_focus();
        let payload = serde_json::json!({ "url": link, "route": route, "query": query });
        let _ = handle.emit_to("main", "hermes:deep-link", payload.clone());
        let _ = hermes_gateway::desktop_bridge::emit_shell_event("shell.deep_link", &payload);
        println!("🔗 Deep-Link an SPA geliefert: {link}");
    } else {
        stage_deep_link(link); // window not (re)created yet — retry shortly
    }
}

/// Flash the taskbar button + caption of `hwnd` (native attention signal, WP-8.3b).
/// Honest seam: a lightweight Win32 flash — full toast notifications would need a plugin or
/// ~200 lines of COM plumbing and are intentionally deferred.
#[cfg(windows)]
pub fn flash_window(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    // Runtime-Auflösung (statisches Linken schlägt fehl, weil die mingw-w64-Importlib unvollständig
    // ist). WICHTIG: dieser Hosts System32\user32.dll ist modifiziert — sie enthält KEINE
    // FlashWindowEx*-Exports mehr (dreifach verifiziert: GetProcAddress err 127, Byte-Scan der DLL,
    // .NET-P-Invoke-Fehler), wohl aber `FlashWindow`. Wir nutzen daher die ältere API mit identischer
    // Wirkung für uns (Caption + Taskbar-Button des eigenen Fensters blinken lassen).
    let dll = win::to_wide("user32.dll");
    let (hmod, owned_ref) = {
        // SAFETY: `dll` is a NUL-terminated UTF-16 string. `GetModuleHandleW` returns the loaded
        // module handle without incrementing its reference count.
        let existing = unsafe { win::GetModuleHandleW(dll.as_ptr()) };
        if !existing.is_null() {
            (existing, false)
        } else {
            // SAFETY: `dll` is a NUL-terminated UTF-16 string; any non-null handle acquired via
            // `LoadLibraryW` is paired with `FreeLibrary` before returning so refcounts never leak.
            (unsafe { win::LoadLibraryW(dll.as_ptr()) }, true)
        }
    };
    if hmod.is_null() {
        return; // user32 not loaded — cannot happen in a GUI process, but stay safe.
    }
    // GetProcAddress erwartet ANSI (LPCSTR); der Exportname ist reines ASCII.
    let name = b"FlashWindow\0";
    // SAFETY: `hmod` is a valid non-null module handle and `name` is NUL-terminated ASCII.
    let proc = unsafe { win::GetProcAddress(hmod, name.as_ptr()) };
    if proc.is_null() {
        if owned_ref {
            // SAFETY: `hmod` was acquired via `LoadLibraryW` above and is non-null.
            unsafe {
                win::FreeLibrary(hmod);
            }
        }
        eprintln!("⚠ FlashWindow nicht auflösbar — Taskbar-Flash deaktiviert.");
        return;
    }
    // SAFETY: The resolved `user32.dll` export matches the Win32 `FlashWindow(HWND, BOOL)` ABI:
    // `BOOL WINAPI FlashWindow(HWND hWnd, BOOL bInvert)` (`extern "system"` taking 2 parameters:
    // `HWND` as `*mut c_void` and `BOOL` as `i32`, returning `BOOL` as `i32`). Function pointers
    // and data pointers share size/alignment on Windows targets, and `proc` is verified non-null.
    let flash = unsafe {
        std::mem::transmute::<
            *const std::ffi::c_void,
            unsafe extern "system" fn(*mut std::ffi::c_void, i32) -> i32,
        >(proc as *const std::ffi::c_void)
    };
    // SAFETY: `flash` points to `user32!FlashWindow` with matching 2-parameter Win32 ABI.
    // `hwnd` is non-zero and `bInvert = 1` (TRUE) flashes the caption/taskbar button once.
    unsafe {
        flash(hwnd as *mut std::ffi::c_void, 1);
    }
    if owned_ref {
        // SAFETY: `hmod` was acquired via `LoadLibraryW` above and is no longer referenced.
        unsafe {
            win::FreeLibrary(hmod);
        }
    }
}

#[cfg(not(windows))]
pub fn flash_window(_hwnd: isize) {}

/// Structured attention payload parsed from gateway event-bus JSON frames (`approval_pending`,
/// `clarify_pending`, `turn_complete`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionNotification {
    pub event_type: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub urgent: bool,
    pub tool_name: Option<String>,
    pub risk_level: Option<String>,
    pub id: Option<String>,
}

fn truncate_clean(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

/// Escapes XML special characters and strips control chars (< 0x20 except `\n`) for Toast XML.
pub fn escape_toast_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\n' => out.push('\n'),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Parses an event-bus frame into a structured [`AttentionNotification`].
pub fn parse_attention_notification(frame: &str) -> AttentionNotification {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(frame) {
        let ev = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
        match ev {
            "approval_pending" => {
                let tool = v.get("tool_name").and_then(|s| s.as_str()).unwrap_or("tool");
                let summary = v
                    .get("explanation")
                    .and_then(|s| s.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| v.get("input_summary").and_then(|s| s.as_str()))
                    .unwrap_or("Freigabe durch Nutzer erforderlich");
                let risk_raw = v.get("risk_level").and_then(|s| s.as_str()).unwrap_or("medium");
                let risk_lower = risk_raw.to_ascii_lowercase();
                let risk_de = match risk_lower.as_str() {
                    "critical" | "high" => "hoch",
                    "medium" => "mittel",
                    "low" => "niedrig",
                    other => other,
                };
                let id = v.get("id").and_then(|s| s.as_str()).map(str::to_string);
                return AttentionNotification {
                    event_type: "approval_pending".to_string(),
                    kind: "Freigabe erforderlich".to_string(),
                    title: format!("Rainbow Hermes — Freigabe ({risk_de})"),
                    body: truncate_clean(&format!("Tool: {tool}\n{summary}"), 180),
                    urgent: true,
                    tool_name: Some(tool.to_string()),
                    risk_level: Some(risk_raw.to_string()),
                    id,
                };
            }
            "clarify_pending" => {
                let q = v
                    .get("questions")
                    .and_then(|q| q.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|item| {
                        item.as_str()
                            .or_else(|| item.get("question").and_then(|s| s.as_str()))
                            .or_else(|| item.get("prompt").and_then(|s| s.as_str()))
                    })
                    .unwrap_or("Der Agent wartet auf deine Rückmeldung.");
                let id = v.get("id").and_then(|s| s.as_str()).map(str::to_string);
                return AttentionNotification {
                    event_type: "clarify_pending".to_string(),
                    kind: "Rückfrage".to_string(),
                    title: "Rainbow Hermes — Rückfrage".to_string(),
                    body: truncate_clean(q, 180),
                    urgent: true,
                    tool_name: None,
                    risk_level: None,
                    id,
                };
            }
            "turn_complete" => {
                let preview = v
                    .get("response")
                    .and_then(|s| s.as_str())
                    .and_then(|txt| txt.lines().find(|l| !l.trim().is_empty()))
                    .map(|line| truncate_clean(line, 140))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Der Agent hat die Aufgabe abgeschlossen.".to_string());
                return AttentionNotification {
                    event_type: "turn_complete".to_string(),
                    kind: "Turn abgeschlossen".to_string(),
                    title: "Rainbow Hermes — Antwort fertig".to_string(),
                    body: preview,
                    urgent: false,
                    tool_name: None,
                    risk_level: None,
                    id: None,
                };
            }
            _ => {}
        }
    }

    if frame.contains("approval_pending") {
        AttentionNotification {
            event_type: "approval_pending".to_string(),
            kind: "Freigabe erforderlich".to_string(),
            title: "Rainbow Hermes — Freigabe erforderlich".to_string(),
            body: "Ein Tool-Aufruf wartet auf deine Bestätigung.".to_string(),
            urgent: true,
            tool_name: None,
            risk_level: None,
            id: None,
        }
    } else if frame.contains("clarify_pending") {
        AttentionNotification {
            event_type: "clarify_pending".to_string(),
            kind: "Rückfrage".to_string(),
            title: "Rainbow Hermes — Rückfrage".to_string(),
            body: "Der Agent wartet auf deine Antwort.".to_string(),
            urgent: true,
            tool_name: None,
            risk_level: None,
            id: None,
        }
    } else if frame.contains("turn_complete") {
        AttentionNotification {
            event_type: "turn_complete".to_string(),
            kind: "Turn abgeschlossen".to_string(),
            title: "Rainbow Hermes — Antwort fertig".to_string(),
            body: "Der Agent hat die Aufgabe abgeschlossen.".to_string(),
            urgent: false,
            tool_name: None,
            risk_level: None,
            id: None,
        }
    } else {
        AttentionNotification {
            event_type: "activity".to_string(),
            kind: "Aktivität".to_string(),
            title: "Rainbow Hermes".to_string(),
            body: "Neue Aktivität im Agent-Stream.".to_string(),
            urgent: false,
            tool_name: None,
            risk_level: None,
            id: None,
        }
    }
}

/// Shows a native Windows 10/11 Toast Notification asynchronously without creating a console window.
#[cfg(windows)]
pub fn show_windows_toast(title: &str, body: &str) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let esc_title = escape_toast_xml(title);
    let esc_body = escape_toast_xml(body);
    let script = r#"
try {
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $t = $env:HERMES_TOAST_TITLE
    $b = $env:HERMES_TOAST_BODY
    $xmlStr = "<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text><text placement='attribution'>Rainbow Hermes</text></binding></visual></toast>"
    $doc = New-Object Windows.Data.Xml.Dom.XmlDocument
    $doc.LoadXml($xmlStr)
    $toast = [Windows.UI.Notifications.ToastNotification]::new($doc)
    $aumid = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid).Show($toast)
} catch {}
"#;
    let _ = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
        .env("HERMES_TOAST_TITLE", esc_title)
        .env("HERMES_TOAST_BODY", esc_body)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(not(windows))]
pub fn show_windows_toast(title: &str, body: &str) {
    let _ = std::process::Command::new("notify-send")
        .args(["--app-name=Rainbow Hermes", title, body])
        .spawn();
}

// ── WebView2 runtime detection (registry probe) ───────────────────────────────────────────────

/// Probe the registry for an installed Evergreen WebView2 runtime (machine or user scope).
/// Mirrors Microsoft's documented detection keys; a non-empty `pv` value marks an install.
#[cfg(windows)]
pub fn webview2_runtime_installed() -> bool {
    const CLIENTS: &str = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

    fn key_has_pv(hkey: win::Handle, subkey: &str) -> bool {
        let wide_sub = win::to_wide(subkey);
        let mut h = std::ptr::null_mut();
        if unsafe { win::RegOpenKeyExW(hkey, wide_sub.as_ptr(), 0, win::KEY_READ, &mut h) } != 0 {
            return false;
        }
        let name = win::to_wide("pv");
        let mut buf = [0u8; 64];
        let mut size = buf.len() as u32;
        let rc = unsafe {
            win::RegQueryValueExW(
                h,
                name.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        let ok = rc == 0 && size > 0;
        unsafe { win::RegCloseKey(h) };
        ok
    }

    [
        (
            win::HKEY_LOCAL_MACHINE,
            format!("SOFTWARE\\WOW6432Node\\{CLIENTS}"),
        ),
        (win::HKEY_LOCAL_MACHINE, format!("SOFTWARE\\{CLIENTS}")),
        (win::HKEY_CURRENT_USER, format!("Software\\{CLIENTS}")),
    ]
    .iter()
    .any(|(root, sub)| key_has_pv(*root, sub))
}

#[cfg(not(windows))]
pub fn webview2_runtime_installed() -> bool {
    // Non-Windows: no WebView2 runtime concept — let the native window attempt proceed.
    true
}

// ── Standalone browser fallback (pre-WP-8.1 behavior, kept as-is) ────────────────────────────

/// Öffnet die Desktop-Anwendung als echtes eigenständiges App-Fenster (ohne Browser-Tabs, URL-Leiste etc.)
pub fn launch_standalone_window(url: &str) {
    let app_arg = format!("--app={}", url);

    #[cfg(windows)]
    let candidates: Vec<String> = vec![
        // 1. Google Chrome (bevorzugter nativer Standard-Browser)
        r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe".to_string(),
        format!(
            r"{}\Google\Chrome\Application\chrome.exe",
            std::env::var("LOCALAPPDATA").unwrap_or_default()
        ),
        // 2. Brave Browser
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe".to_string(),
        format!(
            r"{}\BraveSoftware\Brave-Browser\Application\brave.exe",
            std::env::var("LOCALAPPDATA").unwrap_or_default()
        ),
        // 3. Microsoft Edge
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string(),
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe".to_string(),
    ];

    #[cfg(not(windows))]
    let candidates: Vec<String> = vec![
        "google-chrome".to_string(),
        "chromium".to_string(),
        "chromium-browser".to_string(),
        "brave-browser".to_string(),
        "microsoft-edge".to_string(),
    ];

    let mut launched = false;
    for path_str in &candidates {
        #[cfg(windows)]
        let exists = std::path::Path::new(path_str).exists();
        #[cfg(not(windows))]
        let exists = true;

        if exists {
            let res = Command::new(path_str)
                .args([&app_arg, "--window-size=1200,820", "--no-first-run"])
                .spawn();
            if let Ok(mut child) = res {
                std::thread::sleep(std::time::Duration::from_millis(150));
                match child.try_wait() {
                    Ok(Some(status)) if !status.success() => {
                        continue;
                    }
                    _ => {
                        println!("✔ Eigenständiges App-Fenster gestartet via: {}", path_str);
                        launched = true;
                        break;
                    }
                }
            }
        }
    }

    if !launched {
        println!("ℹ Starte Desktop im Standard-Browser...");
        let _ = open::that(url);
    }
}

// ── Native Tauri window runner ────────────────────────────────────────────────────────────────

/// Runs the native Tauri/WebView2 shell for the given gateway URL. Blocks until the app exits
/// (window closed). Returns `true` on a normal exit, or `false` when it fell back to a browser
/// window — in which case the caller must keep serving HTTP in the foreground.
///
/// `gateway_base_url` is the clean loopback origin (`http://127.0.0.1:<port>`, without query token)
/// used for auxiliary windows (which share the WebView2 `HttpOnly` cookie), while `bootstrap_url`
/// is loaded into the initial main window to mint the session cookie via `/api/auth/bootstrap`.
pub fn run_native_window(
    gateway_base_url: &str,
    bootstrap_url: &str,
    single_instance: Option<&SingleInstanceGuard>,
    // WP-8.3b: attention frames mirrored from the tokio event bus (None in fallback paths).
    notify_rx: Option<std::sync::mpsc::Receiver<String>>,
) -> bool {
    let fallback = std::sync::Arc::new(AtomicBool::new(false));
    let gateway_base_owned = gateway_base_url.to_string();
    let bootstrap_owned = bootstrap_url.to_string();

    // The WebView loads the bootstrap URL directly (the embedded SPA is served by axum).
    let webview_url = match url::Url::parse(&bootstrap_owned) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("⚠ Ungültige Gateway-URL ({e}) — Browser-Fallback.");
            fallback.store(true, Ordering::SeqCst);
            launch_standalone_window(&bootstrap_owned);
            return false;
        }
    };

    // Extract the focus-event handle before moving into the setup closure (the guard itself is
    // !Send/!Sync due to raw pointers and must not cross thread boundaries).
    let focus_event = single_instance.map(|g| RawHandle(g.focus_event));
    let fallback_setup = fallback.clone();

    let app_result = tauri::Builder::default()
        .manage(DesktopShellState::new(gateway_base_owned.clone()))
        .invoke_handler(tauri::generate_handler![
            hermes_get_desktop_info,
            hermes_take_pending_deep_link,
            hermes_open_aux_window,
            hermes_close_aux_window,
            hermes_relay_quick_prompt,
        ])
        .setup(move |app_handle| {
            let handle = app_handle.handle();

            // Register authenticated loopback HTTP bridge (`/api/desktop/*`) so the SPA can
            // trigger native Tauri window actions with `withGlobalTauri: false`.
            let bridge_handle = handle.clone();
            let gw_url = gateway_base_owned.clone();
            hermes_gateway::desktop_bridge::register_desktop_bridge(std::sync::Arc::new(
                move |action: &str, payload: serde_json::Value| -> Result<serde_json::Value, String> {
                    match action {
                        "open_aux_window" => {
                            let kind = payload
                                .get("kind")
                                .and_then(|v| v.as_str())
                                .ok_or_else(|| "Fehlendes Feld: kind".to_string())?;
                            let opened = open_aux_window_inner(&bridge_handle, &gw_url, kind)?;
                            Ok(serde_json::json!({ "ok": opened, "kind": kind }))
                        }
                        "close_aux_window" => {
                            let kind = payload
                                .get("kind")
                                .and_then(|v| v.as_str())
                                .ok_or_else(|| "Fehlendes Feld: kind".to_string())?;
                            let closed = close_aux_window_inner(&bridge_handle, kind)?;
                            Ok(serde_json::json!({
                                "ok": closed,
                                "fallback": !closed,
                                "kind": kind,
                            }))
                        }
                        "relay_quick_prompt" => {
                            let prompt = payload
                                .get("prompt")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let target = payload
                                .get("target")
                                .and_then(|v| v.as_str())
                                .unwrap_or("current")
                                .to_string();
                            let _ = bridge_handle.emit_to(
                                "main",
                                "hermes:quick-entry:submit",
                                serde_json::json!({ "prompt": prompt, "target": target }),
                            );
                            if let Some(main_win) = bridge_handle.get_webview_window("main") {
                                let _ = main_win.show();
                                let _ = main_win.unminimize();
                            }
                            Ok(serde_json::json!({ "ok": true }))
                        }
                        "get_desktop_info" => {
                            let windows: Vec<String> =
                                bridge_handle.webview_windows().keys().cloned().collect();
                            Ok(serde_json::json!({
                                "ok": true,
                                "native_shell": "tauri-v2-http-bridge",
                                "with_global_tauri": false,
                                "platform": std::env::consts::OS,
                                "gateway_url": gw_url,
                                "windows": windows,
                            }))
                        }
                        other => Err(format!("Unbekannte Desktop-Bridge-Aktion: {other}")),
                    }
                },
            ));

            // Single-instance: a second launch signals the focus event → raise our window.
            // WP-8.3b: on every idle tick (no pending signal) also poll the staged deep-link relay
            // and deliver it to the SPA — covers both "second launch" and cold-start links.
            if let Some(event) = focus_event {
                let watcher_handle = handle.clone();
                let relay_handle = handle.clone();
                spawn_focus_watcher(
                    event,
                    move || {
                        let h = watcher_handle.clone();
                        let _ = watcher_handle.run_on_main_thread(move || {
                            if let Some(window) = h.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.unminimize();
                                let _ = window.set_focus();
                            }
                        });
                    },
                    move || {
                        // No-op on non-Windows (take_pending_deep_link returns None there).
                        if let Some(link) = take_pending_deep_link() {
                            deliver_deep_link(&relay_handle, &link);
                        }
                    },
                );
            }

            match tauri::WebviewWindowBuilder::new(
                handle,
                "main",
                tauri::WebviewUrl::External(webview_url),
            )
            .disable_drag_drop_handler()
            .title("Rainbow Hermes")
            .inner_size(1400.0, 900.0)
            .min_inner_size(800.0, 600.0)
            .center()
            .build()
            {
                Ok(window) => {
                    let close_handle = handle.clone();
                    window.on_window_event(move |event| {
                        if let tauri::WindowEvent::CloseRequested { .. } = event {
                            for lbl in ["quick-entry", "pet-overlay", "wake-indicator", "lm-monitor"] {
                                if let Some(aux) = close_handle.get_webview_window(lbl) {
                                    let _ = aux.hide();
                                    let _ = aux.destroy();
                                }
                            }
                        }
                    });
                    // Phase 3: Windows 11 DWM Mica Translucency (graceful fallback auf älteren OS-Versionen).
                    #[cfg(target_os = "windows")]
                    {
                        let effects = tauri::window::EffectsBuilder::new()
                            .effect(tauri::window::Effect::Mica)
                            .build();
                        let _ = window.set_effects(effects);
                    }
                    // WP-8.3b: minimal native app menu (Tauri 2.12 core API — no plugin needed).
                    // Diese Tauri-Version gibt Result aus → alle Teile erst bauen und das Menü nur
                    // anhängen, wenn jedes Einzelteil erfolgreich ist.
                    let mi_quick = tauri::menu::MenuItem::with_id(handle, "quick-entry", "Quick Entry", true, None::<&str>);
                    let mi_pet = tauri::menu::MenuItem::with_id(handle, "pet-overlay", "Begleiter-Fenster", true, None::<&str>);
                    let mi_mon = tauri::menu::MenuItem::with_id(handle, "lm-monitor", "LM Monitor", true, None::<&str>);
                    let sep_top = tauri::menu::PredefinedMenuItem::separator(handle);
                    let mi_reload = tauri::menu::MenuItem::with_id(handle, "reload", "Neu laden", true, None::<&str>);
                    let sep = tauri::menu::PredefinedMenuItem::separator(handle);
                    let mi_about = tauri::menu::MenuItem::with_id(handle, "about", "Über Rainbow Hermes", true, None::<&str>);
                    let mi_quit = tauri::menu::MenuItem::with_id(handle, "quit", "Beenden", true, None::<&str>);
                    match (mi_quick, mi_pet, mi_mon, sep_top, mi_reload, sep, mi_about, mi_quit) {
                        (Ok(qe), Ok(pe), Ok(mon), Ok(st), Ok(r), Ok(s), Ok(a), Ok(q)) => {
                            match tauri::menu::Menu::with_items(handle, &[&qe, &pe, &mon, &st, &r, &s, &a, &q]) {
                                Ok(menu) => {
                                    let _ = window.set_menu(menu);
                                }
                                Err(e) => eprintln!("⚠ App-Menü nicht verfügbar: {e}"),
                            }
                        }
                        _ => eprintln!("⚠ App-Menü übersprungen (Einzelteil-Fehler)."),
                    }
                    // Der Event-Handler erhält das lebende AppHandle als erstes Argument (Tauri 2.12) —
                    // Events gehen typisiert über `hermes:menu-action` bzw. öffnen Auxiliary-Windows direkt.
                    let menu_url = gateway_base_owned.clone();
                    handle.on_menu_event(move |app_handle, event| {
                        match event.id().as_ref() {
                            "quick-entry" | "pet-overlay" | "lm-monitor" => {
                                // Offload WebView2 creation from the Win32 menu callback on the main thread
                                // to avoid Tauri v2/WebView2 main-thread re-entrancy deadlocks on Windows.
                                let kind = event.id().as_ref().to_string();
                                let app_bg = app_handle.clone();
                                let url_bg = menu_url.clone();
                                let _ = std::thread::Builder::new()
                                    .name(format!("hermes-aux-{kind}"))
                                    .spawn(move || {
                                        if let Err(e) = open_aux_window_inner(&app_bg, &url_bg, &kind) {
                                            eprintln!("⚠ Auxiliary-Fenster '{kind}' konnte nicht geöffnet werden: {e}");
                                        }
                                    });
                            }
                            "reload" => {
                                if let Some(main_win) = app_handle.get_webview_window("main") {
                                    let _ = main_win.reload();
                                }
                                let payload = serde_json::json!({ "action": "reload" });
                                let _ = hermes_gateway::desktop_bridge::emit_shell_event(
                                    "shell.menu",
                                    &payload,
                                );
                                let _ = app_handle.emit_to("main", "hermes:menu-action", payload);
                            }
                            "about" => {
                                if let Some(main_win) = app_handle.get_webview_window("main") {
                                    let _ = main_win.show();
                                    let _ = main_win.unminimize();
                                    let _ = main_win.set_focus();
                                }
                                let payload = serde_json::json!({ "action": "about", "gatewayUrl": &menu_url });
                                let _ = hermes_gateway::desktop_bridge::emit_shell_event(
                                    "shell.menu",
                                    &payload,
                                );
                                let _ = app_handle.emit_to("main", "hermes:menu-action", payload);
                            }
                            "quit" => app_handle.exit(0),
                            _ => {}
                        }
                    });

                    // WP-8.3b: native attention signal — flash taskbar + show Windows 11 Toast notifications
                    // for `approval_pending`, `clarify_pending`, and background `turn_complete` frames.
                    if let Some(rx_notify) = notify_rx {
                        #[cfg(windows)]
                        let hwnd: isize = handle
                            .get_webview_window("main")
                            .and_then(|w| w.hwnd().ok())
                            .map(|h| h.0 as isize)
                            .unwrap_or(0);
                        #[cfg(not(windows))]
                        let hwnd: isize = if handle.get_webview_window("main").is_some() {
                            1
                        } else {
                            0
                        };
                        let notify_app = handle.clone();
                        if hwnd != 0 {
                            std::thread::Builder::new()
                                .name("hermes-shell-notify".into())
                                .spawn(move || loop {
                                    match rx_notify.recv_timeout(std::time::Duration::from_millis(500)) {
                                        Ok(frame) => {
                                            let notif = parse_attention_notification(&frame);
                                            println!("🔔 Native-Hinweis ({}): {}", notif.event_type, notif.title);
                                            let _ = notify_app.emit(
                                                "hermes:attention",
                                                serde_json::json!({
                                                    "kind": notif.kind,
                                                    "event_type": notif.event_type,
                                                    "title": notif.title,
                                                    "body": notif.body,
                                                    "tool_name": notif.tool_name,
                                                    "risk_level": notif.risk_level,
                                                    "id": notif.id,
                                                }),
                                            );
                                            let _ = notify_app.run_on_main_thread(move || {
                                                flash_window(hwnd);
                                            });
                                            let focused = notify_app
                                                .get_webview_window("main")
                                                .and_then(|w| w.is_focused().ok())
                                                .unwrap_or(false);
                                            if notif.urgent || !focused {
                                                show_windows_toast(&notif.title, &notif.body);
                                                #[cfg(not(windows))]
                                                if let Some(w) = notify_app.get_webview_window("main") {
                                                    let _ = w.request_user_attention(Some(
                                                        tauri::UserAttentionType::Informational,
                                                    ));
                                                }
                                            }
                                        }
                                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break, // gateway gone
                                    }
                                })
                                .ok();
                        }
                    }
                    Ok(())
                }
                Err(e) => {
                    // WebView2 present but window creation failed (corrupt runtime, display issue…) —
                    // fall back to the standalone browser window and keep serving in the foreground.
                    eprintln!("⚠ Native-Fenster konnte nicht erstellt werden ({e}) — Browser-Fallback.");
                    fallback_setup.store(true, Ordering::SeqCst);
                    launch_standalone_window(&bootstrap_owned);
                    handle.exit(0);
                    Ok(())
                }
            }
        })
        .build(tauri::generate_context!());

    let app = match app_result {
        Ok(app) => app,
        Err(e) => {
            eprintln!("⚠ Tauri-App konnte nicht initialisiert werden ({e}) — Browser-Fallback.");
            fallback.store(true, Ordering::SeqCst);
            launch_standalone_window(bootstrap_url);
            return false;
        }
    };

    // Blocks the main thread in the WebView event loop. The tokio runtime keeps serving HTTP
    // concurrently on its worker threads until the process exits.
    app.run(|_handle, _event| {});
    hermes_gateway::desktop_bridge::clear_desktop_bridge();

    !fallback.load(Ordering::SeqCst)
}

// ── WP-8.3b: unit tests for the pure deep-link parser (platform-independent) ─────────────────

#[cfg(test)]
mod wp83b_tests {
    use super::parse_deep_link;

    #[test]
    fn parse_chat_with_session() {
        assert_eq!(
            parse_deep_link("rusty-hermes://chat?session=abc-123"),
            Some(("chat".into(), "session=abc-123".into()))
        );
        assert_eq!(
            parse_deep_link("rusty_hermes://chat?session=abc-123"),
            Some(("chat".into(), "session=abc-123".into()))
        );
    }

    #[test]
    fn parse_bare_route_and_settings_tab() {
        assert_eq!(
            parse_deep_link("rusty-hermes://cron"),
            Some(("cron".into(), "".into()))
        );
        assert_eq!(
            parse_deep_link("rusty-hermes://settings?tab=webhooks"),
            Some(("settings".into(), "tab=webhooks".into()))
        );
        assert_eq!(
            parse_deep_link("rusty_hermes://settings?tab=webhooks"),
            Some(("settings".into(), "tab=webhooks".into()))
        );
    }

    #[test]
    fn aux_window_spec_maps_known_surfaces_and_rejects_unknown() {
        let qe = super::aux_window_spec("quick-entry").expect("quick-entry spec");
        assert_eq!(qe.label, "quick-entry");
        assert_eq!(qe.query, "win=quick");
        assert!(qe.focusable);

        let pet = super::aux_window_spec("pet-overlay").expect("pet spec");
        assert_eq!(pet.label, "pet-overlay");
        assert_eq!(pet.query, "win=overlay");

        let wake = super::aux_window_spec("wake-indicator").expect("wake spec");
        assert_eq!(wake.label, "wake-indicator");
        assert!(!wake.focusable);

        let mon = super::aux_window_spec("lm-monitor").expect("monitor spec");
        assert_eq!(mon.label, "lm-monitor");
        assert_eq!(mon.query, "win=monitor");
        assert!(!mon.always_on_top);
        assert!(super::aux_window_spec("monitor").is_some());

        assert!(super::aux_window_spec("unknown-surface").is_none());
    }

    #[test]
    fn desktop_shell_state_deep_link_take_is_one_shot() {
        let st = super::DesktopShellState::new("http://127.0.0.1:8808".into());
        assert_eq!(st.take_link(), None);
        st.stage_link("chat".into(), "session=s1".into());
        assert_eq!(st.take_link(), Some(("chat".into(), "session=s1".into())));
        assert_eq!(st.take_link(), None);
    }

    #[test]
    fn parse_rejects_wrong_scheme_and_malformed() {
        assert_eq!(parse_deep_link("http://example.com/chat"), None);
        assert_eq!(parse_deep_link("hermes://chat?session=upstream"), None);
        assert_eq!(parse_deep_link("rusty-hermes://"), None);
        assert_eq!(parse_deep_link("rusty-hermes:///chat"), None); // host empty after scheme
        assert_eq!(parse_deep_link("rusty-hermes://bad host!x=1"), None);
    }

    #[test]
    fn parse_attention_notification_handles_approval_clarify_and_turn_complete() {
        let ap = super::parse_attention_notification(
            r#"{"type":"approval_pending","id":"ap-1","tool_name":"terminal","input_summary":"rm -rf tmp","risk_level":"high"}"#,
        );
        assert_eq!(ap.event_type, "approval_pending");
        assert_eq!(ap.kind, "Freigabe erforderlich");
        assert!(ap.urgent);
        assert!(ap.title.contains("hoch"));
        assert!(ap.body.contains("terminal"));
        assert_eq!(ap.id.as_deref(), Some("ap-1"));

        let cl = super::parse_attention_notification(
            r#"{"type":"clarify_pending","id":"c-1","questions":[{"question":"Welches Ziel?"}]}"#,
        );
        assert_eq!(cl.event_type, "clarify_pending");
        assert!(cl.urgent);
        assert!(cl.body.contains("Welches Ziel?"));

        let tc = super::parse_attention_notification(
            r#"{"type":"turn_complete","response":"Fertig gebaut."}"#,
        );
        assert_eq!(tc.event_type, "turn_complete");
        assert!(!tc.urgent);
        assert_eq!(tc.body, "Fertig gebaut.");
    }

    #[test]
    fn escape_toast_xml_escapes_special_chars() {
        let escaped = super::escape_toast_xml("<script & \"quote\" 'apos'>\x07\nOk");
        assert_eq!(escaped, "&lt;script &amp; &quot;quote&quot; &apos;apos&apos;&gt;\nOk");
    }
}
