//! Native Windows GUI setup wizard for `hermes-installer` (zero external crate dependencies).
//! Uses Win32 `user32`, `gdi32`, `comctl32`, `shell32`, and `kernel32` FFI so it compiles offline
//! on `x86_64-pc-windows-gnu` while preserving full CLI/headless behavior in `main.rs`.
//!
//! Modern DPI-aware 3-step setup flow:
//!   Step 1: Benutzermodus (Easy / Developer) & Installationsordner
//!   Step 2: Optionale Komponenten, Sicherheit & Sandbox
//!   Step 3: Installation & Fortschrittsprotokoll

use std::ffi::{c_char, c_void};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use anyhow::Result;

use crate::{
    HostSecurityReadiness, InstallConfig, InstallSummary, UninstallConfig, UninstallSummary,
    detect_ghidra_dir, detect_graphify, detect_node, detect_python, detect_tshark,
    detect_voice_venv, perform_install, perform_uninstall, probe_host_security_readiness,
};
use hermes_installer::{
    describe_experience_mode_choice, describe_security_profile_choice, detect_prompt_guard_models,
};

type Hwnd = *mut c_void;
type Hinstance = *mut c_void;
type Hmenu = *mut c_void;
type Hdc = *mut c_void;
type Hbrush = *mut c_void;
type Hfont = *mut c_void;
type Hicon = *mut c_void;
type Hcursor = *mut c_void;
type Hgdiobj = *mut c_void;
type Lresult = isize;
type Wparam = usize;
type Lparam = isize;
type Uint = u32;
type Dword = u32;
type Bool = i32;

const WS_OVERLAPPEDWINDOW: Dword = 0x00CF_0000;
const WS_MAXIMIZEBOX: Dword = 0x0001_0000;
const WS_THICKFRAME: Dword = 0x0004_0000;
const WS_VISIBLE: Dword = 0x1000_0000;
const WS_CHILD: Dword = 0x4000_0000;
const WS_TABSTOP: Dword = 0x0001_0000;
const WS_VSCROLL: Dword = 0x0020_0000;
const WS_DISABLED: Dword = 0x0800_0000;

const WS_EX_CLIENTEDGE: Dword = 0x0000_0200;

const BS_PUSHBUTTON: Dword = 0x0000_0000;
const BS_DEFPUSHBUTTON: Dword = 0x0000_0001;
const BS_AUTOCHECKBOX: Dword = 0x0000_0003;

const CBS_DROPDOWNLIST: Dword = 0x0003;
const CBS_HASSTRINGS: Dword = 0x0200;
const CB_ADDSTRING: Uint = 0x0143;
const CB_GETCURSEL: Uint = 0x0147;
const CB_SETCURSEL: Uint = 0x014E;
const CBN_SELCHANGE: u16 = 1;

const ES_AUTOHSCROLL: Dword = 0x0080;
const ES_MULTILINE: Dword = 0x0004;
const ES_AUTOVSCROLL: Dword = 0x0040;
const ES_READONLY: Dword = 0x0800;

const PBS_SMOOTH: Dword = 0x01;

const BM_GETCHECK: Uint = 0x00F0;
const BM_SETCHECK: Uint = 0x00F1;
const BST_UNCHECKED: usize = 0;
const BST_CHECKED: usize = 1;

const WM_CREATE: Uint = 0x0001;
const WM_DESTROY: Uint = 0x0002;
const WM_NCDESTROY: Uint = 0x0082;
const WM_PAINT: Uint = 0x000F;
const WM_CLOSE: Uint = 0x0010;
const WM_SETFONT: Uint = 0x0030;
const WM_CTLCOLORSTATIC: Uint = 0x0138;
const WM_CTLCOLORBTN: Uint = 0x0135;
const WM_COMMAND: Uint = 0x0111;
const WM_APP: Uint = 0x8000;
const WM_INSTALL_PROGRESS: Uint = WM_APP + 1;
const WM_INSTALL_DONE: Uint = WM_APP + 2;

const EM_SETSEL: Uint = 0x00B1;
const EM_SCROLLCARET: Uint = 0x00B7;
const EM_REPLACESEL: Uint = 0x00C2;

const PBM_SETRANGE32: Uint = 0x0406;
const PBM_SETPOS: Uint = 0x0402;

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;

const COLOR_WINDOW: i32 = 5;
const COLOR_WINDOWTEXT: i32 = 8;
const IDC_ARROW: usize = 32512;
const IDI_APPLICATION: usize = 32512;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const LOGPIXELSX: i32 = 88;
const TRANSPARENT: i32 = 1;
const OPAQUE: i32 = 2;
const DT_LEFT: Uint = 0x0000_0000;
const DT_RIGHT: Uint = 0x0000_0002;
const DT_SINGLELINE: Uint = 0x0000_0020;
const DT_VCENTER: Uint = 0x0000_0004;

const BIF_RETURNONLYFSDIRS: Uint = 0x0000_0001;
const BIF_NEWDIALOGSTYLE: Uint = 0x0000_0040;

const ICC_PROGRESS_CLASS: Dword = 0x0000_0020;
const ICC_STANDARD_CLASSES: Dword = 0x0000_4000;

const MB_OK: Uint = 0x0000_0000;
const MB_YESNO: Uint = 0x0000_0004;
const MB_ICONERROR: Uint = 0x0000_0010;
const MB_ICONWARNING: Uint = 0x0000_0030;
const MB_DEFBUTTON2: Uint = 0x0000_0100;
const IDYES: i32 = 6;

const CLIENT_W: i32 = 660;
const CLIENT_H: i32 = 540;

// Page 0: Modus & Ordner
const ID_P0_LBL_MODE: i32 = 201;
const ID_COMBO_EXP_MODE: i32 = 202;
const ID_LBL_EXP_EXPLAIN: i32 = 203;
const ID_P0_LBL_DIR: i32 = 204;
const ID_EDIT_DIR: i32 = 101;
const ID_BTN_BROWSE: i32 = 102;
const ID_CHK_SHORTCUT: i32 = 103;
const ID_P0_LBL_UPGRADE: i32 = 205;
const ID_CHK_PURGE_DATA: i32 = 116;

// Page 1: Komponenten & Schutz
const ID_P1_LBL_TOOLS: i32 = 210;
const ID_CHK_PYTHON: i32 = 111;
const ID_CHK_NODE: i32 = 112;
const ID_CHK_VOICE: i32 = 113;
const ID_CHK_GRAPHIFY: i32 = 114;
const ID_CHK_PROMPT_GUARD: i32 = 115;
const ID_CHK_WIRESHARK: i32 = 104;
const ID_CHK_GHIDRA: i32 = 105;
const ID_P1_LBL_SEC_HDR: i32 = 211;
const ID_P1_LBL_SEC_STATUS: i32 = 212;
const ID_P1_LBL_PROF: i32 = 213;
const ID_COMBO_SEC_PROFILE: i32 = 122;
const ID_P1_LBL_BACK: i32 = 214;
const ID_COMBO_SEC_BACKEND: i32 = 123;
const ID_LBL_SEC_EXPLAIN: i32 = 124;
const ID_CHK_SEC_FAIL_CLOSED: i32 = 119;
const ID_CHK_SEC_WSL_BWRAP: i32 = 121;
const ID_CHK_SEC_DOCKER_IMAGE: i32 = 125;

// Page 2: Installation & Ergebnis
const ID_P2_LBL_TITLE: i32 = 220;
const ID_PROGRESS: i32 = 106;
const ID_EDIT_LOG: i32 = 107;

// Footer Navigation Buttons
const ID_BTN_BACK: i32 = 230;
const ID_BTN_NEXT: i32 = 231;
const ID_BTN_INSTALL: i32 = 108;
const ID_BTN_LAUNCH: i32 = 109;
const ID_BTN_CLOSE: i32 = 110;
const ID_BTN_UNINSTALL: i32 = 117;

#[repr(C)]
struct WndClassExW {
    cb_size: Uint,
    style: Uint,
    lpfn_wnd_proc: Option<unsafe extern "system" fn(Hwnd, Uint, Wparam, Lparam) -> Lresult>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: Hinstance,
    h_icon: Hicon,
    h_cursor: Hcursor,
    hbr_background: Hbrush,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: Hicon,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: Uint,
    w_param: Wparam,
    l_param: Lparam,
    time: Dword,
    pt_x: i32,
    pt_y: i32,
}

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: Hdc,
    f_erase: Bool,
    rc_paint: Rect,
    f_restore: Bool,
    f_inc_update: Bool,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct InitCommonControlsEx {
    dw_size: Dword,
    dw_icc: Dword,
}

#[repr(C)]
struct CreateStructW {
    lp_create_params: *mut c_void,
}

#[repr(C)]
struct BrowseInfoW {
    hwnd_owner: Hwnd,
    pidl_root: *const c_void,
    psz_display_name: *mut u16,
    lpsz_title: *const u16,
    ul_flags: Uint,
    lpfn: *const c_void,
    l_param: Lparam,
    i_image: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> Hinstance;
    fn GetProcAddress(h_module: Hinstance, lp_proc_name: *const c_char) -> *const c_void;
    fn GetConsoleWindow() -> Hwnd;
    fn GetConsoleProcessList(lpdw_process_list: *mut Dword, dw_process_count: Dword) -> Dword;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        dw_ex_style: Dword,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: Dword,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: Hwnd,
        h_menu: Hmenu,
        h_instance: Hinstance,
        lp_param: *mut c_void,
    ) -> Hwnd;
    fn AdjustWindowRectEx(lp_rect: *mut Rect, dw_style: Dword, b_menu: Bool, dw_ex_style: Dword) -> Bool;
    fn ShowWindow(h_wnd: Hwnd, n_cmd_show: i32) -> Bool;
    fn UpdateWindow(h_wnd: Hwnd) -> Bool;
    fn GetMessageW(lp_msg: *mut Msg, h_wnd: Hwnd, w_msg_filter_min: Uint, w_msg_filter_max: Uint) -> Bool;
    fn TranslateMessage(lp_msg: *const Msg) -> Bool;
    fn DispatchMessageW(lp_msg: *const Msg) -> Lresult;
    fn PostQuitMessage(n_exit_code: i32);
    fn DefWindowProcW(h_wnd: Hwnd, msg: Uint, w_param: Wparam, l_param: Lparam) -> Lresult;
    fn SendMessageW(h_wnd: Hwnd, msg: Uint, w_param: Wparam, l_param: Lparam) -> Lresult;
    fn PostMessageW(h_wnd: Hwnd, msg: Uint, w_param: Wparam, l_param: Lparam) -> Bool;
    fn GetWindowTextLengthW(h_wnd: Hwnd) -> i32;
    fn GetWindowTextW(h_wnd: Hwnd, lp_string: *mut u16, n_max_count: i32) -> i32;
    fn SetWindowTextW(h_wnd: Hwnd, lp_string: *const u16) -> Bool;
    fn EnableWindow(h_wnd: Hwnd, b_enable: Bool) -> Bool;
    fn GetDlgItem(h_dlg: Hwnd, n_id_dlg_item: i32) -> Hwnd;
    fn GetDlgCtrlID(h_wnd: Hwnd) -> i32;
    fn GetSysColor(n_index: i32) -> Dword;
    fn GetSysColorBrush(n_index: i32) -> Hbrush;
    fn InvalidateRect(h_wnd: Hwnd, lp_rect: *const Rect, b_erase: Bool) -> Bool;
    fn LoadCursorW(h_instance: Hinstance, lp_cursor_name: *const u16) -> Hcursor;
    fn LoadIconW(h_instance: Hinstance, lp_icon_name: *const u16) -> Hicon;
    fn GetSystemMetrics(n_index: i32) -> i32;
    fn GetDC(h_wnd: Hwnd) -> Hdc;
    fn ReleaseDC(h_wnd: Hwnd, h_dc: Hdc) -> i32;
    fn BeginPaint(h_wnd: Hwnd, lp_paint: *mut PaintStruct) -> Hdc;
    fn EndPaint(h_wnd: Hwnd, lp_paint: *const PaintStruct) -> Bool;
    fn FillRect(h_dc: Hdc, lprc: *const Rect, hbr: Hbrush) -> i32;
    fn DrawTextW(h_dc: Hdc, lpch_text: *const u16, cch_text: i32, lprc: *mut Rect, format: Uint) -> i32;
    fn GetWindowLongPtrW(h_wnd: Hwnd, n_index: i32) -> isize;
    fn SetWindowLongPtrW(h_wnd: Hwnd, n_index: i32, dw_new_long: isize) -> isize;
    fn MessageBoxW(h_wnd: Hwnd, lp_text: *const u16, lp_caption: *const u16, u_type: Uint) -> i32;
    fn DestroyWindow(h_wnd: Hwnd) -> Bool;
    fn SetProcessDPIAware() -> Bool;
    fn IsDialogMessageW(h_dlg: Hwnd, lp_msg: *const Msg) -> Bool;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateFontW(
        c_height: i32,
        c_width: i32,
        c_escapement: i32,
        c_orientation: i32,
        c_weight: i32,
        b_italic: Dword,
        b_underline: Dword,
        b_strike_out: Dword,
        i_char_set: Dword,
        i_out_precision: Dword,
        i_clip_precision: Dword,
        i_quality: Dword,
        i_pitch_and_family: Dword,
        psz_face_name: *const u16,
    ) -> Hfont;
    fn CreateSolidBrush(color: Dword) -> Hbrush;
    fn DeleteObject(ho: Hgdiobj) -> Bool;
    fn SelectObject(hdc: Hdc, h: Hgdiobj) -> Hgdiobj;
    fn SetBkMode(hdc: Hdc, mode: i32) -> i32;
    fn SetBkColor(hdc: Hdc, color: Dword) -> Dword;
    fn SetTextColor(hdc: Hdc, color: Dword) -> Dword;
    fn GetDeviceCaps(hdc: Hdc, index: i32) -> i32;
}

#[link(name = "comctl32")]
unsafe extern "system" {
    fn InitCommonControlsEx(picce: *const InitCommonControlsEx) -> Bool;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHBrowseForFolderW(lpbi: *mut BrowseInfoW) -> *mut c_void;
    fn SHGetPathFromIDListW(pidl: *const c_void, psz_path: *mut u16) -> Bool;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn OleInitialize(pv_reserved: *mut c_void) -> i32;
    fn OleUninitialize();
    fn CoTaskMemFree(pv: *mut c_void);
}

struct OleGuard(bool);

impl Drop for OleGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { OleUninitialize() };
        }
    }
}

const GWLP_USERDATA: i32 = -21;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[inline]
const fn rgb(r: u8, g: u8, b: u8) -> Dword {
    (r as Dword) | ((g as Dword) << 8) | ((b as Dword) << 16)
}

#[inline]
const fn dpi_scale(px: i32, dpi: i32) -> i32 {
    (((px as i64) * (dpi as i64) + 48) / 96) as i32
}

unsafe fn enable_per_monitor_dpi_awareness() {
    let user32_w = to_wide("user32.dll");
    let h_user32 = unsafe { GetModuleHandleW(user32_w.as_ptr()) };
    if !h_user32.is_null() {
        let proc = unsafe { GetProcAddress(h_user32, c"SetProcessDpiAwarenessContext".as_ptr()) };
        if !proc.is_null() {
            type SetDpiCtxFn = unsafe extern "system" fn(*mut c_void) -> Bool;
            // SAFETY: `SetProcessDpiAwarenessContext` has ABI `BOOL WINAPI (DPI_AWARENESS_CONTEXT)`
            // (`DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4`).
            let f = unsafe { std::mem::transmute::<*const c_void, SetDpiCtxFn>(proc) };
            if unsafe { f(-4isize as *mut c_void) } != 0 {
                return;
            }
        }
    }
    unsafe { SetProcessDPIAware() };
}

unsafe fn query_screen_dpi() -> i32 {
    let hdc = unsafe { GetDC(null_mut()) };
    if hdc.is_null() {
        return 96;
    }
    let dpi = unsafe { GetDeviceCaps(hdc, LOGPIXELSX) };
    unsafe { ReleaseDC(null_mut(), hdc) };
    dpi.clamp(96, 384)
}

enum WorkerEvent {
    Progress { percent: u8, line: String },
    FinishedInstall(Result<InstallSummary>),
    FinishedUninstall(Result<UninstallSummary>),
}

struct GuiState {
    dpi: i32,
    current_step: u8,
    install_succeeded: bool,
    default_dir: String,
    state_root: PathBuf,
    is_upgrade: bool,
    uninstall_mode: bool,
    initial_purge_data: bool,
    python_found: Option<(PathBuf, String)>,
    node_found: Option<(PathBuf, String)>,
    voice_found: Option<PathBuf>,
    graphify_found: Option<PathBuf>,
    prompt_guard_found: (bool, bool),
    tshark_found: Option<PathBuf>,
    ghidra_found: Option<PathBuf>,
    security_readiness: HostSecurityReadiness,
    font_ui: Hfont,
    font_bold: Hfont,
    font_small: Hfont,
    font_title: Hfont,
    font_mono: Hfont,
    banner_brush: Hbrush,
    bg_brush: Hbrush,
    step_bar_brush: Hbrush,
    footer_brush: Hbrush,
    border_brush: Hbrush,
    accent_brush: Hbrush,
    rainbow_brushes: [Hbrush; 5],
    rx: Option<mpsc::Receiver<WorkerEvent>>,
    installing: bool,
    installed_desktop_exe: Option<PathBuf>,
}

struct CreatePayload {
    state: *mut GuiState,
    taken: AtomicBool,
}

unsafe fn get_state_ptr(hwnd: Hwnd) -> *mut GuiState {
    // SAFETY: `GWLP_USERDATA` is either `0` or a valid `*mut GuiState` installed in `WM_CREATE`
    // and cleared back to `0` in `WM_DESTROY` before deallocation.
    unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut GuiState }
}

impl GuiState {
    unsafe fn free_gdi_resources(&self) {
        unsafe {
            for h in [
                self.font_ui,
                self.font_bold,
                self.font_small,
                self.font_title,
                self.font_mono,
                self.banner_brush,
                self.bg_brush,
                self.step_bar_brush,
                self.footer_brush,
                self.border_brush,
                self.accent_brush,
            ] {
                if !h.is_null() {
                    DeleteObject(h);
                }
            }
            for rb in self.rainbow_brushes {
                if !rb.is_null() {
                    DeleteObject(rb);
                }
            }
        }
    }

    unsafe fn append_log(hwnd: Hwnd, text: &str) {
        let log_hwnd = unsafe { GetDlgItem(hwnd, ID_EDIT_LOG) };
        if log_hwnd.is_null() {
            return;
        }
        let len = unsafe { GetWindowTextLengthW(log_hwnd) } as usize;
        unsafe { SendMessageW(log_hwnd, EM_SETSEL, len, len as isize) };
        let formatted = if len == 0 {
            text.replace('\n', "\r\n")
        } else {
            format!("\r\n{}", text.replace('\n', "\r\n"))
        };
        let wide = to_wide(&formatted);
        unsafe {
            SendMessageW(log_hwnd, EM_REPLACESEL, 0, wide.as_ptr() as Lparam);
            SendMessageW(log_hwnd, EM_SCROLLCARET, 0, 0);
        }
    }

    unsafe fn set_progress(hwnd: Hwnd, percent: u8) {
        let prog = unsafe { GetDlgItem(hwnd, ID_PROGRESS) };
        if !prog.is_null() {
            unsafe { SendMessageW(prog, PBM_SETPOS, percent as Wparam, 0) };
        }
    }

    unsafe fn set_inputs_enabled(hwnd: Hwnd, enabled: bool) {
        let detected_flags = if enabled {
            let ptr = unsafe { get_state_ptr(hwnd) };
            if !ptr.is_null() {
                let st = unsafe { &*ptr };
                Some((
                    st.python_found.is_some(),
                    st.node_found.is_some(),
                    st.voice_found.is_some(),
                    st.graphify_found.is_some(),
                    st.prompt_guard_found.1,
                    st.tshark_found.is_some(),
                    st.ghidra_found.is_some(),
                ))
            } else {
                None
            }
        } else {
            None
        };
        let flag = if enabled { 1 } else { 0 };
        for id in [
            ID_COMBO_EXP_MODE,
            ID_EDIT_DIR,
            ID_BTN_BROWSE,
            ID_CHK_SHORTCUT,
            ID_CHK_PYTHON,
            ID_CHK_NODE,
            ID_CHK_VOICE,
            ID_CHK_GRAPHIFY,
            ID_CHK_PROMPT_GUARD,
            ID_CHK_WIRESHARK,
            ID_CHK_GHIDRA,
            ID_COMBO_SEC_PROFILE,
            ID_COMBO_SEC_BACKEND,
            ID_CHK_SEC_FAIL_CLOSED,
            ID_CHK_SEC_WSL_BWRAP,
            ID_CHK_SEC_DOCKER_IMAGE,
            ID_CHK_PURGE_DATA,
            ID_BTN_BACK,
            ID_BTN_NEXT,
            ID_BTN_INSTALL,
            ID_BTN_UNINSTALL,
            ID_BTN_CLOSE,
        ] {
            let keep_disabled = detected_flags.is_some_and(|(py, node, voice, gr, pg86, ws, gh)| {
                matches!(
                    (id, py, node, voice, gr, pg86, ws, gh),
                    (ID_CHK_PYTHON, true, _, _, _, _, _, _)
                        | (ID_CHK_NODE, _, true, _, _, _, _, _)
                        | (ID_CHK_VOICE, _, _, true, _, _, _, _)
                        | (ID_CHK_GRAPHIFY, _, _, _, true, _, _, _)
                        | (ID_CHK_PROMPT_GUARD, _, _, _, _, true, _, _)
                        | (ID_CHK_WIRESHARK, _, _, _, _, _, true, _)
                        | (ID_CHK_GHIDRA, _, _, _, _, _, _, true)
                )
            });
            let ctrl = unsafe { GetDlgItem(hwnd, id) };
            if !ctrl.is_null() {
                unsafe { EnableWindow(ctrl, if keep_disabled { 0 } else { flag }) };
            }
        }
        if enabled {
            unsafe { sync_security_controls_from_selection(hwnd, false) };
        }
    }
}

unsafe fn get_window_string(hwnd: Hwnd) -> String {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    from_wide(&buf)
}

#[allow(clippy::too_many_arguments)]
unsafe fn create_control(
    parent: Hwnd,
    h_inst: Hinstance,
    class: &str,
    text: &str,
    style: Dword,
    ex_style: Dword,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: i32,
    font: Hfont,
    dpi: i32,
) -> Hwnd {
    let cls_w = to_wide(class);
    let txt_w = to_wide(text);
    let ctrl = unsafe {
        CreateWindowExW(
            ex_style,
            cls_w.as_ptr(),
            txt_w.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            dpi_scale(x, dpi),
            dpi_scale(y, dpi),
            dpi_scale(w, dpi),
            dpi_scale(h, dpi),
            parent,
            id as isize as Hmenu,
            h_inst,
            null_mut(),
        )
    };
    if !ctrl.is_null() && !font.is_null() {
        unsafe { SendMessageW(ctrl, WM_SETFONT, font as Wparam, 1) };
    }
    ctrl
}

unsafe fn show_ctrl(hwnd: Hwnd, id: i32, visible: bool) {
    let ctrl = unsafe { GetDlgItem(hwnd, id) };
    if !ctrl.is_null() {
        unsafe { ShowWindow(ctrl, if visible { SW_SHOW } else { SW_HIDE }) };
    }
}

unsafe fn browse_for_folder(owner: Hwnd, title: &str) -> Option<PathBuf> {
    let title_w = to_wide(title);
    let mut display_buf = vec![0u16; 260];
    let mut bi = BrowseInfoW {
        hwnd_owner: owner,
        pidl_root: null(),
        psz_display_name: display_buf.as_mut_ptr(),
        lpsz_title: title_w.as_ptr(),
        ul_flags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
        lpfn: null(),
        l_param: 0,
        i_image: 0,
    };
    let pidl = unsafe { SHBrowseForFolderW(&mut bi) };
    if pidl.is_null() {
        return None;
    }
    let mut path_buf = vec![0u16; 1024];
    let ok = unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) };
    unsafe { CoTaskMemFree(pidl) };
    if ok != 0 {
        let s = from_wide(&path_buf);
        if !s.trim().is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    None
}

unsafe fn combo_add_string(combo: Hwnd, text: &str) {
    if combo.is_null() {
        return;
    }
    let w = to_wide(text);
    unsafe { SendMessageW(combo, CB_ADDSTRING, 0, w.as_ptr() as Lparam) };
}

unsafe fn combo_selected_index(hwnd: Hwnd, id: i32) -> usize {
    let combo = unsafe { GetDlgItem(hwnd, id) };
    if combo.is_null() {
        return 0;
    }
    let res = unsafe { SendMessageW(combo, CB_GETCURSEL, 0, 0) };
    if res < 0 { 0 } else { res as usize }
}

fn experience_mode_for_index(idx: usize, is_upgrade: bool) -> &'static str {
    if is_upgrade {
        match idx {
            0 => "keep",
            1 => "easy",
            2 => "developer",
            _ => "keep",
        }
    } else {
        match idx {
            0 => "easy",
            1 => "developer",
            _ => "easy",
        }
    }
}

fn profile_preset_for_index(idx: usize, is_upgrade: bool) -> &'static str {
    if is_upgrade {
        match idx {
            0 => "keep",
            1 => "standard",
            2 => "strict_lease",
            3 => "strict",
            _ => "keep",
        }
    } else {
        match idx {
            0 => "standard",
            1 => "strict_lease",
            2 => "strict",
            _ => "standard",
        }
    }
}

fn sandbox_backend_for_index(idx: usize) -> &'static str {
    match idx {
        1 => "wsl_bwrap",
        2 => "docker",
        3 => "os",
        _ => "auto",
    }
}

unsafe fn sync_experience_mode_explain(hwnd: Hwnd, adjust_component_defaults: bool) {
    let (is_upgrade, graphify_found) = {
        let ptr = unsafe { get_state_ptr(hwnd) };
        if ptr.is_null() {
            return;
        }
        let state = unsafe { &*ptr };
        (state.is_upgrade, state.graphify_found.is_some())
    };
    let idx = unsafe { combo_selected_index(hwnd, ID_COMBO_EXP_MODE) };
    let mode = experience_mode_for_index(idx, is_upgrade);
    let explain = describe_experience_mode_choice(mode);
    let explain_hwnd = unsafe { GetDlgItem(hwnd, ID_LBL_EXP_EXPLAIN) };
    if !explain_hwnd.is_null() {
        let w = to_wide(explain);
        unsafe {
            SetWindowTextW(explain_hwnd, w.as_ptr());
            InvalidateRect(explain_hwnd, null(), 1);
        }
    }
    if adjust_component_defaults && !graphify_found {
        let chk_g = unsafe { GetDlgItem(hwnd, ID_CHK_GRAPHIFY) };
        if !chk_g.is_null() {
            let check = if mode == "developer" {
                BST_CHECKED
            } else {
                BST_UNCHECKED
            };
            unsafe { SendMessageW(chk_g, BM_SETCHECK, check, 0) };
        }
    }
}

unsafe fn sync_security_controls_from_selection(hwnd: Hwnd, auto_adjust_checks: bool) {
    let info = {
        let ptr = unsafe { get_state_ptr(hwnd) };
        if ptr.is_null() {
            return;
        }
        let state = unsafe { &*ptr };
        (
            state.is_upgrade,
            state.security_readiness.clone(),
            state.security_readiness.wsl2_available && !state.security_readiness.wsl_bwrap_available,
        )
    };
    let (is_upgrade, readiness, can_setup_wsl) = info;
    let prof_idx = unsafe { combo_selected_index(hwnd, ID_COMBO_SEC_PROFILE) };
    let back_idx = unsafe { combo_selected_index(hwnd, ID_COMBO_SEC_BACKEND) };
    let preset = profile_preset_for_index(prof_idx, is_upgrade);
    let backend = sandbox_backend_for_index(back_idx);
    let keep = preset == "keep";

    let explain = describe_security_profile_choice(preset, backend, &readiness);
    let explain_hwnd = unsafe { GetDlgItem(hwnd, ID_LBL_SEC_EXPLAIN) };
    if !explain_hwnd.is_null() {
        let w = to_wide(&explain);
        unsafe {
            SetWindowTextW(explain_hwnd, w.as_ptr());
            InvalidateRect(explain_hwnd, null(), 1);
        }
    }

    let combo_backend = unsafe { GetDlgItem(hwnd, ID_COMBO_SEC_BACKEND) };
    if !combo_backend.is_null() {
        unsafe { EnableWindow(combo_backend, if keep { 0 } else { 1 }) };
    }
    let chk_fc = unsafe { GetDlgItem(hwnd, ID_CHK_SEC_FAIL_CLOSED) };
    if !chk_fc.is_null() {
        unsafe { EnableWindow(chk_fc, if keep { 0 } else { 1 }) };
        if auto_adjust_checks && !keep {
            let want_fc = matches!(preset, "strict" | "strict_lease");
            unsafe {
                SendMessageW(
                    chk_fc,
                    BM_SETCHECK,
                    if want_fc { BST_CHECKED } else { BST_UNCHECKED },
                    0,
                );
            }
        }
    }
    let chk_wsl = unsafe { GetDlgItem(hwnd, ID_CHK_SEC_WSL_BWRAP) };
    if !chk_wsl.is_null() {
        unsafe { EnableWindow(chk_wsl, if !keep && can_setup_wsl { 1 } else { 0 }) };
        if auto_adjust_checks && !keep && can_setup_wsl && backend == "wsl_bwrap" {
            unsafe { SendMessageW(chk_wsl, BM_SETCHECK, BST_CHECKED, 0) };
        }
    }
    let chk_docker_img = unsafe { GetDlgItem(hwnd, ID_CHK_SEC_DOCKER_IMAGE) };
    if !chk_docker_img.is_null() {
        let resolved_backend = if backend == "auto" {
            readiness.recommended_sandbox_backend()
        } else {
            backend
        };
        let container_engine_ready = (resolved_backend == "docker" && readiness.docker_available)
            || (resolved_backend == "podman" && readiness.podman_available);
        unsafe {
            EnableWindow(
                chk_docker_img,
                if !keep && container_engine_ready { 1 } else { 0 },
            );
        }
        if auto_adjust_checks && !keep {
            unsafe {
                SendMessageW(
                    chk_docker_img,
                    BM_SETCHECK,
                    if container_engine_ready {
                        BST_CHECKED
                    } else {
                        BST_UNCHECKED
                    },
                    0,
                );
            }
        }
    }
}

unsafe fn set_wizard_step(hwnd: Hwnd, step: u8) {
    let (uninstall_mode, is_upgrade, installing, install_succeeded) = {
        let ptr = unsafe { get_state_ptr(hwnd) };
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` is non-null; short scoped write ends before any Win32 call.
        let state = unsafe { &mut *ptr };
        state.current_step = step.min(2);
        (
            state.uninstall_mode,
            state.is_upgrade,
            state.installing,
            state.install_succeeded,
        )
    };

    if uninstall_mode {
        for id in [
            ID_P0_LBL_MODE,
            ID_COMBO_EXP_MODE,
            ID_LBL_EXP_EXPLAIN,
            ID_CHK_SHORTCUT,
            ID_P0_LBL_UPGRADE,
            ID_P1_LBL_TOOLS,
            ID_CHK_PYTHON,
            ID_CHK_NODE,
            ID_CHK_VOICE,
            ID_CHK_GRAPHIFY,
            ID_CHK_PROMPT_GUARD,
            ID_CHK_WIRESHARK,
            ID_CHK_GHIDRA,
            ID_P1_LBL_SEC_HDR,
            ID_P1_LBL_SEC_STATUS,
            ID_P1_LBL_PROF,
            ID_COMBO_SEC_PROFILE,
            ID_P1_LBL_BACK,
            ID_COMBO_SEC_BACKEND,
            ID_LBL_SEC_EXPLAIN,
            ID_CHK_SEC_FAIL_CLOSED,
            ID_CHK_SEC_WSL_BWRAP,
            ID_CHK_SEC_DOCKER_IMAGE,
            ID_P2_LBL_TITLE,
            ID_BTN_BACK,
            ID_BTN_NEXT,
            ID_BTN_INSTALL,
            ID_BTN_LAUNCH,
        ] {
            unsafe { show_ctrl(hwnd, id, false) };
        }
        for id in [
            ID_P0_LBL_DIR,
            ID_EDIT_DIR,
            ID_BTN_BROWSE,
            ID_CHK_PURGE_DATA,
            ID_PROGRESS,
            ID_EDIT_LOG,
            ID_BTN_UNINSTALL,
            ID_BTN_CLOSE,
        ] {
            unsafe { show_ctrl(hwnd, id, true) };
        }
        unsafe { InvalidateRect(hwnd, null(), 1) };
        return;
    }

    let p0 = step == 0;
    let p1 = step == 1;
    let p2 = step >= 2;

    for id in [
        ID_P0_LBL_MODE,
        ID_COMBO_EXP_MODE,
        ID_LBL_EXP_EXPLAIN,
        ID_P0_LBL_DIR,
        ID_EDIT_DIR,
        ID_BTN_BROWSE,
        ID_CHK_SHORTCUT,
    ] {
        unsafe { show_ctrl(hwnd, id, p0) };
    }
    unsafe {
        show_ctrl(hwnd, ID_P0_LBL_UPGRADE, p0 && is_upgrade);
        show_ctrl(hwnd, ID_CHK_PURGE_DATA, p0 && is_upgrade);
    }

    for id in [
        ID_P1_LBL_TOOLS,
        ID_CHK_PYTHON,
        ID_CHK_NODE,
        ID_CHK_VOICE,
        ID_CHK_GRAPHIFY,
        ID_CHK_PROMPT_GUARD,
        ID_CHK_WIRESHARK,
        ID_CHK_GHIDRA,
        ID_P1_LBL_SEC_HDR,
        ID_P1_LBL_SEC_STATUS,
        ID_P1_LBL_PROF,
        ID_COMBO_SEC_PROFILE,
        ID_P1_LBL_BACK,
        ID_COMBO_SEC_BACKEND,
        ID_LBL_SEC_EXPLAIN,
        ID_CHK_SEC_FAIL_CLOSED,
        ID_CHK_SEC_WSL_BWRAP,
        ID_CHK_SEC_DOCKER_IMAGE,
    ] {
        unsafe { show_ctrl(hwnd, id, p1) };
    }

    for id in [ID_P2_LBL_TITLE, ID_PROGRESS, ID_EDIT_LOG] {
        unsafe { show_ctrl(hwnd, id, p2) };
    }

    unsafe {
        show_ctrl(hwnd, ID_BTN_UNINSTALL, p0 && is_upgrade);
        show_ctrl(hwnd, ID_BTN_NEXT, p0);
        show_ctrl(hwnd, ID_BTN_BACK, p1 || (p2 && !installing && !install_succeeded));
        show_ctrl(hwnd, ID_BTN_INSTALL, p1);
        show_ctrl(hwnd, ID_BTN_LAUNCH, p2 && install_succeeded);
        show_ctrl(hwnd, ID_BTN_CLOSE, true);
        InvalidateRect(hwnd, null(), 1);
    }
}

unsafe fn start_install_worker(hwnd: Hwnd) {
    let (
        already_installing,
        default_dir,
        is_upgrade,
        can_setup_wsl_bwrap,
        docker_avail,
        podman_avail,
        rec_backend,
    ) = {
        let ptr = unsafe { get_state_ptr(hwnd) };
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` is non-null from `GWLP_USERDATA`; borrow ends before any Win32 call.
        let state = unsafe { &*ptr };
        (
            state.installing,
            state.default_dir.clone(),
            state.is_upgrade,
            state.security_readiness.wsl2_available && !state.security_readiness.wsl_bwrap_available,
            state.security_readiness.docker_available,
            state.security_readiness.podman_available,
            state.security_readiness.recommended_sandbox_backend().to_string(),
        )
    };
    if already_installing {
        return;
    }

    let dir_hwnd = unsafe { GetDlgItem(hwnd, ID_EDIT_DIR) };
    let raw_dir = unsafe { get_window_string(dir_hwnd) };
    let install_dir = if raw_dir.trim().is_empty() {
        PathBuf::from(&default_dir)
    } else {
        PathBuf::from(raw_dir.trim())
    };

    let is_checked = |id: i32| -> bool {
        let h = unsafe { GetDlgItem(hwnd, id) };
        !h.is_null() && unsafe { SendMessageW(h, BM_GETCHECK, 0, 0) } as usize == BST_CHECKED
    };

    let exp_idx = unsafe { combo_selected_index(hwnd, ID_COMBO_EXP_MODE) };
    let exp_choice = experience_mode_for_index(exp_idx, is_upgrade);
    let experience_mode = if exp_choice == "keep" {
        None
    } else {
        Some(exp_choice.to_string())
    };

    let prof_idx = unsafe { combo_selected_index(hwnd, ID_COMBO_SEC_PROFILE) };
    let back_idx = unsafe { combo_selected_index(hwnd, ID_COMBO_SEC_BACKEND) };
    let preset = profile_preset_for_index(prof_idx, is_upgrade);
    let backend_choice = sandbox_backend_for_index(back_idx);
    let skip_security_setup = preset == "keep";
    let is_strict_preset = matches!(preset, "strict" | "strict_lease");
    let allow_session_live_lease = preset == "strict_lease";
    let sec_fail_closed =
        !skip_security_setup && (is_checked(ID_CHK_SEC_FAIL_CLOSED) || is_strict_preset);
    let sec_wsl_bwrap = !skip_security_setup
        && can_setup_wsl_bwrap
        && (is_checked(ID_CHK_SEC_WSL_BWRAP) || backend_choice == "wsl_bwrap");
    let resolved_backend = if backend_choice == "auto" {
        rec_backend.as_str()
    } else {
        backend_choice
    };
    let container_engine_ready = (resolved_backend == "docker" && docker_avail)
        || (resolved_backend == "podman" && podman_avail);
    let sec_build_sandbox_img =
        !skip_security_setup && container_engine_ready && is_checked(ID_CHK_SEC_DOCKER_IMAGE);

    let cfg = InstallConfig {
        install_dir,
        state_root_override: None,
        create_shortcut: is_checked(ID_CHK_SHORTCUT),
        with_python: is_checked(ID_CHK_PYTHON),
        with_node: is_checked(ID_CHK_NODE),
        with_voice: is_checked(ID_CHK_VOICE),
        with_graphify: is_checked(ID_CHK_GRAPHIFY),
        with_prompt_guard: is_checked(ID_CHK_PROMPT_GUARD),
        prompt_guard_variant: "86m".to_string(),
        experience_mode,
        configure_sandbox: !skip_security_setup,
        security_profile: if skip_security_setup {
            None
        } else {
            Some(if is_strict_preset { "strict" } else { "standard" }.to_string())
        },
        sandbox_backend: if skip_security_setup {
            None
        } else {
            Some(backend_choice.to_string())
        },
        prompt_guard_fail_closed: sec_fail_closed,
        allow_session_live_lease,
        setup_wsl_bwrap: sec_wsl_bwrap,
        build_sandbox_image: sec_build_sandbox_img,
        skip_security_setup,
        with_wireshark: is_checked(ID_CHK_WIRESHARK),
        with_ghidra: is_checked(ID_CHK_GHIDRA),
        no_extras: false,
        interactive_extras: false,
        wait_pid: None,
        restart_desktop: false,
    };

    let (tx, rx) = mpsc::channel::<WorkerEvent>();
    {
        let ptr = unsafe { get_state_ptr(hwnd) };
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` is verified non-null after control queries; exclusive borrow ends
        // immediately before any Win32 UI calls or thread spawn.
        let state = unsafe { &mut *ptr };
        if state.installing {
            return;
        }
        state.installing = true;
        state.install_succeeded = false;
        state.rx = Some(rx);
    }
    unsafe {
        set_wizard_step(hwnd, 2);
        GuiState::set_inputs_enabled(hwnd, false);
        GuiState::set_progress(hwnd, 2);
        GuiState::append_log(hwnd, "Starte Installation...");
    }

    let hwnd_raw = hwnd as usize;
    std::thread::spawn(move || {
        let mut progress = |pct: u8, msg: &str| {
            let _ = tx.send(WorkerEvent::Progress {
                percent: pct,
                line: msg.to_string(),
            });
            unsafe { PostMessageW(hwnd_raw as Hwnd, WM_INSTALL_PROGRESS, 0, 0) };
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            perform_install(&cfg, &mut progress)
        }))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("Unerwarteter interner Fehler im Installations-Worker")));
        let _ = tx.send(WorkerEvent::FinishedInstall(res));
        unsafe { PostMessageW(hwnd_raw as Hwnd, WM_INSTALL_DONE, 0, 0) };
    });
}

unsafe fn start_uninstall_worker(hwnd: Hwnd) {
    let (already_installing, default_dir, state_root) = {
        let ptr = unsafe { get_state_ptr(hwnd) };
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` is non-null from `GWLP_USERDATA`; borrow ends before modal `MessageBoxW`.
        let state = unsafe { &*ptr };
        (
            state.installing,
            state.default_dir.clone(),
            state.state_root.clone(),
        )
    };
    if already_installing {
        return;
    }

    let dir_hwnd = unsafe { GetDlgItem(hwnd, ID_EDIT_DIR) };
    let raw_dir = unsafe { get_window_string(dir_hwnd) };
    let install_dir = if raw_dir.trim().is_empty() {
        PathBuf::from(&default_dir)
    } else {
        PathBuf::from(raw_dir.trim())
    };
    let chk_purge = unsafe { GetDlgItem(hwnd, ID_CHK_PURGE_DATA) };
    let purge_data = !chk_purge.is_null()
        && unsafe { SendMessageW(chk_purge, BM_GETCHECK, 0, 0) } as usize == BST_CHECKED;

    let data_line = if purge_data {
        format!(
            "ACHTUNG: Alle Benutzerdaten, Chats, Profile & Modelle unter\n{}\nWERDEN UNWIDERRUFLICH GELÖSCHT!",
            state_root.display()
        )
    } else {
        format!(
            "Deine Benutzerdaten (Chats, hermes.db, Profile & Modelle) unter\n{}\nbleiben vollständig erhalten.",
            state_root.display()
        )
    };
    let confirm_msg = format!(
        "Rainbow Hermes wirklich aus folgendem Ordner deinstallieren?\n\n{}\n\n{}",
        install_dir.display(),
        data_line
    );
    let msg_w = to_wide(&confirm_msg);
    let cap_w = to_wide("Rainbow Hermes deinstallieren");
    // No reference to `GuiState` is held across this modal Win32 dialog, which re-enters `wnd_proc`.
    let choice = unsafe {
        MessageBoxW(
            hwnd,
            msg_w.as_ptr(),
            cap_w.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    if choice != IDYES {
        return;
    }

    let cfg = UninstallConfig {
        install_dir,
        state_root,
        purge_data,
        skip_os_registration: false,
    };

    let (tx, rx) = mpsc::channel::<WorkerEvent>();
    let is_uninstall_mode = {
        let ptr = unsafe { get_state_ptr(hwnd) };
        if ptr.is_null() {
            return;
        }
        // SAFETY: Re-verified `GWLP_USERDATA != 0` after `MessageBoxW`; exclusive borrow ends
        // immediately before Win32 UI calls.
        let state = unsafe { &mut *ptr };
        if state.installing {
            return;
        }
        state.installing = true;
        state.rx = Some(rx);
        state.uninstall_mode
    };
    unsafe {
        if !is_uninstall_mode {
            set_wizard_step(hwnd, 2);
        }
        GuiState::set_inputs_enabled(hwnd, false);
        GuiState::set_progress(hwnd, 2);
        GuiState::append_log(hwnd, "Starte Deinstallation...");
    }

    let hwnd_raw = hwnd as usize;
    std::thread::spawn(move || {
        let mut progress = |pct: u8, msg: &str| {
            let _ = tx.send(WorkerEvent::Progress {
                percent: pct,
                line: msg.to_string(),
            });
            unsafe { PostMessageW(hwnd_raw as Hwnd, WM_INSTALL_PROGRESS, 0, 0) };
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            perform_uninstall(&cfg, &mut progress)
        }))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("Unerwarteter interner Fehler im Deinstallations-Worker")));
        let _ = tx.send(WorkerEvent::FinishedUninstall(res));
        unsafe { PostMessageW(hwnd_raw as Hwnd, WM_INSTALL_DONE, 0, 0) };
    });
}

unsafe extern "system" fn wnd_proc(
    hwnd: Hwnd,
    msg: Uint,
    w_param: Wparam,
    l_param: Lparam,
) -> Lresult {
    let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut GuiState;

    match msg {
        WM_CREATE => {
            if l_param == 0 {
                return -1;
            }
            // SAFETY: Win32 supplies a valid `CREATESTRUCTW*` in `l_param` for `WM_CREATE`.
            let cs = unsafe { &*(l_param as *const CreateStructW) };
            let payload_ptr = cs.lp_create_params as *mut CreatePayload;
            if payload_ptr.is_null() {
                return -1;
            }
            let ptr = unsafe {
                let payload = &*payload_ptr;
                if payload.state.is_null() {
                    return -1;
                }
                payload.taken.store(true, Ordering::Release);
                payload.state
            };
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize) };

            struct CreateUiInit {
                dpi: i32,
                font_ui: Hfont,
                font_bold: Hfont,
                font_small: Hfont,
                font_mono: Hfont,
                default_dir: String,
                py_label: String,
                py_found: bool,
                node_label: String,
                node_found: bool,
                voice_label: String,
                voice_found: bool,
                graphify_label: String,
                graphify_found: bool,
                ws_label: String,
                tshark_found: bool,
                gh_label: String,
                ghidra_found: bool,
                pg_label: String,
                pg86: bool,
                sec_status_line: String,
                sec_rec_backend: String,
                sec_wsl_status: String,
                sec_docker_status: String,
                sec_wsl_label: String,
                sec_wsl_enabled: bool,
                sec_wsl_checked: bool,
                sec_docker_img_label: String,
                sec_docker_img_enabled: bool,
                sec_docker_img_checked: bool,
                initial_purge_data: bool,
                initial_log: String,
                uninstall_mode: bool,
                is_upgrade: bool,
            }

            let ui = {
                // SAFETY: `ptr` is valid and non-null; borrow ends before any Win32 control call.
                let state = unsafe { &*ptr };
                let py_label = if let Some((_, ref ver)) = state.python_found {
                    format!("Python + pip ({ver} · erkannt ✔)")
                } else {
                    "Python 3.14.11 + pip (Konsole & Plugins)".to_string()
                };
                let node_label = if let Some((_, ref ver)) = state.node_found {
                    format!("Node.js + npm ({ver} · erkannt ✔)")
                } else {
                    "Node.js LTS + npm/npx (MCP-Server)".to_string()
                };
                let voice_label = if state.voice_found.is_some() {
                    "Sprachpaket Whisper/TTS (bereit ✔)".to_string()
                } else {
                    "Sprachpaket (Whisper STT + Piper TTS)".to_string()
                };
                let graphify_label = if state.graphify_found.is_some() {
                    "Graphify Knowledge Graph (erkannt ✔)".to_string()
                } else {
                    "Graphify (Code-Knowledge-Graph MCP)".to_string()
                };
                let ws_label = if state.tshark_found.is_some() {
                    "Wireshark / tshark (erkannt ✔)".to_string()
                } else {
                    "Wireshark / tshark (Netzwerk-Analyse)".to_string()
                };
                let gh_label = if state.ghidra_found.is_some() {
                    "Ghidra SRE (erkannt ✔)".to_string()
                } else {
                    "Ghidra SRE + JDK 21 (Reverse Eng.)".to_string()
                };
                let (pg22, pg86) = state.prompt_guard_found;
                let pg_label = if pg86 {
                    "Prompt Guard 2 (86M · installiert ✔)".to_string()
                } else if pg22 {
                    "Prompt Guard 2 (86M laden; 22M bereit)".to_string()
                } else {
                    "Prompt Guard 2 (86M Web-Schutz, ~1 GB)".to_string()
                };

                let sr = &state.security_readiness;
                let rec = sr.recommended_sandbox_backend();
                let sec_status_line = sr.summary_line();
                let sec_rec_backend = rec.to_string();
                let sec_wsl_status = if sr.wsl_bwrap_available {
                    "bereit ✔".to_string()
                } else if sr.wsl2_available {
                    "WSL2 erkannt, bwrap wird eingerichtet".to_string()
                } else {
                    "WSL2 fehlt".to_string()
                };
                let sec_docker_status = if sr.docker_available {
                    "erkannt ✔".to_string()
                } else {
                    "nicht gefunden".to_string()
                };
                let (sec_wsl_label, sec_wsl_enabled, sec_wsl_checked) = if sr.wsl_bwrap_available {
                    (
                        "WSL2 + bubblewrap — bereits bereit (FS- & Netzwerk-Isolation ✔)".to_string(),
                        false,
                        true,
                    )
                } else if sr.wsl2_available {
                    (
                        "WSL2 bubblewrap jetzt einrichten (empfohlen für echte Sandbox-Isolation)"
                            .to_string(),
                        true,
                        true,
                    )
                } else {
                    (
                        "WSL2 nicht erkannt — stärkere Isolation später via `wsl --install` oder Docker"
                            .to_string(),
                        false,
                        false,
                    )
                };

                let (sec_docker_img_label, sec_docker_img_enabled, sec_docker_img_checked) =
                    if sr.docker_available || sr.podman_available {
                        let auto_container_ready = (rec == "docker" && sr.docker_available)
                            || (rec == "podman" && sr.podman_available);
                        (
                            "Dev-Sandbox-Image 'hermes-sandbox:dev' (bash/git/python/node/gcc) mitbauen"
                                .to_string(),
                            auto_container_ready,
                            auto_container_ready,
                        )
                    } else {
                        (
                            "Dev-Sandbox-Image 'hermes-sandbox:dev' mitbauen (benötigt Docker/Podman)"
                                .to_string(),
                            false,
                            false,
                        )
                    };

                let initial_log = if state.uninstall_mode {
                    format!(
                        "ℹ Deinstallationsmodus aktiv für: {}\r\nDeine Chats, Profile & Modelle ({}) bleiben standardmäßig erhalten.\r\nAuf \"Deinstallieren\" klicken, um Rainbow Hermes zu entfernen.",
                        state.default_dir,
                        state.state_root.display()
                    )
                } else {
                    format!("Bereit zur Installation.\r\n{sec_status_line}")
                };

                CreateUiInit {
                    dpi: state.dpi,
                    font_ui: state.font_ui,
                    font_bold: state.font_bold,
                    font_small: state.font_small,
                    font_mono: state.font_mono,
                    default_dir: state.default_dir.clone(),
                    py_label,
                    py_found: state.python_found.is_some(),
                    node_label,
                    node_found: state.node_found.is_some(),
                    voice_label,
                    voice_found: state.voice_found.is_some(),
                    graphify_label,
                    graphify_found: state.graphify_found.is_some(),
                    ws_label,
                    tshark_found: state.tshark_found.is_some(),
                    gh_label,
                    ghidra_found: state.ghidra_found.is_some(),
                    pg_label,
                    pg86,
                    sec_status_line,
                    sec_rec_backend,
                    sec_wsl_status,
                    sec_docker_status,
                    sec_wsl_label,
                    sec_wsl_enabled,
                    sec_wsl_checked,
                    sec_docker_img_label,
                    sec_docker_img_enabled,
                    sec_docker_img_checked,
                    initial_purge_data: state.initial_purge_data,
                    initial_log,
                    uninstall_mode: state.uninstall_mode,
                    is_upgrade: state.is_upgrade,
                }
            };

            let h_inst = unsafe { GetModuleHandleW(null()) };
            let dpi = ui.dpi;

            unsafe {
                // ── Page 0: Modus & Ordner ───────────────────────────────────────────
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "1. Benutzermodus wählen (jederzeit in den Einstellungen umschaltbar):",
                    0,
                    0,
                    24,
                    128,
                    612,
                    20,
                    ID_P0_LBL_MODE,
                    ui.font_bold,
                    dpi,
                );
                let combo_exp = create_control(
                    hwnd,
                    h_inst,
                    "COMBOBOX",
                    "",
                    CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_TABSTOP | WS_VSCROLL,
                    0,
                    24,
                    152,
                    612,
                    140,
                    ID_COMBO_EXP_MODE,
                    ui.font_ui,
                    dpi,
                );
                if ui.is_upgrade {
                    combo_add_string(
                        combo_exp,
                        "Bestehenden Benutzermodus & Layout beibehalten (Update)",
                    );
                }
                combo_add_string(
                    combo_exp,
                    "Easy-Modus (Empfohlen) — ruhige Oberfläche ohne Konsole & 3-Schritte-Start",
                );
                combo_add_string(
                    combo_exp,
                    "Developer-Modus — alle Settings, Sandbox-Feinjustierung & Terminal-Deck",
                );
                SendMessageW(combo_exp, CB_SETCURSEL, 0, 0);

                create_control(
                    hwnd,
                    h_inst,
                    "EDIT",
                    "",
                    ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                    WS_EX_CLIENTEDGE,
                    24,
                    186,
                    612,
                    72,
                    ID_LBL_EXP_EXPLAIN,
                    ui.font_ui,
                    dpi,
                );

                let (dir_lbl_y, dir_edit_y, purge_y) = if ui.uninstall_mode {
                    (92, 116, 154)
                } else {
                    (274, 298, 422)
                };
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    if ui.uninstall_mode {
                        "Zu entfernendes Installationsverzeichnis:"
                    } else {
                        "2. Installationsverzeichnis:"
                    },
                    0,
                    0,
                    24,
                    dir_lbl_y,
                    612,
                    20,
                    ID_P0_LBL_DIR,
                    ui.font_bold,
                    dpi,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "EDIT",
                    &ui.default_dir,
                    ES_AUTOHSCROLL | WS_TABSTOP,
                    WS_EX_CLIENTEDGE,
                    24,
                    dir_edit_y,
                    490,
                    28,
                    ID_EDIT_DIR,
                    ui.font_ui,
                    dpi,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Durchsuchen...",
                    BS_PUSHBUTTON | WS_TABSTOP,
                    0,
                    522,
                    dir_edit_y,
                    114,
                    28,
                    ID_BTN_BROWSE,
                    ui.font_ui,
                    dpi,
                );

                let chk_shortcut = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Desktop- & Startmenü-Verknüpfungen erstellen (\"Rusty Hermes\")",
                    BS_AUTOCHECKBOX | WS_TABSTOP,
                    0,
                    24,
                    338,
                    612,
                    24,
                    ID_CHK_SHORTCUT,
                    ui.font_ui,
                    dpi,
                );
                SendMessageW(chk_shortcut, BM_SETCHECK, BST_CHECKED, 0);

                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "ℹ Bestehende Installation erkannt — Datenbank, Chats, Profile & Modelle bleiben beim Update vollständig erhalten.",
                    0,
                    0,
                    24,
                    376,
                    612,
                    38,
                    ID_P0_LBL_UPGRADE,
                    ui.font_small,
                    dpi,
                );

                let chk_purge = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Bei Deinstallation auch Benutzerdaten, Chats & Modelle (hermes.db, Profile, Skills) löschen",
                    BS_AUTOCHECKBOX | WS_TABSTOP,
                    0,
                    24,
                    purge_y,
                    612,
                    24,
                    ID_CHK_PURGE_DATA,
                    ui.font_ui,
                    dpi,
                );
                if ui.initial_purge_data {
                    SendMessageW(chk_purge, BM_SETCHECK, BST_CHECKED, 0);
                }

                // ── Page 1: Komponenten & Schutz ─────────────────────────────────────
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "Optionale Werkzeuge & Laufzeiten (jederzeit nachinstallierbar):",
                    0,
                    0,
                    24,
                    126,
                    612,
                    20,
                    ID_P1_LBL_TOOLS,
                    ui.font_bold,
                    dpi,
                );

                let chk_py = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.py_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if ui.py_found { WS_DISABLED } else { 0 },
                    0,
                    24,
                    150,
                    300,
                    22,
                    ID_CHK_PYTHON,
                    ui.font_ui,
                    dpi,
                );
                SendMessageW(chk_py, BM_SETCHECK, BST_CHECKED, 0);

                let chk_node = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.node_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if ui.node_found { WS_DISABLED } else { 0 },
                    0,
                    24,
                    174,
                    300,
                    22,
                    ID_CHK_NODE,
                    ui.font_ui,
                    dpi,
                );
                SendMessageW(chk_node, BM_SETCHECK, BST_CHECKED, 0);

                let chk_voice = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.voice_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if ui.voice_found { WS_DISABLED } else { 0 },
                    0,
                    24,
                    198,
                    300,
                    22,
                    ID_CHK_VOICE,
                    ui.font_ui,
                    dpi,
                );
                SendMessageW(chk_voice, BM_SETCHECK, BST_CHECKED, 0);

                let chk_pg = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.pg_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if ui.pg86 { WS_DISABLED } else { 0 },
                    0,
                    24,
                    222,
                    300,
                    22,
                    ID_CHK_PROMPT_GUARD,
                    ui.font_ui,
                    dpi,
                );
                SendMessageW(chk_pg, BM_SETCHECK, BST_CHECKED, 0);

                let chk_graphify = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.graphify_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if ui.graphify_found { WS_DISABLED } else { 0 },
                    0,
                    336,
                    150,
                    300,
                    22,
                    ID_CHK_GRAPHIFY,
                    ui.font_ui,
                    dpi,
                );
                if ui.graphify_found {
                    SendMessageW(chk_graphify, BM_SETCHECK, BST_CHECKED, 0);
                }

                let chk_ws = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.ws_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if ui.tshark_found { WS_DISABLED } else { 0 },
                    0,
                    336,
                    174,
                    300,
                    22,
                    ID_CHK_WIRESHARK,
                    ui.font_ui,
                    dpi,
                );
                if ui.tshark_found {
                    SendMessageW(chk_ws, BM_SETCHECK, BST_CHECKED, 0);
                }

                let chk_gh = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.gh_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if ui.ghidra_found { WS_DISABLED } else { 0 },
                    0,
                    336,
                    198,
                    300,
                    22,
                    ID_CHK_GHIDRA,
                    ui.font_ui,
                    dpi,
                );
                if ui.ghidra_found {
                    SendMessageW(chk_gh, BM_SETCHECK, BST_CHECKED, 0);
                }

                // Sicherheit & Sandbox
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "Sicherheit & Sandbox (wird vor dem ersten Start eingerichtet):",
                    0,
                    0,
                    24,
                    252,
                    612,
                    18,
                    ID_P1_LBL_SEC_HDR,
                    ui.font_bold,
                    dpi,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    &ui.sec_status_line,
                    0,
                    0,
                    24,
                    272,
                    612,
                    18,
                    ID_P1_LBL_SEC_STATUS,
                    ui.font_small,
                    dpi,
                );

                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "Sicherheitsprofil:",
                    0,
                    0,
                    24,
                    297,
                    122,
                    20,
                    ID_P1_LBL_PROF,
                    ui.font_bold,
                    dpi,
                );
                let combo_prof = create_control(
                    hwnd,
                    h_inst,
                    "COMBOBOX",
                    "",
                    CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_TABSTOP | WS_VSCROLL,
                    0,
                    150,
                    294,
                    486,
                    140,
                    ID_COMBO_SEC_PROFILE,
                    ui.font_ui,
                    dpi,
                );
                if ui.is_upgrade {
                    combo_add_string(
                        combo_prof,
                        "Bestehendes Sicherheitsprofil beibehalten (Update)",
                    );
                }
                combo_add_string(
                    combo_prof,
                    "Standard — Alltag & lokale Entwicklung (Projekt-Sandbox + Live-Lease)",
                );
                combo_add_string(
                    combo_prof,
                    "Strict + Live-PC-Lease — Zero-Trust Sandbox + zeitlicher Host-Zugriff",
                );
                combo_add_string(
                    combo_prof,
                    "Strict / Zero-Trust — Maximale Isolation (ohne zeitliche Live-Leases)",
                );
                SendMessageW(combo_prof, CB_SETCURSEL, 0, 0);

                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "Sandbox-Backend:",
                    0,
                    0,
                    24,
                    327,
                    122,
                    20,
                    ID_P1_LBL_BACK,
                    ui.font_bold,
                    dpi,
                );
                let combo_back = create_control(
                    hwnd,
                    h_inst,
                    "COMBOBOX",
                    "",
                    CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_TABSTOP | WS_VSCROLL,
                    0,
                    150,
                    324,
                    486,
                    140,
                    ID_COMBO_SEC_BACKEND,
                    ui.font_ui,
                    dpi,
                );
                combo_add_string(
                    combo_back,
                    &format!(
                        "Auto — stärkstes verfügbares Backend (aktuell: {})",
                        ui.sec_rec_backend
                    ),
                );
                combo_add_string(
                    combo_back,
                    &format!(
                        "WSL2 bubblewrap (wsl_bwrap) — schnell, ohne Docker [{}]",
                        ui.sec_wsl_status
                    ),
                );
                combo_add_string(
                    combo_back,
                    &format!(
                        "Docker-Container (docker) — Container-Isolation [{}]",
                        ui.sec_docker_status
                    ),
                );
                combo_add_string(
                    combo_back,
                    "Windows Standard (os) — direkt ohne WSL/Docker (RH-001 Manual-Floor)",
                );
                SendMessageW(combo_back, CB_SETCURSEL, 0, 0);

                create_control(
                    hwnd,
                    h_inst,
                    "EDIT",
                    "",
                    ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                    WS_EX_CLIENTEDGE,
                    24,
                    354,
                    612,
                    56,
                    ID_LBL_SEC_EXPLAIN,
                    ui.font_ui,
                    dpi,
                );

                let chk_sec_fc = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Prompt Guard Fail-Closed aktivieren (blockiert unsichere/defekte Web-Scans)",
                    BS_AUTOCHECKBOX | WS_TABSTOP,
                    0,
                    24,
                    416,
                    612,
                    20,
                    ID_CHK_SEC_FAIL_CLOSED,
                    ui.font_ui,
                    dpi,
                );
                SendMessageW(chk_sec_fc, BM_SETCHECK, BST_CHECKED, 0);

                let chk_sec_wsl = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.sec_wsl_label,
                    BS_AUTOCHECKBOX
                        | WS_TABSTOP
                        | if ui.sec_wsl_enabled { 0 } else { WS_DISABLED },
                    0,
                    24,
                    438,
                    612,
                    20,
                    ID_CHK_SEC_WSL_BWRAP,
                    ui.font_ui,
                    dpi,
                );
                if ui.sec_wsl_checked {
                    SendMessageW(chk_sec_wsl, BM_SETCHECK, BST_CHECKED, 0);
                }

                let chk_sec_docker_img = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ui.sec_docker_img_label,
                    BS_AUTOCHECKBOX
                        | WS_TABSTOP
                        | if ui.sec_docker_img_enabled { 0 } else { WS_DISABLED },
                    0,
                    24,
                    460,
                    612,
                    20,
                    ID_CHK_SEC_DOCKER_IMAGE,
                    ui.font_ui,
                    dpi,
                );
                if ui.sec_docker_img_checked {
                    SendMessageW(chk_sec_docker_img, BM_SETCHECK, BST_CHECKED, 0);
                }

                // ── Page 2: Installation & Fortschrittsprotokoll ─────────────────────
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "Installationsfortschritt & Protokoll:",
                    0,
                    0,
                    24,
                    128,
                    612,
                    20,
                    ID_P2_LBL_TITLE,
                    ui.font_bold,
                    dpi,
                );

                let (prog_y, log_y, log_h) = if ui.uninstall_mode {
                    (188, 220, 252)
                } else {
                    (156, 188, 284)
                };
                let prog = create_control(
                    hwnd,
                    h_inst,
                    "msctls_progress32",
                    "",
                    PBS_SMOOTH,
                    0,
                    24,
                    prog_y,
                    612,
                    22,
                    ID_PROGRESS,
                    null_mut(),
                    dpi,
                );
                SendMessageW(prog, PBM_SETRANGE32, 0, 100);

                create_control(
                    hwnd,
                    h_inst,
                    "EDIT",
                    &ui.initial_log,
                    ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                    WS_EX_CLIENTEDGE,
                    24,
                    log_y,
                    612,
                    log_h,
                    ID_EDIT_LOG,
                    ui.font_mono,
                    dpi,
                );

                // ── Footer Navigation Buttons ────────────────────────────────────────
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Rainbow Hermes starten",
                    BS_DEFPUSHBUTTON | WS_TABSTOP,
                    0,
                    24,
                    497,
                    208,
                    32,
                    ID_BTN_LAUNCH,
                    ui.font_bold,
                    dpi,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "← Zurück",
                    BS_PUSHBUTTON | WS_TABSTOP,
                    0,
                    24,
                    497,
                    108,
                    32,
                    ID_BTN_BACK,
                    ui.font_ui,
                    dpi,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Deinstallieren",
                    if ui.uninstall_mode {
                        BS_DEFPUSHBUTTON | WS_TABSTOP
                    } else {
                        BS_PUSHBUTTON | WS_TABSTOP
                    },
                    0,
                    24,
                    497,
                    128,
                    32,
                    ID_BTN_UNINSTALL,
                    if ui.uninstall_mode { ui.font_bold } else { ui.font_ui },
                    dpi,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Weiter →",
                    BS_DEFPUSHBUTTON | WS_TABSTOP,
                    0,
                    394,
                    497,
                    122,
                    32,
                    ID_BTN_NEXT,
                    ui.font_bold,
                    dpi,
                );
                let install_btn_label = if ui.is_upgrade {
                    "Aktualisieren"
                } else {
                    "Installieren"
                };
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    install_btn_label,
                    BS_DEFPUSHBUTTON | WS_TABSTOP,
                    0,
                    384,
                    497,
                    132,
                    32,
                    ID_BTN_INSTALL,
                    ui.font_bold,
                    dpi,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Abbrechen",
                    BS_PUSHBUTTON | WS_TABSTOP,
                    0,
                    526,
                    497,
                    110,
                    32,
                    ID_BTN_CLOSE,
                    ui.font_ui,
                    dpi,
                );

                sync_experience_mode_explain(hwnd, false);
                sync_security_controls_from_selection(hwnd, false);
                set_wizard_step(hwnd, 0);
            }
            0
        }
        WM_PAINT => {
            let mut ps = unsafe { std::mem::zeroed::<PaintStruct>() };
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            let paint_data = if !state_ptr.is_null() {
                // SAFETY: `state_ptr` is non-null from `GWLP_USERDATA`; borrow ends before GDI calls.
                let state = unsafe { &*state_ptr };
                Some((
                    state.dpi,
                    state.current_step,
                    state.uninstall_mode,
                    state.is_upgrade,
                    state.banner_brush,
                    state.step_bar_brush,
                    state.footer_brush,
                    state.border_brush,
                    state.accent_brush,
                    state.rainbow_brushes,
                    state.font_title,
                    state.font_ui,
                    state.font_bold,
                    state.font_small,
                ))
            } else {
                None
            };
            if let Some((
                dpi,
                current_step,
                uninstall_mode,
                is_upgrade,
                banner_brush,
                step_bar_brush,
                footer_brush,
                border_brush,
                accent_brush,
                rainbow_brushes,
                font_title,
                font_ui,
                font_bold,
                font_small,
            )) = paint_data
            {
                let cw = dpi_scale(CLIENT_W, dpi);
                let header_h = dpi_scale(72, dpi);
                let stripe_h = dpi_scale(4, dpi);
                let step_h = dpi_scale(38, dpi);
                let footer_top = dpi_scale(486, dpi);
                let ch = dpi_scale(CLIENT_H, dpi);

                unsafe {
                    // 1. Midnight Header
                    let header_rect = Rect {
                        left: 0,
                        top: 0,
                        right: cw,
                        bottom: header_h,
                    };
                    FillRect(hdc, &header_rect, banner_brush);
                    SetBkMode(hdc, TRANSPARENT);
                    SetTextColor(hdc, rgb(248, 250, 252));
                    let old_font = SelectObject(hdc, font_title);
                    let mut title_rc = Rect {
                        left: dpi_scale(24, dpi),
                        top: dpi_scale(14, dpi),
                        right: dpi_scale(490, dpi),
                        bottom: dpi_scale(44, dpi),
                    };
                    let title_w = to_wide(&format!(
                        "☤ Rainbow Hermes v{}",
                        crate::APP_VERSION
                    ));
                    DrawTextW(hdc, title_w.as_ptr(), -1, &mut title_rc, DT_LEFT | DT_SINGLELINE);

                    SelectObject(hdc, font_small);
                    SetTextColor(hdc, rgb(203, 213, 225));
                    let mut sub_rc = Rect {
                        left: dpi_scale(24, dpi),
                        top: dpi_scale(44, dpi),
                        right: dpi_scale(490, dpi),
                        bottom: dpi_scale(64, dpi),
                    };
                    let sub_w = to_wide("Lokaler KI-Assistent · Offline-Komplettpaket (Desktop, CLI & Gateway)");
                    DrawTextW(hdc, sub_w.as_ptr(), -1, &mut sub_rc, DT_LEFT | DT_SINGLELINE);

                    // Top-right mode indicator
                    SelectObject(hdc, font_bold);
                    let (badge_text, badge_color) = if uninstall_mode {
                        ("Uninstaller", rgb(251, 146, 60))
                    } else if is_upgrade {
                        ("Update-Modus", rgb(56, 189, 248))
                    } else {
                        ("Neuinstallation", rgb(52, 211, 153))
                    };
                    SetTextColor(hdc, badge_color);
                    let mut badge_rc = Rect {
                        left: dpi_scale(496, dpi),
                        top: dpi_scale(20, dpi),
                        right: dpi_scale(636, dpi),
                        bottom: dpi_scale(48, dpi),
                    };
                    let badge_w = to_wide(badge_text);
                    DrawTextW(
                        hdc,
                        badge_w.as_ptr(),
                        -1,
                        &mut badge_rc,
                        DT_RIGHT | DT_SINGLELINE | DT_VCENTER,
                    );

                    // 2. 4 px Rainbow Accent Stripe
                    let seg_w = cw / 5;
                    for (i, brush) in rainbow_brushes.iter().enumerate() {
                        let left = (i as i32) * seg_w;
                        let right = if i == 4 { cw } else { left + seg_w };
                        let seg_rc = Rect {
                            left,
                            top: header_h,
                            right,
                            bottom: header_h + stripe_h,
                        };
                        FillRect(hdc, &seg_rc, *brush);
                    }

                    // 3. 3-Step Indicator Bar (Install/Upgrade mode only)
                    if !uninstall_mode {
                        let bar_top = header_h + stripe_h;
                        let bar_bottom = bar_top + step_h;
                        let bar_rc = Rect {
                            left: 0,
                            top: bar_top,
                            right: cw,
                            bottom: bar_bottom,
                        };
                        FillRect(hdc, &bar_rc, step_bar_brush);
                        let sep_rc = Rect {
                            left: 0,
                            top: bar_bottom - 1,
                            right: cw,
                            bottom: bar_bottom,
                        };
                        FillRect(hdc, &sep_rc, border_brush);

                        let steps: [(i32, i32, &str, &str); 3] = [
                            (24, 216, "1. Modus & Ordner", "✔ Modus & Ordner"),
                            (224, 446, "2. Komponenten & Schutz", "✔ Komponenten & Schutz"),
                            (454, 636, "3. Installation", "✔ Installation"),
                        ];
                        for (idx, (lx, rx, label, done_label)) in steps.iter().enumerate() {
                            let step_u8 = idx as u8;
                            let is_active = current_step == step_u8;
                            let is_done = current_step > step_u8;
                            SelectObject(hdc, if is_active { font_bold } else { font_ui });
                            SetTextColor(
                                hdc,
                                if is_active {
                                    rgb(37, 99, 235)
                                } else if is_done {
                                    rgb(5, 150, 105)
                                } else {
                                    rgb(100, 116, 139)
                                },
                            );
                            let mut s_rc = Rect {
                                left: dpi_scale(*lx, dpi),
                                top: bar_top,
                                right: dpi_scale(*rx, dpi),
                                bottom: bar_bottom - dpi_scale(2, dpi),
                            };
                            let text_w = to_wide(if is_done { done_label } else { label });
                            DrawTextW(
                                hdc,
                                text_w.as_ptr(),
                                -1,
                                &mut s_rc,
                                DT_LEFT | DT_SINGLELINE | DT_VCENTER,
                            );
                            if is_active {
                                let ind_rc = Rect {
                                    left: dpi_scale(*lx, dpi),
                                    top: bar_bottom - dpi_scale(3, dpi),
                                    right: dpi_scale(*rx - 10, dpi),
                                    bottom: bar_bottom,
                                };
                                FillRect(hdc, &ind_rc, accent_brush);
                            }
                        }
                    }

                    // 4. Clean Footer Strip
                    let foot_sep = Rect {
                        left: 0,
                        top: footer_top,
                        right: cw,
                        bottom: footer_top + 1,
                    };
                    FillRect(hdc, &foot_sep, border_brush);
                    let foot_rc = Rect {
                        left: 0,
                        top: footer_top + 1,
                        right: cw,
                        bottom: ch,
                    };
                    FillRect(hdc, &foot_rc, footer_brush);

                    SelectObject(hdc, old_font);
                }
            }
            unsafe { EndPaint(hwnd, &ps) };
            0
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let hdc = w_param as Hdc;
            let ctrl_hwnd = l_param as Hwnd;
            let ctrl_id = if ctrl_hwnd.is_null() {
                0
            } else {
                unsafe { GetDlgCtrlID(ctrl_hwnd) }
            };
            if ctrl_id == ID_LBL_EXP_EXPLAIN
                || ctrl_id == ID_LBL_SEC_EXPLAIN
                || ctrl_id == ID_EDIT_LOG
            {
                // Multiline read-only EDIT controls send WM_CTLCOLORSTATIC. Using OPAQUE + a
                // real system HBRUSH (`GetSysColorBrush`) prevents ghosted/smeared text on scroll.
                unsafe {
                    SetBkMode(hdc, OPAQUE);
                    SetBkColor(hdc, GetSysColor(COLOR_WINDOW));
                    SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
                    GetSysColorBrush(COLOR_WINDOW) as Lresult
                }
            } else if !state_ptr.is_null() {
                let (bg_brush, footer_brush) = unsafe {
                    let st = &*state_ptr;
                    (st.bg_brush, st.footer_brush)
                };
                if msg == WM_CTLCOLORBTN {
                    let is_footer_btn = matches!(
                        ctrl_id,
                        ID_BTN_BACK
                            | ID_BTN_NEXT
                            | ID_BTN_INSTALL
                            | ID_BTN_LAUNCH
                            | ID_BTN_CLOSE
                            | ID_BTN_UNINSTALL
                    );
                    let (br, col) = if is_footer_btn {
                        (footer_brush, rgb(241, 245, 249))
                    } else {
                        (bg_brush, rgb(248, 250, 252))
                    };
                    unsafe {
                        SetBkMode(hdc, OPAQUE);
                        SetBkColor(hdc, col);
                        br as Lresult
                    }
                } else {
                    let is_muted =
                        ctrl_id == ID_P0_LBL_UPGRADE || ctrl_id == ID_P1_LBL_SEC_STATUS;
                    unsafe {
                        SetBkMode(hdc, OPAQUE);
                        SetBkColor(hdc, rgb(248, 250, 252));
                        SetTextColor(
                            hdc,
                            if is_muted {
                                rgb(71, 85, 105)
                            } else {
                                rgb(15, 23, 42)
                            },
                        );
                        bg_brush as Lresult
                    }
                }
            } else {
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
        }
        WM_COMMAND => {
            let ctrl_id = (w_param & 0xFFFF) as i32;
            let notify_code = ((w_param >> 16) & 0xFFFF) as u16;
            if notify_code == CBN_SELCHANGE && !state_ptr.is_null() {
                if ctrl_id == ID_COMBO_EXP_MODE {
                    unsafe { sync_experience_mode_explain(hwnd, true) };
                } else if ctrl_id == ID_COMBO_SEC_PROFILE || ctrl_id == ID_COMBO_SEC_BACKEND {
                    unsafe { sync_security_controls_from_selection(hwnd, true) };
                }
            } else if notify_code == 0 && !state_ptr.is_null() {
                match ctrl_id {
                    ID_BTN_BROWSE => {
                        // Never hold a `GuiState` reference across modal `SHBrowseForFolderW`.
                        if let Some(dir) = unsafe {
                            browse_for_folder(hwnd, "Installationsverzeichnis für Rainbow Hermes wählen")
                        } && unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } != 0
                        {
                            let final_dir = if dir
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| {
                                    n.eq_ignore_ascii_case("bin")
                                        || n.eq_ignore_ascii_case("Rusty_Hermes")
                                        || n.eq_ignore_ascii_case("rusty-hermes")
                                }) {
                                dir
                            } else {
                                dir.join("Rusty_Hermes").join("bin")
                            };
                            let wide = to_wide(&final_dir.to_string_lossy());
                            let edit = unsafe { GetDlgItem(hwnd, ID_EDIT_DIR) };
                            if !edit.is_null() {
                                unsafe { SetWindowTextW(edit, wide.as_ptr()) };
                            }
                        }
                    }
                    ID_BTN_NEXT => {
                        let step = unsafe { (*state_ptr).current_step };
                        if step < 1 {
                            unsafe { set_wizard_step(hwnd, 1) };
                        }
                    }
                    ID_BTN_BACK => {
                        let (step, installing) = unsafe {
                            let st = &*state_ptr;
                            (st.current_step, st.installing)
                        };
                        if !installing && step > 0 {
                            unsafe { set_wizard_step(hwnd, step - 1) };
                        }
                    }
                    ID_BTN_INSTALL => unsafe {
                        start_install_worker(hwnd);
                    },
                    ID_BTN_UNINSTALL => unsafe {
                        start_uninstall_worker(hwnd);
                    },
                    ID_BTN_LAUNCH => {
                        let exe_opt = {
                            // SAFETY: `state_ptr` is non-null; borrow ends before `DestroyWindow`.
                            let state = unsafe { &*state_ptr };
                            state.installed_desktop_exe.clone()
                        };
                        if let Some(exe) = exe_opt {
                            let _ = Command::new(exe).spawn();
                        }
                        unsafe { DestroyWindow(hwnd) };
                    }
                    ID_BTN_CLOSE | 2 => {
                        let is_installing = {
                            // SAFETY: `state_ptr` is non-null; borrow ends before `DestroyWindow`.
                            let state = unsafe { &*state_ptr };
                            state.installing
                        };
                        if !is_installing {
                            unsafe { DestroyWindow(hwnd) };
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_INSTALL_PROGRESS | WM_INSTALL_DONE => {
            if !state_ptr.is_null() {
                let events = {
                    // SAFETY: `state_ptr` is non-null; borrow ends before any Win32 UI/modal calls.
                    let state = unsafe { &*state_ptr };
                    let mut drained = Vec::new();
                    if let Some(ref rx) = state.rx {
                        while let Ok(ev) = rx.try_recv() {
                            drained.push(ev);
                        }
                    }
                    drained
                };
                for ev in events {
                    // Re-verify `GWLP_USERDATA != 0` before every event (previous iteration may
                    // have displayed a modal `MessageBoxW` during which the window was destroyed).
                    let cur_ptr = unsafe { get_state_ptr(hwnd) };
                    if cur_ptr.is_null() {
                        break;
                    }
                    match ev {
                        WorkerEvent::Progress { percent, line } => unsafe {
                            GuiState::set_progress(hwnd, percent);
                            GuiState::append_log(hwnd, &line);
                        },
                        WorkerEvent::FinishedInstall(res) => {
                            {
                                let state = unsafe { &mut *cur_ptr };
                                state.installing = false;
                            }
                            match res {
                                Ok(summary) => {
                                    let desktop_exe = summary.desktop_exe;
                                    {
                                        let ptr = unsafe { get_state_ptr(hwnd) };
                                        if !ptr.is_null() {
                                            let state = unsafe { &mut *ptr };
                                            state.installed_desktop_exe = Some(desktop_exe);
                                            state.install_succeeded = true;
                                        }
                                    }
                                    unsafe {
                                        GuiState::set_progress(hwnd, 100);
                                        let mut extra = String::new();
                                        if summary.state_backed_up > 0
                                            && let Some(ref bdir) = summary.backup_dir
                                        {
                                            extra.push_str(&format!(
                                                "\nℹ {} lokal geänderte Skill/Plugin-Dateien gesichert in: {}",
                                                summary.state_backed_up,
                                                bdir.display()
                                            ));
                                        }
                                        if summary.cleaned_old_files > 0 {
                                            extra.push_str(&format!(
                                                "\nℹ {} alte .old-Backup-Dateien bereinigt.",
                                                summary.cleaned_old_files
                                            ));
                                        }
                                        if summary.hot_replaced_running {
                                            extra.push_str(
                                                "\nℹ Laufende Instanz wurde unterbrechungsfrei aktualisiert — Neustart aktiviert die neue Version.",
                                            );
                                        }
                                        GuiState::append_log(
                                            hwnd,
                                            &format!(
                                                "✔ Installation erfolgreich abgeschlossen ({:.1} MB, {} State-Dateien)!{extra}",
                                                summary.total_bytes as f64 / 1_048_576.0,
                                                summary.state_written
                                            ),
                                        );
                                        set_wizard_step(hwnd, 2);
                                        let btn_close = GetDlgItem(hwnd, ID_BTN_CLOSE);
                                        if !btn_close.is_null() {
                                            EnableWindow(btn_close, 1);
                                            let close_w = to_wide("Fertig");
                                            SetWindowTextW(btn_close, close_w.as_ptr());
                                        }
                                    }
                                }
                                Err(err) => unsafe {
                                    GuiState::set_inputs_enabled(hwnd, true);
                                    set_wizard_step(hwnd, 2);
                                    GuiState::append_log(hwnd, &format!("✖ Fehler: {err:#}"));
                                    let msg_w = to_wide(&format!(
                                        "Installation fehlgeschlagen:\n\n{err:#}"
                                    ));
                                    let cap_w = to_wide("Rainbow Hermes Setup");
                                    MessageBoxW(
                                        hwnd,
                                        msg_w.as_ptr(),
                                        cap_w.as_ptr(),
                                        MB_OK | MB_ICONERROR,
                                    );
                                },
                            }
                        }
                        WorkerEvent::FinishedUninstall(res) => {
                            {
                                let state = unsafe { &mut *cur_ptr };
                                state.installing = false;
                            }
                            match res {
                                Ok(summary) => unsafe {
                                    GuiState::set_progress(hwnd, 100);
                                    let data_note = if summary.purged_state_root {
                                        "\n✔ Benutzerdaten, Chats & Modelle wurden ebenfalls entfernt."
                                            .to_string()
                                    } else if let Some(ref kept) = summary.preserved_state_root {
                                        format!(
                                            "\nℹ Deine Benutzerdaten bleiben erhalten in: {}",
                                            kept.display()
                                        )
                                    } else {
                                        String::new()
                                    };
                                    GuiState::append_log(
                                        hwnd,
                                        &format!(
                                            "✔ Deinstallation erfolgreich abgeschlossen ({} Datei(en), {} Ordner entfernt)!{data_note}",
                                            summary.removed_files,
                                            summary.removed_dirs
                                        ),
                                    );
                                    let btn_close = GetDlgItem(hwnd, ID_BTN_CLOSE);
                                    if !btn_close.is_null() {
                                        EnableWindow(btn_close, 1);
                                        let close_w = to_wide("Schließen");
                                        SetWindowTextW(btn_close, close_w.as_ptr());
                                    }
                                },
                                Err(err) => unsafe {
                                    GuiState::set_inputs_enabled(hwnd, true);
                                    GuiState::append_log(
                                        hwnd,
                                        &format!("✖ Deinstallationsfehler: {err:#}"),
                                    );
                                    let msg_w = to_wide(&format!(
                                        "Deinstallation fehlgeschlagen:\n\n{err:#}"
                                    ));
                                    let cap_w = to_wide("Rainbow Hermes Uninstaller");
                                    MessageBoxW(
                                        hwnd,
                                        msg_w.as_ptr(),
                                        cap_w.as_ptr(),
                                        MB_OK | MB_ICONERROR,
                                    );
                                },
                            }
                        }
                    }
                }
            }
            0
        }
        WM_CLOSE => {
            let is_installing = if !state_ptr.is_null() {
                unsafe { (*state_ptr).installing }
            } else {
                false
            };
            if is_installing {
                return 0;
            }
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            0
        }
        WM_NCDESTROY => {
            if !state_ptr.is_null() {
                // Clear `GWLP_USERDATA` FIRST so any reentrant message during cleanup sees NULL.
                // Freeing GDI fonts/brushes in `WM_NCDESTROY` runs strictly after all child controls
                // have been destroyed so no child ever paints with a deleted HFONT.
                unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
                // SAFETY: `state_ptr` was installed in `WM_CREATE` and `GWLP_USERDATA` is now 0,
                // guaranteeing unique ownership for deallocation.
                let state = unsafe { Box::from_raw(state_ptr) };
                unsafe {
                    state.free_gdi_resources();
                }
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
    }
}

fn hide_own_console_if_standalone() {
    unsafe {
        let con = GetConsoleWindow();
        if !con.is_null() {
            let mut pids = [0u32; 4];
            let count = GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as Dword);
            if count <= 1 {
                ShowWindow(con, SW_HIDE);
            }
        }
    }
}

pub(crate) fn run_gui_installer(
    default_dir: &Path,
    state_root: &Path,
    is_upgrade: bool,
    uninstall_mode: bool,
    initial_purge_data: bool,
) -> Result<()> {
    hide_own_console_if_standalone();

    // `SHBrowseForFolderW` with `BIF_NEWDIALOGSTYLE` requires STA OLE initialization.
    let _ole_guard = OleGuard(unsafe { OleInitialize(null_mut()) } >= 0);

    unsafe {
        enable_per_monitor_dpi_awareness();
        let icc = InitCommonControlsEx {
            dw_size: std::mem::size_of::<InitCommonControlsEx>() as Dword,
            dw_icc: ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
    }

    let dpi = unsafe { query_screen_dpi() };
    let h_inst = unsafe { GetModuleHandleW(null()) };
    let class_name = to_wide("RainbowHermesSetupWizardClass");
    let win_title = to_wide(&format!(
        "Rainbow Hermes v{} — {}",
        crate::APP_VERSION,
        if uninstall_mode {
            "Uninstaller"
        } else {
            "Setup Assistent"
        }
    ));
    let segoe = to_wide("Segoe UI");
    let consolas = to_wide("Consolas");
    // Class owns `class_bg_brush` (freed on failure or process exit); `GuiState` owns its own `bg_brush`.
    let class_bg_brush = unsafe { CreateSolidBrush(rgb(248, 250, 252)) };

    let wc = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as Uint,
        style: 0,
        lpfn_wnd_proc: Some(wnd_proc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: h_inst,
        h_icon: unsafe { LoadIconW(null_mut(), IDI_APPLICATION as *const u16) },
        h_cursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW as *const u16) },
        hbr_background: class_bg_brush,
        lpsz_menu_name: null(),
        lpsz_class_name: class_name.as_ptr(),
        h_icon_sm: null_mut(),
    };

    if unsafe { RegisterClassExW(&wc) } == 0 {
        unsafe {
            if !class_bg_brush.is_null() {
                DeleteObject(class_bg_brush);
            }
        }
        anyhow::bail!("RegisterClassExW fehlgeschlagen");
    }

    let state = Box::new(GuiState {
        dpi,
        current_step: 0,
        install_succeeded: false,
        default_dir: default_dir.to_string_lossy().to_string(),
        state_root: state_root.to_path_buf(),
        is_upgrade,
        uninstall_mode,
        initial_purge_data,
        python_found: detect_python(),
        node_found: detect_node(state_root),
        voice_found: detect_voice_venv(state_root),
        graphify_found: detect_graphify(state_root),
        prompt_guard_found: detect_prompt_guard_models(state_root),
        tshark_found: detect_tshark(),
        ghidra_found: detect_ghidra_dir(state_root),
        security_readiness: probe_host_security_readiness(state_root),
        font_ui: unsafe {
            CreateFontW(
                -dpi_scale(14, dpi),
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                segoe.as_ptr(),
            )
        },
        font_bold: unsafe {
            CreateFontW(
                -dpi_scale(14, dpi),
                0,
                0,
                0,
                600,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                segoe.as_ptr(),
            )
        },
        font_small: unsafe {
            CreateFontW(
                -dpi_scale(12, dpi),
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                segoe.as_ptr(),
            )
        },
        font_title: unsafe {
            CreateFontW(
                -dpi_scale(20, dpi),
                0,
                0,
                0,
                700,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                segoe.as_ptr(),
            )
        },
        font_mono: unsafe {
            CreateFontW(
                -dpi_scale(13, dpi),
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                consolas.as_ptr(),
            )
        },
        banner_brush: unsafe { CreateSolidBrush(rgb(15, 23, 42)) },
        bg_brush: unsafe { CreateSolidBrush(rgb(248, 250, 252)) },
        step_bar_brush: unsafe { CreateSolidBrush(rgb(255, 255, 255)) },
        footer_brush: unsafe { CreateSolidBrush(rgb(241, 245, 249)) },
        border_brush: unsafe { CreateSolidBrush(rgb(226, 232, 240)) },
        accent_brush: unsafe { CreateSolidBrush(rgb(37, 99, 235)) },
        rainbow_brushes: unsafe {
            [
                CreateSolidBrush(rgb(239, 68, 68)),
                CreateSolidBrush(rgb(245, 158, 11)),
                CreateSolidBrush(rgb(16, 185, 129)),
                CreateSolidBrush(rgb(59, 130, 246)),
                CreateSolidBrush(rgb(139, 92, 246)),
            ]
        },
        rx: None,
        installing: false,
        installed_desktop_exe: None,
    });
    let raw_state = Box::into_raw(state);
    let mut create_payload = CreatePayload {
        state: raw_state,
        taken: AtomicBool::new(false),
    };

    let style = WS_OVERLAPPEDWINDOW & !(WS_MAXIMIZEBOX | WS_THICKFRAME);
    let mut wr = Rect {
        left: 0,
        top: 0,
        right: dpi_scale(CLIENT_W, dpi),
        bottom: dpi_scale(CLIENT_H, dpi),
    };
    unsafe { AdjustWindowRectEx(&mut wr, style, 0, 0) };
    let scr_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let scr_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let win_w = (wr.right - wr.left).min((scr_w - 24).max(480));
    let win_h = (wr.bottom - wr.top).min((scr_h - 40).max(420));
    let pos_x = ((scr_w - win_w) / 2).max(16);
    let pos_y = ((scr_h - win_h) / 2).max(12);

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            win_title.as_ptr(),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            h_inst,
            (&mut create_payload as *mut CreatePayload).cast::<c_void>(),
        )
    };
    if hwnd.is_null() {
        // Prevent double-free: only reclaim `raw_state` if `WM_CREATE` never took ownership.
        if !create_payload.taken.load(Ordering::Acquire) {
            let state = unsafe { Box::from_raw(raw_state) };
            unsafe {
                state.free_gdi_resources();
            }
        }
        anyhow::bail!("CreateWindowExW fehlgeschlagen");
    }

    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
    }

    let mut msg = unsafe { std::mem::zeroed::<Msg>() };
    while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
        unsafe {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    Ok(())
}
