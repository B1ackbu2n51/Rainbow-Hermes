//! Native Windows GUI setup wizard for `hermes-installer` (zero external crate dependencies).
//! Uses Win32 `user32`, `gdi32`, `comctl32`, `shell32`, and `kernel32` FFI so it compiles offline
//! on `x86_64-pc-windows-gnu` while preserving full CLI/headless behavior in `main.rs`.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::mpsc;

use anyhow::Result;

use crate::{
    InstallConfig, InstallSummary, UninstallConfig, UninstallSummary, detect_ghidra_dir,
    detect_graphify, detect_node, detect_python, detect_tshark, detect_voice_venv, perform_install,
    perform_uninstall,
};
use hermes_installer::detect_prompt_guard_models;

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

const ES_AUTOHSCROLL: Dword = 0x0080;
const ES_MULTILINE: Dword = 0x0004;
const ES_AUTOVSCROLL: Dword = 0x0040;
const ES_READONLY: Dword = 0x0800;

const PBS_SMOOTH: Dword = 0x01;

const BM_GETCHECK: Uint = 0x00F0;
const BM_SETCHECK: Uint = 0x00F1;
const BST_CHECKED: usize = 1;

const WM_CREATE: Uint = 0x0001;
const WM_DESTROY: Uint = 0x0002;
const WM_PAINT: Uint = 0x000F;
const WM_CLOSE: Uint = 0x0010;
const WM_SETFONT: Uint = 0x0030;
const WM_CTLCOLORSTATIC: Uint = 0x0138;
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

const COLOR_BTNFACE: i32 = 15;
const IDC_ARROW: usize = 32512;
const IDI_APPLICATION: usize = 32512;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const TRANSPARENT: i32 = 1;
const DT_LEFT: Uint = 0x0000_0000;
const DT_SINGLELINE: Uint = 0x0000_0020;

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

const ID_EDIT_DIR: i32 = 101;
const ID_BTN_BROWSE: i32 = 102;
const ID_CHK_SHORTCUT: i32 = 103;
const ID_CHK_WIRESHARK: i32 = 104;
const ID_CHK_GHIDRA: i32 = 105;
const ID_PROGRESS: i32 = 106;
const ID_EDIT_LOG: i32 = 107;
const ID_BTN_INSTALL: i32 = 108;
const ID_BTN_LAUNCH: i32 = 109;
const ID_BTN_CLOSE: i32 = 110;
const ID_CHK_PYTHON: i32 = 111;
const ID_CHK_NODE: i32 = 112;
const ID_CHK_VOICE: i32 = 113;
const ID_CHK_GRAPHIFY: i32 = 114;
const ID_CHK_PROMPT_GUARD: i32 = 115;
const ID_CHK_PURGE_DATA: i32 = 116;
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
    fn LoadCursorW(h_instance: Hinstance, lp_cursor_name: *const u16) -> Hcursor;
    fn LoadIconW(h_instance: Hinstance, lp_icon_name: *const u16) -> Hicon;
    fn GetSystemMetrics(n_index: i32) -> i32;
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
    fn SetTextColor(hdc: Hdc, color: Dword) -> Dword;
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
    fn CoTaskMemFree(pv: *mut c_void);
}

const GWLP_USERDATA: i32 = -21;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn rgb(r: u8, g: u8, b: u8) -> Dword {
    (r as Dword) | ((g as Dword) << 8) | ((b as Dword) << 16)
}

enum WorkerEvent {
    Progress { percent: u8, line: String },
    FinishedInstall(Result<InstallSummary>),
    FinishedUninstall(Result<UninstallSummary>),
}

struct GuiState {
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
    font_ui: Hfont,
    font_bold: Hfont,
    font_title: Hfont,
    font_mono: Hfont,
    banner_brush: Hbrush,
    rx: Option<mpsc::Receiver<WorkerEvent>>,
    installing: bool,
    installed_desktop_exe: Option<PathBuf>,
}

impl GuiState {
    unsafe fn append_log(&self, hwnd: Hwnd, text: &str) {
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

    unsafe fn set_progress(&self, hwnd: Hwnd, percent: u8) {
        let prog = unsafe { GetDlgItem(hwnd, ID_PROGRESS) };
        if !prog.is_null() {
            unsafe { SendMessageW(prog, PBM_SETPOS, percent as Wparam, 0) };
        }
    }

    unsafe fn set_inputs_enabled(&self, hwnd: Hwnd, enabled: bool) {
        let flag = if enabled { 1 } else { 0 };
        for id in [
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
            ID_CHK_PURGE_DATA,
            ID_BTN_INSTALL,
            ID_BTN_UNINSTALL,
        ] {
            let ctrl = unsafe { GetDlgItem(hwnd, id) };
            if !ctrl.is_null() {
                unsafe { EnableWindow(ctrl, flag) };
            }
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
) -> Hwnd {
    let cls_w = to_wide(class);
    let txt_w = to_wide(text);
    let ctrl = unsafe {
        CreateWindowExW(
            ex_style,
            cls_w.as_ptr(),
            txt_w.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            h,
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

unsafe fn start_install_worker(hwnd: Hwnd, state: &mut GuiState) {
    if state.installing {
        return;
    }
    let dir_hwnd = unsafe { GetDlgItem(hwnd, ID_EDIT_DIR) };
    let raw_dir = unsafe { get_window_string(dir_hwnd) };
    let install_dir = if raw_dir.trim().is_empty() {
        PathBuf::from(&state.default_dir)
    } else {
        PathBuf::from(raw_dir.trim())
    };

    let is_checked = |id: i32| -> bool {
        let h = unsafe { GetDlgItem(hwnd, id) };
        !h.is_null() && unsafe { SendMessageW(h, BM_GETCHECK, 0, 0) } as usize == BST_CHECKED
    };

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
        with_wireshark: is_checked(ID_CHK_WIRESHARK),
        with_ghidra: is_checked(ID_CHK_GHIDRA),
        no_extras: false,
        interactive_extras: false,
        wait_pid: None,
        restart_desktop: false,
    };

    state.installing = true;
    unsafe {
        state.set_inputs_enabled(hwnd, false);
        state.set_progress(hwnd, 2);
        state.append_log(hwnd, "Starte Installation...");
    }

    let (tx, rx) = mpsc::channel::<WorkerEvent>();
    state.rx = Some(rx);
    let hwnd_raw = hwnd as usize;

    std::thread::spawn(move || {
        let mut progress = |pct: u8, msg: &str| {
            let _ = tx.send(WorkerEvent::Progress {
                percent: pct,
                line: msg.to_string(),
            });
            unsafe { PostMessageW(hwnd_raw as Hwnd, WM_INSTALL_PROGRESS, 0, 0) };
        };
        let res = perform_install(&cfg, &mut progress);
        let _ = tx.send(WorkerEvent::FinishedInstall(res));
        unsafe { PostMessageW(hwnd_raw as Hwnd, WM_INSTALL_DONE, 0, 0) };
    });
}

unsafe fn start_uninstall_worker(hwnd: Hwnd, state: &mut GuiState) {
    if state.installing {
        return;
    }
    let dir_hwnd = unsafe { GetDlgItem(hwnd, ID_EDIT_DIR) };
    let raw_dir = unsafe { get_window_string(dir_hwnd) };
    let install_dir = if raw_dir.trim().is_empty() {
        PathBuf::from(&state.default_dir)
    } else {
        PathBuf::from(raw_dir.trim())
    };
    let chk_purge = unsafe { GetDlgItem(hwnd, ID_CHK_PURGE_DATA) };
    let purge_data =
        !chk_purge.is_null() && unsafe { SendMessageW(chk_purge, BM_GETCHECK, 0, 0) } as usize == BST_CHECKED;

    let data_line = if purge_data {
        format!(
            "ACHTUNG: Alle Benutzerdaten, Chats, Profile & Modelle unter\n{}\nWERDEN UNWIDERRUFLICH GELÖSCHT!",
            state.state_root.display()
        )
    } else {
        format!(
            "Deine Benutzerdaten (Chats, hermes.db, Profile & Modelle) unter\n{}\nbleiben vollständig erhalten.",
            state.state_root.display()
        )
    };
    let confirm_msg = format!(
        "Rusty Hermes wirklich aus folgendem Ordner deinstallieren?\n\n{}\n\n{}",
        install_dir.display(),
        data_line
    );
    let msg_w = to_wide(&confirm_msg);
    let cap_w = to_wide("Rusty Hermes deinstallieren");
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
        state_root: state.state_root.clone(),
        purge_data,
        skip_os_registration: false,
    };

    state.installing = true;
    unsafe {
        state.set_inputs_enabled(hwnd, false);
        state.set_progress(hwnd, 2);
        state.append_log(hwnd, "Starte Deinstallation...");
    }

    let (tx, rx) = mpsc::channel::<WorkerEvent>();
    state.rx = Some(rx);
    let hwnd_raw = hwnd as usize;

    std::thread::spawn(move || {
        let mut progress = |pct: u8, msg: &str| {
            let _ = tx.send(WorkerEvent::Progress {
                percent: pct,
                line: msg.to_string(),
            });
            unsafe { PostMessageW(hwnd_raw as Hwnd, WM_INSTALL_PROGRESS, 0, 0) };
        };
        let res = perform_uninstall(&cfg, &mut progress);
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
            let cs = unsafe { &*(l_param as *const CreateStructW) };
            let ptr = cs.lp_create_params as *mut GuiState;
            if ptr.is_null() {
                return -1;
            }
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize) };
            let state = unsafe { &*ptr };
            let h_inst = unsafe { GetModuleHandleW(null()) };

            // Installationsverzeichnis
            unsafe {
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "Installationsverzeichnis:",
                    0,
                    0,
                    20,
                    88,
                    300,
                    20,
                    0,
                    state.font_bold,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "EDIT",
                    &state.default_dir,
                    ES_AUTOHSCROLL | WS_TABSTOP,
                    WS_EX_CLIENTEDGE,
                    20,
                    112,
                    442,
                    26,
                    ID_EDIT_DIR,
                    state.font_ui,
                );
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Durchsuchen...",
                    BS_PUSHBUTTON | WS_TABSTOP,
                    0,
                    470,
                    111,
                    110,
                    28,
                    ID_BTN_BROWSE,
                    state.font_ui,
                );

                // Optionen
                create_control(
                    hwnd,
                    h_inst,
                    "STATIC",
                    "Optionen & Zusatz-Werkzeuge:",
                    0,
                    0,
                    20,
                    152,
                    300,
                    20,
                    0,
                    state.font_bold,
                );

                let chk_shortcut = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Desktop-Verknüpfung erstellen (\"Rusty Hermes.lnk\")",
                    BS_AUTOCHECKBOX | WS_TABSTOP,
                    0,
                    22,
                    174,
                    540,
                    22,
                    ID_CHK_SHORTCUT,
                    state.font_ui,
                );
                SendMessageW(chk_shortcut, BM_SETCHECK, BST_CHECKED, 0);

                let py_label = if let Some((ref p, ref ver)) = state.python_found {
                    format!("Python + pip erkannt (wird im User PATH registriert): {ver} ({})", p.display())
                } else {
                    "Python 3.14 + pip für Konsole & Plugins mitinstallieren & registrieren".to_string()
                };
                let chk_py = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &py_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if state.python_found.is_some() { WS_DISABLED } else { 0 },
                    0,
                    22,
                    198,
                    558,
                    22,
                    ID_CHK_PYTHON,
                    state.font_ui,
                );
                SendMessageW(chk_py, BM_SETCHECK, BST_CHECKED, 0);

                let node_label = if let Some((ref p, ref ver)) = state.node_found {
                    format!("Node.js + npm/npx erkannt (wird im User PATH registriert): {ver} ({})", p.display())
                } else {
                    "Node.js LTS + npm/npx für MCP-Server & Konsole mitinstallieren & registrieren".to_string()
                };
                let chk_node = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &node_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if state.node_found.is_some() { WS_DISABLED } else { 0 },
                    0,
                    22,
                    222,
                    558,
                    22,
                    ID_CHK_NODE,
                    state.font_ui,
                );
                SendMessageW(chk_node, BM_SETCHECK, BST_CHECKED, 0);

                let voice_label = if let Some(ref p) = state.voice_found {
                    format!("Sprachpaket (Whisper STT + Edge/Piper TTS) — bereit ({})", p.display())
                } else {
                    "Sprachpaket: Whisper STT + Edge/Piper TTS (Python-venv + Basis-Modell)".to_string()
                };
                let chk_voice = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &voice_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if state.voice_found.is_some() { WS_DISABLED } else { 0 },
                    0,
                    22,
                    246,
                    558,
                    22,
                    ID_CHK_VOICE,
                    state.font_ui,
                );
                SendMessageW(chk_voice, BM_SETCHECK, BST_CHECKED, 0);

                let graphify_label = if let Some(ref p) = state.graphify_found {
                    format!("Graphify (Knowledge Graph CLI & MCP) — bereits erkannt ({})", p.display())
                } else {
                    "Graphify (Knowledge Graph CLI & MCP) im Hermes-venv mitinstallieren".to_string()
                };
                let chk_graphify = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &graphify_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if state.graphify_found.is_some() { WS_DISABLED } else { 0 },
                    0,
                    22,
                    270,
                    558,
                    22,
                    ID_CHK_GRAPHIFY,
                    state.font_ui,
                );
                SendMessageW(chk_graphify, BM_SETCHECK, BST_CHECKED, 0);

                let ws_label = if let Some(ref p) = state.tshark_found {
                    format!("Wireshark (tshark) — bereits erkannt ({})", p.display())
                } else {
                    "Wireshark (tshark) für Netzwerk-Analyse installieren (via winget)".to_string()
                };
                let chk_ws = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &ws_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if state.tshark_found.is_some() { WS_DISABLED } else { 0 },
                    0,
                    22,
                    294,
                    558,
                    22,
                    ID_CHK_WIRESHARK,
                    state.font_ui,
                );
                if state.tshark_found.is_some() {
                    SendMessageW(chk_ws, BM_SETCHECK, BST_CHECKED, 0);
                }

                let gh_label = if let Some(ref p) = state.ghidra_found {
                    format!("Ghidra SRE — bereits erkannt ({})", p.display())
                } else {
                    "Ghidra SRE + Temurin JDK 21 für Reverse Engineering installieren (Download)".to_string()
                };
                let chk_gh = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &gh_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if state.ghidra_found.is_some() { WS_DISABLED } else { 0 },
                    0,
                    22,
                    318,
                    558,
                    22,
                    ID_CHK_GHIDRA,
                    state.font_ui,
                );
                if state.ghidra_found.is_some() {
                    SendMessageW(chk_gh, BM_SETCHECK, BST_CHECKED, 0);
                }

                let (pg22, pg86) = state.prompt_guard_found;
                let pg_label = if pg86 && pg22 {
                    "Llama Prompt Guard 2 (86M + 22M Web-/Dokument-Schutz) — bereits installiert".to_string()
                } else if pg86 {
                    "Llama Prompt Guard 2 (86M Web-/Dokument-Schutz) — bereits installiert".to_string()
                } else if pg22 {
                    "Llama Prompt Guard 2 (86M nachladen; 22M bereits installiert)".to_string()
                } else {
                    "Llama Prompt Guard 2 (86M Safetensors, ~1,06 GB) für Web-/Dokument-Schutz laden".to_string()
                };
                let chk_pg = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    &pg_label,
                    BS_AUTOCHECKBOX | WS_TABSTOP | if pg86 { WS_DISABLED } else { 0 },
                    0,
                    22,
                    342,
                    558,
                    22,
                    ID_CHK_PROMPT_GUARD,
                    state.font_ui,
                );
                SendMessageW(chk_pg, BM_SETCHECK, BST_CHECKED, 0);

                let chk_purge = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Bei Deinstallation auch Benutzerdaten, Chats & Modelle (hermes.db, Profile, Skills) löschen",
                    BS_AUTOCHECKBOX | WS_TABSTOP,
                    0,
                    22,
                    368,
                    558,
                    22,
                    ID_CHK_PURGE_DATA,
                    state.font_ui,
                );
                if state.initial_purge_data {
                    SendMessageW(chk_purge, BM_SETCHECK, BST_CHECKED, 0);
                }

                // Fortschrittsbalken + Status-Log
                let prog = create_control(
                    hwnd,
                    h_inst,
                    "msctls_progress32",
                    "",
                    PBS_SMOOTH,
                    0,
                    20,
                    398,
                    560,
                    20,
                    ID_PROGRESS,
                    null_mut(),
                );
                SendMessageW(prog, PBM_SETRANGE32, 0, 100);

                let initial_log = if state.uninstall_mode {
                    format!(
                        "ℹ Deinstallationsmodus aktiv für: {}\r\nDeine Chats, Profile & Modelle ({}) bleiben standardmäßig erhalten.\r\nAuf \"Deinstallieren\" klicken, um Rusty Hermes zu entfernen.",
                        state.default_dir,
                        state.state_root.display()
                    )
                } else if state.is_upgrade {
                    format!(
                        "ℹ Bestehende Installation erkannt in {}\r\nUpdate-Modus aktiv — Datenbank, Profile & Einstellungen bleiben erhalten.\r\nAuf \"Aktualisieren\" klicken zum Updaten oder \"Deinstallieren\" zum Entfernen.",
                        state.default_dir
                    )
                } else {
                    "Bereit zur Installation. Zielordner wählen und auf \"Installieren\" klicken."
                        .to_string()
                };
                create_control(
                    hwnd,
                    h_inst,
                    "EDIT",
                    &initial_log,
                    ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                    WS_EX_CLIENTEDGE,
                    20,
                    424,
                    560,
                    122,
                    ID_EDIT_LOG,
                    state.font_mono,
                );

                // Buttons unten
                let btn_launch = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Rusty Hermes starten",
                    BS_PUSHBUTTON | WS_TABSTOP,
                    0,
                    20,
                    558,
                    164,
                    32,
                    ID_BTN_LAUNCH,
                    state.font_bold,
                );
                ShowWindow(btn_launch, SW_HIDE);

                let btn_uninstall = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Deinstallieren",
                    if state.uninstall_mode {
                        BS_DEFPUSHBUTTON | WS_TABSTOP
                    } else {
                        BS_PUSHBUTTON | WS_TABSTOP
                    },
                    0,
                    196,
                    558,
                    126,
                    32,
                    ID_BTN_UNINSTALL,
                    if state.uninstall_mode {
                        state.font_bold
                    } else {
                        state.font_ui
                    },
                );
                if !state.is_upgrade && !state.uninstall_mode {
                    EnableWindow(btn_uninstall, 0);
                }

                let install_btn_label = if state.is_upgrade {
                    "Aktualisieren"
                } else {
                    "Installieren"
                };
                let btn_install = create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    install_btn_label,
                    if state.uninstall_mode {
                        BS_PUSHBUTTON | WS_TABSTOP
                    } else {
                        BS_DEFPUSHBUTTON | WS_TABSTOP
                    },
                    0,
                    330,
                    558,
                    132,
                    32,
                    ID_BTN_INSTALL,
                    if state.uninstall_mode {
                        state.font_ui
                    } else {
                        state.font_bold
                    },
                );
                if state.uninstall_mode {
                    ShowWindow(btn_install, SW_HIDE);
                }
                create_control(
                    hwnd,
                    h_inst,
                    "BUTTON",
                    "Abbrechen",
                    BS_PUSHBUTTON | WS_TABSTOP,
                    0,
                    470,
                    558,
                    110,
                    32,
                    ID_BTN_CLOSE,
                    state.font_ui,
                );
            }
            0
        }
        WM_PAINT => {
            let mut ps = unsafe { std::mem::zeroed::<PaintStruct>() };
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            if !state_ptr.is_null() {
                let state = unsafe { &*state_ptr };
                let header_rect = Rect {
                    left: 0,
                    top: 0,
                    right: 620,
                    bottom: 72,
                };
                unsafe {
                    FillRect(hdc, &header_rect, state.banner_brush);
                    SetBkMode(hdc, TRANSPARENT);
                    SetTextColor(hdc, rgb(248, 250, 252));
                    let old_font = SelectObject(hdc, state.font_title);
                    let mut title_rc = Rect {
                        left: 20,
                        top: 12,
                        right: 580,
                        bottom: 42,
                    };
                    let title_w = to_wide(&format!(
                        "☤ Rusty Hermes v{} — {}",
                        crate::APP_VERSION,
                        if state.uninstall_mode { "Uninstaller" } else { "Setup Installer" }
                    ));
                    DrawTextW(hdc, title_w.as_ptr(), -1, &mut title_rc, DT_LEFT | DT_SINGLELINE);

                    SelectObject(hdc, state.font_ui);
                    SetTextColor(hdc, rgb(148, 163, 184));
                    let mut sub_rc = Rect {
                        left: 22,
                        top: 42,
                        right: 580,
                        bottom: 64,
                    };
                    let sub_w = to_wide("Offline-fähiges Komplettpaket (Desktop, Gateway, CLI & Agent)");
                    DrawTextW(hdc, sub_w.as_ptr(), -1, &mut sub_rc, DT_LEFT | DT_SINGLELINE);
                    SelectObject(hdc, old_font);
                }
            }
            unsafe { EndPaint(hwnd, &ps) };
            0
        }
        WM_CTLCOLORSTATIC => {
            unsafe {
                SetBkMode(w_param as Hdc, TRANSPARENT);
            }
            (COLOR_BTNFACE + 1) as Lresult
        }
        WM_COMMAND => {
            let ctrl_id = (w_param & 0xFFFF) as i32;
            let notify_code = ((w_param >> 16) & 0xFFFF) as u16;
            if notify_code == 0 && !state_ptr.is_null() {
                let state = unsafe { &mut *state_ptr };
                match ctrl_id {
                    ID_BTN_BROWSE => {
                        if let Some(dir) = unsafe { browse_for_folder(hwnd, "Installationsverzeichnis für Rusty Hermes wählen") } {
                            let final_dir = if dir
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| {
                                    n.eq_ignore_ascii_case("bin")
                                        || n.eq_ignore_ascii_case("Rusty_Hermes")
                                        || n.eq_ignore_ascii_case("rusty-hermes")
                                })
                            {
                                dir
                            } else {
                                dir.join("Rusty_Hermes").join("bin")
                            };
                            let wide = to_wide(&final_dir.to_string_lossy());
                            let edit = unsafe { GetDlgItem(hwnd, ID_EDIT_DIR) };
                            unsafe { SetWindowTextW(edit, wide.as_ptr()) };
                        }
                    }
                    ID_BTN_INSTALL => unsafe {
                        start_install_worker(hwnd, state);
                    },
                    ID_BTN_UNINSTALL => unsafe {
                        start_uninstall_worker(hwnd, state);
                    },
                    ID_BTN_LAUNCH => {
                        if let Some(ref exe) = state.installed_desktop_exe {
                            let _ = Command::new(exe).spawn();
                        }
                        unsafe { DestroyWindow(hwnd) };
                    }
                    ID_BTN_CLOSE | 2 if !state.installing => {
                        unsafe { DestroyWindow(hwnd) };
                    }
                    _ => {}
                }
            }
            0
        }
        WM_INSTALL_PROGRESS | WM_INSTALL_DONE => {
            if !state_ptr.is_null() {
                let state = unsafe { &mut *state_ptr };
                let mut events = Vec::new();
                if let Some(ref rx) = state.rx {
                    while let Ok(ev) = rx.try_recv() {
                        events.push(ev);
                    }
                }
                for ev in events {
                    match ev {
                        WorkerEvent::Progress { percent, line } => unsafe {
                            state.set_progress(hwnd, percent);
                            state.append_log(hwnd, &line);
                        },
                        WorkerEvent::FinishedInstall(res) => {
                            state.installing = false;
                            match res {
                                Ok(summary) => unsafe {
                                    state.set_progress(hwnd, 100);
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
                                    state.append_log(
                                        hwnd,
                                        &format!(
                                            "✔ Installation erfolgreich abgeschlossen ({:.1} MB, {} State-Dateien)!{extra}",
                                            summary.total_bytes as f64 / 1_048_576.0,
                                            summary.state_written
                                        ),
                                    );
                                    state.installed_desktop_exe = Some(summary.desktop_exe);
                                    let btn_launch = GetDlgItem(hwnd, ID_BTN_LAUNCH);
                                    ShowWindow(btn_launch, SW_SHOW);
                                    let btn_close = GetDlgItem(hwnd, ID_BTN_CLOSE);
                                    let close_w = to_wide("Fertig");
                                    SetWindowTextW(btn_close, close_w.as_ptr());
                                },
                                Err(err) => unsafe {
                                    state.set_inputs_enabled(hwnd, true);
                                    state.append_log(hwnd, &format!("✖ Fehler: {err:#}"));
                                    let msg_w = to_wide(&format!("Installation fehlgeschlagen:\n\n{err:#}"));
                                    let cap_w = to_wide("Rusty Hermes Setup");
                                    MessageBoxW(hwnd, msg_w.as_ptr(), cap_w.as_ptr(), MB_OK | MB_ICONERROR);
                                },
                            }
                        }
                        WorkerEvent::FinishedUninstall(res) => {
                            state.installing = false;
                            match res {
                                Ok(summary) => unsafe {
                                    state.set_progress(hwnd, 100);
                                    let data_note = if summary.purged_state_root {
                                        "\n✔ Benutzerdaten, Chats & Modelle wurden ebenfalls entfernt.".to_string()
                                    } else if let Some(ref kept) = summary.preserved_state_root {
                                        format!("\nℹ Deine Benutzerdaten bleiben erhalten in: {}", kept.display())
                                    } else {
                                        String::new()
                                    };
                                    state.append_log(
                                        hwnd,
                                        &format!(
                                            "✔ Deinstallation erfolgreich abgeschlossen ({} Datei(en), {} Ordner entfernt)!{data_note}",
                                            summary.removed_files,
                                            summary.removed_dirs
                                        ),
                                    );
                                    let btn_close = GetDlgItem(hwnd, ID_BTN_CLOSE);
                                    let close_w = to_wide("Schließen");
                                    SetWindowTextW(btn_close, close_w.as_ptr());
                                },
                                Err(err) => unsafe {
                                    state.set_inputs_enabled(hwnd, true);
                                    state.append_log(hwnd, &format!("✖ Deinstallationsfehler: {err:#}"));
                                    let msg_w = to_wide(&format!("Deinstallation fehlgeschlagen:\n\n{err:#}"));
                                    let cap_w = to_wide("Rusty Hermes Uninstaller");
                                    MessageBoxW(hwnd, msg_w.as_ptr(), cap_w.as_ptr(), MB_OK | MB_ICONERROR);
                                },
                            }
                        }
                    }
                }
            }
            0
        }
        WM_CLOSE => {
            if !state_ptr.is_null() && unsafe { (*state_ptr).installing } {
                return 0;
            }
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            if !state_ptr.is_null() {
                let state = unsafe { Box::from_raw(state_ptr) };
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    if !state.font_ui.is_null() { DeleteObject(state.font_ui); }
                    if !state.font_bold.is_null() { DeleteObject(state.font_bold); }
                    if !state.font_title.is_null() { DeleteObject(state.font_title); }
                    if !state.font_mono.is_null() { DeleteObject(state.font_mono); }
                    if !state.banner_brush.is_null() { DeleteObject(state.banner_brush); }
                }
            }
            unsafe { PostQuitMessage(0) };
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

    unsafe {
        SetProcessDPIAware();
        let icc = InitCommonControlsEx {
            dw_size: std::mem::size_of::<InitCommonControlsEx>() as Dword,
            dw_icc: ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
    }

    let h_inst = unsafe { GetModuleHandleW(null()) };
    let class_name = to_wide("RustyHermesSetupWizardClass");
    let win_title = to_wide(&format!(
        "Rusty Hermes v{} — {}",
        crate::APP_VERSION,
        if uninstall_mode { "Uninstaller" } else { "Setup Installer" }
    ));
    let segoe = to_wide("Segoe UI");
    let consolas = to_wide("Consolas");

    let wc = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as Uint,
        style: 0,
        lpfn_wnd_proc: Some(wnd_proc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: h_inst,
        h_icon: unsafe { LoadIconW(null_mut(), IDI_APPLICATION as *const u16) },
        h_cursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW as *const u16) },
        hbr_background: (COLOR_BTNFACE + 1) as Hbrush,
        lpsz_menu_name: null(),
        lpsz_class_name: class_name.as_ptr(),
        h_icon_sm: null_mut(),
    };

    if unsafe { RegisterClassExW(&wc) } == 0 {
        anyhow::bail!("RegisterClassExW fehlgeschlagen");
    }

    let state = Box::new(GuiState {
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
        font_ui: unsafe { CreateFontW(-14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, segoe.as_ptr()) },
        font_bold: unsafe { CreateFontW(-14, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, segoe.as_ptr()) },
        font_title: unsafe { CreateFontW(-20, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, segoe.as_ptr()) },
        font_mono: unsafe { CreateFontW(-13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, consolas.as_ptr()) },
        banner_brush: unsafe { CreateSolidBrush(rgb(15, 23, 42)) },
        rx: None,
        installing: false,
        installed_desktop_exe: None,
    });
    let raw_state = Box::into_raw(state);

    let win_w = 616;
    let win_h = 656;
    let scr_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let scr_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let pos_x = ((scr_w - win_w) / 2).max(40);
    let pos_y = ((scr_h - win_h) / 2).max(40);

    let style = WS_OVERLAPPEDWINDOW & !(WS_MAXIMIZEBOX | WS_THICKFRAME);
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
            raw_state.cast::<c_void>(),
        )
    };
    if hwnd.is_null() {
        let _ = unsafe { Box::from_raw(raw_state) };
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
