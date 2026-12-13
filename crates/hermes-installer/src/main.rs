//! Native Rusty Hermes cross-platform setup installer (Windows + Linux) & remote support client.
//!
//! Under Windows compiled as `hermes-installer.exe` / `hermes-remote-agent.exe`; under Linux as
//! `hermes-installer-linux-x86_64`. As an offline, self-contained installer it writes all embedded
//! binaries plus the `default-state/` bundle (Skills, Plugins, initial Config DB) to disk.

use anyhow::{Context, Result};
use colored::*;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
mod gui;

pub(crate) use hermes_installer::{
    APP_VERSION, HostSecurityReadiness, InstallerArgs, KNOWN_UNINSTALL_FILES,
    PIPER_VOICE_JSON_SHA256, PIPER_VOICE_ONNX_SHA256, SecuritySetupPlan, canonicalize_install_dir,
    cleanup_stale_old_binaries, cli_bin_name, describe_security_profile_choice, desktop_bin_name,
    detect_prompt_guard_models, ensure_no_symlink_components, extract_exe_from_command_line,
    graphify_venv_bin, install_binaries_atomic, install_timestamp_tag, is_safe_purge_state_dir,
    is_safe_uninstall_dir, is_valid_existing_install_dir, make_reinstall_backup_dir,
    normalize_experience_mode, normalize_prompt_guard_variant, normalize_sandbox_backend,
    normalize_security_profile,
    parse_args, parse_node_version_output, should_overwrite_on_reinstall,
    should_skip_bundled_artifact, state_dest, strip_windows_verbatim_prefix, uninstaller_bin_name,
    validate_remote_server_url, validate_remote_token, voice_venv_dir, voice_venv_python,
};
#[cfg(any(windows, test))]
pub(crate) use hermes_installer::{escape_ps_single_quoted, remove_dir_from_path_list};
#[cfg_attr(windows, allow(unused_imports))]
pub(crate) use hermes_installer::{
    remove_shell_path_block, render_linux_desktop_entry, upsert_shell_path_block,
};

/// Embedded payloads written out during install; each entry is (target file name, bytes),
/// with aliases reusing the same binary bytes under a second name.
#[cfg(windows)]
static DESKTOP_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_DESKTOP_EXE"));
#[cfg(windows)]
static CLI_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_CLI_EXE"));

#[cfg(windows)]
const EMBEDDED: &[(&str, &[u8])] = &[
    ("hermes-desktop.exe", DESKTOP_EXE_BYTES),
    ("rusty-hermes-desktop.exe", DESKTOP_EXE_BYTES),
    ("hermes-cli.exe", CLI_EXE_BYTES),
    ("rusty_hermes.exe", CLI_EXE_BYTES),
    (
        "liblzma-5.dll",
        include_bytes!("../../../dlls/x86_64-pc-windows-msvc/liblzma-5.dll"),
    ),
    (
        "WebView2Loader.dll",
        include_bytes!("../../../dlls/x86_64-pc-windows-msvc/WebView2Loader.dll"),
    ),
];

/// Self-Contained Linux-Komponenten (ohne Windows-DLLs; systemweite WebKitGTK/GTK3-Libs via Distro/.deb).
#[cfg(not(windows))]
static DESKTOP_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_DESKTOP_EXE"));
#[cfg(not(windows))]
static CLI_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_CLI_EXE"));

#[cfg(not(windows))]
const EMBEDDED: &[(&str, &[u8])] = &[
    ("hermes-desktop", DESKTOP_EXE_BYTES),
    ("rusty-hermes-desktop", DESKTOP_EXE_BYTES),
    ("hermes-cli", CLI_EXE_BYTES),
    ("rusty_hermes", CLI_EXE_BYTES),
];

#[cfg(not(windows))]
const APP_ICON_PNG: &[u8] = include_bytes!("../../hermes-desktop/icons/128x128.png");

// Default-State-Bundle (default-state/) — von build.rs generiert.
include!(concat!(env!("OUT_DIR"), "/state_files.rs"));

/// Entry point: remote-support mode (`--remote-token`), uninstall mode (`--uninstall` or
/// launched as `hermes-uninstaller[.exe]`), or a local offline install into
/// `%LOCALAPPDATA%\Rusty_Hermes\bin` (or `--dir`).
pub(crate) struct InstallConfig {
    pub install_dir: PathBuf,
    pub state_root_override: Option<PathBuf>,
    pub create_shortcut: bool,
    pub with_python: bool,
    pub with_node: bool,
    pub with_voice: bool,
    pub with_graphify: bool,
    pub with_prompt_guard: bool,
    pub prompt_guard_variant: String,
    pub experience_mode: Option<String>,
    pub configure_sandbox: bool,
    pub security_profile: Option<String>,
    pub sandbox_backend: Option<String>,
    pub prompt_guard_fail_closed: bool,
    pub allow_session_live_lease: bool,
    pub setup_wsl_bwrap: bool,
    pub build_sandbox_image: bool,
    pub skip_security_setup: bool,
    pub with_wireshark: bool,
    pub with_ghidra: bool,
    pub no_extras: bool,
    pub interactive_extras: bool,
    pub wait_pid: Option<u32>,
    pub restart_desktop: bool,
}

pub(crate) struct InstallSummary {
    pub desktop_exe: PathBuf,
    pub total_bytes: u64,
    #[allow(dead_code)]
    pub state_written: u64,
    pub state_backed_up: u64,
    pub hot_replaced_running: bool,
    pub cleaned_old_files: usize,
    pub backup_dir: Option<PathBuf>,
}

pub(crate) struct UninstallConfig {
    pub install_dir: PathBuf,
    pub state_root: PathBuf,
    pub purge_data: bool,
    pub skip_os_registration: bool,
}

pub(crate) struct UninstallSummary {
    pub install_dir: PathBuf,
    pub removed_files: usize,
    pub removed_dirs: usize,
    pub purged_state_root: bool,
    pub scheduled_self_delete: bool,
    pub preserved_state_root: Option<PathBuf>,
}

#[cfg(windows)]
pub(crate) const WIN_UNINSTALL_REG_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\RustyHermes";
#[cfg(windows)]
pub(crate) const WIN_DEEP_LINK_REG_KEY: &str = r"HKCU\Software\Classes\rusty-hermes";

#[cfg(windows)]
pub(crate) fn default_install_dir() -> PathBuf {
    env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("Rusty_Hermes").join("bin"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\Rusty_Hermes\bin"))
}

#[cfg(windows)]
fn legacy_default_install_dir() -> PathBuf {
    env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("rusty-hermes").join("bin"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\rusty-hermes\bin"))
}

#[cfg(not(windows))]
pub(crate) fn default_install_dir() -> PathBuf {
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("bin"))
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"))
}

#[cfg(windows)]
pub(crate) fn default_state_root() -> PathBuf {
    if let Ok(explicit) = env::var("RUSTY_HERMES_HOME") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("rusty-hermes"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\rusty-hermes"))
}

#[cfg(not(windows))]
pub(crate) fn default_state_root() -> PathBuf {
    if let Ok(explicit) = env::var("RUSTY_HERMES_HOME") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".hermes"))
        .unwrap_or_else(|| PathBuf::from("/tmp/.hermes"))
}

/// Detects a previously installed Rusty Hermes binary directory (including custom `--dir` installs)
/// via `HERMES_INSTALL_DIR`, deep-link / `.desktop` registration, default path, or `PATH`.
pub(crate) fn detect_existing_install_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = env::var("HERMES_INSTALL_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_valid_existing_install_dir(&p) {
                return Some(p);
            }
        }
    }

    #[cfg(windows)]
    {
        // 1. Check Apps & Features Uninstall registration (`InstallLocation`)
        if let Ok(out) = spawn_silent_command("reg")
            .args(["query", WIN_UNINSTALL_REG_KEY, "/v", "InstallLocation"])
            .stdin(std::process::Stdio::null())
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(pos) = line.find("REG_SZ") {
                    let value = line[pos + "REG_SZ".len()..].trim();
                    let p = PathBuf::from(value);
                    if is_valid_existing_install_dir(&p) {
                        return Some(strip_windows_verbatim_prefix(p));
                    }
                }
            }
        }
        // 2. Canonical default path (`%LOCALAPPDATA%\Rusty_Hermes\bin`)
        let def = default_install_dir();
        if is_valid_existing_install_dir(&def) {
            return Some(def);
        }
        // 3. Protocol handler registration (`rusty-hermes://`)
        if let Ok(out) = spawn_silent_command("reg")
            .args([
                "query",
                r"HKCU\Software\Classes\rusty-hermes\shell\open\command",
                "/ve",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(pos) = line.find("REG_SZ") {
                    let value = line[pos + "REG_SZ".len()..].trim();
                    if let Some(exe) = extract_exe_from_command_line(value)
                        && let Some(parent) = exe.parent()
                        && is_valid_existing_install_dir(parent)
                    {
                        return Some(strip_windows_verbatim_prefix(parent.to_path_buf()));
                    }
                }
            }
        }
        // 4. Legacy `%LOCALAPPDATA%\rusty-hermes\bin` path
        let legacy = legacy_default_install_dir();
        if is_valid_existing_install_dir(&legacy) {
            return Some(legacy);
        }
        for exe in windows_where_paths("hermes-desktop.exe") {
            if let Some(parent) = exe.parent()
                && is_valid_existing_install_dir(parent)
            {
                return Some(strip_windows_verbatim_prefix(parent.to_path_buf()));
            }
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(data_home) = xdg_data_home() {
            let desktop_file = data_home.join("applications").join("rusty-hermes.desktop");
            if let Ok(content) = fs::read_to_string(&desktop_file) {
                for line in content.lines() {
                    if let Some(raw_exec) = line.trim().strip_prefix("Exec=") {
                        let unescaped = raw_exec.replace("\\\"", "\"").replace("\\\\", "\\");
                        if let Some(exe) = extract_exe_from_command_line(&unescaped)
                            && let Some(parent) = exe.parent()
                            && is_valid_existing_install_dir(parent)
                        {
                            return Some(parent.to_path_buf());
                        }
                    }
                }
            }
        }
        let def = default_install_dir();
        if is_valid_existing_install_dir(&def) {
            return Some(def);
        }
    }

    None
}

/// Returns `(target_install_dir, is_existing_upgrade)` for pre-filling CLI/GUI defaults.
pub(crate) fn preferred_install_dir() -> (PathBuf, bool) {
    match detect_existing_install_dir() {
        Some(existing) => (existing, true),
        None => (default_install_dir(), false),
    }
}

fn wait_for_pid_exit(pid: u32, max_wait: std::time::Duration) {
    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        #[cfg(windows)]
        let alive = spawn_silent_command("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout).contains(&pid.to_string())
            });
        #[cfg(not(windows))]
        let alive = Path::new(&format!("/proc/{pid}")).exists();
        if !alive {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

pub(crate) fn perform_install(
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) -> Result<InstallSummary> {
    if let Some(pid) = cfg.wait_pid {
        on_progress(
            3,
            &format!("⏳ Warte kurz auf Beendigung von Prozess PID {pid}..."),
        );
        wait_for_pid_exit(pid, std::time::Duration::from_secs(10));
    }

    let install_dir = canonicalize_install_dir(cfg.install_dir.clone())?;
    on_progress(
        5,
        &format!("✔ Erstelle Installationsverzeichnis: {}", install_dir.display()),
    );
    fs::create_dir_all(&install_dir).with_context(|| {
        format!(
            "Verzeichnis nicht anlegbar (Rechte?) — {}: ggf. als Administrator starten",
            install_dir.display()
        )
    })?;

    // ── 2. Eingebettete Komponenten atomar ausliefern (Offline, keine Sidecar-Dateien) ─
    let (total_bytes, hot_replaced_running, cleaned_old_files) =
        install_binaries_atomic(&install_dir, EMBEDDED, on_progress)?;

    // ── 3. Default-State ausliefern (Skills, Plugins, Config-Saat) ───────────
    let state_root = cfg
        .state_root_override
        .clone()
        .unwrap_or_else(default_state_root);
    let had_existing_db = state_root.join("hermes.db").is_file();
    let _ = fs::create_dir_all(&state_root);
    let mut state_written: u64 = 0;
    let mut state_skipped_unchanged: u64 = 0;
    let mut state_backed_up: u64 = 0;
    let mut state_failed: u64 = 0;
    let mut backup_dir: Option<PathBuf> = None;
    let backup_tag = install_timestamp_tag();

    for (rel, bytes) in EMBEDDED_STATE.iter().copied() {
        if should_skip_bundled_artifact(rel) {
            continue;
        }
        let target_root = if rel.starts_with("plugins/") {
            &install_dir
        } else {
            &state_root
        };
        let dest = state_dest(rel, &state_root, &install_dir);
        if ensure_no_symlink_components(target_root, &dest).is_err() {
            state_failed += 1;
            continue;
        }
        if dest.exists() {
            if !should_overwrite_on_reinstall(rel) {
                continue;
            }
            if let Ok(existing_bytes) = fs::read(&dest) {
                if existing_bytes.as_slice() == bytes {
                    state_skipped_unchanged += 1;
                    continue;
                }
                if rel.starts_with("skills/")
                    || rel.starts_with("plugins/")
                    || rel.starts_with("optional-mcps/")
                {
                    let bdir = backup_dir
                        .get_or_insert_with(|| make_reinstall_backup_dir(&state_root, &backup_tag));
                    let bdest = bdir.join(rel);
                    if let Some(bp) = bdest.parent() {
                        let _ = fs::create_dir_all(bp);
                    }
                    if fs::write(&bdest, &existing_bytes).is_ok() {
                        state_backed_up += 1;
                    }
                }
            }
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).ok();
        }
        if fs::write(&dest, bytes).is_ok() {
            state_written += 1;
        } else {
            state_failed += 1;
        }
    }
    let _ = fs::create_dir_all(state_root.join("profiles"));
    on_progress(
        78,
        &format!(
            "✔ Default-State bereitgestellt: {} Dateien geschrieben ({} unverändert) → {}",
            state_written,
            state_skipped_unchanged,
            state_root.display()
        ),
    );
    if state_backed_up > 0
        && let Some(ref bdir) = backup_dir
    {
        on_progress(
            78,
            &format!(
                "ℹ {state_backed_up} lokal geänderte Standard-Skill/Plugin-Dateien gesichert unter: {}",
                bdir.display()
            ),
        );
    }
    if state_failed > 0 {
        on_progress(
            78,
            &format!(
                "⚠ {state_failed} Default-State-Dateien konnten nicht geschrieben werden (Symlink/Zugriffsrechte/Antivirus?)."
            ),
        );
    }

    // ── 4. Optionale Analyse- & Laufzeit-Tools (Python, Node.js, Wireshark & Ghidra) ─
    setup_optional_tools(&state_root, &install_dir, cfg, on_progress);

    // ── 4a. Geführte Sicherheits- & Sandbox-Einrichtung (UX-2) ─────────────────────
    setup_security_components(&state_root, &install_dir, cfg, on_progress);

    // ── 4a2. Benutzermodus (Easy/Developer) & erkannte Tool-Plugins zerstörungsfrei setzen ─
    apply_installer_preferences(&state_root, &install_dir, cfg, had_existing_db, on_progress);

    // ── 4b. Uninstaller-Kopie (`hermes-uninstaller[.exe]`) in `install_dir` bereitstellen ─
    let uninstaller_exe = install_dir.join(uninstaller_bin_name());
    if let Err(e) = provision_uninstaller_copy(&install_dir, &uninstaller_exe) {
        on_progress(
            95,
            &format!("⚠ Uninstaller-Kopie übersprungen: {e}"),
        );
    } else {
        on_progress(
            95,
            &format!("✔ Uninstaller bereitgestellt: {}", uninstaller_exe.display()),
        );
    }

    // ── 5. Desktop-Shortcut, Startmenü & Windows Apps-&-Features Registrierung ──
    let desktop_exe = install_dir.join(desktop_bin_name());
    let workspace_dir = state_root.join("workspace");
    let _ = fs::create_dir_all(&workspace_dir);
    let shortcut_wd = env::var("USERPROFILE")
        .or_else(|_| env::var("HOME"))
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| workspace_dir.clone());
    let skip_os_reg = should_skip_os_registration(cfg.state_root_override.is_some());
    if cfg.create_shortcut && !skip_os_reg {
        match create_desktop_shortcut(&desktop_exe, &shortcut_wd) {
            Ok(path) => on_progress(96, &format!("✔ Desktop-Verknüpfung: {}", path.display())),
            Err(e) => on_progress(96, &format!("⚠ Desktop-Verknüpfung übersprungen: {e}")),
        }
    }
    #[cfg(windows)]
    if !skip_os_reg {
        if cfg.create_shortcut {
            match create_windows_start_menu_shortcuts(&desktop_exe, &uninstaller_exe, &shortcut_wd) {
                Ok(dir) => on_progress(97, &format!("✔ Startmenü-Einträge: {}", dir.display())),
                Err(e) => on_progress(97, &format!("⚠ Startmenü-Einträge übersprungen: {e}")),
            }
        }
        match register_windows_uninstall_entry(&install_dir, &desktop_exe, &uninstaller_exe, total_bytes) {
            Ok(()) => on_progress(98, "✔ Windows \"Apps & Features\" Deinstallation registriert."),
            Err(e) => on_progress(98, &format!("⚠ Apps-&-Features Registrierung übersprungen: {e}")),
        }
    }

    if cfg.restart_desktop && desktop_exe.is_file() {
        let _ = Command::new(&desktop_exe).spawn();
        on_progress(
            99,
            &format!("✔ Rusty Hermes neu gestartet: {}", desktop_exe.display()),
        );
    }

    Ok(InstallSummary {
        desktop_exe,
        total_bytes,
        state_written,
        state_backed_up,
        hot_replaced_running,
        cleaned_old_files,
        backup_dir,
    })
}

fn should_skip_os_registration(has_state_override: bool) -> bool {
    has_state_override
        || env::var("RUSTY_HERMES_SKIP_OS_REG")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn provision_uninstaller_copy(install_dir: &Path, dest: &Path) -> Result<()> {
    let self_exe = env::current_exe().context("current_exe nicht ermittelbar")?;
    ensure_no_symlink_components(install_dir, dest)?;
    let same_file = match (fs::canonicalize(&self_exe), fs::canonicalize(dest)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same_file {
        return Ok(());
    }
    let tmp = install_dir.join(format!(
        "{}.tmp.{}",
        uninstaller_bin_name(),
        std::process::id()
    ));
    ensure_no_symlink_components(install_dir, &tmp)?;
    fs::copy(&self_exe, &tmp)
        .with_context(|| format!("Konnte Uninstaller-Kopie nicht schreiben: {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(&tmp, dest).with_context(|| {
        let _ = fs::remove_file(&tmp);
        format!("Konnte {} nicht nach {} verschieben", tmp.display(), dest.display())
    })?;
    Ok(())
}

#[cfg(windows)]
fn start_menu_programs_dir() -> Option<PathBuf> {
    env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|ad| {
            PathBuf::from(ad)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Rusty Hermes")
        })
}

#[cfg(windows)]
fn create_windows_start_menu_shortcuts(
    desktop_exe: &Path,
    uninstaller_exe: &Path,
    working_dir: &Path,
) -> Result<PathBuf> {
    let sm_dir = start_menu_programs_dir().context("Startmenü-Verzeichnis nicht gefunden")?;
    fs::create_dir_all(&sm_dir)?;
    let app_lnk = sm_dir.join("Rusty Hermes.lnk");
    let uninst_lnk = sm_dir.join("Rusty Hermes deinstallieren.lnk");
    let esc = |p: &Path| escape_ps_single_quoted(&p.display().to_string());
    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell;\
         $s1 = $ws.CreateShortcut('{}');\
         $s1.TargetPath = '{}';\
         $s1.WorkingDirectory = '{}';\
         $s1.Description = 'Rainbow Hermes (Rusty Hermes) Desktop App';\
         $s1.Save();\
         $s2 = $ws.CreateShortcut('{}');\
         $s2.TargetPath = '{}';\
         $s2.Arguments = '--uninstall';\
         $s2.WorkingDirectory = '{}';\
         $s2.Description = 'Rainbow Hermes (Rusty Hermes) deinstallieren';\
         $s2.Save()",
        esc(&app_lnk),
        esc(desktop_exe),
        esc(working_dir),
        esc(&uninst_lnk),
        esc(uninstaller_exe),
        esc(working_dir)
    );
    let out = spawn_silent_command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .stdin(std::process::Stdio::null())
        .output()
        .context("PowerShell nicht verfügbar")?;
    if !out.status.success() {
        anyhow::bail!(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(sm_dir)
}

#[cfg(windows)]
fn register_windows_uninstall_entry(
    install_dir: &Path,
    desktop_exe: &Path,
    uninstaller_exe: &Path,
    total_bytes: u64,
) -> Result<()> {
    let install_loc = strip_windows_verbatim_prefix(install_dir.to_path_buf())
        .display()
        .to_string();
    let display_icon = format!(
        "{},0",
        strip_windows_verbatim_prefix(desktop_exe.to_path_buf()).display()
    );
    let uninst_path = strip_windows_verbatim_prefix(uninstaller_exe.to_path_buf())
        .display()
        .to_string();
    let uninstall_cmd = format!("\"{uninst_path}\" --uninstall");
    let quiet_uninstall_cmd = format!("\"{uninst_path}\" --uninstall --cli --yes");
    let est_kb = (total_bytes / 1024).max(1).to_string();

    let reg_sz_entries: &[(&str, &str)] = &[
        ("DisplayName", "Rainbow Hermes (Rusty Hermes)"),
        ("DisplayVersion", APP_VERSION),
        ("Publisher", "B1ackbu2n51"),
        ("InstallLocation", &install_loc),
        ("DisplayIcon", &display_icon),
        ("UninstallString", &uninstall_cmd),
        ("QuietUninstallString", &quiet_uninstall_cmd),
        ("URLInfoAbout", "https://github.com/B1ackbu2n51/Rainbow-Hermes"),
    ];
    for (name, val) in reg_sz_entries {
        let out = spawn_silent_command("reg")
            .args(["add", WIN_UNINSTALL_REG_KEY, "/v", name, "/t", "REG_SZ", "/d", val, "/f"])
            .stdin(std::process::Stdio::null())
            .output()
            .context("reg.exe nicht verfügbar")?;
        if !out.status.success() {
            anyhow::bail!(
                "reg add {name} fehlgeschlagen: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }
    for (name, val) in [("EstimatedSize", est_kb.as_str()), ("NoModify", "1"), ("NoRepair", "0")] {
        let _ = spawn_silent_command("reg")
            .args(["add", WIN_UNINSTALL_REG_KEY, "/v", name, "/t", "REG_DWORD", "/d", val, "/f"])
            .stdin(std::process::Stdio::null())
            .output();
    }
    Ok(())
}

#[cfg(windows)]
fn stop_running_hermes_in_dir(install_dir: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let dir_clean = strip_windows_verbatim_prefix(install_dir.to_path_buf());
    let esc_dir = escape_ps_single_quoted(&dir_clean.display().to_string());
    let my_pid = std::process::id();
    let script = format!(
        "$dir = '{}'.TrimEnd('\\').ToLowerInvariant(); \
         $procs = Get-CimInstance Win32_Process | Where-Object {{ \
             $_.ProcessId -ne {my_pid} -and $_.ExecutablePath -and \
             $_.ExecutablePath.ToLowerInvariant().StartsWith($dir + '\\') \
         }}; \
         foreach ($p in $procs) {{ \
             try {{ Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }} catch {{}} \
         }}; \
         if ($procs) {{ Write-Output ('STOPPED=' + @($procs).Count) }}",
        esc_dir
    );
    if let Ok(out) = spawn_silent_command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .stdin(std::process::Stdio::null())
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout.contains("STOPPED=") {
            on_progress(
                15,
                "✔ Laufende Rusty-Hermes-Prozesse im Zielordner beendet.",
            );
            std::thread::sleep(std::time::Duration::from_millis(600));
        }
    }
}

#[cfg(not(windows))]
fn stop_running_hermes_in_dir(_install_dir: &Path, _on_progress: &mut dyn FnMut(u8, &str)) {}

#[cfg(windows)]
fn remove_windows_user_path_entry(install_dir: &Path) -> bool {
    let out = match spawn_silent_command("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "[Environment]::GetEnvironmentVariable('Path', 'User')",
        ])
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return false,
    };
    let current = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let (updated, changed) = remove_dir_from_path_list(&current, install_dir, ';');
    if !changed {
        return false;
    }
    let esc_new = escape_ps_single_quoted(&updated);
    let set_cmd = format!(
        "[Environment]::SetEnvironmentVariable('Path', '{}', 'User')",
        esc_new
    );
    spawn_silent_command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &set_cmd])
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(windows)]
fn schedule_windows_self_delete(self_exe: &Path, install_dir: &Path) {
    let self_s = strip_windows_verbatim_prefix(self_exe.to_path_buf())
        .display()
        .to_string();
    let dir_s = strip_windows_verbatim_prefix(install_dir.to_path_buf())
        .display()
        .to_string();
    let parent_rm = install_dir
        .parent()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("Rusty_Hermes") || n.eq_ignore_ascii_case("rusty-hermes"))
        })
        .map(|p| {
            let ps = strip_windows_verbatim_prefix(p.to_path_buf())
                .display()
                .to_string();
            format!(" & rmdir \"{ps}\" 2>nul")
        })
        .unwrap_or_default();
    let batch = format!(
        "ping 127.0.0.1 -n 3 >nul & del /F /Q \"{self_s}\" 2>nul & rmdir \"{dir_s}\" 2>nul{parent_rm}"
    );
    let _ = spawn_silent_command("cmd")
        .args(["/C", &batch])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Cleanly removes installed Rusty Hermes binaries, shortcuts, PATH/OS registrations,
/// and (only if `cfg.purge_data == true`) the user state directory (`hermes.db`, profiles, models).
pub(crate) fn perform_uninstall(
    cfg: &UninstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) -> Result<UninstallSummary> {
    let install_dir = strip_windows_verbatim_prefix(cfg.install_dir.clone());
    if !is_safe_uninstall_dir(&install_dir) {
        anyhow::bail!(
            "Sicherheitsabbruch: '{}' ist kein zulässiges Deinstallationsverzeichnis (System- oder Profil-Stammordner geschützt).",
            install_dir.display()
        );
    }

    on_progress(
        5,
        &format!("Starte Deinstallation aus: {}", install_dir.display()),
    );

    if install_dir.is_dir() {
        stop_running_hermes_in_dir(&install_dir, on_progress);
    }

    let self_exe_canon = env::current_exe().ok().and_then(|p| fs::canonicalize(p).ok());
    let mut removed_files = 0usize;
    let mut removed_dirs = 0usize;
    let mut scheduled_self_delete = false;
    #[cfg(windows)]
    let mut self_exe_for_cleanup: Option<PathBuf> = None;

    if install_dir.is_dir() {
        on_progress(30, "Entferne installierte Programmdateien…");
        removed_files += cleanup_stale_old_binaries(&install_dir);

        for name in KNOWN_UNINSTALL_FILES {
            let target = install_dir.join(name);
            let Ok(meta) = fs::symlink_metadata(&target) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if let Some(ref self_c) = self_exe_canon
                && let Ok(t_c) = fs::canonicalize(&target)
                && *self_c == t_c
            {
                scheduled_self_delete = true;
                #[cfg(windows)]
                {
                    self_exe_for_cleanup = Some(target);
                }
                continue;
            }
            if meta.is_file() && fs::remove_file(&target).is_ok() {
                removed_files += 1;
            }
        }

        // Remove bundled plugins directory inside install_dir (only if not a symlink)
        let plugins_dir = install_dir.join("plugins");
        if let Ok(meta) = fs::symlink_metadata(&plugins_dir)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
            && ensure_no_symlink_components(&install_dir, &plugins_dir).is_ok()
            && fs::remove_dir_all(&plugins_dir).is_ok()
        {
            removed_dirs += 1;
        }

        // Remove empty install_dir (and empty parent `Rusty_Hermes` / `rusty-hermes` if applicable)
        if !scheduled_self_delete && fs::remove_dir(&install_dir).is_ok() {
            removed_dirs += 1;
            if let Some(parent) = install_dir.parent()
                && parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| {
                        n.eq_ignore_ascii_case("Rusty_Hermes")
                            || n.eq_ignore_ascii_case("rusty-hermes")
                    })
                && fs::remove_dir(parent).is_ok()
            {
                removed_dirs += 1;
            }
        }
        on_progress(
            55,
            &format!("✔ {removed_files} Programmdatei(en) entfernt."),
        );
    } else {
        on_progress(
            55,
            &format!("ℹ Installationsordner nicht vorhanden: {}", install_dir.display()),
        );
    }

    // ── OS Integration Cleanup (Shortcuts, Start Menu, Registry, PATH) ──────
    if !cfg.skip_os_registration {
        #[cfg(windows)]
        {
            if let Some(desktop) = desktop_dir() {
                let lnk = desktop.join("Rusty Hermes.lnk");
                if lnk.is_file() && fs::remove_file(&lnk).is_ok() {
                    removed_files += 1;
                    on_progress(65, &format!("✔ Desktop-Verknüpfung entfernt: {}", lnk.display()));
                }
            }
            if let Some(sm_dir) = start_menu_programs_dir()
                && sm_dir.is_dir()
                && fs::remove_dir_all(&sm_dir).is_ok()
            {
                removed_dirs += 1;
                on_progress(70, &format!("✔ Startmenü-Ordner entfernt: {}", sm_dir.display()));
            }
            let _ = spawn_silent_command("reg")
                .args(["delete", WIN_UNINSTALL_REG_KEY, "/f"])
                .stdin(std::process::Stdio::null())
                .output();
            let _ = spawn_silent_command("reg")
                .args(["delete", WIN_DEEP_LINK_REG_KEY, "/f"])
                .stdin(std::process::Stdio::null())
                .output();
            on_progress(75, "✔ Windows \"Apps & Features\" & rusty-hermes:// Protokoll entfernt.");
            if remove_windows_user_path_entry(&install_dir) {
                on_progress(80, "✔ Eintrag aus Benutzer-PATH entfernt.");
            }
        }
        #[cfg(not(windows))]
        {
            if let Ok(data_home) = xdg_data_home() {
                for p in [
                    data_home.join("applications").join("rusty-hermes.desktop"),
                    data_home
                        .join("icons")
                        .join("hicolor")
                        .join("128x128")
                        .join("apps")
                        .join("rusty-hermes.png"),
                ] {
                    if p.is_file() && fs::remove_file(&p).is_ok() {
                        removed_files += 1;
                    }
                }
            }
            if let Ok(home) = env::var("HOME")
                && !home.trim().is_empty()
            {
                let home_dir = PathBuf::from(home.trim());
                let desk_copy = home_dir.join("Desktop").join("rusty-hermes.desktop");
                if desk_copy.is_file() && fs::remove_file(&desk_copy).is_ok() {
                    removed_files += 1;
                }
                for rc_name in [".profile", ".bashrc", ".zshrc"] {
                    let rc_path = home_dir.join(rc_name);
                    if let Ok(content) = fs::read_to_string(&rc_path) {
                        let cleaned = remove_shell_path_block(&content);
                        if cleaned != content {
                            let _ = fs::write(&rc_path, cleaned);
                        }
                    }
                }
            }
            on_progress(80, "✔ Linux .desktop-Starter & Shell-PATH-Block bereinigt.");
        }
    }

    // ── Optional User-Data Purge (`--purge-data`) ───────────────────────────
    let mut purged_state_root = false;
    let mut preserved_state_root = None;
    if cfg.purge_data {
        let state_clean = strip_windows_verbatim_prefix(cfg.state_root.clone());
        if !is_safe_purge_state_dir(&state_clean) {
            anyhow::bail!(
                "Sicherheitsabbruch: '{}' darf nicht automatisch gelöscht werden (muss ein gültiger Hermes-Datenordner sein).",
                state_clean.display()
            );
        }
        if state_clean.is_dir() {
            fs::remove_dir_all(&state_clean).with_context(|| {
                format!(
                    "Konnte Benutzerdatenordner nicht vollständig entfernen: {}",
                    state_clean.display()
                )
            })?;
            purged_state_root = true;
            removed_dirs += 1;
            on_progress(
                94,
                &format!("✔ Benutzerdaten, DB & Modelle entfernt: {}", state_clean.display()),
            );
        }
    } else if cfg.state_root.exists() {
        preserved_state_root = Some(cfg.state_root.clone());
        on_progress(
            94,
            &format!(
                "ℹ Benutzerdaten (Chats, hermes.db, Profile, Modelle) erhalten unter: {}",
                cfg.state_root.display()
            ),
        );
    }

    #[cfg(windows)]
    if scheduled_self_delete
        && let Some(ref self_target) = self_exe_for_cleanup
    {
        schedule_windows_self_delete(self_target, &install_dir);
        on_progress(
            98,
            "ℹ Selbstbereinigung von hermes-uninstaller.exe nach Beendigung geplant.",
        );
    }

    on_progress(100, "✔ Deinstallation abgeschlossen.");

    Ok(UninstallSummary {
        install_dir,
        removed_files,
        removed_dirs,
        purged_state_root,
        scheduled_self_delete,
        preserved_state_root,
    })
}

fn run_cli_uninstall(cli: &InstallerArgs) -> Result<()> {
    println!("{}", "==========================================".yellow());
    println!(
        "{}",
        format!("   ☤ Rusty Hermes v{APP_VERSION} - Uninstaller ")
            .bold()
            .yellow()
    );
    println!("{}", "==========================================".yellow());

    let (detected_dir, _) = preferred_install_dir();
    let install_dir = cli.install_dir.clone().unwrap_or(detected_dir);
    let state_root = default_state_root();

    println!("Installationsordner : {}", install_dir.display());
    if cli.purge_data {
        println!(
            "Benutzerdaten       : {} {}",
            state_root.display(),
            "(WERDEN GELÖSCHT — --purge-data aktiv!)".red().bold()
        );
    } else {
        println!(
            "Benutzerdaten       : {} {}",
            state_root.display(),
            "(bleiben erhalten; zum Löschen --purge-data angeben)".green()
        );
    }

    if !cli.assume_yes {
        print!("\nWirklich deinstallieren? [j/N] ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let ok = io::stdin().lock().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "j" | "ja" | "y" | "yes");
        if !ok {
            println!("Deinstallation abgebrochen.");
            return Ok(());
        }
    }

    let cfg = UninstallConfig {
        install_dir,
        state_root,
        purge_data: cli.purge_data,
        skip_os_registration: should_skip_os_registration(false),
    };
    let mut progress = |_pct: u8, msg: &str| {
        println!("{msg}");
    };
    let summary = perform_uninstall(&cfg, &mut progress)?;

    println!();
    println!(
        "{} Deinstallation aus {} abgeschlossen ({} Datei(en), {} Ordner entfernt).",
        "✔".green().bold(),
        summary.install_dir.display(),
        summary.removed_files,
        summary.removed_dirs
    );
    if summary.purged_state_root {
        println!("✔ Alle Benutzerdaten (hermes.db, Profile, Modelle) wurden gelöscht.");
    } else if let Some(ref kept) = summary.preserved_state_root {
        println!("ℹ Deine Chats, Profile & Modelle liegen weiterhin sicher unter: {}", kept.display());
    }
    if summary.scheduled_self_delete {
        println!("ℹ hermes-uninstaller.exe entfernt sich nach Programmende automatisch.");
    }
    Ok(())
}

fn run_cli_install(cli: &InstallerArgs) -> Result<()> {
    println!("{}", "==========================================".cyan());
    println!(
        "{}",
        format!("   ☤ Rusty Hermes v{APP_VERSION} - Native Setup Installer ")
            .bold()
            .cyan()
    );
    println!("{}", "      (Self-Contained / Offline-fähig)     ".cyan());
    println!("{}", "==========================================".cyan());

    let (default_dir, is_upgrade) = preferred_install_dir();
    if is_upgrade && cli.install_dir.is_none() {
        println!(
            "{} Bestehende Installation erkannt: {} (Update-Modus — Datenbank, Profile & Einstellungen bleiben erhalten)",
            "ℹ".cyan(),
            default_dir.display()
        );
    }
    let interactive_dir = cli.install_dir.is_none();
    let install_dir: PathBuf = match &cli.install_dir {
        Some(dir) => dir.clone(),
        None => {
            println!("\nWähle das Installationsverzeichnis (Enter = Standard):");
            println!("  {}", default_dir.to_string_lossy().yellow());
            print!("Pfad> ");
            let _ = io::stdout().flush();
            let mut line = String::new();
            if io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
                default_dir
            } else {
                PathBuf::from(line.trim())
            }
        }
    };

    let chosen_experience_mode = if let Some(ref m) = cli.experience_mode {
        Some(normalize_experience_mode(m).to_string())
    } else if interactive_dir {
        println!("\nWähle den Benutzermodus (jederzeit in den Einstellungen umschaltbar):");
        if is_upgrade {
            println!("  [0] Bestehenden Benutzermodus beibehalten (Update-Standard)");
        }
        println!("  [1] Easy-Modus (Empfohlen) — ruhiges Layout ohne Konsole & 3-Schritte-Schnellstart");
        println!("  [2] Developer-Modus        — alle Settings, Sandbox-Details & Terminal-Deck");
        let def_mode = if is_upgrade { "0" } else { "1" };
        print!("Benutzermodus [{def_mode}]> ");
        let _ = io::stdout().flush();
        let mut mode_in = String::new();
        let _ = io::stdin().lock().read_line(&mut mode_in);
        let sel = mode_in.trim();
        let sel = if sel.is_empty() { def_mode } else { sel };
        if is_upgrade && sel == "0" {
            None
        } else if sel == "2" {
            Some("developer".to_string())
        } else {
            Some("easy".to_string())
        }
    } else {
        None
    };

    let cfg = InstallConfig {
        install_dir: install_dir.clone(),
        state_root_override: None,
        create_shortcut: !cli.no_shortcut,
        with_python: cli.with_python,
        with_node: cli.with_node,
        with_voice: cli.with_voice,
        with_graphify: cli.with_graphify,
        with_prompt_guard: cli.with_prompt_guard,
        prompt_guard_variant: cli.prompt_guard_variant.clone(),
        experience_mode: chosen_experience_mode,
        configure_sandbox: !cli.no_security_setup,
        security_profile: cli.security_profile.clone(),
        sandbox_backend: cli.sandbox_backend.clone(),
        prompt_guard_fail_closed: cli.prompt_guard_fail_closed,
        allow_session_live_lease: cli.allow_session_live_lease,
        setup_wsl_bwrap: cli.setup_wsl_bwrap,
        build_sandbox_image: cli.build_sandbox_image,
        skip_security_setup: cli.no_security_setup,
        with_wireshark: cli.with_wireshark,
        with_ghidra: cli.with_ghidra,
        no_extras: cli.no_extras,
        interactive_extras: interactive_dir,
        wait_pid: cli.wait_pid,
        restart_desktop: cli.restart_desktop,
    };

    let mut progress = |_pct: u8, msg: &str| {
        println!("{msg}");
    };
    let summary = perform_install(&cfg, &mut progress)?;

    println!();
    println!(
        "{} Bereitgestellt unter: {}  ({:.1} MB, offline vollständig)",
        "✔".green().bold(),
        summary.desktop_exe.parent().unwrap_or(&install_dir).display(),
        summary.total_bytes as f64 / 1_048_576.0
    );
    if summary.cleaned_old_files > 0 {
        println!(
            "ℹ {} alte .old-Backup-Dateien wurden bereinigt.",
            summary.cleaned_old_files
        );
    }
    if summary.state_backed_up > 0
        && let Some(ref bdir) = summary.backup_dir
    {
        println!(
            "ℹ {} lokal geänderte Skill/Plugin-Dateien gesichert in: {}",
            summary.state_backed_up,
            bdir.display()
        );
    }
    if summary.hot_replaced_running {
        println!(
            "ℹ Laufende Instanz wurde unterbrechungsfrei aktualisiert — bitte Rusty Hermes neu starten."
        );
    }
    println!();
    println!("Starte die Anwendung über den Desktop-Shortcut oder direkt:");
    println!("  {}", summary.desktop_exe.to_string_lossy().yellow());
    println!(
        "CLI (im selben Verzeichnis): {} \"Hallo\"",
        summary
            .desktop_exe
            .parent()
            .unwrap_or(&install_dir)
            .join(cli_bin_name())
            .display()
    );
    #[cfg(unix)]
    {
        let installed_bin = summary.desktop_exe.parent().unwrap_or(&install_dir);
        let in_path = env::var("PATH")
            .ok()
            .is_some_and(|p| env::split_paths(&p).any(|entry| entry == installed_bin));
        if !in_path {
            println!(
                "ℹ PATH-Hinweis: Ergänze deine ~/.bashrc oder ~/.zshrc bei Bedarf um:\n  export PATH=\"{}:$PATH\"",
                installed_bin.display()
            );
        }
    }

    println!(
        "\n{}",
        "Installation erfolgreich abgeschlossen!".bold().green()
    );
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();

    // ── Remote Support Mode ──────────────────────────────────────────────────
    let cli = parse_args(&args);

    if cli.show_version {
        println!("rusty-hermes-installer v{APP_VERSION}");
        return Ok(());
    }

    if let Some(raw_token) = cli.remote_token {
        let token = validate_remote_token(&raw_token)?;
        let raw_server = cli.server.unwrap_or_else(|| "http://127.0.0.1:8808".to_string());
        let server = validate_remote_server_url(&raw_server)?;
        println!(
            "{}",
            "=================================================".cyan()
        );
        println!(
            "{}",
            "   ☤ Rusty Hermes - Remote Support Client       "
                .bold()
                .yellow()
        );
        println!(
            "{}",
            "=================================================".cyan()
        );
        println!("Server: {}", server.green());
        println!("Token:  {}", token.cyan());
        println!("\nStarte sichere Remote-Session mit Not-Aus Stop-Knopf...\n");

        #[cfg(windows)]
        {
            // Force TLS 1.2 so Invoke-RestMethod works on older Windows defaults.
            // Pass server & token strictly via environment variables (never interpolated into -Command).
            let cmd = "& { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                 $srv = $env:HERMES_REMOTE_SERVER; $tok = $env:HERMES_REMOTE_TOKEN; \
                 if (-not $srv -or -not $tok) { throw 'Fehlende Remote-Parameter' }; \
                 $u = $srv + '/api/remote/client.ps1'; \
                 $body = (Invoke-WebRequest -Uri $u -UseBasicParsing).Content; \
                 if (-not $body) { throw 'Leeres Remote-Client-Skript' }; \
                 iex $body; Connect-Hermes -Token $tok -Server $srv }";

            let _ = spawn_silent_command("powershell")
                .env("HERMES_REMOTE_SERVER", &server)
                .env("HERMES_REMOTE_TOKEN", &token)
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd])
                .status();
        }
        #[cfg(not(windows))]
        {
            let cmd = "$srv = $env:HERMES_REMOTE_SERVER; $tok = $env:HERMES_REMOTE_TOKEN; \
                 if (-not $srv -or -not $tok) { throw 'Fehlende Remote-Parameter' }; \
                 $u = $srv + '/api/remote/client.ps1'; \
                 $body = (Invoke-WebRequest -Uri $u -UseBasicParsing).Content; \
                 if (-not $body) { throw 'Leeres Remote-Client-Skript' }; \
                 iex $body; Connect-Hermes -Token $tok -Server $srv";
            match Command::new("pwsh")
                .env("HERMES_REMOTE_SERVER", &server)
                .env("HERMES_REMOTE_TOKEN", &token)
                .args(["-NoProfile", "-Command", cmd])
                .status()
            {
                Ok(_) => {}
                Err(_) => {
                    println!(
                        "⚠ Remote-Support-Skript benötigt PowerShell (pwsh). Verbinde alternativ über `{}` oder die Web-UI.",
                        cli_bin_name()
                    );
                }
            }
        }

        return Ok(());
    }

    #[cfg(windows)]
    {
        if cli.uninstall {
            if cli.cli_mode || cli.assume_yes {
                return run_cli_uninstall(&cli);
            }
            let (pref_dir, detected_upgrade) = preferred_install_dir();
            let (initial_dir, is_upgrade) = match cli.install_dir {
                Some(ref dir) => (dir.clone(), is_valid_existing_install_dir(dir)),
                None => (pref_dir, detected_upgrade),
            };
            return gui::run_gui_installer(
                &initial_dir,
                &default_state_root(),
                is_upgrade,
                true,
                cli.purge_data,
            );
        }

        let auto_gui = !cli.cli_mode
            && cli.install_dir.is_none()
            && !cli.with_python
            && !cli.with_node
            && !cli.with_voice
            && !cli.with_graphify
            && !cli.with_prompt_guard
            && cli.experience_mode.is_none()
            && cli.security_profile.is_none()
            && cli.sandbox_backend.is_none()
            && !cli.prompt_guard_fail_closed
            && !cli.setup_wsl_bwrap
            && !cli.build_sandbox_image
            && !cli.no_security_setup
            && !cli.with_wireshark
            && !cli.with_ghidra
            && !cli.no_extras
            && !cli.no_shortcut
            && cli.wait_pid.is_none()
            && !cli.restart_desktop;
        if cli.gui_mode || auto_gui {
            let (pref_dir, detected_upgrade) = preferred_install_dir();
            let (initial_dir, is_upgrade) = match cli.install_dir {
                Some(ref dir) => (dir.clone(), is_valid_existing_install_dir(dir)),
                None => (pref_dir, detected_upgrade),
            };
            return gui::run_gui_installer(
                &initial_dir,
                &default_state_root(),
                is_upgrade,
                false,
                false,
            );
        }
    }

    if cli.uninstall {
        return run_cli_uninstall(&cli);
    }

    run_cli_install(&cli)
}

/// Locate the user's Desktop folder; falls back to the COM Known Folder when USERPROFILE/Desktop is missing.
/// Desktop-Verzeichnis ermitteln (USERPROFILE/Desktop, Fallback: COM Known Folder).
#[cfg(windows)]
fn desktop_dir() -> Option<PathBuf> {
    if let Ok(up) = env::var("USERPROFILE") {
        let d = PathBuf::from(up).join("Desktop");
        if d.is_dir() {
            return Some(d);
        }
    }
    // Fallback: Known Folder via COM (robuster als USERPROFILE/Desktop).
    let script = "([WScript.Shell]::New()).SpecialFolders('Desktop')";
    spawn_silent_command("powershell")
        .args(["-NoProfile", "-Command", script])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.is_dir())
}

/// Create "Rusty Hermes.lnk" on the desktop via a PowerShell/COM script; best-effort, caller reports errors.
/// Legt per PowerShell/COM eine .lnk-Verknüpfung auf dem Desktop an (best-effort).
#[cfg(windows)]
fn create_desktop_shortcut(target: &Path, working_dir: &Path) -> Result<PathBuf> {
    let desktop = desktop_dir().context("Desktop-Verzeichnis nicht gefunden")?;

    let lnk = desktop.join("Rusty Hermes.lnk");
    let esc = |p: &Path| escape_ps_single_quoted(&p.display().to_string());
    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell;\
         $s = $ws.CreateShortcut('{}');\
         $s.TargetPath = '{}';\
         $s.WorkingDirectory = '{}';\
         $s.Description = 'Rusty Hermes Desktop App';\
         $s.Save()",
        esc(&lnk),
        esc(target),
        esc(working_dir)
    );
    let out = spawn_silent_command("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .context("PowerShell nicht verfügbar")?;
    if !out.status.success() {
        anyhow::bail!(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(lnk)
}

#[cfg(not(windows))]
fn xdg_data_home() -> Result<PathBuf> {
    if let Ok(xdg) = env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .context("HOME/XDG_DATA_HOME nicht gesetzt")?;
    Ok(PathBuf::from(home).join(".local").join("share"))
}

#[cfg(not(windows))]
fn create_desktop_shortcut(target: &Path, working_dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let data_home = xdg_data_home()?;
    let icons_dir = data_home
        .join("icons")
        .join("hicolor")
        .join("128x128")
        .join("apps");
    fs::create_dir_all(&icons_dir)?;
    let icon_path = icons_dir.join("rusty-hermes.png");
    let _ = fs::write(&icon_path, APP_ICON_PNG);

    let apps_dir = data_home.join("applications");
    fs::create_dir_all(&apps_dir)?;
    let desktop_file = apps_dir.join("rusty-hermes.desktop");
    let entry = render_linux_desktop_entry(target, working_dir, "rusty-hermes");
    fs::write(&desktop_file, &entry)?;
    fs::set_permissions(&desktop_file, fs::Permissions::from_mode(0o755))?;

    if let Ok(home) = env::var("HOME") {
        let user_desktop = PathBuf::from(home).join("Desktop");
        if user_desktop.is_dir() {
            let desktop_copy = user_desktop.join("rusty-hermes.desktop");
            if fs::write(&desktop_copy, &entry).is_ok() {
                let _ = fs::set_permissions(&desktop_copy, fs::Permissions::from_mode(0o755));
            }
        }
    }
    Ok(desktop_file)
}

#[cfg(windows)]
pub(crate) fn detect_tshark() -> Option<PathBuf> {
    for candidate in [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(out) = Command::new("where").arg("tshark.exe").output()
        && out.status.success()
    {
        let first = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !first.is_empty() {
            return Some(PathBuf::from(first));
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn detect_ghidra_dir(state_root: &Path) -> Option<PathBuf> {
    let is_ghidra_home = |p: &Path| p.join("ghidraRun.bat").is_file() || p.join("ghidraRun").is_file();

    if let Ok(env_dir) = env::var("GHIDRA_INSTALL_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_ghidra_home(&p) {
                return Some(p);
            }
        }
    }

    let mut search_roots: Vec<PathBuf> = vec![state_root.join("tools")];
    if let Ok(local_app_data) = env::var("LOCALAPPDATA") {
        let lad = PathBuf::from(local_app_data);
        search_roots.push(lad.join("Programs").join("ghidra"));
        search_roots.push(lad.join("Programs"));
    }
    if let Ok(user_profile) = env::var("USERPROFILE") {
        let up = PathBuf::from(user_profile);
        search_roots.push(up.join("ghidra"));
        search_roots.push(up.join("tools"));
    }
    search_roots.push(PathBuf::from(r"C:\Program Files\ghidra"));
    search_roots.push(PathBuf::from(r"C:\Program Files"));
    search_roots.push(PathBuf::from(r"C:\"));

    for root in &search_roots {
        if is_ghidra_home(root) {
            return Some(root.clone());
        }
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("ghidra"))
                    && is_ghidra_home(&p)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn which_unix(bin: &str) -> Option<PathBuf> {
    Command::new("which")
        .arg(bin)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .filter(|p| p.is_file())
}

#[cfg(not(windows))]
pub(crate) fn detect_tshark() -> Option<PathBuf> {
    for candidate in ["/usr/bin/tshark", "/usr/local/bin/tshark"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    which_unix("tshark")
}

#[cfg(not(windows))]
pub(crate) fn detect_ghidra_dir(state_root: &Path) -> Option<PathBuf> {
    if let Ok(env_dir) = env::var("GHIDRA_INSTALL_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if p.join("ghidraRun").is_file() {
            return Some(p);
        }
    }
    let tools_dir = state_root.join("tools");
    let home_tools = env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join("tools"));
    let mut roots: Vec<PathBuf> = vec![tools_dir, PathBuf::from("/opt")];
    if let Some(ht) = home_tools {
        roots.push(ht);
    }
    for root in roots {
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("ghidra"))
                    && p.join("ghidraRun").is_file()
                {
                    return Some(p);
                }
            }
        }
    }
    if let Some(g) = which_unix("ghidraRun") {
        return g.parent().map(|p| p.to_path_buf());
    }
    None
}

fn ask_yes_no(prompt: &str) -> bool {
    print!("{prompt} [j/N]: ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(
        line.trim().to_lowercase().as_str(),
        "j" | "ja" | "y" | "yes"
    )
}

#[cfg(windows)]
fn run_winget_install(id: &str, label: &str, on_progress: &mut dyn FnMut(u8, &str)) -> bool {
    on_progress(84, &format!("⏳ Installiere {label} via winget ({id})..."));
    let status = spawn_silent_command("winget")
        .args([
            "install",
            "-e",
            "--id",
            id,
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .stdin(std::process::Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => {
            on_progress(88, &format!("✔ {label} installiert."));
            true
        }
        Ok(s) => {
            on_progress(88, &format!("⚠ winget für {label} beendet mit Status {s}."));
            false
        }
        Err(e) => {
            on_progress(
                88,
                &format!("⚠ winget nicht verfügbar ({e}): bitte {label} manuell installieren."),
            );
            false
        }
    }
}

#[cfg(windows)]
fn install_ghidra_bundle(state_root: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let java_ok = spawn_silent_command("where")
        .arg("java.exe")
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());
    if !java_ok {
        let _ = run_winget_install("EclipseAdoptium.Temurin.21.JDK", "Eclipse Temurin JDK 21", on_progress);
    } else {
        on_progress(89, "✔ Java Runtime bereits vorhanden.");
    }
    let tools_dir = state_root.join("tools");
    let _ = fs::create_dir_all(&tools_dir);
    let ps_dir = escape_ps_single_quoted(&tools_dir.to_string_lossy());
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
         $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest' -Headers @{{'User-Agent'='RustyHermesInstaller'}}; \
         $asset = $rel.assets | Where-Object {{ $_.name -match '^ghidra_[0-9A-Za-z._-]+\\.zip$' }} | Select-Object -First 1; \
         if (-not $asset) {{ throw 'Kein gueltiges Ghidra-Release-ZIP gefunden' }}; \
         if ($asset.browser_download_url -notlike 'https://github.com/NationalSecurityAgency/ghidra/releases/download/*') {{ \
             throw ('Unerwartete Download-Quelle: ' + $asset.browser_download_url) \
         }}; \
         $leaf = Split-Path -Leaf $asset.name; \
         if ($leaf -ne $asset.name -or $leaf -match '\\.\\.') {{ throw 'Unsicherer Archivname' }}; \
         $tmpDir = Join-Path $env:TEMP ('hermes-ghidra-' + [guid]::NewGuid().ToString('N')); \
         New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null; \
         $zip = Join-Path $tmpDir $leaf; \
         try {{ \
             Write-Host ('Lade ' + $leaf + ' herunter...'); \
             Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $zip; \
             if ($rel.body -match 'SHA-256[^0-9A-Fa-f]*([0-9A-Fa-f]{{64}})') {{ \
                 $expected = $Matches[1].ToLower(); \
                 $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower(); \
                 if ($actual -ne $expected) {{ throw ('Ghidra SHA-256 Pruefung fehlgeschlagen: ' + $actual + ' != ' + $expected) }} \
             }} else {{ \
                 throw 'Keine SHA-256-Pruefsumme im Ghidra-Release gefunden (Fail-Closed)' \
             }}; \
             Expand-Archive -Path $zip -DestinationPath '{ps_dir}' -Force; \
         }} finally {{ \
             Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue; \
         }}; \
         $gdir = Get-ChildItem '{ps_dir}' -Directory -Filter 'ghidra*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; \
         if ($gdir) {{ [Environment]::SetEnvironmentVariable('GHIDRA_INSTALL_DIR', $gdir.FullName, 'User'); Write-Host ('GHIDRA_INSTALL_DIR=' + $gdir.FullName) }}"
    );
    on_progress(
        90,
        &format!(
            "⏳ Lade aktuelles Ghidra Release herunter & entpacke nach {}...",
            tools_dir.display()
        ),
    );
    match spawn_silent_command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .stdin(std::process::Stdio::null())
        .status()
    {
        Ok(s) if s.success() => on_progress(94, "✔ Ghidra eingerichtet (GHIDRA_INSTALL_DIR gesetzt)."),
        Ok(s) => on_progress(94, &format!("⚠ Ghidra-Einrichtung beendet mit Status {s}.")),
        Err(e) => on_progress(94, &format!("⚠ Ghidra-Download fehlgeschlagen: {e}")),
    }
}

fn probe_binary_version(candidate: &Path) -> Option<String> {
    if !candidate.is_file() {
        return None;
    }
    let s_lower = candidate.to_string_lossy().to_ascii_lowercase();
    if s_lower.contains(r"\windowsapps\") {
        return None;
    }
    let mut cmd = Command::new(candidate);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    if let Ok(out) = cmd.output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let ver = if !stdout.is_empty() { stdout } else { stderr };
        if !ver.is_empty() {
            return Some(ver);
        }
    }
    None
}

fn check_python_candidate(candidate: &Path) -> Option<(PathBuf, String)> {
    let ver = probe_binary_version(candidate)?;
    if ver.starts_with("Python 3") {
        Some((candidate.to_path_buf(), ver))
    } else {
        None
    }
}

fn check_node_candidate(candidate: &Path) -> Option<(PathBuf, String)> {
    let raw = probe_binary_version(candidate)?;
    let ver = parse_node_version_output(&raw)?;
    Some((candidate.to_path_buf(), ver))
}

#[cfg(windows)]
fn windows_where_paths(bin: &str) -> Vec<PathBuf> {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new("where");
    cmd.arg(bin).creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut out_paths = Vec::new();
    if let Ok(out) = cmd.output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                out_paths.push(PathBuf::from(trimmed));
            }
        }
    }
    out_paths
}

#[cfg(windows)]
pub(crate) fn detect_python() -> Option<(PathBuf, String)> {
    let mut candidates = windows_where_paths("python.exe");
    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let progs = PathBuf::from(&local_app).join("Programs").join("Python");
        if let Ok(entries) = fs::read_dir(&progs) {
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                candidates.push(d.join("python.exe"));
            }
        }
        candidates.push(
            PathBuf::from(&local_app)
                .join("rusty-hermes")
                .join("tools")
                .join("python")
                .join("python.exe"),
        );
    }
    for root in [r"C:\Program Files", r"C:\"] {
        if let Ok(entries) = fs::read_dir(root) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("python3"))
                {
                    candidates.push(p.join("python.exe"));
                }
            }
        }
    }
    for c in candidates {
        if let Some(found) = check_python_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(not(windows))]
pub(crate) fn detect_python() -> Option<(PathBuf, String)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for bin in ["python3", "python"] {
        if let Some(p) = which_unix(bin) {
            candidates.push(p);
        }
    }
    for fixed in ["/usr/bin/python3", "/usr/local/bin/python3"] {
        candidates.push(PathBuf::from(fixed));
    }
    for c in candidates {
        if let Some(found) = check_python_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn detect_node(state_root: &Path) -> Option<(PathBuf, String)> {
    let mut candidates = windows_where_paths("node.exe");
    candidates.push(state_root.join("tools").join("nodejs").join("node.exe"));
    candidates.push(PathBuf::from(r"C:\Program Files\nodejs\node.exe"));
    candidates.push(PathBuf::from(r"C:\Program Files (x86)\nodejs\node.exe"));
    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let la = PathBuf::from(local_app);
        candidates.push(la.join("Programs").join("nodejs").join("node.exe"));
        candidates.push(la.join("rusty-hermes").join("tools").join("nodejs").join("node.exe"));
    }
    if let Ok(nvm_sym) = env::var("NVM_SYMLINK") {
        let trimmed = nvm_sym.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed).join("node.exe"));
        }
    }
    if let Ok(up) = env::var("USERPROFILE") {
        candidates.push(PathBuf::from(up).join(".volta").join("bin").join("node.exe"));
    }
    for c in candidates {
        if let Some(found) = check_node_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(not(windows))]
pub(crate) fn detect_node(state_root: &Path) -> Option<(PathBuf, String)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = which_unix("node") {
        candidates.push(p);
    }
    candidates.push(
        state_root
            .join("tools")
            .join("nodejs")
            .join("bin")
            .join("node"),
    );
    for fixed in ["/usr/bin/node", "/usr/local/bin/node"] {
        candidates.push(PathBuf::from(fixed));
    }
    if let Ok(home) = env::var("HOME") {
        let home_dir = PathBuf::from(home);
        candidates.push(home_dir.join(".volta").join("bin").join("node"));
        candidates.push(
            home_dir
                .join(".fnm")
                .join("aliases")
                .join("default")
                .join("bin")
                .join("node"),
        );
        let nvm_versions = home_dir.join(".nvm").join("versions").join("node");
        if let Ok(entries) = fs::read_dir(&nvm_versions) {
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                candidates.push(d.join("bin").join("node"));
            }
        }
    }
    for c in candidates {
        if let Some(found) = check_node_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(windows)]
fn prepend_dirs_to_current_process_path(dirs: &[PathBuf]) {
    if dirs.is_empty() {
        return;
    }
    let current = env::var("PATH").unwrap_or_default();
    let existing_lower: Vec<String> = current
        .split(';')
        .map(|s| s.trim().trim_end_matches('\\').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut additions: Vec<String> = Vec::new();
    for dir in dirs {
        let s = dir.to_string_lossy().trim().to_string();
        let norm = s.trim_end_matches('\\').to_ascii_lowercase();
        if !norm.is_empty()
            && !existing_lower.contains(&norm)
            && !additions
                .iter()
                .any(|x| x.trim_end_matches('\\').eq_ignore_ascii_case(&norm))
        {
            additions.push(s);
        }
    }
    if !additions.is_empty() {
        let joined = additions.join(";");
        let new_path = if current.is_empty() {
            joined
        } else {
            format!("{joined};{current}")
        };
        // SAFETY: Aktualisiert PATH nur für den eigenen Installer-Prozess & gestartete Kindprozesse.
        unsafe {
            env::set_var("PATH", new_path);
        }
    }
}

#[cfg(windows)]
fn prepend_dirs_to_user_path(dirs: &[PathBuf]) {
    if dirs.is_empty() {
        return;
    }
    prepend_dirs_to_current_process_path(dirs);
    let array_items: Vec<String> = dirs
        .iter()
        .map(|d| format!("'{}'", escape_ps_single_quoted(&d.to_string_lossy())))
        .collect();
    let script = format!(
        "$u = [Environment]::GetEnvironmentVariable('Path', 'User'); \
         if (-not $u) {{ $u = '' }}; \
         $parts = $u -split ';' | Where-Object {{ $_ -ne '' }}; \
         $changed = $false; \
         foreach ($add in @({})) {{ \
             if (-not ($parts | Where-Object {{ $_.TrimEnd('\\') -ieq $add.TrimEnd('\\') }})) {{ \
                 $parts = @($add) + $parts; $changed = $true; \
             }} \
         }}; \
         if ($changed) {{ [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User') }}",
        array_items.join(", ")
    );
    let _ = spawn_silent_command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .stdin(std::process::Stdio::null())
        .status();
}

#[cfg(windows)]
fn probe_npm_version(node_dir: &Path) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let node_exe = node_dir.join("node.exe");
    let npm_cli = node_dir
        .join("node_modules")
        .join("npm")
        .join("bin")
        .join("npm-cli.js");
    if node_exe.is_file() && npm_cli.is_file() {
        let mut cmd = Command::new(&node_exe);
        cmd.arg(&npm_cli)
            .arg("--version")
            .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ver.is_empty() {
                return Some(ver);
            }
        }
    }
    if node_dir.join("npm.cmd").is_file() {
        return Some("npm.cmd".to_string());
    }
    None
}

#[cfg(windows)]
fn ensure_python_on_user_path(python_exe: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let Some(py_dir) = python_exe.parent() else {
        return;
    };
    let scripts_dir = py_dir.join("Scripts");
    prepend_dirs_to_user_path(&[py_dir.to_path_buf(), scripts_dir.clone()]);
    let has_pip = scripts_dir.join("pip.exe").is_file() || scripts_dir.join("pip3.exe").is_file();
    let label = if has_pip {
        "Python & pip im User-PATH registriert"
    } else {
        "Python- & Scripts-Pfad im User-PATH registriert"
    };
    on_progress(81, &format!("✔ {label}: {}", py_dir.display()));
}

#[cfg(windows)]
fn ensure_node_on_user_path(node_exe: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let Some(node_dir) = node_exe.parent() else {
        return;
    };
    let mut dirs = vec![node_dir.to_path_buf()];
    if let Ok(appdata) = env::var("APPDATA") {
        let trimmed = appdata.trim();
        if !trimmed.is_empty() {
            let npm_global = PathBuf::from(trimmed).join("npm");
            let _ = fs::create_dir_all(&npm_global);
            dirs.push(npm_global);
        }
    }
    prepend_dirs_to_user_path(&dirs);
    let npm_hint = match probe_npm_version(node_dir) {
        Some(v) => format!("Node.js & npm ({v}) im User-PATH registriert"),
        None => "Node.js/npm-Pfad im User-PATH registriert".to_string(),
    };
    on_progress(85, &format!("✔ {npm_hint}: {}", node_dir.display()));
}

/// v0.5.19: Offizieller SHA-256-Hash des Python-3.14.11-Windows-64-Bit-Installers (`python-3.14.11-amd64.exe`).
/// Vereinheitlicht mit `hermes-gateway::system_api` (vollständige `cp314`-Wheel-Abdeckung inkl. `onnxruntime`).
#[cfg(windows)]
const PYTHON_31411_AMD64_SHA256: &str =
    "6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae";

#[cfg(windows)]
fn install_python_for_console(on_progress: &mut dyn FnMut(u8, &str)) {
    if detect_python().is_none() {
        let _ = run_winget_install(
            "Python.Python.3.14",
            "Python 3.14 (Konsole & Plugins)",
            on_progress,
        );
    }
    if detect_python().is_none() {
        on_progress(
            81,
            "⏳ Lade offiziellen Python 3.14.11 Installer (python.org, SHA-256-geprüft) herunter...",
        );
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
             $dir = Join-Path $env:TEMP ('hermes-py-' + [Guid]::NewGuid().ToString('N')); \
             New-Item -ItemType Directory -Path $dir -Force | Out-Null; \
             try {{ \
               $exe = Join-Path $dir 'python-3.14.11-amd64.exe'; \
               Invoke-WebRequest -UseBasicParsing -Uri 'https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe' -OutFile $exe; \
               $got = (Get-FileHash -Path $exe -Algorithm SHA256).Hash.ToLowerInvariant(); \
               if ($got -ne '{sha256}') {{ throw ('Python SHA-256 mismatch: ' + $got) }}; \
               $sig = Get-AuthenticodeSignature -FilePath $exe; \
               if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ne 'Python Software Foundation') {{ \
                   throw 'Python installer Authenticode signature verification failed'; \
               }}; \
               Start-Process -FilePath $exe -ArgumentList '/quiet InstallAllUsers=0 PrependPath=1 Include_test=0 Include_pip=1' -Wait; \
             }} finally {{ \
               Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue \
             }}",
            sha256 = PYTHON_31411_AMD64_SHA256
        );
        let _ = spawn_silent_command("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .stdin(std::process::Stdio::null())
            .status();
    }
    if let Some((py_exe, ver)) = detect_python() {
        ensure_python_on_user_path(&py_exe, on_progress);
        on_progress(
            81,
            &format!("✔ Python für Konsole bereit: {ver} ({})", py_exe.display()),
        );
    } else {
        on_progress(
            81,
            "⚠ Python konnte nicht automatisch installiert werden (bitte Python 3 manuell installieren).",
        );
    }
}

#[cfg(windows)]
fn install_node_for_console(state_root: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    if detect_node(state_root).is_none() {
        let _ = run_winget_install(
            "OpenJS.NodeJS.LTS",
            "Node.js LTS (npm/npx)",
            on_progress,
        );
    }
    if detect_node(state_root).is_none() {
        let dest = state_root.join("tools").join("nodejs");
        let ps_dest = escape_ps_single_quoted(&dest.to_string_lossy());
        on_progress(
            85,
            &format!(
                "⏳ Lade portables Node.js LTS (nodejs.org) nach {}...",
                dest.display()
            ),
        );
        const NODE_V26150_WIN_X64_SHA256: &str =
            "879421a4c4fc4c77a55c8e12ac1e1dadb3c4d4a52292d89d86a853468ba97f53";
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
             $ver = 'v26.15.0'; \
             try {{ \
                 $rel = Invoke-RestMethod -Uri 'https://nodejs.org/dist/index.json' -Headers @{{'User-Agent'='RustyHermesInstaller'}}; \
                 $lts = $rel | Where-Object {{ $_.lts -and $_.lts -ne $false }} | Select-Object -First 1; \
                 if ($lts -and $lts.version -and ([string]$lts.version -match '^v\\d+\\.\\d+\\.\\d+$')) {{ $ver = [string]$lts.version }} \
             }} catch {{}}; \
             $tmp = Join-Path $env:TEMP ('hermes-node-' + [guid]::NewGuid().ToString('N')); \
             New-Item -ItemType Directory -Path $tmp -Force | Out-Null; \
             $archiveName = 'node-' + $ver + '-win-x64.zip'; \
             $zip = Join-Path $tmp $archiveName; \
             $extractDir = Join-Path $tmp 'extract'; \
             $dest = '{ps_dest}'; \
             try {{ \
                 Write-Host ('Lade ' + $archiveName + ' & SHASUMS256.txt herunter...'); \
                 if ($ver -eq 'v26.15.0') {{ \
                     $expectedHash = '{pinned_sha}'; \
                 }} else {{ \
                     $sums = (Invoke-WebRequest -Uri ('https://nodejs.org/dist/' + $ver + '/SHASUMS256.txt') -UseBasicParsing).Content; \
                     $expectedLine = ($sums -split '\\r?\\n') | Where-Object {{ $_ -match ('^([0-9a-fA-F]{{64}})\\s+\\*?' + [regex]::Escape($archiveName) + '\\s*$') }} | Select-Object -First 1; \
                     if (-not $expectedLine) {{ throw ('SHA-256 Eintrag fehlt fuer ' + $archiveName) }}; \
                     $expectedHash = ($expectedLine -split '\\s+')[0].Trim().ToLower(); \
                 }}; \
                 Invoke-WebRequest -UseBasicParsing -Uri ('https://nodejs.org/dist/' + $ver + '/' + $archiveName) -OutFile $zip; \
                 $actualHash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower(); \
                 if ($actualHash -ne $expectedHash) {{ throw ('Node.js SHA-256 Pruefung fehlgeschlagen: ' + $actualHash + ' != ' + $expectedHash) }}; \
                 Expand-Archive -Path $zip -DestinationPath $extractDir -Force; \
                 $inner = Get-ChildItem $extractDir -Directory | Select-Object -First 1; \
                 if (-not $inner) {{ throw 'Entpacktes Node.js-Verzeichnis fehlt' }}; \
                 $nodeExe = Join-Path $inner.FullName 'node.exe'; \
                 $sig = Get-AuthenticodeSignature -FilePath $nodeExe; \
                 if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ne 'OpenJS Foundation') {{ \
                     throw ('Node.js Authenticode-Pruefung fehlgeschlagen: ' + $sig.Status) \
                 }}; \
                 $parent = Split-Path -Parent $dest; \
                 if ($parent) {{ New-Item -ItemType Directory -Path $parent -Force | Out-Null }}; \
                 if (Test-Path $dest) {{ Remove-Item -Path $dest -Recurse -Force }}; \
                 Move-Item -Path $inner.FullName -Destination $dest -Force; \
             }} finally {{ \
                 Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue; \
             }}",
            pinned_sha = NODE_V26150_WIN_X64_SHA256
        );
        let _ = spawn_silent_command("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .stdin(std::process::Stdio::null())
            .status();
    }
    if let Some((node_exe, ver)) = detect_node(state_root) {
        ensure_node_on_user_path(&node_exe, on_progress);
        on_progress(
            86,
            &format!("✔ Node.js für Konsole & MCP bereit: {ver} ({})", node_exe.display()),
        );
    } else {
        on_progress(
            86,
            "⚠ Node.js konnte nicht automatisch installiert werden (bitte Node.js LTS von nodejs.org installieren).",
        );
    }
}

#[cfg(windows)]
fn resolve_win_system_tool(program: &std::ffi::OsStr) -> PathBuf {
    let raw = program.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    let sys_root = env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let sys32 = PathBuf::from(sys_root).join("System32");
    let candidate = match lower.as_str() {
        "powershell" | "powershell.exe" => sys32.join("WindowsPowerShell").join("v1.0").join("powershell.exe"),
        "where" | "where.exe" => sys32.join("where.exe"),
        "cmd" | "cmd.exe" => sys32.join("cmd.exe"),
        "reg" | "reg.exe" => sys32.join("reg.exe"),
        "tasklist" | "tasklist.exe" => sys32.join("tasklist.exe"),
        _ => return PathBuf::from(program),
    };
    if candidate.is_file() {
        candidate
    } else {
        PathBuf::from(program)
    }
}

fn spawn_silent_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let resolved = resolve_win_system_tool(program.as_ref());
        let mut cmd = Command::new(resolved);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(program)
    }
}

pub(crate) fn detect_voice_venv(state_root: &Path) -> Option<PathBuf> {
    let py = voice_venv_python(state_root);
    if !py.is_file() {
        return None;
    }
    let ok = spawn_silent_command(&py)
        .args(["-c", "import faster_whisper, edge_tts"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok { Some(py) } else { None }
}

pub(crate) fn detect_graphify(state_root: &Path) -> Option<PathBuf> {
    let venv_bin = graphify_venv_bin(state_root);
    if venv_bin.is_file() {
        return Some(venv_bin);
    }
    #[cfg(windows)]
    {
        for p in windows_where_paths("graphify.exe") {
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        which_unix("graphify")
    }
}

fn ensure_hermes_venv(
    state_root: &Path,
    feature_label: &str,
    on_progress: &mut dyn FnMut(u8, &str),
) -> Option<PathBuf> {
    let py_exe = if let Some((exe, _)) = detect_python() {
        exe
    } else {
        #[cfg(windows)]
        {
            install_python_for_console(on_progress);
            match detect_python() {
                Some((exe, _)) => exe,
                None => {
                    on_progress(
                        83,
                        &format!("⚠ {feature_label} übersprungen (kein Python 3 verfügbar)."),
                    );
                    return None;
                }
            }
        }
        #[cfg(not(windows))]
        {
            let hint = linux_pkg_install_hint("python3 python3-pip python3-venv", "python3 python3-pip", "python python-pip");
            on_progress(
                83,
                &format!("⚠ {feature_label} übersprungen (Python 3 fehlt). Paket-Befehl:\n  {hint}"),
            );
            return None;
        }
    };

    let vdir = voice_venv_dir(state_root);
    let venv_py = voice_venv_python(state_root);
    if !venv_py.is_file() {
        on_progress(
            82,
            &format!("⏳ Erstelle Python-Umgebung (venv) in {}...", vdir.display()),
        );
        let mk = spawn_silent_command(&py_exe)
            .args(["-m", "venv"])
            .arg(&vdir)
            .stdin(std::process::Stdio::null())
            .output();
        match mk {
            Ok(out) if out.status.success() && venv_py.is_file() => {
                on_progress(82, "✔ Hermes-venv erstellt.");
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                on_progress(
                    83,
                    &format!("⚠ python -m venv fehlgeschlagen (ggf. python3-venv installieren): {err}"),
                );
                return None;
            }
            Err(e) => {
                on_progress(83, &format!("⚠ venv konnte nicht gestartet werden: {e}"));
                return None;
            }
        }
    }
    let _ = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "pip",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Some(venv_py)
}

fn install_voice_venv(state_root: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let Some(venv_py) = ensure_hermes_venv(state_root, "Sprachpaket", on_progress) else {
        return;
    };

    on_progress(
        83,
        "⏳ Installiere Whisper (faster-whisper) & Edge-TTS in Hermes-venv...",
    );
    let pip_core = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "faster-whisper",
            "edge-tts",
        ])
        .status();
    match pip_core {
        Ok(st) if st.success() => {
            on_progress(83, "✔ faster-whisper & edge-tts im Hermes-venv installiert.");
        }
        Ok(st) => {
            on_progress(
                83,
                &format!("⚠ faster-whisper / edge-tts Installation beendet mit Status {st} (Internet erforderlich)."),
            );
            return;
        }
        Err(e) => {
            on_progress(83, &format!("⚠ pip-Aufruf fehlgeschlagen: {e}"));
            return;
        }
    }

    // Best-effort Offline-TTS via Piper (falls ein Wheel für das Plattform/Python-ABI existiert)
    on_progress(84, "⏳ Prüfe optionales Offline-TTS (piper-tts)...");
    let piper_ok = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "piper-tts",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if piper_ok {
        on_progress(84, "✔ piper-tts im Hermes-venv installiert.");
    }

    // Whisper base-Modell vorab laden
    let whisper_root = state_root.join("models").join("whisper");
    let _ = fs::create_dir_all(&whisper_root);
    if !whisper_root.join("models--Systran--faster-whisper-base").exists() {
        on_progress(84, "⏳ Lade Whisper 'base'-Sprachmodell offline vor...");
        let dl = spawn_silent_command(&venv_py)
            .args([
                "-c",
                "import sys; from faster_whisper import WhisperModel; WhisperModel('base', device='cpu', compute_type='int8', download_root=sys.argv[1])",
            ])
            .arg(&whisper_root)
            .output();
        match dl {
            Ok(out) if out.status.success() => {
                on_progress(84, &format!("✔ Whisper 'base'-Modell bereit in {}", whisper_root.display()));
            }
            _ => {
                on_progress(84, "ℹ Whisper 'base'-Modell wird beim ersten Mikrofon-Start automatisch geladen.");
            }
        }
    } else {
        on_progress(84, "✔ Whisper 'base'-Modell bereits vorhanden.");
    }

    // Deutsche Offline-Piper-Stimme best-effort herunterladen (falls piper-tts aktiv ist)
    let has_piper_pkg = piper_ok
        || spawn_silent_command(&venv_py)
            .args(["-c", "import piper"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    if has_piper_pkg {
        let voices_dir = state_root.join("voices");
        let _ = fs::create_dir_all(&voices_dir);
        let dl_py = "import hashlib, json, os, sys, urllib.request; \
                     expected = sys.argv[3].strip().lower(); \
                     req = urllib.request.Request(sys.argv[1], headers={'User-Agent': 'RustyHermesInstaller'}); \
                     tmp = sys.argv[2] + '.part'; \
                     h = hashlib.sha256(); \
                     total = 0; \
                     with urllib.request.urlopen(req, timeout=45) as r, open(tmp, 'wb') as f: \
                         while True: \
                             chunk = r.read(65536); \
                             if not chunk: break; \
                             h.update(chunk); \
                             f.write(chunk); \
                             total += len(chunk); \
                     if total == 0: \
                         os.remove(tmp); sys.exit('Empty download'); \
                     actual = h.hexdigest().lower(); \
                     if actual != expected: \
                         os.remove(tmp); sys.exit(f'SHA-256 mismatch: {actual} != {expected}'); \
                     if sys.argv[2].endswith('.json'): \
                         with open(tmp, 'r', encoding='utf-8') as jf: json.load(jf); \
                     os.replace(tmp, sys.argv[2])";
        let files = [
            (
                "https://huggingface.co/rhasspy/piper-voices/resolve/main/de/de_DE/thorsten/medium/de_DE-thorsten-medium.onnx",
                voices_dir.join("de_DE-thorsten-medium.onnx"),
                PIPER_VOICE_ONNX_SHA256,
            ),
            (
                "https://huggingface.co/rhasspy/piper-voices/resolve/main/de/de_DE/thorsten/medium/de_DE-thorsten-medium.onnx.json",
                voices_dir.join("de_DE-thorsten-medium.onnx.json"),
                PIPER_VOICE_JSON_SHA256,
            ),
        ];
        let mut downloaded_all = true;
        for (url, dest, expected_sha256) in files {
            if dest.is_file() {
                continue;
            }
            let ok = spawn_silent_command(&venv_py)
                .args(["-c", dl_py, url])
                .arg(&dest)
                .arg(expected_sha256)
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                downloaded_all = false;
                break;
            }
        }
        if downloaded_all {
            on_progress(84, "✔ Deutsche Offline-Stimme (de_DE-thorsten-medium) für Piper bereit.");
        }
    }
}

fn install_graphify_pkg(
    state_root: &Path,
    install_dir: &Path,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    let Some(venv_py) = ensure_hermes_venv(state_root, "Graphify", on_progress) else {
        return;
    };
    on_progress(
        85,
        "⏳ Installiere Graphify (graphifyy & mcp) in Hermes-venv...",
    );
    let pip = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "graphifyy",
            "mcp",
        ])
        .stdin(std::process::Stdio::null())
        .status();
    match pip {
        Ok(st) if st.success() => {
            #[cfg(windows)]
            {
                let _ = install_dir;
                let scripts_dir = voice_venv_dir(state_root).join("Scripts");
                prepend_dirs_to_user_path(&[scripts_dir]);
            }
            #[cfg(not(windows))]
            {
                let gbin = graphify_venv_bin(state_root);
                let link_dest = install_dir.join("graphify");
                let existing = fs::symlink_metadata(&link_dest);
                let skip_existing = matches!(existing, Ok(ref m) if !m.file_type().is_symlink());
                if gbin.is_file() && !skip_existing {
                    let _ = fs::remove_file(&link_dest);
                    let _ = std::os::unix::fs::symlink(&gbin, &link_dest);
                }
            }
            on_progress(
                85,
                &format!(
                    "✔ Graphify (Knowledge Graph CLI & MCP) bereit: {}",
                    graphify_venv_bin(state_root).display()
                ),
            );
        }
        Ok(st) => {
            on_progress(
                85,
                &format!("⚠ Graphify-Installation beendet mit Status {st} (Internet erforderlich)."),
            );
        }
        Err(e) => {
            on_progress(85, &format!("⚠ Graphify-pip-Aufruf fehlgeschlagen: {e}"));
        }
    }
}

#[cfg(windows)]
fn setup_optional_tools(
    state_root: &Path,
    install_dir: &Path,
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    if cfg.no_extras {
        return;
    }

    prepend_dirs_to_user_path(&[install_dir.to_path_buf()]);
    on_progress(
        80,
        &format!(
            "✔ Hermes-CLI im User-PATH registriert: {}",
            install_dir.display()
        ),
    );

    if let Some((py_exe, ver)) = detect_python() {
        ensure_python_on_user_path(&py_exe, on_progress);
        on_progress(
            81,
            &format!("✔ Python für Konsole erkannt: {ver} ({})", py_exe.display()),
        );
    } else if cfg.with_python
        || (cfg.interactive_extras && ask_yes_no("Optional: Python 3.14 für Konsole & Python-Plugins installieren?"))
    {
        install_python_for_console(on_progress);
    } else {
        on_progress(81, "• Python übersprungen.");
    }

    if let Some(venv_py) = detect_voice_venv(state_root) {
        on_progress(
            84,
            &format!("✔ Sprachpaket (Whisper STT & Edge/Piper TTS) erkannt: {}", venv_py.display()),
        );
    } else if cfg.with_voice
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Sprachpaket (Whisper STT + Edge/Piper TTS in Python-venv) einrichten?"))
    {
        install_voice_venv(state_root, on_progress);
    } else {
        on_progress(84, "• Sprachpaket (Whisper/TTS) übersprungen.");
    }

    if let Some(gbin) = detect_graphify(state_root) {
        if gbin.starts_with(voice_venv_dir(state_root)) {
            prepend_dirs_to_user_path(&[voice_venv_dir(state_root).join("Scripts")]);
        }
        on_progress(
            85,
            &format!("✔ Graphify (Knowledge Graph) erkannt: {}", gbin.display()),
        );
    } else if cfg.with_graphify
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Graphify (Codebase Knowledge Graph CLI & MCP) im Hermes-venv einrichten?"))
    {
        install_graphify_pkg(state_root, install_dir, on_progress);
    } else {
        on_progress(85, "• Graphify übersprungen.");
    }

    if let Some((node_exe, ver)) = detect_node(state_root) {
        ensure_node_on_user_path(&node_exe, on_progress);
        on_progress(
            86,
            &format!("✔ Node.js (npm/npx) erkannt: {ver} ({})", node_exe.display()),
        );
    } else if cfg.with_node
        || (cfg.interactive_extras && ask_yes_no("Optional: Node.js LTS (npm/npx für MCP-Server & Plugins) installieren?"))
    {
        install_node_for_console(state_root, on_progress);
    } else {
        on_progress(86, "• Node.js übersprungen.");
    }

    if let Some(tshark) = detect_tshark() {
        on_progress(88, &format!("✔ Wireshark (tshark) erkannt: {}", tshark.display()));
    } else if cfg.with_wireshark || (cfg.interactive_extras && ask_yes_no("Optional: Wireshark (tshark) für Netzwerk-Analyse installieren?")) {
        let _ = run_winget_install("WiresharkFoundation.Wireshark", "Wireshark", on_progress);
    } else {
        on_progress(88, "• Wireshark übersprungen.");
    }

    if let Some(gdir) = detect_ghidra_dir(state_root) {
        on_progress(91, &format!("✔ Ghidra erkannt: {}", gdir.display()));
    } else if cfg.with_ghidra || (cfg.interactive_extras && ask_yes_no("Optional: Ghidra SRE + Temurin JDK 21 für Reverse Engineering installieren?")) {
        install_ghidra_bundle(state_root, on_progress);
    } else {
        on_progress(91, "• Ghidra übersprungen.");
    }

    setup_prompt_guard_optional(state_root, install_dir, cfg, on_progress);
}

fn setup_prompt_guard_optional(
    state_root: &Path,
    install_dir: &Path,
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    let (has_22m, has_86m) = detect_prompt_guard_models(state_root);
    let variant = normalize_prompt_guard_variant(&cfg.prompt_guard_variant);
    let already_ready = match variant {
        "22m" => has_22m,
        "both" => has_22m && has_86m,
        _ => has_86m,
    };
    if already_ready {
        on_progress(
            94,
            &format!(
                "✔ Llama Prompt Guard 2 ({variant}) bereits installiert ({}).",
                state_root.join("models").display()
            ),
        );
        return;
    }
    let should_download = cfg.with_prompt_guard
        || (cfg.interactive_extras
            && ask_yes_no(
                "Optional: Llama Prompt Guard 2 (86M Web-/Dokument-Schutz, ~1,06 GB Safetensors, Meta Llama 4 Community License, Quelle: HuggingFace meta-llama / gravitee-io Mirror) jetzt herunterladen?",
            ));
    if !should_download {
        on_progress(94, "• Llama Prompt Guard 2 übersprungen (später via UI oder `rusty_hermes security prompt-guard download`).");
        return;
    }

    let hermes_bin = install_dir.join(cli_bin_name());
    if !hermes_bin.is_file() {
        on_progress(
            94,
            "⚠ Llama Prompt Guard 2 Download übersprungen (rusty_hermes CLI-Binary nicht gefunden).",
        );
        return;
    }

    let variants: &[&str] = if variant == "both" {
        &["22m", "86m"]
    } else {
        &[variant]
    };
    for v in variants {
        if (*v == "22m" && has_22m) || (*v == "86m" && has_86m) {
            on_progress(94, &format!("✔ Llama Prompt Guard 2 ({v}) bereits vorhanden."));
            continue;
        }
        on_progress(
            93,
            &format!("⏳ Lade Llama Prompt Guard 2 ({v}) Safetensors (Meta Llama 4 Community License · HF meta-llama / gravitee-io Mirror)…"),
        );
        #[cfg(windows)]
        let mut cmd = spawn_silent_command(&hermes_bin);
        #[cfg(not(windows))]
        let mut cmd = Command::new(&hermes_bin);
        let output = cmd
            .args(["security", "prompt-guard", "download", "--variant", v])
            .env("RUSTY_HERMES_HOME", state_root)
            .stdin(std::process::Stdio::null())
            .output();
        match output {
            Ok(out) if out.status.success() => {
                on_progress(
                    95,
                    &format!("✔ Llama Prompt Guard 2 ({v}) erfolgreich installiert."),
                );
            }
            Ok(out) => {
                let err_tail = String::from_utf8_lossy(&out.stderr);
                let msg = err_tail.lines().last().unwrap_or("Offline oder Netzwerkfehler").trim();
                on_progress(
                    95,
                    &format!(
                        "⚠ Llama Prompt Guard 2 ({v}) konnte nicht geladen werden ({msg}) — offline jederzeit nachholbar in Einstellungen → Sicherheit → Prompt Guard 2."
                    ),
                );
            }
            Err(e) => {
                on_progress(
                    95,
                    &format!("⚠ Llama Prompt Guard 2 ({v}) Startfehler: {e}"),
                );
            }
        }
    }
}

#[cfg(windows)]
fn decode_wsl_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes.iter().skip(1).step_by(2).any(|&b| b == 0) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
            .trim_start_matches('\u{feff}')
            .to_string()
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

/// Probes host security & sandbox isolation readiness (WSL2/bwrap/Docker/Podman/Landlock/Prompt Guard 2).
pub(crate) fn probe_host_security_readiness(state_root: &Path) -> HostSecurityReadiness {
    let (prompt_guard_22m_installed, prompt_guard_86m_installed) =
        detect_prompt_guard_models(state_root);

    #[cfg(windows)]
    {
        let wsl2_available = spawn_silent_command("wsl.exe")
            .args(["--list", "--quiet"])
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| {
                o.status.success()
                    && decode_wsl_output(&o.stdout)
                        .lines()
                        .any(|l| !l.trim().is_empty())
            });
        let wsl_bwrap_available = if wsl2_available {
            spawn_silent_command("wsl.exe")
                .args(["--exec", "sh", "-c", "command -v bwrap >/dev/null 2>&1"])
                .stdin(std::process::Stdio::null())
                .output()
                .is_ok_and(|o| o.status.success())
        } else {
            false
        };
        let docker_available = spawn_silent_command("docker")
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        let podman_available = spawn_silent_command("podman")
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        HostSecurityReadiness {
            os: std::env::consts::OS.to_string(),
            wsl2_available,
            wsl_bwrap_available,
            bwrap_available: false,
            docker_available,
            podman_available,
            landlock_available: false,
            prompt_guard_22m_installed,
            prompt_guard_86m_installed,
        }
    }

    #[cfg(not(windows))]
    {
        let bwrap_available = which_unix("bwrap").is_some();
        let docker_available = which_unix("docker").is_some();
        let podman_available = which_unix("podman").is_some();
        let landlock_available = fs::read_to_string("/sys/kernel/security/lsm")
            .is_ok_and(|s| s.split(',').any(|m| m.trim() == "landlock"));
        HostSecurityReadiness {
            os: std::env::consts::OS.to_string(),
            wsl2_available: false,
            wsl_bwrap_available: false,
            bwrap_available,
            docker_available,
            podman_available,
            landlock_available,
            prompt_guard_22m_installed,
            prompt_guard_86m_installed,
        }
    }
}

/// UX-2: Guided non-destructive security & sandbox setup during installation.
/// Persists chosen security defaults via `rusty_hermes config set` (never resets existing user DB).
fn setup_security_components(
    state_root: &Path,
    install_dir: &Path,
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    let has_explicit_security_flags = cfg.security_profile.is_some()
        || cfg.sandbox_backend.is_some()
        || cfg.prompt_guard_fail_closed
        || cfg.allow_session_live_lease
        || cfg.setup_wsl_bwrap
        || cfg.build_sandbox_image;
    if cfg.skip_security_setup || (cfg.no_extras && !has_explicit_security_flags) {
        return;
    }

    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut readiness = probe_host_security_readiness(state_root);

    let plan = if cfg.interactive_extras && !has_explicit_security_flags {
        on_progress(94, "── Geführte Sicherheits- & Sandbox-Einrichtung (vor erstem Start) ──");
        on_progress(94, &format!("  {}", readiness.summary_line()));
        let existing_db = state_root.join("hermes.db").is_file();
        let rec = readiness.recommended_sandbox_backend();
        println!("\nWähle dein Sicherheitsprofil:");
        if existing_db {
            println!("  [0] Bestehende Einstellungen beibehalten (Update-Standard)");
        }
        println!("  [1] Standard (Alltag)        — Projekt-Sandbox + Scratch, flexible Freigaben & Live-PC-Lease");
        println!("  [2] Strict + Live-PC-Lease   — Zero-Trust Sandbox (Namespace + Fail-Closed), aber zeitlicher Host-Lease per Chat erlaubt");
        println!("  [3] Strict / Zero-Trust      — Maximale Isolation (Namespace + Fail-Closed, keine zeitlichen Live-Leases, nur rote 1-Shot)");
        let default_choice = if existing_db { "0" } else { "1" };
        print!("Sicherheitsprofil [{default_choice}]> ");
        let _ = io::stdout().flush();
        let mut prof_in = String::new();
        let _ = io::stdin().lock().read_line(&mut prof_in);
        let prof_sel = prof_in.trim();
        let prof_sel = if prof_sel.is_empty() { default_choice } else { prof_sel };
        if existing_db && prof_sel == "0" {
            on_progress(95, "ℹ Bestehendes Sicherheitsprofil in hermes.db wird beibehalten.");
            return;
        }
        let (preset_id, profile, allow_session_live_lease, default_fc) = match prof_sel {
            "2" => ("strict_lease", "strict".to_string(), true, true),
            "3" => ("strict", "strict".to_string(), false, true),
            _ => ("standard", "standard".to_string(), false, false),
        };

        let ns_label = if cfg!(windows) {
            "WSL2 bubblewrap (wsl_bwrap) — schnelle FS-/Netzwerk-Isolation ohne Docker"
        } else {
            "bubblewrap (bwrap)          — schnelle native Linux-Namespace-Isolation"
        };
        let ns_val = if cfg!(windows) { "wsl_bwrap" } else { "bwrap" };
        println!("\nWähle dein Sandbox-Backend:");
        println!("  [1] Auto (Empfohlen: {rec})");
        println!("  [2] {ns_label}");
        println!("  [3] Docker (docker)          — vollständige Container-Isolation (benötigt Docker-Daemon)");
        println!("  [4] OS-Standard (os)         — direkt ohne WSL/Docker (keine Netzwerk-Namespace-Isolation)");
        print!("Sandbox-Backend [1]> ");
        let _ = io::stdout().flush();
        let mut sb_in = String::new();
        let _ = io::stdin().lock().read_line(&mut sb_in);
        let sandbox_backend = match sb_in.trim() {
            "2" => ns_val.to_string(),
            "3" => "docker".to_string(),
            "4" => "os".to_string(),
            _ => "auto".to_string(),
        };

        println!(
            "\nℹ Auswirkungen deiner Auswahl:\n  {}",
            describe_security_profile_choice(preset_id, &sandbox_backend, &readiness)
                .replace("\r\n", "\n  ")
        );

        #[cfg(windows)]
        let setup_wsl_bwrap = if readiness.wsl2_available
            && !readiness.wsl_bwrap_available
            && (sandbox_backend == "wsl_bwrap" || sandbox_backend == "auto")
        {
            ask_yes_no(
                "bubblewrap jetzt automatisch in WSL2 einrichten (ermöglicht echte FS- & Netzwerk-Isolation)?",
            )
        } else {
            false
        };
        #[cfg(not(windows))]
        let setup_wsl_bwrap = false;

        let resolved_interactive_backend = if sandbox_backend == "auto" {
            readiness.recommended_sandbox_backend()
        } else {
            sandbox_backend.as_str()
        };
        let interactive_engine_ready = (resolved_interactive_backend == "docker"
            && readiness.docker_available)
            || (resolved_interactive_backend == "podman" && readiness.podman_available);
        let build_sandbox_image = if interactive_engine_ready {
            ask_yes_no(
                "Vorkonfiguriertes Dev-Sandbox-Image 'hermes-sandbox:dev' (bash, git, python3, node, gcc, make, jq, rg) jetzt lokal bauen?",
            )
        } else {
            false
        };

        let has_pg = readiness.prompt_guard_86m_installed || readiness.prompt_guard_22m_installed;
        let prompt_guard_fail_closed = if default_fc {
            true
        } else if has_pg {
            ask_yes_no(
                "Prompt Guard Fail-Closed aktivieren (blockiert externe Inhalte bei Scan-Fehlern)?",
            )
        } else {
            false
        };
        SecuritySetupPlan {
            configure_sandbox: true,
            profile,
            sandbox_backend,
            prompt_guard_fail_closed,
            allow_session_live_lease,
            setup_wsl_bwrap,
            build_sandbox_image,
            windows_restricted_token: true,
        }
    } else {
        SecuritySetupPlan {
            configure_sandbox: cfg.configure_sandbox,
            profile: cfg
                .security_profile
                .as_deref()
                .map(normalize_security_profile)
                .unwrap_or("standard")
                .to_string(),
            sandbox_backend: cfg
                .sandbox_backend
                .as_deref()
                .map(normalize_sandbox_backend)
                .unwrap_or("auto")
                .to_string(),
            prompt_guard_fail_closed: cfg.prompt_guard_fail_closed,
            allow_session_live_lease: cfg.allow_session_live_lease,
            setup_wsl_bwrap: cfg.setup_wsl_bwrap,
            build_sandbox_image: cfg.build_sandbox_image,
            windows_restricted_token: true,
        }
    };

    #[cfg(windows)]
    let wsl_note: Option<String> = if plan.setup_wsl_bwrap {
        if readiness.wsl_bwrap_available {
            Some("bereits installiert".to_string())
        } else if !readiness.wsl2_available {
            Some(
                "WSL2 nicht installiert — zuerst `wsl --install` ausführen, danach `wsl -u root apt-get update && wsl -u root apt-get install -y bubblewrap`."
                    .to_string(),
            )
        } else {
            on_progress(
                94,
                "⏳ Installiere bubblewrap in WSL2 (für echte Dateisystem- & Netzwerk-Sandbox)...",
            );
            let status = spawn_silent_command("wsl.exe")
                .args([
                    "-u",
                    "root",
                    "--",
                    "sh",
                    "-c",
                    "if command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y bubblewrap; \
                     elif command -v dnf >/dev/null 2>&1; then dnf install -y bubblewrap; \
                     elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm bubblewrap; \
                     else exit 127; fi",
                ])
                .stdin(std::process::Stdio::null())
                .output();
            match status {
                Ok(out) if out.status.success() => {
                    readiness = probe_host_security_readiness(state_root);
                    if readiness.wsl_bwrap_available {
                        Some("erfolgreich eingerichtet (wsl_bwrap aktiv)".to_string())
                    } else {
                        Some("Paket-Befehl beendet, aber `bwrap` wurde im WSL2-PATH nicht gefunden".to_string())
                    }
                }
                Ok(out) => {
                    let err_tail = String::from_utf8_lossy(&out.stderr);
                    let hint = err_tail
                        .lines()
                        .last()
                        .unwrap_or("Paketmanager-Fehler")
                        .trim();
                    Some(format!(
                        "automatische Einrichtung fehlgeschlagen ({hint}) — manuell: `wsl -u root apt-get update && wsl -u root apt-get install -y bubblewrap`"
                    ))
                }
                Err(e) => Some(format!("WSL2-Aufruf fehlgeschlagen: {e}")),
            }
        }
    } else {
        None
    };

    #[cfg(not(windows))]
    let wsl_note: Option<String> = None;

    let hermes_bin = install_dir.join(cli_bin_name());
    let mut applied = 0usize;
    if hermes_bin.is_file() {
        for (key, value) in plan.config_pairs(&readiness) {
            #[cfg(windows)]
            let mut cmd = spawn_silent_command(hermes_bin.to_string_lossy().as_ref());
            #[cfg(not(windows))]
            let mut cmd = Command::new(&hermes_bin);
            let ok = cmd
                .args(["config", "set", key, &value])
                .env("RUSTY_HERMES_HOME", state_root)
                .stdin(std::process::Stdio::null())
                .output()
                .is_ok_and(|o| o.status.success());
            if ok {
                applied += 1;
                on_progress(95, &format!("  ✔ Gesetzt: {key} = {value}"));
            } else {
                on_progress(
                    95,
                    &format!(
                        "⚠ Sicherheits-Setting `{key}={value}` konnte nicht gespeichert werden."
                    ),
                );
            }
        }
    } else {
        on_progress(
            95,
            "⚠ Sicherheits-Einstellungen übersprungen (rusty_hermes CLI-Binary nicht gefunden).",
        );
    }

    let resolved_backend = plan.resolved_backend(&readiness);
    let sandbox_image_note: Option<String> = if plan.build_sandbox_image
        && matches!(resolved_backend.as_str(), "docker" | "podman")
        && hermes_bin.is_file()
    {
        on_progress(
            95,
            &format!(
                "⏳ Baue vorkonfiguriertes Dev-Sandbox-Image 'hermes-sandbox:dev' via {resolved_backend} (inkl. Offline-Smoke-Test)..."
            ),
        );
        #[cfg(windows)]
        let mut build_cmd = spawn_silent_command(hermes_bin.to_string_lossy().as_ref());
        #[cfg(not(windows))]
        let mut build_cmd = Command::new(&hermes_bin);
        match build_cmd
            .args([
                "sandbox",
                "build-image",
                "--variant",
                "dev",
                "--engine",
                &resolved_backend,
                "--activate",
            ])
            .env("RUSTY_HERMES_HOME", state_root)
            .stdin(std::process::Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() => {
                on_progress(
                    95,
                    "  ✔ Dev-Sandbox-Image 'hermes-sandbox:dev' gebaut, offline verifiziert & aktiviert.",
                );
                Some("hermes-sandbox:dev gebaut, offline verifiziert & aktiviert ✔".to_string())
            }
            Ok(out) => {
                let err_tail = String::from_utf8_lossy(&out.stderr);
                let out_tail = String::from_utf8_lossy(&out.stdout);
                let hint = err_tail
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .or_else(|| out_tail.lines().rev().find(|l| !l.trim().is_empty()))
                    .unwrap_or("Daemon nicht erreichbar / offline")
                    .trim();
                on_progress(
                    95,
                    &format!(
                        "⚠ Dev-Sandbox-Image konnte jetzt nicht gebaut werden ({hint}) — Installation bleibt erfolgreich. Später ausführen: rusty_hermes sandbox build-image --activate"
                    ),
                );
                Some(format!(
                    "vorerst übersprungen ({hint}) — später: rusty_hermes sandbox build-image --activate"
                ))
            }
            Err(e) => {
                on_progress(
                    95,
                    &format!(
                        "⚠ Dev-Sandbox-Image-Build fehlgeschlagen ({e}) — später: rusty_hermes sandbox build-image --activate"
                    ),
                );
                Some(format!(
                    "vorerst übersprungen ({e}) — später: rusty_hermes sandbox build-image --activate"
                ))
            }
        }
    } else if plan.build_sandbox_image {
        let msg = format!(
            "übersprungen, da aktives Sandbox-Backend '{resolved_backend}' (nicht docker/podman) — explizit mit: --sandbox-backend docker --build-sandbox-image oder später: rusty_hermes sandbox build-image --activate"
        );
        on_progress(95, &format!("ℹ Sandbox-Image-Build {msg}"));
        Some(msg)
    } else if matches!(resolved_backend.as_str(), "docker" | "podman") {
        Some(
            "Standard-Basis alpine:3.23 (für bash/git/python3/node/gcc später ausführen: rusty_hermes sandbox build-image --activate)"
                .to_string(),
        )
    } else {
        None
    };

    for line in plan.format_security_setup_report_with_image(
        &readiness,
        applied,
        wsl_note.as_deref(),
        sandbox_image_note.as_deref(),
    ) {
        on_progress(95, &line);
    }
}

/// Persists non-destructive experience mode (`ui.experience_mode`) and auto-enables
/// optional tool plugins/skills ONLY when the respective host binary was actually detected
/// (on fresh install) or explicitly installed by the user during this setup run.
fn apply_installer_preferences(
    state_root: &Path,
    install_dir: &Path,
    cfg: &InstallConfig,
    had_existing_db: bool,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    if cfg.no_extras && cfg.experience_mode.is_none() {
        return;
    }
    let hermes_bin = install_dir.join(cli_bin_name());
    if !hermes_bin.is_file() {
        return;
    }

    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if let Some(ref raw_mode) = cfg.experience_mode {
        let norm = normalize_experience_mode(raw_mode);
        pairs.push(("ui.experience_mode", norm.to_string()));
        if !had_existing_db {
            pairs.push(("appearance.default_layout", "default".to_string()));
        }
    } else if !had_existing_db {
        pairs.push(("ui.experience_mode", "easy".to_string()));
        pairs.push(("appearance.default_layout", "default".to_string()));
    }

    if (!had_existing_db || cfg.with_ghidra) && detect_ghidra_dir(state_root).is_some() {
        pairs.push(("plugin.ghidra-decompiler.installed", "true".to_string()));
        pairs.push(("plugin.ghidra-decompiler.enabled", "true".to_string()));
        pairs.push(("skill.ghidra.enabled", "true".to_string()));
    }
    if (!had_existing_db || cfg.with_graphify) && detect_graphify(state_root).is_some() {
        pairs.push(("plugin.graphify-knowledge-graph.installed", "true".to_string()));
        pairs.push(("plugin.graphify-knowledge-graph.enabled", "true".to_string()));
        pairs.push(("skill.graphify.enabled", "true".to_string()));
    }
    if (!had_existing_db || cfg.with_wireshark) && detect_tshark().is_some() {
        pairs.push(("skill.network-wireshark.enabled", "true".to_string()));
    }

    let mut ok_count = 0usize;
    for (key, value) in &pairs {
        #[cfg(windows)]
        let mut cmd = spawn_silent_command(&hermes_bin);
        #[cfg(not(windows))]
        let mut cmd = Command::new(&hermes_bin);
        if cmd
            .args(["config", "set", key, value])
            .env("RUSTY_HERMES_HOME", state_root)
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success())
        {
            ok_count += 1;
        }
    }
    if ok_count > 0 {
        let mode_label = cfg
            .experience_mode
            .as_deref()
            .map(normalize_experience_mode)
            .or_else(|| (!had_existing_db).then_some("easy"));
        if let Some(mode) = mode_label {
            on_progress(
                95,
                &format!(
                    "✔ Benutzermodus '{mode}' & erkannte Komponenten-Optionen ({ok_count} Einträge) gespeichert."
                ),
            );
        } else {
            on_progress(
                95,
                &format!("✔ Erkannte Komponenten-Optionen ({ok_count} Einträge) aktualisiert."),
            );
        }
    }
}

#[cfg(not(windows))]
fn link_node_tools_into_install_dir(bin_dir: &Path, install_dir: &Path) {
    for tool in ["node", "npm", "npx"] {
        let src = bin_dir.join(tool);
        let link_dest = install_dir.join(tool);
        let existing = fs::symlink_metadata(&link_dest);
        let skip_existing = matches!(existing, Ok(ref m) if !m.file_type().is_symlink());
        if src.exists() && !skip_existing {
            let _ = fs::remove_file(&link_dest);
            let _ = std::os::unix::fs::symlink(&src, &link_dest);
        }
    }
}

#[cfg(not(windows))]
fn register_linux_runtime_paths(
    install_dir: &Path,
    state_root: &Path,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    let tools_node_bin = state_root.join("tools").join("nodejs").join("bin");
    if tools_node_bin.join("node").is_file() {
        link_node_tools_into_install_dir(&tools_node_bin, install_dir);
    }

    let mut dirs: Vec<PathBuf> = vec![install_dir.to_path_buf()];
    if let Some((py_exe, _)) = detect_python()
        && let Some(py_dir) = py_exe.parent()
    {
        dirs.push(py_dir.to_path_buf());
    }
    if let Some((node_exe, _)) = detect_node(state_root)
        && let Some(node_dir) = node_exe.parent()
    {
        dirs.push(node_dir.to_path_buf());
    }
    if graphify_venv_bin(state_root).is_file() {
        dirs.push(voice_venv_dir(state_root).join("bin"));
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        let npm_global = PathBuf::from(home.trim()).join(".npm-global").join("bin");
        if npm_global.is_dir() {
            dirs.push(npm_global);
        }
    }

    let mut custom_dirs: Vec<PathBuf> = Vec::new();
    for d in dirs {
        let s = d.to_string_lossy();
        if s == "/usr/bin" || s == "/bin" || s == "/usr/sbin" || s == "/sbin" {
            continue;
        }
        if !custom_dirs.iter().any(|x| x == &d) {
            custom_dirs.push(d);
        }
    }
    if custom_dirs.is_empty() {
        return;
    }

    // Update current installer process PATH as well
    let current_path = env::var("PATH").unwrap_or_default();
    let mut current_parts: Vec<String> = current_path
        .split(':')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    for d in custom_dirs.iter().rev() {
        let s = d.to_string_lossy().to_string();
        if !current_parts.iter().any(|p| p == &s) {
            current_parts.insert(0, s);
        }
    }
    unsafe {
        env::set_var("PATH", current_parts.join(":"));
    }

    let mut updated_rc: Vec<String> = Vec::new();
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        let home_dir = PathBuf::from(home.trim());
        let shell_name = env::var("SHELL").unwrap_or_default();
        let candidates = [
            (".profile", true),
            (".bashrc", home_dir.join(".bashrc").exists() || shell_name.contains("bash")),
            (".zshrc", home_dir.join(".zshrc").exists() || shell_name.contains("zsh")),
        ];
        for (name, should_update) in candidates {
            if !should_update {
                continue;
            }
            let rc_path = home_dir.join(name);
            let existing = fs::read_to_string(&rc_path).unwrap_or_default();
            let updated = upsert_shell_path_block(&existing, &custom_dirs);
            if updated != existing && fs::write(&rc_path, updated).is_ok() {
                updated_rc.push(format!("~/{name}"));
            }
        }
    }

    if !updated_rc.is_empty() {
        on_progress(
            95,
            &format!(
                "✔ Runtime-Pfade (Hermes, Python, Node/npm) registriert in: {}",
                updated_rc.join(", ")
            ),
        );
    }
}

#[cfg(not(windows))]
fn linux_pkg_install_hint(apt_pkg: &str, dnf_pkg: &str, pacman_pkg: &str) -> String {
    if which_unix("apt-get").is_some() {
        format!("sudo apt-get update && sudo apt-get install -y {apt_pkg}")
    } else if which_unix("dnf").is_some() {
        format!("sudo dnf install -y {dnf_pkg}")
    } else if which_unix("pacman").is_some() {
        format!("sudo pacman -S --noconfirm {pacman_pkg}")
    } else {
        format!("Distro-Paket installieren ({apt_pkg} / {dnf_pkg} / {pacman_pkg})")
    }
}

#[cfg(not(windows))]
fn install_node_linux(state_root: &Path, install_dir: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "x64",
    };
    let dest = state_root.join("tools").join("nodejs");
    on_progress(
        85,
        &format!(
            "⏳ Lade offizielles Node.js LTS (linux-{arch}) nach {}...",
            dest.display()
        ),
    );
    let script = r#"
        set -eu
        FETCH=""
        if command -v curl >/dev/null 2>&1; then
            FETCH="curl"
        elif command -v wget >/dev/null 2>&1; then
            FETCH="wget"
        else
            exit 1
        fi
        fetch_to_stdout() {
            if [ "$FETCH" = "curl" ]; then
                curl -fsSL "$1"
            else
                wget -qO- "$1"
            fi
        }
        fetch_to_file() {
            if [ "$FETCH" = "curl" ]; then
                curl -fsSL "$1" -o "$2"
            else
                wget -qO "$2" "$1"
            fi
        }
        VER="$(fetch_to_stdout 'https://nodejs.org/dist/index.json' 2>/dev/null | tr '}' '\n' | grep '"lts":"' | head -n1 | sed -n 's/.*"version":"\([^"]*\)".*/\1/p' || true)"
        if ! printf '%s\n' "$VER" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
            VER="v26.15.0"
        fi
        TMP_DIR="$(mktemp -d)"
        cleanup() { rm -rf "$TMP_DIR"; }
        trap cleanup EXIT
        TAR_NAME="node-${VER}-linux-${HERMES_NODE_ARCH}.tar.xz"
        TAR_PATH="$TMP_DIR/node.tar.xz"
        SUM_PATH="$TMP_DIR/SHASUMS256.txt"
        if [ "$VER" = "v26.15.0" ] && [ "$HERMES_NODE_ARCH" = "x64" ]; then
            EXPECTED_HASH="8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6"
        elif [ "$VER" = "v26.15.0" ] && [ "$HERMES_NODE_ARCH" = "arm64" ]; then
            EXPECTED_HASH="9e5b85bcf94d014fa1790a3215f9d72974ad5832fa9f9b9459fa01d415fd30af"
        else
            fetch_to_file "https://nodejs.org/dist/${VER}/SHASUMS256.txt" "$SUM_PATH"
            EXPECTED_HASH="$(awk -v tar="$TAR_NAME" '$2 == tar || $2 == ("*" tar) { print tolower($1); exit }' "$SUM_PATH")"
        fi
        if ! printf '%s\n' "$EXPECTED_HASH" | grep -Eq '^[0-9a-f]{64}$'; then
            echo "Node.js SHA-256 entry missing for $TAR_NAME" >&2
            exit 1
        fi
        fetch_to_file "https://nodejs.org/dist/${VER}/${TAR_NAME}" "$TAR_PATH"
        if command -v sha256sum >/dev/null 2>&1; then
            ACTUAL_HASH="$(sha256sum "$TAR_PATH" | awk '{print tolower($1)}')"
        else
            ACTUAL_HASH="$(shasum -a 256 "$TAR_PATH" | awk '{print tolower($1)}')"
        fi
        if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
            echo "Node.js SHA-256 mismatch: $ACTUAL_HASH != $EXPECTED_HASH" >&2
            exit 1
        fi
        mkdir -p "$TMP_DIR/extract"
        tar --no-same-owner -xJf "$TAR_PATH" -C "$TMP_DIR/extract"
        INNER="$(find "$TMP_DIR/extract" -mindepth 1 -maxdepth 1 -type d | head -n1)"
        if [ -z "$INNER" ] || [ ! -x "$INNER/bin/node" ]; then
            exit 1
        fi
        mkdir -p "$(dirname "$HERMES_NODE_DEST")"
        rm -rf "$HERMES_NODE_DEST"
        mv "$INNER" "$HERMES_NODE_DEST"
    "#;
    let _ = Command::new("sh")
        .arg("-c")
        .arg(script)
        .env("HERMES_NODE_ARCH", arch)
        .env("HERMES_NODE_DEST", &dest)
        .status();

    if let Some((node_exe, ver)) = detect_node(state_root) {
        if let Some(bin_dir) = node_exe.parent() {
            link_node_tools_into_install_dir(bin_dir, install_dir);
        }
        on_progress(
            86,
            &format!("✔ Node.js LTS eingerichtet: {ver} ({})", node_exe.display()),
        );
    } else {
        let hint = linux_pkg_install_hint("nodejs npm", "nodejs npm", "nodejs npm");
        on_progress(
            86,
            &format!(
                "⚠ Node.js LTS konnte nicht automatisch geladen werden — Alternative via Paketmanager:\n  {hint}"
            ),
        );
    }
}

#[cfg(not(windows))]
fn setup_optional_tools(
    state_root: &Path,
    install_dir: &Path,
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    if cfg.no_extras {
        return;
    }

    if let Some((py_exe, ver)) = detect_python() {
        on_progress(
            81,
            &format!("✔ Python für Konsole erkannt: {ver} ({})", py_exe.display()),
        );
    } else if cfg.with_python || (cfg.interactive_extras && ask_yes_no("Optional: Paket-Befehl für Python 3 anzeigen?")) {
        let hint = linux_pkg_install_hint("python3 python3-pip python3-venv", "python3 python3-pip", "python python-pip");
        on_progress(81, &format!("ℹ Python 3 nicht gefunden — Installation via:\n  {hint}"));
    } else {
        on_progress(81, "• Python übersprungen.");
    }

    if let Some(venv_py) = detect_voice_venv(state_root) {
        on_progress(
            84,
            &format!("✔ Sprachpaket (Whisper STT & Edge/Piper TTS) erkannt: {}", venv_py.display()),
        );
    } else if cfg.with_voice
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Sprachpaket (Whisper STT + Edge/Piper TTS in ~/.hermes/venv) einrichten?"))
    {
        install_voice_venv(state_root, on_progress);
    } else {
        on_progress(84, "• Sprachpaket (Whisper/TTS) übersprungen.");
    }

    if let Some(gbin) = detect_graphify(state_root) {
        on_progress(
            85,
            &format!("✔ Graphify (Knowledge Graph) erkannt: {}", gbin.display()),
        );
    } else if cfg.with_graphify
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Graphify (Codebase Knowledge Graph CLI & MCP) in ~/.hermes/venv einrichten?"))
    {
        install_graphify_pkg(state_root, install_dir, on_progress);
    } else {
        on_progress(85, "• Graphify übersprungen.");
    }

    if let Some((node_exe, ver)) = detect_node(state_root) {
        on_progress(
            86,
            &format!("✔ Node.js (npm/npx) erkannt: {ver} ({})", node_exe.display()),
        );
    } else if cfg.with_node
        || (cfg.interactive_extras && ask_yes_no("Optional: Node.js LTS (npm/npx für MCP-Server) nach ~/.hermes/tools installieren?"))
    {
        install_node_linux(state_root, install_dir, on_progress);
    } else {
        on_progress(86, "• Node.js übersprungen.");
    }

    if let Some(tshark) = detect_tshark() {
        on_progress(88, &format!("✔ Wireshark (tshark) erkannt: {}", tshark.display()));
    } else if cfg.with_wireshark || (cfg.interactive_extras && ask_yes_no("Optional: Paket-Befehl für tshark anzeigen?")) {
        let hint = linux_pkg_install_hint("tshark", "wireshark-cli", "wireshark-cli");
        on_progress(88, &format!("ℹ tshark nicht gefunden — Installation via:\n  {hint}"));
    } else {
        on_progress(88, "• Wireshark übersprungen.");
    }

    if let Some(gdir) = detect_ghidra_dir(state_root) {
        on_progress(91, &format!("✔ Ghidra erkannt: {}", gdir.display()));
    } else if cfg.with_ghidra || (cfg.interactive_extras && ask_yes_no("Optional: Einrichtungshinweis für Ghidra anzeigen?")) {
        on_progress(
            91,
            &format!(
                "ℹ Ghidra nicht gefunden — OpenJDK 21 installieren und offizielles ZIP nach {} entpacken (oder GHIDRA_INSTALL_DIR setzen).",
                state_root.join("tools").display()
            ),
        );
    } else {
        on_progress(91, "• Ghidra übersprungen.");
    }

    setup_prompt_guard_optional(state_root, install_dir, cfg, on_progress);
    register_linux_runtime_paths(install_dir, state_root, on_progress);
}

// ── WP-7.1b: unit tests for the extracted pure logic ──────────────────────────────────────────

#[cfg(test)]
mod wp71b_tests {
    use super::*;
    use hermes_installer::{cleanup_stale_old_binaries, describe_experience_mode_choice};

    fn args(v: impl IntoIterator<Item = &'static str>) -> Vec<String> {
        v.into_iter().map(|s| s.to_string()).collect()
    }

    /// parse_args: alle drei Flags werden extrahiert.
    #[test]
    fn parse_args_extracts_all_flags() {
        let a = parse_args(&args([
            "prog",
            "--remote-token",
            "tok123",
            "--server",
            "http://x:9",
            "--dir",
            r"C:\out",
        ]));
        assert_eq!(a.remote_token.as_deref(), Some("tok123"));
        assert_eq!(a.server.as_deref(), Some("http://x:9"));
        assert_eq!(a.install_dir, Some(PathBuf::from(r"C:\out")));
    }

    /// parse_args: unbekannte Flags werden ignoriert; ein abschließendes Flag ohne Wert fällt weg.
    #[test]
    fn parse_args_ignores_unknown_and_trailing_flags() {
        let a = parse_args(&args(["prog", "--unknown", "value", "--dir"]));
        assert_eq!(a.remote_token, None);
        assert_eq!(a.server, None);
        assert_eq!(a.install_dir, None, "abschließendes --dir ohne Wert muss fallen");

        let b = parse_args(&args(["prog", "--remote-token", "tok"]));
        assert_eq!(b.remote_token.as_deref(), Some("tok"));
        assert_eq!(b.server, None);
    }

    /// state_dest: state.db → hermes.db-Saat; plugins/* neben den Binaries; Rest unter State-Root.
    #[test]
    fn state_dest_routing() {
        let root = Path::new("state_dir");
        let bin = Path::new("bin_dir");

        assert_eq!(
            state_dest("state.db", root, bin),
            root.join("hermes.db"),
            "Config-Saat wird zur Standard-StateDb"
        );
        assert_eq!(
            state_dest("plugins/foo/plugin.json", root, bin),
            bin.join("plugins").join("foo/plugin.json"),
            "plugins/* liegen neben den Binaries (Gateway-Scan)"
        );
        assert_eq!(
            state_dest("skills/x/SKILL.md", root, bin),
            root.join("skills/x/SKILL.md")
        );
        assert_eq!(state_dest("AGENTS.md", root, bin), root.join("AGENTS.md"));
        assert_eq!(
            state_dest("profiles/Blacky/AGENTS.md", root, bin),
            root.join("profiles/Blacky/AGENTS.md")
        );
    }

    #[test]
    fn platform_defaults_and_desktop_entry_formatting() {
        assert!(!default_install_dir().as_os_str().is_empty());
        assert!(!default_state_root().as_os_str().is_empty());
        let entry = render_linux_desktop_entry(
            Path::new("/usr/bin/hermes-desktop"),
            Path::new("/usr/bin"),
            "rusty-hermes",
        );
        assert!(entry.contains("[Desktop Entry]"));
        assert!(entry.contains("Exec=\"/usr/bin/hermes-desktop\" %U"));
        assert!(entry.contains("Icon=rusty-hermes"));
    }

    #[test]
    fn reinstall_overwrite_policy_preserves_user_state() {
        assert!(should_overwrite_on_reinstall("plugins/weather/plugin.json"));
        assert!(should_overwrite_on_reinstall("skills/x/SKILL.md"));
        assert!(should_overwrite_on_reinstall("optional-mcps/ghidra/ghidra_mcp_server.py"));
        assert!(should_overwrite_on_reinstall("capability-seed.json"));
        assert!(!should_overwrite_on_reinstall("state.db"));
        assert!(!should_overwrite_on_reinstall("profiles.json"));
        assert!(!should_overwrite_on_reinstall("profiles/default/hermes.db"));
        assert!(!should_overwrite_on_reinstall("SOUL.md"));
        assert!(!should_overwrite_on_reinstall("AGENTS.md"));
        assert!(!should_overwrite_on_reinstall("profiles/Blacky/SOUL.md"));
        assert!(!should_overwrite_on_reinstall("profiles/Blacky/AGENTS.md"));
    }

    #[test]
    fn embedded_state_contains_updated_defaults_and_portable_skills() {
        let find_bytes = |rel_path: &str| -> &'static [u8] {
            EMBEDDED_STATE
                .iter()
                .find(|(rel, _)| *rel == rel_path)
                .map(|(_, bytes)| *bytes)
                .unwrap_or_else(|| panic!("missing embedded default-state file: {rel_path}"))
        };

        let soul = std::str::from_utf8(find_bytes("SOUL.md")).expect("SOUL.md UTF-8");
        assert!(soul.contains("Code Reading & Input-Token Discipline"));

        let agents = std::str::from_utf8(find_bytes("AGENTS.md")).expect("AGENTS.md UTF-8");
        assert!(agents.contains("graphify"));
        assert!(!agents.to_ascii_lowercase().contains("histamin"));

        for prof in ["Blacky", "Blacky-fast", "Blacky_Master"] {
            let p_soul = std::str::from_utf8(find_bytes(&format!("profiles/{prof}/SOUL.md")))
                .expect("profile SOUL.md UTF-8");
            assert_eq!(p_soul, soul);
            let p_agents = std::str::from_utf8(find_bytes(&format!("profiles/{prof}/AGENTS.md")))
                .expect("profile AGENTS.md UTF-8");
            assert_eq!(p_agents, agents);
        }

        let required_skill_files = [
            "optional-mcps/graphify/graphify_server.py",
            "optional-mcps/graphify/manifest.yaml",
            "skills/struktur-analyse/SKILL.md",
            "skills/struktur-analyse/scripts/generate_structure_reports.py",
            "skills/weather-visualizer/SKILL.md",
            "skills/weather-visualizer/cat-widget.js",
            "skills/weather-visualizer/template.html",
            "skills/weather-visualizer/cat-generator.mjs",
            "skills/subagent-delegation/SKILL.md",
            "skills/hermes-rust-port/SKILL.md",
        ];
        for req in required_skill_files {
            let bytes = find_bytes(req);
            assert!(!bytes.is_empty(), "empty embedded skill file: {req}");
        }

        let is_tl = option_env!("HERMES_BUILD_VARIANT") == Some("tl");
        let seed_raw = std::str::from_utf8(find_bytes("capability-seed.json"))
            .expect("capability-seed.json UTF-8");
        assert!(seed_raw.contains("\"clean-baseline-v2\""));
        assert!(seed_raw.contains("\"ui.experience_mode\": \"easy\""));
        assert!(seed_raw.contains("\"appearance.default_layout\": \"default\""));
        assert!(seed_raw.contains("\"toolset.desktop_ui\": \"true\""));
        assert!(seed_raw.contains("\"toolset.markdown_docs\": \"true\""));
        assert!(seed_raw.contains("\"toolset.computer_use\": \"false\""));
        assert!(seed_raw.contains("\"skill.computer-use.enabled\": \"false\""));
        assert!(seed_raw.contains("\"skill.hermes-history-ingest.enabled\": \"false\""));
        for leaked in [
            "Blacky Developer",
            "qwen3.8-27b",
            "sessions.sess-",
            "docker-sandbox",
            "local-inference-accel\"",
            "ghidra-reverse-engineering",
            "wireshark-network-analyzer",
            "\"approvals.mode\": \"off\"",
            "terminal-deck",
        ] {
            assert!(
                !seed_raw.contains(leaked),
                "capability-seed.json must not contain leaked/phantom entry {leaked:?}"
            );
        }
        assert!(
            !EMBEDDED_STATE.iter().any(|(rel, _)| rel.ends_with(".db")),
            "installer must never embed stale pre-populated SQLite .db snapshots"
        );
        assert!(
            !EMBEDDED_STATE.iter().any(|(rel, _)| {
                let fname = rel.rsplit(['/', '\\']).next().unwrap_or(rel).to_ascii_lowercase();
                matches!(
                    fname.as_str(),
                    "memory.md" | "user.md" | "memory_archive.md" | "folder_memory.md"
                )
            }),
            "installer must never embed personal memory files (MEMORY.md / USER.md / MEMORY_ARCHIVE.md / FOLDER_MEMORY.md)"
        );
        assert!(
            !EMBEDDED_STATE.iter().any(|(rel, _)| {
                rel.starts_with("skills/ghidra/ghidra/")
                    || rel.starts_with("skills/graphify/graphify/")
            }),
            "duplicate nested ghidra/ghidra or graphify/graphify skill dirs must not exist"
        );
        let hermes_skill = std::str::from_utf8(find_bytes(
            "skills/autonomous-ai-agents/hermes-agent/SKILL.md",
        ))
        .expect("hermes-agent SKILL.md UTF-8");
        assert!(hermes_skill.contains("Rainbow Hermes"));
        assert!(!hermes_skill.contains("templates/clock.mjs"));
        assert!(!hermes_skill.contains("WinError 10106"));

        if is_tl {
            assert!(seed_raw.contains("\"plugin.timeline-erp-sync.enabled\": \"true\""));
            assert!(seed_raw.contains("\"toolset.timeline\": \"true\""));
            for req in [
                "skills/timeline-13-coding/SKILL.md",
                "skills/timeline-13-coding/scripts/kb_query.py",
            ] {
                assert!(!find_bytes(req).is_empty(), "empty TL embedded skill file: {req}");
            }
        } else {
            assert!(seed_raw.contains("\"plugin.timeline-erp-sync.enabled\": \"false\""));
            assert!(seed_raw.contains("\"toolset.timeline\": \"false\""));
            assert!(
                !EMBEDDED_STATE.iter().any(|(rel, _)| rel.starts_with("skills/timeline-")),
                "standard release must not embed private timeline-* skills"
            );
        }

        let graphify_srv = std::str::from_utf8(find_bytes("optional-mcps/graphify/graphify_server.py"))
            .expect("graphify_server.py UTF-8");
        assert!(!graphify_srv.contains("mcp_servers._compat"));
        assert!(!graphify_srv.contains("/app/data/"));

        let checked_prefixes = [
            "SOUL.md",
            "AGENTS.md",
            "profiles/",
            "skills/struktur-analyse/",
            "skills/timeline-13-coding/",
            "skills/weather-visualizer/",
            "skills/subagent-delegation/",
            "skills/hermes-rust-port/",
        ];
        let forbidden = ["c:\\users\\unloa", "c:/users/unloa", "c:\\ai\\", "c:/ai/", "histamin"];
        for (rel, bytes) in EMBEDDED_STATE {
            if !checked_prefixes.iter().any(|p| rel.starts_with(p)) {
                continue;
            }
            if let Ok(text) = std::str::from_utf8(bytes) {
                let lower = text.to_ascii_lowercase();
                for needle in forbidden {
                    assert!(
                        !lower.contains(needle),
                        "forbidden local reference {needle:?} found in embedded {rel}"
                    );
                }
            }
        }
    }

    #[test]
    fn parse_args_supports_optional_tool_flags() {
        let a = parse_args(&args([
            "prog",
            "--dir",
            r"C:\out",
            "--with-python",
            "--with-node",
            "--with-voice",
            "--with-graphify",
            "--with-wireshark",
            "--with-ghidra",
        ]));
        assert!(a.with_python);
        assert!(a.with_node);
        assert!(a.with_voice);
        assert!(a.with_graphify);
        assert!(a.with_wireshark);
        assert!(a.with_ghidra);
        assert!(!a.no_extras);

        let b = parse_args(&args(["prog", "--with-whisper", "--no-extras"]));
        assert!(b.with_voice);
        assert!(b.no_extras);

        let c = parse_args(&args(["prog", "--with-prompt-guard", "--prompt-guard-variant", "22m"]));
        assert!(c.with_prompt_guard);
        assert_eq!(c.prompt_guard_variant, "22m");

        let d = parse_args(&args(["prog", "--prompt-guard-variant=both"]));
        assert!(d.with_prompt_guard);
        assert_eq!(d.prompt_guard_variant, "both");

        let e = parse_args(&args(["prog", "--experience-mode", "developer"]));
        assert_eq!(e.experience_mode.as_deref(), Some("developer"));
        let f = parse_args(&args(["prog", "--experience-mode=dev"]));
        assert_eq!(f.experience_mode.as_deref(), Some("developer"));
        let g = parse_args(&args(["prog", "--easy-mode"]));
        assert_eq!(g.experience_mode.as_deref(), Some("easy"));
        assert!(describe_experience_mode_choice("easy").contains("Easy-Modus"));
        assert!(describe_experience_mode_choice("developer").contains("Developer-Modus"));
        assert!(describe_experience_mode_choice("keep").contains("bisherigen"));
    }

    #[test]
    fn detect_prompt_guard_models_checks_required_files() {
        let root = std::env::temp_dir().join(format!("hermes_inst_pg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        assert_eq!(detect_prompt_guard_models(&root), (false, false));

        let dir86 = root.join("models").join("prompt-guard-2-86m");
        fs::create_dir_all(&dir86).unwrap();
        fs::write(dir86.join("model.safetensors"), vec![0u8; 2048]).unwrap();
        fs::write(dir86.join("tokenizer.json"), "{".repeat(120)).unwrap();
        fs::write(dir86.join("config.json"), r#"{"model_type":"deberta-v2"}"#).unwrap();

        assert_eq!(detect_prompt_guard_models(&root), (false, true));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn voice_venv_paths_match_platform() {
        let root = Path::new("hermes_root");
        assert_eq!(voice_venv_dir(root), root.join("venv"));
        let py = voice_venv_python(root);
        if cfg!(windows) {
            assert_eq!(py, root.join("venv").join("Scripts").join("python.exe"));
            assert_eq!(
                graphify_venv_bin(root),
                root.join("venv").join("Scripts").join("graphify.exe")
            );
        } else {
            assert_eq!(py, root.join("venv").join("bin").join("python3"));
            assert_eq!(
                graphify_venv_bin(root),
                root.join("venv").join("bin").join("graphify")
            );
        }
    }

    #[test]
    fn parse_node_version_accepts_semver_and_rejects_noise() {
        assert_eq!(parse_node_version_output("v22.14.0\n").as_deref(), Some("v22.14.0"));
        assert_eq!(parse_node_version_output("  v24.13.1\r\n").as_deref(), Some("v24.13.1"));
        assert_eq!(parse_node_version_output(""), None);
        assert_eq!(parse_node_version_output("Python 3.12.8"), None);
        assert_eq!(parse_node_version_output("node: command not found"), None);
        assert_eq!(parse_node_version_output("vnext"), None);
    }

    #[test]
    fn upsert_shell_path_block_inserts_and_updates_idempotently() {
        let initial = "export EDITOR=nano\n";
        let first = upsert_shell_path_block(
            initial,
            &[PathBuf::from("/home/user/.local/bin"), PathBuf::from("/home/user/.hermes/tools/nodejs/bin")],
        );
        assert!(first.contains("export EDITOR=nano"));
        assert!(first.contains("# >>> rusty-hermes PATH >>>"));
        assert!(first.contains("export PATH=\"/home/user/.local/bin:$PATH\""));
        assert!(first.contains("export PATH=\"/home/user/.hermes/tools/nodejs/bin:$PATH\""));
        assert!(first.contains("# <<< rusty-hermes PATH <<<"));

        // Re-running updates block cleanly without duplicating markers or user lines
        let second = upsert_shell_path_block(
            &first,
            &[PathBuf::from("/home/user/.local/bin")],
        );
        assert_eq!(second.matches("# >>> rusty-hermes PATH >>>").count(), 1);
        assert_eq!(second.matches("export EDITOR=nano").count(), 1);
        assert!(!second.contains("/home/user/.hermes/tools/nodejs/bin"));
    }

    #[test]
    fn strip_windows_verbatim_prefix_normalizes_drive_and_unc() {
        if cfg!(windows) {
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\demo\bin")),
                PathBuf::from(r"C:\Users\demo\bin")
            );
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\bin")),
                PathBuf::from(r"\\server\share\bin")
            );
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from(r"C:\Users\demo\bin")),
                PathBuf::from(r"C:\Users\demo\bin")
            );
        } else {
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from("/usr/local/bin")),
                PathBuf::from("/usr/local/bin")
            );
        }
    }

    #[test]
    fn parse_args_supports_version_flag() {
        assert!(parse_args(&args(["prog", "--version"])).show_version);
        assert!(parse_args(&args(["prog", "-V"])).show_version);
        assert!(!parse_args(&args(["prog", "--cli"])).show_version);
    }

    #[test]
    fn piper_voice_hashes_are_pinned_64_hex() {
        for sha in [PIPER_VOICE_ONNX_SHA256, PIPER_VOICE_JSON_SHA256] {
            assert_eq!(sha.len(), 64);
            assert!(
                sha.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            );
        }
        assert_ne!(PIPER_VOICE_ONNX_SHA256, PIPER_VOICE_JSON_SHA256);
    }

    #[test]
    fn remote_url_token_and_escaping_guards() {
        assert!(validate_remote_server_url("https://hermes.example.com:8443/").is_ok());
        assert!(validate_remote_server_url("https://[::1]:8443").is_ok());
        assert!(validate_remote_server_url("http://127.0.0.1:8808").is_ok());
        assert!(validate_remote_server_url("http://localhost:8808").is_ok());
        assert!(validate_remote_server_url("http://remote.example.com:8808").is_err());
        assert!(validate_remote_server_url("https://user@hermes.example.com").is_err());
        assert!(validate_remote_server_url("https://x';calc;#").is_err());
        // C-2: Reject ALL Unicode smart quotes (U+2018..U+201F), parens, braces, backslashes & non-ASCII
        for smart in [
            "\u{2018}", "\u{2019}", "\u{201a}", "\u{201b}", "\u{201c}", "\u{201d}", "\u{201e}",
            "\u{201f}", "(", ")", "{", "}", "\\", "#", "&",
        ] {
            let payload = format!("https://hermes.example.com/{smart}calc");
            assert!(
                validate_remote_server_url(&payload).is_err(),
                "expected URL character {smart:?} to be rejected: {payload}"
            );
        }

        assert!(validate_remote_token("tok_abc-123.XYZ").is_ok());
        assert!(validate_remote_token("bad';calc").is_err());
        assert!(validate_remote_token("bad\u{2019}calc").is_err());
        assert!(validate_remote_token("").is_err());

        assert_eq!(escape_ps_single_quoted("a'b''c"), "a''b''''c");
        assert_eq!(
            escape_ps_single_quoted("x\u{2018}y\u{2019}z\u{201a}w\u{201b}q"),
            "x\u{2018}\u{2018}y\u{2019}\u{2019}z\u{201a}\u{201a}w\u{201b}\u{201b}q"
        );

        #[cfg(windows)]
        {
            let prev_ghidra = std::env::var("GHIDRA_INSTALL_DIR").ok();
            unsafe { std::env::remove_var("GHIDRA_INSTALL_DIR") };
            let tmp = std::env::temp_dir().join(format!(
                "hermes_ghidra_detect_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&tmp);
            let gdir = tmp.join("tools").join("ghidra_11.3_PUBLIC");
            fs::create_dir_all(&gdir).expect("mkdir ghidra test dir");
            fs::write(gdir.join("ghidraRun.bat"), "@echo off\r\n").expect("write ghidraRun.bat");
            let detected = detect_ghidra_dir(&tmp);
            if let Some(prev) = prev_ghidra {
                unsafe { std::env::set_var("GHIDRA_INSTALL_DIR", prev) };
            }
            let _ = fs::remove_dir_all(&tmp);
            assert_eq!(detected.as_deref(), Some(gdir.as_path()));
        }

        let entry = render_linux_desktop_entry(
            Path::new("/tmp/bin\nExec=evil"),
            Path::new("/tmp/work\r\nX=1"),
            "icon\nName=bad",
        );
        assert!(!entry.lines().any(|l| l.starts_with("Exec=evil") || l.starts_with("X=1") || l.starts_with("Name=bad")));
        assert!(!entry.contains('\r'));

        let path_block = upsert_shell_path_block("", &[PathBuf::from("/opt/$HOME/`id`\"/bin\nrm -rf /")]);
        assert!(!path_block.contains("\nrm -rf /"));
        assert!(path_block.contains("\\$HOME"));
        assert!(path_block.contains("\\`id\\`"));
    }

    #[test]
    fn existing_install_helpers_extract_exe_skip_sqlite_sidecars_and_clean_old() {
        assert_eq!(
            extract_exe_from_command_line(r#""D:\Tools\Hermes\bin\hermes-desktop.exe" "%1""#),
            Some(PathBuf::from(r"D:\Tools\Hermes\bin\hermes-desktop.exe"))
        );
        assert_eq!(
            extract_exe_from_command_line(r#""/home/alice/.local/bin/hermes-desktop" %U"#),
            Some(PathBuf::from("/home/alice/.local/bin/hermes-desktop"))
        );
        assert_eq!(extract_exe_from_command_line("   "), None);

        assert!(should_skip_bundled_artifact("profiles/Blacky/hermes.db-shm"));
        assert!(should_skip_bundled_artifact("profiles/Blacky/hermes.db-wal"));
        assert!(should_skip_bundled_artifact("profiles/Blacky/hermes.db-journal"));
        assert!(!should_skip_bundled_artifact("profiles/Blacky/hermes.db"));
        assert!(should_skip_bundled_artifact("MEMORY.md"));
        assert!(should_skip_bundled_artifact("profiles/Blacky/USER.md"));
        assert!(should_skip_bundled_artifact("profiles/Blacky/memory_archive.md"));
        assert!(should_skip_bundled_artifact("workspace/FOLDER_MEMORY.md"));
        assert!(!should_skip_bundled_artifact("SOUL.md"));
        assert!(!should_skip_bundled_artifact("AGENTS.md"));

        // Verify EMBEDDED_STATE never ships any SQLite lock/WAL sidecars
        assert!(
            !EMBEDDED_STATE.iter().any(|(rel, _)| rel.ends_with(".db-shm")
                || rel.ends_with(".db-wal")
                || rel.ends_with(".db-journal")),
            "build.rs must exclude *.db-shm / *.db-wal / *.db-journal"
        );

        let a = parse_args(&args([
            "prog",
            "--no-shortcut",
            "--wait-pid",
            "4242",
            "--restart-desktop",
        ]));
        assert!(a.no_shortcut);
        assert_eq!(a.wait_pid, Some(4242));
        assert!(a.restart_desktop);

        let tmp = std::env::temp_dir().join(format!(
            "hermes_cleanup_old_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("hermes-desktop.20261102.old"), b"1").unwrap();
        fs::write(tmp.join("rusty-hermes-desktop.old.exe"), b"2").unwrap();
        fs::write(tmp.join("WebView2Loader.dll.123.old"), b"3").unwrap();
        fs::write(tmp.join("keep_me.old"), b"4").unwrap();
        fs::write(tmp.join("hermes-desktop.exe"), b"5").unwrap();

        let removed = cleanup_stale_old_binaries(&tmp);
        assert_eq!(removed, 3);
        assert!(tmp.join("keep_me.old").is_file());
        assert!(tmp.join("hermes-desktop.exe").is_file());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn install_binaries_atomic_rolls_back_completely_when_commit_is_blocked() {
        let tmp = std::env::temp_dir().join(format!(
            "hermes_atomic_rb_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Pre-existing binary A with original v1 content
        fs::write(tmp.join("hermes-a.bin"), b"OLD_VERSION_A").unwrap();
        // Blocking directory at target B causes phase-2 commit of B to fail mid-transaction!
        fs::create_dir_all(tmp.join("hermes-b.bin")).unwrap();

        let mut logs = Vec::new();
        let res = install_binaries_atomic(
            &tmp,
            &[
                ("hermes-a.bin", b"NEW_VERSION_A"),
                ("hermes-b.bin", b"NEW_VERSION_B"),
            ],
            &mut |_, m| logs.push(m.to_string()),
        );
        assert!(res.is_err(), "Commit over directory target must fail");

        // Binary A MUST be rolled back to OLD_VERSION_A (zero torn state!) and no .new.* leftovers!
        assert_eq!(fs::read(tmp.join("hermes-a.bin")).unwrap(), b"OLD_VERSION_A");
        let leftovers: Vec<_> = fs::read_dir(&tmp)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".new."))
            .collect();
        assert!(leftovers.is_empty(), "Staged .new files must be cleaned on rollback");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn adversarial_fuzz_corpus_across_installer_parsers_never_panics_and_enforces_invariants() {
        // Deterministic LCG PRNG corpus (220+ adversarial strings with control chars, quotes, metachars, Unicode)
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let alphabet: &[char] = &[
            'a', 'Z', '0', '/', '\\', ':', '.', '-', '_', '\'', '"', '`', '$', ';', '|', '&',
            '(', ')', '{', '}', '\r', '\n', '\0', ' ', '@', '#', '?', '%', '\u{2018}', '\u{2019}',
            '\u{201c}', '\u{201d}', '\u{202e}',
        ];
        for case in 0..220usize {
            let len = (case % 48) + 1;
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let idx = ((seed >> 33) as usize) % alphabet.len();
                s.push(alphabet[idx]);
            }

            // 1. Remote URL validator must never accept control chars, quotes, whitespace, or non-ASCII
            if let Ok(ok_url) = validate_remote_server_url(&s) {
                assert!(ok_url.is_ascii());
                assert!(!ok_url.chars().any(|c| c.is_control() || c.is_whitespace()));
                assert!(ok_url.starts_with("https://") || ok_url.starts_with("http://"));
            }

            // 2. Remote token validator must only accept [A-Za-z0-9_.-]
            if let Ok(tok) = validate_remote_token(&s) {
                assert!(tok.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')));
            }

            // 3. Linux .desktop entry sanitizer must never allow injected newline keys
            let desktop = render_linux_desktop_entry(Path::new(&s), Path::new(&s), &s);
            assert!(!desktop.contains('\r'));
            assert_eq!(desktop.lines().count(), 10);

            // 4. Shell PATH block generator must stay idempotent and never inject raw newlines
            let block = upsert_shell_path_block("export FOO=1\n", &[PathBuf::from(&s)]);
            assert_eq!(block.matches("# >>> rusty-hermes PATH >>>").count(), block.matches("# <<< rusty-hermes PATH <<<").count());
            assert!(block.contains("export FOO=1"));

            // 5. Command-line parser must never panic
            let _ = extract_exe_from_command_line(&s);
        }
    }

    #[test]
    fn windows_default_install_dir_uses_rusty_hermes_folder() {
        let def = default_install_dir();
        #[cfg(windows)]
        {
            let norm = def.to_string_lossy().replace('/', "\\");
            assert!(
                norm.ends_with(r"\Rusty_Hermes\bin"),
                "Expected Windows default install dir to end with \\Rusty_Hermes\\bin, got {norm}"
            );
        }
        #[cfg(not(windows))]
        {
            assert!(!def.as_os_str().is_empty());
        }
    }

    #[test]
    fn parse_args_supports_uninstall_flags_and_uninstaller_binary_name() {
        let a = parse_args(&args(["hermes-installer.exe", "--uninstall", "--purge-data", "--yes", "--cli"]));
        assert!(a.uninstall);
        assert!(a.purge_data);
        assert!(a.assume_yes);
        assert!(a.cli_mode);

        // Running via `hermes-uninstaller.exe` automatically activates uninstall mode
        let b = parse_args(&args([r"C:\Users\demo\AppData\Local\Rusty_Hermes\bin\hermes-uninstaller.exe"]));
        assert!(b.uninstall);
        assert!(!b.purge_data);
        assert!(!b.assume_yes);

        let c = parse_args(&args(["hermes-installer.exe"]));
        assert!(!c.uninstall);
    }

    #[test]
    fn safe_uninstall_and_purge_dir_guards_block_root_and_system_paths() {
        assert!(!is_safe_uninstall_dir(Path::new("")));
        assert!(!is_safe_uninstall_dir(Path::new("/")));
        assert!(!is_safe_uninstall_dir(Path::new("/usr/bin")));
        assert!(!is_safe_uninstall_dir(Path::new("/etc/passwd")));
        assert!(!is_safe_uninstall_dir(Path::new(r"C:\")));
        assert!(!is_safe_uninstall_dir(Path::new(r"C:\Windows\System32")));
        assert!(is_safe_uninstall_dir(Path::new(r"C:\Users\demo\AppData\Local\Rusty_Hermes\bin")));
        assert!(is_safe_uninstall_dir(Path::new("/home/demo/.local/bin")));

        assert!(!is_safe_purge_state_dir(Path::new(r"C:\Users\demo\Documents\notes")));
        assert!(is_safe_purge_state_dir(Path::new(r"C:\Users\demo\AppData\Local\rusty-hermes")));
        assert!(is_safe_purge_state_dir(Path::new("/home/demo/.hermes")));
    }

    #[test]
    fn remove_shell_path_block_and_path_list_cleanup_work_cleanly() {
        let rc = "export FOO=1\n\n# >>> rusty-hermes PATH >>>\nexport PATH=\"/home/u/.local/bin:$PATH\"\n# <<< rusty-hermes PATH <<<\nexport BAR=2\n";
        let cleaned = remove_shell_path_block(rc);
        assert!(!cleaned.contains("rusty-hermes PATH"));
        assert!(cleaned.contains("export FOO=1"));
        assert!(cleaned.contains("export BAR=2"));

        let win_path = r"C:\Windows\System32;C:\Users\demo\AppData\Local\Rusty_Hermes\bin\;C:\Tools";
        let (updated, changed) = remove_dir_from_path_list(
            win_path,
            Path::new(r"C:\Users\demo\AppData\Local\rusty_hermes\bin"),
            ';',
        );
        assert!(changed);
        assert_eq!(updated, r"C:\Windows\System32;C:\Tools");

        let (unchanged, did_change) = remove_dir_from_path_list(
            &updated,
            Path::new(r"C:\Users\demo\AppData\Local\Rusty_Hermes\bin"),
            ';',
        );
        assert!(!did_change);
        assert_eq!(unchanged, updated);
    }
}
