//! OS-Kernel Sandboxing & Container-Isolation für Kindprozesse.
//!
//! - **Windows:** Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, optionale Memory-/Prozess-Limits),
//!   sodass Kindprozesse inkl. sämtlicher Enkelprozesse bei Timeout, Abort oder Drop atomar enden.
//! - **Unix / Linux:** Eigene Process-Groups (`setpgid(0, 0)` + `killpg(-pid, SIGKILL)`),
//!   optionales `RLIMIT_AS` sowie direkte **Linux Landlock LSM**-Syscalls (ABI >= 1).
//! - **Backend-Wrapper:** Optionale Isolation via `bubblewrap` (`bwrap`), `docker` oder `podman`
//!   über `permissions.sandbox_backend`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Optionale Ressourcen-Limits & OS-Sandbox-Konfiguration für Kindprozesse.
#[derive(Debug, Clone, Default)]
pub struct SandboxLimits {
    pub max_memory_mb: Option<u64>,
    pub max_processes: Option<u32>,
    /// `"project"` | `"home"` | `"unrestricted"` — steuert Linux Landlock LSM in `pre_exec`.
    pub sandbox_mode: Option<String>,
    /// Projektverzeichnis für `sandbox_mode == "project"`.
    pub project_dir: Option<PathBuf>,
}

impl SandboxLimits {
    pub fn from_configs(configs: &HashMap<String, String>) -> Self {
        let max_memory_mb = configs
            .get("permissions.sandbox_max_memory_mb")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0);
        let max_processes = configs
            .get("permissions.sandbox_max_processes")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&v| v > 0);
        let raw_sandbox = configs
            .get("permissions.sandbox_mode")
            .map(|s| s.trim())
            .unwrap_or("");
        let sandbox_mode = if raw_sandbox.is_empty()
            || raw_sandbox.contains("Projektordner")
            || raw_sandbox.eq_ignore_ascii_case("project")
        {
            Some("project".to_string())
        } else if raw_sandbox.contains("Benutzerprofil") || raw_sandbox.eq_ignore_ascii_case("home")
        {
            Some("home".to_string())
        } else {
            Some("unrestricted".to_string())
        };
        let project_dir = configs
            .get("terminal.cwd")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            max_memory_mb,
            max_processes,
            sandbox_mode,
            project_dir,
        }
    }

    /// Ergänzt/überschreibt das effektive Arbeitsverzeichnis (für Landlock `project`-Modus).
    pub fn with_working_dir(mut self, dir: Option<&str>) -> Self {
        if let Some(d) = dir.map(str::trim).filter(|s| !s.is_empty()) {
            self.project_dir = Some(PathBuf::from(d));
        } else if self.project_dir.is_none() {
            self.project_dir = std::env::current_dir().ok();
        }
        self
    }

    /// Aktiviert explizit `sandbox_mode` + `project_dir` (Builder für Tests & Aufrufer).
    pub fn with_project_sandbox(mut self, mode: &str, dir: PathBuf) -> Self {
        self.sandbox_mode = Some(mode.to_string());
        self.project_dir = Some(dir);
        self
    }
}

/// Konfigurierbares Ausführungs-Backend für `terminal_exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxBackend {
    Os,
    Bwrap,
    Docker(String),
    Podman(String),
}

/// Prüft `permissions.sandbox_image` strikt (keine Flags, keine Metazeichen, keine leeren Strings).
/// Schlägt geschlossen (`Err`) fehl, damit `tool_dispatch` / `shell_session` ungültige Images hart ablehnen können.
pub fn validate_container_image(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let safe = !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && !trimmed.contains("..")
        && trimmed.len() <= 256
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '-'));
    if safe {
        Ok(trimmed.to_string())
    } else {
        Err(format!(
            "Ungültiges Container-Image in permissions.sandbox_image: '{trimmed}'"
        ))
    }
}

pub(crate) fn sanitize_container_image(raw: &str) -> String {
    match validate_container_image(raw) {
        Ok(valid) => valid,
        Err(_) => {
            tracing::warn!(
                target: "hermes_tools.sandbox",
                image = raw.trim(),
                "Ungültiges Container-Image in permissions.sandbox_image — Fallback auf alpine:3.20"
            );
            "alpine:3.20".to_string()
        }
    }
}

impl SandboxBackend {
    pub fn from_configs(configs: &HashMap<String, String>) -> Self {
        let raw = configs
            .get("permissions.sandbox_backend")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let image = configs
            .get("permissions.sandbox_image")
            .map(|s| sanitize_container_image(s))
            .unwrap_or_else(|| "alpine:3.20".to_string());
        match raw.as_str() {
            "bwrap" | "bubblewrap" => Self::Bwrap,
            "docker" => Self::Docker(image),
            "podman" => Self::Podman(image),
            _ => Self::Os,
        }
    }
}

fn strip_verbatim_prefix(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", unc)
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.to_string()
    }
}

/// Löst `project_dir` zu einem absoluten (wenn möglich kanonisierten) Pfad auf — niemals relatives `"."`.
fn resolve_absolute_sandbox_dir(project_dir: Option<&str>) -> Option<String> {
    let raw = project_dir.map(str::trim).filter(|s| !s.is_empty());
    let candidate: PathBuf = match raw {
        Some(s) if s != "." => {
            if s.contains('\0') || s.contains('\n') || s.contains('\r') {
                return None;
            }
            let p = PathBuf::from(s);
            if p.is_absolute() || s.starts_with('/') {
                p
            } else {
                std::env::current_dir().ok()?.join(p)
            }
        }
        _ => std::env::current_dir().ok()?,
    };
    let resolved = std::fs::canonicalize(&candidate).unwrap_or(candidate);
    let text = strip_verbatim_prefix(&resolved);
    if text.is_empty() || text == "." || text.contains('\0') || text.contains('\n') {
        return None;
    }
    Some(text)
}

/// Baut eine gehärtete Wrapper-Kommandozeile für `bwrap`, `docker` oder `podman`.
pub fn wrap_command_for_backend(
    backend: &SandboxBackend,
    cmd: &str,
    project_dir: Option<&str>,
) -> Option<(String, Vec<String>)> {
    if matches!(backend, SandboxBackend::Os) {
        return None;
    }
    let abs_dir = resolve_absolute_sandbox_dir(project_dir)?;
    match backend {
        SandboxBackend::Os => None,
        SandboxBackend::Bwrap => {
            let mut args = vec![
                "--unshare-all".to_string(),
                "--die-with-parent".to_string(),
                "--new-session".to_string(),
                "--ro-bind".to_string(),
                "/".to_string(),
                "/".to_string(),
                "--dev".to_string(),
                "/dev".to_string(),
                "--proc".to_string(),
                "/proc".to_string(),
                "--tmpfs".to_string(),
                "/tmp".to_string(),
                "--tmpfs".to_string(),
                "/root".to_string(),
                "--tmpfs".to_string(),
                "/home".to_string(),
            ];
            if let Ok(home) = std::env::var("HOME") {
                let h = home.trim();
                if h.starts_with('/')
                    && h != "/"
                    && !h.starts_with("/home/")
                    && h != "/home"
                    && !h.starts_with("/root/")
                    && h != "/root"
                {
                    args.push("--tmpfs".to_string());
                    args.push(h.to_string());
                }
            }
            args.extend([
                "--dir".to_string(),
                abs_dir.clone(),
                "--bind".to_string(),
                abs_dir.clone(),
                abs_dir.clone(),
                "--chdir".to_string(),
                abs_dir,
                "bash".to_string(),
                "-c".to_string(),
                cmd.to_string(),
            ]);
            Some(("bwrap".to_string(), args))
        }
        SandboxBackend::Docker(image) | SandboxBackend::Podman(image) => {
            let bin = if matches!(backend, SandboxBackend::Docker(_)) {
                "docker"
            } else {
                "podman"
            };
            let safe_image = sanitize_container_image(image);
            let args = vec![
                "run".to_string(),
                "--rm".to_string(),
                "--network=none".to_string(),
                "--read-only".to_string(),
                "--cap-drop=ALL".to_string(),
                "--security-opt=no-new-privileges".to_string(),
                "--user=65534:65534".to_string(),
                "--tmpfs".to_string(),
                "/tmp:rw,noexec,nosuid,size=64m".to_string(),
                "--pids-limit=64".to_string(),
                "--memory=1g".to_string(),
                "-v".to_string(),
                format!("{abs_dir}:/workspace"),
                "-w".to_string(),
                "/workspace".to_string(),
                safe_image,
                "sh".to_string(),
                "-c".to_string(),
                cmd.to_string(),
            ];
            Some((bin.to_string(), args))
        }
    }
}

#[cfg(windows)]
mod win_job {
    use super::SandboxLimits;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> HANDLE;
    }

    /// RAII-Guard für ein Windows-Job-Object (`KILL_ON_JOB_CLOSE`).
    pub struct ChildJobGuard {
        handle: HANDLE,
    }

    unsafe impl Send for ChildJobGuard {}
    unsafe impl Sync for ChildJobGuard {}

    impl ChildJobGuard {
        pub fn new(limits: &SandboxLimits) -> Option<Self> {
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle == 0 || handle == -1 {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(mb) = limits.max_memory_mb.filter(|&m| m > 0) {
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                info.ProcessMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
            }
            if let Some(procs) = limits.max_processes.filter(|&p| p > 0) {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = procs;
            }
            info.BasicLimitInformation.LimitFlags = flags;
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                unsafe { CloseHandle(handle) };
                return None;
            }
            Some(Self { handle })
        }

        pub fn assign_pid(&self, pid: u32) -> bool {
            let proc_h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_h == 0 || proc_h == -1 {
                return false;
            }
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_h) } != 0;
            unsafe { CloseHandle(proc_h) };
            ok
        }
    }

    impl Drop for ChildJobGuard {
        fn drop(&mut self) {
            if self.handle != 0 && self.handle != -1 {
                unsafe { CloseHandle(self.handle) };
            }
        }
    }
}

#[cfg(windows)]
pub use win_job::ChildJobGuard;

#[cfg(not(windows))]
pub struct ChildJobGuard {
    pid: Option<u32>,
}

#[cfg(not(windows))]
impl ChildJobGuard {
    pub fn new(_limits: &SandboxLimits) -> Option<Self> {
        Some(Self { pid: None })
    }

    pub fn assign_pid(&mut self, pid: u32) -> bool {
        self.pid = Some(pid);
        true
    }
}

#[cfg(not(windows))]
impl Drop for ChildJobGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            let _ = kill_process_group(pid);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_landlock {
    use super::SandboxLimits;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    // EXECUTE (1<<0) | READ_FILE (1<<2) | READ_DIR (1<<3) — benötigt, um /bin/bash & Shared-Libs auszuführen.
    const ACCESS_FS_RX: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    // Alle 13 Landlock ABI v1 Dateisystem-Rechte (Bits 0..=12), kompatibel mit Kernel >= 5.13.
    const ACCESS_FS_RW_V1: u64 = (1 << 13) - 1;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    /// Liefert die vom Kernel unterstützte Landlock-ABI-Version (`>= 1`) oder `None`.
    pub fn abi_version() -> Option<i32> {
        let ver = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        } as i32;
        if ver >= 1 { Some(ver) } else { None }
    }

    /// Vor dem `fork()`/`pre_exec()` allokierte Pfadliste — `apply_in_child()` ist strikt async-signal-safe.
    pub struct PreparedLandlock {
        ro_cstrs: Vec<CString>,
        rw_cstrs: Vec<CString>,
    }

    impl PreparedLandlock {
        pub fn from_slices(rw_dirs: &[&Path], ro_dirs: &[&Path]) -> Self {
            let to_cstrs = |dirs: &[&Path]| -> Vec<CString> {
                let mut out = Vec::with_capacity(dirs.len());
                for p in dirs {
                    if let Ok(cs) = CString::new(p.as_os_str().as_bytes()) {
                        out.push(cs);
                    }
                }
                out
            };
            Self {
                ro_cstrs: to_cstrs(ro_dirs),
                rw_cstrs: to_cstrs(rw_dirs),
            }
        }

        pub fn from_limits(limits: &SandboxLimits) -> Option<Self> {
            if limits.sandbox_mode.as_deref() != Some("project") {
                return None;
            }
            if abi_version().is_none() {
                return None;
            }
            let proj = limits.project_dir.as_ref()?;
            let canon_proj = std::fs::canonicalize(proj).ok()?;
            if !canon_proj.is_dir() {
                return None;
            }
            // System-Pfade nur lesend + ausführbar (niemals /home oder /root!).
            let mut ro_cstrs = Vec::new();
            for sys_dir in [
                "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc", "/proc", "/sys",
                "/run",
            ] {
                let p = Path::new(sys_dir);
                if p.exists()
                    && let Ok(cs) = CString::new(p.as_os_str().as_bytes())
                {
                    ro_cstrs.push(cs);
                }
            }
            // Projektverzeichnis + temporäre/Device-Pfade lesend+schreibend.
            let mut rw_cstrs = Vec::new();
            if let Ok(cs) = CString::new(canon_proj.as_os_str().as_bytes()) {
                rw_cstrs.push(cs);
            }
            for rw_dir in ["/tmp", "/var/tmp", "/dev"] {
                let p = Path::new(rw_dir);
                if p.exists()
                    && let Ok(cs) = CString::new(p.as_os_str().as_bytes())
                {
                    rw_cstrs.push(cs);
                }
            }
            Some(Self { ro_cstrs, rw_cstrs })
        }

        /// Aktiviert Landlock mit reinen Syscalls (keine Heap-Allokation — sicher in `pre_exec`).
        pub fn apply_in_child(&self) -> bool {
            let ver = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_CREATE_RULESET,
                    std::ptr::null::<libc::c_void>(),
                    0usize,
                    LANDLOCK_CREATE_RULESET_VERSION,
                )
            } as i32;
            if ver < 1 {
                return false;
            }
            let attr = LandlockRulesetAttr {
                handled_access_fs: ACCESS_FS_RW_V1,
            };
            let ruleset_fd = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_CREATE_RULESET,
                    &attr as *const LandlockRulesetAttr,
                    std::mem::size_of::<LandlockRulesetAttr>(),
                    0u32,
                )
            } as i32;
            if ruleset_fd < 0 {
                return false;
            }

            let add_list = |list: &[CString], access: u64| {
                for cstr in list {
                    let fd = unsafe { libc::open(cstr.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
                    if fd < 0 {
                        continue;
                    }
                    let rule = LandlockPathBeneathAttr {
                        allowed_access: access,
                        parent_fd: fd,
                    };
                    unsafe {
                        libc::syscall(
                            SYS_LANDLOCK_ADD_RULE,
                            ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH,
                            &rule as *const LandlockPathBeneathAttr,
                            0u32,
                        );
                        libc::close(fd);
                    }
                }
            };

            add_list(&self.ro_cstrs, ACCESS_FS_RX);
            add_list(&self.rw_cstrs, ACCESS_FS_RW_V1);

            let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if no_new_privs != 0 {
                unsafe { libc::close(ruleset_fd) };
                return false;
            }
            let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
            unsafe { libc::close(ruleset_fd) };
            restricted == 0
        }
    }
}

/// Liefert die Linux-Landlock-ABI-Version (`Some(v)` ab Kernel 5.13, sonst `None`).
pub fn linux_landlock_abi_version() -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        linux_landlock::abi_version()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Konfiguriert Unix-Kindprozesse in einer eigenen Process-Group (`setpgid(0, 0)`),
/// setzt optionales `RLIMIT_AS` und wendet unter Linux im Modus `project` Landlock LSM in `pre_exec` an.
#[cfg(unix)]
pub fn configure_unix_process_group(cmd: &mut tokio::process::Command, limits: &SandboxLimits) {
    let mem_bytes = limits
        .max_memory_mb
        .filter(|&m| m > 0)
        .map(|m| m.saturating_mul(1024 * 1024));
    #[cfg(target_os = "linux")]
    let prepared_landlock = linux_landlock::PreparedLandlock::from_limits(limits);
    unsafe {
        cmd.pre_exec(move || {
            libc::setpgid(0, 0);
            if let Some(bytes) = mem_bytes {
                let lim = libc::rlimit {
                    rlim_cur: bytes as libc::rlim_t,
                    rlim_max: bytes as libc::rlim_t,
                };
                let _ = libc::setrlimit(libc::RLIMIT_AS, &lim);
            }
            #[cfg(target_os = "linux")]
            if let Some(ref ll) = prepared_landlock {
                let _ = ll.apply_in_child();
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub fn configure_unix_process_group(_cmd: &mut tokio::process::Command, _limits: &SandboxLimits) {}

/// Beendet die gesamte Unix-Process-Group eines Kindprozesses (`true` wenn `libc::kill == 0`).
#[cfg(unix)]
pub fn kill_process_group(pid: u32) -> bool {
    if pid > 0 {
        unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) == 0 }
    } else {
        false
    }
}

#[cfg(not(unix))]
pub fn kill_process_group(_pid: u32) -> bool {
    false
}

/// Aktiviert (sofern vom Linux-Kernel unterstützt) eine restriktive Landlock-LSM-Sandbox
/// für den aktuellen Prozess/Thread: `ro_dirs` (lesend+ausführbar) und `rw_dirs` (lesend+schreibend).
/// Liefert `Ok(true)` wenn aktiv, `Ok(false)` wenn der Kernel/Container Landlock nicht unterstützt.
#[cfg(target_os = "linux")]
pub fn apply_linux_landlock(rw_dirs: &[&Path], ro_dirs: &[&Path]) -> Result<bool, String> {
    let prepared = linux_landlock::PreparedLandlock::from_slices(rw_dirs, ro_dirs);
    Ok(prepared.apply_in_child())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_linux_landlock(_rw_dirs: &[&Path], _ro_dirs: &[&Path]) -> Result<bool, String> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_backend_parses_config_and_wraps_commands() {
        let mut cfg = HashMap::new();
        assert_eq!(SandboxBackend::from_configs(&cfg), SandboxBackend::Os);
        assert!(wrap_command_for_backend(&SandboxBackend::Os, "ls", None).is_none());

        cfg.insert("permissions.sandbox_backend".into(), "bwrap".into());
        let bwrap = SandboxBackend::from_configs(&cfg);
        let (bin, args) = wrap_command_for_backend(&bwrap, "echo hi", Some("/tmp/proj")).unwrap();
        assert_eq!(bin, "bwrap");
        assert!(args.contains(&"--unshare-all".to_string()));
        assert!(args.contains(&"--die-with-parent".to_string()));
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/home"]));
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/root"]));

        cfg.insert("permissions.sandbox_backend".into(), "docker".into());
        cfg.insert("permissions.sandbox_image".into(), "ubuntu:24.04".into());
        let docker = SandboxBackend::from_configs(&cfg);
        let (bin, args) = wrap_command_for_backend(&docker, "id", None).unwrap();
        assert_eq!(bin, "docker");
        assert!(args.contains(&"--network=none".to_string()));
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(args.contains(&"--user=65534:65534".to_string()));
        assert!(args.contains(&"ubuntu:24.04".to_string()));
        let vol_idx = args.iter().position(|a| a == "-v").unwrap();
        let vol_spec = &args[vol_idx + 1];
        assert!(
            !vol_spec.starts_with(".:"),
            "Docker bind mount must resolve to an absolute path, never '.': {vol_spec}"
        );
        assert!(vol_spec.ends_with(":/workspace"), "{vol_spec}");
    }

    #[test]
    fn os_child_job_guard_constructs_and_drops_cleanly() {
        let guard = ChildJobGuard::new(&SandboxLimits {
            max_memory_mb: Some(512),
            max_processes: Some(16),
            ..Default::default()
        });
        assert!(guard.is_some());
        drop(guard);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_landlock_project_sandbox_blocks_home_and_allows_project() {
        let proj = std::env::temp_dir().join(format!(
            "hermes-landlock-proj-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&proj).unwrap();
        let proj_str = proj.to_string_lossy().to_string();

        // Create an outside secret file in $HOME (or /root), which is explicitly excluded from Landlock ro/rw dirs.
        let home_dir = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/root"));
        let secret_file = home_dir.join(format!(
            ".hermes_landlock_probe_{}.secret",
            std::process::id()
        ));
        let secret_val = "TOP_SECRET_LANDLOCK_CANARY_98765";
        let wrote_secret = std::fs::write(&secret_file, secret_val).is_ok();

        let limits = SandboxLimits::default().with_project_sandbox("project", proj.clone());
        // 1. Inside project_dir: reading & writing MUST work under Landlock (verifies EXECUTE on /bin/bash + RW on project_dir)
        let ok_res = crate::ToolExecutor::execute_sandboxed_command(
            "echo ok_inside > probe.txt && cat probe.txt",
            Some(&proj_str),
            &SandboxBackend::Os,
            &limits,
            15,
        )
        .await
        .unwrap();
        assert_eq!(ok_res.exit_code, 0, "project command failed: {}", ok_res.output);
        assert!(ok_res.output.contains("ok_inside"), "{}", ok_res.output);

        // 2. Outside project_dir ($HOME secret): when kernel Landlock ABI >= 1, reading MUST be denied by kernel
        if wrote_secret {
            let probe_cmd = format!("cat '{}'", secret_file.display());
            let blocked_res = crate::ToolExecutor::execute_sandboxed_command(
                &probe_cmd,
                Some(&proj_str),
                &SandboxBackend::Os,
                &limits,
                15,
            )
            .await
            .unwrap();
            let _ = std::fs::remove_file(&secret_file);
            if linux_landlock_abi_version().is_some() {
                assert_ne!(
                    blocked_res.exit_code, 0,
                    "Landlock ABI {:?} must block reading outside project_dir ({}): {}",
                    linux_landlock_abi_version(),
                    secret_file.display(),
                    blocked_res.output
                );
                assert!(
                    !blocked_res.output.contains(secret_val),
                    "Secret leaked past Landlock: {}",
                    blocked_res.output
                );
            }
        }
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[test]
    fn sanitize_container_image_blocks_flags_and_shell_metachars() {
        assert_eq!(sanitize_container_image("ubuntu:24.04"), "ubuntu:24.04");
        assert_eq!(
            sanitize_container_image("ghcr.io/org/app@sha256:abcdef01"),
            "ghcr.io/org/app@sha256:abcdef01"
        );
        for bad in [
            "",
            "   ",
            "--privileged",
            "-v=/:/host",
            "alpine;id",
            "alpine$(whoami)",
            "ubuntu:latest\n--net=host",
        ] {
            assert_eq!(
                sanitize_container_image(bad),
                "alpine:3.20",
                "bad container image '{bad}' must fall back cleanly"
            );
        }

        let mut cfgs = HashMap::new();
        cfgs.insert("permissions.sandbox_backend".into(), "docker".into());
        cfgs.insert("permissions.sandbox_image".into(), "--privileged".into());
        assert_eq!(
            SandboxBackend::from_configs(&cfgs),
            SandboxBackend::Docker("alpine:3.20".into())
        );
        assert!(validate_container_image("ubuntu:24.04").is_ok());
        assert!(validate_container_image("--privileged").is_err());
        assert!(validate_container_image("").is_err());
        assert!(validate_container_image("repo/../evil:latest").is_err());
        #[cfg(not(unix))]
        assert!(!kill_process_group(999_999));
    }
}
