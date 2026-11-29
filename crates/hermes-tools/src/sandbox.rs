//! OS-Kernel Sandboxing & Container-Isolation für Kindprozesse.
//!
//! - **Windows:** Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, optionale Memory-/Prozess-Limits),
//!   sodass Kindprozesse inkl. sämtlicher Enkelprozesse bei Timeout, Abort oder Drop atomar enden.
//! - **Unix / Linux:** Eigene Process-Groups (`setpgid(0, 0)` + `killpg(-pid, SIGKILL)`),
//!   optionales `RLIMIT_AS` sowie direkte **Linux Landlock LSM**-Syscalls (ABI >= 1).
//! - **Backend-Wrapper:** Optionale Isolation via `bubblewrap` (`bwrap`), `docker` oder `podman`
//!   über `permissions.sandbox_backend`.

use std::collections::HashMap;
use std::path::Path;

/// Optionale Ressourcen-Limits für OS-Kindprozesse.
#[derive(Debug, Clone, Default)]
pub struct SandboxLimits {
    pub max_memory_mb: Option<u64>,
    pub max_processes: Option<u32>,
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
        Self {
            max_memory_mb,
            max_processes,
        }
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

impl SandboxBackend {
    pub fn from_configs(configs: &HashMap<String, String>) -> Self {
        let raw = configs
            .get("permissions.sandbox_backend")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let image = configs
            .get("permissions.sandbox_image")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "alpine:3.20".to_string());
        match raw.as_str() {
            "bwrap" | "bubblewrap" => Self::Bwrap,
            "docker" => Self::Docker(image),
            "podman" => Self::Podman(image),
            _ => Self::Os,
        }
    }
}

/// Baut eine gehärtete Wrapper-Kommandozeile für `bwrap`, `docker` oder `podman`.
pub fn wrap_command_for_backend(
    backend: &SandboxBackend,
    cmd: &str,
    project_dir: Option<&str>,
) -> Option<(String, Vec<String>)> {
    let dir = project_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    match backend {
        SandboxBackend::Os => None,
        SandboxBackend::Bwrap => {
            let mut args = vec![
                "--unshare-pid".to_string(),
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
                "--bind".to_string(),
                dir.to_string(),
                dir.to_string(),
                "--chdir".to_string(),
                dir.to_string(),
                "bash".to_string(),
                "-c".to_string(),
                cmd.to_string(),
            ];
            let _ = &mut args;
            Some(("bwrap".to_string(), args))
        }
        SandboxBackend::Docker(image) | SandboxBackend::Podman(image) => {
            let bin = if matches!(backend, SandboxBackend::Docker(_)) {
                "docker"
            } else {
                "podman"
            };
            let args = vec![
                "run".to_string(),
                "--rm".to_string(),
                "--network=none".to_string(),
                "--read-only".to_string(),
                "--tmpfs".to_string(),
                "/tmp:rw,noexec,nosuid".to_string(),
                "--pids-limit=64".to_string(),
                "--memory=1g".to_string(),
                "-v".to_string(),
                format!("{dir}:/workspace"),
                "-w".to_string(),
                "/workspace".to_string(),
                image.clone(),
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
            kill_process_group(pid);
        }
    }
}

/// Konfiguriert Unix-Kindprozesse in einer eigenen Process-Group (`setpgid(0, 0)`).
#[cfg(unix)]
pub fn configure_unix_process_group(cmd: &mut tokio::process::Command, limits: &SandboxLimits) {
    let mem_bytes = limits
        .max_memory_mb
        .filter(|&m| m > 0)
        .map(|m| m.saturating_mul(1024 * 1024));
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
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub fn configure_unix_process_group(_cmd: &mut tokio::process::Command, _limits: &SandboxLimits) {}

/// Beendet die gesamte Unix-Process-Group eines Kindprozesses.
#[cfg(unix)]
pub fn kill_process_group(pid: u32) {
    if pid > 0 {
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
pub fn kill_process_group(_pid: u32) {}

/// Aktiviert (sofern vom Linux-Kernel unterstützt) eine restriktive Landlock-LSM-Sandbox
/// für den aktuellen Prozess/Thread: nur `ro_dirs` (lesend) und `rw_dirs` (lesend+schreibend).
/// Liefert `Ok(true)` wenn aktiv, `Ok(false)` wenn der Kernel/Container Landlock nicht unterstützt.
#[cfg(target_os = "linux")]
pub fn apply_linux_landlock(rw_dirs: &[&Path], ro_dirs: &[&Path]) -> Result<bool, String> {
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const ACCESS_FS_RO: u64 = (1 << 2) | (1 << 3); // READ_FILE | READ_DIR
    const ACCESS_FS_RW: u64 =
        ACCESS_FS_RO | (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12);

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_FS_RW,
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
        return Ok(false);
    }

    let add_paths = |paths: &[&Path], access: u64| {
        for p in paths {
            let Ok(cstr) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
                continue;
            };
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

    add_paths(ro_dirs, ACCESS_FS_RO);
    add_paths(rw_dirs, ACCESS_FS_RW);

    let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if no_new_privs != 0 {
        unsafe { libc::close(ruleset_fd) };
        return Ok(false);
    }
    let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    unsafe { libc::close(ruleset_fd) };
    Ok(restricted == 0)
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
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.contains(&"--die-with-parent".to_string()));

        cfg.insert("permissions.sandbox_backend".into(), "docker".into());
        cfg.insert("permissions.sandbox_image".into(), "ubuntu:24.04".into());
        let docker = SandboxBackend::from_configs(&cfg);
        let (bin, args) = wrap_command_for_backend(&docker, "id", Some("/tmp/proj")).unwrap();
        assert_eq!(bin, "docker");
        assert!(args.contains(&"--network=none".to_string()));
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"ubuntu:24.04".to_string()));
    }

    #[test]
    fn os_child_job_guard_constructs_and_drops_cleanly() {
        let guard = ChildJobGuard::new(&SandboxLimits {
            max_memory_mb: Some(512),
            max_processes: Some(16),
        });
        assert!(guard.is_some());
        drop(guard);
    }
}
