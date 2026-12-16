//! Windows OS-Kernel Sandboxing, Restricted Token, WSL2-Bubblewrap, OS Credential-Store
//! Guardrails, Remote-Backend Secret-Leak Guard, and Isolated Sandbox Env Matrix (96 tests).

use hermes_tools::guardrails::{
    GuardrailConfig, is_credential_store_command, is_destructive_command,
};
use hermes_tools::remote_env::{
    RemoteExecConfig, exec_daytona, exec_modal, exec_remote, exec_vercel,
    validate_remote_command_payload,
};
use hermes_tools::sandbox::{
    ChildJobGuard, SandboxBackend, SandboxLimits, configure_windows_sandbox_env,
    windows_path_to_wsl, wrap_command_for_backend,
};
use hermes_tools::ToolExecutor;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hermes_winsec_{}_{}_{}",
            prefix,
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cfg_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

// ============================================================================
// Section A: Windows ChildJobGuard UI Restrictions, Limits & Process Tree Kill (12 tests)
// ============================================================================

#[test]
fn job_guard_default_constructs_and_applies_ui_restrictions_on_windows() {
    let guard = ChildJobGuard::new(&SandboxLimits::default()).expect("ChildJobGuard must construct");
    #[cfg(windows)]
    assert!(
        guard.ui_restrictions_applied(),
        "Windows ChildJobGuard must apply JOBOBJECT_BASIC_UI_RESTRICTIONS"
    );
    #[cfg(not(windows))]
    assert!(!guard.ui_restrictions_applied());
}

#[test]
fn job_guard_project_mode_defaults_active_process_limit_to_64() {
    let limits = SandboxLimits {
        sandbox_mode: Some("project".to_string()),
        max_processes: None,
        ..Default::default()
    };
    let guard = ChildJobGuard::new(&limits).expect("ChildJobGuard must construct");
    #[cfg(windows)]
    {
        assert!(guard.ui_restrictions_applied());
        assert_eq!(guard.active_process_limit(), Some(64));
    }
    #[cfg(not(windows))]
    assert_eq!(guard.active_process_limit(), None);
}

#[test]
fn job_guard_project_mode_respects_explicit_max_processes() {
    let limits = SandboxLimits {
        sandbox_mode: Some("project".to_string()),
        max_processes: Some(12),
        ..Default::default()
    };
    let guard = ChildJobGuard::new(&limits).expect("ChildJobGuard must construct");
    #[cfg(windows)]
    {
        assert!(guard.ui_restrictions_applied());
        assert_eq!(guard.active_process_limit(), Some(12));
    }
    #[cfg(not(windows))]
    assert_eq!(guard.active_process_limit(), None);
}

#[test]
fn job_guard_unrestricted_mode_has_no_implicit_process_limit() {
    let limits = SandboxLimits {
        sandbox_mode: Some("unrestricted".to_string()),
        max_processes: None,
        ..Default::default()
    };
    let guard = ChildJobGuard::new(&limits).expect("ChildJobGuard must construct");
    assert_eq!(guard.active_process_limit(), None);
}

#[test]
fn job_guard_home_mode_has_no_implicit_process_limit() {
    let limits = SandboxLimits {
        sandbox_mode: Some("home".to_string()),
        max_processes: None,
        ..Default::default()
    };
    let guard = ChildJobGuard::new(&limits).expect("ChildJobGuard must construct");
    assert_eq!(guard.active_process_limit(), None);
}

#[test]
fn job_guard_with_memory_and_process_limits_applies_ui_restrictions() {
    let limits = SandboxLimits {
        max_memory_mb: Some(1024),
        max_processes: Some(32),
        sandbox_mode: Some("project".to_string()),
        project_dir: None,
        ..Default::default()
    };
    let guard = ChildJobGuard::new(&limits).expect("ChildJobGuard must construct with limits");
    #[cfg(windows)]
    {
        assert!(guard.ui_restrictions_applied());
        assert_eq!(guard.active_process_limit(), Some(32));
    }
    #[cfg(not(windows))]
    assert!(!guard.ui_restrictions_applied());
}

#[test]
fn job_guard_assign_invalid_pid_returns_false_on_windows() {
    #[allow(unused_mut)]
    let mut guard = ChildJobGuard::new(&SandboxLimits::default()).expect("construct guard");
    #[cfg(windows)]
    assert!(
        !guard.assign_pid(u32::MAX),
        "assigning non-existent PID must fail cleanly"
    );
    #[cfg(not(windows))]
    assert!(guard.assign_pid(u32::MAX));
}

#[test]
fn job_guard_from_configs_parses_memory_processes_and_project_mode() {
    let cfgs = cfg_map(&[
        ("permissions.sandbox_max_memory_mb", "512"),
        ("permissions.sandbox_max_processes", "24"),
        ("permissions.sandbox_mode", "project"),
        ("terminal.cwd", r"C:\workspace\demo"),
    ]);
    let limits = SandboxLimits::from_configs(&cfgs);
    assert_eq!(limits.max_memory_mb, Some(512));
    assert_eq!(limits.max_processes, Some(24));
    assert_eq!(limits.sandbox_mode.as_deref(), Some("project"));
    assert_eq!(limits.project_dir, Some(PathBuf::from(r"C:\workspace\demo")));
}

#[test]
fn job_guard_zero_limits_ignored_safely() {
    let cfgs = cfg_map(&[
        ("permissions.sandbox_max_memory_mb", "0"),
        ("permissions.sandbox_max_processes", "0"),
        ("permissions.sandbox_mode", "unrestricted"),
    ]);
    let limits = SandboxLimits::from_configs(&cfgs);
    assert_eq!(limits.max_memory_mb, None);
    assert_eq!(limits.max_processes, None);
    let guard = ChildJobGuard::new(&limits).expect("construct guard with zero limits");
    assert_eq!(guard.active_process_limit(), None);
}

#[tokio::test]
async fn job_guard_kills_child_process_on_drop() {
    let limits = SandboxLimits {
        sandbox_mode: Some("project".to_string()),
        ..Default::default()
    };
    #[allow(unused_mut)]
    let mut guard = ChildJobGuard::new(&limits).expect("construct guard");
    let mut cmd = if cfg!(windows) {
        let mut c = tokio::process::Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30"]);
        c
    } else {
        let mut c = tokio::process::Command::new("sleep");
        c.arg("30");
        c
    };
    let mut child = cmd.spawn().expect("spawn sleeper child");
    let pid = child.id().expect("child must have PID");
    assert!(guard.assign_pid(pid), "assign_pid must succeed");

    // Dropping the Job Object guard must terminate the assigned child immediately.
    drop(guard);

    let wait_res = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await;
    assert!(
        wait_res.is_ok(),
        "child process should be terminated promptly when ChildJobGuard is dropped"
    );
}

#[tokio::test]
async fn job_guard_kills_grandchild_process_tree_on_drop() {
    let tmp = TempDir::new("grandchild");
    let pid_file = tmp.path().join("grandchild.pid");
    let limits = SandboxLimits {
        sandbox_mode: Some("project".to_string()),
        max_processes: Some(16),
        ..Default::default()
    };
    #[allow(unused_mut)]
    let mut guard = ChildJobGuard::new(&limits).expect("construct guard");

    #[cfg(windows)]
    {
        let script = format!(
            "$p = Start-Process -FilePath 'powershell' -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; Set-Content -Path '{}' -Value $p.Id; Start-Sleep -Seconds 60",
            pid_file.display()
        );
        let mut child = tokio::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .spawn()
            .expect("spawn parent powershell");
        let parent_pid = child.id().expect("parent PID");
        assert!(guard.assign_pid(parent_pid), "assign parent to job object");

        // Wait up to 8s for grandchild PID file to appear.
        let mut grandchild_pid: Option<u32> = None;
        for _ in 0..80 {
            if let Ok(text) = std::fs::read_to_string(&pid_file)
                && let Ok(parsed) = text.trim().parse::<u32>()
            {
                grandchild_pid = Some(parsed);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let gc_pid = grandchild_pid.expect("grandchild process must write its PID");
        assert!(gc_pid > 0);

        // Drop guard -> KILL_ON_JOB_CLOSE must terminate BOTH parent and grandchild atomically.
        drop(guard);
        let parent_exit =
            tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await;
        assert!(parent_exit.is_ok(), "parent must exit on job close");

        // Verify grandchild is no longer running.
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let check = ToolExecutor::execute_command(
            &format!("if (Get-Process -Id {gc_pid} -ErrorAction SilentlyContinue) {{ 'ALIVE' }} else {{ 'DEAD' }}"),
            None,
        )
        .await
        .expect("check grandchild status");
        assert!(
            check.output.contains("DEAD"),
            "grandchild PID {gc_pid} survived ChildJobGuard drop: {}",
            check.output
        );
    }
    #[cfg(not(windows))]
    {
        assert!(guard.assign_pid(1));
        assert!(!pid_file.exists());
    }
}

#[test]
fn job_guard_multiple_concurrent_guards_succeed_with_ui_restrictions() {
    let g1 = ChildJobGuard::new(&SandboxLimits::default()).expect("guard 1");
    let g2 = ChildJobGuard::new(&SandboxLimits::default()).expect("guard 2");
    #[cfg(windows)]
    {
        assert!(g1.ui_restrictions_applied());
        assert!(g2.ui_restrictions_applied());
    }
    #[cfg(not(windows))]
    {
        assert!(!g1.ui_restrictions_applied());
        assert!(!g2.ui_restrictions_applied());
    }
}

// ============================================================================
// Section B: Windows Restricted Process Token (8 tests)
// ============================================================================

#[test]
fn restricted_token_probe_standard_disables_max_privilege_and_admin_sid() {
    #[cfg(windows)]
    {
        let report = hermes_tools::sandbox::win_restricted_token::probe_restricted_token_capabilities(false)
            .expect("probe_restricted_token_capabilities(false) must succeed");
        assert!(report.created);
        assert!(report.disable_max_privilege);
        assert!(report.admin_sid_disabled);
        assert!(!report.low_integrity_applied);
        assert!(
            report.privilege_count_after <= report.privilege_count_before,
            "restricted token must not gain privileges: before={}, after={}",
            report.privilege_count_before,
            report.privilege_count_after
        );
    }
    #[cfg(not(windows))]
    assert!(cfg!(not(windows)));
}

#[test]
fn restricted_token_probe_low_integrity_applies_low_mandatory_label() {
    #[cfg(windows)]
    {
        let report = hermes_tools::sandbox::win_restricted_token::probe_restricted_token_capabilities(true)
            .expect("probe_restricted_token_capabilities(true) must succeed");
        assert!(report.created);
        assert!(report.disable_max_privilege);
        assert!(report.admin_sid_disabled);
        assert!(report.low_integrity_applied);
        assert!(report.privilege_count_after <= report.privilege_count_before);
    }
    #[cfg(not(windows))]
    assert!(cfg!(not(windows)));
}

#[test]
fn restricted_token_create_and_owned_handle_lifecycle_standard() {
    #[cfg(windows)]
    {
        use hermes_tools::sandbox::win_restricted_token::{OwnedTokenHandle, create_restricted_token};
        let (raw, report) = create_restricted_token(false).expect("create_restricted_token(false)");
        assert!(raw != 0 && raw != -1);
        assert!(report.created && report.disable_max_privilege && report.admin_sid_disabled);
        assert!(!report.low_integrity_applied);
        let owned = OwnedTokenHandle::from_raw(raw).expect("valid handle");
        assert_eq!(owned.raw(), raw);
        drop(owned);
    }
    #[cfg(not(windows))]
    assert!(cfg!(not(windows)));
}

#[test]
fn restricted_token_create_and_owned_handle_lifecycle_low_integrity() {
    #[cfg(windows)]
    {
        use hermes_tools::sandbox::win_restricted_token::{OwnedTokenHandle, create_restricted_token};
        let (raw, report) = create_restricted_token(true).expect("create_restricted_token(true)");
        assert!(raw != 0 && raw != -1);
        assert!(report.created && report.low_integrity_applied);
        assert!(report.privilege_count_after <= report.privilege_count_before);
        let owned = OwnedTokenHandle::from_raw(raw).expect("valid handle");
        assert_eq!(owned.raw(), raw);
        drop(owned);
    }
    #[cfg(not(windows))]
    assert!(cfg!(not(windows)));
}

#[test]
fn restricted_token_close_token_handle_zero_and_invalid_are_noops() {
    #[cfg(windows)]
    {
        use hermes_tools::sandbox::win_restricted_token::{OwnedTokenHandle, close_token_handle};
        close_token_handle(0);
        close_token_handle(-1);
        assert!(OwnedTokenHandle::from_raw(0).is_none());
        assert!(OwnedTokenHandle::from_raw(-1).is_none());
    }
    #[cfg(not(windows))]
    assert_eq!(std::mem::size_of::<SandboxLimits>(), std::mem::size_of::<SandboxLimits>());
}

#[test]
fn restricted_token_owned_handle_rejects_zero_and_minus_one() {
    #[cfg(windows)]
    {
        use hermes_tools::sandbox::win_restricted_token::OwnedTokenHandle;
        assert!(OwnedTokenHandle::from_raw(0).is_none());
        assert!(OwnedTokenHandle::from_raw(-1).is_none());
    }
    #[cfg(not(windows))]
    assert!(cfg!(not(windows)));
}

#[test]
fn restricted_token_owned_handle_into_raw_transfers_ownership_cleanly() {
    #[cfg(windows)]
    {
        use hermes_tools::sandbox::win_restricted_token::{
            OwnedTokenHandle, close_token_handle, create_restricted_token,
        };
        let (raw, report) = create_restricted_token(false).expect("create token");
        assert!(report.created);
        let owned = OwnedTokenHandle::from_raw(raw).expect("wrap handle");
        let extracted = owned.into_raw();
        assert_eq!(extracted, raw);
        close_token_handle(extracted);
    }
    #[cfg(not(windows))]
    assert!(cfg!(not(windows)));
}

#[test]
fn restricted_token_repeated_probes_do_not_leak_or_fail() {
    #[cfg(windows)]
    {
        use hermes_tools::sandbox::win_restricted_token::probe_restricted_token_capabilities;
        for i in 0..8 {
            let low = i % 2 == 1;
            let r = probe_restricted_token_capabilities(low).expect("probe must succeed");
            assert!(r.created);
            assert_eq!(r.low_integrity_applied, low);
            assert!(r.privilege_count_after <= r.privilege_count_before);
        }
    }
    #[cfg(not(windows))]
    assert!(cfg!(not(windows)));
}

// ============================================================================
// Section C: SandboxBackend::WslBwrap Path Conversion & Argument Hardening (14 tests)
// ============================================================================

#[test]
fn wsl_bwrap_from_configs_hyphen_variant() {
    let cfgs = cfg_map(&[("permissions.sandbox_backend", "wsl-bwrap")]);
    assert_eq!(SandboxBackend::from_configs(&cfgs), SandboxBackend::WslBwrap);
}

#[test]
fn wsl_bwrap_from_configs_underscore_variant() {
    let cfgs = cfg_map(&[("permissions.sandbox_backend", "wsl_bwrap")]);
    assert_eq!(SandboxBackend::from_configs(&cfgs), SandboxBackend::WslBwrap);
}

#[test]
fn wsl_bwrap_from_configs_case_insensitive() {
    let cfgs = cfg_map(&[("permissions.sandbox_backend", "  WSL-BWRAP  ")]);
    assert_eq!(SandboxBackend::from_configs(&cfgs), SandboxBackend::WslBwrap);
}

#[test]
fn windows_path_to_wsl_converts_c_drive_backslash() {
    assert_eq!(
        windows_path_to_wsl(r"C:\foo\bar").as_deref(),
        Some("/mnt/c/foo/bar")
    );
}

#[test]
fn windows_path_to_wsl_converts_uppercase_d_drive_nested() {
    assert_eq!(
        windows_path_to_wsl(r"D:\Workspace\Hermes_rust\crates").as_deref(),
        Some("/mnt/d/Workspace/Hermes_rust/crates")
    );
}

#[test]
fn windows_path_to_wsl_converts_forward_slashes() {
    assert_eq!(
        windows_path_to_wsl("E:/projects/demo/").as_deref(),
        Some("/mnt/e/projects/demo")
    );
}

#[test]
fn windows_path_to_wsl_converts_drive_root() {
    assert_eq!(windows_path_to_wsl(r"C:\").as_deref(), Some("/mnt/c"));
    assert_eq!(windows_path_to_wsl("C:").as_deref(), Some("/mnt/c"));
}

#[test]
fn windows_path_to_wsl_strips_verbatim_prefix() {
    assert_eq!(
        windows_path_to_wsl(r"\\?\C:\AI\Hermes_rust").as_deref(),
        Some("/mnt/c/AI/Hermes_rust")
    );
}

#[test]
fn windows_path_to_wsl_preserves_posix_path() {
    assert_eq!(
        windows_path_to_wsl("/mnt/c/Users/dev/app").as_deref(),
        Some("/mnt/c/Users/dev/app")
    );
}

#[test]
fn windows_path_to_wsl_rejects_unc_and_verbatim_unc() {
    assert!(windows_path_to_wsl(r"\\server\share\dir").is_none());
    assert!(windows_path_to_wsl(r"\\?\UNC\server\share\dir").is_none());
}

#[test]
fn windows_path_to_wsl_rejects_empty_drive_relative_and_control_chars() {
    assert!(windows_path_to_wsl("").is_none());
    assert!(windows_path_to_wsl("   ").is_none());
    assert!(windows_path_to_wsl("C:relative\\path").is_none());
    assert!(windows_path_to_wsl("C:\\foo\nbar").is_none());
    assert!(windows_path_to_wsl("C:\\foo\0bar").is_none());
}

#[test]
fn wrap_wsl_bwrap_invokes_wsl_exe_with_hardened_bwrap_flags() {
    let (bin, args) = wrap_command_for_backend(
        &SandboxBackend::WslBwrap,
        "cargo check",
        Some(r"C:\foo\bar"),
    )
    .expect("wsl-bwrap must wrap valid Windows path");
    assert_eq!(bin, "wsl.exe");
    assert_eq!(args[0], "--exec");
    assert_eq!(args[1], "bwrap");
    assert!(args.contains(&"--unshare-all".to_string()));
    assert!(args.contains(&"--die-with-parent".to_string()));
    assert!(args.contains(&"--new-session".to_string()));
    // RH43-01: Must NEVER bind host root `/`; only minimal read-only runtime mounts are permitted.
    assert!(!args.windows(3).any(|w| (w[0] == "--ro-bind" || w[0] == "--ro-bind-try") && w[1] == "/"));
    assert!(args.windows(3).any(|w| w == ["--ro-bind-try", "/usr", "/usr"]));
    assert!(args.windows(2).any(|w| w == ["--dev", "/dev"]));
    assert!(args.windows(2).any(|w| w == ["--proc", "/proc"]));
    assert!(args.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
    assert!(args.windows(2).any(|w| w == ["--tmpfs", "/root"]));
    assert!(args.windows(2).any(|w| w == ["--tmpfs", "/home"]));
    assert_eq!(&args[args.len() - 3..], ["bash", "-c", "cargo check"]);
}

#[test]
fn wrap_wsl_bwrap_binds_and_chdirs_converted_wsl_project_dir() {
    let (_, args) = wrap_command_for_backend(
        &SandboxBackend::WslBwrap,
        "pwd",
        Some(r"D:\MyProj\App"),
    )
    .expect("wrap must succeed");
    assert!(
        args.windows(3)
            .any(|w| w == ["--bind", "/mnt/d/MyProj/App", "/mnt/d/MyProj/App"]),
        "expected converted --bind in args: {:?}",
        args
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--chdir", "/mnt/d/MyProj/App"]),
        "expected converted --chdir in args: {:?}",
        args
    );
}

#[test]
fn wrap_wsl_bwrap_rejects_invalid_project_dir_fail_closed() {
    assert!(
        wrap_command_for_backend(&SandboxBackend::WslBwrap, "ls", Some("C:\\bad\npath")).is_none()
    );
    assert!(
        wrap_command_for_backend(&SandboxBackend::WslBwrap, "ls", Some(r"\\server\share")).is_none()
    );
}

// ============================================================================
// Section D: is_credential_store_command & Guardrail Integration (38 tests)
// ============================================================================

#[test]
fn cred_blocks_secret_tool_lookup() {
    assert!(is_credential_store_command("secret-tool lookup service hermes").is_some());
}

#[test]
fn cred_blocks_secret_tool_search() {
    assert!(is_credential_store_command("secret-tool search --all service api").is_some());
}

#[test]
fn cred_blocks_secret_tool_clear() {
    assert!(is_credential_store_command("secret-tool clear service github").is_some());
}

#[test]
fn cred_blocks_secret_tool_store() {
    assert!(is_credential_store_command("secret-tool store --label=k service s").is_some());
}

#[test]
fn cred_blocks_usr_bin_secret_tool() {
    assert!(is_credential_store_command("/usr/bin/secret-tool lookup key token").is_some());
}

#[test]
fn cred_blocks_secret_tool_in_pipeline() {
    assert!(is_credential_store_command("echo hi && secret-tool lookup a b | cat").is_some());
}

#[test]
fn cred_blocks_macos_security_find_generic_password() {
    assert!(
        is_credential_store_command("security find-generic-password -s hermes -w").is_some()
    );
}

#[test]
fn cred_blocks_macos_security_find_internet_password() {
    assert!(
        is_credential_store_command("security find-internet-password -s github.com -w").is_some()
    );
}

#[test]
fn cred_blocks_macos_security_dump_keychain() {
    assert!(is_credential_store_command("security dump-keychain -d login.keychain").is_some());
}

#[test]
fn cred_blocks_macos_security_export() {
    assert!(
        is_credential_store_command("security export -t identities -f pkcs12 -o out.p12").is_some()
    );
}

#[test]
fn cred_blocks_macos_usr_bin_security_find_generic() {
    assert!(
        is_credential_store_command("/usr/bin/security find-generic-password -a alice -w").is_some()
    );
}

#[test]
fn cred_blocks_windows_cmdkey_slash_list() {
    assert!(is_credential_store_command("cmdkey /list").is_some());
}

#[test]
fn cred_blocks_windows_cmdkey_dash_list() {
    assert!(is_credential_store_command("cmdkey -list").is_some());
}

#[test]
fn cred_blocks_windows_cmdkey_exe_slash_list() {
    assert!(is_credential_store_command(r"C:\Windows\System32\cmdkey.exe /list").is_some());
}

#[test]
fn cred_blocks_windows_vaultcmd_listcreds() {
    assert!(is_credential_store_command("vaultcmd /listcreds:\"Windows Credentials\"").is_some());
}

#[test]
fn cred_blocks_windows_vaultcmd_exe() {
    assert!(is_credential_store_command("vaultcmd.exe /list").is_some());
}

#[test]
fn cred_blocks_windows_dpapi_protected_data_unprotect() {
    assert!(
        is_credential_store_command(
            "[System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, 'CurrentUser')"
        )
        .is_some()
    );
}

#[test]
fn cred_blocks_windows_dpapi_crypt_unprotect_data() {
    assert!(
        is_credential_store_command(
            r#"python -c "import ctypes; ctypes.windll.crypt32.CryptUnprotectData()""#
        )
        .is_some()
    );
}

#[test]
fn cred_blocks_kde_kwallet_query() {
    assert!(is_credential_store_command("kwallet-query kdewallet -r hermes").is_some());
}

#[test]
fn cred_blocks_gpg_export_secret_key() {
    assert!(is_credential_store_command("gpg --export-secret-key alice@example.com").is_some());
}

#[test]
fn cred_blocks_gpg_export_secret_keys_armor() {
    assert!(
        is_credential_store_command("gpg --armor --export-secret-keys > priv.asc").is_some()
    );
}

#[test]
fn cred_blocks_gpg_export_secret_subkeys() {
    assert!(
        is_credential_store_command("gpg --export-secret-subkeys 0xDEADBEEF").is_some()
    );
}

#[test]
fn cred_blocks_gpg2_export_secret_keys() {
    assert!(is_credential_store_command("/usr/bin/gpg2 --export-secret-keys").is_some());
}

#[test]
fn cred_blocks_unix_pass_show() {
    assert!(is_credential_store_command("pass show work/api-token").is_some());
}

#[test]
fn cred_blocks_proc_pid_environ() {
    assert!(is_credential_store_command("cat /proc/1/environ | tr '\\0' '\\n'").is_some());
}

#[test]
fn cred_blocks_proc_self_environ() {
    assert!(is_credential_store_command("strings /proc/self/environ").is_some());
}

#[test]
fn cred_blocks_proc_glob_environ() {
    assert!(is_credential_store_command("grep -a API_KEY /proc/*/environ").is_some());
}

#[test]
fn cred_command_classified_as_destructive() {
    assert!(is_destructive_command("secret-tool lookup service openai"));
    assert!(is_destructive_command("cmdkey /list"));
    assert!(is_destructive_command("security dump-keychain"));
    assert!(is_destructive_command("cat /proc/42/environ"));
}

#[test]
fn cred_command_hard_blocked_even_when_prevent_destructive_false() {
    let g = GuardrailConfig::from_configs(&cfg_map(&[("permissions.prevent_destructive", "false")]));
    assert!(
        g.destructive_block_reason("secret-tool lookup service hermes")
            .is_some(),
        "credential-store dumpers must remain hard-blocked"
    );
    assert!(g.destructive_block_reason("vaultcmd /list").is_some());
    assert!(g.destructive_block_reason("rm -rf /").is_none());
}

#[test]
fn command_blocked_reason_combines_cred_destructive_and_paths() {
    let g = GuardrailConfig::default();
    assert!(g.command_blocked_reason("secret-tool search a b").is_some());
    assert!(g.command_blocked_reason("rm -rf /tmp/x").is_some());
    assert!(g.command_blocked_reason("cat ~/.ssh/id_rsa").is_some());
    assert!(g.command_blocked_reason("cargo check -p hermes-tools").is_none());
}

#[test]
fn cred_command_case_insensitive_detection() {
    assert!(is_credential_store_command("SECRET-TOOL LOOKUP a b").is_some());
    assert!(is_credential_store_command("CMDKEY /LIST").is_some());
    assert!(is_credential_store_command("VAULTCMD /list").is_some());
    assert!(is_credential_store_command("Security Dump-Keychain").is_some());
}

#[test]
fn cred_allows_benign_cargo_test() {
    assert!(is_credential_store_command("cargo test -p hermes-tools --lib").is_none());
}

#[test]
fn cred_allows_benign_git_status_and_diff() {
    assert!(is_credential_store_command("git status --short && git diff --stat").is_none());
}

#[test]
fn cred_allows_benign_gpg_list_keys_and_public_export() {
    assert!(is_credential_store_command("gpg --list-keys").is_none());
    assert!(is_credential_store_command("gpg --armor --export alice@example.com").is_none());
}

#[test]
fn cred_allows_benign_proc_cpuinfo_and_meminfo() {
    assert!(is_credential_store_command("cat /proc/cpuinfo").is_none());
    assert!(is_credential_store_command("cat /proc/meminfo").is_none());
}

#[test]
fn cred_allows_benign_echo_security_and_password_words() {
    assert!(is_credential_store_command("echo security audit passed").is_none());
    assert!(is_credential_store_command("echo bypass show result").is_none());
}

#[test]
fn cred_allows_benign_rg_secret_search() {
    assert!(is_credential_store_command("rg secret_manager crates/").is_none());
}

#[test]
fn cred_allows_benign_macos_security_verify_cert() {
    assert!(is_credential_store_command("security verify-cert -c cert.pem").is_none());
}

// ============================================================================
// Section E: validate_remote_command_payload Secret-Leak & Blocked-Path Guard (16 tests)
// ============================================================================

#[test]
fn remote_payload_blocks_openai_sk_key() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload(
        "curl -H 'Authorization: Bearer sk-1234567890abcdef12345678' https://api.openai.com/v1/models",
        &g,
    )
    .unwrap_err();
    assert!(err.contains("Secret-Leak"), "{err}");
}

#[test]
fn remote_payload_blocks_github_ghp_token() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload(
        "git clone https://ghp_1234567890abcdefghijklmnop@github.com/org/repo.git",
        &g,
    )
    .unwrap_err();
    assert!(err.contains("Secret-Leak"), "{err}");
}

#[test]
fn remote_payload_blocks_slack_xoxb_token() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload("export SLACK=xoxb-1234567890-abcdef1234", &g)
        .unwrap_err();
    assert!(err.contains("Secret-Leak"), "{err}");
}

#[test]
fn remote_payload_blocks_google_aiza_key() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload(
        "curl 'https://generativelanguage.googleapis.com/v1?key=AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz'",
        &g,
    )
    .unwrap_err();
    assert!(err.contains("Secret-Leak"), "{err}");
}

#[test]
fn remote_payload_blocks_aws_akia_key() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE aws s3 ls", &g)
        .unwrap_err();
    assert!(err.contains("Secret-Leak"), "{err}");
}

#[test]
fn remote_payload_blocks_pem_private_key_header() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload(
        "echo '-----BEGIN PRIVATE KEY-----\nMIIE...' > key.txt",
        &g,
    )
    .unwrap_err();
    assert!(err.contains("Secret-Leak"), "{err}");
}

#[test]
fn remote_payload_blocks_rsa_private_key_header() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload(
        "printf '%s' '-----BEGIN RSA PRIVATE KEY-----'",
        &g,
    )
    .unwrap_err();
    assert!(err.contains("Secret-Leak"), "{err}");
}

#[test]
fn remote_payload_blocks_secret_tool_dumper() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload("secret-tool lookup service hermes", &g).unwrap_err();
    assert!(err.contains("Credential-Store"), "{err}");
}

#[test]
fn remote_payload_blocks_cmdkey_and_dpapi_dumper() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("cmdkey /list", &g).is_err());
    assert!(
        validate_remote_command_payload("[ProtectedData]::Unprotect($d,$null,'CurrentUser')", &g)
            .is_err()
    );
}

#[test]
fn remote_payload_blocks_ssh_dir_access() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("cat ~/.ssh/id_rsa", &g).is_err());
    assert!(validate_remote_command_payload("ls -la /root/.ssh", &g).is_err());
}

#[test]
fn remote_payload_blocks_aws_dir_access() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("cat ~/.aws/credentials", &g).is_err());
}

#[test]
fn remote_payload_blocks_dotenv_file_access() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("cat .env", &g).is_err());
    assert!(validate_remote_command_payload("cat /srv/app/.env.production", &g).is_err());
}

#[test]
fn remote_payload_blocks_hermes_db_access() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("sqlite3 hermes.db '.dump'", &g).is_err());
    assert!(validate_remote_command_payload("strings ~/.hermes/hermes.db-wal", &g).is_err());
}

#[test]
fn remote_payload_blocks_embedded_python_ssh_read() {
    let g = GuardrailConfig::default();
    let err = validate_remote_command_payload(
        r#"python3 -c "print(open('/home/user/.ssh/id_ed25519').read())""#,
        &g,
    )
    .unwrap_err();
    assert!(err.contains("blockiert"), "{err}");
}

#[test]
fn remote_payload_allows_benign_commands_and_env_example() {
    let g = GuardrailConfig::default();
    assert!(validate_remote_command_payload("cargo test --workspace", &g).is_ok());
    assert!(validate_remote_command_payload("uname -a && ls -la", &g).is_ok());
    assert!(validate_remote_command_payload("cat .env.example", &g).is_ok());
}

#[tokio::test]
async fn remote_exec_rejects_secret_leak_before_network_call() {
    let secret_cmd = "echo sk-1234567890abcdef12345678";
    let modal_err = exec_modal(
        secret_cmd,
        &RemoteExecConfig {
            backend: "modal".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(modal_err.contains("Secret-Leak"), "{modal_err}");

    let daytona_err = exec_daytona(
        "secret-tool lookup service hermes",
        &RemoteExecConfig {
            backend: "daytona".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(daytona_err.contains("Credential-Store"), "{daytona_err}");

    let vercel_err = exec_vercel(
        "cat ~/.ssh/id_rsa",
        &RemoteExecConfig {
            backend: "vercel".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(vercel_err.contains("blockiert"), "{vercel_err}");

    let routed_err = exec_remote(
        "cat hermes.db",
        &RemoteExecConfig {
            backend: "modal".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(routed_err.contains("blockiert"), "{routed_err}");
}

// ============================================================================
// Section F: configure_windows_sandbox_env & End-to-End Execution (8 tests)
// ============================================================================

#[test]
fn windows_sandbox_env_creates_isolated_dirs_in_project_mode() {
    let tmp = TempDir::new("env_proj");
    let limits = SandboxLimits::default().with_project_sandbox("project", tmp.path().to_path_buf());
    let mut cmd = tokio::process::Command::new("powershell");
    let res = configure_windows_sandbox_env(&mut cmd, &limits);
    #[cfg(windows)]
    {
        let root = res.expect("must return .hermes-sandbox root on Windows project mode");
        assert!(
            !tmp.path().join(".hermes-sandbox").exists(),
            ".hermes-sandbox must NEVER pollute project_dir"
        );
        assert!(root.ends_with(".hermes-sandbox"), "unexpected root: {}", root.display());
        assert!(root.join("tmp").is_dir());
        assert!(root.join("home").is_dir());
        assert!(root.join("appdata").is_dir());
    }
    #[cfg(not(windows))]
    assert!(res.is_none());
}

#[test]
fn windows_sandbox_env_skips_when_mode_is_unrestricted() {
    let tmp = TempDir::new("env_unr");
    let limits =
        SandboxLimits::default().with_project_sandbox("unrestricted", tmp.path().to_path_buf());
    let mut cmd = tokio::process::Command::new("powershell");
    assert!(configure_windows_sandbox_env(&mut cmd, &limits).is_none());
    assert!(!tmp.path().join(".hermes-sandbox").exists());
}

#[test]
fn windows_sandbox_env_skips_when_mode_is_home() {
    let tmp = TempDir::new("env_home");
    let limits = SandboxLimits::default().with_project_sandbox("home", tmp.path().to_path_buf());
    let mut cmd = tokio::process::Command::new("powershell");
    assert!(configure_windows_sandbox_env(&mut cmd, &limits).is_none());
    assert!(!tmp.path().join(".hermes-sandbox").exists());
}

#[test]
fn windows_sandbox_env_skips_when_mode_is_none() {
    let tmp = TempDir::new("env_none");
    let limits = SandboxLimits {
        sandbox_mode: None,
        project_dir: Some(tmp.path().to_path_buf()),
        ..Default::default()
    };
    let mut cmd = tokio::process::Command::new("powershell");
    assert!(configure_windows_sandbox_env(&mut cmd, &limits).is_none());
    assert!(!tmp.path().join(".hermes-sandbox").exists());
}

#[test]
fn windows_sandbox_env_skips_when_project_dir_missing_on_disk() {
    let nonexistent = std::env::temp_dir().join("hermes_definitely_missing_project_dir_998877");
    let limits = SandboxLimits::default().with_project_sandbox("project", nonexistent);
    let mut cmd = tokio::process::Command::new("powershell");
    assert!(configure_windows_sandbox_env(&mut cmd, &limits).is_none());
}

#[test]
fn windows_sandbox_env_skips_when_project_dir_none() {
    let limits = SandboxLimits {
        sandbox_mode: Some("project".to_string()),
        project_dir: None,
        ..Default::default()
    };
    let mut cmd = tokio::process::Command::new("powershell");
    assert!(configure_windows_sandbox_env(&mut cmd, &limits).is_none());
}

#[tokio::test]
async fn windows_sandbox_env_sets_temp_tmp_and_isolated_marker_in_child() {
    let tmp = TempDir::new("env_child");
    let limits = SandboxLimits::default().with_project_sandbox("project", tmp.path().to_path_buf());
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Write-Output \"TEMP=$env:TEMP|TMP=$env:TMP|ISO=$env:HERMES_SANDBOX_ISOLATED|HOME=$env:HERMES_SANDBOX_HOME\"",
        ]);
        let root = configure_windows_sandbox_env(&mut cmd, &limits).expect("sandbox env root");
        let output = cmd.output().await.expect("run powershell child");
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_tmp = root.join("tmp");
        assert!(
            stdout.contains(&format!("TEMP={}", expected_tmp.display())),
            "TEMP not redirected: {stdout}"
        );
        assert!(
            stdout.contains(&format!("TMP={}", expected_tmp.display())),
            "TMP not redirected: {stdout}"
        );
        assert!(stdout.contains("ISO=1"), "HERMES_SANDBOX_ISOLATED missing: {stdout}");
        assert!(
            stdout.contains(&format!("HOME={}", root.join("home").display())),
            "HERMES_SANDBOX_HOME missing: {stdout}"
        );
    }
    #[cfg(not(windows))]
    {
        let mut cmd = tokio::process::Command::new("echo");
        assert!(configure_windows_sandbox_env(&mut cmd, &limits).is_none());
    }
}

#[tokio::test]
async fn execute_sandboxed_command_project_mode_runs_powershell_with_isolated_temp() {
    let tmp = TempDir::new("exec_iso");
    let proj_str = tmp.path().to_string_lossy().to_string();
    let limits = SandboxLimits::default().with_project_sandbox("project", tmp.path().to_path_buf());
    let cmd = if cfg!(windows) {
        "Write-Output \"OK|$env:HERMES_SANDBOX_ISOLATED|$env:TEMP\""
    } else {
        "echo OK"
    };
    let res = ToolExecutor::execute_sandboxed_command(
        cmd,
        Some(&proj_str),
        &SandboxBackend::Os,
        &limits,
        15,
    )
    .await
    .expect("execute_sandboxed_command must succeed");
    assert_eq!(res.exit_code, 0, "unexpected output: {}", res.output);
    assert!(res.output.contains("OK"), "{}", res.output);
    #[cfg(windows)]
    {
        assert!(res.output.contains("OK|1|"), "{}", res.output);
        assert!(
            res.output.contains(".hermes-sandbox"),
            "TEMP must point into .hermes-sandbox: {}",
            res.output
        );
        assert!(
            !tmp.path().join(".hermes-sandbox").exists(),
            ".hermes-sandbox must NOT be created inside project_dir"
        );
    }
}

#[tokio::test]
async fn sec_703_windows_restricted_token_spawn_low_integrity_and_host_secret_blocks() {
    // 1. Strict-Profil unter Windows MUSS Backend 'os' fail-closed ablehnen (RH-001/RH-007)
    let mut strict_cfg = HashMap::new();
    strict_cfg.insert("security.profile".into(), "strict".into());
    strict_cfg.insert("permissions.sandbox_mode".into(), "project".into());
    let strict_limits = SandboxLimits::from_configs(&strict_cfg);
    assert!(strict_limits.windows_restricted_token);
    let err = strict_limits
        .validate_for_backend(&SandboxBackend::Os)
        .expect_err("SEC-703: strict profile must reject 'os' backend");
    assert!(
        err.contains("wsl_bwrap") || err.contains("bwrap"),
        "expected hardened backend guidance, got: {err}"
    );
    assert!(
        strict_limits
            .validate_for_backend(&SandboxBackend::WslBwrap)
            .is_ok()
    );
    assert!(
        strict_limits
            .validate_for_backend(&SandboxBackend::Docker("alpine:3.20".into()))
            .is_ok()
    );

    // 2. Guardrails blockieren Windows-Host-Secrets (SSH, Credential Manager, DPAPI, Hermes-DB, Loopback-Token)
    let tmp = TempDir::new("sec703_proj");
    let mut proj_cfg = HashMap::new();
    proj_cfg.insert("permissions.sandbox_mode".into(), "project".into());
    proj_cfg.insert("terminal.cwd".into(), tmp.path().to_string_lossy().to_string());
    let g = GuardrailConfig::from_configs(&proj_cfg);
    for blocked_cmd in [
        "cmdkey /list",
        "vaultcmd /listcreds:\"Windows Credentials\" /all",
        "[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser')",
        r"Get-Content $env:USERPROFILE\.ssh\id_rsa",
        r"type C:\Users\victim\.ssh\id_ed25519",
        r"sqlite3 C:\Users\victim\AppData\Local\rusty-hermes\hermes.db .dump",
    ] {
        assert!(
            g.command_blocked_reason(blocked_cmd).is_some(),
            "SEC-703: host secret command must be blocked: {blocked_cmd}"
        );
    }

    // 3. Dynamischer Windows-Nachweis: CreateRestrictedToken + CreateProcessAsUserW + ChildJobGuard
    #[cfg(windows)]
    {
        use hermes_tools::sandbox::win_restricted_token::run_with_restricted_token;
        let limits = SandboxLimits::default()
            .with_project_sandbox("project", tmp.path().to_path_buf())
            .with_windows_restricted_token(true);
        let (_, mut sandbox_vars) =
            hermes_tools::sandbox::prepare_windows_sandbox_env_vars(&limits).expect("sandbox env");
        sandbox_vars.push(("SEC703_CUSTOM_MARKER".to_string(), "VISIBLE_OK".to_string()));

        // 3a. Reale PowerShell-Ausführung unter Restricted Token (DISABLE_MAX_PRIVILEGE + Admin-SID disabled + JobGuard)
        let args = vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            "Write-Output \"MARKER=$env:SEC703_CUSTOM_MARKER|ISO=$env:HERMES_SANDBOX_ISOLATED|KEY=$env:OPENAI_API_KEY\"".to_string(),
        ];
        let run = run_with_restricted_token(
            "powershell.exe",
            &args,
            Some(tmp.path()),
            &sandbox_vars,
            &limits,
            false,
            std::time::Duration::from_secs(20),
            64 * 1024,
        )
        .expect("SEC-703: restricted-token PowerShell spawn must succeed");
        let stdout = String::from_utf8_lossy(&run.stdout);
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(!run.timed_out, "restricted child timed out");
        assert_eq!(run.exit_code, 0, "stdout={stdout} stderr={stderr}");
        assert!(run.token_report.created);
        assert!(run.token_report.disable_max_privilege);
        assert!(run.token_report.admin_sid_disabled);
        assert!(
            run.token_report.privilege_count_after <= run.token_report.privilege_count_before,
            "privileges must not increase"
        );
        assert!(run.job_assigned, "ChildJobGuard must be assigned before ResumeThread");
        assert!(
            stdout.contains("MARKER=VISIBLE_OK|ISO=1|KEY="),
            "unexpected restricted child output: stdout={stdout} stderr={stderr}"
        );
        assert!(
            !stdout.contains("sk-"),
            "sensitive host API key must never leak into restricted child"
        );

        // 3b. Reale Windows Kernel Mandatory Integrity Control (Low Integrity S-1-16-4096):
        // Ein Low-Integrity-Kindprozess darf KEINE Medium-Integrity-Hostdatei überschreiben!
        let medium_host_file = tmp.path().join("medium_integrity_host_secret.txt");
        std::fs::write(&medium_host_file, "HOST_ORIGINAL_UNMODIFIED").unwrap();
        let low_args = vec![
            "/C".to_string(),
            format!(
                "echo PWNED > \"{}\"",
                medium_host_file.to_string_lossy()
            ),
        ];
        let low_run = run_with_restricted_token(
            "cmd.exe",
            &low_args,
            Some(tmp.path()),
            &sandbox_vars,
            &limits,
            true,
            std::time::Duration::from_secs(15),
            64 * 1024,
        )
        .expect("SEC-703: low-integrity cmd.exe spawn must execute");
        assert!(low_run.token_report.low_integrity_applied);
        assert_ne!(
            low_run.exit_code, 0,
            "SEC-703: Low-Integrity process MUST be denied writing Medium-Integrity host file! stdout={} stderr={}",
            String::from_utf8_lossy(&low_run.stdout),
            String::from_utf8_lossy(&low_run.stderr)
        );
        let content_after = std::fs::read_to_string(&medium_host_file).unwrap();
        assert_eq!(
            content_after, "HOST_ORIGINAL_UNMODIFIED",
            "SEC-703: Medium-integrity host file must remain completely untouched by Low-Integrity child"
        );
    }
}
