//! End-to-End Integrationstests für `hermes-installer` auf bestehenden Installationen:
//! - Fresh Install → Nutzerdaten/DB/Profile/Custom-Skill/lokal editierter Standard-Skill → Reinstall/Upgrade
//! - Live-Upgrade über gesperrtes, laufendes Windows-Binary (`.old`-Rename + Bereinigung beim Folgelauf)
//! - Symlink-Schutz (externe Sentinel-Datei darf niemals überschrieben werden)
//! - Ausschluss transienter SQLite-WAL/SHM/Journal-Dateien

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn installer_exe() -> PathBuf {
    ["CARGO_BIN_EXE_hermes-installer", "CARGO_BIN_EXE_hermes_installer"]
        .iter()
        .find_map(|n| std::env::var(n).ok())
        .map(PathBuf::from)
        .expect("CARGO_BIN_EXE_hermes-installer not set — run via `cargo test`")
}

fn run_installer_isolated(bin_dir: &Path, state_dir: &Path) -> std::process::Output {
    Command::new(installer_exe())
        .args([
            "--dir",
            bin_dir.to_str().unwrap(),
            "--no-extras",
            "--no-shortcut",
            "--cli",
        ])
        .env("RUSTY_HERMES_HOME", state_dir)
        .env("RUSTY_HERMES_SKIP_OS_REG", "1")
        .output()
        .expect("spawn hermes-installer")
}

fn run_uninstaller_isolated(bin_dir: &Path, state_dir: &Path, purge_data: bool) -> std::process::Output {
    let mut cmd = Command::new(installer_exe());
    cmd.args([
        "--uninstall",
        "--dir",
        bin_dir.to_str().unwrap(),
        "--cli",
        "--yes",
    ]);
    if purge_data {
        cmd.arg("--purge-data");
    }
    cmd.env("RUSTY_HERMES_HOME", state_dir)
        .env("RUSTY_HERMES_SKIP_OS_REG", "1")
        .output()
        .expect("spawn hermes-installer --uninstall")
}

fn find_files_ending_with(root: &Path, suffixes: &[&str]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    fn walk(dir: &Path, suffixes: &[&str], out: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(m) = fs::symlink_metadata(&p) {
                    if m.file_type().is_symlink() {
                        continue;
                    }
                    if m.is_dir() {
                        walk(&p, suffixes, out);
                    } else if m.is_file() {
                        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        if suffixes.iter().any(|suf| name.ends_with(suf)) {
                            out.push(p);
                        }
                    }
                }
            }
        }
    }
    walk(root, suffixes, &mut hits);
    hits
}

#[test]
fn existing_install_upgrade_preserves_user_state_backs_up_modified_skills_and_cleans_old() {
    let root = std::env::temp_dir().join(format!(
        "hermes_inst_e2e_{}",
        std::process::id()
    ))
    .join(format!(
        "{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bin_dir = root.join("bin");
    let state_dir = root.join("state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    // 1. Fresh install into isolated dirs
    let first = run_installer_isolated(&bin_dir, &state_dir);
    assert!(
        first.status.success(),
        "First install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );

    // Verify zero transient SQLite sidecars (*.db-shm, *.db-wal, *.db-journal) were extracted
    let sqlite_sidecars = find_files_ending_with(&state_dir, &[".db-shm", ".db-wal", ".db-journal"]);
    assert!(
        sqlite_sidecars.is_empty(),
        "Installer must never ship SQLite lock/WAL sidecars: {sqlite_sidecars:?}"
    );

    // 2. Simulate active user customizations on the existing installation
    let user_db = state_dir.join("hermes.db");
    let custom_db_marker = b"USER_CUSTOM_DB_MARKER_BYTES_v1";
    fs::write(&user_db, custom_db_marker).unwrap();

    let user_soul = state_dir.join("SOUL.md");
    fs::write(&user_soul, "# My Custom User SOUL\nNEVER OVERWRITE ME\n").unwrap();

    let user_agents = state_dir.join("AGENTS.md");
    fs::write(&user_agents, "# My Custom User AGENTS\n").unwrap();

    let user_profiles = state_dir.join("profiles.json");
    fs::write(&user_profiles, r#"{"active":"custom","profiles":[]}"#).unwrap();

    // Custom user-created skill
    let custom_skill = state_dir.join("skills").join("my-private-skill").join("SKILL.md");
    fs::create_dir_all(custom_skill.parent().unwrap()).unwrap();
    fs::write(&custom_skill, "# Private Skill\nKeep forever!\n").unwrap();

    // Locally modified bundled skill (must be backed up before updating!)
    let bundled_skill = state_dir.join("skills").join("weather-visualizer").join("SKILL.md");
    assert!(bundled_skill.is_file(), "bundled weather-visualizer skill missing after first install");
    let orig_bundled = fs::read(&bundled_skill).unwrap();
    let edited_bundled = b"# Locally customized weather skill by user\n";
    fs::write(&bundled_skill, edited_bundled).unwrap();

    // Stale `.old` binaries from earlier upgrades in bin_dir (must be cleaned up!)
    let stale_old_1 = bin_dir.join("rusty-hermes-desktop.20261102050123.old");
    let stale_old_2 = bin_dir.join("rusty-hermes-desktop.old.exe");
    let unrelated_old = bin_dir.join("my_notes.old");
    fs::write(&stale_old_1, b"old1").unwrap();
    fs::write(&stale_old_2, b"old2").unwrap();
    fs::write(&unrelated_old, b"keep_me").unwrap();

    // 3. Reinstall / Upgrade over existing installation
    let second = run_installer_isolated(&bin_dir, &state_dir);
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        second.status.success(),
        "Reinstall failed:\nstdout: {second_stdout}\nstderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    // 4. Assertions: user state preserved 100%, modified bundled skill backed up & updated, stale .old cleaned
    assert_eq!(fs::read(&user_db).unwrap(), custom_db_marker, "hermes.db must NOT be overwritten");
    assert_eq!(
        fs::read_to_string(&user_soul).unwrap(),
        "# My Custom User SOUL\nNEVER OVERWRITE ME\n"
    );
    assert_eq!(fs::read_to_string(&user_agents).unwrap(), "# My Custom User AGENTS\n");
    assert_eq!(
        fs::read_to_string(&user_profiles).unwrap(),
        r#"{"active":"custom","profiles":[]}"#
    );
    assert!(custom_skill.is_file(), "Custom user skill must remain intact");
    assert_eq!(
        fs::read(&bundled_skill).unwrap(),
        orig_bundled,
        "Bundled skill should refresh to the new release version"
    );

    // Check backup of locally modified bundled skill exists under state_dir/backups/reinstall-*/skills/weather-visualizer/SKILL.md
    let backups_root = state_dir.join("backups");
    let backup_found = fs::read_dir(&backups_root)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("skills").join("weather-visualizer").join("SKILL.md"))
        .find(|p| p.is_file());
    let backup_path = backup_found.expect("Modified bundled skill must be backed up before overwrite");
    assert_eq!(fs::read(&backup_path).unwrap(), edited_bundled);

    // Stale Hermes `.old` files cleaned; unrelated file kept
    assert!(!stale_old_1.exists(), "stale .old should be cleaned up");
    assert!(!stale_old_2.exists(), "stale .old.exe should be cleaned up");
    assert!(unrelated_old.is_file(), "unrelated non-Hermes .old file must not be deleted");

    // Still zero SQLite sidecars
    let sqlite_sidecars_after =
        find_files_ending_with(&state_dir, &[".db-shm", ".db-wal", ".db-journal"]);
    assert!(sqlite_sidecars_after.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn live_upgrade_succeeds_while_existing_desktop_binary_is_running_and_locked() {
    let root = std::env::temp_dir().join(format!(
        "hermes_inst_live_lock_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bin_dir = root.join("bin");
    let state_dir = root.join("state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    // Place a real Windows executable (`cmd.exe`) at `rusty-hermes-desktop.exe` and run it so
    // the Windows kernel holds an active image section lock (MmFlushImageSection -> os error 5 on fs::write!).
    let sys_cmd = PathBuf::from(
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()),
    )
    .join("System32")
    .join("cmd.exe");
    let locked_target = bin_dir.join("rusty-hermes-desktop.exe");
    fs::copy(&sys_cmd, &locked_target).unwrap();

    let mut child = Command::new(&locked_target)
        .args(["/C", "ping -n 30 127.0.0.1 >nul"])
        .spawn()
        .expect("spawn dummy locked binary");
    // Give the process a brief moment to map its image
    std::thread::sleep(std::time::Duration::from_millis(250));

    // Direct overwrite must fail under Windows image lock (sanity check that lock is real!)
    assert!(
        fs::write(&locked_target, b"direct_write_should_fail").is_err(),
        "Expected Windows image lock on running executable"
    );

    // Now run the real installer over the locked running binary — must SUCCEED via `.old` atomic rename!
    let res = run_installer_isolated(&bin_dir, &state_dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);

    // Always terminate child before assertions/cleanup so temp dir can be removed cleanly
    let _ = child.kill();
    let _ = child.wait();

    assert!(
        res.status.success(),
        "Installer must succeed even when rusty-hermes-desktop.exe is running!\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("unterbrechungsfrei aktualisiert"),
        "Expected hot-replace notice in stdout: {stdout}"
    );
    // New binary on disk must be much larger than cmd.exe (~300 KB vs ~39 MB desktop payload)
    assert!(
        fs::metadata(&locked_target).unwrap().len() > 1_000_000,
        "rusty-hermes-desktop.exe should contain the new desktop payload"
    );

    // Second run after child exited must clean up the `.old` file left behind by the hot-replace
    let cleanup_run = run_installer_isolated(&bin_dir, &state_dir);
    assert!(cleanup_run.status.success());
    let remaining_old = find_files_ending_with(&bin_dir, &[".old", ".old.exe"]);
    assert!(
        remaining_old.is_empty(),
        "Follow-up run must clean up unlocked .old files: {remaining_old:?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn reinstall_refuses_symlink_trap_in_skills_dir() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!(
        "hermes_inst_symlink_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bin_dir = root.join("bin");
    let state_dir = root.join("state");
    let outside = root.join("outside_sentinel.txt");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(state_dir.join("skills").join("weather-visualizer")).unwrap();
    fs::write(&outside, "DO_NOT_OVERWRITE_SENTINEL").unwrap();

    let trap = state_dir
        .join("skills")
        .join("weather-visualizer")
        .join("SKILL.md");
    symlink(&outside, &trap).unwrap();

    let res = run_installer_isolated(&bin_dir, &state_dir);
    assert!(res.status.success());
    assert_eq!(
        fs::read_to_string(&outside).unwrap(),
        "DO_NOT_OVERWRITE_SENTINEL",
        "Symlink target outside state_dir must never be overwritten!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn install_provisions_uninstaller_and_uninstall_removes_binaries_preserving_user_data() {
    let root = std::env::temp_dir().join(format!(
        "hermes_uninst_keep_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bin_dir = root.join("Rusty_Hermes").join("bin");
    let state_dir = root.join("rusty-hermes-state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let inst = run_installer_isolated(&bin_dir, &state_dir);
    assert!(
        inst.status.success(),
        "Install failed:\n{}\n{}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );
    let uninst_copy = bin_dir.join(hermes_installer::uninstaller_bin_name());
    assert!(
        uninst_copy.is_file(),
        "Expected hermes-uninstaller copy to be provisioned at {}",
        uninst_copy.display()
    );
    assert!(
        bin_dir.join(hermes_installer::cli_bin_name()).is_file(),
        "Expected rusty_hermes CLI binary to be provisioned"
    );
    assert!(
        !bin_dir
            .join(if cfg!(windows) { "hermes.exe" } else { "hermes" })
            .exists(),
        "Installer must not deploy bare hermes[.exe] (reserved for upstream Python/Electron Hermes)"
    );

    fs::write(state_dir.join("hermes.db"), b"KEEP_MY_CHATS").unwrap();
    fs::write(state_dir.join("SOUL.md"), "# Keep My Soul").unwrap();

    let uninst = run_uninstaller_isolated(&bin_dir, &state_dir, false);
    assert!(
        uninst.status.success(),
        "Uninstall failed:\n{}\n{}",
        String::from_utf8_lossy(&uninst.stdout),
        String::from_utf8_lossy(&uninst.stderr)
    );
    assert!(!bin_dir.join(hermes_installer::desktop_bin_name()).exists());
    assert!(!bin_dir.join(hermes_installer::cli_bin_name()).exists());
    assert!(!uninst_copy.exists());
    assert!(!bin_dir.exists(), "Empty install dir should be removed");
    assert!(!root.join("Rusty_Hermes").exists(), "Empty parent Rusty_Hermes folder should be removed");

    assert_eq!(fs::read(state_dir.join("hermes.db")).unwrap(), b"KEEP_MY_CHATS");
    assert_eq!(fs::read_to_string(state_dir.join("SOUL.md")).unwrap(), "# Keep My Soul");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uninstall_with_purge_data_removes_binaries_and_hermes_state_dir() {
    let root = std::env::temp_dir().join(format!(
        "hermes_uninst_purge_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bin_dir = root.join("Rusty_Hermes").join("bin");
    let state_dir = root.join("rusty-hermes-state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let inst = run_installer_isolated(&bin_dir, &state_dir);
    assert!(inst.status.success());
    fs::write(state_dir.join("hermes.db"), b"PURGE_ME").unwrap();

    let uninst = run_uninstaller_isolated(&bin_dir, &state_dir, true);
    assert!(
        uninst.status.success(),
        "Uninstall --purge-data failed:\n{}\n{}",
        String::from_utf8_lossy(&uninst.stdout),
        String::from_utf8_lossy(&uninst.stderr)
    );
    assert!(!bin_dir.exists());
    assert!(!state_dir.exists(), "State dir must be deleted when --purge-data is passed");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uninstall_refuses_unsafe_root_directory() {
    let unsafe_dir = if cfg!(windows) {
        Path::new(r"C:\")
    } else {
        Path::new("/")
    };
    let state_dir = std::env::temp_dir().join("hermes_uninst_refuse_unused");
    let res = run_uninstaller_isolated(unsafe_dir, &state_dir, false);
    assert!(!res.status.success(), "Uninstall on root dir MUST fail closed");
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        stderr.contains("Sicherheitsabbruch"),
        "Expected Sicherheitsabbruch in stderr, got: {stderr}"
    );
}

#[test]
fn guided_security_setup_persists_sandbox_defaults_non_destructively() {
    let root = std::env::temp_dir().join(format!(
        "hermes_sec_setup_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bin_dir = root.join("bin");
    let state_dir = root.join("state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let out = Command::new(installer_exe())
        .args([
            "--dir",
            bin_dir.to_str().unwrap(),
            "--no-extras",
            "--no-shortcut",
            "--cli",
            "--security-profile",
            "standard",
            "--sandbox-backend",
            "os",
        ])
        .env("RUSTY_HERMES_HOME", &state_dir)
        .env("RUSTY_HERMES_SKIP_OS_REG", "1")
        .output()
        .expect("spawn hermes-installer with guided security setup");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "Guided security install failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("Sicherheits-Einrichtungsbericht"),
        "Expected security setup report in stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("rusty_hermes security audit"),
        "Expected rusty_hermes security audit hint in stdout:\n{stdout}"
    );

    let cli = bin_dir.join(hermes_installer::cli_bin_name());
    let mode = Command::new(&cli)
        .args(["config", "get", "permissions.sandbox_mode"])
        .env("RUSTY_HERMES_HOME", &state_dir)
        .output()
        .expect("read permissions.sandbox_mode");
    assert!(
        mode.status.success() && String::from_utf8_lossy(&mode.stdout).contains("project"),
        "Expected permissions.sandbox_mode=project, got stdout={} stderr={}",
        String::from_utf8_lossy(&mode.stdout),
        String::from_utf8_lossy(&mode.stderr)
    );

    let backend = Command::new(&cli)
        .args(["config", "get", "permissions.sandbox_backend"])
        .env("RUSTY_HERMES_HOME", &state_dir)
        .output()
        .expect("read permissions.sandbox_backend");
    assert!(
        backend.status.success() && String::from_utf8_lossy(&backend.stdout).contains("os"),
        "Expected permissions.sandbox_backend=os, got stdout={} stderr={}",
        String::from_utf8_lossy(&backend.stdout),
        String::from_utf8_lossy(&backend.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}
