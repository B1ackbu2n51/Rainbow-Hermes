//! Phase 2 Track D — `hermes-installer` Hardening & Invariants Matrix (>= 65 tests).
//!
//! All filesystem tests run strictly inside isolated `tempfile::tempdir()` sandboxes and NEVER
//! touch `%LOCALAPPDATA%`, `Program Files`, user Desktop, or live registry/home state.

use hermes_installer::{
    APP_VERSION, HostSecurityReadiness, PIPER_VOICE_JSON_SHA256, PIPER_VOICE_ONNX_SHA256,
    SecuritySetupPlan, backup_modified_state_file, canonicalize_install_dir,
    cleanup_stale_old_binaries, cli_bin_name, compute_sha256_hex, describe_security_profile_choice,
    desktop_bin_name,
    ensure_no_symlink_components, escape_ps_single_quoted, extract_exe_from_command_line,
    graphify_venv_bin, install_binaries_atomic, install_timestamp_tag, is_symlink_or_reparse_meta,
    is_valid_existing_install_dir, is_valid_sha256_hex, make_reinstall_backup_dir,
    normalize_sandbox_backend, normalize_security_profile, parse_args, parse_node_version_output,
    parse_shasums256_entry, render_linux_desktop_entry, sanitize_desktop_field,
    should_overwrite_on_reinstall, should_skip_bundled_artifact, state_dest,
    strip_windows_verbatim_prefix, upsert_shell_path_block, validate_remote_server_url,
    validate_remote_token, verify_manifest_file, verify_sha256_bytes, voice_venv_dir,
    voice_venv_python,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn str_args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn installer_exe() -> PathBuf {
    ["CARGO_BIN_EXE_hermes-installer", "CARGO_BIN_EXE_hermes_installer"]
        .iter()
        .find_map(|n| std::env::var(n).ok())
        .map(PathBuf::from)
        .expect("CARGO_BIN_EXE_hermes-installer not set — run via `cargo test`")
}

/// Creates a real directory reparse point (NTFS junction on Windows — no admin required;
/// POSIX directory symlink on Unix) from `link` -> `target`.
fn create_dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .expect("invoke cmd mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create unix symlink");
    }
}

fn remove_dir_link(link: &Path) {
    #[cfg(windows)]
    {
        let _ = fs::remove_dir(link);
    }
    #[cfg(unix)]
    {
        let _ = fs::remove_file(link);
    }
}

// ============================================================================
// Section 1: Path Safety, Routing & Canonicalization (1..12)
// ============================================================================

#[test]
fn path_state_dest_maps_state_db_to_hermes_db() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let bin = tmp.path().join("bin");
    assert_eq!(state_dest("state.db", &state, &bin), state.join("hermes.db"));
}

#[test]
fn path_state_dest_routes_plugins_next_to_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let bin = tmp.path().join("bin");
    assert_eq!(
        state_dest("plugins/disk-cleanup/plugin.json", &state, &bin),
        bin.join("plugins").join("disk-cleanup/plugin.json")
    );
    assert_eq!(
        state_dest("plugins/nested/sub/tool.py", &state, &bin),
        bin.join("plugins").join("nested/sub/tool.py")
    );
}

#[test]
fn path_state_dest_routes_skills_profiles_and_persona_under_state_root() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let bin = tmp.path().join("bin");
    for rel in [
        "SOUL.md",
        "AGENTS.md",
        "profiles.json",
        "profiles/Blacky/SOUL.md",
        "skills/weather-visualizer/SKILL.md",
        "optional-mcps/graphify/manifest.yaml",
    ] {
        assert_eq!(state_dest(rel, &state, &bin), state.join(rel));
    }
}

#[test]
fn path_strip_windows_verbatim_prefix_handles_drive_unc_and_plain() {
    if cfg!(windows) {
        assert_eq!(
            strip_windows_verbatim_prefix(PathBuf::from(r"\\?\D:\Hermes\bin")),
            PathBuf::from(r"D:\Hermes\bin")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(PathBuf::from(r"\\?\UNC\fileserver\share\hermes")),
            PathBuf::from(r"\\fileserver\share\hermes")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(PathBuf::from(r"C:\Apps\Hermes")),
            PathBuf::from(r"C:\Apps\Hermes")
        );
    } else {
        assert_eq!(
            strip_windows_verbatim_prefix(PathBuf::from("/opt/hermes/bin")),
            PathBuf::from("/opt/hermes/bin")
        );
    }
}

#[test]
fn path_canonicalize_install_dir_resolves_existing_tempdir_without_verbatim_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let resolved = canonicalize_install_dir(tmp.path().to_path_buf()).unwrap();
    assert!(resolved.is_dir());
    assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));
}

#[test]
fn path_canonicalize_install_dir_resolves_nonexistent_leaf_under_existing_parent() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("fresh_bin_dir");
    let resolved = canonicalize_install_dir(target).unwrap();
    assert_eq!(
        resolved.file_name().and_then(|s| s.to_str()),
        Some("fresh_bin_dir")
    );
    assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));
}

#[test]
fn path_extract_exe_from_command_line_handles_double_and_single_quotes() {
    assert_eq!(
        extract_exe_from_command_line(r#""C:\Program Files\Hermes\hermes-desktop.exe" "%1""#),
        Some(PathBuf::from(r"C:\Program Files\Hermes\hermes-desktop.exe"))
    );
    assert_eq!(
        extract_exe_from_command_line("'/opt/my hermes/hermes-desktop' %U"),
        Some(PathBuf::from("/opt/my hermes/hermes-desktop"))
    );
}

#[test]
fn path_extract_exe_from_command_line_handles_unquoted_and_empty_inputs() {
    assert_eq!(
        extract_exe_from_command_line("/usr/local/bin/hermes-desktop --flag"),
        Some(PathBuf::from("/usr/local/bin/hermes-desktop"))
    );
    assert_eq!(extract_exe_from_command_line(""), None);
    assert_eq!(extract_exe_from_command_line("   \t\n  "), None);
    assert_eq!(extract_exe_from_command_line(r#""""#), None);
}

#[test]
fn path_is_valid_existing_install_dir_rejects_empty_and_target_build_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_dir = tmp.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    assert!(!is_valid_existing_install_dir(&empty_dir));

    let cargo_target = tmp.path().join("target").join("release");
    fs::create_dir_all(&cargo_target).unwrap();
    fs::write(cargo_target.join(desktop_bin_name()), b"bin").unwrap();
    assert!(
        !is_valid_existing_install_dir(&cargo_target),
        "build output target/ dir must never be mistaken for an installed app dir"
    );
}

#[test]
fn path_is_valid_existing_install_dir_accepts_dir_with_desktop_or_cli_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let d1 = tmp.path().join("inst_desktop");
    fs::create_dir_all(&d1).unwrap();
    fs::write(d1.join(desktop_bin_name()), b"exe").unwrap();
    assert!(is_valid_existing_install_dir(&d1));

    let d2 = tmp.path().join("inst_cli");
    fs::create_dir_all(&d2).unwrap();
    fs::write(d2.join(cli_bin_name()), b"exe").unwrap();
    assert!(is_valid_existing_install_dir(&d2));

    let d3 = tmp.path().join("inst_hermes_cli");
    fs::create_dir_all(&d3).unwrap();
    fs::write(
        d3.join(if cfg!(windows) {
            "hermes-cli.exe"
        } else {
            "hermes-cli"
        }),
        b"exe",
    )
    .unwrap();
    assert!(is_valid_existing_install_dir(&d3));

    // Bare `hermes.exe` / `Hermes.exe` (Electron win-unpacked or Python Hermes CLI) must NEVER match Rusty Hermes!
    let electron_dir = tmp.path().join("win-unpacked");
    fs::create_dir_all(electron_dir.join("resources")).unwrap();
    fs::write(electron_dir.join(if cfg!(windows) { "Hermes.exe" } else { "hermes" }), b"electron").unwrap();
    fs::write(electron_dir.join("resources").join("app.asar"), b"asar").unwrap();
    assert!(
        !is_valid_existing_install_dir(&electron_dir),
        "Electron win-unpacked/Hermes.exe must never match Rusty Hermes install detection"
    );

    let python_hermes_dir = tmp.path().join("hermes").join("bin");
    fs::create_dir_all(&python_hermes_dir).unwrap();
    fs::write(
        python_hermes_dir.join(if cfg!(windows) { "hermes.exe" } else { "hermes" }),
        b"py-cli",
    )
    .unwrap();
    assert!(
        !is_valid_existing_install_dir(&python_hermes_dir),
        "Python Hermes bare hermes.exe must never match Rusty Hermes install detection"
    );
}

#[test]
fn path_binary_names_match_platform_extension_convention() {
    if cfg!(windows) {
        assert_eq!(desktop_bin_name(), "hermes-desktop.exe");
        assert_eq!(cli_bin_name(), "rusty_hermes.exe");
    } else {
        assert_eq!(desktop_bin_name(), "hermes-desktop");
        assert_eq!(cli_bin_name(), "rusty_hermes");
    }
}

#[test]
fn path_venv_helpers_stay_rooted_inside_state_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    assert!(voice_venv_dir(root).starts_with(root));
    assert!(voice_venv_python(root).starts_with(voice_venv_dir(root)));
    assert!(graphify_venv_bin(root).starts_with(voice_venv_dir(root)));
}

// ============================================================================
// Section 2: Symlink / Reparse-Point & Path Escape Rejection (13..22)
// ============================================================================

#[test]
fn symlink_guard_allows_regular_existing_nested_file_inside_root() {
    let tmp = tempfile::tempdir().unwrap();
    let nested = tmp.path().join("skills").join("alpha").join("SKILL.md");
    fs::create_dir_all(nested.parent().unwrap()).unwrap();
    fs::write(&nested, b"# ok").unwrap();
    assert!(ensure_no_symlink_components(tmp.path(), &nested).is_ok());
}

#[test]
fn symlink_guard_allows_nonexistent_leaf_under_regular_root() {
    let tmp = tempfile::tempdir().unwrap();
    let future = tmp.path().join("plugins").join("new").join("plugin.json");
    assert!(ensure_no_symlink_components(tmp.path(), &future).is_ok());
}

#[test]
fn symlink_guard_rejects_target_outside_root_directory() {
    let tmp1 = tempfile::tempdir().unwrap();
    let tmp2 = tempfile::tempdir().unwrap();
    let outside = tmp2.path().join("victim.txt");
    let err = ensure_no_symlink_components(tmp1.path(), &outside).unwrap_err();
    assert!(err.to_string().contains("außerhalb"));
}

#[test]
fn symlink_guard_meta_returns_false_for_regular_file_and_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("regular.txt");
    let d = tmp.path().join("regular_dir");
    fs::write(&f, b"data").unwrap();
    fs::create_dir_all(&d).unwrap();
    assert!(!is_symlink_or_reparse_meta(&fs::symlink_metadata(&f).unwrap()));
    assert!(!is_symlink_or_reparse_meta(&fs::symlink_metadata(&d).unwrap()));
}

#[test]
fn symlink_guard_detects_real_directory_reparse_point_or_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside_secret");
    let root = tmp.path().join("state_root");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&root).unwrap();

    let trap = root.join("skills");
    create_dir_link(&trap, &outside);
    let meta = fs::symlink_metadata(&trap).unwrap();
    let detected = is_symlink_or_reparse_meta(&meta);
    remove_dir_link(&trap);

    assert!(detected, "junction/symlink must be detected as reparse/symlink");
}

#[test]
fn symlink_guard_rejects_junction_component_in_middle_of_path() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    let root = tmp.path().join("state");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&root).unwrap();

    let trap = root.join("skills");
    create_dir_link(&trap, &outside);
    let target = trap.join("weather").join("SKILL.md");
    let res = ensure_no_symlink_components(&root, &target);
    remove_dir_link(&trap);

    assert!(res.is_err(), "nested path through junction/symlink must be rejected");
}

#[test]
fn symlink_guard_rejects_when_root_itself_is_a_reparse_point() {
    let tmp = tempfile::tempdir().unwrap();
    let real_dir = tmp.path().join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let linked_root = tmp.path().join("linked_root");
    create_dir_link(&linked_root, &real_dir);

    let target = linked_root.join("hermes.db");
    let res = ensure_no_symlink_components(&linked_root, &target);
    remove_dir_link(&linked_root);

    assert!(res.is_err(), "reparse-point root must be rejected");
}

#[test]
fn symlink_guard_blocks_atomic_install_through_junction_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside_bin");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&install_dir).unwrap();
    fs::write(outside.join("sentinel.txt"), b"UNTOUCHED").unwrap();

    let trap = install_dir.join("sub");
    create_dir_link(&trap, &outside);

    let res = install_binaries_atomic(
        &install_dir,
        &[("sub/sentinel.txt", b"OVERWRITTEN")],
        &mut |_, _| {},
    );
    let sentinel = fs::read(outside.join("sentinel.txt")).unwrap();
    remove_dir_link(&trap);

    assert!(res.is_err(), "atomic install must refuse writing through reparse point");
    assert_eq!(sentinel, b"UNTOUCHED");
}

#[test]
fn symlink_guard_blocks_backup_write_through_junction_backups_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside_backup");
    let state = tmp.path().join("state");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&state).unwrap();

    let trap = state.join("backups");
    create_dir_link(&trap, &outside);

    let res = backup_modified_state_file(&state, "12345", "skills/a/SKILL.md", b"user");
    let outside_entries = fs::read_dir(&outside).unwrap().count();
    remove_dir_link(&trap);

    assert!(res.is_err(), "backup must refuse writing through symlinked backups/");
    assert_eq!(outside_entries, 0, "outside directory must remain empty");
}

#[test]
fn symlink_guard_blocks_manifest_verification_through_junction_subdir() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside_pkg");
    let work = tmp.path().join("work");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&work).unwrap();
    let payload = b"payload";
    fs::write(outside.join("pkg.bin"), payload).unwrap();
    let hash = compute_sha256_hex(payload);
    let manifest = format!("{hash}  pkg.bin\n");

    let linked_work = tmp.path().join("linked_work");
    create_dir_link(&linked_work, &outside);
    let res = verify_manifest_file(&linked_work, &manifest, "pkg.bin");
    remove_dir_link(&linked_work);

    assert!(res.is_err(), "verify_manifest_file must refuse reparse-point root");
}

// ============================================================================
// Section 3: Backup Directory Naming & Preservation Rules (23..32)
// ============================================================================

#[test]
fn backup_dir_naming_uses_reinstall_prefix_under_state_backups() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = make_reinstall_backup_dir(tmp.path(), "1733040000");
    assert_eq!(dir, tmp.path().join("backups").join("reinstall-1733040000"));
}

#[test]
fn backup_dir_naming_sanitizes_path_separators_and_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = make_reinstall_backup_dir(tmp.path(), "../../evil/tag!@#");
    assert!(dir.starts_with(tmp.path().join("backups")));
    let leaf = dir.file_name().unwrap().to_string_lossy();
    assert_eq!(leaf, "reinstall-eviltag");
}

#[test]
fn backup_dir_naming_empty_or_symbol_tag_defaults_to_zero() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        make_reinstall_backup_dir(tmp.path(), ""),
        tmp.path().join("backups").join("reinstall-0")
    );
    assert_eq!(
        make_reinstall_backup_dir(tmp.path(), "///..."),
        tmp.path().join("backups").join("reinstall-0")
    );
}

#[test]
fn backup_modified_state_file_preserves_exact_bytes_and_hierarchy() {
    let tmp = tempfile::tempdir().unwrap();
    let content = b"# Custom user edit\nline 2\n";
    let dest = backup_modified_state_file(
        tmp.path(),
        "999001",
        "skills/weather-visualizer/SKILL.md",
        content,
    )
    .unwrap();
    assert_eq!(
        dest,
        tmp.path()
            .join("backups")
            .join("reinstall-999001")
            .join("skills")
            .join("weather-visualizer")
            .join("SKILL.md")
    );
    assert_eq!(fs::read(&dest).unwrap(), content);
}

#[test]
fn backup_modified_state_file_rejects_traversal_and_absolute_paths() {
    let tmp = tempfile::tempdir().unwrap();
    for bad in ["", "../escape.txt", "skills/../../escape.txt", "/etc/passwd", r"\Windows\win.ini"] {
        assert!(
            backup_modified_state_file(tmp.path(), "100", bad, b"x").is_err(),
            "expected backup path rejection for {bad:?}"
        );
    }
}

#[test]
fn reinstall_policy_refreshes_bundled_plugins_skills_mcps_and_seed() {
    for rel in [
        "capability-seed.json",
        "plugins/disk-cleanup/plugin.json",
        "skills/struktur-analyse/SKILL.md",
        "optional-mcps/graphify/graphify_server.py",
    ] {
        assert!(
            should_overwrite_on_reinstall(rel),
            "expected refresh on reinstall for {rel}"
        );
    }
}

#[test]
fn reinstall_policy_preserves_user_databases_and_profiles() {
    for rel in [
        "state.db",
        "hermes.db",
        "profiles.json",
        "profiles/default/hermes.db",
        "profiles/Blacky/hermes.db",
        "profiles/Custom/settings.json",
    ] {
        assert!(
            !should_overwrite_on_reinstall(rel),
            "must preserve user DB/profile on reinstall: {rel}"
        );
    }
}

#[test]
fn reinstall_policy_preserves_soul_and_agents_markdown() {
    for rel in [
        "SOUL.md",
        "AGENTS.md",
        "profiles/Blacky/SOUL.md",
        "profiles/Blacky/AGENTS.md",
        "profiles/Blacky_Master/SOUL.md",
    ] {
        assert!(
            !should_overwrite_on_reinstall(rel),
            "must preserve user persona/rules file: {rel}"
        );
    }
}

#[test]
fn reinstall_policy_does_not_overwrite_arbitrary_user_config_files() {
    for rel in ["config.toml", "secrets.vault", "logs/hermes.log", "custom/notes.md"] {
        assert!(!should_overwrite_on_reinstall(rel));
    }
}

#[test]
fn timestamp_tag_is_positive_numeric_epoch_seconds() {
    let tag = install_timestamp_tag();
    assert!(!tag.is_empty());
    assert!(tag.chars().all(|c| c.is_ascii_digit()));
    let parsed: u64 = tag.parse().unwrap();
    assert!(parsed > 1_700_000_000, "unexpected epoch tag: {parsed}");
}

// ============================================================================
// Section 4: SQLite .db-wal/.db-shm/.db-journal & Cleanup Rules (33..40)
// ============================================================================

#[test]
fn skip_rules_exclude_sqlite_wal_shm_and_journal_at_root() {
    assert!(should_skip_bundled_artifact("state.db-wal"));
    assert!(should_skip_bundled_artifact("state.db-shm"));
    assert!(should_skip_bundled_artifact("state.db-journal"));
    assert!(should_skip_bundled_artifact("hermes.db-wal"));
    assert!(should_skip_bundled_artifact("hermes.db-shm"));
    assert!(should_skip_bundled_artifact("hermes.db-journal"));
}

#[test]
fn skip_rules_exclude_sqlite_sidecars_inside_nested_profiles() {
    assert!(should_skip_bundled_artifact("profiles/Blacky/hermes.db-wal"));
    assert!(should_skip_bundled_artifact("profiles/Blacky/hermes.db-shm"));
    assert!(should_skip_bundled_artifact("profiles/Blacky/hermes.db-journal"));
    assert!(should_skip_bundled_artifact("profiles/Work/custom.db-wal"));
}

#[test]
fn skip_rules_allow_primary_sqlite_database_files() {
    assert!(!should_skip_bundled_artifact("state.db"));
    assert!(!should_skip_bundled_artifact("hermes.db"));
    assert!(!should_skip_bundled_artifact("profiles/Blacky/hermes.db"));
}

#[test]
fn skip_rules_exclude_transient_user_artifact_directories() {
    for rel in [
        "artifacts/report.md",
        "media/voice.ogg",
        "screenshots/shot1.png",
        "workspace/temp.rs",
        "backups/reinstall-123/SOUL.md",
    ] {
        assert!(
            should_skip_bundled_artifact(rel),
            "expected transient directory file to be skipped: {rel}"
        );
    }
}

#[test]
fn skip_rules_allow_bundled_skills_plugins_and_mcps() {
    for rel in [
        "SOUL.md",
        "AGENTS.md",
        "capability-seed.json",
        "skills/weather-visualizer/SKILL.md",
        "plugins/disk-cleanup/plugin.json",
        "optional-mcps/graphify/manifest.yaml",
    ] {
        assert!(!should_skip_bundled_artifact(rel));
    }
}

#[test]
fn cleanup_stale_old_removes_all_hermes_old_variants_case_insensitively() {
    let tmp = tempfile::tempdir().unwrap();
    for name in [
        "hermes-desktop.12345.old",
        "HERMES.exe.old",
        "rusty-hermes-desktop.old.exe",
        "liblzma-5.dll.999.old",
        "WebView2Loader.dll.42.old",
    ] {
        fs::write(tmp.path().join(name), b"stale").unwrap();
    }
    let removed = cleanup_stale_old_binaries(tmp.path());
    assert_eq!(removed, 5);
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn cleanup_stale_old_preserves_unrelated_old_active_bins_wal_and_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    for keep in [
        "notes.old",
        "custom_tool.old.exe",
        "hermes-desktop.exe",
        "hermes.db-wal",
        "hermes.db-shm",
    ] {
        fs::write(tmp.path().join(keep), b"keep").unwrap();
    }
    fs::create_dir_all(tmp.path().join("hermes-dir.old")).unwrap();
    fs::write(tmp.path().join("hermes-cli.123.old"), b"delete-me").unwrap();

    let removed = cleanup_stale_old_binaries(tmp.path());
    assert_eq!(removed, 1);
    assert!(tmp.path().join("notes.old").is_file());
    assert!(tmp.path().join("custom_tool.old.exe").is_file());
    assert!(tmp.path().join("hermes-desktop.exe").is_file());
    assert!(tmp.path().join("hermes.db-wal").is_file());
    assert!(tmp.path().join("hermes.db-shm").is_file());
    assert!(tmp.path().join("hermes-dir.old").is_dir());
    assert!(!tmp.path().join("hermes-cli.123.old").exists());
}

#[test]
fn cleanup_stale_old_returns_zero_for_missing_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("does_not_exist");
    assert_eq!(cleanup_stale_old_binaries(&missing), 0);
}

// ============================================================================
// Section 5: Manifest & SHA-256 Verification (41..50)
// ============================================================================

#[test]
fn sha256_pinned_piper_voice_hashes_are_valid_distinct_lowercase_hex() {
    for h in [PIPER_VOICE_ONNX_SHA256, PIPER_VOICE_JSON_SHA256] {
        assert!(is_valid_sha256_hex(h));
        assert_eq!(h, h.to_ascii_lowercase());
    }
    assert_ne!(PIPER_VOICE_ONNX_SHA256, PIPER_VOICE_JSON_SHA256);
}

#[test]
fn sha256_is_valid_hex_accepts_valid_and_rejects_malformed() {
    assert!(is_valid_sha256_hex(&"a".repeat(64)));
    assert!(is_valid_sha256_hex(&format!("  {}  ", "F".repeat(64))));
    assert!(!is_valid_sha256_hex(""));
    assert!(!is_valid_sha256_hex(&"a".repeat(63)));
    assert!(!is_valid_sha256_hex(&"a".repeat(65)));
    assert!(!is_valid_sha256_hex(&format!("{}g", "a".repeat(63))));
}

#[test]
fn sha256_compute_matches_nist_standard_test_vectors() {
    assert_eq!(
        compute_sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        compute_sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_verify_bytes_accepts_matching_case_insensitive_digest() {
    let payload = b"Rainbow Hermes installer payload v0.3.2";
    let hex = compute_sha256_hex(payload);
    assert!(verify_sha256_bytes(payload, &hex).is_ok());
    assert!(verify_sha256_bytes(payload, &hex.to_ascii_uppercase()).is_ok());
}

#[test]
fn sha256_verify_bytes_fails_closed_on_tampered_byte_or_bad_hex() {
    let payload = b"authentic bytes";
    let hex = compute_sha256_hex(payload);
    assert!(verify_sha256_bytes(b"authentic byteS", &hex).is_err());
    assert!(verify_sha256_bytes(payload, "not-a-valid-sha256").is_err());
    assert!(verify_sha256_bytes(payload, "").is_err());
}

#[test]
fn manifest_parse_shasums256_handles_standard_and_binary_star_formats() {
    let h1 = compute_sha256_hex(b"file-one");
    let h2 = compute_sha256_hex(b"file-two").to_ascii_uppercase();
    let manifest = format!(
        "# Release checksums\n\n{h1}  hermes-desktop.exe\n{h2} *node-v22.14.0-linux-x64.tar.xz\n"
    );
    assert_eq!(
        parse_shasums256_entry(&manifest, "hermes-desktop.exe").as_deref(),
        Some(h1.as_str())
    );
    assert_eq!(
        parse_shasums256_entry(&manifest, "node-v22.14.0-linux-x64.tar.xz").as_deref(),
        Some(h2.to_ascii_lowercase().as_str())
    );
}

#[test]
fn manifest_parse_shasums256_rejects_traversal_and_malformed_entries() {
    let h = compute_sha256_hex(b"x");
    let manifest = format!("badhash  ok.bin\n{h}  ../evil.bin\n{h}  onlyhash\n");
    assert_eq!(parse_shasums256_entry(&manifest, "ok.bin"), None);
    assert_eq!(parse_shasums256_entry(&manifest, "../evil.bin"), None);
    assert_eq!(parse_shasums256_entry(&manifest, "sub/file.bin"), None);
    assert_eq!(parse_shasums256_entry(&manifest, r"sub\file.bin"), None);
    assert_eq!(parse_shasums256_entry(&manifest, ""), None);
}

#[test]
fn manifest_verify_file_succeeds_for_matching_artifact_in_tempdir() {
    let tmp = tempfile::tempdir().unwrap();
    let data = b"verified-release-archive-bytes";
    fs::write(tmp.path().join("release.zip"), data).unwrap();
    let hash = compute_sha256_hex(data);
    let manifest = format!("{hash}  release.zip\n");

    let verified = verify_manifest_file(tmp.path(), &manifest, "release.zip").unwrap();
    assert_eq!(verified, hash);
}

#[test]
fn manifest_verify_file_fails_closed_on_tampered_artifact() {
    let tmp = tempfile::tempdir().unwrap();
    let expected_hash = compute_sha256_hex(b"original");
    fs::write(tmp.path().join("release.zip"), b"tampered").unwrap();
    let manifest = format!("{expected_hash}  release.zip\n");
    assert!(verify_manifest_file(tmp.path(), &manifest, "release.zip").is_err());
}

#[test]
fn manifest_verify_file_fails_closed_on_missing_file_or_missing_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let h = compute_sha256_hex(b"abc");
    let manifest = format!("{h}  present.bin\n");
    assert!(verify_manifest_file(tmp.path(), &manifest, "present.bin").is_err());
    fs::write(tmp.path().join("unlisted.bin"), b"abc").unwrap();
    assert!(verify_manifest_file(tmp.path(), &manifest, "unlisted.bin").is_err());
}

// ============================================================================
// Section 6: Atomic Rename, Staging & Rollback Invariants (51..60)
// ============================================================================

#[test]
fn atomic_install_fresh_writes_exact_bytes_and_leaves_no_staging_files() {
    let tmp = tempfile::tempdir().unwrap();
    let mut events = Vec::new();
    let (bytes, hot, cleaned) = install_binaries_atomic(
        tmp.path(),
        &[("hermes-a.exe", b"AAAA"), ("hermes-b.exe", b"BBBBBB")],
        &mut |pct, msg| events.push((pct, msg.to_string())),
    )
    .unwrap();

    assert_eq!(bytes, 10);
    assert!(!hot);
    assert_eq!(cleaned, 0);
    assert_eq!(fs::read(tmp.path().join("hermes-a.exe")).unwrap(), b"AAAA");
    assert_eq!(fs::read(tmp.path().join("hermes-b.exe")).unwrap(), b"BBBBBB");
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 2);
    assert_eq!(events.len(), 2);
}

#[test]
fn atomic_install_upgrade_replaces_existing_binaries_and_cleans_temp_old() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("hermes-desktop.exe"), b"v1_desktop").unwrap();
    fs::write(tmp.path().join("hermes.exe"), b"v1_cli").unwrap();

    let (bytes, hot, _) = install_binaries_atomic(
        tmp.path(),
        &[
            ("hermes-desktop.exe", b"v2_desktop_payload"),
            ("hermes.exe", b"v2_cli_payload"),
        ],
        &mut |_, _| {},
    )
    .unwrap();

    assert_eq!(bytes, (b"v2_desktop_payload".len() + b"v2_cli_payload".len()) as u64);
    assert!(!hot);
    assert_eq!(
        fs::read(tmp.path().join("hermes-desktop.exe")).unwrap(),
        b"v2_desktop_payload"
    );
    assert_eq!(fs::read(tmp.path().join("hermes.exe")).unwrap(), b"v2_cli_payload");
    let leftovers: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.contains(".new.") || n.ends_with(".old")
        })
        .collect();
    assert!(leftovers.is_empty(), "unexpected leftovers: {leftovers:?}");
}

#[test]
fn atomic_install_cleans_prior_stale_old_backups_and_reports_count() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("hermes-desktop.111.old"), b"old1").unwrap();
    fs::write(tmp.path().join("rusty-hermes-desktop.old.exe"), b"old2").unwrap();
    fs::write(tmp.path().join("unrelated.old"), b"keep").unwrap();

    let (_, _, cleaned) =
        install_binaries_atomic(tmp.path(), &[("hermes.exe", b"new")], &mut |_, _| {}).unwrap();
    assert_eq!(cleaned, 2);
    assert!(tmp.path().join("unrelated.old").is_file());
    assert!(!tmp.path().join("hermes-desktop.111.old").exists());
    assert!(!tmp.path().join("rusty-hermes-desktop.old.exe").exists());
}

#[test]
fn atomic_install_rolls_back_all_previously_committed_files_on_mid_tx_failure() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("bin1.exe"), b"ORIG_1").unwrap();
    fs::write(tmp.path().join("bin2.exe"), b"ORIG_2").unwrap();
    // Directory at bin3.exe forces phase-2 commit failure after bin1 & bin2 committed!
    fs::create_dir_all(tmp.path().join("bin3.exe")).unwrap();

    let res = install_binaries_atomic(
        tmp.path(),
        &[
            ("bin1.exe", b"NEW_1"),
            ("bin2.exe", b"NEW_2"),
            ("bin3.exe", b"NEW_3"),
        ],
        &mut |_, _| {},
    );
    assert!(res.is_err());
    assert_eq!(fs::read(tmp.path().join("bin1.exe")).unwrap(), b"ORIG_1");
    assert_eq!(fs::read(tmp.path().join("bin2.exe")).unwrap(), b"ORIG_2");
    assert!(tmp.path().join("bin3.exe").is_dir());
}

#[test]
fn atomic_install_cleans_all_staged_new_files_after_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("blocked.exe")).unwrap();

    let res = install_binaries_atomic(
        tmp.path(),
        &[
            ("first.exe", b"111"),
            ("blocked.exe", b"222"),
            ("third.exe", b"333"),
        ],
        &mut |_, _| {},
    );
    assert!(res.is_err());

    let staged: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".new."))
        .collect();
    assert!(staged.is_empty(), "staged files must be removed on rollback: {staged:?}");
}

#[test]
fn atomic_install_rollback_removes_newly_added_files_that_had_no_prior_version() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("second.exe")).unwrap();

    let res = install_binaries_atomic(
        tmp.path(),
        &[("brand_new.exe", b"NEW"), ("second.exe", b"BLOCKED")],
        &mut |_, _| {},
    );
    assert!(res.is_err());
    assert!(
        !tmp.path().join("brand_new.exe").exists(),
        "newly created binary must be removed when transaction rolls back"
    );
}

#[test]
fn atomic_install_progress_percentages_are_monotonic_and_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let mut pcts = Vec::new();
    install_binaries_atomic(
        tmp.path(),
        &[
            ("a.bin", b"1"),
            ("b.bin", b"22"),
            ("c.bin", b"333"),
            ("d.bin", b"4444"),
        ],
        &mut |pct, _| pcts.push(pct),
    )
    .unwrap();
    assert_eq!(pcts.len(), 4);
    for w in pcts.windows(2) {
        assert!(w[0] <= w[1], "progress must be monotonic: {pcts:?}");
    }
    assert!(pcts.iter().all(|&p| p <= 100));
}

#[test]
fn atomic_install_handles_empty_items_list_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let (bytes, hot, cleaned) = install_binaries_atomic(tmp.path(), &[], &mut |_, _| {}).unwrap();
    assert_eq!(bytes, 0);
    assert!(!hot);
    assert_eq!(cleaned, 0);
}

#[test]
fn atomic_install_preserves_unrelated_user_files_across_upgrade_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("user_readme.txt");
    fs::write(&marker, b"KEEP_ME").unwrap();

    install_binaries_atomic(tmp.path(), &[("hermes.exe", b"v1")], &mut |_, _| {}).unwrap();
    assert_eq!(fs::read(&marker).unwrap(), b"KEEP_ME");

    fs::create_dir_all(tmp.path().join("blocked.exe")).unwrap();
    let _ = install_binaries_atomic(
        tmp.path(),
        &[("hermes.exe", b"v2"), ("blocked.exe", b"fail")],
        &mut |_, _| {},
    );
    assert_eq!(fs::read(&marker).unwrap(), b"KEEP_ME");
    assert_eq!(fs::read(tmp.path().join("hermes.exe")).unwrap(), b"v1");
}

#[test]
fn atomic_install_fails_cleanly_when_target_directory_does_not_exist() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("nonexistent_dir");
    let res = install_binaries_atomic(&missing, &[("hermes.exe", b"abc")], &mut |_, _| {});
    assert!(res.is_err());
    assert!(!missing.exists());
}

// ============================================================================
// Section 7: CLI Argument Parsing, Remote Security & Shell Escaping (61..72)
// ============================================================================

#[test]
fn cli_parse_args_defaults_all_flags_false_and_options_none() {
    let a = parse_args(&str_args(&["hermes-installer"]));
    assert_eq!(a.remote_token, None);
    assert_eq!(a.server, None);
    assert_eq!(a.install_dir, None);
    assert_eq!(a.wait_pid, None);
    assert!(!a.with_python);
    assert!(!a.with_node);
    assert!(!a.with_voice);
    assert!(!a.with_graphify);
    assert!(!a.with_wireshark);
    assert!(!a.with_ghidra);
    assert!(!a.no_extras);
    assert!(!a.no_shortcut);
    assert!(!a.restart_desktop);
    assert!(!a.cli_mode);
    assert!(!a.gui_mode);
    assert!(!a.show_version);
}

#[test]
fn cli_parse_args_extracts_core_install_and_lifecycle_flags() {
    let a = parse_args(&str_args(&[
        "hermes-installer",
        "--dir",
        r"D:\Custom\Hermes",
        "--no-extras",
        "--no-shortcut",
        "--wait-pid",
        "8192",
        "--restart-desktop",
        "--cli",
    ]));
    assert_eq!(a.install_dir, Some(PathBuf::from(r"D:\Custom\Hermes")));
    assert!(a.no_extras);
    assert!(a.no_shortcut);
    assert_eq!(a.wait_pid, Some(8192));
    assert!(a.restart_desktop);
    assert!(a.cli_mode);
    assert!(!a.gui_mode);
}

#[test]
fn cli_parse_args_extracts_all_optional_toolchain_flags_and_whisper_alias() {
    let a = parse_args(&str_args(&[
        "prog",
        "--with-python",
        "--with-node",
        "--with-voice",
        "--with-graphify",
        "--with-wireshark",
        "--with-ghidra",
        "--gui",
    ]));
    assert!(a.with_python);
    assert!(a.with_node);
    assert!(a.with_voice);
    assert!(a.with_graphify);
    assert!(a.with_wireshark);
    assert!(a.with_ghidra);
    assert!(a.gui_mode);

    let alias = parse_args(&str_args(&["prog", "--with-whisper"]));
    assert!(alias.with_voice);
}

#[test]
fn cli_parse_args_handles_version_long_and_short_flags() {
    assert!(parse_args(&str_args(&["prog", "--version"])).show_version);
    assert!(parse_args(&str_args(&["prog", "-V"])).show_version);
}

#[test]
fn cli_parse_args_rejects_zero_invalid_wait_pid_and_dangling_value_flags() {
    assert_eq!(
        parse_args(&str_args(&["prog", "--wait-pid", "0"])).wait_pid,
        None
    );
    assert_eq!(
        parse_args(&str_args(&["prog", "--wait-pid", "-5"])).wait_pid,
        None
    );
    assert_eq!(
        parse_args(&str_args(&["prog", "--wait-pid", "not-a-pid"])).wait_pid,
        None
    );
    assert_eq!(parse_args(&str_args(&["prog", "--dir"])).install_dir, None);
    assert_eq!(
        parse_args(&str_args(&["prog", "--remote-token"])).remote_token,
        None
    );
    assert_eq!(parse_args(&str_args(&["prog", "--server"])).server, None);
}

#[test]
fn security_validate_remote_server_url_accepts_https_and_loopback_http() {
    assert_eq!(
        validate_remote_server_url("https://hermes.example.com:8443/").unwrap(),
        "https://hermes.example.com:8443"
    );
    assert_eq!(
        validate_remote_server_url("http://127.0.0.1:8808/").unwrap(),
        "http://127.0.0.1:8808"
    );
    assert_eq!(
        validate_remote_server_url("http://localhost:8808").unwrap(),
        "http://localhost:8808"
    );
    assert_eq!(
        validate_remote_server_url("http://[::1]:8808").unwrap(),
        "http://[::1]:8808"
    );
}

#[test]
fn security_validate_remote_server_url_blocks_insecure_remote_creds_and_injections() {
    for bad in [
        "",
        "ftp://hermes.example.com",
        "javascript:alert(1)",
        "http://remote.example.com:8808",
        "https://admin:pw@hermes.example.com",
        "https://hermes.example.com/a;whoami",
        "https://hermes.example.com/a|calc",
        "https://hermes.example.com/a'b",
        "https://hermes.example.com/\u{2019}calc",
        "https://hermes.example.com/a\nb",
        "https://",
    ] {
        assert!(
            validate_remote_server_url(bad).is_err(),
            "expected remote URL rejection for {bad:?}"
        );
    }
}

#[test]
fn security_validate_remote_token_enforces_charset_and_length_bounds() {
    assert_eq!(
        validate_remote_token("  tok_ABC-123.xyz  ").unwrap(),
        "tok_ABC-123.xyz"
    );
    assert!(validate_remote_token(&"a".repeat(256)).is_ok());
    assert!(validate_remote_token(&"a".repeat(257)).is_err());
    for bad in ["", "   ", "tok with space", "tok;calc", "tok'x", "tok\u{2019}x", "a/b"] {
        assert!(
            validate_remote_token(bad).is_err(),
            "expected remote token rejection for {bad:?}"
        );
    }
}

#[test]
fn security_escape_ps_single_quoted_handles_ascii_and_unicode_quotes() {
    assert_eq!(escape_ps_single_quoted("plain_path"), "plain_path");
    assert_eq!(escape_ps_single_quoted("O'Brien"), "O''Brien");
    assert_eq!(
        escape_ps_single_quoted("\u{2018}\u{2019}\u{201a}\u{201b}"),
        "\u{2018}\u{2018}\u{2019}\u{2019}\u{201a}\u{201a}\u{201b}\u{201b}"
    );
}

#[test]
fn security_desktop_entry_and_sanitizer_neutralize_control_chars() {
    assert_eq!(sanitize_desktop_field("ab\r\nc\0\x1bd"), "abcd");
    let entry = render_linux_desktop_entry(
        Path::new("/opt/hermes/bin/hermes-desktop\nExec=pwn"),
        Path::new("/opt/hermes\r\nHidden=true"),
        "icon\nName=Evil",
    );
    assert_eq!(entry.lines().count(), 10);
    assert!(!entry.contains('\r'));
    assert!(!entry.lines().any(|l| l == "Exec=pwn" || l == "Hidden=true" || l == "Name=Evil"));
}

#[test]
fn shell_path_block_and_node_version_parser_enforce_invariants() {
    assert_eq!(
        parse_node_version_output("  v22.14.0\r\n").as_deref(),
        Some("v22.14.0")
    );
    assert_eq!(parse_node_version_output("v22 14"), None);
    assert_eq!(parse_node_version_output("22.14.0"), None);

    let first = upsert_shell_path_block(
        "export FOO=1\n",
        &[
            PathBuf::from("/opt/hermes/bin"),
            PathBuf::from("/opt/hermes/bin"),
            PathBuf::from("/opt/$HOME/`id`"),
        ],
    );
    assert_eq!(first.matches("/opt/hermes/bin").count(), 2); // case match + export
    assert!(first.contains("\\$HOME"));
    assert!(first.contains("\\`id\\`"));
    let second = upsert_shell_path_block(&first, &[PathBuf::from("/opt/hermes/bin")]);
    assert_eq!(second.matches("# >>> rusty-hermes PATH >>>").count(), 1);
    assert!(second.contains("export FOO=1"));
}

#[test]
fn cli_binary_version_and_invalid_remote_token_exit_safely() {
    let ver_out = Command::new(installer_exe())
        .arg("-V")
        .output()
        .expect("spawn hermes-installer -V");
    assert!(ver_out.status.success());
    assert!(
        String::from_utf8_lossy(&ver_out.stdout).contains(&format!("v{APP_VERSION}")),
        "stdout: {}",
        String::from_utf8_lossy(&ver_out.stdout)
    );

    let bad_tok = Command::new(installer_exe())
        .args(["--remote-token", "bad;injection", "--server", "http://127.0.0.1:8808"])
        .output()
        .expect("spawn hermes-installer with invalid token");
    assert!(
        !bad_tok.status.success(),
        "invalid remote token must fail closed with non-zero exit"
    );
}

// ============================================================================
// Section 8: Guided Security Setup Wizard (UX-2)
// ============================================================================

#[test]
fn ux2_parse_args_handles_guided_security_setup_flags() {
    let a = parse_args(&str_args(&[
        "hermes-installer.exe",
        "--security-profile",
        "strict",
        "--sandbox-backend",
        "wsl-bwrap",
        "--prompt-guard-fail-closed",
        "--setup-wsl-bwrap",
    ]));
    assert_eq!(a.security_profile.as_deref(), Some("strict"));
    assert_eq!(a.sandbox_backend.as_deref(), Some("wsl_bwrap"));
    assert!(a.prompt_guard_fail_closed);
    assert!(a.setup_wsl_bwrap);
    assert!(!a.no_security_setup);

    let b = parse_args(&str_args(&[
        "hermes-installer",
        "--security-profile=enterprise",
        "--sandbox-backend=bubblewrap",
        "--no-security-setup",
    ]));
    assert_eq!(b.security_profile.as_deref(), Some("strict"));
    assert_eq!(b.sandbox_backend.as_deref(), Some("bwrap"));
    assert!(b.no_security_setup);

    assert_eq!(normalize_security_profile("paranoid"), "strict");
    assert_eq!(normalize_security_profile("unknown"), "standard");
    assert_eq!(normalize_sandbox_backend("docker"), "docker");
    assert_eq!(normalize_sandbox_backend("bogus"), "auto");
}

#[test]
fn ux2_host_security_readiness_recommends_strongest_backend_per_platform() {
    let win_wsl = HostSecurityReadiness {
        os: "windows".to_string(),
        wsl2_available: true,
        wsl_bwrap_available: true,
        bwrap_available: false,
        docker_available: true,
        podman_available: false,
        landlock_available: false,
        prompt_guard_22m_installed: false,
        prompt_guard_86m_installed: true,
    };
    assert_eq!(win_wsl.recommended_sandbox_backend(), "wsl_bwrap");
    assert!(win_wsl.has_namespace_isolation());
    assert!(win_wsl.summary_line().contains("WSL2+bwrap"));
    assert!(win_wsl.summary_line().contains("Empfehlung: wsl_bwrap"));

    let win_docker = HostSecurityReadiness {
        wsl_bwrap_available: false,
        ..win_wsl.clone()
    };
    assert_eq!(win_docker.recommended_sandbox_backend(), "docker");
    assert!(win_docker.has_namespace_isolation());
    assert!(win_docker.summary_line().contains("bwrap fehlt"));

    let win_os_only = HostSecurityReadiness {
        wsl2_available: false,
        docker_available: false,
        prompt_guard_86m_installed: false,
        ..win_docker
    };
    assert_eq!(win_os_only.recommended_sandbox_backend(), "os");
    assert!(!win_os_only.has_namespace_isolation());

    let linux_bwrap = HostSecurityReadiness {
        os: "linux".to_string(),
        wsl2_available: false,
        wsl_bwrap_available: false,
        bwrap_available: true,
        docker_available: true,
        podman_available: false,
        landlock_available: true,
        prompt_guard_22m_installed: true,
        prompt_guard_86m_installed: false,
    };
    assert_eq!(linux_bwrap.recommended_sandbox_backend(), "bwrap");
    assert!(linux_bwrap.has_namespace_isolation());
    assert!(linux_bwrap.summary_line().contains("Landlock"));
    assert!(linux_bwrap.summary_line().contains("Empfehlung: bwrap"));
}

#[test]
fn ux2_security_setup_plan_prevents_offline_or_os_bricking_and_uses_rusty_hermes_cli() {
    let win_os_offline = HostSecurityReadiness {
        os: "windows".to_string(),
        wsl2_available: false,
        wsl_bwrap_available: false,
        bwrap_available: false,
        docker_available: false,
        podman_available: false,
        landlock_available: false,
        prompt_guard_22m_installed: false,
        prompt_guard_86m_installed: false,
    };
    let strict_plan = SecuritySetupPlan {
        configure_sandbox: true,
        profile: "strict".to_string(),
        sandbox_backend: "auto".to_string(),
        prompt_guard_fail_closed: true,
        allow_session_live_lease: false,
        setup_wsl_bwrap: false,
        build_sandbox_image: false,
        windows_restricted_token: true,
    };

    // Strict requested on OS-only host without Prompt Guard weights -> safe downgrade + actionable hints
    let (eff_prof, prof_warn) = strict_plan.effective_profile(&win_os_offline);
    assert_eq!(eff_prof, "standard");
    assert!(prof_warn.as_deref().is_some_and(|w| w.contains("rusty_hermes config set security.profile strict")));

    let (eff_fc, fc_warn) = strict_plan.effective_fail_closed(&win_os_offline);
    assert!(!eff_fc);
    assert!(fc_warn.as_deref().is_some_and(|w| w.contains("rusty_hermes security prompt-guard download")));

    let pairs_offline = strict_plan.config_pairs(&win_os_offline);
    assert!(pairs_offline.contains(&("permissions.sandbox_mode", "project".to_string())));
    assert!(pairs_offline.contains(&("permissions.sandbox_backend", "os".to_string())));
    assert!(pairs_offline.contains(&("permissions.windows_restricted_token", "true".to_string())));
    assert!(pairs_offline.contains(&("security.profile", "standard".to_string())));
    assert!(pairs_offline.contains(&("security.prompt_guard.fail_closed", "false".to_string())));
    assert!(!pairs_offline.iter().any(|(k, _)| *k == "mcp.sandbox_backend"));

    let report = strict_plan
        .format_security_setup_report(&win_os_offline, pairs_offline.len(), None)
        .join("\n");
    assert!(report.contains("rusty_hermes security audit"));
    assert!(report.contains("rusty_hermes config set permissions.sandbox_backend wsl_bwrap"));
    assert!(
        !report.contains("`hermes ") && !report.contains(": hermes "),
        "Report must never suggest stale `hermes` CLI binary name: {report}"
    );

    // Same strict plan on Windows host with WSL2+bwrap & Prompt Guard 2 86M -> full strict + MCP sandbox
    let win_ready = HostSecurityReadiness {
        wsl2_available: true,
        wsl_bwrap_available: true,
        prompt_guard_86m_installed: true,
        ..win_os_offline
    };
    let (eff_prof_ok, prof_warn_ok) = strict_plan.effective_profile(&win_ready);
    assert_eq!(eff_prof_ok, "strict");
    assert!(prof_warn_ok.is_none());
    let (eff_fc_ok, fc_warn_ok) = strict_plan.effective_fail_closed(&win_ready);
    assert!(eff_fc_ok);
    assert!(fc_warn_ok.is_none());

    let pairs_ready = strict_plan.config_pairs(&win_ready);
    assert!(pairs_ready.contains(&("permissions.sandbox_backend", "wsl_bwrap".to_string())));
    assert!(pairs_ready.contains(&("mcp.sandbox_backend", "wsl_bwrap".to_string())));
    assert!(pairs_ready.contains(&("security.profile", "strict".to_string())));
    assert!(pairs_ready.contains(&("security.prompt_guard.fail_closed", "true".to_string())));
    assert!(pairs_ready.contains(&("security.allow_session_live_lease", "false".to_string())));

    // v0.5.6: Strict + Live-PC-Lease Opt-In & concise profile/backend explanations
    let strict_lease_plan = SecuritySetupPlan {
        allow_session_live_lease: true,
        sandbox_backend: "wsl_bwrap".to_string(),
        ..strict_plan
    };
    let pairs_lease = strict_lease_plan.config_pairs(&win_ready);
    assert!(pairs_lease.contains(&("permissions.sandbox_backend", "wsl_bwrap".to_string())));
    assert!(pairs_lease.contains(&("security.profile", "strict".to_string())));
    assert!(pairs_lease.contains(&("security.allow_session_live_lease", "true".to_string())));

    let parsed = parse_args(&[
        "hermes-installer".into(),
        "--security-profile".into(),
        "strict".into(),
        "--sandbox-backend".into(),
        "wsl_bwrap".into(),
        "--allow-live-lease".into(),
    ]);
    assert_eq!(parsed.security_profile.as_deref(), Some("strict"));
    assert_eq!(parsed.sandbox_backend.as_deref(), Some("wsl_bwrap"));
    assert!(parsed.allow_session_live_lease);

    let expl = describe_security_profile_choice("strict_lease", "wsl_bwrap", &win_ready);
    assert!(expl.contains("Strict + Live-Lease") && expl.contains("WSL2 bubblewrap"));

    // v0.5.10: --build-sandbox-image flag and Docker dev-image explanation/report
    let parsed_img = parse_args(&[
        "hermes-installer".into(),
        "--sandbox-backend".into(),
        "docker".into(),
        "--build-sandbox-image".into(),
    ]);
    assert_eq!(parsed_img.sandbox_backend.as_deref(), Some("docker"));
    assert!(parsed_img.build_sandbox_image);

    let win_docker = HostSecurityReadiness {
        wsl2_available: false,
        wsl_bwrap_available: false,
        docker_available: true,
        ..win_ready.clone()
    };
    let docker_expl = describe_security_profile_choice("standard", "docker", &win_docker);
    assert!(docker_expl.contains("hermes-sandbox:dev"));
    let docker_report = strict_lease_plan
        .format_security_setup_report_with_image(
            &win_docker,
            2,
            None,
            Some("hermes-sandbox:dev gebaut ✔"),
        )
        .join("\n");
    assert!(docker_report.contains("Sandbox-Image: hermes-sandbox:dev gebaut ✔"));
}
