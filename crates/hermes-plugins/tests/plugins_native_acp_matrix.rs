//! Comprehensive integration matrix for `hermes-plugins` (A-15g + manifest + ACP).
//! Covers `disk_cleanup`, `security_guidance`, `manifest`, `AcpAdapter`, and `PluginManager`.

use std::fs;
use std::path::Path;

use hermes_plugins::manifest::{
    PluginKind, classify_kind, detect_upstream_kind_from_source, discover_plugins,
    parse_manifest_text,
};
use hermes_plugins::native_plugins::disk_cleanup::{
    ALLOWED_CATEGORIES, DiskCleanupStore, execute_slash_command as disk_slash, guess_category,
    is_safe_cleanup_path,
};
use hermes_plugins::native_plugins::security_guidance::{
    BUILTIN_RULES, execute_slash_command as sec_slash, format_advisory_banner,
    scan_content_for_advisories, scan_tool_call,
};
use hermes_plugins::{AcpAdapter, AcpMessage, PluginManager, PluginManifest};
use serde_json::json;

// ── 1. disk_cleanup safe-path containment (30 tests) ────────────────────────

#[test]
fn safe_path_allows_scratch_file() {
    let home = tempfile::tempdir().unwrap();
    let p = home.path().join("scratch/report.txt");
    assert!(is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_allows_tmp_file() {
    let home = tempfile::tempdir().unwrap();
    let p = home.path().join("tmp/work/out.log");
    assert!(is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_allows_disk_cleanup_subdir_file() {
    let home = tempfile::tempdir().unwrap();
    let p = home.path().join("disk-cleanup/staging/blob.bin");
    assert!(is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_allows_os_temp_hermes_prefixed_dir() {
    let home = tempfile::tempdir().unwrap();
    let p = std::env::temp_dir().join("hermes-test-run-42/artifact.tmp");
    assert!(is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_denies_os_temp_without_hermes_prefix() {
    let home = tempfile::tempdir().unwrap();
    let p = std::env::temp_dir().join("other-app/artifact.tmp");
    assert!(!is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_denies_os_temp_hermes_root_itself() {
    let home = tempfile::tempdir().unwrap();
    let p = std::env::temp_dir().join("hermes-only-root");
    assert!(!is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_denies_allowed_root_dir_itself() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("tmp"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("scratch"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("disk-cleanup"), home.path()));
}

#[test]
fn safe_path_denies_tracked_json_itself() {
    let home = tempfile::tempdir().unwrap();
    let p = home.path().join("disk-cleanup/tracked.json");
    assert!(!is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_denies_parent_dir_traversal() {
    let home = tempfile::tempdir().unwrap();
    let p = home.path().join("tmp/../hermes.db");
    assert!(!is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_denies_nested_parent_dir_traversal() {
    let home = tempfile::tempdir().unwrap();
    let p = home.path().join("scratch/a/../../secret.txt");
    assert!(!is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn safe_path_denies_db_extension() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/state.db"), home.path()));
}

#[test]
fn safe_path_denies_db_wal_extension() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/state.db-wal"), home.path()));
}

#[test]
fn safe_path_denies_db_shm_extension() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/state.db-shm"), home.path()));
}

#[test]
fn safe_path_denies_sqlite_extension() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/cache.sqlite"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/cache.sqlite3"), home.path()));
}

#[test]
fn safe_path_denies_vault_extension() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/auth.vault"), home.path()));
}

#[test]
fn safe_path_denies_dot_env() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/.env"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/.env.local"), home.path()));
}

#[test]
fn safe_path_denies_soul_md() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/SOUL.md"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/soul.md"), home.path()));
}

#[test]
fn safe_path_denies_agents_md() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/AGENTS.md"), home.path()));
}

#[test]
fn safe_path_denies_memory_md() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/MEMORY.md"), home.path()));
}

#[test]
fn safe_path_denies_user_md() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/USER.md"), home.path()));
}

#[test]
fn safe_path_denies_logs_subdir() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("logs/app.log"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/logs/app.log"), home.path()));
}

#[test]
fn safe_path_denies_profiles_subdir() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("profiles/default/a.txt"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/profiles/a.txt"), home.path()));
}

#[test]
fn safe_path_denies_skills_subdir() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("skills/my-skill/SKILL.md"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/skills/a.txt"), home.path()));
}

#[test]
fn safe_path_denies_plugins_subdir() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("plugins/p/plugin.yaml"), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("scratch/plugins/a.txt"), home.path()));
}

#[test]
fn safe_path_denies_home_root_file() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&home.path().join("config.yaml"), home.path()));
}

#[test]
fn safe_path_denies_arbitrary_outside_path() {
    let home = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(&other.path().join("important.txt"), home.path()));
}

#[test]
fn safe_path_denies_empty_paths() {
    let home = tempfile::tempdir().unwrap();
    assert!(!is_safe_cleanup_path(Path::new(""), home.path()));
    assert!(!is_safe_cleanup_path(&home.path().join("tmp/a.txt"), Path::new("")));
}

#[test]
fn safe_path_denies_nul_byte() {
    let home = tempfile::tempdir().unwrap();
    let p = home.path().join("tmp/bad\0name.txt");
    assert!(!is_safe_cleanup_path(&p, home.path()));
}

#[test]
fn allowed_categories_has_all_seven_entries() {
    assert_eq!(
        ALLOWED_CATEGORIES,
        &[
            "temp",
            "test",
            "research",
            "download",
            "chrome-profile",
            "cron-output",
            "other"
        ]
    );
}

#[test]
fn guess_category_detects_all_patterns() {
    assert_eq!(guess_category(Path::new("/a/chrome-profile-1/data")), Some("chrome-profile"));
    assert_eq!(guess_category(Path::new("/a/cron-output/job.txt")), Some("cron-output"));
    assert_eq!(guess_category(Path::new("/a/downloads/file.zip")), Some("download"));
    assert_eq!(guess_category(Path::new("/a/research/paper.html")), Some("research"));
    assert_eq!(guess_category(Path::new("/a/test-run/out.txt")), Some("test"));
    assert_eq!(guess_category(Path::new("/a/scratch/work.txt")), Some("temp"));
    assert_eq!(guess_category(Path::new("/a/plain/readme.bin")), None);
}

// ── 2. disk_cleanup store & slash command lifecycle (16 tests) ──────────────

#[test]
fn store_empty_status_message() {
    let home = tempfile::tempdir().unwrap();
    let store = DiskCleanupStore::load(home.path());
    assert!(store.status().contains("no tracked paths"));
}

#[test]
fn store_track_persists_json_and_reloads() {
    let home = tempfile::tempdir().unwrap();
    let f = home.path().join("tmp/item.tmp");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(&f, b"hello").unwrap();

    let mut store = DiskCleanupStore::load(home.path());
    store.track(&f, "temp").unwrap();
    assert!(store.store_path().is_file());

    let reloaded = DiskCleanupStore::load(home.path());
    assert_eq!(reloaded.entries().len(), 1);
    assert_eq!(reloaded.entries()[0].category, "temp");
}

#[test]
fn store_track_rejects_invalid_category() {
    let home = tempfile::tempdir().unwrap();
    let f = home.path().join("tmp/item.tmp");
    let mut store = DiskCleanupStore::load(home.path());
    assert!(store.track(&f, "bogus-category").is_err());
}

#[test]
fn store_track_rejects_unsafe_path() {
    let home = tempfile::tempdir().unwrap();
    let f = home.path().join("hermes.db");
    let mut store = DiskCleanupStore::load(home.path());
    assert!(store.track(&f, "temp").is_err());
}

#[test]
fn store_track_updates_category_on_duplicate_path() {
    let home = tempfile::tempdir().unwrap();
    let f = home.path().join("scratch/data.bin");
    let mut store = DiskCleanupStore::load(home.path());
    store.track(&f, "temp").unwrap();
    store.track(&f, "research").unwrap();
    assert_eq!(store.entries().len(), 1);
    assert_eq!(store.entries()[0].category, "research");
}

#[test]
fn store_forget_removes_entry_and_persists() {
    let home = tempfile::tempdir().unwrap();
    let f = home.path().join("scratch/data.bin");
    let mut store = DiskCleanupStore::load(home.path());
    store.track(&f, "temp").unwrap();
    assert!(store.forget(&f));
    assert!(!store.forget(&f));
    assert!(DiskCleanupStore::load(home.path()).entries().is_empty());
}

#[test]
fn store_status_reports_present_and_missing_items() {
    let home = tempfile::tempdir().unwrap();
    let present = home.path().join("tmp/present.txt");
    let missing = home.path().join("tmp/missing.txt");
    fs::create_dir_all(present.parent().unwrap()).unwrap();
    fs::write(&present, b"12345").unwrap();

    let mut store = DiskCleanupStore::load(home.path());
    store.track(&present, "temp").unwrap();
    store.track(&missing, "test").unwrap();

    let status = store.status();
    assert!(status.contains("present"));
    assert!(status.contains("missing"));
    assert!(status.contains("5 bytes"));
}

#[test]
fn store_dry_run_separates_auto_and_prompt_without_deleting() {
    let home = tempfile::tempdir().unwrap();
    let auto_f = home.path().join("tmp/a.tmp");
    let prompt_f = home.path().join("scratch/research.txt");
    fs::create_dir_all(auto_f.parent().unwrap()).unwrap();
    fs::create_dir_all(prompt_f.parent().unwrap()).unwrap();
    fs::write(&auto_f, b"abcdef").unwrap();
    fs::write(&prompt_f, b"12345678").unwrap();

    let mut store = DiskCleanupStore::load(home.path());
    store.track(&auto_f, "temp").unwrap();
    store.track(&prompt_f, "research").unwrap();

    let report = store.dry_run();
    assert!(report.contains("1 auto-cleanable (6 bytes)"));
    assert!(report.contains("1 prompt-required"));
    assert!(auto_f.is_file());
    assert!(prompt_f.is_file());
}

#[test]
fn store_quick_deletes_temp_and_test_preserves_research() {
    let home = tempfile::tempdir().unwrap();
    let temp_f = home.path().join("tmp/t1.tmp");
    let test_f = home.path().join("scratch/t2.out");
    let research_f = home.path().join("scratch/r1.txt");
    fs::create_dir_all(temp_f.parent().unwrap()).unwrap();
    fs::create_dir_all(test_f.parent().unwrap()).unwrap();
    fs::write(&temp_f, b"aaa").unwrap();
    fs::write(&test_f, b"bbbb").unwrap();
    fs::write(&research_f, b"keep-me").unwrap();

    let mut store = DiskCleanupStore::load(home.path());
    store.track(&temp_f, "temp").unwrap();
    store.track(&test_f, "test").unwrap();
    store.track(&research_f, "research").unwrap();

    let report = store.quick();
    assert!(report.contains("removed 2 item(s)"));
    assert!(report.contains("freed 7 bytes"));
    assert!(!temp_f.exists());
    assert!(!test_f.exists());
    assert!(research_f.is_file());
    assert_eq!(store.entries().len(), 1);
}

#[test]
fn store_quick_prunes_empty_safe_subdirectories() {
    let home = tempfile::tempdir().unwrap();
    let empty_sub = home.path().join("tmp/empty-nest/leaf");
    fs::create_dir_all(&empty_sub).unwrap();
    let mut store = DiskCleanupStore::load(home.path());
    let report = store.quick();
    assert!(report.contains("pruned 2 empty dir(s)"));
    assert!(!home.path().join("tmp/empty-nest").exists());
}

#[test]
fn store_deep_runs_quick_and_lists_prompt_required() {
    let home = tempfile::tempdir().unwrap();
    let temp_f = home.path().join("tmp/t.tmp");
    let dl_f = home.path().join("scratch/archive.zip");
    fs::create_dir_all(temp_f.parent().unwrap()).unwrap();
    fs::create_dir_all(dl_f.parent().unwrap()).unwrap();
    fs::write(&temp_f, b"xx").unwrap();
    fs::write(&dl_f, b"yyyy").unwrap();

    let mut store = DiskCleanupStore::load(home.path());
    store.track(&temp_f, "temp").unwrap();
    store.track(&dl_f, "download").unwrap();

    let report = store.deep();
    assert!(report.contains("removed 1 item(s)"));
    assert!(report.contains("1 prompt-required item(s)"));
    assert!(report.contains("download"));
    assert!(!temp_f.exists());
    assert!(dl_f.is_file());
}

#[test]
fn store_deep_clean_state_reports_none_remaining() {
    let home = tempfile::tempdir().unwrap();
    let mut store = DiskCleanupStore::load(home.path());
    let report = store.deep();
    assert!(report.contains("no prompt-required items remaining"));
}

#[test]
fn slash_command_track_status_dry_run_quick_forget() {
    let home = tempfile::tempdir().unwrap();
    let f = home.path().join("scratch/test-artifact.txt");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(&f, b"data").unwrap();
    let p_str = f.to_string_lossy().to_string();

    let tracked = disk_slash(&["track", &p_str], home.path());
    assert!(tracked.contains("tracked"));
    assert!(tracked.contains("[test]"));

    assert!(disk_slash(&["status"], home.path()).contains("1 tracked item(s)"));
    assert!(disk_slash(&["dry-run"], home.path()).contains("1 auto-cleanable"));
    assert!(disk_slash(&["quick"], home.path()).contains("removed 1 item(s)"));
    assert!(!f.exists());
    assert!(disk_slash(&["forget", &p_str], home.path()).contains("not tracked"));
}

#[test]
fn slash_command_track_missing_path_returns_usage() {
    let home = tempfile::tempdir().unwrap();
    assert!(disk_slash(&["track"], home.path()).contains("usage:"));
}

#[test]
fn slash_command_forget_missing_path_returns_usage() {
    let home = tempfile::tempdir().unwrap();
    assert!(disk_slash(&["forget"], home.path()).contains("usage:"));
}

#[test]
fn slash_command_unknown_subcommand_lists_available() {
    let home = tempfile::tempdir().unwrap();
    let resp = disk_slash(&["explode"], home.path());
    assert!(resp.contains("unknown disk-cleanup subcommand"));
    assert!(resp.contains("dry-run"));
}

// ── 3. security_guidance vulnerability rules & false-positive checks (44 tests) ─

#[test]
fn sec_detects_github_actions_workflow_by_path() {
    let adv = scan_content_for_advisories(
        "name: CI\non: pull_request\njobs:\n  t:\n    steps:\n      - run: echo hi",
        Some(".github/workflows/ci.yml"),
    );
    assert!(adv.iter().any(|a| a.rule_id == "github_actions_workflow"));
}

#[test]
fn sec_detects_github_actions_untrusted_expression_without_hint() {
    let adv = scan_content_for_advisories(
        "run: echo \"${{ github.event.issue.title }}\"",
        None,
    );
    assert!(adv.iter().any(|a| a.rule_id == "github_actions_workflow"));
}

#[test]
fn sec_detects_child_process_exec() {
    let adv = scan_content_for_advisories("child_process.exec(`ls ${dir}`)", Some("app.js"));
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_js"));
}

#[test]
fn sec_detects_exec_sync() {
    let adv = scan_content_for_advisories("const out = execSync(userCmd);", Some("run.ts"));
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_js"));
}

#[test]
fn sec_detects_bare_exec_in_js_file() {
    let adv = scan_content_for_advisories("exec(cmd, cb);", Some("script.mjs"));
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_js"));
}

#[test]
fn sec_detects_os_system() {
    let adv = scan_content_for_advisories("os.system('rm -rf ' + target)", Some("clean.py"));
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_python"));
}

#[test]
fn sec_detects_from_os_import_system() {
    let adv = scan_content_for_advisories("from os import system\nsystem(cmd)", Some("a.py"));
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_python"));
}

#[test]
fn sec_detects_subprocess_run_shell_true() {
    let adv = scan_content_for_advisories("subprocess.run(cmd, shell=True)", Some("a.py"));
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_python"));
}

#[test]
fn sec_detects_subprocess_popen_shell_true_spaced() {
    let adv = scan_content_for_advisories("subprocess.Popen(cmd, shell = True)", Some("a.py"));
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_python"));
}

#[test]
fn sec_allows_safe_subprocess_run_list() {
    let adv = scan_content_for_advisories("subprocess.run(['ls', user_dir], check=True)", Some("a.py"));
    assert!(adv.is_empty(), "unexpected advisories: {adv:?}");
}

#[test]
fn sec_detects_go_exec_command_sh() {
    let adv = scan_content_for_advisories(
        r#"exec.Command("sh", "-c", "ping " + host)"#,
        Some("main.go"),
    );
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_go"));
}

#[test]
fn sec_detects_go_exec_command_bin_bash() {
    let adv = scan_content_for_advisories(
        r#"exec.Command("/bin/bash", "-c", userCmd)"#,
        Some("main.go"),
    );
    assert!(adv.iter().any(|a| a.rule_id == "command_injection_go"));
}

#[test]
fn sec_allows_safe_go_exec_command() {
    let adv = scan_content_for_advisories(r#"exec.Command("git", "status")"#, Some("main.go"));
    assert!(adv.is_empty());
}

#[test]
fn sec_detects_bare_eval() {
    let adv = scan_content_for_advisories("const r = eval(userInput);", Some("calc.js"));
    assert!(adv.iter().any(|a| a.rule_id == "dynamic_code_execution"));
}

#[test]
fn sec_ignores_model_dot_eval() {
    let adv = scan_content_for_advisories("model.eval()\nwith torch.no_grad(): pass", Some("train.py"));
    assert!(adv.is_empty(), "model.eval() must not false-positive: {adv:?}");
}

#[test]
fn sec_ignores_eval_in_markdown_docs() {
    let adv = scan_content_for_advisories("Never call eval(x) in production.", Some("README.md"));
    assert!(adv.is_empty(), "docs should skip eval rule: {adv:?}");
}

#[test]
fn sec_detects_python_exec() {
    let adv = scan_content_for_advisories("exec(untrusted_code)", Some("runner.py"));
    assert!(adv.iter().any(|a| a.rule_id == "dynamic_code_execution"));
}

#[test]
fn sec_detects_new_function() {
    let adv = scan_content_for_advisories("const fn = new Function('a', body);", Some("a.js"));
    assert!(adv.iter().any(|a| a.rule_id == "dynamic_code_execution"));
}

#[test]
fn sec_detects_pickle_loads() {
    let adv = scan_content_for_advisories("obj = pickle.loads(payload)", Some("load.py"));
    assert!(adv.iter().any(|a| a.rule_id == "unsafe_deserialization"));
}

#[test]
fn sec_detects_cloudpickle_and_joblib() {
    assert!(scan_content_for_advisories("cloudpickle.loads(b)", Some("a.py"))
        .iter()
        .any(|a| a.rule_id == "unsafe_deserialization"));
    assert!(scan_content_for_advisories("joblib.load(path)", Some("a.py"))
        .iter()
        .any(|a| a.rule_id == "unsafe_deserialization"));
}

#[test]
fn sec_detects_numpy_allow_pickle_true() {
    let adv = scan_content_for_advisories("np.load('x.npy', allow_pickle=True)", Some("a.py"));
    assert!(adv.iter().any(|a| a.rule_id == "unsafe_deserialization"));
}

#[test]
fn sec_detects_yaml_load_without_safe_loader() {
    let adv = scan_content_for_advisories("cfg = yaml.load(raw, Loader=yaml.Loader)", Some("a.py"));
    assert!(adv.iter().any(|a| a.rule_id == "unsafe_deserialization"));
}

#[test]
fn sec_allows_yaml_safe_load_and_safe_loader() {
    assert!(scan_content_for_advisories("cfg = yaml.safe_load(raw)", Some("a.py")).is_empty());
    assert!(
        scan_content_for_advisories("cfg = yaml.load(raw, Loader=yaml.SafeLoader)", Some("a.py"))
            .is_empty()
    );
}

#[test]
fn sec_detects_yaml_unsafe_load() {
    let adv = scan_content_for_advisories("yaml.unsafe_load(stream)", Some("a.py"));
    assert!(adv.iter().any(|a| a.rule_id == "unsafe_deserialization"));
}

#[test]
fn sec_detects_torch_load_without_weights_only() {
    let adv = scan_content_for_advisories("ckpt = torch.load('model.pt')", Some("a.py"));
    assert!(adv.iter().any(|a| a.rule_id == "unsafe_deserialization"));
}

#[test]
fn sec_allows_torch_load_with_weights_only_true() {
    let adv = scan_content_for_advisories(
        "ckpt = torch.load('model.pt', weights_only=True)",
        Some("a.py"),
    );
    assert!(adv.is_empty());
}

#[test]
fn sec_detects_dangerously_set_inner_html() {
    let adv = scan_content_for_advisories(
        "<div dangerouslySetInnerHTML={{ __html: raw }} />",
        Some("App.tsx"),
    );
    assert!(adv.iter().any(|a| a.rule_id == "xss_sink"));
}

#[test]
fn sec_detects_inner_html_and_document_write() {
    assert!(scan_content_for_advisories("el.innerHTML = userHtml;", Some("a.js"))
        .iter()
        .any(|a| a.rule_id == "xss_sink"));
    assert!(scan_content_for_advisories("document.write(html);", Some("a.js"))
        .iter()
        .any(|a| a.rule_id == "xss_sink"));
}

#[test]
fn sec_allows_safe_text_content() {
    let adv = scan_content_for_advisories("el.textContent = userText;", Some("a.js"));
    assert!(adv.is_empty());
}

#[test]
fn sec_detects_sql_fstring_interpolation() {
    let adv = scan_content_for_advisories(
        "cur.execute(f\"SELECT * FROM users WHERE name = '{user}'\")",
        Some("db.py"),
    );
    assert!(adv.iter().any(|a| a.rule_id == "sql_injection"));
}

#[test]
fn sec_detects_sql_rust_format_and_js_template() {
    assert!(
        scan_content_for_advisories("format!(\"DELETE FROM sessions WHERE id = {}\", id)", Some("db.rs"))
            .iter()
            .any(|a| a.rule_id == "sql_injection")
    );
    assert!(
        scan_content_for_advisories("db.query(`SELECT * FROM t WHERE k = ${key}`)", Some("db.ts"))
            .iter()
            .any(|a| a.rule_id == "sql_injection")
    );
}

#[test]
fn sec_allows_parameterized_sql() {
    let adv = scan_content_for_advisories(
        "cur.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))",
        Some("db.py"),
    );
    assert!(adv.is_empty());
}

#[test]
fn sec_detects_tls_verify_false_python() {
    let adv = scan_content_for_advisories("requests.get(url, verify=False)", Some("net.py"));
    assert!(adv.iter().any(|a| a.rule_id == "tls_verification_disabled"));
}

#[test]
fn sec_detects_rust_danger_accept_invalid_certs() {
    let adv = scan_content_for_advisories(
        "reqwest::Client::builder().danger_accept_invalid_certs(true)",
        Some("client.rs"),
    );
    assert!(adv.iter().any(|a| a.rule_id == "tls_verification_disabled"));
}

#[test]
fn sec_detects_node_tls_reject_unauthorized() {
    let adv = scan_content_for_advisories("NODE_TLS_REJECT_UNAUTHORIZED=0 node app.js", None);
    assert!(adv.iter().any(|a| a.rule_id == "tls_verification_disabled"));
}

#[test]
fn sec_detects_hardcoded_private_key() {
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----";
    let adv = scan_content_for_advisories(pem, Some("key.pem"));
    assert!(adv.iter().any(|a| a.rule_id == "hardcoded_secret"));
}

#[test]
fn sec_detects_hardcoded_aws_and_github_tokens() {
    assert!(scan_content_for_advisories("AWS_KEY=AKIAIOSFODNN7EXAMPLE", None)
        .iter()
        .any(|a| a.rule_id == "hardcoded_secret"));
    assert!(
        scan_content_for_advisories("token = \"ghp_1234567890abcdefghijklmnop\"", None)
            .iter()
            .any(|a| a.rule_id == "hardcoded_secret")
    );
}

#[test]
fn sec_detects_chmod_777_and_0o777() {
    assert!(scan_content_for_advisories("chmod -R 777 /var/app", None)
        .iter()
        .any(|a| a.rule_id == "world_writable_permissions"));
    assert!(scan_content_for_advisories("os.chmod(path, 0o777)", Some("a.py"))
        .iter()
        .any(|a| a.rule_id == "world_writable_permissions"));
}

#[test]
fn sec_allows_least_privilege_chmod_600() {
    let adv = scan_content_for_advisories("chmod 600 ~/.hermes/secret.key", None);
    assert!(adv.is_empty());
}

#[test]
fn sec_deduplicates_repeated_rule_hits() {
    let adv = scan_content_for_advisories("eval(a); eval(b); new Function('x');", Some("a.js"));
    let count = adv.iter().filter(|a| a.rule_id == "dynamic_code_execution").count();
    assert_eq!(count, 1);
}

#[test]
fn sec_scan_tool_call_covers_supported_tools() {
    for tool in ["write_file", "fs_write", "patch", "terminal", "terminal_exec", "execute_code"] {
        let adv = scan_tool_call(
            tool,
            &json!({ "path": "x.py", "content": "os.system(cmd)", "command": "chmod 777 /tmp/a" }),
        );
        assert!(!adv.is_empty(), "expected findings for tool {tool}");
    }
}

#[test]
fn sec_scan_tool_call_ignores_read_only_tools() {
    let adv = scan_tool_call("read_file", &json!({ "content": "os.system(cmd)" }));
    assert!(adv.is_empty());
}

#[test]
fn sec_format_advisory_banner_none_when_empty_some_when_populated() {
    assert!(format_advisory_banner(&[]).is_none());
    let adv = scan_content_for_advisories("chmod 777 /tmp/x", None);
    let banner = format_advisory_banner(&adv).unwrap();
    assert!(banner.contains("Security Guidance"));
    assert!(banner.contains("world_writable_permissions"));
}

#[test]
fn sec_slash_command_status_rules_scan() {
    assert!(sec_slash(&["status"]).contains(&BUILTIN_RULES.len().to_string()));
    let rules_out = sec_slash(&["rules"]);
    assert!(rules_out.contains("unsafe_deserialization"));
    assert!(rules_out.contains("sql_injection"));
    assert!(sec_slash(&["scan", "os.system(x)"]).contains("command_injection_python"));
    assert!(sec_slash(&["scan", "println!(\"safe\")"]).contains("no security advisories"));
    assert!(sec_slash(&["scan"]).contains("usage:"));
    assert!(sec_slash(&["unknown"]).contains("unknown security-guidance subcommand"));
}

// ── 4. plugin.yaml manifest parsing, kind dispatch & ACP (26 tests) ─────────

#[test]
fn manifest_parses_minimal_yaml_with_default_name() {
    let parsed = parse_manifest_text("version: 1.0\ndescription: Demo\n", "my-plugin").unwrap();
    assert_eq!(parsed.manifest.name, "my-plugin");
    assert_eq!(parsed.manifest.version, "1.0");
    assert_eq!(parsed.manifest.manifest_version, 1);
    assert!(parsed.unknown_fields.is_empty());
}

#[test]
fn manifest_parses_empty_yaml_as_defaults() {
    let parsed = parse_manifest_text("", "empty-plug").unwrap();
    assert_eq!(parsed.manifest.name, "empty-plug");
    assert_eq!(parsed.manifest.normalized_kind(), "standalone");
}

#[test]
fn manifest_strips_utf8_bom() {
    let parsed = parse_manifest_text("\u{feff}name: bom-plug\nversion: 2\n", "fallback").unwrap();
    assert_eq!(parsed.manifest.name, "bom-plug");
    assert_eq!(parsed.manifest.version, "2");
}

#[test]
fn manifest_collects_unknown_fields_without_error() {
    let yaml = "name: fwd\nfuture_flag: true\nalpha_extra: 42\n";
    let parsed = parse_manifest_text(yaml, "fwd").unwrap();
    assert_eq!(parsed.unknown_fields, vec!["alpha_extra", "future_flag"]);
}

#[test]
fn manifest_rejects_non_mapping_top_level() {
    assert!(parse_manifest_text("- item1\n- item2\n", "bad").is_err());
    assert!(parse_manifest_text("\"just a string\"", "bad").is_err());
}

#[test]
fn manifest_rejects_invalid_yaml_syntax() {
    assert!(parse_manifest_text("name: [unclosed", "bad").is_err());
}

#[test]
fn manifest_formats_author_object() {
    let yaml = "name: auth\nauthor:\n  name: Ada\n  email: ada@example.com\n";
    let parsed = parse_manifest_text(yaml, "auth").unwrap();
    assert_eq!(parsed.manifest.author, "Ada, ada@example.com");
}

#[test]
fn manifest_effective_hooks_prefers_provides_hooks_over_legacy_hooks() {
    let p1 = parse_manifest_text("hooks: [on_start]\n", "h1").unwrap();
    assert_eq!(p1.manifest.effective_provides_hooks(), &["on_start"]);

    let p2 = parse_manifest_text("hooks: [old]\nprovides_hooks: [new_hook]\n", "h2").unwrap();
    assert_eq!(p2.manifest.effective_provides_hooks(), &["new_hook"]);
}

#[test]
fn manifest_parses_requires_env_mixed_strings_and_specs() {
    let yaml = "name: envtest\nrequires_env:\n  - API_KEY\n  - name: SECRET_TOKEN\n    password: true\n";
    let parsed = parse_manifest_text(yaml, "envtest").unwrap();
    assert_eq!(parsed.manifest.requires_env.len(), 2);
    assert_eq!(parsed.manifest.requires_env[0].name(), Some("API_KEY"));
    assert_eq!(parsed.manifest.requires_env[1].name(), Some("SECRET_TOKEN"));
}

#[test]
fn manifest_parses_requires_plugins_shorthand_and_spec() {
    let yaml = "name: dep\nrequires_plugins:\n  - core-a\n  - id: core-b\n    version_range: '>=1.0'\n";
    let parsed = parse_manifest_text(yaml, "dep").unwrap();
    assert_eq!(parsed.manifest.requires_plugins.len(), 2);
    assert_eq!(parsed.manifest.requires_plugins[0].id(), Some("core-a"));
    assert_eq!(parsed.manifest.requires_plugins[1].id(), Some("core-b"));
}

#[test]
fn manifest_lenient_manifest_version_and_api_version() {
    let yaml = "manifest_version: '2'\napi_version: '3'\n";
    let parsed = parse_manifest_text(yaml, "v").unwrap();
    assert_eq!(parsed.manifest.manifest_version, 2);
    assert_eq!(parsed.manifest.api_version, Some(3));

    let bad = parse_manifest_text("manifest_version: bogus\napi_version: bogus\n", "v").unwrap();
    assert_eq!(bad.manifest.manifest_version, 1);
    assert_eq!(bad.manifest.api_version, None);
}

#[test]
fn classify_kind_category_directories_win() {
    let m = parse_manifest_text("kind: standalone\n", "x").unwrap().manifest;
    assert_eq!(classify_kind(&m, Some("memory"), None), PluginKind::MemoryProvider);
    assert_eq!(classify_kind(&m, Some("model-providers"), None), PluginKind::ModelProvider);
    assert_eq!(classify_kind(&m, Some("context_engine"), None), PluginKind::ContextEngine);
    assert_eq!(classify_kind(&m, Some("image_gen"), None), PluginKind::ImageGen);
    assert_eq!(classify_kind(&m, Some("delegation"), None), PluginKind::Delegation);
    assert_eq!(classify_kind(&m, Some("platforms"), None), PluginKind::PlatformAdapter);
}

#[test]
fn classify_kind_explicit_kind_values() {
    let mp = parse_manifest_text("kind: model-provider\n", "x").unwrap().manifest;
    assert_eq!(classify_kind(&mp, None, None), PluginKind::ModelProvider);
    let pl = parse_manifest_text("kind: platform\n", "x").unwrap().manifest;
    assert_eq!(classify_kind(&pl, None, None), PluginKind::PlatformAdapter);
    let bk = parse_manifest_text("kind: backend\n", "x").unwrap().manifest;
    assert_eq!(classify_kind(&bk, None, None), PluginKind::General);
}

#[test]
fn classify_kind_auto_detects_model_provider_from_source() {
    let m = parse_manifest_text("name: custom\n", "custom").unwrap().manifest;
    let src = "def register(ctx):\n    ctx.register_provider(ProviderProfile(id='x'))\n";
    assert_eq!(detect_upstream_kind_from_source(src), Some("model-provider"));
    assert_eq!(classify_kind(&m, None, Some(src)), PluginKind::ModelProvider);
}

#[test]
fn detect_source_kind_exclusive_markers() {
    assert_eq!(
        detect_upstream_kind_from_source("register_memory_provider(MyMem)"),
        Some("exclusive")
    );
    assert_eq!(
        detect_upstream_kind_from_source("class C(CronScheduler): pass"),
        Some("exclusive")
    );
    assert_eq!(detect_upstream_kind_from_source("print('plain')"), None);
}

#[test]
fn plugin_kind_display_strings() {
    assert_eq!(PluginKind::General.to_string(), "general");
    assert_eq!(PluginKind::MemoryProvider.to_string(), "memory-provider");
    assert_eq!(PluginKind::ModelProvider.to_string(), "model-provider");
    assert_eq!(PluginKind::ContextEngine.to_string(), "context-engine");
    assert_eq!(PluginKind::ImageGen.to_string(), "image-gen");
    assert_eq!(PluginKind::Delegation.to_string(), "delegation");
    assert_eq!(PluginKind::PlatformAdapter.to_string(), "platform-adapter");
}

#[test]
fn discover_plugins_scans_flat_and_category_and_collects_errors() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("disk-cleanup")).unwrap();
    fs::write(root.path().join("disk-cleanup/plugin.yaml"), "name: disk-cleanup\nversion: 1.0\n")
        .unwrap();
    fs::create_dir_all(root.path().join("memory/hindsight")).unwrap();
    fs::write(root.path().join("memory/hindsight/plugin.yaml"), "name: hindsight\nversion: 2.0\n")
        .unwrap();
    fs::create_dir_all(root.path().join("broken")).unwrap();
    fs::write(root.path().join("broken/plugin.yaml"), "name: [invalid").unwrap();
    fs::create_dir_all(root.path().join("__pycache__")).unwrap();
    fs::write(root.path().join("__pycache__/plugin.yaml"), "name: ignored\n").unwrap();
    fs::create_dir_all(root.path().join(".claude-plugin")).unwrap();
    fs::write(root.path().join(".claude-plugin/plugin.yaml"), "name: ignored\n").unwrap();

    let disc = discover_plugins(root.path());
    assert_eq!(disc.plugins.len(), 2);
    assert_eq!(disc.errors.len(), 1);
    assert!(disc.plugins.iter().any(|p| p.key == "disk-cleanup" && p.kind() == PluginKind::General));
    assert!(disc.plugins.iter().any(|p| p.key == "memory/hindsight" && p.kind() == PluginKind::MemoryProvider));
}

#[test]
fn discover_plugins_missing_root_returns_empty() {
    let root = tempfile::tempdir().unwrap();
    let disc = discover_plugins(&root.path().join("does-not-exist"));
    assert!(disc.plugins.is_empty());
    assert!(disc.errors.is_empty());
}

#[test]
fn acp_wrap_turn_response_structure() {
    let msg = AcpAdapter::wrap_turn_response("sess-99", "Hello from Hermes");
    assert_eq!(msg.session_id, "sess-99");
    assert_eq!(msg.message_type, "turn_response");
    assert_eq!(msg.payload["role"], "assistant");
    assert_eq!(msg.payload["content"], "Hello from Hermes");
}

#[test]
fn acp_message_serde_roundtrip() {
    let msg = AcpAdapter::wrap_turn_response("s1", "payload");
    let raw = serde_json::to_string(&msg).unwrap();
    let decoded: AcpMessage = serde_json::from_str(&raw).unwrap();
    assert_eq!(decoded.session_id, "s1");
    assert_eq!(decoded.message_type, "turn_response");
    assert_eq!(decoded.payload["content"], "payload");
}

#[test]
fn acp_parse_approval_decision_true() {
    assert!(AcpAdapter::parse_approval_decision(&json!({ "decision": true })).unwrap());
}

#[test]
fn acp_parse_approval_decision_false() {
    assert!(!AcpAdapter::parse_approval_decision(&json!({ "decision": false })).unwrap());
}

#[test]
fn acp_parse_approval_decision_rejects_missing_or_non_bool() {
    assert!(AcpAdapter::parse_approval_decision(&json!({})).is_err());
    assert!(AcpAdapter::parse_approval_decision(&json!({ "decision": "yes" })).is_err());
    assert!(AcpAdapter::parse_approval_decision(&json!({ "decision": 1 })).is_err());
}

#[test]
fn plugin_manager_preserves_registration_order() {
    let mut mgr = PluginManager::default();
    assert!(mgr.list_plugins().is_empty());
    mgr.register_plugin(PluginManifest {
        name: "first".into(),
        version: "0.1.0".into(),
        entry_point: "first.rs".into(),
        capabilities: vec!["a".into()],
    });
    mgr.register_plugin(PluginManifest {
        name: "second".into(),
        version: "0.2.0".into(),
        entry_point: "second.rs".into(),
        capabilities: vec!["b".into()],
    });
    let list = mgr.list_plugins();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].name, "first");
    assert_eq!(list[1].name, "second");
}

#[test]
fn plugin_manifest_legacy_serde_roundtrip() {
    let m = PluginManifest {
        name: "disk-cleanup".into(),
        version: "1.0.0".into(),
        entry_point: "native".into(),
        capabilities: vec!["slash_command".into()],
    };
    let s = serde_json::to_string(&m).unwrap();
    let back: PluginManifest = serde_json::from_str(&s).unwrap();
    assert_eq!(back.name, "disk-cleanup");
    assert_eq!(back.capabilities, vec!["slash_command"]);
}

#[test]
fn manifest_unknown_kind_falls_back_to_standalone() {
    let m = parse_manifest_text("kind: exotic-future-kind\n", "x")
        .unwrap()
        .manifest;
    assert_eq!(m.normalized_kind(), "standalone");
    assert_eq!(m.classify_kind(None), PluginKind::General);
}
