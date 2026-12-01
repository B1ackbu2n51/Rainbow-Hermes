//! Comprehensive integration matrix for `hermes-pm` (A-15b + A-20 + store/lock invariants).
//! Covers `detect_target_from_facts`, `resolver`, `termux`, `store`, `lock`, and `packages`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use hermes_pm::lock::Lockfile;
use hermes_pm::packages;
use hermes_pm::resolver::{
    RESOLVABLE_PACKAGES, resolve_all_targets_for_package, resolve_package_artifact_urls,
};
use hermes_pm::store::{
    ALL_TARGETS, current_target, detect_target_from_facts, extract, flatten_single_dir, merge_tree,
    sha256_file, sha256_hex, tree_digest,
};
use hermes_pm::termux::{
    TERMUX_RUNTIME_POOL, default_termux_pool_base_url, evaluate_termux_pool_pins,
    parse_termux_packages_index,
};

// ── 1. detect_target_from_facts (20 tests) ──────────────────────────────────

#[test]
fn target_windows_x86_64_default() {
    assert_eq!(
        detect_target_from_facts("windows", "x86_64", None, None, None, false, false),
        "win32-x64"
    );
}

#[test]
fn target_windows_aarch64_arch() {
    assert_eq!(
        detect_target_from_facts("windows", "aarch64", None, None, None, false, false),
        "win32-arm64"
    );
}

#[test]
fn target_windows_wow64_processor_arch_arm64() {
    assert_eq!(
        detect_target_from_facts("windows", "x86_64", Some("ARM64"), None, None, false, false),
        "win32-arm64"
    );
}

#[test]
fn target_windows_wow64_processor_arch_aarch64() {
    assert_eq!(
        detect_target_from_facts("windows", "x86", Some("aarch64"), None, None, false, false),
        "win32-arm64"
    );
}

#[test]
fn target_windows_amd64_processor_arch() {
    assert_eq!(
        detect_target_from_facts("Windows", "x86_64", Some("AMD64"), None, None, false, false),
        "win32-x64"
    );
}

#[test]
fn target_macos_x64() {
    assert_eq!(
        detect_target_from_facts("macos", "x86_64", None, None, None, false, false),
        "darwin-x64"
    );
}

#[test]
fn target_macos_arm64() {
    assert_eq!(
        detect_target_from_facts("macos", "aarch64", None, None, None, false, false),
        "darwin-arm64"
    );
}

#[test]
fn target_darwin_alias_arm64() {
    assert_eq!(
        detect_target_from_facts("darwin", "arm64", None, None, None, false, false),
        "darwin-arm64"
    );
}

#[test]
fn target_darwin_alias_amd64() {
    assert_eq!(
        detect_target_from_facts("DARWIN", "amd64", None, None, None, false, false),
        "darwin-x64"
    );
}

#[test]
fn target_linux_glibc_x64() {
    assert_eq!(
        detect_target_from_facts("linux", "x86_64", None, None, None, false, false),
        "linux-x64"
    );
}

#[test]
fn target_linux_glibc_arm64() {
    assert_eq!(
        detect_target_from_facts("linux", "aarch64", None, None, None, false, false),
        "linux-arm64"
    );
}

#[test]
fn target_linux_musl_x64() {
    assert_eq!(
        detect_target_from_facts("linux", "x86_64", None, None, None, false, true),
        "linux-x64-musl"
    );
}

#[test]
fn target_linux_musl_arm64() {
    assert_eq!(
        detect_target_from_facts("linux", "aarch64", None, None, None, false, true),
        "linux-arm64-musl"
    );
}

#[test]
fn target_termux_via_termux_version() {
    assert_eq!(
        detect_target_from_facts("linux", "aarch64", None, Some("0.118.1"), None, false, false),
        "linux-arm64-bionic"
    );
}

#[test]
fn target_termux_via_prefix() {
    assert_eq!(
        detect_target_from_facts(
            "linux",
            "aarch64",
            None,
            None,
            Some("/data/data/com.termux/files/usr"),
            false,
            false
        ),
        "linux-arm64-bionic"
    );
}

#[test]
fn target_android_os_bionic() {
    assert_eq!(
        detect_target_from_facts("android", "aarch64", None, None, None, false, false),
        "linux-arm64-bionic"
    );
}

#[test]
fn target_bionic_linker_flag_wins_over_musl() {
    assert_eq!(
        detect_target_from_facts("linux", "aarch64", None, None, None, true, true),
        "linux-arm64-bionic"
    );
}

#[test]
fn target_blank_termux_version_does_not_trigger_bionic() {
    assert_eq!(
        detect_target_from_facts("linux", "aarch64", None, Some("   "), None, false, false),
        "linux-arm64"
    );
}

#[test]
fn target_unsupported_architecture_reported() {
    assert_eq!(
        detect_target_from_facts("linux", "riscv64", None, None, None, false, false),
        "unsupported-architecture-riscv64"
    );
}

#[test]
fn current_target_is_valid_host_triple() {
    let cur = current_target();
    assert!(
        ALL_TARGETS.contains(&cur.as_str()),
        "unexpected current_target: {cur}"
    );
}

// ── 2. Resolver catalog × target coverage (48 tests) ────────────────────────

macro_rules! package_all_targets_test {
    ($test_name:ident, $pkg:expr, $ver:expr) => {
        #[test]
        fn $test_name() {
            let map = resolve_all_targets_for_package($pkg, $ver, &ALL_TARGETS, None);
            assert_eq!(
                map.len(),
                ALL_TARGETS.len(),
                "expected all 9 targets for {}",
                $pkg
            );
            for target in ALL_TARGETS {
                let art = map.get(target).expect("target resolved");
                assert_eq!(art.package, $pkg);
                assert_eq!(art.version, $ver);
                assert_eq!(art.target, target);
                assert!(
                    art.url.starts_with("https://"),
                    "url must be https: {}",
                    art.url
                );
                assert!(!art.archive_format.is_empty());
            }
        }
    };
}

package_all_targets_test!(resolve_catalog_gh_all_targets, "gh", "2.65.0");
package_all_targets_test!(resolve_catalog_ripgrep_all_targets, "ripgrep", "14.1.1");
package_all_targets_test!(resolve_catalog_fd_all_targets, "fd", "10.2.0");
package_all_targets_test!(resolve_catalog_jq_all_targets, "jq", "1.7.1");
package_all_targets_test!(resolve_catalog_uv_all_targets, "uv", "0.6.10");
package_all_targets_test!(resolve_catalog_bws_all_targets, "bws", "1.0.0");
package_all_targets_test!(resolve_catalog_ffmpeg_all_targets, "ffmpeg", "7.1");
package_all_targets_test!(resolve_catalog_node_all_targets, "node", "22.14.0");
package_all_targets_test!(resolve_catalog_llamacpp_all_targets, "llama.cpp", "b4950");
package_all_targets_test!(resolve_catalog_cua_driver_all_targets, "cua-driver", "0.4.2");
package_all_targets_test!(resolve_catalog_chromium_all_targets, "chromium", "1155");
package_all_targets_test!(resolve_catalog_git_all_targets, "git", "2.48.1");

#[test]
fn resolver_catalog_constant_lists_all_12_packages() {
    assert_eq!(RESOLVABLE_PACKAGES.len(), 12);
    for pkg in RESOLVABLE_PACKAGES {
        assert!(resolve_package_artifact_urls(pkg, "1.0.0", "linux-x64", None).is_some());
    }
}

#[test]
fn resolver_gh_windows_uses_zip_and_checksums() {
    let a = resolve_package_artifact_urls("gh", "2.65.0", "win32-x64", None).unwrap();
    assert_eq!(a.archive_format, "zip");
    assert!(a.url.ends_with("gh_2.65.0_windows_amd64.zip"));
    assert!(a.checksum_url.as_deref().unwrap().ends_with("gh_2.65.0_checksums.txt"));
}

#[test]
fn resolver_gh_strips_leading_v_in_filename() {
    let a = resolve_package_artifact_urls("gh", "v2.65.0", "linux-x64", None).unwrap();
    assert!(a.url.contains("/v2.65.0/gh_2.65.0_linux_amd64.tar.gz"));
    assert_eq!(a.archive_format, "tar.gz");
}

#[test]
fn resolver_ripgrep_musl_uses_musl_triple() {
    let a = resolve_package_artifact_urls("ripgrep", "14.1.1", "linux-arm64-musl", None).unwrap();
    assert!(a.url.contains("aarch64-unknown-linux-musl.tar.gz"));
    assert!(a.checksum_url.as_deref().unwrap().ends_with(".sha256"));
}

#[test]
fn resolver_fd_darwin_arm64_format() {
    let a = resolve_package_artifact_urls("fd", "10.2.0", "darwin-arm64", None).unwrap();
    assert!(a.url.ends_with("fd-v10.2.0-aarch64-apple-darwin.tar.gz"));
    assert_eq!(a.archive_format, "tar.gz");
}

#[test]
fn resolver_jq_is_raw_binary_format() {
    let a = resolve_package_artifact_urls("jq", "1.7.1", "linux-x64", None).unwrap();
    assert_eq!(a.archive_format, "bin");
    assert!(a.url.ends_with("jq-linux-amd64"));
}

#[test]
fn resolver_jq_windows_exe_format() {
    let a = resolve_package_artifact_urls("jq", "1.7.1", "win32-arm64", None).unwrap();
    assert_eq!(a.archive_format, "bin");
    assert!(a.url.ends_with("jq-windows-arm64.exe"));
}

#[test]
fn resolver_uv_win32_x64_zip() {
    let a = resolve_package_artifact_urls("uv", "0.6.10", "win32-x64", None).unwrap();
    assert_eq!(a.archive_format, "zip");
    assert!(a.url.contains("astral-sh/uv"));
}

#[test]
fn resolver_bws_all_targets_zip() {
    for t in ALL_TARGETS {
        let a = resolve_package_artifact_urls("bws", "1.0.0", t, None).unwrap();
        assert_eq!(a.archive_format, "zip");
    }
}

#[test]
fn resolver_ffmpeg_linux_tar_xz() {
    let a = resolve_package_artifact_urls("ffmpeg", "7.1", "linux-x64", None).unwrap();
    assert_eq!(a.archive_format, "tar.xz");
}

#[test]
fn resolver_ffmpeg_bionic_uses_termux_deb() {
    let a = resolve_package_artifact_urls("ffmpeg", "7.1", "linux-arm64-bionic", None).unwrap();
    assert_eq!(a.archive_format, "deb");
    assert!(a.url.starts_with(default_termux_pool_base_url()));
}

#[test]
fn resolver_node_linux_musl_uses_unofficial_builds() {
    let a = resolve_package_artifact_urls("node", "22.14.0", "linux-x64-musl", None).unwrap();
    assert!(a.url.contains("unofficial-builds.nodejs.org"));
    assert_eq!(a.archive_format, "tar.xz");
}

#[test]
fn resolver_node_bionic_uses_termux_deb() {
    let a = resolve_package_artifact_urls("node", "22.14.0", "linux-arm64-bionic", None).unwrap();
    assert_eq!(a.archive_format, "deb");
    assert!(a.url.contains("nodejs_22.14.0_aarch64.deb"));
}

#[test]
fn resolver_node_darwin_tar_gz() {
    let a = resolve_package_artifact_urls("node", "22.14.0", "darwin-arm64", None).unwrap();
    assert_eq!(a.archive_format, "tar.gz");
    assert!(a.url.contains("nodejs.org/dist/v22.14.0"));
}

#[test]
fn resolver_llamacpp_bionic_android_archive() {
    let a = resolve_package_artifact_urls("llama.cpp", "b4950", "linux-arm64-bionic", None).unwrap();
    assert!(a.url.contains("android-arm64.tar.gz"));
    assert_eq!(a.archive_format, "tar.gz");
}

#[test]
fn resolver_cua_driver_windows_zip_vs_posix_targz() {
    let w = resolve_package_artifact_urls("cua-driver", "0.4.2", "win32-x64", None).unwrap();
    let l = resolve_package_artifact_urls("cua-driver", "0.4.2", "linux-x64", None).unwrap();
    assert_eq!(w.archive_format, "zip");
    assert_eq!(l.archive_format, "tar.gz");
}

#[test]
fn resolver_chromium_playwright_cdn() {
    let a = resolve_package_artifact_urls("chromium", "1155", "darwin-arm64", None).unwrap();
    assert!(a.url.contains("cdn.playwright.dev"));
    assert_eq!(a.archive_format, "zip");
}

#[test]
fn resolver_git_win32_uses_mingit_zip() {
    let a = resolve_package_artifact_urls("git", "2.48.1", "win32-x64", None).unwrap();
    assert!(a.url.contains("MinGit-2.48.1-64-bit.zip"));
    assert_eq!(a.archive_format, "zip");
}

#[test]
fn resolver_git_bionic_uses_termux_deb() {
    let a = resolve_package_artifact_urls("git", "2.48.1", "linux-arm64-bionic", None).unwrap();
    assert_eq!(a.archive_format, "deb");
    assert!(a.url.starts_with(default_termux_pool_base_url()));
}

#[test]
fn resolver_mirror_base_rewrites_url_and_checksum() {
    let a = resolve_package_artifact_urls(
        "ripgrep",
        "14.1.1",
        "linux-x64",
        Some("https://mirror.internal.example/hermes/"),
    )
    .unwrap();
    assert!(a.url.starts_with("https://mirror.internal.example/hermes/ripgrep/14.1.1/linux-x64/"));
    assert_eq!(a.checksum_url.as_deref(), Some(format!("{}.sha256", a.url).as_str()));
}

#[test]
fn resolver_mirror_http_allowed_for_local_mirror() {
    let a = resolve_package_artifact_urls("jq", "1.7.1", "win32-x64", Some("http://127.0.0.1:9000"))
        .unwrap();
    assert!(a.url.starts_with("http://127.0.0.1:9000/jq/1.7.1/win32-x64/"));
}

#[test]
fn resolver_subset_targets_returns_only_requested() {
    let map = resolve_all_targets_for_package("uv", "0.6.10", &["win32-x64", "darwin-arm64"], None);
    assert_eq!(map.len(), 2);
    assert!(map.contains_key("win32-x64"));
    assert!(map.contains_key("darwin-arm64"));
}

#[test]
fn resolver_rejects_unknown_package() {
    assert!(resolve_package_artifact_urls("nonexistent-pkg", "1.0.0", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_unknown_target() {
    assert!(resolve_package_artifact_urls("gh", "2.65.0", "solaris-sparc", None).is_none());
}

#[test]
fn resolver_rejects_empty_package() {
    assert!(resolve_package_artifact_urls("", "1.0.0", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_empty_version() {
    assert!(resolve_package_artifact_urls("gh", "", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_package_path_traversal() {
    assert!(resolve_package_artifact_urls("../gh", "2.65.0", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_version_path_traversal() {
    assert!(resolve_package_artifact_urls("gh", "2.65.0/../../evil", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_version_backslash_traversal() {
    assert!(resolve_package_artifact_urls("gh", r"2.65.0\..\evil", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_version_query_injection() {
    assert!(resolve_package_artifact_urls("gh", "2.65.0?token=leak", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_version_fragment_injection() {
    assert!(resolve_package_artifact_urls("gh", "2.65.0#frag", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_version_at_userinfo_injection() {
    assert!(resolve_package_artifact_urls("gh", "1.0@evil.com", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_version_whitespace_and_crlf() {
    assert!(resolve_package_artifact_urls("gh", "2.65.0\r\nX-Evil: 1", "linux-x64", None).is_none());
    assert!(resolve_package_artifact_urls("gh", "2.65.0 extra", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_version_dot_dot_segment() {
    assert!(resolve_package_artifact_urls("gh", "1..2", "linux-x64", None).is_none());
}

#[test]
fn resolver_rejects_mirror_file_scheme() {
    assert!(resolve_package_artifact_urls("gh", "2.65.0", "linux-x64", Some("file:///etc")).is_none());
}

#[test]
fn resolver_rejects_mirror_with_traversal_or_query() {
    assert!(
        resolve_package_artifact_urls("gh", "2.65.0", "linux-x64", Some("https://m.io/../x"))
            .is_none()
    );
    assert!(
        resolve_package_artifact_urls("gh", "2.65.0", "linux-x64", Some("https://m.io/p?a=1"))
            .is_none()
    );
    assert!(
        resolve_package_artifact_urls("gh", "2.65.0", "linux-x64", Some("https://user@m.io/p"))
            .is_none()
    );
    assert!(
        resolve_package_artifact_urls("gh", "2.65.0", "linux-x64", Some("https://")).is_none()
    );
}

// ── 3. Termux runtime pool, Packages parser & pin evaluator (27 tests) ──────

#[test]
fn termux_default_pool_base_url_exact() {
    assert_eq!(
        default_termux_pool_base_url(),
        "https://packages-cf.termux.dev/apt/termux-main"
    );
}

#[test]
fn termux_runtime_pool_contains_all_ten_libraries() {
    let expected = [
        "openssl",
        "libandroid-posix-semaphore",
        "libc++",
        "zlib",
        "libsqlite",
        "ca-certificates",
        "libcurl",
        "libffi",
        "readline",
        "ncurses",
    ];
    assert_eq!(TERMUX_RUNTIME_POOL.len(), expected.len());
    for pkg in expected {
        assert!(
            TERMUX_RUNTIME_POOL.iter().any(|e| e.package == pkg),
            "missing runtime pool entry: {pkg}"
        );
    }
}

#[test]
fn termux_runtime_pool_required_vs_optional_flags() {
    let openssl = TERMUX_RUNTIME_POOL.iter().find(|e| e.package == "openssl").unwrap();
    assert!(openssl.required);
    assert_eq!(openssl.arch, "aarch64");
    let ca = TERMUX_RUNTIME_POOL
        .iter()
        .find(|e| e.package == "ca-certificates")
        .unwrap();
    assert!(ca.required);
    assert_eq!(ca.arch, "all");
}

const SAMPLE_TERMUX_INDEX: &str = "\
Package: openssl
Architecture: aarch64
Installed-Size: 8192
Maintainer: @termux
Version: 1:3.4.0-1
Filename: pool/main/o/openssl/openssl_1:3.4.0-1_aarch64.deb
Size: 2100000
SHA256: AAAA1111222233334444555566667777888899990000AAAABBBBCCCCDDDDEEEE
Description: Full-featured TLS toolkit
 Multi-line folded description line
 that must not disturb field parsing.

Package: zlib
Architecture: aarch64
Version: 1.3.1
Filename: pool/main/z/zlib/zlib_1.3.1_aarch64.deb
SHA256: bbbb1111222233334444555566667777888899990000aaaabbbbccccddddeeee
";

#[test]
fn termux_parse_multi_stanza_index() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    assert_eq!(idx.len(), 2);
    let ssl = idx.get("openssl").unwrap();
    assert_eq!(ssl.version, "1:3.4.0-1");
    assert_eq!(ssl.architecture, "aarch64");
    assert_eq!(ssl.filename, "pool/main/o/openssl/openssl_1:3.4.0-1_aarch64.deb");
    assert_eq!(
        ssl.sha256,
        "aaaa1111222233334444555566667777888899990000aaaabbbbccccddddeeee"
    );
}

#[test]
fn termux_parse_crlf_line_endings() {
    let crlf = SAMPLE_TERMUX_INDEX.replace('\n', "\r\n");
    let idx = parse_termux_packages_index(&crlf);
    assert_eq!(idx.len(), 2);
    assert!(idx.contains_key("zlib"));
}

#[test]
fn termux_parse_empty_index() {
    assert!(parse_termux_packages_index("").is_empty());
    assert!(parse_termux_packages_index("   \n\n  ").is_empty());
}

#[test]
fn termux_parse_skips_incomplete_stanza_missing_sha256() {
    let raw = "Package: broken\nVersion: 1.0\nFilename: pool/main/b/broken.deb\n";
    assert!(parse_termux_packages_index(raw).is_empty());
}

#[test]
fn termux_parse_skips_incomplete_stanza_missing_filename() {
    let raw = "Package: broken\nVersion: 1.0\nSHA256: deadbeef\n";
    assert!(parse_termux_packages_index(raw).is_empty());
}

#[test]
fn termux_parse_rejects_traversal_in_filename() {
    let raw = "Package: evil\nVersion: 1.0\nFilename: pool/../../etc/passwd\nSHA256: deadbeef\n";
    assert!(parse_termux_packages_index(raw).is_empty());
}

#[test]
fn termux_parse_rejects_absolute_filename() {
    let raw = "Package: evil\nVersion: 1.0\nFilename: /etc/passwd\nSHA256: deadbeef\n";
    assert!(parse_termux_packages_index(raw).is_empty());
}

#[test]
fn termux_parse_case_insensitive_header_names() {
    let raw = "package: libffi\nversion: 3.4.6\narchitecture: aarch64\nfilename: pool/main/libf/libffi/libffi_3.4.6_aarch64.deb\nsha256: 0123456789ABCDEF\n";
    let idx = parse_termux_packages_index(raw);
    let rec = idx.get("libffi").unwrap();
    assert_eq!(rec.sha256, "0123456789abcdef");
}

#[test]
fn termux_parse_handles_no_trailing_newline() {
    let raw = "Package: ncurses\nVersion: 6.5\nArchitecture: aarch64\nFilename: pool/main/n/ncurses/ncurses_6.5_aarch64.deb\nSHA256: abcdef";
    let idx = parse_termux_packages_index(raw);
    assert!(idx.contains_key("ncurses"));
}

#[test]
fn termux_parse_duplicate_package_last_stanza_wins() {
    let raw = "\
Package: zlib
Version: 1.3.0
Architecture: aarch64
Filename: pool/main/z/zlib/zlib_1.3.0_aarch64.deb
SHA256: 1111

Package: zlib
Version: 1.3.1
Architecture: aarch64
Filename: pool/main/z/zlib/zlib_1.3.1_aarch64.deb
SHA256: 2222
";
    let idx = parse_termux_packages_index(raw);
    assert_eq!(idx.get("zlib").unwrap().version, "1.3.1");
}

#[test]
fn termux_eval_all_active_pins_no_changes() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base = default_termux_pool_base_url();
    let mut pins = BTreeMap::new();
    pins.insert(
        "zlib".to_string(),
        (
            format!("{base}/pool/main/z/zlib/zlib_1.3.1_aarch64.deb"),
            "bbbb1111222233334444555566667777888899990000aaaabbbbccccddddeeee".to_string(),
        ),
    );
    let (report, updated) = evaluate_termux_pool_pins(&pins, &idx, base, false);
    assert_eq!(report.checked_rows, 1);
    assert_eq!(report.active_rows, 1);
    assert!(report.retired_rows.is_empty());
    assert!(report.repinned_rows.is_empty());
    assert!(report.missing_in_index.is_empty());
    assert_eq!(updated, pins);
}

#[test]
fn termux_eval_case_insensitive_sha256_is_active() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base = default_termux_pool_base_url();
    let mut pins = BTreeMap::new();
    pins.insert(
        "zlib".to_string(),
        (
            format!("{base}/pool/main/z/zlib/zlib_1.3.1_aarch64.deb"),
            "BBBB1111222233334444555566667777888899990000AAAABBBBCCCCDDDDEEEE".to_string(),
        ),
    );
    let (report, _) = evaluate_termux_pool_pins(&pins, &idx, base, true);
    assert_eq!(report.active_rows, 1);
    assert!(report.retired_rows.is_empty());
}

#[test]
fn termux_eval_retired_url_check_only_does_not_repin() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base = default_termux_pool_base_url();
    let old_url = format!("{base}/pool/main/z/zlib/zlib_1.2.13_aarch64.deb");
    let mut pins = BTreeMap::new();
    pins.insert("zlib".to_string(), (old_url.clone(), "0000".to_string()));

    let (report, updated) = evaluate_termux_pool_pins(&pins, &idx, base, true);
    assert_eq!(report.checked_rows, 1);
    assert_eq!(report.active_rows, 0);
    assert_eq!(report.retired_rows, vec!["zlib".to_string()]);
    assert!(report.repinned_rows.is_empty());
    assert_eq!(updated["zlib"].0, old_url);
}

#[test]
fn termux_eval_retired_url_repin_updates_pin() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base = default_termux_pool_base_url();
    let mut pins = BTreeMap::new();
    pins.insert(
        "zlib".to_string(),
        (
            format!("{base}/pool/main/z/zlib/zlib_1.2.13_aarch64.deb"),
            "0000".to_string(),
        ),
    );

    let (report, updated) = evaluate_termux_pool_pins(&pins, &idx, base, false);
    assert_eq!(report.retired_rows, vec!["zlib".to_string()]);
    assert_eq!(report.repinned_rows.len(), 1);
    assert_eq!(report.repinned_rows[0].0, "zlib");
    assert_eq!(
        updated["zlib"].0,
        format!("{base}/pool/main/z/zlib/zlib_1.3.1_aarch64.deb")
    );
    assert_eq!(
        updated["zlib"].1,
        "bbbb1111222233334444555566667777888899990000aaaabbbbccccddddeeee"
    );
}

#[test]
fn termux_eval_retired_sha_only_triggers_repin() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base = default_termux_pool_base_url();
    let mut pins = BTreeMap::new();
    pins.insert(
        "zlib".to_string(),
        (
            format!("{base}/pool/main/z/zlib/zlib_1.3.1_aarch64.deb"),
            "stalehash".to_string(),
        ),
    );

    let (report, updated) = evaluate_termux_pool_pins(&pins, &idx, base, false);
    assert_eq!(report.retired_rows, vec!["zlib".to_string()]);
    assert_eq!(report.repinned_rows.len(), 1);
    assert_eq!(
        updated["zlib"].1,
        "bbbb1111222233334444555566667777888899990000aaaabbbbccccddddeeee"
    );
}

#[test]
fn termux_eval_missing_in_index_is_reported_and_preserved() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base = default_termux_pool_base_url();
    let mut pins = BTreeMap::new();
    pins.insert(
        "ghost-lib".to_string(),
        ("https://example.com/ghost.deb".to_string(), "abcd".to_string()),
    );
    let (report, updated) = evaluate_termux_pool_pins(&pins, &idx, base, false);
    assert_eq!(report.checked_rows, 1);
    assert_eq!(report.active_rows, 0);
    assert_eq!(report.missing_in_index, vec!["ghost-lib".to_string()]);
    assert_eq!(updated["ghost-lib"].0, "https://example.com/ghost.deb");
}

#[test]
fn termux_eval_mixed_active_retired_and_missing() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base = default_termux_pool_base_url();
    let mut pins = BTreeMap::new();
    pins.insert(
        "zlib".to_string(),
        (
            format!("{base}/pool/main/z/zlib/zlib_1.3.1_aarch64.deb"),
            "bbbb1111222233334444555566667777888899990000aaaabbbbccccddddeeee".to_string(),
        ),
    );
    pins.insert(
        "openssl".to_string(),
        (
            format!("{base}/pool/main/o/openssl/openssl_old_aarch64.deb"),
            "oldsha".to_string(),
        ),
    );
    pins.insert(
        "missing-pkg".to_string(),
        (format!("{base}/pool/main/m/missing.deb"), "1234".to_string()),
    );

    let (report, updated) = evaluate_termux_pool_pins(&pins, &idx, base, false);
    assert_eq!(report.checked_rows, 3);
    assert_eq!(report.active_rows, 1);
    assert_eq!(report.retired_rows, vec!["openssl".to_string()]);
    assert_eq!(report.repinned_rows.len(), 1);
    assert_eq!(report.missing_in_index, vec!["missing-pkg".to_string()]);
    assert!(updated["openssl"].0.ends_with("openssl_1:3.4.0-1_aarch64.deb"));
}

#[test]
fn termux_eval_strips_trailing_slash_from_base_url() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let base_with_slash = format!("{}/", default_termux_pool_base_url());
    let base_clean = default_termux_pool_base_url();
    let mut pins = BTreeMap::new();
    pins.insert(
        "zlib".to_string(),
        (
            format!("{base_clean}/pool/main/z/zlib/zlib_1.3.1_aarch64.deb"),
            "bbbb1111222233334444555566667777888899990000aaaabbbbccccddddeeee".to_string(),
        ),
    );
    let (report, _) = evaluate_termux_pool_pins(&pins, &idx, &base_with_slash, true);
    assert_eq!(report.active_rows, 1);
}

#[test]
fn termux_eval_empty_pins_returns_empty_report() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let (report, updated) =
        evaluate_termux_pool_pins(&BTreeMap::new(), &idx, default_termux_pool_base_url(), false);
    assert_eq!(report.checked_rows, 0);
    assert_eq!(report.active_rows, 0);
    assert!(updated.is_empty());
}

#[test]
fn termux_eval_empty_index_marks_all_missing() {
    let mut pins = BTreeMap::new();
    pins.insert("zlib".to_string(), ("u1".to_string(), "s1".to_string()));
    pins.insert("openssl".to_string(), ("u2".to_string(), "s2".to_string()));
    let (report, _) = evaluate_termux_pool_pins(
        &pins,
        &BTreeMap::new(),
        default_termux_pool_base_url(),
        false,
    );
    assert_eq!(report.checked_rows, 2);
    assert_eq!(report.missing_in_index.len(), 2);
}

#[test]
fn termux_parse_ignores_malformed_lines_without_colon() {
    let raw = "garbage line without colon\nPackage: readline\nVersion: 8.2\nArchitecture: aarch64\nFilename: pool/main/r/readline/readline_8.2_aarch64.deb\nSHA256: 9999\n";
    let idx = parse_termux_packages_index(raw);
    assert_eq!(idx.len(), 1);
    assert_eq!(idx["readline"].version, "8.2");
}

#[test]
fn termux_parse_rejects_backslash_filename() {
    let raw = "Package: bad\nVersion: 1\nFilename: pool\\main\\bad.deb\nSHA256: 1234\n";
    assert!(parse_termux_packages_index(raw).is_empty());
}

#[test]
fn termux_parse_rejects_whitespace_in_filename() {
    let raw = "Package: bad\nVersion: 1\nFilename: pool/main/bad file.deb\nSHA256: 1234\n";
    assert!(parse_termux_packages_index(raw).is_empty());
}

#[test]
fn termux_record_serde_roundtrip() {
    let idx = parse_termux_packages_index(SAMPLE_TERMUX_INDEX);
    let rec = idx.get("zlib").unwrap();
    let json = serde_json::to_string(rec).unwrap();
    let decoded = serde_json::from_str(&json).unwrap();
    assert_eq!(rec, &decoded);
}

// ── 4. Store, Archive Extraction, Flatten, Merge, Lock & Packages (25 tests) ─

#[test]
fn sha256_hex_known_vector() {
    assert_eq!(
        sha256_hex(b"hello"),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn sha256_file_matches_sha256_hex() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sample.bin");
    fs::write(&file, b"hermes-pm-test-payload").unwrap();
    assert_eq!(sha256_file(&file).unwrap(), sha256_hex(b"hermes-pm-test-payload"));
}

#[test]
fn tree_digest_is_deterministic_across_copies() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    fs::create_dir_all(a.path().join("bin")).unwrap();
    fs::create_dir_all(b.path().join("bin")).unwrap();
    fs::write(a.path().join("bin/tool"), b"v1").unwrap();
    fs::write(a.path().join("README"), b"hi").unwrap();
    fs::write(b.path().join("README"), b"hi").unwrap();
    fs::write(b.path().join("bin/tool"), b"v1").unwrap();
    assert_eq!(tree_digest(a.path()).unwrap(), tree_digest(b.path()).unwrap());
}

#[test]
fn tree_digest_changes_on_content_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("data.txt");
    fs::write(&f, b"alpha").unwrap();
    let d1 = tree_digest(dir.path()).unwrap();
    fs::write(&f, b"beta").unwrap();
    let d2 = tree_digest(dir.path()).unwrap();
    assert_ne!(d1, d2);
}

#[test]
fn tree_digest_changes_on_file_rename() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    fs::write(a.path().join("one.txt"), b"same").unwrap();
    fs::write(b.path().join("two.txt"), b"same").unwrap();
    assert_ne!(tree_digest(a.path()).unwrap(), tree_digest(b.path()).unwrap());
}

#[test]
fn tree_digest_ignores_pycache() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("mod.py"), b"x = 1").unwrap();
    let d1 = tree_digest(dir.path()).unwrap();
    fs::create_dir_all(dir.path().join("__pycache__")).unwrap();
    fs::write(dir.path().join("__pycache__/mod.cpython-312.pyc"), b"bytecode").unwrap();
    let d2 = tree_digest(dir.path()).unwrap();
    assert_eq!(d1, d2);
}

#[test]
fn tree_digest_empty_directory_stable() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    assert_eq!(tree_digest(a.path()).unwrap(), tree_digest(b.path()).unwrap());
}

#[test]
fn flatten_single_dir_hoists_wrapper_folder() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("ripgrep-14.1.1/doc")).unwrap();
    fs::write(dir.path().join("ripgrep-14.1.1/rg"), b"bin").unwrap();
    flatten_single_dir(dir.path()).unwrap();
    assert!(dir.path().join("rg").is_file());
    assert!(dir.path().join("doc").is_dir());
    assert!(!dir.path().join("ripgrep-14.1.1").exists());
}

#[test]
fn flatten_single_dir_keeps_standard_bin_layout() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("bin")).unwrap();
    fs::write(dir.path().join("bin/gh"), b"bin").unwrap();
    flatten_single_dir(dir.path()).unwrap();
    assert!(dir.path().join("bin/gh").is_file());
}

#[test]
fn flatten_single_dir_keeps_standard_usr_layout() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("usr/bin")).unwrap();
    fs::write(dir.path().join("usr/bin/git"), b"bin").unwrap();
    flatten_single_dir(dir.path()).unwrap();
    assert!(dir.path().join("usr/bin/git").is_file());
}

#[test]
fn flatten_single_dir_noop_when_multiple_top_entries() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("pkg")).unwrap();
    fs::write(dir.path().join("LICENSE"), b"MIT").unwrap();
    flatten_single_dir(dir.path()).unwrap();
    assert!(dir.path().join("pkg").is_dir());
    assert!(dir.path().join("LICENSE").is_file());
}

#[test]
fn merge_tree_combines_disjoint_trees() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    fs::create_dir_all(src.path().join("lib")).unwrap();
    fs::write(src.path().join("lib/a.so"), b"a").unwrap();
    fs::create_dir_all(dst.path().join("bin")).unwrap();
    fs::write(dst.path().join("bin/app"), b"b").unwrap();
    merge_tree(src.path(), dst.path()).unwrap();
    assert!(dst.path().join("lib/a.so").is_file());
    assert!(dst.path().join("bin/app").is_file());
}

#[test]
fn merge_tree_refuses_file_conflict() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    fs::write(src.path().join("shared.txt"), b"v1").unwrap();
    fs::write(dst.path().join("shared.txt"), b"v2").unwrap();
    let err = merge_tree(src.path(), dst.path()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
}

fn build_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let file = fs::File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default();
    for (name, data) in entries {
        zw.start_file(*name, opts).unwrap();
        zw.write_all(data).unwrap();
    }
    zw.finish().unwrap();
}

#[test]
fn extract_zip_valid_members_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("ok.zip");
    build_zip(&zip_path, &[("bin/tool.txt", b"hello-zip")]);
    let dest = dir.path().join("out");
    extract(&zip_path, &dest).unwrap();
    assert_eq!(fs::read(dest.join("bin/tool.txt")).unwrap(), b"hello-zip");
}

#[test]
fn extract_zip_rejects_parent_dir_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("evil.zip");
    build_zip(&zip_path, &[("../escape.txt", b"pwned")]);
    let dest = dir.path().join("out");
    assert!(extract(&zip_path, &dest).is_err());
    assert!(!dir.path().join("escape.txt").exists());
}

#[test]
fn extract_zip_rejects_nested_parent_dir_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("evil2.zip");
    build_zip(&zip_path, &[("a/b/../../../escape.txt", b"pwned")]);
    let dest = dir.path().join("out");
    assert!(extract(&zip_path, &dest).is_err());
}

#[test]
fn extract_zip_rejects_absolute_unix_path() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("abs.zip");
    build_zip(&zip_path, &[("/etc/evil.txt", b"pwned")]);
    let dest = dir.path().join("out");
    assert!(extract(&zip_path, &dest).is_err());
}

#[test]
fn extract_zip_rejects_windows_drive_path() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("win.zip");
    build_zip(&zip_path, &[("C:/evil.txt", b"pwned")]);
    let dest = dir.path().join("out");
    assert!(extract(&zip_path, &dest).is_err());
}

#[test]
fn extract_rejects_unsupported_extension() {
    let dir = tempfile::tempdir().unwrap();
    let bogus = dir.path().join("archive.rar");
    fs::write(&bogus, b"not supported").unwrap();
    let dest = dir.path().join("out");
    let err = extract(&bogus, &dest).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn extract_tar_gz_valid_member_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let tgz = dir.path().join("ok.tar.gz");
    {
        let file = fs::File::create(&tgz).unwrap();
        let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(enc);
        let data = b"tar-content";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "bin/hello.txt", &data[..])
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    let dest = dir.path().join("out");
    extract(&tgz, &dest).unwrap();
    assert_eq!(fs::read(dest.join("bin/hello.txt")).unwrap(), b"tar-content");
}

#[test]
fn lockfile_roundtrip_save_and_reload() {
    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("lock.json");
    let mut lf = Lockfile::new(&lock_path);
    lf.set_pin("gh", "2.65.0", BTreeMap::new());
    lf.save().unwrap();
    let reloaded = Lockfile::new(&lock_path);
    assert_eq!(reloaded.version("gh"), Some("2.65.0"));
}

#[test]
fn packages_git_env_includes_cmd_and_usr_bin() {
    let git = packages::resolve("git").unwrap();
    let diff = git.env(Path::new("/store/git-2.48"), "win32-x64");
    let paths = diff.get("PATH").expect("git PATH");
    assert!(paths.iter().any(|p| p.ends_with("cmd")));
    assert!(paths.iter().any(|p| p.contains("usr") && p.ends_with("bin")));
}

#[test]
fn packages_chromium_env_sets_playwright_browsers_path() {
    let chr = packages::resolve("chromium").unwrap();
    let diff = chr.env(Path::new("/store/browsers/chromium-1155"), "linux-x64");
    let pbp = diff.get("PLAYWRIGHT_BROWSERS_PATH").expect("playwright path");
    assert_eq!(pbp.len(), 1);
    assert!(pbp[0].ends_with("browsers"));
}

#[test]
fn packages_all_names_non_empty_and_resolvable() {
    let names = packages::all_names();
    assert!(names.len() >= 15);
    for n in names {
        assert!(packages::resolve(n).is_some());
    }
}

#[test]
fn resolved_artifact_serde_roundtrip() {
    let art = resolve_package_artifact_urls("uv", "0.6.10", "linux-x64", None).unwrap();
    let json = serde_json::to_string(&art).unwrap();
    let back = serde_json::from_str(&json).unwrap();
    assert_eq!(art, back);
}
