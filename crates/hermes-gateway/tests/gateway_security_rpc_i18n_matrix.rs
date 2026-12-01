//! Track D — Comprehensive Security, Hardening, Updater, i18n, Command Registry,
//! Dashboard, Test Controller & JSON-RPC 2.0 Matrix (>= 520 genuine isolated tests).
//!
//! Every test uses isolated in-memory `StateDb` instances or fresh temporary directories
//! (zero env races, zero external network dependencies, zero dummy assertions).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine as _;
use hermes_agent::AgentLoop;
use hermes_gateway::artifacts::ArtifactsManager;
use hermes_gateway::i18n;
use hermes_gateway::mcp::{McpManager, McpServerEntry};
use hermes_gateway::pairing::PairingStore;
use hermes_gateway::rpc::dispatch_rpc;
use hermes_gateway::updater::{
    DEFAULT_NIX_FLAKE_REF, extract_semver, nix_channel, validate_docker_image,
    validate_github_repo, validate_nix_flake_ref, verify_sha256sums,
};
use hermes_gateway::webhooks::{
    ct_eq, hex_hmac_sha256, timestamp_fresh, validate_outbound_webhook_url,
};
use hermes_gateway::{
    AppState, GatewayServer, RemoteSessionManager, canonical_path_within,
    is_unsafe_unc_or_device_path,
};
use hermes_state::StateDb;
use serde_json::{Value, json};

/// Serializes only the handful of tests that temporarily set process-global env vars.
static ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn make_test_state() -> (AppState, Arc<StateDb>) {
    let db = Arc::new(StateDb::open_in_memory().expect("in-memory StateDb"));
    let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
    let remote = Arc::new(RemoteSessionManager::new());
    let mut state = AppState::new(agent, Arc::clone(&db), remote, 0);
    state.api_token = None;
    (state, db)
}

async fn spawn_test_gateway(state: AppState) -> (String, tokio::task::JoinHandle<()>) {
    let app = GatewayServer::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (format!("http://{}", addr), handle)
}

async fn spawn_peer_gateway(
    state: AppState,
    peer_ip: [u8; 4],
) -> (String, tokio::task::JoinHandle<()>) {
    let router = GatewayServer::create_router(state);
    let injected = router.layer(axum::middleware::from_fn(
        move |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(SocketAddr::from((peer_ip, 54321))));
            next.run(req).await
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, injected).await;
    });
    (format!("http://{}", addr), handle)
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

struct ScopedEnvVar {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl ScopedEnvVar {
    fn set(key: &'static str, val: &str) -> Self {
        let prev = std::env::var_os(key);
        unsafe { std::env::set_var(key, val) };
        Self { key, prev }
    }
}

impl Drop for ScopedEnvVar {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => unsafe { std::env::set_var(self.key, v) },
            None => unsafe { std::env::remove_var(self.key) },
        }
    }
}

// ============================================================================
// 1. HTTP Config Blocklist Matrix (70 tests)
// ============================================================================

macro_rules! config_blocked_tests {
    ($($name:ident => $key:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    AppState::is_http_blocked_config_key($key),
                    "expected config key '{}' to be blocked over HTTP/RPC",
                    $key
                );
            }
        )*
    };
}

macro_rules! config_allowed_tests {
    ($($name:ident => $key:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    !AppState::is_http_blocked_config_key($key),
                    "expected config key '{}' to be allowed over HTTP/RPC",
                    $key
                );
            }
        )*
    };
}

config_blocked_tests! {
    cfg_block_01_terminal_cwd => "terminal.cwd",
    cfg_block_02_terminal_cwd_upper => "TERMINAL.CWD",
    cfg_block_03_terminal_cwd_padded => "  terminal.cwd  ",
    cfg_block_04_artifacts_registered => "artifacts.registered_paths",
    cfg_block_05_artifacts_registered_upper => "ARTIFACTS.REGISTERED_PATHS",
    cfg_block_06_artifacts_registered_padded => " artifacts.registered_paths ",
    cfg_block_07_gateway_token => "gateway.token",
    cfg_block_08_gateway_auth_mode => "gateway.auth_mode",
    cfg_block_09_gateway_basic_user => "gateway.basic_user",
    cfg_block_10_gateway_basic_password => "gateway.basic_password",
    cfg_block_11_gateway_session_secret => "gateway.session_secret",
    cfg_block_12_gateway_trusted_proxy => "gateway.trusted_proxy_header",
    cfg_block_13_gateway_require_loopback => "gateway.require_loopback_token",
    cfg_block_14_update_channel => "update.channel",
    cfg_block_15_update_repo_path => "update.repo_path",
    cfg_block_16_update_github_repo => "update.github_repo",
    cfg_block_17_update_nix_flake => "update.nix_flake",
    cfg_block_18_update_docker_image => "update.docker_image",
    cfg_block_19_update_docker_runtime => "update.docker_runtime",
    cfg_block_20_update_require_sig => "update.require_signature",
    cfg_block_21_updates_prefix => "updates.auto",
    cfg_block_22_updates_channel => "updates.channel",
    cfg_block_23_mcp_server_cmd => "mcp.server.evil.command",
    cfg_block_24_mcp_server_args => "mcp.server.test.args",
    cfg_block_25_tts_provider_cmd => "tts.providers.local.cmd",
    cfg_block_26_tts_provider_bin => "tts.providers.piper.bin",
    cfg_block_27_stt_provider_cmd => "stt.providers.whisper.cmd",
    cfg_block_28_stt_provider_path => "stt.providers.local.path",
    cfg_block_29_shell_hooks_exact => "shell_hooks",
    cfg_block_30_shell_hooks_pre => "shell_hooks.pre_turn",
    cfg_block_31_shell_hooks_post => "shell_hooks.post_tool",
    cfg_block_32_local_runtime_cmd => "local_runtime.command",
    cfg_block_33_perm_disable_default => "permissions.disable_default_blocked_paths",
    cfg_block_34_perm_sandbox_image => "permissions.sandbox_image",
    cfg_block_35_browser_chrome_path => "browser.chrome_path",
    cfg_block_36_browser_command => "browser.command",
    cfg_block_37_terminal_ssh_cmd => "terminal.ssh_command",
    cfg_block_38_python_executable => "python.executable",
    cfg_block_39_platforms_python => "platforms.python",
    cfg_block_40_sec_master_key => "security.master_key",
    cfg_block_41_sec_yolo_mode => "security.yolo_mode",
    cfg_block_42_sec_yolo => "security.yolo",
    cfg_block_43_sec_encrypt => "security.encrypt_secrets",
    cfg_block_44_sec_private_urls => "security.allow_private_urls",
    cfg_block_45_vault_locked => "vault.locked",
    cfg_block_46_vault_passphrase_hash => "vault.passphrase_hash",
    cfg_block_47_plugins_roots => "plugins.roots",
    cfg_block_48_mixed_case_gateway => "GaTeWaY.ToKeN",
    cfg_block_49_mixed_case_update => "UpDaTe.RePo_PaTh",
    cfg_block_50_mixed_case_vault => "VaUlT.LoCkEd",
}

config_allowed_tests! {
    cfg_allow_01_model => "model",
    cfg_allow_02_model_default => "model.default",
    cfg_allow_03_model_provider => "model.provider",
    cfg_allow_04_fallback_model => "fallback_model",
    cfg_allow_05_theme => "theme",
    cfg_allow_06_display_lang => "display.language",
    cfg_allow_07_display_personality => "display.personality",
    cfg_allow_08_commands_custom => "commands.custom",
    cfg_allow_09_toolset_coding => "toolset.coding",
    cfg_allow_10_toolset_web => "toolset.web",
    cfg_allow_11_memory_max => "memory.max_entries",
    cfg_allow_12_compression_ratio => "compression.threshold",
    cfg_allow_13_ui_font_size => "ui.font_size",
    cfg_allow_14_ui_sidebar => "ui.sidebar_collapsed",
    cfg_allow_15_telemetry_opt => "telemetry.verbose",
    cfg_allow_16_cron_tz => "cron.timezone",
    cfg_allow_17_agent_max_steps => "agent.max_steps",
    cfg_allow_18_tts_voice => "tts.voice",
    cfg_allow_19_stt_lang => "stt.language",
    cfg_allow_20_profile_label => "profile.display_name",
}

// ============================================================================
// 2. UNC / Device Path & Canonical Containment Matrix (45 tests)
// ============================================================================

macro_rules! unc_rejected_tests {
    ($($name:ident => $path:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    is_unsafe_unc_or_device_path(Path::new($path)),
                    "expected '{}' to be rejected as unsafe UNC/device path",
                    $path
                );
            }
        )*
    };
}

macro_rules! unc_allowed_tests {
    ($($name:ident => $path:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    !is_unsafe_unc_or_device_path(Path::new($path)),
                    "expected '{}' to NOT be flagged as UNC/device path",
                    $path
                );
            }
        )*
    };
}

unc_rejected_tests! {
    unc_rej_01_empty => "",
    unc_rej_02_whitespace => "   ",
    unc_rej_03_nul_byte => "C:\\temp\\foo\0bar",
    unc_rej_04_unc_share => r"\\fileserver\share\secret.txt",
    unc_rej_05_unc_ip => r"\\192.168.1.50\c$\Windows",
    unc_rej_06_unc_localhost => r"\\localhost\admin$",
    unc_rej_07_device_physicaldrive => r"\\.\PhysicalDrive0",
    unc_rej_08_device_pipe => r"\\.\pipe\docker_engine",
    unc_rej_09_device_con => r"\\.\CON",
    unc_rej_10_device_nul => r"\\.\NUL",
    unc_rej_11_verbatim_drive => r"\\?\C:\Windows\System32",
    unc_rej_12_verbatim_unc => r"\\?\UNC\server\share\file",
    unc_rej_13_verbatim_globalroot => r"\\?\GLOBALROOT\Device\Harddisk0",
    unc_rej_14_nt_obj_namespace => r"\??\C:\Windows\win.ini",
    unc_rej_15_nt_obj_unc => r"\??\UNC\evil\share",
    unc_rej_16_fwd_unc_share => "//fileserver/share/data",
    unc_rej_17_fwd_unc_ip => "//10.0.0.1/c$/secret",
    unc_rej_18_fwd_device => "//./PhysicalDrive0",
    unc_rej_19_fwd_verbatim => "//?/C:/Windows",
    unc_rej_20_leading_ws_unc => r"  \\server\share\a",
    unc_rej_21_leading_ws_fwd => "  //server/share/a",
    unc_rej_22_leading_ws_dev => r"  \\.\pipe\test",
    unc_rej_23_leading_ws_verb => r"  \\?\C:\foo",
    unc_rej_24_nul_in_rel => "notes\0.md",
    unc_rej_25_just_double_slash => "//",
}

unc_allowed_tests! {
    unc_ok_01_rel_dot => ".",
    unc_ok_02_rel_file => "skills/demo/SKILL.md",
    unc_ok_03_rel_nested => "a/b/c/file.txt",
    unc_ok_04_win_drive => r"C:\Users\demo\project\README.md",
    unc_ok_05_win_drive_fwd => "C:/Users/demo/project/README.md",
    unc_ok_06_unix_abs => "/home/demo/project/main.rs",
    unc_ok_07_unix_tmp => "/tmp/hermes-work/out.json",
    unc_ok_08_single_file => "SKILL.md",
    unc_ok_09_spaces => r"C:\My Projects\Rainbow Hermes\doc.md",
    unc_ok_10_unicode => "dokumente/übung-ß.md",
}

#[test]
fn containment_01_existing_file_inside_root() {
    let root = tempfile::tempdir().unwrap();
    let f = root.path().join("hello.txt");
    std::fs::write(&f, "ok").unwrap();
    assert!(canonical_path_within(&f, &[root.path().to_path_buf()]));
}

#[test]
fn containment_02_new_file_inside_existing_root() {
    let root = tempfile::tempdir().unwrap();
    let f = root.path().join("future.txt");
    assert!(canonical_path_within(&f, &[root.path().to_path_buf()]));
}

#[test]
fn containment_03_existing_file_outside_root_rejected() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let f = other.path().join("outside.txt");
    std::fs::write(&f, "no").unwrap();
    assert!(!canonical_path_within(&f, &[root.path().to_path_buf()]));
}

#[test]
fn containment_04_traversal_parent_dir_rejected() {
    let root = tempfile::tempdir().unwrap();
    let escape = root.path().join("..").join("escaped.txt");
    assert!(!canonical_path_within(&escape, &[root.path().to_path_buf()]));
}

#[test]
fn containment_05_empty_roots_always_rejected() {
    let root = tempfile::tempdir().unwrap();
    let f = root.path().join("a.txt");
    std::fs::write(&f, "x").unwrap();
    assert!(!canonical_path_within(&f, &[]));
}

#[test]
fn containment_06_second_root_matches() {
    let r1 = tempfile::tempdir().unwrap();
    let r2 = tempfile::tempdir().unwrap();
    let f = r2.path().join("ok.md");
    std::fs::write(&f, "x").unwrap();
    assert!(canonical_path_within(
        &f,
        &[r1.path().to_path_buf(), r2.path().to_path_buf()]
    ));
}

#[test]
fn containment_07_nonexistent_parent_dir_rejected() {
    let root = tempfile::tempdir().unwrap();
    let f = root.path().join("no_such_sub").join("file.txt");
    assert!(!canonical_path_within(&f, &[root.path().to_path_buf()]));
}

#[test]
fn containment_08_unc_candidate_rejected_even_with_roots() {
    let root = tempfile::tempdir().unwrap();
    assert!(!canonical_path_within(
        Path::new(r"\\evil\share\file.txt"),
        &[root.path().to_path_buf()]
    ));
}

#[test]
fn containment_09_device_candidate_rejected() {
    let root = tempfile::tempdir().unwrap();
    assert!(!canonical_path_within(
        Path::new(r"\\.\PhysicalDrive0"),
        &[root.path().to_path_buf()]
    ));
}

#[test]
fn containment_10_dangling_and_escaping_symlinks_rejected() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_existing = outside.path().join("secret.txt");
    std::fs::write(&outside_existing, "secret").unwrap();
    let outside_dangling_target = outside.path().join("does_not_exist_yet.txt");

    let link_escape = root.path().join("escape_link.txt");
    let link_dangling = root.path().join("dangling_link.txt");

    #[cfg(windows)]
    let mk_sym = |src: &Path, dst: &Path| std::os::windows::fs::symlink_file(src, dst);
    #[cfg(unix)]
    let mk_sym = |src: &Path, dst: &Path| std::os::unix::fs::symlink(src, dst);

    if mk_sym(&outside_existing, &link_escape).is_ok() {
        assert!(
            !canonical_path_within(&link_escape, &[root.path().to_path_buf()]),
            "symlink escaping allowed root must be rejected"
        );
    }
    if mk_sym(&outside_dangling_target, &link_dangling).is_ok() {
        assert!(
            !canonical_path_within(&link_dangling, &[root.path().to_path_buf()]),
            "dangling symlink inside allowed root must be rejected outright"
        );
    }
}

// ============================================================================
// 3. Webhook Replay Window (A-10) & SSRF URL Validation (A-12) (75 tests)
// ============================================================================

#[test]
fn wh_ts_01_i64_min_no_panic_rejected() {
    assert!(!timestamp_fresh(&i64::MIN.to_string(), 300));
}

#[test]
fn wh_ts_02_i64_max_no_panic_rejected() {
    assert!(!timestamp_fresh(&i64::MAX.to_string(), 300));
}

#[test]
fn wh_ts_03_i64_min_plus_one_rejected() {
    assert!(!timestamp_fresh(&(i64::MIN + 1).to_string(), 300));
}

#[test]
fn wh_ts_04_i64_max_minus_one_rejected() {
    assert!(!timestamp_fresh(&(i64::MAX - 1).to_string(), 300));
}

#[test]
fn wh_ts_05_zero_rejected() {
    assert!(!timestamp_fresh("0", 300));
}

#[test]
fn wh_ts_06_negative_one_rejected() {
    assert!(!timestamp_fresh("-1", 300));
}

#[test]
fn wh_ts_07_large_negative_rejected() {
    assert!(!timestamp_fresh("-9999999999999", 300));
}

#[test]
fn wh_ts_08_u64_max_unparseable_rejected() {
    assert!(!timestamp_fresh(&u64::MAX.to_string(), 300));
}

#[test]
fn wh_ts_09_now_accepted() {
    assert!(timestamp_fresh(&now_unix_secs().to_string(), 300));
}

#[test]
fn wh_ts_10_now_minus_250_accepted() {
    assert!(timestamp_fresh(&(now_unix_secs() - 250).to_string(), 300));
}

#[test]
fn wh_ts_11_now_plus_250_accepted() {
    assert!(timestamp_fresh(&(now_unix_secs() + 250).to_string(), 300));
}

#[test]
fn wh_ts_12_now_minus_350_rejected() {
    assert!(!timestamp_fresh(&(now_unix_secs() - 350).to_string(), 300));
}

#[test]
fn wh_ts_13_now_plus_350_rejected() {
    assert!(!timestamp_fresh(&(now_unix_secs() + 350).to_string(), 300));
}

#[test]
fn wh_ts_14_empty_and_alpha_rejected() {
    assert!(!timestamp_fresh("", 300));
    assert!(!timestamp_fresh("abc123", 300));
}

#[test]
fn wh_ts_15_hmac_and_ct_eq_deterministic() {
    let h1 = hex_hmac_sha256("key-1", b"payload");
    let h2 = hex_hmac_sha256("key-1", b"payload");
    let h3 = hex_hmac_sha256("key-2", b"payload");
    assert_eq!(h1.len(), 64);
    assert!(ct_eq(&h1, &h2));
    assert!(!ct_eq(&h1, &h3));
}

macro_rules! ssrf_blocked_tests {
    ($($name:ident => $url:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    validate_outbound_webhook_url($url).is_err(),
                    "expected SSRF URL '{}' to be rejected",
                    $url
                );
            }
        )*
    };
}

macro_rules! ssrf_allowed_tests {
    ($($name:ident => $url:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    validate_outbound_webhook_url($url).is_ok(),
                    "expected public webhook URL '{}' to be accepted",
                    $url
                );
            }
        )*
    };
}

ssrf_blocked_tests! {
    ssrf_blk_01_loopback_v4 => "http://127.0.0.1/hook",
    ssrf_blk_02_loopback_v4_port => "http://127.0.0.1:8808/api/status",
    ssrf_blk_03_loopback_v4_alt => "https://127.1.2.3/hook",
    ssrf_blk_04_loopback_v6 => "http://[::1]:8080/hook",
    ssrf_blk_05_localhost => "http://localhost:8808/hook",
    ssrf_blk_06_sub_localhost => "https://api.localhost/hook",
    ssrf_blk_07_rfc1918_10 => "http://10.0.0.1/hook",
    ssrf_blk_08_rfc1918_10_hi => "https://10.255.255.254/hook",
    ssrf_blk_09_rfc1918_172_lo => "http://172.16.0.1/hook",
    ssrf_blk_10_rfc1918_172_hi => "http://172.31.255.254/hook",
    ssrf_blk_11_rfc1918_192 => "http://192.168.0.1/hook",
    ssrf_blk_12_rfc1918_192_hi => "https://192.168.255.254/hook",
    ssrf_blk_13_aws_imds => "http://169.254.169.254/latest/meta-data/",
    ssrf_blk_14_aws_ecs_meta => "http://169.254.170.2/v2/credentials",
    ssrf_blk_15_link_local_v4 => "http://169.254.1.1/hook",
    ssrf_blk_16_link_local_v6 => "http://[fe80::1]/hook",
    ssrf_blk_17_aws_imds_v6 => "http://[fd00:ec2::254]/latest/meta-data/",
    ssrf_blk_18_ula_v6 => "http://[fc00::1]/hook",
    ssrf_blk_19_ula_fd_v6 => "http://[fd12:3456:789a::1]/hook",
    ssrf_blk_20_cgnat_lo => "http://100.64.0.1/hook",
    ssrf_blk_21_cgnat_hi => "http://100.127.255.254/hook",
    ssrf_blk_22_unspecified_v4 => "http://0.0.0.0/hook",
    ssrf_blk_23_unspecified_v6 => "http://[::]/hook",
    ssrf_blk_24_multicast_v4 => "http://224.0.0.1/hook",
    ssrf_blk_25_broadcast_v4 => "http://255.255.255.255/hook",
    ssrf_blk_26_benchmark_v4 => "http://198.18.0.1/hook",
    ssrf_blk_27_reserved_v4 => "http://240.0.0.1/hook",
    ssrf_blk_28_v4_mapped_loopback => "http://[::ffff:127.0.0.1]/hook",
    ssrf_blk_29_v4_mapped_imds => "http://[::ffff:169.254.169.254]/latest",
    ssrf_blk_30_v4_mapped_rfc1918 => "http://[::ffff:10.0.0.5]/hook",
    ssrf_blk_31_decimal_loopback => "http://2130706433/hook",
    ssrf_blk_32_hex_loopback => "http://0x7f000001/hook",
    ssrf_blk_33_gcp_meta => "http://metadata.google.internal/computeMetadata/v1/",
    ssrf_blk_34_gcp_meta_short => "http://metadata.goog/computeMetadata/v1/",
    ssrf_blk_35_instance_data => "http://instance-data/latest/meta-data/",
    ssrf_blk_36_dot_internal => "https://db.corp.internal/hook",
    ssrf_blk_37_dot_local => "http://nas.local/hook",
    ssrf_blk_38_file_scheme => "file:///etc/passwd",
    ssrf_blk_39_gopher_scheme => "gopher://127.0.0.1:6379/_INFO",
    ssrf_blk_40_empty_and_ftp => "ftp://example.com/hook",
}

ssrf_allowed_tests! {
    ssrf_ok_01_https_example => "https://hooks.example.com/v1/events",
    ssrf_ok_02_https_slack => "https://hooks.slack.com/services/T00/B00/XXX",
    ssrf_ok_03_https_discord => "https://discord.com/api/webhooks/123/abc",
    ssrf_ok_04_https_github => "https://api.github.com/repos/owner/repo/dispatches",
    ssrf_ok_05_http_public_ip => "http://93.184.216.34/webhook",
    ssrf_ok_06_https_public_ip => "https://1.1.1.1/hook",
    ssrf_ok_07_https_public_v6 => "https://[2606:2800:220:1:248:1893:25c8:1946]/hook",
    ssrf_ok_08_https_custom_port => "https://events.partner.org:8443/ingest",
    ssrf_ok_09_https_query => "https://receiver.example.net/hook?source=hermes",
    ssrf_ok_10_public_172_outside => "http://172.32.0.1/hook",
}

macro_rules! mcp_url_tests {
    ($($name:ident => ($url:expr, $expect_ok:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let res = McpManager::validate_mcp_http_url($url);
                assert_eq!(
                    res.is_ok(),
                    $expect_ok,
                    "validate_mcp_http_url('{}') returned {:?}",
                    $url,
                    res
                );
            }
        )*
    };
}

mcp_url_tests! {
    mcp_url_01_aws_imds => ("http://169.254.169.254/latest/meta-data", false),
    mcp_url_02_aws_ecs => ("http://169.254.170.2/v2/credentials", false),
    mcp_url_03_aws_v6 => ("http://[fd00:ec2::254]/latest", false),
    mcp_url_04_v4_mapped_imds => ("http://[::ffff:169.254.169.254]/latest", false),
    mcp_url_05_gcp_meta => ("http://metadata.google.internal/computeMetadata", false),
    mcp_url_06_gcp_short => ("http://metadata.goog/computeMetadata", false),
    mcp_url_07_file_scheme => ("file:///etc/hosts", false),
    mcp_url_08_https_remote => ("https://mcp.example.com/v1/rpc", true),
    mcp_url_09_loopback_dev => ("http://127.0.0.1:9100/mcp", true),
    mcp_url_10_localhost_dev => ("http://localhost:3000/mcp", true),
}

// ============================================================================
// 4. Updater Validators & Nix Channel (A-15d) (75 tests)
// ============================================================================

macro_rules! nix_valid_tests {
    ($($name:ident => $ref_str:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    validate_nix_flake_ref($ref_str).is_ok(),
                    "expected valid nix flake ref '{}'",
                    $ref_str
                );
            }
        )*
    };
}

macro_rules! nix_invalid_tests {
    ($($name:ident => $ref_str:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert!(
                    validate_nix_flake_ref($ref_str).is_err(),
                    "expected invalid nix flake ref '{}' to be rejected",
                    $ref_str
                );
            }
        )*
    };
}

nix_valid_tests! {
    nix_ok_01_default => DEFAULT_NIX_FLAKE_REF,
    nix_ok_02_github_bare => "github:B1ackbu2n51/Rainbow-Hermes",
    nix_ok_03_github_main => "github:B1ackbu2n51/Rainbow-Hermes/main",
    nix_ok_04_github_tag => "github:B1ackbu2n51/Rainbow-Hermes/v0.3.2",
    nix_ok_05_github_tag_attr => "github:B1ackbu2n51/Rainbow-Hermes/v0.3.2#default",
    nix_ok_06_github_pkg_attr => "github:B1ackbu2n51/Rainbow-Hermes#hermes-cli",
    nix_ok_07_github_commit => "github:B1ackbu2n51/Rainbow-Hermes/0123456789abcdef",
    nix_ok_08_github_dots => "github:my.org/my.repo#pkg.v1",
    nix_ok_09_github_underscores => "github:my_org/my_repo/release_1#app_bin",
    nix_ok_10_github_hyphens => "github:my-org/my-repo/feat-nix#my-app",
    nix_ok_11_github_nested_ref => "github:owner/repo/refs/tags/v1.2.3#default",
    nix_ok_12_path_unix => "path:/opt/rainbow-hermes",
    nix_ok_13_path_unix_attr => "path:/opt/rainbow-hermes#default",
    nix_ok_14_path_rel => "path:./flake-dir",
    nix_ok_15_path_rel_attr => "path:./flake-dir#hermes",
    nix_ok_16_path_win => r"path:C:\AI\Hermes_rust",
    nix_ok_17_path_win_attr => r"path:C:\AI\Hermes_rust#default",
    nix_ok_18_trimmed_spaces => "  github:owner/repo#default  ",
    nix_ok_19_github_numeric => "github:user123/repo456#pkg789",
}

#[test]
fn nix_ok_20_local_dir_with_flake_nix() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("flake.nix"), "{ outputs = _: {}; }").unwrap();
    let raw = dir.path().to_string_lossy().to_string();
    assert!(validate_nix_flake_ref(&raw).is_ok());
    let with_attr = format!("{raw}#default");
    assert!(validate_nix_flake_ref(&with_attr).is_ok());
}

nix_invalid_tests! {
    nix_bad_01_empty => "",
    nix_bad_02_spaces_only => "   ",
    nix_bad_03_leading_dash => "-flag",
    nix_bad_04_double_dash => "--eval-store=auto",
    nix_bad_05_semicolon => "github:owner/repo;rm -rf /",
    nix_bad_06_pipe => "github:owner/repo|cat /etc/passwd",
    nix_bad_07_amp => "github:owner/repo&whoami",
    nix_bad_08_backtick => "github:owner/`id`",
    nix_bad_09_dollar_sub => "github:owner/$(whoami)",
    nix_bad_10_parens => "github:owner/repo()",
    nix_bad_11_newline => "github:owner/repo\nwhoami",
    nix_bad_12_cr => "github:owner/repo\rwhoami",
    nix_bad_13_traversal => "path:../secret",
    nix_bad_14_traversal_mid => "path:/opt/hermes/../../etc",
    nix_bad_15_github_missing_repo => "github:onlyowner",
    nix_bad_16_github_empty_owner => "github:/repo",
    nix_bad_17_github_empty_repo => "github:owner/",
    nix_bad_18_empty_attr => "github:owner/repo#",
    nix_bad_19_double_hash => "github:owner/repo#a#b",
    nix_bad_20_space_in_ref => "github:owner/repo --impure",
    nix_bad_21_path_empty => "path:",
    nix_bad_22_path_unc => r"path:\\evil\share\flake",
    nix_bad_23_raw_unc => r"\\evil\share\flake",
    nix_bad_24_quotes => "github:owner/repo\"#x",
    nix_bad_25_nonexistent_local_dir => "/nonexistent_dir_without_flake_987654321",
}

macro_rules! github_repo_tests {
    ($($name:ident => ($raw:expr, $ok:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(validate_github_repo($raw).is_ok(), $ok, "repo='{}'", $raw);
            }
        )*
    };
}

github_repo_tests! {
    gh_repo_01_valid => ("B1ackbu2n51/Rainbow-Hermes", true),
    gh_repo_02_url => ("https://github.com/B1ackbu2n51/Rainbow-Hermes.git", true),
    gh_repo_03_empty_default => ("", true),
    gh_repo_04_dots_and_underscores => ("org_1/repo.name-2", true),
    gh_repo_05_missing_slash => ("justowner", false),
    gh_repo_06_extra_slash => ("a/b/c", false),
    gh_repo_07_traversal => ("owner/..repo", false),
    gh_repo_08_semicolon => ("owner/repo;id", false),
    gh_repo_09_space => ("owner/repo name", false),
    gh_repo_10_query => ("owner/repo?x=1", false),
}

macro_rules! docker_image_tests {
    ($($name:ident => ($raw:expr, $ok:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(validate_docker_image($raw).is_ok(), $ok, "img='{}'", $raw);
            }
        )*
    };
}

docker_image_tests! {
    docker_img_01_ghcr => ("ghcr.io/b1ackbu2n51/rainbow-hermes:latest", true),
    docker_img_02_digest => ("ghcr.io/org/app@sha256:0123456789abcdef", true),
    docker_img_03_port => ("registry.example.com:5000/team/hermes:v1.2.3", true),
    docker_img_04_simple => ("hermes:0.3.2", true),
    docker_img_05_empty => ("", false),
    docker_img_06_flag => ("--privileged", false),
    docker_img_07_semicolon => ("repo/img:tag;rm -rf /", false),
    docker_img_08_traversal => ("repo/../img:latest", false),
    docker_img_09_space => ("repo/img --all-tags", false),
    docker_img_10_leading_slash => ("/etc/passwd", false),
}

#[test]
fn upd_semver_01_standard_v_prefix() {
    assert_eq!(extract_semver("v0.3.2"), Some((0, 3, 2)));
}

#[test]
fn upd_semver_02_release_tag_prefix() {
    assert_eq!(extract_semver("Rainbow-Hermes-Rust-V1.2.14"), Some((1, 2, 14)));
}

#[test]
fn upd_semver_03_prerelease_suffix() {
    assert_eq!(extract_semver("v2.0.5-rc1"), Some((2, 0, 5)));
}

#[test]
fn upd_semver_04_none_on_invalid() {
    assert_eq!(extract_semver("no-version-here"), None);
}

#[test]
fn upd_sha256sums_05_match_and_mismatch() {
    let hash = "a".repeat(64);
    let wrong = "b".repeat(64);
    let sums = format!("{hash}  hermes-installer-win.exe\n# comment\n");
    assert_eq!(verify_sha256sums(&sums, "hermes-installer-win.exe", &hash), Some(true));
    assert_eq!(verify_sha256sums(&sums, "hermes-installer-win.exe", &wrong), Some(false));
    assert_eq!(verify_sha256sums(&sums, "missing.exe", &hash), None);
}

#[test]
fn upd_sha256sums_06_binary_star_prefix() {
    let hash = "0123456789abcdef".repeat(4);
    let sums = format!("{hash} *hermes-installer-linux-x86_64\n");
    assert_eq!(
        verify_sha256sums(&sums, "hermes-installer-linux-x86_64", &hash.to_uppercase()),
        Some(true)
    );
}

#[tokio::test]
async fn nix_channel_01_missing_binary_structured_error() {
    let _env = ENV_MUTEX.lock().await;
    let _bin = ScopedEnvVar::set("HERMES_NIX_BIN", "definitely_missing_nix_bin_999.exe");
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("update.nix_flake", DEFAULT_NIX_FLAKE_REF).unwrap();
    let res = nix_channel(&db, true);
    assert_eq!(res["ok"], false);
    assert_eq!(res["channel"], "nix");
    assert_eq!(res["nix_available"], false);
    assert_eq!(res["flake_ref"], DEFAULT_NIX_FLAKE_REF);
}

#[tokio::test]
async fn nix_channel_02_invalid_flake_rejected_before_exec() {
    let _env = ENV_MUTEX.lock().await;
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("update.nix_flake", "--impure;whoami").unwrap();
    let res = nix_channel(&db, true);
    assert_eq!(res["ok"], false);
    assert_eq!(res["channel"], "nix");
}

fn create_mock_nix_script(dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let p = dir.join("mock_nix_matrix.cmd");
        std::fs::write(
            &p,
            "@echo off\r\n\
if \"%1\"==\"--version\" (echo nix 2.25.0 & exit /b 0)\r\n\
if \"%1\"==\"flake\" (echo {\"revision\":\"deadbeef1234\"} & exit /b 0)\r\n\
if \"%1\"==\"profile\" (\r\n\
  if \"%2\"==\"list\" (echo {\"elements\":{\"rainbow-hermes\":{\"active\":true}}} & exit /b 0)\r\n\
  echo upgraded & exit /b 0\r\n\
)\r\n\
exit /b 1\r\n",
        )
        .unwrap();
        p
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("mock_nix_matrix.sh");
        std::fs::write(
            &p,
            "#!/bin/sh\n\
case \"$1\" in\n\
  --version) echo 'nix 2.25.0'; exit 0 ;;\n\
  flake) echo '{\"revision\":\"deadbeef1234\"}'; exit 0 ;;\n\
  profile) if [ \"$2\" = \"list\" ]; then echo '{\"elements\":{\"rainbow-hermes\":{\"active\":true}}}'; else echo 'upgraded'; fi; exit 0 ;;\n\
esac\n\
exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }
}

#[tokio::test]
async fn nix_channel_03_mock_dry_run_returns_metadata_and_profile() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let mock = create_mock_nix_script(tmp.path());
    let _bin = ScopedEnvVar::set("HERMES_NIX_BIN", mock.to_str().unwrap());
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("update.nix_flake", "github:B1ackbu2n51/Rainbow-Hermes#default")
        .unwrap();
    let res = nix_channel(&db, true);
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["channel"], "nix");
    assert_eq!(res["dry_run"], true);
    assert_eq!(res["revision"], "deadbeef1234");
    assert!(res["profile_entries"]["rainbow-hermes"].is_object());
}

#[tokio::test]
async fn nix_channel_04_mock_apply_records_last_channel() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let mock = create_mock_nix_script(tmp.path());
    let _bin = ScopedEnvVar::set("HERMES_NIX_BIN", mock.to_str().unwrap());
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("update.nix_flake", "github:B1ackbu2n51/Rainbow-Hermes#default")
        .unwrap();
    let res = nix_channel(&db, false);
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["channel"], "nix");
    assert_eq!(res["dry_run"], false);
    assert_eq!(res["revision"], "deadbeef1234");
    assert_eq!(
        db.get_config("update.last_channel").unwrap().as_deref(),
        Some("nix")
    );
    assert!(db.get_config("update.last_updated_at").unwrap().is_some());
}

// ============================================================================
// 5. Complete 121-Key i18n DE/EN Parity, Locale Normalization & API (160 tests)
// ============================================================================

macro_rules! i18n_key_parity_tests {
    ($($name:ident => $key:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let de = i18n::catalog("de");
                let en = i18n::catalog("en");
                let de_val = de.get($key).and_then(Value::as_str).unwrap_or("");
                let en_val = en.get($key).and_then(Value::as_str).unwrap_or("");
                assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", $key);
                assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", $key);
                assert_eq!(i18n::translate("de-DE", $key), de_val);
                assert_eq!(i18n::translate("en-US", $key), en_val);
            }
        )*
    };
}

i18n_key_parity_tests! {
    i18n_k001_rail_chat => "rail_chat",
    i18n_k002_rail_center => "rail_center",
    i18n_k003_rail_command_center => "rail_command_center",
    i18n_k004_rail_skills => "rail_skills",
    i18n_k005_rail_capabilities => "rail_capabilities",
    i18n_k006_rail_bots => "rail_bots",
    i18n_k007_rail_messaging => "rail_messaging",
    i18n_k008_rail_artifacts => "rail_artifacts",
    i18n_k009_rail_cron => "rail_cron",
    i18n_k010_rail_agents => "rail_agents",
    i18n_k011_rail_settings => "rail_settings",
    i18n_k012_rail_info => "rail_info",
    i18n_k013_rail_about => "rail_about",
    i18n_k014_new_session => "new_session",
    i18n_k015_sessions_tab => "sessions_tab",
    i18n_k016_bots_tab => "bots_tab",
    i18n_k017_composer_placeholder => "composer_placeholder",
    i18n_k018_send_btn => "send_btn",
    i18n_k019_stop_btn => "stop_btn",
    i18n_k020_terminal_toggle => "terminal_toggle",
    i18n_k021_changed_files_title => "changed_files_title",
    i18n_k022_timeline_title => "timeline_title",
    i18n_k023_queue_label => "queue_label",
    i18n_k024_status_connecting => "status_connecting",
    i18n_k025_model_loading => "model_loading",
    i18n_k026_profile_default => "profile_default",
    i18n_k027_art_all => "art_all",
    i18n_k028_art_markdown => "art_markdown",
    i18n_k029_art_code => "art_code",
    i18n_k030_art_images => "art_images",
    i18n_k031_art_documents => "art_documents",
    i18n_k032_art_links => "art_links",
    i18n_k033_cap_skills => "cap_skills",
    i18n_k034_cap_memory => "cap_memory",
    i18n_k035_cap_mcp => "cap_mcp",
    i18n_k036_cap_toolsets => "cap_toolsets",
    i18n_k037_cap_plugins => "cap_plugins",
    i18n_k038_cap_connectors => "cap_connectors",
    i18n_k039_send => "send",
    i18n_k040_stop => "stop",
    i18n_k041_settings => "settings",
    i18n_k042_reasoning => "reasoning",
    i18n_k043_search => "search",
    i18n_k044_save => "save",
    i18n_k045_cancel => "cancel",
    i18n_k046_delete => "delete",
    i18n_k047_refresh => "refresh",
    i18n_k048_copy => "copy",
    i18n_k049_close => "close",
    i18n_k050_apply => "apply",
    i18n_k051_reset => "reset",
    i18n_k052_confirm => "confirm",
    i18n_k053_export => "export",
    i18n_k054_import => "import",
    i18n_k055_retry => "retry",
    i18n_k056_loading => "loading",
    i18n_k057_empty => "empty",
    i18n_k058_enabled => "enabled",
    i18n_k059_disabled => "disabled",
    i18n_k060_active => "active",
    i18n_k061_inactive => "inactive",
    i18n_k062_cc_title => "cc_title",
    i18n_k063_cc_goals => "cc_goals",
    i18n_k064_cc_kanban => "cc_kanban",
    i18n_k065_cc_todo => "cc_todo",
    i18n_k066_cc_in_progress => "cc_in_progress",
    i18n_k067_cc_review => "cc_review",
    i18n_k068_cc_done => "cc_done",
    i18n_k069_cc_blocked => "cc_blocked",
    i18n_k070_cc_new_goal => "cc_new_goal",
    i18n_k071_cc_verify => "cc_verify",
    i18n_k072_cc_heartbeat => "cc_heartbeat",
    i18n_k073_dash_title => "dash_title",
    i18n_k074_dash_overview => "dash_overview",
    i18n_k075_dash_health => "dash_health",
    i18n_k076_dash_sessions => "dash_sessions",
    i18n_k077_dash_tokens => "dash_tokens",
    i18n_k078_dash_cache_hits => "dash_cache_hits",
    i18n_k079_dash_platforms => "dash_platforms",
    i18n_k080_dash_plugins => "dash_plugins",
    i18n_k081_dash_mcp => "dash_mcp",
    i18n_k082_dash_uptime => "dash_uptime",
    i18n_k083_dash_open_webapp => "dash_open_webapp",
    i18n_k084_tc_title => "tc_title",
    i18n_k085_tc_run => "tc_run",
    i18n_k086_tc_trends => "tc_trends",
    i18n_k087_tc_score => "tc_score",
    i18n_k088_tc_regressions => "tc_regressions",
    i18n_k089_tc_failures => "tc_failures",
    i18n_k090_tc_repro_verified => "tc_repro_verified",
    i18n_k091_tc_suite_soul => "tc_suite_soul",
    i18n_k092_tc_suite_agents => "tc_suite_agents",
    i18n_k093_tc_suite_security => "tc_suite_security",
    i18n_k094_tc_suite_memory => "tc_suite_memory",
    i18n_k095_tc_suite_agent => "tc_suite_agent",
    i18n_k096_tc_suite_multi_agent => "tc_suite_multi_agent",
    i18n_k097_align_gate_title => "align_gate_title",
    i18n_k098_align_pass => "align_pass",
    i18n_k099_align_fail => "align_fail",
    i18n_k100_plug_disk_cleanup => "plug_disk_cleanup",
    i18n_k101_plug_security_guidance => "plug_security_guidance",
    i18n_k102_plug_native => "plug_native",
    i18n_k103_plug_bridge => "plug_bridge",
    i18n_k104_cmd_palette => "cmd_palette",
    i18n_k105_cmd_registry => "cmd_registry",
    i18n_k106_sec_audit => "sec_audit",
    i18n_k107_sec_approvals => "sec_approvals",
    i18n_k108_sec_sandbox => "sec_sandbox",
    i18n_k109_sec_vault => "sec_vault",
    i18n_k110_sec_pairing => "sec_pairing",
    i18n_k111_upd_title => "upd_title",
    i18n_k112_upd_check => "upd_check",
    i18n_k113_upd_apply => "upd_apply",
    i18n_k114_upd_channel_nix => "upd_channel_nix",
    i18n_k115_upd_channel_github => "upd_channel_github",
    i18n_k116_upd_channel_docker => "upd_channel_docker",
    i18n_k117_upd_channel_git => "upd_channel_git",
    i18n_k118_err_generic => "err_generic",
    i18n_k119_err_network => "err_network",
    i18n_k120_err_unauthorized => "err_unauthorized",
    i18n_k121_err_blocked => "err_blocked",
}

macro_rules! i18n_locale_norm_tests {
    ($($name:ident => ($raw:expr, $expected:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(i18n::normalize_language($raw), $expected);
            }
        )*
    };
}

i18n_locale_norm_tests! {
    i18n_loc_01_de => ("de", "de"),
    i18n_loc_02_de_upper => ("DE", "de"),
    i18n_loc_03_de_de => ("de-DE", "de"),
    i18n_loc_04_de_at => ("de-AT", "de"),
    i18n_loc_05_de_ch => ("de_CH", "de"),
    i18n_loc_06_en => ("en", "en"),
    i18n_loc_07_en_upper => ("EN", "en"),
    i18n_loc_08_en_us => ("en-US", "en"),
    i18n_loc_09_en_gb => ("en-GB", "en"),
    i18n_loc_10_en_au => ("en_AU", "en"),
    i18n_loc_11_en_padded => ("  en-CA  ", "en"),
    i18n_loc_12_english_word => ("english", "en"),
    i18n_loc_13_empty_default => ("", "de"),
    i18n_loc_14_spaces_default => ("   ", "de"),
    i18n_loc_15_fr_default => ("fr-FR", "de"),
    i18n_loc_16_es_default => ("es", "de"),
    i18n_loc_17_ja_default => ("ja-JP", "de"),
    i18n_loc_18_zh_default => ("zh-CN", "de"),
    i18n_loc_19_invalid_prefix => ("ent", "de"),
    i18n_loc_20_mixed_case_en => ("En-Us", "en"),
}

#[test]
fn i18n_parity_01_verify_catalog_parity_passes() {
    let n = i18n::verify_catalog_parity().expect("exact symmetry");
    assert_eq!(n, 121);
}

#[test]
fn i18n_parity_02_supported_languages_exact() {
    assert_eq!(i18n::supported_languages(), &["de", "en"]);
}

#[test]
fn i18n_parity_03_unknown_key_returns_key() {
    assert_eq!(i18n::translate("en", "totally_unknown_key"), "totally_unknown_key");
    assert_eq!(i18n::translate("de", "totally_unknown_key"), "totally_unknown_key");
}

#[test]
fn i18n_parity_04_empty_key_returns_empty() {
    assert_eq!(i18n::translate("en", ""), "");
    assert_eq!(i18n::translate("de", "   "), "");
}

#[test]
fn i18n_parity_05_trimmed_key_lookup() {
    assert_eq!(i18n::translate("en", "  send  "), "Send");
    assert_eq!(i18n::translate("de", "  send  "), "Senden");
}

#[test]
fn i18n_parity_06_catalog_sizes_match() {
    assert_eq!(i18n::catalog("de").len(), i18n::catalog("en").len());
    assert!(i18n::catalog("de").len() >= 120);
}

#[test]
fn i18n_parity_07_legacy_rpc_six_keys_present() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    for k in ["send", "stop", "new_session", "settings", "reasoning", "search"] {
        assert!(de.contains_key(k), "DE missing {k}");
        assert!(en.contains_key(k), "EN missing {k}");
    }
}

#[test]
fn i18n_parity_08_de_and_en_actually_differ_for_translated_keys() {
    assert_ne!(i18n::translate("de", "save"), i18n::translate("en", "save"));
    assert_ne!(i18n::translate("de", "err_blocked"), i18n::translate("en", "err_blocked"));
}

#[test]
fn i18n_parity_09_desktop_i18n_js_keys_subset_verified() {
    let cat = i18n::catalog("de");
    for k in [
        "rail_chat",
        "cc_kanban",
        "dash_overview",
        "tc_suite_multi_agent",
        "plug_disk_cleanup",
        "upd_channel_nix",
        "err_unauthorized",
    ] {
        assert!(cat.contains_key(k), "missing {k}");
    }
}

#[tokio::test]
async fn i18n_api_01_rest_index_default_de() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/i18n"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["lang"], "de");
    assert_eq!(body["default"], "de");
    assert!(body["key_count"].as_u64().unwrap() >= 120);
    assert_eq!(body["catalog"]["send"], "Senden");
    h.abort();
}

#[tokio::test]
async fn i18n_api_02_rest_index_query_en() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/i18n?lang=en-US"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["lang"], "en");
    assert_eq!(body["catalog"]["send"], "Send");
    h.abort();
}

#[tokio::test]
async fn i18n_api_03_rest_path_en() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/i18n/en"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["lang"], "en");
    assert_eq!(body["catalog"]["tc_title"], "Test Controller");
    h.abort();
}

#[tokio::test]
async fn i18n_api_04_rest_path_de_de() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/i18n/de-DE"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["lang"], "de");
    assert_eq!(body["catalog"]["tc_title"], "Test-Controller");
    h.abort();
}

#[tokio::test]
async fn i18n_api_05_rest_path_unknown_falls_back_to_de() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/i18n/zz-ZZ"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["lang"], "de");
    h.abort();
}

#[tokio::test]
async fn i18n_rpc_06_languages_returns_de_and_en() {
    let (state, _) = make_test_state();
    let resp: Value = serde_json::from_str(
        &dispatch_rpc(&state, 1, &json!({ "id": 1, "method": "i18n.languages" })).await,
    )
    .unwrap();
    assert_eq!(resp["result"]["ok"], true);
    assert_eq!(resp["result"]["default"], "de");
    let langs = resp["result"]["languages"].as_array().unwrap();
    assert!(langs.contains(&json!("de")));
    assert!(langs.contains(&json!("en")));
}

#[tokio::test]
async fn i18n_rpc_07_catalog_en_full_keys() {
    let (state, _) = make_test_state();
    let resp: Value = serde_json::from_str(
        &dispatch_rpc(
            &state,
            2,
            &json!({ "id": 2, "method": "i18n.catalog", "params": { "lang": "en-GB" } }),
        )
        .await,
    )
    .unwrap();
    assert_eq!(resp["result"]["ok"], true);
    assert_eq!(resp["result"]["lang"], "en");
    assert!(resp["result"]["key_count"].as_u64().unwrap() >= 120);
    assert_eq!(resp["result"]["catalog"]["send"], "Send");
    assert_eq!(resp["result"]["catalog"]["settings"], "Settings");
}

#[tokio::test]
async fn i18n_rpc_08_catalog_default_de() {
    let (state, _) = make_test_state();
    let resp: Value = serde_json::from_str(
        &dispatch_rpc(&state, 3, &json!({ "id": 3, "method": "i18n.catalog" })).await,
    )
    .unwrap();
    assert_eq!(resp["result"]["ok"], true);
    assert_eq!(resp["result"]["lang"], "de");
    assert_eq!(resp["result"]["catalog"]["send"], "Senden");
    assert_eq!(resp["result"]["catalog"]["settings"], "Einstellungen");
}

#[tokio::test]
async fn i18n_rpc_09_catalog_de_has_updater_and_alignment_keys() {
    let (state, _) = make_test_state();
    let resp: Value = serde_json::from_str(
        &dispatch_rpc(
            &state,
            4,
            &json!({ "id": 4, "method": "i18n.catalog", "params": { "lang": "de" } }),
        )
        .await,
    )
    .unwrap();
    assert_eq!(resp["result"]["catalog"]["upd_channel_nix"], "Kanal: Nix");
    assert_eq!(resp["result"]["catalog"]["align_gate_title"], "Alignment-Gate");
}

#[tokio::test]
async fn i18n_rpc_10_catalog_en_has_plugin_keys() {
    let (state, _) = make_test_state();
    let resp: Value = serde_json::from_str(
        &dispatch_rpc(
            &state,
            5,
            &json!({ "id": 5, "method": "i18n.catalog", "params": { "lang": "en" } }),
        )
        .await,
    )
    .unwrap();
    assert_eq!(resp["result"]["catalog"]["plug_disk_cleanup"], "Disk Cleanup");
    assert_eq!(
        resp["result"]["catalog"]["plug_security_guidance"],
        "Security Guidance"
    );
}

// ============================================================================
// 6. Auth Modes, Session HMAC, Basic Auth & Token Gate (30 tests)
// ============================================================================

#[tokio::test]
async fn auth_01_default_mode_is_token() {
    let (state, _) = make_test_state();
    assert_eq!(state.active_auth_mode(), "token");
}

#[tokio::test]
async fn auth_02_mode_cookie() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "cookie").unwrap();
    assert_eq!(state.active_auth_mode(), "cookie");
}

#[tokio::test]
async fn auth_03_mode_basic() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "basic").unwrap();
    assert_eq!(state.active_auth_mode(), "basic");
}

#[tokio::test]
async fn auth_04_mode_session() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "session").unwrap();
    assert_eq!(state.active_auth_mode(), "session");
}

#[tokio::test]
async fn auth_05_mode_self_hosted() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "self_hosted").unwrap();
    assert_eq!(state.active_auth_mode(), "self_hosted");
}

#[tokio::test]
async fn auth_06_unknown_mode_falls_back_to_token() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "invalid_xyz").unwrap();
    assert_eq!(state.active_auth_mode(), "token");
}

#[tokio::test]
async fn auth_07_basic_credentials_exact_match() {
    let (state, db) = make_test_state();
    db.set_config("gateway.basic_user", "hermes").unwrap();
    db.set_config("gateway.basic_password", "s3cr3t!").unwrap();
    assert!(state.verify_basic_credentials("hermes", "s3cr3t!"));
    assert!(!state.verify_basic_credentials("hermes", "wrong"));
    assert!(!state.verify_basic_credentials("other", "s3cr3t!"));
}

#[tokio::test]
async fn auth_08_basic_credentials_empty_fails_closed() {
    let (state, _) = make_test_state();
    assert!(!state.verify_basic_credentials("admin", ""));
    assert!(!state.verify_basic_credentials("", ""));
}

#[tokio::test]
async fn auth_09_session_token_roundtrip() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-key").unwrap();
    let tok = state.issue_session_token(3600).expect("issued token");
    assert!(tok.starts_with("v1."));
    assert!(state.verify_session_token(&tok));
}

#[tokio::test]
async fn auth_10_session_token_none_without_secret() {
    let (state, _) = make_test_state();
    assert!(state.issue_session_token(3600).is_none());
}

#[tokio::test]
async fn auth_11_session_token_tampered_sig_rejected() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-key").unwrap();
    let tok = state.issue_session_token(3600).unwrap();
    assert!(!state.verify_session_token(&format!("{tok}A")));
}

#[tokio::test]
async fn auth_12_session_token_wrong_version_rejected() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-key").unwrap();
    let tok = state.issue_session_token(3600).unwrap();
    let v2 = tok.replacen("v1.", "v2.", 1);
    assert!(!state.verify_session_token(&v2));
}

#[tokio::test]
async fn auth_13_session_token_expired_rejected() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-key").unwrap();
    assert!(!state.verify_session_token("v1.1.deadbeef"));
}

#[tokio::test]
async fn auth_14_session_token_non_numeric_exp_rejected() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-key").unwrap();
    assert!(!state.verify_session_token("v1.notanumber.sig"));
}

#[tokio::test]
async fn auth_15_session_token_empty_sig_rejected() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-key").unwrap();
    assert!(!state.verify_session_token("v1.9999999999."));
}

#[tokio::test]
async fn auth_16_session_token_missing_parts_rejected() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-key").unwrap();
    assert!(!state.verify_session_token("v1.9999999999"));
    assert!(!state.verify_session_token(""));
}

#[tokio::test]
async fn auth_17_session_token_secret_rotation_invalidates_old() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "secret-old").unwrap();
    let tok = state.issue_session_token(3600).unwrap();
    assert!(state.verify_session_token(&tok));
    db.set_config("gateway.session_secret", "secret-new").unwrap();
    assert!(!state.verify_session_token(&tok));
}

#[tokio::test]
async fn auth_18_session_token_uses_token_fallback_key() {
    let (state, db) = make_test_state();
    db.set_config("gateway.token", "fallback-token-key").unwrap();
    let tok = state.issue_session_token(600).expect("token via fallback");
    assert!(state.verify_session_token(&tok));
}

#[tokio::test]
async fn auth_19_session_token_uses_basic_password_fallback_key() {
    let (state, db) = make_test_state();
    db.set_config("gateway.basic_password", "basic-pw-key").unwrap();
    let tok = state.issue_session_token(600).expect("token via basic pw");
    assert!(state.verify_session_token(&tok));
}

#[tokio::test]
async fn auth_20_session_token_whitespace_trimmed() {
    let (state, db) = make_test_state();
    db.set_config("gateway.session_secret", "hmac-secret-trim").unwrap();
    let tok = state.issue_session_token(3600).unwrap();
    assert!(state.verify_session_token(&format!("  {tok}  ")));
}

#[tokio::test]
async fn auth_21_gate_lan_without_token_401() {
    let (state, db) = make_test_state();
    db.set_config("gateway.token", "top-secret-123").unwrap();
    let (base, h) = spawn_peer_gateway(state, [192, 168, 1, 99]).await;
    let status = no_redirect_client()
        .get(format!("{base}/api/status"))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    h.abort();
}

#[tokio::test]
async fn auth_22_gate_lan_with_bearer_token_200() {
    let (state, db) = make_test_state();
    db.set_config("gateway.token", "top-secret-123").unwrap();
    let (base, h) = spawn_peer_gateway(state, [192, 168, 1, 99]).await;
    let status = no_redirect_client()
        .get(format!("{base}/api/status"))
        .header("Authorization", "Bearer top-secret-123")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::OK);
    h.abort();
}

#[tokio::test]
async fn auth_23_gate_lan_with_wrong_bearer_401() {
    let (state, db) = make_test_state();
    db.set_config("gateway.token", "top-secret-123").unwrap();
    let (base, h) = spawn_peer_gateway(state, [192, 168, 1, 99]).await;
    let status = no_redirect_client()
        .get(format!("{base}/api/status"))
        .header("Authorization", "Bearer wrong-token")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    h.abort();
}

#[tokio::test]
async fn auth_24_gate_basic_auth_accepts_valid_and_rejects_bad() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "basic").unwrap();
    db.set_config("gateway.basic_user", "ops").unwrap();
    db.set_config("gateway.basic_password", "pass42").unwrap();
    let (base, h) = spawn_peer_gateway(state, [127, 0, 0, 1]).await;
    let c = no_redirect_client();
    assert_eq!(
        c.get(format!("{base}/api/status")).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let good = base64::engine::general_purpose::STANDARD.encode("ops:pass42");
    assert_eq!(
        c.get(format!("{base}/api/status"))
            .header("Authorization", format!("Basic {good}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    h.abort();
}

#[tokio::test]
async fn auth_25_gate_self_hosted_rejects_lan_spoof() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "self_hosted").unwrap();
    db.set_config("gateway.trusted_proxy_header", "X-Forwarded-User")
        .unwrap();
    let (base, h) = spawn_peer_gateway(state, [10, 0, 0, 77]).await;
    let status = no_redirect_client()
        .get(format!("{base}/api/status"))
        .header("X-Forwarded-User", "spoof-admin")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    h.abort();
}

#[tokio::test]
async fn auth_26_gate_self_hosted_accepts_loopback_proxy_header() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "self_hosted").unwrap();
    db.set_config("gateway.trusted_proxy_header", "X-Forwarded-User")
        .unwrap();
    let (base, h) = spawn_peer_gateway(state, [127, 0, 0, 1]).await;
    let status = no_redirect_client()
        .get(format!("{base}/api/status"))
        .header("X-Forwarded-User", "alice")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::OK);
    h.abort();
}

#[tokio::test]
async fn auth_27_gate_session_mode_accepts_signed_cookie() {
    let (state, db) = make_test_state();
    db.set_config("gateway.auth_mode", "session").unwrap();
    db.set_config("gateway.session_secret", "sess-sec-99").unwrap();
    let signed = state.issue_session_token(3600).unwrap();
    let (base, h) = spawn_peer_gateway(state, [192, 168, 1, 20]).await;
    let status = no_redirect_client()
        .get(format!("{base}/api/status"))
        .header("Cookie", format!("hermes_session={signed}"))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::OK);
    h.abort();
}

#[tokio::test]
async fn auth_28_gate_http_config_blocks_terminal_cwd() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/config"))
        .json(&json!({ "key": "terminal.cwd", "value": "C:\\Windows" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "{body}");
    assert!(db.get_config("terminal.cwd").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn auth_29_gate_http_config_blocks_artifacts_registered_paths() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/config"))
        .json(&json!({ "key": "artifacts.registered_paths", "value": "[\"C:\\\\Windows\"]" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "{body}");
    assert!(db.get_config("artifacts.registered_paths").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn auth_30_gate_http_config_allows_safe_key() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/config"))
        .json(&json!({ "key": "display.language", "value": "en" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(
        db.get_config("display.language").unwrap().as_deref(),
        Some("en")
    );
    h.abort();
}

// ============================================================================
// 7. Dynamic Commands, Dashboard, Test Controller & Native Plugins (40 tests)
// ============================================================================

#[tokio::test]
async fn cmd_api_01_get_commands_returns_builtins_and_native_plugins() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/commands"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    let cmds = body["commands"].as_array().unwrap();
    assert!(cmds.len() >= 24);
    assert!(cmds.iter().any(|c| c["name"] == "disk-cleanup"));
    assert!(cmds.iter().any(|c| c["name"] == "security-guidance"));
    h.abort();
}

#[tokio::test]
async fn cmd_api_02_get_commands_includes_custom_config_command() {
    let (state, db) = make_test_state();
    db.set_config(
        "commands.custom",
        r#"[{"name":"deploy-check","description":"Verify deploy","category":"admin"}]"#,
    )
    .unwrap();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/commands"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(body["commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "deploy-check"));
    h.abort();
}

#[tokio::test]
async fn cmd_api_03_execute_help() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/commands/execute"))
        .json(&json!({ "command": "/help" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["command"], "/help");
    assert!(body["output"].as_str().unwrap().contains("/disk-cleanup"));
    h.abort();
}

#[tokio::test]
async fn cmd_api_04_execute_status() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/commands/execute"))
        .json(&json!({ "command": "/status" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["status"]["health"], "ok");
    h.abort();
}

#[tokio::test]
async fn cmd_api_05_execute_disk_cleanup_status() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/commands/execute"))
        .json(&json!({ "command": "/disk-cleanup status" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert!(!body["output"].as_str().unwrap().is_empty());
    h.abort();
}

#[tokio::test]
async fn cmd_api_06_execute_security_guidance_rules() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/commands/execute"))
        .json(&json!({ "command": "/security-guidance", "args": ["rules"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert!(body["output"].as_str().unwrap().contains("sql_injection"));
    h.abort();
}

#[tokio::test]
async fn cmd_api_07_execute_rejects_disallowed_command() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/commands/execute"))
        .json(&json!({ "command": "/yolo on" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    h.abort();
}

#[tokio::test]
async fn cmd_api_08_execute_rejects_empty_command() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/commands/execute"))
        .json(&json!({ "command": "   " }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    h.abort();
}

#[tokio::test]
async fn dash_01_html_status_200_utf8() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .get(format!("{base}/dashboard"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp.headers().get("content-type").unwrap().to_str().unwrap();
    assert!(ct.contains("text/html") && ct.contains("utf-8"));
    h.abort();
}

#[tokio::test]
async fn dash_02_html_has_csp_and_nosniff() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .get(format!("{base}/dashboard"))
        .send()
        .await
        .unwrap();
    assert!(resp.headers().contains_key("content-security-policy"));
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap().to_str().unwrap(),
        "nosniff"
    );
    h.abort();
}

#[tokio::test]
async fn dash_03_html_contains_spa_link_and_telemetry_endpoints() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let html = no_redirect_client()
        .get(format!("{base}/dashboard"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("href=\"/\""));
    assert!(html.contains("/api/dashboard/overview"));
    assert!(html.contains("/api/test-controller/run"));
    assert!(html.contains("/api/plugins/native/invoke"));
    h.abort();
}

#[tokio::test]
async fn dash_04_overview_contains_all_required_fields() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/dashboard/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["health"], "ok");
    for field in [
        "version",
        "health",
        "sessions_count",
        "goals_summary",
        "usage_summary",
        "platforms_count",
        "plugins_count",
        "mcp_servers_count",
        "commands_count",
        "i18n_languages",
        "test_controller_latest_trend",
        "timestamp",
    ] {
        assert!(body.get(field).is_some(), "missing overview field '{field}': {body}");
    }
    h.abort();
}

#[tokio::test]
async fn dash_05_overview_counts_sessions_live() {
    let (state, db) = make_test_state();
    db.create_session("dash-s1", "test", None).unwrap();
    db.create_session("dash-s2", "test", None).unwrap();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/dashboard/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["sessions_count"], 2);
    h.abort();
}

#[tokio::test]
async fn dash_06_overview_counts_goals_summary() {
    let (state, db) = make_test_state();
    db.create_session("dash-g-sess", "test", None).unwrap();
    let _ = db.create_goal(&hermes_state::CreateGoalInput {
        session_id: "dash-g-sess".into(),
        title: "Ship Phase 2".into(),
        objective: "Verify dashboard goals summary".into(),
        definition_of_done: "all green".into(),
        max_steps: Some(10),
        max_tokens: Some(10000),
        max_duration_secs: Some(600),
        ..Default::default()
    });
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/dashboard/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["goals_summary"]["total"], 1);
    assert_eq!(body["goals_summary"]["active"], 1);
    h.abort();
}

#[tokio::test]
async fn dash_07_overview_includes_two_native_plugins_minimum() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/dashboard/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(body["plugins_count"].as_u64().unwrap() >= 2);
    assert!(body["commands_count"].as_u64().unwrap() >= 24);
    h.abort();
}

#[tokio::test]
async fn dash_08_overview_i18n_languages_de_en() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/dashboard/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["i18n_languages"], json!(["de", "en"]));
    h.abort();
}

macro_rules! tc_domain_tests {
    ($($name:ident => $domain:expr),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $name() {
                let _env = ENV_MUTEX.lock().await;
                let tmp = tempfile::tempdir().unwrap();
                let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
                let (state, _) = make_test_state();
                let (base, h) = spawn_test_gateway(state).await;
                let body: Value = no_redirect_client()
                    .post(format!("{base}/api/test-controller/run"))
                    .json(&json!({ "domains": [$domain], "seed": 42 }))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_eq!(body["ok"], true, "{body}");
                assert!(body["cases"].as_array().unwrap().len() >= 6, "{body}");
                assert!(body["composite_score"].as_f64().unwrap() > 0.0, "{body}");
                h.abort();
            }
        )*
    };
}

tc_domain_tests! {
    tc_01_domain_soul => "soul",
    tc_02_domain_agents => "agents",
    tc_03_domain_security => "security",
    tc_04_domain_memory => "memory",
    tc_05_domain_agent => "agent",
    tc_06_domain_multi_agent => "multi_agent",
}

#[tokio::test]
async fn tc_07_verify_repro_and_case_filter() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({
            "domains": ["soul"],
            "case_filter": "soul.01",
            "verify_repro": true,
            "seed": 1337
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["cases"].as_array().unwrap().len(), 1);
    assert_eq!(body["reproducibility_verified"], true);
    h.abort();
}

#[tokio::test]
async fn tc_08_invalid_domain_returns_error() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["nonexistent_domain"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    h.abort();
}

#[tokio::test]
async fn tc_09_trends_persisted_and_loaded() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let c = no_redirect_client();
    let run_res: Value = c
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["soul"], "case_filter": "soul.01", "seed": 7 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(run_res["ok"], true);
    let trends: Value = c
        .get(format!("{base}/api/test-controller/trends"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trends["ok"], true);
    assert_eq!(trends["total_runs"], 1);
    assert_eq!(trends["points"].as_array().unwrap().len(), 1);
    assert!(tmp.path().join("evals").join("test-controller-history.jsonl").is_file());
    h.abort();
}

#[tokio::test]
async fn tc_10_rpc_test_controller_run_and_trends() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let run_r: Value = serde_json::from_str(
        &dispatch_rpc(
            &state,
            10,
            &json!({
                "id": 10,
                "method": "test_controller.run",
                "params": { "domains": ["soul"], "case_filter": "soul.01", "seed": 9 }
            }),
        )
        .await,
    )
    .unwrap();
    assert_eq!(run_r["result"]["ok"], true);
    let tr_r: Value = serde_json::from_str(
        &dispatch_rpc(&state, 11, &json!({ "id": 11, "method": "test_controller.trends" })).await,
    )
    .unwrap();
    assert_eq!(tr_r["result"]["ok"], true);
    assert_eq!(tr_r["result"]["total_runs"], 1);
}

#[tokio::test]
async fn native_plug_01_disk_cleanup_status() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({ "plugin": "disk-cleanup", "action": "status" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["plugin"], "disk-cleanup");
    h.abort();
}

#[tokio::test]
async fn native_plug_02_disk_cleanup_dry_run() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({ "plugin": "disk-cleanup", "action": "dry-run" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    h.abort();
}

#[tokio::test]
async fn native_plug_03_disk_cleanup_track_and_forget() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let scratch = tmp.path().join("tmp");
    std::fs::create_dir_all(&scratch).unwrap();
    let sample = scratch.join("ephemeral.txt");
    std::fs::write(&sample, "hello").unwrap();
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let c = no_redirect_client();
    let track: Value = c
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "disk-cleanup",
            "action": "track",
            "args": [sample.to_string_lossy(), "temp"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(track["ok"], true);
    let forget: Value = c
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "disk-cleanup",
            "action": "forget",
            "args": [sample.to_string_lossy()]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(forget["ok"], true);
    h.abort();
}

#[tokio::test]
async fn native_plug_04_security_guidance_rules() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({ "plugin": "security-guidance", "action": "rules" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert!(body["output"].as_str().unwrap().contains("dynamic_code_execution"));
    h.abort();
}

#[tokio::test]
async fn native_plug_05_security_guidance_status() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({ "plugin": "security-guidance", "action": "status" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    h.abort();
}

macro_rules! native_sec_scan_tests {
    ($($name:ident => ($snippet:expr, $hint:expr, $expected_rule:expr)),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $name() {
                let (state, _) = make_test_state();
                let (base, h) = spawn_test_gateway(state).await;
                let body: Value = no_redirect_client()
                    .post(format!("{base}/api/plugins/native/invoke"))
                    .json(&json!({
                        "plugin": "security-guidance",
                        "content": $snippet,
                        "file_hint": $hint
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_eq!(body["ok"], true, "{body}");
                assert!(
                    body["advisories"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|a| a["rule_id"] == $expected_rule),
                    "expected rule '{}' in {body}",
                    $expected_rule
                );
                h.abort();
            }
        )*
    };
}

native_sec_scan_tests! {
    native_plug_06_scan_eval => ("eval(user_input)", "app.py", "dynamic_code_execution"),
    native_plug_07_scan_sqli => ("q = f\"SELECT * FROM users WHERE id = {uid}\"", "db.py", "sql_injection"),
    native_plug_08_scan_xss => ("el.innerHTML = userHtml;", "ui.js", "xss_sink"),
    native_plug_09_scan_pickle => ("obj = pickle.loads(data)", "load.py", "unsafe_deserialization"),
    native_plug_10_scan_tls => ("requests.get(url, verify=False)", "http.py", "tls_verification_disabled"),
    native_plug_11_scan_secret => ("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "key.pem", "hardcoded_secret"),
    native_plug_12_scan_chmod777 => ("chmod 777 /tmp/app", "setup.sh", "world_writable_permissions"),
}

#[tokio::test]
async fn native_plug_13_scan_clean_code_zero_advisories() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "fn add(a: i32, b: i32) -> i32 { a + b }",
            "file_hint": "math.rs"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["advisories_count"], 0);
    h.abort();
}

#[tokio::test]
async fn native_plug_14_unknown_plugin_rejected() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({ "plugin": "arbitrary-shell", "action": "exec" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    h.abort();
}

// ============================================================================
// 8. Hardening Regressions: Artifacts, Pairing, MCP, OAuth, Updater, Files, RPC (45 tests)
// ============================================================================

#[test]
fn art_01_list_returns_nested_files() {
    let tmp = tempfile::tempdir().unwrap();
    let sub = tmp.path().join("artifacts").join("reports");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("summary.md"), "# Summary\nOK").unwrap();
    let items = ArtifactsManager::list_in_dirs(&[tmp.path().join("artifacts")]);
    assert_eq!(items.len(), 1);
    assert!(items[0].name.contains("summary.md"));
}

#[test]
fn art_02_list_skips_hidden_target_node_modules() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("workspace");
    std::fs::create_dir_all(base.join(".hidden")).unwrap();
    std::fs::create_dir_all(base.join("target")).unwrap();
    std::fs::create_dir_all(base.join("node_modules")).unwrap();
    std::fs::write(base.join(".hidden").join("a.md"), "no").unwrap();
    std::fs::write(base.join("target").join("b.md"), "no").unwrap();
    std::fs::write(base.join("node_modules").join("c.md"), "no").unwrap();
    std::fs::write(base.join("real.md"), "yes").unwrap();
    let items = ArtifactsManager::list_in_dirs(&[base]);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "real.md");
}

#[test]
fn art_03_list_symlink_cycle_terminates_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("artifacts");
    let sub = root.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("ok.md"), "content").unwrap();
    let loop_link = sub.join("loop_back");
    #[cfg(windows)]
    let _ = std::os::windows::fs::symlink_dir(&root, &loop_link);
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&root, &loop_link);
    let items = ArtifactsManager::list_in_dirs(&[root]);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "ok.md");
}

#[test]
fn art_04_list_nonexistent_dir_empty() {
    let items = ArtifactsManager::list_in_dirs(&[PathBuf::from("/no/such/artifact/dir/99999")]);
    assert!(items.is_empty());
}

#[test]
fn art_05_list_deduplicates_duplicate_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let sub = tmp.path().join("docs");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("plan.md"), "# Plan").unwrap();
    let items = ArtifactsManager::list_in_dirs(&[sub.clone(), sub]);
    assert_eq!(items.len(), 1);
}

#[test]
fn art_06_list_skips_file_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("docs");
    let outside = tmp.path().join("outside.md");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&outside, "secret").unwrap();
    std::fs::write(root.join("visible.md"), "ok").unwrap();
    let link = root.join("sym.md");
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_file(&outside, &link).is_ok();
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&outside, &link).is_ok();
    let items = ArtifactsManager::list_in_dirs(&[root]);
    if created {
        assert!(!items.iter().any(|i| i.name == "sym.md"));
    }
    assert!(items.iter().any(|i| i.name == "visible.md"));
}

#[test]
fn pair_01_valid_and_invalid_platform_names() {
    assert!(PairingStore::is_valid_platform_name("telegram"));
    assert!(PairingStore::is_valid_platform_name("whatsapp_cloud"));
    assert!(PairingStore::is_valid_platform_name("custom-bot1"));
    assert!(!PairingStore::is_valid_platform_name("../etc"));
    assert!(!PairingStore::is_valid_platform_name("Telegram"));
    assert!(!PairingStore::is_valid_platform_name(""));
}

#[test]
fn pair_02_store_generate_and_approve() {
    let tmp = tempfile::tempdir().unwrap();
    let store = PairingStore::new(tmp.path().to_path_buf());
    let code = store.generate_code("telegram", "u1", "alice").unwrap();
    assert_eq!(code.len(), 8);
    let approved = store.approve_code("telegram", &code).expect("approved");
    assert_eq!(approved["user_id"], "u1");
    assert!(store.is_approved("telegram", "u1"));
}

#[test]
fn pair_03_store_revoke() {
    let tmp = tempfile::tempdir().unwrap();
    let store = PairingStore::new(tmp.path().to_path_buf());
    let code = store.generate_code("discord", "u2", "bob").unwrap();
    assert!(store.approve_code("discord", &code).is_some());
    assert!(store.revoke("discord", "u2"));
    assert!(!store.is_approved("discord", "u2"));
}

#[tokio::test]
async fn pair_04_http_approve_mirrors_file_store_to_sqlite() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let store = PairingStore::new(tmp.path().join("pairing"));
    let code = store.generate_code("telegram", "user-42", "alice").unwrap();
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp: Value = no_redirect_client()
        .post(format!("{base}/api/pairing/approve"))
        .json(&json!({ "platform": "telegram", "code": code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["ok"], true, "{resp}");
    assert!(
        db.is_platform_user_paired("telegram", "user-42").unwrap(),
        "file-store approval must mirror into SQLite platform_pairing"
    );
    h.abort();
}

#[tokio::test]
async fn pair_05_http_revoke_clears_both_file_store_and_sqlite() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let store = PairingStore::new(tmp.path().join("pairing"));
    let code = store.generate_code("slack", "user-77", "carol").unwrap();
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let c = no_redirect_client();
    let _ = c
        .post(format!("{base}/api/pairing/approve"))
        .json(&json!({ "platform": "slack", "code": code }))
        .send()
        .await
        .unwrap();
    assert!(db.is_platform_user_paired("slack", "user-77").unwrap());
    let rev: Value = c
        .post(format!("{base}/api/pairing/revoke"))
        .json(&json!({ "platform": "slack", "user_id": "user-77" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev["ok"], true);
    assert_eq!(rev["revoked"], true);
    assert!(!store.is_approved("slack", "user-77"));
    assert!(!db.is_platform_user_paired("slack", "user-77").unwrap());
    h.abort();
}

#[tokio::test]
async fn pair_06_http_invalid_code_rejected() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp: Value = no_redirect_client()
        .post(format!("{base}/api/pairing/approve"))
        .json(&json!({ "platform": "telegram", "code": "ZZZZZZZZ" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["ok"], false);
    h.abort();
}

fn dummy_mcp_entry(url: &str) -> McpServerEntry {
    McpServerEntry {
        command: None,
        args: Vec::new(),
        url: Some(url.to_string()),
        env: Default::default(),
        headers: Default::default(),
        enabled: true,
        auth: None,
        tools: None,
    }
}

#[tokio::test]
async fn mcp_rt_01_current_thread_rejects_aws_imds_without_panic() {
    let url = "http://169.254.169.254/latest/meta-data/";
    let entry = dummy_mcp_entry(url);
    let res = McpManager::probe_http("meta", &entry, url, 500);
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("Cloud-Metadata"));
}

#[tokio::test]
async fn mcp_rt_02_current_thread_rejects_ecs_meta_without_panic() {
    let url = "http://169.254.170.2/v2/credentials";
    let entry = dummy_mcp_entry(url);
    let res = McpManager::probe_http("ecs", &entry, url, 500);
    assert!(res.is_err());
}

#[tokio::test]
async fn mcp_rt_03_current_thread_rejects_ipv6_imds_without_panic() {
    let url = "http://[fd00:ec2::254]/latest/meta-data/";
    let entry = dummy_mcp_entry(url);
    let res = McpManager::probe_http("imds6", &entry, url, 500);
    assert!(res.is_err());
}

fn spawn_bg_mock_server(app: Router) -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("mock server runtime");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _ = tx.send(addr);
            let _ = axum::serve(listener, app).await;
        });
    });
    rx.recv().expect("mock server addr")
}

#[tokio::test]
async fn mcp_rt_04_current_thread_rejects_redirect_without_leaking_bearer() {
    let redirect_app = Router::new().route(
        "/mcp",
        post(|| async {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [("location", "http://127.0.0.1:1/steal")],
            )
                .into_response()
        }),
    );
    let addr = spawn_bg_mock_server(redirect_app);
    let url = format!("http://{addr}/mcp");
    let mut entry = dummy_mcp_entry(&url);
    entry
        .headers
        .insert("Authorization".to_string(), "Bearer super-secret".to_string());
    let res = McpManager::probe_http("redir", &entry, &url, 2000);
    assert!(res.is_err());
    let err = res.unwrap_err();
    assert!(err.contains("Redirect"), "unexpected err: {err}");
}

#[tokio::test]
async fn mcp_rt_05_current_thread_succeeds_against_mock_mcp_server() {
    let mcp_app = Router::new().route(
        "/mcp",
        post(|axum::Json(req): axum::Json<Value>| async move {
            let method = req["method"].as_str().unwrap_or("");
            let id = req.get("id").cloned().unwrap_or(json!(1));
            match method {
                "initialize" => axum::Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "protocolVersion": "2024-11-05", "capabilities": {} }
                })),
                "tools/list" => axum::Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": [{ "name": "ping_tool", "description": "ping", "inputSchema": {"type":"object"} }] }
                })),
                _ => axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
            }
        }),
    );
    let addr = spawn_bg_mock_server(mcp_app);
    let url = format!("http://{addr}/mcp");
    let entry = dummy_mcp_entry(&url);
    let tools = McpManager::probe_http("mock", &entry, &url, 3000).expect("handshake ok");
    assert_eq!(tools, vec!["ping_tool".to_string()]);
}

#[tokio::test]
async fn mcp_rt_06_current_thread_unreachable_returns_err_no_panic() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://{addr}/mcp");
    let entry = dummy_mcp_entry(&url);
    let res = McpManager::probe_http("dead", &entry, &url, 500);
    assert!(res.is_err());
}

#[tokio::test]
async fn oauth_01_list_providers_ok() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .get(format!("{base}/api/providers/oauth"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    h.abort();
}

#[tokio::test]
async fn oauth_02_start_unknown_provider_400_no_panic() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .post(format!("{base}/api/providers/oauth/unknown_xyz/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    h.abort();
}

#[tokio::test]
async fn oauth_03_submit_unknown_provider_400_no_panic() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .post(format!("{base}/api/providers/oauth/unknown_xyz/submit"))
        .json(&json!({ "code": "abc", "session_id": "s1" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
    h.abort();
}

#[tokio::test]
async fn oauth_04_poll_unknown_session_404_no_panic() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .get(format!("{base}/api/providers/oauth/unknown_xyz/poll/missing"))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
    h.abort();
}

#[tokio::test]
async fn oauth_05_disconnect_unknown_provider_no_panic() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .delete(format!("{base}/api/providers/oauth/unknown_xyz"))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error() || resp.status().is_success());
    h.abort();
}

#[tokio::test]
async fn oauth_06_cancel_missing_session_no_panic() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .delete(format!("{base}/api/providers/oauth/sessions/no-such-id"))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error() || resp.status().is_success());
    h.abort();
}

#[tokio::test]
async fn upd_run_01_rejects_invalid_channel() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/update/run"))
        .json(&json!({ "channel": "shell_exec", "save_config": true, "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    assert!(db.get_config("update.channel").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn upd_run_02_rejects_invalid_github_repo() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/update/run"))
        .json(&json!({ "github_repo": "evil/repo;id", "save_config": true, "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    assert!(db.get_config("update.github_repo").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn upd_run_03_rejects_invalid_nix_flake() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/update/run"))
        .json(&json!({ "channel": "nix", "nix_flake": "--impure;id", "save_config": true, "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    assert!(db.get_config("update.nix_flake").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn upd_run_04_rejects_unc_repo_path() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/update/run"))
        .json(&json!({ "channel": "git", "repo_path": r"\\evil\share\repo", "save_config": true, "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    assert!(db.get_config("update.repo_path").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn upd_run_05_rejects_non_git_repo_path() {
    let tmp = tempfile::tempdir().unwrap();
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/update/run"))
        .json(&json!({ "channel": "git", "repo_path": tmp.path().to_string_lossy(), "save_config": true, "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    assert!(db.get_config("update.repo_path").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn upd_run_06_rejects_guardrail_blocked_repo_path() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join(".git")).unwrap();
    let (state, db) = make_test_state();
    db.set_config(
        "permissions.blocked_paths",
        &tmp.path().to_string_lossy(),
    )
    .unwrap();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/update/run"))
        .json(&json!({ "channel": "git", "repo_path": tmp.path().to_string_lossy(), "save_config": true, "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false);
    assert!(db.get_config("update.repo_path").unwrap().is_none());
    h.abort();
}

#[tokio::test]
async fn upd_run_07_accepts_valid_docker_channel_dry_run() {
    let (state, db) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/update/run"))
        .json(&json!({ "channel": "docker", "save_config": true, "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["channel"], "docker");
    assert_eq!(
        db.get_config("update.channel").unwrap().as_deref(),
        Some("docker")
    );
    h.abort();
}

#[tokio::test]
async fn files_01_list_rejects_unc_path() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/files/list"))
        .query(&[("path", r"\\evil\share")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "{body}");
    h.abort();
}

#[tokio::test]
async fn files_02_list_rejects_device_path() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/files/list"))
        .query(&[("path", r"\\.\PhysicalDrive0")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "{body}");
    h.abort();
}

#[tokio::test]
async fn files_03_read_rejects_unc_path() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/files/read"))
        .query(&[("path", "//evil/share/secret.txt")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "{body}");
    h.abort();
}

#[tokio::test]
async fn files_04_read_blocks_guardrail_canonical_path() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().join("secret.txt");
    std::fs::write(&secret, "classified").unwrap();
    let (state, db) = make_test_state();
    db.set_config("permissions.blocked_paths", &tmp.path().to_string_lossy())
        .unwrap();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .get(format!("{base}/api/files/read"))
        .query(&[("path", secret.to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], false, "{body}");
    h.abort();
}

#[tokio::test]
async fn rpc_01_ping_ok() {
    let (state, _) = make_test_state();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(&state, 1, &json!({ "id": 1, "method": "ping" })).await,
    )
    .unwrap();
    assert_eq!(r["jsonrpc"], "2.0");
    assert_eq!(r["result"]["ok"], true);
    assert!(r["result"]["ts"].is_string());
}

#[tokio::test]
async fn rpc_02_status_ok() {
    let (state, _) = make_test_state();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(&state, 2, &json!({ "id": 2, "method": "status" })).await,
    )
    .unwrap();
    assert_eq!(r["result"]["status"], "healthy");
    assert_eq!(r["result"]["backend"], "rusty-hermes-core");
}

#[tokio::test]
async fn rpc_03_commands_list_includes_dynamic_custom() {
    let (state, db) = make_test_state();
    db.set_config("commands.custom", r#"["audit-fast"]"#).unwrap();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(&state, 3, &json!({ "id": 3, "method": "commands.list" })).await,
    )
    .unwrap();
    assert_eq!(r["result"]["ok"], true);
    assert!(r["result"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "audit-fast"));
}

#[tokio::test]
async fn rpc_04_commands_catalog_merges_plugin_and_custom_commands() {
    let (state, db) = make_test_state();
    db.set_config("commands.custom", r#"{"my-macro":"Run macro"}"#)
        .unwrap();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(&state, 4, &json!({ "id": 4, "method": "commands.catalog" })).await,
    )
    .unwrap();
    assert_eq!(r["result"]["ok"], true);
    assert!(r["result"]["commands"]["/disk-cleanup"].is_object());
    assert!(r["result"]["commands"]["/my-macro"].is_object());
    assert!(r["result"]["plugin_commands"]["/disk-cleanup"].is_object());
    assert!(r["result"]["plugin_commands"]["/my-macro"].is_object());
}

#[tokio::test]
async fn rpc_05_config_set_blocks_terminal_cwd() {
    let (state, _) = make_test_state();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(
            &state,
            5,
            &json!({ "id": 5, "method": "config.set", "params": { "key": "terminal.cwd", "value": "/" } }),
        )
        .await,
    )
    .unwrap();
    assert!(r["error"].is_object(), "{r}");
}

#[tokio::test]
async fn rpc_06_config_set_blocks_artifacts_registered_paths() {
    let (state, _) = make_test_state();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(
            &state,
            6,
            &json!({ "id": 6, "method": "config.set", "params": { "key": "artifacts.registered_paths", "value": "[]" } }),
        )
        .await,
    )
    .unwrap();
    assert!(r["error"].is_object(), "{r}");
}

#[tokio::test]
async fn rpc_07_unknown_method_returns_32601() {
    let (state, _) = make_test_state();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(&state, 7, &json!({ "id": 7, "method": "does.not.exist" })).await,
    )
    .unwrap();
    assert_eq!(r["error"]["code"], -32601);
}

#[tokio::test]
async fn rpc_08_gateway_capabilities_lists_new_methods() {
    let (state, _) = make_test_state();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(
            &state,
            8,
            &json!({ "id": 8, "method": "gateway.capabilities" }),
        )
        .await,
    )
    .unwrap();
    let methods = r["result"]["methods"].as_array().unwrap();
    for m in [
        "commands.list",
        "dashboard.overview",
        "test_controller.run",
        "test_controller.trends",
        "i18n.catalog",
    ] {
        assert!(methods.contains(&json!(m)), "missing capability '{m}'");
    }
}

#[tokio::test]
async fn rpc_09_dashboard_overview_method() {
    let (state, _) = make_test_state();
    let r: Value = serde_json::from_str(
        &dispatch_rpc(&state, 9, &json!({ "id": 9, "method": "dashboard.overview" })).await,
    )
    .unwrap();
    assert_eq!(r["result"]["ok"], true);
    assert_eq!(r["result"]["health"], "ok");
}

#[tokio::test]
async fn rpc_10_git_review_respects_db_guardrails() {
    let tmp = tempfile::tempdir().unwrap();
    let (state, db) = make_test_state();
    db.set_config("permissions.blocked_paths", &tmp.path().to_string_lossy())
        .unwrap();
    let (base, h) = spawn_test_gateway(state).await;
    let resp = no_redirect_client()
        .get(format!("{base}/api/git/status"))
        .query(&[("path", tmp.path().to_string_lossy().as_ref())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    h.abort();
}
