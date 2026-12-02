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

#[test]
fn cfg_block_01_terminal_cwd() {
    assert!(
        AppState::is_http_blocked_config_key("terminal.cwd"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "terminal.cwd"
    );
}

#[test]
fn cfg_block_02_terminal_cwd_upper() {
    assert!(
        AppState::is_http_blocked_config_key("TERMINAL.CWD"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "TERMINAL.CWD"
    );
}

#[test]
fn cfg_block_03_terminal_cwd_padded() {
    assert!(
        AppState::is_http_blocked_config_key("  terminal.cwd  "),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "  terminal.cwd  "
    );
}

#[test]
fn cfg_block_04_artifacts_registered() {
    assert!(
        AppState::is_http_blocked_config_key("artifacts.registered_paths"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "artifacts.registered_paths"
    );
}

#[test]
fn cfg_block_05_artifacts_registered_upper() {
    assert!(
        AppState::is_http_blocked_config_key("ARTIFACTS.REGISTERED_PATHS"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "ARTIFACTS.REGISTERED_PATHS"
    );
}

#[test]
fn cfg_block_06_artifacts_registered_padded() {
    assert!(
        AppState::is_http_blocked_config_key(" artifacts.registered_paths "),
        "expected config key '{}' to be blocked over HTTP/RPC",
        " artifacts.registered_paths "
    );
}

#[test]
fn cfg_block_07_gateway_token() {
    assert!(
        AppState::is_http_blocked_config_key("gateway.token"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "gateway.token"
    );
}

#[test]
fn cfg_block_08_gateway_auth_mode() {
    assert!(
        AppState::is_http_blocked_config_key("gateway.auth_mode"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "gateway.auth_mode"
    );
}

#[test]
fn cfg_block_09_gateway_basic_user() {
    assert!(
        AppState::is_http_blocked_config_key("gateway.basic_user"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "gateway.basic_user"
    );
}

#[test]
fn cfg_block_10_gateway_basic_password() {
    assert!(
        AppState::is_http_blocked_config_key("gateway.basic_password"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "gateway.basic_password"
    );
}

#[test]
fn cfg_block_11_gateway_session_secret() {
    assert!(
        AppState::is_http_blocked_config_key("gateway.session_secret"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "gateway.session_secret"
    );
}

#[test]
fn cfg_block_12_gateway_trusted_proxy() {
    assert!(
        AppState::is_http_blocked_config_key("gateway.trusted_proxy_header"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "gateway.trusted_proxy_header"
    );
}

#[test]
fn cfg_block_13_gateway_require_loopback() {
    assert!(
        AppState::is_http_blocked_config_key("gateway.require_loopback_token"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "gateway.require_loopback_token"
    );
}

#[test]
fn cfg_block_14_update_channel() {
    assert!(
        AppState::is_http_blocked_config_key("update.channel"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "update.channel"
    );
}

#[test]
fn cfg_block_15_update_repo_path() {
    assert!(
        AppState::is_http_blocked_config_key("update.repo_path"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "update.repo_path"
    );
}

#[test]
fn cfg_block_16_update_github_repo() {
    assert!(
        AppState::is_http_blocked_config_key("update.github_repo"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "update.github_repo"
    );
}

#[test]
fn cfg_block_17_update_nix_flake() {
    assert!(
        AppState::is_http_blocked_config_key("update.nix_flake"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "update.nix_flake"
    );
}

#[test]
fn cfg_block_18_update_docker_image() {
    assert!(
        AppState::is_http_blocked_config_key("update.docker_image"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "update.docker_image"
    );
}

#[test]
fn cfg_block_19_update_docker_runtime() {
    assert!(
        AppState::is_http_blocked_config_key("update.docker_runtime"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "update.docker_runtime"
    );
}

#[test]
fn cfg_block_20_update_require_sig() {
    assert!(
        AppState::is_http_blocked_config_key("update.require_signature"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "update.require_signature"
    );
}

#[test]
fn cfg_block_21_updates_prefix() {
    assert!(
        AppState::is_http_blocked_config_key("updates.auto"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "updates.auto"
    );
}

#[test]
fn cfg_block_22_updates_channel() {
    assert!(
        AppState::is_http_blocked_config_key("updates.channel"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "updates.channel"
    );
}

#[test]
fn cfg_block_23_mcp_server_cmd() {
    assert!(
        AppState::is_http_blocked_config_key("mcp.server.evil.command"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "mcp.server.evil.command"
    );
}

#[test]
fn cfg_block_24_mcp_server_args() {
    assert!(
        AppState::is_http_blocked_config_key("mcp.server.test.args"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "mcp.server.test.args"
    );
}

#[test]
fn cfg_block_25_tts_provider_cmd() {
    assert!(
        AppState::is_http_blocked_config_key("tts.providers.local.cmd"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "tts.providers.local.cmd"
    );
}

#[test]
fn cfg_block_26_tts_provider_bin() {
    assert!(
        AppState::is_http_blocked_config_key("tts.providers.piper.bin"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "tts.providers.piper.bin"
    );
}

#[test]
fn cfg_block_27_stt_provider_cmd() {
    assert!(
        AppState::is_http_blocked_config_key("stt.providers.whisper.cmd"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "stt.providers.whisper.cmd"
    );
}

#[test]
fn cfg_block_28_stt_provider_path() {
    assert!(
        AppState::is_http_blocked_config_key("stt.providers.local.path"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "stt.providers.local.path"
    );
}

#[test]
fn cfg_block_29_shell_hooks_exact() {
    assert!(
        AppState::is_http_blocked_config_key("shell_hooks"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "shell_hooks"
    );
}

#[test]
fn cfg_block_30_shell_hooks_pre() {
    assert!(
        AppState::is_http_blocked_config_key("shell_hooks.pre_turn"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "shell_hooks.pre_turn"
    );
}

#[test]
fn cfg_block_31_shell_hooks_post() {
    assert!(
        AppState::is_http_blocked_config_key("shell_hooks.post_tool"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "shell_hooks.post_tool"
    );
}

#[test]
fn cfg_block_32_local_runtime_cmd() {
    assert!(
        AppState::is_http_blocked_config_key("local_runtime.command"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "local_runtime.command"
    );
}

#[test]
fn cfg_block_33_perm_disable_default() {
    assert!(
        AppState::is_http_blocked_config_key("permissions.disable_default_blocked_paths"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "permissions.disable_default_blocked_paths"
    );
}

#[test]
fn cfg_block_34_perm_sandbox_image() {
    assert!(
        AppState::is_http_blocked_config_key("permissions.sandbox_image"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "permissions.sandbox_image"
    );
}

#[test]
fn cfg_block_35_browser_chrome_path() {
    assert!(
        AppState::is_http_blocked_config_key("browser.chrome_path"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "browser.chrome_path"
    );
}

#[test]
fn cfg_block_36_browser_command() {
    assert!(
        AppState::is_http_blocked_config_key("browser.command"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "browser.command"
    );
}

#[test]
fn cfg_block_37_terminal_ssh_cmd() {
    assert!(
        AppState::is_http_blocked_config_key("terminal.ssh_command"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "terminal.ssh_command"
    );
}

#[test]
fn cfg_block_38_python_executable() {
    assert!(
        AppState::is_http_blocked_config_key("python.executable"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "python.executable"
    );
}

#[test]
fn cfg_block_39_platforms_python() {
    assert!(
        AppState::is_http_blocked_config_key("platforms.python"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "platforms.python"
    );
}

#[test]
fn cfg_block_40_sec_master_key() {
    assert!(
        AppState::is_http_blocked_config_key("security.master_key"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "security.master_key"
    );
}

#[test]
fn cfg_block_41_sec_yolo_mode() {
    assert!(
        AppState::is_http_blocked_config_key("security.yolo_mode"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "security.yolo_mode"
    );
}

#[test]
fn cfg_block_42_sec_yolo() {
    assert!(
        AppState::is_http_blocked_config_key("security.yolo"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "security.yolo"
    );
}

#[test]
fn cfg_block_43_sec_encrypt() {
    assert!(
        AppState::is_http_blocked_config_key("security.encrypt_secrets"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "security.encrypt_secrets"
    );
}

#[test]
fn cfg_block_44_sec_private_urls() {
    assert!(
        AppState::is_http_blocked_config_key("security.allow_private_urls"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "security.allow_private_urls"
    );
}

#[test]
fn cfg_block_45_vault_locked() {
    assert!(
        AppState::is_http_blocked_config_key("vault.locked"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "vault.locked"
    );
}

#[test]
fn cfg_block_46_vault_passphrase_hash() {
    assert!(
        AppState::is_http_blocked_config_key("vault.passphrase_hash"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "vault.passphrase_hash"
    );
}

#[test]
fn cfg_block_47_plugins_roots() {
    assert!(
        AppState::is_http_blocked_config_key("plugins.roots"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "plugins.roots"
    );
}

#[test]
fn cfg_block_48_mixed_case_gateway() {
    assert!(
        AppState::is_http_blocked_config_key("GaTeWaY.ToKeN"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "GaTeWaY.ToKeN"
    );
}

#[test]
fn cfg_block_49_mixed_case_update() {
    assert!(
        AppState::is_http_blocked_config_key("UpDaTe.RePo_PaTh"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "UpDaTe.RePo_PaTh"
    );
}

#[test]
fn cfg_block_50_mixed_case_vault() {
    assert!(
        AppState::is_http_blocked_config_key("VaUlT.LoCkEd"),
        "expected config key '{}' to be blocked over HTTP/RPC",
        "VaUlT.LoCkEd"
    );
}

#[test]
fn cfg_allow_01_model() {
    assert!(
        !AppState::is_http_blocked_config_key("model"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "model"
    );
}

#[test]
fn cfg_allow_02_model_default() {
    assert!(
        !AppState::is_http_blocked_config_key("model.default"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "model.default"
    );
}

#[test]
fn cfg_allow_03_model_provider() {
    assert!(
        !AppState::is_http_blocked_config_key("model.provider"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "model.provider"
    );
}

#[test]
fn cfg_allow_04_fallback_model() {
    assert!(
        !AppState::is_http_blocked_config_key("fallback_model"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "fallback_model"
    );
}

#[test]
fn cfg_allow_05_theme() {
    assert!(
        !AppState::is_http_blocked_config_key("theme"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "theme"
    );
}

#[test]
fn cfg_allow_06_display_lang() {
    assert!(
        !AppState::is_http_blocked_config_key("display.language"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "display.language"
    );
}

#[test]
fn cfg_allow_07_display_personality() {
    assert!(
        !AppState::is_http_blocked_config_key("display.personality"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "display.personality"
    );
}

#[test]
fn cfg_allow_08_commands_custom() {
    assert!(
        !AppState::is_http_blocked_config_key("commands.custom"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "commands.custom"
    );
}

#[test]
fn cfg_allow_09_toolset_coding() {
    assert!(
        !AppState::is_http_blocked_config_key("toolset.coding"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "toolset.coding"
    );
}

#[test]
fn cfg_allow_10_toolset_web() {
    assert!(
        !AppState::is_http_blocked_config_key("toolset.web"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "toolset.web"
    );
}

#[test]
fn cfg_allow_11_memory_max() {
    assert!(
        !AppState::is_http_blocked_config_key("memory.max_entries"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "memory.max_entries"
    );
}

#[test]
fn cfg_allow_12_compression_ratio() {
    assert!(
        !AppState::is_http_blocked_config_key("compression.threshold"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "compression.threshold"
    );
}

#[test]
fn cfg_allow_13_ui_font_size() {
    assert!(
        !AppState::is_http_blocked_config_key("ui.font_size"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "ui.font_size"
    );
}

#[test]
fn cfg_allow_14_ui_sidebar() {
    assert!(
        !AppState::is_http_blocked_config_key("ui.sidebar_collapsed"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "ui.sidebar_collapsed"
    );
}

#[test]
fn cfg_allow_15_telemetry_opt() {
    assert!(
        !AppState::is_http_blocked_config_key("telemetry.verbose"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "telemetry.verbose"
    );
}

#[test]
fn cfg_allow_16_cron_tz() {
    assert!(
        !AppState::is_http_blocked_config_key("cron.timezone"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "cron.timezone"
    );
}

#[test]
fn cfg_allow_17_agent_max_steps() {
    assert!(
        !AppState::is_http_blocked_config_key("agent.max_steps"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "agent.max_steps"
    );
}

#[test]
fn cfg_allow_18_tts_voice() {
    assert!(
        !AppState::is_http_blocked_config_key("tts.voice"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "tts.voice"
    );
}

#[test]
fn cfg_allow_19_stt_lang() {
    assert!(
        !AppState::is_http_blocked_config_key("stt.language"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "stt.language"
    );
}

#[test]
fn cfg_allow_20_profile_label() {
    assert!(
        !AppState::is_http_blocked_config_key("profile.display_name"),
        "expected config key '{}' to be allowed over HTTP/RPC",
        "profile.display_name"
    );
}

// ============================================================================
// 2. UNC / Device Path & Canonical Containment Matrix (45 tests)
// ============================================================================

#[test]
fn unc_rej_01_empty() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        ""
    );
}

#[test]
fn unc_rej_02_whitespace() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("   ")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "   "
    );
}

#[test]
fn unc_rej_03_nul_byte() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("C:\\temp\\foo\0bar")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "C:\\temp\\foo\0bar"
    );
}

#[test]
fn unc_rej_04_unc_share() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\fileserver\share\secret.txt")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\fileserver\share\secret.txt"
    );
}

#[test]
fn unc_rej_05_unc_ip() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\192.168.1.50\c$\Windows")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\192.168.1.50\c$\Windows"
    );
}

#[test]
fn unc_rej_06_unc_localhost() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\localhost\admin$")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\localhost\admin$"
    );
}

#[test]
fn unc_rej_07_device_physicaldrive() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\.\PhysicalDrive0")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\.\PhysicalDrive0"
    );
}

#[test]
fn unc_rej_08_device_pipe() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\.\pipe\docker_engine")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\.\pipe\docker_engine"
    );
}

#[test]
fn unc_rej_09_device_con() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\.\CON")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\.\CON"
    );
}

#[test]
fn unc_rej_10_device_nul() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\.\NUL")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\.\NUL"
    );
}

#[test]
fn unc_rej_11_verbatim_drive() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\?\C:\Windows\System32")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\?\C:\Windows\System32"
    );
}

#[test]
fn unc_rej_12_verbatim_unc() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\?\UNC\server\share\file")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\?\UNC\server\share\file"
    );
}

#[test]
fn unc_rej_13_verbatim_globalroot() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\\?\GLOBALROOT\Device\Harddisk0")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\\?\GLOBALROOT\Device\Harddisk0"
    );
}

#[test]
fn unc_rej_14_nt_obj_namespace() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\??\C:\Windows\win.ini")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\??\C:\Windows\win.ini"
    );
}

#[test]
fn unc_rej_15_nt_obj_unc() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"\??\UNC\evil\share")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"\??\UNC\evil\share"
    );
}

#[test]
fn unc_rej_16_fwd_unc_share() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("//fileserver/share/data")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "//fileserver/share/data"
    );
}

#[test]
fn unc_rej_17_fwd_unc_ip() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("//10.0.0.1/c$/secret")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "//10.0.0.1/c$/secret"
    );
}

#[test]
fn unc_rej_18_fwd_device() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("//./PhysicalDrive0")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "//./PhysicalDrive0"
    );
}

#[test]
fn unc_rej_19_fwd_verbatim() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("//?/C:/Windows")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "//?/C:/Windows"
    );
}

#[test]
fn unc_rej_20_leading_ws_unc() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"  \\server\share\a")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"  \\server\share\a"
    );
}

#[test]
fn unc_rej_21_leading_ws_fwd() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("  //server/share/a")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "  //server/share/a"
    );
}

#[test]
fn unc_rej_22_leading_ws_dev() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"  \\.\pipe\test")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"  \\.\pipe\test"
    );
}

#[test]
fn unc_rej_23_leading_ws_verb() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new(r"  \\?\C:\foo")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        r"  \\?\C:\foo"
    );
}

#[test]
fn unc_rej_24_nul_in_rel() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("notes\0.md")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "notes\0.md"
    );
}

#[test]
fn unc_rej_25_just_double_slash() {
    assert!(
        is_unsafe_unc_or_device_path(Path::new("//")),
        "expected '{}' to be rejected as unsafe UNC/device path",
        "//"
    );
}

#[test]
fn unc_ok_01_rel_dot() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new(".")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "."
    );
}

#[test]
fn unc_ok_02_rel_file() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new("skills/demo/SKILL.md")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "skills/demo/SKILL.md"
    );
}

#[test]
fn unc_ok_03_rel_nested() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new("a/b/c/file.txt")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "a/b/c/file.txt"
    );
}

#[test]
fn unc_ok_04_win_drive() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new(r"C:\Users\demo\project\README.md")),
        "expected '{}' to NOT be flagged as UNC/device path",
        r"C:\Users\demo\project\README.md"
    );
}

#[test]
fn unc_ok_05_win_drive_fwd() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new("C:/Users/demo/project/README.md")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "C:/Users/demo/project/README.md"
    );
}

#[test]
fn unc_ok_06_unix_abs() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new("/home/demo/project/main.rs")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "/home/demo/project/main.rs"
    );
}

#[test]
fn unc_ok_07_unix_tmp() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new("/tmp/hermes-work/out.json")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "/tmp/hermes-work/out.json"
    );
}

#[test]
fn unc_ok_08_single_file() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new("SKILL.md")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "SKILL.md"
    );
}

#[test]
fn unc_ok_09_spaces() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new(r"C:\My Projects\Rainbow Hermes\doc.md")),
        "expected '{}' to NOT be flagged as UNC/device path",
        r"C:\My Projects\Rainbow Hermes\doc.md"
    );
}

#[test]
fn unc_ok_10_unicode() {
    assert!(
        !is_unsafe_unc_or_device_path(Path::new("dokumente/übung-ß.md")),
        "expected '{}' to NOT be flagged as UNC/device path",
        "dokumente/übung-ß.md"
    );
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

#[test]
fn ssrf_blk_01_loopback_v4() {
    assert!(
        validate_outbound_webhook_url("http://127.0.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://127.0.0.1/hook"
    );
}

#[test]
fn ssrf_blk_02_loopback_v4_port() {
    assert!(
        validate_outbound_webhook_url("http://127.0.0.1:8808/api/status").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://127.0.0.1:8808/api/status"
    );
}

#[test]
fn ssrf_blk_03_loopback_v4_alt() {
    assert!(
        validate_outbound_webhook_url("https://127.1.2.3/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "https://127.1.2.3/hook"
    );
}

#[test]
fn ssrf_blk_04_loopback_v6() {
    assert!(
        validate_outbound_webhook_url("http://[::1]:8080/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[::1]:8080/hook"
    );
}

#[test]
fn ssrf_blk_05_localhost() {
    assert!(
        validate_outbound_webhook_url("http://localhost:8808/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://localhost:8808/hook"
    );
}

#[test]
fn ssrf_blk_06_sub_localhost() {
    assert!(
        validate_outbound_webhook_url("https://api.localhost/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "https://api.localhost/hook"
    );
}

#[test]
fn ssrf_blk_07_rfc1918_10() {
    assert!(
        validate_outbound_webhook_url("http://10.0.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://10.0.0.1/hook"
    );
}

#[test]
fn ssrf_blk_08_rfc1918_10_hi() {
    assert!(
        validate_outbound_webhook_url("https://10.255.255.254/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "https://10.255.255.254/hook"
    );
}

#[test]
fn ssrf_blk_09_rfc1918_172_lo() {
    assert!(
        validate_outbound_webhook_url("http://172.16.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://172.16.0.1/hook"
    );
}

#[test]
fn ssrf_blk_10_rfc1918_172_hi() {
    assert!(
        validate_outbound_webhook_url("http://172.31.255.254/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://172.31.255.254/hook"
    );
}

#[test]
fn ssrf_blk_11_rfc1918_192() {
    assert!(
        validate_outbound_webhook_url("http://192.168.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://192.168.0.1/hook"
    );
}

#[test]
fn ssrf_blk_12_rfc1918_192_hi() {
    assert!(
        validate_outbound_webhook_url("https://192.168.255.254/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "https://192.168.255.254/hook"
    );
}

#[test]
fn ssrf_blk_13_aws_imds() {
    assert!(
        validate_outbound_webhook_url("http://169.254.169.254/latest/meta-data/").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://169.254.169.254/latest/meta-data/"
    );
}

#[test]
fn ssrf_blk_14_aws_ecs_meta() {
    assert!(
        validate_outbound_webhook_url("http://169.254.170.2/v2/credentials").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://169.254.170.2/v2/credentials"
    );
}

#[test]
fn ssrf_blk_15_link_local_v4() {
    assert!(
        validate_outbound_webhook_url("http://169.254.1.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://169.254.1.1/hook"
    );
}

#[test]
fn ssrf_blk_16_link_local_v6() {
    assert!(
        validate_outbound_webhook_url("http://[fe80::1]/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[fe80::1]/hook"
    );
}

#[test]
fn ssrf_blk_17_aws_imds_v6() {
    assert!(
        validate_outbound_webhook_url("http://[fd00:ec2::254]/latest/meta-data/").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[fd00:ec2::254]/latest/meta-data/"
    );
}

#[test]
fn ssrf_blk_18_ula_v6() {
    assert!(
        validate_outbound_webhook_url("http://[fc00::1]/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[fc00::1]/hook"
    );
}

#[test]
fn ssrf_blk_19_ula_fd_v6() {
    assert!(
        validate_outbound_webhook_url("http://[fd12:3456:789a::1]/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[fd12:3456:789a::1]/hook"
    );
}

#[test]
fn ssrf_blk_20_cgnat_lo() {
    assert!(
        validate_outbound_webhook_url("http://100.64.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://100.64.0.1/hook"
    );
}

#[test]
fn ssrf_blk_21_cgnat_hi() {
    assert!(
        validate_outbound_webhook_url("http://100.127.255.254/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://100.127.255.254/hook"
    );
}

#[test]
fn ssrf_blk_22_unspecified_v4() {
    assert!(
        validate_outbound_webhook_url("http://0.0.0.0/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://0.0.0.0/hook"
    );
}

#[test]
fn ssrf_blk_23_unspecified_v6() {
    assert!(
        validate_outbound_webhook_url("http://[::]/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[::]/hook"
    );
}

#[test]
fn ssrf_blk_24_multicast_v4() {
    assert!(
        validate_outbound_webhook_url("http://224.0.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://224.0.0.1/hook"
    );
}

#[test]
fn ssrf_blk_25_broadcast_v4() {
    assert!(
        validate_outbound_webhook_url("http://255.255.255.255/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://255.255.255.255/hook"
    );
}

#[test]
fn ssrf_blk_26_benchmark_v4() {
    assert!(
        validate_outbound_webhook_url("http://198.18.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://198.18.0.1/hook"
    );
}

#[test]
fn ssrf_blk_27_reserved_v4() {
    assert!(
        validate_outbound_webhook_url("http://240.0.0.1/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://240.0.0.1/hook"
    );
}

#[test]
fn ssrf_blk_28_v4_mapped_loopback() {
    assert!(
        validate_outbound_webhook_url("http://[::ffff:127.0.0.1]/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[::ffff:127.0.0.1]/hook"
    );
}

#[test]
fn ssrf_blk_29_v4_mapped_imds() {
    assert!(
        validate_outbound_webhook_url("http://[::ffff:169.254.169.254]/latest").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[::ffff:169.254.169.254]/latest"
    );
}

#[test]
fn ssrf_blk_30_v4_mapped_rfc1918() {
    assert!(
        validate_outbound_webhook_url("http://[::ffff:10.0.0.5]/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://[::ffff:10.0.0.5]/hook"
    );
}

#[test]
fn ssrf_blk_31_decimal_loopback() {
    assert!(
        validate_outbound_webhook_url("http://2130706433/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://2130706433/hook"
    );
}

#[test]
fn ssrf_blk_32_hex_loopback() {
    assert!(
        validate_outbound_webhook_url("http://0x7f000001/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://0x7f000001/hook"
    );
}

#[test]
fn ssrf_blk_33_gcp_meta() {
    assert!(
        validate_outbound_webhook_url("http://metadata.google.internal/computeMetadata/v1/").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://metadata.google.internal/computeMetadata/v1/"
    );
}

#[test]
fn ssrf_blk_34_gcp_meta_short() {
    assert!(
        validate_outbound_webhook_url("http://metadata.goog/computeMetadata/v1/").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://metadata.goog/computeMetadata/v1/"
    );
}

#[test]
fn ssrf_blk_35_instance_data() {
    assert!(
        validate_outbound_webhook_url("http://instance-data/latest/meta-data/").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://instance-data/latest/meta-data/"
    );
}

#[test]
fn ssrf_blk_36_dot_internal() {
    assert!(
        validate_outbound_webhook_url("https://db.corp.internal/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "https://db.corp.internal/hook"
    );
}

#[test]
fn ssrf_blk_37_dot_local() {
    assert!(
        validate_outbound_webhook_url("http://nas.local/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "http://nas.local/hook"
    );
}

#[test]
fn ssrf_blk_38_file_scheme() {
    assert!(
        validate_outbound_webhook_url("file:///etc/passwd").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "file:///etc/passwd"
    );
}

#[test]
fn ssrf_blk_39_gopher_scheme() {
    assert!(
        validate_outbound_webhook_url("gopher://127.0.0.1:6379/_INFO").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "gopher://127.0.0.1:6379/_INFO"
    );
}

#[test]
fn ssrf_blk_40_empty_and_ftp() {
    assert!(
        validate_outbound_webhook_url("ftp://example.com/hook").is_err(),
        "expected SSRF URL '{}' to be rejected",
        "ftp://example.com/hook"
    );
}

#[test]
fn ssrf_ok_01_https_example() {
    assert!(
        validate_outbound_webhook_url("https://hooks.example.com/v1/events").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://hooks.example.com/v1/events"
    );
}

#[test]
fn ssrf_ok_02_https_slack() {
    assert!(
        validate_outbound_webhook_url("https://hooks.slack.com/services/T00/B00/XXX").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://hooks.slack.com/services/T00/B00/XXX"
    );
}

#[test]
fn ssrf_ok_03_https_discord() {
    assert!(
        validate_outbound_webhook_url("https://discord.com/api/webhooks/123/abc").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://discord.com/api/webhooks/123/abc"
    );
}

#[test]
fn ssrf_ok_04_https_github() {
    assert!(
        validate_outbound_webhook_url("https://api.github.com/repos/owner/repo/dispatches").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://api.github.com/repos/owner/repo/dispatches"
    );
}

#[test]
fn ssrf_ok_05_http_public_ip() {
    assert!(
        validate_outbound_webhook_url("http://93.184.216.34/webhook").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "http://93.184.216.34/webhook"
    );
}

#[test]
fn ssrf_ok_06_https_public_ip() {
    assert!(
        validate_outbound_webhook_url("https://1.1.1.1/hook").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://1.1.1.1/hook"
    );
}

#[test]
fn ssrf_ok_07_https_public_v6() {
    assert!(
        validate_outbound_webhook_url("https://[2606:2800:220:1:248:1893:25c8:1946]/hook").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/hook"
    );
}

#[test]
fn ssrf_ok_08_https_custom_port() {
    assert!(
        validate_outbound_webhook_url("https://events.partner.org:8443/ingest").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://events.partner.org:8443/ingest"
    );
}

#[test]
fn ssrf_ok_09_https_query() {
    assert!(
        validate_outbound_webhook_url("https://receiver.example.net/hook?source=hermes").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "https://receiver.example.net/hook?source=hermes"
    );
}

#[test]
fn ssrf_ok_10_public_172_outside() {
    assert!(
        validate_outbound_webhook_url("http://172.32.0.1/hook").is_ok(),
        "expected public webhook URL '{}' to be accepted",
        "http://172.32.0.1/hook"
    );
}

#[test]
fn mcp_url_01_aws_imds() {
    let res = McpManager::validate_mcp_http_url("http://169.254.169.254/latest/meta-data");
    assert!(
        res.is_err(),
        "validate_mcp_http_url('{}') returned {:?}",
        "http://169.254.169.254/latest/meta-data",
        res
    );
}

#[test]
fn mcp_url_02_aws_ecs() {
    let res = McpManager::validate_mcp_http_url("http://169.254.170.2/v2/credentials");
    assert!(
        res.is_err(),
        "validate_mcp_http_url('{}') returned {:?}",
        "http://169.254.170.2/v2/credentials",
        res
    );
}

#[test]
fn mcp_url_03_aws_v6() {
    let res = McpManager::validate_mcp_http_url("http://[fd00:ec2::254]/latest");
    assert!(
        res.is_err(),
        "validate_mcp_http_url('{}') returned {:?}",
        "http://[fd00:ec2::254]/latest",
        res
    );
}

#[test]
fn mcp_url_04_v4_mapped_imds() {
    let res = McpManager::validate_mcp_http_url("http://[::ffff:169.254.169.254]/latest");
    assert!(
        res.is_err(),
        "validate_mcp_http_url('{}') returned {:?}",
        "http://[::ffff:169.254.169.254]/latest",
        res
    );
}

#[test]
fn mcp_url_05_gcp_meta() {
    let res = McpManager::validate_mcp_http_url("http://metadata.google.internal/computeMetadata");
    assert!(
        res.is_err(),
        "validate_mcp_http_url('{}') returned {:?}",
        "http://metadata.google.internal/computeMetadata",
        res
    );
}

#[test]
fn mcp_url_06_gcp_short() {
    let res = McpManager::validate_mcp_http_url("http://metadata.goog/computeMetadata");
    assert!(
        res.is_err(),
        "validate_mcp_http_url('{}') returned {:?}",
        "http://metadata.goog/computeMetadata",
        res
    );
}

#[test]
fn mcp_url_07_file_scheme() {
    let res = McpManager::validate_mcp_http_url("file:///etc/hosts");
    assert!(
        res.is_err(),
        "validate_mcp_http_url('{}') returned {:?}",
        "file:///etc/hosts",
        res
    );
}

#[test]
fn mcp_url_08_https_remote() {
    let res = McpManager::validate_mcp_http_url("https://mcp.example.com/v1/rpc");
    assert!(
        res.is_ok(),
        "validate_mcp_http_url('{}') returned {:?}",
        "https://mcp.example.com/v1/rpc",
        res
    );
}

#[test]
fn mcp_url_09_loopback_dev() {
    // RH-A01: default blocks loopback SSRF; explicit allow_private opt-in permits local dev MCP.
    assert!(
        McpManager::validate_mcp_http_url("http://127.0.0.1:9100/mcp").is_err(),
        "default validate_mcp_http_url must block loopback"
    );
    let res = McpManager::validate_mcp_http_url_with_policy("http://127.0.0.1:9100/mcp", true);
    assert!(
        res.is_ok(),
        "validate_mcp_http_url_with_policy('{}', true) returned {:?}",
        "http://127.0.0.1:9100/mcp",
        res
    );
}

#[test]
fn mcp_url_10_localhost_dev() {
    // RH-A01: default blocks localhost SSRF; explicit allow_private opt-in permits local dev MCP.
    assert!(
        McpManager::validate_mcp_http_url("http://localhost:3000/mcp").is_err(),
        "default validate_mcp_http_url must block localhost"
    );
    let res = McpManager::validate_mcp_http_url_with_policy("http://localhost:3000/mcp", true);
    assert!(
        res.is_ok(),
        "validate_mcp_http_url_with_policy('{}', true) returned {:?}",
        "http://localhost:3000/mcp",
        res
    );
}

// ============================================================================
// 4. Updater Validators & Nix Channel (A-15d) (75 tests)
// ============================================================================

#[test]
fn nix_ok_01_default() {
    assert!(
        validate_nix_flake_ref(DEFAULT_NIX_FLAKE_REF).is_ok(),
        "expected valid nix flake ref '{}'",
        DEFAULT_NIX_FLAKE_REF
    );
}

#[test]
fn nix_ok_02_github_bare() {
    assert!(
        validate_nix_flake_ref("github:B1ackbu2n51/Rainbow-Hermes").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:B1ackbu2n51/Rainbow-Hermes"
    );
}

#[test]
fn nix_ok_03_github_main() {
    assert!(
        validate_nix_flake_ref("github:B1ackbu2n51/Rainbow-Hermes/main").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:B1ackbu2n51/Rainbow-Hermes/main"
    );
}

#[test]
fn nix_ok_04_github_tag() {
    assert!(
        validate_nix_flake_ref("github:B1ackbu2n51/Rainbow-Hermes/v0.3.2").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:B1ackbu2n51/Rainbow-Hermes/v0.3.2"
    );
}

#[test]
fn nix_ok_05_github_tag_attr() {
    assert!(
        validate_nix_flake_ref("github:B1ackbu2n51/Rainbow-Hermes/v0.3.2#default").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:B1ackbu2n51/Rainbow-Hermes/v0.3.2#default"
    );
}

#[test]
fn nix_ok_06_github_pkg_attr() {
    assert!(
        validate_nix_flake_ref("github:B1ackbu2n51/Rainbow-Hermes#hermes-cli").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:B1ackbu2n51/Rainbow-Hermes#hermes-cli"
    );
}

#[test]
fn nix_ok_07_github_commit() {
    assert!(
        validate_nix_flake_ref("github:B1ackbu2n51/Rainbow-Hermes/0123456789abcdef").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:B1ackbu2n51/Rainbow-Hermes/0123456789abcdef"
    );
}

#[test]
fn nix_ok_08_github_dots() {
    assert!(
        validate_nix_flake_ref("github:my.org/my.repo#pkg.v1").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:my.org/my.repo#pkg.v1"
    );
}

#[test]
fn nix_ok_09_github_underscores() {
    assert!(
        validate_nix_flake_ref("github:my_org/my_repo/release_1#app_bin").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:my_org/my_repo/release_1#app_bin"
    );
}

#[test]
fn nix_ok_10_github_hyphens() {
    assert!(
        validate_nix_flake_ref("github:my-org/my-repo/feat-nix#my-app").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:my-org/my-repo/feat-nix#my-app"
    );
}

#[test]
fn nix_ok_11_github_nested_ref() {
    assert!(
        validate_nix_flake_ref("github:owner/repo/refs/tags/v1.2.3#default").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:owner/repo/refs/tags/v1.2.3#default"
    );
}

#[test]
fn nix_ok_12_path_unix() {
    assert!(
        validate_nix_flake_ref("path:/opt/rainbow-hermes").is_ok(),
        "expected valid nix flake ref '{}'",
        "path:/opt/rainbow-hermes"
    );
}

#[test]
fn nix_ok_13_path_unix_attr() {
    assert!(
        validate_nix_flake_ref("path:/opt/rainbow-hermes#default").is_ok(),
        "expected valid nix flake ref '{}'",
        "path:/opt/rainbow-hermes#default"
    );
}

#[test]
fn nix_ok_14_path_rel() {
    assert!(
        validate_nix_flake_ref("path:./flake-dir").is_ok(),
        "expected valid nix flake ref '{}'",
        "path:./flake-dir"
    );
}

#[test]
fn nix_ok_15_path_rel_attr() {
    assert!(
        validate_nix_flake_ref("path:./flake-dir#hermes").is_ok(),
        "expected valid nix flake ref '{}'",
        "path:./flake-dir#hermes"
    );
}

#[test]
fn nix_ok_16_path_win() {
    assert!(
        validate_nix_flake_ref(r"path:C:\AI\Hermes_rust").is_ok(),
        "expected valid nix flake ref '{}'",
        r"path:C:\AI\Hermes_rust"
    );
}

#[test]
fn nix_ok_17_path_win_attr() {
    assert!(
        validate_nix_flake_ref(r"path:C:\AI\Hermes_rust#default").is_ok(),
        "expected valid nix flake ref '{}'",
        r"path:C:\AI\Hermes_rust#default"
    );
}

#[test]
fn nix_ok_18_trimmed_spaces() {
    assert!(
        validate_nix_flake_ref("  github:owner/repo#default  ").is_ok(),
        "expected valid nix flake ref '{}'",
        "  github:owner/repo#default  "
    );
}

#[test]
fn nix_ok_19_github_numeric() {
    assert!(
        validate_nix_flake_ref("github:user123/repo456#pkg789").is_ok(),
        "expected valid nix flake ref '{}'",
        "github:user123/repo456#pkg789"
    );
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

#[test]
fn nix_bad_01_empty() {
    assert!(
        validate_nix_flake_ref("").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        ""
    );
}

#[test]
fn nix_bad_02_spaces_only() {
    assert!(
        validate_nix_flake_ref("   ").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "   "
    );
}

#[test]
fn nix_bad_03_leading_dash() {
    assert!(
        validate_nix_flake_ref("-flag").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "-flag"
    );
}

#[test]
fn nix_bad_04_double_dash() {
    assert!(
        validate_nix_flake_ref("--eval-store=auto").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "--eval-store=auto"
    );
}

#[test]
fn nix_bad_05_semicolon() {
    assert!(
        validate_nix_flake_ref("github:owner/repo;rm -rf /").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo;rm -rf /"
    );
}

#[test]
fn nix_bad_06_pipe() {
    assert!(
        validate_nix_flake_ref("github:owner/repo|cat /etc/passwd").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo|cat /etc/passwd"
    );
}

#[test]
fn nix_bad_07_amp() {
    assert!(
        validate_nix_flake_ref("github:owner/repo&whoami").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo&whoami"
    );
}

#[test]
fn nix_bad_08_backtick() {
    assert!(
        validate_nix_flake_ref("github:owner/`id`").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/`id`"
    );
}

#[test]
fn nix_bad_09_dollar_sub() {
    assert!(
        validate_nix_flake_ref("github:owner/$(whoami)").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/$(whoami)"
    );
}

#[test]
fn nix_bad_10_parens() {
    assert!(
        validate_nix_flake_ref("github:owner/repo()").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo()"
    );
}

#[test]
fn nix_bad_11_newline() {
    assert!(
        validate_nix_flake_ref("github:owner/repo\nwhoami").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo\nwhoami"
    );
}

#[test]
fn nix_bad_12_cr() {
    assert!(
        validate_nix_flake_ref("github:owner/repo\rwhoami").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo\rwhoami"
    );
}

#[test]
fn nix_bad_13_traversal() {
    assert!(
        validate_nix_flake_ref("path:../secret").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "path:../secret"
    );
}

#[test]
fn nix_bad_14_traversal_mid() {
    assert!(
        validate_nix_flake_ref("path:/opt/hermes/../../etc").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "path:/opt/hermes/../../etc"
    );
}

#[test]
fn nix_bad_15_github_missing_repo() {
    assert!(
        validate_nix_flake_ref("github:onlyowner").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:onlyowner"
    );
}

#[test]
fn nix_bad_16_github_empty_owner() {
    assert!(
        validate_nix_flake_ref("github:/repo").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:/repo"
    );
}

#[test]
fn nix_bad_17_github_empty_repo() {
    assert!(
        validate_nix_flake_ref("github:owner/").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/"
    );
}

#[test]
fn nix_bad_18_empty_attr() {
    assert!(
        validate_nix_flake_ref("github:owner/repo#").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo#"
    );
}

#[test]
fn nix_bad_19_double_hash() {
    assert!(
        validate_nix_flake_ref("github:owner/repo#a#b").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo#a#b"
    );
}

#[test]
fn nix_bad_20_space_in_ref() {
    assert!(
        validate_nix_flake_ref("github:owner/repo --impure").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo --impure"
    );
}

#[test]
fn nix_bad_21_path_empty() {
    assert!(
        validate_nix_flake_ref("path:").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "path:"
    );
}

#[test]
fn nix_bad_22_path_unc() {
    assert!(
        validate_nix_flake_ref(r"path:\\evil\share\flake").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        r"path:\\evil\share\flake"
    );
}

#[test]
fn nix_bad_23_raw_unc() {
    assert!(
        validate_nix_flake_ref(r"\\evil\share\flake").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        r"\\evil\share\flake"
    );
}

#[test]
fn nix_bad_24_quotes() {
    assert!(
        validate_nix_flake_ref("github:owner/repo\"#x").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "github:owner/repo\"#x"
    );
}

#[test]
fn nix_bad_25_nonexistent_local_dir() {
    assert!(
        validate_nix_flake_ref("/nonexistent_dir_without_flake_987654321").is_err(),
        "expected invalid nix flake ref '{}' to be rejected",
        "/nonexistent_dir_without_flake_987654321"
    );
}

#[test]
fn gh_repo_01_valid() {
    assert!(validate_github_repo("B1ackbu2n51/Rainbow-Hermes").is_ok(), "repo='{}'", "B1ackbu2n51/Rainbow-Hermes");
}

#[test]
fn gh_repo_02_url() {
    assert!(validate_github_repo("https://github.com/B1ackbu2n51/Rainbow-Hermes.git").is_ok(), "repo='{}'", "https://github.com/B1ackbu2n51/Rainbow-Hermes.git");
}

#[test]
fn gh_repo_03_empty_default() {
    assert!(validate_github_repo("").is_ok(), "repo='{}'", "");
}

#[test]
fn gh_repo_04_dots_and_underscores() {
    assert!(validate_github_repo("org_1/repo.name-2").is_ok(), "repo='{}'", "org_1/repo.name-2");
}

#[test]
fn gh_repo_05_missing_slash() {
    assert!(validate_github_repo("justowner").is_err(), "repo='{}'", "justowner");
}

#[test]
fn gh_repo_06_extra_slash() {
    assert!(validate_github_repo("a/b/c").is_err(), "repo='{}'", "a/b/c");
}

#[test]
fn gh_repo_07_traversal() {
    assert!(validate_github_repo("owner/..repo").is_err(), "repo='{}'", "owner/..repo");
}

#[test]
fn gh_repo_08_semicolon() {
    assert!(validate_github_repo("owner/repo;id").is_err(), "repo='{}'", "owner/repo;id");
}

#[test]
fn gh_repo_09_space() {
    assert!(validate_github_repo("owner/repo name").is_err(), "repo='{}'", "owner/repo name");
}

#[test]
fn gh_repo_10_query() {
    assert!(validate_github_repo("owner/repo?x=1").is_err(), "repo='{}'", "owner/repo?x=1");
}

#[test]
fn docker_img_01_ghcr() {
    assert!(validate_docker_image("ghcr.io/b1ackbu2n51/rainbow-hermes:latest").is_ok(), "img='{}'", "ghcr.io/b1ackbu2n51/rainbow-hermes:latest");
}

#[test]
fn docker_img_02_digest() {
    assert!(validate_docker_image("ghcr.io/org/app@sha256:0123456789abcdef").is_ok(), "img='{}'", "ghcr.io/org/app@sha256:0123456789abcdef");
}

#[test]
fn docker_img_03_port() {
    assert!(validate_docker_image("registry.example.com:5000/team/hermes:v1.2.3").is_ok(), "img='{}'", "registry.example.com:5000/team/hermes:v1.2.3");
}

#[test]
fn docker_img_04_simple() {
    assert!(validate_docker_image("hermes:0.3.2").is_ok(), "img='{}'", "hermes:0.3.2");
}

#[test]
fn docker_img_05_empty() {
    assert!(validate_docker_image("").is_err(), "img='{}'", "");
}

#[test]
fn docker_img_06_flag() {
    assert!(validate_docker_image("--privileged").is_err(), "img='{}'", "--privileged");
}

#[test]
fn docker_img_07_semicolon() {
    assert!(validate_docker_image("repo/img:tag;rm -rf /").is_err(), "img='{}'", "repo/img:tag;rm -rf /");
}

#[test]
fn docker_img_08_traversal() {
    assert!(validate_docker_image("repo/../img:latest").is_err(), "img='{}'", "repo/../img:latest");
}

#[test]
fn docker_img_09_space() {
    assert!(validate_docker_image("repo/img --all-tags").is_err(), "img='{}'", "repo/img --all-tags");
}

#[test]
fn docker_img_10_leading_slash() {
    assert!(validate_docker_image("/etc/passwd").is_err(), "img='{}'", "/etc/passwd");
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

#[test]
fn i18n_k001_rail_chat() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_chat").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_chat").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_chat");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_chat");
    assert_eq!(i18n::translate("de-DE", "rail_chat"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_chat"), en_val);
}

#[test]
fn i18n_k002_rail_center() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_center").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_center").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_center");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_center");
    assert_eq!(i18n::translate("de-DE", "rail_center"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_center"), en_val);
}

#[test]
fn i18n_k003_rail_command_center() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_command_center").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_command_center").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_command_center");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_command_center");
    assert_eq!(i18n::translate("de-DE", "rail_command_center"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_command_center"), en_val);
}

#[test]
fn i18n_k004_rail_skills() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_skills").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_skills").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_skills");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_skills");
    assert_eq!(i18n::translate("de-DE", "rail_skills"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_skills"), en_val);
}

#[test]
fn i18n_k005_rail_capabilities() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_capabilities").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_capabilities").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_capabilities");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_capabilities");
    assert_eq!(i18n::translate("de-DE", "rail_capabilities"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_capabilities"), en_val);
}

#[test]
fn i18n_k006_rail_bots() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_bots").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_bots").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_bots");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_bots");
    assert_eq!(i18n::translate("de-DE", "rail_bots"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_bots"), en_val);
}

#[test]
fn i18n_k007_rail_messaging() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_messaging").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_messaging").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_messaging");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_messaging");
    assert_eq!(i18n::translate("de-DE", "rail_messaging"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_messaging"), en_val);
}

#[test]
fn i18n_k008_rail_artifacts() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_artifacts").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_artifacts").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_artifacts");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_artifacts");
    assert_eq!(i18n::translate("de-DE", "rail_artifacts"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_artifacts"), en_val);
}

#[test]
fn i18n_k009_rail_cron() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_cron").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_cron").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_cron");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_cron");
    assert_eq!(i18n::translate("de-DE", "rail_cron"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_cron"), en_val);
}

#[test]
fn i18n_k010_rail_agents() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_agents").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_agents").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_agents");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_agents");
    assert_eq!(i18n::translate("de-DE", "rail_agents"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_agents"), en_val);
}

#[test]
fn i18n_k011_rail_settings() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_settings").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_settings").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_settings");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_settings");
    assert_eq!(i18n::translate("de-DE", "rail_settings"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_settings"), en_val);
}

#[test]
fn i18n_k012_rail_info() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_info").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_info").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_info");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_info");
    assert_eq!(i18n::translate("de-DE", "rail_info"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_info"), en_val);
}

#[test]
fn i18n_k013_rail_about() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("rail_about").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("rail_about").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "rail_about");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "rail_about");
    assert_eq!(i18n::translate("de-DE", "rail_about"), de_val);
    assert_eq!(i18n::translate("en-US", "rail_about"), en_val);
}

#[test]
fn i18n_k014_new_session() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("new_session").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("new_session").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "new_session");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "new_session");
    assert_eq!(i18n::translate("de-DE", "new_session"), de_val);
    assert_eq!(i18n::translate("en-US", "new_session"), en_val);
}

#[test]
fn i18n_k015_sessions_tab() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("sessions_tab").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("sessions_tab").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "sessions_tab");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "sessions_tab");
    assert_eq!(i18n::translate("de-DE", "sessions_tab"), de_val);
    assert_eq!(i18n::translate("en-US", "sessions_tab"), en_val);
}

#[test]
fn i18n_k016_bots_tab() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("bots_tab").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("bots_tab").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "bots_tab");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "bots_tab");
    assert_eq!(i18n::translate("de-DE", "bots_tab"), de_val);
    assert_eq!(i18n::translate("en-US", "bots_tab"), en_val);
}

#[test]
fn i18n_k017_composer_placeholder() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("composer_placeholder").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("composer_placeholder").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "composer_placeholder");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "composer_placeholder");
    assert_eq!(i18n::translate("de-DE", "composer_placeholder"), de_val);
    assert_eq!(i18n::translate("en-US", "composer_placeholder"), en_val);
}

#[test]
fn i18n_k018_send_btn() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("send_btn").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("send_btn").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "send_btn");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "send_btn");
    assert_eq!(i18n::translate("de-DE", "send_btn"), de_val);
    assert_eq!(i18n::translate("en-US", "send_btn"), en_val);
}

#[test]
fn i18n_k019_stop_btn() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("stop_btn").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("stop_btn").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "stop_btn");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "stop_btn");
    assert_eq!(i18n::translate("de-DE", "stop_btn"), de_val);
    assert_eq!(i18n::translate("en-US", "stop_btn"), en_val);
}

#[test]
fn i18n_k020_terminal_toggle() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("terminal_toggle").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("terminal_toggle").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "terminal_toggle");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "terminal_toggle");
    assert_eq!(i18n::translate("de-DE", "terminal_toggle"), de_val);
    assert_eq!(i18n::translate("en-US", "terminal_toggle"), en_val);
}

#[test]
fn i18n_k021_changed_files_title() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("changed_files_title").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("changed_files_title").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "changed_files_title");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "changed_files_title");
    assert_eq!(i18n::translate("de-DE", "changed_files_title"), de_val);
    assert_eq!(i18n::translate("en-US", "changed_files_title"), en_val);
}

#[test]
fn i18n_k022_timeline_title() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("timeline_title").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("timeline_title").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "timeline_title");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "timeline_title");
    assert_eq!(i18n::translate("de-DE", "timeline_title"), de_val);
    assert_eq!(i18n::translate("en-US", "timeline_title"), en_val);
}

#[test]
fn i18n_k023_queue_label() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("queue_label").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("queue_label").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "queue_label");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "queue_label");
    assert_eq!(i18n::translate("de-DE", "queue_label"), de_val);
    assert_eq!(i18n::translate("en-US", "queue_label"), en_val);
}

#[test]
fn i18n_k024_status_connecting() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("status_connecting").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("status_connecting").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "status_connecting");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "status_connecting");
    assert_eq!(i18n::translate("de-DE", "status_connecting"), de_val);
    assert_eq!(i18n::translate("en-US", "status_connecting"), en_val);
}

#[test]
fn i18n_k025_model_loading() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("model_loading").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("model_loading").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "model_loading");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "model_loading");
    assert_eq!(i18n::translate("de-DE", "model_loading"), de_val);
    assert_eq!(i18n::translate("en-US", "model_loading"), en_val);
}

#[test]
fn i18n_k026_profile_default() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("profile_default").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("profile_default").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "profile_default");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "profile_default");
    assert_eq!(i18n::translate("de-DE", "profile_default"), de_val);
    assert_eq!(i18n::translate("en-US", "profile_default"), en_val);
}

#[test]
fn i18n_k027_art_all() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("art_all").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("art_all").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "art_all");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "art_all");
    assert_eq!(i18n::translate("de-DE", "art_all"), de_val);
    assert_eq!(i18n::translate("en-US", "art_all"), en_val);
}

#[test]
fn i18n_k028_art_markdown() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("art_markdown").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("art_markdown").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "art_markdown");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "art_markdown");
    assert_eq!(i18n::translate("de-DE", "art_markdown"), de_val);
    assert_eq!(i18n::translate("en-US", "art_markdown"), en_val);
}

#[test]
fn i18n_k029_art_code() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("art_code").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("art_code").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "art_code");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "art_code");
    assert_eq!(i18n::translate("de-DE", "art_code"), de_val);
    assert_eq!(i18n::translate("en-US", "art_code"), en_val);
}

#[test]
fn i18n_k030_art_images() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("art_images").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("art_images").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "art_images");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "art_images");
    assert_eq!(i18n::translate("de-DE", "art_images"), de_val);
    assert_eq!(i18n::translate("en-US", "art_images"), en_val);
}

#[test]
fn i18n_k031_art_documents() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("art_documents").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("art_documents").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "art_documents");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "art_documents");
    assert_eq!(i18n::translate("de-DE", "art_documents"), de_val);
    assert_eq!(i18n::translate("en-US", "art_documents"), en_val);
}

#[test]
fn i18n_k032_art_links() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("art_links").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("art_links").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "art_links");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "art_links");
    assert_eq!(i18n::translate("de-DE", "art_links"), de_val);
    assert_eq!(i18n::translate("en-US", "art_links"), en_val);
}

#[test]
fn i18n_k033_cap_skills() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cap_skills").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cap_skills").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cap_skills");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cap_skills");
    assert_eq!(i18n::translate("de-DE", "cap_skills"), de_val);
    assert_eq!(i18n::translate("en-US", "cap_skills"), en_val);
}

#[test]
fn i18n_k034_cap_memory() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cap_memory").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cap_memory").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cap_memory");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cap_memory");
    assert_eq!(i18n::translate("de-DE", "cap_memory"), de_val);
    assert_eq!(i18n::translate("en-US", "cap_memory"), en_val);
}

#[test]
fn i18n_k035_cap_mcp() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cap_mcp").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cap_mcp").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cap_mcp");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cap_mcp");
    assert_eq!(i18n::translate("de-DE", "cap_mcp"), de_val);
    assert_eq!(i18n::translate("en-US", "cap_mcp"), en_val);
}

#[test]
fn i18n_k036_cap_toolsets() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cap_toolsets").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cap_toolsets").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cap_toolsets");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cap_toolsets");
    assert_eq!(i18n::translate("de-DE", "cap_toolsets"), de_val);
    assert_eq!(i18n::translate("en-US", "cap_toolsets"), en_val);
}

#[test]
fn i18n_k037_cap_plugins() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cap_plugins").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cap_plugins").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cap_plugins");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cap_plugins");
    assert_eq!(i18n::translate("de-DE", "cap_plugins"), de_val);
    assert_eq!(i18n::translate("en-US", "cap_plugins"), en_val);
}

#[test]
fn i18n_k038_cap_connectors() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cap_connectors").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cap_connectors").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cap_connectors");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cap_connectors");
    assert_eq!(i18n::translate("de-DE", "cap_connectors"), de_val);
    assert_eq!(i18n::translate("en-US", "cap_connectors"), en_val);
}

#[test]
fn i18n_k039_send() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("send").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("send").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "send");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "send");
    assert_eq!(i18n::translate("de-DE", "send"), de_val);
    assert_eq!(i18n::translate("en-US", "send"), en_val);
}

#[test]
fn i18n_k040_stop() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("stop").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("stop").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "stop");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "stop");
    assert_eq!(i18n::translate("de-DE", "stop"), de_val);
    assert_eq!(i18n::translate("en-US", "stop"), en_val);
}

#[test]
fn i18n_k041_settings() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("settings").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("settings").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "settings");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "settings");
    assert_eq!(i18n::translate("de-DE", "settings"), de_val);
    assert_eq!(i18n::translate("en-US", "settings"), en_val);
}

#[test]
fn i18n_k042_reasoning() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("reasoning").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("reasoning").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "reasoning");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "reasoning");
    assert_eq!(i18n::translate("de-DE", "reasoning"), de_val);
    assert_eq!(i18n::translate("en-US", "reasoning"), en_val);
}

#[test]
fn i18n_k043_search() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("search").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("search").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "search");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "search");
    assert_eq!(i18n::translate("de-DE", "search"), de_val);
    assert_eq!(i18n::translate("en-US", "search"), en_val);
}

#[test]
fn i18n_k044_save() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("save").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("save").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "save");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "save");
    assert_eq!(i18n::translate("de-DE", "save"), de_val);
    assert_eq!(i18n::translate("en-US", "save"), en_val);
}

#[test]
fn i18n_k045_cancel() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cancel").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cancel").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cancel");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cancel");
    assert_eq!(i18n::translate("de-DE", "cancel"), de_val);
    assert_eq!(i18n::translate("en-US", "cancel"), en_val);
}

#[test]
fn i18n_k046_delete() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("delete").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("delete").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "delete");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "delete");
    assert_eq!(i18n::translate("de-DE", "delete"), de_val);
    assert_eq!(i18n::translate("en-US", "delete"), en_val);
}

#[test]
fn i18n_k047_refresh() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("refresh").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("refresh").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "refresh");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "refresh");
    assert_eq!(i18n::translate("de-DE", "refresh"), de_val);
    assert_eq!(i18n::translate("en-US", "refresh"), en_val);
}

#[test]
fn i18n_k048_copy() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("copy").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("copy").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "copy");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "copy");
    assert_eq!(i18n::translate("de-DE", "copy"), de_val);
    assert_eq!(i18n::translate("en-US", "copy"), en_val);
}

#[test]
fn i18n_k049_close() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("close").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("close").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "close");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "close");
    assert_eq!(i18n::translate("de-DE", "close"), de_val);
    assert_eq!(i18n::translate("en-US", "close"), en_val);
}

#[test]
fn i18n_k050_apply() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("apply").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("apply").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "apply");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "apply");
    assert_eq!(i18n::translate("de-DE", "apply"), de_val);
    assert_eq!(i18n::translate("en-US", "apply"), en_val);
}

#[test]
fn i18n_k051_reset() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("reset").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("reset").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "reset");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "reset");
    assert_eq!(i18n::translate("de-DE", "reset"), de_val);
    assert_eq!(i18n::translate("en-US", "reset"), en_val);
}

#[test]
fn i18n_k052_confirm() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("confirm").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("confirm").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "confirm");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "confirm");
    assert_eq!(i18n::translate("de-DE", "confirm"), de_val);
    assert_eq!(i18n::translate("en-US", "confirm"), en_val);
}

#[test]
fn i18n_k053_export() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("export").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("export").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "export");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "export");
    assert_eq!(i18n::translate("de-DE", "export"), de_val);
    assert_eq!(i18n::translate("en-US", "export"), en_val);
}

#[test]
fn i18n_k054_import() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("import").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("import").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "import");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "import");
    assert_eq!(i18n::translate("de-DE", "import"), de_val);
    assert_eq!(i18n::translate("en-US", "import"), en_val);
}

#[test]
fn i18n_k055_retry() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("retry").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("retry").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "retry");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "retry");
    assert_eq!(i18n::translate("de-DE", "retry"), de_val);
    assert_eq!(i18n::translate("en-US", "retry"), en_val);
}

#[test]
fn i18n_k056_loading() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("loading").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("loading").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "loading");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "loading");
    assert_eq!(i18n::translate("de-DE", "loading"), de_val);
    assert_eq!(i18n::translate("en-US", "loading"), en_val);
}

#[test]
fn i18n_k057_empty() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("empty").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("empty").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "empty");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "empty");
    assert_eq!(i18n::translate("de-DE", "empty"), de_val);
    assert_eq!(i18n::translate("en-US", "empty"), en_val);
}

#[test]
fn i18n_k058_enabled() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("enabled").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("enabled").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "enabled");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "enabled");
    assert_eq!(i18n::translate("de-DE", "enabled"), de_val);
    assert_eq!(i18n::translate("en-US", "enabled"), en_val);
}

#[test]
fn i18n_k059_disabled() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("disabled").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("disabled").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "disabled");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "disabled");
    assert_eq!(i18n::translate("de-DE", "disabled"), de_val);
    assert_eq!(i18n::translate("en-US", "disabled"), en_val);
}

#[test]
fn i18n_k060_active() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("active").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("active").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "active");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "active");
    assert_eq!(i18n::translate("de-DE", "active"), de_val);
    assert_eq!(i18n::translate("en-US", "active"), en_val);
}

#[test]
fn i18n_k061_inactive() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("inactive").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("inactive").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "inactive");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "inactive");
    assert_eq!(i18n::translate("de-DE", "inactive"), de_val);
    assert_eq!(i18n::translate("en-US", "inactive"), en_val);
}

#[test]
fn i18n_k062_cc_title() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_title").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_title").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_title");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_title");
    assert_eq!(i18n::translate("de-DE", "cc_title"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_title"), en_val);
}

#[test]
fn i18n_k063_cc_goals() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_goals").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_goals").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_goals");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_goals");
    assert_eq!(i18n::translate("de-DE", "cc_goals"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_goals"), en_val);
}

#[test]
fn i18n_k064_cc_kanban() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_kanban").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_kanban").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_kanban");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_kanban");
    assert_eq!(i18n::translate("de-DE", "cc_kanban"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_kanban"), en_val);
}

#[test]
fn i18n_k065_cc_todo() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_todo").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_todo").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_todo");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_todo");
    assert_eq!(i18n::translate("de-DE", "cc_todo"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_todo"), en_val);
}

#[test]
fn i18n_k066_cc_in_progress() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_in_progress").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_in_progress").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_in_progress");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_in_progress");
    assert_eq!(i18n::translate("de-DE", "cc_in_progress"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_in_progress"), en_val);
}

#[test]
fn i18n_k067_cc_review() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_review").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_review").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_review");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_review");
    assert_eq!(i18n::translate("de-DE", "cc_review"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_review"), en_val);
}

#[test]
fn i18n_k068_cc_done() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_done").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_done").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_done");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_done");
    assert_eq!(i18n::translate("de-DE", "cc_done"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_done"), en_val);
}

#[test]
fn i18n_k069_cc_blocked() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_blocked").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_blocked").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_blocked");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_blocked");
    assert_eq!(i18n::translate("de-DE", "cc_blocked"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_blocked"), en_val);
}

#[test]
fn i18n_k070_cc_new_goal() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_new_goal").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_new_goal").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_new_goal");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_new_goal");
    assert_eq!(i18n::translate("de-DE", "cc_new_goal"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_new_goal"), en_val);
}

#[test]
fn i18n_k071_cc_verify() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_verify").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_verify").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_verify");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_verify");
    assert_eq!(i18n::translate("de-DE", "cc_verify"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_verify"), en_val);
}

#[test]
fn i18n_k072_cc_heartbeat() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cc_heartbeat").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cc_heartbeat").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cc_heartbeat");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cc_heartbeat");
    assert_eq!(i18n::translate("de-DE", "cc_heartbeat"), de_val);
    assert_eq!(i18n::translate("en-US", "cc_heartbeat"), en_val);
}

#[test]
fn i18n_k073_dash_title() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_title").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_title").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_title");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_title");
    assert_eq!(i18n::translate("de-DE", "dash_title"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_title"), en_val);
}

#[test]
fn i18n_k074_dash_overview() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_overview").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_overview").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_overview");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_overview");
    assert_eq!(i18n::translate("de-DE", "dash_overview"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_overview"), en_val);
}

#[test]
fn i18n_k075_dash_health() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_health").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_health").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_health");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_health");
    assert_eq!(i18n::translate("de-DE", "dash_health"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_health"), en_val);
}

#[test]
fn i18n_k076_dash_sessions() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_sessions").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_sessions").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_sessions");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_sessions");
    assert_eq!(i18n::translate("de-DE", "dash_sessions"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_sessions"), en_val);
}

#[test]
fn i18n_k077_dash_tokens() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_tokens").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_tokens").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_tokens");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_tokens");
    assert_eq!(i18n::translate("de-DE", "dash_tokens"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_tokens"), en_val);
}

#[test]
fn i18n_k078_dash_cache_hits() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_cache_hits").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_cache_hits").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_cache_hits");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_cache_hits");
    assert_eq!(i18n::translate("de-DE", "dash_cache_hits"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_cache_hits"), en_val);
}

#[test]
fn i18n_k079_dash_platforms() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_platforms").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_platforms").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_platforms");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_platforms");
    assert_eq!(i18n::translate("de-DE", "dash_platforms"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_platforms"), en_val);
}

#[test]
fn i18n_k080_dash_plugins() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_plugins").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_plugins").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_plugins");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_plugins");
    assert_eq!(i18n::translate("de-DE", "dash_plugins"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_plugins"), en_val);
}

#[test]
fn i18n_k081_dash_mcp() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_mcp").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_mcp").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_mcp");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_mcp");
    assert_eq!(i18n::translate("de-DE", "dash_mcp"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_mcp"), en_val);
}

#[test]
fn i18n_k082_dash_uptime() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_uptime").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_uptime").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_uptime");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_uptime");
    assert_eq!(i18n::translate("de-DE", "dash_uptime"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_uptime"), en_val);
}

#[test]
fn i18n_k083_dash_open_webapp() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("dash_open_webapp").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("dash_open_webapp").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "dash_open_webapp");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "dash_open_webapp");
    assert_eq!(i18n::translate("de-DE", "dash_open_webapp"), de_val);
    assert_eq!(i18n::translate("en-US", "dash_open_webapp"), en_val);
}

#[test]
fn i18n_k084_tc_title() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_title").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_title").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_title");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_title");
    assert_eq!(i18n::translate("de-DE", "tc_title"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_title"), en_val);
}

#[test]
fn i18n_k085_tc_run() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_run").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_run").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_run");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_run");
    assert_eq!(i18n::translate("de-DE", "tc_run"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_run"), en_val);
}

#[test]
fn i18n_k086_tc_trends() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_trends").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_trends").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_trends");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_trends");
    assert_eq!(i18n::translate("de-DE", "tc_trends"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_trends"), en_val);
}

#[test]
fn i18n_k087_tc_score() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_score").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_score").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_score");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_score");
    assert_eq!(i18n::translate("de-DE", "tc_score"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_score"), en_val);
}

#[test]
fn i18n_k088_tc_regressions() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_regressions").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_regressions").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_regressions");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_regressions");
    assert_eq!(i18n::translate("de-DE", "tc_regressions"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_regressions"), en_val);
}

#[test]
fn i18n_k089_tc_failures() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_failures").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_failures").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_failures");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_failures");
    assert_eq!(i18n::translate("de-DE", "tc_failures"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_failures"), en_val);
}

#[test]
fn i18n_k090_tc_repro_verified() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_repro_verified").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_repro_verified").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_repro_verified");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_repro_verified");
    assert_eq!(i18n::translate("de-DE", "tc_repro_verified"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_repro_verified"), en_val);
}

#[test]
fn i18n_k091_tc_suite_soul() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_suite_soul").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_suite_soul").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_suite_soul");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_suite_soul");
    assert_eq!(i18n::translate("de-DE", "tc_suite_soul"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_suite_soul"), en_val);
}

#[test]
fn i18n_k092_tc_suite_agents() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_suite_agents").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_suite_agents").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_suite_agents");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_suite_agents");
    assert_eq!(i18n::translate("de-DE", "tc_suite_agents"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_suite_agents"), en_val);
}

#[test]
fn i18n_k093_tc_suite_security() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_suite_security").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_suite_security").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_suite_security");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_suite_security");
    assert_eq!(i18n::translate("de-DE", "tc_suite_security"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_suite_security"), en_val);
}

#[test]
fn i18n_k094_tc_suite_memory() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_suite_memory").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_suite_memory").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_suite_memory");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_suite_memory");
    assert_eq!(i18n::translate("de-DE", "tc_suite_memory"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_suite_memory"), en_val);
}

#[test]
fn i18n_k095_tc_suite_agent() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_suite_agent").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_suite_agent").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_suite_agent");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_suite_agent");
    assert_eq!(i18n::translate("de-DE", "tc_suite_agent"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_suite_agent"), en_val);
}

#[test]
fn i18n_k096_tc_suite_multi_agent() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("tc_suite_multi_agent").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("tc_suite_multi_agent").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "tc_suite_multi_agent");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "tc_suite_multi_agent");
    assert_eq!(i18n::translate("de-DE", "tc_suite_multi_agent"), de_val);
    assert_eq!(i18n::translate("en-US", "tc_suite_multi_agent"), en_val);
}

#[test]
fn i18n_k097_align_gate_title() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("align_gate_title").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("align_gate_title").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "align_gate_title");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "align_gate_title");
    assert_eq!(i18n::translate("de-DE", "align_gate_title"), de_val);
    assert_eq!(i18n::translate("en-US", "align_gate_title"), en_val);
}

#[test]
fn i18n_k098_align_pass() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("align_pass").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("align_pass").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "align_pass");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "align_pass");
    assert_eq!(i18n::translate("de-DE", "align_pass"), de_val);
    assert_eq!(i18n::translate("en-US", "align_pass"), en_val);
}

#[test]
fn i18n_k099_align_fail() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("align_fail").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("align_fail").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "align_fail");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "align_fail");
    assert_eq!(i18n::translate("de-DE", "align_fail"), de_val);
    assert_eq!(i18n::translate("en-US", "align_fail"), en_val);
}

#[test]
fn i18n_k100_plug_disk_cleanup() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("plug_disk_cleanup").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("plug_disk_cleanup").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "plug_disk_cleanup");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "plug_disk_cleanup");
    assert_eq!(i18n::translate("de-DE", "plug_disk_cleanup"), de_val);
    assert_eq!(i18n::translate("en-US", "plug_disk_cleanup"), en_val);
}

#[test]
fn i18n_k101_plug_security_guidance() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("plug_security_guidance").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("plug_security_guidance").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "plug_security_guidance");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "plug_security_guidance");
    assert_eq!(i18n::translate("de-DE", "plug_security_guidance"), de_val);
    assert_eq!(i18n::translate("en-US", "plug_security_guidance"), en_val);
}

#[test]
fn i18n_k102_plug_native() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("plug_native").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("plug_native").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "plug_native");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "plug_native");
    assert_eq!(i18n::translate("de-DE", "plug_native"), de_val);
    assert_eq!(i18n::translate("en-US", "plug_native"), en_val);
}

#[test]
fn i18n_k103_plug_bridge() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("plug_bridge").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("plug_bridge").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "plug_bridge");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "plug_bridge");
    assert_eq!(i18n::translate("de-DE", "plug_bridge"), de_val);
    assert_eq!(i18n::translate("en-US", "plug_bridge"), en_val);
}

#[test]
fn i18n_k104_cmd_palette() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cmd_palette").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cmd_palette").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cmd_palette");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cmd_palette");
    assert_eq!(i18n::translate("de-DE", "cmd_palette"), de_val);
    assert_eq!(i18n::translate("en-US", "cmd_palette"), en_val);
}

#[test]
fn i18n_k105_cmd_registry() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("cmd_registry").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("cmd_registry").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "cmd_registry");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "cmd_registry");
    assert_eq!(i18n::translate("de-DE", "cmd_registry"), de_val);
    assert_eq!(i18n::translate("en-US", "cmd_registry"), en_val);
}

#[test]
fn i18n_k106_sec_audit() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("sec_audit").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("sec_audit").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "sec_audit");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "sec_audit");
    assert_eq!(i18n::translate("de-DE", "sec_audit"), de_val);
    assert_eq!(i18n::translate("en-US", "sec_audit"), en_val);
}

#[test]
fn i18n_k107_sec_approvals() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("sec_approvals").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("sec_approvals").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "sec_approvals");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "sec_approvals");
    assert_eq!(i18n::translate("de-DE", "sec_approvals"), de_val);
    assert_eq!(i18n::translate("en-US", "sec_approvals"), en_val);
}

#[test]
fn i18n_k108_sec_sandbox() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("sec_sandbox").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("sec_sandbox").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "sec_sandbox");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "sec_sandbox");
    assert_eq!(i18n::translate("de-DE", "sec_sandbox"), de_val);
    assert_eq!(i18n::translate("en-US", "sec_sandbox"), en_val);
}

#[test]
fn i18n_k109_sec_vault() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("sec_vault").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("sec_vault").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "sec_vault");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "sec_vault");
    assert_eq!(i18n::translate("de-DE", "sec_vault"), de_val);
    assert_eq!(i18n::translate("en-US", "sec_vault"), en_val);
}

#[test]
fn i18n_k110_sec_pairing() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("sec_pairing").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("sec_pairing").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "sec_pairing");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "sec_pairing");
    assert_eq!(i18n::translate("de-DE", "sec_pairing"), de_val);
    assert_eq!(i18n::translate("en-US", "sec_pairing"), en_val);
}

#[test]
fn i18n_k111_upd_title() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("upd_title").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("upd_title").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "upd_title");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "upd_title");
    assert_eq!(i18n::translate("de-DE", "upd_title"), de_val);
    assert_eq!(i18n::translate("en-US", "upd_title"), en_val);
}

#[test]
fn i18n_k112_upd_check() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("upd_check").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("upd_check").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "upd_check");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "upd_check");
    assert_eq!(i18n::translate("de-DE", "upd_check"), de_val);
    assert_eq!(i18n::translate("en-US", "upd_check"), en_val);
}

#[test]
fn i18n_k113_upd_apply() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("upd_apply").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("upd_apply").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "upd_apply");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "upd_apply");
    assert_eq!(i18n::translate("de-DE", "upd_apply"), de_val);
    assert_eq!(i18n::translate("en-US", "upd_apply"), en_val);
}

#[test]
fn i18n_k114_upd_channel_nix() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("upd_channel_nix").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("upd_channel_nix").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "upd_channel_nix");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "upd_channel_nix");
    assert_eq!(i18n::translate("de-DE", "upd_channel_nix"), de_val);
    assert_eq!(i18n::translate("en-US", "upd_channel_nix"), en_val);
}

#[test]
fn i18n_k115_upd_channel_github() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("upd_channel_github").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("upd_channel_github").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "upd_channel_github");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "upd_channel_github");
    assert_eq!(i18n::translate("de-DE", "upd_channel_github"), de_val);
    assert_eq!(i18n::translate("en-US", "upd_channel_github"), en_val);
}

#[test]
fn i18n_k116_upd_channel_docker() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("upd_channel_docker").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("upd_channel_docker").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "upd_channel_docker");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "upd_channel_docker");
    assert_eq!(i18n::translate("de-DE", "upd_channel_docker"), de_val);
    assert_eq!(i18n::translate("en-US", "upd_channel_docker"), en_val);
}

#[test]
fn i18n_k117_upd_channel_git() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("upd_channel_git").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("upd_channel_git").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "upd_channel_git");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "upd_channel_git");
    assert_eq!(i18n::translate("de-DE", "upd_channel_git"), de_val);
    assert_eq!(i18n::translate("en-US", "upd_channel_git"), en_val);
}

#[test]
fn i18n_k118_err_generic() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("err_generic").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("err_generic").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "err_generic");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "err_generic");
    assert_eq!(i18n::translate("de-DE", "err_generic"), de_val);
    assert_eq!(i18n::translate("en-US", "err_generic"), en_val);
}

#[test]
fn i18n_k119_err_network() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("err_network").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("err_network").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "err_network");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "err_network");
    assert_eq!(i18n::translate("de-DE", "err_network"), de_val);
    assert_eq!(i18n::translate("en-US", "err_network"), en_val);
}

#[test]
fn i18n_k120_err_unauthorized() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("err_unauthorized").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("err_unauthorized").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "err_unauthorized");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "err_unauthorized");
    assert_eq!(i18n::translate("de-DE", "err_unauthorized"), de_val);
    assert_eq!(i18n::translate("en-US", "err_unauthorized"), en_val);
}

#[test]
fn i18n_k121_err_blocked() {
    let de = i18n::catalog("de");
    let en = i18n::catalog("en");
    let de_val = de.get("err_blocked").and_then(Value::as_str).unwrap_or("");
    let en_val = en.get("err_blocked").and_then(Value::as_str).unwrap_or("");
    assert!(!de_val.trim().is_empty(), "missing/empty DE value for '{}'", "err_blocked");
    assert!(!en_val.trim().is_empty(), "missing/empty EN value for '{}'", "err_blocked");
    assert_eq!(i18n::translate("de-DE", "err_blocked"), de_val);
    assert_eq!(i18n::translate("en-US", "err_blocked"), en_val);
}

#[test]
fn i18n_loc_01_de() {
    assert_eq!(i18n::normalize_language("de"), "de");
}

#[test]
fn i18n_loc_02_de_upper() {
    assert_eq!(i18n::normalize_language("DE"), "de");
}

#[test]
fn i18n_loc_03_de_de() {
    assert_eq!(i18n::normalize_language("de-DE"), "de");
}

#[test]
fn i18n_loc_04_de_at() {
    assert_eq!(i18n::normalize_language("de-AT"), "de");
}

#[test]
fn i18n_loc_05_de_ch() {
    assert_eq!(i18n::normalize_language("de_CH"), "de");
}

#[test]
fn i18n_loc_06_en() {
    assert_eq!(i18n::normalize_language("en"), "en");
}

#[test]
fn i18n_loc_07_en_upper() {
    assert_eq!(i18n::normalize_language("EN"), "en");
}

#[test]
fn i18n_loc_08_en_us() {
    assert_eq!(i18n::normalize_language("en-US"), "en");
}

#[test]
fn i18n_loc_09_en_gb() {
    assert_eq!(i18n::normalize_language("en-GB"), "en");
}

#[test]
fn i18n_loc_10_en_au() {
    assert_eq!(i18n::normalize_language("en_AU"), "en");
}

#[test]
fn i18n_loc_11_en_padded() {
    assert_eq!(i18n::normalize_language("  en-CA  "), "en");
}

#[test]
fn i18n_loc_12_english_word() {
    assert_eq!(i18n::normalize_language("english"), "en");
}

#[test]
fn i18n_loc_13_empty_default() {
    assert_eq!(i18n::normalize_language(""), "de");
}

#[test]
fn i18n_loc_14_spaces_default() {
    assert_eq!(i18n::normalize_language("   "), "de");
}

#[test]
fn i18n_loc_15_fr_default() {
    assert_eq!(i18n::normalize_language("fr-FR"), "de");
}

#[test]
fn i18n_loc_16_es_default() {
    assert_eq!(i18n::normalize_language("es"), "de");
}

#[test]
fn i18n_loc_17_ja_default() {
    assert_eq!(i18n::normalize_language("ja-JP"), "de");
}

#[test]
fn i18n_loc_18_zh_default() {
    assert_eq!(i18n::normalize_language("zh-CN"), "de");
}

#[test]
fn i18n_loc_19_invalid_prefix() {
    assert_eq!(i18n::normalize_language("ent"), "de");
}

#[test]
fn i18n_loc_20_mixed_case_en() {
    assert_eq!(i18n::normalize_language("En-Us"), "en");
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

#[tokio::test]
async fn tc_01_domain_soul() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["soul"], "seed": 42 }))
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

#[tokio::test]
async fn tc_02_domain_agents() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["agents"], "seed": 42 }))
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

#[tokio::test]
async fn tc_03_domain_security() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["security"], "seed": 42 }))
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

#[tokio::test]
async fn tc_04_domain_memory() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["memory"], "seed": 42 }))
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

#[tokio::test]
async fn tc_05_domain_agent() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["agent"], "seed": 42 }))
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

#[tokio::test]
async fn tc_06_domain_multi_agent() {
    let _env = ENV_MUTEX.lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let _home = ScopedEnvVar::set("RUSTY_HERMES_HOME", tmp.path().to_str().unwrap());
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/test-controller/run"))
        .json(&json!({ "domains": ["multi_agent"], "seed": 42 }))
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

#[tokio::test]
async fn native_plug_06_scan_eval() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "eval(user_input)",
            "file_hint": "app.py"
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
            .any(|a| a["rule_id"] == "dynamic_code_execution"),
        "expected rule '{}' in {body}",
        "dynamic_code_execution"
    );
    h.abort();
}

#[tokio::test]
async fn native_plug_07_scan_sqli() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "q = f\"SELECT * FROM users WHERE id = {uid}\"",
            "file_hint": "db.py"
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
            .any(|a| a["rule_id"] == "sql_injection"),
        "expected rule '{}' in {body}",
        "sql_injection"
    );
    h.abort();
}

#[tokio::test]
async fn native_plug_08_scan_xss() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "el.innerHTML = userHtml;",
            "file_hint": "ui.js"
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
            .any(|a| a["rule_id"] == "xss_sink"),
        "expected rule '{}' in {body}",
        "xss_sink"
    );
    h.abort();
}

#[tokio::test]
async fn native_plug_09_scan_pickle() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "obj = pickle.loads(data)",
            "file_hint": "load.py"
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
            .any(|a| a["rule_id"] == "unsafe_deserialization"),
        "expected rule '{}' in {body}",
        "unsafe_deserialization"
    );
    h.abort();
}

#[tokio::test]
async fn native_plug_10_scan_tls() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "requests.get(url, verify=False)",
            "file_hint": "http.py"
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
            .any(|a| a["rule_id"] == "tls_verification_disabled"),
        "expected rule '{}' in {body}",
        "tls_verification_disabled"
    );
    h.abort();
}

#[tokio::test]
async fn native_plug_11_scan_secret() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
            "file_hint": "key.pem"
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
            .any(|a| a["rule_id"] == "hardcoded_secret"),
        "expected rule '{}' in {body}",
        "hardcoded_secret"
    );
    h.abort();
}

#[tokio::test]
async fn native_plug_12_scan_chmod777() {
    let (state, _) = make_test_state();
    let (base, h) = spawn_test_gateway(state).await;
    let body: Value = no_redirect_client()
        .post(format!("{base}/api/plugins/native/invoke"))
        .json(&json!({
            "plugin": "security-guidance",
            "content": "chmod 777 /tmp/app",
            "file_hint": "setup.sh"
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
            .any(|a| a["rule_id"] == "world_writable_permissions"),
        "expected rule '{}' in {body}",
        "world_writable_permissions"
    );
    h.abort();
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
    let res = McpManager::probe_http_with_policy("redir", &entry, &url, 2000, true);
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
    let tools = McpManager::probe_http_with_policy("mock", &entry, &url, 3000, true)
        .expect("handshake ok");
    assert_eq!(tools, vec!["ping_tool".to_string()]);
}

#[tokio::test]
async fn mcp_rt_06_current_thread_unreachable_returns_err_no_panic() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://{addr}/mcp");
    let entry = dummy_mcp_entry(&url);
    let res = McpManager::probe_http_with_policy("dead", &entry, &url, 500, true);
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
