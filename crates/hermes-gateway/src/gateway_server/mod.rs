use super::*;
use axum::{
    Router,
    routing::{delete, get, post, put},
};

/// WP-4.5: Swappable aktive Profil-Datenbank — Hot-Switch ohne Neustart (multiplex_profiles).
/// Definiert in `hermes_state` (damit auch der AgentLoop denselben Handle-Typ nutzen kann);
/// hier nur Re-Export für die bestehende Pfad-Kompatibilität.
pub use hermes_state::SwappedDb;

mod artifacts_cron_api;
mod chat_sessions_api;
mod files_terminal_api;
mod langflow_api;
mod lifecycle;
mod mcp_api;
mod memory_api;
mod plugins_api;
mod providers_api;
mod remote_api;
mod skills_api;
mod state;
mod system_api;
mod toolsets_connectors_api;
mod types;
mod ws_control_api;

pub use skills_api::walkdir_skills;
pub use state::{AppState, PlatformState, ensure_loopback_gateway_token};
pub use types::{
    ChatPromptRequest, ConfigSetRequest, ConnectorSavePayload, ContentPayload,
    CreateSessionRequest, CronIdPayload, CronTogglePayload, DirQuery, DiscoverQuery, ExecRequest,
    FileQuery, FileWriteRequest, McpAddPayload, McpCatalogInstallPayload, McpIdPayload,
    McpTogglePayload, McpToolsFilterPayload, MemoryQuery, MemorySaveRequest,
    MessagingSavePayload, MessagingTogglePayload, PathPayload, PinSessionRequest,
    PluginActionRequest, PluginConfigSaveRequest, RemoteAbortRequest, RemoteClientPollQuery,
    RemoteClientResultRequest, RemoteConnectRequest, RemoteConsentRequest, RemoteExecRequest,
    RemoteInstallerQuery, RemoteTokenQuery, RewindRequest, SaveArtifactPayload, SetCwdRequest,
    SkillDeleteRequest, SkillDetailsQuery, SkillImportRequest, SkillSaveRequest,
    SkillToggleRequest, SshTunnelRequest, ToolsetTogglePayload,
};

pub struct GatewayServer;

static DAEMON_SHUTDOWN_TX: std::sync::LazyLock<tokio::sync::watch::Sender<bool>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::channel(false).0);

/// Returns a shutdown watch receiver that flips to `true` when gateway daemon shutdown is signaled.
pub fn subscribe_daemon_shutdown() -> tokio::sync::watch::Receiver<bool> {
    DAEMON_SHUTDOWN_TX.subscribe()
}

/// Signals all background gateway daemon loops (cron scheduler, MCP keepalive sweep,
/// kanban supervisor) to exit cleanly via `tokio::select!`.
pub fn trigger_daemon_shutdown() {
    let _ = DAEMON_SHUTDOWN_TX.send_replace(true);
}

#[cfg(not(test))]
fn install_daemon_shutdown_signal_forwarder() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async {
                let ctrl_c = async {
                    let _ = tokio::signal::ctrl_c().await;
                };
                #[cfg(unix)]
                let terminate = async {
                    if let Ok(mut sig) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    {
                        sig.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                #[cfg(not(unix))]
                let terminate = std::future::pending::<()>();
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = terminate => {}
                }
                trigger_daemon_shutdown();
            });
        }
    });
}

/// Awaits daemon shutdown without returning a `!Send` `watch::Ref` across `tokio::select!` arms.
async fn wait_for_daemon_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    let _ = rx.wait_for(|&v| v).await;
}

impl GatewayServer {
    /// Spawns the periodic cron scheduler wrapped in a `tokio::select!` graceful-shutdown gate
    /// so background ticks terminate cleanly when `shutdown_rx` signals `true` (or closes).
    pub(crate) fn spawn_cancellable_cron_loop(
        state: AppState,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            if *shutdown_rx.borrow() {
                return;
            }
            tokio::select! {
                biased;
                _ = wait_for_daemon_shutdown(&mut shutdown_rx) => {
                    tracing::info!("Cron-Scheduler-Task sauber per Shutdown-Signal beendet");
                }
                _ = Self::cron_scheduler_task(state) => {}
            }
        })
    }

    pub fn create_router(state: AppState) -> Router {
        crate::pty_api::enrich_console_process_path();
        crate::mcp::McpManager::register_agent_bridge();
        lifecycle::register_pty_registry_for_shutdown(&state.pty_registry);
        #[cfg(not(test))]
        install_daemon_shutdown_signal_forwarder();
        // K-03: Echter Cron-Scheduler — prüft alle 20 s auf fällige Jobs und führt sie
        // über den Agenten aus (mit sauberem Shutdown-Cancel über watch-Channel).
        let cron_state = state.clone();
        let _cron_handle =
            Self::spawn_cancellable_cron_loop(cron_state, subscribe_daemon_shutdown());

        // Stage A: Event-Pump — routet event_bus-Events an attached JSON-RPC-Clients.
        state.start_rpc_event_pump();

        // WP-4.2: Keepalive-Sweep — probe alle aktivierten MCP-Server alle 60 s (blockierend,
        // daher spawn_blocking), Ergebnis landet im mcp_keepalive-State für list_all_with_keepalive.
        // In Unit-Tests überspringen: sonst startet jeder Router-Test bei t=0 einen Hintergrund-Thread
        // ohne `ENV_LOCK`, der gegen isolierte `RUSTY_HERMES_HOME`-Tests (`mcp::tests::sec_709_*`)
        // raced und deren `mcp.json` mit Defaults überschreibt.
        #[cfg(not(test))]
        {
            let keepalive_state = state.mcp_keepalive.clone();
            let mut keepalive_shutdown = subscribe_daemon_shutdown();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_for_daemon_shutdown(&mut keepalive_shutdown) => {
                            tracing::info!("MCP-Keepalive-Sweep sauber per Shutdown-Signal beendet");
                            break;
                        }
                        _ = interval.tick() => {
                            let st = keepalive_state.clone();
                            let _ = tokio::task::spawn_blocking(move || McpManager::run_keepalive_sweep(&st)).await;
                        }
                    }
                }
            });
        }

        Router::new()
            .route("/api/status", get(Self::status_handler))
            .route(
                "/api/runs",
                get(crate::runs_api::list_runs_handler).post(crate::runs_api::create_run_handler),
            )
            .route("/api/runs/{id}", get(crate::runs_api::get_run_handler))
            .route(
                "/api/runs/{id}/cancel",
                post(crate::runs_api::cancel_run_handler),
            )
            // WP-4.4: Portal-Status (read-only) — Port von upstream `GET /api/portal`.
            .route("/api/auth/bootstrap", get(Self::auth_bootstrap_handler))
            .route("/api/auth/login", post(Self::auth_login_handler))
            .route("/api/portal", get(Self::portal_status_handler))
            .route(
                "/api/providers/local-inference/discover",
                get(Self::discover_local_inference_handler),
            )
            .route(
                "/api/providers/test-key",
                post(Self::provider_test_key_handler),
            )
            .route(
                "/api/providers/models/live",
                get(Self::provider_live_models_handler),
            )
            .route("/api/skills/list", get(Self::skills_list_handler))
            .route("/api/skills/import", post(Self::skills_import_handler))
            .route("/api/skills/save", post(Self::skills_save_handler))
            .route("/api/skills/delete", post(Self::skills_delete_handler))
            .route("/api/skills/toggle", post(Self::skills_toggle_handler))
            .route(
                "/api/skills/toggle-group",
                post(Self::skills_toggle_group_handler),
            )
            .route("/api/skills/details", get(Self::skills_details_handler))
            .route(
                "/api/skills/learn-from-recording",
                post(Self::skills_learn_from_recording_handler),
            )
            .route("/api/plugins/list", get(Self::plugins_list_handler))
            .route("/api/plugins/install", post(Self::plugins_install_handler))
            .route(
                "/api/plugins/uninstall",
                post(Self::plugins_uninstall_handler),
            )
            .route("/api/plugins/config", post(Self::plugins_config_handler))
            .route("/api/plugins/toggle", post(Self::plugins_toggle_handler))
            .route(
                "/api/plugins/dev-load",
                post(Self::plugins_dev_load_handler),
            )
            .route("/api/plugins/bridge/load", post(Self::plugins_bridge_load_handler))
            .route("/api/plugins/bridge/unload", post(Self::plugins_bridge_unload_handler))
            .route("/api/plugins/bridge/probe", post(Self::plugins_bridge_probe_handler))
            .route("/api/terminal/exec", post(Self::terminal_exec_handler))
            .route("/api/files/list", get(Self::files_list_handler))
            .route("/api/files/read", get(Self::files_read_handler))
            .route("/api/files/write", post(Self::files_write_handler))
            // /api/git/* ist WP-4.3 (crate::git_review) übergeben — unten gemerged;
            // der frühere Platzhalter-/Stub für status/diff wurde ersetzt.
            .route(
                "/api/system/cwd",
                get(Self::cwd_get_handler).post(Self::cwd_set_handler),
            )
            .route(
                "/api/system/workspaces",
                get(Self::workspaces_get_handler).post(Self::workspaces_update_handler),
            )
            .route(
                "/api/system/pick-folder",
                post(Self::pick_folder_handler),
            )
            .route("/api/ws/events", get(Self::ws_events_handler))
            // Stage A: JSON-RPC 2.0 (Newline-delimited, wire-kompatibel zum Original)
            .route("/api/ws", get(Self::rpc_ws_handler))
            .route(
                "/api/config",
                get(Self::config_get_handler).post(Self::config_set_handler),
            )
            .route("/api/system/repair", post(Self::system_repair_handler))
            .route("/api/system/install-python", post(Self::system_install_python_handler))
            .route("/api/system/logs", get(Self::system_logs_handler))
            .route(
                "/api/security/prompt-guard/status",
                get(Self::prompt_guard_status_handler),
            )
            .route(
                "/api/security/sandbox-status",
                get(Self::sandbox_status_handler),
            )
            .route(
                "/api/security/effective",
                get(Self::security_effective_handler),
            )
            .route(
                "/api/sessions/{id}/live-lease",
                get(Self::session_live_lease_get_handler)
                    .post(Self::session_live_lease_post_handler),
            )
            .route(
                "/api/sessions/{id}/live-promote",
                post(Self::session_live_promote_handler),
            )
            .route(
                "/api/sessions/{id}/cwd",
                get(Self::session_cwd_get_handler).post(Self::session_cwd_set_handler),
            )
            .route(
                "/api/sessions/{id}/sandbox-files",
                get(Self::session_sandbox_files_list_handler),
            )
            .route(
                "/api/sessions/{id}/sandbox-files/promote",
                post(Self::session_sandbox_files_promote_handler),
            )
            .route(
                "/api/sessions/{id}/sandbox-files/to-artifact",
                post(Self::session_sandbox_files_to_artifact_handler),
            )
            .route(
                "/api/sessions/{id}/sandbox-files/delete",
                post(Self::session_sandbox_files_delete_handler),
            )
            .route(
                "/api/sessions/{id}/sandbox-files/download",
                get(Self::session_sandbox_files_download_handler),
            )
            .route(
                "/api/security/prompt-guard/scan",
                post(Self::prompt_guard_scan_handler),
            )
            .route(
                "/api/security/prompt-guard/download",
                post(Self::prompt_guard_download_handler),
            )
            .route(
                "/api/sessions",
                get(Self::sessions_list_handler).post(Self::sessions_create_handler),
            )
            .route("/api/sessions/pin", post(Self::sessions_pin_handler))
            // Phase 2.3: Checkpoints + Rewind
            .route(
                "/api/sessions/{id}/checkpoints",
                get(Self::session_checkpoints_handler),
            )
            .route(
                "/api/sessions/{id}/rewind",
                post(Self::session_rewind_handler),
            )
            .route(
                "/api/sessions/{id}/messages",
                get(Self::session_messages_handler),
            )
            .route(
                "/api/sessions/{id}/inbox",
                get(Self::session_inbox_list_handler).post(Self::session_inbox_post_handler),
            )
            .route(
                "/api/platforms/pairings",
                get(Self::platforms_pairings_list_handler),
            )
            .route(
                "/api/platforms/pairings/{code}/approve",
                post(Self::platforms_pairing_approve_handler),
            )
            .route(
                "/api/platforms/pairings/revoke",
                post(Self::platforms_pairing_revoke_handler),
            )
            .route("/api/analytics/usage", get(Self::analytics_usage_handler))
            .route(
                "/api/analytics/optimization",
                get(Self::analytics_optimization_handler),
            )
            .route("/api/chat", post(Self::chat_prompt_handler))
            // Phase 2.4: Stop-Generation & Mid-Turn-Steering
            .route("/api/chat/abort", post(Self::chat_abort_handler))
            .route("/api/chat/steer", post(Self::chat_steer_handler))
            .route("/api/gateway/ssh-tunnel", post(Self::ssh_tunnel_handler))
            .route(
                "/api/memory",
                get(Self::memory_get_handler).post(Self::memory_save_handler),
            )
            .route("/api/memory/get", get(Self::memory_get_handler))
            .route("/api/memory/hygiene", get(Self::memory_hygiene_get_handler))
            .route(
                "/api/memory/hygiene/apply",
                post(Self::memory_hygiene_apply_handler),
            )
            // Remote Support & Einmal-Token Routes
            .route(
                "/api/remote/token/create",
                post(Self::remote_token_create_handler),
            )
            .route("/api/remote/session", get(Self::remote_session_get_handler))
            .route("/api/remote/connect", post(Self::remote_connect_handler))
            .route("/api/remote/consent", post(Self::remote_consent_handler))
            .route("/api/remote/abort", post(Self::remote_abort_handler))
            .route("/api/remote/exec", post(Self::remote_exec_handler))
            .route(
                "/api/remote/client.ps1",
                get(Self::remote_client_script_handler),
            )
            .route(
                "/api/remote/installer.cmd",
                get(Self::remote_installer_download_handler),
            )
            .route(
                "/api/remote/client/poll",
                get(Self::remote_client_poll_handler),
            )
            .route(
                "/api/remote/client/result",
                post(Self::remote_client_result_handler),
            )
            .route("/api/system/network", get(Self::system_network_handler))
            // MCP Server Routes
            .route("/api/mcp/servers", get(Self::mcp_servers_handler))
            .route("/api/mcp/probe", post(Self::mcp_probe_handler))
            .route("/api/mcp/toggle", post(Self::mcp_toggle_handler))
            .route("/api/mcp/add", post(Self::mcp_add_handler))
            .route(
                "/api/mcp/tools-filter",
                post(Self::mcp_tools_filter_handler),
            )
            .route("/api/mcp/remove", post(Self::mcp_remove_handler))
            .route(
                "/api/mcp/config",
                get(Self::mcp_config_get_handler).post(Self::mcp_config_save_handler),
            )
            // WP-4.2: MCP-Katalog (66 Einträge, aus Upstream-Manifesten generiert) + Install.
            .route("/api/mcp/catalog", get(Self::mcp_catalog_handler))
            .route(
                "/api/mcp/catalog/install",
                post(Self::mcp_catalog_install_handler),
            )
            // WP-4.2: MCP-OAuth (auth-code+PKCE, device) — Flow-Lifecycle + Browser-Callback.
            .route("/api/mcp/servers/{name}/auth", post(Self::mcp_auth_handler))
            .route(
                "/api/mcp/oauth/flows/{flow_id}",
                get(Self::mcp_oauth_flow_status_handler).delete(Self::mcp_oauth_cancel_handler),
            )
            .route(
                "/api/mcp/oauth/callback/{server_name}",
                get(Self::mcp_oauth_callback_handler),
            )
            // Toolsets & Guardrails Routes
            .route("/api/toolsets", get(Self::toolsets_get_handler))
            .route("/api/toolsets/toggle", post(Self::toolsets_toggle_handler))
            .route("/api/toolsets/preset", post(Self::toolsets_preset_handler))
            // Connectors & Accounts Routes
            .route("/api/connectors", get(Self::connectors_get_handler))
            .route("/api/connectors/save", post(Self::connectors_save_handler))
            // v0.5.21: Bidirektionale Langflow Workflow-Bridge
            .route(
                "/api/integrations/langflow/config",
                get(Self::langflow_config_get_handler).post(Self::langflow_config_save_handler),
            )
            .route(
                "/api/integrations/langflow/flows",
                get(Self::langflow_flows_list_handler),
            )
            .route(
                "/api/integrations/langflow/test",
                post(Self::langflow_test_handler),
            )
            .route(
                "/api/integrations/langflow/component",
                get(Self::langflow_component_download_handler),
            )
            .route(
                "/api/integrations/langflow/trigger",
                post(Self::langflow_trigger_handler),
            )
            .route("/api/lm-monitor", get(Self::lm_monitor_handler))
            .route("/api/lm-monitor/history", get(Self::lm_monitor_history_handler))
            .route("/api/lm-monitor/backends", get(Self::lm_monitor_backends_handler))
            .route("/api/lm-monitor/bench", post(Self::lm_monitor_bench_handler))
            .route("/api/lm-monitor/bench/stream", post(Self::lm_monitor_bench_stream_handler))
            .route("/api/lm-monitor/clear", post(Self::lm_monitor_clear_handler))
            .route("/api/system/metrics", get(Self::system_metrics_handler))
            .route(
                "/api/debug/prompt-budget",
                get(Self::debug_prompt_budget_handler),
            )
            // Messaging Platforms Routes
            .route("/api/messaging/status", get(Self::messaging_status_handler))
            .route("/api/messaging/save", post(Self::messaging_save_handler))
            .route(
                "/api/messaging/toggle",
                post(Self::messaging_toggle_handler),
            )
            // WP-8.2b: Telegram-Bot-Identität (getMe) für das QR-Onboarding im SPA.
            .route("/api/messaging/telegram/me", get(Self::telegram_me_handler))
            // Artifacts & Desktop Preview Bridge Routes
            .route("/api/artifacts/list", get(Self::artifacts_list_handler))
            .route(
                "/api/artifacts/sandbox-files",
                get(Self::artifacts_sandbox_files_list_handler),
            )
            .route("/api/artifacts/read", get(Self::artifacts_read_handler))
            .route("/api/artifacts/open", post(Self::artifacts_open_handler))
            .route("/api/artifacts/save", post(Self::artifacts_save_handler))
            .route(
                "/api/artifacts/open-html",
                post(Self::artifacts_open_html_handler),
            )
            .route(
                "/api/artifacts/preview-stage",
                post(Self::artifacts_preview_stage_handler),
            )
            .route(
                "/api/artifacts/preview-render/{token}",
                get(Self::artifacts_preview_render_handler),
            )
            .route(
                "/api/artifacts/preview-libs/{nonce}/{file}",
                get(Self::artifacts_preview_libs_handler),
            )
            .route(
                "/api/artifacts/delete",
                post(Self::artifacts_delete_handler),
            )
            .route(
                "/api/artifacts/clear",
                post(Self::artifacts_clear_handler),
            )
            .route(
                "/api/sessions/clear-all",
                post(Self::sessions_clear_all_handler),
            )
            .route(
                "/api/preview/snapshot",
                get(Self::preview_snapshot_get_handler)
                    .post(Self::preview_snapshot_post_handler),
            )
            // Cron Automation Routes
            .route("/api/cron/jobs", get(Self::cron_jobs_handler))
            .route("/api/cron/create", post(Self::cron_create_handler))
            .route("/api/cron/update", post(Self::cron_update_handler))
            .route("/api/cron/toggle", post(Self::cron_toggle_handler))
            .route("/api/cron/run-now", post(Self::cron_run_now_handler))
            .route("/api/cron/delete", post(Self::cron_delete_handler))
            .route("/api/cron/history", get(Self::cron_history_handler))
            // Phase 1: Clarify Routes (Tool `clarify` — UI-Dialog + Antwort-Abgabe)
            .route("/api/clarify/pending", get(Self::clarify_pending_handler))
            .route(
                "/api/clarify/{id}/answer",
                post(Self::clarify_answer_handler),
            )
            // Phase 2.6: Approval Routes (Approval-Tiefe — UI-Dialog + Entscheidung)
            .route(
                "/api/approvals/pending",
                get(Self::approvals_pending_handler),
            )
            .route(
                "/api/approvals/{id}/answer",
                post(Self::approval_answer_handler),
            )
            .route(
                "/api/approvals/patterns",
                get(phase45_api::approvals_patterns_list_handler),
            )
            .route(
                "/api/approvals/patterns/clear",
                post(phase45_api::approvals_patterns_clear_handler),
            )
            .route(
                "/api/approvals/patterns/{id}",
                delete(phase45_api::approvals_patterns_delete_handler),
            )
            .route(
                "/api/security/audit",
                get(phase45_api::security_audit_handler),
            )
            .route(
                "/api/security/secrets/status",
                get(phase45_api::security_secrets_status_handler),
            )
            .route(
                "/api/security/secrets/migrate",
                post(phase45_api::security_secrets_migrate_handler),
            )
            .route(
                "/api/providers/health",
                get(phase45_api::providers_health_handler),
            )
            .route(
                "/api/providers/health/reset",
                post(phase45_api::providers_health_reset_handler),
            )
            // Phase 2.7: Delegation Routes (Subagents — Statusliste, Live-Tail, Steer & Interrupt)
            .route("/api/delegations", get(Self::delegations_handler))
            .route(
                "/api/delegations/{id}/tail",
                get(Self::delegation_tail_handler),
            )
            .route(
                "/api/delegations/{id}/steer",
                post(Self::delegation_steer_handler),
            )
            .route(
                "/api/delegations/{id}/interrupt",
                post(Self::delegation_interrupt_handler),
            )
            // Phase 3: Chat-Plattformen (Telegram/Discord/Slack)
            .route("/api/platforms/status", get(Self::platforms_status_handler))
            .route(
                "/api/platforms/reload",
                post(Self::platforms_reload_handler),
            )
            .merge(
                Router::new()
                    .route(
                        "/api/platforms/slack/events",
                        post(Self::slack_events_handler),
                    )
                    .route(
                        "/api/platforms/whatsapp_cloud/webhook",
                        get(Self::whatsapp_cloud_webhook_verify_handler)
                            .post(Self::whatsapp_cloud_webhook_post_handler),
                    )
                    .route(
                        "/api/platforms/line/webhook",
                        post(Self::line_webhook_handler),
                    )
                    .route(
                        "/api/platforms/teams/messages",
                        post(Self::teams_messages_handler),
                    )
                    .route(
                        "/api/platforms/google_chat/events",
                        post(Self::google_chat_events_handler),
                    )
                    .route(
                        "/api/platforms/bluebubbles/webhook",
                        post(Self::bluebubbles_webhook_handler),
                    )
                    .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)),
            )
            .route(
                "/api/platforms/deliveries",
                get(Self::platform_deliveries_handler),
            )
            // Phase 4/5: Profiles (pro-Profile-Isolation), OpenAI-kompatible API (/v1), Session-Extras, Maintenance
            .route(
                "/api/profiles",
                get(phase45_api::profiles_list_handler)
                    .post(phase45_api::profiles_create_handler),
            )
            .route(
                "/api/profiles/rename",
                post(phase45_api::profiles_rename_handler),
            )
            .route(
                "/api/profiles/delete",
                post(phase45_api::profiles_delete_handler),
            )
            .route(
                "/api/profiles/switch",
                post(phase45_api::profiles_switch_handler),
            )
            .route(
                "/v1/chat/completions",
                post(phase45_api::openai_chat_completions_handler),
            )
            .route("/v1/models", get(phase45_api::openai_models_handler))
            .route(
                "/api/sessions/search",
                get(phase45_api::sessions_search_handler),
            )
            .route(
                "/api/sessions/import",
                post(phase45_api::sessions_import_handler),
            )
            .route(
                "/api/sessions/{id}/branch",
                post(phase45_api::sessions_branch_handler),
            )
            .route(
                "/api/sessions/{id}/export",
                get(phase45_api::sessions_export_handler),
            )
            .route(
                "/api/sessions/{id}/export/save",
                post(phase45_api::sessions_export_save_handler),
            )
            .route(
                "/api/sessions/export/open-dir",
                post(phase45_api::sessions_export_open_dir_handler),
            )
            .route(
                "/api/sessions/{id}/messages/{mid}",
                delete(phase45_api::session_delete_message_handler),
            )
            .route(
                "/api/maintenance/reindex",
                post(phase45_api::maintenance_reindex_handler),
            )
            .route(
                "/api/maintenance/status",
                get(phase45_api::maintenance_status_handler),
            )
            .route(
                "/api/maintenance/diagnostics",
                get(phase45_api::maintenance_diagnostics_handler),
            )
            .route(
                "/api/maintenance/optimize",
                post(phase45_api::maintenance_optimize_handler),
            )
            .route(
                "/api/maintenance/backup",
                post(phase45_api::maintenance_backup_handler),
            )
            // WP-2.3 P3: api_server parity (upstream gateway/platforms/api_server.py)
            .route("/health", get(crate::api_parity::health_handler))
            .route(
                "/health/detailed",
                get(crate::api_parity::health_detailed_handler),
            )
            .route("/v1/health", get(crate::api_parity::health_handler))
            .route(
                "/api/model/options",
                get(crate::api_parity::model_options_handler),
            )
            .route(
                "/v1/capabilities",
                get(crate::api_parity::capabilities_handler),
            )
            .route("/v1/skills", get(crate::api_parity::skills_v1_handler))
            .route("/v1/toolsets", get(crate::api_parity::toolsets_v1_handler))
            .route(
                "/api/sessions/{id}",
                get(crate::api_parity::session_get_handler)
                    .patch(crate::api_parity::session_patch_handler)
                    .delete(crate::api_parity::session_delete_handler),
            )
            .route(
                "/api/sessions/{id}/fork",
                post(crate::api_parity::session_fork_handler),
            )
            .route(
                "/api/sessions/{id}/attachments",
                get(crate::api_parity::session_attachments_handler),
            )
            .route(
                "/api/sessions/{id}/chat",
                post(crate::api_parity::session_chat_handler),
            )
            .route(
                "/api/sessions/{id}/chat/stream",
                post(crate::api_parity::session_chat_stream_handler),
            )
            // WP-8.2a: REST-Alias für session.compress (Slash-Befehl /compact)
            .route(
                "/api/sessions/{id}/compress",
                post(crate::api_parity::session_compress_handler),
            )
            .route(
                "/api/sessions/{id}/model",
                post(crate::api_parity::session_model_lock_handler),
            )
            .route(
                "/v1/responses",
                post(crate::api_parity::responses_create_handler),
            )
            .route(
                "/v1/responses/{id}",
                get(crate::api_parity::responses_get_handler)
                    .delete(crate::api_parity::responses_delete_handler),
            )
            // WP-2.3 P3: generischer Webhook-Ingress für alle Plattformen (Bridge + native)
            .route(
                "/api/platforms/{platform}/events",
                post(crate::api_parity::platform_events_handler),
            )
            .route(
                "/api/jobs",
                get(crate::api_parity::jobs_list_handler)
                    .post(crate::api_parity::jobs_create_handler),
            )
            .route(
                "/api/jobs/{id}",
                get(crate::api_parity::jobs_get_handler)
                    .patch(crate::api_parity::jobs_patch_handler)
                    .delete(crate::api_parity::jobs_delete_handler),
            )
            .route(
                "/api/jobs/{id}/pause",
                post(crate::api_parity::jobs_pause_handler),
            )
            .route(
                "/api/jobs/{id}/resume",
                post(crate::api_parity::jobs_resume_handler),
            )
            .route(
                "/api/jobs/{id}/run",
                post(crate::api_parity::jobs_run_handler),
            )
            .route("/api/cron/fire", post(crate::api_parity::cron_fire_handler))
            // WP-3.1: Audio/TTS/STT (upstream hermes_cli/web_routers/audio.py) — 8 HTTP + 2 WS routes.
            .route(
                "/api/audio/transcribe",
                post(crate::audio_api::transcribe_handler),
            )
            .route(
                "/api/audio/voice-config",
                get(crate::audio_api::voice_config_handler),
            )
            .route(
                "/api/audio/voice-live/status",
                get(crate::audio_api::voice_live_status_handler),
            )
            .route(
                "/api/audio/voice-live/session",
                post(crate::audio_api::voice_live_session_handler),
            )
            .route(
                "/api/audio/elevenlabs/voices",
                get(crate::audio_api::elevenlabs_voices_handler),
            )
            .route("/api/audio/speak", post(crate::audio_api::speak_handler))
            .route(
                "/api/audio/tts-lease",
                post(crate::audio_api::tts_lease_handler),
            )
            .route(
                "/api/audio/stt-lease",
                post(crate::audio_api::stt_lease_handler),
            )
            .route(
                "/api/audio/transcribe-stream",
                get(crate::audio_api::transcribe_stream_ws),
            )
            .route(
                "/api/audio/speak-stream",
                get(crate::audio_api::speak_stream_ws),
            )
            // WP-3.2: Local Models (upstream hermes_cli/web_routers/local_models.py) — 18 routes.
            .route(
                "/api/local-models/status",
                get(crate::local_models::api::status_handler),
            )
            .route(
                "/api/local-models/hardware",
                get(crate::local_models::api::hardware_handler),
            )
            .route(
                "/api/local-models/catalog",
                get(crate::local_models::api::catalog_handler),
            )
            .route(
                "/api/local-models/runtime/install",
                post(crate::local_models::api::runtime_install_handler),
            )
            .route(
                "/api/local-models/download",
                post(crate::local_models::api::download_handler),
            )
            .route(
                "/api/local-models/download/pause",
                post(crate::local_models::api::download_pause_handler),
            )
            .route(
                "/api/local-models/download/resume",
                post(crate::local_models::api::download_resume_handler),
            )
            .route(
                "/api/local-models/models/{model_id}",
                delete(crate::local_models::api::delete_model_handler),
            )
            .route(
                "/api/local-models/quickstart",
                post(crate::local_models::api::quickstart_handler),
            )
            .route(
                "/api/local-models/server",
                post(crate::local_models::api::server_handler),
            )
            .route(
                "/api/local-models/eject",
                post(crate::local_models::api::eject_handler),
            )
            .route(
                "/api/local-models/activate",
                post(crate::local_models::api::activate_handler),
            )
            .route(
                "/api/local-models/jobs",
                get(crate::local_models::api::jobs_list_handler),
            )
            .route(
                "/api/local-models/jobs/{job_id}",
                get(crate::local_models::api::job_get_handler),
            )
            .route(
                "/api/local-models/search",
                get(crate::local_models::api::search_handler),
            )
            .route(
                "/api/local-models/search/files",
                get(crate::local_models::api::search_files_handler),
            )
            .route(
                "/api/local-models/download-browsed",
                post(crate::local_models::api::download_browsed_handler),
            )
            .route(
                "/api/local-models/sideload",
                post(crate::local_models::api::sideload_handler),
            )
            // WP-3.3: Provider-OAuth + Custom Endpoints (upstream web_routers/oauth.py + config_env.py).
            .route(
                "/api/providers/oauth",
                get(crate::oauth_api::list_oauth_providers),
            )
            .route(
                "/api/providers/oauth/nous/handoff",
                get(crate::oauth_api::nous_handoff_status),
            )
            .route(
                "/api/providers/oauth/sessions/{session_id}",
                delete(crate::oauth_api::cancel_oauth_session),
            )
            .route(
                "/api/providers/oauth/{provider_id}",
                delete(crate::oauth_api::disconnect_oauth_provider),
            )
            .route(
                "/api/providers/oauth/{provider_id}/start",
                post(crate::oauth_api::start_oauth_login),
            )
            .route(
                "/api/providers/oauth/{provider_id}/submit",
                post(crate::oauth_api::submit_oauth_code),
            )
            .route(
                "/api/providers/oauth/{provider_id}/poll/{session_id}",
                get(crate::oauth_api::poll_oauth_session),
            )
            .route(
                "/api/providers/custom-endpoints",
                get(crate::custom_endpoints::list_handler)
                    .post(crate::custom_endpoints::upsert_handler),
            )
            .route(
                "/api/providers/custom-endpoints/validate",
                post(crate::custom_endpoints::validate_handler),
            )
            .route(
                "/api/providers/custom-endpoints/{endpoint_id}/activate",
                post(crate::custom_endpoints::activate_handler),
            )
            .route(
                "/api/providers/custom-endpoints/{endpoint_id}",
                delete(crate::custom_endpoints::delete_handler),
            )
            // WP-4.1: Skills Hub + Curator — 13 routes (hub_router + router + curator).
            .route(
                "/api/skills/hub/install",
                post(crate::skills_hub::hub_install),
            )
            .route(
                "/api/skills/hub/uninstall",
                post(crate::skills_hub::hub_uninstall),
            )
            .route(
                "/api/skills/hub/update",
                post(crate::skills_hub::hub_update),
            )
            .route(
                "/api/skills/hub/official",
                get(crate::skills_hub::hub_official),
            )
            .route(
                "/api/skills/hub/sources",
                get(crate::skills_hub::hub_sources),
            )
            .route(
                "/api/skills/hub/search",
                get(crate::skills_hub::hub_search),
            )
            .route(
                "/api/skills/hub/preview",
                get(crate::skills_hub::hub_preview),
            )
            .route(
                "/api/skills/hub/scan",
                get(crate::skills_hub::hub_scan),
            )
            // Local skills routes.
            .route("/api/skills", get(crate::skills_hub::local_list).post(crate::skills_hub::local_create))
            .route(
                "/api/skills/toggle",
                put(crate::skills_hub::local_toggle),
            )
            .route(
                "/api/skills/content",
                get(crate::skills_hub::local_content)
                    .put(crate::skills_hub::local_update_content),
            )
            // Curator routes.
            .route(
                "/api/skills/curator/status",
                get(crate::skills_hub::curator_status),
            )
            .route(
                "/api/skills/curator/review",
                post(crate::skills_hub::curator_review),
            )
            .route(
                "/api/skills/curator/archive",
                post(crate::skills_hub::curator_archive),
            )
            .route(
                "/api/skills/curator/restore",
                post(crate::skills_hub::curator_restore),
            )
            // WP-4.3: Git-Review-Suite (status/branches/worktrees/review/ship) — 21 Routen.
            .merge(crate::git_review::routes())
            // WP-4.4: Webhooks (Ingress + Outbound-Queue) und DM-Pairing.
            .merge(crate::webhooks::routes())
            .merge(crate::pairing::routes())
            // Native MCP Server Mode (Streamable HTTP JSON-RPC 2.0)
            .route(
                "/api/mcp/serve",
                post(crate::mcp_server::mcp_serve_http_handler),
            )
            // WP-4.5: hermes update (GitHub Releases signiert/staged + Git-Kanal mit Pre-Update-Backup).
            .route("/api/update/run", post(crate::updater::update_run_handler))
            .route(
                "/api/update/launch",
                post(crate::updater::update_launch_handler),
            )
            // WP-4.6: UI-Einstellungen + Env-Var-Verwaltung.
            .merge(crate::ui_preferences::routes())
            .merge(crate::env_api::routes())
            // WP-9.1: Build-Info (Version + Git-SHA-Stempel) für die About-Seite.
            .merge(crate::version_api::routes())
            // WP-8.2b: PTY-Terminals (ConPTY via WebSocket) + Browser Real-Profile-Panel.
            .merge(crate::pty_api::routes())
            .merge(crate::browser_profile_api::routes())
            .merge(crate::goals_api::routes())
            // A-15e / A-15f / A-15g / A-15h / A-16: i18n REST, Commands Registry, Dashboard, Native Plugins & Test Controller.
            .merge(crate::i18n::routes())
            .merge(crate::dashboard_api::routes())
            .route(
                "/dashboard.js",
                get(crate::dashboard_api::dashboard_js_handler),
            )
            // Loopback Desktop Shell Bridge (protected by token_gate; replaces window.__TAURI__ exposure).
            .route(
                "/api/desktop/window/open",
                post(crate::desktop_bridge::desktop_window_open_handler),
            )
            .route(
                "/api/desktop/window/close",
                post(crate::desktop_bridge::desktop_window_close_handler),
            )
            .route(
                "/api/desktop/quick-relay",
                post(crate::desktop_bridge::desktop_quick_relay_handler),
            )
            .route(
                "/api/desktop/info",
                get(crate::desktop_bridge::desktop_info_handler),
            )
            // K-01: Permissives CORS entfernt (SPA ist same-origin, Script-Clients brauchen kein CORS).
            // Eingebettete Web-UI + SPA-Fallback direkt im Gateway (für `serve`, `gateway` & `desktop`).
            .fallback(web_ui::static_or_index_handler)
            // Base64-Bildanhänge in Chat-Requests (über Axums Standard-2-MiB-Limit hinaus) erlauben.
            .layer(axum::extract::DefaultBodyLimit::max(32 * 1024 * 1024))
            // Inneres Layer (wird NACH profile_scope_middleware ausgeführt): validiert Auth gegen das
            // bereits gescopte Ziel-Profil (`TASK_PROFILE_DB`) UND/ODER globales `HERMES_GATEWAY_TOKEN`.
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                AppState::token_gate,
            ))
            // Äußeres Layer (in Axum zuletzt registriert → wird ZUERST ausgeführt): bindet
            // `TASK_PROFILE_DB` aus `X-Hermes-Profile` / `?profile=`, bevor `token_gate` läuft.
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                AppState::profile_scope_middleware,
            ))
            .with_state(state)
    }

}

#[cfg(test)]
mod daemon_shutdown_tests {
    use super::*;

    #[tokio::test]
    async fn cron_loop_exits_cleanly_when_shutdown_watch_fires() {
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, db, remote, 0);

        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = GatewayServer::spawn_cancellable_cron_loop(state, rx);

        let _ = tx.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("cron scheduler task must exit cleanly on shutdown signal")
            .expect("cron scheduler task must not panic");
    }
}
