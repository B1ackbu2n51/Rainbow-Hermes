use super::SwappedDb;
use crate::*;
use axum::{
    extract::{ConnectInfo, State},
    response::IntoResponse,
};
use serde_json::json;

#[cfg(test)]
mod swapped_db_tests {
    use super::*;

    /// WP-4.5 Akzeptanz: Multiplex-Profilisolation — Hot-Swap trennt Profil-Daten vollständig.
    #[test]
    fn hot_swap_isolates_profile_data() {
        let db_a = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let db_b = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db_a.set_config("probe", "A").ok();

        let sw = SwappedDb::new(db_a.clone());
        assert_eq!(sw.get_config("probe").ok().flatten(), Some("A".to_string()));

        // Hot-Swap auf B: A-Daten müssen unsichtbar werden.
        sw.swap(db_b.clone());
        assert_eq!(sw.get_config("probe").ok().flatten(), None);

        // Schreibzugriff über den Deref-Pfad landet in B, nicht in A.
        sw.set_config("probe", "B").ok();
        assert_eq!(db_a.get_config("probe").ok().flatten(), Some("A".to_string()));
        assert_eq!(sw.get_config("probe").ok().flatten(), Some("B".to_string()));

        // Zurück auf A (gleicher Arc → Pointer-Dedup, keine doppelte Verbindung).
        sw.swap(db_a.clone());
        assert_eq!(sw.opened_count(), 2);
        assert_eq!(sw.get_config("probe").ok().flatten(), Some("A".to_string()));

        // Clone teilt den Swap-Zustand (AppState::clone-Semantik).
        let sw2 = sw.clone();
        sw.swap(db_b.clone());
        assert_eq!(sw2.get_config("probe").ok().flatten(), Some("B".to_string()));

        // Append-Only-Pool: 40 weitere Swaps erzwingen Vec-Reallokationen; gehaltene &StateDb-Referenz bleibt gültig.
        let held_ref: &hermes_state::StateDb = &*sw;
        for i in 0..40 {
            let db_n = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
            db_n.set_config("idx", &i.to_string()).ok();
            sw.swap(db_n);
        }
        assert_eq!(held_ref.get_config("probe").ok().flatten(), Some("B".to_string()));
        assert_eq!(sw.opened_count(), 42);
    }
}

#[derive(Clone)]
pub struct AppState {
    pub agent: Arc<AgentLoop>,
    /// WP-4.5: Swappable — Hot-Switch des aktiven Profils ohne Neustart (multiplex_profiles).
    pub db: SwappedDb,
    pub remote_manager: Arc<RemoteSessionManager>,
    pub cron_scheduler: Arc<CronScheduler>,
    pub messaging_manager: Arc<MessagingManager>,
    pub event_bus: tokio::sync::broadcast::Sender<String>,
    /// M-10: Tatsächlicher Gateway-Port (für LAN-URLs & Remote-Tokens).
    pub port: u16,
    /// K-01: Optionales API-Token aus der Env-Variablen HERMES_GATEWAY_TOKEN.
    pub api_token: Option<String>,
    /// Phase 3: Chat-Plattform-Runtimes (Telegram/Discord/Slack) — Runner + Handles + Slack-Ingress.
    pub platform_state: Arc<std::sync::Mutex<PlatformState>>,
    /// Stage A: JSON-RPC-Hub (Verbindungen, Attachments, Event-Rings).
    pub rpc_hub: Arc<RpcHub>,
    /// Stage A: per-Session-Turn-Gate + Queue-on-Busy-FIFO (REST & RPC gemeinsam).
    pub turn_gate: Arc<TurnGate>,
    /// Nutzungs-Center: LM Studio Monitor-Snapshot.
    pub lm_monitor: Arc<lm_monitor::LmMonitorState>,
    /// WP-3.2: Local Models (Katalog, Jobs, Quickstart-Lock).
    pub local_models: Arc<crate::local_models::LocalModelsState>,
    /// WP-3.3: Provider-OAuth — in-memory Login-Sessions + Nous-Handoff-Records.
    pub oauth: Arc<crate::oauth_api::OauthState>,
    /// WP-4.1: Skills Hub + Curator (pluggable source adapters, local store, curator workflow).
    pub skills_hub: Arc<tokio::sync::Mutex<skills_hub::SkillsHubState>>,
    /// WP-4.2: MCP-OAuth-Flows (in-memory Registry; Worker lockt nur kurz — nie über den 300s-Callback-Wait).
    pub mcp_oauth: Arc<tokio::sync::Mutex<mcp_oauth::McpOAuthRegistry>>,
    /// WP-4.2: Keepalive-Probe-Ergebnisse (vom Hintergrund-Sweep alle 60 s aktualisiert).
    pub mcp_keepalive: Arc<std::sync::Mutex<mcp::McpKeepaliveState>>,
    /// WP-4.4: Webhook-Ingress (Signaturprüfung, Idempotency, Rate-Limit) + Outbound-Delivery-Queue.
    pub webhooks: Arc<crate::webhooks::WebhookState>,
    /// WP-8.2b: PTY-Sessions (ConPTY-Terminals über WebSocket; überleben WS-Trennungen).
    pub pty_registry: Arc<crate::pty_api::PtyRegistry>,
    /// Desktop-UI-Bridge & Preview-Snapshot-Store.
    pub desktop_state: Arc<crate::desktop_bridge::GatewayDesktopState>,
    /// Stufe 3: Profil-Runtime-Pool für Request-/WS-/Cron-Multiplexing.
    pub profile_pool: Arc<crate::profile_pool::ProfileRuntimePool>,
    /// Python-Plugin-Bridge-Manager (lädt/verwaltet Python-Plugins isoliert pro Prozess).
    pub plugin_runtime: Arc<hermes_plugins::runtime::PluginManager>,
}

/// Phase 3: Laufender Zustand der Chat-Plattform-Runtimes (Telegram/Discord/Slack).
#[derive(Default)]
pub struct PlatformState {
    /// WP-2.3 P3: pub für die api_parity-Health-/Webhook-Handler (Plattform-Liste).
    pub runner: Option<Arc<hermes_platforms::BotRunner>>,
    pub(super) handles: Vec<tokio::task::JoinHandle<()>>,
    /// Slack-Ingress ist HTTP-basiert → separater Zugriff für die Events-Route.
    pub(super) slack_adapter: Option<Arc<hermes_platforms::slack::SlackAdapter>>,
    /// WP-2.3 P2: Plattformen, deren Bridge-Adapter gerade asynchron geladen wird
    /// (der Consumer muss starten, auch wenn noch kein nativer Adapter registriert ist).
    pub(super) pending_bridge: Vec<String>,
}

impl PlatformState {
    /// Baut einen Bot-Runner aus der aktuellen Config (nur aktivierte Plattformen)
    /// und registriert die Agent-Sender (`send_message` / `react_to_message`).
    pub(super) fn build(db: &Arc<StateDb>, agent: &Arc<AgentLoop>) -> Self {
        use hermes_agent::platform_registry as pr;
        use hermes_platforms::PlatformAdapter;
        let configs = db.get_all_configs().unwrap_or_default();
        let runner = Arc::new(hermes_platforms::BotRunner::new(
            Arc::clone(db),
            Arc::clone(agent),
        ));
        let mut slack_adapter: Option<Arc<hermes_platforms::slack::SlackAdapter>> = None;

        // WP-2.3 P2: Bridge-Handles (asynchron geladene Python-Adapter) + Pending-Liste.
        let mut bridge_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let mut pending_bridge: Vec<String> = Vec::new();
        // Spawnt einen Bridge-Adapter und sammelt Handle + Pending-Namen (None → nur Warnlog).
        let mut spawn_bridge = |name: &str| {
            if let Some(handle) = Self::spawn_bridge_platform(&runner, name, &configs) {
                bridge_handles.push(handle);
                pending_bridge.push(name.to_string());
            }
        };

        // Registry-Reset (Reload: nur aktuell aktivierte Plattformen bleiben)
        pr::clear_platform_senders();

        if hermes_platforms::config_bool(&configs, "telegram.enabled")
            && let Some(token) = configs
                .get("telegram.bot_token")
                .filter(|t| !t.trim().is_empty())
        {
            // WP-2.3 P2: `{platform}.backend` wählt native vs. Bridge (Default: native).
            if hermes_plugins::platform_selection::select_backend(&configs, "telegram")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("telegram");
            } else {
                let adapter: Arc<hermes_platforms::telegram::TelegramAdapter> = Arc::new(
                    hermes_platforms::telegram::TelegramAdapter::new(
                        token,
                        configs.get("telegram.api_base").map(|s| s.as_str()),
                    )
                    .with_db(Arc::clone(db)),
                );
                {
                    let a = Arc::clone(&adapter);
                    pr::register_platform_sender(pr::PlatformSender {
                        name: "telegram",
                        send_fn: Arc::new(move |chat_id, content| {
                            let chat = chat_id.to_string();
                            let text = content.to_string();
                            let a = Arc::clone(&a);
                            Box::pin(async move { a.send(&chat, &text).await })
                        }),
                        react_fn: None, // Telegram: Reactions nicht in diesem Port
                    });
                }
                // Telegram Inline-Approval-Buttons: wenn ein Tool-Call in `telegram:<chat_id>`
                // auf Bestätigung wartet, Inline-Keyboard mit Einmal / Session / Ablehnen senden.
                {
                    let tg = Arc::clone(&adapter);
                    hermes_agent::approval::register_approval_notifier(Arc::new(
                        move |id, session_id, tool_name, input_summary, risk| {
                            let Some(chat_id) = session_id.strip_prefix("telegram:").map(str::to_string) else {
                                return;
                            };
                            let tg_c = Arc::clone(&tg);
                            let preview: String = input_summary.chars().take(240).collect();
                            let prompt = format!(
                                "🛡️ Freigabe erforderlich ({})\nTool: {}\n{}\nBitte bestätigen:",
                                risk.as_str(),
                                tool_name,
                                preview
                            );
                            let cb_once = format!("approve:{id}:once");
                            let cb_sess = format!("approve:{id}:session");
                            let cb_deny = format!("approve:{id}:deny");
                            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                                handle.spawn(async move {
                                    let _ = tg_c
                                        .send_inline_buttons(
                                            &chat_id,
                                            &prompt,
                                            &[
                                                ("✅ Einmal", cb_once.as_str()),
                                                ("🔁 Session", cb_sess.as_str()),
                                                ("⛔ Ablehnen", cb_deny.as_str()),
                                            ],
                                        )
                                        .await;
                                });
                            }
                        },
                    ));
                }
                runner.add_adapter(
                    Arc::clone(&adapter) as Arc<dyn hermes_platforms::PlatformAdapter>
                );
            }
        }
        if hermes_platforms::config_bool(&configs, "discord.enabled")
            && let Some(token) = configs
                .get("discord.bot_token")
                .filter(|t| !t.trim().is_empty())
        {
            // WP-2.3 P2: `{platform}.backend` wählt native vs. Bridge (Default: native).
            if hermes_plugins::platform_selection::select_backend(&configs, "discord")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("discord");
            } else {
                let adapter: Arc<hermes_platforms::discord::DiscordAdapter> =
                    Arc::new(hermes_platforms::discord::DiscordAdapter::new(
                        token,
                        configs.get("discord.api_base").map(|s| s.as_str()),
                        configs.get("discord.gateway_url").map(|s| s.as_str()),
                    ));
                {
                    let send_adapter = Arc::clone(&adapter);
                    let react_adapter = Arc::clone(&adapter);
                    pr::register_platform_sender(pr::PlatformSender {
                        name: "discord",
                        send_fn: Arc::new(move |chat_id, content| {
                            let chat = chat_id.to_string();
                            let text = content.to_string();
                            let a = Arc::clone(&send_adapter);
                            Box::pin(async move { a.send(&chat, &text).await })
                        }),
                        react_fn: Some(Arc::new(move |chat_id, message_id, emoji| {
                            let chat = chat_id.to_string();
                            let mid = message_id.to_string();
                            let e = emoji.to_string();
                            let a = Arc::clone(&react_adapter);
                            Box::pin(async move { a.react(&chat, &mid, &e).await })
                        })),
                    });
                }
                runner.add_adapter(
                    Arc::clone(&adapter) as Arc<dyn hermes_platforms::PlatformAdapter>
                );
            }
        }
        if hermes_platforms::config_bool(&configs, "slack.enabled") {
            // WP-2.3 P2: `{platform}.backend` wählt native vs. Bridge (Default: native).
            if hermes_plugins::platform_selection::select_backend(&configs, "slack")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("slack");
            } else {
                let bot_token = configs
                    .get("slack.bot_token")
                    .filter(|t| !t.trim().is_empty());
                let signing_secret = configs
                    .get("slack.signing_secret")
                    .filter(|s| !s.trim().is_empty());
                if let (Some(bt), Some(ss)) = (bot_token, signing_secret) {
                    let adapter: Arc<hermes_platforms::slack::SlackAdapter> =
                        Arc::new(hermes_platforms::slack::SlackAdapter::new(
                            bt,
                            ss,
                            configs.get("slack.api_base").map(|s| s.as_str()),
                        ));
                    {
                        let send_adapter = Arc::clone(&adapter);
                        let react_adapter = Arc::clone(&adapter);
                        pr::register_platform_sender(pr::PlatformSender {
                            name: "slack",
                            send_fn: Arc::new(move |chat_id, content| {
                                let chat = chat_id.to_string();
                                let text = content.to_string();
                                let a = Arc::clone(&send_adapter);
                                Box::pin(async move { a.send(&chat, &text).await })
                            }),
                            react_fn: Some(Arc::new(move |chat_id, message_id, emoji| {
                                let chat = chat_id.to_string();
                                let mid = message_id.to_string();
                                let e = emoji.to_string();
                                let a = Arc::clone(&react_adapter);
                                Box::pin(async move { a.react(&chat, &mid, &e).await })
                            })),
                        });
                    }
                    slack_adapter = Some(Arc::clone(&adapter));
                    runner.add_adapter(
                        Arc::clone(&adapter) as Arc<dyn hermes_platforms::PlatformAdapter>
                    );
                }
            }
        }

        // WP-2.3 P2: Die übrigen 25 Upstream-Plattformen routen auf die Bridge, sobald sie
        // aktiviert sind (`{platform}.enabled`) — es gibt für sie keinen nativen Adapter.
        for name in hermes_plugins::platform_selection::UPSTREAM_PLATFORMS_WITH_ADAPTER {
            if hermes_plugins::platform_selection::NATIVE_PLATFORMS.contains(name) {
                continue;
            }
            if !hermes_platforms::config_bool(&configs, &format!("{name}.enabled")) {
                continue;
            }
            if hermes_plugins::platform_selection::select_backend(&configs, name)
                != hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                tracing::debug!(
                    platform = name,
                    "explizites '{name}.backend=native' ohne nativen Adapter — übersprungen"
                );
                continue;
            }
            spawn_bridge(name);
        }

        Self {
            runner: Some(runner),
            handles: bridge_handles,
            slack_adapter,
            pending_bridge,
        }
    }

    /// WP-2.3 P2: Spawnt den Upstream-Python-Adapter einer Plattform über die Plugin-Bridge
    /// und registriert ihn im Runner, sobald er geladen ist. `None` wenn keine Voraussetzungen
    /// (kein Async-Runtime-Kontext, kein Upstream-Checkout oder fehlendes Adapter-Verzeichnis).
    pub(super) fn spawn_bridge_platform(
        runner: &Arc<hermes_platforms::BotRunner>,
        name: &str,
        configs: &std::collections::HashMap<String, String>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let upstream = hermes_plugins::runtime::upstream_root()?;
        let plugin_dir = upstream.join("plugins").join("platforms").join(name);
        if !plugin_dir.is_dir() {
            tracing::warn!(
                platform = name,
                "Bridge-Plattform: Upstream-Verzeichnis fehlt ({})",
                plugin_dir.display()
            );
            return None;
        }
        // Interpreter-Auflösung: explizite Config > RUSTY_HERMES_PYTHON > Shared-Test-Venv > vendoriertes CPython.
        let interpreter = configs
            .get("platforms.python")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var("RUSTY_HERMES_PYTHON")
                    .ok()
                    .map(std::path::PathBuf::from)
            })
            .filter(|p| p.is_file())
            .or_else(hermes_plugins::runtime::plugins_venv_python);
        let config =
            hermes_plugins::bridge_platform::bridge_adapter_config(plugin_dir, interpreter)
                .with_extra_sys_path(upstream);
        let name_owned = name.to_string();
        let runner_ref = std::sync::Arc::clone(runner); // 'static für den Spawn-Block
        Some(handle.spawn(async move {
            use hermes_platforms::PlatformAdapter;
            match hermes_plugins::bridge_platform::BridgePlatformAdapter::spawn(&config).await {
                Ok(adapter) => {
                    let arc = std::sync::Arc::new(adapter);
                    let cloned_arc = std::sync::Arc::clone(&arc); // concrete type first, then coerce
                    runner_ref.add_adapter(cloned_arc);
                    tracing::info!(platform = %name_owned, "Bridge-Plattform registriert (Upstream-Python-Adapter geladen)");
                    // Keepalive: hält den Prozess am Leben, bis der Handle abgebrochen wird.
                    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
                    arc.run(tx).await;
                }
                Err(err) => {
                    tracing::warn!(platform = %name_owned, "Bridge-Plattform konnte nicht geladen werden: {err}");
                }
            }
        }))
    }
}

impl AppState {
    pub fn new(
        agent: Arc<AgentLoop>,
        db: Arc<StateDb>,
        remote_manager: Arc<RemoteSessionManager>,
        port: u16,
    ) -> Self {
        let (tx, _rx) = tokio::sync::broadcast::channel(256);
        // Phase 1: Clarify-Event-Hook — UI wird bei Registrierung einer Clarify-Anfrage informiert.
        let clarify_tx = tx.clone();
        hermes_agent::set_clarify_event_hook(Some(Arc::new(
            move |payload: serde_json::Value| {
                let _ = clarify_tx.send(payload.to_string());
            },
        )));
        // Phase 2: Generischer Agent-Event-Hook (Stop/Fallback/Kompression/Approval/Delegation)
        let agent_tx = tx.clone();
        hermes_agent::set_agent_event_hook(Some(Arc::new(
            move |payload: serde_json::Value| {
                let _ = agent_tx.send(payload.to_string());
            },
        )));
        // Phase 2.7: Delegation-Supervisor (Subagents) — läuft prozessweit im Hintergrund.
        // WP-4.5: Swappable Handle teilen → Hot-Swap des aktiven Profils wirkt auch für Delegations.
        let sw_db = SwappedDb::new(db.clone());
        hermes_agent::start_delegation_supervisor(sw_db.clone());
        // Phase 3: Chat-Plattform-Runtimes aus Config starten (nur wenn mindestens eine aktiviert ist)
        let mut platform_state = PlatformState::build(&db, &agent);
        if let Some(runner) = &platform_state.runner
            && (!runner.registered_platforms().is_empty()
                || !platform_state.pending_bridge.is_empty())
        {
            // extend (nicht ersetzen): WP-2.3 Bridge-Handles aus build() bleiben erhalten.
            platform_state.handles.extend(runner.start());
        }
        // Crash recovery: any prior `running` delegations from an abrupt shutdown become `interrupted`.
        let _ = db.recover_orphaned_running_delegations();
        // K-01: Optionales API-Token zur Härtung des Gateways (Opt-in via Env-Variablen).
        let api_token = std::env::var("HERMES_GATEWAY_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty());
        // K-03: Cron-Jobs & History überleben Neustarts (Persistenz in der State-DB)
        let cron_scheduler = Arc::new(CronScheduler::with_persistence(db.clone()));
        // Stage A: JSON-RPC-Hub + Turn-Gate; Event-Pump routet event_bus → attached RPC-Clients.
        let rpc_hub = Arc::new(RpcHub::new());
        let turn_gate = Arc::new(TurnGate::default());
        // Nutzungs-Center: LM Studio Monitor (GPU-Sampler, lms-log-stream, Modell-Poller).
        let base_url = db
            .get_config("lm_monitor.base_url")
            .ok()
            .flatten()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:1234".to_string());
        let lm_monitor = lm_monitor::LmMonitorState::new(base_url);
        lm_monitor::spawn(lm_monitor.clone());
        // WP-3.2: Local Models — Katalog-Cache, Job-Registry, Quickstart-Lock.
        let local_models = Arc::new(crate::local_models::LocalModelsState::new());
        // WP-3.3: Provider-OAuth — in-memory Session-Registry (device-code + PKCE).
        let oauth = Arc::new(crate::oauth_api::OauthState::new());
        // WP-4.1: Skills Hub + Curator — resolve skills dir from env or default.
        let skills_dir = std::env::var("RUSTY_HERMES_HOME")
            .ok()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var("LOCALAPPDATA")
                    .ok()
                    .map(|p| std::path::PathBuf::from(p).join("rusty-hermes"))
                    .unwrap_or_else(|| std::path::PathBuf::from("."))
            })
            .join("skills");
        let skills_hub = Arc::new(tokio::sync::Mutex::new(
            crate::skills_hub::SkillsHubState::new(skills_dir),
        ));
        // WP-4.2: MCP-OAuth-Registry + Keepalive-State (beide in-memory, pro Gateway-Prozess).
        let mcp_oauth = Arc::new(tokio::sync::Mutex::new(
            crate::mcp_oauth::McpOAuthRegistry::new(),
        ));
        let mcp_keepalive = Arc::new(std::sync::Mutex::new(
            crate::mcp::McpKeepaliveState::default(),
        ));
        // WP-4.4: Webhooks — Ingress-Routen + Outbound-Ziele aus dem KV-Store laden;
        // der Outbound-Worker spawnt sich selbst (bounded Queue, fire-and-forget).
        let webhooks = Arc::new(crate::webhooks::WebhookState::start());
        webhooks.load_routes(&db);
        webhooks.register_outbound_targets(&db);
        // WP-8.2b: PTY-Sessions — in-memory Registry (überlebt WS-Trennungen, nicht Neustarts).
        let pty_registry = Arc::new(crate::pty_api::PtyRegistry::new());
        // Desktop-UI-Bridge + Emitter für desktop_preview / drive_preview / read_terminal / set_theme.
        let desktop_state = crate::desktop_bridge::GatewayDesktopState::new();
        crate::desktop_bridge::GatewayDesktopBridge::install(
            Arc::clone(&desktop_state),
            tx.clone(),
        );
        let profile_pool = Arc::new(crate::profile_pool::ProfileRuntimePool::new());
        let seed_name = db.profile_name();
        profile_pool.seed(&seed_name, Arc::clone(&db), Arc::clone(&agent), Arc::clone(&cron_scheduler));
        if tokio::runtime::Handle::try_current().is_ok() {
            crate::kanban_supervisor::spawn(sw_db.clone(), Arc::clone(&agent), tx.clone());
        }
        Self {
            agent,
            db: sw_db,
            remote_manager,
            cron_scheduler,
            messaging_manager: Arc::new(MessagingManager::new()),
            event_bus: tx.clone(),
            port,
            api_token,
            platform_state: Arc::new(std::sync::Mutex::new(platform_state)),
            rpc_hub,
            turn_gate,
            lm_monitor,
            local_models,
            oauth,
            skills_hub,
            mcp_oauth,
            mcp_keepalive,
            webhooks,
            pty_registry,
            desktop_state,
            profile_pool,
            plugin_runtime: Arc::new(hermes_plugins::runtime::PluginManager::new()),
        }
    }

    /// Stufe 3: Liefert den `AgentLoop` passend zum aktuellen Task-Profil-Scope (Fallback: `self.agent`).
    pub fn active_agent(&self) -> Arc<AgentLoop> {
        if let Some(scoped_db) = hermes_state::current_scoped_profile_db()
            && let Ok(rt) = self.profile_pool.get_or_open(&scoped_db.profile_name()) {
                return rt.agent.clone();
            }
        Arc::clone(&self.agent)
    }

    /// Stufe 3: Liefert den `CronScheduler` passend zum aktuellen Task-Profil-Scope (Fallback: `self.cron_scheduler`).
    pub fn active_cron_scheduler(&self) -> Arc<CronScheduler> {
        if let Some(scoped_db) = hermes_state::current_scoped_profile_db()
            && let Ok(rt) = self.profile_pool.get_or_open(&scoped_db.profile_name()) {
                return rt.cron_scheduler.clone();
            }
        Arc::clone(&self.cron_scheduler)
    }

    /// Stufe 3: Middleware — bindet `X-Hermes-Profile` oder `?profile=<name>` als `TASK_PROFILE_DB`-Scope.
    pub(super) async fn profile_scope_middleware(
        State(state): State<AppState>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        if let Some(profile_name) =
            crate::profile_pool::extract_requested_profile(req.headers(), req.uri())
        {
            // 2026-11-17 (Option A): explicitly requested profiles must already exist — no more
            // silent auto-create on API requests (typos used to create empty profile DBs).
            // Unknown -> pass through unscoped; each route keeps its own contract
            // (404 / job error "Profil nicht gefunden"). Creation only via POST /api/profiles/create.
            if !state.profile_pool.exists(&profile_name) {
                return next.run(req).await;
            }
            match state.profile_pool.get_or_open(&profile_name) {
                Ok(rt) => {
                    state.db.ensure_kept(&rt.db);
                    state.agent.db.ensure_kept(&rt.db);
                    return hermes_state::scope_profile_db(
                        Arc::clone(&rt.db),
                        next.run(req),
                    )
                    .await;
                }
                Err(e) => {
                    return (
                        axum::http::StatusCode::BAD_REQUEST,
                        axum::Json(json!({
                            "ok": false,
                            "error": format!("Profil '{}' konnte nicht geöffnet werden: {}", profile_name, e)
                        })),
                    )
                        .into_response();
                }
            }
        }
        next.run(req).await
    }

    /// Stage A: Event-Pump starten (event_bus → RpcHub). Muss nach `Self::new` aufgerufen werden.
    pub fn start_rpc_event_pump(&self) {
        crate::rpc::spawn_event_pump(self);
    }

    /// Phase 3: Neustart aller Chat-Plattform-Runtimes aus frischer Config. Liefert die aktiven Plattformen zurück.
    pub(super) fn restart_platforms(&self) -> Vec<String> {
        let mut ps = self
            .platform_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for h in ps.handles.drain(..) {
            h.abort();
        }
        let db = self.db.current();
        let fresh = PlatformState::build(&db, &self.agent);
        // WP-2.3: Bridge-Handles des frischen Builds übernehmen (neue Prozesse starten asynchron).
        ps.handles.extend(fresh.handles);
        if let Some(runner) = fresh.runner.clone()
            && (!runner.registered_platforms().is_empty() || !fresh.pending_bridge.is_empty())
        {
            ps.handles.extend(runner.start());
        }
        ps.runner = fresh.runner;
        ps.slack_adapter = fresh.slack_adapter;
        ps.pending_bridge = fresh.pending_bridge;
        ps.runner
            .as_ref()
            .map(|r| r.registered_platforms())
            .unwrap_or_default()
    }

    /// Prüft auf bekannte Loopback-Hostnames (Schutz vor DNS-Rebinding auf 127.0.0.1).
    pub(super) fn is_allowed_loopback_host(host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        let host_only = if let Some(rest) = h.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            h.split(':').next().unwrap_or("")
        };
        matches!(
            host_only,
            "localhost" | "127.0.0.1" | "::1" | "tauri.localhost"
        )
    }

    /// Prüft Browser-Origin-Header für lokale Requests (Schutz vor Cross-Site Browser-CSRF).
    pub(super) fn is_allowed_local_origin(origin: &str) -> bool {
        let o = origin.trim().to_ascii_lowercase();
        if o == "null" {
            return false;
        }
        let rest = o
            .strip_prefix("http://")
            .or_else(|| o.strip_prefix("https://"))
            .or_else(|| o.strip_prefix("tauri://"))
            .unwrap_or("");
        if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
            return false;
        }
        Self::is_allowed_loopback_host(rest)
    }

    /// Query-Parameter `?token=` nur für WebSocket-Upgrades & Browser-Download-Links erlauben,
    /// damit Tokens auf regulären REST-Routen nicht in URLs/Logs leaken.
    pub(super) fn path_allows_query_token(path: &str) -> bool {
        path == "/api/ws"
            || path == "/api/ws/events"
            || path == "/api/pty/ws"
            || (path.starts_with("/api/pty/") && path.ends_with("/ws"))
            || path == "/api/audio/transcribe-stream"
            || path == "/api/audio/speak-stream"
            || path == "/api/remote/installer.cmd"
            || path == "/api/remote/session"
            || path == "/api/auth/bootstrap"
    }

    fn forbidden_json(msg: &str) -> axum::response::Response {
        axum::response::Response::builder()
            .status(403)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({ "ok": false, "error": msg }).to_string(),
            ))
            .unwrap_or_default()
    }

    /// K-01: API-Token-Gate + DNS-Rebinding-/CSRF-Schutz für Loopback-Clients.
    /// F-01: Lokale Desktop-UI/CLI bleiben ohne Token nutzbar (sofern `HERMES_REQUIRE_TOKEN_ON_LOOPBACK` nicht aktiv ist),
    /// werden aber strikt gegen fremde `Host`-, `Origin`- und `Sec-Fetch-Site: cross-site`-Header geschützt.
    pub(super) async fn token_gate(
        State(state): State<AppState>,
        ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        // Token über Authorization-Header (Bearer) oder Query-Parameter ?token= (nur für WS/Browser-Endpunkte)
        let header_token = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(|s| s.trim().to_string());
        let allow_query = Self::path_allows_query_token(req.uri().path());
        let query_token = if allow_query {
            req.uri().query().and_then(|q| {
                q.split('&')
                    .find_map(|kv| match kv.splitn(2, '=').collect::<Vec<_>>()[..] {
                        ["token", v] => Some(v.to_string()),
                        _ => None,
                    })
            })
        } else {
            None
        };
        let cookie_token = req
            .headers()
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| {
                raw.split(';').find_map(|pair| {
                    let (k, v) = pair.trim().split_once('=')?;
                    if k.trim() == "hermes_session" && !v.trim().is_empty() {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
            });
        let used_header_token = header_token.is_some();
        let used_query_token = header_token.is_none() && cookie_token.is_none() && query_token.is_some();
        let provided = header_token.or(cookie_token).or(query_token);

        let has_valid_token = match (&state.api_token, &provided) {
            (Some(expected), Some(got)) => Self::constant_time_eq(got, expected),
            _ => false,
        };
        let has_valid_header_token = has_valid_token && used_header_token;

        // Externe HMAC-signierte Webhook-Ingress-Endpunkte (prüfen eigene kryptografische Signatur im Handler).
        let req_path = req.uri().path();
        let is_signed_external_ingress = req.method() == axum::http::Method::POST
            && (req_path == "/api/platforms/slack/events"
                || req_path
                    .strip_prefix("/api/webhooks/")
                    .is_some_and(|route| {
                        !route.is_empty()
                            && !route.contains('/')
                            && !matches!(route, "routes" | "events" | "outbound")
                    }));

        if peer.ip().is_loopback() {
            // CSRF-/DNS-Rebinding-Schutz: gilt auch bei Cookie-Auth (nur expliziter Authorization: Bearer Header überspringt Origin-Checks).
            if !has_valid_header_token && !is_signed_external_ingress {
                if let Some(host) = req.headers().get("host").and_then(|v| v.to_str().ok())
                    && !Self::is_allowed_loopback_host(host)
                {
                    return Self::forbidden_json(
                        "Forbidden: ungültiger Host-Header (DNS-Rebinding-Schutz)",
                    );
                }
                if let Some(origin) = req.headers().get("origin").and_then(|v| v.to_str().ok())
                    && !Self::is_allowed_local_origin(origin)
                {
                    return Self::forbidden_json(
                        "Forbidden: fremde Origin blockiert (CSRF-Schutz)",
                    );
                }
                if let Some(sfs) = req
                    .headers()
                    .get("sec-fetch-site")
                    .and_then(|v| v.to_str().ok())
                    && sfs.trim().eq_ignore_ascii_case("cross-site")
                {
                    return Self::forbidden_json("Forbidden: Cross-Site-Request blockiert");
                }
            }
            let require_loopback_token = std::env::var("HERMES_REQUIRE_TOKEN_ON_LOOPBACK")
                .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
                || state
                    .db
                    .current()
                    .get_config("gateway.require_loopback_token")
                    .ok()
                    .flatten()
                    .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
            if require_loopback_token && !is_signed_external_ingress && state.api_token.is_some() && !has_valid_token {
                return axum::response::Response::builder()
                    .status(401)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        json!({ "ok": false, "error": "Unauthorized: Loopback-Token erforderlich" }).to_string(),
                    ))
                    .unwrap_or_default();
            }
            let mut resp = next.run(req).await;
            if used_query_token {
                resp.headers_mut().insert(
                    axum::http::header::REFERRER_POLICY,
                    axum::http::HeaderValue::from_static("no-referrer"),
                );
            }
            return resp;
        }

        if is_signed_external_ingress {
            return next.run(req).await;
        }

        // Fail-Closed für Non-Loopback-Zugriffe: ohne konfiguriertes HERMES_GATEWAY_TOKEN niemals öffnen!
        if state.api_token.is_none() {
            return axum::response::Response::builder()
                .status(401)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "ok": false, "error": "Unauthorized: Non-Loopback-Zugriff erfordert ein gesetztes HERMES_GATEWAY_TOKEN" }).to_string(),
                ))
                .unwrap_or_default();
        }

        if has_valid_token {
            // Bei Cookie-Auth auf Non-Loopback Cross-Site-CSRF ebenfalls abweisen.
            if !has_valid_header_token
                && let Some(sfs) = req
                    .headers()
                    .get("sec-fetch-site")
                    .and_then(|v| v.to_str().ok())
                && sfs.trim().eq_ignore_ascii_case("cross-site")
            {
                return Self::forbidden_json("Forbidden: Cross-Site-Request blockiert");
            }
            let mut resp = next.run(req).await;
            if used_query_token {
                resp.headers_mut().insert(
                    axum::http::header::REFERRER_POLICY,
                    axum::http::HeaderValue::from_static("no-referrer"),
                );
            }
            resp
        } else {
            axum::response::Response::builder()
                .status(401)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "ok": false, "error": "Unauthorized: fehlendes oder ungültiges API-Token" }).to_string(),
                ))
                .unwrap_or_default()
        }
    }

    /// F-15: Konstant-time String-Vergleich (Timing-Seitenkanal vermeiden).
    pub(super) fn constant_time_eq(a: &str, b: &str) -> bool {
        let (ab, bb) = (a.as_bytes(), b.as_bytes());
        if ab.len() != bb.len() {
            return false;
        }
        let mut diff: u8 = 0;
        for i in 0..ab.len() {
            diff |= ab[i] ^ bb[i];
        }
        diff == 0
    }
}

