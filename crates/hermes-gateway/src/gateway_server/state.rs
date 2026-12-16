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
        let held_ref: &hermes_state::StateDb = &sw;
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
    /// Audit-S1: In-Memory-Rate-Limiter pro Peer-IP für Auth-/Login-Fehlversuche (bounded, OOM-sicher).
    pub auth_rate_limiter: Arc<std::sync::Mutex<AuthRateLimiter>>,
}

/// Audit-S1: Leichtgewichtiger, begrenzter Per-IP-Rate-Limiter für fehlgeschlagene Gateway-Logins
/// und wiederholte `401`-Token-Fehlversuche (verhindert lokales/LAN Brute-Force ohne OOM-Risiko).
#[derive(Debug, Default)]
pub struct AuthRateLimiter {
    entries: std::collections::HashMap<std::net::IpAddr, (std::time::Instant, u32)>,
}

impl AuthRateLimiter {
    const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
    const MAX_FAILURES_PER_WINDOW: u32 = 10;
    const MAX_TRACKED_IPS: usize = 4_096;

    pub fn check_blocked(&mut self, ip: std::net::IpAddr) -> Option<u64> {
        let now = std::time::Instant::now();
        if let Some((window_start, count)) = self.entries.get(&ip).copied() {
            let elapsed = now.saturating_duration_since(window_start);
            if elapsed >= Self::WINDOW {
                self.entries.remove(&ip);
                return None;
            }
            if count >= Self::MAX_FAILURES_PER_WINDOW {
                let rem = Self::WINDOW.saturating_sub(elapsed).as_secs().max(1);
                return Some(rem);
            }
        }
        None
    }

    pub fn record_failure(&mut self, ip: std::net::IpAddr) {
        let now = std::time::Instant::now();
        if self.entries.len() >= Self::MAX_TRACKED_IPS && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < Self::WINDOW);
            if self.entries.len() >= Self::MAX_TRACKED_IPS
                && let Some(oldest_ip) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest_ip);
            }
        }
        let entry = self.entries.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= Self::WINDOW {
            *entry = (now, 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
    }

    pub fn clear(&mut self, ip: std::net::IpAddr) {
        self.entries.remove(&ip);
    }
}

/// Phase 3: Laufender Zustand der Chat-Plattform-Runtimes (Telegram/Discord/Slack).
#[derive(Default)]
pub struct PlatformState {
    /// WP-2.3 P3: pub für die api_parity-Health-/Webhook-Handler (Plattform-Liste).
    pub runner: Option<Arc<hermes_platforms::BotRunner>>,
    pub(super) handles: Vec<tokio::task::JoinHandle<()>>,
    /// Slack-Ingress ist HTTP-basiert → separater Zugriff für die Events-Route.
    pub(super) slack_adapter: Option<Arc<hermes_platforms::slack::SlackAdapter>>,
    pub(super) whatsapp_cloud_adapter:
        Option<Arc<hermes_platforms::whatsapp_cloud::WhatsAppCloudAdapter>>,
    pub(super) line_adapter: Option<Arc<hermes_platforms::line::LineAdapter>>,
    pub(super) teams_adapter: Option<Arc<hermes_platforms::teams::TeamsAdapter>>,
    pub(super) google_chat_adapter:
        Option<Arc<hermes_platforms::google_chat::GoogleChatAdapter>>,
    pub(super) bluebubbles_adapter:
        Option<Arc<hermes_platforms::bluebubbles::BlueBubblesAdapter>>,
    /// WP-2.3 P2: Plattformen, deren Bridge-Adapter gerade asynchron geladen wird
    /// (der Consumer muss starten, auch wenn noch kein nativer Adapter registriert ist).
    pub(super) pending_bridge: Vec<String>,
}

fn split_csv_keys(configs: &std::collections::HashMap<String, String>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for k in keys {
        if let Some(raw) = configs.get(*k) {
            for part in raw.split(',') {
                let s = part.trim();
                if !s.is_empty() && !out.iter().any(|x: &String| x == s) {
                    out.push(s.to_string());
                }
            }
        }
    }
    out
}

fn register_native_adapter<A: hermes_platforms::PlatformAdapter + 'static>(
    name: &'static str,
    runner: &Arc<hermes_platforms::BotRunner>,
    adapter: &Arc<A>,
    supports_react: bool,
) {
    use hermes_agent::platform_registry as pr;
    let send_a = Arc::clone(adapter);
    let react_fn = if supports_react {
        let react_a = Arc::clone(adapter);
        Some(Arc::new(move |chat_id: &str, message_id: &str, emoji: &str| {
            let c = chat_id.to_string();
            let m = message_id.to_string();
            let e = emoji.to_string();
            let a = Arc::clone(&react_a);
            Box::pin(async move { a.react(&c, &m, &e).await })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>
        }) as pr::ReactFn)
    } else {
        None
    };
    pr::register_platform_sender(pr::PlatformSender {
        name,
        send_fn: Arc::new(move |chat_id, content| {
            let c = chat_id.to_string();
            let t = content.to_string();
            let a = Arc::clone(&send_a);
            Box::pin(async move { a.send(&c, &t).await })
        }),
        react_fn,
    });
    runner.add_adapter(Arc::clone(adapter) as Arc<dyn hermes_platforms::PlatformAdapter>);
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
        let mut whatsapp_cloud_adapter: Option<
            Arc<hermes_platforms::whatsapp_cloud::WhatsAppCloudAdapter>,
        > = None;
        let mut line_adapter: Option<Arc<hermes_platforms::line::LineAdapter>> = None;
        let mut teams_adapter: Option<Arc<hermes_platforms::teams::TeamsAdapter>> = None;
        let mut google_chat_adapter: Option<
            Arc<hermes_platforms::google_chat::GoogleChatAdapter>,
        > = None;
        let mut bluebubbles_adapter: Option<
            Arc<hermes_platforms::bluebubbles::BlueBubblesAdapter>,
        > = None;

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
                    let r = Arc::clone(&adapter);
                    pr::register_platform_sender(pr::PlatformSender {
                        name: "telegram",
                        send_fn: Arc::new(move |chat_id, content| {
                            let chat = chat_id.to_string();
                            let text = content.to_string();
                            let a = Arc::clone(&a);
                            Box::pin(async move { a.send(&chat, &text).await })
                        }),
                        react_fn: Some(Arc::new(move |chat_id, message_id, emoji| {
                            let chat = chat_id.to_string();
                            let mid = message_id.to_string();
                            let e = emoji.to_string();
                            let r = Arc::clone(&r);
                            Box::pin(async move { r.react(&chat, &mid, &e).await })
                        })),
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
        if hermes_platforms::config_bool(&configs, "matrix.enabled")
            && let Some(hs) = configs.get("matrix.homeserver_url").filter(|s| !s.trim().is_empty())
            && let Some(token) = configs.get("matrix.access_token").filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "matrix")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("matrix");
            } else {
                let rooms: Vec<String> = configs
                    .get("matrix.allowed_rooms")
                    .map(|s| {
                        s.split(',')
                            .map(|r| r.trim().to_string())
                            .filter(|r| !r.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "matrix");
                let adapter = Arc::new(
                    hermes_platforms::matrix::MatrixAdapter::new(
                        hs,
                        token,
                        configs.get("matrix.user_id").map(String::as_str),
                        rooms,
                    )
                    .with_allowed_senders(allowed_senders),
                );
                let send_a = Arc::clone(&adapter);
                let react_a = Arc::clone(&adapter);
                pr::register_platform_sender(pr::PlatformSender {
                    name: "matrix",
                    send_fn: Arc::new(move |chat_id, content| {
                        let c = chat_id.to_string();
                        let t = content.to_string();
                        let a = Arc::clone(&send_a);
                        Box::pin(async move { a.send(&c, &t).await })
                    }),
                    react_fn: Some(Arc::new(move |chat_id, message_id, emoji| {
                        let c = chat_id.to_string();
                        let m = message_id.to_string();
                        let e = emoji.to_string();
                        let a = Arc::clone(&react_a);
                        Box::pin(async move { a.react(&c, &m, &e).await })
                    })),
                });
                runner.add_adapter(Arc::clone(&adapter) as Arc<dyn hermes_platforms::PlatformAdapter>);
            }
        }
        if hermes_platforms::config_bool(&configs, "signal.enabled")
            && let Some(api_url) = configs.get("signal.api_url").filter(|s| !s.trim().is_empty())
            && let Some(phone) = configs.get("signal.phone_number").filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "signal")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("signal");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "signal");
                let allowed_groups: Vec<String> = configs
                    .get("signal.group_allow_from")
                    .or_else(|| configs.get("signal.allowed_groups"))
                    .map(|s| {
                        s.split(',')
                            .map(|g| g.trim().to_string())
                            .filter(|g| !g.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let adapter = Arc::new(
                    hermes_platforms::signal::SignalAdapter::new(api_url, phone)
                        .with_allowed_senders(allowed_senders)
                        .with_allowed_groups(allowed_groups),
                );
                let send_a = Arc::clone(&adapter);
                let react_a = Arc::clone(&adapter);
                pr::register_platform_sender(pr::PlatformSender {
                    name: "signal",
                    send_fn: Arc::new(move |chat_id, content| {
                        let c = chat_id.to_string();
                        let t = content.to_string();
                        let a = Arc::clone(&send_a);
                        Box::pin(async move { a.send(&c, &t).await })
                    }),
                    react_fn: Some(Arc::new(move |chat_id, message_id, emoji| {
                        let c = chat_id.to_string();
                        let m = message_id.to_string();
                        let e = emoji.to_string();
                        let a = Arc::clone(&react_a);
                        Box::pin(async move { a.react(&c, &m, &e).await })
                    })),
                });
                runner.add_adapter(Arc::clone(&adapter) as Arc<dyn hermes_platforms::PlatformAdapter>);
            }
        }
        if hermes_platforms::config_bool(&configs, "email.enabled") {
            if hermes_plugins::platform_selection::select_backend(&configs, "email")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("email");
            } else if let Some(email_cfg) = hermes_platforms::email::EmailConfig::from_map(&configs) {
                let adapter = Arc::new(hermes_platforms::email::EmailAdapter::new(email_cfg));
                let send_a = Arc::clone(&adapter);
                pr::register_platform_sender(pr::PlatformSender {
                    name: "email",
                    send_fn: Arc::new(move |chat_id, content| {
                        let c = chat_id.to_string();
                        let t = content.to_string();
                        let a = Arc::clone(&send_a);
                        Box::pin(async move { a.send(&c, &t).await })
                    }),
                    react_fn: None,
                });
                runner.add_adapter(Arc::clone(&adapter) as Arc<dyn hermes_platforms::PlatformAdapter>);
            }
        }

        if hermes_platforms::config_bool(&configs, "whatsapp.enabled") {
            if hermes_plugins::platform_selection::select_backend(&configs, "whatsapp")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("whatsapp");
            } else {
                let url = configs
                    .get("whatsapp.bridge_url")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("http://127.0.0.1:3001");
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "whatsapp");
                let allowed_groups = split_csv_keys(
                    &configs,
                    &["whatsapp.group_allow_from", "whatsapp.allowed_groups"],
                );
                let adapter = Arc::new(
                    hermes_platforms::whatsapp::WhatsAppAdapter::new(
                        url,
                        configs.get("whatsapp.bridge_token").map(String::as_str),
                        configs.get("whatsapp.own_jid").map(String::as_str),
                    )
                    .with_allowed_senders(allowed_senders)
                    .with_allowed_groups(allowed_groups),
                );
                register_native_adapter("whatsapp", &runner, &adapter, true);
            }
        }
        if hermes_platforms::config_bool(&configs, "whatsapp_cloud.enabled")
            && let Some(token) = configs
                .get("whatsapp_cloud.access_token")
                .filter(|s| !s.trim().is_empty())
            && let Some(phone_id) = configs
                .get("whatsapp_cloud.phone_number_id")
                .filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "whatsapp_cloud")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("whatsapp_cloud");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "whatsapp_cloud");
                let adapter = Arc::new(
                    hermes_platforms::whatsapp_cloud::WhatsAppCloudAdapter::new(
                        token,
                        phone_id,
                        configs
                            .get("whatsapp_cloud.app_secret")
                            .map(String::as_str)
                            .unwrap_or(""),
                        configs
                            .get("whatsapp_cloud.verify_token")
                            .map(String::as_str)
                            .unwrap_or(""),
                        configs.get("whatsapp_cloud.api_base").map(String::as_str),
                    )
                    .with_allowed_senders(allowed_senders),
                );
                register_native_adapter("whatsapp_cloud", &runner, &adapter, true);
                whatsapp_cloud_adapter = Some(adapter);
            }
        }
        if hermes_platforms::config_bool(&configs, "teams.enabled")
            && let Some(app_id) = configs
                .get("teams.app_id")
                .filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "teams")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("teams");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "teams");
                let allowed_channels = split_csv_keys(&configs, &["teams.allowed_channels"]);
                let adapter = Arc::new(
                    hermes_platforms::teams::TeamsAdapter::new(
                        app_id,
                        configs
                            .get("teams.app_password")
                            .map(String::as_str)
                            .unwrap_or(""),
                        configs
                            .get("teams.webhook_secret")
                            .or_else(|| configs.get("messaging.teams.webhook_secret"))
                            .map(String::as_str)
                            .unwrap_or(""),
                        configs.get("teams.oauth_url").map(String::as_str),
                        configs.get("teams.service_url").map(String::as_str),
                    )
                    .with_allowed_senders(allowed_senders)
                    .with_allowed_channels(allowed_channels),
                );
                register_native_adapter("teams", &runner, &adapter, false);
                teams_adapter = Some(adapter);
            }
        }
        if hermes_platforms::config_bool(&configs, "google_chat.enabled") {
            if hermes_plugins::platform_selection::select_backend(&configs, "google_chat")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("google_chat");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "google_chat");
                let allowed_spaces = split_csv_keys(
                    &configs,
                    &["google_chat.allowed_spaces", "google_chat.spaces"],
                );
                let adapter = Arc::new(
                    hermes_platforms::google_chat::GoogleChatAdapter::new(
                        configs
                            .get("google_chat.verification_token")
                            .or_else(|| configs.get("messaging.google_chat.webhook_secret"))
                            .map(String::as_str)
                            .unwrap_or(""),
                        configs.get("google_chat.access_token").map(String::as_str),
                        configs.get("google_chat.webhook_url").map(String::as_str),
                        configs.get("google_chat.api_base").map(String::as_str),
                    )
                    .with_allowed_senders(allowed_senders)
                    .with_allowed_spaces(allowed_spaces),
                );
                register_native_adapter("google_chat", &runner, &adapter, false);
                google_chat_adapter = Some(adapter);
            }
        }
        if hermes_platforms::config_bool(&configs, "irc.enabled")
            && let Some(server) = configs.get("irc.server").filter(|s| !s.trim().is_empty())
            && let Some(nick) = configs.get("irc.nick").filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "irc")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("irc");
            } else {
                let use_tls = configs
                    .get("irc.use_tls")
                    .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0"))
                    .unwrap_or(true);
                let port = configs
                    .get("irc.port")
                    .and_then(|s| s.trim().parse::<u16>().ok())
                    .unwrap_or(if use_tls { 6697 } else { 6667 });
                let adapter = Arc::new(hermes_platforms::irc::IrcAdapter::new(
                    hermes_platforms::irc::IrcConfig {
                        server: server.trim().to_string(),
                        port,
                        nick: nick.trim().to_string(),
                        password: configs
                            .get("irc.password")
                            .filter(|s| !s.trim().is_empty())
                            .cloned(),
                        channels: split_csv_keys(&configs, &["irc.channels"]),
                        use_tls,
                        allowed_senders: hermes_platforms::configured_allowlist_entries(
                            &configs, "irc",
                        ),
                    },
                ));
                register_native_adapter("irc", &runner, &adapter, false);
            }
        }
        if hermes_platforms::config_bool(&configs, "line.enabled")
            && let Some(token) = configs
                .get("line.channel_access_token")
                .filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "line")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("line");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "line");
                let adapter = Arc::new(
                    hermes_platforms::line::LineAdapter::new(
                        token,
                        configs
                            .get("line.channel_secret")
                            .map(String::as_str)
                            .unwrap_or(""),
                        configs.get("line.api_base").map(String::as_str),
                    )
                    .with_allowed_senders(allowed_senders),
                );
                register_native_adapter("line", &runner, &adapter, false);
                line_adapter = Some(adapter);
            }
        }
        if hermes_platforms::config_bool(&configs, "mattermost.enabled")
            && let Some(url) = configs
                .get("mattermost.url")
                .filter(|s| !s.trim().is_empty())
            && let Some(token) = configs
                .get("mattermost.token")
                .filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "mattermost")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("mattermost");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "mattermost");
                let allowed_channels =
                    split_csv_keys(&configs, &["mattermost.allowed_channels"]);
                let adapter = Arc::new(
                    hermes_platforms::mattermost::MattermostAdapter::new(url, token)
                        .with_allowed_senders(allowed_senders)
                        .with_allowed_channels(allowed_channels),
                );
                register_native_adapter("mattermost", &runner, &adapter, true);
            }
        }
        if hermes_platforms::config_bool(&configs, "ntfy.enabled")
            && let Some(topic) = configs
                .get("ntfy.topic")
                .filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "ntfy")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("ntfy");
            } else {
                let server_url = configs
                    .get("ntfy.server_url")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("https://ntfy.sh");
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "ntfy");
                let adapter = Arc::new(
                    hermes_platforms::ntfy::NtfyAdapter::new(
                        server_url,
                        topic,
                        configs.get("ntfy.token").map(String::as_str),
                    )
                    .with_allowed_senders(allowed_senders),
                );
                register_native_adapter("ntfy", &runner, &adapter, false);
            }
        }
        if hermes_platforms::config_bool(&configs, "bluebubbles.enabled")
            && let Some(url) = configs
                .get("bluebubbles.server_url")
                .filter(|s| !s.trim().is_empty())
            && let Some(pw) = configs
                .get("bluebubbles.password")
                .filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "bluebubbles")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("bluebubbles");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "bluebubbles");
                let adapter = Arc::new(
                    hermes_platforms::bluebubbles::BlueBubblesAdapter::new(
                        url,
                        pw,
                        configs
                            .get("bluebubbles.webhook_secret")
                            .or_else(|| configs.get("messaging.bluebubbles.webhook_secret"))
                            .map(String::as_str),
                    )
                    .with_allowed_senders(allowed_senders),
                );
                register_native_adapter("bluebubbles", &runner, &adapter, true);
                bluebubbles_adapter = Some(adapter);
            }
        }
        if hermes_platforms::config_bool(&configs, "simplex.enabled")
            && let Some(ws_url) = configs
                .get("simplex.ws_url")
                .filter(|s| !s.trim().is_empty())
        {
            if hermes_plugins::platform_selection::select_backend(&configs, "simplex")
                == hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                spawn_bridge("simplex");
            } else {
                let allowed_senders =
                    hermes_platforms::configured_allowlist_entries(&configs, "simplex");
                let adapter = Arc::new(
                    hermes_platforms::simplex::SimplexAdapter::new(ws_url)
                        .with_allowed_senders(allowed_senders),
                );
                register_native_adapter("simplex", &runner, &adapter, false);
            }
        }

        // WP-2.3 P2: Die übrigen Upstream-Plattformen routen auf die Bridge (inkl. explizitem
        // `{platform}.backend = "bridge"` auf nativen Plattformen), sobald `{platform}.enabled`.
        for name in hermes_plugins::platform_selection::UPSTREAM_PLATFORMS_WITH_ADAPTER {
            if !hermes_platforms::config_bool(&configs, &format!("{name}.enabled")) {
                continue;
            }
            let backend = hermes_plugins::platform_selection::select_backend(&configs, name);
            if hermes_plugins::platform_selection::NATIVE_PLATFORMS.contains(name)
                && backend != hermes_plugins::platform_selection::PlatformBackend::Bridge
            {
                continue;
            }
            if backend != hermes_plugins::platform_selection::PlatformBackend::Bridge {
                tracing::debug!(
                    platform = name,
                    "explizites '{name}.backend=native' ohne nativen Adapter — übersprungen"
                );
                continue;
            }
            // Vermeide doppeltes Bridge-Spawning, falls der obige Block schon gespawnt hat.
            if !pending_bridge.iter().any(|p| p == name)
                && let Some(handle) = Self::spawn_bridge_platform(&runner, name, &configs)
            {
                bridge_handles.push(handle);
                pending_bridge.push(name.to_string());
            }
        }

        Self {
            runner: Some(runner),
            handles: bridge_handles,
            slack_adapter,
            whatsapp_cloud_adapter,
            line_adapter,
            teams_adapter,
            google_chat_adapter,
            bluebubbles_adapter,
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
        static OS_CU_INIT: std::sync::Once = std::sync::Once::new();
        OS_CU_INIT.call_once(|| {
            hermes_tools::computer_use::install_native_os_computer_use_if_unset();
        });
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
        // Crash recovery: any prior `running` delegations & runs from an abrupt shutdown become `interrupted`/`failed`.
        let _ = db.recover_orphaned_running_delegations();
        let _ = db.recover_orphaned_runs();
        // K-01: Globales API-Token aus `HERMES_GATEWAY_TOKEN` (Profil-spezifische `gateway.token`-Werte
        // werden dynamisch über `effective_api_token()` / `verify_api_token()` pro Profil-Scope gelesen).
        let api_token = std::env::var("HERMES_GATEWAY_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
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
        // WP-4.1: Skills Hub + Curator — resolve skills dir + configured taps cleanly.
        let skills_dir = hermes_state::StateDb::state_root_dir().join("skills");
        let extra_taps: Vec<String> = db
            .get_config("skills.hub_taps")
            .ok()
            .flatten()
            .map(|raw| {
                raw.split([',', '\n', ';'])
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let skills_hub = Arc::new(tokio::sync::Mutex::new(
            crate::skills_hub::SkillsHubState::new_with_taps(skills_dir, extra_taps),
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
        crate::desktop_bridge::GatewayDesktopBridge::install_with_db_and_pty(
            Arc::clone(&desktop_state),
            tx.clone(),
            Some(sw_db.clone()),
            Some(Arc::clone(&pty_registry)),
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
            auth_rate_limiter: Arc::new(std::sync::Mutex::new(AuthRateLimiter::default())),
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
        ps.whatsapp_cloud_adapter = fresh.whatsapp_cloud_adapter;
        ps.line_adapter = fresh.line_adapter;
        ps.teams_adapter = fresh.teams_adapter;
        ps.google_chat_adapter = fresh.google_chat_adapter;
        ps.bluebubbles_adapter = fresh.bluebubbles_adapter;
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
    pub fn effective_api_token(&self) -> Option<String> {
        if self.has_undecryptable_auth_secret() {
            return None;
        }
        self.api_token.clone().or_else(|| {
            self.db
                .current()
                .get_config("gateway.token")
                .ok()
                .flatten()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        })
    }

    /// Prüft, ob ein verschlüsseltes Auth-Secret (`gateway.token`, `gateway.basic_password`,
    /// `gateway.session_secret`) in der aktuellen Profil-DB korrumpiert/unentschlüsselbar ist.
    pub(crate) fn has_undecryptable_auth_secret(&self) -> bool {
        let cur = self.db.current();
        cur.is_config_undecryptable("gateway.token")
            || cur.is_config_undecryptable("gateway.basic_password")
            || cur.is_config_undecryptable("gateway.session_secret")
    }

    /// Prüft ein übergebenes API-Token konstantzeitig sowohl gegen das aktuelle Ziel-Profil
    /// (`gateway.token`) als auch gegen ein globales `HERMES_GATEWAY_TOKEN` (`self.api_token`).
    pub(crate) fn verify_api_token(&self, got: &str) -> bool {
        if got.is_empty() || self.has_undecryptable_auth_secret() {
            return false;
        }
        let env_ok = self
            .api_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .is_some_and(|exp| Self::constant_time_eq(got, exp));
        let db_ok = self
            .db
            .current()
            .get_config("gateway.token")
            .ok()
            .flatten()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .is_some_and(|exp| Self::constant_time_eq(got, &exp));
        env_ok || db_ok
    }

    /// Prüft, ob für den aktiven `gateway.auth_mode` tatsächlich vollständige Credentials vorliegen.
    pub(crate) fn is_auth_configured(&self) -> bool {
        if self.has_undecryptable_auth_secret() {
            return false;
        }
        let cur = self.db.current();
        match self.active_auth_mode().as_str() {
            "basic" => {
                cur.get_config("gateway.basic_user")
                    .ok()
                    .flatten()
                    .is_some_and(|u| !u.trim().is_empty())
                    && cur
                        .get_config("gateway.basic_password")
                        .ok()
                        .flatten()
                        .is_some_and(|p| !p.is_empty())
            }
            "session" => self.session_hmac_key().is_some(),
            "self_hosted" => {
                cur.get_config("gateway.trusted_proxy_header")
                    .ok()
                    .flatten()
                    .is_some_and(|h| !h.trim().is_empty())
                    || self.effective_api_token().is_some()
            }
            // "token" | "cookie"
            _ => self.effective_api_token().is_some(),
        }
    }

    pub fn active_auth_mode(&self) -> String {
        let raw = self
            .db
            .current()
            .get_config("gateway.auth_mode")
            .ok()
            .flatten()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match raw.as_str() {
            "token" | "cookie" | "basic" | "session" | "self_hosted" => raw,
            _ => "token".to_string(),
        }
    }

    fn session_hmac_key(&self) -> Option<String> {
        let cur = self.db.current();
        cur.get_config("gateway.session_secret")
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| self.effective_api_token())
            .or_else(|| {
                cur.get_config("gateway.basic_password")
                    .ok()
                    .flatten()
                    .filter(|s| !s.is_empty())
            })
    }

    /// Signiertes HMAC-SHA256 Session-Token `v1.<exp>.<b64url_mac>` (Dashboard Auth-Modus `session` / `basic`).
    pub fn issue_session_token(&self, ttl_secs: i64) -> Option<String> {
        use base64::Engine as _;
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<sha2::Sha256>;

        let secret = self.session_hmac_key()?;
        let exp = chrono::Utc::now().timestamp() + ttl_secs.max(1);
        let payload = format!("v1.{exp}");
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
        mac.update(payload.as_bytes());
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(mac.finalize().into_bytes());
        Some(format!("{payload}.{sig}"))
    }

    /// Prüft ein signiertes `v1.<exp>.<b64url_mac>` Session-Token inkl. Ablaufzeit und Constant-Time-MAC.
    pub fn verify_session_token(&self, raw: &str) -> bool {
        use base64::Engine as _;
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<sha2::Sha256>;

        let trimmed = raw.trim();
        let mut parts = trimmed.splitn(3, '.');
        let (Some("v1"), Some(exp_str), Some(sig)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(exp) = exp_str.parse::<i64>() else {
            return false;
        };
        if exp <= chrono::Utc::now().timestamp() || sig.is_empty() {
            return false;
        }
        let Some(secret) = self.session_hmac_key() else {
            return false;
        };
        let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
            return false;
        };
        mac.update(format!("v1.{exp}").as_bytes());
        let expected_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(mac.finalize().into_bytes());
        Self::constant_time_eq(sig, &expected_sig)
    }

    /// Prüft HTTP-Basic-/Formular-Zugangsdaten gegen `gateway.basic_user` und `gateway.basic_password` (Fail-Closed).
    pub fn verify_basic_credentials(&self, user: &str, pass: &str) -> bool {
        let cur = self.db.current();
        let expected_user = cur.get_config("gateway.basic_user").ok().flatten().unwrap_or_default();
        let expected_pass = cur.get_config("gateway.basic_password").ok().flatten().unwrap_or_default();
        if expected_user.trim().is_empty() || expected_pass.is_empty() {
            return false;
        }
        Self::constant_time_eq(user, expected_user.trim())
            && Self::constant_time_eq(pass, &expected_pass)
    }

    pub(super) fn parse_basic_auth_header(raw: &str) -> Option<(String, String)> {
        use base64::Engine as _;
        let b64 = raw
            .strip_prefix("Basic ")
            .or_else(|| raw.strip_prefix("basic "))?
            .trim();
        if b64.is_empty() {
            return None;
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64))
            .ok()?;
        let utf8 = String::from_utf8(decoded).ok()?;
        let (u, p) = utf8.split_once(':')?;
        Some((u.to_string(), p.to_string()))
    }

    pub(super) fn path_allows_query_token(path: &str) -> bool {
        path == "/api/ws"
            || path == "/api/ws/events"
            || path == "/api/pty/ws"
            || (path.starts_with("/api/pty/") && path.ends_with("/ws"))
            || path == "/api/audio/transcribe-stream"
            || path == "/api/audio/speak-stream"
            || path == "/api/auth/bootstrap"
    }

    fn is_public_ui_asset_path(path: &str) -> bool {
        matches!(
            path,
            "/" | "/index.html"
                | "/dashboard"
                | "/dashboard.js"
                | "/favicon.ico"
                | "/favicon.svg"
        ) || path.starts_with("/css/")
            || path.starts_with("/js/")
            || path.starts_with("/vendor/")
            || path.starts_with("/assets/")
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
        let req_path = req.uri().path().to_string();
        let req_method = req.method().clone();
        let auth_mode = state.active_auth_mode();
        let expected_api_token = state.effective_api_token();

        let auth_header_raw = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let header_token = auth_header_raw
            .as_deref()
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let basic_creds = auth_header_raw
            .as_deref()
            .and_then(Self::parse_basic_auth_header);

        let allow_query = Self::path_allows_query_token(&req_path);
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

        let auth_secret_corrupt = state.has_undecryptable_auth_secret();
        let has_valid_header_token = header_token
            .as_deref()
            .is_some_and(|got| state.verify_api_token(got));
        let has_valid_query_token = query_token
            .as_deref()
            .is_some_and(|got| state.verify_api_token(got));
        let has_valid_raw_cookie = cookie_token
            .as_deref()
            .is_some_and(|got| state.verify_api_token(got));
        let has_valid_signed_session = !auth_secret_corrupt
            && cookie_token
                .as_deref()
                .is_some_and(|tok| state.verify_session_token(tok));
        let has_valid_basic = !auth_secret_corrupt
            && basic_creds
                .as_ref()
                .is_some_and(|(u, p)| state.verify_basic_credentials(u, p));

        // v0.5.8 (Audit F7): Kein stiller Default `"X-Forwarded-User"` mehr — `gateway.trusted_proxy_header`
        // muss im `self_hosted`-Modus explizit konfiguriert sein (Opt-in), damit lokale Prozesse ohne
        // Proxy-Setup den Header nicht spoofen können.
        let trusted_proxy_header = state
            .db
            .current()
            .get_config("gateway.trusted_proxy_header")
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        // Trusted-Proxy-Header wird AUSSCHLIESSLICH auf Loopback-Peers akzeptiert (Anti-Spoofing).
        let has_trusted_proxy_user = peer.ip().is_loopback()
            && auth_mode == "self_hosted"
            && trusted_proxy_header.as_deref().is_some_and(|hdr| {
                req.headers()
                    .get(hdr)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| !v.trim().is_empty())
            });

        // v0.5.8 (Audit F8): Fernwartungs-Endpunkte `/api/remote/installer.cmd` & `/api/remote/session`
        // akzeptieren KEIN Gateway-Master-Token per URL-Query mehr, sondern authentifizieren Remote-Clients
        // gezielt über ihr kurzlebiges Remote-Support-Einmal-Token (+ `Referrer-Policy: no-referrer`).
        let is_remote_onetime_path = req_method == axum::http::Method::GET
            && matches!(
                req_path.as_str(),
                "/api/remote/installer.cmd" | "/api/remote/session"
            );
        let has_valid_remote_onetime_token = if is_remote_onetime_path {
            if let Some(rtok) = req.uri().query().and_then(|q| {
                q.split('&').find_map(|kv| match kv.splitn(2, '=').collect::<Vec<_>>()[..] {
                    ["token", v] if !v.is_empty() => Some(v.to_string()),
                    _ => None,
                })
            }) {
                state.remote_manager.get_session(&rtok).await.is_some()
            } else {
                false
            }
        } else {
            false
        };

        let has_valid_auth = match auth_mode.as_str() {
            "session" => {
                has_valid_signed_session
                    || has_valid_header_token
                    || (req_path == "/api/auth/bootstrap" && has_valid_query_token)
            }
            "basic" => has_valid_basic || has_valid_signed_session,
            "self_hosted" => {
                has_trusted_proxy_user
                    || has_valid_signed_session
                    || has_valid_header_token
                    || has_valid_raw_cookie
                    || has_valid_query_token
            }
            // "token" | "cookie"
            _ => {
                has_valid_header_token
                    || has_valid_raw_cookie
                    || has_valid_signed_session
                    || has_valid_query_token
            }
        };
        let used_query_token =
            !has_valid_header_token && cookie_token.is_none() && has_valid_query_token;

        // Externe HMAC-signierte Webhook-Ingress-Endpunkte (prüfen eigene kryptografische Signatur im Handler).
        let is_login_post = req_method == axum::http::Method::POST && req_path == "/api/auth/login";
        // Sandboxed HTML-Artifact-Preview: 256-Bit-Capability-URL (64 Hex-Zeichen),
        // ausschließlich durch authentifiziertes POST /api/artifacts/preview-stage erstellt.
        // Nötig weil <iframe sandbox="allow-scripts"> ohne allow-same-origin kein SameSite=Strict-Cookie sendet.
        let is_staged_preview_render = req_method == axum::http::Method::GET
            && req_path
                .strip_prefix("/api/artifacts/preview-render/")
                .is_some_and(|tok| {
                    tok.len() == 64 && tok.chars().all(|c| c.is_ascii_hexdigit())
                });
        // v0.5.19: Statisch allowlistete Offline-Vorschau-Bibliotheken (read-only, ohne Nutzerdaten)
        // für <iframe sandbox="allow-scripts"> mit opaker `null`-Origin — geschützt durch 128-Bit-Boot-Nonce.
        let is_preview_static_lib = req_method == axum::http::Method::GET
            && req_path
                .strip_prefix("/api/artifacts/preview-libs/")
                .and_then(|rest| rest.split_once('/'))
                .is_some_and(|(nonce, file)| {
                    crate::web_ui::is_valid_preview_lib_request(nonce, file)
                });
        let is_signed_external_ingress = (req_method == axum::http::Method::GET
            && req_path == "/api/platforms/whatsapp_cloud/webhook")
            || (req_method == axum::http::Method::POST
                && (matches!(
                    req_path.as_str(),
                    "/api/platforms/slack/events"
                        | "/api/platforms/whatsapp_cloud/webhook"
                        | "/api/platforms/line/webhook"
                        | "/api/platforms/teams/messages"
                        | "/api/platforms/google_chat/events"
                        | "/api/platforms/bluebubbles/webhook"
                ) || req_path
                    .strip_prefix("/api/webhooks/")
                    .is_some_and(|route| {
                        !route.is_empty()
                            && !route.contains('/')
                            && !matches!(route, "routes" | "events" | "outbound")
                    })));

        if peer.ip().is_loopback() {
            // CSRF-/DNS-Rebinding-Schutz: gilt auch bei Cookie-Auth (nur expliziter Authorization: Bearer/Basic Header überspringt Origin-Checks).
            if !has_valid_header_token && !has_valid_basic && !is_signed_external_ingress {
                if let Some(host) = req.headers().get("host").and_then(|v| v.to_str().ok())
                    && !Self::is_allowed_loopback_host(host)
                {
                    return Self::forbidden_json(
                        "Forbidden: ungültiger Host-Header (DNS-Rebinding-Schutz)",
                    );
                }
                if !is_preview_static_lib {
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
                } else if let Some(origin) = req.headers().get("origin").and_then(|v| v.to_str().ok())
                    && origin.trim() != "null"
                    && !Self::is_allowed_local_origin(origin)
                {
                    return Self::forbidden_json(
                        "Forbidden: fremde Origin für Vorschau-Bibliothek blockiert",
                    );
                }
            }
            if is_login_post {
                if let Some(retry_after) = state.auth_rate_limit_retry_after(peer.ip()) {
                    return Self::too_many_requests_json(retry_after);
                }
                let resp = next.run(req).await;
                if resp.status() == axum::http::StatusCode::UNAUTHORIZED {
                    state.record_auth_failure(peer.ip());
                } else if resp.status().is_success() {
                    state.clear_auth_failures(peer.ip());
                }
                return resp;
            }
            if is_signed_external_ingress || is_staged_preview_render || is_preview_static_lib {
                return next.run(req).await;
            }
            if has_valid_remote_onetime_token {
                let mut resp = next.run(req).await;
                resp.headers_mut().insert(
                    axum::http::header::REFERRER_POLICY,
                    axum::http::HeaderValue::from_static("no-referrer"),
                );
                return resp;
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
            // RH-006 / v0.5.21: Externe Machine-to-Machine-Integrationsendpunkte (`/api/mcp/serve`
            // und `/api/integrations/langflow/trigger`) erfordern IMMER Gateway-Authentifizierung —
            // auch auf Loopback — damit unauthentifizierte lokale Prozesse keine Agent-Turns starten
            // oder Profil-Daten auslesen können.
            let mcp_http_requires_auth =
                req_path == "/api/mcp/serve" || req_path == "/api/integrations/langflow/trigger";
            let mode_enforces_loopback = matches!(auth_mode.as_str(), "basic" | "self_hosted")
                || mcp_http_requires_auth
                || require_loopback_token
                || auth_secret_corrupt;
            if auth_secret_corrupt || (mode_enforces_loopback && !has_valid_auth) {
                let loopback_token_only_gate = require_loopback_token
                    && !auth_secret_corrupt
                    && expected_api_token.is_some()
                    && !mcp_http_requires_auth
                    && !matches!(auth_mode.as_str(), "basic" | "self_hosted");
                if loopback_token_only_gate && req_method == axum::http::Method::GET {
                    if req_path == "/api/status" {
                        return axum::response::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(axum::body::Body::from(
                                json!({ "status": "healthy", "auth_required": true }).to_string(),
                            ))
                            .unwrap_or_default();
                    }
                    if Self::is_public_ui_asset_path(&req_path) {
                        return next.run(req).await;
                    }
                }
                if let Some(retry_after) = state.auth_rate_limit_retry_after(peer.ip()) {
                    return Self::too_many_requests_json(retry_after);
                }
                state.record_auth_failure(peer.ip());
                let mut builder = axum::response::Response::builder()
                    .status(401)
                    .header("content-type", "application/json");
                if auth_mode == "basic" {
                    builder = builder.header("www-authenticate", "Basic realm=\"Rainbow Hermes\"");
                }
                return builder
                    .body(axum::body::Body::from(
                        json!({ "ok": false, "error": "Unauthorized: Authentifizierung erforderlich", "mode": auth_mode }).to_string(),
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

        if is_login_post {
            if let Some(retry_after) = state.auth_rate_limit_retry_after(peer.ip()) {
                return Self::too_many_requests_json(retry_after);
            }
            let resp = next.run(req).await;
            if resp.status() == axum::http::StatusCode::UNAUTHORIZED {
                state.record_auth_failure(peer.ip());
            } else if resp.status().is_success() {
                state.clear_auth_failures(peer.ip());
            }
            return resp;
        }
        if is_preview_static_lib {
            if let Some(origin) = req.headers().get("origin").and_then(|v| v.to_str().ok())
                && origin.trim() != "null"
                && !Self::is_allowed_local_origin(origin)
            {
                let host_hdr = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .trim();
                let origin_host = origin
                    .trim()
                    .strip_prefix("https://")
                    .or_else(|| origin.trim().strip_prefix("http://"))
                    .unwrap_or("")
                    .trim_end_matches('/');
                if host_hdr.is_empty() || !origin_host.eq_ignore_ascii_case(host_hdr) {
                    return Self::forbidden_json(
                        "Forbidden: fremde Origin für Vorschau-Bibliothek blockiert",
                    );
                }
            }
            return next.run(req).await;
        }
        if is_signed_external_ingress || is_staged_preview_render {
            return next.run(req).await;
        }
        if has_valid_remote_onetime_token {
            let mut resp = next.run(req).await;
            resp.headers_mut().insert(
                axum::http::header::REFERRER_POLICY,
                axum::http::HeaderValue::from_static("no-referrer"),
            );
            return resp;
        }

        // Fail-Closed für Non-Loopback-Zugriffe: ohne konfiguriertes Token bzw. gültige Auth-Creds niemals öffnen!
        let auth_configured = !auth_secret_corrupt && state.is_auth_configured();
        if !auth_configured {
            return axum::response::Response::builder()
                .status(401)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "ok": false, "error": "Unauthorized: Non-Loopback-Zugriff erfordert ein gesetztes HERMES_GATEWAY_TOKEN" }).to_string(),
                ))
                .unwrap_or_default();
        }

        if has_valid_auth {
            // Bei Cookie-Auth auf Non-Loopback Cross-Site-CSRF ebenfalls abweisen.
            if !has_valid_header_token
                && !has_valid_basic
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
            if let Some(retry_after) = state.auth_rate_limit_retry_after(peer.ip()) {
                return Self::too_many_requests_json(retry_after);
            }
            state.record_auth_failure(peer.ip());
            let mut builder = axum::response::Response::builder()
                .status(401)
                .header("content-type", "application/json");
            if auth_mode == "basic" {
                builder = builder.header("www-authenticate", "Basic realm=\"Rainbow Hermes\"");
            }
            builder
                .body(axum::body::Body::from(
                    json!({ "ok": false, "error": "Unauthorized: fehlendes oder ungültiges API-Token", "mode": auth_mode }).to_string(),
                ))
                .unwrap_or_default()
        }
    }

    pub(crate) fn auth_rate_limit_retry_after(&self, ip: std::net::IpAddr) -> Option<u64> {
        self.auth_rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_blocked(ip)
    }

    pub(crate) fn record_auth_failure(&self, ip: std::net::IpAddr) {
        self.auth_rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(ip);
    }

    pub(crate) fn clear_auth_failures(&self, ip: std::net::IpAddr) {
        self.auth_rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear(ip);
    }

    fn too_many_requests_json(retry_after_secs: u64) -> axum::response::Response {
        axum::response::Response::builder()
            .status(429)
            .header("content-type", "application/json")
            .header("retry-after", retry_after_secs.to_string())
            .body(axum::body::Body::from(
                json!({
                    "ok": false,
                    "error": format!(
                        "Too Many Requests: zu viele fehlgeschlagene Auth-Versuche — bitte {retry_after_secs}s warten"
                    ),
                    "retry_after_secs": retry_after_secs
                })
                .to_string(),
            ))
            .unwrap_or_default()
    }

    /// F-15: Längen- und inhaltskonstanter Vergleich über SHA-256-Digests (kein Timing-/Längen-Orakel).
    pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
        use sha2::Digest as _;
        let da = sha2::Sha256::digest(a.as_bytes());
        let db = sha2::Sha256::digest(b.as_bytes());
        let mut diff: u8 = 0;
        for i in 0..32 {
            diff |= da[i] ^ db[i];
        }
        diff == 0
    }
}

fn write_loopback_token_file(token: &str) {
    let dir = hermes_state::StateDb::state_root_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("loopback.token");
    #[cfg(unix)]
    {
        // v0.5.8 (Audit F6): Atomare Erstellung direkt mit `0o600` (via `create_new` + `rename`)
        // statt `fs::write` + nachträglichem `chmod` — eliminiert das TOCTOU-Fenster unter Unix.
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let tmp_name = format!("loopback.token.tmp.{}", uuid::Uuid::new_v4());
        let tmp_path = dir.join(tmp_name);
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            if file.write_all(format!("{token}\n").as_bytes()).is_ok()
                && file.sync_all().is_ok()
            {
                drop(file);
                if std::fs::rename(&tmp_path, &path).is_err() {
                    let _ = std::fs::remove_file(&tmp_path);
                }
            } else {
                drop(file);
                let _ = std::fs::remove_file(&tmp_path);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(&path, format!("{token}\n"));
    }
}

/// Ensures a cryptographically strong loopback gateway token is provisioned and enabled by default.
///
/// - If `gateway.allow_unauthenticated_loopback` is `"true"` or `"1"`, returns `Ok(None)`.
/// - If `HERMES_GATEWAY_TOKEN` env var is non-empty, seeds `gateway.require_loopback_token = "true"`
///   if absent and returns `Ok(Some(env_tok))`.
/// - If `gateway.token` is already set and non-empty in `StateDb`, seeds
///   `gateway.require_loopback_token = "true"` if absent, writes `<state_root>/loopback.token`
///   (best-effort, `0o600` on Unix), and returns `Ok(Some(existing))`.
/// - Otherwise generates 32 random bytes via `ring::rand::SystemRandom`, hex-encodes (64 chars),
///   persists `gateway.token`, seeds `gateway.require_loopback_token = "true"` if absent,
///   writes `<state_root>/loopback.token`, and returns `Ok(Some(tok))`.
pub fn ensure_loopback_gateway_token(db: &hermes_state::StateDb) -> anyhow::Result<Option<String>> {
    use ring::rand::{SecureRandom as _, SystemRandom};

    let allow_unauth = db
        .get_config("gateway.allow_unauthenticated_loopback")?
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
    if allow_unauth {
        return Ok(None);
    }

    if let Ok(env_tok) = std::env::var("HERMES_GATEWAY_TOKEN") {
        let trimmed = env_tok.trim().to_string();
        if !trimmed.is_empty() {
            let _ = db.seed_config_if_absent("gateway.require_loopback_token", "true")?;
            return Ok(Some(trimmed));
        }
    }

    if let Some(existing) = db
        .get_config("gateway.token")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let _ = db.seed_config_if_absent("gateway.require_loopback_token", "true")?;
        write_loopback_token_file(&existing);
        return Ok(Some(existing));
    }

    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("CSPRNG entropy unavailable for loopback gateway token"))?;
    let mut tok = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut tok, "{b:02x}");
    }
    db.set_config("gateway.token", &tok)?;
    let _ = db.seed_config_if_absent("gateway.require_loopback_token", "true")?;
    write_loopback_token_file(&tok);
    Ok(Some(tok))
}

#[cfg(test)]
mod token_gate_tests {
    use super::*;
    use axum::extract::ConnectInfo;

    async fn spawn_peer_router(
        state: AppState,
        peer_ip: [u8; 4],
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = crate::GatewayServer::create_router(state).layer(axum::middleware::from_fn(
            move |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                req.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::from((
                    peer_ip,
                    42000,
                ))));
                next.run(req).await
            },
        ));
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, router.into_make_service()).await;
        });
        (format!("http://127.0.0.1:{port}"), h)
    }

    #[tokio::test]
    async fn token_gate_db_token_fallback_cookie_session_basic_and_self_hosted_work() {
        use base64::Engine as _;

        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("gateway.token", "db-secret-tok").unwrap();
        db.set_config("gateway.basic_user", "admin").unwrap();
        db.set_config("gateway.basic_password", "hunter2").unwrap();

        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        let remote = Arc::new(crate::RemoteSessionManager::new());
        let state = AppState::new(agent, Arc::clone(&db), remote, 0);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1) DB gateway.token fallback + POST /api/auth/login (cookie mode)
        db.set_config("gateway.auth_mode", "cookie").unwrap();
        let (lan_base, h_lan) = spawn_peer_router(state.clone(), [10, 0, 0, 5]).await;
        assert_eq!(
            client.get(format!("{lan_base}/api/status")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        let login_resp = client
            .post(format!("{lan_base}/api/auth/login"))
            .json(&json!({ "token": "db-secret-tok" }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
        let set_cookie = login_resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"));
        let cookie_kv = set_cookie.split(';').next().unwrap().to_string();
        assert_eq!(
            client
                .get(format!("{lan_base}/api/status"))
                .header(reqwest::header::COOKIE, &cookie_kv)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        // 2) Session mode: raw unsigned cookie MUST fail; signed v1.<exp>.<mac> succeeds; expired/forged rejected
        db.set_config("gateway.auth_mode", "session").unwrap();
        assert_eq!(
            client
                .get(format!("{lan_base}/api/status"))
                .header(reqwest::header::COOKIE, "hermes_session=db-secret-tok")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        let boot = client
            .get(format!("{lan_base}/api/auth/bootstrap?token=db-secret-tok"))
            .send()
            .await
            .unwrap();
        assert_eq!(boot.status(), reqwest::StatusCode::FOUND);
        let signed_cookie = boot
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert!(signed_cookie.starts_with("hermes_session=v1."));
        assert_eq!(
            client
                .get(format!("{lan_base}/api/status"))
                .header(reqwest::header::COOKIE, &signed_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert!(!state.verify_session_token("v1.1.bad_sig"));
        assert!(!state.verify_session_token(&format!("{}x", signed_cookie.trim_start_matches("hermes_session="))));

        // 3) Self-hosted mode (Audit F7): Without explicit `gateway.trusted_proxy_header`,
        //    `X-Forwarded-User` MUST be rejected even on loopback (401); once explicitly
        //    configured, loopback trusted proxy passes (200) while LAN spoof stays 401.
        db.set_config("gateway.auth_mode", "self_hosted").unwrap();
        assert_eq!(
            client
                .get(format!("{lan_base}/api/status"))
                .header("X-Forwarded-User", "spoofed-admin")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        let (lo_base, h_lo) = spawn_peer_router(state.clone(), [127, 0, 0, 1]).await;
        assert_eq!(
            client.get(format!("{lo_base}/api/status")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        // No silent default `X-Forwarded-User`!
        assert_eq!(
            client
                .get(format!("{lo_base}/api/status"))
                .header("X-Forwarded-User", "alice")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        // Explicitly configure trusted proxy header -> loopback passes, LAN stays blocked.
        db.set_config("gateway.trusted_proxy_header", "X-Forwarded-User")
            .unwrap();
        assert_eq!(
            client
                .get(format!("{lan_base}/api/status"))
                .header("X-Forwarded-User", "spoofed-admin")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        h_lan.abort();
        assert_eq!(
            client
                .get(format!("{lo_base}/api/status"))
                .header("X-Forwarded-User", "alice")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        // Audit F8: Gateway master token MUST NOT be accepted as `?token=` on `/api/remote/*`
        assert!(!AppState::path_allows_query_token("/api/remote/installer.cmd"));
        assert!(!AppState::path_allows_query_token("/api/remote/session"));

        // 4) Basic mode: enforces even on loopback with WWW-Authenticate, accepts valid Basic + login
        db.set_config("gateway.auth_mode", "basic").unwrap();
        let unauth_basic = client.get(format!("{lo_base}/api/status")).send().await.unwrap();
        assert_eq!(unauth_basic.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert!(unauth_basic.headers().contains_key("www-authenticate"));

        let b64 = base64::engine::general_purpose::STANDARD.encode("admin:hunter2");
        assert_eq!(
            client
                .get(format!("{lo_base}/api/status"))
                .header(reqwest::header::AUTHORIZATION, format!("Basic {b64}"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let bad_login = client
            .post(format!("{lo_base}/api/auth/login"))
            .json(&json!({ "username": "admin", "password": "wrong" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_login.status(), reqwest::StatusCode::UNAUTHORIZED);
        let good_login = client
            .post(format!("{lo_base}/api/auth/login"))
            .json(&json!({ "username": "admin", "password": "hunter2" }))
            .send()
            .await
            .unwrap();
        assert_eq!(good_login.status(), reqwest::StatusCode::OK);
        h_lo.abort();
    }

    #[tokio::test]
    async fn loopback_require_token_fails_closed_when_token_missing_or_undecryptable() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("loopback_fail_closed.db");
        let db = Arc::new(StateDb::open(&db_path).unwrap());
        db.set_config("gateway.require_loopback_token", "true").unwrap();

        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        let remote = Arc::new(crate::RemoteSessionManager::new());
        let mut state = AppState::new(agent, Arc::clone(&db), remote, 0);
        state.api_token = None;

        assert!(!state.is_auth_configured());
        let (lo_base, h_lo) = spawn_peer_router(state.clone(), [127, 0, 0, 1]).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1) require_loopback_token=true with NO token configured MUST return 401 (never bypass)
        assert_eq!(
            client.get(format!("{lo_base}/api/status")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client.get(format!("{lo_base}/api/auth/bootstrap")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 2) Inject undecryptable `enc:...` ciphertext in `gateway.token` (even with require_loopback_token=false
        //    and session_secret present): loopback, bootstrap, and login MUST all fail closed (401)!
        db.set_config("gateway.require_loopback_token", "false").unwrap();
        db.set_config("gateway.auth_mode", "session").unwrap();
        db.set_config("gateway.session_secret", "valid-hmac-secret").unwrap();
        db.set_config("gateway.token", "enc:aead:v1:corrupted!!!").unwrap();
        // Re-open DB so cache reflects the corrupted encrypted row
        let db2 = Arc::new(StateDb::open(&db_path).unwrap());
        assert!(db2.is_config_undecryptable("gateway.token"));
        let agent2 = Arc::new(AgentLoop::new(Arc::clone(&db2)));
        let mut state2 = AppState::new(agent2, Arc::clone(&db2), Arc::new(crate::RemoteSessionManager::new()), 0);
        state2.api_token = None;
        assert!(!state2.is_auth_configured());

        let (lo_corrupt, h_corrupt) = spawn_peer_router(state2, [127, 0, 0, 1]).await;
        assert_eq!(
            client.get(format!("{lo_corrupt}/api/status")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        let boot_corrupt = client
            .get(format!("{lo_corrupt}/api/auth/bootstrap"))
            .send()
            .await
            .unwrap();
        assert_eq!(boot_corrupt.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert!(!boot_corrupt.headers().contains_key(reqwest::header::SET_COOKIE));

        h_lo.abort();
        h_corrupt.abort();
    }

    #[tokio::test]
    async fn is_auth_configured_checks_actual_credentials_per_mode() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        let mut state = AppState::new(agent, Arc::clone(&db), Arc::new(crate::RemoteSessionManager::new()), 0);
        state.api_token = None;

        // token mode without token -> false
        assert!(!state.is_auth_configured());

        // basic mode with empty credentials -> false; only true when BOTH user and password exist
        db.set_config("gateway.auth_mode", "basic").unwrap();
        assert!(!state.is_auth_configured());
        db.set_config("gateway.basic_user", "admin").unwrap();
        assert!(!state.is_auth_configured());
        db.set_config("gateway.basic_password", "secret").unwrap();
        assert!(state.is_auth_configured());

        // session mode -> requires session_hmac_key (session_secret, token, or basic_password)
        db.delete_config("gateway.basic_password").unwrap();
        db.set_config("gateway.auth_mode", "session").unwrap();
        assert!(!state.is_auth_configured());
        db.set_config("gateway.session_secret", "hmac-key").unwrap();
        assert!(state.is_auth_configured());

        // self_hosted mode -> requires explicit trusted_proxy_header or effective_api_token
        db.delete_config("gateway.session_secret").unwrap();
        db.set_config("gateway.auth_mode", "self_hosted").unwrap();
        assert!(!state.is_auth_configured());
        db.set_config("gateway.trusted_proxy_header", "Remote-User").unwrap();
        assert!(state.is_auth_configured());
    }

    #[tokio::test]
    async fn audit_s1_auth_rate_limiter_blocks_login_bruteforce_with_429_and_s6_python_script_pins_sha256() {
        // 1. Audit-S6: Verified Python fallback script pins SHA-256 + Authenticode + isolated temp dir
        let py_script = crate::gateway_server::system_api::build_verified_python_install_script();
        assert!(py_script.contains(crate::gateway_server::system_api::PYTHON_31411_AMD64_SHA256));
        assert!(py_script.contains("Get-FileHash"));
        assert!(py_script.contains("Get-AuthenticodeSignature"));
        assert!(py_script.contains("Python Software Foundation"));
        assert!(py_script.contains("[Guid]::NewGuid()"));
        assert!(py_script.contains("finally"));

        // 2. Audit-S1: Per-IP login rate limiter blocks brute-force after 10 failures with HTTP 429 + Retry-After
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("gateway.token", "real-secret-token").unwrap();
        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        let state = AppState::new(
            agent,
            Arc::clone(&db),
            Arc::new(crate::RemoteSessionManager::new()),
            0,
        );
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let (base_attacker, h_att) = spawn_peer_router(state.clone(), [203, 0, 113, 9]).await;
        let (base_other, h_oth) = spawn_peer_router(state, [203, 0, 113, 10]).await;

        for attempt in 0..10 {
            let r = client
                .post(format!("{base_attacker}/api/auth/login"))
                .json(&json!({ "token": format!("wrong-{attempt}") }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "attempt {attempt} should return 401"
            );
        }

        // 11th attempt from same IP (even with correct token) MUST be rate-limited with 429 + Retry-After
        let blocked = client
            .post(format!("{base_attacker}/api/auth/login"))
            .json(&json!({ "token": "real-secret-token" }))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert!(blocked.headers().contains_key(reqwest::header::RETRY_AFTER));

        // Unrelated peer IP is NOT blocked and succeeds cleanly with 200 OK
        let other_ok = client
            .post(format!("{base_other}/api/auth/login"))
            .json(&json!({ "token": "real-secret-token" }))
            .send()
            .await
            .unwrap();
        assert_eq!(other_ok.status(), reqwest::StatusCode::OK);

        h_att.abort();
        h_oth.abort();
    }
}

