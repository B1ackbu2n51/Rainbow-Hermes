//! Phase 3: Chat-Plattform-Runtimes (Telegram/Discord/Slack).
//!
//! Bot-Loop-Framework: normalisiert eingehende Plattform-Messages, routet sie an
//! Agent-Sessions (1 Chat = 1 Session), relayt die Antworten zurück und schreibt
//! das Delivery-Ledger in `hermes-state` mit.
//!
//! Abhängigkeitsrichtung: hermes-platforms → hermes-agent (AgentLoop für den Runner).
//! Die Agent-Tools `send_message`/`react_to_message` nutzen umgekehrt die
//! Platform-Sender-Registry in hermes-agent — kein Zirkel.

pub mod bluebubbles;
pub mod discord;
pub mod email;
pub mod google_chat;
pub mod irc;
pub mod line;
pub mod matrix;
pub mod mattermost;
pub mod ntfy;
pub mod signal;
pub mod simplex;
pub mod slack;
pub mod teams;
pub mod telegram;
pub mod whatsapp;
pub mod whatsapp_cloud;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;

use hermes_agent::{AgentLoop, emit_agent_event};
use hermes_state::StateDb;

/// Normalisiertes eingehendes Plattform-Message (plattform-unabhängig).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlatformMessage {
    /// "telegram" | "discord" | "slack"
    pub platform: String,
    /// Konversations-ID auf der Plattform.
    pub chat_id: String,
    pub user_id: String,
    pub username: Option<String>,
    pub text: String,
    /// Optional: ID des referenzierten Messages (für Reactions/Reply-Tracking).
    pub reply_to_message_id: Option<String>,
    /// Unix-Sekunden.
    pub timestamp: f64,
}

impl PlatformMessage {
    /// Session-ID für dieses Chat (1 Chat = 1 Agent-Session).
    pub fn session_id(&self) -> String {
        format!("{}:{}", self.platform, self.chat_id)
    }
}

/// Adapter-Trait für eine Plattform-Runtime.
#[async_trait]
pub trait PlatformAdapter: Send + Sync {
    /// Plattform-Name ("telegram" | "discord" | "slack").
    fn name(&self) -> &'static str;

    /// Startet den Empfangs-Loop (Long-Polling / Gateway-WS / Events-API).
    /// Läuft, bis der Task abgebrochen wird.
    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>);

    /// Sendet eine Nachricht in ein Chat. Liefert die plattformspezifische Message-ID zurück.
    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String>;

    /// Setzt eine Reaction auf ein Message (Default: nicht unterstützt).
    async fn react(&self, _chat_id: &str, _message_id: &str, _emoji: &str) -> Result<(), String> {
        Err("Reactions werden von dieser Plattform nicht unterstützt".to_string())
    }
}

const PAIRING_NOTICE_COOLDOWN: Duration = Duration::from_secs(600);
const MAX_PAIRING_COOLDOWN_ENTRIES: usize = 1024;

/// Bounded FIFO deduplication cache for webhook event IDs and polling message IDs.
pub(crate) struct BoundedDedupCache {
    order: VecDeque<String>,
    set: HashSet<String>,
    capacity: usize,
}

impl BoundedDedupCache {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            order: VecDeque::with_capacity(cap.min(256)),
            set: HashSet::with_capacity(cap.min(256)),
            capacity: cap,
        }
    }

    /// Returns `true` if `id` was not recently seen (and records it), or `false` if duplicate.
    /// Empty IDs are not deduplicated and return `true`.
    pub(crate) fn check_and_insert(&mut self, id: &str) -> bool {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return true;
        }
        if self.set.contains(trimmed) {
            return false;
        }
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        let owned = trimmed.to_string();
        self.set.insert(owned.clone());
        self.order.push_back(owned);
        true
    }
}

struct PairingCooldownMap {
    map: HashMap<(String, String), Instant>,
    order: VecDeque<((String, String), Instant)>,
}

impl PairingCooldownMap {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn allow_notice(&mut self, platform: &str, user_id: &str, now: Instant) -> bool {
        while let Some((front_key, front_ts)) = self.order.front() {
            if now.saturating_duration_since(*front_ts) >= PAIRING_NOTICE_COOLDOWN {
                let (k, ts) = self.order.pop_front().expect("front exists");
                if self.map.get(&k) == Some(&ts) {
                    self.map.remove(&k);
                }
            } else {
                let _ = front_key;
                break;
            }
        }
        let key = (platform.trim().to_ascii_lowercase(), user_id.trim().to_string());
        if let Some(&last) = self.map.get(&key)
            && now.saturating_duration_since(last) < PAIRING_NOTICE_COOLDOWN
        {
            return false;
        }
        while self.map.len() >= MAX_PAIRING_COOLDOWN_ENTRIES {
            let Some((k, ts)) = self.order.pop_front() else {
                self.map.clear();
                break;
            };
            if self.map.get(&k) == Some(&ts) {
                self.map.remove(&k);
            }
        }
        self.map.insert(key.clone(), now);
        self.order.push_back((key, now));
        true
    }
}

fn is_ntfy_shared_topic_id(platform: &str, user_id: &str) -> bool {
    if !platform.trim().eq_ignore_ascii_case("ntfy") {
        return false;
    }
    let u = user_id.trim();
    strip_ascii_prefix_ignore_case(u, "ntfy:").is_some()
        || strip_ascii_prefix_ignore_case(u, "ntfy-anon:").is_some()
}

/// BotRunner: konsumiert eingehende Messages, führt Agent-Turns in der Chat-Session aus
/// und relayt die Antwort zurück (Delivery-Ledger wird mitgeschrieben).
pub struct BotRunner {
    db: Arc<StateDb>,
    agent: Arc<AgentLoop>,
    adapters: Mutex<HashMap<String, Arc<dyn PlatformAdapter>>>,
    inbound_tx: tokio::sync::mpsc::UnboundedSender<PlatformMessage>,
    inbound_rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<PlatformMessage>>>,
    pairing_cooldowns: Mutex<PairingCooldownMap>,
}

impl BotRunner {
    pub fn new(db: Arc<StateDb>, agent: Arc<AgentLoop>) -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            db,
            agent,
            adapters: Mutex::new(HashMap::new()),
            inbound_tx: tx,
            inbound_rx: Mutex::new(Some(rx)),
            pairing_cooldowns: Mutex::new(PairingCooldownMap::new()),
        }
    }

    /// Registriert einen Adapter (idempotent pro Plattform-Name).
    pub fn add_adapter(&self, adapter: Arc<dyn PlatformAdapter>) {
        self.adapters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(adapter.name().to_string(), adapter);
    }

    /// Pushed ein Message in die Pipeline (genutzt von der Slack-Events-API-Route).
    pub fn push_message(&self, msg: PlatformMessage) {
        let _ = self.inbound_tx.send(msg);
    }

    /// Startet für alle registrierten Adapter den Empfangs-Loop + einen Consumer-Task.
    /// Liefert die Task-Handles zurück (für Stop/Reload). Zweiter Aufruf liefert leere Liste.
    pub fn start(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let rx = match self
            .inbound_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            Some(rx) => rx,
            None => return Vec::new(), // bereits gestartet
        };

        // Adapter-Arcs klonen (billig), damit der Mutex-Guard nicht über die Iteration lebt.
        let adapters: Vec<Arc<dyn PlatformAdapter>> = self
            .adapters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();

        let mut handles = Vec::new();
        for adapter in adapters {
            let tx = self.inbound_tx.clone();
            handles.push(tokio::spawn(async move {
                adapter.run(tx).await;
            }));
        }

        // Consumer: eingehende Messages → Authorization/Pairing → Stop/Live-Steer oder paralleler Session-Turn.
        let runner = Arc::clone(self);
        let mut rx = rx;
        handles.push(tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if !runner.authorize_or_pair(&msg).await {
                    continue;
                }
                let session_id = msg.session_id();
                let trimmed = msg.text.trim();
                if trimmed.eq_ignore_ascii_case("/stop") || trimmed.eq_ignore_ascii_case("/abort") {
                    let stopped = hermes_agent::request_abort(&session_id);
                    if stopped {
                        let r = Arc::clone(&runner);
                        let platform = msg.platform.clone();
                        let chat_id = msg.chat_id.clone();
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(15),
                                r.send(&platform, &chat_id, "⏹️ Gestoppt."),
                            )
                            .await;
                        });
                    }
                    continue;
                }
                if hermes_agent::is_turn_active(&session_id) {
                    let configs = runner.db.get_all_configs().unwrap_or_default();
                    let live_steer_allowed = config_bool(
                        &configs,
                        &format!("messaging.{}.allow_live_steer", msg.platform),
                    ) || config_bool(&configs, "messaging.allow_live_steer");
                    if live_steer_allowed {
                        let (interrupt, raw_steer_text) =
                            if let Some(rest) = trimmed.strip_prefix("/steer! ") {
                                (true, rest.trim())
                            } else if let Some(rest) = trimmed.strip_prefix('!') {
                                (true, rest.trim())
                            } else {
                                (false, msg.text.as_str())
                            };
                        // Cap platform live-steer length (4096 chars) to limit prompt-injection / token flooding.
                        let steer_text: String = raw_steer_text.chars().take(4096).collect();
                        if !steer_text.is_empty()
                            && hermes_agent::steer_turn_with_options(
                                &session_id,
                                steer_text,
                                Vec::new(),
                                interrupt,
                            )
                        {
                            emit_agent_event(json!({
                                "type": "platform_message",
                                "session_id": session_id,
                                "platform": msg.platform,
                                "chat_id": msg.chat_id,
                                "user": msg.username.clone().unwrap_or_else(|| msg.user_id.clone()),
                                "steered": true,
                                "interrupt": interrupt,
                                "text_preview": msg.text.chars().take(200).collect::<String>(),
                                "timestamp": chrono::Utc::now().to_rfc3339()
                            }));
                            continue;
                        }
                    } else {
                        tracing::info!(
                            "platform live-steer ignored (messaging.{}.allow_live_steer=false) for {}",
                            msg.platform,
                            session_id
                        );
                        continue;
                    }
                }
                let r = Arc::clone(&runner);
                tokio::spawn(async move {
                    r.handle_authorized_message(msg).await;
                });
            }
        }));

        // Hintergrund-Retry-Worker für fehlgeschlagene Delivery-Ledger-Einträge (letzte 60 Min).
        let retry_runner = Arc::clone(self);
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Ok(pending) = retry_runner.db.list_retryable_platform_deliveries(3600.0, 20) {
                    for d in pending {
                        if retry_runner.send(&d.platform, &d.chat_id, &d.content).await.is_ok() {
                            let _ = retry_runner.db.finish_platform_delivery(&d.id, true, None);
                        }
                    }
                }
            }
        }));

        handles
    }

    /// Prüft Allowlist, Open-Access oder DB-Pairing (Fail-Closed, Anti-Spoofing & Anti-Backscatter).
    async fn authorize_or_pair(&self, msg: &PlatformMessage) -> bool {
        let uid = msg.user_id.trim();
        if uid.is_empty() {
            return false;
        }
        let configs = self.db.get_all_configs().unwrap_or_default();
        let allowlist = configured_allowlist_entries(&configs, &msg.platform);
        if !allowlist.is_empty() {
            let allowed = is_platform_sender_authorized(
                &self.db,
                &msg.platform,
                uid,
                msg.username.as_deref(),
            );
            if !allowed {
                tracing::info!(
                    "platform message ignored (allowlist): {} from {}",
                    msg.platform,
                    uid
                );
            }
            return allowed;
        }

        if is_platform_sender_authorized(
            &self.db,
            &msg.platform,
            uid,
            msg.username.as_deref(),
        ) {
            return true;
        }

        // Niemals einen geteilten Topic-Pairing-Code für anonyme/synthetische ntfy-Topics erzeugen.
        if is_ntfy_shared_topic_id(&msg.platform, uid) {
            tracing::warn!(
                "ntfy anonymous/shared topic message rejected without pairing ({uid})"
            );
            return false;
        }

        if let Ok(rec) = self.db.get_or_create_pairing_code(
            &msg.platform,
            uid,
            &msg.chat_id,
            msg.username.as_deref(),
        ) {
            emit_agent_event(json!({
                "type": "platform_pairing_requested",
                "session_id": msg.session_id(),
                "platform": msg.platform,
                "user_id": uid,
                "chat_id": msg.chat_id,
                "code": rec.code,
                "timestamp": chrono::Utc::now().to_rfc3339()
            }));
            // Kein SMTP-Backscatter an beliebige fremde Absender auf `email`, außer explizit opt-in.
            let should_send_pairing_reply = !msg.platform.eq_ignore_ascii_case("email")
                || config_bool(&configs, "email.pairing_reply");
            if should_send_pairing_reply {
                let allow_notice = self
                    .pairing_cooldowns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .allow_notice(&msg.platform, uid, Instant::now());
                if allow_notice {
                    let adapter_opt = self
                        .adapters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(msg.platform.as_str())
                        .cloned();
                    if let Some(adapter) = adapter_opt {
                        let chat_id = msg.chat_id.clone();
                        let notice = format!(
                            "🔐 Pairing erforderlich (Fail-Closed).\nDein Pairing-Code lautet: `{}`\nBitte in der Rusty-Hermes UI oder via `POST /api/platforms/pairings/{}/approve` freigeben.",
                            rec.code, rec.code
                        );
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(15),
                                adapter.send(&chat_id, &notice),
                            )
                            .await;
                        });
                    }
                }
            }
        }
        false
    }

    /// Verarbeitet ein autorisiertes Message: Session sicherstellen, Agent-Turn, Antwort relayen.
    async fn handle_authorized_message(&self, msg: PlatformMessage) {
        let session_id = msg.session_id();

        // Event für die Desktop-UI (WS-Broadcast via Gateway-Hook).
        emit_agent_event(json!({
            "type": "platform_message",
            "session_id": session_id,
            "platform": msg.platform,
            "chat_id": msg.chat_id,
            "user": msg.username.clone().unwrap_or_else(|| msg.user_id.clone()),
            "text_preview": msg.text.chars().take(200).collect::<String>(),
            "timestamp": chrono::Utc::now().to_rfc3339()
        }));

        // Session sicherstellen (create_session ist bei bestehender ID ein no-op-Fehler → ignorieren)
        let _ = self.db.create_session(&session_id, &msg.platform, None);

        match self.agent.run_turn(&session_id, &msg.text).await {
            Ok(out) => {
                if out.aborted || out.response.trim().is_empty() {
                    return;
                }
                let adapters = self
                    .adapters
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(adapter) = adapters.get(msg.platform.as_str()) {
                    // Delivery-Ledger: pending → delivered/failed
                    let delivery_id = match self.db.record_platform_delivery(
                        &msg.platform,
                        &msg.chat_id,
                        Some(&msg.user_id),
                        &out.response,
                    ) {
                        Ok(id) => id,
                        Err(e) => {
                            tracing::error!("platform ledger record failed: {}", e);
                            return;
                        }
                    };
                    match adapter.send(&msg.chat_id, &out.response).await {
                        Ok(platform_msg_id) => {
                            let _ = self.db.finish_platform_delivery(&delivery_id, true, None);
                            emit_agent_event(json!({
                                "type": "platform_delivered",
                                "session_id": session_id,
                                "platform": msg.platform,
                                "chat_id": msg.chat_id,
                                "message_id": platform_msg_id,
                                "timestamp": chrono::Utc::now().to_rfc3339()
                            }));
                        }
                        Err(e) => {
                            let _ = self
                                .db
                                .finish_platform_delivery(&delivery_id, false, Some(&e));
                            tracing::error!("platform send failed ({}): {}", msg.platform, e);
                        }
                    }
                } else {
                    tracing::warn!("kein Adapter für Plattform '{}' registriert", msg.platform);
                }
            }
            Err(e) => {
                tracing::error!("Agent-Turn für {} fehlgeschlagen: {}", session_id, e);
            }
        }
    }

    /// Sendet eine Nachricht über einen registrierten Adapter (für das send_message-Tool).
    pub async fn send(
        &self,
        platform: &str,
        chat_id: &str,
        content: &str,
    ) -> Result<String, String> {
        let adapters = self
            .adapters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match adapters.get(platform) {
            Some(adapter) => adapter.send(chat_id, content).await,
            None => Err(format!(
                "Plattform '{}' ist nicht aktiv (kein Adapter registriert)",
                platform
            )),
        }
    }

    /// Setzt eine Reaction über einen registrierten Adapter (für das react_to_message-Tool).
    pub async fn react(
        &self,
        platform: &str,
        chat_id: &str,
        message_id: &str,
        emoji: &str,
    ) -> Result<(), String> {
        let adapters = self
            .adapters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match adapters.get(platform) {
            Some(adapter) => adapter.react(chat_id, message_id, emoji).await,
            None => Err(format!(
                "Plattform '{}' ist nicht aktiv (kein Adapter registriert)",
                platform
            )),
        }
    }

    /// Namen aller registrierten Plattformen.
    pub fn registered_platforms(&self) -> Vec<String> {
        self.adapters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn is_uuid_like(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn normalize_phone_identifier(s: &str) -> Option<String> {
    let stripped: String = s
        .trim()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '(' | ')'))
        .collect();
    let digits = stripped.strip_prefix('+').unwrap_or(&stripped);
    if digits.len() >= 6 && digits.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("+{digits}"))
    } else {
        None
    }
}

/// Kanonisiert Telefonnummern, JIDs (`@s.whatsapp.net`, `@c.us`, `:device`), iMessage-Handles
/// (`iMessage;-;...`), Signal-UUIDs und Plattform-Präfixe einheitlich für Adapter & `BotRunner`.
pub(crate) fn canonicalize_messaging_address(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        let mut changed = false;
        for prefix in [
            "whatsapp_cloud:",
            "whatsapp:",
            "signal:",
            "bluebubbles:",
            "imessage:",
            "tel:",
        ] {
            if let Some(rest) = strip_ascii_prefix_ignore_case(s, prefix) {
                s = rest.trim();
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    if s.contains(';') {
        s = s.rsplit(';').next().unwrap_or(s).trim();
    }
    if is_uuid_like(s) {
        return s.to_ascii_lowercase();
    }
    if let Some((user_part, domain)) = s.split_once('@') {
        let user_trimmed = user_part.trim();
        let dom_trimmed = domain.trim();
        if dom_trimmed.eq_ignore_ascii_case("s.whatsapp.net")
            || dom_trimmed.eq_ignore_ascii_case("c.us")
        {
            let base = user_trimmed.split(':').next().unwrap_or(user_trimmed).trim();
            if let Some(p) = normalize_phone_identifier(base) {
                return p;
            }
            return base.to_ascii_lowercase();
        }
        if dom_trimmed.eq_ignore_ascii_case("lid") {
            let base = user_trimmed.split(':').next().unwrap_or(user_trimmed).trim();
            return format!("{}@lid", base.to_ascii_lowercase());
        }
        return format!(
            "{}@{}",
            user_trimmed.to_ascii_lowercase(),
            dom_trimmed.to_ascii_lowercase()
        );
    }
    let base = if let Some((before_colon, after_colon)) = s.split_once(':')
        && !after_colon.is_empty()
        && after_colon.bytes().all(|b| b.is_ascii_digit())
    {
        before_colon.trim()
    } else {
        s
    };
    if let Some(p) = normalize_phone_identifier(base) {
        p
    } else {
        base.to_ascii_lowercase()
    }
}

/// Liest konfigurierte Allowlist-Einträge aus DB-Configs (`messaging.<p>.allowlist`,
/// `<p>.allowed_users`, `<p>.allowed_senders`, `<p>.allow_from`) sowie optionalen Env-Vars.
pub fn configured_allowlist_entries(
    configs: &std::collections::HashMap<String, String>,
    platform: &str,
) -> Vec<String> {
    let p = platform.trim().to_ascii_lowercase();
    if p.is_empty() {
        return Vec::new();
    }
    let config_keys = [
        format!("messaging.{p}.allowlist"),
        format!("{p}.allowed_users"),
        format!("{p}.allowed_senders"),
        format!("{p}.allow_from"),
    ];
    let env_prefix = p.to_ascii_uppercase().replace('-', "_");
    let env_keys = [
        format!("{env_prefix}_ALLOWED_USERS"),
        format!("{env_prefix}_ALLOWED_SENDERS"),
        format!("{env_prefix}_ALLOW_FROM"),
    ];

    let mut out = Vec::new();
    let mut push_raw = |raw: &str| {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    };

    for key in &config_keys {
        if let Some(raw) = configs.get(key) {
            push_raw(raw);
        }
    }
    for env_key in &env_keys {
        if let Ok(raw) = std::env::var(env_key) {
            push_raw(&raw);
        }
    }
    out
}

/// Gemeinsame Fail-Closed-Autorisierungsprüfung für eingehende Plattform-Nachrichten
/// UND Inline-Callbacks (z. B. Telegram `callback_query`-Approvals).
pub fn is_platform_sender_authorized(
    db: &StateDb,
    platform: &str,
    user_id: &str,
    username: Option<&str>,
) -> bool {
    let uid = user_id.trim();
    if uid.is_empty() {
        return false;
    }
    let p = platform.trim().to_ascii_lowercase();
    let configs = db.get_all_configs().unwrap_or_default();

    // Synthetische/anonyme ntfy-Topic-IDs niemals per Einzel-User-Allowlist oder Pairing öffnen.
    if is_ntfy_shared_topic_id(&p, uid) {
        return config_bool(&configs, "ntfy.allow_anonymous_topic")
            && config_bool(&configs, "messaging.ntfy.open_access");
    }

    let entries = configured_allowlist_entries(&configs, &p);
    if !entries.is_empty() {
        let uname = username.unwrap_or("").trim();
        let canon_msg_uid = match p.as_str() {
            "signal" | "whatsapp" | "whatsapp_cloud" | "bluebubbles" => {
                Some(canonicalize_messaging_address(uid))
            }
            _ => None,
        };
        let canon_email_uid = if p == "email" {
            Some(
                email::extract_canonical_email_addr(uid)
                    .unwrap_or_else(|_| uid.to_string()),
            )
        } else {
            None
        };
        return entries.iter().any(|raw_entry| {
            let e = raw_entry.trim();
            if e.is_empty() {
                return false;
            }
            if e == uid {
                return true;
            }
            match p.as_str() {
                "email" => {
                    let entry_addr = email::extract_canonical_email_addr(e)
                        .unwrap_or_else(|_| e.to_string());
                    canon_email_uid
                        .as_deref()
                        .is_some_and(|u| entry_addr.eq_ignore_ascii_case(u))
                }
                "matrix" => {
                    let e_clean = strip_ascii_prefix_ignore_case(e, "matrix:")
                        .unwrap_or(e)
                        .trim();
                    let u_clean = strip_ascii_prefix_ignore_case(uid, "matrix:")
                        .unwrap_or(uid)
                        .trim();
                    e_clean.eq_ignore_ascii_case(u_clean)
                }
                "irc" => {
                    let e_clean = strip_ascii_prefix_ignore_case(e, "irc:")
                        .unwrap_or(e)
                        .trim();
                    if e_clean.contains('!') || e_clean.contains('@') {
                        (!uname.is_empty()
                            && (uname.contains('!') || uname.contains('@'))
                            && e_clean.eq_ignore_ascii_case(uname))
                            || e_clean.eq_ignore_ascii_case(uid)
                    } else {
                        let uid_nick = uid.split('!').next().unwrap_or(uid).trim();
                        e_clean.eq_ignore_ascii_case(uid_nick)
                    }
                }
                "google_chat" => {
                    let e_clean = strip_ascii_prefix_ignore_case(e, "google_chat:")
                        .unwrap_or(e)
                        .trim();
                    if e_clean.eq_ignore_ascii_case(uid) {
                        return true;
                    }
                    if let Ok(entry_email) = email::extract_canonical_email_addr(e_clean) {
                        if email::extract_canonical_email_addr(uid)
                            .is_ok_and(|u| u.eq_ignore_ascii_case(&entry_email))
                        {
                            return true;
                        }
                        if !uname.is_empty()
                            && email::extract_canonical_email_addr(uname)
                                .is_ok_and(|u| u.eq_ignore_ascii_case(&entry_email))
                        {
                            return true;
                        }
                    }
                    false
                }
                "teams" => {
                    let e_clean = strip_ascii_prefix_ignore_case(e, "teams:")
                        .unwrap_or(e)
                        .trim();
                    if e_clean.starts_with("29:") {
                        e_clean == uid
                            || (!uname.is_empty() && uname.starts_with("29:") && e_clean == uname)
                    } else {
                        e_clean.eq_ignore_ascii_case(uid)
                    }
                }
                "simplex" => {
                    fn strip_sx(s: &str) -> &str {
                        let s = strip_ascii_prefix_ignore_case(s.trim(), "simplex:")
                            .unwrap_or(s.trim())
                            .trim();
                        strip_ascii_prefix_ignore_case(s, "contact:")
                            .unwrap_or(s)
                            .trim()
                    }
                    let ne = strip_sx(e);
                    let nu = strip_sx(uid);
                    !ne.is_empty() && ne == nu
                }
                "signal" | "whatsapp" | "whatsapp_cloud" | "bluebubbles" => {
                    let ce = canonicalize_messaging_address(e);
                    canon_msg_uid
                        .as_deref()
                        .is_some_and(|cu| !cu.is_empty() && ce == cu)
                }
                "discord" => {
                    // Discord-Allowlists verlangen numerische User-ID oder explizites `@handle` (nie freier Display-Name).
                    !uname.is_empty()
                        && e.starts_with('@')
                        && e.trim_start_matches('@').eq_ignore_ascii_case(uname)
                }
                "telegram" => {
                    !uname.is_empty()
                        && (e.eq_ignore_ascii_case(uname)
                            || e.trim_start_matches('@').eq_ignore_ascii_case(uname))
                }
                "slack" => {
                    !uname.is_empty() && (e == uname || e.trim_start_matches('@') == uname)
                }
                "line" => {
                    let e_clean = strip_ascii_prefix_ignore_case(e, "line:")
                        .unwrap_or(e)
                        .trim();
                    let u_clean = strip_ascii_prefix_ignore_case(uid, "line:")
                        .unwrap_or(uid)
                        .trim();
                    e_clean == u_clean
                }
                "mattermost" => {
                    let e_clean = strip_ascii_prefix_ignore_case(e, "mattermost:")
                        .unwrap_or(e)
                        .trim();
                    let u_clean = strip_ascii_prefix_ignore_case(uid, "mattermost:")
                        .unwrap_or(uid)
                        .trim();
                    e_clean == u_clean
                }
                // Alle übrigen Adapter (ntfy, Bridge-Plattformen, …):
                // Strikt kanonische `user_id`-Prüfung — Display-Namen werden niemals akzeptiert.
                _ => false,
            }
        });
    }
    if config_bool(&configs, &format!("messaging.{p}.open_access")) {
        return true;
    }
    db.is_platform_user_paired(&p, uid).unwrap_or(false)
}

/// Liest ein Config-Flag als bool ("true"/"1" = an).
pub fn config_bool(configs: &std::collections::HashMap<String, String>, key: &str) -> bool {
    matches!(
        configs.get(key).map(|v| v.trim().to_lowercase()).as_deref(),
        Some("true") | Some("1")
    )
}

/// Zerlegt lange Nachrichten sauber in Chunks bis maximal `max_chars` Zeichen
/// (bevorzugt Trennung an Zeilenumbruch oder Leerzeichen).
pub fn chunk_message(text: &str, max_chars: usize) -> Vec<String> {
    if max_chars == 0 || text.is_empty() {
        return vec![text.to_string()];
    }
    let mut chunks = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if rest.chars().count() <= max_chars {
            chunks.push(rest.to_string());
            break;
        }
        let split_byte = rest
            .char_indices()
            .nth(max_chars)
            .map(|(idx, _)| idx)
            .unwrap_or(rest.len());
        let candidate = &rest[..split_byte];
        let cut = candidate
            .rfind('\n')
            .or_else(|| candidate.rfind(' '))
            .filter(|&pos| pos >= split_byte / 2)
            .map(|pos| pos + 1)
            .unwrap_or(split_byte);
        let chunk = rest[..cut].trim_end_matches('\n');
        if chunk.is_empty() {
            chunks.push(rest[..split_byte].to_string());
            rest = &rest[split_byte..];
        } else {
            chunks.push(chunk.to_string());
            rest = &rest[cut..];
        }
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
}

/// Längen- und inhaltskonstanter Vergleich über SHA-256-Digests gegen Timing-Angriffe.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::Digest as _;
    let da = sha2::Sha256::digest(a);
    let db = sha2::Sha256::digest(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    diff == 0
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{:02x}", b);
    }
    out
}

pub(crate) fn percent_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            other => out.push_str(&format!("%{:02X}", other)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Minimaler OpenAI-kompatibler Mock (TCP-Ebene) — liefert die erste Antwort auf jede Anfrage.
    async fn start_mock_provider(body: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = Arc::new(body.to_string());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body = Arc::clone(&body);
                tokio::spawn(async move {
                    // Request-Header lesen bis \r\n\r\n (Body ist für den Mock irrelevant)
                    let mut data: Vec<u8> = Vec::new();
                    let mut buf = [0u8; 65536];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                data.extend_from_slice(&buf[..n]);
                                if String::from_utf8_lossy(&data).contains("\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    // WP-1.4: Request-Body gemäß Content-Length ablesen, bevor geantwortet wird —
                    // sonst RST Windows-Sockets mit unlesenen Daten (>~64KB) und reqwest meldet
                    // "error sending request" für große Tool-Payloads (WP-1.4 Kanban-Schemas).
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_text = String::from_utf8_lossy(&data[..pos]);
                        let content_length = header_text
                            .lines()
                            .find_map(|l| {
                                let lower = l.to_ascii_lowercase();
                                lower.strip_prefix("content-length:").map(str::to_string)
                            })
                            .and_then(|v| v.trim().parse::<u64>().ok())
                            .unwrap_or(0);
                        let mut remaining =
                            content_length.saturating_sub((data.len() - (pos + 4)) as u64);
                        while remaining > 0 {
                            match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => remaining = remaining.saturating_sub(n as u64),
                            }
                        }
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    /// Adapter, der Sendings aufzeichnet (für Relay-Tests).
    struct RecordingAdapter {
        sent: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    }

    #[async_trait]
    impl PlatformAdapter for RecordingAdapter {
        fn name(&self) -> &'static str {
            "telegram"
        }
        async fn run(
            self: Arc<Self>,
            _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>,
        ) {
            std::future::pending::<()>().await;
        }
        async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
            self.sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((chat_id.to_string(), content.to_string()));
            Ok("msg-1".to_string())
        }
    }

    /// Integrationstest: eingehendes Message → Agent-Turn (Mock) → Relay + Delivery-Ledger.
    #[tokio::test]
    async fn test_bot_runner_relay_and_ledger() {
        let port = start_mock_provider(
            r#"{"choices":[{"message":{"role":"assistant","content":"Antwort vom Agenten"}}]}"#,
        )
        .await;

        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "lmstudio").unwrap();
        db.set_config(
            "LMSTUDIO_BASE_URL",
            &format!("http://127.0.0.1:{}/v1", port),
        )
        .unwrap();
        db.set_config("model", "test-model").unwrap();
        db.set_config("messaging.telegram.open_access", "true")
            .unwrap();

        let agent = Arc::new(AgentLoop::new(db.clone()));
        let runner = Arc::new(BotRunner::new(db.clone(), agent));
        let sent: Arc<std::sync::Mutex<Vec<(String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        runner.add_adapter(Arc::new(RecordingAdapter {
            sent: Arc::clone(&sent),
        }));
        let handles = runner.start();

        // Eingehendes Message pushen (wie die Telegram-Runtime es tun würde)
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "chat-1".into(),
            user_id: "u-1".into(),
            username: Some("Alice".into()),
            text: "Testfrage".into(),
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        });

        // Auf das Relay warten (Timeout 15 s)
        let mut relayed = false;
        for _ in 0..300 {
            if let Some((chat, content)) = sent.lock().unwrap_or_else(|e| e.into_inner()).first()
                && chat == "chat-1"
                && content == "Antwort vom Agenten"
            {
                relayed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(relayed, "Antwort wurde nicht auf die Plattform gerelayed");

        // Delivery-Ledger: 1 Eintrag, status=delivered
        let deliveries = db
            .list_platform_deliveries("telegram", Some("chat-1"), 10)
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].status, "delivered");
        assert_eq!(deliveries[0].content, "Antwort vom Agenten");

        // Session wurde angelegt (telegram:chat-1) und History persistiert
        let msgs = db.get_messages("telegram:chat-1").unwrap();
        assert!(!msgs.is_empty());

        for h in handles {
            h.abort();
        }
    }

    /// Allowlist-Filter: nicht freigegebene Nutzer werden ignoriert, freigegebene gerelayed.
    #[tokio::test]
    async fn test_bot_runner_allowlist() {
        let port =
            start_mock_provider(r#"{"choices":[{"message":{"role":"assistant","content":"OK"}}]}"#)
                .await;

        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "lmstudio").unwrap();
        db.set_config(
            "LMSTUDIO_BASE_URL",
            &format!("http://127.0.0.1:{}/v1", port),
        )
        .unwrap();
        db.set_config("model", "test-model").unwrap();
        db.set_config("messaging.telegram.open_access", "true")
            .unwrap();
        db.set_config("messaging.telegram.allowlist", "alice, 42")
            .unwrap();

        let agent = Arc::new(AgentLoop::new(db.clone()));
        let runner = Arc::new(BotRunner::new(db.clone(), agent));
        let sent: Arc<std::sync::Mutex<Vec<(String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        runner.add_adapter(Arc::new(RecordingAdapter {
            sent: Arc::clone(&sent),
        }));
        let handles = runner.start();

        // Nicht freigegebener Nutzer → ignoriert (kein Relay, kein Ledger-Eintrag)
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "chat-2".into(),
            user_id: "99".into(),
            username: Some("mallory".into()),
            text: "Hallo?".into(),
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        });

        // Freigegeben per Username → gerelayed
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "chat-2".into(),
            user_id: "7".into(),
            username: Some("alice".into()),
            text: "Hallo!".into(),
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        });

        // Auf das Relay warten (Timeout 15 s)
        let mut relayed = false;
        for _ in 0..300 {
            if sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|(c, _)| c == "chat-2")
            {
                relayed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(relayed, "freigegebene Nachricht wurde nicht gerelayed");

        // Genau ein Delivery (nur Alice's)
        let deliveries = db
            .list_platform_deliveries("telegram", Some("chat-2"), 10)
            .unwrap();
        assert_eq!(deliveries.len(), 1);

        for h in handles {
            h.abort();
        }
    }

    #[tokio::test]
    async fn test_bot_runner_fail_closed_pairing_and_approval() {
        let port =
            start_mock_provider(r#"{"choices":[{"message":{"role":"assistant","content":"Freigeschaltet!"}}]}"#)
                .await;
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "lmstudio").unwrap();
        db.set_config("LMSTUDIO_BASE_URL", &format!("http://127.0.0.1:{}/v1", port))
            .unwrap();
        db.set_config("model", "test-model").unwrap();

        let agent = Arc::new(AgentLoop::new(db.clone()));
        let runner = Arc::new(BotRunner::new(db.clone(), agent));
        let sent: Arc<std::sync::Mutex<Vec<(String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        runner.add_adapter(Arc::new(RecordingAdapter {
            sent: Arc::clone(&sent),
        }));
        let handles = runner.start();

        // Unbekannter Nutzer ohne Allowlist & ohne open_access -> Pairing-Code statt Agent-Turn
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "chat-pair".into(),
            user_id: "u-stranger".into(),
            username: Some("bob".into()),
            text: "Hi".into(),
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        });

        let mut code = None;
        for _ in 0..100 {
            let pending = db.list_pending_pairings(Some("telegram")).unwrap();
            if let Some(p) = pending.first() {
                code = Some(p.code.clone());
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        let code = code.expect("Pairing-Code erwartet");
        assert!(db.get_messages("telegram:chat-pair").unwrap().is_empty());

        db.approve_pairing_code(&code).unwrap().unwrap();
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "chat-pair".into(),
            user_id: "u-stranger".into(),
            username: Some("bob".into()),
            text: "Jetzt aber!".into(),
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        });

        let mut ok = false;
        for _ in 0..200 {
            if sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|(c, m)| c == "chat-pair" && m == "Freigeschaltet!")
            {
                ok = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        assert!(ok, "Freigeschalteter Nutzer muss Antwort erhalten");

        for h in handles {
            h.abort();
        }
    }

    #[tokio::test]
    async fn test_bot_runner_live_steer_while_busy() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("messaging.telegram.open_access", "true")
            .unwrap();
        let agent = Arc::new(AgentLoop::new(db.clone()));
        let runner = Arc::new(BotRunner::new(db.clone(), agent));
        let sent: Arc<std::sync::Mutex<Vec<(String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        runner.add_adapter(Arc::new(RecordingAdapter {
            sent: Arc::clone(&sent),
        }));
        let handles = runner.start();

        let (handle, mut steer_rx) = hermes_agent::register_turn("telegram:chat-steer");
        // 1. Default (allow_live_steer unset/false): must NOT inject mid-turn steer
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "chat-steer".into(),
            user_id: "u1".into(),
            username: None,
            text: "!Unerwünschte Injektion".into(),
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(250), steer_rx.recv())
                .await
                .is_err(),
            "live-steer must be denied by default when allow_live_steer is not enabled"
        );
        assert!(!handle.interrupt_steer.load(std::sync::atomic::Ordering::SeqCst));

        // 2. Opt-in enabled: live interrupt steer succeeds and respects 4096-char cap
        db.set_config("messaging.telegram.allow_live_steer", "true")
            .unwrap();
        let oversized = format!("!{}", "A".repeat(5000));
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "chat-steer".into(),
            user_id: "u1".into(),
            username: None,
            text: oversized,
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        });

        let payload = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            steer_rx.recv(),
        )
        .await
        .expect("Timeout beim Warten auf Live-Steer")
        .expect("SteerPayload erwartet");
        assert!(payload.interrupt);
        assert_eq!(payload.text.chars().count(), 4096);
        assert!(handle.interrupt_steer.load(std::sync::atomic::Ordering::SeqCst));

        hermes_agent::unregister_turn("telegram:chat-steer");
        for h in handles {
            h.abort();
        }
    }

    #[test]
    fn test_chunk_message_newline_prefix_never_duplicates_chars() {
        let chunks = chunk_message("\n\n\nABCDEF", 4);
        assert_eq!(chunks, vec!["\n\n\nA", "BCDE", "F"]);
    }

    #[test]
    fn test_is_platform_sender_authorized_all_16_platforms_parity_and_anti_spoof() {
        let db = StateDb::open_in_memory().unwrap();
        assert!(!is_platform_sender_authorized(&db, "telegram", "   ", Some("alice")));

        // 1. telegram
        db.set_config("messaging.telegram.allowlist", "@Alice, 1001").unwrap();
        assert!(is_platform_sender_authorized(&db, "telegram", "999", Some("alice")));
        assert!(is_platform_sender_authorized(&db, "telegram", "1001", None));
        assert!(!is_platform_sender_authorized(&db, "telegram", "999", Some("mallory")));

        // 2. discord
        db.set_config("messaging.discord.allowlist", "@Bob_Handle, 777").unwrap();
        assert!(is_platform_sender_authorized(&db, "discord", "123", Some("bob_handle")));
        assert!(!is_platform_sender_authorized(&db, "discord", "123", Some("other")));

        // 3. slack
        db.set_config("messaging.slack.allowlist", "U01ABC").unwrap();
        assert!(is_platform_sender_authorized(&db, "slack", "U01ABC", None));
        assert!(!is_platform_sender_authorized(&db, "slack", "U99EVIL", Some("Bob")));

        // 4. email (`Name <addr@domain>` on both allowlist and uid)
        db.set_config("email.allowed_senders", "Alice <Alice@Example.COM>").unwrap();
        assert!(is_platform_sender_authorized(&db, "email", "alice@example.com", None));
        assert!(is_platform_sender_authorized(&db, "email", "AliceS <alice@example.com>", None));
        assert!(!is_platform_sender_authorized(&db, "email", "evil@attacker.tld", Some("alice@example.com")));

        // 5. ntfy (authenticated sender allowed; shared `ntfy:<topic>` rejected!)
        db.set_config("ntfy.allowed_senders", "u_alice").unwrap();
        assert!(is_platform_sender_authorized(&db, "ntfy", "u_alice", None));
        assert!(!is_platform_sender_authorized(&db, "ntfy", "ntfy:alerts", Some("u_alice")));

        // 6. google_chat (`users/...` case-insensitive AND verified email in `username` / `uid`)
        db.set_config("google_chat.allowed_senders", "Users/1001, carol@example.com").unwrap();
        assert!(is_platform_sender_authorized(&db, "google_chat", "users/1001", None));
        assert!(is_platform_sender_authorized(&db, "google_chat", "users/2002", Some("Carol@Example.com")));
        assert!(!is_platform_sender_authorized(&db, "google_chat", "users/9999", Some("NotAnEmail")));

        // 7. irc (`nick!user@host` hostmask AND nick-only)
        db.set_config("irc.allowed_senders", "alice!u@trusted.org, bobnick").unwrap();
        assert!(is_platform_sender_authorized(&db, "irc", "Alice", Some("Alice!u@trusted.org")));
        assert!(!is_platform_sender_authorized(&db, "irc", "Alice", Some("Alice!u@evil.org")));
        assert!(is_platform_sender_authorized(&db, "irc", "BobNick", Some("BobNick!b@any.org")));

        // 8. bluebubbles (`iMessage;-;`, `bluebubbles:`, `imessage:`, Apple ID email)
        db.set_config("bluebubbles.allowed_senders", "iMessage;-;+49 170 111222, imessage:Alice@iCloud.COM").unwrap();
        assert!(is_platform_sender_authorized(&db, "bluebubbles", "+49170111222", None));
        assert!(is_platform_sender_authorized(&db, "bluebubbles", "alice@icloud.com", None));
        assert!(!is_platform_sender_authorized(&db, "bluebubbles", "+49170999888", Some("+49170111222")));

        // 9. teams (`aadObjectId` case-insensitive AND `29:...` Bot Framework ID)
        db.set_config("teams.allowed_senders", "AAD-1111-UUID, 29:bfUserId1").unwrap();
        assert!(is_platform_sender_authorized(&db, "teams", "aad-1111-uuid", None));
        assert!(is_platform_sender_authorized(&db, "teams", "aad-other", Some("29:bfUserId1")));
        assert!(!is_platform_sender_authorized(&db, "teams", "aad-other", Some("AAD-1111-UUID")));

        // 10. whatsapp (`@s.whatsapp.net`, `@c.us`, `:device`, `whatsapp:`)
        db.set_config("whatsapp.allowed_senders", "491701234567:12@s.whatsapp.net").unwrap();
        assert!(is_platform_sender_authorized(&db, "whatsapp", "+491701234567", None));
        assert!(is_platform_sender_authorized(&db, "whatsapp", "491701234567@c.us", None));

        // 11. whatsapp_cloud
        db.set_config("whatsapp_cloud.allowed_senders", "whatsapp:+49 (170) 555-666").unwrap();
        assert!(is_platform_sender_authorized(&db, "whatsapp_cloud", "49170555666@s.whatsapp.net", None));

        // 12. line
        db.set_config("line.allowed_senders", "line:Udeadbeef123").unwrap();
        assert!(is_platform_sender_authorized(&db, "line", "Udeadbeef123", None));
        assert!(!is_platform_sender_authorized(&db, "line", "Uother", Some("Udeadbeef123")));

        // 13. matrix
        db.set_config("matrix.allowed_users", "@Alice:Example.ORG").unwrap();
        assert!(is_platform_sender_authorized(&db, "matrix", "@alice:example.org", None));

        // 14. mattermost
        db.set_config("mattermost.allowed_senders", "mm_user_id_1").unwrap();
        assert!(is_platform_sender_authorized(&db, "mattermost", "mm_user_id_1", None));
        assert!(!is_platform_sender_authorized(&db, "mattermost", "mm_evil", Some("mm_user_id_1")));

        // 15. signal (`signal:`, phone, UUID)
        db.set_config("signal.allowed_users", "signal:49151999888, A1B2C3D4-E5F6-7890-ABCD-1234567890AB").unwrap();
        assert!(is_platform_sender_authorized(&db, "signal", "+49 151-999888", None));
        assert!(is_platform_sender_authorized(&db, "signal", "a1b2c3d4-e5f6-7890-abcd-1234567890ab", None));

        // 16. simplex (`contact:` prefix on either side)
        db.set_config("simplex.allowed_senders", "contact:42").unwrap();
        assert!(is_platform_sender_authorized(&db, "simplex", "42", None));
        db.set_config("simplex.allowed_senders", "77").unwrap();
        assert!(is_platform_sender_authorized(&db, "simplex", "contact:77", None));
    }

    #[tokio::test]
    async fn test_bot_runner_empty_uid_cooldown_and_nonblocking_stalled_pairing_send() {
        struct StalledSlackAdapter {
            calls: Arc<Mutex<usize>>,
        }
        #[async_trait]
        impl PlatformAdapter for StalledSlackAdapter {
            fn name(&self) -> &'static str {
                "slack"
            }
            async fn run(self: Arc<Self>, _: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
                std::future::pending::<()>().await;
            }
            async fn send(&self, _chat_id: &str, _content: &str) -> Result<String, String> {
                *self.calls.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                // Simulate a completely hung platform endpoint!
                std::future::pending::<Result<String, String>>().await
            }
        }

        let port = start_mock_provider(
            r#"{"choices":[{"message":{"role":"assistant","content":"Healthy platform works"}}]}"#,
        )
        .await;
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "lmstudio").unwrap();
        db.set_config("LMSTUDIO_BASE_URL", &format!("http://127.0.0.1:{port}/v1")).unwrap();
        db.set_config("model", "test-model").unwrap();
        db.set_config("messaging.telegram.open_access", "true").unwrap();

        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        let runner = Arc::new(BotRunner::new(Arc::clone(&db), agent));
        let slack_calls = Arc::new(Mutex::new(0usize));
        let tg_sent = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        runner.add_adapter(Arc::new(StalledSlackAdapter {
            calls: Arc::clone(&slack_calls),
        }));
        runner.add_adapter(Arc::new(RecordingAdapter {
            sent: Arc::clone(&tg_sent),
        }));
        let handles = runner.start();

        // 1. Empty `user_id` rejected immediately without creating pairing code or calling send
        runner.push_message(PlatformMessage {
            platform: "slack".into(),
            chat_id: "C1".into(),
            user_id: "   ".into(),
            username: None,
            text: "empty uid".into(),
            reply_to_message_id: None,
            timestamp: 1.0,
        });

        // 2. Flood of 5 unauthorized messages from same `(slack, U_FLOOD)` -> rate-limited to 1 send attempt
        //    AND spawned asynchronously so `StalledSlackAdapter` CANNOT freeze `telegram`!
        for i in 0..5 {
            runner.push_message(PlatformMessage {
                platform: "slack".into(),
                chat_id: "C1".into(),
                user_id: "U_FLOOD".into(),
                username: None,
                text: format!("spam {i}"),
                reply_to_message_id: None,
                timestamp: 2.0 + i as f64,
            });
        }

        // 3. Push message on healthy `telegram` right behind the stalled `slack` pairing notice!
        runner.push_message(PlatformMessage {
            platform: "telegram".into(),
            chat_id: "tg-ok".into(),
            user_id: "u1".into(),
            username: Some("alice".into()),
            text: "Ping".into(),
            reply_to_message_id: None,
            timestamp: 10.0,
        });

        let mut tg_relayed = false;
        for _ in 0..100 {
            if tg_sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|(c, m)| c == "tg-ok" && m == "Healthy platform works")
            {
                tg_relayed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(tg_relayed, "stalled platform pairing notice must never block healthy platforms");
        assert_eq!(
            *slack_calls.lock().unwrap_or_else(|e| e.into_inner()),
            1,
            "pairing notice must be rate-limited to at most once per cooldown window"
        );
        let slack_pairings = db.list_pending_pairings(Some("slack")).unwrap();
        assert_eq!(slack_pairings.len(), 1);
        assert_eq!(slack_pairings[0].user_id, "U_FLOOD");

        for h in handles {
            h.abort();
        }
    }
}
