use crate::{AgentLoop, compression};
use anyhow::Result;
use hermes_providers::InferenceProvider;
use hermes_state::StateDb;
use hermes_types::{Message, Role};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

// ── Phase 1: Clarify-Event-Bus (Tool `clarify`) ────────────────────────
/// Wartezeit auf die Nutzerantwort in Sekunden.
pub const CLARIFY_TIMEOUT_SECS: u64 = 300;

pub(crate) struct PendingClarify {
    pub(crate) session_id: String,
    pub(crate) questions: Vec<hermes_tools::clarify::ClarifyQuestion>,
    pub(crate) tx: tokio::sync::oneshot::Sender<(Value, String)>, // (answers-Objekt, outcome)
}

pub(crate) static CLARIFY_PENDING: std::sync::LazyLock<std::sync::Mutex<HashMap<String, PendingClarify>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Gateway-Hook: wird bei Registrierung einer Clarify-Anfrage aufgerufen (UI-Event).
type ClarifyEventHook = Arc<dyn Fn(Value) + Send + Sync>;
static CLARIFY_EVENT_HOOK: std::sync::LazyLock<std::sync::Mutex<Option<ClarifyEventHook>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

pub(crate) fn clarify_lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Setzt den Event-Hook für die Gateway/UI-Benachrichtigung (None entfernt ihn).
pub fn set_clarify_event_hook(hook: Option<Arc<dyn Fn(Value) + Send + Sync>>) {
    *clarify_lock(&CLARIFY_EVENT_HOOK) = hook;
}

pub(crate) fn emit_clarify_event(payload: &Value) {
    let hook = clarify_lock(&CLARIFY_EVENT_HOOK).clone();
    if let Some(h) = hook {
        h(payload.clone());
    }
}

/// Phase 3 (2d): true, wenn eine interaktive UI (Desktop/Web/TUI) an den Clarify-Event-Bus gebunden ist.
pub(crate) fn has_live_clarify_hook() -> bool {
    clarify_lock(&CLARIFY_EVENT_HOOK).is_some()
}

/// P4.1-B: true, wenn ein interaktiver UI-Event-Hook (Desktop/Gateway/TUI) aktiv ist.
pub(crate) fn has_live_ui_event_hook() -> bool {
    clarify_lock(&AGENT_EVENT_HOOK).is_some() || clarify_lock(&CLARIFY_EVENT_HOOK).is_some()
}

/// Phase 3 (2d): Stellt dem Nutzer eine strukturierte HIL-Rückfrage über das bestehende Clarify-UI
/// und wartet auf die Antwort (oder liefert `None`, wenn kein UI-Hook verbunden ist).
pub(crate) async fn request_hil_clarify(
    session_id: &str,
    questions: Vec<hermes_tools::clarify::ClarifyQuestion>,
    timeout_secs: u64,
) -> Option<(Value, String)> {
    if !has_live_clarify_hook() || questions.is_empty() {
        return None;
    }
    let id = uuid::Uuid::new_v4().to_string();
    let (tx, rx) = tokio::sync::oneshot::channel::<(Value, String)>();
    clarify_lock(&CLARIFY_PENDING).insert(
        id.clone(),
        PendingClarify {
            session_id: session_id.to_string(),
            questions: questions.clone(),
            tx,
        },
    );
    emit_clarify_event(&json!({
        "type": "clarify_pending",
        "id": id,
        "session_id": session_id,
        "questions": questions
    }));
    let reply = tokio::time::timeout(
        tokio::time::Duration::from_secs(timeout_secs.max(15)),
        rx,
    )
    .await;
    clarify_lock(&CLARIFY_PENDING).remove(&id);
    match reply {
        Ok(Ok(pair)) => Some(pair),
        Ok(Err(_)) => Some((json!({}), "cancelled".to_string())),
        Err(_) => Some((json!({}), "timed_out".to_string())),
    }
}

/// Alle ausstehenden Clarify-Anfragen (für `GET /api/clarify/pending`).
pub fn pending_clarifies() -> Vec<Value> {
    let guard = clarify_lock(&CLARIFY_PENDING);
    guard
        .iter()
        .map(|(id, p)| {
            json!({
                "id": id,
                "session_id": p.session_id,
                "questions": p.questions,
            })
        })
        .collect()
}

/// Beantwortet eine ausstehende Clarify-Anfrage. `false` = unbekannt/abgelaufen.
pub fn answer_clarify(id: &str, answers: Value) -> bool {
    let entry = clarify_lock(&CLARIFY_PENDING).remove(id);
    match entry {
        Some(e) => e.tx.send((answers, "submitted".to_string())).is_ok(),
        None => false,
    }
}

/// Storniert eine ausstehende Clarify-Anfrage (z. B. Session-Reset).
pub fn cancel_clarify(id: &str) -> bool {
    let entry = clarify_lock(&CLARIFY_PENDING).remove(id);
    match entry {
        Some(e) => e.tx.send((json!({}), "cancelled".to_string())).is_ok(),
        None => false,
    }
}

// ── Phase 2: Generischer Agent-Event-Hook + Turn-Registry (Stop/Steering) ───────
/// Gateway-Hook für alle Agent-Runtime-Events (Fallback, Kompression, Approval, Delegation).
type AgentEventHook = Arc<dyn Fn(Value) + Send + Sync>;
pub(crate) static AGENT_EVENT_HOOK: std::sync::LazyLock<std::sync::Mutex<Option<AgentEventHook>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));
static AGENT_EVENT_LISTENERS: std::sync::LazyLock<std::sync::Mutex<Vec<(u64, AgentEventHook)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));
static NEXT_EVENT_LISTENER_ID: AtomicU64 = AtomicU64::new(1);

/// RAII-Guard für einen synchronen Multi-Consumer Agent-Event-Listener (ACP, CLI, parallele Tests).
pub struct AgentEventListenerGuard {
    id: u64,
}

impl Drop for AgentEventListenerGuard {
    fn drop(&mut self) {
        clarify_lock(&AGENT_EVENT_LISTENERS).retain(|(lid, _)| *lid != self.id);
    }
}

/// Registriert einen zusätzlichen Event-Listener neben dem globalen Gateway-Hook (wird beim Drop entfernt).
pub fn register_agent_event_listener(hook: Arc<dyn Fn(Value) + Send + Sync>) -> AgentEventListenerGuard {
    let id = NEXT_EVENT_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
    clarify_lock(&AGENT_EVENT_LISTENERS).push((id, hook));
    AgentEventListenerGuard { id }
}

/// Setzt den Event-Hook für Gateway/UI-Benachrichtigungen (None entfernt ihn).
pub fn set_agent_event_hook(hook: Option<Arc<dyn Fn(Value) + Send + Sync>>) {
    *clarify_lock(&AGENT_EVENT_HOOK) = hook;
}

/// Emittet ein Agent-Event an den registrierten Hook (Gateway → WS-Broadcast) und alle Listener.
/// Phase 3: auch von hermes-platforms genutzt (platform_message/platform_delivered).
pub fn emit_agent_event(payload: Value) {
    let primary = clarify_lock(&AGENT_EVENT_HOOK).clone();
    let listeners: Vec<AgentEventHook> = clarify_lock(&AGENT_EVENT_LISTENERS)
        .iter()
        .map(|(_, h)| Arc::clone(h))
        .collect();
    if let Some(h) = primary {
        h(payload.clone());
    }
    for l in listeners {
        l(payload.clone());
    }
}

pub(crate) fn emit_stream_delta(event_type: &str, session_id: &str, delta: &str) {
    emit_agent_event(json!({
        "type": event_type,
        "session_id": session_id,
        "delta": delta,
        "timestamp": chrono::Utc::now().to_rfc3339()
    }));
}

/// Boxed Future für die dynamische MCP-Tool-Bridge (`hermes-gateway` → `hermes-agent`).
pub type McpBoxFuture<T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'static>>;
pub type McpListToolsFn = Arc<dyn Fn() -> McpBoxFuture<Vec<Value>> + Send + Sync>;
pub type McpCallToolFn =
    Arc<dyn Fn(String, Value) -> McpBoxFuture<Result<String, String>> + Send + Sync>;

/// Gateway-Bridge für dynamisch konfigurierte MCP-Server-Tools (Schema-Abruf + `tools/call`).
#[derive(Clone)]
pub struct McpToolBridge {
    pub list_tools: McpListToolsFn,
    pub call_tool: McpCallToolFn,
}

static MCP_TOOL_BRIDGE: std::sync::LazyLock<std::sync::Mutex<Option<McpToolBridge>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

/// Registriert die MCP-Tool-Bridge (vom Gateway beim Start gesetzt, `None` entfernt sie).
pub fn set_mcp_tool_bridge(bridge: Option<McpToolBridge>) {
    *clarify_lock(&MCP_TOOL_BRIDGE) = bridge;
}

/// Liefert alle aktuell über die MCP-Bridge verfügbaren OpenAI-Funktions-Schemas.
pub async fn list_bridged_mcp_tools() -> Vec<Value> {
    let bridge = clarify_lock(&MCP_TOOL_BRIDGE).clone();
    match bridge {
        Some(b) => (b.list_tools)().await,
        None => Vec::new(),
    }
}

/// Ruft ein dynamisches MCP-Tool (`mcp__<server>__<tool>`) über die registrierte Bridge auf.
pub async fn call_bridged_mcp_tool(name: &str, args: Value) -> Result<String, String> {
    let bridge = clarify_lock(&MCP_TOOL_BRIDGE).clone();
    match bridge {
        Some(b) => (b.call_tool)(name.to_string(), args).await,
        None => Err(format!(
            "MCP-Tool '{}' ist nicht verfügbar (keine MCP-Bridge registriert).",
            name
        )),
    }
}

/// Payload für Out-of-Band-Steering (optional multimodal + Interrupt).
#[derive(Debug, Clone)]
pub struct SteerPayload {
    pub text: String,
    pub attachments: Vec<hermes_types::Attachment>,
    pub interrupt: bool,
}

/// Handle eines aktiven Turns (Phase 2.4 Stop/Steering + Interrupt-Steer + Pause/Resume).
pub struct TurnHandle {
    pub cancel: Arc<std::sync::atomic::AtomicBool>,
    cancel_notify: Arc<tokio::sync::Notify>,
    pub interrupt_steer: Arc<std::sync::atomic::AtomicBool>,
    interrupt_notify: Arc<tokio::sync::Notify>,
    pub paused: Arc<std::sync::atomic::AtomicBool>,
    pause_notify: Arc<tokio::sync::Notify>,
    steer_tx: tokio::sync::mpsc::UnboundedSender<SteerPayload>,
}

static ACTIVE_TURNS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Arc<TurnHandle>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn turn_lock() -> std::sync::MutexGuard<'static, HashMap<String, Arc<TurnHandle>>> {
    clarify_lock(&ACTIVE_TURNS)
}

/// Registriert einen neuen aktiven Turn für die Session (ersetzt einen bestehenden Eintrag).
/// Liefert Handle (Cancel/Interrupt/Pause-Flags) + Receiver für Out-of-Band-Steering-Nachrichten.
pub fn register_turn(
    session_id: &str,
) -> (
    Arc<TurnHandle>,
    tokio::sync::mpsc::UnboundedReceiver<SteerPayload>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let handle = Arc::new(TurnHandle {
        cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        cancel_notify: Arc::new(tokio::sync::Notify::new()),
        interrupt_steer: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        interrupt_notify: Arc::new(tokio::sync::Notify::new()),
        paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        pause_notify: Arc::new(tokio::sync::Notify::new()),
        steer_tx: tx,
    });
    turn_lock().insert(session_id.to_string(), handle.clone());
    (handle, rx)
}

/// Entfernt den aktiven Turn einer Session.
pub fn unregister_turn(session_id: &str) {
    turn_lock().remove(session_id);
}

/// Counts active turns whose session ID starts with `prefix` (used by soak/endurance leak checks).
pub(crate) fn count_active_turns_with_prefix(prefix: &str) -> usize {
    turn_lock()
        .keys()
        .filter(|sid| sid.starts_with(prefix))
        .count()
}

/// Entfernt den aktiven Turn nur dann, wenn genau dieses Handle noch registriert ist
/// (verhindert, dass ein auslaufender Turn einen bereits gestarteten Nachfolge-Turn austragen kann).
pub(crate) fn unregister_turn_if_same(session_id: &str, handle: &Arc<TurnHandle>) {
    let mut guard = turn_lock();
    if guard.get(session_id).is_some_and(|cur| Arc::ptr_eq(cur, handle)) {
        guard.remove(session_id);
    }
}

pub(crate) async fn wait_for_turn_cancel(handle: &TurnHandle) {
    loop {
        // Notified VOR dem Flag-Check anlegen, damit kein Wakeup verloren geht.
        let notified = handle.cancel_notify.notified();
        if handle.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        notified.await;
    }
}

pub(crate) async fn wait_for_interrupt_steer(handle: &TurnHandle) {
    loop {
        let notified = handle.interrupt_notify.notified();
        if handle.interrupt_steer.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        notified.await;
    }
}

pub(crate) async fn wait_while_paused(handle: &TurnHandle) {
    loop {
        let notified = handle.pause_notify.notified();
        if !handle.paused.load(std::sync::atomic::Ordering::SeqCst)
            || handle.cancel.load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        notified.await;
    }
}

pub(crate) enum TurnWait<T> {
    Done(T),
    Cancelled,
    InterruptedBySteer,
}

pub(crate) async fn await_or_cancel<F, T>(handle: &TurnHandle, fut: F) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = wait_for_turn_cancel(handle) => None,
        res = fut => Some(res),
    }
}

pub(crate) async fn await_or_cancel_or_interrupt<F, T>(handle: &TurnHandle, fut: F) -> TurnWait<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = wait_for_turn_cancel(handle) => TurnWait::Cancelled,
        _ = wait_for_interrupt_steer(handle) => TurnWait::InterruptedBySteer,
        res = fut => TurnWait::Done(res),
    }
}

/// Fordert das Stoppen eines aktiven Turns an. `false` = kein aktiver Turn für die Session.
static SESSION_BG_JOBS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Vec<String>>>> =
    std::sync::OnceLock::new();

fn session_bg_jobs_map() -> &'static std::sync::Mutex<HashMap<String, Vec<String>>> {
    SESSION_BG_JOBS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub(crate) fn track_session_bg_job(session_id: &str, job_id: &str) {
    if let Ok(mut guard) = session_bg_jobs_map().lock() {
        let list = guard.entry(session_id.to_string()).or_default();
        if !list.iter().any(|x| x == job_id) {
            list.push(job_id.to_string());
        }
    }
}

pub(crate) fn clear_session_bg_job(session_id: &str, job_id: &str) {
    if let Ok(mut guard) = session_bg_jobs_map().lock()
        && let Some(list) = guard.get_mut(session_id)
    {
        list.retain(|x| x != job_id);
        if list.is_empty() {
            guard.remove(session_id);
        }
    }
}

/// Entnimmt alle in dieser Session noch ungesammelten Hintergrund-Job-IDs (nach Turn-Ende).
pub fn take_session_bg_jobs(session_id: &str) -> Vec<String> {
    session_bg_jobs_map()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(session_id))
        .unwrap_or_default()
}

pub(crate) fn is_turn_cancelled(session_id: &str) -> bool {
    turn_lock()
        .get(session_id)
        .map(|h| h.cancel.load(std::sync::atomic::Ordering::SeqCst))
        .unwrap_or(false)
}

pub fn request_abort(session_id: &str) -> bool {
    let guard = turn_lock();
    match guard.get(session_id) {
        Some(h) => {
            h.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            h.cancel_notify.notify_waiters();
            h.pause_notify.notify_waiters();
            h.interrupt_notify.notify_waiters();
            true
        }
        None => false,
    }
}

/// Stellt eine Out-of-Band-Nutzer-Nachricht für den nächsten Tool-Schritt eines aktiven Turns ein.
/// Lehnt ab (`false`), wenn kein aktiver Turn läuft oder bereits abgebrochen wird.
pub fn steer_turn(session_id: &str, message: String) -> bool {
    steer_turn_with_options(session_id, message, Vec::new(), false)
}

/// Erweiterte Out-of-Band-Steuerung mit optionalen Anhängen und `interrupt` (bricht laufendes LLM-Streaming ab).
pub fn steer_turn_with_options(
    session_id: &str,
    text: String,
    attachments: Vec<hermes_types::Attachment>,
    interrupt: bool,
) -> bool {
    let guard = turn_lock();
    match guard.get(session_id) {
        Some(h) => {
            if h.cancel.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            let ok = h
                .steer_tx
                .send(SteerPayload {
                    text,
                    attachments,
                    interrupt,
                })
                .is_ok();
            if ok && interrupt {
                h.interrupt_steer
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                h.interrupt_notify.notify_waiters();
            }
            ok
        }
        None => false,
    }
}

/// Pausiert einen aktiven Turn kooperativ vor dem nächsten Schritt.
pub fn pause_turn(session_id: &str) -> bool {
    let guard = turn_lock();
    match guard.get(session_id) {
        Some(h) => {
            if h.cancel.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            h.paused.store(true, std::sync::atomic::Ordering::SeqCst);
            true
        }
        None => false,
    }
}

/// Setzt einen pausierten Turn fort.
pub fn resume_turn(session_id: &str) -> bool {
    let guard = turn_lock();
    match guard.get(session_id) {
        Some(h) => {
            h.paused.store(false, std::sync::atomic::Ordering::SeqCst);
            h.pause_notify.notify_waiters();
            true
        }
        None => false,
    }
}

/// Prüft, ob für die Session aktuell ein aktiver Turn registriert ist.
pub fn is_turn_active(session_id: &str) -> bool {
    turn_lock().contains_key(session_id)
}

/// Stage B: One-shot-Completion OHNE Session-Kontext — JSON-RPC-Backend für `llm.oneshot`
/// und manuelle Kompression (`session.compress`). Nutzt die konfigurierte Provider-Auflösung.
pub async fn oneshot_completion(
    db: &Arc<StateDb>,
    prompt: &str,
    max_tokens: Option<u32>,
) -> Result<String> {
    let configs = db.get_all_configs()?;
    let model = configs
        .get("model")
        .filter(|m| !m.trim().is_empty())
        .or_else(|| configs.get("model.default").filter(|m| !m.trim().is_empty()))
        .cloned()
        .unwrap_or_else(|| "qwen3.5-9b-evil".to_string());

    // Provider-Auflösung (Base-URL + API-Key + custom.endpoint.url) — gleiche Logik wie run_turn.
    let (_provider_name, base_url, api_key) = AgentLoop::resolve_primary_endpoint(&configs);
    let timeout_secs = AgentLoop::resolve_timeout_secs(
        &configs,
        &["agent.timeout", "auxiliary.compression.timeout", "compression.timeout"],
        300,
    );

    let provider = InferenceProvider::new_with_timeout(base_url, api_key, timeout_secs);
    let resp = provider
        .chat_completion_typed(
            &model,
            &[json!({ "role": "user", "content": prompt })],
            None,
            Some(0.2),
            max_tokens.or_else(|| Some(AgentLoop::resolve_max_tokens(&configs))),
        )
        .await?;
    compression::parse_summary_response(&resp)
        .ok_or_else(|| anyhow::anyhow!("One-shot-Completion: leere Antwort vom Provider"))
}

pub(crate) enum CompSummaryOutcome {
    Summary(String),
    Empty,
    Failed(String),
    Cancelled,
}

pub(crate) async fn request_compression_summary(
    provider: &InferenceProvider,
    comp_model: &str,
    main_model: &str,
    prompt: &str,
    max_tokens: u32,
    turn_handle: Option<&Arc<TurnHandle>>,
) -> CompSummaryOutcome {
    let messages = [json!({ "role": "user", "content": prompt })];
    let fallback_allowed = !main_model.trim().is_empty() && comp_model != main_model;
    let candidates: &[&str] = if fallback_allowed {
        &[comp_model, main_model]
    } else {
        &[comp_model]
    };

    let comp_opts = hermes_providers::InferenceOptions {
        temperature: Some(0.2),
        max_tokens: Some(max_tokens),
        // Summarizer-Side-Call darf keinen fremden parallelen KV-Cache-Slot verdrängen
        // und braucht kein langes Thinking (beschleunigt Fazit-Compaction auf Qwen4 massiv).
        reasoning_effort: Some(hermes_providers::ReasoningEffort::None),
        cache_prompt: Some(false),
        kv_cache_slot: None,
        ..Default::default()
    };

    let mut last_err = String::new();
    for &candidate in candidates {
        let mut opts_for_attempt = comp_opts.clone();
        for attempt in 0..2 {
            let res = match turn_handle {
                Some(handle) => {
                    await_or_cancel(
                        handle,
                        provider.chat_completion_typed_with_options(
                            candidate,
                            &messages,
                            None,
                            opts_for_attempt.clone(),
                        ),
                    )
                    .await
                }
                None => Some(
                    provider
                        .chat_completion_typed_with_options(
                            candidate,
                            &messages,
                            None,
                            opts_for_attempt.clone(),
                        )
                        .await,
                ),
            };
            match res {
                None => return CompSummaryOutcome::Cancelled,
                Some(Ok(v)) => {
                    return match compression::parse_summary_response(&v) {
                        Some(text) => CompSummaryOutcome::Summary(text),
                        None => CompSummaryOutcome::Empty,
                    };
                }
                Some(Err(e)) => {
                    let msg_lc = e.message.to_ascii_lowercase();
                    let is_reasoning_param_err = attempt == 0
                        && e.kind == hermes_providers::ProviderErrorKind::BadRequest
                        && opts_for_attempt.reasoning_effort.is_some()
                        && (msg_lc.contains("reasoning_effort")
                            || msg_lc.contains("enable_thinking")
                            || msg_lc.contains("chat_template_kwargs")
                            || msg_lc.contains("invalid_value"));
                    if is_reasoning_param_err {
                        // Retry once without `reasoning_effort` if a local/custom server rejects it.
                        opts_for_attempt.reasoning_effort = None;
                        continue;
                    }
                    last_err = e.message;
                    break;
                }
            }
        }
    }
    CompSummaryOutcome::Failed(last_err)
}

/// Führt eine manuelle Session-Komprimierung (`/compact`, `session.compress`) durch:
/// nutzt `compression.model` (Fallback: Hauptmodell) und bewahrt Kopf- sowie letzte Turn-Gruppe.
pub async fn compress_session_manual(db: &Arc<StateDb>, session_id: &str) -> Result<Value> {
    let msgs_with_ids = db.get_messages_with_ids(session_id)?;
    if msgs_with_ids.len() < 4 {
        return Ok(json!({
            "ok": false,
            "reason": "zu wenige Messages für Kompression (<4)"
        }));
    }
    let configs = db.get_all_configs()?;
    let main_model = configs
        .get("model")
        .filter(|m| !m.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "default".to_string());
    let comp_model = configs
        .get("compression.model")
        .filter(|m| !m.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| main_model.clone());
    let comp_cfg = compression::CompressionConfig::from_configs(&configs);
    let (_provider_name, base_url, api_key) = AgentLoop::resolve_primary_endpoint(&configs);
    let timeout_secs = AgentLoop::resolve_timeout_secs(
        &configs,
        &["auxiliary.compression.timeout", "compression.timeout", "agent.timeout"],
        180,
    );
    let provider = InferenceProvider::new_with_timeout(base_url, api_key, timeout_secs);

    let msgs: Vec<Message> = msgs_with_ids.iter().map(|(_, m)| m.clone()).collect();
    let plan = compression::plan_manual_compression(&msgs);
    let (middle, middle_ids, prev_summary, summary_rowid, saved_tokens) = match plan {
        Some(p) => {
            let prev = p
                .summary_index
                .and_then(|i| msgs[i].content.as_deref())
                .map(|c| {
                    c.trim_start_matches(compression::COMPACTION_MARKER)
                        .trim()
                        .to_string()
                });
            let mid: Vec<Message> = (p.head_end..p.tail_start)
                .filter(|&i| Some(i) != p.summary_index)
                .map(|i| msgs[i].clone())
                .collect();
            let mid_ids: Vec<i64> = (p.head_end..p.tail_start)
                .filter(|&i| Some(i) != p.summary_index)
                .map(|i| msgs_with_ids[i].0)
                .collect();
            let s_rowid = p.summary_index.map(|i| msgs_with_ids[i].0);
            (mid, mid_ids, prev, s_rowid, p.middle_tokens)
        }
        None => {
            // Fallback falls alle Nachrichten zu einer einzelnen großen Turn-Gruppe gehören:
            // letzte 2 Nachrichten behalten, Rest zusammenfassen
            let keep = msgs.len().saturating_sub(2);
            if keep < 2 {
                return Ok(json!({
                    "ok": false,
                    "reason": "zu wenige komprimierbare Nachrichten"
                }));
            }
            let mid = msgs[..keep].to_vec();
            let mid_ids: Vec<i64> = msgs_with_ids[..keep].iter().map(|(id, _)| *id).collect();
            let tok: u64 = mid.iter().map(|m| compression::message_tokens(m) as u64).sum();
            (mid, mid_ids, None, None, tok)
        }
    };

    let turns_text = compression::render_turns(&middle);
    let prompt = compression::build_summary_prompt(prev_summary.as_deref(), &turns_text);
    let summary = match request_compression_summary(
        &provider,
        &comp_model,
        &main_model,
        &prompt,
        4096,
        None,
    )
    .await
    {
        CompSummaryOutcome::Summary(s) => s,
        CompSummaryOutcome::Empty => anyhow::bail!("Kompression: leere Antwort vom Modell"),
        CompSummaryOutcome::Failed(e) => anyhow::bail!("Kompression fehlgeschlagen: {e}"),
        CompSummaryOutcome::Cancelled => anyhow::bail!("Kompression abgebrochen"),
    };
    let summary = compression::truncate_chars(&summary, comp_cfg.summary_max_chars);

    let deactivated = db.deactivate_messages(session_id, &middle_ids).unwrap_or(0);
    if let Some(rowid) = summary_rowid {
        let _ = db.update_message_content(
            rowid,
            &format!("{}{}", compression::COMPACTION_MARKER, summary),
        );
    } else {
        let summary_msg = Message {
            id: uuid::Uuid::new_v4().to_string(),
            role: Role::System,
            content: Some(format!("{}{}", compression::COMPACTION_MARKER, summary)),
            reasoning: None,
            tool_call_id: None,
            tool_calls: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let _ = db.append_message(session_id, &summary_msg);
    }

    Ok(json!({
        "ok": true,
        "session_id": session_id,
        "model": comp_model,
        "deactivated_messages": deactivated,
        "saved_tokens": saved_tokens,
    }))
}

/// RAII-Cleanup: Registry-Eintrag wird auf jedem Exit-Pfad von `run_turn` entfernt (nur falls identisches Handle).
pub(crate) struct TurnGuard(pub(crate) String, pub(crate) Arc<TurnHandle>);
impl Drop for TurnGuard {
    fn drop(&mut self) {
        unregister_turn_if_same(&self.0, &self.1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn interrupt_steer_and_pause_resume_work_cooperatively() {
        let sid = "sess-steer-unit";
        let (handle, mut rx) = register_turn(sid);
        assert!(is_turn_active(sid));

        // Interrupt-Steer bricht wartendes Future sofort ab
        let h2 = Arc::clone(&handle);
        let waiter = tokio::spawn(async move {
            await_or_cancel_or_interrupt(&h2, std::future::pending::<()>()).await
        });
        tokio::task::yield_now().await;
        assert!(steer_turn_with_options(sid, "Stopp & umsteuern".into(), Vec::new(), true));
        let outcome = waiter.await.unwrap();
        assert!(matches!(outcome, TurnWait::InterruptedBySteer));
        let payload = rx.try_recv().unwrap();
        assert!(payload.interrupt);
        assert_eq!(payload.text, "Stopp & umsteuern");

        // Pause & Resume
        assert!(pause_turn(sid));
        let h3 = Arc::clone(&handle);
        let pause_waiter = tokio::spawn(async move {
            wait_while_paused(&h3).await;
            42u8
        });
        tokio::task::yield_now().await;
        assert!(!pause_waiter.is_finished());
        assert!(resume_turn(sid));
        assert_eq!(pause_waiter.await.unwrap(), 42);

        unregister_turn(sid);
        assert!(!is_turn_active(sid));
    }

    #[tokio::test]
    async fn request_compression_summary_retries_without_reasoning_effort_on_http_400() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let attempts = Arc::new(AtomicUsize::new(0));
        let seen_bodies = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let att_srv = Arc::clone(&attempts);
        let bodies_srv = Arc::clone(&seen_bodies);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = req.split_once("\r\n\r\n")
                    && let Ok(v) = serde_json::from_str::<Value>(body_str.trim())
                {
                    bodies_srv.lock().unwrap().push(v);
                }
                let call_idx = att_srv.fetch_add(1, Ordering::SeqCst);
                let (status_line, resp_body) = if call_idx == 0 {
                    (
                        "HTTP/1.1 400 Bad Request",
                        r#"{"error":{"message":"Invalid 'reasoning_effort' value: 'none'.","type":"invalid_request_error","param":"reasoning_effort","code":"invalid_value"}}"#,
                    )
                } else {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"choices":[{"message":{"role":"assistant","content":"Kompaktes Zwischenfazit OK"}}]}"#,
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let provider = InferenceProvider::new_with_timeout(
            format!("http://127.0.0.1:{port}/v1"),
            None,
            10,
        );
        let outcome = request_compression_summary(
            &provider,
            "qwen4-35b-a3b@q4_k_xl",
            "qwen4-35b-a3b@q4_k_xl",
            "Fasse zusammen",
            1024,
            None,
        )
        .await;

        match outcome {
            CompSummaryOutcome::Summary(s) => assert_eq!(s, "Kompaktes Zwischenfazit OK"),
            CompSummaryOutcome::Failed(e) => panic!("expected retry success, got Failed: {e}"),
            CompSummaryOutcome::Empty => panic!("expected retry success, got Empty"),
            CompSummaryOutcome::Cancelled => panic!("expected retry success, got Cancelled"),
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let bodies = seen_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0]["reasoning_effort"], "none");
        assert!(
            bodies[1].get("reasoning_effort").is_none(),
            "second attempt must omit reasoning_effort: {}",
            bodies[1]
        );
    }
}
