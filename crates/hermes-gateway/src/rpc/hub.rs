use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use crate::gateway_server::AppState;

/// Replay-Ring-Größe pro Session (Original: vergleichbar kleiner Ring).
const EVENT_RING_CAP: usize = 200;
/// Stage B: Implementierte JSON-RPC-Methoden (für `gateway.capabilities`).
pub(super) const STAGE_METHODS: &[&str] = &[
    "status",
    "ping",
    "config.get",
    "config.set",
    "session.list",
    "session.active_list",
    "session.most_recent",
    "session.resume",
    "session.status",
    "session.create",
    "session.delete",
    "session.title",
    "session.archive",
    "session.set_hidden",
    "session.close",
    "session.interrupt",
    "session.branch_stored",
    "sessions.export",
    "sessions.fork",
    "session.compress",
    "session.events.since",
    "prompt.submit",
    "prompt.background",
    "prompt.btw",
    "prompt.abort",
    "prompt.steer",
    "approval.answer",
    "model.options",
    "model.save_key",
    "model.disconnect",
    "model.set",
    "model.switch",
    "skills.list",
    "tools.status",
    "toolsets.get",
    "subagent.list",
    "subagent.tail",
    "subagent.steer",
    "subagent.interrupt",
    "delegation.status",
    "delegation.pause",
    "onboarding.start",
    "onboarding.state",
    "onboarding.skip",
    "onboarding.set_run",
    "i18n.languages",
    "i18n.catalog",
    "commands.list",
    "dashboard.overview",
    "test_controller.run",
    "test_controller.trends",
    "security.prompt_guard.status",
    "security.prompt_guard.scan",
    "profiles.create",
    "machine.facts",
    "project.facts",
    "llm.oneshot",
    "vault.add",
    "vault.list",
    "vault.remove",
    "vault.lock",
    "vault.unlock",
    "vault.sources",
    "vault.source.set",
    "spawn_tree.list",
    "spawn_tree.load",
    "spawn_tree.save",
    "shell.exec",
    "setup.runtime_check",
    "setup.status",
    "request.answer",
    "connectors.catalog",
    "connectors.list",
    "connectors.accounts",
    "connectors.connect",
    "connectors.accounts.remove",
    "connectors.accounts.rename",
    "connectors.policy.get",
    "connectors.policy.set",
    "connectors.tools",
    "connectors.operation.status",
    "connectors.operation.wake",
    "shared_metrics.set",
    "shared_metrics.status",
    "gateway.capabilities",
    "client.capabilities",
];

// ─────────────────────────────────────────────────────────────────────────────
// TurnGate: per-Session-Laufstatus + Queue-on-Busy-FIFO (REST & RPC gemeinsam)
// ─────────────────────────────────────────────────────────────────────────────

pub struct TurnJob {
    pub session_id: String,
    pub prompt: String,
    pub attachments: Vec<hermes_types::Attachment>,
    pub profile_db: Option<Arc<hermes_state::StateDb>>,
}

#[derive(Default)]
struct TurnGateInner {
    running: HashSet<String>,
    queued: HashMap<String, VecDeque<TurnJob>>,
}

#[derive(Default)]
pub struct TurnGate {
    inner: std::sync::Mutex<TurnGateInner>,
}

impl TurnGate {
    /// true, wenn für die Session gerade ein Turn läuft ODER noch Jobs in der Queue warten.
    pub fn is_busy(&self, session_id: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.running.contains(session_id)
            || inner.queued.get(session_id).is_some_and(|q| !q.is_empty())
    }

    pub fn mark_running(&self, session_id: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .running
            .insert(session_id.to_string());
    }

    /// Atomar als laufend markieren (`true`), falls die Session aktuell weder läuft noch wartende Jobs hat.
    pub fn try_mark_running(&self, session_id: &str) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.running.contains(session_id)
            || inner.queued.get(session_id).is_some_and(|q| !q.is_empty())
        {
            return false;
        }
        inner.running.insert(session_id.to_string())
    }

    /// Serialisiert parallele HTTP/Stream-Turns auf derselben `session_id`, bis ein aktiver Turn endet.
    pub async fn acquire_session(&self, session_id: &str) {
        while !self.try_mark_running(session_id) {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Atomar: beansprucht eine freie Session sofort (`Some(job)` → Session bereits als laufend
    /// markiert, Aufrufer muss starten) ODER reiht den Job in die FIFO-Queue ein (`None`).
    pub fn try_claim_or_enqueue(&self, job: TurnJob) -> Option<TurnJob> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.running.contains(&job.session_id)
            || inner
                .queued
                .get(&job.session_id)
                .is_some_and(|q| !q.is_empty())
        {
            inner
                .queued
                .entry(job.session_id.clone())
                .or_default()
                .push_back(job);
            None
        } else {
            inner.running.insert(job.session_id.clone());
            Some(job)
        }
    }

    /// Turn beendet → nächsten queueden Job abholen (FIFO), falls vorhanden.
    /// Bleibt ein Folge-Job in der Queue, bleibt die Session atomar als laufend markiert
    /// (kein TOCTOU-Fenster zwischen Release und Spawn).
    pub fn release(&self, session_id: &str) -> Option<TurnJob> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let job = inner
            .queued
            .get_mut(session_id)
            .and_then(VecDeque::pop_front);
        if inner
            .queued
            .get(session_id)
            .is_some_and(VecDeque::is_empty)
        {
            inner.queued.remove(session_id);
        }
        if job.is_some() {
            inner.running.insert(session_id.to_string());
        } else {
            inner.running.remove(session_id);
        }
        job
    }

    pub fn enqueue(&self, job: TurnJob) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queued
            .entry(job.session_id.clone())
            .or_default()
            .push_back(job);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RpcHub: Verbindungen, Session-Attachments, Event-Rings mit Seq-Stamping
// ─────────────────────────────────────────────────────────────────────────────

struct SessionRing {
    seq: u64,
    bytes: usize,
    truncated: bool,
    events: VecDeque<(u64, String)>, // (seq, komplettes Event-Frame als JSON)
}

pub struct RpcHub {
    next_conn_id: AtomicU64,
    replay_epoch: String,
    sinks: std::sync::Mutex<HashMap<u64, mpsc::UnboundedSender<String>>>,
    client_caps: std::sync::Mutex<HashMap<u64, Value>>,
    attachments: std::sync::Mutex<HashMap<String, Vec<u64>>>, // session_id -> conn_ids
    rings: std::sync::Mutex<HashMap<String, SessionRing>>,
}

impl Default for RpcHub {
    fn default() -> Self {
        Self::new()
    }
}

impl RpcHub {
    pub fn new() -> Self {
        Self {
            next_conn_id: AtomicU64::new(1),
            replay_epoch: uuid::Uuid::new_v4().to_string(),
            sinks: std::sync::Mutex::new(HashMap::new()),
            client_caps: std::sync::Mutex::new(HashMap::new()),
            attachments: std::sync::Mutex::new(HashMap::new()),
            rings: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn replay_epoch(&self) -> &str {
        &self.replay_epoch
    }

    /// Neue Verbindung registrieren; liefert (conn_id, Frame-Eingang).
    pub fn register(&self) -> (u64, mpsc::UnboundedReceiver<String>) {
        let id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        self.sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        (id, rx)
    }

    /// Client-Capabilities pro Verbindung merken (z. B. opt-in `openrpc_notifications`).
    pub fn set_client_capabilities(&self, conn_id: u64, caps: Value) {
        self.client_caps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(conn_id, caps);
    }

    fn wants_openrpc_notifications(&self, conn_id: u64) -> bool {
        self.client_caps
            .lock()
            .ok()
            .and_then(|g| g.get(&conn_id).cloned())
            .and_then(|c| c.get("openrpc_notifications").and_then(|v| v.as_bool()))
            .unwrap_or(false)
    }

    /// Verbindung entfernen (auch alle Attachments).
    pub fn unregister(&self, conn_id: u64) {
        if let Ok(mut atts) = self.attachments.lock() {
            for list in atts.values_mut() {
                list.retain(|c| *c != conn_id);
            }
            atts.retain(|_, v| !v.is_empty());
        }
        self.sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn_id);
        self.client_caps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn_id);
    }

    /// Frame an eine Verbindung schicken (no-op wenn weg).
    pub fn send_to(&self, conn_id: u64, frame: String) {
        if let Some(sinks) = self.sinks.lock().ok()
            && let Some(tx) = sinks.get(&conn_id)
        {
            let _ = tx.send(frame);
        }
    }

    /// Verbindung an eine Session attachen (Event-Routing).
    pub fn attach(&self, conn_id: u64, session_id: &str) {
        self.attachments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(session_id.to_string())
            .or_default()
            .push(conn_id);
    }

    /// Alle Session-IDs, an die `conn_id` aktuell angehängt ist (F-05: Session-gebundene Approval-Prüfung).
    pub fn attached_sessions_for_conn(&self, conn_id: u64) -> Vec<String> {
        let mut sessions: Vec<String> = self
            .attachments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, conns)| conns.contains(&conn_id))
            .map(|(sid, _)| sid.clone())
            .collect();
        sessions.sort();
        sessions
    }

    /// Event fuer eine Session stempeln (seq + Ring) und an alle attacheden Verbindungen senden.
    pub fn publish_event(&self, session_id: &str, payload: Value) -> Option<String> {
        let (canonical_type, canonical_payload) =
            crate::rpc_contract::map_event_to_openrpc(&payload);
        let frame = self.stamp(session_id, payload)?;
        let openrpc_frame = json!({
            "jsonrpc": "2.0",
            "method": canonical_type,
            "params": canonical_payload,
        })
        .to_string();
        if let Some(atts) = self.attachments.lock().ok()
            && let Some(conns) = atts.get(session_id)
        {
            for c in conns {
                self.send_to(*c, frame.clone());
                if self.wants_openrpc_notifications(*c) {
                    self.send_to(*c, openrpc_frame.clone());
                }
            }
        }
        Some(frame)
    }

    /// Globales Event ohne session_id (z. B. clarify_pending) an alle attacheden Verbindungen.
    pub fn publish_global(&self, payload: Value) {
        let (canonical_type, canonical_payload) =
            crate::rpc_contract::map_event_to_openrpc(&payload);
        let frame = json!({
            "jsonrpc": "2.0",
            "method": "event",
            "params": {
                "type": payload.get("type").cloned().unwrap_or(Value::Null),
                "session_id": Value::Null,
                "replay_epoch": &self.replay_epoch,
                "canonical_type": &canonical_type,
                "canonical_payload": &canonical_payload,
                "payload": payload,
            }
        })
        .to_string();
        let openrpc_frame = json!({
            "jsonrpc": "2.0",
            "method": canonical_type,
            "params": canonical_payload,
        })
        .to_string();
        if let Ok(atts) = self.attachments.lock() {
            for conns in atts.values() {
                for c in conns {
                    self.send_to(*c, frame.clone());
                    if self.wants_openrpc_notifications(*c) {
                        self.send_to(*c, openrpc_frame.clone());
                    }
                }
            }
        }
    }

    /// Seq stempeln + Ring pflegen (ohne Versand) - fuer den Event-Pump.
    fn stamp(&self, session_id: &str, payload: Value) -> Option<String> {
        let (canonical_type, canonical_payload) =
            crate::rpc_contract::map_event_to_openrpc(&payload);
        let mut rings = self.rings.lock().unwrap_or_else(|e| e.into_inner());
        let ring = rings
            .entry(session_id.to_string())
            .or_insert_with(|| SessionRing {
                seq: 0,
                bytes: 0,
                truncated: false,
                events: VecDeque::new(),
            });
        ring.seq += 1;
        let frame = json!({
            "jsonrpc": "2.0",
            "method": "event",
            "params": {
                "type": payload.get("type").cloned().unwrap_or(Value::Null),
                "session_id": session_id,
                "seq": ring.seq,
                "replay_epoch": &self.replay_epoch,
                "canonical_type": canonical_type,
                "canonical_payload": canonical_payload,
                "payload": payload,
            }
        })
        .to_string();
        ring.bytes = ring.bytes.saturating_add(frame.len());
        ring.events.push_back((ring.seq, frame.clone()));
        while ring.events.len() > EVENT_RING_CAP {
            if let Some((_, evicted)) = ring.events.pop_front() {
                ring.bytes = ring.bytes.saturating_sub(evicted.len());
                ring.truncated = true;
            }
        }
        Some(frame)
    }

    /// Replay: alle Events mit seq > after_seq (max. Ring-Groesse).
    pub fn events_since(&self, session_id: &str, after_seq: u64) -> (Vec<Value>, u64) {
        let (events, seq, _) = self.events_since_meta(session_id, after_seq);
        (events, seq)
    }

    /// OpenRPC-Replay inklusive `truncated`-Flag fuer `session.events.since`.
    pub fn events_since_meta(&self, session_id: &str, after_seq: u64) -> (Vec<Value>, u64, bool) {
        let rings = self.rings.lock().unwrap_or_else(|e| e.into_inner());
        match rings.get(session_id) {
            Some(ring) => {
                let first_kept = ring.events.front().map(|(s, _)| *s).unwrap_or(ring.seq + 1);
                let truncated = ring.truncated && after_seq + 1 < first_kept;
                let events = ring
                    .events
                    .iter()
                    .filter(|(s, _)| *s > after_seq)
                    .map(|(_, f)| serde_json::from_str(f).unwrap_or(Value::Null))
                    .collect();
                (events, ring.seq, truncated)
            }
            None => (Vec::new(), 0, false),
        }
    }

    /// OpenRPC `session.events.stats` Snapshot.
    pub fn events_stats(&self) -> Value {
        let rings = self.rings.lock().unwrap_or_else(|e| e.into_inner());
        let sessions = rings.len();
        let events: usize = rings.values().map(|r| r.events.len()).sum();
        let bytes: usize = rings.values().map(|r| r.bytes).sum();
        json!({
            "ok": true,
            "sessions": sessions,
            "events": events,
            "bytes": bytes,
            "max_per_session": EVENT_RING_CAP,
            "max_bytes_per_session": 2 * 1024 * 1024,
            "max_bytes_process": 32 * 1024 * 1024,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Event-Pump: event_bus → RpcHub (Seq-Stamping + Routing an attached Clients)
// ─────────────────────────────────────────────────────────────────────────────

pub fn spawn_event_pump(state: &AppState) {
    let hub = Arc::clone(&state.rpc_hub);
    let mut rx = state.event_bus.subscribe();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(raw) => {
                    // Frames ohne session_id sind global (z. B. clarify) → kein Session-Ring.
                    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                        let sid = v
                            .get("session_id")
                            .and_then(|s| s.as_str())
                            .map(str::to_string);
                        if let Some(sid) = sid {
                            hub.publish_event(&sid, v);
                        } else {
                            // Frames ohne session_id sind global (z. B. clarify) → alle attacheden Clients.
                            hub.publish_global(v);
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!("rpc_hub: event_bus broadcast lagged, {skipped} event(s) dropped");
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// Turn-Ausführung (gemeinsam für RPC-Submit & Queue-Drain)
// ─────────────────────────────────────────────────────────────────────────────

pub fn spawn_turn(state: AppState, job: TurnJob) {
    let sid = job.session_id.clone();
    let scoped_db = job
        .profile_db
        .clone()
        .or_else(hermes_state::current_scoped_profile_db);
    state.turn_gate.mark_running(&sid);
    let state_guard = state.clone();
    let sid_guard = sid.clone();
    tokio::spawn(async move {
        let gate_guard = SessionGateGuard::new(state_guard, sid_guard);
        let work = async move {
            let prof_name = state.db.current().profile_name();
            let _ = state.event_bus.send(
                json!({
                    "type": "turn_started",
                    "session_id": sid,
                    "profile": prof_name,
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string(),
            );
            match state
                .active_agent()
                .run_turn_with_attachments(&sid, &job.prompt, &job.attachments)
                .await
            {
                Ok(turn) => {
                    let (in_tok, out_tok, last_pt, calls) = state
                        .db
                        .get_session_token_details(&sid)
                        .unwrap_or((
                            turn.prompt_tokens as i64,
                            turn.completion_tokens as i64,
                            turn.last_prompt_tokens as i64,
                            turn.api_calls as i64,
                        ));
                    let total_in = in_tok.max(turn.prompt_tokens as i64);
                    let total_out = out_tok.max(turn.completion_tokens as i64);
                    let usage = json!({
                        "input_tokens": total_in,
                        "output_tokens": total_out,
                        "total_tokens": total_in.saturating_add(total_out),
                        "last_prompt_tokens": if last_pt > 0 { last_pt as u64 } else { turn.last_prompt_tokens },
                        "api_calls": calls.max(turn.api_calls as i64),
                    });
                    let _ = state.event_bus.send(
                        json!({
                            "type": "turn_complete",
                            "session_id": sid,
                            "profile": prof_name,
                            "reasoning": turn.reasoning.clone(),
                            "response": turn.response.clone(),
                            "tool_calls_count": turn.tool_calls.len(),
                            "aborted": turn.aborted,
                            "tps": turn.tps,
                            "duration_secs": turn.duration_secs,
                            "assistant_message_id": turn.assistant_message_id,
                            "usage": usage,
                            "timestamp": chrono::Utc::now().to_rfc3339()
                        })
                        .to_string(),
                    );
                }
                Err(e) => {
                    let _ = state.event_bus.send(
                        json!({
                            "type": "turn_error",
                            "session_id": sid,
                            "profile": prof_name,
                            "error": e.to_string(),
                            "timestamp": chrono::Utc::now().to_rfc3339()
                        })
                        .to_string(),
                    );
                }
            }
            // Queue-on-Busy: nächsten eingereihten Prompt bzw. BG-Job-Watcher innerhalb desselben
            // `scope_profile_db`-Scopes starten, damit Folge-Turns das richtige Profil behalten.
            gate_guard.finish_and_drain();
            drop(state);
        };
        if let Some(db) = scoped_db {
            hermes_state::scope_profile_db(db, work).await;
        } else {
            work.await;
        }
    });
}

/// RAII-Guard für `TurnGate`: garantiert auf jedem Exit-Pfad (inkl. Panic/Drop), dass der
/// Session-Lock sauber freigegeben und ggf. ein wartender Job angestoßen wird.
pub struct SessionGateGuard {
    state: AppState,
    session_id: String,
    disarmed: bool,
}

impl SessionGateGuard {
    pub fn new(state: AppState, session_id: impl Into<String>) -> Self {
        Self {
            state,
            session_id: session_id.into(),
            disarmed: false,
        }
    }

    pub fn finish_and_drain(mut self) {
        self.disarmed = true;
        finish_turn_and_drain(&self.state, &self.session_id);
    }
}

impl Drop for SessionGateGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            finish_turn_and_drain(&self.state, &self.session_id);
        }
    }
}

/// Turn-Abschluss: Gate freigeben und — falls ein Prompt eingereiht war (Queue-on-Busy) —
/// den nächsten starten. Wird von RPC-Turns UND dem REST-`/api/chat`-Pfad aufgerufen,
/// damit die FIFO über beide Eintritte funktioniert.
pub fn finish_turn_and_drain(state: &AppState, session_id: &str) {
    let pending_jobs = hermes_agent::take_session_bg_jobs(session_id);
    let pending_delegations = hermes_agent::take_session_delegations(session_id);
    if (!pending_jobs.is_empty() || !pending_delegations.is_empty())
        && !(cfg!(test) || std::env::var_os("RUST_TEST_THREADS").is_some())
    {
        spawn_bg_job_watcher(
            state.clone(),
            session_id.to_string(),
            pending_jobs,
            pending_delegations,
        );
    }
    if let Some(next) = state.turn_gate.release(session_id) {
        spawn_turn(state.clone(), next);
    }
}

/// Wartet asynchron auf ungesammelte Hintergrund-Jobs und Subagent-Delegationen einer Session und stößt
/// bei Abschluss automatisch einen Fortsetzungs-Turn an, damit Ergebnisse direkt im Chat landen.
fn spawn_bg_job_watcher(
    state: AppState,
    session_id: String,
    job_ids: Vec<String>,
    delegation_ids: Vec<String>,
) {
    let scoped_db = hermes_state::current_scoped_profile_db();
    tokio::spawn(async move {
        let scoped_db_inner = scoped_db.clone();
        let work = async move {
            let active_db = scoped_db_inner
                .unwrap_or_else(|| state.db.current());
            let timeout_secs = active_db
                .get_config("delegation.child_timeout_seconds")
                .ok()
                .flatten()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(300)
                .clamp(30, 3600);
            let max_polls = ((timeout_secs * 1000) / 400).max(1) as usize;
            let total_count = job_ids.len() + delegation_ids.len();
            let _ = state.event_bus.send(
                json!({
                    "type": "bg_jobs_waiting",
                    "session_id": session_id,
                    "count": total_count,
                    "job_ids": job_ids,
                    "delegation_ids": delegation_ids,
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string(),
            );
            let mut summaries = Vec::new();
            for id in &job_ids {
                let status_str = match hermes_tools::PROCESS_REGISTRY.wait(id, timeout_secs).await {
                    Some((info, timed_out)) => {
                        if timed_out {
                            format!("Timeout (>{timeout_secs}s) — {}", info.status.label())
                        } else {
                            info.status.label()
                        }
                    }
                    None => "nicht mehr in Registry".to_string(),
                };
                let log_raw = hermes_tools::PROCESS_REGISTRY.log(id).unwrap_or_default();
                let log_tail: String = if log_raw.chars().count() > 3500 {
                    let skip = log_raw.chars().count() - 3500;
                    format!("…\n{}", log_raw.chars().skip(skip).collect::<String>())
                } else {
                    log_raw
                };
                summaries.push(format!(
                    "=== Job {id} ({status_str}) ===\n{}",
                    if log_tail.trim().is_empty() {
                        "(keine Terminal-Ausgabe; prüfe erzeugte Ausgabedateien)"
                    } else {
                        log_tail.trim()
                    }
                ));
            }
            for del_id in &delegation_ids {
                let mut resolved = None;
                for _ in 0..max_polls {
                    match active_db.get_delegation(del_id) {
                        Ok(Some(d)) if d.status != "running" => {
                            resolved = Some(d);
                            break;
                        }
                        Ok(Some(_)) => {}
                        _ => break,
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
                if resolved.is_none() {
                    resolved = active_db.get_delegation(del_id).ok().flatten();
                }
                match resolved {
                    Some(d) => summaries.push(format!(
                        "=== Subagent {del_id} (Child-Session: {}, Status: {}) ===\nAufgabe: {}\n{}",
                        d.child_session_id,
                        d.status,
                        d.goal,
                        d.result_summary
                            .as_deref()
                            .or(d.error.as_deref())
                            .unwrap_or("(keine Zusammenfassung)")
                    )),
                    None => summaries.push(format!(
                        "=== Subagent {del_id} ===\n(Delegation nicht mehr gefunden)"
                    )),
                }
            }

            let prompt = format!(
                "[System-Benachrichtigung: Die in dieser Session gestarteten Hintergrundaufgaben/Subagenten sind abgeschlossen]\n\n{}\n\nAnalysiere nun die Ergebnisse bzw. erzeugten Dateien (falls noch nicht ausgewertet) und liefere dem Nutzer jetzt die vollständige Antwort im Chat.",
                summaries.join("\n\n")
            );
            let job = TurnJob {
                session_id: session_id.clone(),
                prompt,
                attachments: Vec::new(),
                profile_db: hermes_state::current_scoped_profile_db(),
            };
            if let Some(job) = state.turn_gate.try_claim_or_enqueue(job) {
                spawn_turn(state, job);
            }
        };
        if let Some(db) = scoped_db {
            hermes_state::scope_profile_db(db, work).await;
        } else {
            work.await;
        }
    });
}

