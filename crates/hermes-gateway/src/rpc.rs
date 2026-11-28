//! Stage A: JSON-RPC 2.0 über WebSocket — wire-kompatibel zum Original-`tui_gateway`.
//!
//! Protokoll (wie im Python-Original):
//! - Newline-delimitede JSON-Frames in beide Richtungen (`/api/ws`)
//! - `gateway.ready`-Notification direkt nach Accept
//! - Requests: `{"jsonrpc":"2.0","id":N,"method":"<name>","params":{...}}`
//! - Responses: `{"jsonrpc":"2.0","id":N,"result":{...}}` bzw. `{"error":{"code","message"}}`
//!   (Error-Codes: -32700 Parse, -32601 Unknown Method, -32602 Invalid Params, -32603 Internal)
//! - Events: Notification `{"jsonrpc":"2.0","method":"event","params":{"type","session_id","seq","payload"}}`
//!   — pro Session monoton wachsendes `seq` + Replay-Ring (letzte 200) für `session.events.since`.
//! - Queue-on-Busy: `prompt.submit` auf eine laufende Session wird in ein per-Session-FIFO
//!   eingereiht (`status:"queued"`) und läuft nach Turn-Abschluss weiter.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::ws::{Message as WsMessage, WebSocket};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::gateway_server::{AppState, GatewayServer};

/// Replay-Ring-Größe pro Session (Original: vergleichbar kleiner Ring).
const EVENT_RING_CAP: usize = 200;
/// Stage B: Implementierte JSON-RPC-Methoden (für `gateway.capabilities`).
const STAGE_METHODS: &[&str] = &[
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
pub struct TurnGate {
    running: std::sync::Mutex<HashSet<String>>,
    queued: std::sync::Mutex<HashMap<String, VecDeque<TurnJob>>>,
}

impl TurnGate {
    /// true, wenn für die Session gerade ein Turn läuft ODER noch Jobs in der Queue warten.
    pub fn is_busy(&self, session_id: &str) -> bool {
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if running.contains(session_id) {
            return true;
        }
        drop(running);
        let queued = self.queued.lock().unwrap_or_else(|e| e.into_inner());
        queued
            .get(session_id)
            .map(|q| !q.is_empty())
            .unwrap_or(false)
    }

    pub fn mark_running(&self, session_id: &str) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id.to_string());
    }

    /// Atomar als laufend markieren (`true`), falls die Session aktuell nicht als laufend markiert ist.
    pub fn try_mark_running(&self, session_id: &str) -> bool {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id.to_string())
    }

    /// Serialisiert parallele HTTP/Stream-Turns auf derselben `session_id`, bis ein aktiver Turn endet.
    pub async fn acquire_session(&self, session_id: &str) {
        while !self.try_mark_running(session_id) {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Turn beendet → nächsten queueden Job abholen (FIFO), falls vorhanden.
    pub fn release(&self, session_id: &str) -> Option<TurnJob> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
        let mut queued = self.queued.lock().unwrap_or_else(|e| e.into_inner());
        let job = queued.get_mut(session_id).and_then(VecDeque::pop_front);
        if let Some(q) = queued.get(session_id)
            && q.is_empty()
        {
            queued.remove(session_id);
        }
        job
    }

    pub fn enqueue(&self, job: TurnJob) {
        self.queued
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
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
            // Queue-on-Busy: nächsten eingereihten Prompt der Session starten.
            drop(state);
        };
        if let Some(db) = scoped_db {
            hermes_state::scope_profile_db(db, work).await;
        } else {
            work.await;
        }
        gate_guard.finish_and_drain();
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
    if let Some(next) = state.turn_gate.release(session_id) {
        let _ = hermes_agent::take_session_bg_jobs(session_id);
        let _ = hermes_agent::take_session_delegations(session_id);
        spawn_turn(state.clone(), next);
        return;
    }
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
        let work = async move {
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
                let status_str = match hermes_tools::PROCESS_REGISTRY.wait(id, 300).await {
                    Some((info, timed_out)) => {
                        if timed_out {
                            format!("Timeout (>300s) — {}", info.status.label())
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
                for _ in 0..750 {
                    match state.db.get_delegation(del_id) {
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
                    resolved = state.db.get_delegation(del_id).ok().flatten();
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
            if state.turn_gate.is_busy(&session_id) {
                state.turn_gate.enqueue(job);
            } else {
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

// ─────────────────────────────────────────────────────────────────────────────
// Method-Handler (Stage-A-Set)
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) fn rpc_result(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

pub(crate) fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }).to_string()
}

/// Session-Snapshot im Stil des Originals (`session.resume`-Result).
pub(crate) fn session_snapshot(state: &AppState, session_id: &str) -> Option<Value> {
    let msgs = state.db.get_messages_with_ids(session_id).ok()?;
    let items: Vec<Value> = msgs
        .iter()
        .map(|(row_id, m)| {
            json!({
                "id": m.id,
                "row_id": row_id,
                "role": m.role,
                "content": m.content.clone().unwrap_or_default(),
                "reasoning": m.reasoning.clone(),
                "tool_name": m.name.clone(),
                "timestamp": m.timestamp.to_rfc3339()
            })
        })
        .collect();
    Some(json!({
        "session_id": session_id,
        "message_count": items.len(),
        "messages": items,
        "running": state.turn_gate.is_busy(session_id),
    }))
}

/// OpenRPC / TUI Parity: Modell-Optionen aus DB-Config sammeln (kompatibel zu GET /api/model/options).
fn build_rpc_model_options(all: &HashMap<String, String>, active_provider: &str) -> Vec<Value> {
    let mut options: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    if let Some(m) = all.get("model").filter(|v| !v.trim().is_empty()) {
        seen.insert(m.clone());
        options.push(json!({
            "id": m,
            "label": format!("Primary ({m})"),
            "provider": active_provider,
            "source": "config:model",
        }));
    }
    if let Some(f) = all.get("fallback_model").filter(|v| !v.trim().is_empty())
        && seen.insert(f.clone()) {
            options.push(json!({
                "id": f,
                "label": format!("Fallback ({f})"),
                "provider": active_provider,
                "source": "config:fallback_model",
            }));
        }
    for k in all.keys() {
        if let Some(rest) = k.strip_prefix("provider.")
            && let Some(p) = rest.split('.').next().filter(|s| !s.is_empty()) {
                let id = format!("{p}/auto");
                if seen.insert(id.clone()) {
                    options.push(json!({
                        "id": id,
                        "label": format!("{p} (auto)"),
                        "provider": p,
                        "source": "config:provider",
                    }));
                }
            }
    }
    options
}

fn dispatch_model_set(state: &AppState, id: Value, params: &Value) -> String {
    let model = param_str(params, "model");
    let provider = param_str(params, "provider");
    if model.trim().is_empty() && provider.trim().is_empty() {
        return rpc_error(id, -32602, "model.set: model oder provider erforderlich");
    }
    if !model.trim().is_empty()
        && let Err(e) = state.db.set_config("model", model.trim()) {
            return rpc_error(id, -32603, &format!("model.set: {e}"));
        }
    if !provider.trim().is_empty()
        && let Err(e) = state.db.set_config("model.provider", provider.trim()) {
            return rpc_error(id, -32603, &format!("model.set provider: {e}"));
        }
    let all = state.db.get_all_configs().unwrap_or_default();
    let cur_provider = all.get("model.provider").cloned().unwrap_or_else(|| "lmstudio".to_string());
    let cur_model = all.get("model").cloned().unwrap_or_default();
    rpc_result(
        id,
        json!({ "ok": true, "model": cur_model, "provider": cur_provider }),
    )
}

async fn dispatch_skills_list(state: &AppState, id: Value) -> String {
    let axum::Json(payload) =
        GatewayServer::skills_list_handler(axum::extract::State(state.clone())).await;
    let skills = if let Some(arr) = payload.as_array() {
        Value::Array(arr.clone())
    } else if let Some(arr) = payload.get("skills").and_then(|s| s.as_array()) {
        Value::Array(arr.clone())
    } else {
        json!([])
    };
    rpc_result(id, json!({ "ok": true, "skills": skills }))
}

async fn dispatch_tools_status(state: &AppState, id: Value) -> String {
    let axum::Json(toolsets) =
        GatewayServer::toolsets_get_handler(axum::extract::State(state.clone())).await;
    rpc_result(id, json!({ "ok": true, "toolsets": toolsets }))
}

/// Stage B: String-Parameter aus JSON-Params lesen (leer wenn nicht vorhanden).
pub(crate) fn param_str(params: &Value, key: &str) -> String {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

/// Stage B: SessionSummary → JSON (gemeinsam für list/active_list/most_recent/spawn_tree).
pub(crate) fn session_summary_json(s: &hermes_state::SessionSummary) -> Value {
    json!({
        "id": s.id,
        "title": s.title.clone(),
        "source": s.source,
        "model": s.model.clone(),
        "last_activity_at": s.last_activity_at,
        "message_count": s.message_count,
        "pinned": s.pinned,
        "parent_session_id": s.parent_session_id.clone(),
    })
}

/// Stage B: Bekannte Chat-Plattformen (config-backed Connector-Registry).
const PLATFORMS: &[(&str, &str)] = &[
    ("telegram", "Telegram-Bot (Long-Polling)"),
    ("discord", "Discord-Bot (Gateway)"),
    ("slack", "Slack-Bot (Socket-Mode)"),
];

/// Stage B: Gemeinsame Submit-Logik für prompt.submit / prompt.background / prompt.btw.
fn submit_prompt(state: &AppState, id: Value, params: &Value, mode: Option<&str>) -> String {
    let text = params.get("text").or_else(|| params.get("prompt")).and_then(|t| t.as_str()).unwrap_or("");
    let attachments: Vec<hermes_types::Attachment> = params
        .get("attachments")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    if text.is_empty()
        && attachments.is_empty()
        && !params
            .get("queued")
            .map(|q| q.as_bool().unwrap_or(false))
            .unwrap_or(false)
    {
        return rpc_error(id, -32602, "prompt.submit: text erforderlich");
    }
    let sid = params
        .get("session_id")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();
    // Session sicherstellen (idempotent — existiert sie schon, schlägt das INSERT harmlos fehl).
    let _ = state.db.create_session(&sid, "rpc", None);

    let scoped_db = hermes_state::current_scoped_profile_db();
    if state.turn_gate.is_busy(&sid) {
        state.turn_gate.enqueue(TurnJob {
            session_id: sid.clone(),
            prompt: text.to_string(),
            attachments,
            profile_db: scoped_db,
        });
        rpc_result(id, json!({ "status": "queued", "session_id": sid }))
    } else {
        spawn_turn(
            state.clone(),
            TurnJob {
                session_id: sid.clone(),
                prompt: text.to_string(),
                attachments,
                profile_db: scoped_db,
            },
        );
        let result = match mode {
            Some(m) => json!({ "status": "accepted", "session_id": sid, "mode": m }),
            None => json!({ "status": "accepted", "session_id": sid }),
        };
        rpc_result(id, result)
    }
}

/// Dispatch eines JSON-RPC-Requests. Liefert das Response-Frame (String).
pub async fn dispatch_rpc(state: &AppState, conn_id: u64, req: &Value) -> String {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = match req.get("method").and_then(|m| m.as_str()) {
        Some(m) => m.to_string(),
        None => return rpc_error(id, -32600, "Invalid Request: method fehlt"),
    };
    let params = req.get("params").cloned().unwrap_or(json!({}));

    match method.as_str() {
        // ── Status & Config ────────────────────────────────────────────────
        "status" => rpc_result(
            id,
            json!({
                "status": "healthy",
                "backend": "rusty-hermes-core",
                "version": env!("CARGO_PKG_VERSION"),
                "active_profile": state.db.current().profile_name(),
                "db_integrity": state.db.check_integrity().unwrap_or_else(|e| e.to_string()),
            }),
        ),
        "config.get" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            match params.get("key").and_then(|k| k.as_str()) {
                Some(key) => rpc_result(
                    id,
                    json!({ "ok": true, "key": key, "value": all.get(key).cloned() }),
                ),
                None => rpc_result(id, json!({ "ok": true, "configs": all })),
            }
        }
        "config.set" => {
            let key = params.get("key").and_then(|k| k.as_str()).unwrap_or("");
            let value = params.get("value").map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            });
            match (key, value) {
                ("", _) | (_, None) => {
                    rpc_error(id, -32602, "config.set: key und value erforderlich")
                }
                (k, Some(v)) => match state.db.set_config(k, &v) {
                    Ok(()) => rpc_result(id, json!({ "ok": true })),
                    Err(e) => rpc_error(id, -32603, &format!("config.set fehlgeschlagen: {e}")),
                },
            }
        }

        // ── Sessions ───────────────────────────────────────────────────────
        "session.list" => match state.db.list_sessions() {
            Ok(sessions) => rpc_result(
                id,
                json!({
                    "ok": true,
                    "sessions": sessions.iter().map(|s| json!({
                        "id": s.id,
                        "title": s.title.clone(),
                        "source": s.source,
                        "model": s.model.clone(),
                        "last_activity_at": s.last_activity_at,
                        "message_count": s.message_count,
                        "pinned": s.pinned,
                        "parent_session_id": s.parent_session_id.clone(),
                    })).collect::<Vec<_>>(),
                }),
            ),
            Err(e) => rpc_error(id, -32603, &format!("session.list: {e}")),
        },
        "session.resume" => {
            let sid = params
                .get("session_id")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.resume: session_id erforderlich");
            }
            match state.db.get_session_summary(sid) {
                Ok(Some(_)) => {
                    // Attach: diese Verbindung erhält ab jetzt die Events der Session.
                    state.rpc_hub.attach(conn_id, sid);
                    rpc_result(
                        id,
                        session_snapshot(state, sid)
                            .unwrap_or(json!({ "ok": false, "error": "Snapshot fehlgeschlagen" })),
                    )
                }
                Ok(None) => rpc_error(id, 4064, &format!("Session nicht gefunden: {sid}")),
                Err(e) => rpc_error(id, -32603, &format!("session.resume: {e}")),
            }
        }
        "session.status" => {
            let sid = params
                .get("session_id")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.status: session_id erforderlich");
            }
            match state.db.get_session_summary(sid) {
                Ok(Some(s)) => rpc_result(
                    id,
                    json!({
                        "ok": true,
                        "session_id": sid,
                        "running": state.turn_gate.is_busy(sid),
                        "message_count": s.message_count,
                        "last_activity_at": s.last_activity_at,
                    }),
                ),
                Ok(None) => rpc_error(id, 4064, &format!("Session nicht gefunden: {sid}")),
                Err(e) => rpc_error(id, -32603, &format!("session.status: {e}")),
            }
        }
        "session.create" => {
            let new_id = params
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("sess-{}", chrono::Utc::now().timestamp_millis()));
            let source = params
                .get("source")
                .and_then(|s| s.as_str())
                .unwrap_or("rpc");
            match state.db.create_session(&new_id, source, None) {
                Ok(()) => {
                    let _ = state.event_bus.send(
                        json!({ "type": "sessions_changed", "session_id": new_id }).to_string(),
                    );
                    rpc_result(id, json!({ "ok": true, "session_id": new_id }))
                }
                Err(e) => rpc_error(id, -32603, &format!("session.create: {e}")),
            }
        }
        "session.delete" => {
            let sid = params
                .get("session_id")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.delete: session_id erforderlich");
            }
            match state.db.delete_session(sid) {
                Ok(()) => {
                    let _ = state.event_bus.send(
                        json!({ "type": "sessions_changed", "session_id": sid }).to_string(),
                    );
                    rpc_result(id, json!({ "ok": true }))
                }
                Err(e) => rpc_error(id, -32603, &format!("session.delete: {e}")),
            }
        }
        "session.events.since" => {
            let sid = params
                .get("session_id")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.events.since: session_id erforderlich");
            }
            let after_seq = params
                .get("after_seq")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let (events, last_seq, truncated) = state.rpc_hub.events_since_meta(sid, after_seq);
            let count = events.len();
            let open_requests = crate::rpc_contract::collect_open_requests(sid);
            rpc_result(
                id,
                json!({
                    "ok": true,
                    "session_id": sid,
                    "events": events,
                    "last_seq": last_seq,
                    "latest_seq": last_seq,
                    "truncated": truncated,
                    "count": count,
                    "epoch": state.rpc_hub.replay_epoch(),
                    "open_requests": open_requests,
                }),
            )
        }

        // ── Prompt / Turn-Kontrolle (Queue-on-Busy) ────────────────────────
        "prompt.submit" => submit_prompt(state, id, &params, None),
        "prompt.abort" => {
            let sid = params
                .get("session_id")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if sid.is_empty() {
                return rpc_error(id, -32602, "prompt.abort: session_id erforderlich");
            }
            let aborted = hermes_agent::request_abort(sid);
            rpc_result(id, json!({ "ok": true, "aborted": aborted }))
        }
        "prompt.steer" => {
            let sid = params.get("session_id").and_then(|t| t.as_str()).unwrap_or("");
            let text = params.get("text").and_then(|t| t.as_str()).unwrap_or("");
            if sid.is_empty() || text.is_empty() {
                return rpc_error(id, -32602, "prompt.steer: session_id und text erforderlich");
            }
            let steered = hermes_agent::steer_turn(sid, text.to_string());
            rpc_result(id, json!({ "ok": true, "steered": steered }))
        }

        // ── Approval (TUI/Client-Answer für den Approval-Flow) ────────────────
        "approval.answer" => {
            let approval_id = param_str(&params, "id");
            let decision = param_str(&params, "decision");
            match hermes_agent::approval::ApprovalDecision::parse(&decision) {
                Some(d) if !approval_id.is_empty() && hermes_agent::approval::answer_approval(&approval_id, d) => {
                    rpc_result(id, json!({ "ok": true }))
                }
                _ => rpc_error(
                    id,
                    -32602,
                    "approval.answer: id und gültige decision (approve|deny|approve_pattern) erforderlich",
                ),
            }
        }

        // ── Stage B: Parität zum Original-tui_gateway (Methodengruppen) ───────
        "ping" => rpc_result(
            id,
            json!({ "ok": true, "ts": chrono::Utc::now().to_rfc3339() }),
        ),

        "model.set" | "model.switch" => dispatch_model_set(state, id, &params),
        "skills.list" => dispatch_skills_list(state, id).await,
        "tools.status" | "toolsets.get" => dispatch_tools_status(state, id).await,
        "gateway.capabilities" => {
            let mut methods: Vec<&str> = STAGE_METHODS.to_vec();
            for m in crate::rpc_contract::OPENRPC_CONTRACT_METHODS {
                if !methods.contains(m) {
                    methods.push(*m);
                }
            }
            rpc_result(
                id,
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "features": ["queue_on_busy", "event_replay", "reasoning_persistence", "delegation", "vault", "openrpc_contract_sync"],
                    "methods": methods,
                }),
            )
        }

        "client.capabilities" => {
            state.rpc_hub.set_client_capabilities(conn_id, params.clone());
            rpc_result(id, json!({ "ok": true, "received": params }))
        }

        // ── Sessions (Ergänzung zu Stage A) ────────────────────────────────
        "session.active_list" => match state.db.list_sessions() {
            Ok(sessions) => rpc_result(
                id,
                json!({ "ok": true, "sessions": sessions.iter().map(session_summary_json).collect::<Vec<_>>() }),
            ),
            Err(e) => rpc_error(id, -32603, &format!("session.active_list: {e}")),
        },
        "session.most_recent" => match state.db.list_sessions() {
            Ok(sessions) => {
                let latest = sessions.iter().max_by(|a, b| {
                    a.last_activity_at
                        .partial_cmp(&b.last_activity_at)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
                rpc_result(
                    id,
                    json!({ "ok": true, "session": latest.map(session_summary_json) }),
                )
            }
            Err(e) => rpc_error(id, -32603, &format!("session.most_recent: {e}")),
        },
        "session.title" => {
            let sid = param_str(&params, "session_id");
            let title = param_str(&params, "title");
            if sid.is_empty() || title.is_empty() {
                return rpc_error(
                    id,
                    -32602,
                    "session.title: session_id und title erforderlich",
                );
            }
            match state.db.update_session_title(&sid, &title) {
                Ok(()) => {
                    let _ = state.event_bus.send(
                        json!({ "type": "session_title", "session_id": sid, "title": title }).to_string(),
                    );
                    rpc_result(id, json!({ "ok": true, "session_id": sid, "title": title }))
                }
                Err(e) => rpc_error(id, -32603, &format!("session.title: {e}")),
            }
        }
        "session.archive" | "session.set_hidden" => {
            let sid = param_str(&params, "session_id");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.archive: session_id erforderlich");
            }
            let archived = params
                .get("archived")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            match state.db.set_session_archived(&sid, archived) {
                Ok(()) => rpc_result(
                    id,
                    json!({ "ok": true, "session_id": sid, "archived": archived }),
                ),
                Err(e) => rpc_error(id, -32603, &format!("session.archive: {e}")),
            }
        }
        "session.close" => {
            let sid = param_str(&params, "session_id");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.close: session_id erforderlich");
            }
            let reason = params
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            match state.db.close_session(&sid, reason.as_deref()) {
                Ok(()) => rpc_result(id, json!({ "ok": true, "session_id": sid })),
                Err(e) => rpc_error(id, -32603, &format!("session.close: {e}")),
            }
        }
        "session.interrupt" => {
            let sid = param_str(&params, "session_id");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.interrupt: session_id erforderlich");
            }
            let aborted = hermes_agent::request_abort(&sid);
            rpc_result(id, json!({ "ok": true, "aborted": aborted }))
        }
        "session.branch_stored" => {
            let mut src_sid = param_str(&params, "source_session_id");
            if src_sid.is_empty() {
                src_sid = param_str(&params, "session_id");
            }
            if src_sid.is_empty() {
                return rpc_error(
                    id,
                    -32602,
                    "session.branch_stored: source_session_id erforderlich",
                );
            }
            let new_id = params
                .get("new_session_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("branch-{}", chrono::Utc::now().timestamp_millis()));
            let msgs = match state.db.get_messages_with_ids(&src_sid) {
                Ok(m) => m,
                Err(e) => return rpc_error(id, -32603, &format!("session.branch_stored: {e}")),
            };
            let last_rowid = params
                .get("up_to_message_id")
                .and_then(|v| v.as_i64())
                .or_else(|| msgs.last().map(|(rid, _)| *rid));
            let last_rowid = match last_rowid {
                Some(r) => r,
                None => {
                    return rpc_error(
                        id,
                        -32603,
                        "session.branch_stored: keine Messages in Source-Session",
                    );
                }
            };
            match state.db.branch_session(&src_sid, &new_id, last_rowid) {
                Ok(n) => rpc_result(
                    id,
                    json!({ "ok": true, "source_session_id": src_sid, "new_session_id": new_id, "copied_messages": n }),
                ),
                Err(e) => rpc_error(id, -32603, &format!("session.branch_stored: {e}")),
            }
        }

        // ── Model-Management (config-backed) ────────────────────────────────
        "model.options" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let provider = all
                .get("model.provider")
                .cloned()
                .unwrap_or_else(|| "lmstudio".to_string());
            let model = all.get("model").cloned().filter(|m| !m.trim().is_empty());
            rpc_result(
                id,
                json!({
                    "ok": true,
                    "provider": provider,
                    "model": model,
                    "known_providers": ["lmstudio","openai","anthropic","gemini","groq","mistral","together","xai","deepseek","openrouter","ollama","vllm"],
                    "options": build_rpc_model_options(&all, &provider),
                }),
            )
        }
        "model.save_key" => {
            let provider = param_str(&params, "provider");
            let key = param_str(&params, "api_key");
            if key.is_empty() {
                return rpc_error(id, -32602, "model.save_key: api_key erforderlich");
            }
            // Provider-spezifisch UND generisch speichern (Agent liest <PROVIDER>_API_KEY mit CUSTOM_API_KEY-Fallback).
            let mut saved = Vec::new();
            if !provider.is_empty() {
                let pk = format!("{}_API_KEY", provider.to_uppercase().replace('-', "_"));
                if state.db.set_config(&pk, &key).is_ok() {
                    saved.push(pk);
                }
            }
            if state.db.set_config("CUSTOM_API_KEY", &key).is_ok() {
                saved.push("CUSTOM_API_KEY".to_string());
            }
            rpc_result(id, json!({ "ok": !saved.is_empty(), "keys": saved }))
        }
        "model.disconnect" => {
            let provider = param_str(&params, "provider");
            if provider.is_empty() {
                return rpc_error(id, -32602, "model.disconnect: provider erforderlich");
            }
            // Leerer Key = getrennt (Agent filtert leere Keys heraus).
            let pk = format!("{}_API_KEY", provider.to_uppercase().replace('-', "_"));
            let _ = state.db.set_config(&pk, "");
            let _ = state.db.set_config("CUSTOM_API_KEY", "");
            rpc_result(id, json!({ "ok": true, "provider": provider }))
        }

        // ── Prompt (Ergänzung zu Stage A) ───────────────────────────────────
        "prompt.background" | "prompt.btw" => {
            let mode = if method == "prompt.btw" {
                Some("btw")
            } else {
                None
            };
            submit_prompt(state, id, &params, mode)
        }

        // ── Subagents / Delegation (async_delegations-Tabelle) ─────────────
        "subagent.list" | "delegation.status" => {
            let parent = params
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            match state.db.list_all_delegations(parent.as_deref()) {
                Ok(delegs) => rpc_result(
                    id,
                    json!({
                        "ok": true,
                        "delegations": delegs.iter().map(|d| json!({
                            "id": d.id,
                            "parent_session_id": d.parent_session_id,
                            "child_session_id": d.child_session_id,
                            "goal": d.goal,
                            "status": d.status,
                            "result_summary": d.result_summary.clone(),
                            "error": d.error.clone(),
                            "created_at": d.created_at,
                            "finished_at": d.finished_at,
                        })).collect::<Vec<_>>(),
                    }),
                ),
                Err(e) => rpc_error(id, -32603, &format!("subagent.list: {e}")),
            }
        }
        "subagent.tail" => {
            let did = param_str(&params, "id");
            if did.is_empty() {
                return rpc_error(id, -32602, "subagent.tail: id erforderlich");
            }
            match state.db.get_delegation(&did) {
                Ok(Some(d)) => {
                    // Live-Transkript der Child-Session (letzte 50 Messages).
                    let msgs = state
                        .db
                        .get_messages(&d.child_session_id)
                        .unwrap_or_default();
                    let tail: Vec<Value> = msgs
                        .iter()
                        .rev()
                        .take(50)
                        .map(|m| json!({ "role": m.role, "content": m.content.clone().unwrap_or_default() }))
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    rpc_result(
                        id,
                        json!({ "ok": true, "id": d.id, "status": d.status, "tail": tail }),
                    )
                }
                Ok(None) => rpc_error(id, 4064, &format!("Delegation not found: {did}")),
                Err(e) => rpc_error(id, -32603, &format!("subagent.tail: {e}")),
            }
        }
        "subagent.steer" | "subagent.interrupt" => {
            let did = param_str(&params, "id");
            if did.is_empty() {
                return rpc_error(id, -32602, &format!("{method}: id erforderlich"));
            }
            match state.db.get_delegation(&did) {
                Ok(Some(d)) => {
                    let ok = if method == "subagent.steer" {
                        let text = param_str(&params, "text");
                        if text.is_empty() {
                            return rpc_error(id, -32602, "subagent.steer: text erforderlich");
                        }
                        hermes_agent::steer_turn(&d.child_session_id, text)
                    } else {
                        hermes_agent::request_abort(&d.child_session_id)
                    };
                    rpc_result(id, json!({ "ok": true, "applied": ok }))
                }
                Ok(None) => rpc_error(id, 4064, &format!("Delegation not found: {did}")),
                Err(e) => rpc_error(id, -32603, &format!("{method}: {e}")),
            }
        }
        "delegation.pause" => rpc_error(
            id,
            -32602,
            "delegation.pause: nicht in diesem Build unterstützt (nutze subagent.interrupt)",
        ),

        // ── Onboarding (config-backed State-Machine) ────────────────────────
        "onboarding.state" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let raw = all
                .get("onboarding.state")
                .cloned()
                .unwrap_or_else(|| json!({ "step": "start", "completed": false }).to_string());
            let st: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
            rpc_result(id, json!({ "ok": true, "state": st }))
        }
        "onboarding.start" | "onboarding.skip" => {
            let completed = method == "onboarding.skip";
            let st =
                json!({ "step": if completed { "done" } else { "start" }, "completed": completed });
            match state.db.set_config("onboarding.state", &st.to_string()) {
                Ok(()) => rpc_result(id, json!({ "ok": true, "state": st })),
                Err(e) => rpc_error(id, -32603, &format!("{method}: {e}")),
            }
        }
        "onboarding.set_run" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let mut st: Value = all
                .get("onboarding.state")
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_else(|| json!({ "step": "start", "completed": false }));
            if let Some(obj) = st.as_object_mut() {
                obj.insert("last_run".into(), params.clone());
            }
            match state.db.set_config("onboarding.state", &st.to_string()) {
                Ok(()) => rpc_result(id, json!({ "ok": true, "state": st })),
                Err(e) => rpc_error(id, -32603, &format!("onboarding.set_run: {e}")),
            }
        }

        // ── i18n (eingebetteter Minimal-Katalog) ────────────────────────────
        "i18n.languages" => rpc_result(
            id,
            json!({ "ok": true, "languages": ["en", "de"], "default": "de" }),
        ),
        "i18n.catalog" => {
            let lang = param_str(&params, "lang");
            let catalog: Value = if lang == "en" {
                json!({
                    "send": "Send", "stop": "Stop", "new_session": "New session",
                    "settings": "Settings", "reasoning": "Reasoning", "search": "Search sessions…",
                })
            } else {
                json!({
                    "send": "Senden", "stop": "Stopp", "new_session": "Neue Session",
                    "settings": "Einstellungen", "reasoning": "Denkprozess", "search": "Sessions durchsuchen…",
                })
            };
            rpc_result(
                id,
                json!({ "ok": true, "lang": if lang.is_empty() { "de" } else { lang.as_str() }, "catalog": catalog }),
            )
        }

        // ── Profiles ────────────────────────────────────────────────────────
        "profiles.create" => {
            let name = param_str(&params, "name");
            if name.is_empty() {
                return rpc_error(id, -32602, "profiles.create: name erforderlich");
            }
            let safe = hermes_state::StateDb::sanitize_profile_name(&name);
            let db_path = hermes_state::StateDb::profile_db_path(&safe);
            if let Some(parent) = db_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match hermes_state::StateDb::open(&db_path) {
                Ok(_) => rpc_result(
                    id,
                    json!({ "ok": true, "name": safe, "db_path": db_path.to_string_lossy() }),
                ),
                Err(e) => rpc_error(id, -32603, &format!("profiles.create: {e}")),
            }
        }

        // ── Facts / Diagnostics ─────────────────────────────────────────────
        "machine.facts" => rpc_result(
            id,
            json!({
                "ok": true,
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
                "hostname": std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default(),
            }),
        ),
        "project.facts" => {
            let cwd = std::env::current_dir()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            // Git-Info (best-effort, nur wenn Repo vorhanden).
            let git_branch = std::process::Command::new("git")
                .args(["rev-parse", "--abbrev-ref", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
            let git_repo = std::process::Command::new("git")
                .args(["rev-parse", "--show-toplevel"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
            rpc_result(
                id,
                json!({ "ok": true, "cwd": cwd, "git_branch": git_branch, "git_repo_root": git_repo }),
            )
        }

        // ── LLM One-shot & manuelle Kompression ─────────────────────────────
        "llm.oneshot" => {
            let prompt = param_str(&params, "prompt");
            if prompt.is_empty() {
                return rpc_error(id, -32602, "llm.oneshot: prompt erforderlich");
            }
            let db = state.db.current();
            match hermes_agent::oneshot_completion(&db, &prompt, None).await {
                Ok(text) => rpc_result(id, json!({ "ok": true, "response": text })),
                Err(e) => rpc_error(id, -32603, &format!("llm.oneshot: {e}")),
            }
        }
        "session.compress" => {
            let sid = param_str(&params, "session_id");
            if sid.is_empty() {
                return rpc_error(id, -32602, "session.compress: session_id erforderlich");
            }
            let db = state.db.current();
            match hermes_agent::compress_session_manual(&db, &sid).await {
                Ok(val) => rpc_result(id, val),
                Err(e) => rpc_error(id, -32603, &format!("session.compress: {e}")),
            }
        }

        // ── Vault (Credential-/Secret-Speicher) ─────────────────────────────
        "vault.add" => {
            let key = param_str(&params, "key");
            let value = param_str(&params, "value");
            if key.is_empty() || value.is_empty() {
                return rpc_error(id, -32602, "vault.add: key und value erforderlich");
            }
            let owner = params
                .get("owner")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let source = params
                .get("source")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            match state
                .db
                .vault_add(&key, &value, owner.as_deref(), source.as_deref())
            {
                Ok(()) => rpc_result(id, json!({ "ok": true, "key": key })),
                Err(e) => rpc_error(id, -32603, &format!("vault.add: {e}")),
            }
        }
        "vault.list" => {
            let include_values = params
                .get("include_values")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match state.db.vault_list(include_values) {
                Ok(items) => rpc_result(id, json!({ "ok": true, "items": items })),
                Err(e) => rpc_error(id, -32603, &format!("vault.list: {e}")),
            }
        }
        "vault.remove" => {
            let key = param_str(&params, "key");
            if key.is_empty() {
                return rpc_error(id, -32602, "vault.remove: key erforderlich");
            }
            match state.db.vault_remove(&key) {
                Ok(removed) => rpc_result(id, json!({ "ok": true, "removed": removed })),
                Err(e) => rpc_error(id, -32603, &format!("vault.remove: {e}")),
            }
        }
        "vault.lock" | "vault.unlock" => {
            let locked = method == "vault.lock";
            match state
                .db
                .set_config("vault.locked", if locked { "1" } else { "0" })
            {
                Ok(()) => rpc_result(id, json!({ "ok": true, "locked": locked })),
                Err(e) => rpc_error(id, -32603, &format!("{method}: {e}")),
            }
        }
        "vault.sources" => match state.db.vault_list(false) {
            Ok(items) => {
                let mut sources: Vec<String> =
                    items.iter().filter_map(|i| i.source.clone()).collect();
                sources.sort();
                sources.dedup();
                let backend = state
                    .db
                    .get_config("vault.backend")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "Windows DPAPI Native".to_string());
                let integration = state
                    .db
                    .get_config("vault.integration")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "None".to_string());
                rpc_result(
                    id,
                    json!({
                        "ok": true,
                        "sources": sources,
                        "backend": backend,
                        "integration": integration
                    }),
                )
            }
            Err(e) => rpc_error(id, -32603, &format!("vault.sources: {e}")),
        },
        "vault.source.set" => {
            let source = param_str(&params, "source");
            if source.is_empty() {
                return rpc_error(id, -32602, "vault.source.set: source erforderlich");
            }
            match state.db.set_config("vault.default_source", &source) {
                Ok(()) => rpc_result(id, json!({ "ok": true, "default_source": source })),
                Err(e) => rpc_error(id, -32603, &format!("vault.source.set: {e}")),
            }
        }

        // ── spawn_tree (Session-Baum via parent_session_id) ────────────────
        "spawn_tree.list" => match state.db.list_sessions() {
            Ok(sessions) => {
                let nodes: Vec<Value> = sessions.iter().map(session_summary_json).collect();
                rpc_result(id, json!({ "ok": true, "nodes": nodes }))
            }
            Err(e) => rpc_error(id, -32603, &format!("spawn_tree.list: {e}")),
        },
        "spawn_tree.load" => {
            let sid = param_str(&params, "session_id");
            if sid.is_empty() {
                return rpc_error(id, -32602, "spawn_tree.load: session_id erforderlich");
            }
            match state.db.get_session_summary(&sid) {
                Ok(Some(s)) => {
                    let children = state
                        .db
                        .list_sessions()
                        .unwrap_or_default()
                        .iter()
                        .filter(|c| c.parent_session_id.as_deref() == Some(s.id.as_str()))
                        .map(session_summary_json)
                        .collect::<Vec<_>>();
                    rpc_result(
                        id,
                        json!({ "ok": true, "node": session_summary_json(&s), "children": children }),
                    )
                }
                Ok(None) => rpc_error(id, 4064, &format!("Session not found: {sid}")),
                Err(e) => rpc_error(id, -32603, &format!("spawn_tree.load: {e}")),
            }
        }
        "spawn_tree.save" => {
            let parent = param_str(&params, "parent_session_id");
            if parent.is_empty() {
                return rpc_error(
                    id,
                    -32602,
                    "spawn_tree.save: parent_session_id erforderlich",
                );
            }
            let new_id = params
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("spawn-{}", chrono::Utc::now().timestamp_millis()));
            if state.db.create_session(&new_id, "rpc", None).is_err() {
                return rpc_error(
                    id,
                    -32603,
                    &format!("spawn_tree.save: Session '{new_id}' existiert bereits"),
                );
            }
            match state.db.set_session_parent(&new_id, Some(&parent)) {
                Ok(()) => rpc_result(
                    id,
                    json!({ "ok": true, "session_id": new_id, "parent_session_id": parent }),
                ),
                Err(e) => rpc_error(id, -32603, &format!("spawn_tree.save: {e}")),
            }
        }

        // ── shell / system (best-effort) ────────────────────────────────────
        "shell.exec" => {
            let command = param_str(&params, "command");
            if command.is_empty() {
                return rpc_error(id, -32602, "shell.exec: command erforderlich");
            }
            // Blocking-Exec außerhalb des Async-Kontexts.
            let result = tokio::task::spawn_blocking(move || {
                #[cfg(windows)]
                let out = std::process::Command::new("cmd")
                    .args(["/C", &command])
                    .output();
                #[cfg(not(windows))]
                let out = std::process::Command::new("sh")
                    .args(["-c", &command])
                    .output();
                match out {
                    Ok(o) => Some((
                        o.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&o.stdout).to_string(),
                        String::from_utf8_lossy(&o.stderr).to_string(),
                    )),
                    Err(_) => None,
                }
            })
            .await;
            match result {
                Ok(Some((code, stdout, stderr))) => rpc_result(
                    id,
                    json!({
                        "ok": code == 0,
                        "exit_code": code,
                        "stdout": stdout.chars().take(10_000).collect::<String>(),
                        "stderr": stderr.chars().take(5_000).collect::<String>(),
                    }),
                ),
                Ok(None) => rpc_error(
                    id,
                    -32603,
                    "shell.exec: Prozess konnte nicht gestartet werden",
                ),
                Err(e) => rpc_error(id, -32603, &format!("shell.exec: {e}")),
            }
        }

        // ── setup / diagnostics ─────────────────────────────────────────────
        "setup.runtime_check" | "setup.status" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let provider_ok =
                all.contains_key("model.provider") || all.contains_key("LMSTUDIO_BASE_URL");
            rpc_result(
                id,
                json!({
                    "ok": true,
                    "db_integrity": state.db.check_integrity().is_ok(),
                    "provider_configured": provider_ok,
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            )
        }

        // ── request.answer (Clarify-Backend) ────────────────────────────────
        "request.answer" => {
            let clarify_id = param_str(&params, "id");
            if clarify_id.is_empty() {
                return rpc_error(id, -32602, "request.answer: id erforderlich");
            }
            let answers = params.get("answers").cloned().unwrap_or(json!({}));
            let answered = hermes_agent::answer_clarify(&clarify_id, answers);
            rpc_result(id, json!({ "ok": true, "answered": answered }))
        }

        // ── Connectors (config-backed Platform-Registry) ───────────────────
        "connectors.catalog" => rpc_result(
            id,
            json!({
                "ok": true,
                "platforms": PLATFORMS.iter().map(|(n, d)| json!({ "name": n, "description": d })).collect::<Vec<_>>(),
            }),
        ),
        "connectors.list" | "connectors.accounts" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let platforms: Vec<Value> = PLATFORMS
                .iter()
                .map(|(name, _)| {
                    let token_key = format!("{name}.bot_token");
                    json!({ "name": name, "connected": all.get(&token_key).is_some_and(|t| !t.trim().is_empty()) })
                })
                .collect();
            rpc_result(id, json!({ "ok": true, "platforms": platforms }))
        }
        "connectors.connect" => {
            let name = param_str(&params, "name");
            let token = param_str(&params, "token");
            if !PLATFORMS.iter().any(|(n, _)| *n == name) || token.is_empty() {
                return rpc_error(
                    id,
                    -32602,
                    "connectors.connect: unbekanntes Platform-Name oder fehlendes Token",
                );
            }
            let _ = state.db.set_config(&format!("{name}.bot_token"), &token);
            let _ = state.db.set_config(&format!("{name}.enabled"), "1");
            rpc_result(id, json!({ "ok": true, "platform": name }))
        }
        "connectors.accounts.remove" => {
            let name = param_str(&params, "name");
            if !PLATFORMS.iter().any(|(n, _)| *n == name) {
                return rpc_error(
                    id,
                    -32602,
                    &format!("connectors.accounts.remove: unbekanntes Platform '{name}'"),
                );
            }
            let _ = state.db.set_config(&format!("{name}.bot_token"), "");
            let _ = state.db.set_config(&format!("{name}.enabled"), "0");
            rpc_result(id, json!({ "ok": true, "platform": name }))
        }
        "connectors.accounts.rename" => rpc_error(
            id,
            -32602,
            "connectors.accounts.rename: nicht in diesem Build unterstützt (config-backed Registry)",
        ),
        "connectors.policy.get" => {
            let all = state.db.get_all_configs().unwrap_or_default();
            let policy: Value = all
                .get("connectors.policy")
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_else(|| json!({}));
            rpc_result(id, json!({ "ok": true, "policy": policy }))
        }
        "connectors.policy.set" => match state
            .db
            .set_config("connectors.policy", &params.to_string())
        {
            Ok(()) => rpc_result(id, json!({ "ok": true })),
            Err(e) => rpc_error(id, -32603, &format!("connectors.policy.set: {e}")),
        },
        "connectors.tools" => rpc_result(
            id,
            json!({
                "ok": true,
                // Rust-Port liefert Plattformen als Bot-Runtime (Delivery-Ledger), ohne Agent-Tools.
                "platforms": PLATFORMS.iter().map(|(n, _)| json!({ "name": n, "tools": [] })).collect::<Vec<_>>(),
            }),
        ),
        "connectors.operation.status" => rpc_result(id, json!({ "ok": true, "active": false })),
        "connectors.operation.wake" => rpc_error(
            id,
            -32602,
            "connectors.operation.wake: nicht in diesem Build unterstützt",
        ),

        // ── shared_metrics (config-backed Counter) ──────────────────────────
        m if m.starts_with("shared_metrics.") => {
            let metric = &m["shared_metrics.".len()..];
            if metric == "status" {
                let all = state.db.get_all_configs().unwrap_or_default();
                let metrics: serde_json::Map<String, Value> = all
                    .iter()
                    .filter(|(k, _)| k.starts_with("shared_metrics."))
                    .filter_map(|(k, v)| {
                        serde_json::from_str::<Value>(v)
                            .ok()
                            .map(|val| (k["shared_metrics.".len()..].to_string(), val))
                    })
                    .collect();
                rpc_result(id, json!({ "ok": true, "metrics": metrics }))
            } else {
                // Der params-Objekt wird direkt als Metrik-Payload gespeichert (Client definiert das Format).
                let key = format!("shared_metrics.{metric}");
                match state.db.set_config(&key, &params.to_string()) {
                    Ok(()) => rpc_result(id, json!({ "ok": true, "metric": metric })),
                    Err(e) => rpc_error(id, -32603, &format!("{m}: {e}")),
                }
            }
        }

        _ => {
            if let Some(resp) = crate::rpc_contract::dispatch_contract_rpc(state, conn_id, &id, method.as_str(), &params).await {
                resp
            } else {
                rpc_error(id, -32601, &format!("Method not found: {method}"))
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// WebSocket-Handler (Newline-delimited JSON-RPC)
// ─────────────────────────────────────────────────────────────────────────────

/// Eine komplette Frame-Zeile parsen und das Response-Frame senden.
/// `Err(())` = Socket-Fehler → Verbindung beenden.
async fn dispatch_line(
    socket: &mut WebSocket,
    state: &AppState,
    conn_id: u64,
    conn_profile_db: &mut Option<Arc<hermes_state::StateDb>>,
    line: &str,
) -> Result<(), ()> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(());
    }
    let req = match serde_json::from_str::<Value>(line) {
        Ok(r) => r,
        Err(_) => {
            let err = rpc_error(Value::Null, -32700, "Parse error");
            socket
                .send(WsMessage::Text(err.into()))
                .await
                .map_err(|_| ())?;
            return Ok(());
        }
    };
    // Response-Frames (Client antwortet auf Server-Requests) ignorieren.
    if req.get("method").is_none() && req.get("id").is_some() {
        return Ok(());
    }
    if req.get("method").and_then(|m| m.as_str()) == Some("profile.use") {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let name = req
            .get("params")
            .and_then(|p| p.get("name").or_else(|| p.get("profile")))
            .and_then(|v| v.as_str())
            .unwrap_or("default")
            .trim();
        let resp = match state.profile_pool.get_or_open(name) {
            Ok(rt) => {
                *conn_profile_db = Some(Arc::clone(&rt.db));
                rpc_result(id, json!({ "ok": true, "profile": rt.name }))
            }
            Err(e) => rpc_error(id, -32000, &format!("Profil konnte nicht geöffnet werden: {e}")),
        };
        socket
            .send(WsMessage::Text(resp.into()))
            .await
            .map_err(|_| ())?;
        return Ok(());
    }
    let req_override = req
        .get("params")
        .and_then(|p| p.get("profile"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("current"))
        .and_then(|name| state.profile_pool.get_or_open(name).ok().map(|rt| rt.db.clone()));
    let active_db = req_override.or_else(|| conn_profile_db.clone());
    let resp = if let Some(db) = active_db {
        hermes_state::scope_profile_db(db, dispatch_rpc(state, conn_id, &req)).await
    } else {
        dispatch_rpc(state, conn_id, &req).await
    };
    socket
        .send(WsMessage::Text(resp.into()))
        .await
        .map_err(|_| ())?;
    Ok(())
}

pub async fn handle_rpc_ws(mut socket: WebSocket, state: AppState) {
    let hub = Arc::clone(&state.rpc_hub);
    let (conn_id, mut rx_out) = hub.register();
    let mut conn_profile_db = hermes_state::current_scoped_profile_db();

    // gateway.ready direkt nach Accept (wie im Original).
    let active_skin = state
        .db
        .get_config("theme")
        .ok()
        .flatten()
        .unwrap_or_else(|| "default".to_string());
    let ready = json!({
        "jsonrpc": "2.0",
        "method": "gateway.ready",
        "params": {
            "skin": active_skin,
            "change_events": true,
            "replay_epoch": hub.replay_epoch(),
            "heartbeat": 30,
            "session_authority": "gateway",
        }
    })
    .to_string();
    if socket.send(WsMessage::Text(ready.into())).await.is_err() {
        return;
    }

    // Line-Buffer: Clients dürfen mehrere Frames pro Text-Frame senden oder einen Frame
    // über mehrere WS-Pakete strecken.
    let mut line_buf = String::new();

    loop {
        tokio::select! {
            out = rx_out.recv() => match out {
                Some(frame) => {
                    if socket.send(WsMessage::Text(frame.into())).await.is_err() {
                        break;
                    }
                }
                None => break, // Hub hat den Sink entfernt (unregister)
            },
            msg = socket.recv() => {
                let msg = match msg {
                    Some(Ok(m)) => m,
                    _ => break,
                };
                match msg {
                    WsMessage::Text(text) => {
                        line_buf.push_str(&text.to_string());
                        // Alle kompletten Zeilen dispatchen (Newline-delimited, wie im Original).
                        while let Some(nl) = line_buf.find('\n') {
                            let line: String = line_buf.drain(..=nl).collect();
                            if dispatch_line(&mut socket, &state, conn_id, &mut conn_profile_db, &line).await.is_err() {
                                break;
                            }
                        }
                        // Fallback: Client sendet Frames OHNE Newline-Terminator (üblich bei
                        // WS-Clients) — ein komplettes JSON-Objekt im Buffer wird sofort dispatcht.
                        if !line_buf.contains('\n')
                            && line_buf.trim().starts_with('{')
                            && serde_json::from_str::<Value>(line_buf.trim()).is_ok()
                        {
                            let line = std::mem::take(&mut line_buf);
                            if dispatch_line(&mut socket, &state, conn_id, &mut conn_profile_db, &line).await.is_err() {
                                break;
                            }
                        }
                    }
                    WsMessage::Ping(p) => {
                        if socket.send(WsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    WsMessage::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    hub.unregister(conn_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_server::AppState;
    use hermes_agent::AgentLoop;
    use hermes_state::StateDb;

    fn test_state() -> AppState {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let agent = Arc::new(AgentLoop::new(db.clone()));
        let remote_manager = Arc::new(crate::remote_support::RemoteSessionManager::new());
        AppState::new(agent, db, remote_manager, 0)
    }

    #[test]
    fn test_turn_gate_fifo() {
        let gate = TurnGate::default();
        assert!(!gate.is_busy("s1"));

        gate.mark_running("s1");
        assert!(gate.is_busy("s1"));

        // Queue-on-Busy: zwei Jobs eingereiht → FIFO-Reihenfolge beim Release.
        gate.enqueue(TurnJob {
            session_id: "s1".into(),
            prompt: "job-1".into(),
            attachments: Vec::new(),
            profile_db: None,
        });
        gate.enqueue(TurnJob {
            session_id: "s1".into(),
            prompt: "job-2".into(),
            attachments: Vec::new(),
            profile_db: None,
        });
        assert!(gate.is_busy("s1"));

        let j1 = gate.release("s1").expect("erster Job");
        assert_eq!(j1.prompt, "job-1");
        // Noch ein queueder Job → weiterhin busy.
        assert!(gate.is_busy("s1"));
        let j2 = gate.release("s1").expect("zweiter Job");
        assert_eq!(j2.prompt, "job-2");
        assert!(!gate.is_busy("s1"));
        assert!(gate.release("s1").is_none());

        // Andere Session bleibt unberührt.
        assert!(!gate.is_busy("s2"));
    }

    #[tokio::test]
    async fn test_turn_gate_serializes_acquire_and_guard_releases_on_drop() {
        let state = test_state();
        state.turn_gate.acquire_session("s_serial").await;
        assert!(state.turn_gate.is_busy("s_serial"));

        let acquired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let acquired_bg = acquired.clone();
        let state_bg = state.clone();
        let waiter = tokio::spawn(async move {
            state_bg.turn_gate.acquire_session("s_serial").await;
            acquired_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            let _drop_guard = SessionGateGuard::new(state_bg, "s_serial");
        });

        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(
            !acquired.load(std::sync::atomic::Ordering::SeqCst),
            "Zweiter Aufrufer darf aktiven Lock nicht vorab übernehmen"
        );

        {
            let guard = SessionGateGuard::new(state.clone(), "s_serial");
            drop(guard);
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("Waiter muss nach Lock-Freigabe fortfahren")
            .unwrap();
        assert!(acquired.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!state.turn_gate.is_busy("s_serial"));
    }

    #[test]
    fn test_rpc_hub_seq_and_replay() {
        let hub = RpcHub::new();
        for i in 1..=3u64 {
            let frame = hub
                .publish_event("s1", json!({ "type": "t", "n": i }))
                .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&frame).unwrap()["params"]["seq"],
                i
            );
        }

        // Replay ab 0 → alle drei; ab 2 → nur das dritte.
        let (events, last_seq) = hub.events_since("s1", 0);
        assert_eq!(events.len(), 3);
        assert_eq!(last_seq, 3);
        let (events, _) = hub.events_since("s1", 2);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["params"]["seq"], 3);

        // Unbekannte Session → leer.
        let (events, last_seq) = hub.events_since("unknown", 0);
        assert!(events.is_empty());
        assert_eq!(last_seq, 0);
    }

    #[tokio::test]
    async fn test_dispatch_core_methods() {
        let state = test_state();

        // status → healthy
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                1,
                &json!({ "id": 1, "method": "status", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["status"], "healthy");

        // config.set + config.get Roundtrip
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 2, &json!({ "id": 2, "method": "config.set", "params": { "key": "rpc.test", "value": "42" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                3,
                &json!({ "id": 3, "method": "config.get", "params": { "key": "rpc.test" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["value"], "42");

        // session.create → session.resume (Snapshot) → session.status
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                4,
                &json!({ "id": 4, "method": "session.create", "params": { "id": "rpc_s1" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 5, &json!({ "id": 5, "method": "session.resume", "params": { "session_id": "rpc_s1" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["message_count"], 0);

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 6, &json!({ "id": 6, "method": "session.status", "params": { "session_id": "rpc_s1" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["running"], false);

        // Nicht existierende Session → 4064 (wie im Original: Profile/Session unavailable)
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 7, &json!({ "id": 7, "method": "session.resume", "params": { "session_id": "ghost" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["error"]["code"], 4064);

        // Unbekannte Methode → -32601
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                8,
                &json!({ "id": 8, "method": "nope.nope", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32601);

        // prompt.submit ohne Text → -32602
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                9,
                &json!({ "id": 9, "method": "prompt.submit", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602);

        // session.list enthält die angelegte Session
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                10,
                &json!({ "id": 10, "method": "session.list", "params": {} }),
            )
            .await,
        )
        .unwrap();
        let ids: Vec<&str> = resp["result"]["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["id"].as_str())
            .collect();
        assert!(ids.contains(&"rpc_s1"));
    }

    #[tokio::test]
    async fn test_dispatch_prompt_submit_accepted_and_queued() {
        let state = test_state();

        // Erster Submit → accepted (Turn startet asynchron gegen fehlenden Provider — egal für den Test).
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 1, &json!({ "id": 1, "method": "prompt.submit", "params": { "session_id": "q_s1", "text": "erst" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["status"], "accepted");

        // Session ist jetzt busy → zweiter Submit wird eingereiht.
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 2, &json!({ "id": 2, "method": "prompt.submit", "params": { "session_id": "q_s1", "text": "zweit" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["status"], "queued");

        // Gate-Status: busy (running oder queued).
        assert!(state.turn_gate.is_busy("q_s1"));
    }

    // ── Stage B Tests ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn stage_b_ping_and_capabilities() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(&state, 100, &json!({ "id": 100, "method": "ping" })).await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                101,
                &json!({ "id": 101, "method": "gateway.capabilities" }),
            )
            .await,
        )
        .unwrap();
        assert!(resp["result"].get("version").is_some());
        let methods = resp["result"]["methods"].as_array().unwrap();
        assert!(methods.iter().any(|m| m == "session.compress"));
    }

    #[tokio::test]
    async fn stage_b_session_lifecycle() {
        let state = test_state();
        // active_list leer am Anfang (nur die Test-Session aus test_state, falls vorhanden)
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                102,
                &json!({ "id": 102, "method": "session.active_list" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // Session anlegen + Titel setzen
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                103,
                &json!({ "id": 103, "method": "session.create", "params": { "title": "StageB" } }),
            )
            .await,
        )
        .unwrap();
        let sid = resp["result"]["session_id"].as_str().unwrap().to_string();

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 104, &json!({ "id": 104, "method": "session.title", "params": { "session_id": sid.clone(), "title": "StageB-Renamed" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // most_recent findet sie
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                105,
                &json!({ "id": 105, "method": "session.most_recent" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // archive + close
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 106, &json!({ "id": 106, "method": "session.archive", "params": { "session_id": sid.clone(), "archived": true } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 107, &json!({ "id": 107, "method": "session.close", "params": { "session_id": sid.clone(), "reason": "test" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // branch_stored ohne Messages → Fehler
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 108, &json!({ "id": 108, "method": "session.branch_stored", "params": { "source_session_id": sid } })
        ).await).unwrap();
        assert!(resp["error"].is_object());
    }

    #[tokio::test]
    async fn stage_b_model_and_i18n() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                110,
                &json!({ "id": 110, "method": "model.options" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                111,
                &json!({ "id": 111, "method": "i18n.catalog", "params": { "lang": "en" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["catalog"]["send"], "Send");

        let resp: Value = serde_json::from_str(
            &dispatch_rpc(&state, 112, &json!({ "id": 112, "method": "i18n.catalog" })).await,
        )
        .unwrap();
        assert_eq!(resp["result"]["lang"], "de");
    }

    #[tokio::test]
    async fn stage_b_vault_roundtrip() {
        let state = test_state();
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 120, &json!({ "id": 120, "method": "vault.add", "params": { "key": "stageb_test_key", "value": "s3cret" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 121, &json!({ "id": 121, "method": "vault.list", "params": { "include_values": false } })
        ).await).unwrap();
        let items = resp["result"]["items"].as_array().unwrap();
        assert!(items.iter().any(|i| i["key"] == "stageb_test_key"));

        // ohne include_values → kein Klartext
        for item in items {
            assert!(item.get("value").is_none() || item["value"].is_null());
        }

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 122, &json!({ "id": 122, "method": "vault.remove", "params": { "key": "stageb_test_key" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["removed"], true);
    }

    #[tokio::test]
    async fn stage_b_spawn_tree_and_facts() {
        let state = test_state();
        // Parent-Session anlegen
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                130,
                &json!({ "id": 130, "method": "session.create", "params": { "title": "Parent" } }),
            )
            .await,
        )
        .unwrap();
        let parent = resp["result"]["session_id"].as_str().unwrap().to_string();

        // spawn_tree.save hängt Child an Parent
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 131, &json!({ "id": 131, "method": "spawn_tree.save", "params": { "parent_session_id": parent.clone(), "id": "stageb-child" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // spawn_tree.load zeigt das Child
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 132, &json!({ "id": 132, "method": "spawn_tree.load", "params": { "session_id": parent } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let children = resp["result"]["children"].as_array().unwrap();
        assert!(children.iter().any(|c| c["id"] == "stageb-child"));

        // machine.facts liefert OS/Arch
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                133,
                &json!({ "id": 133, "method": "machine.facts" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["os"], std::env::consts::OS);
    }

    #[tokio::test]
    async fn stage_b_connectors_and_metrics() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                140,
                &json!({ "id": 140, "method": "connectors.catalog" }),
            )
            .await,
        )
        .unwrap();
        assert!(!resp["result"]["platforms"].as_array().unwrap().is_empty());

        // connect + list (Token wird in Config gespeichert)
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 141, &json!({ "id": 141, "method": "connectors.connect", "params": { "name": "telegram", "token": "TESTTOKEN" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                142,
                &json!({ "id": 142, "method": "connectors.list" }),
            )
            .await,
        )
        .unwrap();
        let platforms = resp["result"]["platforms"].as_array().unwrap();
        assert!(
            platforms
                .iter()
                .any(|p| p["name"] == "telegram" && p["connected"] == true)
        );

        // shared_metrics: setzen + status
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                143,
                &json!({ "id": 143, "method": "shared_metrics.set", "params": { "value": 42 } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                144,
                &json!({ "id": 144, "method": "shared_metrics.status" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["metrics"]["set"]["value"], 42);

        // onboarding.state Roundtrip
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                145,
                &json!({ "id": 145, "method": "onboarding.skip" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["state"]["completed"], true);
    }

    #[tokio::test]
    async fn stage_b_model_set_skills_and_tools() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                148,
                &json!({ "id": 148, "method": "model.set", "params": { "model": "qwen3-coder", "provider": "lmstudio" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        assert_eq!(resp["result"]["model"], "qwen3-coder");

        let opts: Value = serde_json::from_str(
            &dispatch_rpc(&state, 149, &json!({ "id": 149, "method": "model.options" })).await,
        )
        .unwrap();
        assert_eq!(opts["result"]["model"], "qwen3-coder");
        assert!(opts["result"]["options"].as_array().is_some_and(|a| a.iter().any(|o| o["id"] == "qwen3-coder")));

        let skills: Value = serde_json::from_str(
            &dispatch_rpc(&state, 152, &json!({ "id": 152, "method": "skills.list" })).await,
        )
        .unwrap();
        assert_eq!(skills["result"]["ok"], true);
        assert!(skills["result"]["skills"].is_array());

        let tools: Value = serde_json::from_str(
            &dispatch_rpc(&state, 153, &json!({ "id": 153, "method": "tools.status" })).await,
        )
        .unwrap();
        assert_eq!(tools["result"]["ok"], true);
        assert!(tools["result"]["toolsets"].is_object());
    }

    #[tokio::test]
    async fn stage_b_subagent_list_empty() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                150,
                &json!({ "id": 150, "method": "subagent.list" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        assert_eq!(resp["result"]["delegations"].as_array().unwrap().len(), 0);

        // delegation.pause → -32602 (nicht unterstützt)
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                151,
                &json!({ "id": 151, "method": "delegation.pause" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn stage_b_openrpc_contract_sync_methods_and_replay() {
        let state = test_state();

        let caps: Value = serde_json::from_str(
            &dispatch_rpc(&state, 200, &json!({ "id": 200, "method": "gateway.capabilities" })).await,
        )
        .unwrap();
        let methods: Vec<&str> = caps["result"]["methods"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for expected in [
            "approval.pending",
            "approval.respond",
            "config.show",
            "tools.list",
            "toolsets.list",
            "tools.configure",
            "commands.catalog",
            "complete.slash",
            "skills.manage",
            "skills.reload",
            "session.activate",
            "session.events.stats",
            "session.history",
            "session.undo",
            "cron.manage",
            "mcp.catalog",
            "profiles.list",
            "rollback.list",
            "system.battery",
            "usage.bars",
        ] {
            assert!(methods.contains(&expected), "capabilities missing: {expected}");
        }

        let (_cid, mut rx) = state.rpc_hub.register();
        state.rpc_hub.attach(1, "s_contract");
        let _ = dispatch_rpc(
            &state,
            1,
            &json!({ "id": 201, "method": "client.capabilities", "params": { "openrpc_notifications": true } }),
        )
        .await;
        let _ = state.rpc_hub.publish_event(
            "s_contract",
            json!({ "type": "assistant_delta", "session_id": "s_contract", "delta": "chunk" }),
        );
        let f1: Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
        let f2: Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
        assert_eq!(f1["method"], "event");
        assert_eq!(f1["params"]["canonical_type"], "message.delta");
        assert_eq!(f2["method"], "message.delta");
        assert_eq!(f2["params"]["text"], "chunk");

        let replay: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                202,
                &json!({ "id": 202, "method": "session.events.since", "params": { "session_id": "s_contract", "after_seq": 0 } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(replay["result"]["count"], 1);
        assert_eq!(replay["result"]["latest_seq"], 1);
        assert_eq!(replay["result"]["truncated"], false);
        assert!(replay["result"]["epoch"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(replay["result"]["open_requests"].is_array());

        let stats: Value = serde_json::from_str(
            &dispatch_rpc(&state, 203, &json!({ "id": 203, "method": "session.events.stats" })).await,
        )
        .unwrap();
        assert_eq!(stats["result"]["sessions"], 1);
        assert_eq!(stats["result"]["events"], 1);

        state.db.set_config("CUSTOM_API_KEY", "sk-secret-12345").unwrap();
        let cfg_show: Value = serde_json::from_str(
            &dispatch_rpc(&state, 204, &json!({ "id": 204, "method": "config.show" })).await,
        )
        .unwrap();
        let sec_rows = cfg_show["result"]["sections"][1]["rows"].as_array().unwrap();
        let secret_row = sec_rows.iter().find(|r| r["key"] == "CUSTOM_API_KEY").unwrap();
        assert_eq!(secret_row["masked"], true);
        assert!(!secret_row["value"].as_str().unwrap().contains("secret-12345"));

        let tools: Value = serde_json::from_str(
            &dispatch_rpc(&state, 205, &json!({ "id": 205, "method": "tools.list" })).await,
        )
        .unwrap();
        assert_eq!(tools["result"]["toolsets"].as_array().unwrap().len(), 59);

        let cat: Value = serde_json::from_str(
            &dispatch_rpc(&state, 206, &json!({ "id": 206, "method": "commands.catalog" })).await,
        )
        .unwrap();
        assert!(!cat["result"]["pairs"].as_array().unwrap().is_empty());

        let comp: Value = serde_json::from_str(
            &dispatch_rpc(&state, 207, &json!({ "id": 207, "method": "complete.slash", "params": { "text": "/mod" } })).await,
        )
        .unwrap();
        assert!(comp["result"]["items"].as_array().unwrap().iter().any(|i| i["value"] == "/model"));

        let cron_add: Value = serde_json::from_str(
            &dispatch_rpc(&state, 208, &json!({
                "id": 208,
                "method": "cron.manage",
                "params": { "action": "create", "name": "daily", "schedule": "0 * * * *", "prompt": "ping" }
            }))
            .await,
        )
        .unwrap();
        assert_eq!(cron_add["result"]["success"], true);

        let ap_pending: Value = serde_json::from_str(
            &dispatch_rpc(&state, 209, &json!({ "id": 209, "method": "approval.pending", "params": { "session_id": "s_contract" } })).await,
        )
        .unwrap();
        assert!(ap_pending["result"]["approvals"].is_array());
    }
}
