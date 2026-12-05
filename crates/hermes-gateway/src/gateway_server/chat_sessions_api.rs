use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Path, State},
    response::Json,
};
use serde_json::{Value, json};
use super::types::{
    ChatAbortRequest, ChatPromptRequest, ChatSteerRequest, CreateSessionRequest,
    PinSessionRequest, RewindRequest, SshTunnelRequest,
};

impl GatewayServer {
    pub(super) async fn sessions_list_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let auto_archive = state
            .db
            .get_config("sessions.auto_archive")
            .ok()
            .flatten()
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        let retention_days: f64 = state
            .db
            .get_config("sessions.retention_days")
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|d| *d >= 1.0)
            .unwrap_or(90.0);
        let cutoff_epoch = (chrono::Utc::now().timestamp() as f64) - (retention_days * 86_400.0);
        match state.db.list_sessions() {
            Ok(list) => {
                let mut sessions = Vec::with_capacity(list.len());
                for s in list {
                    if auto_archive
                        && !s.pinned
                        && s.last_activity_at > 1_000_000_000.0
                        && s.last_activity_at < cutoff_epoch
                    {
                        let _ = state.db.set_session_archived(&s.id, true);
                        continue;
                    }
                    sessions.push(json!({
                        "id": s.id,
                        "source": s.source,
                        "model": s.model,
                        "last_activity": s.last_activity_at,
                        "message_count": s.message_count,
                        "title": s.title,
                        "pinned": s.pinned,
                        // Phase 4: Parent-Link für Starmap (Delegation/Branch)
                        "parent_session_id": s.parent_session_id
                    }));
                }
                Json(json!({ "sessions": sessions }))
            }
            Err(e) => Json(json!({ "error": e.to_string(), "sessions": [] })),
        }
    }

    pub(super) async fn sessions_pin_handler(
        State(state): State<AppState>,
        Json(req): Json<PinSessionRequest>,
    ) -> Json<serde_json::Value> {
        match state.db.toggle_session_pin(&req.id, req.pinned) {
            Ok(_) => {
                let _ = state.event_bus.send(
                    json!({ "type": "sessions_changed", "session_id": req.id }).to_string(),
                );
                Json(json!({ "ok": true }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    // Phase 2.3: Checkpoints + Rewind
    pub(super) async fn session_checkpoints_handler(
        State(state): State<AppState>,
        Path(session_id): Path<String>,
    ) -> Json<serde_json::Value> {
        match state.db.list_checkpoints(&session_id) {
            Ok(checkpoints) => Json(json!({ "ok": true, "checkpoints": checkpoints })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(super) async fn session_rewind_handler(
        State(state): State<AppState>,
        Path(session_id): Path<String>,
        Json(req): Json<RewindRequest>,
    ) -> Json<serde_json::Value> {
        let result: Result<usize, String> = if let Some(cp) = req.checkpoint_id {
            // Cross-Session-Schutz: Checkpoint muss zur Session der URL gehören
            match state.db.list_checkpoints(&session_id) {
                Ok(list) if list.iter().any(|c| c.id == cp) => {
                    state.db.rewind_to_checkpoint(cp).map_err(|e| e.to_string())
                }
                _ => Err(format!(
                    "Checkpoint {} gehört nicht zu Session {}",
                    cp, session_id
                )),
            }
        } else {
            let turns_back = req.turns_back.unwrap_or(1).max(1);
            state
                .db
                .rewind_to_user_turn(&session_id, turns_back)
                .map_err(|e| e.to_string())
        };
        match result {
            Ok(deactivated) => Json(json!({ "ok": true, "deactivated": deactivated })),
            Err(e) => Json(json!({ "ok": false, "error": e })),
        }
    }

    /// Phase 2.3: Aktive History einer Session (für UI-Reload nach Rewind).
    pub(super) async fn session_messages_handler(
        State(state): State<AppState>,
        Path(session_id): Path<String>,
    ) -> Json<serde_json::Value> {
        match state.db.get_messages_with_ids(&session_id) {
            Ok(messages) => {
                let metas = state
                    .db
                    .get_session_message_metas(&session_id)
                    .unwrap_or_default();
                let items: Vec<serde_json::Value> = messages
                    .iter()
                    .map(|(row_id, m)| {
                        let meta = metas.get(row_id);
                        let pt = meta.and_then(|mt| mt.prompt_tokens);
                        let ct = meta.and_then(|mt| mt.completion_tokens);
                        let tt = match (pt, ct) {
                            (Some(p), Some(c)) => Some(p.saturating_add(c)),
                            (Some(p), None) => Some(p),
                            (None, Some(c)) => Some(c),
                            (None, None) => None,
                        };
                        json!({
                            "id": m.id,
                            // Phase 4: DB-RowID für Context-Menü (Branch/Delete)
                            "row_id": row_id,
                            "role": m.role,
                            "content": m.content.clone().unwrap_or_default(),
                            // Phase 4: Denkprozess/CoT → 🧠-Block im UI
                            "reasoning": m.reasoning.clone(),
                            "tool_calls": m.tool_calls.clone(),
                            "tool_call_id": m.tool_call_id.clone(),
                            "tool_name": m.name.clone(),
                            "attachments": m.attachments.clone(),
                            "timestamp": m.timestamp.to_rfc3339(),
                            "model": meta.and_then(|mt| mt.model.clone()),
                            "prompt_tokens": pt,
                            "completion_tokens": ct,
                            "total_tokens": tt,
                            "tps": meta.and_then(|mt| mt.tps),
                        })
                    })
                    .collect();
                let (in_tok, out_tok, last_prompt_tok, api_calls) =
                    state.db.get_session_token_details(&session_id).unwrap_or((0, 0, 0, 0));
                Json(json!({
                    "ok": true,
                    "messages": items,
                    "usage": {
                        "input_tokens": in_tok,
                        "output_tokens": out_tok,
                        "total_tokens": in_tok.saturating_add(out_tok),
                        "last_prompt_tokens": last_prompt_tok,
                        "api_calls": api_calls,
                    }
                }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(super) async fn analytics_usage_handler(
        State(state): State<AppState>,
        axum::extract::Query(params): axum::extract::Query<
            std::collections::HashMap<String, String>,
        >,
    ) -> Json<serde_json::Value> {
        let days = params
            .get("days")
            .and_then(|d| d.parse::<i64>().ok())
            .unwrap_or(30);
        match state.db.get_usage_analytics(days) {
            Ok(data) => Json(data),
            Err(e) => Json(json!({ "error": e.to_string() })),
        }
    }

    /// Phase 6: `GET /api/analytics/optimization?days=30` — Streng lesende Chat-Log-Optimierungsanalyse.
    pub(super) async fn analytics_optimization_handler(
        State(state): State<AppState>,
        axum::extract::Query(params): axum::extract::Query<
            std::collections::HashMap<String, String>,
        >,
    ) -> Json<serde_json::Value> {
        let days = params
            .get("days")
            .and_then(|d| d.parse::<i64>().ok())
            .unwrap_or(30);
        let include_markdown = params
            .get("format")
            .is_some_and(|f| f.eq_ignore_ascii_case("markdown") || f.eq_ignore_ascii_case("md"))
            || params
                .get("include_markdown")
                .is_some_and(|v| v == "true" || v == "1");
        match state.db.get_chat_log_optimization_report(days) {
            Ok(report) => {
                let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
                if include_markdown && let Some(obj) = val.as_object_mut() {
                    obj.insert("markdown".to_string(), json!(report.to_markdown()));
                }
                Json(val)
            }
            Err(e) => Json(json!({ "error": e.to_string() })),
        }
    }

    pub(super) async fn sessions_create_handler(
        State(state): State<AppState>,
        Json(req): Json<CreateSessionRequest>,
    ) -> Json<serde_json::Value> {
        let id = req
            .id
            .unwrap_or_else(|| format!("sess-{}", chrono::Utc::now().timestamp_millis()));
        let source = req.source.unwrap_or_else(|| "desktop".to_string());
        let res = {
            let res = state.db.ensure_session(&id, &source, req.model.as_deref());
            if res.is_ok() {
                if let Some(title) = req.title.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                    let _ = state.db.update_session_title(&id, title);
                }
                let _ = state.event_bus.send(
                    json!({ "type": "sessions_changed", "session_id": id }).to_string(),
                );
            }
            res
        }; match res {
            Ok(_) => Json(json!({ "ok": true, "id": id })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(crate) fn resolve_effective_chat_model(
        state: &AppState,
        req_model: Option<&str>,
    ) -> Option<String> {
        if let Some(m) = req_model.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(m.to_string());
        }
        state
            .db
            .get_config("model")
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                state
                    .db
                    .get_config("model.default")
                    .ok()
                    .flatten()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    }

    pub(crate) fn ensure_chat_session_visible(
        state: &AppState,
        session_id: &str,
        prompt: &str,
        model_override: Option<&str>,
    ) {
        let model = Self::resolve_effective_chat_model(state, model_override);
        let _ = state.db.ensure_session(session_id, "chat", model.as_deref());
        let trimmed = prompt.trim_start();
        let effective_prompt = if let Some(rest) = trimmed.strip_prefix("/moa ") {
            rest.trim()
        } else if trimmed == "/moa" {
            ""
        } else {
            prompt
        };
        if let Ok(Some(auto_title)) = state
            .db
            .set_session_title_if_empty(session_id, effective_prompt)
        {
            let _ = state.event_bus.send(
                json!({
                    "type": "session_title",
                    "session_id": session_id,
                    "title": auto_title
                })
                .to_string(),
            );
        }
        let _ = state.event_bus.send(
            json!({ "type": "sessions_changed", "session_id": session_id }).to_string(),
        );
    }

    pub async fn chat_prompt_handler(
        State(state): State<AppState>,
        Json(req): Json<ChatPromptRequest>,
    ) -> Json<serde_json::Value> {
        let session_id = req.session_id.as_deref().unwrap_or("default");
        let title_seed = if !req.prompt.trim().is_empty() {
            req.prompt.clone()
        } else if let Some(att) = req.attachments.first() {
            att.name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|n| format!("🖼️ {n}"))
                .unwrap_or_else(|| "🖼️ Bildanalyse".to_string())
        } else {
            String::new()
        };
        let req_model = req
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut overrides = std::collections::HashMap::new();
        if let Some(ref m) = req_model {
            overrides.insert("model".to_string(), m.clone());
            let _ = state.db.set_config("model", m);
            let _ = state.db.set_config("model.default", m);
        }
        // Session sofort anlegen, betiteln & Event emittieren, damit sie direkt in der Liste erscheint
        Self::ensure_chat_session_visible(&state, session_id, &title_seed, req_model.as_deref());

        // Stage A: Turn-Gate — serialisiert gleichzeitige Turns pro Session.
        state.turn_gate.acquire_session(session_id).await;
        let gate_guard = crate::rpc::SessionGateGuard::new(state.clone(), session_id);
        let _ = state.event_bus.send(
            json!({
                "type": "turn_started",
                "session_id": session_id,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        let turn_result = state
            .active_agent()
            .run_turn_with_overrides_and_attachments(
                session_id,
                &req.prompt,
                &overrides,
                &req.attachments,
            )
            .await;
        // Gate freigeben + evtl. eingereihten RPC-Prompt starten (REST-Response bleibt unverändert).
        gate_guard.finish_and_drain();

        match turn_result {
            Ok(turn) => {
                let active_model = Self::resolve_effective_chat_model(&state, req_model.as_deref())
                    .unwrap_or_else(|| "default".to_string());
                state.lm_monitor.record_turn_stats(
                    &active_model,
                    turn.prompt_tokens,
                    turn.completion_tokens,
                    turn.tps,
                    turn.duration_secs,
                );
                let (in_tok, out_tok, last_pt, calls) = state
                    .db
                    .get_session_token_details(session_id)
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
                let now_iso = chrono::Utc::now().to_rfc3339();
                let turn_total_tokens = turn.prompt_tokens.saturating_add(turn.completion_tokens);
                let _ = state.event_bus.send(
                    json!({
                        "type": "turn_complete",
                        "session_id": session_id,
                        // Phase 4: Denkprozess für Live-Sync (🧠-Block in anderen Tabs/Clients)
                        "reasoning": turn.reasoning.clone(),
                        "tool_calls_count": turn.tool_calls.len(),
                        "prompt_tokens": turn.prompt_tokens,
                        "completion_tokens": turn.completion_tokens,
                        "total_tokens": turn_total_tokens,
                        "last_prompt_tokens": turn.last_prompt_tokens,
                        "api_calls": turn.api_calls,
                        "model": active_model.clone(),
                        "tps": turn.tps,
                        "duration_secs": turn.duration_secs,
                        "usage": usage,
                        "timestamp": now_iso.clone()
                    })
                    .to_string(),
                );
                Json(json!({
                    "ok": true,
                    "session_id": session_id,
                    "response": turn.response,
                    "reasoning": turn.reasoning,
                    "tool_calls": turn.tool_calls,
                    "aborted": turn.aborted,
                    "prompt_tokens": turn.prompt_tokens,
                    "completion_tokens": turn.completion_tokens,
                    "total_tokens": turn_total_tokens,
                    "last_prompt_tokens": turn.last_prompt_tokens,
                    "api_calls": turn.api_calls,
                    "model": active_model,
                    "tps": turn.tps,
                    "duration_secs": turn.duration_secs,
                    "timestamp": now_iso,
                    "usage": usage,
                }))
            }
            Err(e) => Json(json!({
                "ok": false,
                "error": e.to_string()
            })),
        }
    }

    // Phase 2.4: Stop-Generation — bricht einen aktiven Turn der Session ab (Tool-Schritt-Grenzen).
    pub(super) async fn chat_abort_handler(Json(req): Json<ChatAbortRequest>) -> Json<Value> {
        let aborted = hermes_agent::request_abort(&req.session_id);
        Json(json!({ "ok": true, "aborted": aborted }))
    }

    // Phase 2.4: Mid-Turn-Steering — stellt eine Out-of-Band-Nutzer-Nachricht für den nächsten Tool-Schritt (oder per Interrupt sofort) ein.
    pub(super) async fn chat_steer_handler(Json(req): Json<ChatSteerRequest>) -> Json<Value> {
        let queued = hermes_agent::steer_turn_with_options(
            &req.session_id,
            req.message,
            req.attachments,
            req.interrupt,
        );
        Json(json!({ "ok": true, "queued": queued, "interrupt": req.interrupt }))
    }

    pub(super) async fn ssh_tunnel_handler(Json(req): Json<SshTunnelRequest>) -> Json<Value> {
        let port = req.port.unwrap_or(22);
        let local_port = req.local_port.unwrap_or(8808);
        let remote_port = req.remote_port.unwrap_or(8808);

        // H-03: Host/Benutzername sanitizen (verhindert Option-/Shell-Injection über die Command-Zeichenkette)
        let safe_ident = |s: &str| {
            !s.is_empty()
                && s.len() <= 255
                && !s.starts_with('-')
                && !s.contains('@')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        };
        if !safe_ident(&req.host) || !safe_ident(&req.user) {
            return Json(
                json!({ "ok": false, "error": "Ungültiger Host oder Benutzername (erlaubte Zeichen: alphanumerisch, . - _; kein führendes -)" }),
            );
        }

        let test_cmd = format!(
            "ssh -o BatchMode=yes -o ConnectTimeout=5 -p {} -- {}@{} echo 'SSH Connection OK'",
            port, req.user, req.host
        );
        // H-03: Testergebnis wird jetzt tatsächlich ausgewertet (früher immer ok:true)
        let reachable = matches!(
            hermes_tools::ToolExecutor::execute_command_with_timeout(&test_cmd, None, 15).await,
            Ok(out) if out.exit_code == 0 && out.output.contains("SSH Connection OK")
        );

        Json(json!({
            "ok": true,
            "reachable": reachable,
            "message": if reachable {
                format!(
                    "SSH Tunnel konfiguriert: 127.0.0.1:{} -> {}@{}:{} (Remote Gateway:{})",
                    local_port, req.user, req.host, port, remote_port
                )
            } else {
                format!(
                    "SSH-Ziel {}@{}:{} nicht erreichbar (BatchMode-Test fehlgeschlagen). Tunnel-Konfiguration gespeichert.",
                    req.user, req.host, port
                )
            },
            "tunnel": {
                "host": req.host,
                "port": port,
                "user": req.user,
                "local_port": local_port,
                "remote_port": remote_port
            }
        }))
    }

}
