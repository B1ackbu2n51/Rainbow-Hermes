use super::{AppState, GatewayServer};
use axum::{
    extract::{Path, Query, State},
    response::Json,
};
use serde_json::{Value, json};
use super::types::{
    ApprovalAnswerRequest, ApprovalPendingQuery, ClarifyAnswerRequest, DelegationSteerRequest,
    DelegationsQuery, PlatformDeliveriesQuery,
};
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};

const MAX_PLATFORM_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;

impl GatewayServer {
    pub(super) async fn ws_events_handler(
        ws: WebSocketUpgrade,
        State(state): State<AppState>,
    ) -> axum::response::Response {
        ws.on_upgrade(|socket| Self::handle_ws_socket(socket, state))
    }

    // Stage A: JSON-RPC 2.0 über WebSocket (wire-kompatibel zum Original-`tui_gateway`).
    pub(super) async fn rpc_ws_handler(
        ws: WebSocketUpgrade,
        State(state): State<AppState>,
    ) -> axum::response::Response {
        let scoped = hermes_state::current_scoped_profile_db();
        ws.on_upgrade(move |socket| async move {
            if let Some(db) = scoped {
                hermes_state::scope_profile_db(db, crate::rpc::handle_rpc_ws(socket, state)).await;
            } else {
                crate::rpc::handle_rpc_ws(socket, state).await;
            }
        })
    }

    pub(super) async fn handle_ws_socket(mut socket: WebSocket, state: AppState) {
        let mut rx = state.event_bus.subscribe();
        let _ = socket
            .send(WsMessage::Text(
                json!({
                    "type": "connected",
                    "message": "Rusty Hermes Realtime Event Bus aktiv",
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string()
                .into(),
            ))
            .await;

        // M-01: Lagged Consumer bricht den Event-Stream nicht mehr ab — verpasste Events werden übersprungen.
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if socket.send(WsMessage::Text(msg.into())).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    eprintln!("[ws] Event-Bus: {} Events übersprungen (Consumer-Lag)", n);
                }
                // Channel geschlossen → Ende des Streams
                Err(_) => break,
            }
        }
    }

    // ── Phase 1: Clarify-Handler (Tool `clarify`) ────────────────────────
    /// Alle ausstehenden Clarify-Anfragen für die UI.
    pub(super) async fn clarify_pending_handler() -> Json<serde_json::Value> {
        let pending = hermes_agent::pending_clarifies();
        Json(json!({ "ok": true, "pending": pending }))
    }

    /// Nimmt die UI-Antwort entgegen und löst das wartende Tool auf.
    pub(super) async fn clarify_answer_handler(
        Path(id): Path<String>,
        Json(req): Json<ClarifyAnswerRequest>,
    ) -> Json<serde_json::Value> {
        if hermes_agent::answer_clarify(&id, req.answers) {
            Json(json!({ "ok": true }))
        } else {
            Json(json!({ "ok": false, "error": "Clarify-Anfrage unbekannt oder abgelaufen" }))
        }
    }

    // ── Phase 2.6: Approval-Handler (Approval-Tiefe, F-05 session-gebunden) ──
    /// Ausstehende Approval-Anfragen: bei `?session_id=...` strikt auf diese Session gefiltert,
    /// ansonsten (authentifizierter Desktop-UI-Poll) globale UI-Liste.
    pub(super) async fn approvals_pending_handler(
        Query(q): Query<ApprovalPendingQuery>,
    ) -> Json<serde_json::Value> {
        let pending = match q
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sid) => hermes_agent::approval::pending_approvals_for_session(sid),
            None => hermes_agent::approval::pending_approvals_for_authenticated_ui(),
        };
        Json(json!({ "ok": true, "pending": pending }))
    }

    /// Nimmt die Nutzer-Entscheidung entgegen und löst den wartenden Tool-Call auf (F-05: strikt session-gebunden).
    pub(super) async fn approval_answer_handler(
        State(state): State<AppState>,
        Path(id): Path<String>,
        Json(req): Json<ApprovalAnswerRequest>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        use axum::http::StatusCode;

        let Some(sid) = req
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "session_id ist erforderlich (Session-gebundene Approval-Prüfung)."
                })),
            );
        };
        let Some(decision) = hermes_agent::approval::ApprovalDecision::parse(&req.decision) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Unbekannte Entscheidung (erlaubt: approve|deny|approve_pattern|approve_allowlist)."
                })),
            );
        };
        if hermes_agent::approval::answer_approval_for_session(&id, sid, decision) {
            let _ = state.db.record_audit_event(
                Some(sid),
                "approval",
                &req.decision,
                None,
                None,
                &format!("Approval {} via UI beantwortet", id),
            );
            hermes_state::runtime_log::append_log(
                "INFO",
                "approval",
                &format!("UI Entscheidung für {} (Session {}): {}", id, sid, req.decision),
            );
            (StatusCode::OK, Json(json!({ "ok": true })))
        } else {
            (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "ok": false,
                    "error": "Approval nicht gefunden, abgelaufen oder gehört zu einer anderen Session."
                })),
            )
        }
    }

    // ── Phase 2.7: Delegation-Handler (Subagents) ────────────────────────
    /// Alle Delegationen (optional gefiltert nach Parent-Session, für die Agents-Ansicht).
    pub(super) async fn delegations_handler(
        State(state): State<AppState>,
        Query(q): Query<DelegationsQuery>,
    ) -> Json<serde_json::Value> {
        let filter = q
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match state.db.list_all_delegations(filter) {
            Ok(delegations) => Json(json!({ "ok": true, "delegations": delegations })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    /// Live-Transkript / Tail der Child-Session einer Delegation.
    pub(super) async fn delegation_tail_handler(
        State(state): State<AppState>,
        Path(id): Path<String>,
    ) -> Json<serde_json::Value> {
        match state.db.get_delegation(id.trim()) {
            Ok(Some(d)) => {
                let msgs = state
                    .db
                    .get_messages(&d.child_session_id)
                    .unwrap_or_default();
                let tail: Vec<Value> = msgs
                    .iter()
                    .rev()
                    .take(50)
                    .map(|m| {
                        let role = serde_json::to_value(&m.role)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_else(|| "assistant".to_string());
                        let tool_names: Vec<String> = m
                            .tool_calls
                            .as_ref()
                            .map(|tcs| tcs.iter().map(|tc| tc.function.name.clone()).collect())
                            .unwrap_or_default();
                        json!({
                            "role": role,
                            "content": m.content.clone().unwrap_or_default(),
                            "reasoning": m.reasoning.clone(),
                            "tool_calls": tool_names,
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                let mut lines: Vec<String> = Vec::with_capacity(tail.len());
                for entry in &tail {
                    let r = entry["role"].as_str().unwrap_or("msg");
                    let c = entry["content"].as_str().unwrap_or("").trim();
                    if let Some(arr) = entry["tool_calls"].as_array()
                        && !arr.is_empty()
                    {
                        let names: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                        lines.push(format!("[tool_call] {}", names.join(", ")));
                    }
                    if !c.is_empty() {
                        let snippet: String = c.chars().take(500).collect();
                        lines.push(format!("[{}] {}", r, snippet));
                    }
                }
                let text = if lines.is_empty() {
                    d.result_summary
                        .clone()
                        .or_else(|| d.error.clone())
                        .unwrap_or_default()
                } else {
                    lines.join("\n")
                };
                let available = !text.trim().is_empty() || d.status != "running";
                Json(json!({
                    "ok": true,
                    "id": d.id,
                    "goal": d.goal,
                    "status": d.status,
                    "child_session_id": d.child_session_id,
                    "result_summary": d.result_summary,
                    "error": d.error,
                    "available": available,
                    "tail": tail,
                    "lines": lines,
                    "text": text,
                }))
            }
            Ok(None) => Json(json!({ "ok": false, "error": format!("Delegation not found: {}", id) })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    /// Out-of-Band Steering-Anweisung an einen laufenden Subagenten senden.
    pub(super) async fn delegation_steer_handler(
        State(state): State<AppState>,
        Path(id): Path<String>,
        Json(payload): Json<DelegationSteerRequest>,
    ) -> Json<serde_json::Value> {
        let text = if !payload.text.trim().is_empty() {
            payload.text.trim().to_string()
        } else {
            payload.message.trim().to_string()
        };
        if text.is_empty() {
            return Json(json!({ "ok": false, "error": "text erforderlich" }));
        }
        match state.db.get_delegation(id.trim()) {
            Ok(Some(d)) => {
                let applied = hermes_agent::steer_turn_with_options(
                    &d.child_session_id,
                    text.clone(),
                    payload.attachments.clone(),
                    payload.interrupt,
                );
                let mut queued_inbox = false;
                if !applied {
                    let att_json = if payload.attachments.is_empty() {
                        None
                    } else {
                        serde_json::to_string(&payload.attachments).ok()
                    };
                    if state
                        .db
                        .enqueue_inbox_message(
                            &d.child_session_id,
                            Some(&d.parent_session_id),
                            &text,
                            att_json.as_deref(),
                        )
                        .is_ok()
                    {
                        queued_inbox = true;
                        let _ = state.event_bus.send(
                            json!({
                                "type": "session_inbox_message",
                                "session_id": d.child_session_id,
                                "from_session_id": d.parent_session_id,
                                "delivered_live": false,
                                "text_preview": text.chars().take(160).collect::<String>(),
                                "timestamp": chrono::Utc::now().to_rfc3339()
                            })
                            .to_string(),
                        );
                    }
                }
                Json(json!({
                    "ok": true,
                    "id": d.id,
                    "applied": applied,
                    "queued_inbox": queued_inbox,
                    "status": if applied { "steered" } else if queued_inbox { "queued_inbox" } else { d.status.as_str() }
                }))
            }
            Ok(None) => Json(json!({ "ok": false, "error": format!("Delegation not found: {}", id) })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    /// Laufende Subagent-Delegation abbrechen (Interrupt/Stop).
    pub(super) async fn delegation_interrupt_handler(
        State(state): State<AppState>,
        Path(id): Path<String>,
    ) -> Json<serde_json::Value> {
        match state.db.get_delegation(id.trim()) {
            Ok(Some(d)) => {
                let aborted = hermes_agent::request_abort(&d.child_session_id);
                hermes_agent::clear_session_delegation(&d.parent_session_id, &d.id);
                let was_running = d.status == "running";
                if was_running {
                    let _ = state.db.finish_delegation(
                        &d.id,
                        "stopped",
                        None,
                        Some("Vom Nutzer gestoppt"),
                    );
                    let evt = json!({
                        "type": "delegation_completed",
                        "session_id": d.parent_session_id,
                        "delegation_id": d.id,
                        "child_session": d.child_session_id,
                        "child_session_id": d.child_session_id,
                        "status": "stopped",
                        "error": "Vom Nutzer gestoppt",
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    });
                    let _ = state.event_bus.send(evt.to_string());
                }
                Json(json!({
                    "ok": true,
                    "id": d.id,
                    "found": true,
                    "aborted": aborted,
                    "status": if was_running { "stopped" } else { d.status.as_str() }
                }))
            }
            Ok(None) => Json(json!({ "ok": false, "found": false, "error": format!("Delegation not found: {}", id) })),
            Err(e) => Json(json!({ "ok": false, "found": false, "error": e.to_string() })),
        }
    }

    // ── Phase 3: Chat-Plattform-Handler (Telegram/Discord/Slack) ─────────
    /// Status der Plattform-Runtimes.
    pub(super) async fn platforms_status_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let ps = state
            .platform_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let platforms = ps
            .runner
            .as_ref()
            .map(|r| r.registered_platforms())
            .unwrap_or_default();
        // WP-2.3 P2: `pending_bridge` — Bridge-Adapter, die gerade asynchron geladen wird.
        Json(
            json!({ "ok": true, "platforms": platforms, "running": !ps.handles.is_empty(), "pending_bridge": ps.pending_bridge }),
        )
    }

    /// Neustart der Plattform-Runtimes mit frischer Config (UI-Tab → live wirksam).
    pub(super) async fn platforms_reload_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let platforms = state.restart_platforms();
        Json(json!({ "ok": true, "platforms": platforms, "running": !platforms.is_empty() }))
    }

    /// Slack Events-API Ingress (POST von slack.com): Signature-Check + Challenge/Message-Handling.
    pub(super) async fn slack_events_handler(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        if body.len() > MAX_PLATFORM_WEBHOOK_BODY_BYTES {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Webhook-Payload überschreitet das Limit von 1 MiB" })),
            );
        }
        let (slack, runner) = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (ps.slack_adapter.clone(), ps.runner.clone())
        };
        let Some(slack) = slack else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": "Slack ist nicht aktiviert" })),
            );
        };
        let timestamp = headers
            .get("x-slack-request-timestamp")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let signature = headers
            .get("x-slack-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !slack.verify_signature(timestamp, signature, &body) {
            return (
                axum::http::StatusCode::FORBIDDEN,
                Json(json!({ "error": "ungültige Slack-Signature" })),
            );
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Ungültiges JSON" })),
            );
        };
        match v["type"].as_str() {
            Some("url_verification") => (
                axum::http::StatusCode::OK,
                Json(json!({
                    "challenge": v["challenge"].as_str().unwrap_or_default()
                })),
            ),
            Some("event_callback") => {
                if let (Some(msg), Some(r)) = (
                    hermes_platforms::slack::SlackAdapter::normalize_event(&v["event"]),
                    runner,
                ) {
                    r.push_message(msg);
                }
                (axum::http::StatusCode::OK, Json(json!({})))
            }
            _ => (axum::http::StatusCode::OK, Json(json!({}))),
        }
    }

    pub(super) async fn whatsapp_cloud_webhook_verify_handler(
        State(state): State<AppState>,
        Query(params): Query<std::collections::HashMap<String, String>>,
    ) -> (axum::http::StatusCode, String) {
        let wa = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            ps.whatsapp_cloud_adapter.clone()
        };
        let Some(wa) = wa else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                "whatsapp_cloud nicht aktiviert".to_string(),
            );
        };
        match wa.verify_challenge(
            params.get("hub.mode").map(String::as_str),
            params.get("hub.verify_token").map(String::as_str),
            params.get("hub.challenge").map(String::as_str),
        ) {
            Ok(chal) => (axum::http::StatusCode::OK, chal),
            Err(e) => (axum::http::StatusCode::FORBIDDEN, e),
        }
    }

    pub(super) async fn whatsapp_cloud_webhook_post_handler(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        if body.len() > MAX_PLATFORM_WEBHOOK_BODY_BYTES {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Webhook-Payload überschreitet das Limit von 1 MiB" })),
            );
        }
        let (wa, runner) = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (ps.whatsapp_cloud_adapter.clone(), ps.runner.clone())
        };
        let Some(wa) = wa else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": "whatsapp_cloud nicht aktiviert" })),
            );
        };
        let sig = headers
            .get("x-hub-signature-256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !wa.verify_signature(sig, &body) {
            return (
                axum::http::StatusCode::FORBIDDEN,
                Json(json!({ "error": "Ungültige oder fehlende X-Hub-Signature-256" })),
            );
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Ungültiges Webhook-JSON" })),
            );
        };
        let msgs = wa.parse_webhook_payload(&v);
        if let Some(r) = runner {
            for m in msgs {
                r.push_message(m);
            }
        }
        (axum::http::StatusCode::OK, Json(json!({ "ok": true })))
    }

    pub(super) async fn line_webhook_handler(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        if body.len() > MAX_PLATFORM_WEBHOOK_BODY_BYTES {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Webhook-Payload überschreitet das Limit von 1 MiB" })),
            );
        }
        let (line, runner) = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (ps.line_adapter.clone(), ps.runner.clone())
        };
        let Some(line) = line else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": "line nicht aktiviert" })),
            );
        };
        let sig = headers
            .get("x-line-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !line.verify_signature(sig, &body) {
            return (
                axum::http::StatusCode::FORBIDDEN,
                Json(json!({ "error": "Ungültige oder fehlende X-Line-Signature" })),
            );
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Ungültiges LINE JSON" })),
            );
        };
        let msgs = line.parse_events(&v);
        if let Some(r) = runner {
            for m in msgs {
                r.push_message(m);
            }
        }
        (axum::http::StatusCode::OK, Json(json!({ "ok": true })))
    }

    pub(super) async fn teams_messages_handler(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        if body.len() > MAX_PLATFORM_WEBHOOK_BODY_BYTES {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Webhook-Payload überschreitet das Limit von 1 MiB" })),
            );
        }
        let (teams, runner) = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (ps.teams_adapter.clone(), ps.runner.clone())
        };
        let Some(teams) = teams else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": "teams nicht aktiviert" })),
            );
        };
        let auth_h = headers.get("authorization").and_then(|v| v.to_str().ok());
        let sec_h = headers.get("x-teams-secret").and_then(|v| v.to_str().ok());
        if !teams.verify_inbound_auth(auth_h, sec_h) {
            return (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Teams Webhook-Authentifizierung fehlgeschlagen" })),
            );
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Ungültiges JSON" })),
            );
        };
        match teams.handle_activity(&v, auth_h, sec_h).await {
            Ok(maybe_msg) => {
                if let (Some(msg), Some(r)) = (maybe_msg, runner) {
                    r.push_message(msg);
                }
                (axum::http::StatusCode::OK, Json(json!({ "ok": true })))
            }
            Err(e) => (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": e })),
            ),
        }
    }

    pub(super) async fn google_chat_events_handler(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        if body.len() > MAX_PLATFORM_WEBHOOK_BODY_BYTES {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Webhook-Payload überschreitet das Limit von 1 MiB" })),
            );
        }
        let (gchat, runner) = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (ps.google_chat_adapter.clone(), ps.runner.clone())
        };
        let Some(gchat) = gchat else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": "google_chat nicht aktiviert" })),
            );
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Ungültiges JSON" })),
            );
        };
        let auth_h = headers.get("authorization").and_then(|v| v.to_str().ok());
        let tok_h = headers.get("x-goog-chat-token").and_then(|v| v.to_str().ok());
        match gchat.handle_event(&v, auth_h, tok_h) {
            Ok(maybe_msg) => {
                if let (Some(msg), Some(r)) = (maybe_msg, runner) {
                    r.push_message(msg);
                }
                (axum::http::StatusCode::OK, Json(json!({ "ok": true })))
            }
            Err(e) => (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": e })),
            ),
        }
    }

    pub(super) async fn bluebubbles_webhook_handler(
        State(state): State<AppState>,
        headers: axum::http::HeaderMap,
        Query(params): Query<std::collections::HashMap<String, String>>,
        body: axum::body::Bytes,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        if body.len() > MAX_PLATFORM_WEBHOOK_BODY_BYTES {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Webhook-Payload überschreitet das Limit von 1 MiB" })),
            );
        }
        let (bb, runner) = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (ps.bluebubbles_adapter.clone(), ps.runner.clone())
        };
        let Some(bb) = bb else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({ "error": "bluebubbles nicht aktiviert" })),
            );
        };
        let auth_h = headers.get("authorization").and_then(|v| v.to_str().ok());
        let sec_h = headers
            .get("x-bluebubbles-password")
            .and_then(|v| v.to_str().ok());
        let q_pw = params.get("password").map(String::as_str);
        if !bb.verify_webhook_auth(auth_h, sec_h, q_pw) {
            return (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "BlueBubbles Secret/Password ungültig oder nicht konfiguriert (fail-closed)" })),
            );
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Ungültiges JSON" })),
            );
        };
        match bb.handle_webhook(&v, auth_h, sec_h, q_pw) {
            Ok(maybe_msg) => {
                if let (Some(msg), Some(r)) = (maybe_msg, runner) {
                    r.push_message(msg);
                }
                (axum::http::StatusCode::OK, Json(json!({ "ok": true })))
            }
            Err(e) => (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": e })),
            ),
        }
    }

    /// Delivery-Ledger-Abfrage pro Plattform (optional nach Chat gefiltert).
    pub(super) async fn platform_deliveries_handler(
        State(state): State<AppState>,
        Query(q): Query<PlatformDeliveriesQuery>,
    ) -> Json<serde_json::Value> {
        let limit = q.limit.unwrap_or(50).clamp(1, 200);
        match state
            .db
            .list_platform_deliveries(&q.platform, q.chat_id.as_deref(), limit)
        {
            Ok(deliveries) => Json(json!({ "ok": true, "deliveries": deliveries })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(super) async fn session_inbox_list_handler(
        State(state): State<AppState>,
        Path(id): Path<String>,
    ) -> Json<serde_json::Value> {
        match state.db.list_inbox_messages(id.trim(), false) {
            Ok(messages) => Json(json!({ "ok": true, "messages": messages })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(super) async fn session_inbox_post_handler(
        State(state): State<AppState>,
        Path(id): Path<String>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let target = id.trim();
        let content = body["content"]
            .as_str()
            .or_else(|| body["message"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if target.is_empty() || content.is_empty() {
            return Json(json!({ "ok": false, "error": "session_id und content erforderlich" }));
        }
        if content.chars().count() > 8192 {
            return Json(json!({
                "ok": false,
                "error": "Inbox-Nachricht überschreitet das Limit von 8192 Zeichen."
            }));
        }
        let from_sid = body["from_session_id"].as_str().map(|s| s.trim()).filter(|s| !s.is_empty());
        let interrupt = body["interrupt"].as_bool().unwrap_or(false);
        let attachments: Vec<hermes_types::Attachment> = body
            .get("attachments")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let formatted = if let Some(from) = from_sid {
            format!("[DM von Session '{}']: {}", from, content)
        } else {
            content.clone()
        };
        let delivered_live = hermes_agent::steer_turn_with_options(
            target,
            formatted,
            attachments.clone(),
            interrupt,
        );
        if delivered_live {
            let _ = state.event_bus.send(
                json!({
                    "type": "session_inbox_message",
                    "session_id": target,
                    "from_session_id": from_sid,
                    "delivered_live": true,
                    "interrupt": interrupt,
                    "text_preview": content.chars().take(160).collect::<String>(),
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string(),
            );
            return Json(json!({ "ok": true, "delivered_live": true }));
        }

        let att_json = if attachments.is_empty() {
            None
        } else {
            serde_json::to_string(&attachments).ok()
        };
        match state
            .db
            .enqueue_inbox_message(target, from_sid, &content, att_json.as_deref())
        {
            Ok(msg_id) => {
                let _ = state.event_bus.send(
                    json!({
                        "type": "session_inbox_message",
                        "session_id": target,
                        "from_session_id": from_sid,
                        "delivered_live": false,
                        "inbox_id": msg_id,
                        "text_preview": content.chars().take(160).collect::<String>(),
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
                Json(json!({ "ok": true, "delivered_live": false, "inbox_id": msg_id }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(super) async fn platforms_pairings_list_handler(
        State(state): State<AppState>,
        Query(params): Query<std::collections::HashMap<String, String>>,
    ) -> Json<serde_json::Value> {
        let platform = params.get("platform").map(|s| s.trim()).filter(|s| !s.is_empty());
        let pending = match state.db.list_pending_pairings(platform) {
            Ok(p) => p,
            Err(e) => return Json(json!({ "ok": false, "error": e.to_string() })),
        };
        let approved = state.db.list_approved_pairings(platform).unwrap_or_default();
        Json(json!({
            "ok": true,
            "pairings": pending,
            "pending": pending,
            "approved": approved
        }))
    }

    pub(super) async fn platforms_pairing_approve_handler(
        State(state): State<AppState>,
        Path(code): Path<String>,
    ) -> Json<serde_json::Value> {
        match state.db.approve_pairing_code(code.trim()) {
            Ok(Some(rec)) => {
                let _ = state.event_bus.send(
                    json!({
                        "type": "platform_pairing_approved",
                        "platform": rec.platform,
                        "user_id": rec.user_id,
                        "code": rec.code,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
                Json(json!({ "ok": true, "pairing": rec }))
            }
            Ok(None) => Json(json!({ "ok": false, "error": format!("Pairing-Code '{}' nicht gefunden oder abgelaufen", code.trim()) })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    pub(super) async fn platforms_pairing_revoke_handler(
        State(state): State<AppState>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let platform = body["platform"].as_str().unwrap_or("").trim();
        let user_id = body["user_id"].as_str().unwrap_or("").trim();
        if platform.is_empty() || user_id.is_empty() {
            return Json(json!({ "ok": false, "error": "platform und user_id erforderlich" }));
        }
        match state.db.revoke_platform_pairing(platform, user_id) {
            Ok(revoked) => {
                if revoked {
                    let _ = state.event_bus.send(
                        json!({
                            "type": "platform_pairing_revoked",
                            "platform": platform,
                            "user_id": user_id,
                            "timestamp": chrono::Utc::now().to_rfc3339()
                        })
                        .to_string(),
                    );
                }
                Json(json!({ "ok": true, "revoked": revoked }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn f05_http_approval_answer_enforces_session_binding() {
        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::remote_support::RemoteSessionManager::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut state = AppState::new(agent, db, remote, port);
        let tok = "f05-http-approval-test-token";
        state.api_token = Some(tok.to_string());
        let router = GatewayServer::create_router(state);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let sid_a = format!("f05-http-sess-a-{}", uuid::Uuid::new_v4());
        let sid_b = format!("f05-http-sess-b-{}", uuid::Uuid::new_v4());
        let sid_a_bg = sid_a.clone();
        let task_a = tokio::spawn(async move {
            hermes_agent::approval::request_approval(
                &sid_a_bg,
                "terminal_exec",
                "rm -rf /tmp/f05-http",
                hermes_agent::approval::RiskLevel::Dangerous,
                5,
            )
            .await
        });

        let mut approval_id = String::new();
        for _ in 0..50 {
            let list = hermes_agent::approval::pending_approvals_for_session(&sid_a);
            if let Some(id) = list.first().and_then(|v| v["id"].as_str()) {
                approval_id = id.to_string();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!approval_id.is_empty(), "pending approval must be registered");

        let client = reqwest::Client::new();
        let base = format!("http://127.0.0.1:{port}");

        // GET /api/approvals/pending?session_id=sid_a returns it; sid_b does not; unscoped UI poll includes it.
        let pend_a: Value = client
            .get(format!("{base}/api/approvals/pending?session_id={sid_a}"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            pend_a["pending"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|item| item["id"] == approval_id)),
            "{pend_a}"
        );

        let pend_b: Value = client
            .get(format!("{base}/api/approvals/pending?session_id={sid_b}"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            pend_b["pending"]
                .as_array()
                .is_some_and(|arr| arr.iter().all(|item| item["id"] != approval_id)),
            "{pend_b}"
        );

        let pend_ui: Value = client
            .get(format!("{base}/api/approvals/pending"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            pend_ui["pending"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|item| item["id"] == approval_id)),
            "{pend_ui}"
        );

        // 1. POST without session_id -> HTTP 400, ok: false, approval still pending.
        let missing_resp = client
            .post(format!("{base}/api/approvals/{approval_id}/answer"))
            .bearer_auth(tok)
            .json(&json!({ "decision": "approve" }))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), reqwest::StatusCode::BAD_REQUEST);
        let missing_body: Value = missing_resp.json().await.unwrap();
        assert_eq!(missing_body["ok"], false, "{missing_body}");
        assert_eq!(
            hermes_agent::approval::pending_approvals_for_session(&sid_a).len(),
            1
        );

        // 2. POST with wrong session_id -> HTTP 404, ok: false, approval still pending.
        let wrong_resp = client
            .post(format!("{base}/api/approvals/{approval_id}/answer"))
            .bearer_auth(tok)
            .json(&json!({ "decision": "approve", "session_id": sid_b }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_resp.status(), reqwest::StatusCode::NOT_FOUND);
        let wrong_body: Value = wrong_resp.json().await.unwrap();
        assert_eq!(wrong_body["ok"], false, "{wrong_body}");
        assert_eq!(
            hermes_agent::approval::pending_approvals_for_session(&sid_a).len(),
            1
        );

        // 3. POST with matching session_id -> HTTP 200, ok: true, approval resolved!
        let ok_resp = client
            .post(format!("{base}/api/approvals/{approval_id}/answer"))
            .bearer_auth(tok)
            .json(&json!({ "decision": "approve", "session_id": sid_a }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
        let ok_body: Value = ok_resp.json().await.unwrap();
        assert_eq!(ok_body["ok"], true, "{ok_body}");
        assert_eq!(
            task_a.await.unwrap(),
            Some(hermes_agent::approval::ApprovalDecision::Approve)
        );

        handle.abort();
    }
}
