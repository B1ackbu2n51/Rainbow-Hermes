use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use axum::extract::ws::{Message as WsMessage, WebSocket};
use serde_json::{Value, json};
use crate::gateway_server::{AppState, GatewayServer};
use super::hub::{STAGE_METHODS, TurnJob, spawn_turn};

// ─────────────────────────────────────────────────────────────────────────────
// Method-Handler (Stage-A-Set)
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) fn rpc_result(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

pub(crate) fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }).to_string()
}

/// Prüft Credentials für `vault.lock` / `vault.unlock`:
/// - Ist `vault.passphrase_hash` konfiguriert, muss `params.passphrase` (bzw. `password`) als
///   SHA-256-Hex-Digest (optional mit `sha256:`-Präfix) konstantzeitig übereinstimmen.
/// - Andernfalls, falls Gateway-Authentifizierung aktiv ist (`effective_api_token()` oder Basic-Auth),
///   muss `params.token` / `params.passphrase` / `params.password` verifiziert werden.
/// - Ist weder eine Vault-Passphrase noch Gateway-Auth konfiguriert (rein lokaler ungeschützter Modus),
///   bleibt der explizite Sperr-/Entsperr-Schalter ohne Secret nutzbar.
fn verify_vault_rpc_auth(state: &AppState, params: &Value) -> Result<(), &'static str> {
    let cur = state.db.current();
    if state.has_undecryptable_auth_secret() || cur.is_config_undecryptable("vault.passphrase_hash") {
        return Err("Authentifizierungsgeheimnis im Vault/Gateway ist nicht entschlüsselbar");
    }
    let passphrase_hash = cur
        .get_config("vault.passphrase_hash")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(expected_raw) = passphrase_hash {
        let candidate = params
            .get("passphrase")
            .or_else(|| params.get("password"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if candidate.is_empty() {
            return Err("Passphrase erforderlich (vault.passphrase_hash ist aktiv)");
        }
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(candidate.as_bytes());
        let mut hex_out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex_out, "{b:02x}");
        }
        let expected_norm = expected_raw
            .strip_prefix("sha256:")
            .or_else(|| expected_raw.strip_prefix("SHA256:"))
            .unwrap_or(expected_raw.as_str())
            .trim()
            .to_ascii_lowercase();
        if !AppState::constant_time_eq(&hex_out, &expected_norm) {
            return Err("Ungültige Vault-Passphrase");
        }
        return Ok(());
    }

    if state.effective_api_token().is_some() {
        let candidate = params
            .get("token")
            .or_else(|| params.get("passphrase"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if candidate.is_empty() || !state.verify_api_token(candidate) {
            return Err("Gültiges Gateway-Token (oder Passphrase) erforderlich");
        }
        return Ok(());
    }

    if state.active_auth_mode() == "basic" && state.is_auth_configured() {
        let candidate = params
            .get("password")
            .or_else(|| params.get("passphrase"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let expected_pass = cur
            .get_config("gateway.basic_password")
            .ok()
            .flatten()
            .unwrap_or_default();
        if candidate.is_empty()
            || expected_pass.is_empty()
            || !AppState::constant_time_eq(candidate, &expected_pass)
        {
            return Err("Gültiges Gateway-Passwort erforderlich");
        }
        return Ok(());
    }

    Ok(())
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

fn dispatch_sessions_export(state: &AppState, id: Value, params: &Value) -> String {
    let mut sid = param_str(params, "session_id");
    if sid.is_empty() {
        sid = param_str(params, "id");
    }
    if sid.trim().is_empty() {
        return rpc_error(id, -32602, "sessions.export: session_id erforderlich");
    }
    let opts = crate::phase45_api::SessionExportOptions {
        format: params
            .get("format")
            .and_then(|v| v.as_str())
            .unwrap_or("md")
            .to_string(),
        include_tools: params
            .get("include_tools")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        include_reasoning: params
            .get("include_reasoning")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        redact: params
            .get("redact")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
    };
    let db = state.db.current();
    match crate::phase45_api::build_session_export(&db, sid.trim(), &opts) {
        Ok(val) => rpc_result(id, val),
        Err(e) => rpc_error(id, -32602, &format!("sessions.export: {e}")),
    }
}

fn dispatch_sessions_fork(state: &AppState, id: Value, params: &Value) -> String {
    let mut sid = param_str(params, "session_id");
    if sid.is_empty() {
        sid = param_str(params, "source_session_id");
    }
    if sid.is_empty() {
        sid = param_str(params, "id");
    }
    let sid = sid.trim().to_string();
    if sid.is_empty() {
        return rpc_error(id, -32602, "sessions.fork: session_id erforderlich");
    }
    match state.db.get_session_summary(&sid) {
        Ok(Some(_)) => {}
        Ok(None) => return rpc_error(id, 4064, &format!("Session nicht gefunden: {sid}")),
        Err(e) => return rpc_error(id, -32603, &format!("sessions.fork: {e}")),
    }
    let new_id = params
        .get("new_session_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("fork_{}", uuid::Uuid::new_v4()));
    let up_to_message_id = params.get("up_to_message_id").and_then(|v| v.as_i64());
    let title = params
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let model = params
        .get("model")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    match state.db.fork_session_with_options(
        &sid,
        &new_id,
        up_to_message_id,
        title.as_deref(),
        model.as_deref(),
    ) {
        Ok((copied, derived_title)) => {
            let _ = state.event_bus.send(
                json!({
                    "type": "sessions_changed",
                    "session_id": new_id,
                    "parent_session_id": sid,
                })
                .to_string(),
            );
            rpc_result(
                id,
                json!({
                    "ok": true,
                    "session_id": new_id,
                    "parent_session_id": sid,
                    "title": derived_title,
                    "messages_copied": copied,
                }),
            )
        }
        Err(e) => rpc_error(id, -32603, &format!("sessions.fork: {e}")),
    }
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
    let job = TurnJob {
        session_id: sid.clone(),
        prompt: text.to_string(),
        attachments,
        profile_db: scoped_db,
    };
    if let Some(job) = state.turn_gate.try_claim_or_enqueue(job) {
        spawn_turn(state.clone(), job);
        let result = match mode {
            Some(m) => json!({ "status": "accepted", "session_id": sid, "mode": m }),
            None => json!({ "status": "accepted", "session_id": sid }),
        };
        rpc_result(id, result)
    } else {
        rpc_result(id, json!({ "status": "queued", "session_id": sid }))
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
                Some(key) => {
                    let masked = all
                        .get(key)
                        .map(|v| crate::GatewayServer::mask_config_value_if_sensitive(key, v));
                    rpc_result(id, json!({ "ok": true, "key": key, "value": masked }))
                }
                None => {
                    let masked: std::collections::HashMap<String, String> = all
                        .into_iter()
                        .map(|(k, v)| {
                            let mv = crate::GatewayServer::mask_config_value_if_sensitive(&k, &v);
                            (k, mv)
                        })
                        .collect();
                    rpc_result(id, json!({ "ok": true, "configs": masked }))
                }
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
                (k, Some(v))
                    if k.trim().eq_ignore_ascii_case("permissions.sandbox_mode")
                        && !v.trim().is_empty() =>
                {
                    if let Err(msg) = hermes_tools::sandbox::parse_sandbox_mode(v.trim()) {
                        rpc_error(id, -32602, &msg)
                    } else {
                        rpc_error(
                            id,
                            -32602,
                            &format!("config.set: Schlüssel '{k}' ist über RPC gesperrt"),
                        )
                    }
                }
                (k, Some(_)) if crate::AppState::is_http_blocked_config_key(k) => rpc_error(
                    id,
                    -32602,
                    &format!("config.set: Schlüssel '{k}' ist über RPC gesperrt"),
                ),
                (k, Some(v))
                    if hermes_state::secrets::is_sensitive_config_key(k)
                        && (crate::env_api::is_redacted_preview(&v)
                            || v.contains("••")
                            || v.contains("****")) =>
                {
                    rpc_result(id, json!({ "ok": true, "skipped_redacted": true }))
                }
                (k, Some(v)) => {
                    let pairs = hermes_state::StateDb::config_write_pairs(k, &v);
                    for (pk, _) in &pairs {
                        if crate::AppState::is_http_blocked_config_key(pk) {
                            return rpc_error(
                                id,
                                -32602,
                                &format!("config.set: Schlüssel '{pk}' ist über RPC gesperrt"),
                            );
                        }
                    }
                    for (pk, pv) in &pairs {
                        if let Err(e) = state.db.set_config(pk, pv) {
                            return rpc_error(id, -32603, &format!("config.set fehlgeschlagen: {e}"));
                        }
                    }
                    let trimmed_val = v.trim();
                    if !trimmed_val.is_empty() {
                        if k == "model" {
                            if let Err(e) = state.db.set_config("model.default", trimmed_val) {
                                tracing::warn!("rpc config.set: Konnte model.default-Spiegelung nicht speichern: {e}");
                            }
                        } else if k == "model.default"
                            && let Err(e) = state.db.set_config("model", trimmed_val)
                        {
                            tracing::warn!("rpc config.set: Konnte model-Spiegelung nicht speichern: {e}");
                        }
                    }
                    rpc_result(id, json!({ "ok": true }))
                }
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
            let existed = state
                .db
                .get_session_summary(sid)
                .ok()
                .flatten()
                .is_some();
            match state.db.delete_session(sid) {
                Ok(()) => {
                    if existed {
                        let profile_name = state.db.current().profile_name();
                        let _ = hermes_tools::GuardrailConfig::remove_session_attachment_dir(
                            &profile_name,
                            sid,
                        );
                        let _ = hermes_tools::GuardrailConfig::remove_session_sandbox_dir(
                            &profile_name,
                            sid,
                        );
                    }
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
            let interrupt = params
                .get("interrupt")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if sid.is_empty() || text.is_empty() {
                return rpc_error(id, -32602, "prompt.steer: session_id und text erforderlich");
            }
            let steered = hermes_agent::steer_turn_with_options(
                sid,
                text.to_string(),
                Vec::new(),
                interrupt,
            );
            rpc_result(id, json!({ "ok": true, "steered": steered, "interrupt": interrupt }))
        }

        // ── Approval (TUI/Client-Answer für den Approval-Flow, F-05 session-gebunden) ──
        "approval.answer" => {
            let session_id = match params
                .get("session_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                Some(sid) => sid,
                None => match state.rpc_hub.attached_sessions_for_conn(conn_id).as_slice() {
                    [only] => only.clone(),
                    _ => return rpc_error(id, -32602, "session_id required for approval.answer"),
                },
            };
            let approval_id = param_str(&params, "id").trim().to_string();
            let decision = param_str(&params, "decision");
            if approval_id.is_empty() {
                return rpc_error(id, -32602, "approval.answer: id erforderlich");
            }
            let Some(d) = hermes_agent::approval::ApprovalDecision::parse(&decision) else {
                return rpc_error(
                    id,
                    -32602,
                    "approval.answer: gültige decision (approve|deny|approve_pattern) erforderlich",
                );
            };
            let ok =
                hermes_agent::approval::answer_approval_for_session(&approval_id, &session_id, d);
            rpc_result(id, json!({ "ok": ok }))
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
        "sessions.export" | "session.export" => dispatch_sessions_export(state, id, &params),
        "sessions.fork" | "session.fork" => dispatch_sessions_fork(state, id, &params),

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
        "delegation.pause" | "delegation.resume" => {
            let did = param_str(&params, "id");
            let sid_param = param_str(&params, "session_id");
            if did.is_empty() && sid_param.is_empty() {
                return rpc_error(
                    id,
                    -32602,
                    &format!("{method}: id oder session_id erforderlich"),
                );
            }
            let target_sid = if !did.is_empty() {
                match state.db.get_delegation(&did) {
                    Ok(Some(d)) => d.child_session_id,
                    Ok(None) => return rpc_error(id, 4064, &format!("Delegation not found: {did}")),
                    Err(e) => return rpc_error(id, -32603, &format!("{method}: {e}")),
                }
            } else {
                sid_param
            };
            let is_pause = method == "delegation.pause";
            let applied = if is_pause {
                hermes_agent::pause_turn(&target_sid)
            } else {
                hermes_agent::resume_turn(&target_sid)
            };
            if applied {
                let _ = state.event_bus.send(
                    json!({
                        "type": if is_pause { "delegation_paused" } else { "delegation_resumed" },
                        "session_id": target_sid,
                        "delegation_id": did,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string(),
                );
            }
            rpc_result(
                id,
                json!({
                    "ok": true,
                    "session_id": target_sid,
                    "applied": applied,
                    "paused": is_pause
                }),
            )
        }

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

        // ── i18n (vollständiger DE/EN-Katalog, 1:1-Parität zur Desktop-UI) ──
        "i18n.languages" => rpc_result(
            id,
            json!({
                "ok": true,
                "languages": crate::i18n::supported_languages(),
                "default": "de"
            }),
        ),
        "i18n.catalog" => {
            let raw_lang = param_str(&params, "lang");
            let norm = crate::i18n::normalize_language(&raw_lang);
            let catalog = crate::i18n::catalog(norm);
            let key_count = catalog.len();
            rpc_result(
                id,
                json!({
                    "ok": true,
                    "lang": norm,
                    "key_count": key_count,
                    "catalog": catalog
                }),
            )
        }

        // ── A-15e / A-15h / A-16: Dynamic Commands, Dashboard & Test Controller ──
        "commands.list" => {
            let db = state.db.current();
            let plugin_dirs = GatewayServer::collect_plugin_dirs();
            let reg = hermes_agent::command_registry::CommandRegistry::for_runtime(
                Some(&db),
                &plugin_dirs,
            );
            let mut payload = reg.to_json();
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("ok".to_string(), Value::Bool(true));
            }
            rpc_result(id, payload)
        }
        "dashboard.overview" => rpc_result(id, crate::dashboard_api::build_dashboard_overview(state)),
        "test_controller.run" => {
            let report = crate::dashboard_api::run_test_controller_from_params(&params).await;
            rpc_result(id, report)
        }
        "test_controller.trends" => {
            rpc_result(id, crate::dashboard_api::load_test_controller_trends())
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
            let configured_cwd = state
                .db
                .current()
                .get_config("terminal.cwd")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && std::path::Path::new(s).is_dir());
            let (cwd, git_branch, git_repo) = tokio::task::spawn_blocking(move || {
                let cwd = configured_cwd.unwrap_or_else(|| {
                    std::env::current_dir()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_default()
                });
                let git_branch = std::process::Command::new("git")
                    .args(["rev-parse", "--abbrev-ref", "HEAD"])
                    .current_dir(&cwd)
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
                let git_repo = std::process::Command::new("git")
                    .args(["rev-parse", "--show-toplevel"])
                    .current_dir(&cwd)
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
                (cwd, git_branch, git_repo)
            })
            .await
            .unwrap_or_else(|_| (String::new(), None, None));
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
            if include_values
                && state
                    .db
                    .get_config("vault.locked")
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some("1")
            {
                return rpc_error(
                    id,
                    -32603,
                    "vault.list: Vault ist gesperrt (vault.unlock vor Klartext-Export erforderlich)",
                );
            }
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
            if let Err(msg) = verify_vault_rpc_auth(state, &params) {
                return rpc_error(id, -32602, &format!("{method}: {msg}"));
            }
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

        // ── shell / system (guarded + sandboxed) ────────────────────────────
        "shell.exec" => {
            let command = param_str(&params, "command");
            if command.is_empty() {
                return rpc_error(id, -32602, "shell.exec: command erforderlich");
            }
            let configs = state.db.get_all_configs().unwrap_or_default();
            let approval_mode = configs
                .get("security.approval_mode")
                .or_else(|| configs.get("permissions.approval_mode"))
                .or_else(|| configs.get("approvals.mode"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "smart".to_string());
            if matches!(
                approval_mode.as_str(),
                "manual" | "manuell" | "immer" | "always" | "ask" | "plan" | "strict"
            ) {
                return rpc_error(
                    id,
                    -32602,
                    "shell.exec: im manuellen Genehmigungsmodus (approval_mode=manual) über RPC deaktiviert",
                );
            }
            let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
            if let Some(reason) = guardrails.destructive_block_reason(&command) {
                return rpc_error(id, -32602, &format!("shell.exec blockiert: {reason}"));
            }
            if let Some(reason) = guardrails.command_blocked_path_reason(&command) {
                return rpc_error(id, -32602, &format!("shell.exec blockiert: {reason}"));
            }
            let working_dir = params
                .get("cwd")
                .or_else(|| params.get("dir"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| configs.get("terminal.cwd").cloned().filter(|s| !s.trim().is_empty()));
            if let Some(ref d) = working_dir
                && guardrails.path_blocked(d)
            {
                return rpc_error(
                    id,
                    -32602,
                    &format!("shell.exec: Pfad ist durch Guardrails gesperrt: {d}"),
                );
            }
            let backend = hermes_tools::sandbox::SandboxBackend::from_configs(&configs);
            let limits = hermes_tools::sandbox::SandboxLimits::from_configs(&configs);
            match hermes_tools::ToolExecutor::execute_sandboxed_command(
                &command,
                working_dir.as_deref(),
                &backend,
                &limits,
                60,
            )
            .await
            {
                Ok(out) => {
                    let clean = guardrails.redact_output(&out.output);
                    rpc_result(
                        id,
                        json!({
                            "ok": out.exit_code == 0,
                            "exit_code": out.exit_code,
                            "stdout": clean.chars().take(10_000).collect::<String>(),
                            "stderr": "",
                        }),
                    )
                }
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
            if let Some(pk) = GatewayServer::native_platform_primary_token_key(&name) {
                let _ = state.db.set_config(pk, &token);
            } else {
                let _ = state.db.set_config(&format!("{name}.bot_token"), &token);
            }
            let _ = state.db.set_config(&format!("messaging.{name}.token"), &token);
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
            if let Some(pk) = GatewayServer::native_platform_primary_token_key(&name) {
                let _ = state.db.set_config(pk, "");
            } else {
                let _ = state.db.set_config(&format!("{name}.bot_token"), "");
            }
            let _ = state.db.set_config(&format!("messaging.{name}.token"), "");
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

        "security.prompt_guard.status" => {
            let configs = state.db.get_all_configs().unwrap_or_default();
            let status = hermes_agent::prompt_guard::prompt_guard_status(&configs);
            rpc_result(id, json!({ "ok": true, "status": status }))
        }
        "security.prompt_guard.scan" => {
            let text = params
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if text.trim().is_empty() {
                return rpc_error(id, -32602, "params.text darf nicht leer sein");
            }
            let source = params
                .get("source")
                .and_then(|v| v.as_str())
                .unwrap_or("rpc_scan")
                .to_string();
            let mut configs = state.db.get_all_configs().unwrap_or_default();
            configs.insert("security.prompt_guard.enabled".to_string(), "true".to_string());
            if let Some(v) = params.get("variant").and_then(|v| v.as_str()) {
                configs.insert("security.prompt_guard.variant".to_string(), v.to_string());
            }
            if let Some(a) = params.get("action").and_then(|v| v.as_str()) {
                configs.insert("security.prompt_guard.action".to_string(), a.to_string());
            }
            if let Some(th) = params.get("threshold").and_then(|v| v.as_f64()) {
                configs.insert("security.prompt_guard.threshold".to_string(), format!("{th}"));
            }
            let cfg = hermes_agent::PromptGuardRuntimeConfig::from_configs(&configs);
            match tokio::task::spawn_blocking(move || {
                hermes_agent::scan_untrusted_tool_output(&cfg, &source, &text)
            })
            .await
            {
                Ok(Ok(Some(report))) => rpc_result(id, json!({ "ok": true, "report": report })),
                Ok(Ok(None)) => rpc_error(
                    id,
                    -32000,
                    "Kein Llama-Prompt-Guard-2-Modell installiert (`rusty_hermes security prompt-guard download`).",
                ),
                Ok(Err(e)) => rpc_error(id, -32603, &format!("Prompt-Guard-Scan fehlgeschlagen: {e}")),
                Err(e) => rpc_error(id, -32603, &format!("Prompt-Guard-Worker abgebrochen: {e}")),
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
                        const MAX_RPC_FRAME_BYTES: usize = 8 * 1024 * 1024;
                        if line_buf.len().saturating_add(text.len()) > MAX_RPC_FRAME_BYTES {
                            let err = rpc_error(
                                Value::Null,
                                -32600,
                                "RPC frame exceeds maximum buffer limit (8 MiB)",
                            );
                            let _ = socket.send(WsMessage::Text(err.into())).await;
                            break;
                        }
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

