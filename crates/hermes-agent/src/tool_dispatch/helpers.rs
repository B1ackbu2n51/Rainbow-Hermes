use super::execute_tool_guarded_inner;
use crate::approval;
use hermes_state::StateDb;
use serde_json::{Value, json};
use std::sync::Arc;

/// WP-1.2: State-Root für Hilfs-JSON-Dateien (todos/projects/connectors). Die Env-Variablen
/// `RUSTY_HERMES_STATE_ROOT` überschreibt den Standardort (Relocation-/Test-Hook); sonst wird die
/// DB-Standort-Auswahl von [`hermes_state::StateDb::state_root_dir`] gespiegelt.
pub(crate) fn wp12_state_root() -> std::path::PathBuf {
    match std::env::var("RUSTY_HERMES_STATE_ROOT") {
        Ok(v) if !v.trim().is_empty() => std::path::PathBuf::from(v.trim()),
        _ => hermes_state::StateDb::state_root_dir(),
    }
}

/// WP-0.1: Guardrail-Default für Aufrufe ohne explizite Config (Tests/Legacy-Pfade) — bewusst
/// permissiv (prevent_destructive=false), um das Legacy-Verhalten exakt zu erhalten.
#[cfg(test)]
pub(crate) fn default_guardrails() -> &'static hermes_tools::GuardrailConfig {
    static G: std::sync::OnceLock<hermes_tools::GuardrailConfig> = std::sync::OnceLock::new();
    G.get_or_init(|| {
        let mut c = hermes_tools::GuardrailConfig::from_configs(&std::collections::HashMap::new());
        c.prevent_destructive = false; // Legacy: destruktiv nur prompten, nicht hart blockieren
        c
    })
}

/// Führt ein Werkzeug lokal aus (Legacy-Signatur mit permissiven Guardrails).
/// M-07: `allowed_tools` (Toolset-Toggles), `max_bytes` und `approval_mode` kommen jetzt aus den Einstellungen.
#[cfg(test)]
#[allow(clippy::too_many_arguments)] // Phase 2.6 hat yolo + approval_timeout_secs hinzugefügt — bewusst flach gehalten
pub(crate) async fn execute_tool(
    name: &str,
    args_str: &str,
    allowed_tools: &std::collections::HashSet<String>,
    max_bytes: usize,
    approval_mode: &str,
    db: &Arc<StateDb>,
    session_id: &str,
    yolo: bool,
    approval_timeout_secs: u64,
) -> (String, String) {
    execute_tool_guarded(
        name,
        args_str,
        allowed_tools,
        max_bytes,
        approval_mode,
        db,
        session_id,
        yolo,
        approval_timeout_secs,
        default_guardrails(),
    )
    .await
}

pub(crate) fn is_tool_error_output(out: &str) -> bool {
    let s = out.trim();
    if s.is_empty() {
        return false;
    }
    for prefix in [
        "Fehler:",
        "Fehler ",
        "Error:",
        "Error ",
        "Ungültige Tool-Argumente",
        "Aktion blockiert",
        "Aktion abgelehnt",
        "Befehl blockiert",
        "Pfad ist gesperrt",
        "Git-Fehler",
        "Extraktion fehlgeschlagen:",
        "Unbekanntes Tool:",
    ] {
        if s.starts_with(prefix) {
            return true;
        }
    }
    if s.contains("ist in den Einstellungen deaktiviert (Toolset-Toggle)")
        || s.contains("außerhalb des Projektordners blockiert")
        || s.contains("außerhalb des Benutzerprofils blockiert")
        || s.starts_with("Localhost-Zugriff blockiert")
        || s.starts_with("LAN-Zugriff blockiert")
        || s.starts_with("Domain nicht in der Whitelist")
    {
        return true;
    }
    if (s.starts_with('{') || s.starts_with('['))
        && let Ok(v) = serde_json::from_str::<Value>(s)
        && (v.get("success").and_then(|b| b.as_bool()) == Some(false)
            || v.get("ok").and_then(|b| b.as_bool()) == Some(false))
    {
        return true;
    }
    false
}

pub(crate) fn is_tool_failure(summary: &str, out: &str) -> bool {
    if is_tool_error_output(out) {
        return true;
    }
    if summary.starts_with("Befehl: ")
        && let Some(idx) = summary.rfind("(Exit-Code: ")
    {
        let code_str = summary[idx + 12..].trim_end_matches(')').trim();
        if let Ok(code) = code_str.parse::<i32>()
            && code != 0
        {
            return true;
        }
    }
    false
}

/// Führt ein Werkzeug lokal aus.
/// M-07: `allowed_tools` (Toolset-Toggles), `max_bytes` und `approval_mode` kommen jetzt aus den Einstellungen.
/// WP-0.1: `guardrails` trägt die config-gesteuerten Permissions/Security/Browser-Regeln.
#[allow(clippy::too_many_arguments)] // Phase 2.6 hat yolo + approval_timeout_secs hinzugefügt — bewusst flach gehalten
pub(crate) async fn execute_tool_guarded(
    name: &str,
    args_str: &str,
    allowed_tools: &std::collections::HashSet<String>,
    max_bytes: usize,
    approval_mode: &str,
    db: &Arc<StateDb>,
    session_id: &str,
    yolo: bool,
    approval_timeout_secs: u64,
    guardrails: &hermes_tools::GuardrailConfig,
) -> (String, String) {
    let live_configs = db.get_all_configs_arc().unwrap_or_default();
    let effective_guardrails = guardrails.merge_live(&live_configs);
    let effective_timeout_secs = live_configs
        .get("security.approval_timeout")
        .or_else(|| live_configs.get("approvals.timeout"))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(approval_timeout_secs);

    let (raw_summary, raw_output) = execute_tool_guarded_inner(
        name,
        args_str,
        allowed_tools,
        max_bytes,
        approval_mode,
        db,
        session_id,
        yolo,
        effective_timeout_secs,
        &effective_guardrails,
    )
    .await;

    (
        effective_guardrails.redact_output(&raw_summary),
        effective_guardrails.post_process(&raw_output),
    )
}

fn build_approval_details(name: &str, args: &Value) -> Option<Value> {
    let cap_chars = |s: &str, max: usize| -> String {
        let mut out: String = s.chars().take(max).collect();
        if s.chars().count() > max {
            out.push_str("\n… [gekürzt]");
        }
        out
    };
    match name {
        "patch" => {
            let path = args["path"].as_str().unwrap_or("(unbekannt)");
            let old_s = args["old_string"].as_str().unwrap_or("");
            let new_s = args["new_string"].as_str().unwrap_or("");
            let mut diff = format!("--- {}\n+++ {}\n", path, path);
            for line in old_s.lines().take(30) {
                diff.push_str("- ");
                diff.push_str(line);
                diff.push('\n');
            }
            for line in new_s.lines().take(30) {
                diff.push_str("+ ");
                diff.push_str(line);
                diff.push('\n');
            }
            Some(json!({
                "kind": "diff",
                "path": path,
                "diff": cap_chars(diff.trim_end(), 2400),
            }))
        }
        "fs_write" => {
            let path = args["path"].as_str().unwrap_or("(unbekannt)");
            let content = args["content"].as_str().unwrap_or("");
            let lines_cnt = content.lines().count();
            let mut preview = format!("+++ {} ({} Zeilen, {} Bytes)\n", path, lines_cnt, content.len());
            for line in content.lines().take(30) {
                preview.push_str("+ ");
                preview.push_str(line);
                preview.push('\n');
            }
            Some(json!({
                "kind": "write",
                "path": path,
                "diff": cap_chars(preview.trim_end(), 2400),
            }))
        }
        "terminal_exec" => {
            let cmd = args["cmd"]
                .as_str()
                .or_else(|| args["command"].as_str())
                .unwrap_or("");
            Some(json!({
                "kind": "command",
                "cmd": cap_chars(cmd, 800),
            }))
        }
        _ => None,
    }
}

pub(crate) fn build_step_budget_hint(step: usize, max_steps: usize) -> Option<String> {
    if max_steps >= 4 && step + 2 == max_steps {
        Some(
            "[SYSTEM-HINWEIS: Noch 2 Werkzeug-Schritte bis zum Schritt-Limit. Schließe offene Prüfungen ab und liefere danach eine vollständige, strukturierte Antwort.]"
                .to_string(),
        )
    } else {
        None
    }
}

pub(crate) fn tool_batch_signature(tool_calls: &[(String, String, String)]) -> String {
    let mut joined = String::new();
    for (idx, (_, name, args)) in tool_calls.iter().enumerate() {
        if idx > 0 {
            joined.push('|');
        }
        joined.push_str(name.trim());
        joined.push(':');
        joined.push_str(args.trim());
        if joined.chars().count() >= 500 {
            break;
        }
    }
    joined.chars().take(500).collect()
}

pub(super) fn audit_guardrail_block(
    db: &Arc<StateDb>,
    session_id: &str,
    tool_name: &str,
    risk_level: &str,
    detail: &str,
) {
    let _ = db.record_audit_event(
        Some(session_id),
        "guardrail",
        "blocked",
        Some(tool_name),
        Some(risk_level),
        detail,
    );
    hermes_state::runtime_log::append_log(
        "WARN",
        "guardrail",
        &format!("[{tool_name}] {detail}"),
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn request_or_reuse_approval(
    db: &Arc<StateDb>,
    session_id: &str,
    name: &str,
    input_summary: &str,
    args: &Value,
    risk: approval::RiskLevel,
    timeout_secs: u64,
) -> std::result::Result<(), String> {
    let pk = approval::pattern_key(name, input_summary);
    if approval::is_pattern_approved(session_id, &pk)
        || db.is_approved_pattern(session_id, &pk).unwrap_or(false)
    {
        approval::remember_pattern(session_id, pk);
        let _ = db.record_audit_event(
            Some(session_id),
            "approval",
            "approved_cached",
            Some(name),
            Some(risk.as_str()),
            input_summary,
        );
        return Ok(());
    }
    let details = build_approval_details(name, args);
    match approval::request_approval_with_details(
        session_id,
        name,
        input_summary,
        risk,
        timeout_secs,
        details,
    )
    .await
    {
        Some(approval::ApprovalDecision::Approve) => {
            let _ = db.record_audit_event(
                Some(session_id),
                "approval",
                "approved",
                Some(name),
                Some(risk.as_str()),
                input_summary,
            );
            hermes_state::runtime_log::append_log(
                "INFO",
                "approval",
                &format!("Approved {} ({}) in Session {}", name, risk.as_str(), session_id),
            );
            Ok(())
        }
        Some(approval::ApprovalDecision::ApprovePattern) => {
            approval::remember_pattern(session_id, pk.clone());
            let _ = db.add_approved_pattern(session_id, &pk, name, input_summary);
            let _ = db.record_audit_event(
                Some(session_id),
                "approval",
                "approved_pattern",
                Some(name),
                Some(risk.as_str()),
                input_summary,
            );
            hermes_state::runtime_log::append_log(
                "INFO",
                "approval",
                &format!("Approved pattern {} in Session {}", name, session_id),
            );
            Ok(())
        }
        Some(approval::ApprovalDecision::Deny) => {
            let _ = db.record_audit_event(
                Some(session_id),
                "approval",
                "denied",
                Some(name),
                Some(risk.as_str()),
                input_summary,
            );
            hermes_state::runtime_log::append_log(
                "WARN",
                "approval",
                &format!("Denied {} in Session {}", name, session_id),
            );
            Err("Aktion abgelehnt: Der Nutzer hat die Freigabe verweigert oder die Wartezeit ist abgelaufen. Führe keine gleichwertige Aktion ohne erneute Bestätigung.".to_string())
        }
        None => {
            let _ = db.record_audit_event(
                Some(session_id),
                "approval",
                "timeout",
                Some(name),
                Some(risk.as_str()),
                input_summary,
            );
            hermes_state::runtime_log::append_log(
                "WARN",
                "approval",
                &format!("Approval timeout for {} in Session {}", name, session_id),
            );
            Err("Aktion abgelehnt: Der Nutzer hat die Freigabe verweigert oder die Wartezeit ist abgelaufen. Führe keine gleichwertige Aktion ohne erneute Bestätigung.".to_string())
        }
    }
}

