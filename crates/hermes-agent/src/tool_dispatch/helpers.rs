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

pub fn is_approval_denial_output(out: &str) -> bool {
    out.trim().starts_with("Aktion abgelehnt:")
}

pub fn is_tool_error_output(out: &str) -> bool {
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
    {
        let ok_flag = v.get("ok").and_then(|b| b.as_bool());
        let success_flag = v.get("success").and_then(|b| b.as_bool());
        if ok_flag == Some(false) || success_flag == Some(false) {
            return true;
        }
        if ok_flag != Some(true)
            && success_flag != Some(true)
            && v.get("error")
                .and_then(|e| e.as_str())
                .is_some_and(|e| !e.trim().is_empty())
        {
            return true;
        }
    }
    false
}

pub fn is_tool_failure(summary: &str, out: &str) -> bool {
    if summary.trim_start().starts_with("Fehler:") || is_tool_error_output(out) {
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

/// A-08: Checks whether `name` is a known built-in tool schema name or an `mcp__*` bridged tool.
pub fn is_known_tool_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("mcp__") {
        return true;
    }
    static KNOWN: std::sync::OnceLock<std::collections::HashSet<String>> =
        std::sync::OnceLock::new();
    let known = KNOWN.get_or_init(|| {
        crate::AgentLoop::get_tools_schema()
            .into_iter()
            .filter_map(|t| t["function"]["name"].as_str().map(str::to_string))
            .collect()
    });
    known.contains(trimmed)
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// A-08: Returns up to `limit` closest allowed tool names for a hallucinated/misspelled tool name.
pub fn closest_tool_names(
    query: &str,
    allowed_tools: &std::collections::HashSet<String>,
    limit: usize,
) -> Vec<String> {
    if limit == 0 || allowed_tools.is_empty() {
        return Vec::new();
    }
    let q = query.trim().to_ascii_lowercase();
    let mut scored: Vec<(usize, usize, String)> = allowed_tools
        .iter()
        .map(|cand| {
            let c = cand.to_ascii_lowercase();
            let dist = levenshtein_distance(&q, &c);
            let bonus_bucket = if !q.is_empty() && (c.contains(&q) || q.contains(&c)) {
                0
            } else if !q.is_empty()
                && q.split('_').any(|part| part.len() >= 3 && c.contains(part))
            {
                1
            } else {
                2
            };
            (bonus_bucket, dist, cand.clone())
        })
        .collect();
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
    scored.into_iter().take(limit).map(|(_, _, name)| name).collect()
}

/// A-15g: Executes native built-in plugin post-tool hooks (`security-guidance` advisory scanner
/// and optional `disk-cleanup` auto-tracking for ephemeral paths).
///
/// Returns `Some(banner)` only when non-empty security advisories are produced (never breaks
/// benign tool output).
pub fn run_native_plugin_post_hooks(
    tool_name: &str,
    args: &Value,
    configs: &std::collections::HashMap<String, String>,
    hermes_home: &std::path::Path,
) -> Option<String> {
    // 1. Optional disk-cleanup auto-tracking for safe ephemeral file writes
    if configs
        .get("plugin.disk-cleanup.enabled")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "on" | "yes"))
        && matches!(tool_name, "write_file" | "fs_write")
        && let Some(raw_path) = args
            .get("path")
            .or_else(|| args.get("file_path"))
            .and_then(Value::as_str)
    {
        let p = std::path::Path::new(raw_path);
        if crate::native_plugins::disk_cleanup::is_safe_cleanup_path(p, hermes_home)
            && let Some(cat) = crate::native_plugins::disk_cleanup::guess_category(p)
        {
            let mut store =
                crate::native_plugins::disk_cleanup::DiskCleanupStore::load(hermes_home);
            let _ = store.track(p, cat);
        }
    }

    // 2. security-guidance non-blocking advisory scanner (default active unless explicitly disabled)
    let sec_enabled = configs
        .get("plugin.security-guidance.enabled")
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "off" | "no"))
        .unwrap_or(true);
    if !sec_enabled {
        return None;
    }

    let advisories = crate::native_plugins::security_guidance::scan_tool_call(tool_name, args);
    if advisories.is_empty() {
        return None;
    }
    crate::native_plugins::security_guidance::format_advisory_banner(&advisories)
}

/// Führt ein Werkzeug lokal aus.
/// M-07: `allowed_tools` (Toolset-Toggles), `max_bytes` und `approval_mode` kommen jetzt aus den Einstellungen.
/// WP-0.1: `guardrails` trägt die config-gesteuerten Permissions/Security/Browser-Regeln.
#[allow(clippy::too_many_arguments)] // Phase 2.6 hat yolo + approval_timeout_secs hinzugefügt — bewusst flach gehalten
pub async fn execute_tool_guarded(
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

    let (raw_summary, raw_output) = Box::pin(execute_tool_guarded_inner(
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
    ))
    .await;

    let mut post_output = effective_guardrails.post_process(&raw_output);
    if !is_tool_failure(&raw_summary, &raw_output) {
        let parsed_args = serde_json::from_str::<Value>(args_str)
            .ok()
            .or_else(|| {
                if name == "terminal_exec" {
                    Some(json!({ "cmd": args_str.trim() }))
                } else {
                    hermes_tools::tool_call_parser::repair_json_args(args_str)
                }
            });
        if let Some(ref parsed) = parsed_args {
            let hermes_home = wp12_state_root();
            if let Some(banner) =
                run_native_plugin_post_hooks(name, parsed, live_configs.as_ref(), &hermes_home)
            {
                if !post_output.is_empty() {
                    post_output.push_str("\n\n");
                }
                post_output.push_str(&banner);
            }
        }
    }

    (
        effective_guardrails.redact_output(&raw_summary),
        post_output,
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

pub fn tool_batch_signature(tool_calls: &[(String, String, String)]) -> String {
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
    let cached_approved = hermes_state::sync_scope_profile_db(Arc::clone(db), || {
        approval::is_pattern_approved(session_id, &pk)
    });
    if cached_approved || db.is_approved_pattern(session_id, &pk).unwrap_or(false) {
        hermes_state::sync_scope_profile_db(Arc::clone(db), || {
            approval::remember_pattern(session_id, pk);
        });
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
            hermes_state::sync_scope_profile_db(Arc::clone(db), || {
                approval::remember_pattern(session_id, pk.clone());
            });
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

/// Phase 4 (Mechanismus A): Erzwingt eine nicht-umgehbare 1-Shot Live-PC-Freigabe
/// (ignoriert `APPROVED_PATTERNS`, speichert selbst bei `ApprovePattern` kein Pattern,
/// und markiert das Approval-Payload mit `live_host: true, one_shot_only: true`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn request_live_host_one_shot_approval(
    db: &Arc<StateDb>,
    session_id: &str,
    name: &str,
    input_summary: &str,
    args: &Value,
    cwd: Option<&str>,
    timeout_secs: u64,
) -> std::result::Result<(), String> {
    let mut details = build_approval_details(name, args).unwrap_or_else(|| json!({ "kind": "command" }));
    if let Some(obj) = details.as_object_mut() {
        obj.insert("live_host".to_string(), json!(true));
        obj.insert("one_shot_only".to_string(), json!(true));
        if let Some(d) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
            obj.insert("cwd".to_string(), json!(d));
        }
    }
    match approval::request_approval_with_details(
        session_id,
        name,
        input_summary,
        approval::RiskLevel::Dangerous,
        timeout_secs,
        Some(details),
    )
    .await
    {
        Some(approval::ApprovalDecision::Approve)
        | Some(approval::ApprovalDecision::ApprovePattern) => {
            // Niemals Pattern merken — Live-Host-Anfragen sind immer 1-Shot!
            let _ = db.record_audit_event(
                Some(session_id),
                "live_host",
                "approved_one_shot",
                Some(name),
                Some("dangerous"),
                input_summary,
            );
            Ok(())
        }
        Some(approval::ApprovalDecision::Deny) => {
            let _ = db.record_audit_event(
                Some(session_id),
                "live_host",
                "denied_one_shot",
                Some(name),
                Some("dangerous"),
                input_summary,
            );
            Err("Aktion abgelehnt: Der Nutzer hat die Livesystem-Ausführung verweigert. Führe keinen Live-PC-Befehl ohne erneute Bestätigung aus.".to_string())
        }
        None => {
            let _ = db.record_audit_event(
                Some(session_id),
                "live_host",
                "timeout_one_shot",
                Some(name),
                Some("dangerous"),
                input_summary,
            );
            Err("Aktion abgelehnt: Die Wartezeit für die Livesystem-Freigabe ist abgelaufen.".to_string())
        }
    }
}

