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

/// Klassifiziert, ob eine Tool-Fehlermeldung durch eine Berechtigungs-, Sandbox-, Pfad-,
/// Toolset- oder Policy-Grenze ausgelöst wurde (für die Berechtigungs-Feedback-Schleife).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionBlockKind {
    LiveHostDisabled,
    StrictSandboxBackend,
    PathOrWorkspace,
    ManualApprovalRequired,
    ToolsetDisabled,
    UrlOrNetworkBlocked,
    DestructiveOrCredential,
}

impl PermissionBlockKind {
    pub fn key(self) -> &'static str {
        match self {
            Self::LiveHostDisabled => "live_host_disabled",
            Self::StrictSandboxBackend => "strict_sandbox_backend",
            Self::PathOrWorkspace => "path_or_workspace",
            Self::ManualApprovalRequired => "manual_approval_required",
            Self::ToolsetDisabled => "toolset_disabled",
            Self::UrlOrNetworkBlocked => "url_or_network_blocked",
            Self::DestructiveOrCredential => "destructive_or_credential",
        }
    }

    pub fn label_de(self) -> &'static str {
        match self {
            Self::LiveHostDisabled => "Live-PC-Zugriff nicht freigeschaltet",
            Self::StrictSandboxBackend => "Sandbox-Isolation (RH-001/RH-007 Strict-Profil)",
            Self::PathOrWorkspace => "Pfad-/Workspace-Berechtigung",
            Self::ManualApprovalRequired => "Manuelle Freigabe erforderlich",
            Self::ToolsetDisabled => "Tool im aktiven Toolset deaktiviert",
            Self::UrlOrNetworkBlocked => "Netzwerk-/URL-Guardrail",
            Self::DestructiveOrCredential => "Destruktiver Befehl / Credential-Schutz",
        }
    }
}

/// Erkennt Berechtigungs- und Guardrail-Blockaden (im Unterschied zu normalen Laufzeitfehlern
/// wie `FileNotFoundError` oder expliziten Nutzer-Ablehnungen `Aktion abgelehnt:`).
pub fn classify_permission_block(tool_name: &str, out: &str) -> Option<PermissionBlockKind> {
    let s = out.trim();
    if s.is_empty() || is_approval_denial_output(s) {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.contains("live-pc-anfragen")
        || (lower.contains("execution_target") && lower.contains("live_host") && lower.contains("nicht aktiviert"))
        || lower.contains("livesystem-ausführung erfordert")
    {
        return Some(PermissionBlockKind::LiveHostDisabled);
    }
    if lower.contains("fail-closed (rh-001")
        || lower.contains("fail-closed (rh-007")
        || (lower.contains("sandbox_backend") && lower.contains("fail-closed"))
    {
        return Some(PermissionBlockKind::StrictSandboxBackend);
    }
    if lower.contains("os-credential-store-schutz")
        || lower.contains("permissions.prevent_destructive")
    {
        return Some(PermissionBlockKind::DestructiveOrCredential);
    }
    if lower.contains("ist in den einstellungen deaktiviert (toolset-toggle)")
        || lower.contains("ist im aktiven toolset deaktiviert")
    {
        return Some(PermissionBlockKind::ToolsetDisabled);
    }
    if lower.contains("erfordert manuelle freigabe (modus 'manual')")
        || lower.contains("freigabemodus 'immer' aktiv")
    {
        return Some(PermissionBlockKind::ManualApprovalRequired);
    }
    if s.starts_with("Pfad ist gesperrt")
        || lower.contains("access denied - path outside allowed directories")
        || lower.contains("außerhalb des erlaubten")
        || lower.contains("outside allowed directories")
        || lower.contains("permissions.blocked_paths")
        || lower.contains("permissions.sandbox_mode")
    {
        return Some(PermissionBlockKind::PathOrWorkspace);
    }
    if (lower.contains("url") || lower.contains("domain") || lower.contains("localhost") || lower.contains("lan"))
        && (s.starts_with("Aktion blockiert")
            || s.starts_with("Fehler:")
            || lower.contains("blockiert")
            || lower.contains("allow_private_urls")
            || lower.contains("url_domain_whitelist"))
        && matches!(
            tool_name,
            "web_extract" | "web_search" | "browser_exec" | "browser_cdp" | "kanban_attach_url" | "vision_analyze"
        )
    {
        return Some(PermissionBlockKind::UrlOrNetworkBlocked);
    }
    None
}

/// Erzeugt eine verbindliche Feedback-Direktive für das Modell, sobald eine Aktion durch eine
/// Berechtigungsgrenze blockiert wurde (Fragen statt stiller Workarounds).
pub fn format_permission_feedback_directive(
    tool_name: &str,
    kind: PermissionBlockKind,
) -> String {
    format!(
        "[BERECHTIGUNGS-FEEDBACK-SCHLEIFE ({label}): `{tool_name}` wurde durch eine Berechtigungs-/Sicherheitsgrenze blockiert. \
STOPP — probiere KEINE stillen Umgehungen über andere Tools (z. B. kein Ausweichen auf `execute_code`/`subprocess` oder fremde Pfade). \
Erkläre dem Nutzer jetzt knapp, welche Berechtigung fehlt, und frage ihn zuerst, ob er sie freischalten/anpassen möchte oder welche sichere Alternative er bevorzugt — erst nach seiner Rückmeldung weitermachen.]",
        label = kind.label_de()
    )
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
        "execute_code" => {
            let code = args["code"].as_str().unwrap_or("");
            Some(json!({
                "kind": "code",
                "code": cap_chars(code, 1200),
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

/// Strukturierter Policy-Kontext für Freigabe-Dialoge: erklärt der UI transparent,
/// *welche* Sicherheitsregel die Bestätigung ausgelöst hat (statt nur „Freigabe erforderlich“).
#[derive(Debug, Clone, Default)]
pub(super) struct ApprovalTriggerContext {
    pub elevated_floor_reason: Option<&'static str>,
    pub live_lease_active: bool,
    pub live_lease_remaining_secs: u64,
    pub approval_mode: &'static str,
    pub security_profile: &'static str,
    pub auto_approve_readonly: bool,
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
    trigger: &ApprovalTriggerContext,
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
    let is_strict_profile = db
        .get_config("security.profile")
        .ok()
        .flatten()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("strict"));
    let allowlist_candidate = if is_strict_profile {
        // Edge-Case #1 (Zero-Trust): Im strict-Profil niemals dauerhafte Whitelist-Einträge per Chat-UI anlegen
        None
    } else {
        approval::suggest_allowlist_entry(name, input_summary, args, risk)
    };
    let mut details_obj = build_approval_details(name, args).unwrap_or_else(|| json!({}));
    if let Some(map) = details_obj.as_object_mut() {
        if let Some(ref cand) = allowlist_candidate {
            map.insert("allowlist_candidate".to_string(), json!(cand));
        }
        if let Some(floor) = trigger.elevated_floor_reason {
            map.insert("elevated_floor_reason".to_string(), json!(floor));
        }
        if trigger.live_lease_active {
            map.insert("live_lease_active".to_string(), json!(true));
            map.insert(
                "live_lease_remaining_secs".to_string(),
                json!(trigger.live_lease_remaining_secs),
            );
        }
        if !trigger.approval_mode.is_empty() {
            map.insert("approval_mode".to_string(), json!(trigger.approval_mode));
        }
        if !trigger.security_profile.is_empty() {
            map.insert(
                "security_profile".to_string(),
                json!(trigger.security_profile),
            );
        }
        map.insert(
            "auto_approve_readonly".to_string(),
            json!(trigger.auto_approve_readonly),
        );
    }
    let details = if details_obj.as_object().is_some_and(|m| !m.is_empty()) {
        Some(details_obj)
    } else {
        None
    };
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
        Some(approval::ApprovalDecision::ApproveAllowlist) => {
            hermes_state::sync_scope_profile_db(Arc::clone(db), || {
                approval::remember_pattern(session_id, pk.clone());
            });
            let _ = db.add_approved_pattern(session_id, &pk, name, input_summary);
            if let Some(cand) = allowlist_candidate {
                let current_raw = db
                    .get_config("permissions.command_allowlist")
                    .ok()
                    .flatten()
                    .or_else(|| db.get_config("command_allowlist").ok().flatten())
                    .unwrap_or_default();
                let (updated_csv, added) = approval::append_command_allowlist(&current_raw, &cand);
                if added {
                    for (k, v) in
                        hermes_state::StateDb::config_write_pairs("permissions.command_allowlist", &updated_csv)
                    {
                        let _ = db.set_config(&k, &v);
                    }
                    crate::emit_agent_event(json!({
                        "type": "config_synced",
                        "session_id": session_id,
                        "keys": ["permissions.command_allowlist", "command_allowlist"],
                        "added_allowlist_entry": cand,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    }));
                }
                let _ = db.record_audit_event(
                    Some(session_id),
                    "approval",
                    "approved_allowlist",
                    Some(name),
                    Some(risk.as_str()),
                    &format!("{} (whitelist+='{}', added={})", input_summary, cand, added),
                );
                hermes_state::runtime_log::append_log(
                    "INFO",
                    "approval",
                    &format!(
                        "Approved & allowlisted '{}' for {} in Session {} (added={})",
                        cand, name, session_id, added
                    ),
                );
            } else {
                // Fail-Closed: nicht whitelisting-fähige Befehle niemals in command_allowlist aufnehmen
                let _ = db.record_audit_event(
                    Some(session_id),
                    "approval",
                    "approved_allowlist_rejected_fallback_once",
                    Some(name),
                    Some(risk.as_str()),
                    input_summary,
                );
                hermes_state::runtime_log::append_log(
                    "WARN",
                    "approval",
                    &format!(
                        "Whitelist-Erweiterung für {} ({}) abgelehnt (Fail-Closed); nur einmalig freigegeben",
                        name,
                        risk.as_str()
                    ),
                );
            }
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
        | Some(approval::ApprovalDecision::ApprovePattern)
        | Some(approval::ApprovalDecision::ApproveAllowlist) => {
            // Niemals Pattern oder Whitelist merken — Live-Host-Anfragen sind immer 1-Shot!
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

/// Edge-Case #5: Prüft streng (kanonisiert, nur reguläre Bilddateien, keine gesperrten Pfade),
/// ob `raw` auf einen Hermes-eigenen `computer_use`- oder `screenshots/`-Screenshot zeigt,
/// den `vision_analyze` auch im `sandbox_mode=project` schreibgeschützt lesen darf.
pub(crate) fn is_hermes_internal_screenshot_path(
    raw: &str,
    guardrails: &hermes_tools::GuardrailConfig,
) -> bool {
    let cleaned = raw
        .trim()
        .strip_prefix("MEDIA:")
        .or_else(|| raw.trim().strip_prefix("media:"))
        .unwrap_or(raw.trim())
        .trim();
    if cleaned.is_empty() {
        return false;
    }
    let Ok(canon) = std::fs::canonicalize(cleaned) else {
        return false;
    };
    if !canon.is_file() {
        return false;
    }
    let ext = canon
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif") {
        return false;
    }
    let canon_str = canon.to_string_lossy();
    if guardrails.path_blocked(&canon_str) {
        return false;
    }
    if let Ok(temp_canon) = std::fs::canonicalize(std::env::temp_dir())
        && canon.parent() == Some(temp_canon.as_path())
        && let Some(fname) = canon.file_name().and_then(|n| n.to_str())
    {
        let lower_name = fname.to_ascii_lowercase();
        if lower_name.starts_with("hermes_cu_")
            || lower_name.starts_with("hermes_browser_")
            || lower_name.starts_with("hermes_shot_")
        {
            return true;
        }
    }
    for root in [StateDb::state_root_dir(), wp12_state_root()] {
        if let Ok(shots_canon) = std::fs::canonicalize(root.join("screenshots"))
            && canon.starts_with(&shots_canon)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod edge_case_tests {
    use super::*;

    #[test]
    fn internal_screenshot_path_allows_only_hermes_cu_images_and_blocks_arbitrary_temp_files() {
        let tmp = std::env::temp_dir();
        let cu_img = tmp.join(format!("hermes_cu_{}.png", uuid::Uuid::new_v4()));
        let other_img = tmp.join(format!("other_user_{}.png", uuid::Uuid::new_v4()));
        let non_img = tmp.join(format!("hermes_cu_{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&cu_img, b"\x89PNG").unwrap();
        std::fs::write(&other_img, b"\x89PNG").unwrap();
        std::fs::write(&non_img, b"secret").unwrap();

        let mut cfgs = std::collections::HashMap::new();
        cfgs.insert("permissions.sandbox_mode".into(), "project".into());
        let g = hermes_tools::GuardrailConfig::from_configs(&cfgs);

        let ok_cu = is_hermes_internal_screenshot_path(&cu_img.to_string_lossy(), &g);
        let ok_other = is_hermes_internal_screenshot_path(&other_img.to_string_lossy(), &g);
        let ok_txt = is_hermes_internal_screenshot_path(&non_img.to_string_lossy(), &g);

        let _ = std::fs::remove_file(&cu_img);
        let _ = std::fs::remove_file(&other_img);
        let _ = std::fs::remove_file(&non_img);

        assert!(ok_cu, "computer_use screenshot in temp_dir must be readable by vision_analyze");
        assert!(!ok_other, "arbitrary temp_dir image must stay blocked outside project sandbox");
        assert!(!ok_txt, "non-image file with hermes_cu_ prefix must stay blocked");
    }

    #[tokio::test]
    async fn audit02_and_audit03_live_host_credential_dump_and_strict_workspace_preset_are_blocked() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let sid = format!("s-audit-td-{}", uuid::Uuid::new_v4());
        db.create_session(&sid, "desktop", Some("qwen4-35b-a3b")).unwrap();
        db.set_config("security.profile", "strict").unwrap();
        db.set_config("permissions.allow_workspace_builds", "true").unwrap();
        db.set_config("permissions.sandbox_mode", "project").unwrap();
        let proj = std::env::temp_dir().to_string_lossy().to_string();
        db.set_config("terminal.cwd", &proj).unwrap();

        let configs = db.get_all_configs().unwrap();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let allowed: std::collections::HashSet<String> =
            std::collections::HashSet::from(["terminal_exec".to_string()]);

        // Audit-02: Credential store dump on live_host MUST be hard-blocked before any approval
        let (_, out_cred) = crate::tool_dispatch::execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"cmdkey /list","execution_target":"live_host"}"#,
            &allowed,
            10_000,
            "smart",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_cred.contains("OS-Credential-Store-Schutz") || out_cred.contains("blockiert"),
            "Audit-02: live_host credential dump must be hard-blocked, got: {out_cred}"
        );

        // Audit-03: In `strict` profile (manual mode, no live UI hook), `allow_workspace_builds`
        // MUST NOT auto-execute `cargo check` without approval.
        let (_, out_strict) = crate::tool_dispatch::execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"cargo check"}"#,
            &allowed,
            10_000,
            "manual",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_strict.contains("Aktion blockiert"),
            "Audit-03: strict profile must block auto workspace build preset, got: {out_strict}"
        );
    }

    #[tokio::test]
    async fn v055_live_lease_opens_host_fs_and_shell_respecting_approval_mode_and_blocked_paths() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let sid = format!("s-v055-live-lease-{}", uuid::Uuid::new_v4());
        db.create_session(&sid, "desktop", Some("qwen4-35b-a3b")).unwrap();
        db.set_config("security.profile", "strict").unwrap();
        db.set_config("permissions.sandbox_mode", "project").unwrap();
        db.set_config("permissions.sandbox_backend", "os").unwrap();
        db.set_config("security.approval_mode", "auto").unwrap();

        let base_tmp = std::env::temp_dir().join(format!("hermes-v055-lease-{}", uuid::Uuid::new_v4()));
        let proj_dir = base_tmp.join("proj");
        // Separate directory outside proj_dir AND outside temp_dir? Wait: temp_dir is allowed in project mode,
        // so test a non-temp path for outside-project rejection vs lease allowance!
        // Use proj_dir as project_dir and test both:
        // (1) terminal_exec under strict profile fails WITHOUT lease and SUCCEEDS WITH lease in Auto mode!
        // (2) fs_write to an outside non-temp path is blocked WITHOUT lease (or simulated via custom project_dir)
        //     and blocked for .ssh / .env / hermes.db EVEN WITH lease!
        std::fs::create_dir_all(&proj_dir).unwrap();
        let proj_str = proj_dir.to_string_lossy().to_string();
        db.set_config("terminal.cwd", &proj_str).unwrap();

        let configs = db.get_all_configs().unwrap();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let allowed: std::collections::HashSet<String> = [
            "terminal_exec",
            "fs_write",
            "fs_read",
            "fs_list",
            "search_files",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        // 1. Ohne Live-PC-Lease: terminal_exec im strict-Profil mit os-Backend schlägt Fail-Closed / Manual-Floor fehl
        let (_, out_no_lease) = crate::tool_dispatch::execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"echo v055_probe"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_no_lease.contains("Fail-Closed") || out_no_lease.contains("blockiert"),
            "Ohne Lease muss Strict/OS-Sandbox blockieren, erhalten: {out_no_lease}"
        );

        // 2. Ohne Live-PC-Lease: Schreibzugriff außerhalb von project_dir (und außerhalb temp/scratch) wird blockiert
        let outside_non_tmp = if cfg!(windows) {
            r"Z:\nonexistent_v055_dir\probe.txt"
        } else {
            "/var/tmp_v055_nonexistent/probe.txt"
        };
        let (_, out_fs_no_lease) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({"path": outside_non_tmp, "content": "hi"}).to_string(),
            &allowed,
            10_000,
            "auto",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_fs_no_lease.contains("außerhalb des Projektordners blockiert"),
            "Ohne Lease muss fs_write außerhalb project_dir blockiert werden, erhalten: {out_fs_no_lease}"
        );

        // 3. Manuellen Live-PC-Lease starten -> Auto-Modus greift ohne Manual-Floor & ohne Fail-Closed!
        hermes_state::sync_scope_profile_db(Arc::clone(&db), || {
            crate::approval::grant_live_lease(&sid, 15, false, Some(proj_str.clone()))
        });

        let (_, out_with_lease) = crate::tool_dispatch::execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"echo v055_lease_ok"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_with_lease.contains("v055_lease_ok"),
            "Mit aktivem Live-PC-Lease + Auto-Modus muss terminal_exec auch unter strict-Profil ausführen, erhalten: {out_with_lease}"
        );

        // 3b. Mit aktivem Live-PC-Lease ist der Projektordner-Zaun für lokale Datei-Tools offen
        let (_, out_fs_with_lease) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({"path": outside_non_tmp, "content": "hi"}).to_string(),
            &allowed,
            10_000,
            "auto",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            !out_fs_with_lease.contains("außerhalb des Projektordners blockiert"),
            "Mit aktivem Live-PC-Lease darf der Projektordner-Zaun nicht mehr blockieren, erhalten: {out_fs_with_lease}"
        );

        // 4. Mit aktivem Live-PC-Lease + Manual-Modus: mutierende Befehle werden weiterhin durch Manual gegated!
        db.set_config("security.approval_mode", "manual").unwrap();
        let (_, out_lease_manual) = crate::tool_dispatch::execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"mkdir v055_should_prompt"}"#,
            &allowed,
            10_000,
            "manual",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_lease_manual.contains("Aktion blockiert"),
            "Mit aktivem Live-PC-Lease + Manual-Modus muss mutierender Befehl ohne UI-Approval blockiert bleiben, erhalten: {out_lease_manual}"
        );
        db.set_config("security.approval_mode", "auto").unwrap();

        // 5. Auch MIT aktivem Live-PC-Lease + Auto-Modus bleiben blocked_paths & Destruktiv-/Credential-Schutz hart aktiv!
        let (_, out_ssh) = crate::tool_dispatch::execute_tool_guarded(
            "fs_read",
            r#"{"path":"C:\\Users\\alice\\.ssh\\id_rsa"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_ssh.contains("permissions.blocked_paths"),
            "blocked_paths (.ssh) muss auch mit Live-PC-Lease gesperrt bleiben, erhalten: {out_ssh}"
        );

        let (_, out_cred) = crate::tool_dispatch::execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"cmdkey /list"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_cred.contains("OS-Credential-Store-Schutz") || out_cred.contains("blockiert"),
            "Credential-Store-Dump muss auch mit Live-PC-Lease blockiert bleiben, erhalten: {out_cred}"
        );

        // 6. Toolset-Gate greift auch bei aktivem Live-PC-Lease unverändert zuerst!
        let no_fs_allowed: std::collections::HashSet<String> =
            ["terminal_exec".to_string()].into_iter().collect();
        let (_, out_disabled_toolset) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({"path": proj_dir.join("x.txt").to_string_lossy(), "content": "hi"}).to_string(),
            &no_fs_allowed,
            10_000,
            "auto",
            &db,
            &sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_disabled_toolset.contains("Toolset-Toggle"),
            "Deaktiviertes Toolset muss auch bei aktivem Live-PC-Lease blockieren, erhalten: {out_disabled_toolset}"
        );

        // Aufräumen
        hermes_state::sync_scope_profile_db(Arc::clone(&db), || {
            crate::approval::revoke_live_lease(&sid)
        });
        let _ = std::fs::remove_dir_all(&base_tmp);
    }
}

