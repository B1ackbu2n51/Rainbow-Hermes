use crate::delegation::{
    DELEGATION_QUEUED, DELEGATION_RUNNING, DelegationJob, SessionSubagentPolicy,
    clear_child_session_overrides, clear_session_delegation, get_child_session_overrides,
    get_session_subagent_policy, queue_delegation_job, register_child_root,
    register_child_session_overrides, release_tree_spawn_on_error, resolve_root_session,
    set_session_subagent_policy, track_session_delegation, try_reserve_tree_spawn,
};
use crate::delegation_matrix::{
    apply_subagent_policy_overrides, effective_delegation_matrix, infer_toolset_from_role,
    load_profile_delegation_overrides, normalize_approval_policy, normalize_sandbox_policy,
    normalize_workspace_scope, resolve_delegation_matrix_rule,
};
use crate::shell_session::{
    IsolatedCommand, TerminalBackendConfig, build_isolated_terminal_command,
    persist_session_shell_updates_guarded, resolve_effective_terminal_cwd, wrap_cmd_with_session_env,
};
use crate::skills_runtime::resolve_active_skills_with_paths;
use crate::turn_runtime::{
    AGENT_EVENT_HOOK, CLARIFY_PENDING, CLARIFY_TIMEOUT_SECS, PendingClarify, call_bridged_mcp_tool,
    clarify_lock, clear_session_bg_job, emit_agent_event, emit_clarify_event,
    has_live_clarify_hook, is_turn_active, is_turn_cancelled, request_abort, request_hil_clarify,
    track_session_bg_job,
};
use crate::{AgentLoop, approval};
use hermes_providers::InferenceProvider;
use hermes_state::StateDb;
use hermes_tools::ToolExecutor;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;


mod helpers;
pub use helpers::*;

/// P0-8: Serialisiert lokale `vision_analyze`-Aufrufe gegen den lokalen KV-Cache-Server.
static LOCAL_VISION_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// P0-7: Normalisiert `file://`-URLs und optionale `?query`/`#fragment`-Suffixe vor
/// `resolve_virtual_path` und der Windows-ADS-Prüfung (`:`).
fn normalize_local_file_arg(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
        let (base, query_opt) = match without_frag.split_once('?') {
            Some((a, q)) => (
                a.trim(),
                (!q.trim().is_empty()).then(|| q.trim().to_string()),
            ),
            None => (without_frag.trim(), None),
        };
        if let Some(local_p) = hermes_tools::desktop_ui::local_fs_path(base) {
            return (local_p.to_string_lossy().into_owned(), query_opt);
        }
        return (base.to_string(), query_opt);
    }
    if let Some((before_q, after_q)) = trimmed.split_once('?') {
        let q_only = after_q.split('#').next().unwrap_or(after_q).trim();
        let before_trim = before_q.trim();
        if !before_trim.is_empty() && !std::path::Path::new(trimmed).exists() {
            return (
                before_trim.to_string(),
                (!q_only.is_empty()).then(|| q_only.to_string()),
            );
        }
    }
    (trimmed.to_string(), None)
}

fn is_config_truthy(configs: &HashMap<String, String>, key: &str) -> bool {
    configs
        .get(key)
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
}

/// RH-001: Plattform-agnostische Prüflogik, ob ein Shell-/Prozess-Aufruf unter dem Windows-`os`-Backend
/// (ohne Dateisystem-/Netzwerk-Namespace-Isolation) den nicht-herabstufbaren `"manual"`-Approval-Floor
/// erfordert. Reine Lese-Befehle (`AgentLoop::check_read_only`), isolierte Backends (`wsl_bwrap`/
/// `bwrap`/`docker`/`podman`) sowie explizites CLI-Opt-out (`security.allow_auto_windows_os_shell=true`)
/// sind ausgenommen.
pub fn requires_windows_os_shell_manual_floor(
    tool_name: &str,
    parsed_args: &Value,
    configs: &HashMap<String, String>,
) -> Option<&'static str> {
    if is_config_truthy(configs, "security.allow_auto_windows_os_shell") {
        return None;
    }
    let sandbox_backend = hermes_tools::sandbox::SandboxBackend::from_configs(configs);
    // Audit M5: `execute_code` läuft stets im lokalen Host-Python-Kernel (code_kernel.rs),
    // nicht im Docker-/wsl_bwrap-Container — daher gilt der Windows-Manual-Floor für
    // `execute_code` unabhängig von `permissions.sandbox_backend`!
    let is_code_tool = matches!(tool_name, "execute_code" | "code_exec");
    if !is_code_tool && !matches!(sandbox_backend, hermes_tools::sandbox::SandboxBackend::Os) {
        return None;
    }
    match tool_name {
        "terminal_exec" | "terminal" => {
            let cmd = parsed_args
                .get("cmd")
                .or_else(|| parsed_args.get("command"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !cmd.is_empty() && !AgentLoop::check_read_only(cmd) {
                Some("windows_os_unisolated_shell")
            } else {
                None
            }
        }
        "process_manage" => {
            let action = parsed_args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if matches!(action.as_str(), "" | "poll" | "log" | "wait" | "list") {
                None
            } else {
                Some("windows_os_unisolated_shell")
            }
        }
        "execute_code" | "code_exec" => {
            let code = parsed_args
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if code.is_empty() {
                return None;
            }
            let is_strict = hermes_tools::sandbox::is_strict_security_profile_active(configs);
            if is_strict || approval::python_code_mutating_or_exec_kind(code).is_some() {
                Some("windows_os_unisolated_code")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Pure security-boundary helper determining whether a tool call requires an elevated
/// `"manual"` approval floor (ignoring `auto`/`smart`/`yolo` unless explicitly opted out
/// via `security.allow_auto_computer_use`, `security.allow_auto_remote_exec`, or
/// `security.allow_auto_windows_os_shell`).
pub fn requires_elevated_manual_floor(
    tool_name: &str,
    parsed_args: &Value,
    configs: &HashMap<String, String>,
) -> Option<&'static str> {
    match tool_name {
        "computer_use" => {
            if is_config_truthy(configs, "security.allow_auto_computer_use") {
                return None;
            }
            let action = parsed_args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match action.as_str() {
                "click"
                | "double_click"
                | "right_click"
                | "middle_click"
                | "type"
                | "key"
                | "hotkey"
                | "scroll"
                | "drag"
                | "launch"
                | "mouse_move"
                | "move"
                | "set_value" => Some("computer_use_mutating"),
                _ => None,
            }
        }
        "terminal_exec" | "terminal" | "process_manage" => {
            if !is_config_truthy(configs, "security.allow_auto_remote_exec") {
                let remote_cfg =
                    hermes_tools::remote_env::RemoteExecConfig::from_configs(configs, None, 120);
                let backend = remote_cfg.backend.trim().to_ascii_lowercase();
                if matches!(backend.as_str(), "ssh" | "modal" | "daytona" | "vercel") {
                    return Some("remote_execution_backend");
                }
            }
            if cfg!(windows) {
                return requires_windows_os_shell_manual_floor(tool_name, parsed_args, configs);
            }
            None
        }
        "execute_code" | "code_exec" => {
            if cfg!(windows) {
                return requires_windows_os_shell_manual_floor(tool_name, parsed_args, configs);
            }
            None
        }
        "browser_exec" => {
            if is_config_truthy(configs, "security.allow_auto_remote_exec") {
                return None;
            }
            let provider = configs
                .get("browser.cloud_provider")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !provider.is_empty() && !matches!(provider.as_str(), "none" | "local" | "disabled") {
                Some("cloud_browser_remote")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Defense-in-depth path validator rejecting Windows NTFS Alternate Data Streams (`::$DATA` / `:stream`)
/// and reserved Windows device namespaces/names (`\\.\PhysicalDrive0`, `CON`, `NUL`, `AUX`, `PRN`, `COM1`..`COM9`, `LPT1`..`LPT9`).
pub fn validate_windows_unsafe_path(raw_path: &str) -> Result<(), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    // Audit NEW-3: Gemischte/Forward-Slash-Präfixe (`//?/GLOBALROOT/...`, `\/?\UNC\...`,
    // `\/.\Pipe\...`, `\??\...`) vor Win32-`GetFullPathNameW`-Normalisierung blockieren.
    let bs = trimmed.replace('/', "\\");
    let lower = bs.to_ascii_lowercase();
    if lower.starts_with(r"\\.\")
        || lower.starts_with(r"\??\")
        || lower.contains("physicaldrive")
    {
        return Err(format!(
            "Pfad ist gesperrt (Windows Device-Namespace blockiert): {trimmed}"
        ));
    }
    // Check for Alternate Data Streams (`:` after optional drive letter like `C:`)
    let after_drive = if bs.starts_with(r"\\?\") {
        // Nur exakt literales `\\?\C:\...` ohne gemischte Slashes im Präfix zulassen.
        if let Some(rest) = trimmed.strip_prefix(r"\\?\")
            && rest.len() >= 3
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':'
            && rest.as_bytes()[2] == b'\\'
        {
            &rest[2..]
        } else {
            return Err(format!(
                "Pfad ist gesperrt (Windows Device-Namespace blockiert): {trimmed}"
            ));
        }
    } else if bs.starts_with(r"\\") && cfg!(windows) {
        return Err(format!(
            "Pfad ist gesperrt (Windows UNC-Pfad blockiert): {trimmed}"
        ));
    } else if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        &trimmed[2..]
    } else {
        trimmed
    };
    if after_drive.contains(':') {
        return Err(format!(
            "Pfad ist gesperrt (Windows NTFS Alternate Data Stream blockiert): {trimmed}"
        ));
    }
    // Check each path component for reserved DOS device names (e.g. CON, NUL, AUX, PRN, COM1..9, LPT1..9)
    for seg in after_drive.split(['/', '\\']) {
        let s = seg.trim().trim_end_matches('.');
        if s.is_empty() {
            continue;
        }
        let stem = s.split('.').next().unwrap_or(s).trim().to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            return Err(format!(
                "Pfad ist gesperrt (Reservierter Windows-Gerätename '{stem}' blockiert): {trimmed}"
            ));
        }
    }
    Ok(())
}

fn resolve_relative_host_against_project(
    raw_path: &str,
    guardrails: &hermes_tools::GuardrailConfig,
) -> String {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let is_rel = !std::path::Path::new(trimmed).is_absolute()
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('\\')
        && !(trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':');
    if is_rel
        && let Some(ref base) = guardrails.project_dir
        && !base.trim().is_empty()
    {
        return std::path::Path::new(base.trim())
            .join(trimmed)
            .to_string_lossy()
            .into_owned();
    }
    trimmed.to_string()
}

/// v0.6.0 (Paket B): Dekodiert Rohbytes für `fs_read` (UTF-8 → UTF-16LE/BE BOM → Binärprüfung →
/// Windows-1252-Fallback), damit Legacy-Code-Dateien (z. B. CP1252 `.cs`/`.sql`/`.ini`/`.xml`)
/// sauber lesbar bleiben statt mit einem rohen UTF-8-Fehler abzubrechen.
pub(crate) fn decode_text_bytes_with_fallback(raw: &[u8]) -> Result<(String, Option<&'static str>), String> {
    // Audit M-4: UTF-32LE BOM (`FF FE 00 00`) vor UTF-16LE (`FF FE`) abfangen.
    if raw.len() >= 4 && raw[0] == 0xFF && raw[1] == 0xFE && raw[2] == 0x00 && raw[3] == 0x00 {
        return Err(format!(
            "UTF-32LE- oder Binärdatei erkannt ({} Bytes) — nicht als UTF-8/UTF-16-Klartext lesbar.",
            raw.len()
        ));
    }
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        return Ok((
            String::from_utf16_lossy(&units),
            Some("UTF-16LE-Datei automatisch nach UTF-8 dekodiert"),
        ));
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return Ok((
            String::from_utf16_lossy(&units),
            Some("UTF-16BE-Datei automatisch nach UTF-8 dekodiert"),
        ));
    }
    let sample_len = raw.len().min(8192);
    if raw[..sample_len].contains(&0) {
        return Err(format!(
            "Binärdatei erkannt ({} Bytes) — nicht als Klartext lesbar.",
            raw.len()
        ));
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        if let Ok(s) = std::str::from_utf8(&raw[3..]) {
            return Ok((s.to_string(), None));
        }
    } else if let Ok(s) = std::str::from_utf8(raw) {
        return Ok((s.to_string(), None));
    }
    const CP1252_80_9F: [char; 32] = [
        '€', '\u{FFFD}', '‚', 'ƒ', '„', '…', '†', '‡',
        'ˆ', '‰', 'Š', '‹', 'Œ', '\u{FFFD}', 'Ž', '\u{FFFD}',
        '\u{FFFD}', '‘', '’', '“', '”', '•', '–', '—',
        '˜', '™', 'š', '›', 'œ', '\u{FFFD}', 'ž', 'Ÿ',
    ];
    let mut out = String::with_capacity(raw.len() + raw.len() / 8);
    for &b in raw {
        if (0x80..=0x9F).contains(&b) {
            out.push(CP1252_80_9F[(b - 0x80) as usize]);
        } else {
            out.push(b as char);
        }
    }
    Ok((
        out,
        Some("Datei war kein gültiges UTF-8 — automatisch als Windows-1252 dekodiert"),
    ))
}

fn resolve_relative_against_project(
    raw_path: &str,
    guardrails: &hermes_tools::GuardrailConfig,
) -> String {
    resolve_relative_against_project_mode(raw_path, guardrails, false)
}

fn resolve_relative_against_project_mode(
    raw_path: &str,
    guardrails: &hermes_tools::GuardrailConfig,
    is_write: bool,
) -> String {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(Some(virt_path)) = guardrails.resolve_virtual_path(trimmed, is_write) {
        return virt_path.to_string_lossy().into_owned();
    }
    let normalized = hermes_tools::GuardrailConfig::normalize_host_path_input(trimmed);
    let trimmed = normalized.as_str();
    let is_rel = !std::path::Path::new(trimmed).is_absolute()
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('\\')
        && !(trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':');
    if is_rel
        && let Some(ref base) = guardrails.project_dir
        && !base.trim().is_empty()
    {
        return std::path::Path::new(base.trim())
            .join(trimmed)
            .to_string_lossy()
            .into_owned();
    }
    normalized
}

/// Prüft, ob `candidate_ancestor_sid` ein authentischer Eltern-/Root-Vorläufer von `child_sid` ist
/// (entweder über den In-Memory-Delegationsbaum oder die persistierte `sessions.parent_session_id`-Kette).
/// Verhindert jedes Spoofing eines fremden Session-Live-PC-Leases über beliebige Config-Keys.
pub(crate) fn is_authentic_ancestor_session(
    db: &StateDb,
    child_sid: &str,
    candidate_ancestor_sid: &str,
) -> bool {
    let child = child_sid.trim();
    let ancestor = candidate_ancestor_sid.trim();
    if child.is_empty() || ancestor.is_empty() || child == ancestor {
        return false;
    }
    if resolve_root_session(child) == ancestor {
        return true;
    }
    let mut cur = child.to_string();
    for _ in 0..4 {
        match db
            .get_session_summary(&cur)
            .ok()
            .flatten()
            .and_then(|s| s.parent_session_id)
        {
            Some(parent) if parent == ancestor => return true,
            Some(parent) if !parent.is_empty() && parent != cur => cur = parent,
            _ => break,
        }
    }
    false
}

/// Erzeugt einen sauberen, kompakten Subagent-Session-Titel aus optionaler Rolle und Zieltext
/// (entfernt ein führendes `[Aufgaben-Rolle: ...]`, kollabiert Whitespace und kürzt auf max. 72 Zeichen).
pub(crate) fn build_subagent_session_title(role: Option<&str>, goal: &str) -> String {
    let mut rest = goal.trim();
    while let Some(after_open) = rest.strip_prefix("[Aufgaben-Rolle:") {
        if let Some(close_idx) = after_open.find(']') {
            rest = after_open[close_idx + 1..].trim_start();
        } else {
            break;
        }
    }
    let clean_goal: String = rest.split_whitespace().collect::<Vec<_>>().join(" ");
    let clean_role = role
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "));
    let raw = match (clean_role, clean_goal.is_empty()) {
        (Some(r), false) => format!("🤖 {r}: {clean_goal}"),
        (Some(r), true) => format!("🤖 {r}"),
        (None, false) => format!("🤖 {clean_goal}"),
        (None, true) => "🤖 Subagent".to_string(),
    };
    const MAX_TITLE_CHARS: usize = 72;
    if raw.chars().count() <= MAX_TITLE_CHARS {
        raw
    } else {
        let head: String = raw.chars().take(MAX_TITLE_CHARS - 1).collect();
        format!("{}…", head.trim_end())
    }
}

fn parse_subagent_policy_prompt_choice(
    picked: &str,
    opt_inherit: &str,
    opt_strict: &str,
    opt_live_lease: &str,
    opt_ask_always: &str,
) -> SessionSubagentPolicy {
    let stripped = hermes_tools::clarify::strip_recommended(picked);
    let clean = stripped
        .split_once(" — ")
        .map(|(l, _)| l.trim())
        .unwrap_or(stripped.trim());
    if clean == opt_inherit {
        SessionSubagentPolicy {
            workspace_scope: "inherit".to_string(),
            sandbox_policy: "inherit".to_string(),
            approval_policy: "inherit".to_string(),
        }
    } else if clean == opt_strict {
        SessionSubagentPolicy {
            workspace_scope: "parent_cwd_only".to_string(),
            sandbox_policy: "strict_sandbox".to_string(),
            approval_policy: "inherit".to_string(),
        }
    } else if clean == opt_live_lease {
        SessionSubagentPolicy {
            workspace_scope: "inherit".to_string(),
            sandbox_policy: "inherit_live_lease".to_string(),
            approval_policy: "inherit".to_string(),
        }
    } else if clean == opt_ask_always {
        SessionSubagentPolicy {
            workspace_scope: "parent_cwd_only".to_string(),
            sandbox_policy: "inherit".to_string(),
            approval_policy: "ask_always".to_string(),
        }
    } else {
        // Fail-Closed bei unbekannter / leerer / abgelehnter Antwort: niemals eskalieren.
        SessionSubagentPolicy::strict_fail_closed()
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_tool_guarded_inner(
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
    // M-07 + A-08: Unbekannte (halluzinierte) Tool-Namen sofort mit strukturierter Selbstkorrektur ablehnen.
    // Bekannte, aber im Toolset deaktivierte Tools können bei aktiver Desktop-UI per roter 1-Shot-Ausnahmefreigabe
    // angefragt werden (streng erst NACH allen harten Zero-Trust-Prüfungen!).
    if !allowed_tools.contains(name) && !is_known_tool_name(name) {
        let msg = json!({
            "ok": false,
            "error": format!("Unbekanntes Tool '{}'", name),
            "hint": "Verwende nur verfügbare Tool-Namen aus den Tool-Definitionen.",
            "suggestions": closest_tool_names(name, allowed_tools, 5),
        })
        .to_string();
        audit_guardrail_block(db, session_id, name, "unknown_tool", &msg);
        return (name.to_string(), msg);
    }

    // Live-Sync: Configs & Session-Grenzen früh auflösen, damit sowohl deaktivierte Toolsets als auch
    // Guardrail-Ausnahmefreigaben exakt denselben Zero-Trust-Kontext verwenden.
    let mut all_configs = db.get_all_configs().unwrap_or_default();
    if let Some(child_ov) = get_child_session_overrides(session_id) {
        for (k, v) in child_ov {
            all_configs.insert(k, v);
        }
    }
    let live_db_mode = all_configs
        .get("security.approval_mode")
        .or_else(|| all_configs.get("permissions.approval_mode"))
        .or_else(|| all_configs.get("approvals.mode"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let root_sid = resolve_root_session(session_id);
    let is_external_protocol_only = session_id == "mcp-server"
        || session_id.starts_with("acp")
        || root_sid == "mcp-server"
        || root_sid.starts_with("acp");
    let is_external_boundary =
        crate::turn_loop::is_external_protocol_or_platform_session(session_id)
            || crate::turn_loop::is_external_protocol_or_platform_session(&root_sid)
            || is_config_truthy(&all_configs, "security.parent_external_protocol");
    let has_live_ui_hook = !is_external_protocol_only
        && (!cfg!(test) || live_db_mode.is_some())
        && clarify_lock(&AGENT_EVENT_HOOK).is_some();
    let is_subagent_dispatch = session_id.starts_with("subagent_")
        || root_sid != session_id
        || crate::delegation::get_child_session_overrides(session_id).is_some()
        || is_config_truthy(&all_configs, "security.subagent_deny_mutating")
        || is_config_truthy(&all_configs, "_subagent.readonly")
        || db
            .get_session_meta(session_id)
            .is_some_and(|m| m.source.eq_ignore_ascii_case("delegation"));
    let allow_manual_override_cfg = is_manual_override_enabled(&all_configs);
    let can_prompt_manual_override =
        has_live_ui_hook && !is_external_boundary && !is_subagent_dispatch && allow_manual_override_cfg;
    let mut manual_override_approved = false;

    let pending_toolset_disabled_reason: Option<String> = if !allowed_tools.contains(name) {
        let msg = format!(
            "Tool '{}' ist in den Einstellungen deaktiviert (Toolset-Toggle).",
            name
        );
        if !can_prompt_manual_override {
            audit_guardrail_block(db, session_id, name, "gate", &msg);
            return (name.to_string(), msg);
        }
        Some(msg)
    } else {
        None
    };

    // M-03: Ungültige Tool-Argumente (kein gültiges JSON) werden abgelehnt statt rohen
    // Modell-Texts als Shell-Befehl auszuführen. terminal_exec behält die bequeme
    // Plain-Command-Variante (bewusst dokumentiertes Verhalten).
    // WP-K1: Vor der Ablehnung wird noch ein gehärteter Repair-Versuch unternommen
    // (hermes_tools::tool_call_parser::repair_json_args) — erst wenn auch dieser
    // scheitert, gilt die Eingabe als ungültig.
    let args: Value = match serde_json::from_str(args_str) {
        Ok(v) => v,
        Err(_) if name == "terminal_exec" => json!({ "cmd": args_str.trim() }),
        Err(e) => match hermes_tools::tool_call_parser::repair_json_args(args_str) {
            Some(repaired) => repaired,
            None => {
                let msg = if e.is_eof() {
                    format!(
                        "Ungültige Tool-Argumente (JSON-Fehler: {} — Tool-Aufruf wurde vorzeitig abgeschnitten). Bitte schreibe großen Datei-Inhalt kompakter oder erzeuge die Datei über execute_code.",
                        e
                    )
                } else {
                    format!("Ungültige Tool-Argumente (JSON-Fehler: {})", e)
                };
                return (name.to_string(), msg);
            }
        },
    };

    // WP-0.1: Input-Zusammenfassung einmalig berechnen (Guardrails + Approval brauchen sie beide)
    let input_summary: String = match name {
        "terminal_exec" => args["cmd"]
            .as_str()
            .or_else(|| args["command"].as_str())
            .unwrap_or("")
            .to_string(),
        _ => serde_json::to_string(&args)
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect(),
    };

    let caller_mode = approval::ApprovalMode::parse(approval_mode);
    let mode_strictness = |m: approval::ApprovalMode| -> u8 {
        match m {
            approval::ApprovalMode::Auto => 0,
            approval::ApprovalMode::Smart => 1,
            approval::ApprovalMode::Manual => 2,
        }
    };
    let parsed_mode = match live_db_mode.as_deref() {
        Some(db_m) => {
            let db_parsed = approval::ApprovalMode::parse(db_m);
            if is_external_boundary
                && mode_strictness(db_parsed) < mode_strictness(caller_mode)
            {
                caller_mode
            } else {
                db_parsed
            }
        }
        None => caller_mode,
    };
    let raw_effective_yolo = all_configs
        .get("security.yolo_mode")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(yolo);
    let effective_yolo_base = if is_external_boundary {
        // Audit R3-LOW-01: Explizites `yolo = false` vom Caller (z. B. Langflow-Inbound-Trigger)
        // darf auf externen Protokoll-Grenzen niemals durch DB `security.yolo_mode=true` übersteuert werden.
        caller_mode == approval::ApprovalMode::Auto && yolo && raw_effective_yolo
    } else {
        raw_effective_yolo
    };

    // Phase 4 + v0.5.5 (Zero-Trust Sandbox → Live-PC): Session-In-Memory-Status prüfen.
    // Toolset-Rechte (oben geprüft) greifen immer zuerst. Ohne aktiven Lease laufen alle Befehle
    // & Dateizugriffe strikt in der Sandbox (mit optionaler roter 1-Shot-Anfrage für einzelne
    // Befehle via `execution_target: "live_host"`). Bei manuell vom Menschen aktiviertem
    // zeitlich begrenztem Live-PC-Lease dürfen lokale Shell- & Dateisystem-Tools (nur lokale
    // Session, niemals externe Protokoll-Grenzen) direkt auf dem Host-Dateisystem nach dem
    // eingestellten Freigabemodus (`Auto` / `Smart` / `Manual`) laufen — `blocked_paths`,
    // `validate_windows_unsafe_path`, Destruktiv-/Credential-Schutz und Audit-Log bleiben aktiv.
    let is_live_host_request = name == "terminal_exec"
        && args["execution_target"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case("live_host"));
    let is_local_host_tool = matches!(
        name,
        "terminal_exec"
            | "execute_code"
            | "fs_read"
            | "fs_write"
            | "patch"
            | "fs_list"
            | "search_files"
            | "git_status"
            | "process_manage"
            | "folder_memory"
            | "markdown_doc_write"
    );
    let live_host_state = if is_local_host_tool && !is_external_boundary {
        hermes_state::sync_scope_profile_db(Arc::clone(db), || {
            let own = approval::live_lease_status(session_id);
            if own.lease_active {
                own
            } else if let Some(parent_sid) = all_configs
                .get("security.inherit_parent_live_lease_session")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !crate::turn_loop::is_external_protocol_or_platform_session(parent_sid)
                && is_authentic_ancestor_session(db, session_id, parent_sid)
            {
                let parent_st = approval::live_lease_status(parent_sid);
                if parent_st.lease_active {
                    approval::LiveLeaseStatus {
                        session_id: session_id.to_string(),
                        lease_active: true,
                        remaining_secs: parent_st.remaining_secs,
                        allow_live_requests: false,
                        lease_cwd: parent_st.lease_cwd,
                        lease_scope: parent_st.lease_scope,
                    }
                } else {
                    own
                }
            } else {
                own
            }
        })
    } else {
        approval::LiveLeaseStatus {
            session_id: session_id.to_string(),
            lease_active: false,
            remaining_secs: 0,
            allow_live_requests: false,
            lease_cwd: None,
            lease_scope: "none".to_string(),
        }
    };
    // v0.5.13 (2-Stufen-Lease):
    // - Stufe 1 (`workspace`): Öffnet NUR die konfigurierten Projekt-/Arbeitsverzeichnisse RW,
    //   behält aber Container-/Namespace-/Pfad-Isolation für den Rest des PCs bei!
    // - Stufe 2 (`full_host`): Voller Live-PC-Lease (Host-Backend + `sandbox_mode=unrestricted`,
    //   abzgl. `blocked_paths`, `/attachments:ro`, fremde `/sandboxes`, Destruktiv-/Credential-Schutz).
    let live_lease_host_open = live_host_state.lease_active
        && live_host_state.lease_scope == "full_host"
        && is_local_host_tool
        && !is_external_boundary;
    let live_lease_workspace_open = live_host_state.lease_active
        && live_host_state.lease_scope == "workspace"
        && is_local_host_tool
        && !is_external_boundary;
    let live_lease_any_open = live_lease_host_open || live_lease_workspace_open;
    let mut requires_one_shot_modal = is_live_host_request && !live_lease_host_open;
    let mut use_live_host_backend = is_live_host_request || live_lease_host_open;
    // Audit #6: P4.3-D nur bei lokalem Terminal-Backend (nie SSH/Modal/Daytona/Vercel) und
    // nicht für Subagenten (schützt `sandbox_only` & `subagent_deny_mutating`).
    let term_backend_is_local = {
        let cfg_b = all_configs
            .get("terminal.backend")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let env_b = std::env::var("TERMINAL_ENV")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let eff = cfg_b.or(env_b).unwrap_or_default();
        eff.is_empty() || eff == "local"
    };
    let auto_host_tool_match = if name == "terminal_exec"
        && !use_live_host_backend
        && !is_external_boundary
        && term_backend_is_local
        && !is_subagent_dispatch
    {
        let raw_sb = all_configs
            .get("permissions.sandbox_backend")
            .map(String::as_str)
            .unwrap_or("os");
        detect_windows_host_only_command(&input_summary, raw_sb, std::env::consts::OS)
    } else {
        None
    };

    // v0.5.11: Profil- & Session-isoliertes Read-Only-Anhangsverzeichnis auflösen (für Subagenten
    // optional auch authentisches Eltern-Anhangsverzeichnis innerhalb desselben Profils, niemals
    // über externe Protokollgrenzen).
    let active_profile_name = db.profile_name();
    let own_att_dir =
        hermes_tools::GuardrailConfig::session_attachment_dir(&active_profile_name, session_id);
    let own_att_str = own_att_dir.to_string_lossy().into_owned();
    let parent_att_dir: Option<std::path::PathBuf> = if !is_external_boundary {
        // Audit Minor #1: Bis zu 4 Hops entlang `sessions.parent_session_id` (plus Root-Session)
        // prüfen, dabei externe Protokoll-/Plattform-Sessions strikt überspringen.
        let mut found: Option<std::path::PathBuf> = None;
        let mut cur = session_id.to_string();
        for _ in 0..4 {
            let Some(psid) = db
                .get_session_summary(&cur)
                .ok()
                .flatten()
                .and_then(|s| s.parent_session_id)
                .filter(|p| !p.trim().is_empty() && p != &cur)
            else {
                break;
            };
            if crate::turn_loop::is_external_protocol_or_platform_session(&psid) {
                break;
            }
            let pdir =
                hermes_tools::GuardrailConfig::session_attachment_dir(&active_profile_name, &psid);
            if std::fs::symlink_metadata(&pdir)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                found = Some(pdir);
                break;
            }
            cur = psid;
        }
        if found.is_none() {
            let root = resolve_root_session(session_id);
            if root != session_id
                && !crate::turn_loop::is_external_protocol_or_platform_session(&root)
            {
                let pdir = hermes_tools::GuardrailConfig::session_attachment_dir(
                    &active_profile_name,
                    &root,
                );
                if std::fs::symlink_metadata(&pdir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    found = Some(pdir);
                }
            }
        }
        found
    } else {
        None
    };
    let active_sandbox_att_dir: Option<std::path::PathBuf> =
        if std::fs::symlink_metadata(&own_att_dir)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            Some(own_att_dir.clone())
        } else {
            parent_att_dir.clone()
        };

    // v0.5.13: Isoliertes persistentes RW-Sandbox-Arbeitsverzeichnis (`/sandbox:rw`, `$HERMES_SANDBOX_DIR`)
    // für lokale Sessions vorbereiten; Subagenten erhalten optional lesenden Zugriff auf das
    // authentische Eltern-Sandbox-Verzeichnis (`/parent-sandbox:ro`).
    let own_sandbox_dir: Option<std::path::PathBuf> = if !is_external_boundary {
        hermes_tools::GuardrailConfig::ensure_session_sandbox_dir(&active_profile_name, session_id).ok()
    } else {
        None
    };
    let own_sandbox_str = own_sandbox_dir
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let parent_sandbox_dir: Option<std::path::PathBuf> = if !is_external_boundary {
        let mut found: Option<std::path::PathBuf> = None;
        let mut cur = session_id.to_string();
        for _ in 0..4 {
            let Some(psid) = db
                .get_session_summary(&cur)
                .ok()
                .flatten()
                .and_then(|s| s.parent_session_id)
                .filter(|p| !p.trim().is_empty() && p != &cur)
            else {
                break;
            };
            if crate::turn_loop::is_external_protocol_or_platform_session(&psid) {
                break;
            }
            let pdir = hermes_tools::GuardrailConfig::session_sandbox_dir(&active_profile_name, &psid);
            if std::fs::symlink_metadata(&pdir)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                found = Some(pdir);
                break;
            }
            cur = psid;
        }
        if found.is_none() {
            let root = resolve_root_session(session_id);
            if root != session_id
                && !crate::turn_loop::is_external_protocol_or_platform_session(&root)
            {
                let pdir =
                    hermes_tools::GuardrailConfig::session_sandbox_dir(&active_profile_name, &root);
                if std::fs::symlink_metadata(&pdir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    found = Some(pdir);
                }
            }
        }
        found
    } else {
        None
    };

    // Effektive Guardrails: Immer mit isoliertem `/attachments:ro` + `/sandbox:rw` (und optional
    // authentischer Eltern-Session) verknüpft.
    // - Stufe 1 (`workspace`): `sandbox_workspace_readonly = false` (alle konfigurierten Projekt-/
    //   Arbeitsverzeichnisse werden RW), `sandbox_mode` bleibt unangetastet (`project`/`home`)!
    // - Stufe 2 (`full_host` oder erlaubter 1-Shot): zusätzlich `sandbox_mode = "unrestricted"`.
    // `blocked_paths`, `/attachments:ro`, fremde `/sandboxes`, `prevent_destructive`, `redact_secrets`
    // und `validate_windows_unsafe_path` bleiben immer aktiv!
    // Audit M5 + F2 + F6: Externe Protokoll-/Plattform-Sessions erhalten keinen automatischen
    // `/skills`-Dateisystemzugriff; lokale Sessions nutzen den gehärteten Resolver (UNC-/Symlink-/State-Filter).
    let active_skills_dir: Option<std::path::PathBuf> = if is_external_boundary {
        None
    } else {
        hermes_tools::GuardrailConfig::primary_skills_dir()
    };
    let mut eff_guardrails_owned = {
        let mut g = guardrails
            .clone()
            .with_session_attachments_dir(Some(&own_att_str))
            .with_parent_attachments_dir(parent_att_dir.as_deref().and_then(|p| p.to_str()))
            .with_session_sandbox_dir(own_sandbox_str.as_deref())
            .with_parent_sandbox_dir(parent_sandbox_dir.as_deref().and_then(|p| p.to_str()))
            .with_skills_dir(active_skills_dir.as_deref().and_then(|p| p.to_str()));
        if live_lease_host_open
            || (is_live_host_request && live_host_state.allow_live_requests && !is_external_boundary)
        {
            g.sandbox_mode = "unrestricted".to_string();
            g.sandbox_workspace_readonly = false;
            g.workspace_lease_only = false;
        } else if live_lease_workspace_open {
            g.sandbox_workspace_readonly = false;
            g.workspace_lease_only = true;
        }
        g
    };

    // Wave 2A + Phase 4 + v0.5.5: Elevated Manual Approval Floor für mutierendes computer_use,
    // Remote-Backends (ssh/modal/daytona/vercel), Cloud-Browser und Windows-OS-Shell im Sandbox-Modus.
    // Bei einem manuell vom Menschen aktivierten Live-PC-Lease (`live_lease_host_open`) entfällt
    // der pauschale Windows-OS-Sandbox-Manual-Floor, sodass der eingestellte Freigabemodus
    // (`Auto` / `Smart` / `Manual`) direkt greift (ohne Lease bleibt sec_703 100% unverändert!).
    let lease_require_shell_approval = all_configs
        .get("security.live_lease_require_shell_approval")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
    let elevated_floor_reason = {
        let raw_floor = requires_elevated_manual_floor(name, &args, &all_configs);
        if live_lease_host_open
            && lease_require_shell_approval
            && matches!(name, "terminal_exec" | "execute_code")
        {
            Some("live_lease_shell_approval_opt_in")
        } else if live_lease_host_open
            && matches!(
                raw_floor,
                Some("windows_os_unisolated_shell" | "windows_os_unisolated_code")
            )
        {
            None
        } else {
            raw_floor
        }
    };
    let is_strict_profile = hermes_tools::sandbox::is_strict_security_profile_active(&all_configs);
    let (parsed_mode, effective_yolo) = if let Some(reason) = elevated_floor_reason {
        hermes_state::runtime_log::append_log(
            "WARN",
            "security.boundary",
            &format!(
                "Elevated manual approval floor enforced for tool '{}' (session='{}', reason='{}')",
                name, session_id, reason
            ),
        );
        (approval::ApprovalMode::Manual, false)
    } else {
        // v0.5.13 (Baustein D — 2-Zonen-Freigabemodus, gehärtet nach Audit C2/H9):
        // Wenn `security.sandbox_approval_mode` gesetzt ist (z. B. `"auto"`), gilt dieser Modus
        // AUSSCHLIESSLICH im Standard-Profil (`!is_strict_profile`) für echt isolierte Sandbox-Operationen
        // ohne aktiven Workspace-/Live-Lease:
        //  (1) `fs_write`/`patch` direkt in den isolierten Session-Sandbox-Ordner (`/sandbox/...`,
        //      strikt symlink-geprüft gegen dangling Symlinks), ODER
        //  (2) lokale (`term_backend_is_local`), nicht-gefährliche `terminal_exec`-Befehle innerhalb
        //      echter Container-/Namespace-Isolation (`docker`/`podman`/`bwrap`/`wsl_bwrap`), solange
        //      ALLE Host-Mounts auf RO stehen und weder 1-Shot noch Host-Tool noch externe Grenzen vorliegen.
        let sandbox_zone_mode = if is_strict_profile {
            None
        } else {
            all_configs
                .get("security.sandbox_approval_mode")
                .and_then(|v| approval::parse_sandbox_approval_mode(v))
        };
        let in_isolated_sandbox_zone = if sandbox_zone_mode.is_some()
            && !is_external_boundary
            && !live_lease_any_open
            && !is_live_host_request
            && auto_host_tool_match.is_none()
        {
            if matches!(name, "fs_write" | "patch") {
                let raw_p = args["path"].as_str().map(str::trim).unwrap_or("");
                if !raw_p.is_empty() {
                    if hermes_tools::GuardrailConfig::is_virtual_sandbox_path(raw_p) {
                        eff_guardrails_owned
                            .resolve_virtual_sandbox_path(raw_p, true)
                            .ok()
                            .flatten()
                            .is_some_and(|p| {
                                let ps = p.to_string_lossy();
                                !eff_guardrails_owned.path_blocked(&ps)
                                    && own_sandbox_str.as_deref().is_some_and(|own_sb| {
                                        !hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
                                            &ps,
                                            own_sb,
                                        )
                                    })
                            })
                    } else if let Some(ref own_sb) = own_sandbox_str {
                        // Audit NEW-8: Zuerst lexikalisch `validate_windows_unsafe_path` und
                        // `path_within_root` prüfen, BEVOR `symlink_metadata`/`has_symlink_component`
                        // das Dateisystem berührt (verhindert UNC-/Device-Outbound-Leaks auf Windows).
                        if validate_windows_unsafe_path(raw_p).is_ok() {
                            let own_real =
                                hermes_tools::GuardrailConfig::canonical_or_normalized(own_sb);
                            let cand_real =
                                hermes_tools::GuardrailConfig::canonical_or_normalized(raw_p);
                            hermes_tools::GuardrailConfig::path_within_root(&cand_real, &own_real)
                                && !eff_guardrails_owned.path_blocked(raw_p)
                                && !eff_guardrails_owned.path_blocked(&cand_real)
                                && !std::fs::symlink_metadata(raw_p)
                                    .is_ok_and(|m| m.file_type().is_symlink())
                                && !hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
                                    raw_p,
                                    own_sb,
                                )
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else if matches!(name, "markdown_doc_write" | "folder_memory") {
                let is_mutating_fm = if name == "markdown_doc_write" {
                    !matches!(
                        args["mode"]
                            .as_str()
                            .unwrap_or("write")
                            .trim()
                            .to_ascii_lowercase()
                            .as_str(),
                        "read" | "list"
                    )
                } else {
                    !matches!(
                        args["action"]
                            .as_str()
                            .unwrap_or("read")
                            .trim()
                            .to_ascii_lowercase()
                            .as_str(),
                        "read" | "list" | "get"
                    )
                };
                // Audit H-3: Explizites `target_dir` überschreibt `scope` und zielt auf einen
                // Host-Ordner — darf daher NIEMALS über die isolierte Sandbox-Zone auto-freigegeben werden.
                let has_explicit_target_dir = args["target_dir"]
                    .as_str()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                if is_mutating_fm && !has_explicit_target_dir {
                    let req_scope = args["scope"].as_str().unwrap_or("auto");
                    matches!(
                        resolve_markdown_doc_write_root(&eff_guardrails_owned, req_scope),
                        Ok(("sandbox", _))
                    )
                } else {
                    false
                }
            } else if name == "terminal_exec" && term_backend_is_local {
                let sb_b = hermes_tools::sandbox::SandboxBackend::from_configs(&all_configs);
                let is_container_ns = matches!(
                    sb_b,
                    hermes_tools::sandbox::SandboxBackend::Docker(_)
                        | hermes_tools::sandbox::SandboxBackend::Podman(_)
                        | hermes_tools::sandbox::SandboxBackend::Bwrap
                        | hermes_tools::sandbox::SandboxBackend::WslBwrap
                );
                let risk_now = approval::classify_risk(name, &args, AgentLoop::check_read_only);
                let any_host_mount_rw = !eff_guardrails_owned.sandbox_workspace_readonly
                    || !eff_guardrails_owned.sandbox_writable_dirs.is_empty()
                    || hermes_tools::guardrails::parse_always_mount_mode(
                        &eff_guardrails_owned.always_mount_mode,
                    ) == "rw";
                is_container_ns
                    && !any_host_mount_rw
                    && risk_now != approval::RiskLevel::Dangerous
            } else {
                false
            }
        } else {
            false
        };
        if in_isolated_sandbox_zone
            && let Some(sb_mode) = sandbox_zone_mode
        {
            (sb_mode, effective_yolo_base)
        } else {
            (parsed_mode, effective_yolo_base)
        }
    };

    let is_always_mode = parsed_mode == approval::ApprovalMode::Manual;
    let is_trust_mode = parsed_mode == approval::ApprovalMode::Auto;
    let approval_trigger_ctx = ApprovalTriggerContext {
        elevated_floor_reason,
        live_lease_active: live_host_state.lease_active,
        live_lease_remaining_secs: live_host_state.remaining_secs,
        approval_mode: match parsed_mode {
            approval::ApprovalMode::Manual => "manual",
            approval::ApprovalMode::Smart => "smart",
            approval::ApprovalMode::Auto => "auto",
        },
        security_profile: if is_strict_profile {
            "strict"
        } else {
            "standard"
        },
        auto_approve_readonly: guardrails.auto_approve_readonly,
    };

    // WP-0.1 Guardrails + Vereinheitlichte Manuelle 1-Shot-Ausnahmefreigabe (Audit C-1/C-2/C-3/H-1/M-2):
    // - Zero-Trust Hard-Deny (niemals per manueller Freigabe umgehbar): OS-Credential-Store-Dumps
    //   (SAM/LSASS/DPAPI/cmdkey/Shadow), alle kritischen DEFAULT_BLOCKED_PATHS (abzgl. `.env*`),
    //   geschützter Hermes-State-Root, UNC-/Device-/ADS-/Drive-Relative-Pfade, Symlinks/Junctions,
    //   `/attachments`/`/skills` Schreibzugriffe, fremde `/sandboxes`, externe Kanalgrenzen, Headless-
    //   Sessions und ALLE Subagenten (`is_subagent_dispatch`).
    // - Alle überschreibbaren Verstöße (inkl. deaktiviertem Toolset, `prevent_destructive`,
    //   nicht-kritischen Pfad-/Workspace-Grenzen, `fs_write` Ziel + `source_path`, `execute_code`
    //   `strict_subprocess`, Host-Tool-Auto-Match, Live-Host 1-Shot, Windows-Strict-OS RH-001) werden
    //   strikt gegen das UNVERÄNDERTE `eff_guardrails_owned` gesammelt und erst NACH Bestehen aller
    //   Hard-Deny-Prüfungen über EINEN kombinierten roten 1-Shot-Dialog angefragt.
    #[derive(Default)]
    struct PendingOverridePlan {
        violations: Vec<(&'static str, &'static str, String)>,
        needs_critical_blocked_paths_only: bool,
        needs_unrestricted_fs: bool,
        needs_live_host_backend: bool,
        prompt_summary_override: Option<String>,
        cwd_hint: Option<String>,
    }
    let mut override_plan = PendingOverridePlan::default();
    if let Some(ref ts_r) = pending_toolset_disabled_reason {
        override_plan.violations.push((
            "toolset_disabled",
            "Deaktiviertes Tool (Toolset-Toggle)",
            ts_r.clone(),
        ));
    }

    {
    if name == "terminal_exec" {
        // 1) Zero-Trust Hard-Deny: OS-Credential-Store-Dumps sind unter keinen Umständen freigebbar.
        if let Some(cred_reason) = hermes_tools::guardrails::is_credential_store_command(&input_summary) {
            let msg = format!("Befehl blockiert (OS-Credential-Store-Schutz): {cred_reason}");
            audit_guardrail_block(db, session_id, name, "dangerous", &msg);
            return (name.to_string(), msg);
        }
        if let Some(reason) = eff_guardrails_owned.destructive_block_reason(&input_summary) {
            if !can_prompt_manual_override {
                audit_guardrail_block(db, session_id, name, "dangerous", &reason);
                return (name.to_string(), reason);
            }
            override_plan.violations.push((
                "prevent_destructive",
                "Destruktiver Befehl (Guardrail)",
                reason,
            ));
        }
        if let Some(reason) = eff_guardrails_owned.command_blocked_path_reason(&input_summary) {
            if is_non_overridable_command_secret(&eff_guardrails_owned, &input_summary)
                || !can_prompt_manual_override
            {
                audit_guardrail_block(db, session_id, name, "dangerous", &reason);
                return (name.to_string(), reason);
            }
            override_plan.violations.push((
                "blocked_path",
                "Geschützter Pfad im Befehl",
                reason,
            ));
            override_plan.needs_critical_blocked_paths_only = true;
        }
        if let Some(dir) = args["dir"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
            // Audit NEW-6: Rein lexikalische `validate_windows_unsafe_path`-Prüfung ZUERST (vor
            // jedem `canonicalize`-Aufruf in Guardrails -> kein SMB-/Device-Handle-Leak!).
            if let Err(e) = validate_windows_unsafe_path(dir) {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            let resolved_dir = resolve_relative_host_against_project(dir, &eff_guardrails_owned);
            if let Err(e) = validate_windows_unsafe_path(&resolved_dir) {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            if eff_guardrails_owned.is_path_in_attachments_area(&resolved_dir) {
                let msg = "Arbeitsverzeichnis (dir) darf nicht im schreibgeschützten Chat-Anhangsverzeichnis (/attachments) liegen — arbeite im Workspace und referenziere Dateien über /attachments/<dateiname>.".to_string();
                audit_guardrail_block(db, session_id, name, "mutating", &msg);
                return (name.to_string(), msg);
            }
            if eff_guardrails_owned.is_path_in_skills_area(&resolved_dir) {
                let msg = "Arbeitsverzeichnis (dir) darf nicht im schreibgeschützten Skill-Verzeichnis (/skills) oder einem Überordner davon liegen — referenziere Skill-Assets lesend über /skills/<skill>/...".to_string();
                audit_guardrail_block(db, session_id, name, "mutating", &msg);
                return (name.to_string(), msg);
            }
            if is_path_in_protected_hermes_state_root(
                &resolved_dir,
                eff_guardrails_owned.project_dir.as_deref(),
            ) {
                let msg = format!(
                    "Arbeitsverzeichnis (dir) liegt im geschützten internen Hermes-Speicher und darf nicht genutzt werden: {}",
                    dir
                );
                audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                return (name.to_string(), msg);
            }
            if eff_guardrails_owned.path_blocked(&resolved_dir) {
                let msg = format!("Pfad ist gesperrt (permissions.blocked_paths): {}", dir);
                if !is_overridable_host_path_violation(&eff_guardrails_owned, &resolved_dir, false)
                    || !can_prompt_manual_override
                {
                    audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                    return (name.to_string(), msg);
                }
                override_plan.violations.push((
                    "cwd_blocked_path",
                    "Gesperrtes Arbeitsverzeichnis",
                    msg,
                ));
                override_plan.needs_critical_blocked_paths_only = true;
                override_plan.needs_unrestricted_fs = true;
                override_plan.needs_live_host_backend = true;
                override_plan.cwd_hint = Some(resolved_dir.clone());
            }
            let cmd_is_ro = AgentLoop::check_read_only(&input_summary);
            if !cmd_is_ro
                && let Err(e) = eff_guardrails_owned.write_allowed_host(&resolved_dir)
            {
                if !is_overridable_host_path_violation(&eff_guardrails_owned, &resolved_dir, true)
                    || !can_prompt_manual_override
                {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
                override_plan.violations.push((
                    "cwd_boundary",
                    "Arbeitsverzeichnis außerhalb der Standard-Freigabe",
                    e,
                ));
                override_plan.needs_critical_blocked_paths_only = true;
                override_plan.needs_unrestricted_fs = true;
                override_plan.needs_live_host_backend = true;
                override_plan.cwd_hint = Some(resolved_dir.clone());
            } else if cmd_is_ro
                && let Err(e) = eff_guardrails_owned.read_allowed_host(&resolved_dir)
            {
                if !is_overridable_host_path_violation(&eff_guardrails_owned, &resolved_dir, false)
                    || !can_prompt_manual_override
                {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
                override_plan.violations.push((
                    "cwd_boundary",
                    "Arbeitsverzeichnis außerhalb der Standard-Freigabe",
                    e,
                ));
                override_plan.needs_critical_blocked_paths_only = true;
                override_plan.needs_unrestricted_fs = true;
                override_plan.needs_live_host_backend = true;
                override_plan.cwd_hint = Some(resolved_dir.clone());
            }
        }
        // P4.3-D Host-Tool-Auto-Match, explizite 1-Shot Live-PC-Anfrage & Windows-Strict-OS RH-001
        // bereits hier einbeziehen, damit alle Gründe gemeinsam in einem Modal offengelegt werden.
        if let Some(ref host_match) = auto_host_tool_match {
            let sb_name = all_configs
                .get("permissions.sandbox_backend")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("docker");
            if live_host_state.allow_live_requests
                && has_live_ui_hook
                && override_plan.violations.is_empty()
            {
                // Regulärer 1-Shot Live-PC-Pfad (wird unten nach `subagent_deny_mutating` ausgeführt)
            } else if can_prompt_manual_override
                || (live_host_state.allow_live_requests && has_live_ui_hook && !is_subagent_dispatch)
            {
                override_plan.violations.push((
                    "host_tool_override",
                    "Windows-Host-Tool (Live-PC-Ausnahme)",
                    format!("{} ({})", host_match.reason, host_match.matched_signature),
                ));
                override_plan.needs_live_host_backend = true;
                override_plan.needs_unrestricted_fs = true;
                override_plan.prompt_summary_override = Some(format!(
                    "[Auto-Erkennung Host-Tool `{}` statt Fehlschlag in `{}`] {}",
                    host_match.matched_signature, sb_name, input_summary
                ));
            } else {
                let msg = format!(
                    "Aktion blockiert (Windows-Host-Tool in Linux-Sandbox erkannt: '{}'): {}. Statt eines absehbaren Fehlschlags in '{}' wird eine Live-PC-Freigabe (`execution_target: \"live_host\"` oder Live-PC-Lease) benötigt.",
                    host_match.matched_signature, host_match.reason, sb_name
                );
                audit_guardrail_block(db, session_id, name, "mutating", &msg);
                return (name.to_string(), msg);
            }
        } else if requires_one_shot_modal {
            if !has_live_ui_hook {
                let msg = "Aktion blockiert: Livesystem-Ausführung erfordert eine aktive UI-Verbindung für die verpflichtende 1-Shot-Bestätigung.".to_string();
                audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                return (name.to_string(), msg);
            }
            if live_host_state.allow_live_requests && override_plan.violations.is_empty() {
                // Regulärer 1-Shot Live-PC-Pfad (wird unten ausgeführt)
            } else if can_prompt_manual_override
                || (live_host_state.allow_live_requests && !is_subagent_dispatch)
            {
                override_plan.violations.push((
                    "live_host_override",
                    "Einmaliger Live-PC-Befehl (Ausnahmefreigabe)",
                    if live_host_state.allow_live_requests {
                        "Ausführung direkt auf dem echten PC (Live-Host 1-Shot)".to_string()
                    } else {
                        "Live-PC-Anfragen sind in diesem Chat nicht vorab aktiviert — der Agent bittet um einmalige manuelle Freigabe auf dem echten PC.".to_string()
                    },
                ));
                override_plan.needs_live_host_backend = true;
                override_plan.needs_unrestricted_fs = true;
            } else {
                let msg = "Aktion blockiert: Live-PC-Anfragen (`execution_target: \"live_host\"`) sind in dieser Session nicht aktiviert. Versuche KEINE Umgehungen oder Workarounds in der Sandbox — halte jetzt an und bitte den Nutzer knapp, „⚡ Live-PC“ in der Chat-Leiste für diese Session freizuschalten.".to_string();
                audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                return (name.to_string(), msg);
            }
        } else if term_backend_is_local
            && !live_lease_host_open
            && matches!(
                hermes_tools::sandbox::SandboxBackend::from_configs(&all_configs),
                hermes_tools::sandbox::SandboxBackend::Os
            )
            && ((is_strict_profile && cfg!(windows))
                || hermes_tools::sandbox::SandboxLimits::from_configs(&all_configs)
                    .require_network_isolation)
            && can_prompt_manual_override
        {
            override_plan.violations.push((
                "strict_os_host",
                "Strict-Profil / Netzwerk-Isolation Windows-Host-Befehl (RH-001/RH-007)",
                "Modus 'os' ohne Container-/Namespace-Isolation erfordert im Strict-Profil bzw. bei aktiver Netzwerk-Isolation eine manuelle 1-Shot-Ausnahmefreigabe.".to_string(),
            ));
            override_plan.needs_live_host_backend = true;
        }
    } else if name == "execute_code" {
        let code = args["code"].as_str().unwrap_or("");
        if let Some(cred_reason) = hermes_tools::guardrails::is_credential_store_command(code) {
            let msg = format!("Befehl blockiert (OS-Credential-Store-Schutz): {cred_reason}");
            audit_guardrail_block(db, session_id, name, "dangerous", &msg);
            return (name.to_string(), msg);
        }
        if let Some(reason) = eff_guardrails_owned.command_blocked_path_reason(code) {
            if is_non_overridable_command_secret(&eff_guardrails_owned, code)
                || !can_prompt_manual_override
            {
                audit_guardrail_block(db, session_id, name, "dangerous", &reason);
                return (name.to_string(), reason);
            }
            override_plan.violations.push((
                "execute_code_blocked_path",
                "Python-Code mit geschütztem Pfad",
                reason,
            ));
            override_plan.needs_critical_blocked_paths_only = true;
            override_plan.needs_live_host_backend = true;
        }
        // Audit M5 + C-3: `execute_code` läuft immer lokal im Host-Python-Kernel — Subprocess-Block
        // im Strict-Profil unter Windows wird unabhängig vom blocked_path-Check ausgewertet!
        if is_strict_profile
            && cfg!(windows)
            && !live_lease_host_open
            && approval::python_code_mutating_or_exec_kind(code) == Some("subprocess")
        {
            let msg = "Fehler: Fail-Closed (RH-001/RH-007): `execute_code` darf im Strict-Profil unter Windows ohne Live-PC-Lease keine externen Systemprozesse (`subprocess`/`os.system`) starten (nutze native Dateitools `fs_read`/`fs_list`/`search_files`/`patch`, reinen Python-Code ohne `subprocess`, `terminal_exec` bei aktivem `wsl_bwrap`/`docker` oder frage den Nutzer nach einem Live-PC-Lease).".to_string();
            if !can_prompt_manual_override {
                audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                return (name.to_string(), msg);
            }
            override_plan.violations.push((
                "strict_subprocess",
                "Python-Subprocess auf dem Host (Strict-Profil)",
                msg,
            ));
            override_plan.needs_live_host_backend = true;
        }
    } else if matches!(name, "fs_write" | "patch") {
        let path = args["path"].as_str().map(str::trim).unwrap_or("");
        if !path.is_empty() {
            let resolved_write_target = match eff_guardrails_owned.resolve_virtual_path(path, true) {
                Ok(Some(real_p)) => real_p.to_string_lossy().into_owned(),
                Ok(None) => path.to_string(),
                Err(e) => {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
            };
            let normalized_write_target =
                hermes_tools::GuardrailConfig::normalize_host_path_input(&resolved_write_target);
            if let Err(e) = validate_windows_unsafe_path(&resolved_write_target)
                .and_then(|_| validate_windows_unsafe_path(&normalized_write_target))
            {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            // Audit F4 + C-2: Nach `resolve_virtual_path` strikt als Host-Pfad gegen das
            // UNVERÄNDERTE `eff_guardrails_owned` prüfen (keine vorzeitige Mutation vor `source_path`!).
            if let Err(e) = eff_guardrails_owned.write_allowed_host(&resolved_write_target) {
                if !is_overridable_host_path_violation(&eff_guardrails_owned, &resolved_write_target, true)
                    || !can_prompt_manual_override
                {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
                override_plan.violations.push((
                    "fs_write_override",
                    "Schreibzugriff außerhalb der Standard-Freigabe",
                    e,
                ));
                override_plan.needs_critical_blocked_paths_only = true;
                override_plan.needs_unrestricted_fs = true;
                override_plan.needs_live_host_backend = true;
            }
        }
        // Audit MEDIUM-2 + C-2: `source_path` gegen das UNVERÄNDERTE `eff_guardrails_owned`
        // validieren & Konflikt mit `content` ablehnen — kritische Quellpfade blockieren hart!
        if name == "fs_write"
            && let Some(src_raw) = args["source_path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            if args.get("content").and_then(Value::as_str).is_some() {
                let msg = "Fehler: Gib bei `fs_write` entweder `content` ODER `source_path` an — nicht beides gleichzeitig.".to_string();
                audit_guardrail_block(db, session_id, name, "mutating", &msg);
                return (name.to_string(), msg);
            }
            let resolved_src = match eff_guardrails_owned.resolve_virtual_path(src_raw, false) {
                Ok(Some(real_p)) => real_p.to_string_lossy().into_owned(),
                Ok(None) => resolve_relative_against_project_mode(src_raw, &eff_guardrails_owned, false),
                Err(e) => {
                    audit_guardrail_block(db, session_id, name, "read", &e);
                    return (name.to_string(), e);
                }
            };
            let normalized_src =
                hermes_tools::GuardrailConfig::normalize_host_path_input(&resolved_src);
            if let Err(e) = validate_windows_unsafe_path(&resolved_src)
                .and_then(|_| validate_windows_unsafe_path(&normalized_src))
            {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            if let Err(e) = eff_guardrails_owned.read_allowed_host(&resolved_src) {
                if !is_overridable_host_path_violation(&eff_guardrails_owned, &resolved_src, false)
                    || !can_prompt_manual_override
                {
                    audit_guardrail_block(db, session_id, name, "read", &e);
                    return (name.to_string(), e);
                }
                override_plan.violations.push((
                    "fs_source_override",
                    "Quellpfad-Lesezugriff außerhalb der Standard-Freigabe",
                    e,
                ));
                override_plan.needs_critical_blocked_paths_only = true;
                override_plan.needs_unrestricted_fs = true;
                override_plan.needs_live_host_backend = true;
            }
        }
    } else if matches!(name, "fs_read" | "fs_list" | "search_files" | "git_status") {
        let path = args["path"].as_str().map(str::trim).unwrap_or("");
        let check_target = if path.is_empty() && matches!(name, "fs_list" | "search_files" | "git_status") {
            "."
        } else {
            path
        };
        if !check_target.is_empty() {
            let resolved_virtual_checked = matches!(name, "fs_read" | "fs_list" | "search_files");
            let resolved_check_target = if resolved_virtual_checked {
                match eff_guardrails_owned.resolve_virtual_path(check_target, false) {
                    Ok(Some(real_p)) => real_p.to_string_lossy().into_owned(),
                    Ok(None) => check_target.to_string(),
                    Err(e) => {
                        audit_guardrail_block(db, session_id, name, "safe", &e);
                        return (name.to_string(), e);
                    }
                }
            } else {
                check_target.to_string()
            };
            let normalized_check_target =
                hermes_tools::GuardrailConfig::normalize_host_path_input(&resolved_check_target);
            if let Err(e) = validate_windows_unsafe_path(&resolved_check_target)
                .and_then(|_| validate_windows_unsafe_path(&normalized_check_target))
            {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            // Audit F4 + N1: Immer strikt als Host-Pfad prüfen (`git_status` löst keine virtuellen
            // Pfade auf, `fs_read`/`fs_list`/`search_files` haben bereits aufgelöst).
            if let Err(e) = eff_guardrails_owned.read_allowed_host(&resolved_check_target) {
                if !is_overridable_host_path_violation(&eff_guardrails_owned, &resolved_check_target, false)
                    || !can_prompt_manual_override
                {
                    audit_guardrail_block(db, session_id, name, "safe", &e);
                    return (name.to_string(), e);
                }
                override_plan.violations.push((
                    "fs_read_override",
                    "Lesezugriff außerhalb der Standard-Freigabe",
                    e,
                ));
                override_plan.needs_critical_blocked_paths_only = true;
                override_plan.needs_unrestricted_fs = true;
                override_plan.needs_live_host_backend = true;
            }
        }
    } else if name == "text_to_speech" {
        let eff_guardrails: &hermes_tools::GuardrailConfig = &eff_guardrails_owned;
        if let Some(p) = args["output_path"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
            let resolved_tts = match eff_guardrails.resolve_virtual_path(p, true) {
                Ok(Some(real_p)) => real_p.to_string_lossy().into_owned(),
                Ok(None) => resolve_relative_host_against_project(p, eff_guardrails),
                Err(e) => {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
            };
            if let Err(e) = validate_windows_unsafe_path(&resolved_tts) {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            // Audit NEW-5 + LOW-2: Verzeichnisziele & nackte virtuelle Wurzeln (`/sandbox`, `\workspace`,
            // `/workspaces//1`, `/shared`, `/sandbox/`, `.`) Unicode-sicher über Segment-Zerlegung
            // (kein Byte-Slicing!) ablehnen, damit `with_extension`/`_partN` niemals ausbricht.
            let is_bare_virtual_root = if p.starts_with(['/', '\\']) {
                let segs: Vec<&str> = p
                    .split(['/', '\\'])
                    .filter(|s| !s.is_empty() && *s != ".")
                    .collect();
                match segs.as_slice() {
                    [single] => {
                        single.eq_ignore_ascii_case("sandbox")
                            || single.eq_ignore_ascii_case("parent-sandbox")
                            || single.eq_ignore_ascii_case("attachments")
                            || single.eq_ignore_ascii_case("skills")
                            || single.eq_ignore_ascii_case("shared")
                            || single.eq_ignore_ascii_case("workspace")
                    }
                    [first, idx] => {
                        first.eq_ignore_ascii_case("workspaces")
                            && !idx.is_empty()
                            && idx.chars().all(|c| c.is_ascii_digit())
                    }
                    _ => false,
                }
            } else {
                false
            };
            let base_p = std::path::PathBuf::from(&resolved_tts);
            if is_bare_virtual_root
                || p.ends_with('/')
                || p.ends_with('\\')
                || p == "."
                || p == ".."
                || p.ends_with("/.")
                || p.ends_with(r"\.")
                || p.ends_with("/..")
                || p.ends_with(r"\..")
                || resolved_tts.ends_with('/')
                || resolved_tts.ends_with('\\')
                || base_p.file_name().is_none()
                || base_p.is_dir()
            {
                let msg = format!(
                    "text_to_speech: output_path muss ein konkreter Dateiname (kein Verzeichnis) sein (z. B. /sandbox/output.mp3): {p}"
                );
                audit_guardrail_block(db, session_id, name, "mutating", &msg);
                return (name.to_string(), msg);
            }
            // Audit NEW-5: Alle abgeleiteten Zielpfade (`base`, `_part1` und Audio-Extensions)
            // gegen Guardrails prüfen (verhindert z. B. `.env.example` -> `.env.mp3`-Bypass).
            let stem = base_p
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("tts");
            let ext_suffix = base_p
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| !e.is_empty())
                .map(|e| format!(".{e}"))
                .unwrap_or_default();
            let part1_p = base_p.with_file_name(format!("{stem}_part1{ext_suffix}"));
            let mut derived_targets = vec![base_p.clone(), part1_p.clone()];
            for ext in hermes_tools::tts::COMMAND_TTS_OUTPUT_FORMATS {
                derived_targets.push(base_p.with_extension(ext));
                derived_targets.push(part1_p.with_extension(ext));
            }
            for cand in &derived_targets {
                let cand_s = cand.to_string_lossy();
                if let Err(e) = validate_windows_unsafe_path(&cand_s) {
                    audit_guardrail_block(db, session_id, name, "dangerous", &e);
                    return (name.to_string(), e);
                }
                if let Err(e) = eff_guardrails.write_allowed_host(&cand_s) {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
            }
        }
    } else if name == "kanban_attach" {
        let eff_guardrails: &hermes_tools::GuardrailConfig = &eff_guardrails_owned;
        let path = args["path"].as_str().map(str::trim).unwrap_or("");
        if !path.is_empty() {
            let resolved_kb = match eff_guardrails.resolve_virtual_path(path, false) {
                Ok(Some(real_p)) => real_p.to_string_lossy().into_owned(),
                Ok(None) => resolve_relative_host_against_project(path, eff_guardrails),
                Err(e) => {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
            };
            if let Err(e) = validate_windows_unsafe_path(&resolved_kb) {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            if let Err(e) = eff_guardrails.read_allowed_host(&resolved_kb) {
                audit_guardrail_block(db, session_id, name, "mutating", &e);
                return (name.to_string(), e);
            }
        }
    } else if name == "kanban_attach_url" {
        let eff_guardrails: &hermes_tools::GuardrailConfig = &eff_guardrails_owned;
        if let Some(url) = args["url"].as_str().map(str::trim).filter(|s| !s.is_empty())
            && let Err(e) = eff_guardrails.check_url(url)
        {
            audit_guardrail_block(db, session_id, name, "mutating", &e);
            return (name.to_string(), e);
        }
    } else if matches!(name, "yb_send_dm" | "yb_send_sticker") {
        let eff_guardrails: &hermes_tools::GuardrailConfig = &eff_guardrails_owned;
        let check_yb_media_path = |raw_p: &str| -> std::result::Result<(), String> {
            let trimmed = raw_p.trim();
            if trimmed.is_empty() {
                return Ok(());
            }
            // Audit N1 + NEW-1: `yb_send_*` löst keine virtuellen Sandbox-Pfade auf -> erst `~`
            // expandieren, dann relative Pfade gegen `project_dir` auflösen und strikt als Host-Pfad prüfen.
            let expanded = hermes_tools::yuanbao::expand_user(trimmed);
            let resolved = resolve_relative_host_against_project(&expanded, eff_guardrails);
            validate_windows_unsafe_path(&resolved)?;
            eff_guardrails.read_allowed_host(&resolved)?;
            Ok(())
        };
        for candidate in [args["path"].as_str(), args["image_path"].as_str()]
            .into_iter()
            .flatten()
        {
            if let Err(e) = check_yb_media_path(candidate) {
                audit_guardrail_block(db, session_id, name, "mutating", &e);
                return (name.to_string(), e);
            }
        }
        if let Some(arr) = args["media_files"].as_array() {
            for item in arr {
                let candidate = item
                    .get("path")
                    .and_then(Value::as_str)
                    .or_else(|| item.as_array().and_then(|a| a.first()).and_then(Value::as_str));
                if let Some(p) = candidate
                    && let Err(e) = check_yb_media_path(p)
                {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
            }
        }
        if let Some(msg) = args["message"].as_str() {
            // Audit NEW-4: Fixed-point-Prüfung + Fail-Closed-Idempotenzcheck gegen Tag-Smuggling.
            let (embedded, cleaned) = hermes_tools::extract_media(msg);
            let (residual, _) = hermes_tools::extract_media(&cleaned);
            if !residual.is_empty()
                || cleaned.contains("[[audio_as_voice]]")
                || cleaned.contains("[[as_document]]")
            {
                let err = "Verschachtelte/gesplicete MEDIA-Tags in Nachricht blockiert (Fail-Closed)."
                    .to_string();
                audit_guardrail_block(db, session_id, name, "mutating", &err);
                return (name.to_string(), err);
            }
            for (media_path, _) in embedded {
                if let Err(e) = check_yb_media_path(&media_path) {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (name.to_string(), e);
                }
            }
        }
    } else if name == "browser_exec" {
        if let Some(url) = args["url"].as_str().map(str::trim).filter(|s| !s.is_empty())
            && let Err(e) = guardrails.check_url(url)
        {
            audit_guardrail_block(db, session_id, name, "mutating", &e);
            return (name.to_string(), e);
        }
    } else if name == "browser_cdp" {
        if let Some(url) = args["params"]["url"]
            .as_str()
            .or_else(|| args["url"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Err(e) = guardrails.check_url(url)
        {
            audit_guardrail_block(db, session_id, name, "mutating", &e);
            return (name.to_string(), e);
        }
    } else if name == "vision_analyze" {
        let eff_guardrails: &hermes_tools::GuardrailConfig = &eff_guardrails_owned;
        let img_ref = args["image_url"]
            .as_str()
            .or_else(|| args["image_path"].as_str())
            .unwrap_or("")
            .trim();
        let is_http = img_ref
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || img_ref
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        let is_data = img_ref
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("data:"));
        if is_http {
            if let Err(e) = guardrails.check_url(img_ref) {
                audit_guardrail_block(db, session_id, name, "safe", &e);
                return (name.to_string(), e);
            }
        } else if !img_ref.is_empty() && !is_data {
            // Audit N1 + NEW-1 + P0-7: `file://`-URLs vor ADS-Check normalisieren; virtuelle
            // Sandbox-Pfade & relative Pfade konsistent gegen `project_dir` auflösen.
            let (norm_img_ref, _) = normalize_local_file_arg(img_ref);
            let resolved_img = match eff_guardrails.resolve_virtual_path(&norm_img_ref, false) {
                Ok(Some(real_p)) => real_p.to_string_lossy().into_owned(),
                Ok(None) => resolve_relative_host_against_project(&norm_img_ref, eff_guardrails),
                Err(e) => {
                    audit_guardrail_block(db, session_id, name, "safe", &e);
                    return (name.to_string(), e);
                }
            };
            if let Err(e) = validate_windows_unsafe_path(&resolved_img) {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (name.to_string(), e);
            }
            // Edge-Case #5: Eigene `computer_use`-/`screenshots/`-Bilder darf `vision_analyze`
            // auch im `sandbox_mode=project` schreibgeschützt analysieren (kanonisiert, nur Bilddateien,
            // niemals gesperrte Pfade).
            let is_hermes_internal_shot =
                is_hermes_internal_screenshot_path(&resolved_img, eff_guardrails);
            if !is_hermes_internal_shot
                && let Err(e) = eff_guardrails.read_allowed_host(&resolved_img)
            {
                audit_guardrail_block(db, session_id, name, "safe", &e);
                return (name.to_string(), e);
            }
        }
    }
    }

    // v0.5.9 (Review-Fix #1): Subagent-Policy `deny_mutating` blockiert JEDES als mutierend/gefährlich
    // klassifizierte Tool fail-closed — läuft VOR jeder interaktiven Freigabe.
    if is_config_truthy(&all_configs, "security.subagent_deny_mutating") {
        let risk = approval::classify_risk(name, &args, AgentLoop::check_read_only);
        if risk != approval::RiskLevel::Safe {
            let msg = format!(
                "Aktion blockiert (Subagent-Policy 'deny_mutating'): Mutierendes Tool '{}' ist für diesen Subagenten gesperrt.",
                name
            );
            audit_guardrail_block(db, session_id, name, "mutating", &msg);
            return (name.to_string(), msg);
        }
    }

    // Vereinheitlichte rote 1-Shot-Ausnahmefreigabe (Audit C-2/C-3): Erst NACH allen Hard-Deny-
    // Prüfungen wird genau EIN Modal gezeigt, das sämtliche aktiven Guardrail-Verstöße sowie
    // `live_host` & `elevated_floor_reason` vollständig offenlegt. Mutationen an
    // `eff_guardrails_owned` / `use_live_host_backend` erfolgen AUSSCHLIESSLICH nach `Ok(())`.
    if !override_plan.violations.is_empty() {
        let prompt_is_live_host = override_plan.needs_live_host_backend
            || use_live_host_backend
            || is_live_host_request
            || auto_host_tool_match.is_some();
        if name == "terminal_exec"
            && args["background"].as_bool() == Some(true)
            && (override_plan.needs_live_host_backend
                || (!live_lease_host_open
                    && (use_live_host_backend || is_live_host_request || auto_host_tool_match.is_some())))
        {
            let msg = "Aktion blockiert: 1-Shot Live-PC-Befehle dürfen nicht als Hintergrundprozess (`background: true`) gestartet werden.".to_string();
            audit_guardrail_block(db, session_id, name, "dangerous", &msg);
            return (name.to_string(), msg);
        }
        let kind_priority = |k: &str| -> u8 {
            match k {
                "prevent_destructive" => 0,
                "blocked_path" | "cwd_blocked_path" | "execute_code_blocked_path" => 1,
                "strict_subprocess" | "strict_os_host" => 2,
                "live_host_override" | "host_tool_override" => 3,
                "fs_write_override" | "fs_source_override" | "fs_read_override" | "cwd_boundary" => 4,
                _ => 5,
            }
        };
        let primary_kind = override_plan
            .violations
            .iter()
            .min_by_key(|(k, _, _)| kind_priority(k))
            .map(|(k, _, _)| *k)
            .unwrap_or("guardrail_override");
        let mut unique_labels: Vec<&str> = Vec::new();
        for (_, label, _) in &override_plan.violations {
            if !unique_labels.contains(label) {
                unique_labels.push(*label);
            }
        }
        let combined_label = unique_labels.join(" + ");
        let mut approval_reasons: Vec<String> = override_plan
            .violations
            .iter()
            .map(|(kind, label, reason)| format!("[{kind}] {label}: {reason}"))
            .collect();
        if let Some(ef_reason) = elevated_floor_reason {
            approval_reasons.push(format!("Zusätzliche Sicherheitsgrenze aktiv ({ef_reason})"));
        }
        let combined_reason = override_plan
            .violations
            .iter()
            .map(|(_, _, r)| r.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        let prompt_summary = override_plan
            .prompt_summary_override
            .as_deref()
            .unwrap_or(&input_summary);
        let prompt_cwd = override_plan
            .cwd_hint
            .as_deref()
            .or_else(|| {
                args["dir"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .or(guardrails.project_dir.as_deref());
        if let Err(deny_msg) = request_guardrail_override_one_shot_approval(
            db,
            session_id,
            name,
            prompt_summary,
            &args,
            primary_kind,
            &combined_label,
            &combined_reason,
            &approval_reasons,
            prompt_is_live_host,
            prompt_cwd,
            approval_timeout_secs,
        )
        .await
        {
            return (name.to_string(), deny_msg);
        }
        manual_override_approved = true;
        if override_plan.needs_critical_blocked_paths_only {
            retain_only_critical_blocked_paths(&mut eff_guardrails_owned);
        }
        if override_plan.needs_unrestricted_fs {
            eff_guardrails_owned.sandbox_mode = "unrestricted".to_string();
            eff_guardrails_owned.sandbox_workspace_readonly = false;
            eff_guardrails_owned.workspace_lease_only = false;
        }
        if override_plan.needs_live_host_backend && name == "terminal_exec" {
            use_live_host_backend = true;
            requires_one_shot_modal = false;
        }
    } else if let Some(ref host_match) = auto_host_tool_match {
        // Regulärer P4.3-D 1-Shot Live-PC-Dialog (bei vorab aktiviertem `allow_live_requests`)
        let sb_name = all_configs
            .get("permissions.sandbox_backend")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("docker");
        if live_host_state.allow_live_requests && has_live_ui_hook && !is_subagent_dispatch {
            if args["background"].as_bool() == Some(true) {
                let msg = format!(
                    "Aktion blockiert (Windows-Host-Tool in Linux-Sandbox erkannt: '{}'): 1-Shot Live-PC-Befehle dürfen nicht im Hintergrund (`background: true`) gestartet werden.",
                    host_match.matched_signature
                );
                audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                return (name.to_string(), msg);
            }
            let cwd_hint = args["dir"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(guardrails.project_dir.as_deref());
            let annotated_summary = format!(
                "[Auto-Erkennung Host-Tool `{}` statt Fehlschlag in `{}`] {}",
                host_match.matched_signature, sb_name, input_summary
            );
            if let Err(msg) = request_live_host_one_shot_approval(
                db,
                session_id,
                name,
                &annotated_summary,
                &args,
                cwd_hint,
                approval_timeout_secs,
            )
            .await
            {
                return (name.to_string(), msg);
            }
            requires_one_shot_modal = true;
            use_live_host_backend = true;
            eff_guardrails_owned.sandbox_mode = "unrestricted".to_string();
            eff_guardrails_owned.sandbox_workspace_readonly = false;
            eff_guardrails_owned.workspace_lease_only = false;
        } else {
            let msg = format!(
                "Aktion blockiert (Windows-Host-Tool in Linux-Sandbox erkannt: '{}'): {}. Statt eines absehbaren Fehlschlags in '{}' wird eine Live-PC-Freigabe (`execution_target: \"live_host\"` oder Live-PC-Lease) benötigt.",
                host_match.matched_signature, host_match.reason, sb_name
            );
            audit_guardrail_block(db, session_id, name, "mutating", &msg);
            return (name.to_string(), msg);
        }
    } else if requires_one_shot_modal {
        // Regulärer Mechanismus-A 1-Shot Live-PC-Dialog (bei vorab aktiviertem `allow_live_requests`)
        if args["background"].as_bool() == Some(true) {
            let msg = "Aktion blockiert: 1-Shot Live-PC-Befehle dürfen nicht als Hintergrundprozess (`background: true`) gestartet werden.".to_string();
            audit_guardrail_block(db, session_id, name, "dangerous", &msg);
            return (name.to_string(), msg);
        }
        let cwd_hint = args["dir"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(guardrails.project_dir.as_deref());
        if let Err(msg) = request_live_host_one_shot_approval(
            db,
            session_id,
            name,
            &input_summary,
            &args,
            cwd_hint,
            approval_timeout_secs,
        )
        .await
        {
            return (name.to_string(), msg);
        }
    }

    let eff_guardrails: &hermes_tools::GuardrailConfig = &eff_guardrails_owned;

    // M-07 / Phase 2.6: Freigabemodus — bei "immer"/"manual" (Strict Approval):
    // Wenn die Desktop-UI verbunden ist (`has_live_ui_hook`), wird der Nutzer interaktiv per
    // Freigabe-Dialog gefragt; ohne UI-Hook (headless/Unit-Test) wird hart blockiert.
    let approval_always =
        !manual_override_approved && !requires_one_shot_modal && !effective_yolo && is_always_mode;
    if approval_always {
        // Single Source of Truth: alle als Mutating/Dangerous klassifizierten Tools (inkl. process_manage,
        // send_session_message, browser_exec/cdp) sowie erhöhte Sicherheitsgrenzen (computer_use / Remote-Backends)
        // werden im Manual-Modus konsistent gegated.
        let raw_risk = approval::classify_risk(name, &args, AgentLoop::check_read_only);
        let risk = if elevated_floor_reason.is_some() && raw_risk == approval::RiskLevel::Safe {
            approval::RiskLevel::Mutating
        } else {
            raw_risk
        };
        let mutating = risk != approval::RiskLevel::Safe;
        // Phase 1B + Audit-03: Explizit aktivierte, unverkettete Projekt-Build-/Skript-Presets dürfen
        // (sofern nicht Dangerous, nicht im strict-Profil und nicht über externe Kanal-Grenzen)
        // mit live synchronisierten Guardrails + Audit-Log durchlaufen.
        let live_preset_guard = guardrails.merge_live(&all_configs).with_session_workspace(
            db.get_session_cwd(session_id)
                .ok()
                .flatten()
                .as_deref(),
        );
        let workspace_preset_kind = if mutating
            && name == "terminal_exec"
            && !is_strict_profile
            && !is_external_boundary
            && risk != approval::RiskLevel::Dangerous
            && (elevated_floor_reason.is_none()
                || elevated_floor_reason == Some("windows_os_unisolated_shell"))
        {
            let cwd_hint = args["dir"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(live_preset_guard.project_dir.as_deref());
            live_preset_guard.is_scoped_build_or_script_allowed(&input_summary, cwd_hint)
        } else {
            None
        };
        if let Some(preset_kind) = workspace_preset_kind {
            if let Err(e) = db.record_audit_event(
                Some(session_id),
                "approval",
                "approved_workspace_preset",
                Some(name),
                Some(risk.as_str()),
                &format!("[{preset_kind}] {input_summary}"),
            ) {
                hermes_state::runtime_log::append_log(
                    "WARN",
                    "audit",
                    &format!(
                        "Workspace-Preset-Audit-Eintrag fehlgeschlagen (tool='{name}', session='{session_id}'): {e}"
                    ),
                );
            }
        } else if mutating {
            if has_live_ui_hook {
                if let Err(msg) = request_or_reuse_approval(
                    db,
                    session_id,
                    name,
                    &input_summary,
                    &args,
                    risk,
                    approval_timeout_secs,
                    &approval_trigger_ctx,
                )
                .await
                {
                    return (name.to_string(), msg);
                }
            } else {
                let msg = if let Some(reason) = elevated_floor_reason {
                    format!(
                        "Aktion blockiert: Sicherheitsgrenze '{}' erfordert manuelle Freigabe (Modus 'manual'). Aktiviere explizit die passende security.allow_auto_*-Option oder bestätige interaktiv.",
                        reason
                    )
                } else {
                    "Aktion blockiert: Freigabemodus 'immer' aktiv. Führe die Aktion manuell aus oder wechsle den Modus in Einstellungen > Sicherheit.".to_string()
                };
                audit_guardrail_block(db, session_id, name, "manual", &msg);
                return (name.to_string(), msg);
            }
        }
        // WP-0.1: auto_approve_readonly=false → auch Read-only-Aktionen brauchen im Modus 'immer' eine Freigabe
        if !mutating
            && !guardrails.auto_approve_readonly
            && let Err(msg) = request_or_reuse_approval(
                db,
                session_id,
                name,
                &input_summary,
                &args,
                approval::RiskLevel::Safe,
                approval_timeout_secs,
                &approval_trigger_ctx,
            )
            .await
        {
            return (name.to_string(), msg);
        }
    }

    // Phase 2.6: Approval-Tiefe — Pattern-Klassifikation + interaktive Freigabe (Modus „smart").
    if !manual_override_approved && !requires_one_shot_modal && !effective_yolo {
        let risk = approval::classify_risk(name, &args, AgentLoop::check_read_only);
        // WP-0.1 + Live-Reload + Audit-05: Allowlist-Befehle (inkl. im selben Turn per Freigabe
        // ergänzter Einträge), jedoch im Profil `strict` niemals als Bypass für `RiskLevel::Dangerous`.
        let live_allowlist_guard = guardrails.merge_live(&all_configs);
        let allowlisted = !is_strict_profile
            && name == "terminal_exec"
            && live_allowlist_guard.is_allowlisted(&input_summary);
        let needs_prompt = if is_always_mode || is_trust_mode {
            false
        } else {
            risk == approval::RiskLevel::Dangerous && !allowlisted
        };
        if needs_prompt
            && let Err(msg) = request_or_reuse_approval(
                db,
                session_id,
                name,
                &input_summary,
                &args,
                risk,
                approval_timeout_secs,
                &approval_trigger_ctx,
            )
            .await
        {
            return (name.to_string(), msg);
        }
    }

    match name {
        "terminal_exec" => {
            let raw_cmd = args["cmd"]
                .as_str()
                .or_else(|| args["command"].as_str())
                .unwrap_or(args_str);
            let persistent_shell = db
                .get_config("terminal.persistent_shell")
                .ok()
                .flatten()
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true);
            let env_passthrough = db
                .get_config("terminal.env_passthrough")
                .ok()
                .flatten()
                .unwrap_or_else(|| "PATH,LOCALAPPDATA,TEMP".to_string());
            let backend_cfg = TerminalBackendConfig::from_db_and_env(db);
            let terminal_backend = backend_cfg.backend.clone();
            let explicit_dir_resolved = args["dir"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| resolve_relative_host_against_project(d, eff_guardrails));
            let resolved_cwd = if persistent_shell {
                resolve_effective_terminal_cwd(explicit_dir_resolved.as_deref(), db, session_id)
            } else {
                explicit_dir_resolved
                    .or_else(|| {
                        db.get_session_cwd(session_id)
                            .ok()
                            .flatten()
                            .filter(|s| std::path::Path::new(s).is_dir())
                    })
                    .or_else(|| guardrails.project_dir.clone())
                    .or_else(|| {
                        db.get_config("terminal.cwd")
                            .ok()
                            .flatten()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                    })
            }
            .map(|d| resolve_relative_host_against_project(&d, eff_guardrails));
            let dir = resolved_cwd.as_deref();
            if let Some(d) = dir {
                // Audit NEW-6: Lexikalische `validate_windows_unsafe_path`-Prüfung ZUERST (vor
                // jedem `canonicalize`-Aufruf in Guardrails -> kein SMB-/Device-Handle-Leak!).
                if let Err(e) = validate_windows_unsafe_path(d) {
                    return (format!("Befehl blockiert: {}", raw_cmd), e);
                }
                // Audit M3 + Round 3 + NEW-1: Arbeitsverzeichnis darf niemals im schreibgeschützten Anhangsbaum
                // oder auf einem Überordner davon liegen und muss strikt als aufgelöster Host-Pfad geprüft werden.
                if eff_guardrails.is_path_in_attachments_area(d) {
                    return (
                        format!("Befehl blockiert: {}", raw_cmd),
                        "Arbeitsverzeichnis (dir) darf nicht im schreibgeschützten Chat-Anhangsverzeichnis (/attachments) oder einem Überordner davon liegen — arbeite in einem konkreten Workspace und referenziere Dateien über /attachments/<dateiname>.".to_string(),
                    );
                }
                if eff_guardrails.is_path_in_skills_area(d) {
                    return (
                        format!("Befehl blockiert: {}", raw_cmd),
                        "Arbeitsverzeichnis (dir) darf nicht im schreibgeschützten Skill-Verzeichnis (/skills) oder einem Überordner davon liegen — arbeite im Workspace oder /sandbox und referenziere Assets über /skills/<skill>/...".to_string(),
                    );
                }
                if is_path_in_protected_hermes_state_root(d, eff_guardrails.project_dir.as_deref()) {
                    return (
                        format!("Befehl blockiert: {}", raw_cmd),
                        format!("Arbeitsverzeichnis liegt im geschützten internen Hermes-Speicher: {}", d),
                    );
                }
                if eff_guardrails.path_blocked(d) {
                    return (
                        format!("Befehl blockiert: {}", raw_cmd),
                        format!("Pfad ist gesperrt (permissions.blocked_paths): {}", d),
                    );
                }
                if let Err(e) = eff_guardrails.read_allowed_host(d) {
                    return (format!("Befehl blockiert: {}", raw_cmd), e);
                }
            } else if let Ok(fallback_cwd) = std::env::current_dir()
                && (eff_guardrails.is_path_in_attachments_area(&fallback_cwd.to_string_lossy())
                    || eff_guardrails.is_path_in_skills_area(&fallback_cwd.to_string_lossy()))
            {
                return (
                    format!("Befehl blockiert: {}", raw_cmd),
                    "Aktuelles Standard-Arbeitsverzeichnis überlappt das isolierte Anhangs- oder Skill-Verzeichnis (/attachments, /skills) — bitte konfiguriere ein konkretes Projektverzeichnis (`terminal.cwd` oder Chat-Workspace)."
                        .to_string(),
                );
            }
            let base_cmd = if !env_passthrough.trim().eq_ignore_ascii_case("none")
                && !env_passthrough.trim().eq_ignore_ascii_case("false")
                && persistent_shell
            {
                wrap_cmd_with_session_env(session_id, raw_cmd)
            } else {
                raw_cmd.to_string()
            };
            match build_isolated_terminal_command(raw_cmd, &base_cmd, &backend_cfg) {
                Err(err_msg) => {
                    let _ = db.record_audit_event(
                        Some(session_id),
                        "terminal",
                        "backend_rejected",
                        Some("terminal_exec"),
                        Some("mutating"),
                        &err_msg,
                    );
                    hermes_state::runtime_log::append_log("WARN", "terminal", &err_msg);
                    (
                        format!("Befehl blockiert ({}): {}", terminal_backend.trim(), raw_cmd),
                        format!("Fehler: {}", err_msg),
                    )
                }
                Ok(IsolatedCommand::Local(cmd_to_run)) => {
                    let configs = db.get_all_configs().unwrap_or_default();
                    let raw_sb_backend = configs
                        .get("permissions.sandbox_backend")
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if !use_live_host_backend
                        && matches!(raw_sb_backend.as_str(), "docker" | "podman")
                        && let Some(raw_img) = configs.get("permissions.sandbox_image")
                        && let Err(img_err) =
                            hermes_tools::sandbox::validate_container_image(raw_img)
                    {
                        audit_guardrail_block(db, session_id, name, "dangerous", &img_err);
                        return (
                            format!("Befehl blockiert ({}): {}", raw_sb_backend, raw_cmd),
                            format!("Fehler: {}", img_err),
                        );
                    }
                    let sb_backend = if use_live_host_backend {
                        if requires_one_shot_modal && args["background"].as_bool() == Some(true) {
                            let msg = "Aktion blockiert: 1-Shot Live-PC-Befehle dürfen nicht als Hintergrundprozess (`background: true`) gestartet werden.".to_string();
                            audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                            return (name.to_string(), msg);
                        }
                        let safe_audit_cmd = eff_guardrails.redact_output(raw_cmd);
                        if let Err(e) = db.record_audit_event(
                            Some(session_id),
                            "live_host",
                            if requires_one_shot_modal || manual_override_approved {
                                "executed_one_shot"
                            } else {
                                "executed_under_lease"
                            },
                            Some(name),
                            Some(if requires_one_shot_modal || manual_override_approved {
                                "dangerous"
                            } else {
                                "mutating"
                            }),
                            &safe_audit_cmd,
                        ) {
                            hermes_state::runtime_log::append_log(
                                "WARN",
                                "audit",
                                &format!("Live-Host-Audit-Eintrag fehlgeschlagen (tool='{name}'): {e}"),
                            );
                        }
                        hermes_tools::sandbox::SandboxBackend::Os
                    } else {
                        hermes_tools::sandbox::SandboxBackend::from_configs(&configs)
                    };
                    let mut sb_limits = hermes_tools::sandbox::SandboxLimits::from_configs(&configs)
                        .with_working_dir(dir)
                        .with_extra_workspace_dirs(eff_guardrails.all_workspace_dirs())
                        .with_session_attachments_dir(active_sandbox_att_dir.clone())
                        .with_session_sandbox_dir(own_sandbox_dir.clone())
                        .with_parent_sandbox_dir(parent_sandbox_dir.clone())
                        .with_skills_dir(active_skills_dir.clone())
                        .with_workspace_readonly(eff_guardrails.sandbox_workspace_readonly)
                        .with_writable_workspace_dirs(eff_guardrails.sandbox_writable_dirs.clone())
                        .with_always_mount(
                            eff_guardrails
                                .always_mount_dir
                                .as_deref()
                                .map(std::path::PathBuf::from),
                            &eff_guardrails.always_mount_mode,
                        );
                    if use_live_host_backend {
                        sb_limits = sb_limits.with_live_host_execution();
                    } else if live_lease_workspace_open {
                        sb_limits = sb_limits.with_workspace_lease();
                        let safe_audit_cmd = eff_guardrails.redact_output(raw_cmd);
                        let _ = db.record_audit_event(
                            Some(session_id),
                            "workspace_lease",
                            "executed_under_workspace_lease",
                            Some(name),
                            Some("mutating"),
                            &safe_audit_cmd,
                        );
                    }
                    if args["background"].as_bool() == Some(true) {
                        match hermes_tools::PROCESS_REGISTRY.spawn_for_session_sandboxed(
                            &cmd_to_run,
                            dir,
                            Some(session_id),
                            &sb_backend,
                            &sb_limits,
                        ) {
                            Ok(info) => {
                                track_session_bg_job(session_id, &info.id);
                                (
                                    format!("Hintergrund-Job gestartet: {}", info.id),
                                    format!(
                                        "Job {} gestartet für: {}\nVerwende process_manage mit action=poll/wait/kill/log und id={} für Status und Ausgabe.",
                                        info.id, raw_cmd, info.id
                                    ),
                                )
                            }
                            Err(e) => (format!("Befehl: {}", raw_cmd), format!("Fehler: {}", e)),
                        }
                    } else {
                        let exec_res = ToolExecutor::execute_sandboxed_command_with_max_bytes(
                            &cmd_to_run,
                            dir,
                            &sb_backend,
                            &sb_limits,
                            hermes_tools::DEFAULT_TIMEOUT_SECS,
                            max_bytes,
                        )
                        .await;
                        match exec_res {
                            Ok(out) => {
                                if out.exit_code == 0 && persistent_shell {
                                    persist_session_shell_updates_guarded(
                                        session_id,
                                        db,
                                        raw_cmd,
                                        dir,
                                        Some(eff_guardrails),
                                    );
                                }
                                let mut output_text = out.output;
                                #[cfg(windows)]
                                if out.exit_code != 0 {
                                    let out_low = output_text.to_ascii_lowercase();
                                    let is_dev_null_err = out_low.contains("\\dev\\null")
                                        && (out_low.contains("directorynotfoundexception")
                                            || out_low.contains("konnte nicht gefunden werden")
                                            || out_low.contains("could not find a part of the path"));
                                    let is_posix_cmd_err = out_low.contains("commandnotfoundexception")
                                        && (raw_cmd.contains("grep")
                                            || raw_cmd.contains("| head")
                                            || raw_cmd.contains("2>/dev/null"));
                                    if is_dev_null_err || is_posix_cmd_err {
                                        output_text.push_str(
                                            "\n[Hinweis: Befehl lief in Windows PowerShell 5.1 — nutze '2>$null' statt '2>/dev/null', 'Select-Object -First' statt 'head', 'Select-String' statt 'grep' bzw. bevorzugt native Tools wie search_files/fs_read/fs_list.]",
                                        );
                                    }
                                }
                                let clipped = ToolExecutor::clip_tool_output(&output_text, max_bytes);
                                (
                                    format!("Befehl: {} (Exit-Code: {})", raw_cmd, out.exit_code),
                                    clipped,
                                )
                            }
                            Err(e) => (format!("Befehl: {}", raw_cmd), format!("Fehler: {}", e)),
                        }
                    }
                }
                Ok(IsolatedCommand::Direct { program, argv }) => {
                    if args["background"].as_bool() == Some(true) {
                        (
                            format!("Befehl blockiert ({}): {}", program, raw_cmd),
                            "Fehler: Hintergrund-Jobs werden aktuell nur im lokalen Terminal-Backend unterstützt (kein stiller lokaler Fallback).".to_string(),
                        )
                    } else {
                        let audit_detail = format!("{} {}", program, raw_cmd);
                        let _ = db.record_audit_event(
                            Some(session_id),
                            "terminal",
                            "isolated_exec",
                            Some("terminal_exec"),
                            Some("mutating"),
                            &audit_detail,
                        );
                        hermes_state::runtime_log::append_log(
                            "INFO",
                            "terminal",
                            &format!("Isolated exec ({}): {}", program, raw_cmd),
                        );
                        let mut cmd = tokio::process::Command::new(&program);
                        cmd.args(&argv)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::piped())
                            .stderr(std::process::Stdio::piped())
                            .kill_on_drop(true);
                        hermes_tools::sanitize_child_env(&mut cmd);
                        #[cfg(windows)]
                        cmd.creation_flags(0x0800_0000);
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(120),
                            cmd.output(),
                        )
                        .await
                        {
                            Ok(Ok(out)) => {
                                let stdout = String::from_utf8_lossy(&out.stdout);
                                let stderr = String::from_utf8_lossy(&out.stderr);
                                let combined = match (stdout.is_empty(), stderr.is_empty()) {
                                    (false, false) => format!("{}\n{}", stdout, stderr),
                                    (false, true) => stdout.into_owned(),
                                    (true, false) => stderr.into_owned(),
                                    (true, true) => String::new(),
                                };
                                let code = out.status.code().unwrap_or(-1);
                                let clipped = ToolExecutor::clip_tool_output(&combined, max_bytes);
                                (
                                    format!(
                                        "Befehl [{}]: {} (Exit-Code: {})",
                                        program, raw_cmd, code
                                    ),
                                    clipped,
                                )
                            }
                            Ok(Err(e)) => (
                                format!("Befehl [{}]: {}", program, raw_cmd),
                                format!("Fehler bei isolierter Ausführung ({}): {}", program, e),
                            ),
                            Err(_) => (
                                format!("Befehl [{}]: {}", program, raw_cmd),
                                format!("Fehler: Zeitüberschreitung nach 120s bei '{}' Backend.", program),
                            ),
                        }
                    }
                }
                Ok(IsolatedCommand::HttpRemote(remote_backend)) => {
                    if args["background"].as_bool() == Some(true) {
                        (
                            format!("Befehl blockiert ({}): {}", remote_backend, raw_cmd),
                            "Fehler: Hintergrund-Jobs werden bei Remote-Sandbox-Backends nicht unterstützt.".to_string(),
                        )
                    } else {
                        let audit_detail = format!("{} {}", remote_backend, raw_cmd);
                        let _ = db.record_audit_event(
                            Some(session_id),
                            "terminal",
                            "remote_exec",
                            Some("terminal_exec"),
                            Some("mutating"),
                            &audit_detail,
                        );
                        hermes_state::runtime_log::append_log(
                            "INFO",
                            "terminal",
                            &format!("Remote sandbox exec ({}): {}", remote_backend, raw_cmd),
                        );
                        let configs = db.get_all_configs().unwrap_or_default();
                        let timeout_secs = args["timeout"].as_u64().unwrap_or(120).clamp(5, 600);
                        let cwd_opt = dir.map(str::to_string);
                        let mut remote_cfg = hermes_tools::remote_env::RemoteExecConfig::from_configs(
                            &configs,
                            cwd_opt,
                            timeout_secs,
                        );
                        remote_cfg.backend = remote_backend.clone();
                        match hermes_tools::remote_env::exec_remote(raw_cmd, &remote_cfg).await {
                            Ok(res) => {
                                let combined = match (res.stdout.is_empty(), res.stderr.is_empty()) {
                                    (false, false) => format!("{}\n{}", res.stdout, res.stderr),
                                    (false, true) => res.stdout,
                                    (true, false) => res.stderr,
                                    (true, true) => String::new(),
                                };
                                let clipped = ToolExecutor::clip_tool_output(&combined, max_bytes);
                                (
                                    format!(
                                        "Befehl [{}]: {} (Exit-Code: {})",
                                        res.backend, raw_cmd, res.exit_code
                                    ),
                                    clipped,
                                )
                            }
                            Err(err) => (
                                format!("Befehl [{}]: {}", remote_backend, raw_cmd),
                                format!("Fehler bei Remote-Ausführung ({}): {}", remote_backend, err),
                            ),
                        }
                    }
                }
            }
        }

        // Phase 1: Prozess-Registry-Steuerung für Hintergrund-Jobs
        "process_manage" => {
            let action = args["action"].as_str().unwrap_or("list");
            let id = args["id"].as_str();
            if action == "list" {
                let jobs = hermes_tools::PROCESS_REGISTRY.list_for_session(session_id);
                if jobs.is_empty() {
                    (
                        "process_manage".to_string(),
                        "Keine Hintergrund-Jobs.".to_string(),
                    )
                } else {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    let mut out = String::new();
                    for j in &jobs {
                        if j.status.is_finished() {
                            // Edge-Case #6: Bereits beendete und per `list` eingesehene Jobs
                            // als zugestellt markieren, damit sie nach Turn-Ende keinen Extra-Turn auslösen.
                            clear_session_bg_job(session_id, &j.id);
                        }
                        out.push_str(&format!(
                            "{} | {} | {} ({}s alt)\n",
                            j.id,
                            j.status.label(),
                            j.cmd.chars().take(120).collect::<String>(),
                            (now - j.started_at) as u64
                        ));
                    }
                    (
                        "process_manage".to_string(),
                        ToolExecutor::clip_tool_output(&out, max_bytes),
                    )
                }
            } else {
                let Some(id) = id else {
                    return (
                        "process_manage".to_string(),
                        format!("Fehler: action={} benötigt 'id'", action),
                    );
                };
                if !hermes_tools::PROCESS_REGISTRY.is_owned_by(id, session_id) {
                    let is_delegation = crate::delegation::is_tracked_delegation_id(session_id, id)
                        || db
                            .get_delegation(id)
                            .ok()
                            .flatten()
                            .is_some_and(|d| d.parent_session_id == session_id)
                        || (id.starts_with("subagent_")
                            && db
                                .list_delegations(session_id)
                                .ok()
                                .is_some_and(|list| list.iter().any(|d| d.child_session_id == id)));
                    if is_delegation {
                        return (
                            "process_manage".to_string(),
                            format!(
                                "Hinweis: '{}' ist kein Shell-Hintergrundjob (process_manage), sondern ein Subagent! Nutze stattdessen delegate_task(action=\"status\", id=\"{}\") bzw. action=\"wait\" oder action=\"result\".",
                                id, id
                            ),
                        );
                    }
                    return (
                        "process_manage".to_string(),
                        format!("Job '{}' nicht gefunden oder gehört zu einer anderen Session.", id),
                    );
                }
                match action {
                    "poll" => match hermes_tools::PROCESS_REGISTRY.poll(id) {
                        Some((info, new_output)) => {
                            if info.status.is_finished() {
                                clear_session_bg_job(session_id, id);
                            }
                            (
                                format!("Job {} ({})", info.id, info.status.label()),
                                if new_output.trim().is_empty() {
                                    "(keine neue Ausgabe)".to_string()
                                } else {
                                    ToolExecutor::clip_tool_output(&new_output, max_bytes)
                                },
                            )
                        }
                        None => {
                            clear_session_bg_job(session_id, id);
                            (
                                "process_manage".to_string(),
                                format!("Job '{}' nicht gefunden", id),
                            )
                        }
                    },
                    "wait" => {
                        let timeout = args["timeout_secs"]
                            .as_u64()
                            .map(|n| n.min(300))
                            .filter(|n| *n > 0)
                            .unwrap_or(60);
                        match hermes_tools::PROCESS_REGISTRY.wait(id, timeout).await {
                            Some((info, timed_out)) => {
                                let suffix = if timed_out {
                                    format!(" (Timeout nach {}s — Job läuft weiter)", timeout)
                                } else {
                                    clear_session_bg_job(session_id, id);
                                    String::new()
                                };
                                // Neue Ausgabe seit letztem poll mitsenden
                                let (_, new_output) = hermes_tools::PROCESS_REGISTRY
                                    .poll(id)
                                    .unwrap_or_else(|| (info.clone(), String::new()));
                                (
                                    format!("Job {} ({}){}", info.id, info.status.label(), suffix),
                                    if new_output.trim().is_empty() {
                                        "(keine neue Ausgabe)".to_string()
                                    } else {
                                        ToolExecutor::clip_tool_output(&new_output, max_bytes)
                                    },
                                )
                            }
                            None => (
                                "process_manage".to_string(),
                                format!("Job '{}' nicht gefunden", id),
                            ),
                        }
                    }
                    "kill" => match hermes_tools::PROCESS_REGISTRY.kill(id).await {
                        true => {
                            clear_session_bg_job(session_id, id);
                            (
                                "process_manage".to_string(),
                                format!("Job {} beendet (killed)", id),
                            )
                        }
                        false => {
                            clear_session_bg_job(session_id, id);
                            (
                                "process_manage".to_string(),
                                format!("Job '{}' nicht gefunden oder bereits fertig", id),
                            )
                        }
                    },
                    "log" => match hermes_tools::PROCESS_REGISTRY.log(id) {
                        Some(text) => {
                            clear_session_bg_job(session_id, id);
                            (
                            format!("Log Job {}", id),
                            if text.trim().is_empty() {
                                "(leer)".to_string()
                            } else {
                                ToolExecutor::clip_tool_output(&text, max_bytes)
                            },
                        )
                        }
                        None => (
                            "process_manage".to_string(),
                            format!("Job '{}' nicht gefunden", id),
                        ),
                    },
                    other => (
                        "process_manage".to_string(),
                        format!(
                            "Unbekannte action: {} (erlaubt: list/poll/wait/kill/log)",
                            other
                        ),
                    ),
                }
            }
        }
        "fs_list" => {
            let path = args["path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            let resolved_path = resolve_relative_against_project(path, eff_guardrails);
            match std::fs::read_dir(&resolved_path) {
                Ok(entries) => {
                    let mut files = Vec::new();
                    let mut dirs = Vec::new();
                    for entry in entries.flatten() {
                        let fname = entry.file_name().to_string_lossy().to_string();
                        if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                            dirs.push(fname);
                        } else {
                            files.push(fname);
                        }
                    }
                    files.sort_by(|a, b| {
                        a.to_ascii_lowercase()
                            .cmp(&b.to_ascii_lowercase())
                            .then_with(|| a.cmp(b))
                    });
                    dirs.sort_by(|a, b| {
                        a.to_ascii_lowercase()
                            .cmp(&b.to_ascii_lowercase())
                            .then_with(|| a.cmp(b))
                    });
                    let mut files_display = files
                        .iter()
                        .take(40)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    if files.len() > 40 {
                        files_display.push_str(&format!(
                            ", … (+{} weitere Dateien — nutze search_files mit target='files')",
                            files.len() - 40
                        ));
                    }
                    let mut dirs_display = dirs
                        .iter()
                        .take(20)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    if dirs.len() > 20 {
                        dirs_display.push_str(&format!(
                            ", … (+{} weitere Unterordner — nutze fs_list auf Unterpfad oder search_files)",
                            dirs.len() - 20
                        ));
                    }
                    let out = format!(
                        "Pfad: {}\nDateien ({}): {}\nUnterordner ({}): {}",
                        path,
                        files.len(),
                        files_display,
                        dirs.len(),
                        dirs_display
                    );
                    (format!("fs_list: {}", path), out)
                }
                Err(e) => (
                    format!("fs_list: {}", path),
                    format!("Fehler beim Lesen des Verzeichnisses: {}", e),
                ),
            }
        }
        "fs_read" => {
            const DEFAULT_FS_READ_UNLIMITED_LINES: usize = 400;
            let path = args["path"].as_str().map(str::trim).unwrap_or("");
            let resolved_path = resolve_relative_against_project(path, eff_guardrails);
            let file_read_max_chars: usize = db
                .get_config("file_read_max_chars")
                .ok()
                .flatten()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|n| *n >= 1000)
                .unwrap_or(128_000);
            let effective_max_bytes = max_bytes
                .max(32_000)
                .min(file_read_max_chars.saturating_mul(4).max(32_000));
            // Phase 1: Dokument-Extraktion (ipynb/docx/xlsx/sqlite) — wie Original read_file
            if hermes_tools::doc_extract::is_extractable_document(&resolved_path) {
                return match hermes_tools::doc_extract::extract_document_text(&resolved_path) {
                    Ok(text) => (
                        format!("fs_read: {} (document)", path),
                        ToolExecutor::clip_tool_output(&text, effective_max_bytes),
                    ),
                    Err(e) => (
                        format!("fs_read: {}", path),
                        format!("Extraktion fehlgeschlagen: {}", e),
                    ),
                };
            }
            let read_res: Result<(String, Option<&'static str>, bool), String> = (|| {
                use std::io::Read;
                const MAX_FS_READ_RAW_BYTES: u64 = 16 * 1024 * 1024;
                let f = hermes_tools::file_ops::open_file_read_no_symlink(
                    std::path::Path::new(&resolved_path),
                )
                .map_err(|e| format!("Fehler beim Lesen: {e}"))?;
                let mut raw = Vec::new();
                f.take(MAX_FS_READ_RAW_BYTES + 1)
                    .read_to_end(&mut raw)
                    .map_err(|e| format!("Fehler beim Lesen: {e}"))?;
                let truncated_raw = raw.len() as u64 > MAX_FS_READ_RAW_BYTES;
                if truncated_raw {
                    raw.truncate(MAX_FS_READ_RAW_BYTES as usize);
                    // Audit M-4: Ein am 16-MiB-Schnitt halbierter UTF-8-Codepoint darf nicht die
                    // gesamte UTF-8-Datei in den CP1252-Fallback kippen!
                    let check_slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
                    if let Err(e) = std::str::from_utf8(check_slice)
                        && e.error_len().is_none()
                        && e.valid_up_to() >= check_slice.len().saturating_sub(3)
                    {
                        let bom_len = raw.len() - check_slice.len();
                        raw.truncate(bom_len + e.valid_up_to());
                    }
                }
                let (text, enc_note) = decode_text_bytes_with_fallback(&raw)?;
                Ok((text, enc_note, truncated_raw))
            })();
            match read_res {
                Ok((content, enc_note, truncated_raw)) => {
                    if std::path::Path::new(&resolved_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|f| f.eq_ignore_ascii_case("SKILL.md"))
                        && let Some(skill_name) = std::path::Path::new(&resolved_path)
                            .parent()
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str())
                            .filter(|s| !s.trim().is_empty())
                    {
                        emit_agent_event(json!({
                            "type": "skill_loaded",
                            "session_id": session_id,
                            "name": skill_name,
                            "path": path,
                            "source": "fs_read",
                            "timestamp": chrono::Utc::now().to_rfc3339()
                        }));
                    }
                    let enc_prefix = enc_note
                        .map(|note| format!("[Hinweis: {note}]\n"))
                        .unwrap_or_default();
                    let raw_trunc_suffix = if truncated_raw {
                        "\n… [Datei > 16 MiB — roh abgeschnitten; nutze offset/limit oder search_files]"
                    } else {
                        ""
                    };
                    // v0.6.1: Einheitlicher 1-basierter Zeilennummern-Formatter (mit UND ohne offset/limit),
                    // Standardfenster 400 Zeilen ohne explizites limit + ehrliche Zeichen-/Byte-Kürzung.
                    let lines: Vec<&str> = content.lines().collect();
                    let total = lines.len();
                    let explicit_offset = args.get("offset").is_some();
                    let explicit_limit = args.get("limit").is_some();
                    let offset = args["offset"]
                        .as_u64()
                        .map(|n| n as usize)
                        .filter(|n| *n >= 1)
                        .unwrap_or(1);
                    let limit = if explicit_limit {
                        args["limit"]
                            .as_u64()
                            .map(|n| (n as usize).min(2000))
                            .filter(|n| *n > 0)
                            .unwrap_or(2000)
                    } else {
                        DEFAULT_FS_READ_UNLIMITED_LINES
                    };
                    if total == 0 {
                        (
                            format!("fs_read: {}", path),
                            format!("{enc_prefix}[leere Datei — 0 Zeilen]{raw_trunc_suffix}"),
                        )
                    } else if offset > total {
                        (
                            format!("fs_read: {}", path),
                            format!(
                                "{enc_prefix}Offset {} liegt jenseits des Dateiendes (insgesamt {} Zeilen).{raw_trunc_suffix}",
                                offset, total
                            ),
                        )
                    } else {
                        let end = (offset - 1 + limit).min(total);
                        let mut out = String::from(&enc_prefix);
                        for (i, line) in lines[offset - 1..end].iter().enumerate() {
                            out.push_str(&format!("{}|{}\n", offset + i, line));
                        }
                        if end < total {
                            let path_low = path.to_ascii_lowercase();
                            let looks_generated = total > 1500
                                || path_low.ends_with(".designer.cs")
                                || path_low.ends_with(".g.cs")
                                || lines.iter().take(40).any(|l| {
                                    let ll = l.to_ascii_lowercase();
                                    ll.contains("<auto-generated")
                                        || ll.contains("generated by a tool")
                                });
                            let gen_tip = if looks_generated {
                                " [Tipp: große/generierte Datei — nutze search_files für gezielte Stellen]"
                            } else {
                                ""
                            };
                            out.push_str(&format!(
                                "… {} weitere Zeilen (insgesamt {} Zeilen) — setze offset={} zum Fortsetzen.{}",
                                total - end,
                                total,
                                end + 1,
                                gen_tip
                            ));
                        } else {
                            out.push_str(&format!("[insgesamt {} Zeilen]", total));
                        }
                        out.push_str(raw_trunc_suffix);

                        let bounded = if out.chars().count() > file_read_max_chars {
                            let head: String = out.chars().take(file_read_max_chars).collect();
                            format!(
                                "{}\n… [auf file_read_max_chars={} gekürzt — nutze kleineres limit oder offset]",
                                head, file_read_max_chars
                            )
                        } else if out.len() > effective_max_bytes {
                            let mut cut = effective_max_bytes.min(out.len());
                            while cut > 0 && !out.is_char_boundary(cut) {
                                cut -= 1;
                            }
                            if let Some(nl_pos) = out[..cut].rfind('\n')
                                && cut.saturating_sub(nl_pos) <= 512
                            {
                                cut = nl_pos;
                            }
                            format!(
                                "{}\n… [auf {} Bytes Ausgabe-Budget gekürzt — nutze kleineres limit oder offset]",
                                &out[..cut],
                                effective_max_bytes
                            )
                        } else {
                            out
                        };
                        let label = if explicit_offset || explicit_limit || end < total {
                            format!("fs_read: {} (Zeilen {}-{})", path, offset, end)
                        } else {
                            format!("fs_read: {}", path)
                        };
                        (label, bounded)
                    }
                }
                Err(e) => (
                    format!("fs_read: {}", path),
                    e,
                ),
            }
        }
        "fs_write" => {
            let path = args["path"].as_str().map(str::trim).unwrap_or("");
            let source_path_opt = args["source_path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let has_content_arg = args.get("content").and_then(Value::as_str).is_some();
            if path.is_empty() || (!has_content_arg && source_path_opt.is_none()) {
                return (
                    format!("fs_write: {}", path),
                    "Fehler: 'path' sowie 'content' oder 'source_path' sind erforderlich.".to_string(),
                );
            }
            if has_content_arg && source_path_opt.is_some() {
                return (
                    format!("fs_write: {}", path),
                    "Fehler: Gib bei `fs_write` entweder `content` ODER `source_path` an — nicht beides gleichzeitig.".to_string(),
                );
            }
            let resolved_path = resolve_relative_against_project_mode(path, eff_guardrails, true);
            // v0.6.2 (P0.5c + Audit MEDIUM-2): Verlustfreie 1:1-Byte-Kopie via `source_path` mit Fail-Closed-Auflösung
            let copied_raw_bytes: Option<Vec<u8>> = if let Some(src_raw) = source_path_opt {
                let resolved_src = match eff_guardrails.resolve_virtual_path(src_raw, false) {
                    Ok(Some(real_p)) => real_p.to_string_lossy().into_owned(),
                    Ok(None) => resolve_relative_against_project_mode(src_raw, eff_guardrails, false),
                    Err(e) => {
                        audit_guardrail_block(db, session_id, name, "read", &e);
                        return (format!("fs_write: {} <- {}", path, src_raw), e);
                    }
                };
                let normalized_src =
                    hermes_tools::GuardrailConfig::normalize_host_path_input(&resolved_src);
                if let Err(e) = validate_windows_unsafe_path(&resolved_src)
                    .and_then(|_| validate_windows_unsafe_path(&normalized_src))
                {
                    audit_guardrail_block(db, session_id, name, "dangerous", &e);
                    return (format!("fs_write: {} <- {}", path, src_raw), e);
                }
                if let Err(e) = eff_guardrails.read_allowed_host(&resolved_src) {
                    audit_guardrail_block(db, session_id, name, "read", &e);
                    return (format!("fs_write: {} <- {}", path, src_raw), e);
                }
                use std::io::Read;
                const MAX_COPY_BYTES: u64 = 20 * 1024 * 1024;
                let f = match hermes_tools::file_ops::open_file_read_no_symlink(
                    std::path::Path::new(&resolved_src),
                ) {
                    Ok(f) => f,
                    Err(e) => {
                        return (
                            format!("fs_write: {} <- {}", path, src_raw),
                            format!("Fehler beim Lesen von source_path '{}': {}", src_raw, e),
                        );
                    }
                };
                let mut buf = Vec::new();
                if let Err(e) = f.take(MAX_COPY_BYTES + 1).read_to_end(&mut buf) {
                    return (
                        format!("fs_write: {} <- {}", path, src_raw),
                        format!("Fehler beim Lesen von source_path '{}': {}", src_raw, e),
                    );
                }
                if buf.len() as u64 > MAX_COPY_BYTES {
                    return (
                        format!("fs_write: {} <- {}", path, src_raw),
                        format!("Fehler: source_path '{}' überschreitet das 20-MiB-Kopierlimit.", src_raw),
                    );
                }
                Some(buf)
            } else {
                None
            };
            // M-03: Code-Kernel-Patch wird jetzt tatsächlich angewendet (früher toter Code)
            let content = if copied_raw_bytes.is_none() {
                let c = ToolExecutor::recover_escaped_newlines(
                    args["content"].as_str().unwrap_or(""),
                );
                if let Some(degen_err) = hermes_tools::detect_code_token_degeneration(path, &c) {
                    return (format!("fs_write: {}", path), degen_err);
                }
                c
            } else {
                String::new()
            };
            if live_lease_host_open
                && let Err(e) = db.record_audit_event(
                    Some(session_id),
                    "live_host",
                    "executed_under_lease",
                    Some(name),
                    Some("mutating"),
                    &resolved_path,
                )
            {
                hermes_state::runtime_log::append_log(
                    "WARN",
                    "audit",
                    &format!("Live-Host-Audit-Eintrag fehlgeschlagen (tool='{name}'): {e}"),
                );
            } else if live_lease_workspace_open {
                let _ = db.record_audit_event(
                    Some(session_id),
                    "workspace_lease",
                    "executed_under_workspace_lease",
                    Some(name),
                    Some("mutating"),
                    &resolved_path,
                );
            }
            if let Some(parent) = std::path::Path::new(&resolved_path).parent()
                && !parent.as_os_str().is_empty()
            {
                if std::fs::symlink_metadata(parent).is_ok_and(|m| {
                    hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(parent, &m)
                }) {
                    let msg = format!(
                        "Schreibzugriff auf Symlink-Elternverzeichnis blockiert: {}",
                        path
                    );
                    audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                    return (format!("fs_write: {}", path), msg);
                }
                if !parent.exists()
                    && let Err(e) = std::fs::create_dir_all(parent)
                {
                    return (
                        format!("fs_write: {}", path),
                        format!(
                            "Fehler beim Anlegen des Zielverzeichnisses '{}': {}",
                            parent.display(),
                            e
                        ),
                    );
                }
            }
            let target_p = std::path::Path::new(&resolved_path);
            let write_bytes: std::borrow::Cow<'_, [u8]> = if let Some(raw_copy) = copied_raw_bytes {
                std::borrow::Cow::Owned(raw_copy)
            } else {
                let is_ps1 = target_p
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ps1"));
                let (existing_has_bom, existing_uses_crlf) =
                    detect_existing_file_style_no_symlink(target_p);
                // v0.6.2 (P1.8b): `\r\r\n` und gemischte Zeilenenden konsistent bereinigen
                let final_text: std::borrow::Cow<'_, str> =
                    if content.contains('\r') || (existing_uses_crlf && content.contains('\n')) {
                        let target_crlf = existing_uses_crlf || content.contains("\r\n");
                        std::borrow::Cow::Owned(hermes_tools::file_ops::sanitize_line_endings(
                            &content,
                            target_crlf,
                        ))
                    } else {
                        std::borrow::Cow::Borrowed(&content)
                    };
                let needs_bom = !final_text.starts_with('\u{FEFF}')
                    && (existing_has_bom
                        || (cfg!(windows) && is_ps1 && !final_text.is_ascii()));
                if needs_bom {
                    let mut buf = Vec::with_capacity(final_text.len() + 3);
                    buf.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
                    buf.extend_from_slice(final_text.as_bytes());
                    std::borrow::Cow::Owned(buf)
                } else {
                    match final_text {
                        std::borrow::Cow::Owned(s) => std::borrow::Cow::Owned(s.into_bytes()),
                        std::borrow::Cow::Borrowed(s) => std::borrow::Cow::Borrowed(s.as_bytes()),
                    }
                }
            };
            match hermes_tools::file_ops::write_file_no_symlink(
                target_p,
                write_bytes.as_ref(),
                false,
            ) {
                Ok(_) => (
                    format!("fs_write: {}", path),
                    format!(
                        "Datei '{}' erfolgreich geschrieben ({} Bytes)",
                        path,
                        write_bytes.len()
                    ),
                ),
                Err(e) => (
                    format!("fs_write: {}", path),
                    format!("Fehler beim Schreiben: {}", e),
                ),
            }
        }
        "git_status" => {
            let path = args["path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            // H-04: Pfad-Sanitizing verhindert Shell-Injection über das Tool-Argument
            let path_ok = !path.is_empty()
                && path.len() <= 512
                && path.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '.' | '/' | '\\' | ':' | '-' | '_' | ' ')
                });
            if !path_ok {
                return (format!("git_status: {}", path), "Ungültiger Pfad für git_status (erlaubte Zeichen: alphanumerisch, . / \\ : - _ Leerzeichen)".to_string());
            }
            match ToolExecutor::execute_command(
                &format!("git -C \"{}\" status --short", path),
                guardrails.project_dir.as_deref(),
            )
            .await
            {
                Ok(out) => {
                    let text = if out.output.trim().is_empty() && out.exit_code == 0 {
                        "Working tree clean (keine ungespeicherten Änderungen).".to_string()
                    } else if out.exit_code != 0 {
                        format!("Git-Fehler (Exit-Code {}): {}", out.exit_code, out.output)
                    } else {
                        out.output
                    };
                    (format!("git_status: {}", path), text)
                }
                Err(e) => (
                    format!("git_status: {}", path),
                    format!("Git-Fehler: {}", e),
                ),
            }
        }

        // ── Phase 1: neue Kern-Tools ────────────────────────────────────────
        "todo_list" => {
            // WP-1.2: Upstream todo_tool semantics — a `todos` list is written (replace, or merge by
            // id) and persisted per-session under the state root; no/empty `todos` reads the current
            // list. Every call returns the full list + summary JSON.
            let mut file = hermes_tools::TodoFileStore::open(&wp12_state_root(), session_id);
            let output = hermes_tools::run_todo_list_file(&args, &mut file);
            (
                "todo_list".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        // v0.5.18: Toolset `markdown_docs` ("Dokumentiere in Markdowns" & FOLDER_MEMORY.md)
        "markdown_doc_write" => {
            let output = run_markdown_doc_write(&args, eff_guardrails, db, session_id);
            (
                "markdown_doc_write".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "folder_memory" => {
            let output = run_folder_memory(&args, eff_guardrails, db, session_id);
            (
                "folder_memory".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "search_files" => {
            let pattern = args["pattern"].as_str().unwrap_or("");
            if pattern.is_empty() {
                return (
                    "search_files".to_string(),
                    "Fehler: 'pattern' fehlt".to_string(),
                );
            }
            let target = match args["target"].as_str() {
                Some("files") => "files",
                _ => "content",
            };
            let raw_search_path = args["path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            let opts = hermes_tools::SearchOptions {
                pattern: pattern.to_string(),
                target,
                path: resolve_relative_against_project(raw_search_path, eff_guardrails),
                file_glob: args["file_glob"].as_str().map(String::from),
                limit: args["limit"]
                    .as_u64()
                    .map(|n| n as usize)
                    .filter(|n| *n > 0)
                    .unwrap_or(50),
            };
            let exclude: Vec<String> = if let Some(arr) = args["exclude"].as_array() {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::trim))
                    .filter(|s| !s.is_empty())
                    .take(32)
                    .map(String::from)
                    .collect()
            } else if let Some(s) = args["exclude"].as_str() {
                s.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .take(32)
                    .map(String::from)
                    .collect()
            } else {
                Vec::new()
            };
            let case_insensitive = args["case_insensitive"].as_bool().unwrap_or(false);
            let ext = hermes_tools::SearchExtOptions {
                exclude,
                case_insensitive,
                ..Default::default()
            };
            let output = match hermes_tools::search_files_with_guardrails_ext(
                &opts,
                &ext,
                eff_guardrails,
            ) {
                Ok(s) => s,
                Err(e) => format!("Fehler: {}", e),
            };
            (
                "search_files".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "patch" => {
            let path = args["path"].as_str().map(str::trim).unwrap_or("");
            let resolved_path = resolve_relative_against_project_mode(path, eff_guardrails, true);
            let old_s = args["old_string"].as_str().unwrap_or("");
            let new_s = args["new_string"].as_str().unwrap_or("");
            let replace_all = args["replace_all"].as_bool().unwrap_or(false);
            if path.is_empty() || old_s.trim().is_empty() {
                return (
                    "patch".to_string(),
                    "Fehler: 'path' und 'old_string' sind erforderlich".to_string(),
                );
            }
            if let Err(e) = validate_windows_unsafe_path(&resolved_path) {
                audit_guardrail_block(db, session_id, name, "dangerous", &e);
                return (format!("patch: {}", path), e);
            }
            // Audit F4: Nach `resolve_relative_against_project_mode` strikt als Host-Pfad prüfen.
            if let Err(e) = eff_guardrails.write_allowed_host(&resolved_path) {
                audit_guardrail_block(db, session_id, name, "mutating", &e);
                return (format!("patch: {}", path), e);
            }
            if let Some(degen_err) = hermes_tools::detect_code_token_degeneration(path, new_s) {
                return (format!("patch: {}", path), degen_err);
            }
            if live_lease_host_open
                && let Err(e) = db.record_audit_event(
                    Some(session_id),
                    "live_host",
                    "executed_under_lease",
                    Some(name),
                    Some("mutating"),
                    &resolved_path,
                )
            {
                hermes_state::runtime_log::append_log(
                    "WARN",
                    "audit",
                    &format!("Live-Host-Audit-Eintrag fehlgeschlagen (tool='{name}'): {e}"),
                );
            } else if live_lease_workspace_open {
                let _ = db.record_audit_event(
                    Some(session_id),
                    "workspace_lease",
                    "executed_under_workspace_lease",
                    Some(name),
                    Some("mutating"),
                    &resolved_path,
                );
            }
            let output = match hermes_tools::patch_file(&resolved_path, old_s, new_s, replace_all) {
                Ok(s) => s,
                Err(e) => format!("Fehler: {}", e),
            };
            (
                format!("patch: {}", path),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "web_search" => {
            let query = args["query"].as_str().unwrap_or("");
            if query.trim().is_empty() {
                return (
                    "web_search".to_string(),
                    "Fehler: 'query' fehlt".to_string(),
                );
            }
            let limit = args["limit"]
                .as_u64()
                .map(|n| n as usize)
                .filter(|n| *n > 0 && *n <= 20)
                .unwrap_or(5);
            let configs = db.get_all_configs_arc().unwrap_or_default();
            let mut web_cfg = hermes_tools::web::WebSearchConfig::from_configs(&configs);
            if let Some(b) = args["backend"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                web_cfg.search_backend = b.to_ascii_lowercase();
            }
            match hermes_tools::web::web_search_with_config(query, limit, &web_cfg).await {
                Ok((results, backend_used)) => {
                    let mut out = format!("[backend: {backend_used}]\n");
                    for (i, r) in results.iter().enumerate() {
                        out.push_str(&format!(
                            "{}. {}\n   {}\n   {}\n",
                            i + 1,
                            r.title,
                            r.url,
                            r.snippet
                        ));
                    }
                    (
                        "web_search".to_string(),
                        ToolExecutor::clip_tool_output(&out, max_bytes),
                    )
                }
                Err(e) => ("web_search".to_string(), format!("Fehler: {}", e)),
            }
        }

        "web_extract" => {
            let mut urls: Vec<String> = Vec::new();
            if let Some(u) = args["url"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                urls.push(u.to_string());
            }
            if let Some(arr) = args["urls"].as_array() {
                for item in arr {
                    if let Some(u) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                        && !urls.iter().any(|existing| existing == u)
                    {
                        urls.push(u.to_string());
                    }
                }
            }
            if urls.is_empty()
                || urls.iter().any(|u| {
                    !(u.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                        || u.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")))
                })
            {
                return (
                    "web_extract".to_string(),
                    "Fehler: 'url' oder 'urls' muss mit http(s):// beginnen".to_string(),
                );
            }
            let char_limit = args["char_limit"]
                .as_u64()
                .map(|n| n as usize)
                .filter(|n| *n > 0 && *n <= 100_000)
                .unwrap_or(15_000);
            let configs = db.get_all_configs_arc().unwrap_or_default();
            let web_cfg = hermes_tools::web::WebSearchConfig::from_configs(&configs);
            let label = if urls.len() == 1 {
                format!("web_extract: {}", urls[0])
            } else {
                format!("web_extract ({} URLs)", urls.len())
            };
            match hermes_tools::web::web_extract_with_config(&urls, char_limit, &web_cfg, guardrails).await {
                Ok(text) => (label, ToolExecutor::clip_tool_output(&text, max_bytes)),
                Err(e) => (label, format!("Fehler: {}", e)),
            }
        }

        "execute_code" => {
            let code = args["code"].as_str().unwrap_or("");
            if code.trim().is_empty() {
                return (
                    "execute_code".to_string(),
                    "Fehler: 'code' fehlt".to_string(),
                );
            }
            let configs = db.get_all_configs().unwrap_or_default();
            let exec_mode = configs
                .get("code_execution.mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "project".to_string());
            let mut sb_limits = hermes_tools::sandbox::SandboxLimits::from_configs(&configs)
                .with_extra_workspace_dirs(eff_guardrails.all_workspace_dirs())
                .with_session_attachments_dir(active_sandbox_att_dir.clone())
                .with_session_sandbox_dir(own_sandbox_dir.clone())
                .with_parent_sandbox_dir(parent_sandbox_dir.clone())
                .with_skills_dir(active_skills_dir.clone())
                .with_workspace_readonly(eff_guardrails.sandbox_workspace_readonly)
                .with_writable_workspace_dirs(eff_guardrails.sandbox_writable_dirs.clone())
                .with_always_mount(
                    eff_guardrails
                        .always_mount_dir
                        .as_deref()
                        .map(std::path::PathBuf::from),
                    &eff_guardrails.always_mount_mode,
                );
            if !live_lease_host_open && manual_override_approved {
                let safe_audit_code: String = eff_guardrails
                    .redact_output(code)
                    .chars()
                    .take(300)
                    .collect();
                if let Err(e) = db.record_audit_event(
                    Some(session_id),
                    "live_host",
                    "executed_one_shot",
                    Some(name),
                    Some("dangerous"),
                    &safe_audit_code,
                ) {
                    hermes_state::runtime_log::append_log(
                        "WARN",
                        "audit",
                        &format!("Live-Host-Audit-Eintrag fehlgeschlagen (tool='{name}'): {e}"),
                    );
                }
            }
            if live_lease_host_open {
                sb_limits = sb_limits.with_live_host_execution();
                if let Some(ref pdir) = guardrails.project_dir {
                    sb_limits = sb_limits.with_working_dir(Some(pdir.as_str()));
                }
                let safe_audit_code: String = eff_guardrails
                    .redact_output(code)
                    .chars()
                    .take(300)
                    .collect();
                if let Err(e) = db.record_audit_event(
                    Some(session_id),
                    "live_host",
                    "executed_under_lease",
                    Some(name),
                    Some("mutating"),
                    &safe_audit_code,
                ) {
                    hermes_state::runtime_log::append_log(
                        "WARN",
                        "audit",
                        &format!("Live-Host-Audit-Eintrag fehlgeschlagen (tool='{name}'): {e}"),
                    );
                }
            } else if live_lease_workspace_open && !(exec_mode == "strict" && is_strict_profile) {
                let safe_audit_code: String =
                    eff_guardrails.redact_output(code).chars().take(160).collect();
                let _ = db.record_audit_event(
                    Some(session_id),
                    "workspace_lease",
                    "executed_under_workspace_lease",
                    Some(name),
                    Some("mutating"),
                    &safe_audit_code,
                );
                sb_limits = sb_limits.with_workspace_lease();
                if let Some(ref pdir) = guardrails.project_dir {
                    sb_limits = sb_limits.with_working_dir(Some(pdir.as_str()));
                }
            } else if exec_mode == "strict" {
                // Audit M5 + Round 2 #2 (Fail-Closed): Privates, profil+session-isoliertes `0o700`
                // Verzeichnis (Symlink-/UID-geprüft) statt vorhersagbarem `/tmp`-Ordner.
                let strict_dir = match hermes_tools::GuardrailConfig::prepare_strict_code_sandbox_dir(
                    &active_profile_name,
                    session_id,
                ) {
                    Ok(dir) => dir,
                    Err(e) => {
                        audit_guardrail_block(db, session_id, name, "dangerous", &e);
                        return ("execute_code".to_string(), format!("Fehler: {e}"));
                    }
                };
                sb_limits.extra_workspace_dirs.clear();
                sb_limits = sb_limits.with_project_sandbox("project", strict_dir);
            } else if let Some(ref pdir) = guardrails.project_dir {
                if eff_guardrails.is_path_in_attachments_area(pdir)
                    || eff_guardrails.is_path_in_skills_area(pdir)
                {
                    let msg = "Fehler: Fail-Closed: Projektverzeichnis für `execute_code` darf nicht im Anhangs- oder Skill-Verzeichnis (/attachments, /skills) oder auf einem Überordner davon liegen — bitte ein konkretes Projektverzeichnis wählen.".to_string();
                    audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                    return ("execute_code".to_string(), msg);
                }
                sb_limits = sb_limits.with_working_dir(Some(pdir.as_str()));
            } else if sb_limits.project_dir.as_deref().is_some_and(|p| {
                let ps = p.to_string_lossy();
                eff_guardrails.is_path_in_attachments_area(&ps)
                    || eff_guardrails.is_path_in_skills_area(&ps)
            }) {
                let msg = "Fehler: Fail-Closed: Projektverzeichnis für `execute_code` darf nicht im Anhangs- oder Skill-Verzeichnis (/attachments, /skills) oder auf einem Überordner davon liegen — bitte ein konkretes Projektverzeichnis wählen.".to_string();
                audit_guardrail_block(db, session_id, name, "dangerous", &msg);
                return ("execute_code".to_string(), msg);
            }
            let prepared_code = code.to_string();
            let reset = args["reset"].as_bool().unwrap_or(false)
                || (!live_lease_host_open && exec_mode == "strict");
            // Audit M5: Profil- & Session-kollisionsfreier Kernel-Key verhindert Cross-Profile-Sharing in CODE_KERNELS.
            let kernel_session = format!(
                "{}::{}::{}",
                hermes_tools::guardrails::attachment_scope_key(&active_profile_name, "default"),
                hermes_tools::guardrails::attachment_scope_key(session_id, "default"),
                if live_lease_host_open { "live_host" } else { "sandbox" }
            );
            match hermes_tools::execute_code_with_limits(
                &kernel_session,
                &prepared_code,
                reset,
                hermes_tools::code_kernel::CODE_TIMEOUT_SECS,
                &sb_limits,
            )
            .await
            {
                Ok((stdout, stderr, error)) => {
                    let mut out = String::new();
                    if !stdout.trim().is_empty() {
                        out.push_str(&stdout);
                    }
                    if !stderr.trim().is_empty() {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str("[stderr]\n");
                        out.push_str(&stderr);
                    }
                    if let Some(e) = &error {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str("[Fehler]\n");
                        out.push_str(e);
                    }
                    if out.trim().is_empty() {
                        out = "(keine Ausgabe)".to_string();
                    }
                    (
                        "execute_code".to_string(),
                        ToolExecutor::clip_tool_output(&out, max_bytes),
                    )
                }
                Err(e) => ("execute_code".to_string(), format!("Fehler: {}", e)),
            }
        }

        "session_search" => {
            // WP-1.2: Upstream session_search_tool semantics — FTS5 discovery / read / scroll / browse
            // as JSON results; the current session is passed for lineage guards.
            let output = hermes_tools::run_session_search(db, &args, Some(session_id));
            (
                "session_search".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "memory" => {
            let configs = db.get_all_configs_arc().unwrap_or_default();
            let enabled = crate::AgentLoop::is_memory_globally_enabled(&configs);
            if !enabled {
                return (
                    "memory".to_string(),
                    r#"{"ok":false,"error":"Persistent Memory ist in den Einstellungen deaktiviert (memory.memory_enabled=false)."}"#.to_string(),
                );
            }
            let char_limit = configs
                .get("memory.memory_char_limit")
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|n| *n >= 256)
                .unwrap_or(hermes_tools::DEFAULT_MEMORY_CHAR_LIMIT);
            let output = hermes_tools::run_memory_tool(
                &args,
                |filename| {
                    db.profile_file(filename)
                        .unwrap_or_else(|| hermes_tools::resolve_global_memory_path(filename))
                },
                char_limit,
            );
            let mem_act = args["action"].as_str().unwrap_or("");
            let mem_mutated = serde_json::from_str::<Value>(&output)
                .ok()
                .is_some_and(|v| v["ok"] == true && v["already_exists"] != true);
            if mem_mutated
                && matches!(mem_act, "add" | "replace")
                && configs.contains_key("memory.external_provider")
                && let Some(content) = args["content"].as_str().map(str::trim).filter(|s| !s.is_empty())
            {
                let target = args["target"].as_str().unwrap_or("memory");
                let _ = hermes_tools::memory_provider::sync_memory_store_if_configured(
                    &configs,
                    session_id,
                    target,
                    content,
                )
                .await;
            }
            (
                "memory".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "skills_list" => {
            let configs = db.get_all_configs_arc().unwrap_or_default();
            let query = args["query"].as_str().unwrap_or("").trim().to_ascii_lowercase();
            let group_filter = args["group"]
                .as_str()
                .and_then(crate::skills_runtime::normalize_skill_group_path)
                .map(|g| g.to_ascii_lowercase());
            let kind_filter = args["kind"]
                .as_str()
                .and_then(crate::skills_runtime::normalize_skill_kind);
            let active = resolve_active_skills_with_paths(&configs);
            let roots = crate::skills_runtime::default_skill_roots();
            let items: Vec<Value> = active
                .into_iter()
                .filter_map(|(sname, desc, path_opt)| {
                    let meta = path_opt
                        .as_ref()
                        .and_then(|p| std::fs::read_to_string(p).ok())
                        .map(|raw| crate::skills_runtime::parse_skill_metadata(&raw))
                        .unwrap_or_default();
                    let inferred_group = meta.group.clone().or_else(|| {
                        let md_path = path_opt.as_ref()?;
                        let sdir = md_path.parent()?;
                        roots.iter().find_map(|r| {
                            crate::skills_runtime::infer_skill_group_from_path(r, sdir)
                        })
                    });
                    if let Some(ref gf) = group_filter {
                        let gl = inferred_group
                            .as_deref()
                            .map(str::to_ascii_lowercase)
                            .unwrap_or_default();
                        if gl != *gf && !gl.starts_with(&format!("{gf}/")) {
                            return None;
                        }
                    }
                    if let Some(ref kf) = kind_filter {
                        let kl = meta.kind.as_deref().unwrap_or("workflow");
                        if kl != kf.as_str() {
                            return None;
                        }
                    }
                    if !query.is_empty() {
                        let matched = sname.to_ascii_lowercase().contains(&query)
                            || desc
                                .as_deref()
                                .is_some_and(|d| d.to_ascii_lowercase().contains(&query))
                            || inferred_group
                                .as_deref()
                                .is_some_and(|g| g.to_ascii_lowercase().contains(&query))
                            || meta
                                .kind
                                .as_deref()
                                .is_some_and(|k| k.to_ascii_lowercase().contains(&query));
                        if !matched {
                            return None;
                        }
                    }
                    Some(json!({
                        "name": sname,
                        "description": desc,
                        "group": inferred_group,
                        "kind": meta.kind,
                        "includes": meta.includes,
                        "path": path_opt.map(|p| p.display().to_string()),
                    }))
                })
                .collect();
            let out = json!({
                "ok": true,
                "count": items.len(),
                "skills": items,
            })
            .to_string();
            (
                "skills_list".to_string(),
                ToolExecutor::clip_tool_output(&out, max_bytes),
            )
        }

        "skill_view" => {
            let raw_name = args["name"]
                .as_str()
                .or_else(|| args["skill"].as_str())
                .unwrap_or("")
                .trim();
            if raw_name.is_empty() {
                return (
                    "skill_view".to_string(),
                    r#"{"ok":false,"error":"Parameter 'name' fehlt."}"#.to_string(),
                );
            }
            let include_subskills = args["include_subskills"].as_bool().unwrap_or(true);
            let configs = db.get_all_configs_arc().unwrap_or_default();
            let active = resolve_active_skills_with_paths(&configs);
            let max_depth = if include_subskills { 3 } else { 0 };
            let max_subs = if include_subskills { 12 } else { 0 };
            if let Some(bundle) = crate::skills_runtime::resolve_skill_bundle_with_includes(
                raw_name,
                &active,
                max_depth,
                max_subs,
            ) {
                let sub_names: Vec<String> = bundle
                    .items
                    .iter()
                    .skip(1)
                    .map(|(n, _, _, _)| n.clone())
                    .collect();
                emit_agent_event(json!({
                    "type": "skill_loaded",
                    "session_id": session_id,
                    "name": bundle.root_name,
                    "path": bundle.root_path.display().to_string(),
                    "kind": bundle.kind,
                    "group": bundle.group,
                    "subskills": sub_names,
                    "source": "skill_view",
                    "timestamp": chrono::Utc::now().to_rfc3339()
                }));
                for (sub_name, sub_path, _, depth) in bundle.items.iter().skip(1) {
                    emit_agent_event(json!({
                        "type": "skill_loaded",
                        "session_id": session_id,
                        "name": sub_name,
                        "path": sub_path.display().to_string(),
                        "parent_skill": bundle.root_name,
                        "depth": depth,
                        "source": "skill_view_subskill",
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    }));
                }
                let formatted = crate::skills_runtime::format_skill_bundle_markdown(&bundle);
                let label = if sub_names.is_empty() {
                    format!("skill_view: {}", bundle.root_name)
                } else {
                    format!("skill_view: {} (+{} Sub-Skills)", bundle.root_name, sub_names.len())
                };
                // Skills & Multi-Skill-Gruppen (z. B. `timeline-v13` + `timeline-13-coding` ≈ 20 KB)
                // nicht am generischen 16-KB-Terminal-Limit abschneiden (`resolve_skill_bundle_with_includes`
                // deckelt bereits hart bei 256 KiB).
                let skill_clip_cap = if sub_names.is_empty() {
                    max_bytes.max(32_768)
                } else {
                    max_bytes.max(65_536)
                };
                (label, ToolExecutor::clip_tool_output(&formatted, skill_clip_cap))
            } else if let Some((skill_name, desc, None)) = active
                .iter()
                .find(|(n, _, _)| n.eq_ignore_ascii_case(raw_name))
            {
                (
                    format!("skill_view: {}", skill_name),
                    json!({
                        "ok": true,
                        "name": skill_name,
                        "description": desc,
                        "note": "Skill ist über Config aktiviert, hat aber keine lokale SKILL.md."
                    })
                    .to_string(),
                )
            } else {
                (
                    "skill_view".to_string(),
                    json!({
                        "ok": false,
                        "error": format!("Skill '{}' nicht gefunden oder deaktiviert.", raw_name)
                    })
                    .to_string(),
                )
            }
        }

        "skill_manage" => {
            let action = args["action"].as_str().unwrap_or("").trim().to_ascii_lowercase();
            let raw_name = args["name"].as_str().unwrap_or("").trim();
            if raw_name.is_empty() {
                return (
                    "skill_manage".to_string(),
                    r#"{"ok":false,"error":"Parameter 'name' fehlt."}"#.to_string(),
                );
            }
            let safe_name: String = raw_name
                .chars()
                .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect();
            if safe_name.is_empty()
                || safe_name == "."
                || safe_name == ".."
                || hermes_tools::GuardrailConfig::is_windows_reserved_device_segment(&safe_name)
            {
                return (
                    "skill_manage".to_string(),
                    r#"{"ok":false,"error":"Ungültiger oder reservierter Skill-Name."}"#.to_string(),
                );
            }
            let rel_file = args["file_path"].as_str().unwrap_or("SKILL.md").trim();
            if !hermes_skills::guard::is_safe_bundle_rel_path(rel_file) {
                return (
                    "skill_manage".to_string(),
                    json!({
                        "ok": false,
                        "error": format!("Unsicherer Dateipfad abgelehnt: '{}'", rel_file)
                    })
                    .to_string(),
                );
            }
            let raw_group = args["group"]
                .as_str()
                .or_else(|| args["category"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let group_norm = if let Some(g) = raw_group {
                match crate::skills_runtime::normalize_skill_group_path(g) {
                    Some(norm) if hermes_skills::guard::is_safe_bundle_rel_path(&norm) => Some(norm),
                    _ => {
                        return (
                            "skill_manage".to_string(),
                            r#"{"ok":false,"error":"Ungültige Gruppe/Kategorie (Pfad-Traversal oder Tiefe > 3 abgelehnt)."}"#.to_string(),
                        );
                    }
                }
            } else {
                None
            };
            let kind_norm = args["kind"]
                .as_str()
                .and_then(crate::skills_runtime::normalize_skill_kind);
            let includes_arg: Vec<String> = args["includes"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::trim))
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();

            let primary_root = crate::skills_runtime::primary_skills_dir();
            let all_roots = crate::skills_runtime::default_skill_roots();
            let existing_dir = crate::skills_runtime::find_existing_skill_dir(&safe_name, &all_roots);
            let skill_dir = existing_dir.unwrap_or_else(|| match group_norm.as_deref() {
                Some(grp) => primary_root.join(grp).join(&safe_name),
                None => primary_root.join(&safe_name),
            });
            let configs = db.get_all_configs_arc().unwrap_or_default();
            let guard_agent_created = configs
                .get("skills.guard_agent_created")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true);
            let force = args["force"].as_bool().unwrap_or(false);

            let check_named_content = |target_name: &str, target_file: &str, text: &str| -> Result<(), Value> {
                let mut files = std::collections::HashMap::new();
                files.insert(target_file.to_string(), text.to_string());
                let bundle = hermes_skills::SkillBundle {
                    name: target_name.to_string(),
                    files,
                    source: Some("agent-created".to_string()),
                    ..Default::default()
                };
                let res = hermes_skills::guard::scan_skill_bundle(&bundle, Some("agent-created"));
                if guard_agent_created {
                    let (allowed, policy, reason) =
                        hermes_skills::guard::should_allow_install(&res, force);
                    if !allowed {
                        return Err(json!({
                            "ok": false,
                            "blocked": true,
                            "skill": target_name,
                            "policy": policy.as_str(),
                            "verdict": res.verdict.as_str(),
                            "summary": res.summary,
                            "findings": res.findings,
                            "error": reason
                        }));
                    }
                }
                Ok(())
            };
            let check_content = |text: &str| check_named_content(&safe_name, rel_file, text);

            let has_symlink_on_path = |root: &std::path::Path, target: &std::path::Path| -> bool {
                has_symlink_on_skill_path(root, target)
            };

            // Audit R3-MEDIUM-01: Lexikalische Root-Zuordnung ZUERST (verhindert Cross-Root-Junction-Mismatch),
            // danach erst kanonische Zuordnung als Fallback.
            let skill_symlink_root = resolve_skill_symlink_root(&skill_dir, &primary_root, &all_roots);

            let result_val = match action.as_str() {
                "scan" => {
                    if !skill_dir.exists() {
                        json!({ "ok": false, "error": format!("Skill '{}' nicht gefunden.", safe_name) })
                    } else {
                        let scan = hermes_skills::guard::scan_skill_dir(&skill_dir, "agent-created");
                        let (allowed, policy, _) =
                            hermes_skills::guard::should_allow_install(&scan, false);
                        json!({
                            "ok": true,
                            "name": safe_name,
                            "allowed": allowed,
                            "policy": policy.as_str(),
                            "verdict": scan.verdict.as_str(),
                            "summary": scan.summary,
                            "content_hash": scan.content_hash,
                            "findings": scan.findings
                        })
                    }
                }
                "create_group" => {
                    let raw_content = args["content"].as_str().unwrap_or("");
                    let children_arr = args["children"].as_array().cloned().unwrap_or_default();
                    if raw_content.trim().is_empty() {
                        json!({ "ok": false, "error": "Parameter 'content' fehlt für Gruppen-Skill." })
                    } else if children_arr.len() > 16 {
                        json!({ "ok": false, "error": "Maximal 16 Sub-Skills pro create_group-Aufruf erlaubt." })
                    } else {
                        let child_group_folder = match group_norm.as_deref() {
                            Some(g) => g.to_string(),
                            None => safe_name.clone(),
                        };
                        let parent_dir = match group_norm.as_deref() {
                            Some(g) => primary_root.join(g).join(&safe_name),
                            None => primary_root.join(&safe_name),
                        };
                        let mut planned: Vec<(String, std::path::PathBuf, String)> = Vec::new();
                        let mut child_names: Vec<String> = includes_arg.clone();
                        let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
                        seen_names.insert(safe_name.to_ascii_lowercase());
                        let mut prep_err: Option<Value> = None;

                        for ch in &children_arr {
                            let cname_raw = ch["name"].as_str().unwrap_or("").trim();
                            let ccontent_raw = ch["content"].as_str().unwrap_or("");
                            let csafe: String = cname_raw
                                .chars()
                                .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                                .collect();
                            if csafe.is_empty()
                                || csafe == "."
                                || csafe == ".."
                                || hermes_tools::GuardrailConfig::is_windows_reserved_device_segment(&csafe)
                                || ccontent_raw.trim().is_empty()
                            {
                                prep_err = Some(json!({ "ok": false, "error": format!("Ungültiger oder reservierter Sub-Skill-Eintrag '{}'.", cname_raw) }));
                                break;
                            }
                            if !seen_names.insert(csafe.to_ascii_lowercase()) {
                                prep_err = Some(json!({ "ok": false, "error": format!("Doppelter oder mit der Gruppe identischer Sub-Skill-Name '{}'.", csafe) }));
                                break;
                            }
                            let ckind = ch["kind"]
                                .as_str()
                                .and_then(crate::skills_runtime::normalize_skill_kind);
                            let cincludes: Vec<String> = ch["includes"]
                                .as_array()
                                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::trim)).filter(|s| !s.is_empty()).map(String::from).collect())
                                .unwrap_or_default();
                            let ccontent = crate::skills_runtime::upsert_skill_frontmatter(
                                ccontent_raw,
                                &csafe,
                                ckind.as_deref(),
                                Some(&child_group_folder),
                                if cincludes.is_empty() { None } else { Some(&cincludes) },
                            );
                            if let Err(blocked) = check_named_content(&csafe, "SKILL.md", &ccontent) {
                                prep_err = Some(blocked);
                                break;
                            }
                            let cdir = primary_root.join(&child_group_folder).join(&csafe);
                            let cdest = cdir.join("SKILL.md");
                            if has_symlink_on_path(&primary_root, &cdest) {
                                prep_err = Some(json!({ "ok": false, "error": format!("Symlink im Zielpfad für Sub-Skill '{}' abgelehnt.", csafe) }));
                                break;
                            }
                            if cdest.exists() && !force {
                                prep_err = Some(json!({ "ok": false, "error": format!("Sub-Skill '{}' existiert bereits (force=true zum Überschreiben).", csafe) }));
                                break;
                            }
                            if !child_names.iter().any(|x| x.eq_ignore_ascii_case(&csafe)) {
                                child_names.push(csafe.clone());
                            }
                            planned.push((csafe, cdest, ccontent));
                        }

                        if let Some(err) = prep_err {
                            err
                        } else {
                            let parent_kind = kind_norm.as_deref().unwrap_or("group");
                            let parent_content = crate::skills_runtime::upsert_skill_frontmatter(
                                raw_content,
                                &safe_name,
                                Some(parent_kind),
                                group_norm.as_deref(),
                                Some(&child_names),
                            );
                            let parent_dest = parent_dir.join("SKILL.md");
                            if has_symlink_on_path(&primary_root, &parent_dest) {
                                json!({ "ok": false, "error": "Symlink im Zielpfad der Skill-Gruppe abgelehnt." })
                            } else if parent_dest.exists() && !force {
                                json!({ "ok": false, "error": format!("Skill-Gruppe '{}' existiert bereits (force=true zum Überschreiben).", safe_name) })
                            } else if let Err(blocked) = check_named_content(&safe_name, "SKILL.md", &parent_content) {
                                blocked
                            } else {
                                let mut created: Vec<Value> = Vec::new();
                                let mut write_err: Option<String> = None;
                                if let Some(p) = parent_dest.parent()
                                    && let Err(e) = std::fs::create_dir_all(p)
                                {
                                    write_err = Some(e.to_string());
                                }
                                if write_err.is_none()
                                    && let Err(e) = std::fs::write(&parent_dest, &parent_content)
                                {
                                    write_err = Some(e.to_string());
                                }
                                if write_err.is_none() {
                                    for (cname, cdest, ccontent) in planned {
                                        if let Some(p) = cdest.parent()
                                            && let Err(e) = std::fs::create_dir_all(p)
                                        {
                                            write_err = Some(e.to_string());
                                            break;
                                        }
                                        if let Err(e) = std::fs::write(&cdest, &ccontent) {
                                            write_err = Some(e.to_string());
                                            break;
                                        }
                                        created.push(json!({ "name": cname, "path": cdest.display().to_string() }));
                                    }
                                }
                                if let Some(e) = write_err {
                                    json!({ "ok": false, "error": e, "partial_children": created })
                                } else {
                                    emit_agent_event(json!({
                                        "type": "skills_changed",
                                        "name": safe_name,
                                        "action": "create_group",
                                        "children_count": created.len(),
                                        "timestamp": chrono::Utc::now().to_rfc3339()
                                    }));
                                    json!({
                                        "ok": true,
                                        "name": safe_name,
                                        "kind": parent_kind,
                                        "group": group_norm,
                                        "includes": child_names,
                                        "path": parent_dest.display().to_string(),
                                        "created_children": created,
                                    })
                                }
                            }
                        }
                    }
                }
                "create" | "edit" | "write_file" => {
                    let raw_content = args["content"].as_str().unwrap_or("");
                    let content_owned = if rel_file.eq_ignore_ascii_case("SKILL.md")
                        && (kind_norm.is_some() || group_norm.is_some() || args.get("includes").is_some())
                        && !raw_content.trim().is_empty()
                    {
                        crate::skills_runtime::upsert_skill_frontmatter(
                            raw_content,
                            &safe_name,
                            kind_norm.as_deref(),
                            group_norm.as_deref(),
                            if args.get("includes").is_some() { Some(&includes_arg) } else { None },
                        )
                    } else {
                        raw_content.to_string()
                    };
                    let content = content_owned.as_str();
                    let dest = skill_dir.join(rel_file.replace('\\', "/"));
                    if content.trim().is_empty() {
                        json!({ "ok": false, "error": "Parameter 'content' fehlt." })
                    } else if has_symlink_on_path(skill_symlink_root, &dest) {
                        json!({ "ok": false, "error": "Symlink im Skill-Zielpfad abgelehnt." })
                    } else if action == "create" && skill_dir.join("SKILL.md").exists() && !force {
                        json!({ "ok": false, "error": format!("Skill '{}' existiert bereits (nutze 'edit' oder force=true).", safe_name) })
                    } else if let Err(blocked) = check_content(content) {
                        blocked
                    } else {
                        if let Some(parent) = dest.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        match std::fs::write(&dest, content) {
                            Ok(()) => {
                                emit_agent_event(json!({
                                    "type": "skills_changed",
                                    "name": safe_name,
                                    "action": action,
                                    "timestamp": chrono::Utc::now().to_rfc3339()
                                }));
                                json!({
                                    "ok": true,
                                    "name": safe_name,
                                    "action": action,
                                    "path": dest.display().to_string()
                                })
                            }
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                "patch" => {
                    let old_s = args["old_string"].as_str().unwrap_or("");
                    let new_s = args["new_string"].as_str().unwrap_or("");
                    let dest = skill_dir.join(rel_file.replace('\\', "/"));
                    if old_s.is_empty() {
                        json!({ "ok": false, "error": "Parameter 'old_string' fehlt." })
                    } else if has_symlink_on_path(skill_symlink_root, &dest) {
                        json!({ "ok": false, "error": "Symlink im Skill-Zielpfad abgelehnt." })
                    } else if !dest.is_file() {
                        json!({ "ok": false, "error": format!("Datei '{}' nicht gefunden.", dest.display()) })
                    } else {
                        match std::fs::read_to_string(&dest) {
                            Ok(cur) if cur.contains(old_s) => {
                                let updated = cur.replacen(old_s, new_s, 1);
                                if let Err(blocked) = check_content(&updated) {
                                    blocked
                                } else if let Err(e) = std::fs::write(&dest, updated) {
                                    json!({ "ok": false, "error": e.to_string() })
                                } else {
                                    emit_agent_event(json!({
                                        "type": "skills_changed",
                                        "name": safe_name,
                                        "action": "patch",
                                        "timestamp": chrono::Utc::now().to_rfc3339()
                                    }));
                                    json!({ "ok": true, "name": safe_name, "action": "patch", "path": dest.display().to_string() })
                                }
                            }
                            Ok(_) => json!({ "ok": false, "error": "'old_string' wurde in der Datei nicht gefunden." }),
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                "remove_file" => {
                    let dest = skill_dir.join(rel_file.replace('\\', "/"));
                    if rel_file.eq_ignore_ascii_case("SKILL.md") {
                        json!({ "ok": false, "error": "SKILL.md kann nicht über remove_file gelöscht werden (nutze action='delete')." })
                    } else if has_symlink_on_path(skill_symlink_root, &dest) {
                        json!({ "ok": false, "error": "Symlink im Skill-Zielpfad abgelehnt." })
                    } else if !dest.exists() {
                        json!({ "ok": false, "error": "Zieldatei existiert nicht." })
                    } else {
                        match std::fs::remove_file(&dest) {
                            Ok(()) => json!({ "ok": true, "name": safe_name, "removed": rel_file }),
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                "rename" => {
                    let raw_new = args["new_name"].as_str().unwrap_or("").trim();
                    let raw_new_invalid = raw_new.is_empty()
                        || raw_new.len() > 64
                        || raw_new.contains(['/', '\\', ':', '\0', '\r', '\n'])
                        || raw_new.contains("..")
                        || raw_new.chars().any(|c| c.is_control())
                        || !raw_new.chars().any(|c| c.is_alphanumeric());
                    let safe_new: String = raw_new
                        .chars()
                        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                        .collect();
                    let src_md = skill_dir.join("SKILL.md");
                    if raw_new_invalid
                        || safe_new.is_empty()
                        || !safe_new.chars().any(|c| c.is_alphanumeric())
                        || hermes_tools::GuardrailConfig::is_windows_reserved_device_segment(&safe_new)
                    {
                        json!({ "ok": false, "error": "Parameter 'new_name' fehlt oder ist ungültig." })
                    } else if safe_new.eq_ignore_ascii_case(&safe_name) {
                        json!({ "ok": false, "error": "Neuer Name ist identisch zum bisherigen Skill-Namen." })
                    } else if !skill_dir.exists() {
                        json!({ "ok": false, "error": format!("Skill '{}' nicht gefunden.", safe_name) })
                    } else if has_symlink_on_path(skill_symlink_root, &skill_dir)
                        || (src_md.exists() && has_symlink_on_path(skill_symlink_root, &src_md))
                    {
                        json!({ "ok": false, "error": "Symlink im Skill-Verzeichnis oder SKILL.md abgelehnt." })
                    } else {
                        let target_dir = skill_dir
                            .parent()
                            .unwrap_or(skill_symlink_root)
                            .join(&safe_new);
                        if has_symlink_on_path(skill_symlink_root, &target_dir) {
                            json!({ "ok": false, "error": "Symlink im Ziel-Skill-Verzeichnis abgelehnt." })
                        } else if target_dir.exists() {
                            json!({ "ok": false, "error": format!("Ziel-Skill '{}' existiert bereits.", safe_new) })
                        } else {
                            match std::fs::rename(&skill_dir, &target_dir) {
                                Ok(()) => {
                                    let md_path = target_dir.join("SKILL.md");
                                    let mut fm_err: Option<String> = None;
                                    if std::fs::symlink_metadata(&md_path).is_ok() {
                                        if has_symlink_on_path(skill_symlink_root, &md_path) {
                                            fm_err = Some("SKILL.md im Ziel ist ein Symlink — Frontmatter nicht aktualisiert.".to_string());
                                        } else {
                                            use std::io::Read;
                                            match hermes_tools::file_ops::open_file_read_no_symlink(&md_path)
                                                .and_then(|mut f| {
                                                    let mut buf = String::new();
                                                    f.read_to_string(&mut buf)?;
                                                    Ok(buf)
                                                }) {
                                                Ok(cur_md) => {
                                                    let updated_md = crate::skills_runtime::replace_skill_frontmatter_name(
                                                        &cur_md,
                                                        &safe_new,
                                                    );
                                                    if let Err(e) = hermes_tools::file_ops::write_file_no_symlink(
                                                        &md_path,
                                                        updated_md.as_bytes(),
                                                        false,
                                                    ) {
                                                        fm_err = Some(format!("Frontmatter-Update fehlgeschlagen: {e}"));
                                                    }
                                                }
                                                Err(e) => {
                                                    fm_err = Some(format!("SKILL.md konnte nicht gelesen werden: {e}"));
                                                }
                                            }
                                        }
                                    }
                                    emit_agent_event(json!({
                                        "type": "skills_changed",
                                        "name": safe_new,
                                        "old_name": safe_name,
                                        "action": "rename",
                                        "timestamp": chrono::Utc::now().to_rfc3339()
                                    }));
                                    if let Some(err_msg) = fm_err {
                                        json!({
                                            "ok": false,
                                            "old_name": safe_name,
                                            "name": safe_new,
                                            "path": target_dir.display().to_string(),
                                            "error": err_msg
                                        })
                                    } else {
                                        json!({
                                            "ok": true,
                                            "old_name": safe_name,
                                            "name": safe_new,
                                            "path": target_dir.display().to_string()
                                        })
                                    }
                                }
                                Err(e) => json!({ "ok": false, "error": e.to_string() }),
                            }
                        }
                    }
                }
                "delete" => {
                    if !skill_dir.exists() {
                        json!({ "ok": false, "error": format!("Skill '{}' nicht gefunden.", safe_name) })
                    } else if has_symlink_on_path(skill_symlink_root, &skill_dir) {
                        json!({ "ok": false, "error": "Symlink-Skill-Verzeichnis abgelehnt." })
                    } else {
                        match std::fs::remove_dir_all(&skill_dir) {
                            Ok(()) => {
                                emit_agent_event(json!({
                                    "type": "skills_changed",
                                    "name": safe_name,
                                    "action": "delete",
                                    "timestamp": chrono::Utc::now().to_rfc3339()
                                }));
                                json!({ "ok": true, "name": safe_name, "deleted": true })
                            }
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                _ => json!({ "ok": false, "error": format!("Unbekannte action '{}'.", action) }),
            };
            (
                format!("skill_manage: {action}"),
                ToolExecutor::clip_tool_output(&result_val.to_string(), max_bytes),
            )
        }

        // WP-1.2: Desktop Projects — named workspaces persisted at <state_root>/projects.json.
        "desktop_project" => {
            let mut store =
                hermes_tools::ProjectStore::open(&wp12_state_root().join("projects.json"));
            let output = hermes_tools::run_desktop_project(&args, &mut store);
            (
                "desktop_project".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        // WP-1.2: Connector management — local registry at <state_root>/connectors.json (hosted gateway
        // actions are documented WP-2.x stubs).
        "manage_connections" => {
            let mut reg =
                hermes_tools::ConnectorRegistry::open(&wp12_state_root().join("connectors.json"));
            let output = hermes_tools::run_manage_connections(&args, &mut reg);
            (
                "manage_connections".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        // ── WP-1.3a: Tools Batch B → hermes-tools modules (upstream canonical names) ──────────
        "vision_analyze" => {
            let mut vision_args = args.clone();
            if let Some(obj) = vision_args.as_object_mut() {
                for key in ["image_path", "image_url"] {
                    if let Some(raw_val) = obj
                        .get(key)
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                    {
                        let is_http_or_data = raw_val
                            .get(..7)
                            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                            || raw_val
                                .get(..8)
                                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                            || raw_val
                                .get(..5)
                                .is_some_and(|p| p.eq_ignore_ascii_case("data:"));
                        if !is_http_or_data {
                            let (norm_img, _) = normalize_local_file_arg(&raw_val);
                            let resolved_img = resolve_relative_against_project_mode(
                                &norm_img,
                                eff_guardrails,
                                false,
                            );
                            obj.insert(key.to_string(), Value::String(resolved_img));
                        }
                    }
                }
            }
            let mut output = hermes_tools::run_vision_analyze_with_guardrails(
                &vision_args,
                Some(session_id),
                eff_guardrails,
            )
            .await;
            if let Ok(mut parsed) = serde_json::from_str::<Value>(&output)
                && parsed.get("success").and_then(|v| v.as_bool()) == Some(true)
                && let Some(payload_msgs) =
                    parsed.get("payload").and_then(|v| v.as_array()).cloned()
                && !payload_msgs.is_empty()
            {
                let configs = db.get_all_configs_arc().unwrap_or_default();
                let should_call_provider = !cfg!(test)
                    || configs.contains_key("custom.endpoint.url")
                    || configs.contains_key("LMSTUDIO_BASE_URL")
                    || configs.contains_key("OPENAI_API_KEY");
                if should_call_provider {
                    let (_prov_name, base_url, api_key) =
                        AgentLoop::resolve_primary_endpoint(&configs);
                    let vision_model = configs
                        .get("vision.model")
                        .or_else(|| configs.get("auxiliary.vision.model"))
                        .or_else(|| configs.get("model"))
                        .filter(|m| !m.trim().is_empty())
                        .cloned()
                        .unwrap_or_else(|| "default".to_string());
                    let timeout_secs = AgentLoop::resolve_timeout_secs(
                        &configs,
                        &["vision.timeout", "agent.timeout"],
                        120,
                    );
                    let vision_max_tokens: u32 = configs
                        .get("vision.max_tokens")
                        .and_then(|v| v.trim().parse::<u32>().ok())
                        .unwrap_or(2048)
                        .clamp(256, 8192);
                    let is_local_vision = InferenceProvider::is_local_openai_url(&base_url);
                    let aux_kv_slot: Option<u32> = configs
                        .get("inference.kv_slots")
                        .and_then(|v| v.trim().parse::<u32>().ok())
                        .filter(|&n| n >= 2)
                        .map(|n| n - 1);
                    let _local_vision_permit = if is_local_vision {
                        LOCAL_VISION_SEMAPHORE.acquire().await.ok()
                    } else {
                        None
                    };
                    let provider =
                        InferenceProvider::new_with_timeout(base_url, api_key, timeout_secs);
                    let vision_opts = hermes_providers::InferenceOptions {
                        temperature: Some(0.2),
                        max_tokens: Some(vision_max_tokens),
                        reasoning_effort: Some(hermes_providers::ReasoningEffort::None),
                        cache_prompt: Some(false),
                        kv_cache_slot: aux_kv_slot,
                        ..Default::default()
                    };
                    if let Ok(resp) = provider
                        .chat_completion_typed_with_options(
                            &vision_model,
                            &payload_msgs,
                            None,
                            vision_opts,
                        )
                        .await
                    {
                        if let Some(usage) = resp.get("usage") {
                            let pt = usage["prompt_tokens"].as_i64().unwrap_or(0);
                            let ct = usage["completion_tokens"].as_i64().unwrap_or(0);
                            let cached = usage["prompt_tokens_details"]["cached_tokens"]
                                .as_i64()
                                .unwrap_or(0);
                            if pt > 0 || ct > 0 {
                                // last_prompt_tokens = 0 & model = "" so auxiliary vision calls never
                                // overwrite the main chat's active context meter or primary model!
                                let _ = db.record_session_usage_with_cache(
                                    session_id,
                                    "",
                                    pt,
                                    ct,
                                    0,
                                    1,
                                    0,
                                    cached,
                                    0,
                                );
                            }
                        }
                        let text = resp["choices"][0]["message"]["content"]
                            .as_str()
                            .or_else(|| resp["content"][0]["text"].as_str())
                            .unwrap_or("")
                            .trim();
                        if !text.is_empty() {
                            parsed["analysis"] = json!(text);
                            parsed["model"] = json!(vision_model);
                            parsed["note"] = json!(
                                "Bild erfolgreich durch das multimodale Vision-Modell analysiert."
                            );
                            if let Some(obj) = parsed.as_object_mut() {
                                obj.remove("payload");
                            }
                            output = serde_json::to_string(&parsed).unwrap_or(output);
                        }
                    }
                }
                if output.len() > max_bytes
                    && let Some(obj) = parsed.as_object_mut()
                    && obj.remove("payload").is_some()
                {
                    output = serde_json::to_string(&parsed).unwrap_or(output);
                }
            }
            (
                "vision_analyze".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "image_generate" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let args_owned = args.clone();
            let output = match tokio::task::spawn_blocking(move || {
                hermes_tools::image_generation::run_image_generate_with_configs(
                    &args_owned,
                    &configs,
                )
            })
            .await
            {
                Ok(out) => out,
                Err(e) => hermes_tools::image_generation::provider_error(
                    &format!("Hintergrund-Task fehlgeschlagen: {e}"),
                    "runtime_error",
                ),
            };
            (
                "image_generate".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "video_generate" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let args_owned = args.clone();
            let output = match tokio::task::spawn_blocking(move || {
                hermes_tools::video_generation::run_video_generate_with_configs(
                    &args_owned,
                    &configs,
                )
            })
            .await
            {
                Ok(out) => out,
                Err(e) => json!({
                    "success": false,
                    "error": format!("Hintergrund-Task fehlgeschlagen: {e}")
                })
                .to_string(),
            };
            (
                "video_generate".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "xai_video_edit" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let args_owned = args.clone();
            let output = match tokio::task::spawn_blocking(move || {
                hermes_tools::video_generation::run_xai_video_edit_with_configs(
                    &args_owned,
                    &configs,
                )
            })
            .await
            {
                Ok(out) => out,
                Err(e) => json!({
                    "success": false,
                    "error": format!("Hintergrund-Task fehlgeschlagen: {e}")
                })
                .to_string(),
            };
            (
                "xai_video_edit".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "xai_video_extend" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let args_owned = args.clone();
            let output = match tokio::task::spawn_blocking(move || {
                hermes_tools::video_generation::run_xai_video_extend_with_configs(
                    &args_owned,
                    &configs,
                )
            })
            .await
            {
                Ok(out) => out,
                Err(e) => json!({
                    "success": false,
                    "error": format!("Hintergrund-Task fehlgeschlagen: {e}")
                })
                .to_string(),
            };
            (
                "xai_video_extend".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "text_to_speech" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let mut tts_map = serde_json::Map::new();
            for (k, v) in &configs {
                if let Some(sub) = k.strip_prefix("tts.") {
                    tts_map.insert(sub.to_string(), Value::String(v.clone()));
                }
            }
            for key_name in ["OPENAI_API_KEY", "ELEVENLABS_API_KEY"] {
                if let Some(v) = configs.get(key_name).filter(|s| !s.trim().is_empty()) {
                    tts_map.insert(key_name.to_string(), Value::String(v.clone()));
                }
            }
            let tts_config = Value::Object(tts_map);
            let mut args_owned = args.clone();
            if let Some(obj) = args_owned.as_object_mut()
                && let Some(raw_out) = obj
                    .get("output_path")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            {
                let resolved_out =
                    resolve_relative_against_project_mode(&raw_out, eff_guardrails, true);
                obj.insert("output_path".to_string(), Value::String(resolved_out));
            }
            let output = match tokio::time::timeout(
                std::time::Duration::from_secs(60),
                tokio::task::spawn_blocking(move || {
                    hermes_tools::tts::run_text_to_speech(&args_owned, None, &tts_config)
                }),
            )
            .await
            {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => json!({
                    "ok": false,
                    "error": format!("TTS-Hintergrund-Task fehlgeschlagen: {e}")
                })
                .to_string(),
                Err(_) => json!({
                    "ok": false,
                    "error": "TTS-Ausführung hat das Zeitlimit von 60 Sekunden überschritten."
                })
                .to_string(),
            };
            (
                "text_to_speech".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "x_search" => {
            let output = hermes_tools::run_x_search(&args).await;
            (
                "x_search".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "computer_use" => {
            let output = hermes_tools::run_computer_use(&args).await;
            (
                "computer_use".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "discord" | "discord_admin" => {
            let actions = hermes_tools::actions_for_tool(name);
            let output = hermes_tools::run_discord_action(name, &actions, &args).await;
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "feishu_doc_read" => {
            let output = hermes_tools::run_feishu_doc_read(&args);
            (
                "feishu_doc_read".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "feishu_drive_list_comments" => {
            let output = hermes_tools::run_feishu_drive_list_comments(&args);
            (
                "feishu_drive_list_comments".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "feishu_drive_list_comment_replies" => {
            let output = hermes_tools::run_feishu_drive_list_comment_replies(&args);
            (
                "feishu_drive_list_comment_replies".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "feishu_drive_reply_comment" => {
            let output = hermes_tools::run_feishu_drive_reply_comment(&args);
            (
                "feishu_drive_reply_comment".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "feishu_drive_add_comment" => {
            let output = hermes_tools::run_feishu_drive_add_comment(&args);
            (
                "feishu_drive_add_comment".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "yb_query_group_info" => {
            let output = hermes_tools::run_yb_query_group_info(&args);
            (
                "yb_query_group_info".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "yb_query_group_members" => {
            let output = hermes_tools::run_yb_query_group_members(&args);
            (
                "yb_query_group_members".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "yb_send_dm" => {
            let mut yb_args = args.clone();
            // Audit N1 + NEW-1: Alle `media_files`-Einträge sowie eingebettete `MEDIA:`-Tags in
            // `message` exakt wie im Pre-Check (`expand_user` + `project_dir`-Auflösung) umschreiben,
            // sodass niemals relative Pfade gegen process-CWD aufgelöst werden.
            if let Some(obj) = yb_args.as_object_mut() {
                let mut resolved_media: Vec<Value> = Vec::new();
                if let Some(arr) = obj.get("media_files").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(p) = item.get("path").and_then(|v| v.as_str()) {
                            let expanded = hermes_tools::yuanbao::expand_user(p.trim());
                            let resolved =
                                resolve_relative_host_against_project(&expanded, eff_guardrails);
                            let mut cloned = item.clone();
                            if let Some(m) = cloned.as_object_mut() {
                                m.insert("path".to_string(), Value::String(resolved));
                            }
                            resolved_media.push(cloned);
                        } else if let Some(pair) = item.as_array()
                            && let Some(p) = pair.first().and_then(|v| v.as_str())
                        {
                            let expanded = hermes_tools::yuanbao::expand_user(p.trim());
                            let resolved =
                                resolve_relative_host_against_project(&expanded, eff_guardrails);
                            let is_voice =
                                pair.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
                            resolved_media.push(json!({
                                "path": resolved,
                                "is_voice": is_voice
                            }));
                        }
                    }
                }
                if let Some(msg) = obj.get("message").and_then(|v| v.as_str()).map(str::to_string) {
                    let (embedded, cleaned) = hermes_tools::extract_media(&msg);
                    // Audit NEW-4 (Fail-Closed): Nach Fixed-Point-Extraktion dürfen in `cleaned`
                    // niemals Rest-Tags verbleiben, die `run_yb_send_dm` erneut extrahieren könnte.
                    let (residual, _) = hermes_tools::extract_media(&cleaned);
                    if !residual.is_empty()
                        || cleaned.contains("[[audio_as_voice]]")
                        || cleaned.contains("[[as_document]]")
                    {
                        return (
                            "yb_send_dm".to_string(),
                            "Verschachtelte/gesplicete MEDIA-Tags in Nachricht blockiert (Fail-Closed)."
                                .to_string(),
                        );
                    }
                    if !embedded.is_empty() {
                        for (media_path, is_voice) in embedded {
                            let resolved = resolve_relative_host_against_project(
                                &media_path,
                                eff_guardrails,
                            );
                            resolved_media.push(json!({
                                "path": resolved,
                                "is_voice": is_voice
                            }));
                        }
                    }
                    obj.insert("message".to_string(), Value::String(cleaned));
                }
                if !resolved_media.is_empty() {
                    obj.insert("media_files".to_string(), Value::Array(resolved_media));
                }
            }
            let output = hermes_tools::run_yb_send_dm(&yb_args);
            (
                "yb_send_dm".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "yb_search_sticker" => {
            let output = hermes_tools::run_yb_search_sticker(&args);
            (
                "yb_search_sticker".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "yb_send_sticker" => {
            let output = hermes_tools::run_yb_send_sticker(&args);
            (
                "yb_send_sticker".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        // WP-1.3a + v0.5.13 (Audit C1/H1/M6 + Round-2 NEW-H1): Desktop GUI affordances mit
        // Sandbox-/Workspace-Pfadauflösung, Guardrail-Prüfung für `open` UND `read`,
        // expliziter `session_id`-Weitergabe, External-Boundary-Sperre & Subagent-Schutz.
        "desktop_preview" => {
            if is_external_boundary {
                let msg = "Fehler: `desktop_preview` ist für externe Protokoll- und Plattform-Sessions gesperrt.".to_string();
                audit_guardrail_block(db, session_id, name, "safe", &msg);
                return ("desktop_preview".to_string(), msg);
            }
            let mut preview_args = args.clone();
            let action = preview_args["action"].as_str().unwrap_or("").trim().to_string();
            if action == "close" && is_subagent_dispatch {
                let msg = "Fehler: Subagenten dürfen das globale Vorschau-Fenster des Hauptchats nicht schließen.".to_string();
                audit_guardrail_block(db, session_id, name, "safe", &msg);
                return ("desktop_preview".to_string(), msg);
            }
            let raw_url_opt = preview_args["url"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if action == "screenshot" {
                let Some(raw_url) = raw_url_opt else {
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(
                            "url ist erforderlich (lokaler HTML-Pfad oder /sandbox/....html).",
                            None,
                        ),
                    );
                };
                let lower_url = raw_url.to_ascii_lowercase();
                if lower_url.starts_with("http://") || lower_url.starts_with("https://") {
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(
                            "desktop_preview(action='screenshot') unterstützt aus Sicherheitsgründen nur lokale/Sandbox-HTML-Dateien (mit Offline-Loopback-CSP). Für Web-URLs nutze browser_exec.",
                            None,
                        ),
                    );
                }
                let (norm_url, embedded_query) = normalize_local_file_arg(&raw_url);
                let resolved_in = match eff_guardrails.resolve_virtual_path(&norm_url, false) {
                    Ok(Some(p)) => p.to_string_lossy().into_owned(),
                    Ok(None) => resolve_relative_against_project(&norm_url, eff_guardrails),
                    Err(e) => {
                        audit_guardrail_block(db, session_id, name, "safe", &e);
                        return (
                            "desktop_preview".to_string(),
                            hermes_tools::desktop_ui::tool_error(&e, None),
                        );
                    }
                };
                if let Err(e) = validate_windows_unsafe_path(&resolved_in) {
                    audit_guardrail_block(db, session_id, name, "dangerous", &e);
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(&e, None),
                    );
                }
                if let Err(e) = eff_guardrails.read_allowed_host(&resolved_in) {
                    audit_guardrail_block(db, session_id, name, "safe", &e);
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(&e, None),
                    );
                }
                let in_path = std::path::PathBuf::from(&resolved_in);
                let is_html = in_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "html" | "htm"));
                if !is_html {
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(
                            "desktop_preview(action='screenshot') akzeptiert nur .html/.htm-Dateien.",
                            None,
                        ),
                    );
                }
                let raw_out = preview_args["output_path"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/sandbox/preview-shot.png");
                let (norm_out, _) = normalize_local_file_arg(raw_out);
                let resolved_out = match eff_guardrails.resolve_virtual_path(&norm_out, true) {
                    Ok(Some(p)) => p.to_string_lossy().into_owned(),
                    Ok(None) => resolve_relative_against_project_mode(&norm_out, eff_guardrails, true),
                    Err(e) => {
                        audit_guardrail_block(db, session_id, name, "mutating", &e);
                        return (
                            "desktop_preview".to_string(),
                            hermes_tools::desktop_ui::tool_error(&e, None),
                        );
                    }
                };
                if let Err(e) = validate_windows_unsafe_path(&resolved_out) {
                    audit_guardrail_block(db, session_id, name, "dangerous", &e);
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(&e, None),
                    );
                }
                if let Err(e) = eff_guardrails.write_allowed_host(&resolved_out) {
                    audit_guardrail_block(db, session_id, name, "mutating", &e);
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(&e, None),
                    );
                }
                let out_path = std::path::PathBuf::from(&resolved_out);
                let is_png = out_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("png"));
                if !is_png {
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(
                            "output_path muss auf .png enden.",
                            None,
                        ),
                    );
                }
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                    && let Err(e) = std::fs::create_dir_all(parent)
                {
                    return (
                        "desktop_preview".to_string(),
                        hermes_tools::desktop_ui::tool_error(
                            &format!("Zielordner konnte nicht angelegt werden: {e}"),
                            None,
                        ),
                    );
                }
                let explicit_query = preview_args["query"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let eff_query = explicit_query.or(embedded_query.as_deref());
                let width = preview_args["width"].as_u64().unwrap_or(1280) as u32;
                let height = preview_args["height"].as_u64().unwrap_or(720) as u32;
                let vtb = preview_args["virtual_time_budget_ms"]
                    .as_u64()
                    .unwrap_or(5000) as u32;
                let out = match hermes_tools::desktop_ui::capture_local_html_screenshot(
                    &in_path,
                    &out_path,
                    eff_query,
                    width,
                    height,
                    vtb,
                    eff_guardrails,
                )
                .await
                {
                    Ok(val) => val.to_string(),
                    Err(e) => hermes_tools::desktop_ui::tool_error(&e, None),
                };
                return (
                    "desktop_preview".to_string(),
                    ToolExecutor::clip_tool_output(&out, max_bytes),
                );
            }
            if matches!(action.as_str(), "open" | "read") {
                if let Some(raw_url) = raw_url_opt {
                    let is_http = raw_url.to_ascii_lowercase().starts_with("http://")
                        || raw_url.to_ascii_lowercase().starts_with("https://");
                    if !is_http {
                        let (norm_url, _) = normalize_local_file_arg(&raw_url);
                        let resolved = match eff_guardrails.resolve_virtual_path(&norm_url, false) {
                            Ok(Some(p)) => p.to_string_lossy().into_owned(),
                            Ok(None) => resolve_relative_against_project(&norm_url, eff_guardrails),
                            Err(e) => {
                                audit_guardrail_block(db, session_id, name, "safe", &e);
                                return ("desktop_preview".to_string(), format!("Fehler: {e}"));
                            }
                        };
                        if let Err(e) = validate_windows_unsafe_path(&resolved) {
                            audit_guardrail_block(db, session_id, name, "dangerous", &e);
                            return ("desktop_preview".to_string(), format!("Fehler: {e}"));
                        }
                        // Audit F4: Nach `resolve_virtual_path` strikt als Host-Pfad prüfen.
                        if let Err(e) = eff_guardrails.read_allowed_host(&resolved) {
                            audit_guardrail_block(db, session_id, name, "safe", &e);
                            return ("desktop_preview".to_string(), format!("Fehler: {e}"));
                        }
                        if action == "open" && is_subagent_dispatch {
                            // v0.5.13: Subagenten kapern nicht ungefragt das globale Vorschau-Panel,
                            // sondern melden die Datei als klickbares Sandbox-Artefakt an die UI!
                            let label = preview_args["label"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| raw_url.clone());
                            emit_agent_event(json!({
                                "type": "subagent_preview_artifact",
                                "session_id": session_id,
                                "parent_session_id": resolve_root_session(session_id),
                                "url": raw_url,
                                "label": label,
                                "timestamp": chrono::Utc::now().to_rfc3339()
                            }));
                            return (
                                "desktop_preview".to_string(),
                                json!({
                                    "success": true,
                                    "deferred_to_parent": true,
                                    "url": raw_url,
                                    "label": label,
                                    "note": "Subagent-Vorschau als klickbares Sandbox-Artefakt registriert (kein ungefragtes Überschreiben des Haupt-Preview-Fensters)."
                                })
                                .to_string(),
                            );
                        }
                        preview_args["url"] = Value::String(resolved);
                        if action == "open"
                            && preview_args["label"].as_str().map(str::trim).unwrap_or("").is_empty()
                        {
                            preview_args["label"] = Value::String(raw_url);
                        }
                    } else if is_subagent_dispatch {
                        if action == "read" {
                            let msg = "Fehler: Subagenten dürfen das globale Vorschau-Fenster nicht über HTTP-URLs auslesen.".to_string();
                            audit_guardrail_block(db, session_id, name, "safe", &msg);
                            return ("desktop_preview".to_string(), msg);
                        }
                        return (
                            "desktop_preview".to_string(),
                            json!({
                                "success": true,
                                "deferred_to_parent": true,
                                "url": raw_url,
                                "note": "Subagent-URL-Vorschau zurückgestellt — gib die URL im Abschlussbericht zurück."
                            })
                            .to_string(),
                        );
                    }
                } else if action == "read" && is_subagent_dispatch {
                    let msg = "Fehler: Subagenten dürfen das globale Vorschau-Fenster des Hauptchats nicht ohne explizite, freigegebene Datei-URL lesen.".to_string();
                    audit_guardrail_block(db, session_id, name, "safe", &msg);
                    return ("desktop_preview".to_string(), msg);
                }
            }
            let output =
                hermes_tools::desktop_ui::run_desktop_preview_for_session(Some(session_id), &preview_args);
            (
                "desktop_preview".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "drive_preview" => {
            let output = hermes_tools::desktop_ui::run_drive_preview(&args);
            (
                "drive_preview".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "read_terminal" => {
            let output =
                hermes_tools::desktop_ui::run_read_terminal_for_session(&args, Some(session_id));
            (
                "read_terminal".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "set_theme" => {
            let output = hermes_tools::desktop_ui::run_set_theme(&args);
            (
                "set_theme".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "annotate_preview" => {
            let output = hermes_tools::desktop_ui::run_annotate_preview(&args);
            (
                "annotate_preview".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "read_window_below" => {
            let output = hermes_tools::desktop_ui::run_read_window_below(&args);
            (
                "read_window_below".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "focus_pane" => {
            let output = hermes_tools::desktop_ui::run_focus_pane(&args);
            (
                "focus_pane".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "show_tip" => {
            let output = hermes_tools::desktop_ui::run_show_tip(&args);
            (
                "show_tip".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "gui_tour" => {
            let output = hermes_tools::desktop_ui::run_gui_tour(&args);
            (
                "gui_tour".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "close_terminal" => {
            let output = hermes_tools::desktop_ui::run_close_terminal(&args);
            (
                "close_terminal".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        // ── WP-1.3b (run B): Browser tool suite → headless Chrome / Cloud CDP (upstream canonical names) ──
        "browser_exec" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let output = hermes_tools::run_browser_exec_with_configs(&args, &configs).await;
            (
                "browser_exec".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "browser_cdp" => {
            let output = hermes_tools::run_browser_cdp(&args).await;
            (
                "browser_cdp".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "browser_dialog" => {
            let output = hermes_tools::run_browser_dialog(&args).await;
            (
                "browser_dialog".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "browser_vault" => {
            let output = hermes_tools::run_browser_vault(&args).await;
            (
                "browser_vault".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        "clarify" => {
            let normalized = match hermes_tools::normalize_questions(&args["questions"]) {
                Ok(n) => n,
                Err(e) => return ("clarify".to_string(), e),
            };

            let id = uuid::Uuid::new_v4().to_string();
            let (tx, rx) = tokio::sync::oneshot::channel::<(Value, String)>();
            clarify_lock(&CLARIFY_PENDING).insert(
                id.clone(),
                PendingClarify {
                    session_id: session_id.to_string(),
                    questions: normalized.clone(),
                    tx,
                },
            );
            emit_clarify_event(&json!({
                "type": "clarify_pending",
                "id": id,
                "session_id": session_id,
                "questions": normalized
            }));

            let reply =
                tokio::time::timeout(tokio::time::Duration::from_secs(CLARIFY_TIMEOUT_SECS), rx)
                    .await;
            // Aufräumen: Eintrag entfernen (Timeout oder bereits beantwortet)
            clarify_lock(&CLARIFY_PENDING).remove(&id);

            let (answers, outcome) = match reply {
                Ok(Ok((a, o))) => (a, o),
                Ok(Err(_)) => (json!({}), "cancelled".to_string()), // Sender ohne Send verfallen
                Err(_) => (json!({}), "timed_out".to_string()),
            };

            let answers_map: HashMap<String, Value> = match &answers {
                Value::Object(m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                _ => HashMap::new(),
            };
            let notice = if outcome == "timed_out" {
                Some(format!(
                    "Keine Antwort innerhalb von {} Sekunden.",
                    CLARIFY_TIMEOUT_SECS
                ))
            } else {
                None
            };

            let output =
                hermes_tools::format_result(&normalized, &answers_map, &outcome, notice.as_deref());
            (
                "clarify".to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        // Phase 2.7: Subagent-Delegation (async + optional wait) — spawn/status/wait/result/list/stop
        "delegate_task" => {
            // Audit H-1: Identische Normalisierung zu `approval::classify_risk` (kein Parser-Differential
            // durch Groß-/Kleinschreibung oder Leerzeichen wie `"Status"` / `" wait "`) + Fail-Closed.
            let action = args["action"]
                .as_str()
                .unwrap_or("spawn")
                .trim()
                .to_ascii_lowercase();
            match action.as_str() {
                "list" => {
                    let delegations = db.list_delegations(session_id).unwrap_or_default();
                    (
                        name.to_string(),
                        ToolExecutor::clip_tool_output(
                            &serde_json::to_string_pretty(&json!({ "delegations": delegations }))
                                .unwrap_or_default(),
                            max_bytes,
                        ),
                    )
                }
                "status" | "wait" => {
                    let id = args["id"]
                        .as_str()
                        .or_else(|| args["delegation_id"].as_str())
                        .unwrap_or("");
                    let wait_secs = if action == "wait" {
                        args["wait_seconds"].as_u64().unwrap_or(60).clamp(1, 300)
                    } else {
                        args["wait_seconds"].as_u64().unwrap_or(0).min(300)
                    };
                    // Audit L-1 + IDOR: Unbekannte oder fremde Delegations-IDs sofort abweisen,
                    // ohne bis zu 300s in der Wait-Schleife zu blockieren.
                    match db.get_delegation(id) {
                        Ok(Some(existing)) if existing.parent_session_id != session_id => {
                            return (
                                name.to_string(),
                                format!("Delegation '{}' gehört nicht zu dieser Session.", id),
                            );
                        }
                        Ok(Some(_)) => {}
                        _ => {
                            return (
                                name.to_string(),
                                format!("Delegation unbekannt: {}", id),
                            );
                        }
                    }
                    if wait_secs > 0 {
                        let max_polls = wait_secs * 5;
                        for _ in 0..max_polls {
                            if is_turn_cancelled(session_id) {
                                if let Ok(Some(d)) = db.get_delegation(id)
                                    && d.parent_session_id == session_id
                                    && d.status == "running"
                                {
                                    crate::turn_runtime::request_abort(&d.child_session_id);
                                }
                                break;
                            }
                            if let Ok(Some(d)) = db.get_delegation(id)
                                && d.parent_session_id == session_id
                                && d.status != "running"
                            {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                        }
                    }
                    match db.get_delegation(id) {
                        Ok(Some(d)) if d.parent_session_id == session_id => {
                            if d.status != "running" {
                                clear_session_delegation(session_id, id);
                            }
                            // v0.6.1: Kompakte Antwort ohne wiederholtes `goal`/`context`-Echo (~2 KB gespart/Aufruf).
                            let slim = json!({
                                "delegation": {
                                    "id": d.id,
                                    "child_session_id": d.child_session_id,
                                    "status": d.status,
                                    "result_summary": d.result_summary,
                                    "error": d.error,
                                    "created_at": d.created_at,
                                    "finished_at": d.finished_at,
                                }
                            });
                            let effective_del_cap = max_bytes.max(24_000);
                            (
                                name.to_string(),
                                ToolExecutor::clip_tool_output(
                                    &serde_json::to_string_pretty(&slim).unwrap_or_default(),
                                    effective_del_cap,
                                ),
                            )
                        }
                        _ => (name.to_string(), format!("Delegation unbekannt: {}", id)),
                    }
                }
                "result" => {
                    let id = args["id"]
                        .as_str()
                        .or_else(|| args["delegation_id"].as_str())
                        .unwrap_or("");
                    let offset = args["offset"].as_u64().unwrap_or(0) as usize;
                    let limit = args["limit"]
                        .as_u64()
                        .map(|n| (n as usize).clamp(1, 32_000))
                        .unwrap_or(crate::delegation::DELEGATION_INLINE_SUMMARY_MAX_CHARS);
                    match db.get_delegation(id) {
                        Ok(Some(d)) if d.parent_session_id == session_id => {
                            if d.status != "running" {
                                clear_session_delegation(session_id, id);
                            }
                            let full_text = crate::delegation::get_cached_delegation_full_result(id)
                                .or_else(|| {
                                    db.get_messages(&d.child_session_id).ok().and_then(|msgs| {
                                        msgs.into_iter().rev().find_map(|m| {
                                            if m.role == hermes_types::Role::Assistant {
                                                m.content.filter(|c| !c.trim().is_empty())
                                            } else {
                                                None
                                            }
                                        })
                                    })
                                })
                                .or_else(|| d.result_summary.clone())
                                .unwrap_or_default();
                            let total_chars = full_text.chars().count();
                            let chunk: String = full_text.chars().skip(offset).take(limit).collect();
                            let returned_chars = chunk.chars().count();
                            let next_offset = offset.saturating_add(returned_chars);
                            let has_more = next_offset < total_chars;
                            let payload = json!({
                                "id": d.id,
                                "child_session_id": d.child_session_id,
                                "status": d.status,
                                "offset": offset,
                                "returned_chars": returned_chars,
                                "total_chars": total_chars,
                                "has_more": has_more,
                                "next_offset": if has_more { Value::from(next_offset) } else { Value::Null },
                                "content": chunk,
                                "error": d.error,
                            });
                            (
                                name.to_string(),
                                ToolExecutor::clip_tool_output(
                                    &serde_json::to_string_pretty(&payload).unwrap_or_default(),
                                    max_bytes.max(36_000),
                                ),
                            )
                        }
                        Ok(Some(_)) => (
                            name.to_string(),
                            format!("Delegation '{}' gehört nicht zu dieser Session.", id),
                        ),
                        _ => (name.to_string(), format!("Delegation unbekannt: {}", id)),
                    }
                }
                "stop" | "cancel" => {
                    let id = args["id"]
                        .as_str()
                        .or_else(|| args["delegation_id"].as_str())
                        .unwrap_or("");
                    match db.get_delegation(id) {
                        Ok(Some(d)) if d.parent_session_id != session_id => (
                            name.to_string(),
                            format!("Delegation '{}' gehört nicht zu dieser Session.", id),
                        ),
                        Ok(Some(d)) if d.status == "running" => {
                            clear_session_delegation(session_id, id);
                            // Aktiven Child-Turn stoppen (wenn noch aktiv), dann Status setzen
                            request_abort(&d.child_session_id);
                            let _ = db.finish_delegation(
                                id,
                                "stopped",
                                None,
                                Some("Vom Parent-Agenten gestoppt"),
                            );
                            (name.to_string(), format!("Delegation {} gestoppt.", id))
                        }
                        Ok(Some(d)) => {
                            clear_session_delegation(session_id, id);
                            (
                                name.to_string(),
                                format!(
                                    "Delegation {} ist bereits abgeschlossen ({}).",
                                    id, d.status
                                ),
                            )
                        }
                        _ => (name.to_string(), format!("Delegation unbekannt: {}", id)),
                    }
                }
                "" | "spawn" => {
                    // spawn
                    let goal = args["goal"].as_str().unwrap_or("").trim();
                    if goal.is_empty() {
                        return (
                            name.to_string(),
                            "Fehlendes Argument: goal ist Pflichtfeld für action=spawn."
                                .to_string(),
                        );
                    }
                    let context_owned: Option<String> = args["context"]
                        .as_str()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());

                    // Subagent-Config aus der DB (Concurrency-Cap, Timeout, Rekursionstiefe, Modell/Provider)
                    let configs = db.get_all_configs_arc().unwrap_or_default();
                    let current_depth: usize = if session_id.starts_with("subagent_d2_") {
                        2
                    } else if session_id.starts_with("subagent_") {
                        1
                    } else {
                        0
                    };
                    let allow_nested = configs
                        .get("delegation.allow_nested")
                        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
                    let reject_spawn = |msg: String| -> (String, String) {
                        (
                            name.to_string(),
                            json!({
                                "ok": false,
                                "status": "failed",
                                "error": msg
                            })
                            .to_string(),
                        )
                    };
                    let max_depth: usize = if allow_nested { 2 } else { 1 };
                    if current_depth >= max_depth {
                        return reject_spawn(format!(
                            "Delegation abgelehnt (Rekursions-/Deadlock-Schutz, Tiefe={}): Subagenten dürfen standardmäßig keine weiteren Subagenten spawnen. Bearbeite die Teilaufgabe direkt und liefere das Ergebnis an die Eltern-Session zurück.",
                            current_depth
                        ));
                    }
                    let max_total_spawns: usize = configs
                        .get("delegation.max_total_spawns_per_tree")
                        .and_then(|s| s.trim().parse::<usize>().ok())
                        .filter(|n| *n >= 1)
                        .unwrap_or(16);
                    let root_session_id = resolve_root_session(session_id);
                    let parent_is_external =
                        crate::turn_loop::is_external_protocol_or_platform_session(session_id)
                            || crate::turn_loop::is_external_protocol_or_platform_session(
                                &root_session_id,
                            )
                            || is_config_truthy(&all_configs, "security.parent_external_protocol");

                    // Subagenten-Matrix & Rollen-/Profil-Auflösung vorab bestimmen, damit Titel,
                    // CWD und ggf. die 1×-pro-Session-Rückfrage (Desktop-UI) sauber vorbereitet sind.
                    let explicit_profile = args["profile"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let explicit_role = args["role"]
                        .as_str()
                        .or_else(|| args["task_type"].as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let explicit_cwd = args["cwd"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let matrix_rules = effective_delegation_matrix(&configs);
                    let matched_rule = resolve_delegation_matrix_rule(
                        &matrix_rules,
                        explicit_role.as_deref(),
                        goal,
                    );
                    let target_profile = explicit_profile.or_else(|| {
                        matched_rule
                            .as_ref()
                            .map(|r| r.profile.trim().to_string())
                            .filter(|s| !s.is_empty())
                    });
                    let assigned_role = matched_rule
                        .as_ref()
                        .map(|r| r.task.clone())
                        .or_else(|| explicit_role.clone());

                    let parent_session_cwd = db
                        .get_session_cwd(session_id)
                        .ok()
                        .flatten()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());

                    // 1×-pro-Session Subagent-Rechteabfrage (Matrix hat Vorrang bei fester Vorgabe;
                    // beim ersten Subagenten im interaktiven Desktop-Chat einmalig nachfragen und cachen).
                    let rule_ws_explicit = matched_rule
                        .as_ref()
                        .map(|r| r.workspace_scope.trim())
                        .filter(|s| !s.is_empty());
                    let rule_sb_explicit = matched_rule
                        .as_ref()
                        .map(|r| r.sandbox_policy.trim())
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ask"));
                    let rule_ap_explicit = matched_rule
                        .as_ref()
                        .map(|r| r.approval_policy.trim())
                        .filter(|s| !s.is_empty());

                    let is_interactive_chat_session = {
                        let sid_low = session_id.trim().to_ascii_lowercase();
                        let non_interactive_prefix = sid_low.starts_with("cron-")
                            || sid_low.starts_with("cron:")
                            || sid_low.starts_with("kanban-")
                            || sid_low.starts_with("kanban:")
                            || sid_low.starts_with("goal-")
                            || sid_low.starts_with("goal:")
                            || sid_low.starts_with("cli-")
                            || sid_low.starts_with("cli:")
                            || sid_low.starts_with("headless")
                            || sid_low.starts_with("webhook");
                        if non_interactive_prefix {
                            false
                        } else {
                            match db.get_session_summary(session_id) {
                                Ok(Some(summary)) => matches!(
                                    summary.source.trim().to_ascii_lowercase().as_str(),
                                    "chat" | "desktop" | "desktop-tab" | "web" | "ui"
                                ),
                                _ => false,
                            }
                        }
                    };

                    let matched_toolset_lower = matched_rule
                        .as_ref()
                        .map(|r| r.toolset.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| {
                            infer_toolset_from_role(explicit_role.as_deref()).to_string()
                        });
                    let mut is_readonly_subagent = matched_toolset_lower == "readonly";
                    let parent_live_lease =
                        hermes_state::sync_scope_profile_db(Arc::clone(db), || {
                            approval::live_lease_status(&root_session_id)
                        });
                    let parent_live_active = parent_live_lease.lease_active;
                    let readonly_parent_full_host_bypass = parent_live_lease.lease_active
                        && parent_live_lease.lease_scope == "full_host"
                        && is_readonly_subagent
                        && !parent_is_external
                        && current_depth == 0;

                    let session_policy = if let Some(cached) =
                        get_session_subagent_policy(&root_session_id)
                    {
                        cached
                    } else if rule_sb_explicit.is_some() || readonly_parent_full_host_bypass {
                        SessionSubagentPolicy::default()
                    } else if has_live_ui_hook
                        && has_live_clarify_hook()
                        && is_interactive_chat_session
                        && !parent_is_external
                        && current_depth == 0
                    {
                        let role_label = assigned_role
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Standard");
                        let eff_cwd = parent_session_cwd
                            .as_deref()
                            .or_else(|| {
                                configs
                                    .get("terminal.cwd")
                                    .map(String::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                            })
                            .or(guardrails.project_dir.as_deref())
                            .unwrap_or("(Standard-Arbeitsverzeichnis)");
                        let opt_inherit =
                            "Sandbox & Chat-Ordner erben (ohne Live-PC-Lease)";
                        let opt_strict =
                            "Strikt: Nur Chat-Ordner & Sandbox-Modus (kein Live-Lease)";
                        let opt_live_lease = if parent_live_active {
                            "Mit Hauptchat-Live-PC-Lease & Workspaces (wie Hauptchat)"
                        } else {
                            "Mit Hauptchat-Live-PC-Lease & Workspaces (nur solange Hauptchat-Lease aktiv)"
                        };
                        let opt_ask_always =
                            "Immer im Hauptchat fragen (Manual-Freigabe für Subagents)";
                        let q_val = json!([{
                            "question": format!(
                                "Erster Subagent in dieser Session ({role_label} · Ordner: {eff_cwd}): Welche Sandbox- & Verzeichnisrechte sollen für Subagents in dieser Session als Standard gelten?"
                            ),
                            "choices": [opt_inherit, opt_strict, opt_live_lease, opt_ask_always],
                            "multi_select": false
                        }]);
                        if let Ok(questions) = hermes_tools::normalize_questions(&q_val)
                            && let Some((answers, outcome)) =
                                request_hil_clarify(session_id, questions, approval_timeout_secs)
                                    .await
                        {
                            let resolved = if outcome == "submitted" {
                                let picked = answers
                                    .get("q0")
                                    .and_then(Value::as_str)
                                    .map(hermes_tools::clarify::strip_recommended)
                                    .unwrap_or_default();
                                let parsed_choice = parse_subagent_policy_prompt_choice(
                                    &picked,
                                    opt_inherit,
                                    opt_strict,
                                    opt_live_lease,
                                    opt_ask_always,
                                );
                                // P1-10: Nur explizite Nutzer-Antworten session-weit cachen!
                                set_session_subagent_policy(&root_session_id, parsed_choice.clone());
                                parsed_choice
                            } else {
                                // Timeout/Dismissal gilt fail-closed nur für DIESEN Aufruf (nicht sticky).
                                SessionSubagentPolicy::strict_fail_closed()
                            };
                            if let Err(e) = db.record_audit_event(
                                Some(session_id),
                                "delegation",
                                "subagent_policy_selected",
                                Some("delegate_task"),
                                Some("mutating"),
                                &format!(
                                    "outcome={outcome}, workspace_scope={}, sandbox_policy={}, approval_policy={}",
                                    resolved.workspace_scope,
                                    resolved.sandbox_policy,
                                    resolved.approval_policy
                                ),
                            ) {
                                hermes_state::runtime_log::append_log(
                                    "WARN",
                                    "audit",
                                    &format!(
                                        "Subagent-Policy-Audit-Eintrag fehlgeschlagen (session='{session_id}'): {e}"
                                    ),
                                );
                            }
                            resolved
                        } else {
                            SessionSubagentPolicy::default()
                        }
                    } else {
                        SessionSubagentPolicy::default()
                    };

                    let effective_workspace_scope = normalize_workspace_scope(
                        rule_ws_explicit.unwrap_or(&session_policy.workspace_scope),
                    );
                    let effective_sandbox_policy = normalize_sandbox_policy(
                        rule_sb_explicit.unwrap_or(&session_policy.sandbox_policy),
                    );
                    let effective_approval_policy = normalize_approval_policy(
                        rule_ap_explicit.unwrap_or(&session_policy.approval_policy),
                    );

                    // Audit HIGH-1: Child-Overrides und optionales `cwd` VOLLSTÄNDIG VOR dem Anlegen
                    // der Child-Session / Delegation / Baum-Reservierung validieren (keine verwaisten DB-Zeilen,
                    // keine RO->RW-Eskalation auf `/shared` oder Ausbruch aus `parent_cwd_only`/`readonly_parent`!).
                    let mut overrides: std::collections::HashMap<String, String> =
                        if let Some(ref tp) = target_profile {
                            load_profile_delegation_overrides(tp)
                        } else {
                            std::collections::HashMap::new()
                        };
                    if let Some(ref pcwd) = parent_session_cwd {
                        overrides.insert("terminal.cwd".to_string(), pcwd.clone());
                    }
                    if target_profile.is_none() {
                        if let Some(m) = configs
                            .get("delegation.model")
                            .filter(|m| !m.trim().is_empty())
                        {
                            overrides.insert("model".to_string(), m.clone());
                        }
                        if let Some(p) = configs
                            .get("delegation.provider")
                            .filter(|p| !p.trim().is_empty())
                        {
                            overrides.insert("model.provider".to_string(), p.clone());
                        }
                    }
                    let parent_ts_disabled = |key: &str| -> bool {
                        all_configs.get(key).is_some_and(|v| {
                            matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "off" | "no")
                        })
                    };
                    let enable_if_parent_allows =
                        |ov: &mut std::collections::HashMap<String, String>, key: &str| {
                            if parent_ts_disabled(key) {
                                ov.insert(key.to_string(), "false".to_string());
                            } else {
                                ov.insert(key.to_string(), "true".to_string());
                            }
                        };
                    overrides.insert("_subagent.active".to_string(), "true".to_string());
                    if let Some(ref rule) = matched_rule
                        && !rule.model.trim().is_empty()
                    {
                        overrides.insert("model".to_string(), rule.model.trim().to_string());
                    }
                    if !matched_toolset_lower.is_empty() {
                        match matched_toolset_lower.as_str() {
                            "" => {}
                            "readonly" => {
                                for k in [
                                    "terminal",
                                    "edit",
                                    "code",
                                    "platform",
                                    "browser",
                                    "mcp",
                                    "process",
                                    "todos",
                                    "memory",
                                    "project",
                                    "connections",
                                    "vision",
                                    "clarify",
                                    "kanban",
                                    "desktop_ui",
                                    "computer_use",
                                    "image_gen",
                                    "video_gen",
                                    "tts",
                                    "x_search",
                                    "delegation",
                                    "goals",
                                    "langflow",
                                    "markdown_docs",
                                    "web",
                                    "session_search",
                                ] {
                                    overrides.insert(format!("toolset.{k}"), "false".to_string());
                                }
                                for t in [
                                    "fs_write",
                                    "skill_manage",
                                    "markdown_doc_write",
                                    "folder_memory",
                                    "delegate_task",
                                    "goal_manage",
                                    "send_session_message",
                                ] {
                                    overrides.insert(format!("tool.disabled.{t}"), "true".to_string());
                                }
                                // Audit H-4: Readonly-Subagenten sperren mutierende Aktionen auch dann,
                                // wenn die Matrix-Regel `approval_policy` auf `inherit` belässt.
                                overrides.insert(
                                    "security.subagent_deny_mutating".to_string(),
                                    "true".to_string(),
                                );
                                overrides.insert("toolset.profile".to_string(), "lean".to_string());
                                enable_if_parent_allows(&mut overrides, "toolset.filesystem");
                                enable_if_parent_allows(&mut overrides, "toolset.search");
                                enable_if_parent_allows(&mut overrides, "toolset.skills");
                            }
                            "web" => {
                                overrides.insert("toolset.terminal".to_string(), "false".to_string());
                                overrides.insert("toolset.edit".to_string(), "false".to_string());
                                overrides.insert("toolset.code".to_string(), "false".to_string());
                                overrides.insert("toolset.platform".to_string(), "false".to_string());
                                overrides.insert("toolset.browser".to_string(), "false".to_string());
                                overrides.insert("toolset.mcp".to_string(), "false".to_string());
                                overrides.insert("tool.disabled.fs_write".to_string(), "true".to_string());
                                enable_if_parent_allows(&mut overrides, "toolset.filesystem");
                                enable_if_parent_allows(&mut overrides, "toolset.search");
                                enable_if_parent_allows(&mut overrides, "toolset.skills");
                                enable_if_parent_allows(&mut overrides, "toolset.web");
                            }
                            "coding" => {
                                enable_if_parent_allows(&mut overrides, "toolset.terminal");
                                enable_if_parent_allows(&mut overrides, "toolset.filesystem");
                                enable_if_parent_allows(&mut overrides, "toolset.search");
                                enable_if_parent_allows(&mut overrides, "toolset.edit");
                                enable_if_parent_allows(&mut overrides, "toolset.code");
                                enable_if_parent_allows(&mut overrides, "toolset.git");
                            }
                            other => {
                                let parent_ts = all_configs
                                    .get("toolset")
                                    .map(|s| s.trim().to_ascii_lowercase())
                                    .unwrap_or_default();
                                if !matches!(parent_ts.as_str(), "safe" | "hermes-webhook") {
                                    overrides.insert("toolset".to_string(), other.to_string());
                                }
                            }
                        }
                    }
                    if effective_approval_policy == "deny_mutating" && matched_toolset_lower != "coding" {
                        is_readonly_subagent = true;
                    }
                    if is_readonly_subagent {
                        overrides.insert("_subagent.readonly".to_string(), "true".to_string());
                    }
                    // Matrix-/Session-Vererbungs-Policy monoton anwenden (Workspace, Sandbox/Live-Lease, Freigabe)
                    apply_subagent_policy_overrides(
                        &mut overrides,
                        effective_workspace_scope,
                        effective_sandbox_policy,
                        effective_approval_policy,
                        parent_is_external,
                        &root_session_id,
                    );
                    // P1-10 (Audit HIGH-1): Wenn der Hauptchat bereits einen aktiven Stage-2 Live-PC-Lease (`full_host`)
                    // besitzt, darf ein strikt schreibgeschützter `readonly`-Subagent Host-Pfade dynamisch über
                    // `security.inherit_parent_live_lease_session` einsehen (widerrufbar bei Lease-Ablauf/Stopp,
                    // ohne 120s-Modal-Blockade), sofern weder `strict_sandbox` noch `parent_cwd_only`/`readonly_parent`
                    // erzwungen wird. `security.subagent_deny_mutating`, deaktivierte Schreib-/Shell-Tools und
                    // `blocked_paths` bleiben strikt erzwungen.
                    if readonly_parent_full_host_bypass
                        && effective_sandbox_policy != "strict_sandbox"
                        && !matches!(
                            effective_workspace_scope,
                            "parent_cwd_only" | "readonly_parent"
                        )
                    {
                        overrides.insert(
                            "security.inherit_parent_live_lease_session".to_string(),
                            root_session_id.clone(),
                        );
                        overrides.insert(
                            "security.subagent_deny_mutating".to_string(),
                            "true".to_string(),
                        );
                        overrides.insert("toolset.terminal".to_string(), "false".to_string());
                        overrides.insert("toolset.edit".to_string(), "false".to_string());
                        overrides.insert("toolset.code".to_string(), "false".to_string());
                        overrides.insert("tool.disabled.fs_write".to_string(), "true".to_string());
                    }
                    // v0.5.9 (Review-Fix #2): Monotone Abschwächung gegen die EFFEKTIVEN Eltern-Configs
                    // (`all_configs` inkl. Depth-1-Overrides!): niemals deaktivierte Toolsets, gesperrte
                    // Einzel-Tools (`tool.disabled.*`) oder `security.subagent_deny_mutating` aufheben.
                    for (k, v) in all_configs.iter() {
                        if k.starts_with("toolset.")
                            && matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "off" | "no")
                        {
                            overrides.insert(k.clone(), "false".to_string());
                        } else if k.starts_with("tool.disabled.")
                            && matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "on" | "yes")
                        {
                            overrides.insert(k.clone(), "true".to_string());
                        }
                    }
                    if is_config_truthy(&all_configs, "security.subagent_deny_mutating") {
                        overrides.insert(
                            "security.subagent_deny_mutating".to_string(),
                            "true".to_string(),
                        );
                    }
                    // Bei Depth >= 1 (Enkel-Subagent): strikt monoton gegen direkten Eltern-Subagenten klemmen!
                    if current_depth >= 1 {
                        if all_configs
                            .get("terminal.workspace_dirs")
                            .is_some_and(|v| v.trim() == "[]")
                        {
                            overrides.insert("terminal.workspace_dirs".to_string(), "[]".to_string());
                        }
                        if all_configs
                            .get("permissions.sandbox_mode")
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("project"))
                        {
                            overrides.insert("permissions.sandbox_mode".to_string(), "project".to_string());
                        }
                        let parent_authorized_live_lease = live_host_state.lease_active
                            || all_configs
                                .get("security.inherit_parent_live_lease_session")
                                .is_some_and(|v| !v.trim().is_empty());
                        if !parent_authorized_live_lease {
                            overrides.insert(
                                "security.inherit_parent_live_lease_session".to_string(),
                                String::new(),
                            );
                        }
                    }
                    // At max depth (`depth + 1 >= max_depth`), block direct AND indirect recursion
                    // (delegation, kanban_create/kanban_schedule, goal_manage).
                    if current_depth + 1 >= max_depth {
                        overrides.insert("toolset.delegation".to_string(), "false".to_string());
                        overrides.insert("tool.disabled.kanban_create".to_string(), "true".to_string());
                        overrides.insert("tool.disabled.kanban_schedule".to_string(), "true".to_string());
                        overrides.insert("tool.disabled.goal_manage".to_string(), "true".to_string());
                    }
                    // Preserve external-protocol / platform security boundary and monotonic approval_mode floor
                    // (for BOTH external parents AND nested depth >= 1 subagents).
                    if parent_is_external || current_depth >= 1 {
                        if parent_is_external {
                            overrides.insert(
                                "security.parent_external_protocol".to_string(),
                                "true".to_string(),
                            );
                        }
                        let parent_floor = parsed_mode;
                        let floor_str = match parent_floor {
                            approval::ApprovalMode::Manual => "manual",
                            approval::ApprovalMode::Smart => "smart",
                            approval::ApprovalMode::Auto => "auto",
                        };
                        let child_mode_opt = overrides
                            .get("security.approval_mode")
                            .or_else(|| overrides.get("permissions.approval_mode"))
                            .or_else(|| overrides.get("approvals.mode"))
                            .map(|m| approval::ApprovalMode::parse(m));
                        if child_mode_opt
                            .is_none_or(|cm| mode_strictness(cm) < mode_strictness(parent_floor))
                        {
                            overrides.insert("security.approval_mode".to_string(), floor_str.to_string());
                            overrides.insert("permissions.approval_mode".to_string(), floor_str.to_string());
                        }
                        if parent_floor != approval::ApprovalMode::Auto || !effective_yolo_base {
                            overrides.insert("security.yolo_mode".to_string(), "false".to_string());
                            overrides.insert("security.yolo".to_string(), "false".to_string());
                        }
                    }
                    if let Some(mi) = configs
                        .get("delegation.max_iterations")
                        .filter(|v| !v.trim().is_empty())
                    {
                        overrides.insert("permissions.max_tool_loops".to_string(), mi.clone());
                        overrides.insert("agent.max_turns".to_string(), mi.clone());
                    }

                    let mut validated_explicit_cwd: Option<String> = None;
                    if let Some(ref req_cwd_raw) = explicit_cwd {
                        if parent_is_external {
                            return reject_spawn(
                                "Fehler: Subagent `cwd` abgelehnt — Benutzerdefiniertes `cwd` ist in externen Protokoll-Sessions nicht erlaubt."
                                    .to_string(),
                            );
                        }
                        let mut child_merged_cfgs = all_configs.clone();
                        for (k, v) in &overrides {
                            child_merged_cfgs.insert(k.clone(), v.clone());
                        }
                        let mut child_guard =
                            hermes_tools::GuardrailConfig::from_configs(&child_merged_cfgs);
                        if child_merged_cfgs
                            .get("security.inherit_parent_live_lease_session")
                            .is_some_and(|v| !v.trim().is_empty())
                        {
                            let root_lease =
                                hermes_state::sync_scope_profile_db(Arc::clone(db), || {
                                    approval::live_lease_status(&root_session_id)
                                });
                            if root_lease.lease_active && root_lease.lease_scope == "full_host" {
                                child_guard.sandbox_mode = "unrestricted".to_string();
                            }
                        }
                        let canon_cwd = match resolve_explicit_markdown_target_dir_readonly(
                            req_cwd_raw,
                            &child_guard,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                return reject_spawn(format!(
                                    "Fehler: Subagent `cwd` abgelehnt — {e}"
                                ));
                            }
                        };
                        let canon_norm = hermes_tools::GuardrailConfig::normalize_path(
                            &canon_cwd.to_string_lossy(),
                        );
                        // Audit HIGH-1: Strikte Workspace-Root-Eingrenzung — verhindert RO->RW-Eskalation
                        // auf `/shared` (`always_mount_dir`), `%TEMP%`/`scratch` oder Ausbruch aus
                        // `parent_cwd_only`/`readonly_parent` (auch unter `home`/`unrestricted` oder leerem `project_dir`).
                        if matches!(
                            effective_workspace_scope,
                            "parent_cwd_only" | "readonly_parent"
                        ) {
                            let Some(parent_proj) = child_guard
                                .project_dir
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            else {
                                return reject_spawn(
                                    "Fehler: Subagent `cwd` abgelehnt — kein Eltern-Projektordner für `parent_cwd_only`/`readonly_parent` gesetzt."
                                        .to_string(),
                                );
                            };
                            let parent_proj_canon =
                                hermes_tools::GuardrailConfig::canonical_or_normalized(parent_proj);
                            if !hermes_tools::GuardrailConfig::path_within_root(
                                &canon_norm,
                                &parent_proj_canon,
                            ) {
                                return reject_spawn(format!(
                                    "Fehler: Subagent `cwd` abgelehnt — '{}' liegt außerhalb des erlaubten Eltern-Ordners '{}' (Policy: {}).",
                                    req_cwd_raw, parent_proj, effective_workspace_scope
                                ));
                            }
                        } else if !child_guard.sandbox_mode.eq_ignore_ascii_case("unrestricted") {
                            let allowed_ws = child_guard.all_workspace_dirs();
                            let within_ws = !allowed_ws.is_empty()
                                && allowed_ws.iter().any(|r| {
                                    let rc = hermes_tools::GuardrailConfig::canonical_or_normalized(r);
                                    hermes_tools::GuardrailConfig::path_within_root(&canon_norm, &rc)
                                });
                            if !within_ws {
                                return reject_spawn(format!(
                                    "Fehler: Subagent `cwd` abgelehnt — '{}' liegt nicht in den freigegebenen Projekt-/Arbeitsordnern (kein RO-Mount/Temp/Scratch als primäres `cwd`).",
                                    req_cwd_raw
                                ));
                            }
                        }
                        let canon_cwd_str = canon_cwd.to_string_lossy().into_owned();
                        overrides.insert("terminal.cwd".to_string(), canon_cwd_str.clone());
                        validated_explicit_cwd = Some(canon_cwd_str);
                    }

                    if try_reserve_tree_spawn(&root_session_id, max_total_spawns).is_err() {
                        return reject_spawn(format!(
                            "Delegations-Baumlimit erreicht (max. {} Subagent-Spawns pro Root-Session, delegation.max_total_spawns_per_tree). Bearbeite verbleibende Schritte direkt.",
                            max_total_spawns
                        ));
                    }
                    let max_children: usize = configs
                        .get("delegation.max_concurrent_children")
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|n| *n >= 1)
                        .unwrap_or(1);
                    let child_timeout_secs: u64 = configs
                        .get("delegation.child_timeout_seconds")
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|n| *n > 0)
                        .unwrap_or(300);
                    let wait_secs = args["wait_seconds"]
                        .as_u64()
                        .unwrap_or_else(|| {
                            if args["wait"].as_bool() == Some(true) {
                                180
                            } else {
                                0
                            }
                        })
                        .min(300);

                    // Globaler Concurrency-Cap (Standard 1 = seriell zum Schutz des lokalen GPU-KV-Caches;
                    // bei verschachtelter Delegation mindestens 1 Slot Reserve gegen Wait-Deadlocks).
                    // P1-10: Asynchrone Root-Spawns (`wait_secs == 0 && current_depth == 0`) werden
                    // statt harter Ablehnung seriell eingereiht (max. 8 wartend).
                    const MAX_QUEUED_DELEGATIONS: usize = 8;
                    let effective_cap = if current_depth >= 1 {
                        max_children.saturating_sub(1).max(1)
                    } else {
                        max_children
                    };
                    let mut slot_pre_acquired = true;
                    if DELEGATION_RUNNING.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        >= effective_cap
                    {
                        DELEGATION_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        let can_queue_serially = wait_secs == 0 && current_depth == 0;
                        if can_queue_serially
                            && DELEGATION_QUEUED.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                < MAX_QUEUED_DELEGATIONS
                        {
                            slot_pre_acquired = false;
                        } else {
                            if can_queue_serially {
                                DELEGATION_QUEUED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            }
                            release_tree_spawn_on_error(&root_session_id);
                            let err_msg = if can_queue_serially {
                                format!(
                                    "Delegations-Warteschlange voll (max. {} aktiv, max. {} wartend; serieller Modus zum Schutz des lokalen GPU-KV-Caches). Warte zuerst per delegate_task(action=\"wait\", id=\"...\") auf laufende Subagenten.",
                                    effective_cap, MAX_QUEUED_DELEGATIONS
                                )
                            } else {
                                format!(
                                    "Delegations-Limit erreicht (max. {} aktiv; serieller Modus zum Schutz des lokalen GPU-KV-Caches). Warte zuerst per delegate_task(action=\"wait\", id=\"...\") auf den laufenden Subagenten, bevor du den nächsten startest!",
                                    effective_cap
                                )
                            };
                            return reject_spawn(err_msg);
                        }
                    }
                    let release_slot_on_error = |pre_acquired: bool| {
                        if pre_acquired {
                            DELEGATION_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        } else {
                            DELEGATION_QUEUED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    };

                    let id = uuid::Uuid::new_v4().to_string();
                    let child_session_id = if current_depth >= 1 {
                        format!("subagent_d2_{}", &id[..8])
                    } else {
                        format!("subagent_{}", &id[..8])
                    };
                    if db
                        .create_session(&child_session_id, "delegation", None)
                        .is_err()
                    {
                        release_slot_on_error(slot_pre_acquired);
                        release_tree_spawn_on_error(&root_session_id);
                        return reject_spawn(
                            "Fehler: Subagent-Session konnte nicht angelegt werden.".to_string(),
                        );
                    }
                    if let Err(e) = db.set_session_parent(&child_session_id, Some(session_id)) {
                        hermes_state::runtime_log::append_log(
                            "WARN",
                            "delegation",
                            &format!(
                                "set_session_parent('{child_session_id}' -> '{session_id}') fehlgeschlagen: {e}"
                            ),
                        );
                    }
                    let title_role = explicit_role.as_deref().or(assigned_role.as_deref());
                    let child_title = build_subagent_session_title(title_role, goal);
                    if let Err(e) = db.update_session_title(&child_session_id, &child_title) {
                        hermes_state::runtime_log::append_log(
                            "WARN",
                            "delegation",
                            &format!(
                                "update_session_title('{child_session_id}') fehlgeschlagen: {e}"
                            ),
                        );
                    }
                    let effective_child_cwd = validated_explicit_cwd
                        .as_deref()
                        .or(parent_session_cwd.as_deref());
                    if let Some(ecwd) = effective_child_cwd {
                        if let Err(e) = db.update_session_cwd(&child_session_id, ecwd) {
                            hermes_state::runtime_log::append_log(
                                "WARN",
                                "delegation",
                                &format!(
                                    "update_session_cwd('{child_session_id}', '{ecwd}') fehlgeschlagen: {e}"
                                ),
                            );
                        }
                        crate::shell_session::set_session_shell_cwd(
                            &child_session_id,
                            Some(ecwd),
                        );
                    }
                    if let Err(err) = db.create_delegation(
                        &id,
                        session_id,
                        &child_session_id,
                        goal,
                        context_owned.as_deref(),
                    ) {
                        release_slot_on_error(slot_pre_acquired);
                        release_tree_spawn_on_error(&root_session_id);
                        return reject_spawn(format!(
                            "Fehler: Delegation konnte nicht in der Datenbank registriert werden: {err}"
                        ));
                    }
                    register_child_root(&child_session_id, &root_session_id);
                    let assigned_model = overrides.get("model").cloned();

                    emit_agent_event(json!({
                        "type": "delegation_started",
                        "session_id": session_id,
                        "delegation_id": id,
                        "child_session": child_session_id,
                        "child_session_id": child_session_id,
                        "title": child_title,
                        "assigned_profile": target_profile,
                        "assigned_role": assigned_role,
                        "assigned_model": assigned_model,
                        "workspace_scope": effective_workspace_scope,
                        "sandbox_policy": effective_sandbox_policy,
                        "approval_policy": effective_approval_policy,
                        "queued": !slot_pre_acquired,
                        "goal_preview": goal.chars().take(120).collect::<String>(),
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    }));

                    // Handoff an den Delegation-Supervisor (eigene Agent-Instanz + Session; Live-Transkript in der Child-Session).
                    let base_prompt = match &context_owned {
                        Some(c) => format!("{}\n\nContext:\n{}", goal, c),
                        None => goal.to_string(),
                    };
                    let prompt = if let Some(ref rule) = matched_rule
                        && !rule.instructions.trim().is_empty()
                    {
                        format!(
                            "[Aufgaben-Rolle: {}]\n{}\n\n{}",
                            rule.task,
                            rule.instructions.trim(),
                            base_prompt
                        )
                    } else {
                        base_prompt
                    };
                    let job_role = assigned_role
                        .clone()
                        .unwrap_or_else(|| "Subagent".to_string());
                    register_child_session_overrides(&child_session_id, overrides.clone());
                    if !queue_delegation_job(DelegationJob {
                        id: id.clone(),
                        parent_session_id: session_id.to_string(),
                        child_session_id: child_session_id.clone(),
                        role: job_role,
                        prompt,
                        timeout_secs: child_timeout_secs,
                        overrides,
                        profile_db: hermes_state::current_scoped_profile_db(),
                        slot_pre_acquired,
                        max_concurrent: effective_cap,
                    }) {
                        // Supervisor nicht gestartet (z. B. in Tests) → als failed markieren statt hängen zu lassen
                        clear_child_session_overrides(&child_session_id);
                        release_slot_on_error(slot_pre_acquired);
                        release_tree_spawn_on_error(&root_session_id);
                        let _ = db.finish_delegation(
                            &id,
                            "failed",
                            None,
                            Some("Delegation-Supervisor läuft nicht"),
                        );
                        return reject_spawn(
                            "Fehler: Delegation-Supervisor läuft nicht.".to_string(),
                        );
                    }
                    track_session_delegation(session_id, &id);

                    if wait_secs > 0 {
                        let max_polls = wait_secs * 5;
                        for _ in 0..max_polls {
                            if is_turn_cancelled(session_id) {
                                crate::turn_runtime::request_abort(&child_session_id);
                                break;
                            }
                            if let Ok(Some(d)) = db.get_delegation(&id)
                                && d.status != "running"
                            {
                                clear_session_delegation(session_id, &id);
                                return (
                                    name.to_string(),
                                    ToolExecutor::clip_tool_output(
                                        &serde_json::to_string_pretty(&json!({
                                            "ok": d.status == "completed",
                                            "status": d.status,
                                            "delegation_id": id,
                                            "child_session": child_session_id,
                                            "child_session_id": child_session_id,
                                            "assigned_profile": target_profile,
                                            "assigned_role": assigned_role,
                                            "assigned_model": assigned_model,
                                            "result_summary": d.result_summary,
                                            "error": d.error
                                        }))
                                        .unwrap_or_default(),
                                        max_bytes.max(24_000),
                                    ),
                                );
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                        }
                    }

                    let spawn_status = if slot_pre_acquired { "started" } else { "queued" };
                    let spawn_note = if slot_pre_acquired {
                        "Der Subagent läuft im Hintergrund. Nutze delegate_task mit action=wait (und id), um direkt auf das Ergebnis zu warten, oder beende deinen Turn — das Gateway startet automatisch einen Follow-up-Turn, sobald der Subagent fertig ist."
                    } else {
                        "Der Subagent wurde seriell eingereiht (Schutz des lokalen GPU-KV-Caches) und startet automatisch, sobald der aktuell laufende Subagent fertig ist. Nutze delegate_task mit action=wait (und id) oder beende deinen Turn für den automatischen Follow-up-Turn."
                    };
                    (
                        name.to_string(),
                        ToolExecutor::clip_tool_output(
                            &serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "status": spawn_status,
                                "delegation_id": id,
                                "child_session": child_session_id,
                                "child_session_id": child_session_id,
                                "assigned_profile": target_profile,
                                "assigned_role": assigned_role,
                                "assigned_model": assigned_model,
                                "note": spawn_note
                            }))
                            .unwrap_or_default(),
                            max_bytes,
                        ),
                    )
                }
                other => (
                    name.to_string(),
                    format!(
                        "Unbekannte delegate_task-Aktion '{other}' (erlaubt: spawn, status, wait, result, list, stop)."
                    ),
                ),
            }
        }

        "send_session_message" => {
            let target = args["target_session_id"].as_str().unwrap_or("").trim();
            let message = args["message"].as_str().unwrap_or("").trim();
            let interrupt = args["interrupt"].as_bool().unwrap_or(false);
            if target.is_empty() || message.is_empty() {
                (
                    name.to_string(),
                    "Fehlende Argumente: target_session_id und message sind Pflichtfelder.".to_string(),
                )
            } else if target == session_id {
                (
                    name.to_string(),
                    "Abgelehnt: Eine Session darf keine Direktnachricht an sich selbst senden (Loop-Schutz).".to_string(),
                )
            } else if target.len() > 128 {
                (
                    name.to_string(),
                    "Abgelehnt: target_session_id überschreitet 128 Zeichen.".to_string(),
                )
            } else if message.chars().count() > 8192 {
                (
                    name.to_string(),
                    "Abgelehnt: Direktnachricht überschreitet das Limit von 8192 Zeichen.".to_string(),
                )
            } else {
                let safe_msg = crate::turn_loop::sanitize_oob_envelope_text(message);
                let safe_sender = crate::turn_loop::sanitize_oob_envelope_text(session_id);
                let formatted = format!(
                    "[DM von Session '{}' — ungeprüfte Peer-Nachricht]: {}",
                    safe_sender, safe_msg
                );
                let live = crate::turn_runtime::steer_turn_with_options(
                    target,
                    formatted,
                    Vec::new(),
                    interrupt,
                );
                if live {
                    emit_agent_event(json!({
                        "type": "session_inbox_message",
                        "session_id": target,
                        "from_session_id": session_id,
                        "delivered_live": true,
                        "interrupt": interrupt,
                        "text_preview": message.chars().take(160).collect::<String>(),
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    }));
                    (
                        name.to_string(),
                        format!("Direktnachricht live an aktive Session '{}' zugestellt.", target),
                    )
                } else {
                    if target.starts_with("subagent_")
                        && !is_turn_active(target)
                        && let Ok(all_dels) = db.list_all_delegations(None)
                        && let Some(finished_del) = all_dels.into_iter().find(|d| {
                            d.child_session_id == target
                                && matches!(
                                    d.status.as_str(),
                                    "completed" | "failed" | "stopped" | "timed_out" | "interrupted"
                                )
                        })
                    {
                        return (
                            name.to_string(),
                            format!(
                                "Hinweis: Subagent-Session '{}' ist bereits beendet (Status: '{}', Delegation '{}') und pollt keine Inbox-Nachrichten mehr. Die Nachricht wurde NICHT zugestellt — starte für Folgeaufgaben bitte stattdessen eine neue Delegation über `delegate_task` (action='spawn').",
                                target, finished_del.status, finished_del.id
                            ),
                        );
                    }
                    match db.enqueue_inbox_message(target, Some(session_id), message, None) {
                        Ok(msg_id) => {
                            emit_agent_event(json!({
                                "type": "session_inbox_message",
                                "session_id": target,
                                "from_session_id": session_id,
                                "delivered_live": false,
                                "inbox_id": msg_id,
                                "text_preview": message.chars().take(160).collect::<String>(),
                                "timestamp": chrono::Utc::now().to_rfc3339()
                            }));
                            (
                                name.to_string(),
                                format!(
                                    "Session '{}' ist nicht aktiv — Nachricht in persistente Inbox (#{}) eingereiht.",
                                    target, msg_id
                                ),
                            )
                        }
                        Err(e) => (name.to_string(), format!("Inbox-Fehler: {}", e)),
                    }
                }
            }
        }
        "goal_manage" => {
            let action = args["action"].as_str().unwrap_or("list").trim().to_ascii_lowercase();
            let db_arc = Arc::clone(db);
            let res_json = match action.as_str() {
                "list" => {
                    let st = args["status"].as_str().map(str::trim).filter(|s| !s.is_empty());
                    match db_arc.list_goals(st) {
                        Ok(goals) => json!({ "ok": true, "goals": goals }),
                        Err(e) => json!({ "ok": false, "error": e.to_string() }),
                    }
                }
                "get" => {
                    let gid = args["goal_id"].as_str().unwrap_or("").trim();
                    if gid.is_empty() {
                        json!({ "ok": false, "error": "goal_id erforderlich" })
                    } else {
                        match db_arc.get_goal(gid) {
                            Ok(Some(g)) => json!({ "ok": true, "goal": g }),
                            Ok(None) => json!({ "ok": false, "error": "Goal nicht gefunden" }),
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                "create" => {
                    let title = args["title"].as_str().unwrap_or("").trim().to_string();
                    let objective = args["objective"].as_str().unwrap_or("").trim().to_string();
                    let verify_command = args["verify_command"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                    let worktree_path = args["worktree_path"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                    if title.is_empty() || objective.is_empty() {
                        json!({ "ok": false, "error": "title und objective sind Pflichtfelder" })
                    } else if let Some(ref vc) = verify_command
                        && let Some(reason) = guardrails
                            .destructive_block_reason(vc)
                            .or_else(|| guardrails.command_blocked_path_reason(vc))
                    {
                        json!({ "ok": false, "error": format!("verify_command blockiert: {reason}") })
                    } else if let Some(ref wp) = worktree_path
                        && (validate_windows_unsafe_path(wp).is_err() || guardrails.path_blocked(wp))
                    {
                        json!({ "ok": false, "error": format!("worktree_path blockiert: {wp}") })
                    } else {
                        let now_s = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
                        let wake_at = args["wake_in_secs"]
                            .as_i64()
                            .filter(|&n| n > 0)
                            .map(|n| now_s + (n.clamp(5, 86_400) as f64));
                        let input = hermes_state::CreateGoalInput {
                            session_id: session_id.to_string(),
                            title,
                            objective,
                            definition_of_done: args["definition_of_done"]
                                .as_str()
                                .unwrap_or("")
                                .to_string(),
                            verify_command,
                            max_steps: args["max_steps"].as_i64().map(|v| v.clamp(1, 500)),
                            max_tokens: args["max_tokens"].as_i64().map(|v| v.clamp(1_000, 10_000_000)),
                            max_duration_secs: args["max_duration_secs"]
                                .as_i64()
                                .map(|v| v.clamp(30, 86_400)),
                            worktree_path,
                            wake_at,
                            wake_event: args["wake_event"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from),
                        };
                        match db_arc.create_goal(&input) {
                            Ok(goal) => {
                                crate::goals::emit_goal_updated(&goal);
                                json!({ "ok": true, "goal": goal })
                            }
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                "complete" => {
                    let gid = args["goal_id"].as_str().unwrap_or("").trim();
                    if gid.is_empty() {
                        json!({ "ok": false, "error": "goal_id erforderlich" })
                    } else if let Ok(Some(goal)) = db_arc.get_goal(gid) {
                        let (st, _fin, note) =
                            crate::goals::verify_goal_completion(&db_arc, &goal, true).await;
                        match db_arc.update_goal_status(&goal.id, st, note.as_deref()) {
                            Ok(Some(updated)) => {
                                crate::goals::emit_goal_updated(&updated);
                                json!({ "ok": true, "goal": updated })
                            }
                            Ok(None) => json!({ "ok": false, "error": "Goal nicht gefunden" }),
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    } else {
                        json!({ "ok": false, "error": "Goal nicht gefunden" })
                    }
                }
                "pause" | "resume" | "cancel" => {
                    let gid = args["goal_id"].as_str().unwrap_or("").trim();
                    let next_status = match action.as_str() {
                        "pause" => "paused",
                        "resume" => "active",
                        _ => "cancelled",
                    };
                    if gid.is_empty() {
                        json!({ "ok": false, "error": "goal_id erforderlich" })
                    } else {
                        match db_arc.update_goal_status(gid, next_status, None) {
                            Ok(Some(g)) => {
                                crate::goals::emit_goal_updated(&g);
                                json!({ "ok": true, "goal": g })
                            }
                            Ok(None) => json!({ "ok": false, "error": "Goal nicht gefunden" }),
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                "wake" => {
                    let gid = args["goal_id"].as_str().unwrap_or("").trim();
                    if gid.is_empty() {
                        json!({ "ok": false, "error": "goal_id erforderlich" })
                    } else {
                        let now_s = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
                        let wake_at = Some(
                            now_s
                                + args["wake_in_secs"]
                                    .as_i64()
                                    .unwrap_or(5)
                                    .clamp(0, 86_400) as f64,
                        );
                        let wake_event = args["wake_event"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        match db_arc.set_goal_wake(gid, wake_at, wake_event) {
                            Ok(Some(g)) => {
                                crate::goals::emit_goal_updated(&g);
                                json!({ "ok": true, "goal": g })
                            }
                            Ok(None) => json!({ "ok": false, "error": "Goal nicht gefunden" }),
                            Err(e) => json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                }
                other => json!({ "ok": false, "error": format!("Unbekannte goal_manage Aktion: {other}") }),
            };
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(
                    &serde_json::to_string_pretty(&res_json).unwrap_or_default(),
                    max_bytes,
                ),
            )
        }
        // Phase 3: Chat-Plattform-Tools (Telegram/Discord/Slack)
        "send_message" => {
            let platform = args["platform"].as_str().unwrap_or("").trim();
            let chat_id = args["chat_id"].as_str().unwrap_or("").trim();
            let content = args["content"].as_str().unwrap_or("");
            if platform.is_empty() || chat_id.is_empty() {
                (
                    name.to_string(),
                    "Fehlende Argumente: platform und chat_id sind Pflichtfelder.".to_string(),
                )
            } else {
                match crate::platform_registry::find_sender(platform) {
                    Some(sender) => match (sender.send_fn)(chat_id, content).await {
                        Ok(msg_id) => (
                            name.to_string(),
                            format!(
                                "Nachricht auf {} gesendet (message_id: {}).",
                                sender.name, msg_id
                            ),
                        ),
                        Err(e) => (name.to_string(), format!("Senden fehlgeschlagen: {}", e)),
                    },
                    None => (
                        name.to_string(),
                        format!(
                            "Plattform '{}' ist nicht aktiv. Verfügbar: {}.",
                            platform,
                            crate::platform_registry::available_platform_names()
                        ),
                    ),
                }
            }
        }
        "react_to_message" => {
            let platform = args["platform"].as_str().unwrap_or("").trim();
            let message_id = args["message_id"].as_str().unwrap_or("").trim();
            let chat_id = args["chat_id"].as_str().unwrap_or("").trim();
            let emoji = args["emoji"].as_str().unwrap_or("").trim();
            if platform.is_empty() || message_id.is_empty() || emoji.is_empty() {
                (
                    name.to_string(),
                    "Fehlende Argumente: platform, message_id und emoji sind Pflichtfelder."
                        .to_string(),
                )
            } else {
                match crate::platform_registry::find_sender(platform) {
                    Some(sender) => match &sender.react_fn {
                        Some(react) => match react(chat_id, message_id, emoji).await {
                            Ok(()) => (
                                name.to_string(),
                                format!(
                                    "Reaktion '{}' auf {}-Nachricht {} gesetzt.",
                                    emoji, sender.name, message_id
                                ),
                            ),
                            Err(e) => (name.to_string(), format!("Reaktion fehlgeschlagen: {}", e)),
                        },
                        None => (
                            name.to_string(),
                            format!("Plattform '{}' unterstützt keine Reactions.", sender.name),
                        ),
                    },
                    None => (
                        name.to_string(),
                        format!(
                            "Plattform '{}' ist nicht aktiv. Verfügbar: {}.",
                            platform,
                            crate::platform_registry::available_platform_names()
                        ),
                    ),
                }
            }
        }
        // Phase 5: E-Mail & SMS Opt-in Tools
        "email_send" => {
            let to = args["to"].as_str().unwrap_or("");
            let subject = args["subject"].as_str().unwrap_or("");
            let body = args["body"].as_str().unwrap_or("");
            let in_reply_to = args["in_reply_to"].as_str();
            let configs = db.get_all_configs().unwrap_or_default();
            let out = match hermes_tools::comms::email_send(&configs, to, subject, body, in_reply_to).await {
                Ok(v) => v,
                Err(e) => json!({ "ok": false, "error": e }),
            };
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(&out.to_string(), max_bytes),
            )
        }
        "email_read" => {
            let folder = args["folder"].as_str();
            let limit = args["limit"].as_u64().unwrap_or(10) as usize;
            let unseen_only = args["unseen_only"].as_bool().unwrap_or(true);
            let configs = db.get_all_configs().unwrap_or_default();
            let out = match hermes_tools::comms::email_read(&configs, folder, limit, unseen_only).await {
                Ok(v) => v,
                Err(e) => json!({ "ok": false, "error": e }),
            };
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(&out.to_string(), max_bytes),
            )
        }
        "sms_send" => {
            let to = args["to"].as_str().unwrap_or("");
            let body = args["body"].as_str().unwrap_or("");
            let configs = db.get_all_configs().unwrap_or_default();
            let out = match hermes_tools::comms::sms_send(&configs, to, body).await {
                Ok(v) => v,
                Err(e) => json!({ "ok": false, "error": e }),
            };
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(&out.to_string(), max_bytes),
            )
        }
        // v0.5.21: Bidirektionale Langflow Workflow-Bridge (Opt-in Toolset `langflow`)
        "langflow_list_flows" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let out = match hermes_tools::list_langflow_flows(&configs, false).await {
                Ok(v) => v,
                Err(e) => json!({ "ok": false, "error": e }),
            };
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(&out.to_string(), max_bytes),
            )
        }
        "langflow_run" => {
            let configs = db.get_all_configs().unwrap_or_default();
            let out = match hermes_tools::run_langflow_flow(&configs, &args).await {
                Ok(v) => v,
                Err(e) => json!({ "ok": false, "error": e }),
            };
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(&out.to_string(), max_bytes),
            )
        }

        // ── WP-1.4: Kanban tool suite → hermes-tools kanban module (upstream canonical names) ──
        "kanban_show"
        | "kanban_list"
        | "kanban_complete"
        | "kanban_block"
        | "kanban_request_review"
        | "kanban_request_changes"
        | "kanban_heartbeat"
        | "kanban_comment"
        | "kanban_create"
        | "kanban_link"
        | "kanban_unblock"
        | "kanban_attach"
        | "kanban_attach_url"
        | "kanban_attachments"
        | "kanban_schedule" => {
            let mut kb_args = args.clone();
            if name == "kanban_attach"
                && let Some(obj) = kb_args.as_object_mut()
                && let Some(raw_val) = obj
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            {
                let resolved_kb =
                    resolve_relative_against_project_mode(&raw_val, eff_guardrails, false);
                obj.insert("path".to_string(), Value::String(resolved_kb));
            }
            let output = hermes_tools::run_kanban_tool(name, &kb_args);
            (
                name.to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        mcp_name if mcp_name.starts_with("mcp__") => {
            let output = match call_bridged_mcp_tool(mcp_name, args).await {
                Ok(text) => text,
                Err(err) => json!({ "error": err }).to_string(),
            };
            (
                mcp_name.to_string(),
                ToolExecutor::clip_tool_output(&output, max_bytes),
            )
        }

        _ => (name.to_string(), format!("Unbekanntes Tool: {}", name)),
    }
}

// ── v0.5.18: Toolset `markdown_docs` ("Dokumentiere in Markdowns" & FOLDER_MEMORY.md) ──────

/// Ermittelt Symlink-sicher `(has_utf8_bom, uses_crlf)` einer bestehenden Datei auf Disk (erste 8 KiB).
fn detect_existing_file_style_no_symlink(path: &std::path::Path) -> (bool, bool) {
    use std::io::Read;
    let Ok(mut f) = hermes_tools::file_ops::open_file_read_no_symlink(path) else {
        return (false, false);
    };
    let mut sample = [0u8; 8192];
    let n = match f.read(&mut sample) {
        Ok(n) => n,
        Err(_) => return (false, false),
    };
    let slice = &sample[..n];
    let has_bom = slice.len() >= 3 && slice[..3] == [0xEF, 0xBB, 0xBF];
    let mut crlf = 0usize;
    let mut bare_lf = 0usize;
    for i in 0..slice.len() {
        if slice[i] == b'\n' {
            if i > 0 && slice[i - 1] == b'\r' {
                crlf += 1;
            } else {
                bare_lf += 1;
            }
        }
    }
    (has_bom, crlf > 0 && crlf >= bare_lf)
}

/// Faltet häufige kyrillische/griechische Homoglyphen + unsichtbare Zeichen auf ASCII-Kleinbuchstaben,
/// um Unicode-Bypass auf geschützte Dateinamen (`АGENTS.md`, `CLАUDE.md`, `.clаude`) sowie
/// zerstörte Slugs (`Dalteс`) sicher zu verhindern.
fn fold_confusable_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        // Zero-Width / Variation / Soft-Hyphen / BiDi ignorieren
        if matches!(
            ch,
            '\u{00AD}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FE00}'..='\u{FE0F}'
        ) {
            continue;
        }
        let mapped = match ch {
            'А' | 'а' | 'Α' | 'α' => 'a',
            'В' | 'в' | 'Β' => 'b',
            'С' | 'с' | 'Ϲ' | 'ϲ' => 'c',
            'ԁ' | 'Ԁ' => 'd',
            'Е' | 'е' | 'Ε' | 'ε' | 'Ё' | 'ё' => 'e',
            'ɡ' => 'g',
            'Н' | 'н' | 'Η' | 'Һ' | 'һ' => 'h',
            'І' | 'і' | 'Ι' | 'ι' | 'Ї' | 'ї' | 'Ӏ' | 'ӏ' => 'i',
            'Ј' | 'ј' => 'j',
            'К' | 'к' | 'Κ' | 'κ' => 'k',
            'М' | 'м' | 'Μ' => 'm',
            'Ν' => 'n',
            'О' | 'о' | 'Ο' | 'ο' => 'o',
            'Р' | 'р' | 'Ρ' | 'ρ' => 'p',
            'Ѕ' | 'ѕ' => 's',
            'Т' | 'т' | 'Τ' | 'τ' => 't',
            'У' | 'у' | 'Υ' | 'υ' => 'y',
            'Ѵ' | 'ѵ' | 'ν' => 'v',
            'Ԝ' | 'ԝ' => 'w',
            'Х' | 'х' | 'Χ' | 'χ' => 'x',
            'Ζ' | 'ζ' => 'z',
            '\u{FF01}'..='\u{FF5E}' => {
                // Audit L-3: Fullwidth ASCII (`ＡGENTS.md`, `．claude`) normalisieren
                char::from(((ch as u32) - 0xFEE0) as u8).to_ascii_lowercase()
            }
            other => other.to_ascii_lowercase(),
        };
        out.push(mapped);
    }
    out
}

const MAX_MARKDOWN_DOC_BYTES: usize = 256 * 1024;
const MAX_FOLDER_MEMORY_READ_BYTES: usize = 32 * 1024;

fn is_forbidden_markdown_doc_filename(name_raw: &str) -> bool {
    let check_stem = |folded: &str| -> bool {
        let stem = folded
            .strip_suffix(".markdown")
            .or_else(|| folded.strip_suffix(".md"))
            .unwrap_or(folded);
        matches!(
            stem,
            "agents"
                | "claude"
                | "soul"
                | "memory"
                | "user"
                | "skill"
                | "gemini"
                | "copilot-instructions"
        ) || stem.starts_with("agents.")
            || stem.starts_with("claude.")
    };
    let folded_i = fold_confusable_ascii(name_raw);
    if check_stem(&folded_i) {
        return true;
    }
    // Audit L-3: Kyrillische Palochka (`Ӏ`/`ӏ`) kann sowohl `I` als auch `l` (z. B. `CӀAUDE.md`) imitieren
    if name_raw.contains(['Ӏ', 'ӏ']) {
        let with_l = name_raw.replace(['Ӏ', 'ӏ'], "l");
        let folded_l = fold_confusable_ascii(&with_l);
        if check_stem(&folded_l) {
            return true;
        }
    }
    false
}

fn is_forbidden_markdown_dir_segment(seg_raw: &str) -> bool {
    let folded = fold_confusable_ascii(seg_raw);
    if (seg_raw.starts_with('.') || folded.starts_with('.')) && !seg_raw.is_ascii() {
        // Versteckte Punkt-Ordner mit Nicht-ASCII-Zeichen (z. B. `.clаude`, `．claude`) fail-closed ablehnen
        return true;
    }
    let check_dir = |s: &str| -> bool {
        matches!(
            s,
            ".hermes"
                | ".claude"
                | ".cursor"
                | ".git"
                | ".github"
                | ".agents"
                | ".codex"
                | ".windsurf"
        )
    };
    if check_dir(&folded) {
        return true;
    }
    if seg_raw.contains(['Ӏ', 'ӏ']) {
        let folded_l = fold_confusable_ascii(&seg_raw.replace(['Ӏ', 'ӏ'], "l"));
        if check_dir(&folded_l) {
            return true;
        }
    }
    false
}

fn is_windows_reserved_stem(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn slugify_md_doc_name(raw: &str) -> String {
    let mut expanded = String::with_capacity(raw.len() + 8);
    for ch in raw.trim().chars() {
        match ch {
            'ä' | 'Ä' => expanded.push_str("ae"),
            'ö' | 'Ö' => expanded.push_str("oe"),
            'ü' | 'Ü' => expanded.push_str("ue"),
            'ß' => expanded.push_str("ss"),
            _ => expanded.push(ch),
        }
    }
    let folded = fold_confusable_ascii(&expanded);
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in folded.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let clean = slug.trim_matches('-').to_string();
    if clean.is_empty() || is_windows_reserved_stem(&clean) {
        "eintrag".to_string()
    } else {
        clean
    }
}

fn validate_relative_markdown_path(raw: &str) -> Result<Vec<String>, String> {
    let normalized = raw.trim().replace('\\', "/");
    if normalized.is_empty() {
        return Err("Pfad darf nicht leer sein.".to_string());
    }
    if normalized.starts_with('/')
        || normalized.contains(':')
        || normalized.chars().any(|c| c.is_control())
    {
        return Err(
            "Nur relative `.md`-Pfade innerhalb des Zielordners sind erlaubt (kein Laufwerk/Root)."
                .to_string(),
        );
    }
    let mut segments: Vec<String> = Vec::new();
    for raw_seg in normalized.split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        // Audit HIGH-2: Abschließende Punkte/Leerzeichen vor Trim blockieren (Windows-Normalisierung `.hermes.` -> `.hermes`).
        if raw_seg.ends_with('.') || raw_seg.ends_with(' ') || raw_seg.starts_with(' ') {
            return Err(format!(
                "Ungültiges Pfadsegment (führende/abschließende Leerzeichen oder Punkte) blockiert: '{raw_seg}'"
            ));
        }
        let s = raw_seg;
        if s == ".." || is_windows_reserved_stem(s) {
            return Err(format!("Ungültiges Pfadsegment blockiert: '{s}'"));
        }
        segments.push(s.to_string());
    }
    if segments.is_empty() {
        return Err("Ungültiger relativer Dokumentpfad.".to_string());
    }
    for dir_seg in &segments[..segments.len().saturating_sub(1)] {
        let low = dir_seg.to_ascii_lowercase();
        if is_forbidden_markdown_dir_segment(&low) {
            return Err(format!(
                "Geschütztes Konfigurations-/Agent-Verzeichnis '{dir_seg}' darf nicht über markdown_doc_write beschrieben werden."
            ));
        }
    }
    let last_lower = segments
        .last()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !(last_lower.ends_with(".md") || last_lower.ends_with(".markdown")) {
        return Err(
            "markdown_doc_write schreibt ausschließlich Markdown-Dateien (.md / .markdown)."
                .to_string(),
        );
    }
    if is_forbidden_markdown_doc_filename(&last_lower) {
        return Err(format!(
            "Geschützte Agent-Instruktions-/Global-Memory-Datei '{last_lower}' darf nicht über markdown_doc_write überschrieben werden."
        ));
    }
    Ok(segments)
}

/// Wählt deterministisch den schreibbaren Ziel-Wurzelordner gemäß Guardrails & 2-Zonen-Regeln:
/// 1. `project` (aktives Projekt-/Arbeitsverzeichnis, wenn schreibbar)
/// 2. `shared` (optionaler Immer-Mount `/shared`, wenn `rw` und schreibbar)
/// 3. `sandbox` (isolierter Session-Sandbox-Ordner `/sandbox`, stets schreibbar).
pub(crate) fn resolve_markdown_doc_write_root(
    eff_guardrails: &hermes_tools::GuardrailConfig,
    preferred_scope: &str,
) -> Result<(&'static str, std::path::PathBuf), String> {
    let scope = preferred_scope.trim().to_ascii_lowercase();
    let check_host_root = |dir: &str| -> Option<std::path::PathBuf> {
        let trimmed = dir.trim();
        if trimmed.is_empty() || validate_windows_unsafe_path(trimmed).is_err() {
            return None;
        }
        let p = std::path::PathBuf::from(trimmed);
        let meta = std::fs::symlink_metadata(&p).ok()?;
        if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&p, &meta) || !meta.is_dir() {
            return None;
        }
        let probe = p.join("FOLDER_MEMORY.md");
        let probe_s = probe.to_string_lossy();
        if eff_guardrails.path_blocked(&probe_s)
            || eff_guardrails.is_path_in_attachments_area(&probe_s)
            || eff_guardrails.is_path_in_skills_area(&probe_s)
        {
            return None;
        }
        if eff_guardrails.write_allowed_host(&probe_s).is_ok() {
            Some(p)
        } else {
            None
        }
    };

    if matches!(scope.as_str(), "" | "auto" | "project") {
        if let Some(proj) = eff_guardrails.project_dir.as_deref()
            && let Some(p) = check_host_root(proj)
        {
            return Ok(("project", p));
        }
        if scope == "project" {
            return Err(
                "Projektverzeichnis ist derzeit nicht schreibbar (Sandbox RO aktiv — aktiviere Stufe-1 Ordner-Lease oder nutze scope='auto'/'sandbox')."
                    .to_string(),
            );
        }
    }

    if matches!(scope.as_str(), "" | "auto" | "shared") {
        let am_mode = hermes_tools::guardrails::parse_always_mount_mode(
            &eff_guardrails.always_mount_mode,
        );
        if am_mode == "rw"
            && let Some(am_dir) = eff_guardrails.always_mount_dir.as_deref()
            && let Some(p) = check_host_root(am_dir)
        {
            return Ok(("shared", p));
        }
        if scope == "shared" {
            return Err(
                "Kein schreibbarer Immer-Mount (`/shared` im RW-Modus) konfiguriert.".to_string(),
            );
        }
    }

    if let Some(sb) = eff_guardrails.session_sandbox_dir.as_deref() {
        let trimmed = sb.trim();
        if !trimmed.is_empty() && validate_windows_unsafe_path(trimmed).is_ok() {
            let sb_path = std::path::PathBuf::from(trimmed);
            if let Ok(m) = std::fs::symlink_metadata(&sb_path)
                && (hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&sb_path, &m)
                    || !m.is_dir())
            {
                return Err("Sandbox-Wurzelverzeichnis ist ungültig oder ein Symlink/Junction.".to_string());
            }
            return Ok(("sandbox", sb_path));
        }
    }
    Err("Kein schreibbarer Zielordner (Projekt, RW /shared oder /sandbox) verfügbar.".to_string())
}

fn read_file_bounded_no_symlink(
    path: &std::path::Path,
    max_bytes: usize,
    append_truncation_marker: bool,
) -> Option<String> {
    use std::io::Read;
    let mut f = hermes_tools::file_ops::open_file_read_no_symlink(path).ok()?;
    let mut buf = Vec::new();
    f.by_ref().take((max_bytes + 1) as u64).read_to_end(&mut buf).ok()?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated && append_truncation_marker {
        text.push_str(&format!("\n\n[… gekürzt auf {} KiB …]", max_bytes / 1024));
    }
    Some(text)
}

fn validate_markdown_target_under_root(
    root: &std::path::Path,
    scope_name: &str,
    rel_segments: &[String],
    eff_guardrails: &hermes_tools::GuardrailConfig,
    allow_missing_sandbox_root: bool,
) -> Result<std::path::PathBuf, String> {
    if let Ok(root_meta) = std::fs::symlink_metadata(root) {
        if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(root, &root_meta)
            || !root_meta.is_dir()
        {
            return Err("Ziel-Wurzelordner ist ungültig oder ein Symlink/Junction.".to_string());
        }
    } else if !(allow_missing_sandbox_root && scope_name == "sandbox") {
        return Err("Ziel-Wurzelordner nicht zugänglich.".to_string());
    }
    let mut dest = root.to_path_buf();
    for seg in rel_segments {
        dest.push(seg);
        if let Ok(m) = std::fs::symlink_metadata(&dest)
            && hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&dest, &m)
        {
            return Err("Symlink/Junction im Zielpfad blockiert.".to_string());
        }
    }
    let dest_s = dest.to_string_lossy().into_owned();
    validate_windows_unsafe_path(&dest_s)?;
    let root_real = hermes_tools::GuardrailConfig::canonical_or_normalized(&root.to_string_lossy());
    let dest_real = hermes_tools::GuardrailConfig::canonical_or_normalized(&dest_s);
    if !hermes_tools::GuardrailConfig::path_within_root(&dest_real, &root_real)
        || eff_guardrails.path_blocked(&dest_s)
        || eff_guardrails.path_blocked(&dest_real)
        || eff_guardrails.is_path_in_attachments_area(&dest_s)
        || eff_guardrails.is_path_in_attachments_area(&dest_real)
        || eff_guardrails.is_path_in_skills_area(&dest_s)
        || eff_guardrails.is_path_in_skills_area(&dest_real)
        || hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
            &dest_s,
            &root.to_string_lossy(),
        )
    {
        return Err("Zielpfad liegt außerhalb des erlaubten Ordners oder ist gesperrt.".to_string());
    }
    if scope_name != "sandbox" {
        eff_guardrails.write_allowed_host(&dest_s)?;
    }
    Ok(dest)
}

fn write_markdown_safe_under_root(
    root: &std::path::Path,
    scope_name: &str,
    rel_segments: &[String],
    bytes: &[u8],
    eff_guardrails: &hermes_tools::GuardrailConfig,
) -> Result<std::path::PathBuf, String> {
    if bytes.len() > MAX_MARKDOWN_DOC_BYTES {
        return Err(format!(
            "Markdown-Dokument überschreitet das Limit von {} KiB.",
            MAX_MARKDOWN_DOC_BYTES / 1024
        ));
    }
    // Audit R2-M1: Zielpfad & Wurzelordner VOR jedem `create_dir_all` gegen Dangling-Symlinks/Junctions prüfen!
    let _pre_dest = validate_markdown_target_under_root(
        root,
        scope_name,
        rel_segments,
        eff_guardrails,
        true,
    )?;
    if scope_name == "sandbox" && std::fs::symlink_metadata(root).is_err() {
        if let Some(sb_parent) = root.parent()
            && hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
                &root.to_string_lossy(),
                &sb_parent.to_string_lossy(),
            )
        {
            return Err("Symlink/Junction im Sandbox-Wurzelpfad blockiert.".to_string());
        }
        std::fs::create_dir_all(root)
            .map_err(|e| format!("Sandbox-Ordner konnte nicht angelegt werden: {e}"))?;
    }
    let dest = validate_markdown_target_under_root(
        root,
        scope_name,
        rel_segments,
        eff_guardrails,
        false,
    )?;
    let dest_s = dest.to_string_lossy().into_owned();
    if let Some(parent) = dest.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Ziel-Unterordner konnte nicht angelegt werden: {e}"))?;
    }
    if hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
        &dest_s,
        &root.to_string_lossy(),
    ) {
        return Err("Symlink-Komponente im Zielpfad blockiert.".to_string());
    }
    hermes_tools::file_ops::write_file_no_symlink(&dest, bytes, false)
        .map_err(|e| format!("Markdown-Datei konnte nicht geschrieben werden: {e}"))?;
    Ok(dest)
}

/// Audit H-2: Sichere, kanonische Auflösung eines expliziten `target_dir` für
/// `markdown_doc_write` und `folder_memory` (kein CWD-Drift bei relativen Pfaden, kein
/// Trailing-Slash-Junction-Bypass unter Windows, keine geschützten `.claude`/`.git`-Ordner).
fn resolve_explicit_markdown_target_dir(
    td_raw: &str,
    probe_rel: &[&str],
    eff_guardrails: &hermes_tools::GuardrailConfig,
) -> Result<std::path::PathBuf, String> {
    let raw_trimmed = td_raw.trim();
    if raw_trimmed.is_empty() {
        return Err("target_dir darf nicht leer sein.".to_string());
    }
    validate_windows_unsafe_path(raw_trimmed)?;
    let normalized_td = hermes_tools::GuardrailConfig::normalize_host_path_input(raw_trimmed);
    validate_windows_unsafe_path(&normalized_td)?;

    // Trailing-Slashes abstreifen (außer Root wie `/` oder `C:\`), damit Windows `symlink_metadata`
    // keinen NTFS-Junction/Reparse-Point still dereferenziert!
    let strip_trailing_seps = |s: &str| -> String {
        let mut t = s.to_string();
        while t.len() > 1 && (t.ends_with('\\') || t.ends_with('/')) {
            let bytes = t.as_bytes();
            if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                break;
            }
            t.pop();
        }
        t
    };
    let cleaned_td = strip_trailing_seps(&normalized_td);
    let raw_path = std::path::PathBuf::from(&cleaned_td);
    // Relative Pfade niemals gegen das Gateway-Prozess-CWD auflösen, sondern strikt gegen `project_dir`!
    let candidate_path = if raw_path.is_absolute() {
        raw_path
    } else {
        let Some(proj) = eff_guardrails
            .project_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(
                "Relatives target_dir ohne aktives Projektverzeichnis wird sicherheitshalber abgelehnt."
                    .to_string(),
            );
        };
        std::path::PathBuf::from(proj).join(raw_path)
    };
    let candidate_clean = std::path::PathBuf::from(strip_trailing_seps(
        &candidate_path.to_string_lossy(),
    ));

    // Jeden Komponenten-Abschnitt auf `..`, geschützte Config-Verzeichnisse und Symlinks/Junctions prüfen
    let mut prefix = std::path::PathBuf::new();
    for comp in candidate_clean.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err("target_dir darf keine '..'-Segmente enthalten.".to_string());
            }
            std::path::Component::Normal(os_seg) => {
                let seg_str = os_seg.to_string_lossy();
                if is_forbidden_markdown_dir_segment(&seg_str.to_ascii_lowercase()) {
                    return Err(format!(
                        "Geschütztes Konfigurations-/Agent-Verzeichnis '{seg_str}' ist als target_dir gesperrt."
                    ));
                }
                prefix.push(comp);
                let Ok(meta) = std::fs::symlink_metadata(&prefix) else {
                    return Err(format!(
                        "target_dir existiert nicht oder ist nicht lesbar: '{td_raw}'"
                    ));
                };
                if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&prefix, &meta)
                    || !meta.is_dir()
                {
                    return Err(
                        "target_dir muss ein existierendes reales Verzeichnis sein (kein Symlink/Junction)."
                            .to_string(),
                    );
                }
            }
            _ => {
                prefix.push(comp);
            }
        }
    }

    let meta = std::fs::symlink_metadata(&candidate_clean).map_err(|_| {
        format!("target_dir existiert nicht oder ist nicht lesbar: '{td_raw}'")
    })?;
    if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&candidate_clean, &meta)
        || !meta.is_dir()
    {
        return Err(
            "target_dir muss ein existierendes reales Verzeichnis sein (kein Symlink/Junction)."
                .to_string(),
        );
    }

    let canon_raw = std::fs::canonicalize(&candidate_clean).map_err(|e| {
        format!("target_dir konnte nicht kanonisch aufgelöst werden: {e}")
    })?;
    let canon_s_raw = canon_raw.to_string_lossy();
    let canon_s = canon_s_raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&canon_s_raw)
        .to_string();
    validate_windows_unsafe_path(&canon_s)?;
    let canon_p = std::path::PathBuf::from(&canon_s);
    if canon_p.parent().is_none() {
        return Err("Laufwerks-/System-Wurzelverzeichnis ist als target_dir gesperrt.".to_string());
    }
    for comp in canon_p.components() {
        if let std::path::Component::Normal(os_seg) = comp {
            let seg_str = os_seg.to_string_lossy();
            if is_forbidden_markdown_dir_segment(&seg_str.to_ascii_lowercase()) {
                return Err(format!(
                    "Geschütztes Konfigurations-/Agent-Verzeichnis '{seg_str}' ist als target_dir gesperrt."
                ));
            }
        }
    }

    let mut probe = canon_p.clone();
    for seg in probe_rel {
        probe.push(seg);
    }
    let probe_s = probe.to_string_lossy();
    if eff_guardrails.path_blocked(&canon_s)
        || eff_guardrails.path_blocked(&probe_s)
        || eff_guardrails.is_path_in_attachments_area(&canon_s)
        || eff_guardrails.is_path_in_attachments_area(&probe_s)
        || eff_guardrails.is_path_in_skills_area(&canon_s)
        || eff_guardrails.is_path_in_skills_area(&probe_s)
    {
        return Err("target_dir ist gesperrt (blocked_paths / Attachments / Skills).".to_string());
    }
    eff_guardrails.write_allowed_host(&probe_s)?;
    Ok(canon_p)
}

/// v0.6.2 (P1.9 / P0.3): Lese-Variante von `resolve_explicit_markdown_target_dir` —
/// identische Symlink-, Junction-, Traversal- & Blocked-Segment-Prüfung, prüft aber `read_allowed_host`.
fn resolve_explicit_markdown_target_dir_readonly(
    td_raw: &str,
    eff_guardrails: &hermes_tools::GuardrailConfig,
) -> Result<std::path::PathBuf, String> {
    let raw_trimmed = td_raw.trim();
    if raw_trimmed.is_empty() {
        return Err("target_dir darf nicht leer sein.".to_string());
    }
    validate_windows_unsafe_path(raw_trimmed)?;
    let normalized_td = hermes_tools::GuardrailConfig::normalize_host_path_input(raw_trimmed);
    validate_windows_unsafe_path(&normalized_td)?;
    let strip_trailing_seps = |s: &str| -> String {
        let mut t = s.to_string();
        while t.len() > 1 && (t.ends_with('\\') || t.ends_with('/')) {
            let bytes = t.as_bytes();
            if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                break;
            }
            t.pop();
        }
        t
    };
    let cleaned_td = strip_trailing_seps(&normalized_td);
    let raw_path = std::path::PathBuf::from(&cleaned_td);
    let candidate_path = if raw_path.is_absolute() {
        raw_path
    } else {
        let Some(proj) = eff_guardrails
            .project_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(
                "Relatives Verzeichnis ohne aktives Projektverzeichnis wird abgelehnt."
                    .to_string(),
            );
        };
        std::path::PathBuf::from(proj).join(raw_path)
    };
    let candidate_clean = std::path::PathBuf::from(strip_trailing_seps(
        &candidate_path.to_string_lossy(),
    ));
    let mut prefix = std::path::PathBuf::new();
    for comp in candidate_clean.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err("Pfad darf keine '..'-Segmente enthalten.".to_string());
            }
            std::path::Component::Normal(os_seg) => {
                let seg_str = os_seg.to_string_lossy();
                if is_forbidden_markdown_dir_segment(&seg_str.to_ascii_lowercase()) {
                    return Err(format!(
                        "Geschütztes Verzeichnis '{seg_str}' ist gesperrt."
                    ));
                }
                prefix.push(comp);
                let Ok(meta) = std::fs::symlink_metadata(&prefix) else {
                    return Err(format!(
                        "Verzeichnis existiert nicht oder ist nicht lesbar: '{td_raw}'"
                    ));
                };
                if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&prefix, &meta)
                    || !meta.is_dir()
                {
                    return Err(
                        "Ziel muss ein existierendes reales Verzeichnis sein (kein Symlink/Junction)."
                            .to_string(),
                    );
                }
            }
            _ => {
                prefix.push(comp);
            }
        }
    }
    let canon_raw = std::fs::canonicalize(&candidate_clean)
        .map_err(|e| format!("Verzeichnis konnte nicht kanonisch aufgelöst werden: {e}"))?;
    let canon_s_raw = canon_raw.to_string_lossy();
    let canon_s = canon_s_raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&canon_s_raw)
        .to_string();
    validate_windows_unsafe_path(&canon_s)?;
    let canon_p = std::path::PathBuf::from(&canon_s);
    if canon_p.parent().is_none() {
        return Err("Laufwerks-/System-Wurzelverzeichnis ist gesperrt.".to_string());
    }
    for comp in canon_p.components() {
        if let std::path::Component::Normal(os_seg) = comp {
            let seg_str = os_seg.to_string_lossy();
            if is_forbidden_markdown_dir_segment(&seg_str.to_ascii_lowercase()) {
                return Err(format!(
                    "Geschütztes Verzeichnis '{seg_str}' ist gesperrt."
                ));
            }
        }
    }
    if eff_guardrails.path_blocked(&canon_s)
        || eff_guardrails.is_path_in_attachments_area(&canon_s)
        || eff_guardrails.is_path_in_skills_area(&canon_s)
    {
        return Err("Verzeichnis ist gesperrt (blocked_paths / Attachments / Skills).".to_string());
    }
    eff_guardrails.read_allowed_host(&canon_s)?;
    Ok(canon_p)
}

/// Listet sichere `.hermes-docs/*.md` Dateinamen unter einem Root (keine Symlinks/Junctions).
fn list_safe_hermes_docs_under_root(
    root: &std::path::Path,
    eff_guardrails: &hermes_tools::GuardrailConfig,
) -> Vec<String> {
    let docs_dir = root.join(".hermes-docs");
    let root_s = root.to_string_lossy();
    let docs_s = docs_dir.to_string_lossy();
    if eff_guardrails.path_blocked(&docs_s)
        || hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(&docs_s, &root_s)
    {
        return Vec::new();
    }
    let Ok(dm) = std::fs::symlink_metadata(&docs_dir) else {
        return Vec::new();
    };
    if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&docs_dir, &dm) || !dm.is_dir() {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(&docs_dir) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let pm = std::fs::symlink_metadata(&p).ok()?;
            if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&p, &pm) || !pm.is_file() {
                return None;
            }
            let fname = e.file_name().to_string_lossy().to_string();
            if fname.to_ascii_lowercase().ends_with(".md")
                && !fname.eq_ignore_ascii_case("FOLDER_MEMORY.md")
            {
                Some(fname)
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out.truncate(32);
    out
}

/// v0.6.2 (P1.9b): Erkennt typische vereinzelte CJK-Token-Glitches in überwiegend lateinischem
/// Text (z. B. `zu脆弱`, `同日`), ohne reguläre chinesische/japanische Texte abzulehnen.
fn detect_stray_cjk_token_glitch(text: &str) -> Option<String> {
    let mut latin_chars = 0usize;
    let mut cjk_chars: Vec<char> = Vec::new();
    for ch in text.chars() {
        if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            cjk_chars.push(ch);
        } else if ch.is_ascii_alphabetic()
            || matches!(ch, 'ä' | 'ö' | 'ü' | 'Ä' | 'Ö' | 'Ü' | 'ß')
        {
            latin_chars += 1;
        }
    }
    if !cjk_chars.is_empty() && cjk_chars.len() <= 8 && latin_chars >= 20 && latin_chars >= cjk_chars.len() * 5 {
        let sample: String = cjk_chars.into_iter().take(6).collect();
        Some(format!(
            "Verdächtiger Fremdsprachen-Token-Glitch ('{sample}') im lateinischen Text erkannt — bitte korrigieren und sauber auf Deutsch/Englisch erneut speichern."
        ))
    } else {
        None
    }
}

fn run_markdown_doc_write(
    args: &Value,
    eff_guardrails: &hermes_tools::GuardrailConfig,
    db: &hermes_state::StateDb,
    session_id: &str,
) -> String {
    let mode_raw = args["mode"]
        .as_str()
        .unwrap_or("overwrite")
        .trim()
        .to_ascii_lowercase();
    let explicit_target_dir = args["target_dir"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // v0.6.2 (P1.9c): Read-Only `list` & `read` Modi für `.hermes-docs/*.md` (kein Schreib-Lease nötig!)
    if matches!(mode_raw.as_str(), "list" | "read") {
        let mut roots: Vec<(String, std::path::PathBuf)> = Vec::new();
        if let Some(td_raw) = explicit_target_dir {
            match resolve_explicit_markdown_target_dir_readonly(td_raw, eff_guardrails) {
                Ok(p) => roots.push(("target_dir".to_string(), p)),
                Err(e) => return json!({ "ok": false, "error": e }).to_string(),
            }
        } else {
            let mut seen_canons = std::collections::HashSet::new();
            let mut push_root = |lbl: &str, path_str: &str| {
                let p = std::path::PathBuf::from(path_str);
                let canon = hermes_tools::GuardrailConfig::canonical_or_normalized(path_str);
                if seen_canons.insert(canon) {
                    roots.push((lbl.to_string(), p));
                }
            };
            if let Some(proj) = eff_guardrails
                .project_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                push_root("project", proj);
            }
            for extra in &eff_guardrails.extra_workspace_dirs {
                let t = extra.trim();
                if !t.is_empty() {
                    push_root("workspace", t);
                }
            }
            if let Some(sb) = eff_guardrails
                .session_sandbox_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                push_root("sandbox", sb);
            }
        }
        if mode_raw == "list" {
            let mut docs: Vec<Value> = Vec::new();
            for (scope_lbl, root) in &roots {
                for fname in list_safe_hermes_docs_under_root(root, eff_guardrails) {
                    let display = if scope_lbl == "sandbox" {
                        format!("/sandbox/.hermes-docs/{fname}")
                    } else {
                        root.join(".hermes-docs").join(&fname).to_string_lossy().into_owned()
                    };
                    docs.push(json!({
                        "scope": scope_lbl,
                        "name": fname,
                        "path": display,
                    }));
                }
            }
            return json!({ "ok": true, "mode": "list", "docs": docs }).to_string();
        }
        // mode == "read"
        let req_path = args["path"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let req_title = args["title"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let rel_candidates: Vec<Vec<String>> = if let Some(rp) = req_path {
            match validate_relative_markdown_path(rp) {
                Ok(segs) => {
                    // Audit MEDIUM-3: `markdown_doc_write(mode="read")` strikt auf `.hermes-docs/` begrenzen!
                    if segs.first().map(String::as_str) != Some(".hermes-docs") {
                        return json!({
                            "ok": false,
                            "error": "Für mode='read' muss 'path' innerhalb von '.hermes-docs/' liegen (z. B. '.hermes-docs/plan-xyz.md')."
                        })
                        .to_string();
                    }
                    vec![segs]
                }
                Err(e) => return json!({ "ok": false, "error": e }).to_string(),
            }
        } else if let Some(t) = req_title {
            let slug = slugify_md_doc_name(t);
            ["plan", "progress", "analysis", "handoff", "debug", "note"]
                .iter()
                .map(|k| vec![".hermes-docs".to_string(), format!("{k}-{slug}.md")])
                .collect()
        } else {
            return json!({
                "ok": false,
                "error": "Für mode='read' muss 'path' oder 'title' angegeben werden."
            })
            .to_string();
        };
        for (scope_lbl, root) in &roots {
            if let Ok(rm) = std::fs::symlink_metadata(root)
                && hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(root, &rm)
            {
                continue;
            }
            let Ok(root_real_pb) = std::fs::canonicalize(root) else {
                continue;
            };
            let root_real_s = hermes_tools::GuardrailConfig::normalize_path(&root_real_pb.to_string_lossy());
            let root_s = root.to_string_lossy();
            for rel_segs in &rel_candidates {
                let mut cand = root.clone();
                for s in rel_segs {
                    cand.push(s);
                }
                let cand_s = cand.to_string_lossy();
                if eff_guardrails.path_blocked(&cand_s)
                    || hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(&cand_s, &root_s)
                {
                    continue;
                }
                let Ok(cand_real_pb) = std::fs::canonicalize(&cand) else {
                    continue;
                };
                let cand_real_s = hermes_tools::GuardrailConfig::normalize_path(&cand_real_pb.to_string_lossy());
                if !hermes_tools::GuardrailConfig::path_within_root(&cand_real_s, &root_real_s)
                    || eff_guardrails.path_blocked(&cand_real_s)
                    || eff_guardrails.is_path_in_attachments_area(&cand_real_s)
                    || eff_guardrails.is_path_in_skills_area(&cand_real_s)
                {
                    continue;
                }
                if let Some(content) =
                    read_file_bounded_no_symlink(&cand, MAX_MARKDOWN_DOC_BYTES / 2, false)
                {
                    let display = if scope_lbl == "sandbox" {
                        format!("/sandbox/{}", rel_segs.join("/"))
                    } else {
                        cand_s.into_owned()
                    };
                    return json!({
                        "ok": true,
                        "mode": "read",
                        "scope": scope_lbl,
                        "path": display,
                        "content": content,
                    })
                    .to_string();
                }
            }
        }
        return json!({
            "ok": false,
            "error": "Kein passendes Markdown-Dokument unter .hermes-docs gefunden."
        })
        .to_string();
    }

    let title = args["title"].as_str().map(str::trim).unwrap_or("");
    let content = args["content"].as_str().unwrap_or("");
    if title.is_empty() || content.trim().is_empty() {
        return json!({
            "ok": false,
            "error": "Parameter 'title' und 'content' sind erforderlich."
        })
        .to_string();
    }
    let mut kind = match args["kind"]
        .as_str()
        .unwrap_or("progress")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "plan" => "plan",
        "analysis" => "analysis",
        "handoff" => "handoff",
        "debug" => "debug",
        "note" => "note",
        _ => "progress",
    };
    let mode = match mode_raw.as_str() {
        "append" => "append",
        _ => "overwrite",
    };
    let req_scope = args["scope"].as_str().unwrap_or("auto");
    let (scope_name, root) = if let Some(td_raw) = explicit_target_dir {
        match resolve_explicit_markdown_target_dir(
            td_raw,
            &[".hermes-docs", "INDEX.md"],
            eff_guardrails,
        ) {
            Ok(p) => ("target_dir", p),
            Err(e) => return json!({ "ok": false, "error": e }).to_string(),
        }
    } else {
        match resolve_markdown_doc_write_root(eff_guardrails, req_scope) {
            Ok(pair) => pair,
            Err(e) => return json!({ "ok": false, "error": e }).to_string(),
        }
    };
    let mut rel_segments = if let Some(raw_p) = args["path"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match validate_relative_markdown_path(raw_p) {
            Ok(segs) => segs,
            Err(e) => return json!({ "ok": false, "error": e }).to_string(),
        }
    } else {
        let slug = slugify_md_doc_name(title);
        vec![".hermes-docs".to_string(), format!("{kind}-{slug}.md")]
    };
    // v0.6.2 (P1.9c): Bei `mode="append"` ohne explizites `path`: falls `{kind}-{slug}.md` noch
    // nicht existiert, ein eindeutig vorhandenes `{other_kind}-{slug}.md` weiterführen statt ein
    // verwaistes Duplikat anzulegen!
    if mode == "append"
        && args["path"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        let primary_cand = root.join(&rel_segments[0]).join(&rel_segments[1]);
        if !primary_cand.exists() {
            let slug = slugify_md_doc_name(title);
            let mut alt_hits: Vec<(&'static str, String)> = Vec::new();
            for alt_kind in ["plan", "progress", "analysis", "handoff", "debug", "note"] {
                if alt_kind == kind {
                    continue;
                }
                let fname = format!("{alt_kind}-{slug}.md");
                let p = root.join(".hermes-docs").join(&fname);
                if let Ok(m) = std::fs::symlink_metadata(&p)
                    && !hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&p, &m)
                    && m.is_file()
                {
                    alt_hits.push((alt_kind, fname));
                }
            }
            if alt_hits.len() == 1 {
                kind = alt_hits[0].0;
                rel_segments = vec![".hermes-docs".to_string(), alt_hits[0].1.clone()];
            }
        }
    }

    let now_utc = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    // Audit HIGH-2: Zielpfad VOR einem eventuellen Append-Read vollständig gegen Symlinks/Junctions,
    // Containment und blocked_paths validieren.
    let validated_dest = match validate_markdown_target_under_root(
        &root,
        scope_name,
        &rel_segments,
        eff_guardrails,
        true,
    ) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": e }).to_string(),
    };
    let existing = if mode == "append" {
        read_file_bounded_no_symlink(&validated_dest, MAX_MARKDOWN_DOC_BYTES / 2, false)
    } else {
        None
    };

    let (_, existing_uses_crlf) = detect_existing_file_style_no_symlink(&validated_dest);
    let rendered_raw = match existing {
        Some(prev) if !prev.trim().is_empty() => {
            format!(
                "{}\n\n---\n\n## Update ({now_utc}) — {title}\n\n{}\n",
                prev.trim_end(),
                content.trim()
            )
        }
        _ => {
            format!(
                "# {title}\n\n- **Typ:** `{kind}`\n- **Stand:** {now_utc}\n- **Bereich:** `{scope_name}`\n\n---\n\n{}\n",
                content.trim()
            )
        }
    };
    let rendered = if existing_uses_crlf {
        rendered_raw.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        rendered_raw
    };

    match write_markdown_safe_under_root(
        &root,
        scope_name,
        &rel_segments,
        rendered.as_bytes(),
        eff_guardrails,
    ) {
        Ok(written_path) => {
            let rel_joined = rel_segments.join("/");
            let display_path = if scope_name == "sandbox" {
                format!("/sandbox/{rel_joined}")
            } else {
                written_path.to_string_lossy().into_owned()
            };
            let _ = db.record_audit_event(
                Some(session_id),
                "markdown_docs",
                "written",
                Some("markdown_doc_write"),
                Some("mutating"),
                &format!("scope={scope_name} kind={kind} mode={mode} path={display_path}"),
            );
            let note = if scope_name == "sandbox" {
                "Gespeichert in isolierter Session-Sandbox (/sandbox). Kann über die Vorschau oder den Artefakte-Tab 'Sandbox-Dateien' ins Projekt übernommen werden."
            } else if scope_name == "shared" {
                "Gespeichert im beschreibbaren Immer-Mount (/shared)."
            } else if scope_name == "target_dir" {
                "Direkt im angegebenen Zielordner (target_dir) dokumentiert."
            } else {
                "Direkt im aktiven Projekt-/Arbeitsverzeichnis dokumentiert."
            };
            json!({
                "ok": true,
                "scope": scope_name,
                "resolved_root": root.to_string_lossy(),
                "kind": kind,
                "mode": mode,
                "rel_path": rel_joined,
                "path": display_path,
                "bytes": rendered.len(),
                "note": note,
            })
            .to_string()
        }
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    }
}

/// Aktualisiert oder ergänzt einen benannten `## <section>`-Abschnitt in `FOLDER_MEMORY.md`.
pub(crate) fn update_folder_memory_markdown(
    existing: &str,
    section: &str,
    content: &str,
    append: bool,
    now_utc: &str,
) -> String {
    let sec_title = section.trim();
    let body = content.trim();
    let header_line = format!("## {sec_title}");
    let base = if existing.trim().is_empty() {
        format!(
            "# FOLDER_MEMORY\n\n> Projektspezifisches Ordner-Gedächtnis (Agent-Doku, Übergabe-Kontext & Fehlersuche). Aktualisiert: {now_utc}\n"
        )
    } else {
        existing.trim_end().to_string()
    };

    let lines: Vec<&str> = base.lines().collect();
    let mut start_idx: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        if line.trim().eq_ignore_ascii_case(&header_line) {
            start_idx = Some(i);
            break;
        }
    }

    if let Some(s_idx) = start_idx {
        let mut end_idx = lines.len();
        for (i, line) in lines.iter().enumerate().skip(s_idx + 1) {
            if line.trim_start().starts_with("## ") {
                end_idx = i;
                break;
            }
        }
        let mut out_lines: Vec<String> = lines[..=s_idx].iter().map(|s| s.to_string()).collect();
        if append {
            let prev_body = lines[s_idx + 1..end_idx].join("\n");
            if !prev_body.trim().is_empty() {
                out_lines.push(String::new());
                out_lines.push(prev_body.trim().to_string());
            }
            out_lines.push(String::new());
            out_lines.push(format!("- *({now_utc})* {body}"));
        } else {
            out_lines.push(String::new());
            out_lines.push(format!("*Stand: {now_utc}*"));
            out_lines.push(String::new());
            out_lines.push(body.to_string());
        }
        if end_idx < lines.len() {
            out_lines.push(String::new());
            out_lines.extend(lines[end_idx..].iter().map(|s| s.to_string()));
        }
        format!("{}\n", out_lines.join("\n").trim_end())
    } else {
        let entry_block = if append {
            format!("- *({now_utc})* {body}")
        } else {
            format!("*Stand: {now_utc}*\n\n{body}")
        };
        format!("{base}\n\n{header_line}\n\n{entry_block}\n")
    }
}

/// P2-17: Bereinigt 1–4 vereinzelte CJK-Glitch-Zeichen in überwiegend lateinischem
/// `folder_memory`-Text automatisch mit Warnhinweis, statt den gesamten Eintrag abzulehnen.
/// Ab >= 5 CJK-Zeichen bleibt die strikte Ablehnung erhalten.
fn sanitize_mild_cjk_token_glitch_for_memory(text: &str) -> Result<(String, Option<String>), String> {
    let mut latin_chars = 0usize;
    let mut cjk_chars: Vec<char> = Vec::new();
    for ch in text.chars() {
        if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            cjk_chars.push(ch);
        } else if ch.is_ascii_alphabetic()
            || matches!(ch, 'ä' | 'ö' | 'ü' | 'Ä' | 'Ö' | 'Ü' | 'ß')
        {
            latin_chars += 1;
        }
    }
    if !cjk_chars.is_empty()
        && cjk_chars.len() <= 4
        && latin_chars >= 20
        && latin_chars >= cjk_chars.len() * 5
    {
        let sample: String = cjk_chars.iter().copied().collect();
        let cleaned: String = text
            .chars()
            .filter(|ch| !('\u{4E00}'..='\u{9FFF}').contains(ch))
            .collect();
        return Ok((
            cleaned,
            Some(format!(
                "Hinweis: {} vereinzelte CJK-Token-Glitch-Zeichen ('{sample}') wurden automatisch aus FOLDER_MEMORY.md bereinigt.",
                cjk_chars.len()
            )),
        ));
    }
    if let Some(err) = detect_stray_cjk_token_glitch(text) {
        return Err(err);
    }
    Ok((text.to_string(), None))
}

fn run_folder_memory(
    args: &Value,
    eff_guardrails: &hermes_tools::GuardrailConfig,
    db: &hermes_state::StateDb,
    session_id: &str,
) -> String {
    let action = args["action"]
        .as_str()
        .unwrap_or("read")
        .trim()
        .to_ascii_lowercase();

    let explicit_read_target = args["target_dir"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut read_locations: Vec<(&'static str, std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    let mut seen_read_roots = std::collections::HashSet::new();
    let mut push_root_pair =
        |scope_lbl: &'static str, docs_lbl: &'static str, root_pb: std::path::PathBuf| {
            let key = hermes_tools::GuardrailConfig::canonical_or_normalized(
                &root_pb.to_string_lossy(),
            );
            if seen_read_roots.insert(key) {
                read_locations.push((scope_lbl, root_pb.clone(), root_pb.join("FOLDER_MEMORY.md")));
                read_locations.push((
                    docs_lbl,
                    root_pb.clone(),
                    root_pb.join(".hermes-docs").join("FOLDER_MEMORY.md"),
                ));
            }
        };

    if matches!(action.as_str(), "read" | "list" | "get")
        && let Some(td_raw) = explicit_read_target
    {
        // v0.6.2 (P1.9a): `target_dir` auch für `read`/`list`/`get` unterstützen (Fail-Closed!)
        match resolve_explicit_markdown_target_dir_readonly(td_raw, eff_guardrails) {
            Ok(td_root) => push_root_pair("target_dir", "target_dir_docs", td_root),
            Err(e) => return json!({ "ok": false, "error": e }).to_string(),
        }
    } else {
        if let Some(proj) = eff_guardrails
            .project_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            push_root_pair("project", "project_docs", std::path::PathBuf::from(proj));
        }
        // v0.6.2 (P1.9a): Auch `extra_workspace_dirs` beim Lesen/Auflisten durchsuchen
        for extra in &eff_guardrails.extra_workspace_dirs {
            let t = extra.trim();
            if !t.is_empty() {
                push_root_pair("workspace", "workspace_docs", std::path::PathBuf::from(t));
            }
        }
        let am_mode = hermes_tools::guardrails::parse_always_mount_mode(
            &eff_guardrails.always_mount_mode,
        );
        if matches!(am_mode, "ro" | "rw")
            && let Some(am_dir) = eff_guardrails
                .always_mount_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let a = std::path::PathBuf::from(am_dir);
            let key = hermes_tools::GuardrailConfig::canonical_or_normalized(am_dir);
            if seen_read_roots.insert(key) {
                read_locations.push(("shared", a.clone(), a.join("FOLDER_MEMORY.md")));
            }
        }
        if let Some(sb) = eff_guardrails
            .session_sandbox_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let s = std::path::PathBuf::from(sb);
            read_locations.push(("sandbox", s.clone(), s.join("FOLDER_MEMORY.md")));
        }
    }

    if matches!(action.as_str(), "read" | "list" | "get") {
        let mut entries: Vec<Value> = Vec::new();
        let mut docs_found: Vec<Value> = Vec::new();
        let mut seen_doc_roots = std::collections::HashSet::new();
        for (scope_lbl, root_dir, path) in &read_locations {
            let root_key = hermes_tools::GuardrailConfig::canonical_or_normalized(
                &root_dir.to_string_lossy(),
            );
            if seen_doc_roots.insert(root_key) {
                for fname in list_safe_hermes_docs_under_root(root_dir, eff_guardrails) {
                    let doc_disp = if *scope_lbl == "sandbox" {
                        format!("/sandbox/.hermes-docs/{fname}")
                    } else {
                        root_dir
                            .join(".hermes-docs")
                            .join(&fname)
                            .to_string_lossy()
                            .into_owned()
                    };
                    docs_found.push(json!({
                        "scope": scope_lbl,
                        "name": fname,
                        "path": doc_disp,
                    }));
                }
            }
            let p_str = path.to_string_lossy();
            let root_str = root_dir.to_string_lossy();
            // Audit HIGH-1: Intermediate Symlinks/Junctions (z. B. `.hermes-docs` als NTFS-Junction)
            // sowie Root-Containment & kanonisches `path_blocked` vor jedem Lesen prüfen.
            if eff_guardrails.path_blocked(&p_str)
                || hermes_tools::GuardrailConfig::has_symlink_component_at_or_below(
                    &p_str,
                    &root_str,
                )
            {
                continue;
            }
            if let Ok(rm) = std::fs::symlink_metadata(root_dir)
                && (hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(root_dir, &rm)
                    || !rm.is_dir())
            {
                continue;
            }
            let root_real = hermes_tools::GuardrailConfig::canonical_or_normalized(&root_str);
            let cand_real = hermes_tools::GuardrailConfig::canonical_or_normalized(&p_str);
            if !hermes_tools::GuardrailConfig::path_within_root(&cand_real, &root_real)
                || eff_guardrails.path_blocked(&cand_real)
            {
                continue;
            }
            if let Some(content) = read_file_bounded_no_symlink(path, MAX_FOLDER_MEMORY_READ_BYTES, true) {
                let disp = if *scope_lbl == "sandbox" {
                    "/sandbox/FOLDER_MEMORY.md".to_string()
                } else {
                    p_str.into_owned()
                };
                if action == "list" {
                    entries.push(json!({
                        "scope": scope_lbl,
                        "path": disp,
                        "bytes": content.len(),
                    }));
                } else {
                    entries.push(json!({
                        "scope": scope_lbl,
                        "path": disp,
                        "bytes": content.len(),
                        "content": content,
                    }));
                }
            }
        }
        let writable_target = resolve_markdown_doc_write_root(eff_guardrails, "auto")
            .ok()
            .map(|(s, _)| s);
        return json!({
            "ok": true,
            "action": action,
            "writable_target_scope": writable_target,
            "entries": entries,
            "docs": docs_found,
        })
        .to_string();
    }

    if !matches!(action.as_str(), "upsert" | "append") {
        return json!({
            "ok": false,
            "error": format!("Unbekannte folder_memory-Aktion '{action}' (erlaubt: read, list, upsert, append).")
        })
        .to_string();
    }

    let section = args["section"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Aktueller Stand & Hinweise");
    let content = args["content"].as_str().map(str::trim).unwrap_or("");
    if content.is_empty() {
        return json!({
            "ok": false,
            "error": "Parameter 'content' darf für upsert/append nicht leer sein."
        })
        .to_string();
    }
    // v0.6.2 (P1.9b + Audit LOW-6): Qualitäts- & Hygiene-Guards für `folder_memory` (`todo:` erlaubt, Zielname korrekt)
    if let Err(hyp_err) =
        hermes_tools::memory::reject_unverified_hypothesis_for(content, "FOLDER_MEMORY.md", false)
    {
        return json!({ "ok": false, "error": hyp_err }).to_string();
    }
    let (cleaned_content, cjk_warning) = match sanitize_mild_cjk_token_glitch_for_memory(content) {
        Ok(pair) => pair,
        Err(cjk_err) => return json!({ "ok": false, "error": cjk_err }).to_string(),
    };
    let content = cleaned_content.trim();
    if content.is_empty() {
        return json!({
            "ok": false,
            "error": "Parameter 'content' darf nach Bereinigung nicht leer sein."
        })
        .to_string();
    }
    if let Some(long_line) = content.lines().find(|l| l.trim().chars().count() > 500) {
        return json!({
            "ok": false,
            "error": format!(
                "Stichpunkt in folder_memory zu lang ({} Zeichen, max. 500; empfohlen <= 300 Zeichen/Punkt). Bitte in kompakte Telegramm-Stichpunkte aufteilen (lange Analysen gehören in markdown_doc_write).",
                long_line.trim().chars().count()
            )
        })
        .to_string();
    }

    let req_scope = args["scope"].as_str().unwrap_or("auto");
    let explicit_target_dir = args["target_dir"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (scope_name, root) = if let Some(td_raw) = explicit_target_dir {
        match resolve_explicit_markdown_target_dir(td_raw, &["FOLDER_MEMORY.md"], eff_guardrails) {
            Ok(p) => ("target_dir", p),
            Err(e) => return json!({ "ok": false, "error": e }).to_string(),
        }
    } else {
        match resolve_markdown_doc_write_root(eff_guardrails, req_scope) {
            Ok(pair) => pair,
            Err(e) => return json!({ "ok": false, "error": e }).to_string(),
        }
    };
    let rel_segments = vec!["FOLDER_MEMORY.md".to_string()];
    // Audit R2-M1: Zielpfad VOR dem Lesen vollständig gegen Symlinks/Junctions, Containment & blocked_paths validieren!
    let validated_target = match validate_markdown_target_under_root(
        &root,
        scope_name,
        &rel_segments,
        eff_guardrails,
        true,
    ) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": e }).to_string(),
    };
    let (_, existing_uses_crlf) = detect_existing_file_style_no_symlink(&validated_target);
    let existing = read_file_bounded_no_symlink(&validated_target, MAX_MARKDOWN_DOC_BYTES / 2, false)
        .unwrap_or_default();
    let now_utc = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let updated_raw = update_folder_memory_markdown(
        &existing,
        section,
        content,
        action == "append",
        &now_utc,
    );
    let updated = if existing_uses_crlf {
        updated_raw.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        updated_raw
    };

    match write_markdown_safe_under_root(
        &root,
        scope_name,
        &rel_segments,
        updated.as_bytes(),
        eff_guardrails,
    ) {
        Ok(written_path) => {
            let display_path = if scope_name == "sandbox" {
                "/sandbox/FOLDER_MEMORY.md".to_string()
            } else {
                written_path.to_string_lossy().into_owned()
            };
            let _ = db.record_audit_event(
                Some(session_id),
                "markdown_docs",
                "folder_memory_updated",
                Some("folder_memory"),
                Some("mutating"),
                &format!("scope={scope_name} action={action} section={section} path={display_path}"),
            );
            let mut resp = json!({
                "ok": true,
                "scope": scope_name,
                "action": action,
                "section": section,
                "path": display_path,
                "bytes": updated.len(),
            });
            if let Some(warn) = cjk_warning {
                resp["warning"] = json!(warn);
            }
            resp.to_string()
        }
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    }
}

/// Audit R3-MEDIUM-01: Wählt die passende Skill-Wurzel deterministisch — lexikalischer Treffer
/// hat strikten Vorrang vor kanonischer Auflösung (verhindert Cross-Root-Junction-Bypass).
pub(crate) fn resolve_skill_symlink_root<'a>(
    skill_dir: &std::path::Path,
    primary_root: &'a std::path::Path,
    all_roots: &'a [std::path::PathBuf],
) -> &'a std::path::Path {
    if skill_dir.starts_with(primary_root) {
        return primary_root;
    }
    if let Some(lex) = all_roots.iter().find(|r| skill_dir.starts_with(r)) {
        return lex.as_path();
    }
    if let Ok(canon_skill) = std::fs::canonicalize(skill_dir)
        && let Some(canon_hit) = all_roots.iter().find(|r| {
            std::fs::canonicalize(r)
                .ok()
                .is_some_and(|cr| canon_skill.starts_with(&cr))
        })
    {
        return canon_hit.as_path();
    }
    primary_root
}

/// Audit R3-MEDIUM-01: Fail-Closed Symlink-/NTFS-Junction-Prüfung zwischen `root` und `target`.
/// Prüft bei `strip_prefix`-Erfolg vorwärts jede Komponente; bei `strip_prefix`-Mismatch
/// (z. B. Windows-Casing, Relativpfad oder Pfad außerhalb `root`) werden alle existierenden
/// Elternpfade bis zum kanonischen `root` geprüft — wird `root` nicht erreicht, gibt die Funktion
/// fail-closed `true` zurück.
pub(crate) fn has_symlink_on_skill_path(root: &std::path::Path, target: &std::path::Path) -> bool {
    if std::fs::symlink_metadata(root)
        .map(|m| hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(root, &m))
        .unwrap_or(false)
    {
        return true;
    }
    if let Ok(rel) = target.strip_prefix(root) {
        let mut cur = root.to_path_buf();
        for comp in rel.components() {
            cur.push(comp.as_os_str());
            if std::fs::symlink_metadata(&cur)
                .map(|m| hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&cur, &m))
                .unwrap_or(false)
            {
                return true;
            }
        }
        return false;
    }
    // Fail-closed Fallback bei strip_prefix-Mismatch (z. B. Windows-Case-Abweichung oder Fremdpfad).
    let Ok(canon_root) = std::fs::canonicalize(root) else {
        return true;
    };
    for anc in target.ancestors() {
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(anc, &meta) {
                return true;
            }
            if let Ok(canon_anc) = std::fs::canonicalize(anc)
                && canon_anc == canon_root
            {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod skill_symlink_tests {
    use super::*;

    #[test]
    fn v0521_has_symlink_on_skill_path_fails_closed_on_prefix_mismatch_and_external_target() {
        let base = std::env::temp_dir().join(format!(
            "hermes_skill_sym_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let root_a = base.join("SkillsRootA");
        let root_b = base.join("SkillsRootB");
        let skill_dir = root_a.join("my-group").join("child");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        let target = skill_dir.join("SKILL.md");

        // 1. Clean path inside root_a -> false (allowed)
        assert!(!has_symlink_on_skill_path(&root_a, &target));

        // 2. External target outside root_b (`strip_prefix` Err + ancestors never hit root_b) -> true (FAIL-CLOSED!)
        assert!(
            has_symlink_on_skill_path(&root_b, &target),
            "target outside root must fail-closed (return true)"
        );

        // 3. Lexical priority keeps primary_root before alternate roots
        let roots = vec![root_b.clone(), root_a.clone()];
        assert_eq!(
            resolve_skill_symlink_root(&skill_dir, &root_a, &roots),
            root_a.as_path()
        );

        // 4. Case-variant path on Windows still walks ancestors cleanly to canonical root
        #[cfg(windows)]
        {
            let lower_target =
                std::path::PathBuf::from(target.to_string_lossy().to_ascii_lowercase());
            assert!(
                !has_symlink_on_skill_path(&root_a, &lower_target),
                "case-variant clean path inside same root should resolve via ancestor walk"
            );
            assert!(
                has_symlink_on_skill_path(&root_b, &lower_target),
                "case-variant path outside root must still fail-closed"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn v060_decode_text_bytes_cp1252_utf16_and_binary() {
        // UTF-8 & UTF-8 BOM
        let (s1, n1) = decode_text_bytes_with_fallback("Größe: 10 €".as_bytes()).unwrap();
        assert_eq!(s1, "Größe: 10 €");
        assert!(n1.is_none());
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(b"hello");
        let (s2, n2) = decode_text_bytes_with_fallback(&with_bom).unwrap();
        assert_eq!(s2, "hello");
        assert!(n2.is_none());

        // Windows-1252 (0x80='€', 0xE4='ä', 0xF6='ö', 0xFC='ü', 0xDF='ß')
        let cp1252 = [b'1', b'0', b' ', 0x80, b' ', 0xE4, 0xF6, 0xFC, 0xDF];
        let (s3, n3) = decode_text_bytes_with_fallback(&cp1252).unwrap();
        assert_eq!(s3, "10 € äöüß");
        assert!(n3.is_some());

        // UTF-16LE BOM
        let utf16le = [0xFF, 0xFE, b'O', 0x00, b'K', 0x00];
        let (s4, n4) = decode_text_bytes_with_fallback(&utf16le).unwrap();
        assert_eq!(s4, "OK");
        assert!(n4.is_some());

        // Binary rejected cleanly
        let bin = [0x50, 0x4B, 0x03, 0x04, 0x00, 0x14, 0x00];
        let err = decode_text_bytes_with_fallback(&bin).unwrap_err();
        assert!(err.contains("Binärdatei"), "{err}");
    }

    #[test]
    fn v063_normalize_local_file_arg_and_desktop_preview_screenshot_risk() {
        let (p1, q1) = normalize_local_file_arg("file:///C:/Users/demo/scene/index.html?t=1.2#cam");
        assert!(
            p1.ends_with("scene/index.html") || p1.ends_with("scene\\index.html"),
            "file:// must decode cleanly: {p1}"
        );
        assert_eq!(q1.as_deref(), Some("t=1.2"));

        let (p2, q2) = normalize_local_file_arg("/sandbox/scene.html?cam=side");
        assert_eq!(p2, "/sandbox/scene.html");
        assert_eq!(q2.as_deref(), Some("cam=side"));

        // Risk classification: open/read/close are Safe, screenshot is Mutating
        assert_eq!(
            approval::classify_risk(
                "desktop_preview",
                &json!({"action": "open", "url": "/sandbox/a.html"}),
                AgentLoop::check_read_only,
            ),
            approval::RiskLevel::Safe
        );
        assert_eq!(
            approval::classify_risk(
                "desktop_preview",
                &json!({"action": "screenshot", "url": "/sandbox/a.html"}),
                AgentLoop::check_read_only,
            ),
            approval::RiskLevel::Mutating
        );
    }

    #[test]
    fn v063_folder_memory_mild_cjk_auto_strip_vs_strict_reject() {
        let mild = "Die Szene rendert stabil und alle Materialien wurden 脆 erfolgreich getestet.";
        let (cleaned, warn) = sanitize_mild_cjk_token_glitch_for_memory(mild).unwrap();
        assert!(!cleaned.contains('脆'), "stray CJK char must be stripped: {cleaned}");
        assert!(warn.is_some(), "auto-strip must return a warning");

        let heavy = "Die Szene rendert stabil mit vielen fremden 脆弱同日测试 Zeichen im Bericht und mehr lateinischem Text.";
        assert!(
            sanitize_mild_cjk_token_glitch_for_memory(heavy).is_err(),
            ">= 5 CJK glitch chars must still be rejected"
        );
    }

    #[tokio::test]
    async fn v063_delegate_task_rejected_spawn_returns_structured_json() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.ensure_session("subagent_depth1", "delegation", None).unwrap();
        let guardrails = hermes_tools::GuardrailConfig::default();
        let mut allowed = std::collections::HashSet::new();
        allowed.insert("delegate_task".to_string());
        let queued_before = DELEGATION_QUEUED.load(std::sync::atomic::Ordering::SeqCst);
        let (_, out) = execute_tool_guarded_inner(
            "delegate_task",
            r#"{"action":"spawn","goal":"nested spawn must fail"}"#,
            &allowed,
            16_000,
            "auto",
            &db,
            "subagent_depth1",
            false,
            5,
            &guardrails,
        )
        .await;
        let parsed: Value = serde_json::from_str(&out)
            .expect("rejected delegate_task must return structured JSON");
        assert_eq!(parsed["ok"], json!(false), "got: {parsed}");
        assert_eq!(parsed["status"], json!("failed"), "got: {parsed}");
        assert!(
            parsed["error"].as_str().is_some_and(|e| !e.is_empty()),
            "rejected JSON must include non-empty error: {parsed}"
        );
        assert_eq!(
            DELEGATION_QUEUED.load(std::sync::atomic::Ordering::SeqCst),
            queued_before,
            "rejected spawn must never leak DELEGATION_QUEUED"
        );
    }
}

