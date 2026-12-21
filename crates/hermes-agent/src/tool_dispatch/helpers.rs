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
    HostToolInLinuxSandbox,
    StrictSandboxBackend,
    WorkspaceReadOnly,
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
            Self::HostToolInLinuxSandbox => "host_tool_in_linux_sandbox",
            Self::StrictSandboxBackend => "strict_sandbox_backend",
            Self::WorkspaceReadOnly => "workspace_readonly",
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
            Self::HostToolInLinuxSandbox => "Windows-Host-Tool in Linux-Sandbox erkannt",
            Self::StrictSandboxBackend => "Sandbox-Isolation (RH-001/RH-007 Strict-Profil)",
            Self::WorkspaceReadOnly => "Projekt-/Arbeitsverzeichnis schreibgeschützt (Sandbox-Standard)",
            Self::PathOrWorkspace => "Pfad-/Workspace-Berechtigung",
            Self::ManualApprovalRequired => "Manuelle Freigabe erforderlich",
            Self::ToolsetDisabled => "Tool im aktiven Toolset deaktiviert",
            Self::UrlOrNetworkBlocked => "Netzwerk-/URL-Guardrail",
            Self::DestructiveOrCredential => "Destruktiver Befehl / Credential-Schutz",
        }
    }
}

/// P4.3-D: Ergebnis der automatischen Vorab-Erkennung eines eindeutigen Windows-Host-Tools
/// innerhalb einer Linux-Sandbox (`wsl_bwrap`, `docker`, `podman`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOnlyCommandMatch {
    pub matched_signature: String,
    pub reason: String,
}

/// Extrahiert nur unquotierte Befehls-Tokens in echter Befehlsposition (Start des Kommandos
/// oder direkt nach unquotiertem `;`, `|`, `||`, `&&`, `&`, `(`, `` ` ``, `$(` bzw. nach
/// Wrapper-Kommandos wie `env`/`sudo`/`nice`/`nohup`/`timeout`/`command`/`exec`/`time`).
/// Verhindert False Positives auf Suchmuster/Argumente wie `rg "msbuild" src/` oder `git grep powershell`.
fn extract_command_position_words_lower(cmd: &str) -> Vec<String> {
    const WRAPPERS: &[&str] = &[
        "env", "sudo", "nice", "nohup", "timeout", "command", "exec", "time", "&", ".",
    ];
    let mut out = Vec::new();
    let chars: Vec<char> = cmd.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut at_cmd_pos = true;

    while i < n {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        // Shell-Trenner setzen Befehlsposition zurück
        if matches!(ch, ';' | '|' | '&' | '(' | ')' | '`') {
            at_cmd_pos = true;
            i += 1;
            continue;
        }
        if ch == '$' && i + 1 < n && chars[i + 1] == '(' {
            at_cmd_pos = true;
            i += 2;
            continue;
        }
        // Ein einzelnes Token (inkl. eventueller Anführungszeichen) einlesen
        let mut tok = String::new();
        let mut was_quoted = false;
        while i < n {
            let c = chars[i];
            if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '`') {
                break;
            }
            if c == '\'' {
                was_quoted = true;
                i += 1;
                while i < n && chars[i] != '\'' {
                    tok.push(chars[i]);
                    i += 1;
                }
                if i < n {
                    i += 1;
                }
            } else if c == '"' {
                was_quoted = true;
                i += 1;
                while i < n && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < n && matches!(chars[i + 1], '"' | '\\') {
                        i += 1;
                    }
                    tok.push(chars[i]);
                    i += 1;
                }
                if i < n {
                    i += 1;
                }
            } else {
                tok.push(c);
                i += 1;
            }
        }
        if !at_cmd_pos || tok.is_empty() {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        // `FOO=bar cmd` Env-Zuweisungen vor dem eigentlichen Befehl überspringen
        if !was_quoted && lower.contains('=') && !lower.starts_with('=') && !lower.contains('\\') && !lower.contains('/') {
            continue;
        }
        // PowerShell Call-Operator `& "C:\...\msbuild.exe"` erlaubt explizit gequoteten Exe-Pfad in Befehlsposition
        if !was_quoted && WRAPPERS.contains(&lower.as_str()) {
            continue;
        }
        // Flag-Argumente von Wrappern wie `timeout 30` oder `env -u FOO` überspringen wir nicht endlos:
        // nach dem ersten echten Command-Token verlassen wir `at_cmd_pos`.
        out.push(lower);
        at_cmd_pos = false;
    }
    out
}

fn find_unquoted_windows_drive_prefix(cmd: &str) -> Option<char> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single
            && !in_double
            && i + 2 < chars.len()
            && c.is_ascii_alphabetic()
            && chars[i + 1] == ':'
            && chars[i + 2] == '\\'
            && (i == 0 || !chars[i - 1].is_ascii_alphanumeric())
        {
            return Some(c.to_ascii_uppercase());
        }
        i += 1;
    }
    None
}

fn basename_lower(token: &str) -> &str {
    token
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(token)
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')'))
}

/// P4.3-D: Erkennt eindeutige Windows-Host-only-Befehle (MSBuild, SQL Anywhere `dbisql`,
/// PowerShell-Cmdlets, native Windows-EXEs oder nicht gemountete Windows-Laufwerkspfade im
/// Container), BEVOR ein absehbar scheiternder Linux-Sandbox-Prozess gestartet wird.
///
/// Sicherheits-Invariante: Führt NIEMALS selbst aus — löst nur entweder die verpflichtende
/// rote 1-Shot-Freigabe (wenn 1-Shot aktiviert ist) oder sofort die P4.2-Block-Karte aus.
pub fn detect_windows_host_only_command(
    cmd: &str,
    sandbox_backend: &str,
    host_os: &str,
) -> Option<HostOnlyCommandMatch> {
    if !host_os.eq_ignore_ascii_case("windows") {
        return None;
    }
    let backend = sandbox_backend.trim().to_ascii_lowercase();
    // Audit #5: Auch den Bindestrich-Alias `"wsl-bwrap"` (wie in SandboxBackend::from_configs) erkennen.
    if !matches!(backend.as_str(), "wsl_bwrap" | "wsl-bwrap" | "docker" | "podman") {
        return None;
    }
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    const WINDOWS_HOST_BINS: &[(&str, &str)] = &[
        ("msbuild", "MSBuild ist ein natives Windows-.NET-Buildtool"),
        ("msbuild.exe", "MSBuild ist ein natives Windows-.NET-Buildtool"),
        ("devenv", "Visual Studio (`devenv`) existiert nur auf dem Windows-Host"),
        ("devenv.exe", "Visual Studio (`devenv.exe`) existiert nur auf dem Windows-Host"),
        ("csc.exe", "Windows C#-Compiler (`csc.exe`) existiert nur auf dem Windows-Host"),
        ("vstest.console", "Visual Studio Test Runner existiert nur auf dem Windows-Host"),
        ("vstest.console.exe", "Visual Studio Test Runner existiert nur auf dem Windows-Host"),
        ("nuget.exe", "Windows `nuget.exe` existiert nur auf dem Windows-Host"),
        ("dbisql", "SQL Anywhere `dbisql` läuft auf dem Windows-Host"),
        ("dbisql.exe", "SQL Anywhere `dbisql.exe` läuft auf dem Windows-Host"),
        ("dbisqlc", "SQL Anywhere `dbisqlc` läuft auf dem Windows-Host"),
        ("dbisqlc.exe", "SQL Anywhere `dbisqlc.exe` läuft auf dem Windows-Host"),
        ("dbeng17", "SQL Anywhere Engine läuft auf dem Windows-Host"),
        ("dbsrv17", "SQL Anywhere Server läuft auf dem Windows-Host"),
        ("sqlcmd", "SQL Server `sqlcmd` läuft auf dem Windows-Host"),
        ("sqlcmd.exe", "SQL Server `sqlcmd.exe` läuft auf dem Windows-Host"),
        ("powershell", "Windows PowerShell ist in der Linux-Sandbox nicht verfügbar"),
        ("powershell.exe", "Windows PowerShell ist in der Linux-Sandbox nicht verfügbar"),
        ("pwsh.exe", "Windows PowerShell (`pwsh.exe`) ist in der Linux-Sandbox nicht verfügbar"),
        ("cmd.exe", "Windows `cmd.exe` ist in der Linux-Sandbox nicht verfügbar"),
        ("reg.exe", "Windows Registry (`reg.exe`) existiert nur auf dem Windows-Host"),
        ("sc.exe", "Windows Service Control (`sc.exe`) existiert nur auf dem Windows-Host"),
        ("netsh", "Windows `netsh` existiert nur auf dem Windows-Host"),
        ("netsh.exe", "Windows `netsh.exe` existiert nur auf dem Windows-Host"),
        ("winget", "Windows `winget` existiert nur auf dem Windows-Host"),
        ("winget.exe", "Windows `winget.exe` existiert nur auf dem Windows-Host"),
        ("choco", "Windows Chocolatey (`choco`) existiert nur auf dem Windows-Host"),
        ("choco.exe", "Windows Chocolatey (`choco.exe`) existiert nur auf dem Windows-Host"),
    ];

    const POWERSHELL_CMDLETS: &[&str] = &[
        "get-childitem",
        "select-string",
        "get-content",
        "set-content",
        "add-content",
        "get-process",
        "get-service",
        "test-path",
        "invoke-restmethod",
        "invoke-webrequest",
        "where-object",
        "foreach-object",
        "format-table",
        "measure-object",
        "get-item",
        "get-itemproperty",
        "copy-item",
        "remove-item",
        "new-item",
        "out-file",
        "convertto-json",
        "convertfrom-json",
        "select-object",
        "sort-object",
    ];

    let words = extract_command_position_words_lower(trimmed);
    for raw_tok in &words {
        let base = basename_lower(raw_tok);
        for (bin, reason) in WINDOWS_HOST_BINS {
            if base == *bin {
                return Some(HostOnlyCommandMatch {
                    matched_signature: (*bin).to_string(),
                    reason: (*reason).to_string(),
                });
            }
        }
        if POWERSHELL_CMDLETS.contains(&base) {
            return Some(HostOnlyCommandMatch {
                matched_signature: base.to_string(),
                reason: format!(
                    "PowerShell-Cmdlet `{base}` ist in der Linux-Sandbox (`{backend}`) nicht verfügbar"
                ),
            });
        }
    }

    // In Docker/Podman existieren keine unquotierten Windows-Laufwerkspfade (`C:\...`, `D:\...`).
    if matches!(backend.as_str(), "docker" | "podman")
        && let Some(drive) = find_unquoted_windows_drive_prefix(trimmed)
    {
        return Some(HostOnlyCommandMatch {
            matched_signature: format!("{drive}:\\"),
            reason: format!(
                "Windows-Laufwerkspfad `{drive}:\\...` existiert im Linux-Container (`{backend}`) nicht (nur `/workspace` ist gemountet)"
            ),
        });
    }

    None
}

fn starts_with_line_numbered_output(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    idx > 0 && idx < bytes.len() && bytes[idx] == b'|'
}

fn looks_like_line_numbered_source(s: &str) -> bool {
    if starts_with_line_numbered_output(s) {
        return true;
    }
    let mut hits = 0usize;
    for line in s.lines().take(12) {
        if starts_with_line_numbered_output(line.trim_start()) {
            hits += 1;
            if hits >= 2 {
                return true;
            }
        }
    }
    false
}

fn starts_with_search_files_output(s: &str) -> bool {
    if s.starts_with("[Limit ")
        || s.starts_with("[Timeout ")
        || s.starts_with("Keine Treffer für Pattern")
        || s.starts_with("Keine Dateien gefunden für Pattern")
    {
        return true;
    }
    let after_digits = s.trim_start_matches(|c: char| c.is_ascii_digit());
    after_digits.len() < s.len()
        && (after_digits.starts_with(" Treffer in ")
            || after_digits.starts_with(" Datei(en) gefunden"))
}

fn has_read_tool_error_prefix(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "fehler:",
        "aktion ",
        "pfad ist gesperrt",
        "befehl blockiert",
        "tool '",
        "zugriff ",
        "schreibzugriff ",
        "lesezugriff ",
        "access denied",
        "fail-closed",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn has_genuine_block_prefix(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "fehler:",
        "aktion blockiert",
        "pfad ist gesperrt",
        "befehl blockiert",
        "tool '",
        "fail-closed",
        "lesezugriff ",
        "schreibzugriff ",
        "zugriff ",
        "access denied",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Erkennt Berechtigungs- und Guardrail-Blockaden (im Unterschied zu normalen Laufzeitfehlern
/// wie `FileNotFoundError`, expliziten Nutzer-Ablehnungen `Aktion abgelehnt:` oder regulären
/// Quellcode-/Such-Ausgaben aus `fs_read`/`search_files`/`fs_list`/`git_status`).
pub fn classify_permission_block(tool_name: &str, out: &str) -> Option<PermissionBlockKind> {
    let s = out.trim();
    if s.is_empty() || is_approval_denial_output(s) {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        tool_name,
        "fs_read" | "search_files" | "fs_list" | "git_status"
    ) && (starts_with_line_numbered_output(s)
        || s.starts_with("Pfad:")
        || starts_with_search_files_output(s)
        || !has_read_tool_error_prefix(&lower)
        || s.len() > 2000
        || looks_like_line_numbered_source(s))
    {
        return None;
    }
    let has_genuine_prefix = has_genuine_block_prefix(&lower);
    let is_concise_error_envelope =
        s.len() <= 2000 && !s.contains("\n\n") && !looks_like_line_numbered_source(s);
    if !has_genuine_prefix && !is_concise_error_envelope {
        return None;
    }
    if lower.contains("windows-host-tool in linux-sandbox erkannt") {
        return Some(PermissionBlockKind::HostToolInLinuxSandbox);
    }
    if lower.contains("auf projekt-/arbeitsverzeichnis im sandbox-modus blockiert")
        || lower.contains("projektverzeichnis ist derzeit nicht schreibbar")
        || lower.contains("auf immer-mount-ordner (/shared) blockiert")
        || lower.contains("auf immer-mount (/shared) blockiert")
    {
        return Some(PermissionBlockKind::WorkspaceReadOnly);
    }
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
    if (s.starts_with("Tool '")
        && s.contains("ist in den Einstellungen deaktiviert (Toolset-Toggle)"))
        || ((s.starts_with("Lesezugriff ")
            || s.starts_with("Schreibzugriff ")
            || s.starts_with("Zugriff "))
            && s.contains("blockiert"))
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

/// v0.6.2 (P0.4b): Prüft, ob ein `terminal_exec`-Befehl mit regulärem Exit-Code 1 ein
/// Diff-/Suchwerkzeug war (`git diff`, `diff`, `fc.exe`, `rg`, `grep`, `select-string`),
/// bei dem Exit-Code 1 regulär "Unterschiede gefunden" bzw. "0 Treffer" bedeutet (kein Pfadfehler!).
fn is_non_error_exit_1_diff_or_search(summary: &str, out: &str) -> bool {
    let cmd_part = summary
        .strip_prefix("Befehl: ")
        .unwrap_or(summary)
        .to_ascii_lowercase();
    // Audit MEDIUM-6: Verkettete Befehle (`;`, `&&`, `||`, Mehrzeiler) niemals von Exit-Code-1 ausnehmen,
    // damit echte Build-/Test-Fehler nach einem `git diff` nie verschluckt werden.
    if cmd_part.contains(';')
        || cmd_part.contains("&&")
        || cmd_part.contains("||")
        || cmd_part.contains('\n')
        || cmd_part.contains('\r')
    {
        return false;
    }
    let is_diff_or_search_cmd = cmd_part.contains("git diff")
        || (cmd_part.contains("git -c") && cmd_part.contains(" diff "))
        || cmd_part.starts_with("diff ")
        || cmd_part.contains(" diff ")
        || cmd_part.contains("fc.exe")
        || cmd_part.starts_with("fc ")
        || cmd_part.starts_with("rg ")
        || cmd_part.contains(" rg ")
        || cmd_part.starts_with("grep ")
        || cmd_part.contains(" grep ")
        || cmd_part.contains("select-string");
    if !is_diff_or_search_cmd {
        return false;
    }
    let out_low = out.to_ascii_lowercase();
    for hard_err in [
        "fatal:",
        "parsererror",
        "commandnotfoundexception",
        "parameterbindingexception",
        "itemnotfoundexception",
        "directorynotfoundexception",
        "no such file or directory",
        "cannot find path",
        "pfad wurde nicht gefunden",
        "cannot open",
        "kann nicht geöffnet werden",
        "kann nicht geoeffnet werden",
        "error cs",
        "error[e",
        "build failed",
    ] {
        if out_low.contains(hard_err) {
            return false;
        }
    }
    true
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
            if code == 1 && is_non_error_exit_1_diff_or_search(summary, out) {
                return false;
            }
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
    let mut merged_configs = db.get_all_configs().unwrap_or_default();
    if let Some(child_ov) = crate::delegation::get_child_session_overrides(session_id) {
        for (k, v) in child_ov {
            merged_configs.insert(k, v);
        }
    }
    let session_cwd = db
        .get_session_cwd(session_id)
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && std::path::Path::new(s).is_dir());
    let effective_guardrails = guardrails
        .merge_live(&merged_configs)
        .with_session_workspace(session_cwd.as_deref());
    let effective_timeout_secs = merged_configs
        .get("security.approval_timeout")
        .or_else(|| merged_configs.get("approvals.timeout"))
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
                run_native_plugin_post_hooks(name, parsed, &merged_configs, &hermes_home)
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
    use sha2::{Digest, Sha256};
    let mut prefix = String::new();
    let mut prefix_chars = 0usize;
    let mut total_chars = 0usize;
    let mut hasher = Sha256::new();
    for (idx, (_, name, args)) in tool_calls.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"|");
            total_chars += 1;
            if prefix_chars < 500 {
                prefix.push('|');
                prefix_chars += 1;
            }
        }
        let nt = name.trim();
        let at = args.trim();
        hasher.update(nt.as_bytes());
        hasher.update(b":");
        hasher.update(at.as_bytes());
        for part in [nt, ":", at] {
            for ch in part.chars() {
                total_chars += 1;
                if prefix_chars < 500 {
                    prefix.push(ch);
                    prefix_chars += 1;
                }
            }
        }
    }
    // v0.6.2 (P0.4a): Kurze Calls (<=500 Zeichen, inkl. `delegate_task:{"action":"wait",...}`)
    // bleiben unverändert; längere Calls tragen einen Voll-SHA-256-Suffix gegen Präfix-Kollisionen!
    if total_chars > 500 {
        let digest = hasher.finalize();
        let mut hex16 = String::with_capacity(16);
        for b in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(hex16, "{b:02x}");
        }
        format!("{prefix}#sha256:{hex16}")
    } else {
        prefix
    }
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
    let is_strict_profile = hermes_tools::sandbox::is_strict_security_profile_active(
        &db.get_all_configs().unwrap_or_default(),
    );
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
            Err("Aktion abgelehnt: Die Wartezeit für die Livesystem-Freigabe ist abgelaufen. Führe keinen weiteren Live-PC-Befehl ohne Rücksprache aus — nutze falls möglich native Lese-Tools (fs_read/fs_list/search_files) oder frage den Nutzer im Chat.".to_string())
        }
    }
}

/// Parst `permissions.allow_manual_override` (Produktiv-Default: `true`).
pub(crate) fn parse_allow_manual_override_config(raw: Option<&str>) -> bool {
    raw.map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "off" | "no"))
        .unwrap_or(true)
}

/// Prüft, ob manuelle 1-Shot-Ausnahmefreigaben aktiv sind.
/// In `#[cfg(test)]` ist der Default opt-in (`permissions.allow_manual_override=true`),
/// damit parallele Unit-Tests mit prozessglobalem `AGENT_EVENT_HOOK` niemals headless Tests
/// auf anderen Threads beeinflussen; in Produktion (`!cfg!(test)`) gilt Default `true`.
pub(crate) fn is_manual_override_enabled(configs: &std::collections::HashMap<String, String>) -> bool {
    let raw = configs.get("permissions.allow_manual_override").map(String::as_str);
    if cfg!(test) {
        raw.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "on" | "yes"))
    } else {
        parse_allow_manual_override_config(raw)
    }
}

/// Liefert die unveränderliche Liste kritischer `DEFAULT_BLOCKED_PATHS`-Muster (alle Einträge
/// aus `hermes_tools::guardrails::DEFAULT_BLOCKED_PATHS` außer den 6 `.env`-Mustern, plus
/// zusätzliche kritische System-/Credential-Dateien). Niemals durch manuelle 1-Shot-Freigaben
/// abschwächbar (Audit C-1).
pub(crate) fn critical_blocked_paths_list() -> Vec<String> {
    const NON_CRITICAL_ENV_DEFAULTS: &[&str] = &[
        ".env",
        r"*\.env",
        "*.env",
        ".env.*",
        r"*\.env.*",
        "*.env.*",
    ];
    let mut out: Vec<String> = hermes_tools::guardrails::DEFAULT_BLOCKED_PATHS
        .iter()
        .filter(|pat| !NON_CRITICAL_ENV_DEFAULTS.contains(*pat))
        .map(|s| (*s).to_string())
        .collect();
    for extra in [
        "authorized_keys",
        r"*\authorized_keys",
        "/etc/gshadow",
        "/etc/sudoers",
        "ntds.dit",
        r"*\ntds.dit",
    ] {
        out.push(extra.to_string());
    }
    out
}

/// Setzt `guard.blocked_paths` nach einer genehmigten manuellen 1-Shot-Ausnahmefreigabe auf
/// ausschließlich die vollständige unveränderliche kritische Secret-Blockliste zurück (Audit C-1).
pub(crate) fn retain_only_critical_blocked_paths(guard: &mut hermes_tools::GuardrailConfig) {
    guard.blocked_paths = critical_blocked_paths_list();
}

/// Normalisiert einen Pfad lexikalisch unter vollständiger Auflösung von `.` und `..` (ohne Symlinks
/// zu folgen) und liefert Kleinbuchstaben mit `/`-Trennern.
fn collapse_lexical_path_lower(path: &std::path::Path) -> String {
    use std::path::Component;
    let mut prefix_str = String::new();
    let mut has_root = false;
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix_str = p.as_os_str().to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !parts.is_empty() && parts.last().map(String::as_str) != Some("..") {
                    parts.pop();
                } else if !has_root {
                    parts.push("..".to_string());
                }
            }
            Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().to_ascii_lowercase());
            }
        }
    }
    let mut out = String::new();
    if !prefix_str.is_empty() {
        out.push_str(&prefix_str);
    }
    if has_root {
        out.push('/');
    }
    out.push_str(&parts.join("/"));
    out
}

/// Prüft nach `..`-Kollabierung UND optionaler Kanonisierung, ob `path_or_target` in den
/// geschützten internen Hermes-State-Root fällt (z. B. `hermes.db`, `.master.key`, `auth.json`,
/// `vault`, `configs`). Nur `..`-freie isolierte Unterordner (`sandboxes/`, `attachments/`,
/// `skills/`, `profiles/<name>/sandboxes/`, `profiles/<name>/attachments/`) sind ausgenommen (Audit C-1).
pub(crate) fn is_path_in_protected_hermes_state_root(
    path_or_target: &str,
    project_dir: Option<&str>,
) -> bool {
    let raw = path_or_target.trim();
    if raw.is_empty() {
        return false;
    }
    let raw_p = std::path::Path::new(raw);
    let abs_candidate = if raw_p.is_absolute() {
        raw_p.to_path_buf()
    } else if let Some(base) = project_dir.map(str::trim).filter(|s| !s.is_empty()) {
        std::path::Path::new(base).join(raw_p)
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(raw_p)
    } else {
        raw_p.to_path_buf()
    };

    let state_root_path = wp12_state_root();
    let mut roots: Vec<String> = vec![collapse_lexical_path_lower(&state_root_path)];
    if let Ok(canon_root) = std::fs::canonicalize(&state_root_path) {
        let cr = collapse_lexical_path_lower(&canon_root);
        let stripped = cr.strip_prefix("//?/").unwrap_or(&cr).to_string();
        if !roots.contains(&stripped) {
            roots.push(stripped);
        }
    }

    let mut candidates: Vec<String> = vec![collapse_lexical_path_lower(&abs_candidate)];
    if let Ok(canon_target) = std::fs::canonicalize(&abs_candidate) {
        let ct = collapse_lexical_path_lower(&canon_target);
        let stripped = ct.strip_prefix("//?/").unwrap_or(&ct).to_string();
        if !candidates.contains(&stripped) {
            candidates.push(stripped);
        }
    }

    for cand in &candidates {
        for root in &roots {
            let root_trim = root.trim_end_matches('/');
            if root_trim.is_empty() {
                continue;
            }
            if cand == root_trim || cand.starts_with(&format!("{root_trim}/")) {
                let rel = cand
                    .strip_prefix(root_trim)
                    .unwrap_or("")
                    .trim_start_matches('/');
                if rel.is_empty() {
                    return true;
                }
                let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
                if segs.contains(&"..") {
                    return true;
                }
                let is_safe_isolated = match segs.as_slice() {
                    ["sandboxes", ..] | ["attachments", ..] | ["skills", ..] => true,
                    ["profiles", prof, "sandboxes", ..]
                    | ["profiles", prof, "attachments", ..]
                        if !prof.is_empty() =>
                    {
                        true
                    }
                    _ => false,
                };
                if !is_safe_isolated {
                    return true;
                }
            }
        }
    }
    false
}

/// Prüft strukturell auf dem Dateisystem, ob irgendeine existierende Komponente von `path_str`
/// ein Symlink oder Reparse-Point (Windows Junction) ist (Audit M-2).
pub(crate) fn has_any_symlink_or_reparse_in_chain(path_str: &str) -> bool {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return false;
    }
    let p = std::path::Path::new(trimmed);
    let mut cur = std::path::PathBuf::new();
    for comp in p.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && hermes_tools::GuardrailConfig::is_symlink_or_reparse_at(&cur, &meta)
        {
            return true;
        }
    }
    false
}

/// Strukturelle Prüfung (Audit C-1 + M-2), ob ein fehlgeschlagener Host-Pfad-Check ausschließlich
/// an einer überschreibbaren Sandbox-/RO-/Non-Critical-Blockliste lag — NIEMALS an kritischen
/// Secrets (`DEFAULT_BLOCKED_PATHS` abzgl. `.env*`), Hermes-State-Root, Symlinks/Junctions,
/// UNC-/Device-/Drive-Relative-Pfaden, ungültigem `sandbox_mode`, `/attachments`, `/skills`
/// (bei Schreibzugriff) oder fremden `/sandboxes`.
pub(crate) fn is_overridable_host_path_violation(
    base: &hermes_tools::GuardrailConfig,
    resolved_host_path: &str,
    is_write: bool,
) -> bool {
    if base.validate_sandbox_mode().is_err() {
        return false;
    }
    if is_write
        && (base.is_path_in_skills_area(resolved_host_path)
            || base.is_path_in_attachments_area(resolved_host_path))
    {
        return false;
    }
    if is_path_in_protected_hermes_state_root(resolved_host_path, base.project_dir.as_deref()) {
        return false;
    }
    let effective_chain_path = if !std::path::Path::new(resolved_host_path).is_absolute()
        && let Some(proj) = base.project_dir.as_deref()
    {
        std::path::Path::new(proj)
            .join(resolved_host_path)
            .to_string_lossy()
            .into_owned()
    } else {
        resolved_host_path.to_string()
    };
    if has_any_symlink_or_reparse_in_chain(&effective_chain_path) {
        return false;
    }
    let mut crit = base.clone();
    retain_only_critical_blocked_paths(&mut crit);
    crit.sandbox_mode = "unrestricted".to_string();
    crit.sandbox_workspace_readonly = false;
    crit.workspace_lease_only = false;
    if is_write {
        crit.write_allowed_host(resolved_host_path).is_ok()
    } else {
        crit.read_allowed_host(resolved_host_path).is_ok()
    }
}

/// Prüft strukturell (via `is_credential_store_command` + kritischem `GuardrailConfig::command_blocked_path_reason`
/// inkl. Quote-Coalescing, POSIX/PS-De-Escaping und Home/AppData-Expansion), ob ein Befehl oder
/// Python-Snippet ein nicht-überschreibbares OS-Credential-Store- oder kritisches Secret-Ziel anspricht (Audit C-1).
pub(crate) fn is_non_overridable_command_secret(
    base: &hermes_tools::GuardrailConfig,
    cmd_or_code: &str,
) -> bool {
    if hermes_tools::guardrails::is_credential_store_command(cmd_or_code).is_some() {
        return true;
    }
    let mut crit = base.clone();
    retain_only_critical_blocked_paths(&mut crit);
    if crit.command_blocked_path_reason(cmd_or_code).is_some() {
        return true;
    }
    // Zusätzlich direkten Verweis auf custom `RUSTY_HERMES_STATE_ROOT` abfangen
    let state_root_low = wp12_state_root()
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if !state_root_low.is_empty() {
        let cmd_norm = cmd_or_code.replace('\\', "/").to_ascii_lowercase();
        for (idx, _) in cmd_norm.match_indices(&state_root_low) {
            let rest = &cmd_norm[idx + state_root_low.len()..];
            let safe_sub = !cmd_norm.contains("..")
                && (rest.starts_with("/sandboxes/")
                    || rest.starts_with("/attachments/")
                    || rest.starts_with("/skills/"));
            if !safe_sub {
                return true;
            }
        }
    }
    false
}

/// Manuelle 1-Shot-Ausnahmefreigabe für nicht standardmäßig erlaubte Befehle, Tools oder Pfade:
/// ignoriert `APPROVED_PATTERNS` und `command_allowlist`, speichert niemals dauerhafte Patterns
/// oder Whitelist-Einträge und markiert das Approval-Payload eindeutig mit
/// `guardrail_override: true, one_shot_only: true`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn request_guardrail_override_one_shot_approval(
    db: &Arc<StateDb>,
    session_id: &str,
    name: &str,
    input_summary: &str,
    args: &Value,
    override_kind: &str,
    override_label_de: &str,
    override_reason: &str,
    approval_reasons: &[String],
    is_live_host: bool,
    cwd: Option<&str>,
    timeout_secs: u64,
) -> std::result::Result<(), String> {
    let mut details =
        build_approval_details(name, args).unwrap_or_else(|| json!({ "kind": "command" }));
    let reasons_vec: Vec<String> = if approval_reasons.is_empty() {
        vec![format!(
            "Nicht standardmäßig erlaubt ({override_label_de}): {override_reason}"
        )]
    } else {
        approval_reasons.to_vec()
    };
    if let Some(obj) = details.as_object_mut() {
        obj.insert("one_shot_only".to_string(), json!(true));
        obj.insert("guardrail_override".to_string(), json!(true));
        obj.insert("override_kind".to_string(), json!(override_kind));
        obj.insert("override_label".to_string(), json!(override_label_de));
        obj.insert("override_reason".to_string(), json!(override_reason));
        obj.insert("approval_reasons".to_string(), json!(reasons_vec));
        if is_live_host {
            obj.insert("live_host".to_string(), json!(true));
        }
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
            // Niemals Pattern oder Whitelist merken — Ausnahmefreigaben sind strikt 1-Shot!
            let _ = db.record_audit_event(
                Some(session_id),
                "guardrail_override",
                "approved_one_shot",
                Some(name),
                Some("dangerous"),
                &format!("[{override_kind}] {override_reason} :: {input_summary}"),
            );
            hermes_state::runtime_log::append_log(
                "WARN",
                "guardrail_override",
                &format!(
                    "1-Shot manual override APPROVED for tool='{name}' kind='{override_kind}' session='{session_id}'"
                ),
            );
            Ok(())
        }
        Some(approval::ApprovalDecision::Deny) => {
            let _ = db.record_audit_event(
                Some(session_id),
                "guardrail_override",
                "denied",
                Some(name),
                Some("dangerous"),
                &format!("[{override_kind}] {override_reason} :: {input_summary}"),
            );
            Err("Aktion abgelehnt: Der Nutzer hat die manuelle Ausnahmefreigabe verweigert. Führe keine gleichwertige Aktion ohne erneute Bestätigung aus.".to_string())
        }
        None => {
            let _ = db.record_audit_event(
                Some(session_id),
                "guardrail_override",
                "timeout",
                Some(name),
                Some("dangerous"),
                &format!("[{override_kind}] {override_reason} :: {input_summary}"),
            );
            Err("Aktion abgelehnt: Die Wartezeit für die manuelle Ausnahmefreigabe ist abgelaufen. Führe keine gleichwertige Aktion ohne erneute Bestätigung aus.".to_string())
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
        let _hook_lock = crate::tests::event_hook_test_lock().await;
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
        let _hook_lock = crate::tests::event_hook_test_lock().await;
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

    #[test]
    fn v059_classify_permission_block_ignores_source_code_reads_and_catches_real_blocks() {
        // 1. Real-world v0.5.8 false positives: reading guardrails.rs and tool_dispatch/mod.rs
        let guardrails_lines = "1589|        if self.path_blocked(trimmed) {\n\
1590|            return Err(format!(\n\
1591|                \"Pfad ist gesperrt (permissions.blocked_paths): {}\",\n\
1592|                trimmed\n\
1593|            ));\n\
1594|        }\n\
1656|        Err(format!(\"{verb} außerhalb des Projektordners blockiert (permissions.sandbox_mode=project, Basis: {})\"))";
        assert_eq!(
            classify_permission_block("fs_read", guardrails_lines),
            None,
            "line-numbered fs_read of guardrails.rs must never trigger PathOrWorkspace"
        );
        assert!(
            !is_tool_error_output(guardrails_lines),
            "line-numbered fs_read of guardrails.rs must not be flagged as tool error"
        );

        let mod_rs_source = "use std::sync::Arc;\n\
// Toolset-Toggle-Check:\n\
let msg = format!(\"Tool '{}' ist in den Einstellungen deaktiviert (Toolset-Toggle).\", name);\n";
        assert_eq!(
            classify_permission_block("fs_read", mod_rs_source),
            None,
            "full fs_read of tool_dispatch/mod.rs must never trigger ToolsetDisabled"
        );
        assert!(
            !is_tool_error_output(mod_rs_source),
            "full fs_read of tool_dispatch/mod.rs must not be flagged as tool error"
        );

        let search_hits = "2 Treffer in 2 Datei(en):\n\
crates/hermes-tools/src/guardrails.rs:1592: \"Pfad ist gesperrt (permissions.blocked_paths):\"\n\
crates/hermes-agent/src/tool_dispatch/mod.rs:308: \"Tool '{}' ist in den Einstellungen deaktiviert (Toolset-Toggle).\"";
        assert_eq!(classify_permission_block("search_files", search_hits), None);

        let search_limited = "[Limit 50 erreicht — weitere Treffer abgeschnitten]\n\
50 Treffer in 3 Datei(en):\n\
guardrails.rs:1592: permissions.blocked_paths";
        assert_eq!(classify_permission_block("search_files", search_limited), None);
        assert_eq!(
            classify_permission_block(
                "search_files",
                "Keine Treffer für Pattern 'permissions.blocked_paths' unter '.'"
            ),
            None
        );
        assert_eq!(
            classify_permission_block(
                "fs_list",
                "Pfad: .\nDateien (1): permissions.blocked_paths.rs\nUnterordner (0): "
            ),
            None
        );

        // 2. Real permission/guardrail/toolset/live-host block messages MUST still be classified accurately
        assert_eq!(
            classify_permission_block(
                "fs_read",
                "Pfad ist gesperrt (permissions.blocked_paths): C:\\Users\\alice\\.ssh\\id_rsa"
            ),
            Some(PermissionBlockKind::PathOrWorkspace)
        );
        assert_eq!(
            classify_permission_block(
                "fs_read",
                "Lesezugriff außerhalb des Projektordners blockiert (permissions.sandbox_mode=project, Basis: C:\\proj)"
            ),
            Some(PermissionBlockKind::PathOrWorkspace)
        );
        assert_eq!(
            classify_permission_block(
                "fs_read",
                "Tool 'fs_read' ist in den Einstellungen deaktiviert (Toolset-Toggle)."
            ),
            Some(PermissionBlockKind::ToolsetDisabled)
        );
        assert_eq!(
            classify_permission_block(
                "search_files",
                "Fehler: Lesezugriff außerhalb des Projektordners blockiert (permissions.sandbox_mode=project, Basis: C:\\proj)"
            ),
            Some(PermissionBlockKind::PathOrWorkspace)
        );
        assert_eq!(
            classify_permission_block(
                "terminal_exec",
                "Aktion blockiert: Live-PC-Anfragen (`execution_target: \"live_host\"`) sind in dieser Session nicht aktiviert."
            ),
            Some(PermissionBlockKind::LiveHostDisabled)
        );
        assert_eq!(
            classify_permission_block(
                "terminal_exec",
                "Fehler: Fail-Closed (RH-001/RH-007): Windows-Standardmodus 'os' bietet im Strict-Profil keine Isolation."
            ),
            Some(PermissionBlockKind::StrictSandboxBackend)
        );
        assert_eq!(
            classify_permission_block(
                "terminal_exec",
                "Befehl blockiert (OS-Credential-Store-Schutz): Windows Credential Manager (cmdkey) listing"
            ),
            Some(PermissionBlockKind::DestructiveOrCredential)
        );
        assert_eq!(
            classify_permission_block(
                "mcp__filesystem__read_text_file",
                r#"{"error":"Access denied - path outside allowed directories: D:\\proj"}"#
            ),
            Some(PermissionBlockKind::PathOrWorkspace)
        );
        assert_eq!(
            classify_permission_block(
                "web_extract",
                "Localhost-Zugriff blockiert (permissions.allow_localhost / security.allow_private_urls): http://127.0.0.1:8080"
            ),
            Some(PermissionBlockKind::UrlOrNetworkBlocked)
        );
    }

    #[tokio::test]
    async fn v059_subagent_monotonic_live_lease_and_workspace_scope_enforcement() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let parent_sid = format!("parent-v059-{}", uuid::Uuid::new_v4());
        let child_strict = format!("subagent_s_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let child_inherit = format!("subagent_i_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let unrelated_sid = format!("other-v059-{}", uuid::Uuid::new_v4());

        db.create_session(&parent_sid, "desktop", Some("qwen4")).unwrap();
        db.create_session(&child_strict, "delegation", None).unwrap();
        db.create_session(&child_inherit, "delegation", None).unwrap();
        db.create_session(&unrelated_sid, "desktop", None).unwrap();
        db.set_session_parent(&child_strict, Some(&parent_sid)).unwrap();
        db.set_session_parent(&child_inherit, Some(&parent_sid)).unwrap();
        crate::delegation::register_child_root(&child_strict, &parent_sid);
        crate::delegation::register_child_root(&child_inherit, &parent_sid);

        let base_tmp = std::env::temp_dir().join(format!("hermes-v059-pol-{}", uuid::Uuid::new_v4()));
        let parent_dir = base_tmp.join("parent_cwd");
        let extra_dir = base_tmp.join("extra_ws");
        std::fs::create_dir_all(&parent_dir).unwrap();
        std::fs::create_dir_all(&extra_dir).unwrap();
        let parent_dir_str = parent_dir.to_string_lossy().to_string();
        let extra_dir_str = extra_dir.to_string_lossy().to_string();

        db.set_config("security.profile", "strict").unwrap();
        db.set_config("permissions.sandbox_mode", "project").unwrap();
        db.set_config("permissions.sandbox_backend", "os").unwrap();
        db.set_config("security.approval_mode", "auto").unwrap();
        db.set_config("terminal.cwd", &parent_dir_str).unwrap();
        db.set_config(
            "terminal.workspace_dirs",
            &serde_json::to_string(&[extra_dir_str]).unwrap(),
        )
        .unwrap();

        let allowed: std::collections::HashSet<String> = ["terminal_exec", "fs_write", "fs_read"]
            .into_iter()
            .map(String::from)
            .collect();
        let configs = db.get_all_configs().unwrap();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);

        // Register child_strict with parent_cwd_only + strict_sandbox
        let mut strict_ov = std::collections::HashMap::new();
        crate::delegation_matrix::apply_subagent_policy_overrides(
            &mut strict_ov,
            "parent_cwd_only",
            "strict_sandbox",
            "inherit",
            false,
            &parent_sid,
        );
        crate::delegation::register_child_session_overrides(&child_strict, strict_ov);

        // Register child_inherit with inherit + inherit_live_lease
        let mut inherit_ov = std::collections::HashMap::new();
        crate::delegation_matrix::apply_subagent_policy_overrides(
            &mut inherit_ov,
            "inherit",
            "inherit_live_lease",
            "inherit",
            false,
            &parent_sid,
        );
        crate::delegation::register_child_session_overrides(&child_inherit, inherit_ov);

        // Spoofing attempt: unrelated session claims parent_sid in overrides
        let mut spoof_ov = std::collections::HashMap::new();
        spoof_ov.insert(
            "security.inherit_parent_live_lease_session".to_string(),
            parent_sid.clone(),
        );
        crate::delegation::register_child_session_overrides(&unrelated_sid, spoof_ov);

        // 1. No parent lease -> child_inherit MUST get NO lease (monotonic attenuation)
        let (_, out_no_parent_lease) = execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"echo v059_child_no_lease"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_inherit,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_no_parent_lease.contains("Fail-Closed") || out_no_parent_lease.contains("blockiert"),
            "Without parent lease, child must not escalate: {out_no_parent_lease}"
        );

        // 2. Grant Live-PC-Lease on parent -> child_inherit inherits it, child_strict & unrelated_sid do NOT!
        hermes_state::sync_scope_profile_db(Arc::clone(&db), || {
            crate::approval::grant_live_lease(&parent_sid, 10, false, Some(parent_dir_str.clone()))
        });

        let (_, out_child_with_lease) = execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"echo v059_inherited_lease_ok"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_inherit,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_child_with_lease.contains("v059_inherited_lease_ok"),
            "With active parent lease, opt-in child must inherit lease: {out_child_with_lease}"
        );

        let (_, out_child_strict_still_blocked) = execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"echo v059_strict_should_block"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_strict,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_child_strict_still_blocked.contains("Fail-Closed")
                || out_child_strict_still_blocked.contains("blockiert"),
            "strict_sandbox child must NEVER inherit parent live lease: {out_child_strict_still_blocked}"
        );

        let (_, out_spoof_blocked) = execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"echo v059_spoof_should_block"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &unrelated_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_spoof_blocked.contains("Fail-Closed") || out_spoof_blocked.contains("blockiert"),
            "Unrelated session must NEVER spoof parent live lease: {out_spoof_blocked}"
        );

        // 3. Revoke parent lease -> child_inherit IMMEDIATELY loses live lease!
        hermes_state::sync_scope_profile_db(Arc::clone(&db), || {
            crate::approval::revoke_live_lease(&parent_sid)
        });
        let (_, out_after_revoke) = execute_tool_guarded(
            "terminal_exec",
            r#"{"cmd":"echo v059_after_revoke"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_inherit,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_after_revoke.contains("Fail-Closed") || out_after_revoke.contains("blockiert"),
            "After parent lease revoke, child must immediately lose lease: {out_after_revoke}"
        );

        // 4. parent_cwd_only clears terminal.workspace_dirs for child_strict
        let child_strict_ov = crate::delegation::get_child_session_overrides(&child_strict).unwrap();
        let mut child_cfgs = db.get_all_configs().unwrap();
        child_cfgs.extend(child_strict_ov);
        let child_g = hermes_tools::GuardrailConfig::from_configs(&child_cfgs);
        assert!(
            child_g.extra_workspace_dirs.is_empty(),
            "parent_cwd_only must clear extra_workspace_dirs: {:?}",
            child_g.extra_workspace_dirs
        );

        crate::delegation::clear_child_session_overrides(&child_strict);
        crate::delegation::clear_child_session_overrides(&child_inherit);
        crate::delegation::clear_child_session_overrides(&unrelated_sid);
        let _ = std::fs::remove_dir_all(&base_tmp);
    }

    #[tokio::test]
    async fn v059_subagent_parent_link_title_cwd_and_finished_send_session_message() {
        // 1. Clean title builder strips [Aufgaben-Rolle: ...], collapses whitespace, truncates <= 72 chars
        let t1 = super::super::build_subagent_session_title(
            Some("Analyse"),
            "[Aufgaben-Rolle: Analyse]\n  Prüfe   guardrails.rs   auf   False-Positives  ",
        );
        assert_eq!(t1, "🤖 Analyse: Prüfe guardrails.rs auf False-Positives");

        let long_goal = "A".repeat(120);
        let t2 = super::super::build_subagent_session_title(None, &long_goal);
        assert!(t2.chars().count() <= 72);
        assert!(t2.ends_with('…'));
        assert!(t2.starts_with("🤖 "));

        // 2. delegate_task spawn persists parent_session_id, clean title, and inherited parent CWD
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let parent_sid = format!("parent-link-{}", uuid::Uuid::new_v4());
        let parent_dir =
            std::env::temp_dir().join(format!("hermes-v059-cwd-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&parent_dir).unwrap();
        let parent_dir_str = parent_dir.to_string_lossy().to_string();

        db.create_session(&parent_sid, "desktop", Some("qwen4")).unwrap();
        db.update_session_cwd(&parent_sid, &parent_dir_str).unwrap();
        db.set_config("delegation.max_concurrent_children", "16").unwrap();
        db.set_config("delegation.child_timeout_seconds", "2").unwrap();
        db.set_config("security.approval_mode", "auto").unwrap();

        let allowed: std::collections::HashSet<String> =
            ["delegate_task", "send_session_message"]
                .into_iter()
                .map(String::from)
                .collect();
        let configs = db.get_all_configs().unwrap();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);

        let _ = execute_tool_guarded(
            "delegate_task",
            r#"{"action":"spawn","goal":"[Aufgaben-Rolle: Audit]\nPrüfe Subagent CWD Vererbung","role":"Audit","wait":false}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;

        let dels = db.list_all_delegations(Some(&parent_sid)).unwrap();
        assert_eq!(dels.len(), 1, "expected 1 delegation record for parent");
        let child_sid = dels[0].child_session_id.clone();
        crate::turn_runtime::request_abort(&child_sid);

        let summary = db
            .get_session_summary(&child_sid)
            .unwrap()
            .expect("child session must exist");
        assert_eq!(
            summary.parent_session_id.as_deref(),
            Some(parent_sid.as_str()),
            "child session must persist parent_session_id"
        );
        assert_eq!(
            summary.title.as_deref(),
            Some("🤖 Audit: Prüfe Subagent CWD Vererbung"),
            "child session must get clean human-readable title"
        );
        assert_eq!(
            db.get_session_cwd(&child_sid).unwrap().as_deref(),
            Some(parent_dir_str.as_str()),
            "child session must inherit parent per-session cwd"
        );

        // 3. send_session_message to a completed subagent returns clear German notice & does NOT enqueue
        let finished_child = format!("subagent_done_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let finished_del_id = format!("del-done-{}", uuid::Uuid::new_v4().simple());
        db.create_session(&finished_child, "delegation", None).unwrap();
        db.create_delegation(
            &finished_del_id,
            &parent_sid,
            &finished_child,
            "Abgeschlossene Teilaufgabe",
            None,
        )
        .unwrap();
        db.finish_delegation(&finished_del_id, "completed", Some("Fertig"), None)
            .unwrap();
        let (_, msg_out) = execute_tool_guarded(
            "send_session_message",
            &serde_json::json!({
                "target_session_id": finished_child,
                "message": "Bitte noch eine Frage beantworten"
            })
            .to_string(),
            &allowed,
            10_000,
            "auto",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            msg_out.contains("bereits beendet") && msg_out.contains("delegate_task"),
            "finished subagent must return clear German notice suggesting delegate_task, got: {msg_out}"
        );

        crate::delegation::clear_child_session_overrides(&child_sid);
        let _ = std::fs::remove_dir_all(&parent_dir);
    }

    #[test]
    fn p43d_detect_windows_host_only_command_and_permission_classification() {
        // Windows + docker / wsl_bwrap catches unambiguous Windows host binaries & cmdlets
        let m1 = detect_windows_host_only_command(
            "msbuild /p:Configuration=Release MyApp.sln",
            "docker",
            "windows",
        )
        .expect("msbuild must be detected");
        assert_eq!(m1.matched_signature, "msbuild");

        let m2 = detect_windows_host_only_command(
            "dbisql -c 'UID=ro' -nogui query.sql",
            "wsl_bwrap",
            "windows",
        )
        .expect("dbisql must be detected");
        assert_eq!(m2.matched_signature, "dbisql");

        let m3 = detect_windows_host_only_command(
            "Get-ChildItem -Path src -Recurse",
            "docker",
            "windows",
        )
        .expect("PowerShell cmdlet must be detected");
        assert_eq!(m3.matched_signature, "get-childitem");

        let m4 = detect_windows_host_only_command(
            "ls D:\\mycode\\TLCustom",
            "docker",
            "windows",
        )
        .expect("Windows drive letter in docker must be detected");
        assert_eq!(m4.matched_signature, "D:\\");

        // Zero false positives on normal Linux/POSIX commands (incl. quoted args mentioning Windows tools!)
        for linux_cmd in [
            "ls -la /workspace",
            "python3 scripts/check.py",
            "cargo test --workspace",
            "git status --short",
            "rg -n fn src/",
            "bash -c 'echo ok'",
            "rg \"msbuild\" src/",
            "git grep powershell",
            "git log --grep=dbisql -n 5",
            "echo 'C:\\temp\\test.txt'",
        ] {
            assert!(
                detect_windows_host_only_command(linux_cmd, "docker", "windows").is_none(),
                "false positive on POSIX command: {linux_cmd}"
            );
            assert!(
                detect_windows_host_only_command(linux_cmd, "wsl_bwrap", "windows").is_none(),
                "false positive on POSIX command in wsl_bwrap: {linux_cmd}"
            );
            assert!(
                detect_windows_host_only_command(linux_cmd, "wsl-bwrap", "windows").is_none(),
                "false positive on POSIX command in wsl-bwrap: {linux_cmd}"
            );
        }

        // Audit #5: Hyphenated wsl-bwrap alias + wrapper/chained command positions DO match
        assert_eq!(
            detect_windows_host_only_command("FOO=1 msbuild MyApp.sln", "wsl-bwrap", "windows")
                .map(|m| m.matched_signature),
            Some("msbuild".to_string())
        );
        assert_eq!(
            detect_windows_host_only_command("echo hi && dbisql -nogui test.sql", "docker", "windows")
                .map(|m| m.matched_signature),
            Some("dbisql".to_string())
        );
        assert_eq!(
            detect_windows_host_only_command(
                "& \"C:\\Program Files\\MSBuild\\msbuild.exe\" App.sln",
                "wsl_bwrap",
                "windows"
            )
            .map(|m| m.matched_signature),
            Some("msbuild.exe".to_string())
        );

        // Inactive on Linux host or native Windows `os` backend
        assert!(detect_windows_host_only_command("msbuild App.sln", "os", "windows").is_none());
        assert!(detect_windows_host_only_command("msbuild App.sln", "docker", "linux").is_none());

        // Permission classifier maps the fast-fail message cleanly to HostToolInLinuxSandbox
        let msg = "Aktion blockiert (Windows-Host-Tool in Linux-Sandbox erkannt: 'msbuild'): MSBuild ist ein natives Windows-.NET-Buildtool.";
        assert_eq!(
            classify_permission_block("terminal_exec", msg),
            Some(PermissionBlockKind::HostToolInLinuxSandbox)
        );
    }

    #[tokio::test]
    async fn p43d_blocked_paths_and_destructive_guards_take_precedence_over_host_tool_detection() {
        let dir = std::env::temp_dir().join(format!(
            "hermes_p43d_guard_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = std::sync::Arc::new(
            hermes_state::StateDb::open(dir.join("hermes.db")).unwrap(),
        );
        db.set_config("permissions.sandbox_backend", "docker").unwrap();
        let sid = format!("sess_p43d_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        db.create_session(&sid, "test", None).unwrap();

        let mut allowed = std::collections::HashSet::new();
        allowed.insert("terminal_exec".to_string());
        let guardrails = hermes_tools::GuardrailConfig {
            project_dir: Some(dir.display().to_string()),
            ..Default::default()
        };

        // A command referencing ~/.ssh via powershell MUST hit blocked_paths first — NEVER host-tool shortcut!
        let (_, out) = execute_tool_guarded(
            "terminal_exec",
            &serde_json::json!({ "cmd": "Get-Content ~/.ssh/id_rsa" }).to_string(),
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
            out.contains("blocked_paths") || out.contains("gesperrt"),
            "blocked_paths must take strict precedence over P4.3-D host tool detection, got: {out}"
        );
        assert!(
            !out.contains("Windows-Host-Tool in Linux-Sandbox erkannt"),
            "must NOT classify blocked_paths violation as host tool shortcut: {out}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v0513_two_stage_lease_and_two_zone_approval_and_subagent_preview_isolation() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let parent_sid = format!("s-v0513-parent-{}", uuid::Uuid::new_v4());
        let child_sid = format!("subagent_v0513_{}", uuid::Uuid::new_v4());
        db.create_session(&parent_sid, "desktop", Some("qwen3.8-27b")).unwrap();
        db.create_session(&child_sid, "delegation", Some("qwen3.8-27b")).unwrap();
        db.set_session_parent(&child_sid, Some(&parent_sid)).unwrap();

        let base_tmp = std::env::temp_dir().join(format!("hermes-v0513-td-{}", uuid::Uuid::new_v4()));
        let proj_dir = base_tmp.join("proj");
        std::fs::create_dir_all(&proj_dir).unwrap();
        let proj_str = proj_dir.to_string_lossy().to_string();

        db.set_config("terminal.cwd", &proj_str).unwrap();
        db.set_config("permissions.sandbox_mode", "project").unwrap();
        db.set_config("permissions.sandbox_workspace_readonly", "true").unwrap();
        // 2-Zone Approval: main mode = manual (strict on host), sandbox_approval_mode = auto
        db.set_config("security.approval_mode", "manual").unwrap();
        db.set_config("security.sandbox_approval_mode", "auto").unwrap();

        let configs = db.get_all_configs().unwrap();
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
        let allowed: std::collections::HashSet<String> = [
            "fs_write",
            "fs_read",
            "patch",
            "desktop_preview",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        // 1. Without Lease: fs_write into project_dir is blocked with WorkspaceReadOnly
        let proj_file = proj_dir.join("blocked_in_ro.txt").to_string_lossy().to_string();
        let (_, out_ro) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({ "path": proj_file, "content": "nope" }).to_string(),
            &allowed,
            10_000,
            "manual",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert_eq!(
            classify_permission_block("fs_write", &out_ro),
            Some(PermissionBlockKind::WorkspaceReadOnly),
            "RO project write must classify as WorkspaceReadOnly: {out_ro}"
        );

        // 2. Without Lease + 2-Zone Approval (main=manual, sandbox=auto):
        //    fs_write to /sandbox/demo.html SUCCEEDS without manual prompt!
        let (_, out_sb) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            r#"{"path":"/sandbox/demo.html","content":"<h1>Safe Sandbox</h1>"}"#,
            &allowed,
            10_000,
            "manual",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_sb.contains("erfolgreich geschrieben"),
            "2-zone sandbox_approval_mode=auto must allow /sandbox write even when main mode is manual: {out_sb}"
        );

        // 3. Stage 1 Lease (LeaseScope::Workspace):
        //    - Main approval_mode (`manual`) STILL applies (NOT weakened by sandbox_approval_mode!)
        //    - Switching main mode to `auto` allows project_dir write, while outside-workspace stays BLOCKED!
        hermes_state::sync_scope_profile_db(Arc::clone(&db), || {
            crate::approval::grant_live_lease_scoped(
                &parent_sid,
                15,
                false,
                Some(proj_str.clone()),
                crate::approval::LeaseScope::Workspace,
            )
        });
        let (_, out_s1_manual) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({ "path": proj_file, "content": "need_manual" }).to_string(),
            &allowed,
            10_000,
            "manual",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_s1_manual.contains("Aktion blockiert"),
            "Stage 1 Workspace Lease must STILL honor main approval_mode=manual: {out_s1_manual}"
        );

        db.set_config("security.approval_mode", "auto").unwrap();
        let (_, out_s1_proj) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({ "path": proj_file, "content": "stage1_ok" }).to_string(),
            &allowed,
            10_000,
            "auto",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_s1_proj.contains("erfolgreich geschrieben"),
            "Stage 1 Workspace Lease + auto must allow configured project write: {out_s1_proj}"
        );

        let outside = if cfg!(windows) {
            r"Z:\nonexistent_v0513_stage1\outside.txt"
        } else {
            "/var/tmp_v0513_stage1/outside.txt"
        };
        let (_, out_s1_outside) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({ "path": outside, "content": "nope" }).to_string(),
            &allowed,
            10_000,
            "auto",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_s1_outside.contains("außerhalb des Projektordners blockiert"),
            "Stage 1 Workspace Lease must NEVER widen sandbox_mode to unrestricted: {out_s1_outside}"
        );

        // 4. Subagent inheriting Stage 1 stays strictly Stage 1 (cannot escape outside project!)
        let mut child_ov = std::collections::HashMap::new();
        crate::delegation_matrix::apply_subagent_policy_overrides(
            &mut child_ov,
            "inherit",
            "inherit_live_lease",
            "inherit",
            false,
            &parent_sid,
        );
        crate::delegation::register_child_session_overrides(&child_sid, child_ov);
        let (_, out_child_outside) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            &serde_json::json!({ "path": outside, "content": "nope" }).to_string(),
            &allowed,
            10_000,
            "auto",
            &db,
            &child_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_child_outside.contains("außerhalb des Projektordners blockiert"),
            "Subagent inheriting Stage 1 lease must never escalate to full_host: {out_child_outside}"
        );

        // 5. Subagent calling desktop_preview(open) does NOT hijack global preview (deferred_to_parent=true)
        let (_, out_sub_sb) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            r#"{"path":"/sandbox/sub_demo.html","content":"<p>Sub</p>"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(out_sub_sb.contains("erfolgreich geschrieben"), "{out_sub_sb}");
        let (_, out_sub_prev) = crate::tool_dispatch::execute_tool_guarded(
            "desktop_preview",
            r#"{"action":"open","url":"/sandbox/sub_demo.html","label":"Sub Demo"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        let prev_json: serde_json::Value = serde_json::from_str(&out_sub_prev).unwrap();
        assert_eq!(prev_json["deferred_to_parent"], true, "got: {out_sub_prev}");

        // 6. Audit C1: desktop_preview(action="read") MUST enforce guardrails on arbitrary host files
        //    and subagent desktop_preview(action="read") without explicit URL must be blocked!
        let (_, out_prev_read_escape) = crate::tool_dispatch::execute_tool_guarded(
            "desktop_preview",
            &serde_json::json!({ "action": "read", "url": outside, "start": 0, "count": 50 }).to_string(),
            &allowed,
            10_000,
            "auto",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_prev_read_escape.contains("Fehler:") && out_prev_read_escape.contains("blockiert"),
            "Audit C1: desktop_preview(read) must block outside-sandbox host file: {out_prev_read_escape}"
        );
        let (_, out_sub_read_global) = crate::tool_dispatch::execute_tool_guarded(
            "desktop_preview",
            r#"{"action":"read","start":0,"count":50}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_sub_read_global.contains("Subagenten dürfen das globale Vorschau-Fenster"),
            "Audit C1: subagent must not snoop parent global preview pane: {out_sub_read_global}"
        );
        // Round-2 NEW-H1: subagent desktop_preview(read, url=http...) and desktop_preview(close) blocked!
        let (_, out_sub_read_http) = crate::tool_dispatch::execute_tool_guarded(
            "desktop_preview",
            r#"{"action":"read","url":"https://x.invalid","start":0,"count":50}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_sub_read_http.contains("HTTP-URLs"),
            "Audit Round-2 NEW-H1: subagent must not bypass preview read block via http URL: {out_sub_read_http}"
        );
        let (_, out_sub_close) = crate::tool_dispatch::execute_tool_guarded(
            "desktop_preview",
            r#"{"action":"close"}"#,
            &allowed,
            10_000,
            "auto",
            &db,
            &child_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert!(
            out_sub_close.contains("nicht schließen"),
            "Audit Round-2 NEW-H1: subagent must not close main preview pane: {out_sub_close}"
        );

        // 7. Audit M1: `cd /sandbox` must NOT overwrite persisted session_cwd
        crate::shell_session::persist_session_shell_updates_guarded(
            &parent_sid,
            &db,
            "cd /sandbox",
            Some(&proj_str),
            Some(&guardrails),
        );
        assert!(
            db.get_session_cwd(&parent_sid)
                .ok()
                .flatten()
                .is_none_or(|c| !hermes_tools::GuardrailConfig::path_overlaps_any_sandboxes_root(&c)),
            "Audit M1: cd /sandbox must never persist into session_cwd"
        );

        // 8. Audit H9: Under security.profile=strict, sandbox_approval_mode=auto must NOT downgrade manual!
        hermes_state::sync_scope_profile_db(Arc::clone(&db), || {
            crate::approval::revoke_live_lease(&parent_sid)
        });
        db.set_config("security.profile", "strict").unwrap();
        db.set_config("security.approval_mode", "manual").unwrap();
        db.set_config("security.sandbox_approval_mode", "auto").unwrap();
        let (_, out_strict_sb) = crate::tool_dispatch::execute_tool_guarded(
            "fs_write",
            r#"{"path":"/sandbox/strict_blocked.txt","content":"nope"}"#,
            &allowed,
            10_000,
            "manual",
            &db,
            &parent_sid,
            false,
            10,
            &guardrails,
        )
        .await;
        assert_eq!(
            classify_permission_block("fs_write", &out_strict_sb),
            Some(PermissionBlockKind::ManualApprovalRequired),
            "Audit H9: strict profile must ignore sandbox_approval_mode=auto: {out_strict_sb}"
        );

        crate::delegation::clear_child_session_overrides(&child_sid);
        let _ = hermes_tools::GuardrailConfig::remove_session_sandbox_dir("default", &parent_sid);
        let _ = hermes_tools::GuardrailConfig::remove_session_sandbox_dir("default", &child_sid);
        let _ = std::fs::remove_dir_all(&base_tmp);
    }
}

