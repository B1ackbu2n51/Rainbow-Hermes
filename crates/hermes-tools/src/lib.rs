use anyhow::{Context, Result};
#[cfg(not(windows))]
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

// WP-3.1: Audio/TTS/STT provider layer — registries, sentence chunking, streaming resolution.
pub mod audio;
// WP-1.3b (run B): browser tool suite — headless-Chrome session layer + tools.
pub mod browser;
pub mod browser_session;
// WP-1.3b: minimal CDP WebSocket client foundation for the browser tool suite.
pub mod browser_cdp;
pub mod clarify;
pub mod cloud_browser;
pub mod code_kernel;
pub mod comms;
pub mod computer_use;
pub mod connectors;
pub mod context_engine;
pub mod desktop_ui;
// WP-1.3a: Discord bot tools (upstream tools/discord_tool.py) — was written but never declared.
pub mod discord;
pub mod doc_extract;
pub mod file_ops;
pub mod guardrails;
// WP-1.3a: Feishu/Lark document + drive comment tools (upstream tools/feishu_doc_tool.py + feishu_drive_tool.py).
pub mod feishu;
// WP-1.4: Kanban board & dispatcher (upstream plugins/kanban + hermes_cli/kanban_db*.py + cron/jobs.py semantics).
pub mod kanban;
pub mod langflow;
pub mod mcp_and_browser;
pub mod memory;
pub mod memory_provider;
pub mod process_registry;
pub mod projects;
pub mod sandbox;
pub mod session_search;
pub mod tool_call_parser;
// WP-1.3a: Yuanbao platform tools (upstream tools/yuanbao_tools.py).
pub mod todo_store;
pub mod toolsets;
pub mod yuanbao;
// WP-1.2: upstream-format schemas for the ported agent-core tools.
pub mod tool_schemas;
// WP-1.3a: media & platform suites (vision, image/video gen, TTS, x_search, computer_use, platforms).
pub mod image_generation;
pub mod tts;
pub mod video_generation;
pub mod vision;
pub mod remote_env;
pub mod web;
pub mod x_search;
pub use clarify::{ClarifyQuestion, format_result, normalize_questions};
pub use code_kernel::{
    execute_code, execute_code_for_session, execute_code_with_limits, execute_code_with_timeout,
    find_python, reset_kernel, reset_kernel_for_session,
};
// WP-1.2: agent-core tools (todo_list, desktop_project, manage_connections, context engines).
pub use connectors::{ConnectorRegistry, HostedTarget, run_manage_connections};
pub use context_engine::{
    CONTEXT_ENGINES, ContextEngine, ContextEngineRegistry, NoopContextEngine,
};
pub use projects::{Project, ProjectFolder, ProjectStore, run_desktop_project};
// WP-1.2: session_search (upstream tools/session_search_tool.py).
pub use file_ops::{
    SearchExtOptions, SearchOptions, detect_code_token_degeneration, patch_file,
    patch_file_with_guardrails, search_files, search_files_with_guardrails,
    search_files_with_guardrails_ext,
};
pub use mcp_and_browser::{BrowserController, McpClient, McpTool};
pub use memory::{DEFAULT_MEMORY_CHAR_LIMIT, memory_schema, resolve_global_memory_path, run_memory_tool};
pub use session_search::run_session_search;
pub use todo_store::{TodoFileStore, TodoStore, run_todo_list, run_todo_list_file};
// WP-1.3b: CDP client foundation for the upcoming browser_exec/dialog/vault tools.
pub use browser_cdp::{CdpClient, CdpEvent};
// WP-1.3b (run B): browser tool suite — session layer + upstream-named tools.
pub use browser::{
    BrowserSessionSnapshot, DEFAULT_SESSION_ID, browser_cdp_schema, browser_dialog_schema,
    browser_exec_schema, browser_vault_schema, forget_session, run_browser_cdp, run_browser_dialog,
    run_browser_exec, run_browser_exec_with_configs, run_browser_vault, session_snapshot,
};
pub use browser_session::{
    BrowserSession, BrowserSessionConfig, PendingDialog, chrome_available, http_get,
    parse_devtools_active_port, resolve_chrome_path,
};
pub use process_registry::{JobInfo, JobStatus, PROCESS_REGISTRY};
pub use web::{SearchResult, web_extract, web_search};
// WP-1.3a: X (Twitter) search via xAI Responses API (upstream tools/x_search_tool.py).
pub use x_search::{run_x_search, x_search_schema};
// WP-1.3a: Feishu/Lark document + drive comment tools (upstream tools/feishu_doc_tool.py + feishu_drive_tool.py).
pub use feishu::{
    FeishuLarkClient, FeishuRequest, FeishuResponse, build_request, clear_feishu_client,
    response_data, run_feishu_doc_read, run_feishu_doc_read_with_client,
    run_feishu_drive_add_comment, run_feishu_drive_add_comment_with_client,
    run_feishu_drive_list_comment_replies, run_feishu_drive_list_comment_replies_with_client,
    run_feishu_drive_list_comments, run_feishu_drive_list_comments_with_client,
    run_feishu_drive_reply_comment, run_feishu_drive_reply_comment_with_client, set_feishu_client,
};
// WP-1.3a: Yuanbao platform tools (upstream tools/yuanbao_tools.py).
pub use yuanbao::{
    MENTION_HINT, YUANBAO_NOT_AVAILABLE, YbSendResult, YuanbaoAdapter, clear_yuanbao_adapter,
    extract_media, filter_media_delivery_paths, get_random_sticker, get_sticker_by_id,
    get_sticker_by_name, run_yb_query_group_info, run_yb_query_group_info_with_adapter,
    run_yb_query_group_members, run_yb_query_group_members_with_adapter, run_yb_search_sticker,
    run_yb_send_dm, run_yb_send_dm_with_adapter, run_yb_send_sticker,
    run_yb_send_sticker_with_adapter, search_stickers, set_yuanbao_adapter, yb_error,
    yb_error_with_extra,
};
// WP-1.3a: desktop control seam (upstream tools/computer_use_tool.py + tools/computer_use/).
pub use computer_use::{
    ComputerUseBackend, NotAvailableComputerUseBackend, active_computer_use_backend,
    computer_use_schema, install_native_os_computer_use_if_unset, run_computer_use,
    run_computer_use_with_backend, set_computer_use_backend,
};
// WP-1.4: Kanban board & dispatcher (upstream kanban system — 15 tools + SQLite store).
pub use kanban::{
    DispatcherConfig, KANBAN_TOOL_NAMES, KanbanBoard, KanbanError, all_kanban_tool_schemas,
    kanban_schedule_schema, kanban_state_root, run_kanban_tool,
};
pub use langflow::{
    extract_langflow_output_text, is_allowed_langflow_ip, is_flow_allowed,
    langflow_list_flows_schema, langflow_run_schema, list_langflow_flows, parse_allowed_flows,
    run_langflow_flow, test_langflow_connection, validate_langflow_base_url,
    validate_langflow_flow_id,
};
// WP-1.3a: Discord bot tools (upstream tools/discord_tool.py).
pub use discord::{
    DISCORD_ADMIN_TOOL_NAME, DISCORD_TOOL_NAME, actions_for_tool, build_discord_schema,
    check_discord_requirements, discord_admin_schema, discord_schema, run_discord_action,
};
// WP-1.3a: vision suite (upstream tools/vision_tools.py).
pub use guardrails::{GuardrailConfig, is_credential_store_command, is_destructive_command};
pub use vision::{
    VisionHistoryBudget, resolve_image_source, resolve_image_source_with_guardrails,
    run_vision_analyze, run_vision_analyze_with_guardrails, vision_analyze_schema,
};

pub const DEFAULT_MAX_BYTES: usize = 16_000;
pub const HEAD_RATIO: f64 = 0.40; // 40% Head
pub const TAIL_RATIO: f64 = 0.60; // 60% Tail

/// Default wall-clock timeout for shell commands (seconds).
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;

/// Returns true for environment variable names carrying sensitive API keys, bot tokens,
/// or gateway credentials that must never be inherited by child shells, PTYs, or Python kernels.
pub fn is_sensitive_child_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return false;
    }
    if matches!(
        upper.as_str(),
        "HERMES_GATEWAY_TOKEN"
            | "OPENAI_API_KEY"
            | "ANTHROPIC_API_KEY"
            | "OPENROUTER_API_KEY"
            | "NOUS_API_KEY"
            | "XAI_API_KEY"
            | "GEMINI_API_KEY"
            | "GOOGLE_API_KEY"
            | "GROQ_API_KEY"
            | "DEEPSEEK_API_KEY"
            | "MISTRAL_API_KEY"
            | "ELEVENLABS_API_KEY"
            | "TELEGRAM_BOT_TOKEN"
            | "DISCORD_BOT_TOKEN"
            | "SLACK_BOT_TOKEN"
            | "SLACK_SIGNING_SECRET"
            | "BRAVE_API_KEY"
            | "TAVILY_API_KEY"
            | "FIRECRAWL_API_KEY"
            | "EXA_API_KEY"
            | "GH_TOKEN"
            | "GITHUB_TOKEN"
            | "AWS_SECRET_ACCESS_KEY"
            | "AWS_SESSION_TOKEN"
    ) {
        return true;
    }
    upper.ends_with("_API_KEY")
        || upper.ends_with("_BOT_TOKEN")
        || upper.ends_with("_SIGNING_SECRET")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_PASSWD")
        || upper.ends_with("_PRIVATE_KEY")
        || upper.ends_with("_CREDENTIAL")
        || upper.ends_with("_CREDENTIALS")
        || (upper.starts_with("HERMES_")
            && (upper.ends_with("_TOKEN")
                || upper.ends_with("_SECRET")
                || upper.ends_with("_KEY")))
}

/// Returns true for dangerous code-injection environment variable names that must never
/// be forwarded via `terminal.env_passthrough`.
pub fn is_dangerous_injection_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return false;
    }
    matches!(
        upper.as_str(),
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "LD_AUDIT"
            | "NODE_OPTIONS"
            | "PYTHONSTARTUP"
            | "PYTHONPATH"
            | "RUBYOPT"
            | "PERL5OPT"
            | "PERL5LIB"
            | "PERL5DB"
            | "BASH_ENV"
            | "ENV"
            | "ZDOTDIR"
            | "PROMPT_COMMAND"
            | "SSLKEYLOGFILE"
            | "OPENSSL_CONF"
            | "OPENSSL_ENGINES"
            | "PSMODULEPATH"
            | "IFS"
    ) || upper.starts_with("DYLD_")
}

/// Essential OS process-boot variables required for Windows/Unix child shells to start cleanly.
fn is_essential_os_boot_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "SYSTEMROOT"
            | "WINDIR"
            | "COMSPEC"
            | "PATHEXT"
            | "SYSTEMDRIVE"
            | "NUMBER_OF_PROCESSORS"
            | "PROCESSOR_ARCHITECTURE"
            | "OS"
            | "TERM"
            | "COLORTERM"
    )
}

/// Evaluates whether an environment variable `key` should be forwarded to a PTY/ConPTY child
/// under `terminal.env_passthrough` (CSV list, `"none"`/`"false"` = minimal boot vars only,
/// `"*"`/`"all"` = all non-sensitive vars). Secrets and dangerous injection keys are always blocked.
pub fn is_env_key_allowed_by_passthrough(key: &str, passthrough_csv: &str) -> bool {
    let clean_key = key.trim();
    if clean_key.is_empty()
        || is_sensitive_child_env_key(clean_key)
        || is_dangerous_injection_env_key(clean_key)
    {
        return false;
    }
    if is_essential_os_boot_env_key(clean_key) {
        return true;
    }
    let trimmed = passthrough_csv.trim();
    if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("false") {
        return false;
    }
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
        return true;
    }
    trimmed
        .split([',', ';'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .any(|entry| entry.eq_ignore_ascii_case(clean_key))
}

/// Removes sensitive credential/token env vars from a `tokio::process::Command`.
pub fn sanitize_child_env(cmd: &mut Command) {
    for (k, _) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && is_sensitive_child_env_key(ks)
        {
            cmd.env_remove(k);
        }
    }
}

/// Removes sensitive credential/token env vars from a `std::process::Command`.
pub fn sanitize_std_child_env(cmd: &mut std::process::Command) {
    for (k, _) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && is_sensitive_child_env_key(ks)
        {
            cmd.env_remove(k);
        }
    }
}

/// Filters a `std::process::Command`'s inherited environment according to `terminal.env_passthrough`
/// while always stripping secrets and dangerous injection keys.
pub fn sanitize_std_child_env_with_passthrough(
    cmd: &mut std::process::Command,
    passthrough_csv: Option<&str>,
) {
    match passthrough_csv.map(str::trim).filter(|s| !s.is_empty()) {
        Some(csv) => {
            for (k, _) in std::env::vars_os() {
                if let Some(ks) = k.to_str()
                    && !is_env_key_allowed_by_passthrough(ks, csv)
                {
                    cmd.env_remove(k);
                }
            }
        }
        None => {
            for (k, _) in std::env::vars_os() {
                if let Some(ks) = k.to_str()
                    && (is_sensitive_child_env_key(ks) || is_dangerous_injection_env_key(ks))
                {
                    cmd.env_remove(k);
                }
            }
        }
    }
}

/// Builds a double-null-terminated UTF-16 environment block (`CREATE_UNICODE_ENVIRONMENT`)
/// for Win32 `CreateProcessW`, stripping all sensitive keys.
#[cfg(windows)]
pub fn build_sanitized_windows_env_block() -> Vec<u16> {
    build_sanitized_windows_env_block_with_passthrough(None)
}

/// Builds a double-null-terminated UTF-16 environment block (`CREATE_UNICODE_ENVIRONMENT`)
/// honoring an optional `terminal.env_passthrough` CSV allowlist (always stripping secrets and
/// dangerous injection keys while preserving essential OS boot variables).
#[cfg(windows)]
pub fn build_sanitized_windows_env_block_with_passthrough(passthrough_csv: Option<&str>) -> Vec<u16> {
    let csv_opt = passthrough_csv.map(str::trim).filter(|s| !s.is_empty());
    let mut pairs: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| match csv_opt {
            Some(csv) => is_env_key_allowed_by_passthrough(k, csv),
            None => !is_sensitive_child_env_key(k) && !is_dangerous_injection_env_key(k),
        })
        .collect();
    pairs.sort_by_key(|a| a.0.to_ascii_uppercase());
    let mut block: Vec<u16> = Vec::with_capacity(4096);
    for (k, v) in pairs {
        if k.contains('\0') || v.contains('\0') {
            continue;
        }
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

/// Geteilter HTTP-Client-Pool für Tool-Aufrufe (Keep-Alive & TLS-Session-Reuse;
/// Standard-Request-Timeout 120s als Schutz gegen hängende Verbindungen, pro Request via
/// `RequestBuilder::timeout` überschreibbar).
pub fn shared_http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .unwrap_or_default()
    });
    &CLIENT
}

/// Result of a command execution, including the process exit status.
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub output: String,
    /// Process exit code (-1 if killed by signal or timed out).
    pub exit_code: i32,
}

pub struct ToolExecutor;

impl ToolExecutor {
    /// Entfernt ein versehentliches äußeres `powershell [-NoProfile ...] -Command "..."`-Wrapping,
    /// damit `$var` / `$_` im inneren Skript nicht von einer doppelten PowerShell-Schicht geschluckt werden.
    pub fn normalize_windows_powershell_cmd(cmd: &str) -> String {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return String::new();
        }

        // Ersten Token extrahieren (optional in Anführungszeichen für Pfade mit Leerzeichen).
        let (first_tok, mut rest) = if let Some(after_open) = trimmed.strip_prefix('"') {
            if let Some(end_q) = after_open.find('"') {
                (&after_open[..end_q], after_open[end_q + 1..].trim_start())
            } else {
                return trimmed.to_string();
            }
        } else {
            let split_at = trimmed
                .find(char::is_whitespace)
                .unwrap_or(trimmed.len());
            (&trimmed[..split_at], trimmed[split_at..].trim_start())
        };

        let exe_name = first_tok
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(first_tok)
            .to_ascii_lowercase();
        if !matches!(
            exe_name.as_str(),
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
        ) {
            return trimmed.to_string();
        }

        let mut found_command_flag = false;
        while !rest.is_empty() {
            let split_at = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let tok = &rest[..split_at];
            let lower = tok.to_ascii_lowercase();
            let after_tok = rest[split_at..].trim_start();

            if matches!(lower.as_str(), "-command" | "-c" | "/c") {
                found_command_flag = true;
                rest = after_tok;
                break;
            }
            if matches!(
                lower.as_str(),
                "-noprofile"
                    | "-nop"
                    | "-noninteractive"
                    | "-noni"
                    | "-nologo"
                    | "-nol"
                    | "-sta"
                    | "-mta"
                    | "-noexit"
                    | "-noe"
            ) {
                rest = after_tok;
                continue;
            }
            if matches!(
                lower.as_str(),
                "-executionpolicy" | "-ep" | "-inputformat" | "-outputformat" | "-windowstyle" | "-w"
            ) {
                let next_split = after_tok
                    .find(char::is_whitespace)
                    .unwrap_or(after_tok.len());
                if next_split == 0 {
                    return trimmed.to_string();
                }
                rest = after_tok[next_split..].trim_start();
                continue;
            }
            // -File, -EncodedCommand oder unbekannte Flags -> nicht entpacken.
            return trimmed.to_string();
        }

        if !found_command_flag || rest.is_empty() {
            return trimmed.to_string();
        }

        // Äußere doppelte Anführungszeichen "..." nur entfernen, wenn sie den gesamten Rest umschließen.
        if rest.starts_with('"') {
            if rest.ends_with('"') && rest.len() >= 2 {
                let inner = &rest[1..rest.len() - 1];
                let bytes = inner.as_bytes();
                let mut i = 0;
                let mut valid_single_span = true;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'`' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                            i += 2;
                            continue;
                        }
                        valid_single_span = false;
                        break;
                    }
                    i += 1;
                }
                if valid_single_span {
                    return inner
                        .replace("\\\"", "\"")
                        .replace("`\"", "\"")
                        .replace("\"\"", "\"");
                }
            }
            return trimmed.to_string();
        }

        // Äußere einfache Anführungszeichen '...'
        if rest.starts_with('\'') {
            if rest.ends_with('\'') && rest.len() >= 2 {
                let inner = &rest[1..rest.len() - 1];
                let bytes = inner.as_bytes();
                let mut i = 0;
                let mut valid_single_span = true;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            i += 2;
                            continue;
                        }
                        valid_single_span = false;
                        break;
                    }
                    i += 1;
                }
                if valid_single_span {
                    return inner.replace("''", "'");
                }
            }
            return trimmed.to_string();
        }

        // Äußerer ScriptBlock { ... }
        if rest.starts_with('{') {
            if rest.ends_with('}') && rest.len() >= 2 {
                let mut depth = 0i32;
                let mut closes_at_end_only = true;
                for (idx, ch) in rest.char_indices() {
                    if ch == '{' {
                        depth += 1;
                    } else if ch == '}' {
                        depth -= 1;
                        if depth == 0 && idx + ch.len_utf8() < rest.len() {
                            closes_at_end_only = false;
                            break;
                        }
                    }
                }
                if closes_at_end_only && depth == 0 {
                    return rest[1..rest.len() - 1].trim().to_string();
                }
            }
            return trimmed.to_string();
        }

        if rest.contains([';', '&']) {
            return trimmed.to_string();
        }

        rest.to_string()
    }

    /// Baut das effektive PowerShell-Skript mit UTF-8 Ein-/Ausgabe-Encoding, Python-UTF-8-Env,
    /// entpacktem Wrapper und P1-13 Exit-Code-Abgleich (kein falsches `Exit-Code: 1` bei
    /// `$LASTEXITCODE == 0` mit `NativeCommandError*` via `2>&1` oder `-ErrorAction SilentlyContinue`).
    pub fn build_powershell_utf8_script(cmd: &str) -> String {
        let normalized = Self::normalize_windows_powershell_cmd(cmd);
        format!(
            "$__u8 = [System.Text.UTF8Encoding]::new($false); try {{ $null = chcp.com 65001 2>$null; [Console]::InputEncoding = $__u8; [Console]::OutputEncoding = $__u8 }} catch {{}}; $OutputEncoding = $__u8; $env:PYTHONUTF8 = '1'; $env:PYTHONIOENCODING = 'utf-8'; $PSDefaultParameterValues['Get-Content:Encoding'] = 'utf8'; $PSDefaultParameterValues['Set-Content:Encoding'] = 'utf8'; $PSDefaultParameterValues['Select-String:Encoding'] = 'utf8'; $PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'; $global:LASTEXITCODE = 0; $__hermesErr0 = $Error.Count\n{}\n$__hermesOk = $?; $__hermesEc = $LASTEXITCODE; if ($__hermesEc -is [int] -and $__hermesEc -ne 0) {{ exit $__hermesEc }} elseif (-not $__hermesOk) {{ $__hermesDelta = $Error.Count - $__hermesErr0; if ($__hermesDelta -gt 0) {{ $__hermesOnlyNative = $true; for ($__hi = 0; $__hi -lt $__hermesDelta; $__hi++) {{ if ($Error[$__hi].FullyQualifiedErrorId -notlike 'NativeCommandError*') {{ $__hermesOnlyNative = $false; break }} }}; if ($__hermesOnlyNative) {{ $global:LASTEXITCODE = 0; $null = 0 }} else {{ exit 1 }} }} elseif ($__hermesErr0 -ge 256 -and $Error.Count -gt 0 -and $Error[0].FullyQualifiedErrorId -notlike 'NativeCommandError*') {{ exit 1 }} else {{ $global:LASTEXITCODE = 0; $null = 0 }} }}",
            normalized
        )
    }

    /// Führt einen lokalen Shell-Befehl aus und wendet Guardrails (16k Byte-Limit) an.
    /// Liefert zusätzlich den Exit-Status des Prozesses (M-02).
    pub async fn execute_command(cmd: &str, working_dir: Option<&str>) -> Result<ExecOutput> {
        Self::execute_command_with_timeout(cmd, working_dir, DEFAULT_TIMEOUT_SECS).await
    }

    /// Wie `execute_command`, aber mit konfigurierbarem Timeout in Sekunden.
    pub async fn execute_command_with_timeout(
        cmd: &str,
        working_dir: Option<&str>,
        timeout_secs: u64,
    ) -> Result<ExecOutput> {
        Self::execute_sandboxed_command(
            cmd,
            working_dir,
            &sandbox::SandboxBackend::Os,
            &sandbox::SandboxLimits::default(),
            timeout_secs,
        )
        .await
    }

    /// Führt einen Shell-Befehl mit optionalem OS-/Container-Sandbox-Backend (`bwrap`, `docker`, `podman`)
    /// und Ressourcen-Limits (`ChildJobGuard` / Unix `setpgid` + `RLIMIT_AS`) aus.
    pub async fn execute_sandboxed_command(
        cmd: &str,
        working_dir: Option<&str>,
        backend: &sandbox::SandboxBackend,
        limits: &sandbox::SandboxLimits,
        timeout_secs: u64,
    ) -> Result<ExecOutput> {
        Self::execute_sandboxed_command_with_max_bytes(
            cmd,
            working_dir,
            backend,
            limits,
            timeout_secs,
            DEFAULT_MAX_BYTES,
        )
        .await
    }

    /// Wie [`execute_sandboxed_command`], aber mit konfigurierbarem `max_bytes`-Ausgabelimit (`P2-18`).
    pub async fn execute_sandboxed_command_with_max_bytes(
        cmd: &str,
        working_dir: Option<&str>,
        backend: &sandbox::SandboxBackend,
        limits: &sandbox::SandboxLimits,
        timeout_secs: u64,
        max_bytes: usize,
    ) -> Result<ExecOutput> {
        // F-02 + RH-007 + RH-001 (Fail-Closed): Unbekannter `permissions.sandbox_mode` oder fehlende
        // geforderte Netzwerk-/Host-Isolation bricht die Ausführung vor dem Prozessstart ab.
        limits
            .validate_for_backend(backend)
            .map_err(|e| anyhow::anyhow!(e))?;
        let effective_limits = limits.clone().with_working_dir(working_dir);
        effective_limits
            .validate_for_backend(backend)
            .map_err(|e| anyhow::anyhow!(e))?;
        let eff_max_bytes = max_bytes.max(1024);
        let read_cap = eff_max_bytes.saturating_mul(4).max(2 * 1024 * 1024);

        // RH-001 + RH43-03 (Windows): ALLE Windows-Shell-Ausführungen laufen strikt race-frei per
        // `CREATE_SUSPENDED` → `ChildJobGuard::try_new` → `assign_handle(pi.hProcess)` → `ResumeThread`
        // (bei `os` + `windows_restricted_token=true` zusätzlich mit echtem Win32 Restricted Token).
        #[cfg(windows)]
        {
            let use_restricted =
                matches!(backend, sandbox::SandboxBackend::Os) && effective_limits.windows_restricted_token;
            let (prog, args, cwd_buf, run_limits) = if !matches!(backend, sandbox::SandboxBackend::Os) {
                let Some((prog, args)) = sandbox::wrap_command_for_backend_with_limits(
                    backend,
                    cmd,
                    working_dir,
                    &effective_limits,
                )
                else {
                    anyhow::bail!(
                        "Sandbox-Backend ({:?}) konnte das Projektverzeichnis nicht sicher auflösen (Fail-Closed).",
                        backend
                    );
                };
                let wrapper_limits = sandbox::SandboxLimits {
                    max_memory_mb: effective_limits.max_memory_mb,
                    max_processes: effective_limits.max_processes,
                    sandbox_mode: None,
                    project_dir: None,
                    ..Default::default()
                };
                (prog, args, working_dir.map(std::path::PathBuf::from), wrapper_limits)
            } else {
                let ps_script = Self::build_powershell_utf8_script(cmd);
                let args = vec![
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-ExecutionPolicy".to_string(),
                    "Bypass".to_string(),
                    "-Command".to_string(),
                    ps_script,
                ];
                (
                    "powershell.exe".to_string(),
                    args,
                    working_dir.map(std::path::PathBuf::from),
                    effective_limits.clone(),
                )
            };

            let mut env_overrides = vec![
                ("PYTHONUTF8".to_string(), "1".to_string()),
                ("PYTHONIOENCODING".to_string(), "utf-8".to_string()),
            ];
            if matches!(backend, sandbox::SandboxBackend::Os) {
                if let Some((_, sandbox_vars)) =
                    sandbox::prepare_windows_sandbox_env_vars(&effective_limits)
                {
                    env_overrides.extend(sandbox_vars);
                }
                if let Some(att_host) = sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_attachments_dir.as_deref(),
                ) {
                    env_overrides.push(("HERMES_ATTACHMENTS_DIR".to_string(), att_host));
                }
                if let Some(sb_host) = sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_sandbox_dir.as_deref(),
                ) {
                    env_overrides.push(("HERMES_SANDBOX_DIR".to_string(), sb_host));
                }
                if let Some(psb_host) = sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.parent_sandbox_dir.as_deref(),
                ) {
                    env_overrides.push(("HERMES_PARENT_SANDBOX_DIR".to_string(), psb_host));
                }
                if let Some((sh_host, _)) = sandbox::resolve_safe_shared_mount_dir(
                    effective_limits.always_mount_dir.as_deref(),
                    &effective_limits.always_mount_mode,
                    &effective_limits.blocked_paths,
                )
                .filter(|(sh, _)| !effective_limits.path_overlaps_skills(sh))
                {
                    env_overrides.push(("HERMES_SHARED_DIR".to_string(), sh_host));
                }
                if let Some(sk_host) = sandbox::resolve_safe_skills_mount_dir(
                    effective_limits.skills_dir.as_deref(),
                    &effective_limits.blocked_paths,
                ) {
                    env_overrides.push(("HERMES_SKILLS_DIR".to_string(), sk_host));
                }
            }
            let low_integrity = effective_limits.windows_low_integrity;
            let timeout = Duration::from_secs(timeout_secs);
            let run = tokio::task::spawn_blocking(move || {
                if use_restricted {
                    sandbox::win_restricted_token::run_with_restricted_token(
                        &prog,
                        &args,
                        cwd_buf.as_deref(),
                        &env_overrides,
                        &run_limits,
                        low_integrity,
                        timeout,
                        read_cap,
                    )
                } else {
                    sandbox::win_restricted_token::run_in_job_suspended(
                        &prog,
                        &args,
                        cwd_buf.as_deref(),
                        &env_overrides,
                        &run_limits,
                        timeout,
                        read_cap,
                    )
                }
            })
            .await
            .context("Fehler im Windows-Sandbox-Blocking-Task")?
            .context("Fehler beim Starten des Befehls")?;

            tracing::info!(
                target: "hermes_tools.sandbox",
                os = std::env::consts::OS,
                backend = ?backend,
                sandbox_mode = effective_limits.sandbox_mode.as_deref().unwrap_or("none"),
                strict_profile = effective_limits.strict_profile,
                allow_network = effective_limits.allow_network,
                restricted_token = use_restricted,
                low_integrity = run.token_report.low_integrity_applied,
                admin_sid_disabled = run.token_report.admin_sid_disabled,
                privileges_before = run.token_report.privilege_count_before,
                privileges_after = run.token_report.privilege_count_after,
                job_assigned = run.job_assigned,
                exit_code = run.exit_code,
                timed_out = run.timed_out,
                "Windows zero-race suspended sandbox execution completed"
            );

            if run.timed_out {
                return Err(anyhow::anyhow!(
                    "Befehl hat die Zeitüberschreitung von {}s überschritten und wurde abgebrochen",
                    timeout_secs
                ));
            }

            let stdout_decoded = decode_windows_console_bytes(&run.stdout);
            let stdout = stdout_decoded.trim_start_matches('\u{FEFF}');
            let stderr_decoded = decode_windows_console_bytes(&run.stderr);
            let stderr = stderr_decoded.trim_start_matches('\u{FEFF}');
            let combined = if stderr.is_empty() {
                stdout.to_string()
            } else if stdout.is_empty() {
                stderr.to_string()
            } else {
                format!("{}\n{}", stdout, stderr)
            };
            let combined = sandbox::append_missing_container_image_hint(
                backend,
                run.exit_code,
                combined,
            );
            Ok(ExecOutput {
                output: Self::clip_tool_output(&combined, eff_max_bytes),
                exit_code: run.exit_code,
            })
        }

        #[cfg(not(windows))]
        {
            tracing::info!(
                target: "hermes_tools.sandbox",
                os = std::env::consts::OS,
                backend = ?backend,
                sandbox_mode = effective_limits.sandbox_mode.as_deref().unwrap_or("none"),
                strict_profile = effective_limits.strict_profile,
                allow_network = effective_limits.allow_network,
                restricted_token = false,
                "Spawning sandboxed shell command"
            );

            let mut process = if !matches!(backend, sandbox::SandboxBackend::Os) {
                let Some((prog, args)) = sandbox::wrap_command_for_backend_with_limits(
                    backend,
                    cmd,
                    working_dir,
                    &effective_limits,
                )
                else {
                    anyhow::bail!(
                        "Sandbox-Backend ({:?}) konnte das Projektverzeichnis nicht sicher auflösen (Fail-Closed).",
                        backend
                    );
                };
                let mut c = Command::new(prog);
                c.args(args);
                c
            } else {
                let mut c = Command::new("bash");
                c.args(["-c", cmd]);
                c
            };

            process
                .env("PYTHONUTF8", "1")
                .env("PYTHONIOENCODING", "utf-8")
                .env_remove("HERMES_ATTACHMENTS_DIR")
                .env_remove("HERMES_SANDBOX_DIR")
                .env_remove("HERMES_PARENT_SANDBOX_DIR")
                .env_remove("HERMES_SHARED_DIR")
                .env_remove("HERMES_SKILLS_DIR");
            if matches!(backend, sandbox::SandboxBackend::Os) {
                if let Some(att_host) = sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_attachments_dir.as_deref(),
                ) {
                    process.env("HERMES_ATTACHMENTS_DIR", att_host);
                }
                if let Some(sb_host) = sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_sandbox_dir.as_deref(),
                ) {
                    process.env("HERMES_SANDBOX_DIR", sb_host);
                }
                if let Some(psb_host) = sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.parent_sandbox_dir.as_deref(),
                ) {
                    process.env("HERMES_PARENT_SANDBOX_DIR", psb_host);
                }
                if let Some((sh_host, _)) = sandbox::resolve_safe_shared_mount_dir(
                    effective_limits.always_mount_dir.as_deref(),
                    &effective_limits.always_mount_mode,
                    &effective_limits.blocked_paths,
                )
                .filter(|(sh, _)| !effective_limits.path_overlaps_skills(sh))
                {
                    process.env("HERMES_SHARED_DIR", sh_host);
                }
                if let Some(sk_host) = sandbox::resolve_safe_skills_mount_dir(
                    effective_limits.skills_dir.as_deref(),
                    &effective_limits.blocked_paths,
                ) {
                    process.env("HERMES_SKILLS_DIR", sk_host);
                }
            }
            sanitize_child_env(&mut process);

            if let Some(dir) = working_dir {
                process.current_dir(dir);
            }

            process.stdout(Stdio::piped()).stderr(Stdio::piped());
            process.kill_on_drop(true);
            // Landlock gilt für direkte OS-Kindprozesse (Container-CLI wie docker/bwrap braucht Docker-Socket/Mount-Rechte).
            let child_limits = if matches!(backend, sandbox::SandboxBackend::Os) {
                effective_limits
            } else {
                sandbox::SandboxLimits {
                    max_memory_mb: effective_limits.max_memory_mb,
                    max_processes: effective_limits.max_processes,
                    sandbox_mode: None,
                    project_dir: None,
                    ..Default::default()
                }
            };
            sandbox::configure_unix_process_group(&mut process, &child_limits);
            // RH-A02 (Fail-Closed): Job Object MUSS vor dem Spawn erzeugt werden.
            let mut job_guard = Some(
                sandbox::ChildJobGuard::try_new(&child_limits)
                    .context("Fail-Closed (RH-A02): ChildJobGuard konnte nicht erstellt werden")?,
            );

            let mut child = process
                .spawn()
                .context("Fehler beim Starten des Befehls")?;
            let child_pid = child.id();
            if let (Some(g), Some(pid)) = (job_guard.as_mut(), child_pid) {
                let _ = g.assign_pid(pid);
            }
            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();

            let stdout_task = tokio::spawn(async move {
                Self::read_pipe_bounded(stdout_pipe, read_cap).await
            });
            let stderr_task = tokio::spawn(async move {
                Self::read_pipe_bounded(stderr_pipe, read_cap).await
            });

            // M-02: Hard timeout, damit hängende Befehle den Agenten nicht blockieren.
            let status =
                match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await {
                    Ok(res) => res.context("Fehler beim Warten auf den Befehl")?,
                    Err(_) => {
                        if let Some(pid) = child_pid {
                            let _ = sandbox::kill_process_group(pid);
                        }
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        stdout_task.abort();
                        stderr_task.abort();
                        return Err(anyhow::anyhow!(
                            "Befehl hat die Zeitüberschreitung von {}s überschritten und wurde abgebrochen",
                            timeout_secs
                        ));
                    }
                };

            let stdout_bytes = stdout_task.await.unwrap_or_default();
            let stderr_bytes = stderr_task.await.unwrap_or_default();
            let stdout_lossy = String::from_utf8_lossy(&stdout_bytes);
            let stdout = stdout_lossy.trim_start_matches('\u{FEFF}');
            let stderr_lossy = String::from_utf8_lossy(&stderr_bytes);
            let stderr = stderr_lossy.trim_start_matches('\u{FEFF}');

            let combined = if stderr.is_empty() {
                stdout.to_string()
            } else if stdout.is_empty() {
                stderr.to_string()
            } else {
                format!("{}\n{}", stdout, stderr)
            };

            let exit_code = status.code().unwrap_or(-1);
            let combined = sandbox::append_missing_container_image_hint(
                backend,
                exit_code,
                combined,
            );

            Ok(ExecOutput {
                output: Self::clip_tool_output(&combined, eff_max_bytes),
                exit_code,
            })
        }
    }

    /// Reads up to `cap` bytes from an async child pipe while draining any excess bytes
    /// without storing them in RAM so the child process cannot deadlock on a full pipe.
    #[cfg(not(windows))]
    async fn read_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
        mut pipe: Option<R>,
        cap: usize,
    ) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let Some(ref mut reader) = pipe else {
            return buf;
        };
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < cap {
                        let keep = (cap - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..keep]);
                    }
                }
                Err(_) => break,
            }
        }
        buf
    }

    /// v0.6.2 (P1.7b): Entfernt rohe `0x00`-NUL- und binäre C0-Steuerbytes (`0x01..=0x1F`
    /// außer `\t`, `\n`, `\r`), damit Binär-Dumps weder den LLM-Kontext noch Chat-Exporte
    /// korrumpieren.
    pub fn sanitize_tool_text_output(output: &str) -> std::borrow::Cow<'_, str> {
        if !output
            .bytes()
            .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
        {
            return std::borrow::Cow::Borrowed(output);
        }
        let mut nul_count = 0usize;
        let mut ctrl_count = 0usize;
        let mut cleaned = String::with_capacity(output.len().min(65_536));
        for ch in output.chars() {
            if ch == '\0' {
                nul_count += 1;
            } else if (ch as u32) < 0x20 && !matches!(ch, '\n' | '\r' | '\t') {
                ctrl_count += 1;
            } else {
                cleaned.push(ch);
            }
        }
        if nul_count > 16 {
            if cleaned.trim().is_empty() {
                return std::borrow::Cow::Owned(format!(
                    "[Binärausgabe unterdrückt: {nul_count} NUL-Bytes / {ctrl_count} Steuerbytes entfernt — nutze Text-Filter oder Hex-Inspektion]"
                ));
            }
            cleaned.push_str(&format!(
                "\n[Hinweis: {nul_count} NUL-Bytes / {ctrl_count} Steuerbytes aus Tool-Ausgabe entfernt]"
            ));
        }
        std::borrow::Cow::Owned(cleaned)
    }

    /// P2-18: Komprimiert direkt aufeinanderfolgende identische Zeilen (>= 4x) sowie
    /// wiederholte Mehrzeilen-Blöcke (2..=8 Zeilen, >= 3x, z. B. PowerShell-ErrorRecord-Fluten),
    /// damit Tool-Ausgaben das Kontextbudget nicht mit Duplikaten verstopfen.
    pub fn collapse_repetitive_output(text: &str) -> String {
        let lines: Vec<&str> = text.split('\n').collect();
        if lines.len() < 4 {
            return text.to_string();
        }
        let mut out: Vec<String> = Vec::with_capacity(lines.len().min(512));
        let mut i = 0usize;
        let mut collapsed_any = false;
        while i < lines.len() {
            // 1) Einzeilen-Wiederholung (>= 4 identische nicht-leere Zeilen)
            if !lines[i].trim().is_empty() {
                let mut run = 1usize;
                while i + run < lines.len() && lines[i + run] == lines[i] {
                    run += 1;
                }
                if run >= 4 {
                    collapsed_any = true;
                    out.push(lines[i].to_string());
                    let omitted = run - 1;
                    out.push(format!(
                        "[... repeated {omitted} more times, {omitted} lines omitted ...]"
                    ));
                    i += run;
                    continue;
                }
            }
            // 2) Mehrzeilen-Stanza-Wiederholung (2..=8 Zeilen, >= 3x in Folge)
            let mut matched_stanza: Option<(usize, usize)> = None;
            for stanza_len in 2..=8usize {
                if i + stanza_len * 3 > lines.len() {
                    break;
                }
                let block = &lines[i..i + stanza_len];
                if !block.iter().any(|l| !l.trim().is_empty()) {
                    continue;
                }
                let mut repeats = 1usize;
                while i + (repeats + 1) * stanza_len <= lines.len()
                    && &lines[i + repeats * stanza_len..i + (repeats + 1) * stanza_len] == block
                {
                    repeats += 1;
                }
                if repeats >= 3 {
                    matched_stanza = Some((stanza_len, repeats));
                    break;
                }
            }
            if let Some((stanza_len, repeats)) = matched_stanza {
                collapsed_any = true;
                for l in &lines[i..i + stanza_len] {
                    out.push((*l).to_string());
                }
                let extra_reps = repeats - 1;
                let omitted_lines = extra_reps * stanza_len;
                out.push(format!(
                    "[... repeated {extra_reps} more times, {omitted_lines} lines omitted ...]"
                ));
                i += repeats * stanza_len;
                continue;
            }
            out.push(lines[i].to_string());
            i += 1;
        }
        if !collapsed_any {
            text.to_string()
        } else {
            out.join("\n")
        }
    }

    /// Beschneidet Tool-Ausgaben auf `max_bytes` mit 40% Head / 60% Tail Aufteilung
    /// und rastet an Zeilenumbrüchen ein (v0.6.0), damit keine XML-/Code-Zeilen mitten im Tag
    /// zerschnitten werden.
    pub fn clip_tool_output(output: &str, max_bytes: usize) -> String {
        let sanitized = Self::sanitize_tool_text_output(output);
        let deduped: std::borrow::Cow<'_, str> = if sanitized.len() > 1024 {
            std::borrow::Cow::Owned(Self::collapse_repetitive_output(&sanitized))
        } else {
            sanitized
        };
        let bytes = deduped.as_bytes();
        if bytes.len() <= max_bytes {
            return deduped.into_owned();
        }

        let head_len = (max_bytes as f64 * HEAD_RATIO) as usize;
        let tail_len = (max_bytes as f64 * TAIL_RATIO) as usize;

        // Sicherheitsprüfungen für valide UTF-8 Grenzen
        let raw_head = match std::str::from_utf8(&bytes[..head_len]) {
            Ok(s) => s,
            Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default(),
        };
        let head_str = if raw_head.len() > 256
            && let Some(nl_idx) = raw_head.rfind('\n')
            && nl_idx >= raw_head.len() / 2
        {
            &raw_head[..nl_idx]
        } else {
            raw_head
        };

        let tail_start = bytes.len() - tail_len;
        let raw_tail = match std::str::from_utf8(&bytes[tail_start..]) {
            Ok(s) => s,
            Err(_) => {
                let mut valid_start = tail_start;
                while valid_start < bytes.len() && (bytes[valid_start] & 0xC0) == 0x80 {
                    valid_start += 1;
                }
                std::str::from_utf8(&bytes[valid_start..]).unwrap_or_default()
            }
        };
        let tail_str = if raw_tail.len() > 256
            && let Some(nl_idx) = raw_tail.find('\n')
            && nl_idx <= raw_tail.len() / 2
        {
            &raw_tail[nl_idx + 1..]
        } else {
            raw_tail
        };

        let snipped = bytes.len().saturating_sub(head_str.len() + tail_str.len());
        format!(
            "{}\n\n[... Snipped {} bytes to protect context budget ...]\n\n{}",
            head_str, snipped, tail_str
        )
    }

    /// Repariert Syntax-Fehler durch doppelt maskierte Newlines (`\n`) bei lokalen Modellen,
    /// OHNE echte mehrzeilige Dateien, Python-String-Literale (`'\n'`, `'\r\n'`) oder Windows-Pfade
    /// (`C:\new_folder\notes.txt`) zu korrumpieren (v0.6.0).
    pub fn recover_escaped_newlines(code: &str) -> String {
        let esc_nl = "\\n";
        // Enthält der Text bereits echte Zeilenumbrüche, sind `\n`-Sequenzen im Inhalt gewollte Literale/Pfade!
        if code.contains('\n') || !code.contains(esc_nl) {
            return code.to_string();
        }
        // Audit M-5: Gültiges einzeiliges JSON (z. B. `{"tpl":"a\nb\nc\nd"}`) niemals beschädigen!
        let trimmed = code.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
        {
            return code.to_string();
        }
        // Einzelnes `\n` in einzeiligem Text (z. B. Windows-Pfad `C:\new\file.txt` oder `print("a\nb")`) nie anfassen.
        if code.matches(esc_nl).count() < 2 {
            return code.to_string();
        }
        // Windows-Laufwerkspfade wie `C:\new_folder\notes.txt` schützen (einzelner Laufwerksbuchstabe + `:\n` + Buchstabe).
        let bytes = code.as_bytes();
        let has_windows_drive_slash_n = bytes.windows(4).enumerate().any(|(i, w)| {
            w[0].is_ascii_alphabetic()
                && w[1] == b':'
                && w[2] == b'\\'
                && w[3] == b'n'
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                && bytes.get(i + 4).is_some_and(|b| b.is_ascii_alphabetic())
        });
        if has_windows_drive_slash_n || code.contains("\\\\n") {
            return code.to_string();
        }
        // Nur reparieren, wenn es klar nach einem einzeilig escapeden Code-/Text-Blob aussieht
        // (mehrere `\n` nach typischen Zeilenenden oder längeres Skript ohne echte Newlines).
        let looks_like_escaped_blob = code.contains(")\\n")
            || code.contains("]\\n")
            || code.contains("}\\n")
            || code.contains(";\\n")
            || code.contains(":\\n")
            || code.matches(esc_nl).count() >= 4;
        if !looks_like_escaped_blob {
            return code.to_string();
        }
        code.replace("\\r\\n", "\n").replace(esc_nl, "\n")
    }
    /// v0.6.1: Dekodiert Windows-Konsolen-Ausgaben (UTF-8 zuerst; bei ungültigem UTF-8 von
    /// Legacy-CLI-Tools wie MSBuild/cmd/PowerShell 5.1 Erkennung von OEM CP850 vs. Windows-1252).
    pub fn decode_windows_console_bytes(raw: &[u8]) -> String {
        decode_windows_console_bytes(raw)
    }
}

/// v0.6.1: Dekodiert Windows-Konsolen-Ausgaben (bevorzugt UTF-8; bei ungültigem UTF-8
/// Erkennung von OEM CP850 (`ü`/`ä`/`ö`/`Ä`/`Ö`/`Ü`/`ß` in MSBuild/cmd/PS5.1) mit Windows-1252-Fallback).
pub(crate) fn decode_windows_console_bytes(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    // OEM CP850 Tabelle für 0x80..=0xFF (westeuropäische Windows-Konsole).
    const CP850_80_FF: [char; 128] = [
        'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
        'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', 'ø', '£', 'Ø', '×', 'ƒ',
        'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '®', '¬', '½', '¼', '¡', '«', '»',
        '░', '▒', '▓', '│', '┤', 'Á', 'Â', 'À', '©', '╣', '║', '╗', '╝', '¢', '¥', '┐',
        '└', '┴', '┬', '├', '─', '┼', 'ã', 'Ã', '╚', '╔', '╩', '╦', '╠', '═', '╬', '¤',
        'ð', 'Ð', 'Ê', 'Ë', 'È', 'ı', 'Í', 'Î', 'Ï', '┘', '┌', '█', '▄', '¦', 'Ì', '▀',
        'Ó', 'ß', 'Ô', 'Ò', 'õ', 'Õ', 'µ', 'þ', 'Þ', 'Ú', 'Û', 'Ù', 'ý', 'Ý', '¯', '´',
        '\u{00AD}', '±', '‗', '¾', '¶', '§', '÷', '¸', '°', '¨', '·', '¹', '³', '²', '■', '\u{00A0}',
    ];
    const CP1252_80_9F: [char; 32] = [
        '€', '\u{FFFD}', '‚', 'ƒ', '„', '…', '†', '‡',
        'ˆ', '‰', 'Š', '‹', 'Œ', '\u{FFFD}', 'Ž', '\u{FFFD}',
        '\u{FFFD}', '‘', '’', '“', '”', '•', '–', '—',
        '˜', '™', 'š', '›', 'œ', '\u{FFFD}', 'ž', 'Ÿ',
    ];
    // Heuristik CP850 vs. CP1252:
    // In CP850 liegen häufige deutsche Umlaute im Bereich 0x81 (`ü`), 0x84 (`ä`), 0x8E (`Ä`),
    // 0x94 (`ö`), 0x99 (`Ö`), 0x9A (`Ü`) sowie 0xE1 (`ß`, in CP1252 `á`).
    // In CP1252 sind 0x81 und 0x8D/0x8F/0x90/0x9D komplett undefiniert, während 0xE4/0xF6/0xFC/0xDF
    // (`ä`/`ö`/`ü`/`ß`) typische CP1252-Umlaute sind.
    // Audit M-4: Vorab einmalig prüfen statt O(N^2) `raw.contains(&0x93)` in der Schleife!
    let has_0x93 = raw.contains(&0x93);
    let mut cp850_score: i32 = 0;
    let mut cp1252_score: i32 = 0;
    for (idx, &b) in raw.iter().enumerate() {
        let prev_alpha = idx > 0 && raw[idx - 1].is_ascii_alphabetic();
        let next_alpha = idx + 1 < raw.len() && raw[idx + 1].is_ascii_alphabetic();
        let inside_word = prev_alpha || next_alpha;
        match b {
            0x81 => cp850_score += 4, // undefiniert in CP1252, `ü` in CP850
            0x84 | 0x8E | 0x99 | 0x9A if inside_word => cp850_score += 3, // ä, Ä, Ö, Ü in CP850
            0x94 if inside_word && !has_0x93 => cp850_score += 3, // `ö` in CP850 statt `”`
            0xE1 if inside_word => cp850_score += 2, // `ß` in CP850
            0x82 if inside_word => cp850_score += 2, // `é` in CP850
            0xE4 | 0xF6 | 0xFC | 0xDF | 0xC4 | 0xD6 | 0xDC => cp1252_score += 3, // CP1252-Umlaute
            0x80 | 0x85 | 0x91 | 0x92 | 0x93 | 0x96 | 0x97 => cp1252_score += 2, // CP1252-Typografie
            _ => {}
        }
    }
    let use_cp850 = cp850_score > cp1252_score;
    let mut out = String::with_capacity(raw.len() + raw.len() / 8);
    for &b in raw {
        if b < 0x80 {
            out.push(b as char);
        } else if use_cp850 {
            out.push(CP850_80_FF[(b - 0x80) as usize]);
        } else if (0x80..=0x9F).contains(&b) {
            out.push(CP1252_80_9F[(b - 0x80) as usize]);
        } else {
            out.push(b as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clip_tool_output() {
        let raw = "A".repeat(20_000);
        let clipped = ToolExecutor::clip_tool_output(&raw, 10_000);
        assert!(clipped.contains("[... Snipped"));
        assert!(clipped.len() < 20_000);
    }

    #[test]
    fn test_recover_escaped_newlines() {
        let broken = "def calculate():\\n    return (1 + 2)\\nprint(\"done\")";
        let fixed = ToolExecutor::recover_escaped_newlines(broken);
        assert!(!fixed.contains("\\n"));
        assert!(fixed.contains('\n'));
    }

    #[test]
    fn v060_recover_escaped_newlines_preserves_multiline_and_windows_paths() {
        // Real multi-line Python code with literal '\n' and '\r\n' MUST NOT be corrupted
        let py = "def clean(s):\n    return s.replace('\\r\\n', '\\n')\n";
        assert_eq!(ToolExecutor::recover_escaped_newlines(py), py);

        // Single-line Windows path containing `\new_folder\notes.txt` MUST NOT be corrupted
        let win_path = r"C:\new_folder\notes.txt";
        assert_eq!(ToolExecutor::recover_escaped_newlines(win_path), win_path);

        // Single-line literal `print("a\nb")` with only one `\n` MUST NOT be corrupted
        let single_lit = r#"print("hello\nworld")"#;
        assert_eq!(ToolExecutor::recover_escaped_newlines(single_lit), single_lit);

        // Audit M-5: Valid single-line JSON with many `\n` escapes MUST NOT be corrupted into invalid JSON
        let minified_json = r#"{"template":"line1\nline2\nline3\nline4\nline5"}"#;
        assert_eq!(ToolExecutor::recover_escaped_newlines(minified_json), minified_json);
    }

    #[test]
    fn v060_clip_tool_output_snaps_to_line_boundaries() {
        let mut xml = String::new();
        for i in 0..400 {
            xml.push_str(&format!("<Column Id=\"col_{i:04}\" Name=\"field_{i}\" Type=\"System.String\" />\n"));
        }
        let clipped = ToolExecutor::clip_tool_output(&xml, 4000);
        let (head, rest) = clipped.split_once("\n\n[... Snipped ").expect("must snip");
        let (_, tail) = rest.split_once(" ...]\n\n").expect("must have tail");
        assert!(head.ends_with("/>"), "head must end at a full XML line, got tail: {:?}", &head[head.len().saturating_sub(40)..]);
        assert!(tail.starts_with("<Column "), "tail must start at a full XML line, got head: {:?}", &tail[..tail.len().min(40)]);
    }

    #[test]
    fn v060_live_host_execution_decouples_sandbox_memory_cap() {
        let mut cfg = std::collections::HashMap::new();
        cfg.insert("permissions.sandbox_max_memory_mb".to_string(), "2048".to_string());
        let sandboxed = sandbox::SandboxLimits::from_configs(&cfg);
        assert_eq!(sandboxed.max_memory_mb, Some(2048), "isolated sandbox must keep 2048 MiB cap");
        let live = sandboxed.with_live_host_execution();
        assert_eq!(live.max_memory_mb, None, "live_host execution must lift isolated sandbox RAM cap");
    }

    #[test]
    fn test_normalize_windows_powershell_cmd_unwraps_double_wrapper() {
        let wrapped = r#"powershell -NoProfile -Command "$os = Get-CimInstance Win32_OperatingSystem; Write-Output ('OS: ' + $os.Caption)""#;
        let unwrapped = ToolExecutor::normalize_windows_powershell_cmd(wrapped);
        assert_eq!(
            unwrapped,
            "$os = Get-CimInstance Win32_OperatingSystem; Write-Output ('OS: ' + $os.Caption)"
        );

        let wrapped_escaped = r#"powershell.exe -NoLogo -ExecutionPolicy Bypass -Command "Write-Output (\"RAM: \" + $ram)""#;
        assert_eq!(
            ToolExecutor::normalize_windows_powershell_cmd(wrapped_escaped),
            "Write-Output (\"RAM: \" + $ram)"
        );

        // -File darf NICHT entpackt werden
        let file_cmd = r#"powershell -NoProfile -ExecutionPolicy Bypass -File C:\tmp\info.ps1"#;
        assert_eq!(ToolExecutor::normalize_windows_powershell_cmd(file_cmd), file_cmd);

        // Verkettete Befehle außerhalb der Quotes ebenfalls nicht zerreißen
        let chained = r#"powershell -Command "echo a" ; echo b"#;
        assert_eq!(ToolExecutor::normalize_windows_powershell_cmd(chained), chained);
    }

    #[tokio::test]
    async fn test_execute_command_windows_dollar_vars_and_utf8() {
        if !cfg!(target_os = "windows") {
            return;
        }
        let wrapped = r#"powershell -NoProfile -Command "$val = 42; Write-Output ('Ergebnis für Wetter: ' + $val + ' °C')""#;
        let out = ToolExecutor::execute_command(wrapped, None).await.unwrap();
        assert_eq!(out.exit_code, 0, "unexpected exit code, out: {}", out.output);
        assert!(
            out.output.contains("Ergebnis für Wetter: 42 °C"),
            "expected UTF-8 output with preserved $val, got: {:?}",
            out.output
        );
    }

    #[tokio::test]
    async fn test_execute_command_python_utf8_umlauts_and_emojis() {
        let Some(py) = crate::find_python() else {
            return;
        };
        let cmd = format!(
            r#"{} -c "print('Wetter Solingen: 9,7 °C · 20,0 l/m² · Böen 48 km/h · 🌡️ ⚠️')""#,
            py
        );
        let out = ToolExecutor::execute_command(&cmd, None).await.unwrap();
        assert_eq!(out.exit_code, 0, "python UTF-8 via terminal_exec failed: {}", out.output);
        assert!(
            !out.output.starts_with('\u{FEFF}'),
            "unexpected leading UTF-8 BOM in stdout: {:?}",
            out.output
        );
        assert!(
            out.output.contains("Böen 48 km/h · 🌡️ ⚠️"),
            "expected intact UTF-8 emojis & umlauts from python subprocess, got: {:?}",
            out.output
        );
    }

    #[tokio::test]
    async fn test_execute_command_timeout_terminates_quickly() {
        let cmd = if cfg!(target_os = "windows") {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let started = std::time::Instant::now();
        let err = ToolExecutor::execute_command_with_timeout(cmd, None, 1)
            .await
            .expect_err("command exceeding 1s timeout must return Err");
        assert!(
            err.to_string().contains("Zeitüberschreitung"),
            "unexpected timeout error message: {}",
            err
        );
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "timeout kill took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn sensitive_child_env_keys_are_identified() {
        assert!(is_sensitive_child_env_key("HERMES_GATEWAY_TOKEN"));
        assert!(is_sensitive_child_env_key("OPENAI_API_KEY"));
        assert!(is_sensitive_child_env_key("TELEGRAM_BOT_TOKEN"));
        assert!(is_sensitive_child_env_key("CUSTOM_SERVICE_API_KEY"));
        assert!(is_sensitive_child_env_key("HERMES_MY_SECRET"));
        assert!(!is_sensitive_child_env_key("PATH"));
        assert!(!is_sensitive_child_env_key("HOME"));
        assert!(!is_sensitive_child_env_key("USERPROFILE"));
        assert!(!is_sensitive_child_env_key("CARGO_HOME"));
        assert!(!is_sensitive_child_env_key("TERM"));
    }

    #[tokio::test]
    async fn sanitize_child_env_strips_secrets_from_terminal_exec() {
        static ENV_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = ENV_TEST_LOCK.lock().await;
        unsafe { std::env::set_var("HERMES_TEST_API_KEY", "super-secret-leak-check") };
        let cmd = if cfg!(target_os = "windows") {
            "Write-Output \"VAL=$($env:HERMES_TEST_API_KEY)\""
        } else {
            "printf 'VAL=%s\n' \"$HERMES_TEST_API_KEY\""
        };
        let out = ToolExecutor::execute_command(cmd, None).await;
        unsafe { std::env::remove_var("HERMES_TEST_API_KEY") };
        let res = out.unwrap();
        assert!(
            !res.output.contains("super-secret-leak-check"),
            "secret env var leaked to child process: {:?}",
            res.output
        );
    }

    #[test]
    fn v062_clip_tool_output_strips_nul_and_control_bytes() {
        let mut raw = String::from("Header\n");
        raw.push_str(&"\0".repeat(50));
        raw.push_str("\x07\x08Footer");
        let clipped = ToolExecutor::clip_tool_output(&raw, 4096);
        assert!(!clipped.contains('\0'), "NUL bytes must be stripped: {clipped:?}");
        assert!(!clipped.contains('\x07'), "C0 control bytes must be stripped: {clipped:?}");
        assert!(clipped.contains("Header") && clipped.contains("Footer"), "{clipped}");
        assert!(clipped.contains("50 NUL-Bytes"), "{clipped}");

        let pure_nuls = "\0".repeat(128);
        let suppressed = ToolExecutor::clip_tool_output(&pure_nuls, 4096);
        assert!(suppressed.contains("Binärausgabe unterdrückt"), "{suppressed}");
    }

    #[test]
    fn v063_env_passthrough_filters_safe_keys_and_blocks_secrets_and_injection() {
        let allow = "PATH, CARGO_HOME, PYTHONPATH, LD_PRELOAD, NODE_OPTIONS, OPENAI_API_KEY, PSMODULEPATH, BASH_ENV, CUSTOM_SECRET, NPM_TOKEN, DB_PASSWORD, MY_SAFE_FLAG";
        assert!(is_env_key_allowed_by_passthrough("PATH", allow));
        assert!(is_env_key_allowed_by_passthrough("CARGO_HOME", allow));
        assert!(is_env_key_allowed_by_passthrough("MY_SAFE_FLAG", allow));
        assert!(!is_env_key_allowed_by_passthrough("UNLISTED_VAR", allow));

        // Secret & code-injection keys MUST stay blocked even if explicitly listed or under `*`!
        for dangerous in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "PSMODULEPATH",
            "BASH_ENV",
            "ENV",
            "OPENAI_API_KEY",
            "HERMES_GATEWAY_TOKEN",
            "CUSTOM_SECRET",
            "NPM_TOKEN",
            "DB_PASSWORD",
            "SSH_PRIVATE_KEY",
        ] {
            assert!(
                !is_env_key_allowed_by_passthrough(dangerous, allow),
                "{dangerous} must never pass through explicit env_passthrough"
            );
            assert!(
                !is_env_key_allowed_by_passthrough(dangerous, "*"),
                "{dangerous} must never pass through wildcard env_passthrough"
            );
        }
    }

    #[test]
    fn v063_collapse_repetitive_output_single_lines_and_multiline_stanzas() {
        // 1) >= 4 identical lines collapsed
        let repeated_lines = (0..12)
            .map(|_| "WARN: identical diagnostic line")
            .collect::<Vec<_>>()
            .join("\n");
        let collapsed = ToolExecutor::collapse_repetitive_output(&repeated_lines);
        assert!(
            collapsed.contains("[... repeated 11 more times, 11 lines omitted ...]"),
            "got: {collapsed}"
        );
        assert_eq!(collapsed.matches("WARN: identical diagnostic line").count(), 1);

        // 2) >= 3 identical 3-line PowerShell ErrorRecord stanzas collapsed
        let stanza = "Get-Item : Cannot find path\nAt line:1 char:1\n+ CategoryInfo : ObjectNotFound";
        let flood = format!("Start\n{}\nEnd", [stanza; 8].join("\n"));
        let collapsed_stanza = ToolExecutor::collapse_repetitive_output(&flood);
        assert!(
            collapsed_stanza.contains("[... repeated 7 more times, 21 lines omitted ...]"),
            "got: {collapsed_stanza}"
        );
        assert!(collapsed_stanza.starts_with("Start\n") && collapsed_stanza.ends_with("\nEnd"));
        assert_eq!(collapsed_stanza.matches("Get-Item : Cannot find path").count(), 1);
    }

    #[test]
    fn v063_destructive_block_reason_includes_scratch_cleanup_hint() {
        let g = GuardrailConfig::default();
        let reason = g
            .destructive_block_reason("Remove-Item -Recurse -Force C:\\Users\\test\\foo")
            .expect("recursive delete outside scratch must be blocked");
        assert!(
            reason.contains("rusty-hermes\\scratch"),
            "destructive block hint must explain allowed scratch cleanup: {reason}"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn v063_powershell_exit_code_reconciliation_for_native_stderr_and_silently_continue() {
        // (a) Native command writing to stderr while returning exit 0 with 2>&1 must NOT produce exit_code=1
        let ok_stderr = ToolExecutor::execute_command(
            r#"cmd.exe /c "echo native-warn 1>&2 & exit /b 0" 2>&1"#,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            ok_stderr.exit_code, 0,
            "native exit 0 with stderr via 2>&1 must remain exit_code 0, got output: {}",
            ok_stderr.output
        );

        // (b) -ErrorAction Ignore suppresses $Error recording and returns exit_code 0
        let ok_silent = ToolExecutor::execute_command(
            r#"Get-Item 'C:\__hermes_nonexistent_p1_13_probe__' -ErrorAction Ignore"#,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            ok_silent.exit_code, 0,
            "-ErrorAction Ignore must return exit_code 0, got output: {}",
            ok_silent.output
        );

        // (c) Real native failure & real cmdlet error must still return non-zero exit codes
        let fail_native = ToolExecutor::execute_command(r#"cmd.exe /c "exit /b 7""#, None)
            .await
            .unwrap();
        assert_eq!(fail_native.exit_code, 7, "native exit 7 must be preserved");

        let fail_cmdlet = ToolExecutor::execute_command(
            r#"Get-Item 'C:\__hermes_nonexistent_p1_13_probe__'"#,
            None,
        )
        .await
        .unwrap();
        assert_ne!(
            fail_cmdlet.exit_code, 0,
            "real PowerShell cmdlet error must stay non-zero"
        );
    }
}
