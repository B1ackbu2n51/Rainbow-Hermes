use crate::turn_runtime::clarify_lock;
use hermes_state::StateDb;
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;

pub(crate) static SESSION_SHELL_CWDS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));
pub(crate) static SESSION_SHELL_ENVS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, std::collections::BTreeMap<String, String>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));


fn clean_win_path(p: &std::path::Path) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// Synchronisiert den In-Memory-Shell-CWD-Cache einer Session (z. B. nach expliziter Zuweisung
/// oder Zurücksetzen eines Chat-Arbeitsverzeichnisses über die UI/API).
pub fn set_session_shell_cwd(session_id: &str, cwd: Option<&str>) {
    let mut map = clarify_lock(&SESSION_SHELL_CWDS);
    match cwd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(dir) => {
            map.insert(session_id.to_string(), dir.to_string());
        }
        None => {
            map.remove(session_id);
        }
    }
}

pub(crate) fn resolve_effective_terminal_cwd(
    explicit_dir: Option<&str>,
    db: &Arc<StateDb>,
    session_id: &str,
) -> Option<String> {
    if let Some(d) = explicit_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(d.to_string());
    }
    if let Some(mem_cwd) = clarify_lock(&SESSION_SHELL_CWDS).get(session_id).cloned()
        && std::path::Path::new(&mem_cwd).is_dir()
    {
        return Some(mem_cwd);
    }
    if let Ok(Some(db_cwd)) = db.get_session_cwd(session_id)
        && std::path::Path::new(&db_cwd).is_dir()
    {
        clarify_lock(&SESSION_SHELL_CWDS).insert(session_id.to_string(), db_cwd.clone());
        return Some(db_cwd);
    }
    db.get_config("terminal.cwd")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && std::path::Path::new(s).is_dir())
}

fn extract_shell_state_updates(
    cmd: &str,
    base_dir: Option<&str>,
) -> (Option<String>, Vec<(String, String)>) {
    let mut cur_dir: Option<std::path::PathBuf> = base_dir
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok());
    let mut dir_changed = false;
    let mut envs: Vec<(String, String)> = Vec::new();
    let env_re = Regex::new(r#"^\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:'([^']*)'|"([^"]*)")$"#).ok();
    let posix_env_re = Regex::new(r#"^export\s+([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']*)'|"([^"]*)"|([^\s;&|]+))$"#).ok();

    for raw_part in cmd.split([';', '\n']).flat_map(|s| s.split("&&")) {
        let stmt = raw_part.trim();
        if stmt.is_empty() {
            continue;
        }
        if let Some(re) = env_re.as_ref()
            && let Some(cap) = re.captures(stmt)
        {
            let key = cap[1].to_string();
            let val = cap.get(2).or_else(|| cap.get(3)).map(|m| m.as_str()).unwrap_or("").to_string();
            envs.push((key, val));
            continue;
        }
        if let Some(re) = posix_env_re.as_ref()
            && let Some(cap) = re.captures(stmt)
        {
            let key = cap[1].to_string();
            let val = cap
                .get(2)
                .or_else(|| cap.get(3))
                .or_else(|| cap.get(4))
                .map(|m| m.as_str())
                .unwrap_or("")
                .to_string();
            envs.push((key, val));
            continue;
        }
        let lower = stmt.to_ascii_lowercase();
        let target_opt = if let Some(rest) = lower.strip_prefix("cd ")
            .map(|_| stmt[3..].trim())
            .or_else(|| lower.strip_prefix("set-location ").map(|_| stmt[13..].trim()))
            .or_else(|| lower.strip_prefix("sl ").map(|_| stmt[3..].trim()))
            .or_else(|| lower.strip_prefix("pushd ").map(|_| stmt[6..].trim()))
        {
            let t = rest
                .strip_prefix("/d ")
                .or_else(|| rest.strip_prefix("/D "))
                .or_else(|| rest.strip_prefix("-Path "))
                .or_else(|| rest.strip_prefix("-path "))
                .unwrap_or(rest)
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            (!t.is_empty()).then(|| t.to_string())
        } else {
            None
        };
        if let Some(target) = target_opt
            && !target.contains("$(")
            && !target.contains('`')
        {
            let expanded = if target == "~" || target.starts_with("~/") || target.starts_with("~\\") {
                let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_default();
                if home.is_empty() {
                    std::path::PathBuf::from(&target)
                } else if target.len() <= 2 {
                    std::path::PathBuf::from(home)
                } else {
                    std::path::PathBuf::from(home).join(&target[2..])
                }
            } else {
                let p = std::path::Path::new(&target);
                if p.is_absolute() {
                    p.to_path_buf()
                } else if let Some(ref base) = cur_dir {
                    base.join(p)
                } else {
                    p.to_path_buf()
                }
            };
            // Audit NEW-8: Auf Windows UNC-/NT-Device-Pfade niemals an Host-`canonicalize()` übergeben
            // (verhindert SMB-/NTLMv2-Leaks bei `cd \\attacker\share` aus Container-Ausgaben).
            let exp_s = expanded.to_string_lossy();
            let safe_for_host_canon = !cfg!(windows)
                || (!hermes_tools::GuardrailConfig::is_unc_or_nt_device_path(&target)
                    && !hermes_tools::GuardrailConfig::is_unc_or_nt_device_path(&exp_s));
            if safe_for_host_canon
                && let Ok(canon) = expanded.canonicalize()
                && canon.is_dir()
            {
                cur_dir = Some(canon);
                dir_changed = true;
            }
        }
    }
    let final_dir = if dir_changed {
        cur_dir.map(|p| clean_win_path(&p))
    } else {
        None
    };
    (final_dir, envs)
}

pub(crate) fn wrap_cmd_with_session_env(session_id: &str, cmd: &str) -> String {
    let map = clarify_lock(&SESSION_SHELL_ENVS).get(session_id).cloned();
    let Some(envs) = map.filter(|m| !m.is_empty()) else {
        return cmd.to_string();
    };
    let mut prefix = String::new();
    for (k, v) in envs {
        // Key-Name nochmals streng auf ASCII-Identifier begrenzen.
        if k.is_empty()
            || !k.as_bytes()[0].is_ascii_alphabetic() && k.as_bytes()[0] != b'_'
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        #[cfg(windows)]
        {
            // Audit NEW-7: PowerShell wertet Unicode Smart-Quotes (U+2018..U+201B) als
            // Single-Quote-Trenner aus — niemals roh in `'...'` belassen!
            let mut ps_expr = String::from("'");
            for ch in v.chars() {
                match ch {
                    '\0' => {}
                    '\'' => ps_expr.push_str("''"),
                    '\u{2018}' => ps_expr.push_str("' + [char]0x2018 + '"),
                    '\u{2019}' => ps_expr.push_str("' + [char]0x2019 + '"),
                    '\u{201A}' => ps_expr.push_str("' + [char]0x201A + '"),
                    '\u{201B}' => ps_expr.push_str("' + [char]0x201B + '"),
                    '\r' => ps_expr.push_str("' + [char]0x0D + '"),
                    '\n' => ps_expr.push_str("' + [char]0x0A + '"),
                    other => ps_expr.push(other),
                }
            }
            ps_expr.push('\'');
            prefix.push_str(&format!("$env:{} = ({}); ", k, ps_expr));
        }
        #[cfg(not(windows))]
        {
            let escaped = v.replace('\0', "").replace('\'', "'\\''");
            prefix.push_str(&format!("export {}='{}'; ", k, escaped));
        }
    }
    format!("{}{}", prefix, cmd)
}

#[allow(dead_code)]
pub(crate) fn persist_session_shell_updates(session_id: &str, db: &Arc<StateDb>, cmd: &str, base_dir: Option<&str>) {
    persist_session_shell_updates_guarded(session_id, db, cmd, base_dir, None);
}

fn is_blocked_session_env_key(key: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    matches!(
        up.as_str(),
        "PATH"
            | "PATHEXT"
            | "COMSPEC"
            | "PSMODULEPATH"
            | "APPDATA"
            | "LOCALAPPDATA"
            | "SYSTEMROOT"
            | "WINDIR"
            | "IFS"
            | "ENV"
            | "BASH_ENV"
            | "ZDOTDIR"
            | "PROMPT_COMMAND"
            | "CDPATH"
            | "GLOBIGNORE"
            | "HOME"
            | "USERPROFILE"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "SSLKEYLOGFILE"
            | "OPENSSL_CONF"
            | "OPENSSL_ENGINES"
            | "NODE_OPTIONS"
            | "RUBYOPT"
            | "PERL5OPT"
            | "PERL5LIB"
            | "PERL5DB"
            | "JAVA_TOOL_OPTIONS"
            | "_JAVA_OPTIONS"
            | "JDK_JAVA_OPTIONS"
            | "GIT_SSH"
            | "GIT_SSH_COMMAND"
            | "GIT_PROXY_COMMAND"
            | "GIT_ASKPASS"
            | "SSH_ASKPASS"
            | "SSH_AUTH_SOCK"
            | "HERMES"
            | "RUSTY_HERMES"
    ) || up.starts_with("HERMES_")
        || up.starts_with("RUSTY_HERMES_")
        || up.starts_with("LD_")
        || up.starts_with("DYLD_")
        || up.starts_with("PYTHON")
        || up.starts_with("BASH_FUNC_")
}

pub(crate) fn persist_session_shell_updates_guarded(
    session_id: &str,
    db: &Arc<StateDb>,
    cmd: &str,
    base_dir: Option<&str>,
    guardrails: Option<&hermes_tools::GuardrailConfig>,
) {
    let (new_dir, new_envs) = extract_shell_state_updates(cmd, base_dir);
    if let Some(dir) = new_dir {
        let allowed = match guardrails {
            Some(g) => {
                !g.path_blocked(&dir)
                    && !g.is_path_in_attachments_area(&dir)
                    && !g.is_path_in_skills_area(&dir)
                    && !hermes_tools::GuardrailConfig::is_virtual_sandbox_path(&dir)
                    && !hermes_tools::GuardrailConfig::is_virtual_parent_sandbox_path(&dir)
                    && !hermes_tools::GuardrailConfig::is_virtual_skills_path(&dir)
                    && !hermes_tools::GuardrailConfig::path_overlaps_any_sandboxes_root(&dir)
                    && g.read_allowed_host(&dir).is_ok()
            }
            None => {
                !hermes_tools::GuardrailConfig::is_virtual_attachment_path(&dir)
                    && !hermes_tools::GuardrailConfig::path_overlaps_any_attachments_root(&dir)
                    && !hermes_tools::GuardrailConfig::is_virtual_sandbox_path(&dir)
                    && !hermes_tools::GuardrailConfig::is_virtual_parent_sandbox_path(&dir)
                    && !hermes_tools::GuardrailConfig::is_virtual_skills_path(&dir)
                    && !hermes_tools::GuardrailConfig::path_overlaps_any_skills_root(&dir)
                    && !hermes_tools::GuardrailConfig::path_overlaps_any_sandboxes_root(&dir)
            }
        };
        if allowed {
            clarify_lock(&SESSION_SHELL_CWDS).insert(session_id.to_string(), dir.clone());
            let _ = db.update_session_cwd(session_id, &dir);
        }
    }
    if !new_envs.is_empty() {
        let mut guard = clarify_lock(&SESSION_SHELL_ENVS);
        let map = guard.entry(session_id.to_string()).or_default();
        for (k, v) in new_envs {
            if is_blocked_session_env_key(&k) {
                continue;
            }
            if map.len() < 32 || map.contains_key(&k) {
                map.insert(k, v);
            }
        }
    }
}


#[derive(Debug, Clone, Default)]
pub(crate) struct TerminalBackendConfig {
    pub backend: String,
    pub docker_container: Option<String>,
    pub docker_workdir: Option<String>,
    pub docker_shell: Option<String>,
    pub ssh_host: Option<String>,
    pub ssh_user: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_identity_file: Option<String>,
    pub ssh_cwd: Option<String>,
    pub ssh_control_master: bool,
    pub ssh_strict_host_key_checking: Option<String>,
    pub ssh_known_hosts: Option<String>,
}

impl TerminalBackendConfig {
    /// Liest die Terminal-Backend-Konfiguration aus `StateDb` mit Env-Var-Fallbacks.
    pub(crate) fn from_db_and_env(db: &hermes_state::StateDb) -> Self {
        let get_cfg = |cfg_key: &str, env_key: &str| -> Option<String> {
            db.get_config(cfg_key)
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var(env_key)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };
        let backend = db
            .get_config("terminal.backend")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("TERMINAL_ENV").ok())
            .unwrap_or_else(|| "local".to_string());
        let ssh_port = get_cfg("terminal.ssh_port", "SSH_PORT").and_then(|v| v.parse::<u16>().ok());
        let ssh_control_master = db
            .get_config("terminal.ssh_control_master")
            .ok()
            .flatten()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
        Self {
            backend,
            docker_container: get_cfg("terminal.docker_container", "TERMINAL_DOCKER_CONTAINER"),
            docker_workdir: get_cfg("terminal.docker_workdir", "TERMINAL_DOCKER_WORKDIR"),
            docker_shell: get_cfg("terminal.docker_shell", "TERMINAL_DOCKER_SHELL"),
            ssh_host: get_cfg("terminal.ssh_host", "SSH_HOST"),
            ssh_user: get_cfg("terminal.ssh_user", "SSH_USER"),
            ssh_port,
            ssh_identity_file: get_cfg("terminal.ssh_identity_file", "SSH_KEY"),
            ssh_cwd: get_cfg("terminal.ssh_cwd", "SSH_CWD"),
            ssh_control_master,
            ssh_strict_host_key_checking: get_cfg(
                "terminal.ssh_strict_host_key_checking",
                "SSH_STRICT_HOST_KEY_CHECKING",
            ),
            ssh_known_hosts: get_cfg("terminal.ssh_known_hosts", "SSH_KNOWN_HOSTS"),
        }
    }
}

fn resolve_ssh_host_key_opts(cfg: &TerminalBackendConfig) -> std::result::Result<Vec<String>, String> {
    let mut opts = Vec::new();
    let mode = cfg
        .ssh_strict_host_key_checking
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("accept-new")
        .to_ascii_lowercase();
    if !matches!(mode.as_str(), "yes" | "accept-new" | "no") {
        return Err(format!(
            "Ungültiger Wert für 'terminal.ssh_strict_host_key_checking': '{mode}' (erlaubt: yes, accept-new, no)."
        ));
    }
    opts.push("-o".to_string());
    opts.push(format!("StrictHostKeyChecking={mode}"));
    if let Some(kh) = cfg
        .ssh_known_hosts
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if kh.starts_with('-') || kh.contains(['\0', '\r', '\n']) {
            return Err(format!("Ungültiger Pfad für 'terminal.ssh_known_hosts': '{kh}'."));
        }
        opts.push("-o".to_string());
        opts.push(format!("UserKnownHostsFile={kh}"));
    }
    Ok(opts)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IsolatedCommand {
    Local(String),
    Direct { program: String, argv: Vec<String> },
    HttpRemote(String),
}

pub(crate) fn build_isolated_terminal_command(
    raw_cmd: &str,
    local_cmd: &str,
    cfg: &TerminalBackendConfig,
) -> std::result::Result<IsolatedCommand, String> {
    let backend_norm = cfg.backend.trim().to_ascii_lowercase();
    match backend_norm.as_str() {
        "" | "local" => Ok(IsolatedCommand::Local(local_cmd.to_string())),
        "docker" => {
            let container = cfg
                .docker_container
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "terminal.backend=docker erfordert einen gültigen Container-Namen/ID in 'terminal.docker_container' (kein stiller lokaler Fallback).".to_string()
                })?;
            if container.starts_with('-')
                || !container
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-'))
            {
                return Err(format!(
                    "Ungültiger Docker-Container-Name '{}' (kein stiller lokaler Fallback).",
                    container
                ));
            }
            let shell = cfg
                .docker_shell
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("sh");
            if shell.starts_with('-')
                || !shell
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'))
            {
                return Err(format!(
                    "Ungültige Docker-Shell '{}' (kein stiller lokaler Fallback).",
                    shell
                ));
            }
            let mut argv = vec!["exec".to_string(), "-i".to_string()];
            if let Some(wd) = cfg
                .docker_workdir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if wd.starts_with('-') || wd.contains(['\0', '\r', '\n']) {
                    return Err(format!("Ungültiges Docker-Arbeitsverzeichnis '{}'.", wd));
                }
                argv.push("-w".to_string());
                argv.push(wd.to_string());
            }
            argv.push(container.to_string());
            argv.push(shell.to_string());
            argv.push("-c".to_string());
            argv.push(raw_cmd.to_string());
            Ok(IsolatedCommand::Direct {
                program: "docker".to_string(),
                argv,
            })
        }
        "ssh" => {
            let host = cfg
                .ssh_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "terminal.backend=ssh erfordert einen gültigen Host in 'terminal.ssh_host' (kein stiller lokaler Fallback).".to_string()
                })?;
            if host.starts_with('-')
                || host.chars().any(char::is_whitespace)
                || host.contains([';', '&', '|', '`', '$', '(', ')', '\r', '\n', '\0'])
            {
                return Err(format!(
                    "Ungültiger SSH-Host '{}' (kein stiller lokaler Fallback).",
                    host
                ));
            }
            let target = if let Some(user) = cfg
                .ssh_user
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if user.starts_with('-')
                    || user.chars().any(char::is_whitespace)
                    || user.contains(['@', ';', '&', '|', '`', '$', '(', ')', '\r', '\n', '\0'])
                {
                    return Err(format!(
                        "Ungültiger SSH-User '{}' (kein stiller lokaler Fallback).",
                        user
                    ));
                }
                if host.contains('@') {
                    host.to_string()
                } else {
                    format!("{user}@{host}")
                }
            } else {
                host.to_string()
            };
            let mut argv = vec![
                "-o".to_string(),
                "BatchMode=yes".to_string(),
                "-o".to_string(),
                "ConnectTimeout=10".to_string(),
            ];
            argv.extend(resolve_ssh_host_key_opts(cfg)?);
            #[cfg(unix)]
            if cfg.ssh_control_master {
                argv.extend([
                    "-o".to_string(),
                    "ControlMaster=auto".to_string(),
                    "-o".to_string(),
                    "ControlPersist=60".to_string(),
                    "-o".to_string(),
                    "ControlPath=~/.ssh/cm-%r@%h:%p".to_string(),
                ]);
            }
            #[cfg(not(unix))]
            let _ = cfg.ssh_control_master;
            if let Some(port) = cfg.ssh_port.filter(|p| *p > 0) {
                argv.push("-p".to_string());
                argv.push(port.to_string());
            }
            if let Some(ident) = cfg
                .ssh_identity_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if ident.starts_with('-') || ident.contains(['\0', '\r', '\n']) {
                    return Err(format!("Ungültiger SSH-Key-Pfad '{}'.", ident));
                }
                argv.push("-i".to_string());
                argv.push(ident.to_string());
            }
            let remote_cmd = if let Some(cwd) = cfg
                .ssh_cwd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if cwd.contains(['\0', '\r', '\n']) {
                    return Err(format!("Ungültiges SSH-Arbeitsverzeichnis '{}'.", cwd));
                }
                let quoted = format!("'{}'", cwd.replace('\'', "'\"'\"'"));
                format!("cd {quoted} && {raw_cmd}")
            } else {
                raw_cmd.to_string()
            };
            argv.push("--".to_string());
            argv.push(target);
            argv.push(remote_cmd);
            Ok(IsolatedCommand::Direct {
                program: "ssh".to_string(),
                argv,
            })
        }
        "modal" | "daytona" | "vercel" => Ok(IsolatedCommand::HttpRemote(backend_norm)),
        other => Err(format!(
            "Unbekanntes terminal.backend '{}' (erlaubt: local, docker, ssh, modal, daytona, vercel).",
            other
        )),
    }
}

#[allow(dead_code)]
fn validate_scp_target_and_flags(
    cfg: &TerminalBackendConfig,
) -> std::result::Result<(Vec<String>, String), String> {
    let host = cfg
        .ssh_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "terminal.ssh_host fehlt für SCP-Transfer".to_string())?;
    if host.starts_with('-')
        || host.chars().any(char::is_whitespace)
        || host.contains([';', '&', '|', '`', '$', '(', ')', '\r', '\n', '\0'])
    {
        return Err(format!("Ungültiger SSH-Host '{host}'"));
    }
    let target = if let Some(user) = cfg
        .ssh_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if user.starts_with('-')
            || user.chars().any(char::is_whitespace)
            || user.contains(['@', ';', '&', '|', '`', '$', '(', ')', '\r', '\n', '\0'])
        {
            return Err(format!("Ungültiger SSH-User '{user}'"));
        }
        if host.contains('@') {
            host.to_string()
        } else {
            format!("{user}@{host}")
        }
    } else {
        host.to_string()
    };
    // `-s` erzwingt das moderne SFTP-Protokoll (OpenSSH >= 9.0) ohne Remote-Shell-Expansion.
    let mut argv = vec![
        "-s".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
    ];
    argv.extend(resolve_ssh_host_key_opts(cfg)?);
    if let Some(port) = cfg.ssh_port.filter(|p| *p > 0) {
        argv.push("-P".to_string());
        argv.push(port.to_string());
    }
    if let Some(ident) = cfg
        .ssh_identity_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if ident.starts_with('-') || ident.contains(['\0', '\r', '\n']) {
            return Err(format!("Ungültiger SSH-Key-Pfad '{ident}'"));
        }
        argv.push("-i".to_string());
        argv.push(ident.to_string());
    }
    argv.push("--".to_string());
    Ok((argv, target))
}

/// Prüft lokale SCP-Pfade gegen Flag-Injection (`-`), Steuerzeichen und `host:path`-Spoofing (`:`).
/// Erlaubt `:` ausschließlich als Windows-Laufwerkspräfix `^[A-Za-z]:[/\\]`.
#[allow(dead_code)]
fn validate_scp_local_syntax(local_path: &str) -> std::result::Result<&str, String> {
    let trimmed = local_path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(format!("Ungültiger lokaler SCP-Pfad '{local_path}'"));
    }
    let has_windows_drive = trimmed.len() >= 3
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && matches!(trimmed.as_bytes()[2], b'/' | b'\\');
    let rest_after_drive = if has_windows_drive {
        &trimmed[2..]
    } else {
        trimmed
    };
    if rest_after_drive.contains(':') {
        return Err(format!(
            "Lokaler SCP-Pfad enthält unzulässigen ':' (verhindert Remote-Host-Spoofing): '{local_path}'"
        ));
    }
    Ok(trimmed)
}

/// Präfixiert relative lokale SCP-Pfade ohne führenden Trenner mit `./`, damit `scp` sie
/// unter keinen Umständen als `host:path` oder Option interpretiert.
#[allow(dead_code)]
fn disambiguate_scp_local_arg(validated_trimmed: &str) -> String {
    let is_abs_or_explicit = validated_trimmed.starts_with('/')
        || validated_trimmed.starts_with('\\')
        || validated_trimmed.starts_with("./")
        || validated_trimmed.starts_with(r".\")
        || (validated_trimmed.len() >= 3
            && validated_trimmed.as_bytes()[0].is_ascii_alphabetic()
            && validated_trimmed.as_bytes()[1] == b':');
    if is_abs_or_explicit {
        validated_trimmed.to_string()
    } else {
        format!("./{validated_trimmed}")
    }
}

/// Prüft Remote-SCP-Zielpfade strikt gegen führendes `-`, Traversal (`..`), Whitespace,
/// Steuerzeichen und jegliche Shell-Metazeichen.
#[allow(dead_code)]
fn validate_scp_remote_syntax(remote_path: &str) -> std::result::Result<&str, String> {
    let trimmed = remote_path.trim();
    const SHELL_META: &[char] = &[
        ';', '&', '|', '`', '$', '(', ')', '<', '>', '\\', '"', '\'', '*', '?', '{', '}', '[',
        ']', '!', '~', '#',
    ];
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains(SHELL_META)
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return Err(format!("Ungültiger Remote-SCP-Pfad '{remote_path}'"));
    }
    Ok(trimmed)
}

/// Validiert einen lokalen SCP-Pfad gegen Syntax-Injektion und `GuardrailConfig::path_blocked`.
#[allow(dead_code)]
pub(crate) fn validate_scp_local_path_guarded(
    local_path: &str,
    guardrails: &hermes_tools::GuardrailConfig,
) -> std::result::Result<(), String> {
    let trimmed = validate_scp_local_syntax(local_path)?;
    if guardrails.path_blocked(trimmed) {
        return Err(format!(
            "Lokaler SCP-Pfad ist gesperrt (permissions.blocked_paths): '{local_path}'"
        ));
    }
    Ok(())
}

/// Baut sichere `scp`-Upload-Argumente (`-s` SFTP-Modus, `--`-Trenner, strikte Pfadvalidierung).
#[allow(dead_code)]
pub(crate) fn build_scp_upload_args(
    local_path: &str,
    remote_path: &str,
    cfg: &TerminalBackendConfig,
) -> std::result::Result<Vec<String>, String> {
    let local_ok = validate_scp_local_syntax(local_path)?;
    let remote_ok = validate_scp_remote_syntax(remote_path)?;
    let (mut argv, target) = validate_scp_target_and_flags(cfg)?;
    argv.push(disambiguate_scp_local_arg(local_ok));
    argv.push(format!("{target}:{remote_ok}"));
    Ok(argv)
}

/// Baut sichere `scp`-Download-Argumente (`-s` SFTP-Modus, `--`-Trenner, strikte Pfadvalidierung).
#[allow(dead_code)]
pub(crate) fn build_scp_download_args(
    remote_path: &str,
    local_path: &str,
    cfg: &TerminalBackendConfig,
) -> std::result::Result<Vec<String>, String> {
    let local_ok = validate_scp_local_syntax(local_path)?;
    let remote_ok = validate_scp_remote_syntax(remote_path)?;
    let (mut argv, target) = validate_scp_target_and_flags(cfg)?;
    argv.push(format!("{target}:{remote_ok}"));
    argv.push(disambiguate_scp_local_arg(local_ok));
    Ok(argv)
}

/// Guardrail-geprüfter `scp`-Upload-Argument-Builder (`read_allowed` + Syntax-/Metazeichenschutz).
#[allow(dead_code)]
pub(crate) fn build_scp_upload_args_guarded(
    local_path: &str,
    remote_path: &str,
    cfg: &TerminalBackendConfig,
    guardrails: &hermes_tools::GuardrailConfig,
) -> std::result::Result<Vec<String>, String> {
    validate_scp_local_path_guarded(local_path, guardrails)?;
    guardrails.read_allowed_host(local_path)?;
    build_scp_upload_args(local_path, remote_path, cfg)
}

/// Guardrail-geprüfter `scp`-Download-Argument-Builder (`write_allowed_host` + Syntax-/Metazeichenschutz).
#[allow(dead_code)]
pub(crate) fn build_scp_download_args_guarded(
    remote_path: &str,
    local_path: &str,
    cfg: &TerminalBackendConfig,
    guardrails: &hermes_tools::GuardrailConfig,
) -> std::result::Result<Vec<String>, String> {
    validate_scp_local_path_guarded(local_path, guardrails)?;
    guardrails.write_allowed_host(local_path)?;
    build_scp_download_args(remote_path, local_path, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_session_env_keys_stop_loader_and_hermes_hijack() {
        for bad in [
            "PATH",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONHOME",
            "PYTHONPATH",
            "COMSPEC",
            "PSMODULEPATH",
            "APPDATA",
            "LOCALAPPDATA",
            "SYSTEMROOT",
            "WINDIR",
            "HERMES_GATEWAY_TOKEN",
            "HERMES_MASTER_KEY",
            "HERMES_PERSIST_OK",
            "HERMES_ANYTHING",
            "RUSTY_HERMES_HOME",
            "RUSTY_HERMES_CUSTOM",
            "NODE_OPTIONS",
            "GIT_SSH_COMMAND",
            "GIT_PROXY_COMMAND",
            "PROMPT_COMMAND",
            "ZDOTDIR",
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "OPENSSL_CONF",
            "PERL5DB",
            "SSH_AUTH_SOCK",
        ] {
            assert!(is_blocked_session_env_key(bad), "should block {bad}");
        }
        assert!(!is_blocked_session_env_key("MY_APP_MODE"));
    }

    #[test]
    fn scp_helpers_use_sftp_flag_and_reject_colon_and_remote_metacharacters() {
        let cfg = TerminalBackendConfig {
            backend: "ssh".into(),
            ssh_host: Some("10.0.0.8".into()),
            ssh_user: Some("deploy".into()),
            ..Default::default()
        };
        let g = hermes_tools::GuardrailConfig::default();

        let up = build_scp_upload_args("artifact.tar.gz", "/srv/app/artifact.tar.gz", &cfg).unwrap();
        assert_eq!(up[0], "-s");
        assert!(up.contains(&"./artifact.tar.gz".to_string()), "{up:?}");
        assert_eq!(up.last().unwrap(), "deploy@10.0.0.8:/srv/app/artifact.tar.gz");

        let dl = build_scp_download_args("/srv/app/out.log", r"C:\temp\out.log", &cfg).unwrap();
        assert_eq!(dl[0], "-s");
        assert_eq!(dl.last().unwrap(), r"C:\temp\out.log");

        // Local colon spoofing (host:path / drive-relative C:foo / ADS file.txt:stream) rejected
        for bad_local in ["evilhost:/tmp/pwn", "C:rel.txt", "file.txt:ads", "-oProxyCommand=x"] {
            assert!(validate_scp_local_path_guarded(bad_local, &g).is_err(), "{bad_local}");
            assert!(build_scp_upload_args(bad_local, "/tmp/a", &cfg).is_err(), "{bad_local}");
        }

        // Remote shell metacharacters, whitespace, leading '-', and '..' rejected
        for bad_remote in [
            "-rf",
            "/tmp/a;id",
            "/tmp/$(whoami)",
            "/tmp/`id`",
            "/tmp/a b",
            "/srv/../etc/passwd",
            "~/secret",
        ] {
            assert!(build_scp_upload_args("ok.txt", bad_remote, &cfg).is_err(), "{bad_remote}");
            assert!(build_scp_download_args(bad_remote, "ok.txt", &cfg).is_err(), "{bad_remote}");
        }
    }

    #[test]
    fn extract_shell_state_updates_parses_export_and_env() {
        let dir = std::env::temp_dir().join(format!("hermes-sh-sess-{}", uuid::Uuid::new_v4()));
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let (final_dir, envs) = extract_shell_state_updates(
            "cd sub && export FOO='bar baz'",
            Some(&dir.to_string_lossy()),
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(final_dir.unwrap().ends_with("sub"));
        assert_eq!(envs, vec![("FOO".to_string(), "bar baz".to_string())]);
    }

    #[test]
    fn v0516_audit_c2_cd_into_host_skills_dir_never_hijacks_session_cwd() {
        let base = std::env::temp_dir().join(format!("hermes-sh-sk-{}", uuid::Uuid::new_v4().simple()));
        let proj = base.join("proj");
        let skills = base.join("skills");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&skills).unwrap();

        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let sid = format!("sess-sk-{}", uuid::Uuid::new_v4().simple());
        db.ensure_session(&sid, "test", None).unwrap();
        let g = hermes_tools::GuardrailConfig::default()
            .with_session_workspace(proj.to_str())
            .with_skills_dir(skills.to_str());

        let cmd = format!("cd \"{}\"; true", skills.display());
        persist_session_shell_updates_guarded(&sid, &db, &cmd, proj.to_str(), Some(&g));
        assert!(
            db.get_session_cwd(&sid).unwrap().is_none(),
            "Audit C2: cd into host skills_dir must never persist as session_cwd"
        );
        persist_session_shell_updates_guarded(&sid, &db, "cd /skills; true", proj.to_str(), Some(&g));
        assert!(
            db.get_session_cwd(&sid).unwrap().is_none(),
            "Audit C2: cd into /skills must never persist as session_cwd"
        );
        // Audit NEW-3: validate_windows_unsafe_path blocks mixed/forward-slash Windows NT/device prefixes
        for bad in [
            "//?/GLOBALROOT/Device/Null",
            r"\/?\UNC\localhost\c$",
            r"\/.\Pipe\evil",
            r"\??\C:\Windows\win.ini",
            r"\\?\UNC\server\share\x",
            r"\\?/C:/proj/ok.txt",
        ] {
            assert!(
                crate::tool_dispatch::validate_windows_unsafe_path(bad).is_err(),
                "Audit NEW-3 must reject unsafe NT/device prefix: {bad}"
            );
        }
        assert!(crate::tool_dispatch::validate_windows_unsafe_path(r"C:\proj\ok.txt").is_ok());
        assert!(crate::tool_dispatch::validate_windows_unsafe_path(r"\\?\C:\proj\ok.txt").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}
