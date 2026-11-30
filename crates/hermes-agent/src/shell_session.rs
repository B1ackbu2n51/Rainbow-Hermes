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
            if let Ok(canon) = expanded.canonicalize()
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
        #[cfg(windows)]
        {
            let escaped = v.replace('\'', "''");
            prefix.push_str(&format!("$env:{} = '{}'; ", k, escaped));
        }
        #[cfg(not(windows))]
        {
            let escaped = v.replace('\'', "'\\''");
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
            | "IFS"
            | "ENV"
            | "BASH_ENV"
            | "CDPATH"
            | "GLOBIGNORE"
            | "HOME"
            | "USERPROFILE"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "SSLKEYLOGFILE"
            | "NODE_OPTIONS"
            | "RUBYOPT"
            | "PERL5OPT"
            | "PERL5LIB"
            | "HERMES_HOME"
            | "HERMES_GATEWAY_TOKEN"
            | "HERMES_MASTER_KEY"
            | "HERMES_SIGNING_KEY"
            | "HERMES_KEYSTORE_PATH"
            | "HERMES_REQUIRE_TOKEN_ON_LOOPBACK"
            | "HERMES_ALLOW_INSECURE_HTTP"
            | "HERMES_AGENT_ROOT"
            | "RUSTY_HERMES_HOME"
            | "RUSTY_HERMES_PYTHON"
            | "RUSTY_HERMES_UPSTREAM"
    ) || up.starts_with("LD_")
        || up.starts_with("DYLD_")
        || up.starts_with("PYTHON")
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
            Some(g) => !g.path_blocked(&dir) && g.read_allowed(&dir).is_ok(),
            None => true,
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
    let mut argv = vec!["-o".to_string(), "BatchMode=yes".to_string()];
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

#[allow(dead_code)]
pub(crate) fn validate_scp_local_path_guarded(
    local_path: &str,
    guardrails: &hermes_tools::GuardrailConfig,
) -> std::result::Result<(), String> {
    let trimmed = local_path.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains(['\0', '\r', '\n']) {
        return Err(format!("Ungültiger lokaler SCP-Pfad '{local_path}'"));
    }
    if guardrails.path_blocked(trimmed) {
        return Err(format!(
            "Lokaler SCP-Pfad ist gesperrt (permissions.blocked_paths): '{local_path}'"
        ));
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn build_scp_upload_args(
    local_path: &str,
    remote_path: &str,
    cfg: &TerminalBackendConfig,
) -> std::result::Result<Vec<String>, String> {
    if local_path.starts_with('-') || local_path.contains(['\0', '\r', '\n']) {
        return Err(format!("Ungültiger lokaler SCP-Pfad '{local_path}'"));
    }
    if remote_path.starts_with('-') || remote_path.contains(['\0', '\r', '\n']) {
        return Err(format!("Ungültiger Remote-SCP-Pfad '{remote_path}'"));
    }
    let (mut argv, target) = validate_scp_target_and_flags(cfg)?;
    argv.push(local_path.to_string());
    argv.push(format!("{target}:{remote_path}"));
    Ok(argv)
}

#[allow(dead_code)]
pub(crate) fn build_scp_download_args(
    remote_path: &str,
    local_path: &str,
    cfg: &TerminalBackendConfig,
) -> std::result::Result<Vec<String>, String> {
    if local_path.starts_with('-') || local_path.contains(['\0', '\r', '\n']) {
        return Err(format!("Ungültiger lokaler SCP-Pfad '{local_path}'"));
    }
    if remote_path.starts_with('-') || remote_path.contains(['\0', '\r', '\n']) {
        return Err(format!("Ungültiger Remote-SCP-Pfad '{remote_path}'"));
    }
    let (mut argv, target) = validate_scp_target_and_flags(cfg)?;
    argv.push(format!("{target}:{remote_path}"));
    argv.push(local_path.to_string());
    Ok(argv)
}

#[allow(dead_code)]
pub(crate) fn build_scp_upload_args_guarded(
    local_path: &str,
    remote_path: &str,
    cfg: &TerminalBackendConfig,
    guardrails: &hermes_tools::GuardrailConfig,
) -> std::result::Result<Vec<String>, String> {
    validate_scp_local_path_guarded(local_path, guardrails)?;
    guardrails.read_allowed(local_path)?;
    build_scp_upload_args(local_path, remote_path, cfg)
}

#[allow(dead_code)]
pub(crate) fn build_scp_download_args_guarded(
    remote_path: &str,
    local_path: &str,
    cfg: &TerminalBackendConfig,
    guardrails: &hermes_tools::GuardrailConfig,
) -> std::result::Result<Vec<String>, String> {
    validate_scp_local_path_guarded(local_path, guardrails)?;
    guardrails.write_allowed(local_path)?;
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
            "HERMES_GATEWAY_TOKEN",
            "HERMES_MASTER_KEY",
            "RUSTY_HERMES_HOME",
            "NODE_OPTIONS",
        ] {
            assert!(is_blocked_session_env_key(bad), "should block {bad}");
        }
        assert!(!is_blocked_session_env_key("HERMES_PERSIST_OK"));
        assert!(!is_blocked_session_env_key("MY_APP_MODE"));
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
}
