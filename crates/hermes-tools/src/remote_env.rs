//! Remote-Terminal-Backends für `terminal` (Modal, Daytona, Vercel Sandbox).
//!
//! Ergänzt `local`, `docker` und `ssh` um HTTP-basierte Sandbox-Backends ohne stillen
//! lokalen Fallback: fehlende Endpoints, Sandbox-IDs oder Tokens liefern klare Fehler.

use crate::guardrails::{GuardrailConfig, is_credential_store_command};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

/// Prüft einen Befehl/Code-Payload vor dem Versand an Remote-Backends (SSH/Modal/Daytona/Vercel)
/// bzw. Computer-Use auf OS-Credential-Store-Dumper, eingebettete Roh-API-Keys/Private-Keys
/// sowie gesperrte Secret-Pfade (`.ssh`, `.aws`, `.env`, `hermes.db`, `.master.key`).
pub fn validate_remote_command_payload(
    cmd: &str,
    guardrails: &GuardrailConfig,
) -> Result<(), String> {
    if let Some(reason) = is_credential_store_command(cmd) {
        return Err(format!(
            "Remote-Befehl blockiert (OS-Credential-Store-Schutz): {reason}"
        ));
    }

    static RAW_SECRET_PATTERNS: std::sync::LazyLock<Vec<(regex::Regex, &'static str)>> =
        std::sync::LazyLock::new(|| {
            [
                (r"sk-[A-Za-z0-9_\-]{16,}", "OpenAI/Anthropic/Stripe API key (sk-)"),
                (r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}", "GitHub token"),
                (r"xox[baprs]-[A-Za-z0-9\-]{10,}", "Slack token (xox-)"),
                (r"AIza[0-9A-Za-z_\-]{20,}", "Google/Gemini API key (AIza)"),
                (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID (AKIA)"),
                (
                    r"(?i)BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY",
                    "PEM private key material (BEGIN PRIVATE KEY)",
                ),
            ]
            .into_iter()
            .map(|(pat, label)| (regex::Regex::new(pat).expect("valid secret regex"), label))
            .collect()
        });

    for (re, label) in RAW_SECRET_PATTERNS.iter() {
        if re.is_match(cmd) {
            return Err(format!(
                "Remote-Befehl blockiert (Secret-Leak-Schutz): eingebettetes Secret erkannt ({label})"
            ));
        }
    }

    if let Some(path_reason) = guardrails.command_blocked_path_reason(cmd) {
        return Err(format!("Remote-Befehl blockiert: {path_reason}"));
    }

    static EMBEDDED_SECRET_PATH_PATTERNS: std::sync::LazyLock<Vec<(regex::Regex, &'static str)>> =
        std::sync::LazyLock::new(|| {
            [
                (r#"(?i)(?:^|[\s/'\"\\~])\.ssh(?:[/\\'\"();|&\s]|$)"#, ".ssh"),
                (r#"(?i)(?:^|[\s/'\"\\~])\.aws(?:[/\\'\"();|&\s]|$)"#, ".aws"),
                (
                    r#"(?i)(?:^|[\s/'\"\\])hermes\.db(?:-[a-z]+)?(?:[\s'\"();|&]|$)"#,
                    "hermes.db",
                ),
                (
                    r#"(?i)(?:^|[\s/'\"\\])\.master\.key(?:[\s'\"();|&]|$)"#,
                    ".master.key",
                ),
            ]
            .into_iter()
            .map(|(pat, label)| (regex::Regex::new(pat).expect("valid path regex"), label))
            .collect()
        });

    for (re, label) in EMBEDDED_SECRET_PATH_PATTERNS.iter() {
        if re.is_match(cmd) {
            return Err(format!(
                "Remote-Befehl blockiert (Secret-Pfad-Schutz): Zugriff auf '{label}' erkannt"
            ));
        }
    }

    static EMBEDDED_DOTENV_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i)(?:^|[\s/'\"\\])(\.env(?:\.[A-Za-z0-9_-]+)?)(?:[\s'\"();|&]|$)"#)
            .expect("valid dotenv regex")
    });
    for caps in EMBEDDED_DOTENV_RE.captures_iter(cmd) {
        if let Some(m) = caps.get(1) {
            let matched = m.as_str().to_ascii_lowercase();
            if !matches!(
                matched.as_str(),
                ".env.example" | ".env.sample" | ".env.template"
            ) {
                return Err(format!(
                    "Remote-Befehl blockiert (Secret-Pfad-Schutz): Zugriff auf '{}' erkannt",
                    m.as_str()
                ));
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteExecConfig {
    pub backend: String,
    pub modal_endpoint: Option<String>,
    pub modal_token_id: Option<String>,
    pub modal_token_secret: Option<String>,
    pub daytona_api_url: Option<String>,
    pub daytona_api_key: Option<String>,
    pub daytona_sandbox_id: Option<String>,
    pub vercel_api_url: Option<String>,
    pub vercel_token: Option<String>,
    pub vercel_sandbox_id: Option<String>,
    pub cwd: Option<String>,
    pub timeout_secs: u64,
    #[serde(default)]
    pub allow_private_endpoints: bool,
}

impl Default for RemoteExecConfig {
    fn default() -> Self {
        Self {
            backend: String::new(),
            modal_endpoint: None,
            modal_token_id: None,
            modal_token_secret: None,
            daytona_api_url: None,
            daytona_api_key: None,
            daytona_sandbox_id: None,
            vercel_api_url: None,
            vercel_token: None,
            vercel_sandbox_id: None,
            cwd: None,
            timeout_secs: 120,
            allow_private_endpoints: false,
        }
    }
}

impl RemoteExecConfig {
    pub fn from_configs(configs: &HashMap<String, String>, cwd: Option<String>, timeout_secs: u64) -> Self {
        let get_cfg = |key: &str, env_key: &str| -> Option<String> {
            configs
                .get(key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var(env_key)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };
        let allow_private = configs
            .get("terminal.allow_private_endpoints")
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
        Self {
            backend: configs
                .get("terminal.backend")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var("TERMINAL_ENV")
                        .ok()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| "local".to_string()),
            modal_endpoint: get_cfg("terminal.modal_endpoint", "MODAL_SANDBOX_ENDPOINT"),
            modal_token_id: get_cfg("terminal.modal_token_id", "MODAL_TOKEN_ID"),
            modal_token_secret: get_cfg("terminal.modal_token_secret", "MODAL_TOKEN_SECRET"),
            daytona_api_url: get_cfg("terminal.daytona_api_url", "DAYTONA_API_URL"),
            daytona_api_key: get_cfg("terminal.daytona_api_key", "DAYTONA_API_KEY"),
            daytona_sandbox_id: get_cfg("terminal.daytona_sandbox_id", "DAYTONA_SANDBOX_ID"),
            vercel_api_url: get_cfg("terminal.vercel_api_url", "VERCEL_API_URL"),
            vercel_token: get_cfg("terminal.vercel_token", "VERCEL_TOKEN"),
            vercel_sandbox_id: get_cfg("terminal.vercel_sandbox_id", "VERCEL_SANDBOX_ID"),
            cwd,
            timeout_secs: timeout_secs.clamp(5, 600),
            allow_private_endpoints: allow_private,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub backend: String,
}

pub fn is_http_remote_backend(backend: &str) -> bool {
    matches!(
        backend.trim().to_ascii_lowercase().as_str(),
        "modal" | "daytona" | "vercel"
    )
}

fn non_empty(val: &Option<String>, env_var: &str) -> Option<String> {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var(env_var)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn validate_safe_id(id: &str, label: &str) -> Result<(), String> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("Ungültige {label} '{trimmed}'"));
    }
    Ok(())
}

async fn validate_remote_url(
    raw: &str,
    allow_private: bool,
    label: &str,
) -> Result<(reqwest::Url, Option<(String, Vec<std::net::SocketAddr>)>), String> {
    let trimmed = raw.trim();
    let mut url = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("Ungültige URL für {label}: {e}"))?;
    match url.scheme() {
        "https" | "http" => {}
        other => return Err(format!("Ungültiges URL-Schema '{other}' für {label} (nur http/https)")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "URL mit eingebetteten Zugangsdaten (@) für {label} blockiert (SSRF-Schutz)"
        ));
    }
    let Some(host_raw_ref) = url.host_str() else {
        return Err(format!("Fehlender Host in URL für {label}"));
    };
    let host_raw = host_raw_ref.to_string();
    let host_clean = GuardrailConfig::normalize_url_host(&host_raw);
    if host_clean.is_empty() {
        return Err(format!("Fehlender Host in URL für {label}"));
    }
    if GuardrailConfig::is_metadata_hostname(&host_clean) {
        return Err(format!("Cloud-Metadata-Ziel '{host_raw}' für {label} blockiert"));
    }
    if !allow_private
        && (GuardrailConfig::is_localhost_hostname(&host_clean)
            || GuardrailConfig::is_local_mdns_hostname(&host_clean))
    {
        return Err(format!("Lokaler Host '{host_raw}' für {label} blockiert (SSRF-Schutz)"));
    }

    let addrs = GuardrailConfig::validate_outbound_url_dns(trimmed, allow_private)
        .await
        .map_err(|e| format!("{label}: {e}"))?;
    let pinned = if host_clean.parse::<std::net::IpAddr>().is_err() && !addrs.is_empty() {
        if host_raw.ends_with('.') {
            let _ = url.set_host(Some(&host_clean));
        }
        Some((host_clean, addrs))
    } else {
        None
    };
    Ok((url, pinned))
}

fn build_client(
    timeout_secs: u64,
    pinned_dns: Option<&(String, Vec<std::net::SocketAddr>)>,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(5, 600)))
        .redirect(reqwest::redirect::Policy::none());
    if let Some((host, addrs)) = pinned_dns
        && !addrs.is_empty()
    {
        builder = if addrs.len() == 1 {
            builder.resolve(host, addrs[0])
        } else {
            builder.resolve_to_addrs(host, addrs)
        };
    }
    builder
        .build()
        .map_err(|e| format!("HTTP-Client-Fehler: {e}"))
}

fn parse_exec_response(backend: &str, body: &Value) -> RemoteExecResult {
    let stdout = body
        .get("stdout")
        .or_else(|| body.get("result"))
        .or_else(|| body.get("output"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let stderr = body
        .get("stderr")
        .or_else(|| body.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let exit_code = body
        .get("exit_code")
        .or_else(|| body.get("exitCode"))
        .or_else(|| body.get("returncode"))
        .and_then(Value::as_i64)
        .unwrap_or(0) as i32;
    RemoteExecResult {
        stdout,
        stderr,
        exit_code,
        backend: backend.to_string(),
    }
}

pub async fn exec_remote(cmd: &str, cfg: &RemoteExecConfig) -> Result<RemoteExecResult, String> {
    validate_remote_command_payload(cmd, &GuardrailConfig::default())?;
    match cfg.backend.trim().to_ascii_lowercase().as_str() {
        "modal" => exec_modal(cmd, cfg).await,
        "daytona" => exec_daytona(cmd, cfg).await,
        "vercel" => exec_vercel(cmd, cfg).await,
        other => Err(format!("Unbekanntes Remote-Terminal-Backend '{other}'")),
    }
}

pub async fn exec_modal(cmd: &str, cfg: &RemoteExecConfig) -> Result<RemoteExecResult, String> {
    validate_remote_command_payload(cmd, &GuardrailConfig::default())?;
    let endpoint = non_empty(&cfg.modal_endpoint, "MODAL_SANDBOX_ENDPOINT").ok_or_else(|| {
        "terminal.backend=modal erfordert 'terminal.modal_endpoint' oder MODAL_SANDBOX_ENDPOINT (kein stiller lokaler Fallback).".to_string()
    })?;
    let token_id = non_empty(&cfg.modal_token_id, "MODAL_TOKEN_ID");
    let token_secret = non_empty(&cfg.modal_token_secret, "MODAL_TOKEN_SECRET");
    if token_id.is_none() && token_secret.is_none() {
        return Err(
            "terminal.backend=modal erfordert MODAL_TOKEN_ID / MODAL_TOKEN_SECRET (oder terminal.modal_token_*)."
                .to_string(),
        );
    }
    let (url, pinned) =
        validate_remote_url(&endpoint, cfg.allow_private_endpoints, "Modal-Endpoint").await?;

    let client = build_client(cfg.timeout_secs, pinned.as_ref())?;
    let mut req = client.post(url).json(&json!({
        "command": cmd,
        "cwd": cfg.cwd,
        "timeout": cfg.timeout_secs.clamp(5, 600),
    }));
    if let Some(id) = &token_id {
        req = req.header("Modal-Key", id);
    }
    if let Some(secret) = &token_secret {
        req = req
            .header("Modal-Secret", secret)
            .bearer_auth(secret);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Modal-Sandbox-Anfrage fehlgeschlagen: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Modal-Sandbox-Fehler HTTP {}: {}", status.as_u16(), text));
    }
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Modal-Antwort ist kein gültiges JSON: {e}"))?;
    Ok(parse_exec_response("modal", &val))
}

pub async fn exec_daytona(cmd: &str, cfg: &RemoteExecConfig) -> Result<RemoteExecResult, String> {
    validate_remote_command_payload(cmd, &GuardrailConfig::default())?;
    let sandbox_id = non_empty(&cfg.daytona_sandbox_id, "DAYTONA_SANDBOX_ID").ok_or_else(|| {
        "terminal.backend=daytona erfordert 'terminal.daytona_sandbox_id' oder DAYTONA_SANDBOX_ID (kein stiller lokaler Fallback).".to_string()
    })?;
    validate_safe_id(&sandbox_id, "Daytona-Sandbox-ID")?;
    let api_key = non_empty(&cfg.daytona_api_key, "DAYTONA_API_KEY").ok_or_else(|| {
        "terminal.backend=daytona erfordert 'terminal.daytona_api_key' oder DAYTONA_API_KEY."
            .to_string()
    })?;
    let api_url = non_empty(&cfg.daytona_api_url, "DAYTONA_API_URL")
        .unwrap_or_else(|| "https://app.daytona.io/api".to_string());
    let (base, pinned) =
        validate_remote_url(&api_url, cfg.allow_private_endpoints, "Daytona-API").await?;

    let target = format!(
        "{}/toolbox/{}/toolbox/process/execute",
        base.as_str().trim_end_matches('/'),
        sandbox_id
    );
    let client = build_client(cfg.timeout_secs, pinned.as_ref())?;
    let resp = client
        .post(target)
        .bearer_auth(&api_key)
        .json(&json!({
            "command": cmd,
            "cwd": cfg.cwd,
            "timeout": cfg.timeout_secs.clamp(5, 600),
        }))
        .send()
        .await
        .map_err(|e| format!("Daytona-Sandbox-Anfrage fehlgeschlagen: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Daytona-Sandbox-Fehler HTTP {}: {}", status.as_u16(), text));
    }
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Daytona-Antwort ist kein gültiges JSON: {e}"))?;
    Ok(parse_exec_response("daytona", &val))
}

pub async fn exec_vercel(cmd: &str, cfg: &RemoteExecConfig) -> Result<RemoteExecResult, String> {
    validate_remote_command_payload(cmd, &GuardrailConfig::default())?;
    let sandbox_id = non_empty(&cfg.vercel_sandbox_id, "VERCEL_SANDBOX_ID").ok_or_else(|| {
        "terminal.backend=vercel erfordert 'terminal.vercel_sandbox_id' oder VERCEL_SANDBOX_ID (kein stiller lokaler Fallback).".to_string()
    })?;
    validate_safe_id(&sandbox_id, "Vercel-Sandbox-ID")?;
    let token = non_empty(&cfg.vercel_token, "VERCEL_TOKEN").ok_or_else(|| {
        "terminal.backend=vercel erfordert 'terminal.vercel_token' oder VERCEL_TOKEN."
            .to_string()
    })?;
    let api_url = non_empty(&cfg.vercel_api_url, "VERCEL_API_URL")
        .unwrap_or_else(|| "https://api.vercel.com".to_string());
    let (base, pinned) =
        validate_remote_url(&api_url, cfg.allow_private_endpoints, "Vercel-API").await?;

    let target = format!(
        "{}/v1/sandboxes/{}/cmd",
        base.as_str().trim_end_matches('/'),
        sandbox_id
    );
    let client = build_client(cfg.timeout_secs, pinned.as_ref())?;
    let resp = client
        .post(target)
        .bearer_auth(&token)
        .json(&json!({
            "command": "sh",
            "args": ["-c", cmd],
            "cwd": cfg.cwd,
            "wait": true,
        }))
        .send()
        .await
        .map_err(|e| format!("Vercel-Sandbox-Anfrage fehlgeschlagen: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Vercel-Sandbox-Fehler HTTP {}: {}", status.as_u16(), text));
    }
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Vercel-Antwort ist kein gültiges JSON: {e}"))?;
    let inner = val.get("command").unwrap_or(&val);
    Ok(parse_exec_response("vercel", inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http(
        status: &str,
        body: &str,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let status_s = status.to_string();
        let body_s = body.to_string();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = tx.send(req_str);
                let resp = format!(
                    "HTTP/1.1 {status_s}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_s}",
                    body_s.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), rx)
    }

    #[tokio::test]
    async fn modal_daytona_vercel_exec_and_fail_closed() {
        // 1. Missing config fails cleanly without silent fallback
        let err = exec_modal("echo hi", &RemoteExecConfig {
            backend: "modal".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("modal_endpoint") || err.contains("MODAL"), "{err}");

        // 2. SSRF blocks metadata IP even when private endpoints allowed
        let err_meta = validate_remote_url("http://169.254.169.254/latest", true, "test")
            .await
            .unwrap_err();
        assert!(err_meta.contains("Metadata"), "{err_meta}");

        // 3. Modal happy path
        let (url, rx) = spawn_mock_http("200 OK", r#"{"stdout":"modal-ok","stderr":"","exit_code":0}"#).await;
        let res = exec_modal(
            "uname -a",
            &RemoteExecConfig {
                backend: "modal".into(),
                modal_endpoint: Some(url),
                modal_token_id: Some("ak-id".into()),
                modal_token_secret: Some("as-sec".into()),
                cwd: Some("/work".into()),
                allow_private_endpoints: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.stdout, "modal-ok");
        assert_eq!(res.backend, "modal");
        let raw_req = rx.await.unwrap();
        assert!(raw_req.to_ascii_lowercase().contains("modal-key: ak-id"));
        assert!(raw_req.contains("uname -a"));

        // 4. Daytona happy path + path check
        let (d_url, d_rx) = spawn_mock_http("200 OK", r#"{"result":"daytona-ok","exitCode":0}"#).await;
        let res = exec_daytona(
            "pwd",
            &RemoteExecConfig {
                backend: "daytona".into(),
                daytona_api_url: Some(d_url),
                daytona_api_key: Some("day-key".into()),
                daytona_sandbox_id: Some("sb_123".into()),
                allow_private_endpoints: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.stdout, "daytona-ok");
        let d_req = d_rx.await.unwrap();
        assert!(d_req.contains("/toolbox/sb_123/toolbox/process/execute"));
        assert!(d_req.contains("Bearer day-key"));

        // 5. Vercel non-2xx error handling
        let (v_url, _v_rx) = spawn_mock_http("502 Bad Gateway", r#"{"error":"upstream down"}"#).await;
        let v_err = exec_vercel(
            "ls",
            &RemoteExecConfig {
                backend: "vercel".into(),
                vercel_api_url: Some(v_url),
                vercel_token: Some("v-tok".into()),
                vercel_sandbox_id: Some("vsb-99".into()),
                allow_private_endpoints: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(v_err.contains("HTTP 502"), "{v_err}");
    }

    #[tokio::test]
    async fn remote_url_ssrf_blocks_loopback_ipv6_local_domain_and_file_scheme() {
        for bad in [
            "http://127.0.0.1:8080/exec",
            "http://[::1]:8080/exec",
            "http://10.0.0.5/exec",
            "http://192.168.1.10/exec",
            "https://localhost/exec",
            "https://internal.local/exec",
            "http://metadata.google.internal/computeMetadata/v1/",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_remote_url(bad, false, "test").await.is_err(),
                "{bad} must be blocked when allow_private=false"
            );
        }
        assert!(validate_remote_url("http://127.0.0.1:8080/exec", true, "test").await.is_ok());
        assert!(validate_remote_url("http://169.254.169.254/latest", true, "test").await.is_err());
        assert!(validate_remote_url("http://metadata.google.internal/v1", true, "test").await.is_err());
    }

    #[tokio::test]
    async fn daytona_and_vercel_missing_credentials_and_sandbox_ids_fail_closed() {
        assert!(
            exec_daytona("id", &RemoteExecConfig { backend: "daytona".into(), ..Default::default() })
                .await
                .is_err()
        );
        assert!(
            exec_daytona("id", &RemoteExecConfig { backend: "daytona".into(), daytona_api_key: Some("k".into()), ..Default::default() })
                .await
                .is_err()
        );
        assert!(
            exec_vercel("id", &RemoteExecConfig { backend: "vercel".into(), ..Default::default() })
                .await
                .is_err()
        );
        assert!(
            exec_vercel("id", &RemoteExecConfig { backend: "vercel".into(), vercel_token: Some("t".into()), ..Default::default() })
                .await
                .is_err()
        );
        assert!(
            exec_remote("id", &RemoteExecConfig { backend: "unknown-cloud".into(), ..Default::default() })
                .await
                .unwrap_err()
                .contains("Unbekanntes")
        );
    }

    #[tokio::test]
    async fn vercel_happy_path_and_modal_daytona_error_status_propagation() {
        let (v_url, v_rx) = spawn_mock_http("200 OK", r#"{"stdout":"vercel-ok","stderr":"warn","exitCode":2}"#).await;
        let v_res = exec_vercel(
            "cargo --version",
            &RemoteExecConfig {
                backend: "vercel".into(),
                vercel_api_url: Some(v_url),
                vercel_token: Some("vtok".into()),
                vercel_sandbox_id: Some("vsb-1".into()),
                allow_private_endpoints: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(v_res.stdout, "vercel-ok");
        assert_eq!(v_res.stderr, "warn");
        assert_eq!(v_res.exit_code, 2);
        let req = v_rx.await.unwrap();
        assert!(req.contains("/v1/sandboxes/vsb-1/cmd"));
        assert!(req.contains("Bearer vtok"));

        let (m_url, _) = spawn_mock_http("500 Internal Server Error", r#"{"error":"boom"}"#).await;
        assert!(
            exec_modal(
                "ls",
                &RemoteExecConfig {
                    backend: "modal".into(),
                    modal_endpoint: Some(m_url),
                    modal_token_id: Some("id".into()),
                    modal_token_secret: Some("sec".into()),
                    allow_private_endpoints: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .contains("HTTP 500")
        );

        let (d_url, _) = spawn_mock_http("403 Forbidden", r#"{"error":"denied"}"#).await;
        assert!(
            exec_daytona(
                "ls",
                &RemoteExecConfig {
                    backend: "daytona".into(),
                    daytona_api_url: Some(d_url),
                    daytona_api_key: Some("k".into()),
                    daytona_sandbox_id: Some("s1".into()),
                    allow_private_endpoints: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .contains("HTTP 403")
        );
    }

    #[tokio::test]
    async fn modal_missing_tokens_fail_closed() {
        assert!(
            exec_modal("id", &RemoteExecConfig {
                backend: "modal".into(),
                modal_endpoint: Some("https://modal.run/exec".into()),
                ..Default::default()
            })
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn remote_url_rejects_bad_chars_and_empty_host() {
        assert!(validate_remote_url("not a url", false, "test").await.is_err());
        assert!(validate_remote_url("https://:8080/exec", false, "test").await.is_err());
    }

    #[tokio::test]
    async fn exec_remote_routes_all_three_backends_uniformly() {
        let (m_url, _) = spawn_mock_http("200 OK", r#"{"stdout":"modal-routed","stderr":"","exit_code":0}"#).await;
        let out_m = exec_remote(
            "echo m",
            &RemoteExecConfig {
                backend: "MODAL".into(),
                modal_endpoint: Some(m_url),
                modal_token_id: Some("id".into()),
                modal_token_secret: Some("sec".into()),
                allow_private_endpoints: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(out_m.backend, "modal");
        assert_eq!(out_m.stdout, "modal-routed");

        let (d_url, _) = spawn_mock_http("200 OK", r#"{"result":"daytona-routed","exitCode":0}"#).await;
        let out_d = exec_remote(
            "echo d",
            &RemoteExecConfig {
                backend: "Daytona".into(),
                daytona_api_url: Some(d_url),
                daytona_api_key: Some("dk".into()),
                daytona_sandbox_id: Some("sb_d1".into()),
                allow_private_endpoints: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(out_d.backend, "daytona");
        assert_eq!(out_d.stdout, "daytona-routed");

        let (v_url, _) = spawn_mock_http("200 OK", r#"{"command":{"stdout":"vercel-routed","stderr":"","exitCode":0}}"#).await;
        let out_v = exec_remote(
            "echo v",
            &RemoteExecConfig {
                backend: "VERCEL".into(),
                vercel_api_url: Some(v_url),
                vercel_token: Some("vt".into()),
                vercel_sandbox_id: Some("sb_v1".into()),
                allow_private_endpoints: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(out_v.backend, "vercel");
        assert_eq!(out_v.stdout, "vercel-routed");
    }

    #[tokio::test]
    async fn terminal_env_fallback_and_remote_url_hardening() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        {
            let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev = std::env::var_os("TERMINAL_ENV");
            unsafe { std::env::set_var("TERMINAL_ENV", "  DaYtOnA ") };
            let cfg = RemoteExecConfig::from_configs(&HashMap::new(), None, 30);
            assert_eq!(cfg.backend, "daytona");
            let mut explicit = HashMap::new();
            explicit.insert("terminal.backend".into(), "vercel".into());
            assert_eq!(
                RemoteExecConfig::from_configs(&explicit, None, 30).backend,
                "vercel"
            );
            unsafe {
                match prev {
                    Some(v) => std::env::set_var("TERMINAL_ENV", v),
                    None => std::env::remove_var("TERMINAL_ENV"),
                }
            }
        }

        // Trailing dots, case-insensitive .LOCAL / *.localhost, @ userinfo, metadata.goog, unresolvable DNS fail closed
        for bad in [
            "http://localhost./exec",
            "http://SUB.LOCALHOST./exec",
            "http://printer.LOCAL./exec",
            "http://metadata.goog./v1",
            "https://user:pass@example.com/exec",
            "https://unresolvable-remote-sandbox-host-001122.invalid/exec",
        ] {
            assert!(
                validate_remote_url(bad, false, "test").await.is_err(),
                "must reject: {bad}"
            );
        }
        // Even with allow_private = true, metadata IPv6/NAT64 and unresolvable DNS must fail closed
        assert!(validate_remote_url("http://[fd00:ec2::254]/latest", true, "test").await.is_err());
        assert!(validate_remote_url("http://[::169.254.169.254]/latest", true, "test").await.is_err());
        assert!(
            validate_remote_url(
                "https://unresolvable-remote-sandbox-host-001122.invalid/exec",
                true,
                "test"
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn daytona_validates_sandbox_id_against_path_traversal() {
        let err = exec_daytona(
            "id",
            &RemoteExecConfig {
                backend: "daytona".into(),
                daytona_api_url: Some("https://app.daytona.io".into()),
                daytona_api_key: Some("k".into()),
                daytona_sandbox_id: Some("../../etc/passwd".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("Sandbox-ID") || err.contains("Ungültig"), "{err}");
    }
}
