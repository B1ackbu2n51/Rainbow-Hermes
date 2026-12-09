//! Kommunikations-Tools (`email_send`, `email_read`, `sms_send`) — Opt-in über `hermes-email` / `hermes-sms`.

use crate::guardrails::GuardrailConfig;
use base64::Engine;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct CommsEmailConfig {
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub username: String,
    pub password: String,
    pub from_address: String,
    pub use_tls: bool,
}

impl CommsEmailConfig {
    pub fn from_configs(configs: &HashMap<String, String>) -> Result<Self, String> {
        let get = |k: &str, env_k: &str| -> Option<String> {
            configs
                .get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var(env_k)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };
        let username = get("email.username", "HERMES_EMAIL_USER")
            .or_else(|| get("email.address", "HERMES_EMAIL_ADDRESS"))
            .ok_or_else(|| "E-Mail nicht konfiguriert (email.username / email.address fehlt)".to_string())?;
        let password = get("email.password", "HERMES_EMAIL_PASSWORD")
            .ok_or_else(|| "E-Mail nicht konfiguriert (email.password / HERMES_EMAIL_PASSWORD fehlt)".to_string())?;
        let imap_host = get("email.imap_host", "HERMES_EMAIL_IMAP_HOST").unwrap_or_default();
        let smtp_host = get("email.smtp_host", "HERMES_EMAIL_SMTP_HOST").unwrap_or_default();
        let imap_port = configs
            .get("email.imap_port")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(993);
        let smtp_port = configs
            .get("email.smtp_port")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(587);
        let use_tls = configs
            .get("email.use_tls")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no"))
            .unwrap_or(true);
        let from_address = get("email.address", "HERMES_EMAIL_ADDRESS").unwrap_or_else(|| username.clone());
        Ok(Self {
            imap_host,
            imap_port,
            smtp_host,
            smtp_port,
            username,
            password,
            from_address,
            use_tls,
        })
    }
}

fn validate_no_crlf(s: &str, field: &str) -> Result<(), String> {
    if s.contains(['\r', '\n', '\0']) {
        return Err(format!("Ungültiges Steuerzeichen (CR/LF/NUL) in '{field}'"));
    }
    Ok(())
}

fn extract_email_addr(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    validate_no_crlf(trimmed, field)?;
    let addr = if let (Some(l), Some(r)) = (trimmed.find('<'), trimmed.rfind('>'))
        && r > l
    {
        trimmed[l + 1..r].trim()
    } else {
        trimmed
    };
    if addr.is_empty() || !addr.contains('@') || addr.chars().any(char::is_whitespace) {
        return Err(format!("Ungültige E-Mail-Adresse '{trimmed}'"));
    }
    Ok(addr.to_string())
}

fn quote_imap(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

enum MailStream {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<tokio_native_tls::TlsStream<TcpStream>>>),
}

impl MailStream {
    async fn connect(host: &str, port: u16, tls: bool) -> Result<Self, String> {
        let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
            .await
            .map_err(|_| format!("Timeout bei Verbindung zu {host}:{port}"))?
            .map_err(|e| format!("Verbindung zu {host}:{port} fehlgeschlagen: {e}"))?;
        if tls {
            let connector = native_tls::TlsConnector::new()
                .map_err(|e| format!("TLS-Init fehlgeschlagen: {e}"))?;
            let async_conn = tokio_native_tls::TlsConnector::from(connector);
            let stream = async_conn
                .connect(host, tcp)
                .await
                .map_err(|e| format!("TLS-Handshake fehlgeschlagen: {e}"))?;
            Ok(Self::Tls(Box::new(BufReader::new(stream))))
        } else {
            Ok(Self::Plain(BufReader::new(tcp)))
        }
    }

    async fn read_line(&mut self, buf: &mut String) -> Result<usize, String> {
        buf.clear();
        match self {
            Self::Plain(r) => r.read_line(buf).await.map_err(|e| e.to_string()),
            Self::Tls(r) => r.read_line(buf).await.map_err(|e| e.to_string()),
        }
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), String> {
        match self {
            Self::Plain(r) => r.read_exact(buf).await.map(|_| ()).map_err(|e| e.to_string()),
            Self::Tls(r) => r.read_exact(buf).await.map(|_| ()).map_err(|e| e.to_string()),
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        async fn wr<S: AsyncRead + AsyncWrite + Unpin>(s: &mut BufReader<S>, d: &[u8]) -> Result<(), String> {
            s.get_mut().write_all(d).await.map_err(|e| e.to_string())?;
            s.get_mut().flush().await.map_err(|e| e.to_string())
        }
        match self {
            Self::Plain(r) => wr(r, data).await,
            Self::Tls(r) => wr(r, data).await,
        }
    }

    async fn upgrade_starttls(self, host: &str) -> Result<Self, String> {
        match self {
            Self::Plain(r) => {
                let tcp = r.into_inner();
                let connector = native_tls::TlsConnector::new()
                    .map_err(|e| format!("STARTTLS-Init fehlgeschlagen: {e}"))?;
                let stream = tokio_native_tls::TlsConnector::from(connector)
                    .connect(host, tcp)
                    .await
                    .map_err(|e| format!("STARTTLS-Handshake fehlgeschlagen: {e}"))?;
                Ok(Self::Tls(Box::new(BufReader::new(stream))))
            }
            tls => Ok(tls),
        }
    }
}

/// Parse a 3-digit ASCII SMTP status code from a response line without panicking on non-ASCII UTF-8.
pub fn parse_smtp_status_code(line: &str) -> Option<u16> {
    let t = line.trim_end_matches(['\r', '\n']);
    t.get(..3)?.parse::<u16>().ok()
}

async fn smtp_reply(conn: &mut MailStream) -> Result<(u16, String), String> {
    let mut all = String::new();
    let mut line = String::new();
    let mut code = 0u16;
    loop {
        if conn.read_line(&mut line).await? == 0 {
            return Err("SMTP-Verbindung unerwartet beendet".to_string());
        }
        let t = line.trim_end_matches(['\r', '\n']);
        if let Some(prefix) = t.get(..3)
            && let Ok(c) = prefix.parse::<u16>()
        {
            code = c;
        }
        all.push_str(t);
        all.push('\n');
        if t.as_bytes().get(3) == Some(&b'-') {
            continue;
        }
        break;
    }
    Ok((code, all))
}

async fn imap_until_tag(conn: &mut MailStream, tag: &str) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    loop {
        if conn.read_line(&mut line).await? == 0 {
            return Err("IMAP-Verbindung unerwartet beendet".to_string());
        }
        let mut combined = line.trim_end_matches(['\r', '\n']).to_string();
        if let Some(open) = combined.rfind('{')
            && combined.ends_with('}')
            && let Ok(n) = combined[open + 1..combined.len() - 1].parse::<usize>()
            && n <= 2 * 1024 * 1024
        {
            let mut lit = vec![0u8; n];
            conn.read_exact(&mut lit).await?;
            combined.push('\n');
            combined.push_str(&String::from_utf8_lossy(&lit));
            let _ = conn.read_line(&mut line).await;
        }
        let ok = combined.starts_with(&format!("{tag} OK"));
        let bad = combined.starts_with(&format!("{tag} NO")) || combined.starts_with(&format!("{tag} BAD"));
        lines.push(combined);
        if ok {
            return Ok(lines);
        }
        if bad {
            return Err(lines.last().cloned().unwrap_or_else(|| "IMAP-Fehler".to_string()));
        }
    }
}

pub async fn email_send(
    configs: &HashMap<String, String>,
    to: &str,
    subject: &str,
    body: &str,
    in_reply_to: Option<&str>,
) -> Result<Value, String> {
    let cfg = CommsEmailConfig::from_configs(configs)?;
    if cfg.smtp_host.is_empty() {
        return Err("email.smtp_host nicht konfiguriert".to_string());
    }
    validate_no_crlf(subject, "subject")?;
    let from_email = extract_email_addr(&cfg.from_address, "from")?;
    let to_email = extract_email_addr(to, "to")?;
    if let Some(rep) = in_reply_to {
        validate_no_crlf(rep, "in_reply_to")?;
    }

    let implicit_tls = cfg.use_tls && cfg.smtp_port == 465;
    let mut conn = MailStream::connect(&cfg.smtp_host, cfg.smtp_port, implicit_tls).await?;
    let (code, msg) = smtp_reply(&mut conn).await?;
    if code != 220 {
        return Err(format!("SMTP Greeting ({code}): {msg}"));
    }
    conn.write_all(b"EHLO hermes.local\r\n").await?;
    let (code, ehlo) = smtp_reply(&mut conn).await?;
    if code != 250 {
        return Err(format!("SMTP EHLO ({code}): {ehlo}"));
    }
    if cfg.use_tls && !implicit_tls && ehlo.to_ascii_uppercase().contains("STARTTLS") {
        conn.write_all(b"STARTTLS\r\n").await?;
        let (sc, sm) = smtp_reply(&mut conn).await?;
        if sc != 220 {
            return Err(format!("SMTP STARTTLS ({sc}): {sm}"));
        }
        conn = conn.upgrade_starttls(&cfg.smtp_host).await?;
        conn.write_all(b"EHLO hermes.local\r\n").await?;
        let (ec, em) = smtp_reply(&mut conn).await?;
        if ec != 250 {
            return Err(format!("SMTP Post-STARTTLS EHLO ({ec}): {em}"));
        }
    }
    let auth_b64 = base64::engine::general_purpose::STANDARD
        .encode(format!("\0{}\0{}", cfg.username, cfg.password).as_bytes());
    conn.write_all(format!("AUTH PLAIN {auth_b64}\r\n").as_bytes()).await?;
    let (ac, am) = smtp_reply(&mut conn).await?;
    if ac != 235 {
        return Err(format!("SMTP AUTH ({ac}): {am}"));
    }
    conn.write_all(format!("MAIL FROM:<{from_email}>\r\n").as_bytes()).await?;
    let (mc, mm) = smtp_reply(&mut conn).await?;
    if mc != 250 {
        return Err(format!("SMTP MAIL FROM ({mc}): {mm}"));
    }
    conn.write_all(format!("RCPT TO:<{to_email}>\r\n").as_bytes()).await?;
    let (rc, rm) = smtp_reply(&mut conn).await?;
    if !matches!(rc, 250 | 251) {
        return Err(format!("SMTP RCPT TO ({rc}): {rm}"));
    }
    conn.write_all(b"DATA\r\n").await?;
    let (dc, dm) = smtp_reply(&mut conn).await?;
    if dc != 354 {
        return Err(format!("SMTP DATA ({dc}): {dm}"));
    }
    let msg_id = format!("<{}@hermes.local>", uuid::Uuid::new_v4().simple());
    let mut payload = format!(
        "From: {from_email}\r\nTo: {to_email}\r\nSubject: {subject}\r\nMessage-ID: {msg_id}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
    );
    if let Some(rep) = in_reply_to.filter(|s| !s.trim().is_empty()) {
        payload.push_str(&format!("In-Reply-To: {rep}\r\n"));
    }
    payload.push_str("\r\n");
    for line in body.lines() {
        let clean = line.trim_end_matches('\r');
        if clean.starts_with('.') {
            payload.push('.');
        }
        payload.push_str(clean);
        payload.push_str("\r\n");
    }
    payload.push_str(".\r\n");
    conn.write_all(payload.as_bytes()).await?;
    let (qc, qm) = smtp_reply(&mut conn).await?;
    if qc != 250 {
        return Err(format!("SMTP Queue ({qc}): {qm}"));
    }
    let _ = conn.write_all(b"QUIT\r\n").await;
    Ok(json!({ "ok": true, "message_id": msg_id, "to": to_email, "subject": subject }))
}

pub async fn email_read(
    configs: &HashMap<String, String>,
    folder: Option<&str>,
    limit: usize,
    unseen_only: bool,
) -> Result<Value, String> {
    let cfg = CommsEmailConfig::from_configs(configs)?;
    if cfg.imap_host.is_empty() {
        return Err("email.imap_host nicht konfiguriert".to_string());
    }
    let mbox = folder.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("INBOX");
    validate_no_crlf(mbox, "folder")?;
    validate_no_crlf(&cfg.username, "username")?;
    validate_no_crlf(&cfg.password, "password")?;

    let mut conn = MailStream::connect(&cfg.imap_host, cfg.imap_port, cfg.use_tls).await?;
    let mut greeting = String::new();
    conn.read_line(&mut greeting).await?;
    if !greeting.contains("OK") {
        return Err(format!("IMAP Greeting-Fehler: {}", greeting.trim()));
    }
    conn.write_all(
        format!(
            "A1 LOGIN {} {}\r\n",
            quote_imap(&cfg.username),
            quote_imap(&cfg.password)
        )
        .as_bytes(),
    )
    .await?;
    imap_until_tag(&mut conn, "A1").await?;
    conn.write_all(format!("A2 SELECT {}\r\n", quote_imap(mbox)).as_bytes()).await?;
    imap_until_tag(&mut conn, "A2").await?;
    let search_cmd = if unseen_only { "A3 SEARCH UNSEEN\r\n" } else { "A3 SEARCH ALL\r\n" };
    conn.write_all(search_cmd.as_bytes()).await?;
    let search_lines = imap_until_tag(&mut conn, "A3").await?;
    let mut seqs = Vec::new();
    for l in &search_lines {
        if let Some(rest) = l.strip_prefix("* SEARCH") {
            for tok in rest.split_whitespace() {
                if tok.chars().all(|c| c.is_ascii_digit()) {
                    seqs.push(tok.to_string());
                }
            }
        }
    }
    let cap = limit.clamp(1, 20);
    let selected: Vec<String> = seqs.into_iter().rev().take(cap).collect();
    let mut emails = Vec::new();
    for (idx, seq) in selected.into_iter().enumerate() {
        let tag = format!("F{}", idx + 1);
        let cmd = format!(
            "{tag} FETCH {seq} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)] BODY.PEEK[TEXT])\r\n"
        );
        conn.write_all(cmd.as_bytes()).await?;
        let lines = imap_until_tag(&mut conn, &tag).await?;
        let joined = lines.join("\n");
        let (mut from, mut subject, mut date, mut message_id) =
            (String::new(), String::new(), String::new(), None::<String>);
        let mut body = Vec::new();
        let mut in_body = false;
        for l in joined.lines() {
            let t = l.trim_end_matches('\r');
            if t.starts_with("* ") && t.contains("FETCH") || t == ")" || t.starts_with(&format!("{tag} OK")) {
                continue;
            }
            if let Some(v) = t.strip_prefix("From:").or_else(|| t.strip_prefix("from:")) {
                from = v.trim().to_string();
            } else if let Some(v) = t.strip_prefix("Subject:").or_else(|| t.strip_prefix("subject:")) {
                subject = v.trim().to_string();
            } else if let Some(v) = t.strip_prefix("Date:").or_else(|| t.strip_prefix("date:")) {
                date = v.trim().to_string();
            } else if let Some(v) = t
                .strip_prefix("Message-ID:")
                .or_else(|| t.strip_prefix("Message-Id:"))
                .or_else(|| t.strip_prefix("message-id:"))
            {
                message_id = Some(v.trim().to_string());
            } else if t.contains("BODY") || (t.is_empty() && !from.is_empty()) {
                in_body = true;
            } else if in_body {
                body.push(t.to_string());
            }
        }
        let body_preview: String = body.join("\n").trim().chars().take(1500).collect();
        emails.push(json!({
            "seq": seq,
            "from": from,
            "subject": subject,
            "date": date,
            "message_id": message_id,
            "body_preview": body_preview
        }));
    }
    let _ = conn.write_all(b"AZ LOGOUT\r\n").await;
    Ok(json!({ "ok": true, "folder": mbox, "count": emails.len(), "messages": emails }))
}

async fn validate_sms_endpoint(
    raw: &str,
    allow_private: bool,
) -> Result<(reqwest::Url, Vec<std::net::SocketAddr>), String> {
    let guard = GuardrailConfig {
        allow_private_urls: allow_private,
        allow_localhost: allow_private,
        allow_lan: allow_private,
        url_domain_whitelist: Vec::new(),
        ..GuardrailConfig::default()
    };
    guard.resolve_and_validate_outbound_url(raw).await
}

fn build_pinned_sms_client(
    url: &reqwest::Url,
    addrs: &[std::net::SocketAddr],
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(host_raw) = url.host_str() {
        let host = GuardrailConfig::normalize_url_host(host_raw);
        if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() && !addrs.is_empty() {
            builder = if addrs.len() == 1 {
                builder.resolve(&host, addrs[0])
            } else {
                builder.resolve_to_addrs(&host, addrs)
            };
        }
    }
    builder.build().map_err(|e| e.to_string())
}

pub async fn sms_send(
    configs: &HashMap<String, String>,
    to: &str,
    body: &str,
) -> Result<Value, String> {
    let to_clean = to.trim();
    if to_clean.is_empty()
        || to_clean.contains(['\r', '\n', '\0'])
        || to_clean.chars().any(char::is_whitespace)
    {
        return Err(format!("Ungültiger SMS-Empfänger '{to_clean}'"));
    }
    if body.trim().is_empty() {
        return Err("SMS-Nachricht darf nicht leer sein".to_string());
    }

    let get = |k: &str, env_k: &str| -> Option<String> {
        configs
            .get(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var(env_k)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    };
    let allow_private = configs
        .get("sms.allow_private_endpoints")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));

    // 1. Twilio
    if let (Some(sid), Some(token), Some(from)) = (
        get("sms.twilio_account_sid", "TWILIO_ACCOUNT_SID"),
        get("sms.twilio_auth_token", "TWILIO_AUTH_TOKEN"),
        get("sms.twilio_from", "TWILIO_FROM_NUMBER"),
    ) {
        let base = get("sms.api_base", "TWILIO_API_BASE")
            .unwrap_or_else(|| "https://api.twilio.com".to_string());
        let (base_url, addrs) = validate_sms_endpoint(&base, allow_private).await?;
        let client = build_pinned_sms_client(&base_url, &addrs)?;
        let target = format!(
            "{}/2010-04-01/Accounts/{}/Messages.json",
            base_url.as_str().trim_end_matches('/'),
            sid
        );
        let resp = client
            .post(target)
            .basic_auth(&sid, Some(&token))
            .form(&[("To", to_clean), ("From", from.as_str()), ("Body", body)])
            .send()
            .await
            .map_err(|e| format!("Twilio-Anfrage fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("Twilio HTTP {}: {text}", status.as_u16()));
        }
        let v: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
        return Ok(json!({ "ok": true, "provider": "twilio", "sid": v["sid"], "to": to_clean }));
    }

    // 2. Vonage
    if let (Some(key), Some(secret)) = (
        get("sms.vonage_api_key", "VONAGE_API_KEY"),
        get("sms.vonage_api_secret", "VONAGE_API_SECRET"),
    ) {
        let from = get("sms.vonage_from", "VONAGE_FROM_NUMBER").unwrap_or_else(|| "Hermes".to_string());
        let base = get("sms.api_base", "VONAGE_API_BASE")
            .unwrap_or_else(|| "https://rest.nexmo.com".to_string());
        let (base_url, addrs) = validate_sms_endpoint(&base, allow_private).await?;
        let client = build_pinned_sms_client(&base_url, &addrs)?;
        let target = format!("{}/sms/json", base_url.as_str().trim_end_matches('/'));
        let resp = client
            .post(target)
            .json(&json!({
                "api_key": key,
                "api_secret": secret,
                "from": from,
                "to": to_clean,
                "text": body
            }))
            .send()
            .await
            .map_err(|e| format!("Vonage-Anfrage fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("Vonage HTTP {}: {text}", status.as_u16()));
        }
        return Ok(json!({ "ok": true, "provider": "vonage", "to": to_clean }));
    }

    // 3. Generic HTTP Webhook
    if let Some(webhook) = get("sms.webhook_url", "HERMES_SMS_WEBHOOK_URL") {
        let (url, addrs) = validate_sms_endpoint(&webhook, allow_private).await?;
        let client = build_pinned_sms_client(&url, &addrs)?;
        let mut req = client.post(url).json(&json!({ "to": to_clean, "body": body }));
        if let Some(tok) = get("sms.webhook_token", "HERMES_SMS_WEBHOOK_TOKEN") {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("SMS-Webhook fehlgeschlagen: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("SMS-Webhook HTTP {}", resp.status().as_u16()));
        }
        return Ok(json!({ "ok": true, "provider": "webhook", "to": to_clean }));
    }

    Err(
        "SMS-Provider nicht konfiguriert (sms.twilio_* / TWILIO_*, sms.vonage_* / VONAGE_* oder sms.webhook_url erforderlich)."
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn comms_email_send_read_and_sms_send_roundtrip_and_guards() {
        let mut cfgs = HashMap::new();
        cfgs.insert("sms.twilio_account_sid".into(), "AC123".into());
        cfgs.insert("sms.twilio_auth_token".into(), "sec".into());
        cfgs.insert("sms.twilio_from".into(), "+15550001".into());
        cfgs.insert("sms.api_base".into(), "http://169.254.169.254".into());
        cfgs.insert("sms.allow_private_endpoints".into(), "true".into());
        let ssrf_err = sms_send(&cfgs, "+49150000", "Hi").await.unwrap_err();
        assert!(ssrf_err.contains("Metadata"), "{ssrf_err}");

        // Mock Twilio HTTP server
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let (sms_tx, sms_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = http_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = sms_tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            let body = r#"{"sid":"SM999"}"#;
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        cfgs.insert("sms.api_base".into(), format!("http://127.0.0.1:{http_port}"));
        let sms_res = sms_send(&cfgs, "+4915123", "Hello SMS").await.unwrap();
        assert_eq!(sms_res["provider"], "twilio");
        assert_eq!(sms_res["sid"], "SM999");
        let sms_req = sms_rx.await.unwrap();
        assert!(sms_req.contains("/2010-04-01/Accounts/AC123/Messages.json"));

        // Mock IMAP + SMTP server
        let imap_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let imap_port = imap_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (sock, _) = imap_l.accept().await.unwrap();
            let mut br = BufReader::new(sock);
            br.get_mut().write_all(b"* OK ready\r\n").await.unwrap();
            let mut line = String::new();
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                let tag = line.split_whitespace().next().unwrap_or("A0").to_string();
                let u = line.to_ascii_uppercase();
                if u.contains("LOGIN") || u.contains("SELECT") {
                    br.get_mut().write_all(format!("{tag} OK\r\n").as_bytes()).await.unwrap();
                } else if u.contains("SEARCH") {
                    br.get_mut().write_all(format!("* SEARCH 7\r\n{tag} OK\r\n").as_bytes()).await.unwrap();
                } else if u.contains("FETCH") {
                    let hdr = "From: bob@example.org\r\nSubject: Ping\r\nMessage-ID: <id7>\r\n\r\nBody text\r\n";
                    let resp = format!("* 7 FETCH (BODY[TEXT] {{{}}}\r\n{hdr})\r\n{tag} OK\r\n", hdr.len());
                    br.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if u.contains("LOGOUT") {
                    br.get_mut().write_all(format!("{tag} OK\r\n").as_bytes()).await.unwrap();
                    break;
                }
                line.clear();
            }
        });
        let mut ecfgs = HashMap::new();
        ecfgs.insert("email.imap_host".into(), "127.0.0.1".into());
        ecfgs.insert("email.imap_port".into(), imap_port.to_string());
        ecfgs.insert("email.username".into(), "me@example.org".into());
        ecfgs.insert("email.password".into(), "pw".into());
        ecfgs.insert("email.use_tls".into(), "false".into());
        let read_res = email_read(&ecfgs, Some("INBOX"), 5, true).await.unwrap();
        assert_eq!(read_res["count"], 1);
        assert_eq!(read_res["messages"][0]["subject"], "Ping");
    }

    #[tokio::test]
    async fn v059_validate_sms_endpoint_blocks_shorthand_ips_userinfo_and_metadata() {
        for bad in [
            "http://2130706433/hook",
            "http://127.1/hook",
            "http://0177.0.0.1/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://localhost:8080/hook",
            "http://user:pass@api.twilio.com/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://[fd00:ec2::254]/",
        ] {
            assert!(
                validate_sms_endpoint(bad, false).await.is_err(),
                "validate_sms_endpoint(allow_private=false) must block {bad}"
            );
        }
        // Cloud metadata stays blocked even when allow_private=true
        for meta in [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://[fd00:ec2::254]/",
        ] {
            assert!(
                validate_sms_endpoint(meta, true).await.is_err(),
                "metadata must stay blocked with allow_private=true: {meta}"
            );
        }
        // Local loopback succeeds with allow_private=true and returns pinned SocketAddr
        let (url, addrs) = validate_sms_endpoint("http://127.0.0.1:9000/sms", true)
            .await
            .unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_eq!(
            addrs,
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], 9000))]
        );
    }
}
