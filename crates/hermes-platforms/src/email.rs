//! Nativer E-Mail-Adapter (IMAP4rev1 Polling + SMTP Submission über TCP / TLS / STARTTLS).
//!
//! Config-Keys: `email.enabled`, `email.imap_host`, `email.imap_port` (993),
//! `email.smtp_host`, `email.smtp_port` (587/465), `email.username` / `email.address`,
//! `email.password`, `email.use_tls` (true), `email.poll_interval_secs` (15).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::{PlatformAdapter, PlatformMessage};

#[derive(Debug, Clone)]
pub struct EmailConfig {
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub username: String,
    pub password: String,
    pub from_address: String,
    pub use_tls: bool,
    pub poll_interval_secs: u64,
    pub allowed_senders: Vec<String>,
}

impl EmailConfig {
    pub fn from_map(configs: &std::collections::HashMap<String, String>) -> Option<Self> {
        let get = |k: &str| {
            configs
                .get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let username = get("email.username").or_else(|| get("email.address"))?;
        let password = get("email.password")?;
        let imap_host = get("email.imap_host").unwrap_or_default();
        let smtp_host = get("email.smtp_host").unwrap_or_default();
        if imap_host.is_empty() && smtp_host.is_empty() {
            return None;
        }
        let imap_port = get("email.imap_port")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(993);
        let smtp_port = get("email.smtp_port")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(587);
        let use_tls = get("email.use_tls")
            .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "no"))
            .unwrap_or(true);
        let poll_interval_secs = get("email.poll_interval_secs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(15)
            .max(3);
        let from_address = get("email.address").unwrap_or_else(|| username.clone());
        let allowed_senders = crate::configured_allowlist_entries(configs, "email");
        Some(Self {
            imap_host,
            imap_port,
            smtp_host,
            smtp_port,
            username,
            password,
            from_address,
            use_tls,
            poll_interval_secs,
            allowed_senders,
        })
    }
}

pub struct EmailAdapter {
    cfg: EmailConfig,
}

pub fn validate_no_header_crlf(val: &str, field: &str) -> Result<(), String> {
    if val.contains(['\r', '\n', '\0']) {
        return Err(format!("Ungültiges Steuerzeichen (CR/LF/NUL) in E-Mail-Feld '{field}'"));
    }
    Ok(())
}

fn quote_imap_str(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Extrahiert eine kanonische E-Mail-Adresse (nutzt das *letzte* `<...>`-Paar zur
/// Abwehr von Display-Name-Spoofing wie `"admin@trusted.org <attacker@evil.com>"`).
pub fn extract_canonical_email_addr(addr: &str) -> Result<String, String> {
    let trimmed = addr.trim();
    validate_no_header_crlf(trimmed, "address")?;
    let email = if let (Some(l), Some(r)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if r <= l || !trimmed[r + 1..].trim().is_empty() {
            return Err(format!("Ungültige E-Mail-Adresse '{trimmed}'"));
        }
        trimmed[l + 1..r].trim()
    } else if trimmed.contains('<') || trimmed.contains('>') {
        return Err(format!("Ungültige E-Mail-Adresse '{trimmed}'"));
    } else {
        trimmed
    };
    let Some((local, domain)) = email.split_once('@') else {
        return Err(format!("Ungültige E-Mail-Adresse '{trimmed}'"));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || email.chars().any(char::is_whitespace)
    {
        return Err(format!("Ungültige E-Mail-Adresse '{trimmed}'"));
    }
    Ok(email.to_string())
}

fn format_smtp_addr(addr: &str) -> Result<String, String> {
    extract_canonical_email_addr(addr)
}

enum MailConn {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<tokio_native_tls::TlsStream<TcpStream>>>),
}

impl MailConn {
    async fn connect(host: &str, port: u16, tls: bool) -> Result<Self, String> {
        let tcp = tokio::time::timeout(
            Duration::from_secs(15),
            TcpStream::connect((host, port)),
        )
        .await
        .map_err(|_| format!("Timeout bei Verbindung zu {host}:{port}"))?
        .map_err(|e| format!("TCP-Verbindung zu {host}:{port} fehlgeschlagen: {e}"))?;
        if tls {
            let connector = native_tls::TlsConnector::new()
                .map_err(|e| format!("TLS-Init fehlgeschlagen: {e}"))?;
            let async_conn = tokio_native_tls::TlsConnector::from(connector);
            let stream = async_conn
                .connect(host, tcp)
                .await
                .map_err(|e| format!("TLS-Handshake mit {host}:{port} fehlgeschlagen: {e}"))?;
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
        async fn write_flush<S: AsyncRead + AsyncWrite + Unpin>(
            s: &mut BufReader<S>,
            d: &[u8],
        ) -> Result<(), String> {
            s.get_mut().write_all(d).await.map_err(|e| e.to_string())?;
            s.get_mut().flush().await.map_err(|e| e.to_string())
        }
        match self {
            Self::Plain(r) => write_flush(r, data).await,
            Self::Tls(r) => write_flush(r, data).await,
        }
    }

    async fn upgrade_starttls(self, host: &str) -> Result<Self, String> {
        match self {
            Self::Plain(r) => {
                let tcp = r.into_inner();
                let connector = native_tls::TlsConnector::new()
                    .map_err(|e| format!("STARTTLS-Init fehlgeschlagen: {e}"))?;
                let async_conn = tokio_native_tls::TlsConnector::from(connector);
                let stream = async_conn
                    .connect(host, tcp)
                    .await
                    .map_err(|e| format!("STARTTLS-Handshake fehlgeschlagen: {e}"))?;
                Ok(Self::Tls(Box::new(BufReader::new(stream))))
            }
            tls => Ok(tls),
        }
    }
}

async fn read_smtp_reply(conn: &mut MailConn) -> Result<(u16, String), String> {
    let mut full = String::new();
    let mut line = String::new();
    let mut code = 0u16;
    loop {
        let n = conn.read_line(&mut line).await?;
        if n == 0 {
            return Err("SMTP-Verbindung unerwartet geschlossen".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.len() >= 3 && let Ok(c) = trimmed[..3].parse::<u16>() {
            code = c;
        }
        full.push_str(trimmed);
        full.push('\n');
        if trimmed.as_bytes().get(3) == Some(&b'-') {
            continue;
        }
        break;
    }
    Ok((code, full))
}

async fn read_imap_until_tag(conn: &mut MailConn, tag: &str) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let ok_prefix = format!("{tag} OK");
    let no_prefix = format!("{tag} NO");
    let bad_prefix = format!("{tag} BAD");
    loop {
        let n = conn.read_line(&mut line).await?;
        if n == 0 {
            return Err("IMAP-Verbindung unerwartet geschlossen".to_string());
        }
        let mut combined = line.trim_end_matches(['\r', '\n']).to_string();
        // Falls Zeile ein IMAP-Literal `{N}` enthält, genau N Bytes nachlesen.
        if let Some(open) = combined.rfind('{')
            && combined.ends_with('}')
            && let Ok(lit_len) = combined[open + 1..combined.len() - 1].parse::<usize>()
            && lit_len <= 2 * 1024 * 1024
        {
            let mut lit_buf = vec![0u8; lit_len];
            conn.read_exact(&mut lit_buf).await?;
            combined.push('\n');
            combined.push_str(&String::from_utf8_lossy(&lit_buf));
            // Trailing line after literal
            let _ = conn.read_line(&mut line).await;
        }
        let is_done_ok = combined.starts_with(&ok_prefix);
        let is_err = combined.starts_with(&no_prefix) || combined.starts_with(&bad_prefix);
        lines.push(combined);
        if is_done_ok {
            return Ok(lines);
        }
        if is_err {
            return Err(format!(
                "IMAP-Fehler ({tag}): {}",
                lines.last().cloned().unwrap_or_default()
            ));
        }
    }
}

#[derive(Debug, Default)]
struct ParsedEmail {
    from: String,
    subject: String,
    msg_id: Option<String>,
    auto_submitted: Option<String>,
    precedence: Option<String>,
    list_id: Option<String>,
    x_autoresponse_suppress: Option<String>,
    body: String,
}

fn parse_email_headers_and_body(raw_lines: &[String]) -> ParsedEmail {
    let joined = raw_lines.join("\n");
    let mut parsed = ParsedEmail::default();
    let mut body_parts = Vec::new();
    let mut in_body = false;

    for line in joined.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("* ") && trimmed.contains("FETCH") {
            continue;
        }
        if trimmed == ")" || (trimmed.starts_with('A') && trimmed.contains(" OK ")) {
            continue;
        }
        if trimmed.contains("BODY[TEXT]") {
            in_body = true;
            continue;
        }
        if !in_body {
            if trimmed.is_empty() && !parsed.from.is_empty() {
                in_body = true;
                continue;
            }
            if let Some((name, val)) = trimmed.split_once(':') {
                let key = name.trim().to_ascii_lowercase();
                let value = val.trim().to_string();
                match key.as_str() {
                    "from" => parsed.from = value,
                    "subject" => parsed.subject = value,
                    "message-id" => parsed.msg_id = Some(value),
                    "auto-submitted" => parsed.auto_submitted = Some(value),
                    "precedence" => parsed.precedence = Some(value),
                    "list-id" => parsed.list_id = Some(value),
                    "x-auto-response-suppress" | "x-autoresponse-suppress" => {
                        parsed.x_autoresponse_suppress = Some(value);
                    }
                    _ => {}
                }
            }
        } else {
            body_parts.push(trimmed.to_string());
        }
    }
    parsed.body = body_parts.join("\n").trim().to_string();
    parsed
}

#[allow(dead_code)]
fn extract_email_headers_and_body(raw_lines: &[String]) -> (String, String, Option<String>, String) {
    let p = parse_email_headers_and_body(raw_lines);
    (p.from, p.subject, p.msg_id, p.body)
}

fn is_automated_or_bulk_email(sender: &str, parsed: &ParsedEmail) -> bool {
    if let Some(auto) = parsed.auto_submitted.as_deref()
        && !auto.trim().is_empty()
        && !auto.trim().eq_ignore_ascii_case("no")
    {
        return true;
    }
    if let Some(prec) = parsed.precedence.as_deref() {
        let p = prec.trim().to_ascii_lowercase();
        if matches!(p.as_str(), "bulk" | "junk" | "list") {
            return true;
        }
    }
    if let Some(lid) = parsed.list_id.as_deref()
        && !lid.trim().is_empty()
    {
        return true;
    }
    if let Some(sup) = parsed.x_autoresponse_suppress.as_deref() {
        let s = sup.trim().to_ascii_lowercase();
        if !s.is_empty() && s != "none" && s != "0" {
            return true;
        }
    }
    let local = sender
        .split('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    local == "mailer-daemon"
        || local == "postmaster"
        || local == "noreply"
        || local == "no-reply"
        || local.starts_with("noreply+")
        || local.starts_with("no-reply+")
        || local.starts_with("bounce+")
        || local == "bounces"
}

impl EmailAdapter {
    pub fn new(cfg: EmailConfig) -> Self {
        Self { cfg }
    }

    pub async fn send_email(
        &self,
        to: &str,
        subject: &str,
        body: &str,
        in_reply_to: Option<&str>,
    ) -> Result<String, String> {
        if self.cfg.smtp_host.is_empty() {
            return Err("email.smtp_host nicht konfiguriert".to_string());
        }
        validate_no_header_crlf(subject, "subject")?;
        let from_email = format_smtp_addr(&self.cfg.from_address)?;
        let to_email = format_smtp_addr(to)?;
        if let Some(r) = in_reply_to {
            validate_no_header_crlf(r, "in_reply_to")?;
        }

        let implicit_tls = self.cfg.use_tls && self.cfg.smtp_port == 465;
        let mut conn = MailConn::connect(&self.cfg.smtp_host, self.cfg.smtp_port, implicit_tls).await?;
        let (code, msg) = read_smtp_reply(&mut conn).await?;
        if code != 220 {
            return Err(format!("SMTP Greeting-Fehler ({code}): {msg}"));
        }

        conn.write_all(b"EHLO hermes.local\r\n").await?;
        let (code, ehlo_resp) = read_smtp_reply(&mut conn).await?;
        if code != 250 {
            return Err(format!("SMTP EHLO-Fehler ({code}): {ehlo_resp}"));
        }

        if self.cfg.use_tls && !implicit_tls && ehlo_resp.to_ascii_uppercase().contains("STARTTLS") {
            conn.write_all(b"STARTTLS\r\n").await?;
            let (scode, smsg) = read_smtp_reply(&mut conn).await?;
            if scode != 220 {
                return Err(format!("SMTP STARTTLS-Fehler ({scode}): {smsg}"));
            }
            conn = conn.upgrade_starttls(&self.cfg.smtp_host).await?;
            conn.write_all(b"EHLO hermes.local\r\n").await?;
            let (ecode, emsg) = read_smtp_reply(&mut conn).await?;
            if ecode != 250 {
                return Err(format!("SMTP Post-STARTTLS EHLO-Fehler ({ecode}): {emsg}"));
            }
        }

        // AUTH PLAIN: \0user\0pass
        let auth_raw = format!("\0{}\0{}", self.cfg.username, self.cfg.password);
        let auth_b64 = base64::engine::general_purpose::STANDARD.encode(auth_raw.as_bytes());
        conn.write_all(format!("AUTH PLAIN {auth_b64}\r\n").as_bytes()).await?;
        let (acode, amsg) = read_smtp_reply(&mut conn).await?;
        if acode != 235 {
            return Err(format!("SMTP AUTH-Fehler ({acode}): {amsg}"));
        }

        conn.write_all(format!("MAIL FROM:<{from_email}>\r\n").as_bytes()).await?;
        let (mcode, mmsg) = read_smtp_reply(&mut conn).await?;
        if mcode != 250 {
            return Err(format!("SMTP MAIL FROM-Fehler ({mcode}): {mmsg}"));
        }

        conn.write_all(format!("RCPT TO:<{to_email}>\r\n").as_bytes()).await?;
        let (rcode, rmsg) = read_smtp_reply(&mut conn).await?;
        if !matches!(rcode, 250 | 251) {
            return Err(format!("SMTP RCPT TO-Fehler ({rcode}): {rmsg}"));
        }

        conn.write_all(b"DATA\r\n").await?;
        let (dcode, dmsg) = read_smtp_reply(&mut conn).await?;
        if dcode != 354 {
            return Err(format!("SMTP DATA-Fehler ({dcode}): {dmsg}"));
        }

        let msg_id = format!("<{}@hermes.local>", uuid::Uuid::new_v4().simple());
        let mut payload = format!(
            "From: {from_email}\r\nTo: {to_email}\r\nSubject: {subject}\r\nMessage-ID: {msg_id}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
        );
        if let Some(reply_id) = in_reply_to.filter(|s| !s.trim().is_empty()) {
            payload.push_str(&format!("In-Reply-To: {reply_id}\r\n"));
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
        let (qcode, qmsg) = read_smtp_reply(&mut conn).await?;
        if qcode != 250 {
            return Err(format!("SMTP Send-Abschlussfehler ({qcode}): {qmsg}"));
        }
        let _ = conn.write_all(b"QUIT\r\n").await;
        Ok(msg_id)
    }

    pub async fn fetch_unseen(&self, limit: usize) -> Result<Vec<PlatformMessage>, String> {
        if self.cfg.imap_host.is_empty() {
            return Err("email.imap_host nicht konfiguriert".to_string());
        }
        validate_no_header_crlf(&self.cfg.username, "username")?;
        validate_no_header_crlf(&self.cfg.password, "password")?;

        let mut conn = MailConn::connect(&self.cfg.imap_host, self.cfg.imap_port, self.cfg.use_tls).await?;
        let mut greeting = String::new();
        conn.read_line(&mut greeting).await?;
        if !greeting.contains("OK") {
            return Err(format!("IMAP Greeting-Fehler: {}", greeting.trim()));
        }

        let login_cmd = format!(
            "A1 LOGIN {} {}\r\n",
            quote_imap_str(&self.cfg.username),
            quote_imap_str(&self.cfg.password)
        );
        conn.write_all(login_cmd.as_bytes()).await?;
        read_imap_until_tag(&mut conn, "A1").await?;

        conn.write_all(b"A2 SELECT INBOX\r\n").await?;
        read_imap_until_tag(&mut conn, "A2").await?;

        conn.write_all(b"A3 SEARCH UNSEEN\r\n").await?;
        let search_lines = read_imap_until_tag(&mut conn, "A3").await?;
        let mut seqs: Vec<String> = Vec::new();
        for l in &search_lines {
            if let Some(rest) = l.strip_prefix("* SEARCH") {
                for tok in rest.split_whitespace() {
                    if tok.chars().all(|c| c.is_ascii_digit()) {
                        seqs.push(tok.to_string());
                    }
                }
            }
        }
        if seqs.is_empty() {
            let _ = conn.write_all(b"A4 LOGOUT\r\n").await;
            return Ok(Vec::new());
        }

        let mut out = Vec::new();
        for (idx, seq) in seqs.into_iter().take(limit.max(1)).enumerate() {
            let tag = format!("F{}", idx + 1);
            let cmd = format!(
                "{tag} FETCH {seq} (BODY[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID AUTO-SUBMITTED PRECEDENCE LIST-ID X-AUTO-RESPONSE-SUPPRESS X-AUTORESPONSE-SUPPRESS)] BODY[TEXT])\r\n"
            );
            conn.write_all(cmd.as_bytes()).await?;
            let fetch_lines = read_imap_until_tag(&mut conn, &tag).await?;
            let parsed = parse_email_headers_and_body(&fetch_lines);
            let Ok(sender) = extract_canonical_email_addr(&parsed.from) else {
                tracing::debug!("email: malformierter From-Header verworfen: {:?}", parsed.from);
                continue;
            };
            let own_from = extract_canonical_email_addr(&self.cfg.from_address).ok();
            let own_user = extract_canonical_email_addr(&self.cfg.username).ok();
            if own_from
                .as_deref()
                .is_some_and(|o| o.eq_ignore_ascii_case(&sender))
                || own_user
                    .as_deref()
                    .is_some_and(|o| o.eq_ignore_ascii_case(&sender))
            {
                continue;
            }
            if is_automated_or_bulk_email(&sender, &parsed) {
                tracing::debug!("email: Auto-/Bulk-Mail von {sender} verworfen");
                continue;
            }
            if !self.cfg.allowed_senders.is_empty()
                && !self.cfg.allowed_senders.iter().any(|allowed| {
                    extract_canonical_email_addr(allowed)
                        .ok()
                        .as_deref()
                        .unwrap_or(allowed.trim())
                        .eq_ignore_ascii_case(&sender)
                })
            {
                tracing::info!("email: Absender {sender} nicht in allowed_senders");
                continue;
            }
            let subject = parsed.subject;
            let msg_id = parsed.msg_id;
            let body = parsed.body;
            {
                let text = if subject.is_empty() {
                    body
                } else {
                    format!("Subject: {subject}\n\n{body}")
                };
                out.push(PlatformMessage {
                    platform: "email".to_string(),
                    chat_id: sender.clone(),
                    user_id: sender,
                    username: None,
                    text,
                    reply_to_message_id: msg_id,
                    timestamp: chrono::Utc::now().timestamp() as f64,
                });
            }
        }
        let _ = conn.write_all(b"AZ LOGOUT\r\n").await;
        Ok(out)
    }
}

#[async_trait]
impl PlatformAdapter for EmailAdapter {
    fn name(&self) -> &'static str {
        "email"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            match self.fetch_unseen(20).await {
                Ok(msgs) => {
                    for pm in msgs {
                        let _ = inbound.send(pm);
                    }
                }
                Err(e) => tracing::warn!("email IMAP poll Fehler: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(self.cfg.poll_interval_secs)).await;
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let (to, subject) = match chat_id.split_once("::") {
            Some((addr, subj)) if !subj.trim().is_empty() => (addr.trim(), subj.trim()),
            _ => (chat_id.trim(), "Hermes Antwort"),
        };
        self.send_email(to, subject, content, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn email_smtp_and_imap_roundtrip_and_crlf_block() {
        let cfg_err = EmailConfig {
            imap_host: "127.0.0.1".into(),
            imap_port: 1143,
            smtp_host: "127.0.0.1".into(),
            smtp_port: 1025,
            username: "bot@example.com".into(),
            password: "secret".into(),
            from_address: "bot@example.com".into(),
            use_tls: false,
            poll_interval_secs: 15,
            allowed_senders: vec![],
        };
        let adapter_err = EmailAdapter::new(cfg_err);
        let inj = adapter_err
            .send_email("user@example.com", "Hi\r\nBcc: evil@attacker.tld", "Body", None)
            .await
            .unwrap_err();
        assert!(inj.contains("Steuerzeichen"), "{inj}");

        // Mock IMAP server
        let imap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let imap_port = imap_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (sock, _) = imap_listener.accept().await.unwrap();
            let mut br = BufReader::new(sock);
            br.get_mut().write_all(b"* OK IMAP4rev1 mock ready\r\n").await.unwrap();
            let mut line = String::new();
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                let tag = line.split_whitespace().next().unwrap_or("A0").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains("LOGIN") {
                    br.get_mut().write_all(format!("{tag} OK Logged in\r\n").as_bytes()).await.unwrap();
                } else if upper.contains("SELECT") {
                    br.get_mut().write_all(format!("* 1 EXISTS\r\n{tag} OK Selected\r\n").as_bytes()).await.unwrap();
                } else if upper.contains("SEARCH") {
                    br.get_mut().write_all(format!("* SEARCH 1\r\n{tag} OK Search done\r\n").as_bytes()).await.unwrap();
                } else if upper.contains("FETCH") {
                    let hdr = "From: Alice <alice@example.com>\r\nSubject: Status\r\nMessage-ID: <m1@example.com>\r\n\r\n";
                    let txt = "Wie ist der Stand?\r\n";
                    let resp = format!(
                        "* 1 FETCH (BODY[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID)] {{{}}}\r\n{hdr}BODY[TEXT] {{{}}}\r\n{txt})\r\n{tag} OK Fetch done\r\n",
                        hdr.len(),
                        txt.len()
                    );
                    br.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if upper.contains("LOGOUT") {
                    br.get_mut().write_all(format!("* BYE\r\n{tag} OK Logout\r\n").as_bytes()).await.unwrap();
                    break;
                }
                line.clear();
            }
        });

        // Mock SMTP server
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_port = smtp_listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (sock, _) = smtp_listener.accept().await.unwrap();
            let mut br = BufReader::new(sock);
            br.get_mut().write_all(b"220 mock-smtp ready\r\n").await.unwrap();
            let mut transcript = String::new();
            let mut line = String::new();
            let mut in_data = false;
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                transcript.push_str(&line);
                if in_data {
                    if line.trim_end_matches(['\r', '\n']) == "." {
                        in_data = false;
                        br.get_mut().write_all(b"250 2.0.0 Queued\r\n").await.unwrap();
                    }
                } else {
                    let upper = line.to_ascii_uppercase();
                    if upper.starts_with("EHLO") {
                        br.get_mut().write_all(b"250-mock-smtp\r\n250 AUTH PLAIN\r\n").await.unwrap();
                    } else if upper.starts_with("AUTH PLAIN") {
                        br.get_mut().write_all(b"235 Authentication successful\r\n").await.unwrap();
                    } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                        br.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    } else if upper.starts_with("DATA") {
                        in_data = true;
                        br.get_mut().write_all(b"354 Start mail input\r\n").await.unwrap();
                    } else if upper.starts_with("QUIT") {
                        br.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                        break;
                    }
                }
                line.clear();
            }
            let _ = tx.send(transcript);
        });

        let adapter = EmailAdapter::new(EmailConfig {
            imap_host: "127.0.0.1".into(),
            imap_port,
            smtp_host: "127.0.0.1".into(),
            smtp_port,
            username: "bot@example.com".into(),
            password: "secret".into(),
            from_address: "bot@example.com".into(),
            use_tls: false,
            poll_interval_secs: 15,
            allowed_senders: vec![],
        });
        let unseen = adapter.fetch_unseen(5).await.unwrap();
        assert_eq!(unseen.len(), 1);
        assert_eq!(unseen[0].chat_id, "alice@example.com");
        assert!(unseen[0].text.contains("Subject: Status"));
        assert!(unseen[0].text.contains("Wie ist der Stand?"));

        let sent_id = adapter
            .send("alice@example.com::Re: Status", "Alles gruen.\n.dot line test")
            .await
            .unwrap();
        assert!(sent_id.starts_with('<'));
        let transcript = rx.await.unwrap();
        assert!(transcript.contains("MAIL FROM:<bot@example.com>"));
        assert!(transcript.contains("RCPT TO:<alice@example.com>"));
        assert!(transcript.contains("..dot line test"));
    }

    #[test]
    fn email_extract_canonical_addr_blocks_display_spoofing_and_malformed() {
        assert_eq!(
            extract_canonical_email_addr("\"admin@trusted.org\" <attacker@evil.com>").unwrap(),
            "attacker@evil.com"
        );
        assert_eq!(
            extract_canonical_email_addr("admin@trusted.org <attacker@evil.com>").unwrap(),
            "attacker@evil.com"
        );
        assert!(extract_canonical_email_addr("<trusted@example.com> evil").is_err());
        assert!(extract_canonical_email_addr("no-at-sign").is_err());
        assert!(extract_canonical_email_addr("user@nodot").is_err());
        assert!(extract_canonical_email_addr("evil\r\nBcc: a@b.com <u@ex.com>").is_err());
        assert!(extract_canonical_email_addr("Alice <unclosed@example.com").is_err());
    }

    #[test]
    fn email_config_from_map_reads_allowed_senders_aliases() {
        let mut map = std::collections::HashMap::new();
        map.insert("email.imap_host".into(), "imap.ex.com".into());
        map.insert("email.smtp_host".into(), "smtp.ex.com".into());
        map.insert("email.username".into(), "bot@ex.com".into());
        map.insert("email.password".into(), "pw".into());
        map.insert("email.allowed_senders".into(), "alice@ex.com".into());
        map.insert("messaging.email.allowlist".into(), "bob@ex.com".into());
        let cfg = EmailConfig::from_map(&map).unwrap();
        assert!(cfg.allowed_senders.contains(&"alice@ex.com".to_string()));
        assert!(cfg.allowed_senders.contains(&"bob@ex.com".to_string()));
    }

    async fn run_mock_imap_fetch_case(fetch_messages: Vec<String>, cfg: EmailConfig) -> Vec<PlatformMessage> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = fetch_messages.len();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut br = BufReader::new(sock);
            br.get_mut().write_all(b"* OK ready\r\n").await.unwrap();
            let mut line = String::new();
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                let tag = line.split_whitespace().next().unwrap_or("A0").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains("LOGIN") || upper.contains("SELECT") {
                    br.get_mut().write_all(format!("{tag} OK done\r\n").as_bytes()).await.unwrap();
                } else if upper.contains("SEARCH") {
                    let seqs: String = (1..=count).map(|i| i.to_string()).collect::<Vec<_>>().join(" ");
                    br.get_mut().write_all(format!("* SEARCH {seqs}\r\n{tag} OK\r\n").as_bytes()).await.unwrap();
                } else if upper.contains("FETCH ") {
                    let seq: usize = line.split_whitespace().nth(2).and_then(|s| s.parse().ok()).unwrap_or(1);
                    let hdr = &fetch_messages[seq - 1];
                    let txt = "Body text\r\n";
                    let resp = format!(
                        "* {seq} FETCH (BODY[HEADER.FIELDS (...)] {{{}}}\r\n{hdr}BODY[TEXT] {{{}}}\r\n{txt})\r\n{tag} OK\r\n",
                        hdr.len(),
                        txt.len()
                    );
                    br.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if upper.contains("LOGOUT") {
                    br.get_mut().write_all(format!("{tag} OK Bye\r\n").as_bytes()).await.unwrap();
                    break;
                }
                line.clear();
            }
        });
        let mut c = cfg;
        c.imap_port = port;
        EmailAdapter::new(c).fetch_unseen(20).await.unwrap()
    }

    #[tokio::test]
    async fn email_imap_drops_malformed_self_bulk_auto_submitted_daemon_and_unlisted() {
        let msgs = vec![
            // 1. Malformed From (no @, no raw fallback!)
            "From: malformed-sender\r\nSubject: Bad\r\n\r\n".into(),
            // 2. Self mail
            "From: Bot <bot@ex.com>\r\nSubject: Self\r\n\r\n".into(),
            // 3. Auto-Submitted
            "From: alice@ex.com\r\nAuto-Submitted: auto-replied\r\nSubject: OOO\r\n\r\n".into(),
            // 4. Precedence: bulk
            "From: alice@ex.com\r\nPrecedence: bulk\r\nSubject: Newsletter\r\n\r\n".into(),
            // 5. List-Id
            "From: alice@ex.com\r\nList-Id: <list.ex.com>\r\nSubject: List\r\n\r\n".into(),
            // 6. X-Auto-Response-Suppress
            "From: alice@ex.com\r\nX-Auto-Response-Suppress: OOF\r\nSubject: OOF\r\n\r\n".into(),
            // 7. mailer-daemon / noreply
            "From: MAILER-DAEMON@ex.com\r\nSubject: Bounce\r\n\r\n".into(),
            "From: noreply@ex.com\r\nSubject: Automated\r\n\r\n".into(),
            // 8. Spoofed display name trying to pose as alice@ex.com
            "From: \"alice@ex.com\" <mallory@evil.com>\r\nSubject: Spoof\r\n\r\n".into(),
            // 9. Legitimate allowlisted human email (with Auto-Submitted: no)
            "From: Alice <alice@ex.com>\r\nAuto-Submitted: no\r\nSubject: Real Question\r\nMessage-ID: <ok1@ex.com>\r\n\r\n".into(),
        ];
        let res = run_mock_imap_fetch_case(
            msgs,
            EmailConfig {
                imap_host: "127.0.0.1".into(),
                imap_port: 0,
                smtp_host: "127.0.0.1".into(),
                smtp_port: 1,
                username: "bot-auth@ex.com".into(),
                password: "pw".into(),
                from_address: "bot@ex.com".into(),
                use_tls: false,
                poll_interval_secs: 15,
                allowed_senders: vec!["alice@ex.com".into()],
            },
        )
        .await;
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].user_id, "alice@ex.com");
        assert!(res[0].text.contains("Real Question"));
        assert_eq!(res[0].reply_to_message_id.as_deref(), Some("<ok1@ex.com>"));
    }

    #[tokio::test]
    async fn email_bot_runner_pairing_causes_zero_smtp_backscatter_unless_opted_in() {
        struct CountingEmailAdapter {
            sent: Arc<std::sync::Mutex<Vec<(String, String)>>>,
        }
        #[async_trait]
        impl PlatformAdapter for CountingEmailAdapter {
            fn name(&self) -> &'static str { "email" }
            async fn run(self: Arc<Self>, _: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
                std::future::pending::<()>().await;
            }
            async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
                self.sent.lock().unwrap().push((chat_id.into(), content.into()));
                Ok("ok".into())
            }
        }

        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = Arc::new(hermes_agent::AgentLoop::new(Arc::clone(&db)));
        let runner = Arc::new(crate::BotRunner::new(Arc::clone(&db), agent));
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        runner.add_adapter(Arc::new(CountingEmailAdapter { sent: Arc::clone(&sent) }));
        let handles = runner.start();

        // 1. Default (`email.pairing_reply` unset): creates pairing code in DB but sends 0 emails (no backscatter!)
        runner.push_message(PlatformMessage {
            platform: "email".into(),
            chat_id: "stranger@spammer.tld".into(),
            user_id: "stranger@spammer.tld".into(),
            username: None,
            text: "Buy cheap meds".into(),
            reply_to_message_id: None,
            timestamp: 1.0,
        });
        let mut got_pairing = false;
        for _ in 0..80 {
            if !db.list_pending_pairings(Some("email")).unwrap().is_empty() {
                got_pairing = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(got_pairing, "pairing code must still be created");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(sent.lock().unwrap().is_empty(), "zero SMTP backscatter by default");

        // 2. Explicit opt-in `email.pairing_reply = true` sends pairing email
        db.set_config("email.pairing_reply", "true").unwrap();
        runner.push_message(PlatformMessage {
            platform: "email".into(),
            chat_id: "user2@example.org".into(),
            user_id: "user2@example.org".into(),
            username: None,
            text: "Hello".into(),
            reply_to_message_id: None,
            timestamp: 2.0,
        });
        let mut sent_reply = false;
        for _ in 0..80 {
            if sent.lock().unwrap().iter().any(|(to, _)| to == "user2@example.org") {
                sent_reply = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(sent_reply);
        for h in handles {
            h.abort();
        }
    }

    #[test]
    fn email_parse_headers_handles_case_insensitivity() {
        let lines = vec![
            "from: Alice <alice@ex.com>".to_string(),
            "SUBJECT: Mixed Case".to_string(),
            "message-id: <mc1@ex.com>".to_string(),
            "auto-submitted: auto-generated".to_string(),
            "".to_string(),
            "Payload line".to_string(),
        ];
        let parsed = parse_email_headers_and_body(&lines);
        assert_eq!(parsed.from, "Alice <alice@ex.com>");
        assert_eq!(parsed.subject, "Mixed Case");
        assert_eq!(parsed.msg_id.as_deref(), Some("<mc1@ex.com>"));
        assert!(is_automated_or_bulk_email("alice@ex.com", &parsed));
    }

    #[tokio::test]
    async fn email_send_rejects_crlf_in_recipient_and_missing_smtp_host() {
        let adapter = EmailAdapter::new(EmailConfig {
            imap_host: "127.0.0.1".into(),
            imap_port: 143,
            smtp_host: "".into(),
            smtp_port: 587,
            username: "bot@ex.com".into(),
            password: "pw".into(),
            from_address: "bot@ex.com".into(),
            use_tls: false,
            poll_interval_secs: 15,
            allowed_senders: vec![],
        });
        assert!(adapter.send_email("u@ex.com", "Subj", "Hi", None).await.unwrap_err().contains("smtp_host"));

        let adapter2 = EmailAdapter::new(EmailConfig {
            imap_host: "127.0.0.1".into(),
            imap_port: 143,
            smtp_host: "127.0.0.1".into(),
            smtp_port: 1025,
            username: "bot@ex.com".into(),
            password: "pw".into(),
            from_address: "bot@ex.com".into(),
            use_tls: false,
            poll_interval_secs: 15,
            allowed_senders: vec![],
        });
        assert!(adapter2.send_email("u@ex.com\r\nRcpt: x@y.z", "Subj", "Hi", None).await.is_err());
        assert!(adapter2.send_email("u@ex.com", "Subj", "Hi", Some("<id>\nX-Evil: 1")).await.is_err());
    }

    #[test]
    fn email_extract_legacy_tuple_helper_delegates_to_structured_parser() {
        let lines = vec![
            "From: Bob <bob@ex.com>".to_string(),
            "Subject: Hello".to_string(),
            "".to_string(),
            "Line 1".to_string(),
        ];
        let (f, s, m, b) = extract_email_headers_and_body(&lines);
        assert_eq!(f, "Bob <bob@ex.com>");
        assert_eq!(s, "Hello");
        assert!(m.is_none());
        assert_eq!(b, "Line 1");
    }

    #[test]
    fn email_sender_authorization_is_case_insensitive_and_rejects_spoofed_username() {
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.set_config("email.allowed_senders", "Alice@Example.com").unwrap();
        assert!(crate::is_platform_sender_authorized(&db, "email", "alice@example.com", None));
        assert!(!crate::is_platform_sender_authorized(&db, "email", "evil@attacker.tld", Some("Alice@Example.com")));
    }
}
