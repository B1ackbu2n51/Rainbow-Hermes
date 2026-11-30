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

fn format_smtp_addr(addr: &str) -> Result<String, String> {
    let trimmed = addr.trim();
    validate_no_header_crlf(trimmed, "address")?;
    let email = if let (Some(l), Some(r)) = (trimmed.find('<'), trimmed.rfind('>'))
        && r > l
    {
        trimmed[l + 1..r].trim()
    } else {
        trimmed
    };
    if email.is_empty() || !email.contains('@') || email.chars().any(char::is_whitespace) {
        return Err(format!("Ungültige E-Mail-Adresse '{trimmed}'"));
    }
    Ok(email.to_string())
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

fn extract_email_headers_and_body(raw_lines: &[String]) -> (String, String, Option<String>, String) {
    let joined = raw_lines.join("\n");
    let mut from = String::new();
    let mut subject = String::new();
    let mut msg_id = None;
    let mut body_parts = Vec::new();
    let mut in_body = false;

    for line in joined.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("* ") && trimmed.contains("FETCH") {
            continue;
        }
        if trimmed == ")" || trimmed.starts_with("A") && trimmed.contains(" OK ") {
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("From:").or_else(|| trimmed.strip_prefix("from:")) {
            from = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("Subject:").or_else(|| trimmed.strip_prefix("subject:")) {
            subject = v.trim().to_string();
        } else if let Some(v) = trimmed
            .strip_prefix("Message-ID:")
            .or_else(|| trimmed.strip_prefix("Message-Id:"))
            .or_else(|| trimmed.strip_prefix("message-id:"))
        {
            msg_id = Some(v.trim().to_string());
        } else if trimmed.contains("BODY[TEXT]") {
            in_body = true;
        } else if trimmed.is_empty() && !from.is_empty() {
            in_body = true;
        } else if in_body {
            body_parts.push(trimmed.to_string());
        }
    }
    (from, subject, msg_id, body_parts.join("\n").trim().to_string())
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
                "{tag} FETCH {seq} (BODY[HEADER.FIELDS (FROM SUBJECT MESSAGE-ID)] BODY[TEXT])\r\n"
            );
            conn.write_all(cmd.as_bytes()).await?;
            let fetch_lines = read_imap_until_tag(&mut conn, &tag).await?;
            let (from, subject, msg_id, body) = extract_email_headers_and_body(&fetch_lines);
            let sender = format_smtp_addr(&from).unwrap_or_else(|_| from.clone());
            if !sender.is_empty() {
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
}
