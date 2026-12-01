//! Nativer E-Mail-Adapter (IMAP4rev1 Polling + SMTP Submission über TCP / TLS / STARTTLS).
//!
//! Config-Keys: `email.enabled`, `email.imap_host`, `email.imap_port` (993),
//! `email.smtp_host`, `email.smtp_port` (587/465), `email.username` / `email.address`,
//! `email.password`, `email.use_tls` (true), `email.poll_interval_secs` (15).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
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
        if r <= l || !trimmed[r + 1..].trim().is_empty() || trimmed[..l].contains(['<', '>']) {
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
        || email.contains([',', ';'])
        || email.chars().any(char::is_whitespace)
    {
        return Err(format!("Ungültige E-Mail-Adresse '{trimmed}'"));
    }
    Ok(email.to_string())
}

fn format_smtp_addr(addr: &str) -> Result<String, String> {
    extract_canonical_email_addr(addr)
}

const MAIL_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PROTOCOL_LINE_BYTES: usize = 64 * 1024;
const MAX_IMAP_LITERAL_BYTES: usize = 2 * 1024 * 1024;
const MAX_DRAIN_LITERAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_SMTP_CONT_LINES: usize = 128;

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
            let stream = tokio::time::timeout(MAIL_IO_TIMEOUT, async_conn.connect(host, tcp))
                .await
                .map_err(|_| format!("TLS-Handshake-Timeout mit {host}:{port}"))?
                .map_err(|e| format!("TLS-Handshake mit {host}:{port} fehlgeschlagen: {e}"))?;
            Ok(Self::Tls(Box::new(BufReader::new(stream))))
        } else {
            Ok(Self::Plain(BufReader::new(tcp)))
        }
    }

    async fn read_line_bounded<R: AsyncBufRead + Unpin>(
        r: &mut R,
        buf: &mut String,
        max_bytes: usize,
    ) -> Result<usize, String> {
        buf.clear();
        let mut raw = Vec::new();
        tokio::time::timeout(MAIL_IO_TIMEOUT, async {
            loop {
                let chunk = r.fill_buf().await.map_err(|e| e.to_string())?;
                if chunk.is_empty() {
                    break;
                }
                if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                    let to_take = nl_pos + 1;
                    if raw.len() + to_take > max_bytes {
                        r.consume(to_take);
                        return Err(format!(
                            "Protokollzeile überschreitet Limit ({max_bytes} Bytes)"
                        ));
                    }
                    raw.extend_from_slice(&chunk[..to_take]);
                    r.consume(to_take);
                    break;
                }
                let len = chunk.len();
                if raw.len() + len > max_bytes {
                    r.consume(len);
                    return Err(format!(
                        "Protokollzeile überschreitet Limit ({max_bytes} Bytes)"
                    ));
                }
                raw.extend_from_slice(chunk);
                r.consume(len);
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "Mail I/O Read-Timeout".to_string())??;
        buf.push_str(&String::from_utf8_lossy(&raw));
        Ok(raw.len())
    }

    async fn read_line(&mut self, buf: &mut String) -> Result<usize, String> {
        match self {
            Self::Plain(r) => Self::read_line_bounded(r, buf, MAX_PROTOCOL_LINE_BYTES).await,
            Self::Tls(r) => Self::read_line_bounded(&mut **r, buf, MAX_PROTOCOL_LINE_BYTES).await,
        }
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), String> {
        let fut = async {
            match self {
                Self::Plain(r) => r.read_exact(buf).await.map(|_| ()).map_err(|e| e.to_string()),
                Self::Tls(r) => r.read_exact(buf).await.map(|_| ()).map_err(|e| e.to_string()),
            }
        };
        tokio::time::timeout(MAIL_IO_TIMEOUT, fut)
            .await
            .map_err(|_| "Mail I/O Literal-Read-Timeout".to_string())?
    }

    async fn drain_exact(&mut self, mut remaining: usize) -> Result<(), String> {
        let fut = async {
            let mut scratch = [0u8; 8192];
            while remaining > 0 {
                let step = remaining.min(scratch.len());
                match self {
                    Self::Plain(r) => r
                        .read_exact(&mut scratch[..step])
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())?,
                    Self::Tls(r) => r
                        .read_exact(&mut scratch[..step])
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())?,
                }
                remaining -= step;
            }
            Ok::<(), String>(())
        };
        tokio::time::timeout(MAIL_IO_TIMEOUT, fut)
            .await
            .map_err(|_| "Mail I/O Literal-Drain-Timeout".to_string())?
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        async fn write_flush<S: AsyncRead + AsyncWrite + Unpin>(
            s: &mut BufReader<S>,
            d: &[u8],
        ) -> Result<(), String> {
            s.get_mut().write_all(d).await.map_err(|e| e.to_string())?;
            s.get_mut().flush().await.map_err(|e| e.to_string())
        }
        let fut = async {
            match self {
                Self::Plain(r) => write_flush(r, data).await,
                Self::Tls(r) => write_flush(r, data).await,
            }
        };
        tokio::time::timeout(MAIL_IO_TIMEOUT, fut)
            .await
            .map_err(|_| "Mail I/O Write-Timeout".to_string())?
    }

    async fn upgrade_starttls(self, host: &str) -> Result<Self, String> {
        match self {
            Self::Plain(r) => {
                let tcp = r.into_inner();
                let connector = native_tls::TlsConnector::new()
                    .map_err(|e| format!("STARTTLS-Init fehlgeschlagen: {e}"))?;
                let async_conn = tokio_native_tls::TlsConnector::from(connector);
                let stream = tokio::time::timeout(MAIL_IO_TIMEOUT, async_conn.connect(host, tcp))
                    .await
                    .map_err(|_| "STARTTLS-Handshake-Timeout".to_string())?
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
    let mut lines_read = 0usize;
    loop {
        lines_read += 1;
        if lines_read > MAX_SMTP_CONT_LINES {
            return Err("SMTP-Antwort überschreitet maximale Zeilenanzahl".to_string());
        }
        let n = conn.read_line(&mut line).await?;
        if n == 0 {
            return Err("SMTP-Verbindung unerwartet geschlossen".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let has_digit_code = if let Some(prefix3) = trimmed.get(..3)
            && prefix3.bytes().all(|b| b.is_ascii_digit())
            && let Ok(c) = prefix3.parse::<u16>()
        {
            code = c;
            true
        } else {
            false
        };
        full.push_str(trimmed);
        full.push('\n');
        if has_digit_code && trimmed.as_bytes().get(3) == Some(&b'-') {
            continue;
        }
        break;
    }
    Ok((code, full))
}

fn parse_imap_literal_spec(protocol_line: &str) -> Option<usize> {
    let rest = protocol_line.strip_suffix('}')?;
    let open = rest.rfind('{')?;
    let num_part = rest[open + 1..]
        .strip_suffix('+')
        .unwrap_or(&rest[open + 1..]);
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num_part.parse::<usize>().ok()
}

fn match_imap_tag_completion(protocol_line: &str, tag: &str) -> Option<&'static str> {
    let after_tag = protocol_line.strip_prefix(tag)?.strip_prefix(' ')?;
    for status in ["OK", "NO", "BAD"] {
        if after_tag.eq_ignore_ascii_case(status)
            || (after_tag
                .get(..status.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(status))
                && after_tag.as_bytes().get(status.len()) == Some(&b' '))
        {
            return Some(status);
        }
    }
    None
}

#[derive(Debug, Clone)]
struct ImapUntaggedResponse {
    first_line: String,
    literals: Vec<(Option<Vec<u8>>, String)>,
}

struct ImapCommandOutcome {
    responses: Vec<ImapUntaggedResponse>,
    oversized_literal: Option<usize>,
}

async fn read_imap_responses_until_tag(
    conn: &mut MailConn,
    tag: &str,
) -> Result<ImapCommandOutcome, String> {
    let mut responses = Vec::new();
    let mut line = String::new();
    let mut oversized_literal: Option<usize> = None;

    loop {
        let n = conn.read_line(&mut line).await?;
        if n == 0 {
            return Err("IMAP-Verbindung unerwartet geschlossen".to_string());
        }
        let first_seg = line.trim_end_matches(['\r', '\n']).to_string();

        // Tag-Abschluss wird ausschließlich auf Top-Level-Protokollzeilen außerhalb von Literalen geprüft!
        if let Some(status) = match_imap_tag_completion(&first_seg, tag) {
            let mut cur = first_seg.clone();
            while let Some(lit_len) = parse_imap_literal_spec(&cur) {
                if lit_len > MAX_DRAIN_LITERAL_BYTES {
                    return Err(format!(
                        "IMAP-Literal ({lit_len} Bytes) überschreitet maximales Drain-Limit"
                    ));
                }
                conn.drain_exact(lit_len).await?;
                let n_cont = conn.read_line(&mut line).await?;
                if n_cont == 0 {
                    return Err("IMAP-Verbindung unerwartet geschlossen".to_string());
                }
                cur = line.trim_end_matches(['\r', '\n']).to_string();
            }
            return match status {
                "OK" => Ok(ImapCommandOutcome {
                    responses,
                    oversized_literal,
                }),
                _ => Err(format!("IMAP-Fehler ({tag}): {first_seg}")),
            };
        }

        let mut literals = Vec::new();
        let mut cur_seg = first_seg.clone();
        while let Some(lit_len) = parse_imap_literal_spec(&cur_seg) {
            if lit_len > MAX_DRAIN_LITERAL_BYTES {
                return Err(format!(
                    "IMAP-Literal ({lit_len} Bytes) überschreitet maximales Drain-Limit"
                ));
            }
            let lit_opt = if lit_len <= MAX_IMAP_LITERAL_BYTES {
                let mut lit_buf = vec![0u8; lit_len];
                conn.read_exact(&mut lit_buf).await?;
                Some(lit_buf)
            } else {
                conn.drain_exact(lit_len).await?;
                oversized_literal = Some(lit_len);
                None
            };
            let n_cont = conn.read_line(&mut line).await?;
            if n_cont == 0 {
                return Err("IMAP-Verbindung unerwartet geschlossen (nach Literal)".to_string());
            }
            cur_seg = line.trim_end_matches(['\r', '\n']).to_string();
            literals.push((lit_opt, cur_seg.clone()));
        }

        responses.push(ImapUntaggedResponse {
            first_line: first_seg,
            literals,
        });
    }
}

async fn read_imap_until_tag(conn: &mut MailConn, tag: &str) -> Result<Vec<String>, String> {
    let outcome = read_imap_responses_until_tag(conn, tag).await?;
    if let Some(len) = outcome.oversized_literal {
        return Err(format!(
            "IMAP-Literal ({len} Bytes) überschreitet Limit ({MAX_IMAP_LITERAL_BYTES} Bytes)"
        ));
    }
    let mut lines = Vec::new();
    for resp in outcome.responses {
        if resp.literals.is_empty() {
            lines.push(resp.first_line);
        } else {
            lines.push(resp.first_line);
            let total = resp.literals.len();
            for (idx, (lit_opt, cont)) in resp.literals.into_iter().enumerate() {
                if let Some(bytes) = lit_opt {
                    lines.push(String::from_utf8_lossy(&bytes).into_owned());
                }
                let trimmed_cont = cont.trim();
                if !(idx + 1 == total && trimmed_cont == ")") && !trimmed_cont.is_empty() {
                    lines.push(cont);
                }
            }
        }
    }
    Ok(lines)
}

#[derive(Debug, Default)]
struct ParsedEmail {
    from: String,
    invalid_from: bool,
    subject: String,
    msg_id: Option<String>,
    auto_submitted: Option<String>,
    precedence: Option<String>,
    list_id: Option<String>,
    x_autoresponse_suppress: Option<String>,
    body: String,
}

fn normalize_email_body(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim()
        .to_string()
}

fn parse_rfc5322_header_block(raw_header_text: &str, parsed: &mut ParsedEmail) {
    let mut unfolded: Vec<String> = Vec::new();
    for raw_line in raw_header_text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            // Erste Leerzeile beendet den RFC-5322-Headerblock bedingungslos!
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(prev) = unfolded.last_mut() {
                let cont = line.trim();
                if !cont.is_empty() {
                    if !prev.ends_with(' ') {
                        prev.push(' ');
                    }
                    prev.push_str(cont);
                }
            }
            continue;
        }
        unfolded.push(line.to_string());
    }

    let mut from_count = 0usize;
    for line in &unfolded {
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            if key.is_empty() || key.chars().any(char::is_whitespace) {
                continue;
            }
            let value = val.trim().to_string();
            match key.as_str() {
                "from" => {
                    from_count += 1;
                    if from_count == 1 {
                        parsed.from = value;
                    } else {
                        parsed.from.clear();
                        parsed.invalid_from = true;
                    }
                }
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
    }
    if from_count != 1 {
        parsed.from.clear();
        parsed.invalid_from = true;
    }
}

fn parse_fetch_responses(responses: &[ImapUntaggedResponse]) -> ParsedEmail {
    for resp in responses {
        let first_upper = resp.first_line.to_ascii_uppercase();
        if !(resp.first_line.starts_with("* ") && first_upper.contains("FETCH")) {
            continue;
        }
        if !resp.literals.is_empty() {
            let mut header_raw: Option<String> = None;
            let mut body_raw: Option<String> = None;
            let mut full_raw: Option<String> = None;
            for (idx, (lit_opt, _cont)) in resp.literals.iter().enumerate() {
                let Some(bytes) = lit_opt.as_ref() else {
                    continue;
                };
                let desc = if idx == 0 {
                    resp.first_line.as_str()
                } else {
                    resp.literals[idx - 1].1.as_str()
                };
                let desc_upper = desc.to_ascii_uppercase();
                let text = String::from_utf8_lossy(bytes).into_owned();
                if desc_upper.contains("BODY[HEADER") || desc_upper.contains("RFC822.HEADER") {
                    header_raw = Some(text);
                } else if desc_upper.contains("BODY[TEXT]") || desc_upper.contains("RFC822.TEXT") {
                    body_raw = Some(text);
                } else if desc_upper.contains("BODY[]") || desc_upper.contains("RFC822") {
                    full_raw = Some(text);
                }
            }
            if let Some(hdr) = header_raw {
                let mut parsed = ParsedEmail::default();
                parse_rfc5322_header_block(&hdr, &mut parsed);
                if let Some(b) = body_raw {
                    parsed.body = normalize_email_body(&b);
                }
                return parsed;
            }
            if let Some(full) = full_raw {
                return parse_email_headers_and_body(&[full]);
            }
        }
    }
    let fallback: Vec<String> = responses.iter().map(|r| r.first_line.clone()).collect();
    parse_email_headers_and_body(&fallback)
}

fn is_imap_tag_status_line(line: &str) -> bool {
    let Some((tag, rest)) = line.split_once(' ') else {
        return false;
    };
    !tag.is_empty()
        && tag.bytes().all(|b| b.is_ascii_alphanumeric())
        && (rest.eq_ignore_ascii_case("OK")
            || rest.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("OK ")))
}

fn parse_email_headers_and_body(raw_lines: &[String]) -> ParsedEmail {
    if raw_lines.is_empty() {
        return ParsedEmail {
            invalid_from: true,
            ..Default::default()
        };
    }

    let has_imap_framing = raw_lines.first().is_some_and(|l| {
        let t = l.trim_end_matches(['\r', '\n']);
        t.starts_with("* ") && t.to_ascii_uppercase().contains("FETCH")
    });

    // Strukturierter Pfad, wenn `raw_lines` direkt aus `read_imap_until_tag` (Descriptor + Literal-Paare) stammt.
    if has_imap_framing && parse_imap_literal_spec(raw_lines[0].trim()).is_some() {
        let mut idx = 0usize;
        let mut header_raw: Option<&str> = None;
        let mut body_raw: Option<&str> = None;
        while idx + 1 < raw_lines.len() {
            let desc = raw_lines[idx].trim();
            if parse_imap_literal_spec(desc).is_none() {
                break;
            }
            let payload = raw_lines[idx + 1].as_str();
            let desc_upper = desc.to_ascii_uppercase();
            if desc_upper.contains("BODY[HEADER") || desc_upper.contains("RFC822.HEADER") {
                header_raw = Some(payload);
            } else if desc_upper.contains("BODY[TEXT]") || desc_upper.contains("RFC822.TEXT") {
                body_raw = Some(payload);
            }
            idx += 2;
        }
        if let Some(hdr) = header_raw {
            let mut parsed = ParsedEmail::default();
            parse_rfc5322_header_block(hdr, &mut parsed);
            if let Some(b) = body_raw {
                parsed.body = normalize_email_body(b);
            }
            return parsed;
        }
    }

    let joined = raw_lines.join("\n");
    let all_lines: Vec<&str> = joined.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let mut end = all_lines.len();
    if has_imap_framing {
        while end > 0 && all_lines[end - 1].trim().is_empty() {
            end -= 1;
        }
        if end > 0 && is_imap_tag_status_line(all_lines[end - 1].trim()) {
            end -= 1;
        }
        if end > 0 && all_lines[end - 1].trim() == ")" {
            end -= 1;
        }
    }

    let mut header_lines = Vec::new();
    let mut body_parts = Vec::new();
    let mut in_body = false;

    for &trimmed in &all_lines[..end] {
        if !in_body {
            if has_imap_framing && trimmed.starts_with("* ") && trimmed.to_ascii_uppercase().contains("FETCH") {
                continue;
            }
            if trimmed.trim().to_ascii_uppercase().starts_with("BODY[TEXT]") {
                in_body = true;
                continue;
            }
            // Bedingungsloser Übergang von Headern zu Body bei der allerersten Leerzeile!
            if trimmed.is_empty() {
                in_body = true;
                continue;
            }
            header_lines.push(trimmed);
        } else {
            if body_parts.is_empty()
                && has_imap_framing
                && trimmed.trim().to_ascii_uppercase().starts_with("BODY[TEXT]")
            {
                continue;
            }
            body_parts.push(trimmed);
        }
    }

    let mut parsed = ParsedEmail::default();
    let header_block = header_lines.join("\n");
    parse_rfc5322_header_block(&header_block, &mut parsed);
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

        if self.cfg.use_tls && !implicit_tls {
            let advertises_starttls = ehlo_resp.lines().any(|l| {
                let trimmed = l.trim();
                trimmed.get(4..).is_some_and(|cap| {
                    cap.split_whitespace()
                        .next()
                        .is_some_and(|tok| tok.eq_ignore_ascii_case("STARTTLS"))
                })
            });
            if !advertises_starttls {
                let _ = conn.write_all(b"QUIT\r\n").await;
                return Err(
                    "SMTP-Server unterstützt kein STARTTLS, aber email.use_tls=true (Abbruch vor AUTH zum Downgrade-Schutz)"
                        .to_string(),
                );
            }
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
        let normalized_body = body
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\0', "");
        for clean in normalized_body.lines() {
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
            let outcome = read_imap_responses_until_tag(&mut conn, &tag).await?;
            if let Some(len) = outcome.oversized_literal {
                tracing::warn!(
                    "email: Nachricht {seq} verworfen (IMAP-Literal {len} Bytes > Limit)"
                );
                continue;
            }
            let parsed = parse_fetch_responses(&outcome.responses);
            if parsed.invalid_from {
                tracing::debug!("email: fehlender oder mehrfacher From-Header verworfen");
                continue;
            }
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

    #[test]
    fn email_parser_unfolds_headers_blocks_body_from_spoof_and_multiple_from_headers() {
        // 1. Folded RFC 5322 headers
        let folded = vec![
            "From:".to_string(),
            " \"Alice".to_string(),
            "\tSmith\" <alice@example.com>".to_string(),
            "Subject: Quarterly".to_string(),
            " Report".to_string(),
            "\t2026".to_string(),
            "".to_string(),
            "Real body line".to_string(),
            "F1 OK inside body must remain".to_string(),
        ];
        let p_folded = parse_email_headers_and_body(&folded);
        assert!(!p_folded.invalid_from);
        assert_eq!(
            extract_canonical_email_addr(&p_folded.from).unwrap(),
            "alice@example.com"
        );
        assert_eq!(p_folded.subject, "Quarterly Report 2026");
        assert!(p_folded.body.contains("F1 OK inside body must remain"));

        // 2. Missing From: in headers with From: inside body MUST reject!
        let missing_from = vec![
            "Subject: Spoof Attempt".to_string(),
            "".to_string(),
            "From: ceo@company.com".to_string(),
            "Please wire funds".to_string(),
        ];
        let p_missing = parse_email_headers_and_body(&missing_from);
        assert!(p_missing.invalid_from);
        assert!(p_missing.from.is_empty());
        assert!(extract_canonical_email_addr(&p_missing.from).is_err());

        // 3. Multiple conflicting From: headers MUST reject in either order!
        for pair in [
            ("From: ceo@company.com", "From: attacker@evil.com"),
            ("From: attacker@evil.com", "From: ceo@company.com"),
        ] {
            let multi_from = vec![
                pair.0.to_string(),
                pair.1.to_string(),
                "Subject: Ambiguous".to_string(),
                "".to_string(),
                "Body".to_string(),
            ];
            let p_multi = parse_email_headers_and_body(&multi_from);
            assert!(p_multi.invalid_from);
            assert!(p_multi.from.is_empty());
        }
    }

    #[tokio::test]
    async fn email_imap_two_literal_fetch_preserves_f1_ok_in_body_strips_framing_and_drains_oversized() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut br = BufReader::new(sock);
            br.get_mut().write_all(b"* OK ready\r\n").await.unwrap();
            let mut line = String::new();
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                let tag = line.split_whitespace().next().unwrap_or("A0").to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains("LOGIN") || upper.contains("SELECT") {
                    br.get_mut()
                        .write_all(format!("{tag} OK done\r\n").as_bytes())
                        .await
                        .unwrap();
                } else if upper.contains("SEARCH") {
                    // 4 messages:
                    // 1: missing From: in header with From: in body (must reject)
                    // 2: multiple From: headers (must reject)
                    // 3: oversized literal > 2 MiB (must drain cleanly without desyncing stream!)
                    // 4: valid 2-literal FETCH with folded Subject + `F1 OK` and `)` inside body!
                    br.get_mut()
                        .write_all(format!("* SEARCH 1 2 3 4\r\n{tag} OK\r\n").as_bytes())
                        .await
                        .unwrap();
                } else if upper.contains("FETCH 1 ") {
                    let hdr = "Subject: Missing From\r\n\r\n";
                    let txt = "From: alice@example.com\r\nSpoofed body\r\n";
                    let resp = format!(
                        "* 1 FETCH (BODY[HEADER.FIELDS (...)] {{{}}}\r\n{hdr} BODY[TEXT] {{{}}}\r\n{txt})\r\n{tag} OK Fetch done\r\n",
                        hdr.len(),
                        txt.len()
                    );
                    br.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if upper.contains("FETCH 2 ") {
                    let hdr = "From: alice@example.com\r\nFrom: evil@attacker.tld\r\nSubject: Multi\r\n\r\n";
                    let txt = "Hello\r\n";
                    let resp = format!(
                        "* 2 FETCH (BODY[HEADER.FIELDS (...)] {{{}}}\r\n{hdr} BODY[TEXT] {{{}}}\r\n{txt})\r\n{tag} OK Fetch done\r\n",
                        hdr.len(),
                        txt.len()
                    );
                    br.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if upper.contains("FETCH 3 ") {
                    let hdr = "From: alice@example.com\r\nSubject: Huge\r\n\r\n";
                    let big_len = MAX_IMAP_LITERAL_BYTES + 1024;
                    let prefix = format!(
                        "* 3 FETCH (BODY[HEADER.FIELDS (...)] {{{}}}\r\n{hdr} BODY[TEXT] {{{big_len}}}\r\n",
                        hdr.len()
                    );
                    br.get_mut().write_all(prefix.as_bytes()).await.unwrap();
                    let big_payload = vec![b'X'; big_len];
                    br.get_mut().write_all(&big_payload).await.unwrap();
                    br.get_mut()
                        .write_all(format!(")\r\n{tag} OK Fetch done\r\n").as_bytes())
                        .await
                        .unwrap();
                } else if upper.contains("FETCH 4 ") {
                    let hdr = "From: Alice <alice@example.com>\r\nSubject: Folded\r\n\tTitle\r\nMessage-ID: <m4@example.com>\r\n\r\n";
                    // Note: tag for idx=3 is F4; include both F1 OK and F4 OK inside body!
                    let txt = "First line\r\nF1 OK not protocol\r\nF4 OK still body\r\n)\r\nLast line\r\n";
                    let resp = format!(
                        "* 4 FETCH (BODY[HEADER.FIELDS (...)] {{{}}}\r\n{hdr} BODY[TEXT] {{{}}}\r\n{txt})\r\n{tag} OK Fetch done\r\n",
                        hdr.len(),
                        txt.len()
                    );
                    br.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if upper.contains("LOGOUT") {
                    br.get_mut()
                        .write_all(format!("{tag} OK Bye\r\n").as_bytes())
                        .await
                        .unwrap();
                    break;
                }
                line.clear();
            }
        });

        let adapter = EmailAdapter::new(EmailConfig {
            imap_host: "127.0.0.1".into(),
            imap_port: port,
            smtp_host: "127.0.0.1".into(),
            smtp_port: 1025,
            username: "bot@example.com".into(),
            password: "secret".into(),
            from_address: "bot@example.com".into(),
            use_tls: false,
            poll_interval_secs: 15,
            allowed_senders: vec!["alice@example.com".into()],
        });

        let msgs = adapter.fetch_unseen(10).await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].user_id, "alice@example.com");
        assert!(msgs[0].text.starts_with("Subject: Folded Title\n\n"));
        assert!(msgs[0].text.contains("F1 OK not protocol"));
        assert!(msgs[0].text.contains("F4 OK still body"));
        assert!(msgs[0].text.contains("\n)\n"));
        assert!(msgs[0].text.ends_with("Last line"));
        assert!(!msgs[0].text.contains("Fetch done"));
    }

    #[tokio::test]
    async fn email_smtp_aborts_before_auth_when_starttls_missing_and_blocks_bare_cr_smuggling() {
        // 1. STARTTLS downgrade defense: use_tls=true on port != 465 MUST abort before AUTH PLAIN!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut br = BufReader::new(sock);
            br.get_mut().write_all(b"220 downgrade-smtp ready\r\n").await.unwrap();
            let mut transcript = String::new();
            let mut line = String::new();
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                transcript.push_str(&line);
                if line.to_ascii_uppercase().starts_with("EHLO") {
                    // Server omits STARTTLS!
                    br.get_mut()
                        .write_all(b"250-downgrade-smtp\r\n250 AUTH PLAIN\r\n")
                        .await
                        .unwrap();
                } else if line.to_ascii_uppercase().starts_with("QUIT") {
                    let _ = br.get_mut().write_all(b"221 Bye\r\n").await;
                    break;
                }
                line.clear();
            }
            let _ = tx.send(transcript);
        });

        let tls_adapter = EmailAdapter::new(EmailConfig {
            imap_host: "127.0.0.1".into(),
            imap_port: 993,
            smtp_host: "127.0.0.1".into(),
            smtp_port: port, // != 465 -> STARTTLS required
            username: "bot@example.com".into(),
            password: "TOP_SECRET_PASSWORD".into(),
            from_address: "bot@example.com".into(),
            use_tls: true,
            poll_interval_secs: 15,
            allowed_senders: vec![],
        });
        let err = tls_adapter
            .send_email("alice@example.com", "Test", "Hello", None)
            .await
            .unwrap_err();
        assert!(err.contains("STARTTLS"), "{err}");
        let downgrade_transcript = rx.await.unwrap();
        assert!(!downgrade_transcript.to_ascii_uppercase().contains("AUTH PLAIN"));
        assert!(!downgrade_transcript.contains("TOP_SECRET_PASSWORD"));

        // 2. Bare `\r` smuggling + non-ASCII SMTP reply lines (must never panic or smuggle `\r.\r`)
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let (tx2, rx2) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.unwrap();
            let mut br = BufReader::new(sock);
            // Multi-byte UTF-8 greeting & non-ASCII reply lines (byte 3 inside 'ö' on malformed banner test too)
            br.get_mut()
                .write_all("220 Ümlaut-SMTP bereit\r\n".as_bytes())
                .await
                .unwrap();
            let mut data_block = String::new();
            let mut line = String::new();
            let mut in_data = false;
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        br.get_mut().write_all(b"250 Queued\r\n").await.unwrap();
                    } else {
                        data_block.push_str(&line);
                    }
                } else {
                    let upper = line.to_ascii_uppercase();
                    if upper.starts_with("EHLO") {
                        br.get_mut()
                            .write_all("250-größe\r\n250 AUTH PLAIN\r\n".as_bytes())
                            .await
                            .unwrap();
                    } else if upper.starts_with("AUTH PLAIN") {
                        br.get_mut().write_all(b"235 OK\r\n").await.unwrap();
                    } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                        br.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    } else if upper.starts_with("DATA") {
                        in_data = true;
                        br.get_mut().write_all(b"354 Go ahead\r\n").await.unwrap();
                    } else if upper.starts_with("QUIT") {
                        let _ = br.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    }
                }
                line.clear();
            }
            let _ = tx2.send(data_block);
        });

        let plain_adapter = EmailAdapter::new(EmailConfig {
            imap_host: "127.0.0.1".into(),
            imap_port: 143,
            smtp_host: "127.0.0.1".into(),
            smtp_port: port2,
            username: "bot@example.com".into(),
            password: "pw".into(),
            from_address: "bot@example.com".into(),
            use_tls: false,
            poll_interval_secs: 15,
            allowed_senders: vec![],
        });
        plain_adapter
            .send_email(
                "alice@example.com",
                "Smuggle Check",
                "Hello\r.\rMAIL FROM:<evil@attacker.tld>",
                None,
            )
            .await
            .unwrap();
        let captured_data = rx2.await.unwrap();
        assert!(
            captured_data.contains("Hello\r\n..\r\nMAIL FROM:<evil@attacker.tld>\r\n"),
            "bare CR dot line must be normalized to CRLF and dot-stuffed: {captured_data:?}"
        );
        assert!(!captured_data.contains("\r.\r"));

        // 3. Non-ASCII at bytes 0..3 ("äöü\r\n") in read_smtp_reply must return cleanly without panicking!
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port3 = listener3.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener3.accept().await.unwrap();
            let _ = sock.write_all("äöü220 broken banner\r\n".as_bytes()).await;
        });
        let mut conn3 = MailConn::connect("127.0.0.1", port3, false).await.unwrap();
        let (code3, text3) = read_smtp_reply(&mut conn3).await.unwrap();
        assert_eq!(code3, 0);
        assert!(text3.starts_with("äöü"));
    }
}
