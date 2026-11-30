//! Nativer IRC-Adapter (TCP/TLS, NICK/USER/PASS, PING/PONG, CRLF-/CTCP-Schutz).
//!
//! Config-Keys: `irc.enabled`, `irc.server`, `irc.port` (Default 6697 TLS / 6667 plain),
//! `irc.nick`, `irc.password`, `irc.channels`, `irc.use_tls`,
//! `irc.allowed_users` / `irc.allowed_senders`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{RwLock, mpsc};

use crate::{PlatformAdapter, PlatformMessage};

const MAX_IRC_LINE_BYTES: usize = 8 * 1024;
const MAX_IRC_CHUNK_BYTES: usize = 400;
const IRC_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const IRC_PING_INTERVAL: Duration = Duration::from_secs(60);
const IRC_IDLE_TIMEOUT: Duration = Duration::from_secs(150);

pub struct IrcConfig {
    pub server: String,
    pub port: u16,
    pub nick: String,
    pub password: Option<String>,
    pub channels: Vec<String>,
    pub use_tls: bool,
    pub allowed_senders: Vec<String>,
}

pub struct IrcAdapter {
    cfg: IrcConfig,
    outbound_tx: RwLock<Option<mpsc::UnboundedSender<(String, String)>>>,
}

impl IrcAdapter {
    pub fn new(cfg: IrcConfig) -> Self {
        Self {
            cfg,
            outbound_tx: RwLock::new(None),
        }
    }

    pub fn validate_no_irc_injection(s: &str, field: &str) -> Result<(), String> {
        if s.contains('\r')
            || s.contains('\n')
            || s.contains('\0')
            || s.chars().any(|c| c.is_ascii_control())
        {
            return Err(format!("IRC-Steuerzeichen (CR/LF/NUL) in '{field}' verboten"));
        }
        if matches!(field, "target" | "nick" | "channel") && s.chars().any(char::is_whitespace) {
            return Err(format!("Leerzeichen in IRC-'{field}' verboten"));
        }
        Ok(())
    }

    /// Zerlegt ausgehenden IRC-Text an CR und LF und entfernt `\0`, `\r`, `\n`, `\x01` (CTCP)
    /// sowie alle übrigen ASCII-Steuerzeichen.
    pub fn sanitize_outbound_lines(content: &str) -> Vec<String> {
        content
            .split(['\r', '\n'])
            .filter_map(|raw_line| {
                let clean: String = raw_line
                    .chars()
                    .map(|c| if c == '\t' { ' ' } else { c })
                    .filter(|c| !c.is_ascii_control())
                    .collect();
                let trimmed = clean.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            })
            .collect()
    }

    /// Zerlegt eine bereinigte IRC-Zeile nach **UTF-8-Byte-Länge** (`<= max_bytes`, z. B. 400 Bytes)
    /// sauber an Zeichen- bzw. Wortgrenzen, damit das 512-Byte-Limit von RFC 2812 nie gerissen wird.
    pub fn chunk_irc_line_bytes(text: &str, max_bytes: usize) -> Vec<String> {
        if max_bytes == 0 || text.is_empty() {
            return if text.is_empty() {
                Vec::new()
            } else {
                vec![text.to_string()]
            };
        }
        let mut chunks = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            if rest.len() <= max_bytes {
                chunks.push(rest.to_string());
                break;
            }
            let mut split_byte = max_bytes;
            while !rest.is_char_boundary(split_byte) {
                split_byte -= 1;
            }
            if split_byte == 0 {
                let first_len = rest.chars().next().map_or(rest.len(), char::len_utf8);
                chunks.push(rest[..first_len].to_string());
                rest = &rest[first_len..];
                continue;
            }
            let candidate = &rest[..split_byte];
            if let Some(sp_pos) = candidate.rfind(' ').filter(|&pos| pos >= split_byte / 2) {
                let piece = rest[..sp_pos].trim_end_matches(' ');
                if !piece.is_empty() {
                    chunks.push(piece.to_string());
                    rest = rest[sp_pos + 1..].trim_start_matches(' ');
                    continue;
                }
            }
            chunks.push(candidate.to_string());
            rest = &rest[split_byte..];
        }
        chunks
    }

    async fn read_irc_line_bounded(
        reader: &mut (dyn AsyncBufRead + Unpin + Send),
        max_bytes: usize,
    ) -> Result<Option<String>, String> {
        let mut raw = Vec::new();
        loop {
            let chunk = reader.fill_buf().await.map_err(|e| e.to_string())?;
            if chunk.is_empty() {
                if raw.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                let to_take = nl_pos + 1;
                if raw.len() + to_take > max_bytes {
                    reader.consume(to_take);
                    return Err(format!("IRC-Zeile überschreitet Limit ({max_bytes} Bytes)"));
                }
                raw.extend_from_slice(&chunk[..to_take]);
                reader.consume(to_take);
                break;
            }
            let len = chunk.len();
            if raw.len() + len > max_bytes {
                reader.consume(len);
                return Err(format!("IRC-Zeile überschreitet Limit ({max_bytes} Bytes)"));
            }
            raw.extend_from_slice(chunk);
            reader.consume(len);
        }
        Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
    }

    /// Parst eine IRC-Serverzeile (z. B. `:alice!u@h PRIVMSG #hermes :Hallo`).
    /// Ignoriert CTCP/DCC-Kontrollnachrichten (`\x01...\x01`) und eigene Echos.
    pub fn parse_privmsg(line: &str, own_nick: &str) -> Option<(String, PlatformMessage)> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let rest = trimmed.strip_prefix(':')?;
        let (prefix, after_prefix) = rest.split_once(' ')?;
        let mut parts = after_prefix.splitn(3, ' ');
        let cmd = parts.next()?.trim();
        if !cmd.eq_ignore_ascii_case("PRIVMSG") {
            return None;
        }
        let target = parts.next()?.trim();
        let text_raw = parts.next()?.strip_prefix(':')?;
        // CTCP / DCC blockieren (\x01VERSION\x01, \x01DCC SEND ...\x01, …)
        if text_raw.contains('\x01') {
            return None;
        }
        let text = text_raw.trim().to_string();
        if text.is_empty() || target.is_empty() {
            return None;
        }
        let sender_nick = prefix.split('!').next().unwrap_or(prefix).trim();
        if sender_nick.is_empty() || sender_nick.eq_ignore_ascii_case(own_nick) {
            return None;
        }
        let chat_id = if target.starts_with('#') || target.starts_with('&') {
            target.to_string()
        } else {
            sender_nick.to_string()
        };
        let pm = PlatformMessage {
            platform: "irc".to_string(),
            chat_id,
            user_id: sender_nick.to_string(),
            username: Some(prefix.to_string()),
            text,
            reply_to_message_id: None,
            timestamp: chrono::Utc::now().timestamp() as f64,
        };
        Some((prefix.to_string(), pm))
    }

    fn sender_allowed(&self, nick: &str, full_prefix: &str) -> bool {
        if self.cfg.allowed_senders.is_empty() {
            return true;
        }
        self.cfg.allowed_senders.iter().any(|a| {
            let entry = a.trim().strip_prefix("irc:").unwrap_or(a.trim()).trim();
            if entry.contains('!') || entry.contains('@') {
                entry.eq_ignore_ascii_case(full_prefix)
            } else {
                entry.eq_ignore_ascii_case(nick)
            }
        })
    }

    async fn run_connection_once(
        &self,
        inbound: &mpsc::UnboundedSender<PlatformMessage>,
    ) -> Result<(), String> {
        Self::validate_no_irc_injection(&self.cfg.nick, "nick")?;
        let tcp = tokio::time::timeout(
            Duration::from_secs(15),
            TcpStream::connect((self.cfg.server.as_str(), self.cfg.port)),
        )
        .await
        .map_err(|_| format!("IRC Timeout zu {}:{}", self.cfg.server, self.cfg.port))?
        .map_err(|e| format!("IRC TCP-Fehler: {e}"))?;

        let (reader, writer): (
            Box<dyn AsyncBufRead + Unpin + Send>,
            Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
        ) = if self.cfg.use_tls {
            let connector = native_tls::TlsConnector::new()
                .map_err(|e| format!("IRC TLS-Init fehlgeschlagen: {e}"))?;
            let stream = tokio::time::timeout(
                Duration::from_secs(15),
                tokio_native_tls::TlsConnector::from(connector).connect(&self.cfg.server, tcp),
            )
            .await
            .map_err(|_| "IRC TLS-Handshake-Timeout".to_string())?
            .map_err(|e| format!("IRC TLS-Handshake fehlgeschlagen: {e}"))?;
            let (r, w) = tokio::io::split(stream);
            (Box::new(BufReader::new(r)), Box::new(w))
        } else {
            let (r, w) = tokio::io::split(tcp);
            (Box::new(BufReader::new(r)), Box::new(w))
        };

        let mut writer = writer;
        let mut reader = reader;

        if let Some(pw) = self.cfg.password.as_deref().filter(|s| !s.is_empty()) {
            Self::validate_no_irc_injection(pw, "password")?;
        }
        let pw_opt = self.cfg.password.as_deref().filter(|s| !s.is_empty());
        let nick_cmd = format!("NICK {}\r\n", self.cfg.nick);
        let user_cmd = format!("USER {} 0 * :Hermes Agent\r\n", self.cfg.nick);
        tokio::time::timeout(IRC_WRITE_TIMEOUT, async {
            if let Some(pw) = pw_opt {
                writer
                    .write_all(format!("PASS {pw}\r\n").as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
            }
            writer
                .write_all(nick_cmd.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            writer
                .write_all(user_cmd.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            writer.flush().await.map_err(|e| e.to_string())
        })
        .await
        .map_err(|_| "IRC Handshake-Write-Timeout".to_string())??;

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(String, String)>();
        *self.outbound_tx.write().await = Some(out_tx);

        let mut joined = false;
        let mut last_rx = tokio::time::Instant::now();
        let mut keepalive = tokio::time::interval(IRC_PING_INTERVAL);
        keepalive.tick().await;

        let res = loop {
            tokio::select! {
                read_res = Self::read_irc_line_bounded(&mut *reader, MAX_IRC_LINE_BYTES) => {
                    match read_res {
                        Ok(None) => break Err("IRC-Verbindung beendet (EOF)".to_string()),
                        Ok(Some(line)) => {
                            last_rx = tokio::time::Instant::now();
                            let trimmed = line.trim_end_matches(['\r', '\n']);
                            if let Some(ping_arg) = trimmed.strip_prefix("PING ") {
                                let pong = format!("PONG {ping_arg}\r\n");
                                let pong_res = tokio::time::timeout(IRC_WRITE_TIMEOUT, async {
                                    writer.write_all(pong.as_bytes()).await.map_err(|e| e.to_string())?;
                                    writer.flush().await.map_err(|e| e.to_string())
                                }).await;
                                match pong_res {
                                    Ok(Ok(())) => continue,
                                    Ok(Err(e)) => break Err(format!("IRC PONG-Schreibfehler: {e}")),
                                    Err(_) => break Err("IRC PONG-Write-Timeout".to_string()),
                                }
                            }
                            if !joined && (trimmed.contains(" 001 ") || trimmed.contains(" 376 ")) {
                                joined = true;
                                let mut join_buf = String::new();
                                for ch in &self.cfg.channels {
                                    let ch = ch.trim();
                                    if !ch.is_empty() && Self::validate_no_irc_injection(ch, "channel").is_ok() {
                                        join_buf.push_str(&format!("JOIN {ch}\r\n"));
                                    }
                                }
                                if !join_buf.is_empty() {
                                    let join_res = tokio::time::timeout(IRC_WRITE_TIMEOUT, async {
                                        writer.write_all(join_buf.as_bytes()).await.map_err(|e| e.to_string())?;
                                        writer.flush().await.map_err(|e| e.to_string())
                                    }).await;
                                    match join_res {
                                        Ok(Ok(())) => {}
                                        Ok(Err(e)) => break Err(format!("IRC JOIN-Schreibfehler: {e}")),
                                        Err(_) => break Err("IRC JOIN-Write-Timeout".to_string()),
                                    }
                                }
                            }
                            if let Some((prefix, pm)) = Self::parse_privmsg(trimmed, &self.cfg.nick)
                                && self.sender_allowed(&pm.user_id, &prefix)
                            {
                                let _ = inbound.send(pm);
                            }
                        }
                        Err(e) => break Err(format!("IRC Lesefehler: {e}")),
                    }
                }
                _ = keepalive.tick() => {
                    if last_rx.elapsed() >= IRC_IDLE_TIMEOUT {
                        break Err("IRC Read/Pong-Idle-Timeout".to_string());
                    }
                    if last_rx.elapsed() >= IRC_PING_INTERVAL {
                        let ping_res = tokio::time::timeout(IRC_WRITE_TIMEOUT, async {
                            writer.write_all(b"PING :hermes-keepalive\r\n").await.map_err(|e| e.to_string())?;
                            writer.flush().await.map_err(|e| e.to_string())
                        }).await;
                        match ping_res {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => break Err(format!("IRC Keepalive-Schreibfehler: {e}")),
                            Err(_) => break Err("IRC Keepalive-Write-Timeout".to_string()),
                        }
                    }
                }
                Some((target, content)) = out_rx.recv() => {
                    if Self::validate_no_irc_injection(&target, "target").is_err() {
                        continue;
                    }
                    let mut wire_batch = String::new();
                    for clean in Self::sanitize_outbound_lines(&content) {
                        for chunk in Self::chunk_irc_line_bytes(&clean, MAX_IRC_CHUNK_BYTES) {
                            wire_batch.push_str(&format!("PRIVMSG {target} :{chunk}\r\n"));
                        }
                    }
                    if wire_batch.is_empty() {
                        continue;
                    }
                    let write_res = tokio::time::timeout(IRC_WRITE_TIMEOUT, async {
                        writer
                            .write_all(wire_batch.as_bytes())
                            .await
                            .map_err(|e| e.to_string())?;
                        writer.flush().await.map_err(|e| e.to_string())
                    })
                    .await;
                    match write_res {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => break Err(format!("IRC Schreibfehler: {e}")),
                        Err(_) => break Err("IRC Write-Timeout".to_string()),
                    }
                }
            }
        };

        *self.outbound_tx.write().await = None;
        res
    }
}

#[async_trait]
impl PlatformAdapter for IrcAdapter {
    fn name(&self) -> &'static str {
        "irc"
    }

    async fn run(self: Arc<Self>, inbound: mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            if let Err(e) = self.run_connection_once(&inbound).await {
                tracing::warn!("irc disconnected: {e}");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let target = chat_id.strip_prefix("irc:").unwrap_or(chat_id).trim();
        Self::validate_no_irc_injection(target, "target")?;
        if target.is_empty() {
            return Err("Leeres IRC-Ziel".into());
        }
        let guard = self.outbound_tx.read().await;
        let Some(tx) = guard.as_ref() else {
            return Err("IRC-Verbindung nicht aktiv".into());
        };
        tx.send((target.to_string(), content.to_string()))
            .map_err(|e| format!("IRC send-Queue fehlgeschlagen: {e}"))?;
        Ok("ok".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn irc_parses_channel_pm_blocks_self_echo_and_ctcp() {
        let (_, chan) =
            IrcAdapter::parse_privmsg(":alice!a@host PRIVMSG #hermes :Hallo Welt", "hermesbot")
                .unwrap();
        assert_eq!(chan.chat_id, "#hermes");
        assert_eq!(chan.user_id, "alice");
        assert_eq!(chan.text, "Hallo Welt");

        let (_, dm) =
            IrcAdapter::parse_privmsg(":bob!b@host PRIVMSG hermesbot :Privat", "hermesbot").unwrap();
        assert_eq!(dm.chat_id, "bob");
        assert_eq!(dm.user_id, "bob");

        assert!(IrcAdapter::parse_privmsg(":hermesbot!b@h PRIVMSG #c :Echo", "hermesbot").is_none());
        assert!(IrcAdapter::parse_privmsg(":evil!e@h PRIVMSG hermesbot :\x01VERSION\x01", "hermesbot").is_none());
        assert!(IrcAdapter::parse_privmsg(":evil!e@h PRIVMSG hermesbot :\x01DCC SEND a 1 2 3\x01", "hermesbot").is_none());
    }

    #[tokio::test]
    async fn irc_rejects_crlf_target_injection() {
        let adapter = IrcAdapter::new(IrcConfig {
            server: "127.0.0.1".into(),
            port: 6667,
            nick: "hermesbot".into(),
            password: None,
            channels: vec!["#test".into()],
            use_tls: false,
            allowed_senders: vec![],
        });
        let err = adapter.send("#test\r\nQUIT :pwn", "hi").await.unwrap_err();
        assert!(err.contains("Steuerzeichen"));
    }

    #[tokio::test]
    async fn irc_mock_handshake_ping_pong_allowlist_and_send() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(sock);
            let mut br = BufReader::new(r);
            let mut log = String::new();
            let mut line = String::new();
            let mut sent_welcome = false;
            let mut sent_privmsg = false;
            while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                log.push_str(&line);
                if line.starts_with("USER ") && !sent_welcome {
                    sent_welcome = true;
                    w.write_all(b":mock.irc 001 hermesbot :Welcome\r\nPING :chk1\r\n")
                        .await
                        .unwrap();
                } else if line.starts_with("PONG :chk1") && !sent_privmsg {
                    sent_privmsg = true;
                    w.write_all(b":stranger!s@h PRIVMSG #hermes :Blocked\r\n")
                        .await
                        .unwrap();
                    w.write_all(b":alice!a@h PRIVMSG #hermes :Erlaubt\r\n")
                        .await
                        .unwrap();
                } else if line.starts_with("PRIVMSG #hermes :Antwort") {
                    break;
                }
                line.clear();
            }
            let _ = done_tx.send(log);
        });

        let adapter = Arc::new(IrcAdapter::new(IrcConfig {
            server: "127.0.0.1".into(),
            port,
            nick: "hermesbot".into(),
            password: None,
            channels: vec!["#hermes".into()],
            use_tls: false,
            allowed_senders: vec!["alice".into()],
        }));
        let (in_tx, mut in_rx) = mpsc::unbounded_channel();
        let runner_a = Arc::clone(&adapter);
        let handle = tokio::spawn(async move { runner_a.run(in_tx).await });

        let pm = tokio::time::timeout(Duration::from_secs(5), in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pm.user_id, "alice");
        assert_eq!(pm.text, "Erlaubt");

        adapter.send("#hermes", "Antwort vom Bot").await.unwrap();
        let log = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        handle.abort();
        assert!(log.contains("NICK hermesbot"));
        assert!(log.contains("JOIN #hermes"));
        assert!(log.contains("PONG :chk1"));
        assert!(log.contains("PRIVMSG #hermes :Antwort vom Bot"));
    }

    #[test]
    fn irc_parses_ampersand_channel_and_ignores_non_privmsg_or_empty() {
        assert!(IrcAdapter::parse_privmsg("PING :srv", "bot").is_none());
        assert!(IrcAdapter::parse_privmsg(":alice!a@h NOTICE #chan :notice", "bot").is_none());
        assert!(IrcAdapter::parse_privmsg(":alice!a@h PRIVMSG #chan :   ", "bot").is_none());

        let (prefix, amp) =
            IrcAdapter::parse_privmsg(":Alice!u@host.org PRIVMSG &local :Hi", "BOT").unwrap();
        assert_eq!(prefix, "Alice!u@host.org");
        assert_eq!(amp.chat_id, "&local");
        assert_eq!(amp.user_id, "Alice");

        let adapter = IrcAdapter::new(IrcConfig {
            server: "127.0.0.1".into(),
            port: 6667,
            nick: "bot".into(),
            password: None,
            channels: vec![],
            use_tls: false,
            allowed_senders: vec!["alice!u@host.org".into()],
        });
        assert_eq!(adapter.name(), "irc");
        assert!(adapter.sender_allowed("Alice", "Alice!u@host.org"));
        assert!(!adapter.sender_allowed("Mallory", "Mallory!u@host.org"));
    }

    #[tokio::test]
    async fn irc_send_validates_empty_target_and_disconnected_state() {
        let adapter = IrcAdapter::new(IrcConfig {
            server: "127.0.0.1".into(),
            port: 6667,
            nick: "bot".into(),
            password: None,
            channels: vec![],
            use_tls: false,
            allowed_senders: vec![],
        });
        assert!(adapter.send("irc:   ", "hi").await.unwrap_err().contains("Leeres"));
        assert!(adapter.send("#chan", "hi").await.unwrap_err().contains("nicht aktiv"));
    }

    #[test]
    fn irc_blocks_bare_cr_ctcp_whitespace_nick_and_chunks_utf8_by_byte_length() {
        // 1. Whitespace in nick and target rejected
        assert!(IrcAdapter::validate_no_irc_injection("bad nick", "nick").is_err());
        assert!(IrcAdapter::validate_no_irc_injection("nick\x01", "nick").is_err());
        assert!(IrcAdapter::validate_no_irc_injection("#chan key", "target").is_err());

        // 2. Bare `\r` splits into separate PRIVMSG lines and strips `\x01` / C0 controls
        let lines = IrcAdapter::sanitize_outbound_lines(
            "Hello\rJOIN #evil\r\x01ACTION pwn\x01\n\x07bell",
        );
        assert_eq!(lines, vec!["Hello", "JOIN #evil", "ACTION pwn", "bell"]);
        assert!(lines.iter().all(|l| !l.contains(['\r', '\n', '\0', '\x01'])));

        // 3. Multi-byte UTF-8 chunked by <= 400 bytes (NOT 400 chars = 1600 bytes!)
        let emojis = "🦀".repeat(250); // 250 chars = 1000 UTF-8 bytes
        let chunks = IrcAdapter::chunk_irc_line_bytes(&emojis, 400);
        assert_eq!(chunks.len(), 3);
        for c in &chunks {
            assert!(c.len() <= 400, "chunk byte len {} > 400", c.len());
        }
        assert_eq!(chunks.concat(), emojis);

        // 4. Hostmask allowlist parity with BotRunner `is_platform_sender_authorized`
        let (_, pm) =
            IrcAdapter::parse_privmsg(":Alice!u@trusted.host PRIVMSG #c :Hi", "bot").unwrap();
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.set_config("irc.allowed_senders", "alice!u@trusted.host")
            .unwrap();
        assert!(crate::is_platform_sender_authorized(
            &db,
            "irc",
            &pm.user_id,
            pm.username.as_deref()
        ));
        assert!(!crate::is_platform_sender_authorized(
            &db,
            "irc",
            "Alice",
            Some("Alice!u@untrusted.host")
        ));
    }
}
