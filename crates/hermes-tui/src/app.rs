//! WP-5.1: TUI-App-Loop — crossterm-Raw-Mode + Gateway-WS in einem tokio-select.

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, Result};
use crossterm::{
    event::{self, Event as CtEvent, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use futures_util::StreamExt;
use ratatui::{backend::CrosstermBackend, Terminal};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::client::{
    is_loopback_gateway_url, load_local_loopback_token, percent_encode_query_component, ClientMsg,
    GatewayClient,
};
use crate::state::{Key, Outgoing, TranscriptItem, TuiState};

/// Leichtgewichtiger HTTP/1.1-REST-Client für TUI-Slash-Befehle (`/fork`, `/export`)
/// mit automatischer Bearer-Auth-Unterstützung (ohne zusätzliche Crate-Abhängigkeiten).
#[derive(Debug, Clone)]
pub struct TuiClient {
    host: String,
    port: u16,
    token: Option<String>,
    profile: Option<String>,
}

impl TuiClient {
    /// Erzeugt einen `TuiClient` für `gateway_url` mit explizitem optionalem Bearer-Token.
    pub fn new(gateway_url: &str, token: Option<String>) -> Self {
        let (host, port, profile) = parse_gateway_target(gateway_url);
        let clean_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        Self {
            host,
            port,
            token: clean_token,
            profile,
        }
    }

    /// Erzeugt einen `TuiClient` aus `gateway_url` und löst bei Loopback automatisch das lokale Token auf.
    pub fn from_gateway_url(gateway_url: &str) -> Self {
        let env_token = std::env::var("HERMES_GATEWAY_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let token = env_token.or_else(|| {
            if is_loopback_gateway_url(gateway_url) {
                load_local_loopback_token()
            } else {
                None
            }
        });
        Self::new(gateway_url, token)
    }

    /// `POST /api/sessions/{id}/fork` mit optionalem Titel und Bearer-Auth.
    pub async fn fork_session(&self, session_id: &str, title: Option<&str>) -> Result<Value> {
        let encoded_id = percent_encode_query_component(session_id);
        let path = format!("/api/sessions/{encoded_id}/fork");
        let body = match title.map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) => json!({ "title": t }).to_string(),
            None => "{}".to_string(),
        };
        self.request_json("POST", &path, Some(&body)).await
    }

    /// `GET /api/sessions/{id}/export?format={md|html|json}` mit Bearer-Auth.
    pub async fn export_session(&self, session_id: &str, format: &str) -> Result<Value> {
        let encoded_id = percent_encode_query_component(session_id);
        let encoded_fmt = percent_encode_query_component(format);
        let path = format!("/api/sessions/{encoded_id}/export?format={encoded_fmt}");
        self.request_json("GET", &path, None).await
    }

    async fn request_json(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value> {
        let mut stream = tokio::net::TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| anyhow!("Gateway-HTTP nicht erreichbar ({}:{}): {e}", self.host, self.port))?;
        let host_header = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if let Some(ref tok) = self.token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(ref prof) = self.profile {
            req.push_str(&format!("X-Hermes-Profile: {prof}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req.push_str("\r\n");
        let mut wire = Vec::with_capacity(req.len() + body_bytes.len());
        wire.extend_from_slice(req.as_bytes());
        wire.extend_from_slice(body_bytes);
        stream.write_all(&wire).await?;
        stream.flush().await?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let (status, payload) = parse_http_json_response(&raw)?;
        if status >= 400 {
            let err_msg = payload["error"]
                .as_str()
                .unwrap_or("HTTP-Fehler vom Gateway");
            return Err(anyhow!("HTTP {status}: {err_msg}"));
        }
        Ok(payload)
    }
}

fn parse_gateway_target(url: &str) -> (String, u16, Option<String>) {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let (head, query) = match without_scheme.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (without_scheme, None),
    };
    let authority = head.split(['/', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').unwrap_or((rest, ""));
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(8808);
        (h.to_string(), p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        (h.to_string(), p)
    } else {
        (
            if host_port.is_empty() {
                "127.0.0.1".to_string()
            } else {
                host_port.to_string()
            },
            8808,
        )
    };
    let profile = query.and_then(|q| {
        q.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k == "profile" && !v.trim().is_empty() {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
    });
    (host, port, profile)
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    out
}

fn parse_http_json_response(raw: &[u8]) -> Result<(u16, Value)> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("Ungültige HTTP-Antwort vom Gateway"))?;
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let status = header_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("HTTP-Statuscode konnte nicht gelesen werden"))?;
    let is_chunked = header_str.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &raw[header_end + 4..];
    let decoded = if is_chunked {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };
    let json: Value = serde_json::from_slice(&decoded)
        .map_err(|e| anyhow!("Ungültiges JSON vom Gateway (HTTP {status}): {e}"))?;
    Ok((status, json))
}

fn sanitize_export_filename(raw: Option<&str>, ext: &str) -> String {
    let base = raw
        .and_then(|s| s.rsplit(['/', '\\']).next())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("..") && !s.chars().any(|c| c.is_control()));
    match base {
        Some(name) => name.to_string(),
        None => format!("hermes-export.{ext}"),
    }
}

/// Führt lokale HTTP-Slash-Befehle (`/fork`, `/export`) über `TuiClient` aus.
/// Liefert `true`, wenn der Request verarbeitet wurde (nicht über WS weiterleiten).
pub async fn handle_tui_slash_http(
    http: &TuiClient,
    state: &mut TuiState,
    req: &Outgoing,
    export_dir: Option<&Path>,
) -> bool {
    match req.method.as_str() {
        "sessions.fork" => {
            let sid = req.params["session_id"].as_str().unwrap_or("");
            let title = req.params["title"].as_str();
            match http.fork_session(sid, title).await {
                Ok(v) if v["ok"].as_bool() == Some(true) => {
                    let new_id = v["session_id"].as_str().unwrap_or("").to_string();
                    let new_title = v["title"].as_str().unwrap_or(&new_id).to_string();
                    let copied = v["messages_copied"].as_u64().unwrap_or(0);
                    if !new_id.is_empty() {
                        state.status.session_id = new_id.clone();
                    }
                    state.push_transcript(TranscriptItem::System(format!(
                        "Session geforkt → {new_id} ({new_title}, {copied} Messages)"
                    )));
                }
                Ok(v) => {
                    let err = v["error"].as_str().unwrap_or("Unbekannter Fehler");
                    state.push_transcript(TranscriptItem::System(format!(
                        "Fork fehlgeschlagen: {err}"
                    )));
                }
                Err(e) => {
                    state.push_transcript(TranscriptItem::System(format!(
                        "Fork fehlgeschlagen: {e}"
                    )));
                }
            }
            true
        }
        "sessions.export" => {
            let sid = req.params["session_id"].as_str().unwrap_or("");
            let fmt = req.params["format"].as_str().unwrap_or("md");
            match http.export_session(sid, fmt).await {
                Ok(v) if v["ok"].as_bool() == Some(true) => {
                    let content = v["content"].as_str().unwrap_or("");
                    let out_fmt = v["format"].as_str().unwrap_or(fmt);
                    let fname = sanitize_export_filename(v["filename"].as_str(), out_fmt);
                    let dir = export_dir
                        .map(Path::to_path_buf)
                        .or_else(|| std::env::current_dir().ok())
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    let dest = dir.join(&fname);
                    match std::fs::write(&dest, content) {
                        Ok(()) => {
                            state.push_transcript(TranscriptItem::System(format!(
                                "Session exportiert ({out_fmt}) → {}",
                                dest.display()
                            )));
                        }
                        Err(e) => {
                            state.push_transcript(TranscriptItem::System(format!(
                                "Export-Datei konnte nicht geschrieben werden: {e}"
                            )));
                        }
                    }
                }
                Ok(v) => {
                    let err = v["error"].as_str().unwrap_or("Unbekannter Fehler");
                    state.push_transcript(TranscriptItem::System(format!(
                        "Export fehlgeschlagen: {err}"
                    )));
                }
                Err(e) => {
                    state.push_transcript(TranscriptItem::System(format!(
                        "Export fehlgeschlagen: {e}"
                    )));
                }
            }
            true
        }
        _ => false,
    }
}

/// Läuft den TUI-Event-Loop gegen `gateway_url`; kehrt bei Beenden zurück.
pub async fn run(gateway_url: &str) -> Result<()> {
    let mut client = GatewayClient::connect(gateway_url).await?;
    let http_client = TuiClient::from_gateway_url(gateway_url);
    let mut state = TuiState::new();
    state.status.connected = true;

    // Modell/Provider für die Statuszeile nachladen (best-effort).
    if let Ok(id) = client.send_request("model.options", json!({})) {
        state.pending.insert(id, "model.options".to_string());
    }

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    // Terminal-Guard: stellt Raw-Mode/Alt-Screen auch bei Panics wieder her.
    struct TermGuard;
    impl Drop for TermGuard {
        fn drop(&mut self) {
            let _ = execute!(std::io::stdout(), LeaveAlternateScreen);
            let _ = disable_raw_mode();
        }
    }
    let _guard = TermGuard;

    let mut events = event::EventStream::new();
    loop {
        terminal.draw(|f| crate::render::render(&state, f))?;

        tokio::select! {
            maybe_ev = events.next() => {
                let Some(Ok(ev)) = maybe_ev else { break }; // Stream zu Ende → beenden
                match ev {
                    CtEvent::Key(key) if key.kind == KeyEventKind::Press => {
                        let (outgoing, quit) = state.handle_key(map_key(key));
                        for req in outgoing {
                            if !handle_tui_slash_http(&http_client, &mut state, &req, None).await {
                                send_out(&mut client, &mut state, req);
                            }
                        }
                        if quit {
                            break;
                        }
                    }
                    CtEvent::Paste(text) if !text.is_empty() => {
                        // Bracketed-Paste (Multi-Line): kompletter Text in die Eingabe.
                        let (outgoing, quit) = state.handle_key(Key::Paste(text));
                        for req in outgoing {
                            if !handle_tui_slash_http(&http_client, &mut state, &req, None).await {
                                send_out(&mut client, &mut state, req);
                            }
                        }
                        if quit {
                            break;
                        }
                    }
                    CtEvent::Resize(_, _) => {} // draw() holt die neue Größe automatisch
                    _ => {}
                }
            }
            maybe_msg = client.next_message() => {
                let Some(msg) = maybe_msg else {
                    state.status.connected = false;
                    break; // WS geschlossen → beenden
                };
                match msg {
                    ClientMsg::Response { id, result } => match result {
                        Ok(v) => {
                            let outgoing = state.handle_client_msg(Some(id), "response", &v);
                            for req in outgoing {
                                send_out(&mut client, &mut state, req);
                            }
                        }
                        Err(e) => {
                            // Request fehlgeschlagen — pending aufräumen + System-Zeile.
                            state.pending.remove(&id);
                            state.push_transcript(TranscriptItem::System(format!("Gateway-Fehler: {e}")));
                        }
                    },
                    ClientMsg::Event { event_type, payload } => {
                        let outgoing = state.handle_client_msg(None, &event_type, &payload);
                        for req in outgoing {
                            send_out(&mut client, &mut state, req);
                        }
                    }
                }
            }
        }
    }

    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    client.close().await;
    Ok(())
}

/// Sendet einen ausgehenden Request und merkt sich die ID für das Response-Routing.
fn send_out(client: &mut GatewayClient, state: &mut TuiState, req: Outgoing) {
    match client.send_request(&req.method, req.params) {
        Ok(id) => {
            state.pending.insert(id, req.method.clone());
        }
        Err(e) => {
            state.push_transcript(TranscriptItem::System(format!("Sendefehler: {e}")));
        }
    }
}

/// Mappt crossterm-KeyEvents auf die abstrakten TUI-Keys.
fn map_key(key: crossterm::event::KeyEvent) -> Key {
    // Ctrl+Q / Ctrl+C beenden immer (vor dem Char-Match prüfen).
    if key.modifiers.contains(crossterm::event::KeyModifiers::CONTROL) {
        return match key.code {
            KeyCode::Char('c') | KeyCode::Char('q') => Key::Quit,
            _ => Key::Char('\u{0}'), // ignorieren
        };
    }
    match key.code {
        KeyCode::Char(c) if !c.is_control() => Key::Char(c),
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Backspace => Key::Backspace,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        _ => Key::Char('\u{0}'), // ignorieren (Steuerzeichen etc.)
    }
}

/// Wartet, bis der Gateway-Port erreichbar ist (für den Auto-Spawn-Fall).
pub async fn wait_for_port(host: &str, port: u16, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect((host, port)).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

/// Löst die Gateway-URL aus Env/Default auf (CLI übergibt das Ergebnis an `run`).
pub fn resolve_gateway_url() -> String {
    let base = if let Ok(url) = std::env::var("RUSTY_HERMES_GATEWAY_URL")
        && !url.is_empty()
    {
        url
    } else if let Some(rec) = hermes_state::ledger::list_attachable().into_iter().next() {
        rec.dial_url()
    } else {
        "http://127.0.0.1:8808".to_string()
    };
    attach_profile_query(&base, std::env::var("RUSTY_HERMES_PROFILE").ok().as_deref())
}

pub fn attach_profile_query(base: &str, profile: Option<&str>) -> String {
    let Some(p) = profile.map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default")) else {
        return base.to_string();
    };
    if base.contains("profile=") {
        return base.to_string();
    }
    let sep = if base.contains('?') { '&' } else { '?' };
    let encoded = crate::client::percent_encode_query_component(p);
    format!("{base}{sep}profile={encoded}")
}

/// Extrahiert sicher den TCP-Port aus URLs wie `http://127.0.0.1:9910/api/ws?profile=work`.
pub fn parse_gateway_port(url: &str) -> u16 {
    let without_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    authority
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8808)
}

/// Startet das Gateway als Kind-Prozess, wenn kein Port antwortet (Local-Bootstrap).
pub async fn spawn_gateway_if_needed(url: &str) -> Result<Option<std::process::Child>> {
    let port = parse_gateway_port(url);
    if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
        return Ok(None); // schon erreichbar
    }
    let exe = std::env::current_exe()?;
    let child = std::process::Command::new(exe)
        .args(["gateway", "--port", &port.to_string()])
        .spawn()
        .map_err(|e| anyhow!("Gateway-Start fehlgeschlagen: {e}"))?;
    Ok(Some(child))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyEvent, KeyModifiers};

    #[test]
    fn parse_gateway_port_handles_paths_queries_ipv6_and_fallbacks() {
        assert_eq!(parse_gateway_port("http://127.0.0.1:9123/api/ws?profile=work"), 9123);
        assert_eq!(parse_gateway_port("https://[::1]:7788/chat?x=1"), 7788);
        assert_eq!(parse_gateway_port("http://127.0.0.1/no-port?k=1:2"), 8808);
        assert_eq!(parse_gateway_port("not-a-url"), 8808);
    }

    #[test]
    fn attach_profile_query_and_map_key_handle_edge_cases() {
        assert_eq!(attach_profile_query("http://127.0.0.1:8808", None), "http://127.0.0.1:8808");
        assert_eq!(attach_profile_query("http://127.0.0.1:8808", Some("default")), "http://127.0.0.1:8808");
        assert_eq!(
            attach_profile_query("http://127.0.0.1:8808", Some("work")),
            "http://127.0.0.1:8808?profile=work"
        );
        assert_eq!(
            attach_profile_query("http://127.0.0.1:8808?token=x", Some("work")),
            "http://127.0.0.1:8808?token=x&profile=work"
        );
        assert_eq!(
            attach_profile_query("http://127.0.0.1:8808?profile=old", Some("work")),
            "http://127.0.0.1:8808?profile=old"
        );

        assert_eq!(map_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)), Key::Quit);
        assert_eq!(map_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL)), Key::Quit);
        assert_eq!(map_key(KeyEvent::new(KeyCode::Char('ö'), KeyModifiers::NONE)), Key::Char('ö'));
        assert_eq!(map_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)), Key::Enter);
    }

    #[test]
    fn slash_fork_command_calls_http_endpoint_with_bearer_auth_and_updates_session() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel::<String>();

            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdrs = String::from_utf8_lossy(&raw[..hdr_end]);
                        let content_len = hdrs
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req_text = String::from_utf8_lossy(&raw).to_string();
                let _ = tx.send(req_text);
                let body = json!({
                    "ok": true,
                    "session_id": "fork_99",
                    "parent_session_id": "sess-1",
                    "title": "Branch Alpha",
                    "messages_copied": 3
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            });

            let mut state = TuiState::new();
            state.status.session_id = "sess-1".to_string();
            for ch in "/fork Branch Alpha".chars() {
                state.handle_key(Key::Char(ch));
            }
            let (outgoing, quit) = state.handle_key(Key::Enter);
            assert!(!quit);
            assert_eq!(outgoing.len(), 1);
            assert_eq!(outgoing[0].method, "sessions.fork");

            let http = TuiClient::new(&format!("http://127.0.0.1:{port}"), Some("tui-secret-42".into()));
            let handled = handle_tui_slash_http(&http, &mut state, &outgoing[0], None).await;
            assert!(handled);
            assert_eq!(state.status.session_id, "fork_99");
            assert!(state.transcript.iter().any(|item| matches!(
                item,
                TranscriptItem::System(msg) if msg.contains("fork_99") && msg.contains("Branch Alpha")
            )));

            let captured = rx.await.unwrap();
            assert!(captured.starts_with("POST /api/sessions/sess-1/fork HTTP/1.1\r\n"), "{captured}");
            assert!(captured.contains("Authorization: Bearer tui-secret-42\r\n"), "{captured}");
            assert!(captured.contains("\"title\":\"Branch Alpha\""), "{captured}");
            let _ = srv.await;
        });
    }

    #[test]
    fn slash_export_command_calls_http_endpoint_with_bearer_auth_and_writes_file() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel::<String>();

            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdrs = String::from_utf8_lossy(&raw[..hdr_end]);
                        let content_len = hdrs
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req_text = String::from_utf8_lossy(&raw).to_string();
                let _ = tx.send(req_text);
                let body = json!({
                    "ok": true,
                    "format": "html",
                    "session_id": "sess-exp",
                    "filename": "hermes-demo.html",
                    "content": "<!DOCTYPE html><html><body>exported</body></html>"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            });

            let unique_dir = std::env::temp_dir().join(format!(
                "hermes-tui-export-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&unique_dir).unwrap();

            let mut state = TuiState::new();
            state.status.session_id = "sess-exp".to_string();

            // Invalid format must be rejected locally without sending an HTTP request.
            for ch in "/export xml".chars() {
                state.handle_key(Key::Char(ch));
            }
            let (bad_out, _) = state.handle_key(Key::Enter);
            assert!(bad_out.is_empty());
            assert!(state.transcript.iter().any(|item| matches!(
                item,
                TranscriptItem::System(msg) if msg.contains("Unbekanntes Export-Format")
            )));

            // Valid `/export html` calls GET /api/sessions/sess-exp/export?format=html with Bearer auth.
            for ch in "/export html".chars() {
                state.handle_key(Key::Char(ch));
            }
            let (outgoing, quit) = state.handle_key(Key::Enter);
            assert!(!quit);
            assert_eq!(outgoing.len(), 1);
            assert_eq!(outgoing[0].method, "sessions.export");

            let http = TuiClient::new(&format!("http://127.0.0.1:{port}"), Some("tui-secret-99".into()));
            let handled = handle_tui_slash_http(&http, &mut state, &outgoing[0], Some(&unique_dir)).await;
            assert!(handled);

            let out_file = unique_dir.join("hermes-demo.html");
            assert!(out_file.is_file(), "exported file must be written to disk");
            assert_eq!(
                std::fs::read_to_string(&out_file).unwrap(),
                "<!DOCTYPE html><html><body>exported</body></html>"
            );

            let captured = rx.await.unwrap();
            assert!(
                captured.starts_with("GET /api/sessions/sess-exp/export?format=html HTTP/1.1\r\n"),
                "{captured}"
            );
            assert!(captured.contains("Authorization: Bearer tui-secret-99\r\n"), "{captured}");

            let _ = std::fs::remove_dir_all(&unique_dir);
            let _ = srv.await;
        });
    }
}
