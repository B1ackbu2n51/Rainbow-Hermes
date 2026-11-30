//! WP-5.1: TUI-App-Loop — crossterm-Raw-Mode + Gateway-WS in einem tokio-select.

use std::time::Duration;

use anyhow::{anyhow, Result};
use crossterm::{
    event::{self, Event as CtEvent, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use futures_util::StreamExt;
use ratatui::{backend::CrosstermBackend, Terminal};
use serde_json::json;

use crate::client::{ClientMsg, GatewayClient};
use crate::state::{Key, Outgoing, TuiState};

/// Läuft den TUI-Event-Loop gegen `gateway_url`; kehrt bei Beenden zurück.
pub async fn run(gateway_url: &str) -> Result<()> {
    let mut client = GatewayClient::connect(gateway_url).await?;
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
                            send_out(&mut client, &mut state, req);
                        }
                        if quit {
                            break;
                        }
                    }
                    CtEvent::Paste(text) if !text.is_empty() => {
                        // Bracketed-Paste (Multi-Line): kompletter Text in die Eingabe.
                        let (outgoing, quit) = state.handle_key(Key::Paste(text));
                        for req in outgoing {
                            send_out(&mut client, &mut state, req);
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
                            use crate::state::TranscriptItem;
                            state.transcript.push(TranscriptItem::System(format!("Gateway-Fehler: {e}")));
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
            use crate::state::TranscriptItem;
            state.transcript.push(TranscriptItem::System(format!("Sendefehler: {e}")));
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
}
