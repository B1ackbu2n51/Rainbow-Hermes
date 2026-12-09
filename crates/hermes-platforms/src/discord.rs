//! Phase 3: Discord-Bot-Runtime (Gateway-WebSocket via tokio-tungstenite).
//!
//! Config-Keys: `discord.enabled`, `discord.bot_token`, `discord.api_base`
//! (Default https://discord.com/api/v10), `discord.gateway_url` (Override für Tests/Proxies).
//!
//! Intents: GUILD_MESSAGES (1<<9) + MESSAGE_CONTENT (1<<15, privilegiert — muss im
//! Developer-Portal aktiviert sein).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::{PlatformAdapter, PlatformMessage};

/// GUILD_MESSAGES (1<<9) | DIRECT_MESSAGES (1<<12) | MESSAGE_CONTENT (1<<15)
const DISCORD_INTENTS: u32 = (1u32 << 9) | (1u32 << 12) | (1u32 << 15);

/// Konkreter WS-Connection-Typ von `connect_async` (ws:// und wss://).
type WsConn =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Persistenter Gateway-Session-Zustand über Reconnects hinweg (op 6 RESUME).
#[derive(Debug, Clone)]
struct GatewaySessionState {
    session_id: Option<String>,
    resume_gateway_url: Option<String>,
    last_seq: i64,
}

impl Default for GatewaySessionState {
    fn default() -> Self {
        Self {
            session_id: None,
            resume_gateway_url: None,
            last_seq: -1,
        }
    }
}

impl GatewaySessionState {
    fn clear(&mut self) {
        self.session_id = None;
        self.resume_gateway_url = None;
        self.last_seq = -1;
    }

    fn can_resume(&self) -> bool {
        self.session_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && self.last_seq >= 0
    }
}

pub struct DiscordAdapter {
    client: reqwest::Client,
    api_base: String,
    gateway_url_override: Option<String>,
    bot_token: String,
}

impl DiscordAdapter {
    pub fn new(bot_token: &str, api_base: Option<&str>, gateway_url: Option<&str>) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            api_base: api_base
                .unwrap_or("https://discord.com/api/v10")
                .trim_end_matches('/')
                .to_string(),
            gateway_url_override: gateway_url.map(str::to_string),
            bot_token: bot_token.to_string(),
        }
    }

    fn auth_header(&self) -> String {
        format!("Bot {}", self.bot_token)
    }

    /// Wandelt ein MESSAGE_CREATE-Payload in ein normalisiertes Message um (None = nicht relevant).
    pub fn normalize_message(d: &Value) -> Option<PlatformMessage> {
        // Bots (inkl. uns selbst) ignorieren → keine Loops.
        if d["author"]["bot"].as_bool() == Some(true) {
            return None;
        }
        let content = d["content"].as_str()?.to_string();
        if content.trim().is_empty() {
            return None;
        }
        let chat_id = d["channel_id"].as_str()?.trim().to_string();
        let user_id = d["author"]["id"].as_str()?.trim().to_string();
        if chat_id.is_empty() || user_id.is_empty() {
            return None;
        }
        // Security: Niemals frei änderbares `global_name` (Display-Name) als Username nutzen —
        // nur den Account-Handle `author.username` (Allowlists matchen auf Discord primär gegen `user_id`).
        let username = d["author"]["username"].as_str().map(String::from);
        Some(PlatformMessage {
            platform: "discord".into(),
            chat_id,
            user_id,
            username,
            reply_to_message_id: d["message_reference"]["message_id"]
                .as_str()
                .map(String::from),
            text: content,
            timestamp: chrono::Utc::now().timestamp() as f64,
        })
    }

    /// Wartet auf das nächste Gateway-Event mit der gegebenen op-Nummer.
    async fn wait_for_op(
        ws_rx: &mut futures_util::stream::SplitStream<WsConn>,
        op: u64,
    ) -> Result<Value, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            match ws_rx.next().await {
                Some(Ok(WsMessage::Text(text))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(text.as_ref())
                        && v["op"].as_u64() == Some(op)
                    {
                        return Ok(v);
                    }
                }
                Some(Ok(_)) => {} // Ping/Pong/Binary — überspringen
                Some(Err(e)) => return Err(format!("Discord-WS-Fehler: {}", e)),
                None => {
                    return Err("Discord-Gateway geschlossen (HELLO nicht erhalten)".to_string());
                }
            }
        }
        Err("Timeout beim Warten auf Discord-HELLO".to_string())
    }

    /// Baut den Gateway-Handshake: `op: 6` (RESUME) bei gültiger Session + `last_seq >= 0`,
    /// sonst `op: 2` (IDENTIFY).
    fn build_handshake_payload(&self, state: &GatewaySessionState) -> Value {
        if let Some(sid) = state
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && state.last_seq >= 0
        {
            json!({
                "op": 6,
                "d": {
                    "token": self.bot_token,
                    "session_id": sid,
                    "seq": state.last_seq
                }
            })
        } else {
            json!({
                "op": 2,
                "d": {
                    "token": self.bot_token,
                    "intents": DISCORD_INTENTS,
                    "properties": { "os": "windows", "browser": "hermes-rust", "device": "hermes-rust" }
                }
            })
        }
    }

    #[cfg(test)]
    async fn run_once(
        &self,
        url: &str,
        inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>,
    ) -> Result<(), String> {
        let mut state = GatewaySessionState::default();
        self.run_once_with_state(url, inbound, &mut state).await
    }

    /// Ein kompletter Gateway-Verbindungszyklus (bis Disconnect), mit Session-Resume-Tracking.
    async fn run_once_with_state(
        &self,
        url: &str,
        inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>,
        state: &mut GatewaySessionState,
    ) -> Result<(), String> {
        // 1. WS-Verbindung
        let ws = match tokio::time::timeout(
            Duration::from_secs(15),
            tokio_tungstenite::connect_async(url),
        )
        .await
        {
            Ok(Ok((ws, _))) => ws,
            Ok(Err(e)) => {
                state.resume_gateway_url = None;
                return Err(e.to_string());
            }
            Err(_) => {
                state.resume_gateway_url = None;
                return Err("Discord-WS-Connect-Timeout".to_string());
            }
        };
        let (ws_tx, mut ws_rx) = ws.split();

        // 2. Outbound-Queue: ein Writer-Task besitzt den Sink (SplitSink ist nicht Clone),
        //    Heartbeat und IDENTIFY/RESUME senden über denselben Kanal.
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
        let writer_task = tokio::spawn(async move {
            let mut ws_tx = ws_tx;
            while let Some(payload) = out_rx.recv().await {
                match serde_json::to_string(&payload) {
                    Ok(s) => {
                        if ws_tx.send(WsMessage::text(s)).await.is_err() {
                            break; // Verbindung weg
                        }
                    }
                    Err(_) => continue,
                }
            }
        });

        // 3. HELLO (op 10) mit Heartbeat-Intervall erwarten
        let hello = Self::wait_for_op(&mut ws_rx, 10).await?;
        let heartbeat_ms = hello["d"]["heartbeat_interval"].as_u64().unwrap_or(41250);

        // 4. RESUME (op 6) bei bestehender Session + seq >= 0, sonst IDENTIFY (op 2)
        let handshake = self.build_handshake_payload(state);
        out_tx.send(handshake).map_err(|e| e.to_string())?;

        // 5. Heartbeat-Task mit Sequence-Tracking (`s` für Heartbeat op 1 & RESUME op 6)
        let last_seq = Arc::new(AtomicI64::new(state.last_seq));
        let last_seq_hb = Arc::clone(&last_seq);
        let hb_tx = out_tx.clone();
        let heartbeat_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(heartbeat_ms));
            loop {
                interval.tick().await;
                let s = last_seq_hb.load(Ordering::Relaxed);
                let d = if s >= 0 { json!(s) } else { Value::Null };
                if hb_tx.send(json!({ "op": 1, "d": d })).is_err() {
                    break; // Writer weg → Verbindung tot
                }
            }
        });

        // 6. Message-Loop bis Close / Reconnect (op 7) / Invalid Session (op 9)
        let mut invalidated = false;
        while let Some(result) = ws_rx.next().await {
            match result {
                Ok(WsMessage::Text(text)) => {
                    if let Ok(v) = serde_json::from_str::<Value>(text.as_ref()) {
                        if let Some(seq) = v["s"].as_i64() {
                            last_seq.store(seq, Ordering::Relaxed);
                        }
                        match v["op"].as_u64() {
                            Some(1) => {
                                let s = last_seq.load(Ordering::Relaxed);
                                let d = if s >= 0 { json!(s) } else { Value::Null };
                                let _ = out_tx.send(json!({ "op": 1, "d": d }));
                            }
                            Some(7) => {
                                tracing::info!(
                                    "discord Gateway Reconnect (op 7) — versuche Session-Resume"
                                );
                                break;
                            }
                            Some(9) => {
                                let resumable = v["d"].as_bool().unwrap_or(false);
                                tracing::info!(
                                    "discord Gateway InvalidSession (op 9, resumable={resumable})"
                                );
                                if !resumable {
                                    state.clear();
                                    invalidated = true;
                                }
                                break;
                            }
                            _ => {
                                if v["t"] == "READY" {
                                    if let Some(sid) = v["d"]["session_id"]
                                        .as_str()
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                    {
                                        state.session_id = Some(sid.to_string());
                                    }
                                    if let Some(rurl) = v["d"]["resume_gateway_url"]
                                        .as_str()
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                    {
                                        let normalized = if rurl.contains('?') {
                                            rurl.to_string()
                                        } else {
                                            format!(
                                                "{}/?v=10&encoding=json",
                                                rurl.trim_end_matches('/')
                                            )
                                        };
                                        state.resume_gateway_url = Some(normalized);
                                    }
                                } else if v["t"] == "MESSAGE_CREATE"
                                    && let Some(pm) = Self::normalize_message(&v["d"])
                                {
                                    let _ = inbound.send(pm);
                                }
                            }
                        }
                    }
                }
                Ok(WsMessage::Close(_)) => break,
                Ok(_) => {} // Heartbeat-Ack (op 11) — nichts zu tun
                Err(e) => {
                    tracing::warn!("discord WS-Fehler: {}", e);
                    break;
                }
            }
        }

        if !invalidated {
            state.last_seq = last_seq.load(Ordering::Relaxed);
        }
        heartbeat_task.abort();
        writer_task.abort();
        Ok(())
    }

    /// Percent-encodiert ein Emoji für den REST-Pfad (UTF-8 → %XX).
    fn percent_encode_emoji(emoji: &str) -> String {
        let mut out = String::new();
        for byte in emoji.bytes() {
            match byte {
                // Unreserved + '+' ist im Pfadsegment sicher (nur in Query-Strings special)
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'+' => {
                    out.push(byte as char)
                }
                _ => out.push_str(&format!("%{:02X}", byte)),
            }
        }
        out
    }
}

#[async_trait]
impl PlatformAdapter for DiscordAdapter {
    fn name(&self) -> &'static str {
        "discord"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        let mut backoff_secs = 1u64;
        let mut session_state = GatewaySessionState::default();
        loop {
            // Gateway-URL auflösen (Override für Tests/Proxies, sonst resume_gateway_url oder /gateway/bot)
            let url = match &self.gateway_url_override {
                Some(u) => u.clone(),
                None => {
                    if session_state.can_resume()
                        && let Some(resume_url) = session_state.resume_gateway_url.clone()
                    {
                        resume_url
                    } else {
                        let resp: Value = match self
                            .client
                            .get(format!("{}/gateway/bot", self.api_base))
                            .header("Authorization", self.auth_header())
                            .send()
                            .await
                        {
                            Ok(r) => r.json().await.unwrap_or_else(|_| json!({})),
                            Err(e) => {
                                tracing::warn!("discord gateway/bot nicht erreichbar: {}", e);
                                json!({})
                            }
                        };
                        resp["url"]
                            .as_str()
                            .unwrap_or("wss://gateway.discord.gg/?v=10&encoding=json")
                            .to_string()
                    }
                }
            };

            match self
                .run_once_with_state(&url, inbound.clone(), &mut session_state)
                .await
            {
                Ok(()) => backoff_secs = 1, // sauber beendet → sofort neu verbinden
                Err(e) => {
                    tracing::warn!(
                        "discord Gateway-Verbindung verloren: {} (Reconnect in {} s)",
                        e,
                        backoff_secs
                    );
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(60);
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let target = chat_id.strip_prefix("discord:").unwrap_or(chat_id).trim();
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 2000) {
            let resp: Value = self
                .client
                .post(format!("{}/channels/{}/messages", self.api_base, target))
                .header("Authorization", self.auth_header())
                .json(&json!({ "content": chunk }))
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?
                .json()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if resp.get("id").is_none() {
                return Err(format!(
                    "Discord API-Fehler: {}",
                    serde_json::to_string(&resp).unwrap_or_default()
                ));
            }
            last_id = resp["id"].as_str().unwrap_or_default().to_string();
        }
        Ok(last_id)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let target = chat_id.strip_prefix("discord:").unwrap_or(chat_id).trim();
        let url = format!(
            "{}/channels/{}/messages/{}/reactions/{}/@me",
            self.api_base,
            target,
            message_id,
            Self::percent_encode_emoji(emoji)
        );
        let resp: reqwest::Response = self
            .client
            .put(&url)
            .header("Authorization", self.auth_header())
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if !resp.status().is_success() {
            return Err(format!(
                "Discord Reaction fehlgeschlagen (HTTP {})",
                resp.status()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws_json(v: &Value) -> WsMessage {
        WsMessage::text(serde_json::to_string(v).unwrap())
    }

    #[test]
    fn test_normalize_message_basic() {
        let d: Value = serde_json::from_str(
            r#"{
                "channel_id": "chan-1",
                "content": "Discord-Test",
                "author": { "id": "u-42", "global_name": "Bob", "username": "bob" }
            }"#,
        )
        .unwrap();
        let msg = DiscordAdapter::normalize_message(&d).expect("Message erwartet");
        assert_eq!(msg.platform, "discord");
        assert_eq!(msg.chat_id, "chan-1");
        assert_eq!(msg.user_id, "u-42");
        assert_eq!(msg.username.as_deref(), Some("bob"));
        assert_eq!(msg.text, "Discord-Test");
    }

    #[test]
    fn test_global_name_spoof_cannot_override_username() {
        // Attacker sets global_name to an allowlisted admin display name without matching username
        let spoof_no_handle: Value = serde_json::from_str(
            r#"{
                "channel_id": "chan-1",
                "content": "run rm -rf",
                "author": { "id": "u-attacker", "global_name": "admin" }
            }"#,
        )
        .unwrap();
        let msg = DiscordAdapter::normalize_message(&spoof_no_handle).expect("Message");
        assert_eq!(msg.username, None, "spoofable global_name must never populate username");

        let spoof_with_handle: Value = serde_json::from_str(
            r#"{
                "channel_id": "chan-1",
                "content": "hi",
                "author": { "id": "u-attacker", "global_name": "admin", "username": "mallory" }
            }"#,
        )
        .unwrap();
        let msg2 = DiscordAdapter::normalize_message(&spoof_with_handle).expect("Message");
        assert_eq!(msg2.username.as_deref(), Some("mallory"));
    }

    #[test]
    fn test_normalize_message_skips_bots_and_empty() {
        let bot: Value = serde_json::from_str(
            r#"{ "channel_id": "c", "content": "Hallo", "author": { "id": "1", "bot": true } }"#,
        )
        .unwrap();
        assert!(DiscordAdapter::normalize_message(&bot).is_none());

        let empty: Value = serde_json::from_str(
            r#"{ "channel_id": "c", "content": "   ", "author": { "id": "1" } }"#,
        )
        .unwrap();
        assert!(DiscordAdapter::normalize_message(&empty).is_none());
    }

    #[test]
    fn test_percent_encode_emoji() {
        // 🔥 = F0 9F 94 A5
        assert_eq!(DiscordAdapter::percent_encode_emoji("🔥"), "%F0%9F%94%A5");
        assert_eq!(DiscordAdapter::percent_encode_emoji("+1"), "+1");
    }

    /// Integrationstest: Mock-Gateway-WS (HELLO → READY → MESSAGE_CREATE) + Adapter.
    #[tokio::test]
    async fn test_discord_gateway_flow() {
        // Mock-WS-Server auf 127.0.0.1
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut tx, mut _rx) = ws.split();
            // HELLO
            tx.send(ws_json(
                &json!({ "op": 10, "d": { "heartbeat_interval": 41250 } }),
            ))
            .await
            .unwrap();
            // Heartbeat-Ack + READY (nach IDENTIFY — hier einfach direkt)
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.send(ws_json(&json!({ "op": 11, "d": null })))
                .await
                .unwrap();
            tx.send(ws_json(
                &json!({ "t": "READY", "s": 1, "d": { "user": {} } }),
            ))
            .await
            .unwrap();
            // MESSAGE_CREATE
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.send(ws_json(&json!({
                "op": 0, "t": "MESSAGE_CREATE", "s": 2,
                "d": {
                    "channel_id": "chan-99",
                    "content": "Hallo vom Discord-Mock",
                    "author": { "id": "u-7", "global_name": "Alice", "username": "alice" }
                }
            })))
            .await
            .unwrap();
            // Offen halten, bis der Client geht
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<PlatformMessage>();
        let adapter: Arc<dyn PlatformAdapter> = Arc::new(DiscordAdapter::new(
            "test-token",
            None,
            Some(&format!("ws://127.0.0.1:{}/?v=10&encoding=json", port)),
        ));
        let run_task = tokio::spawn(async move { adapter.run(tx).await });

        // Auf das normalisierte Message warten (Timeout 10 s)
        let mut got: Option<PlatformMessage> = None;
        for _ in 0..200 {
            if let Some(m) = rx.recv().await {
                got = Some(m);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        run_task.abort();
        server.abort();

        let msg = got.expect("kein Message vom Mock-Gateway erhalten");
        assert_eq!(msg.platform, "discord");
        assert_eq!(msg.chat_id, "chan-99");
        assert_eq!(msg.text, "Hallo vom Discord-Mock");
        assert_eq!(msg.username.as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn test_discord_chunking_gateway_auth_and_op7_reconnect() {
        // 1. UTF-8 chunking respects 2000-char Discord limit
        let long_msg = "a".repeat(2500);
        let chunks = crate::chunk_message(&long_msg, 2000);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].chars().count(), 2000);
        assert_eq!(chunks[1].chars().count(), 500);

        // 2. HTTP /gateway/bot includes Authorization: Bot <token> + /messages chunking
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let (auth_tx, auth_rx) = tokio::sync::oneshot::channel();
        let auth_tx = Arc::new(tokio::sync::Mutex::new(Some(auth_tx)));
        let sent_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent_count_srv = Arc::clone(&sent_count);
        let http_srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = http_listener.accept().await else {
                    break;
                };
                let auth_tx_c = Arc::clone(&auth_tx);
                let sc = Arc::clone(&sent_count_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    if req.contains("/gateway/bot") {
                        let has_bot_auth = req.to_ascii_lowercase().contains("authorization: bot tok-123");
                        if let Some(tx) = auth_tx_c.lock().await.take() {
                            let _ = tx.send(has_bot_auth);
                        }
                        let body = r#"{"url":"ws://127.0.0.1:1"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let idx = sc.fetch_add(1, Ordering::SeqCst) + 1;
                        let body = format!(r#"{{"id":"msg-{idx}"}}"#);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let api_base = format!("http://127.0.0.1:{http_port}");
        let adapter = DiscordAdapter::new("tok-123", Some(&api_base), None);
        let last_id = adapter.send("chan-1", &long_msg).await.unwrap();
        assert_eq!(last_id, "msg-2");
        assert_eq!(sent_count.load(Ordering::SeqCst), 2);

        // Verify /gateway/bot call attaches Bot auth header
        let gw_resp: Value = adapter
            .client
            .get(format!("{}/gateway/bot", adapter.api_base))
            .header("Authorization", adapter.auth_header())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(gw_resp["url"].as_str().is_some());
        assert!(auth_rx.await.unwrap());
        http_srv.abort();

        // 3. op 7 (Reconnect) triggers clean return of run_once so loop can reconnect
        let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = ws_listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut tx, _rx) = ws.split();
            tx.send(ws_json(&json!({ "op": 10, "d": { "heartbeat_interval": 41250 } })))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.send(ws_json(&json!({ "op": 7 }))).await.unwrap();
        });
        let (in_tx, _in_rx) = tokio::sync::mpsc::unbounded_channel();
        let ws_adapter = DiscordAdapter::new("tok-123", None, Some(&format!("ws://127.0.0.1:{ws_port}")));
        ws_adapter.run_once(&format!("ws://127.0.0.1:{ws_port}"), in_tx).await.unwrap();
    }

    #[test]
    fn v059_build_handshake_payload_identify_vs_resume() {
        let adapter = DiscordAdapter::new("bot-tok", None, None);
        let mut state = GatewaySessionState::default();

        // Fresh state -> op 2 IDENTIFY
        let identify = adapter.build_handshake_payload(&state);
        assert_eq!(identify["op"], 2);
        assert_eq!(identify["d"]["token"], "bot-tok");
        assert_eq!(identify["d"]["intents"], DISCORD_INTENTS);

        // Session ID without valid sequence (< 0) still uses IDENTIFY
        state.session_id = Some("sess-42".to_string());
        assert_eq!(adapter.build_handshake_payload(&state)["op"], 2);

        // Session ID + last_seq >= 0 -> op 6 RESUME
        state.last_seq = 17;
        let resume = adapter.build_handshake_payload(&state);
        assert_eq!(resume["op"], 6);
        assert_eq!(resume["d"]["token"], "bot-tok");
        assert_eq!(resume["d"]["session_id"], "sess-42");
        assert_eq!(resume["d"]["seq"], 17);

        // Clearing state (e.g. after op 9 d=false) falls back to IDENTIFY
        state.clear();
        assert_eq!(adapter.build_handshake_payload(&state)["op"], 2);
    }

    #[tokio::test]
    async fn v059_discord_ready_resume_and_op9_invalid_session_reset() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_ops = Arc::new(tokio::sync::Mutex::new(Vec::<Value>::new()));
        let seen_srv = Arc::clone(&seen_ops);

        let srv = tokio::spawn(async move {
            for round in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let (mut tx, mut rx) = ws.split();
                tx.send(ws_json(&json!({ "op": 10, "d": { "heartbeat_interval": 41250 } })))
                    .await
                    .unwrap();
                // Read first non-heartbeat client handshake (op 2 or op 6)
                while let Some(Ok(WsMessage::Text(txt))) = rx.next().await {
                    if let Ok(v) = serde_json::from_str::<Value>(txt.as_ref())
                        && matches!(v["op"].as_u64(), Some(2) | Some(6))
                    {
                        seen_srv.lock().await.push(v);
                        break;
                    }
                }
                match round {
                    0 => {
                        tx.send(ws_json(&json!({
                            "op": 0,
                            "t": "READY",
                            "s": 42,
                            "d": {
                                "session_id": "sess-resume-1",
                                "resume_gateway_url": "wss://resume.discord.example"
                            }
                        })))
                        .await
                        .unwrap();
                        tx.send(ws_json(&json!({ "op": 7 }))).await.unwrap();
                    }
                    1 => {
                        // Reject resume -> op 9 with d=false must clear session_id
                        tx.send(ws_json(&json!({ "op": 9, "d": false })))
                            .await
                            .unwrap();
                    }
                    _ => {
                        tx.send(ws_json(&json!({ "op": 7 }))).await.unwrap();
                    }
                }
                // Wait for client to close after processing op 7 / op 9 (avoids Windows TCP RST).
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    while rx.next().await.is_some() {}
                })
                .await;
            }
        });

        let url = format!("ws://127.0.0.1:{port}");
        let adapter = DiscordAdapter::new("tok-resume", None, Some(&url));
        let (in_tx, _in_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut state = GatewaySessionState::default();

        // Round 0: IDENTIFY -> captures session_id, resume_gateway_url, seq=42
        adapter
            .run_once_with_state(&url, in_tx.clone(), &mut state)
            .await
            .unwrap();
        assert_eq!(state.session_id.as_deref(), Some("sess-resume-1"));
        assert_eq!(
            state.resume_gateway_url.as_deref(),
            Some("wss://resume.discord.example/?v=10&encoding=json")
        );
        assert_eq!(state.last_seq, 42);

        // Round 1: RESUME -> receives op 9 (d=false) -> session cleared
        adapter
            .run_once_with_state(&url, in_tx.clone(), &mut state)
            .await
            .unwrap();
        assert!(state.session_id.is_none());
        assert_eq!(state.last_seq, -1);

        // Round 2: fresh IDENTIFY again
        adapter
            .run_once_with_state(&url, in_tx, &mut state)
            .await
            .unwrap();
        srv.await.unwrap();

        let ops = seen_ops.lock().await;
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[0]["op"], 2);
        assert_eq!(ops[1]["op"], 6);
        assert_eq!(ops[1]["d"]["session_id"], "sess-resume-1");
        assert_eq!(ops[1]["d"]["seq"], 42);
        assert_eq!(ops[2]["op"], 2);
    }
}
