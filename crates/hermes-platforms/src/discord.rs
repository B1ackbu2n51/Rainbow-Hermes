//! Phase 3: Discord-Bot-Runtime (Gateway-WebSocket via tokio-tungstenite).
//!
//! Config-Keys: `discord.enabled`, `discord.bot_token`, `discord.api_base`
//! (Default https://discord.com/api/v10), `discord.gateway_url` (Override für Tests/Proxies).
//!
//! Intents: GUILD_MESSAGES (1<<9) + MESSAGE_CONTENT (1<<15, privilegiert — muss im
//! Developer-Portal aktiviert sein).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::{PlatformAdapter, PlatformMessage};

/// GUILD_MESSAGES | MESSAGE_CONTENT
const DISCORD_INTENTS: u32 = (1u32 << 9) | (1u32 << 15);

/// Konkreter WS-Connection-Typ von `connect_async` (ws:// und wss://).
type WsConn =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub struct DiscordAdapter {
    client: reqwest::Client,
    api_base: String,
    gateway_url_override: Option<String>,
    bot_token: String,
}

impl DiscordAdapter {
    pub fn new(bot_token: &str, api_base: Option<&str>, gateway_url: Option<&str>) -> Self {
        Self {
            client: reqwest::Client::new(),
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
        let chat_id = d["channel_id"].as_str()?.to_string();
        let user_id = d["author"]["id"].as_str().unwrap_or_default().to_string();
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

    /// Ein kompletter Gateway-Verbindungszyklus (bis Disconnect).
    async fn run_once(
        &self,
        url: &str,
        inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>,
    ) -> Result<(), String> {
        // 1. WS-Verbindung
        let ws = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| e.to_string())?
            .0;
        let (ws_tx, mut ws_rx) = ws.split();

        // 2. Outbound-Queue: ein Writer-Task besitzt den Sink (SplitSink ist nicht Clone),
        //    Heartbeat und IDENTIFY senden über denselben Kanal.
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

        // 4. IDENTIFY (op 2)
        out_tx
            .send(json!({
                "op": 2,
                "d": {
                    "token": self.bot_token,
                    "intents": DISCORD_INTENTS,
                    "properties": { "os": "windows", "browser": "hermes-rust", "device": "hermes-rust" }
                }
            }))
            .map_err(|e| e.to_string())?;

        // 5. Heartbeat-Task (op 1, s=null — Resumption wird nicht genutzt)
        let hb_tx = out_tx.clone();
        let heartbeat_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(heartbeat_ms));
            loop {
                interval.tick().await;
                if hb_tx.send(json!({ "op": 1, "d": null })).is_err() {
                    break; // Writer weg → Verbindung tot
                }
            }
        });

        // 6. Message-Loop bis Close
        while let Some(result) = ws_rx.next().await {
            match result {
                Ok(WsMessage::Text(text)) => {
                    if let Ok(v) = serde_json::from_str::<Value>(text.as_ref())
                        && v["t"] == "MESSAGE_CREATE"
                        && let Some(pm) = Self::normalize_message(&v["d"])
                    {
                        let _ = inbound.send(pm);
                    }
                }
                Ok(WsMessage::Close(_)) => break,
                Ok(_) => {} // Heartbeat-Ack (op 11), READY — nichts zu tun
                Err(e) => {
                    tracing::warn!("discord WS-Fehler: {}", e);
                    break;
                }
            }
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
        loop {
            // Gateway-URL auflösen (Override für Tests/Proxies)
            let url = match &self.gateway_url_override {
                Some(u) => u.clone(),
                None => {
                    let resp: Value = match self
                        .client
                        .get(format!("{}/gateway/bot", self.api_base))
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
            };

            match self.run_once(&url, inbound.clone()).await {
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
        let resp: Value = self
            .client
            .post(format!("{}/channels/{}/messages", self.api_base, chat_id))
            .header("Authorization", self.auth_header())
            .json(&json!({ "content": content }))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        if resp.get("id").is_none() {
            return Err(format!(
                "Discord API-Fehler: {}",
                serde_json::to_string(&resp).unwrap_or_default()
            ));
        }
        Ok(resp["id"].as_str().unwrap_or_default().to_string())
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let url = format!(
            "{}/channels/{}/messages/{}/reactions/{}/@me",
            self.api_base,
            chat_id,
            message_id,
            Self::percent_encode_emoji(emoji)
        );
        let resp: reqwest::Response = self
            .client
            .put(&url)
            .header("Authorization", self.auth_header())
            .send()
            .await
            .map_err(|e| e.to_string())?;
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
}
