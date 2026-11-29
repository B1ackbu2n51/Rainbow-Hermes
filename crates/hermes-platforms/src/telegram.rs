//! Phase 3: Telegram-Bot-Runtime (Bot-API Long-Polling).
//!
//! Config-Keys: `telegram.enabled`, `telegram.bot_token`, `telegram.api_base`
//! (Default https://api.telegram.org — Override für Tests/Proxies).

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{PlatformAdapter, PlatformMessage};

pub struct TelegramAdapter {
    client: reqwest::Client,
    api_base: String,
    bot_token: String,
}

impl TelegramAdapter {
    pub fn new(bot_token: &str, api_base: Option<&str>) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_base: api_base
                .unwrap_or("https://api.telegram.org")
                .trim_end_matches('/')
                .to_string(),
            bot_token: bot_token.to_string(),
        }
    }

    /// Ruft eine Bot-API-Methode auf und liefert das `result`-Feld zurück.
    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let url = format!("{}/bot{}/{}", self.api_base, self.bot_token, method);
        let resp = self
            .client
            .post(&url)
            .json(&params)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Telegram-Antwort nicht parsbar ({}): {}", status, e))?;
        if body["ok"].as_bool() != Some(true) {
            return Err(format!(
                "Telegram API-Fehler ({}): {}",
                status,
                body["description"].as_str().unwrap_or("unbekannt")
            ));
        }
        Ok(body["result"].clone())
    }

    /// Wandelt ein Telegram-Update in ein normalisiertes Message um (None = nicht relevant).
    pub fn normalize_update(update: &Value) -> Option<PlatformMessage> {
        let msg = update.get("message")?;
        if !msg.is_object() {
            return None;
        }
        let chat_id = msg["chat"]["id"].as_i64()?.to_string();
        let user_id = msg["from"]["id"]
            .as_i64()
            .map(|i| i.to_string())
            .unwrap_or_default();
        let username = msg["from"]["username"].as_str().map(String::from);
        // Text oder Caption (Foto/Dokument) — reine Medien ohne Caption werden ignoriert.
        let text = msg["text"]
            .as_str()
            .or_else(|| msg["caption"].as_str())
            .unwrap_or("")
            .to_string();
        if text.trim().is_empty() {
            return None;
        }
        Some(PlatformMessage {
            platform: "telegram".into(),
            chat_id,
            user_id,
            username,
            reply_to_message_id: msg["reply_to_message"]["message_id"]
                .as_i64()
                .map(|i| i.to_string()),
            text,
            timestamp: msg["date"]
                .as_f64()
                .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64),
        })
    }

    /// Extrahiert eine Inline-Approval-Entscheidung aus einem Telegram `callback_query`.
    /// Erwartetes Format: `approve:<req_id>:<once|session|approve|deny|approve_pattern>`.
    /// Liefert `(callback_query_id, req_id, decision_str)`.
    pub fn parse_approval_callback(update: &Value) -> Option<(String, String, String)> {
        let cb = update.get("callback_query")?;
        let cb_id = cb["id"].as_str()?.trim().to_string();
        let data = cb["data"].as_str()?.trim();
        let rest = data.strip_prefix("approve:")?;
        let (req_id, raw_dec) = rest.rsplit_once(':')?;
        if req_id.trim().is_empty() {
            return None;
        }
        let decision = match raw_dec.trim().to_ascii_lowercase().as_str() {
            "once" | "approve" => "approve",
            "session" | "approve_pattern" => "approve_pattern",
            "deny" | "reject" => "deny",
            _ => return None,
        };
        Some((cb_id, req_id.trim().to_string(), decision.to_string()))
    }

    /// Sendet eine Nachricht mit Telegram Inline-Buttons (`[[(label, callback_data)]]`).
    pub async fn send_inline_buttons(
        &self,
        chat_id: &str,
        text: &str,
        buttons: &[(&str, &str)],
    ) -> Result<String, String> {
        let row: Vec<Value> = buttons
            .iter()
            .map(|(label, data)| json!({ "text": label, "callback_data": data }))
            .collect();
        let result = self
            .call(
                "sendMessage",
                json!({
                    "chat_id": chat_id,
                    "text": text,
                    "reply_markup": { "inline_keyboard": [row] }
                }),
            )
            .await?;
        Ok(result["message_id"]
            .as_i64()
            .map(|i| i.to_string())
            .unwrap_or_default())
    }

    /// Sendet mit Markdown; bei Parse-Fehler automatisch als Plain-Text (Telegram-Legacy-Markdown ist empfindlich).
    async fn send_with_markdown_fallback(
        &self,
        chat_id: &str,
        content: &str,
    ) -> Result<String, String> {
        let result = match self
            .call(
                "sendMessage",
                json!({ "chat_id": chat_id, "text": content, "parse_mode": "Markdown" }),
            )
            .await
        {
            Ok(r) => r,
            Err(e) if e.contains("can't parse") || e.contains("parse_entities") => {
                self.call(
                    "sendMessage",
                    json!({ "chat_id": chat_id, "text": content }),
                )
                .await?
            }
            Err(e) => return Err(e),
        };
        Ok(result["message_id"]
            .as_i64()
            .map(|i| i.to_string())
            .unwrap_or_default())
    }
}

#[async_trait]
impl PlatformAdapter for TelegramAdapter {
    fn name(&self) -> &'static str {
        "telegram"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        let mut offset: i64 = 0;
        loop {
            // Long-Polling: 50 s Server-Timeout, Message + Inline-Callback-Updates.
            match self
                .call(
                    "getUpdates",
                    json!({
                        "offset": offset,
                        "timeout": 50,
                        "allowed_updates": ["message", "callback_query"]
                    }),
                )
                .await
            {
                Ok(updates) => {
                    for update in updates.as_array().cloned().unwrap_or_default() {
                        if let Some(id) = update["update_id"].as_i64() {
                            offset = id + 1;
                        }
                        if let Some((cb_id, req_id, decision_str)) =
                            Self::parse_approval_callback(&update)
                        {
                            let ok = hermes_agent::approval::ApprovalDecision::parse(&decision_str)
                                .is_some_and(|d| {
                                    hermes_agent::approval::answer_approval(&req_id, d)
                                });
                            let ack = if ok {
                                format!("Entscheidung '{}' übernommen.", decision_str)
                            } else {
                                "Anfrage bereits abgelaufen oder unbekannt.".to_string()
                            };
                            let _ = self
                                .call(
                                    "answerCallbackQuery",
                                    json!({ "callback_query_id": cb_id, "text": ack }),
                                )
                                .await;
                            continue;
                        }
                        if let Some(msg) = Self::normalize_update(&update) {
                            let _ = inbound.send(msg);
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("telegram getUpdates fehlgeschlagen: {}", e);
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await; // Backoff bei API-Fehlern
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        self.send_with_markdown_fallback(chat_id, content).await
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        self.call(
            "setMessageReaction",
            json!({
                "chat_id": chat_id,
                "message_id": message_id,
                "reaction": [{ "emoji": emoji }]
            }),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_update_message() {
        let update: Value = serde_json::from_str(
            r#"{
                "update_id": 100,
                "message": {
                    "message_id": 42,
                    "date": 1730000000,
                    "chat": { "id": 12345 },
                    "from": { "id": 987, "username": "alice" },
                    "text": "Hallo Hermes!"
                }
            }"#,
        )
        .unwrap();
        let msg = TelegramAdapter::normalize_update(&update).expect("Message erwartet");
        assert_eq!(msg.platform, "telegram");
        assert_eq!(msg.chat_id, "12345");
        assert_eq!(msg.user_id, "987");
        assert_eq!(msg.username.as_deref(), Some("alice"));
        assert_eq!(msg.text, "Hallo Hermes!");
        assert_eq!(msg.session_id(), "telegram:12345");
    }

    #[test]
    fn test_normalize_update_ignores_media_without_caption() {
        let update: Value = serde_json::from_str(
            r#"{
                "update_id": 101,
                "message": {
                    "message_id": 43,
                    "chat": { "id": 1 },
                    "from": { "id": 2 },
                    "photo": [{ "file_id": "abc" }]
                }
            }"#,
        )
        .unwrap();
        assert!(TelegramAdapter::normalize_update(&update).is_none());
    }

    #[test]
    fn test_normalize_update_reply_tracking() {
        let update: Value = serde_json::from_str(
            r#"{
                "message": {
                    "chat": { "id": 7 },
                    "from": { "id": 8 },
                    "text": "Antwort",
                    "reply_to_message": { "message_id": 55 }
                }
            }"#,
        )
        .unwrap();
        let msg = TelegramAdapter::normalize_update(&update).unwrap();
        assert_eq!(msg.reply_to_message_id.as_deref(), Some("55"));
    }

    #[test]
    fn test_parse_approval_callback() {
        let update: Value = serde_json::from_str(
            r#"{
                "update_id": 200,
                "callback_query": {
                    "id": "cb-99",
                    "data": "approve:req-123:session"
                }
            }"#,
        )
        .unwrap();
        let (cb_id, req_id, decision) = TelegramAdapter::parse_approval_callback(&update).unwrap();
        assert_eq!(cb_id, "cb-99");
        assert_eq!(req_id, "req-123");
        assert_eq!(decision, "approve_pattern");
    }
}
