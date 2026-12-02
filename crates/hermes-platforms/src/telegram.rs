//! Phase 3: Telegram-Bot-Runtime (Bot-API Long-Polling).
//!
//! Config-Keys: `telegram.enabled`, `telegram.bot_token`, `telegram.api_base`
//! (Default https://api.telegram.org — Override für Tests/Proxies).

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{PlatformAdapter, PlatformMessage};
use hermes_state::StateDb;

pub struct TelegramAdapter {
    client: reqwest::Client,
    api_base: String,
    bot_token: String,
    /// StateDb für Fail-Closed-Autorisierungsprüfung bei `callback_query`-Approvals.
    db: Option<Arc<StateDb>>,
}

impl TelegramAdapter {
    pub fn new(bot_token: &str, api_base: Option<&str>) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(70))
                .build()
                .unwrap_or_default(),
            api_base: api_base
                .unwrap_or("https://api.telegram.org")
                .trim_end_matches('/')
                .to_string(),
            bot_token: bot_token.to_string(),
            db: None,
        }
    }

    /// Bindet die `StateDb` an den Adapter, damit Inline-Approval-Callbacks (`callback_query`)
    /// strikt gegen Allowlist/Pairing geprüft werden können (Fail-Closed ohne DB).
    pub fn with_db(mut self, db: Arc<StateDb>) -> Self {
        self.db = Some(db);
        self
    }

    /// Ruft eine Bot-API-Methode auf und liefert das `result`-Feld zurück.
    /// Maskiert das Bot-Token in Netzwerkfehlern (`without_url()`), damit es nie in Logs/DB landet.
    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let url = format!("{}/bot{}/{}", self.api_base, self.bot_token, method);
        let resp = self
            .client
            .post(&url)
            .json(&params)
            .send()
            .await
            .map_err(|e| {
                let sanitized = e.without_url().to_string();
                let clean = if !self.bot_token.is_empty() {
                    sanitized.replace(&self.bot_token, "<REDACTED_TOKEN>")
                } else {
                    sanitized
                };
                format!("Telegram {method}: {clean}")
            })?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Telegram-Antwort nicht parsbar ({}): {}", status, e.without_url()))?;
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
        if user_id.is_empty() {
            return None;
        }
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

    /// Wie `parse_approval_callback`, liefert zusätzlich `(user_id, username)` des klickenden Absenders.
    pub fn parse_approval_callback_with_sender(
        update: &Value,
    ) -> Option<(String, String, String, String, Option<String>)> {
        let (cb_id, req_id, decision) = Self::parse_approval_callback(update)?;
        let cb = update.get("callback_query")?;
        let user_id = cb["from"]["id"]
            .as_i64()
            .map(|i| i.to_string())
            .or_else(|| cb["from"]["id"].as_str().map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let username = cb["from"]["username"].as_str().map(String::from);
        Some((cb_id, req_id, decision, user_id, username))
    }

    /// Verarbeitet ein eingehendes Telegram `callback_query` Fail-Closed:
    /// Nur per Allowlist, Open-Access oder DB-Pairing autorisierte Nutzer dürfen Approvals beantworten.
    /// Liefert `Some((callback_query_id, ack_text))`, wenn das Update ein Approval-Callback war.
    pub fn process_approval_callback(&self, update: &Value) -> Option<(String, String)> {
        let (cb_id, req_id, decision_str, user_id, username) =
            Self::parse_approval_callback_with_sender(update)?;
        let authorized = self.db.as_ref().is_some_and(|db| {
            crate::is_platform_sender_authorized(db, "telegram", &user_id, username.as_deref())
        });
        if !authorized {
            tracing::warn!(
                "telegram approval callback denied (unauthorized user_id='{}', req_id='{}')",
                user_id,
                req_id
            );
            return Some((
                cb_id,
                "⛔ Nicht autorisiert: Approval-Entscheidung verweigert.".to_string(),
            ));
        }
        let chat_id = update
            .get("callback_query")
            .and_then(|cb| cb.get("message"))
            .and_then(|m| m.get("chat"))
            .and_then(|c| c.get("id"))
            .and_then(|id| {
                id.as_i64()
                    .map(|i| i.to_string())
                    .or_else(|| id.as_str().map(|s| s.trim().to_string()))
            })
            .unwrap_or_default();
        let expected_session = format!("telegram:{}", chat_id);
        let ok = !chat_id.is_empty()
            && hermes_agent::approval::ApprovalDecision::parse(&decision_str).is_some_and(|d| {
                hermes_agent::approval::answer_approval_for_session(&req_id, &expected_session, d)
            });
        let ack = if ok {
            format!("Entscheidung '{}' übernommen.", decision_str)
        } else {
            "Anfrage bereits abgelaufen oder unbekannt.".to_string()
        };
        Some((cb_id, ack))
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
                        if let Some((cb_id, ack)) = self.process_approval_callback(&update) {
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
        let target = chat_id.strip_prefix("telegram:").unwrap_or(chat_id).trim();
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4096) {
            last_id = self.send_with_markdown_fallback(target, &chunk).await?;
        }
        Ok(last_id)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let target = chat_id.strip_prefix("telegram:").unwrap_or(chat_id).trim();
        let mid_val = message_id
            .trim()
            .parse::<i64>()
            .map(|n| json!(n))
            .unwrap_or_else(|_| json!(message_id));
        self.call(
            "setMessageReaction",
            json!({
                "chat_id": target,
                "message_id": mid_val,
                "reaction": [{ "type": "emoji", "emoji": emoji }]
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

    #[tokio::test]
    async fn test_approval_callback_enforces_sender_authorization_fail_closed() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        // Only user 42 (@owner) is allowlisted; user 999 (@mallory) is NOT authorized.
        db.set_config("messaging.telegram.allowlist", "42").unwrap();

        let adapter_no_db = TelegramAdapter::new("tok", None);
        let adapter = TelegramAdapter::new("tok", None).with_db(Arc::clone(&db));

        // Spawn a real pending approval waiter
        let waiter = tokio::spawn(async {
            hermes_agent::approval::request_approval(
                "telegram:chat-auth",
                "terminal_exec",
                "rm -rf /tmp/x",
                hermes_agent::approval::RiskLevel::Dangerous,
                5,
            )
            .await
        });

        let mut req_id = None;
        for _ in 0..50 {
            let list = hermes_agent::approval::pending_approvals_for_session("telegram:chat-auth");
            if let Some(item) = list
                .iter()
                .find(|v| v["session_id"].as_str() == Some("telegram:chat-auth"))
            {
                req_id = item["id"].as_str().map(String::from);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let req_id = req_id.expect("pending approval id");

        // 1. Adapter without DB rejects fail-closed
        let cb_unauth_no_db = json!({
            "callback_query": {
                "id": "cb-1",
                "from": { "id": 42, "username": "owner" },
                "message": { "chat": { "id": "chat-auth" } },
                "data": format!("approve:{req_id}:session")
            }
        });
        let (_, ack0) = adapter_no_db.process_approval_callback(&cb_unauth_no_db).unwrap();
        assert!(ack0.contains("Nicht autorisiert"), "{ack0}");

        // 2. Unauthorized user (999) is rejected and pending approval stays untouched!
        let cb_mallory = json!({
            "callback_query": {
                "id": "cb-2",
                "from": { "id": 999, "username": "mallory" },
                "message": { "chat": { "id": "chat-auth" } },
                "data": format!("approve:{req_id}:session")
            }
        });
        let (_, ack1) = adapter.process_approval_callback(&cb_mallory).unwrap();
        assert!(ack1.contains("Nicht autorisiert"), "{ack1}");
        assert!(
            hermes_agent::approval::pending_approvals_for_session("telegram:chat-auth")
                .iter()
                .any(|v| v["id"].as_str() == Some(req_id.as_str())),
            "unauthorized callback must not consume pending approval"
        );

        // 2b. Authorized user from a DIFFERENT chat cannot resolve another chat's approval
        let cb_wrong_chat = json!({
            "callback_query": {
                "id": "cb-2b",
                "from": { "id": 42, "username": "owner" },
                "message": { "chat": { "id": "other-chat" } },
                "data": format!("approve:{req_id}:approve")
            }
        });
        let (_, ack_wrong) = adapter.process_approval_callback(&cb_wrong_chat).unwrap();
        assert!(ack_wrong.contains("abgelaufen") || ack_wrong.contains("unbekannt"), "{ack_wrong}");

        // 3. Authorized user (42) in the matching chat resolves the pending approval
        let cb_owner = json!({
            "callback_query": {
                "id": "cb-3",
                "from": { "id": 42, "username": "owner" },
                "message": { "chat": { "id": "chat-auth" } },
                "data": format!("approve:{req_id}:approve")
            }
        });
        let (_, ack2) = adapter.process_approval_callback(&cb_owner).unwrap();
        assert!(ack2.contains("übernommen"), "{ack2}");

        let decision = waiter.await.unwrap();
        assert_eq!(decision, Some(hermes_agent::approval::ApprovalDecision::Approve));
    }

    #[tokio::test]
    async fn test_telegram_react_and_chunking() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let bodies_srv = Arc::clone(&bodies);
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let b = Arc::clone(&bodies_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some((_, payload)) = req.split_once("\r\n\r\n") {
                        b.lock().await.push(format!("{req}\n{payload}"));
                    }
                    let resp_body = r#"{"ok":true,"result":{"message_id":777}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = TelegramAdapter::new("tg-tok", Some(&format!("http://127.0.0.1:{port}")));
        let long_text = "x".repeat(4500);
        assert_eq!(adapter.send("123", &long_text).await.unwrap(), "777");
        adapter.react("123", "55", "👍").await.unwrap();
        srv.abort();

        let captured = bodies.lock().await;
        assert_eq!(captured.len(), 3, "expected 2 chunks + 1 reaction");
        let react_req = captured.last().unwrap();
        assert!(react_req.contains("setMessageReaction"));
        assert!(react_req.contains(r#""message_id":55"#));
        assert!(react_req.contains(r#""type":"emoji""#));
    }
}
