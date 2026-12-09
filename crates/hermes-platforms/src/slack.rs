//! Phase 3: Slack-App-Runtime (Events-API über HTTPS + Signature-Verifikation).
//!
//! Config-Keys: `slack.enabled`, `slack.bot_token` (xoxb-…), `slack.signing_secret`,
//! `slack.api_base` (Default https://slack.com/api).
//!
//! Ingress läuft über die Gateway-Route `POST /api/platforms/slack/events`:
//! Slack signiert jede Anfrage (X-Slack-Signature = HMAC-SHA256 von "v0.{ts}.{body}"),
//! wir verifizieren Signature + Timestamp-Fenster (Replay-Schutz, 30 s) und antworten
//! auf `url_verification` mit der Challenge.

use std::sync::Arc;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Ergebnis der Events-API-Verarbeitung.
pub enum SlackIngress {
    /// URL-Verification → mit `{"challenge": <value>}` antworten.
    Challenge(String),
    /// Relevantes Message → in den BotRunner pushen, 200 `{}` antworten.
    Message(crate::PlatformMessage),
    /// Sonstiges Event (app_mention ohne text, member_join, …) → 200 `{}` antworten.
    Ignored,
}

use crate::{PlatformAdapter, PlatformMessage, constant_time_eq};

pub struct SlackAdapter {
    client: reqwest::Client,
    api_base: String,
    bot_token: String,
    signing_secret: String,
}

impl SlackAdapter {
    pub fn new(bot_token: &str, signing_secret: &str, api_base: Option<&str>) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            api_base: api_base
                .unwrap_or("https://slack.com/api")
                .trim_end_matches('/')
                .to_string(),
            bot_token: bot_token.trim().to_string(),
            signing_secret: signing_secret.trim().to_string(),
        }
    }

    /// Berechnet die erwartete X-Slack-Signature ("v0=<hex>") gemäß Slack Signing-Spec (`v0:{ts}:{body}`).
    pub fn compute_signature(signing_secret: &str, timestamp: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(signing_secret.as_bytes()).expect("HMAC-Key");
        mac.update(format!("v0:{}:", timestamp).as_bytes());
        mac.update(body);
        let hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        format!("v0={}", hex)
    }

    /// Verifiziert Signature + Timestamp-Fenster (±300 s gemäß Slack-Spezifikation gegen Replay-Angriffe).
    pub fn verify_signature(&self, timestamp: &str, signature: &str, body: &[u8]) -> bool {
        if self.signing_secret.trim().is_empty() {
            return false;
        }
        let ts: i64 = match timestamp.parse() {
            Ok(t) => t,
            Err(_) => return false,
        };
        let now = chrono::Utc::now().timestamp();
        if now.abs_diff(ts) > 300 {
            return false;
        }
        let expected = Self::compute_signature(self.signing_secret.trim(), timestamp, body);
        constant_time_eq(expected.as_bytes(), signature.trim().as_bytes())
    }

    /// Wandelt ein event_callback-Message oder `app_mention` in ein normalisiertes Message um (None = nicht relevant).
    pub fn normalize_event(event: &Value) -> Option<PlatformMessage> {
        let etype = event["type"].as_str()?;
        if !matches!(etype, "message" | "app_mention") {
            return None;
        }
        // Subtypes (message_changed, message_deleted, …) und Bot-Messages ignorieren.
        if event.get("subtype").is_some() || event["bot_id"].is_string() {
            return None;
        }
        let user_id = event["user"].as_str()?.trim().to_string();
        if user_id.is_empty() {
            return None;
        }
        let text = event["text"].as_str()?.to_string();
        if text.trim().is_empty() {
            return None;
        }
        let channel = event["channel"].as_str()?.trim().to_string();
        if channel.is_empty() {
            return None;
        }
        let thread_ts = event["thread_ts"].as_str().map(String::from);
        let reply_or_thread = thread_ts.or_else(|| {
            if etype == "app_mention" {
                event["ts"].as_str().map(String::from)
            } else {
                None
            }
        });
        Some(PlatformMessage {
            platform: "slack".into(),
            chat_id: channel,
            user_id,
            username: None, // Slack-Events tragen keinen Display-Namen (würde users.lookup brauchen)
            reply_to_message_id: reply_or_thread,
            text,
            timestamp: event["ts"]
                .as_str()
                .and_then(|t| t.parse::<f64>().ok())
                .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64),
        })
    }

    /// Verarbeitet eine eingehende Events-API-Anfrage (Signature-Check + Normalisierung).
    pub fn process_event(
        &self,
        timestamp: &str,
        signature: &str,
        body: &[u8],
    ) -> Result<SlackIngress, String> {
        if !self.verify_signature(timestamp, signature, body) {
            return Err("ungültige Slack-Signature".to_string());
        }
        let v: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        match v["type"].as_str() {
            Some("url_verification") => Ok(SlackIngress::Challenge(
                v["challenge"].as_str().unwrap_or_default().to_string(),
            )),
            Some("event_callback") => match Self::normalize_event(&v["event"]) {
                Some(pm) => Ok(SlackIngress::Message(pm)),
                None => Ok(SlackIngress::Ignored),
            },
            _ => Ok(SlackIngress::Ignored),
        }
    }

    /// Ruft eine Slack-Web-API-Methode auf und liefert das Antwort-JSON zurück.
    /// Prüft den HTTP-Status vor dem JSON-Parsing, behandelt HTTP 429 (`Retry-After`,
    /// geklemmt auf 1..=30 s) mit bis zu 3 Retries und liefert bei Nicht-2xx-Status
    /// eine klare Fehlermeldung.
    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        const MAX_429_RETRIES: usize = 3;
        let url = format!("{}/{}", self.api_base, method);

        for attempt in 0..=MAX_429_RETRIES {
            let resp = self
                .client
                .post(&url)
                .header("Authorization", format!("Bearer {}", self.bot_token))
                .json(&params)
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;

            let status = resp.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                if attempt < MAX_429_RETRIES {
                    let retry_secs = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(1)
                        .clamp(1, 30);
                    tracing::warn!(
                        "slack API {method} HTTP 429 (attempt {}/{}), retrying in {retry_secs}s",
                        attempt + 1,
                        MAX_429_RETRIES
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(retry_secs)).await;
                    continue;
                }
                return Err(format!(
                    "Slack API HTTP 429 Too Many Requests ({method}) nach {MAX_429_RETRIES} Retries"
                ));
            }

            if !status.is_success() {
                let err_body = resp.text().await.unwrap_or_default();
                let snippet: String = err_body.trim().chars().take(200).collect();
                return if snippet.is_empty() {
                    Err(format!("Slack API HTTP {} ({method})", status.as_u16()))
                } else {
                    Err(format!(
                        "Slack API HTTP {} ({method}): {snippet}",
                        status.as_u16()
                    ))
                };
            }

            let body: Value = resp
                .json()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if body["ok"].as_bool() != Some(true) {
                return Err(format!(
                    "Slack API-Fehler: {}",
                    body["error"].as_str().unwrap_or("unbekannt")
                ));
            }
            return Ok(body);
        }

        Err(format!(
            "Slack API HTTP 429 Too Many Requests ({method}) nach {MAX_429_RETRIES} Retries"
        ))
    }
}

#[async_trait]
impl PlatformAdapter for SlackAdapter {
    fn name(&self) -> &'static str {
        "slack"
    }

    async fn run(self: Arc<Self>, _inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        // Slacks Ingress läuft über die HTTP-Events-API-Route im Gateway — dieser Task hält nur die Registry-Einträge lebendig.
        std::future::pending::<()>().await;
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let raw = chat_id.strip_prefix("slack:").unwrap_or(chat_id).trim();
        let (channel, thread_ts) = match raw.split_once("::") {
            Some((ch, ts)) if !ts.trim().is_empty() => (ch.trim(), Some(ts.trim())),
            _ => (raw, None),
        };
        let mut last_ts = String::new();
        for chunk in crate::chunk_message(content, 3900) {
            let mut payload = json!({ "channel": channel, "text": chunk });
            if let Some(ts) = thread_ts {
                payload["thread_ts"] = json!(ts);
            }
            let body = self.call("chat.postMessage", payload).await?;
            last_ts = body["ts"].as_str().unwrap_or_default().to_string();
        }
        Ok(last_ts)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let channel = chat_id.strip_prefix("slack:").unwrap_or(chat_id).trim();
        self.call(
            "reactions.add",
            json!({ "channel": channel, "timestamp": message_id, "name": emoji }),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter() -> SlackAdapter {
        SlackAdapter::new("xoxb-test", "test-signing-secret", None)
    }

    #[test]
    fn test_signature_roundtrip() {
        let body = br#"{"type":"event_callback"}"#;
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = SlackAdapter::compute_signature("test-signing-secret", &ts, body);
        assert!(adapter().verify_signature(&ts, &sig, body));
    }

    #[test]
    fn test_signature_rejects_tampered_body() {
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = SlackAdapter::compute_signature("test-signing-secret", &ts, b"original");
        assert!(!adapter().verify_signature(&ts, &sig, b"tampered"));
    }

    #[test]
    fn test_signature_rejects_stale_timestamp() {
        let ts = (chrono::Utc::now().timestamp() - 400).to_string(); // > 300-s-Fenster
        let sig = SlackAdapter::compute_signature("test-signing-secret", &ts, b"body");
        assert!(!adapter().verify_signature(&ts, &sig, b"body"));
    }

    #[test]
    fn test_url_verification_challenge() {
        let body = br#"{"type":"url_verification","challenge":"chal-123"}"#;
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = SlackAdapter::compute_signature("test-signing-secret", &ts, body);
        match adapter().process_event(&ts, &sig, body).unwrap() {
            SlackIngress::Challenge(c) => assert_eq!(c, "chal-123"),
            other => panic!(
                "Challenge erwartet, erhalten: {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    #[test]
    fn test_event_callback_message() {
        let body = br#"{"type":"event_callback","event":{"type":"message","channel":"C123","user":"U456","text":"Slack-Test","ts":"1700000000.000100"}}"#;
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = SlackAdapter::compute_signature("test-signing-secret", &ts, body);
        match adapter().process_event(&ts, &sig, body).unwrap() {
            SlackIngress::Message(m) => {
                assert_eq!(m.platform, "slack");
                assert_eq!(m.chat_id, "C123");
                assert_eq!(m.user_id, "U456");
                assert_eq!(m.text, "Slack-Test");
            }
            other => panic!(
                "Message erwartet, erhalten: {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    #[test]
    fn test_event_callback_skips_bot_messages() {
        let body = br#"{"type":"event_callback","event":{"type":"message","channel":"C123","user":"U456","bot_id":"B789","text":"Bot-Test"}}"#;
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = SlackAdapter::compute_signature("test-signing-secret", &ts, body);
        assert!(matches!(
            adapter().process_event(&ts, &sig, body).unwrap(),
            SlackIngress::Ignored
        ));
    }

    #[test]
    fn test_invalid_signature_rejected() {
        let body = br#"{"type":"event_callback"}"#;
        let ts = chrono::Utc::now().timestamp().to_string();
        assert!(adapter().process_event(&ts, "v0=deadbeef", body).is_err());
    }

    #[test]
    fn test_empty_signing_secret_fails_closed() {
        let body = br#"{"type":"url_verification","challenge":"c"}"#;
        let ts = chrono::Utc::now().timestamp().to_string();
        // Even if attacker computes HMAC with empty key `""`, empty/whitespace signing_secret MUST fail closed!
        let forged_sig = SlackAdapter::compute_signature("", &ts, body);
        for empty_sec in ["", "   "] {
            let unconfigured = SlackAdapter::new("xoxb-test", empty_sec, None);
            assert!(!unconfigured.verify_signature(&ts, &forged_sig, body));
            assert!(unconfigured.process_event(&ts, &forged_sig, body).is_err());
        }
    }

    #[tokio::test]
    async fn test_app_mention_and_threaded_send() {
        let body = br#"{"type":"event_callback","event":{"type":"app_mention","channel":"C999","user":"U111","text":"<@UBOT> status?","ts":"1700000000.000200"}}"#;
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = SlackAdapter::compute_signature("test-signing-secret", &ts, body);
        match adapter().process_event(&ts, &sig, body).unwrap() {
            SlackIngress::Message(m) => {
                assert_eq!(m.chat_id, "C999");
                assert_eq!(m.reply_to_message_id.as_deref(), Some("1700000000.000200"));
            }
            _ => panic!("app_mention must normalize to Message"),
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            let body = r#"{"ok":true,"ts":"1700000001.000300"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let a = SlackAdapter::new("xoxb-test", "test-signing-secret", Some(&format!("http://127.0.0.1:{port}")));
        assert_eq!(a.send("C999::1700000000.000200", "Reply in thread").await.unwrap(), "1700000001.000300");
        let req = rx.await.unwrap();
        assert!(req.contains(r#""channel":"C999""#));
        assert!(req.contains(r#""thread_ts":"1700000000.000200""#));
    }

    #[tokio::test]
    async fn v059_slack_retries_http_429_with_retry_after_and_handles_non_2xx() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let post_attempts = Arc::new(AtomicUsize::new(0));
        let post_attempts_srv = Arc::clone(&post_attempts);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let attempts = Arc::clone(&post_attempts_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break raw.len();
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while raw.len() < hdr_end + cl {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let first = head.lines().next().unwrap_or("");
                    let resp = if first.contains("/chat.postMessage") {
                        let count = attempts.fetch_add(1, Ordering::SeqCst);
                        if count == 0 {
                            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\nrate_limited".to_string()
                        } else {
                            let body = r#"{"ok":true,"ts":"1700000099.000100"}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    } else {
                        let body = "upstream down";
                        format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let a = SlackAdapter::new(
            "xoxb-test",
            "test-signing-secret",
            Some(&format!("http://127.0.0.1:{port}")),
        );
        let ts = a.send("C123", "retry me").await.unwrap();
        assert_eq!(ts, "1700000099.000100");
        assert_eq!(post_attempts.load(Ordering::SeqCst), 2);

        let err = a.react("C123", &ts, "thumbsup").await.unwrap_err();
        assert!(err.contains("HTTP 503"), "expected HTTP 503 error, got: {err}");
        assert!(err.contains("upstream down"), "{err}");

        srv.abort();
    }
}
