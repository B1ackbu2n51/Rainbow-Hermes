//! Native Signal-Adapter (`signal-cli-rest-api`).
//!
//! Config-Keys: `signal.enabled`, `signal.api_url`, `signal.phone_number`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::{PlatformAdapter, PlatformMessage};

pub struct SignalAdapter {
    client: reqwest::Client,
    api_url: String,
    phone_number: String,
}

fn encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for byte in seg.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

impl SignalAdapter {
    pub fn new(api_url: &str, phone_number: &str) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_default(),
            api_url: api_url.trim_end_matches('/').to_string(),
            phone_number: phone_number.trim().to_string(),
        }
    }

    pub fn normalize_envelope(item: &Value) -> Option<PlatformMessage> {
        let env = item.get("envelope").unwrap_or(item);
        let data = env.get("dataMessage")?;
        let text = data["message"].as_str()?;
        if text.trim().is_empty() {
            return None;
        }
        let sender = env["sourceNumber"]
            .as_str()
            .or_else(|| env["source"].as_str())
            .or_else(|| env["sourceUuid"].as_str())?
            .trim()
            .to_string();
        if sender.is_empty() {
            return None;
        }
        let group_id = data["groupInfo"]["groupId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let chat_id = if let Some(gid) = group_id {
            if gid.starts_with("group.") {
                gid.to_string()
            } else {
                format!("group.{gid}")
            }
        } else {
            sender.clone()
        };
        let ts_ms = data["timestamp"]
            .as_f64()
            .or_else(|| env["timestamp"].as_f64());
        let reply_id = data["quote"]["id"]
            .as_i64()
            .map(|i| i.to_string())
            .or_else(|| data["timestamp"].as_i64().map(|i| i.to_string()));
        Some(PlatformMessage {
            platform: "signal".to_string(),
            chat_id,
            user_id: sender,
            username: env["sourceName"].as_str().map(str::to_string),
            text: text.to_string(),
            reply_to_message_id: reply_id,
            timestamp: ts_ms
                .map(|m| m / 1000.0)
                .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64),
        })
    }

    pub async fn receive_once(&self) -> Result<Vec<PlatformMessage>, String> {
        let url = format!(
            "{}/v1/receive/{}",
            self.api_url,
            encode_segment(&self.phone_number)
        );
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("Signal receive fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Signal JSON-Fehler ({status}): {e}"))?;
        if !status.is_success() {
            return Err(format!("Signal API HTTP {}: {}", status.as_u16(), body));
        }
        let msgs = body
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Self::normalize_envelope)
                    .collect()
            })
            .unwrap_or_default();
        Ok(msgs)
    }
}

#[async_trait]
impl PlatformAdapter for SignalAdapter {
    fn name(&self) -> &'static str {
        "signal"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        loop {
            match self.receive_once().await {
                Ok(msgs) => {
                    for pm in msgs {
                        let _ = inbound.send(pm);
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(e) => {
                    tracing::warn!("signal polling Fehler: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let recipient = chat_id.strip_prefix("signal:").unwrap_or(chat_id).trim();
        let url = format!("{}/v2/send", self.api_url);
        let mut last_ts = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            let resp = self
                .client
                .post(&url)
                .json(&json!({
                    "message": chunk,
                    "number": self.phone_number,
                    "recipients": [recipient]
                }))
                .send()
                .await
                .map_err(|e| format!("Signal send fehlgeschlagen: {e}"))?;
            let status = resp.status();
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !status.is_success() {
                return Err(format!("Signal send HTTP {}: {v}", status.as_u16()));
            }
            last_ts = v["timestamp"].as_i64().map(|n| n.to_string()).unwrap_or_else(|| v["timestamp"].as_str().unwrap_or("ok").to_string());
        }
        Ok(last_ts)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        let url = format!(
            "{}/v1/reactions/{}",
            self.api_url,
            encode_segment(&self.phone_number)
        );
        let ts = message_id.trim().parse::<i64>().unwrap_or(0);
        let resp = self
            .client
            .post(&url)
            .json(&json!({
                "recipient": chat_id,
                "reaction": emoji,
                "target_author": chat_id,
                "timestamp": ts
            }))
            .send()
            .await
            .map_err(|e| format!("Signal react fehlgeschlagen: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Signal react HTTP {}", resp.status().as_u16()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn signal_normalizes_dm_and_group() {
        let dm = json!({
            "envelope": {
                "sourceNumber": "+491511111111",
                "sourceName": "Alice",
                "dataMessage": { "timestamp": 1730000001000i64, "message": "Hi" }
            }
        });
        let m = SignalAdapter::normalize_envelope(&dm).unwrap();
        assert_eq!(m.platform, "signal");
        assert_eq!(m.chat_id, "+491511111111");
        assert_eq!(m.text, "Hi");

        let grp = json!({
            "envelope": {
                "source": "+491522222222",
                "dataMessage": {
                    "timestamp": 1730000002000i64,
                    "message": "Group hi",
                    "groupInfo": { "groupId": "grpABC" }
                }
            }
        });
        let gm = SignalAdapter::normalize_envelope(&grp).unwrap();
        assert_eq!(gm.chat_id, "group.grpABC");
    }

    #[tokio::test]
    async fn signal_receive_send_react_mock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("/v1/receive/") {
                        json!([{
                            "envelope": {
                                "sourceNumber": "+491599",
                                "dataMessage": { "timestamp": 1700000000000i64, "message": "Ping" }
                            }
                        }])
                        .to_string()
                    } else if req.contains("/v2/send") {
                        json!({ "timestamp": 1700000005000i64 }).to_string()
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = SignalAdapter::new(&format!("http://127.0.0.1:{port}"), "+491500");
        let msgs = adapter.receive_once().await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "Ping");
        assert_eq!(adapter.send("+491599", "Pong").await.unwrap(), "1700000005000");
        adapter.react("+491599", "1700000000000", "✅").await.unwrap();
    }
}
