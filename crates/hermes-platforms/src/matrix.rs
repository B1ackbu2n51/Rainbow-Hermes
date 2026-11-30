//! Native Matrix-Client-Server-v3-Adapter (`/_matrix/client/v3/*`).
//!
//! Config-Keys: `matrix.enabled`, `matrix.homeserver_url`, `matrix.access_token`,
//! `matrix.user_id` (optional, via `/whoami` ermittelt), `matrix.allowed_rooms` (CSV).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::{PlatformAdapter, PlatformMessage};

pub struct MatrixAdapter {
    client: reqwest::Client,
    homeserver_url: String,
    access_token: String,
    user_id: Arc<RwLock<Option<String>>>,
    allowed_rooms: Vec<String>,
    allowed_senders: Vec<String>,
}

fn encode_matrix_segment(seg: &str) -> String {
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

impl MatrixAdapter {
    pub fn new(
        homeserver_url: &str,
        access_token: &str,
        user_id: Option<&str>,
        allowed_rooms: Vec<String>,
    ) -> Self {
        let uid = user_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(45))
                .build()
                .unwrap_or_default(),
            homeserver_url: homeserver_url.trim_end_matches('/').to_string(),
            access_token: access_token.trim().to_string(),
            user_id: Arc::new(RwLock::new(uid)),
            allowed_rooms,
            allowed_senders: Vec::new(),
        }
    }

    pub fn with_allowed_senders(mut self, senders: Vec<String>) -> Self {
        self.allowed_senders = senders
            .into_iter()
            .map(|s| {
                s.trim()
                    .strip_prefix("matrix:")
                    .unwrap_or(s.trim())
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub async fn resolve_user_id(&self) -> Option<String> {
        if let Some(uid) = self.user_id.read().await.clone() {
            return Some(uid);
        }
        let url = format!("{}/_matrix/client/v3/account/whoami", self.homeserver_url);
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.access_token)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let v: Value = resp.json().await.ok()?;
        let uid = v["user_id"].as_str()?.trim().to_string();
        if uid.is_empty() {
            return None;
        }
        *self.user_id.write().await = Some(uid.clone());
        Some(uid)
    }

    pub fn normalize_room_event(
        room_id: &str,
        ev: &Value,
        self_user_id: Option<&str>,
    ) -> Option<PlatformMessage> {
        if ev["type"].as_str()? != "m.room.message" {
            return None;
        }
        let sender = ev["sender"].as_str()?.trim();
        if sender.is_empty() || self_user_id.is_some_and(|me| me.eq_ignore_ascii_case(sender)) {
            return None;
        }
        let content = ev.get("content")?;
        if content["msgtype"].as_str().unwrap_or("") != "m.text" {
            return None;
        }
        let body = content["body"].as_str()?;
        if body.trim().is_empty() {
            return None;
        }
        let ts_ms = ev["origin_server_ts"].as_f64();
        let timestamp = ts_ms
            .map(|ms| ms / 1000.0)
            .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64);
        Some(PlatformMessage {
            platform: "matrix".to_string(),
            chat_id: room_id.to_string(),
            user_id: sender.to_string(),
            username: Some(sender.to_string()),
            reply_to_message_id: ev["event_id"].as_str().map(str::to_string),
            text: body.to_string(),
            timestamp,
        })
    }

    pub async fn sync_once(
        &self,
        since: Option<&str>,
    ) -> Result<(Option<String>, Vec<PlatformMessage>), String> {
        let since_clean = since.map(str::trim).filter(|s| !s.is_empty());
        let timeout_ms = if since_clean.is_some() { 30000 } else { 0 };
        let mut url = format!(
            "{}/_matrix/client/v3/sync?timeout={timeout_ms}",
            self.homeserver_url
        );
        if let Some(tok) = since_clean {
            url.push_str(&format!("&since={}", encode_matrix_segment(tok)));
        }
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.access_token)
            .send()
            .await
            .map_err(|e| format!("Matrix /sync fehlgeschlagen: {}", e.without_url()))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Matrix /sync JSON-Fehler ({status}): {}", e.without_url()))?;
        if !status.is_success() {
            return Err(format!(
                "Matrix /sync HTTP {}: {}",
                status.as_u16(),
                body["error"].as_str().unwrap_or("unbekannt")
            ));
        }
        // Verweigere Dispatch potenzieller Selbst-Echos, solange eigene `user_id` unbekannt ist!
        let me = match self.user_id.read().await.clone() {
            Some(uid) => uid,
            None => self.resolve_user_id().await.ok_or_else(|| {
                "Matrix eigene user_id unbekannt (/whoami fehlgeschlagen) — verweigere Dispatch"
                    .to_string()
            })?,
        };
        let next_batch = body["next_batch"].as_str().map(str::to_string);
        let mut out = Vec::new();
        if let Some(joined) = body["rooms"]["join"].as_object() {
            for (room_id, room_val) in joined {
                if !self.allowed_rooms.is_empty() && !self.allowed_rooms.contains(room_id) {
                    continue;
                }
                if let Some(events) = room_val["timeline"]["events"].as_array() {
                    for ev in events {
                        if let Some(pm) = Self::normalize_room_event(room_id, ev, Some(&me)) {
                            if !self.allowed_senders.is_empty()
                                && !self
                                    .allowed_senders
                                    .iter()
                                    .any(|s| s.eq_ignore_ascii_case(&pm.user_id))
                            {
                                continue;
                            }
                            out.push(pm);
                        }
                    }
                }
            }
        }
        Ok((next_batch, out))
    }

    async fn put_room_event(
        &self,
        room_id: &str,
        event_type: &str,
        payload: Value,
    ) -> Result<String, String> {
        let clean_room = room_id.strip_prefix("matrix:").unwrap_or(room_id).trim();
        let txn_id = format!("m{}", uuid::Uuid::new_v4().simple());
        let url = format!(
            "{}/_matrix/client/v3/rooms/{}/send/{}/{}",
            self.homeserver_url,
            encode_matrix_segment(clean_room),
            encode_matrix_segment(event_type),
            txn_id
        );
        let resp = self
            .client
            .put(&url)
            .bearer_auth(&self.access_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("Matrix send fehlgeschlagen: {}", e.without_url()))?;
        let status = resp.status();
        let v: Value = resp
            .json()
            .await
            .map_err(|e| format!("Matrix send JSON-Fehler ({status}): {}", e.without_url()))?;
        if !status.is_success() {
            return Err(format!(
                "Matrix API-Fehler HTTP {}: {}",
                status.as_u16(),
                v["error"].as_str().unwrap_or("unbekannt")
            ));
        }
        Ok(v["event_id"].as_str().unwrap_or_default().to_string())
    }
}

#[async_trait]
impl PlatformAdapter for MatrixAdapter {
    fn name(&self) -> &'static str {
        "matrix"
    }

    async fn run(self: Arc<Self>, inbound: tokio::sync::mpsc::UnboundedSender<PlatformMessage>) {
        while self.resolve_user_id().await.is_none() {
            tracing::warn!("matrix: warte auf erfolgreiche /whoami-Auflösung vor Sync-Start");
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        let mut since: Option<String> = None;
        loop {
            let is_initial = since.is_none();
            match self.sync_once(since.as_deref()).await {
                Ok((next, msgs)) => {
                    let Some(tok) = next.filter(|s| !s.trim().is_empty()) else {
                        tracing::warn!("matrix sync ohne next_batch — warte vor erneutem Versuch");
                        tokio::time::sleep(Duration::from_secs(4)).await;
                        continue;
                    };
                    since = Some(tok);
                    // Initialen historischen Timeline-Batch beim Start überspringen (`since.is_none()`).
                    if is_initial {
                        continue;
                    }
                    for pm in msgs {
                        let _ = inbound.send(pm);
                    }
                }
                Err(e) => {
                    tracing::warn!("matrix sync Fehler: {e}");
                    tokio::time::sleep(Duration::from_secs(4)).await;
                }
            }
        }
    }

    async fn send(&self, chat_id: &str, content: &str) -> Result<String, String> {
        let mut last_id = String::new();
        for chunk in crate::chunk_message(content, 4000) {
            last_id = self
                .put_room_event(
                    chat_id,
                    "m.room.message",
                    json!({ "msgtype": "m.text", "body": chunk }),
                )
                .await?;
        }
        Ok(last_id)
    }

    async fn react(&self, chat_id: &str, message_id: &str, emoji: &str) -> Result<(), String> {
        self.put_room_event(
            chat_id,
            "m.reaction",
            json!({
                "m.relates_to": {
                    "rel_type": "m.annotation",
                    "event_id": message_id,
                    "key": emoji
                }
            }),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn matrix_normalizes_text_and_ignores_self() {
        let ev = json!({
            "type": "m.room.message",
            "event_id": "$ev1",
            "sender": "@alice:example.org",
            "origin_server_ts": 1730000000000i64,
            "content": { "msgtype": "m.text", "body": "Hallo Matrix" }
        });
        let pm = MatrixAdapter::normalize_room_event("!room:example.org", &ev, Some("@bot:example.org"))
            .expect("message expected");
        assert_eq!(pm.platform, "matrix");
        assert_eq!(pm.chat_id, "!room:example.org");
        assert_eq!(pm.user_id, "@alice:example.org");
        assert_eq!(pm.text, "Hallo Matrix");

        assert!(MatrixAdapter::normalize_room_event("!room:example.org", &ev, Some("@alice:example.org")).is_none());
    }

    #[tokio::test]
    async fn matrix_sync_send_and_react_against_mock_server() {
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
                    let body = if req.contains("/_matrix/client/v3/sync") {
                        json!({
                            "next_batch": "s2",
                            "rooms": {
                                "join": {
                                    "!abc:localhost": {
                                        "timeline": {
                                            "events": [{
                                                "type": "m.room.message",
                                                "event_id": "$e1",
                                                "sender": "@bob:localhost",
                                                "content": { "msgtype": "m.text", "body": "Ping" }
                                            }]
                                        }
                                    }
                                }
                            }
                        })
                        .to_string()
                    } else if req.contains("/send/m.room.message/") {
                        json!({ "event_id": "$sent_msg" }).to_string()
                    } else if req.contains("/send/m.reaction/") {
                        json!({ "event_id": "$sent_react" }).to_string()
                    } else {
                        json!({ "user_id": "@bot:localhost" }).to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = MatrixAdapter::new(
            &format!("http://127.0.0.1:{port}"),
            "syt_tok",
            None,
            vec!["!abc:localhost".into()],
        );
        assert_eq!(adapter.resolve_user_id().await.as_deref(), Some("@bot:localhost"));
        let (next, msgs) = adapter.sync_once(None).await.unwrap();
        assert_eq!(next.as_deref(), Some("s2"));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "Ping");
        assert_eq!(adapter.send("!abc:localhost", "Pong").await.unwrap(), "$sent_msg");
        adapter.react("!abc:localhost", "$e1", "👍").await.unwrap();
    }

    #[test]
    fn matrix_ignores_non_text_and_empty_events_and_tracks_reply_id() {
        let img = json!({
            "type": "m.room.message",
            "event_id": "$img",
            "sender": "@alice:example.org",
            "content": { "msgtype": "m.image", "body": "pic.png" }
        });
        assert!(MatrixAdapter::normalize_room_event("!r:ex", &img, None).is_none());

        let member = json!({
            "type": "m.room.member",
            "event_id": "$mem",
            "sender": "@alice:example.org",
            "content": { "membership": "join" }
        });
        assert!(MatrixAdapter::normalize_room_event("!r:ex", &member, None).is_none());

        let empty = json!({
            "type": "m.room.message",
            "event_id": "$emp",
            "sender": "@alice:example.org",
            "content": { "msgtype": "m.text", "body": "   " }
        });
        assert!(MatrixAdapter::normalize_room_event("!r:ex", &empty, None).is_none());

        let reply = json!({
            "type": "m.room.message",
            "event_id": "$rep1",
            "sender": "@alice:example.org",
            "content": { "msgtype": "m.text", "body": "Antwort" }
        });
        let pm = MatrixAdapter::normalize_room_event("!r:ex", &reply, None).unwrap();
        assert_eq!(pm.reply_to_message_id.as_deref(), Some("$rep1"));
    }

    #[tokio::test]
    async fn matrix_enforces_combined_room_and_case_insensitive_sender_allowlist_with_since_cursor() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured_uris = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let cap_srv = Arc::clone(&captured_uris);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let cap_req = Arc::clone(&cap_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    cap_req.lock().await.push(first_line);
                    let body = json!({
                        "next_batch": "batch_99",
                        "rooms": {
                            "join": {
                                "!other:ex": {
                                    "timeline": { "events": [{
                                        "type": "m.room.message", "event_id": "$e0",
                                        "sender": "@alice:ex",
                                        "content": { "msgtype": "m.text", "body": "Wrong room" }
                                    }]}
                                },
                                "!ok:ex": {
                                    "timeline": { "events": [
                                        {
                                            "type": "m.room.message", "event_id": "$e1",
                                            "sender": "@ALICE:ex",
                                            "content": { "msgtype": "m.text", "body": "Case match" }
                                        },
                                        {
                                            "type": "m.room.message", "event_id": "$e2",
                                            "sender": "@mallory:ex",
                                            "content": { "msgtype": "m.text", "body": "Blocked sender" }
                                        }
                                    ]}
                                }
                            }
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let adapter = MatrixAdapter::new(
            &format!("http://127.0.0.1:{port}"),
            "tok",
            Some("@bot:ex"),
            vec!["!ok:ex".into()],
        )
        .with_allowed_senders(vec!["@alice:ex".into()]);

        let (next, msgs) = adapter.sync_once(Some("batch_1")).await.unwrap();
        assert_eq!(next.as_deref(), Some("batch_99"));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].user_id, "@ALICE:ex");
        assert_eq!(msgs[0].text, "Case match");
        let uris = captured_uris.lock().await;
        assert!(uris[0].contains("since=batch_1"));
    }

    #[tokio::test]
    async fn matrix_propagates_http_errors_and_chunks_long_send() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let put_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pc = Arc::clone(&put_count);
        let fm = Arc::clone(&fail_mode);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let pc = Arc::clone(&pc);
                let fm = Arc::clone(&fm);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break raw.len(); }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
                    };
                    let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                    let cl = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    }).unwrap_or(0);
                    while raw.len() < hdr_end + cl {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break; }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let (status, body) = if fm.load(std::sync::atomic::Ordering::SeqCst) {
                        ("401 Unauthorized", json!({"error": "Invalid token"}).to_string())
                    } else {
                        if head.starts_with("PUT ") {
                            pc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        ("200 OK", json!({"event_id": "$ev_ok"}).to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let adapter = MatrixAdapter::new(&format!("http://127.0.0.1:{port}"), "tok", None, vec![]);
        let long = "M".repeat(5500);
        assert_eq!(adapter.send("!r:ex", &long).await.unwrap(), "$ev_ok");
        assert_eq!(put_count.load(std::sync::atomic::Ordering::SeqCst), 2);

        fail_mode.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(adapter.sync_once(None).await.unwrap_err().contains("HTTP 401"));
        assert!(adapter.send("!r:ex", "hi").await.unwrap_err().contains("HTTP 401"));
        assert!(adapter.react("!r:ex", "$e", "✅").await.unwrap_err().contains("HTTP 401"));
    }

    #[test]
    fn matrix_bot_runner_auth_blocks_display_name_spoof() {
        let db = hermes_state::StateDb::open_in_memory().unwrap();
        db.set_config("matrix.allowed_users", "@alice:matrix.org").unwrap();
        assert!(!crate::is_platform_sender_authorized(
            &db,
            "matrix",
            "@attacker:evil.org",
            Some("@alice:matrix.org"),
        ));
        assert!(crate::is_platform_sender_authorized(
            &db,
            "matrix",
            "@Alice:matrix.org",
            None,
        ));
    }

    #[tokio::test]
    async fn matrix_resolve_user_id_returns_none_when_server_unreachable_and_caches_once_loaded() {
        let unreachable = MatrixAdapter::new("http://127.0.0.1:9", "tok", None, vec![]);
        assert!(unreachable.resolve_user_id().await.is_none());

        let preseeded = MatrixAdapter::new("http://127.0.0.1:9", "tok", Some("@preset:ex"), vec![]);
        assert_eq!(preseeded.resolve_user_id().await.as_deref(), Some("@preset:ex"));
    }

    #[test]
    fn matrix_encodes_room_and_event_segments_in_paths() {
        assert_eq!(crate::percent_encode_segment("!room:example.org"), "%21room%3Aexample.org");
        assert_eq!(crate::percent_encode_segment("$ev+1/2"), "%24ev%2B1%2F2");
    }

    #[tokio::test]
    async fn matrix_refuses_dispatch_without_whoami_and_skips_initial_sync_history_in_run() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let whoami_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sync_step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let w_srv = Arc::clone(&whoami_ok);
        let s_srv = Arc::clone(&sync_step);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let w = Arc::clone(&w_srv);
                let s = Arc::clone(&s_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (status, body) = if req.contains("/account/whoami") {
                        if w.load(std::sync::atomic::Ordering::SeqCst) {
                            ("200 OK", json!({ "user_id": "@bot:ex" }).to_string())
                        } else {
                            ("503 Service Unavailable", json!({ "error": "busy" }).to_string())
                        }
                    } else {
                        let idx = s.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if idx == 0 {
                            (
                                "200 OK",
                                json!({
                                    "next_batch": "b1",
                                    "rooms": { "join": { "!r:ex": { "timeline": { "events": [{
                                        "type": "m.room.message", "event_id": "$hist",
                                        "sender": "@alice:ex",
                                        "content": { "msgtype": "m.text", "body": "Old scrollback" }
                                    }]}}}}
                                })
                                .to_string(),
                            )
                        } else if idx == 1 {
                            (
                                "200 OK",
                                json!({
                                    "next_batch": "b2",
                                    "rooms": { "join": { "!r:ex": { "timeline": { "events": [{
                                        "type": "m.room.message", "event_id": "$live",
                                        "sender": "@alice:ex",
                                        "content": { "msgtype": "m.text", "body": "Live message" }
                                    }]}}}}
                                })
                                .to_string(),
                            )
                        } else {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            ("200 OK", json!({ "next_batch": "b2" }).to_string())
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let adapter = Arc::new(MatrixAdapter::new(
            &format!("http://127.0.0.1:{port}"),
            "tok",
            None,
            vec!["!r:ex".into()],
        ));
        // 1. While `/whoami` fails (`own_id` unknown), `sync_once` refuses to dispatch!
        let err = adapter.sync_once(None).await.unwrap_err();
        assert!(err.contains("user_id"), "{err}");

        // 2. Enable `/whoami` and reset sync counter: `run()` skips initial `b1` history and delivers only `b2` live message!
        whoami_ok.store(true, std::sync::atomic::Ordering::SeqCst);
        sync_step.store(0, std::sync::atomic::Ordering::SeqCst);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let runner_a = Arc::clone(&adapter);
        let h = tokio::spawn(async move { runner_a.run(tx).await });
        let first_dispatched = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        h.abort();
        assert_eq!(first_dispatched.text, "Live message");
    }
}
