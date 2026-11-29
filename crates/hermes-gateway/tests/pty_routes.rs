//! WP-8.2b — Integrationstests für die neuen Gateway-Routen (GatewayRig-Pattern):
//! - PTY: `GET /api/pty/sessions`, WS-Lifecycle spawn → input "echo hello" → output →
//!   resize → close (Windows ConPTY).
//! - Vault-CRUD: `PUT/GET /api/env` + `GET /api/env/reveal`.
//! - Browser Real-Profile: `GET /api/browser/profile` + `POST .../snapshot`.
//! - Pairing: Pending/Approve/Revoke über HTTP.
//! - Update: `POST /api/update/run` (ehrliche Fehler bei Nicht-Git-Ziel).
//!
//! Isolation: `RUSTY_HERMES_HOME` (Pairing/Browser-Snapshots) UND `LOCALAPPDATA`
//! (`.env` via profiles_root + Browser-Detection) zeigen auf frische Temp-Dirs —
//! beides process-global, daher serialisiert über einen Mutex.

use futures_util::{SinkExt, StreamExt};
use hermes_testkit::GatewayRig;
use serde_json::{json, Value};
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMsg};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ws_url(base: &str) -> String {
    base.replace("http://", "ws://")
}

/// Liest WS-Frames, bis `pred` auf einem Text-JSON zutrifft oder die Deadline läuft.
async fn wait_for_text(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    pred: impl Fn(&Value) -> bool,
    deadline_secs: u64,
) -> Option<Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(deadline_secs);
    while std::time::Instant::now() < deadline {
        let next = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            ws.next(),
        )
        .await;
        match next {
            Ok(Some(Ok(WsMsg::Text(t)))) => {
                if let Ok(v) = serde_json::from_str::<Value>(&t) && pred(&v) {
                    return Some(v);
                }
            }
            Ok(Some(Ok(_))) => {} // Binary/Ping → überspringen.
            Ok(Some(Err(_))) | Ok(None) => return None,
            Err(_) => continue, // Timeout-Slice → weiterpollen bis Deadline.
        }
    }
    None
}

/// Sammelt Binary-Frames (PTY-Ausgabe), bis `needle` vorkommt oder die Deadline läuft.
async fn wait_for_output(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    needle: &[u8],
    deadline_secs: u64,
) -> Vec<u8> {
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(deadline_secs);
    while std::time::Instant::now() < deadline {
        if seen.windows(needle.len()).any(|w| w == needle) {
            return seen;
        }
        let next = tokio::time::timeout(std::time::Duration::from_millis(500), ws.next()).await;
        match next {
            Ok(Some(Ok(WsMsg::Binary(b)))) => seen.extend_from_slice(&b),
            Ok(Some(Ok(WsMsg::Text(t)))) => {
                // Text-Frames (ready/exit/error) dürfen nicht die Suche blockieren.
                if serde_json::from_str::<Value>(&t)
                    .ok()
                    .and_then(|v| v.get("type").and_then(Value::as_str).map(str::to_owned))
                    == Some("exit".to_string())
                {
                    return seen;
                }
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => continue,
        }
    }
    seen
}

// ─────────────── PTY-Routen ───────────────

#[tokio::test]
async fn pty_sessions_list_starts_empty() {
    let rig = GatewayRig::start().await.expect("rig");
    let client = reqwest::Client::new();
    let v: Value = client
        .get(format!("{}/api/pty/sessions", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], true, "{v}");
    assert!(v["sessions"].as_array().unwrap().is_empty(), "{v}");
    assert!(v["os"].as_str().is_some_and(|s| !s.is_empty()), "{v}");
    assert!(v["backend"].as_str().is_some_and(|s| !s.is_empty()), "{v}");
    assert!(v["default_profile"].as_str().is_some_and(|s| !s.is_empty()), "{v}");
    assert!(v["profiles"].as_array().is_some_and(|a| !a.is_empty()), "{v}");
    rig.shutdown().await.ok();
}

#[cfg(unix)]
#[tokio::test]
async fn pty_ws_full_lifecycle_unix_spawn_input_resize_close() {
    let rig = GatewayRig::start().await.expect("rig");
    let url = format!("{}/api/pty/ws?profile=sh", ws_url(&rig.base_url));
    let (mut ws, _) = connect_async(&url).await.expect("WS-Connect");

    // 1) Ready-Frame mit Session-Metadaten.
    let ready = wait_for_text(&mut ws, |v| v["type"] == "ready", 30)
        .await
        .expect("Ready-Frame fehlte");
    assert_eq!(ready["profile"], "sh");
    assert!(!ready["session_id"].as_str().unwrap_or("").is_empty());

    // 2) Input → Output: "echo hello" muss zurückkommen.
    ws.send(WsMsg::Text(json!({ "type": "input", "data": "echo hello\n" }).to_string().into()))
        .await
        .expect("send input");
    let out = wait_for_output(&mut ws, b"hello", 30).await;
    assert!(out.windows(5).any(|w| w == b"hello"), "Output fehlte: {:?}", String::from_utf8_lossy(&out));

    // 3) Resize → Session muss weiterleben (zweiter Echo als Beweis).
    ws.send(WsMsg::Text(json!({ "type": "resize", "cols": 120, "rows": 40 }).to_string().into()))
        .await
        .expect("send resize");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    ws.send(WsMsg::Text(json!({ "type": "input", "data": "echo resize-ok\n" }).to_string().into()))
        .await
        .expect("send input 2");
    let out2 = wait_for_output(&mut ws, b"resize-ok", 30).await;
    assert!(out2.windows(9).any(|w| w == b"resize-ok"), "Resize tötete die Session: {:?}", String::from_utf8_lossy(&out2));

    // 4) Close → Exit-Frame + Session aus der Registry entfernt.
    ws.send(WsMsg::Text(json!({ "type": "close" }).to_string().into()))
        .await
        .expect("send close");
    let exit = wait_for_text(&mut ws, |v| v["type"] == "exit", 15)
        .await
        .expect("Exit-Frame fehlte");
    assert_eq!(exit["code"], 0);

    let client = reqwest::Client::new();
    let v: Value = client
        .get(format!("{}/api/pty/sessions", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert!(v["sessions"].as_array().unwrap().is_empty(), "Session überlebt Close: {v}");
    rig.shutdown().await.ok();
}

#[cfg(windows)]
#[tokio::test]
async fn pty_ws_full_lifecycle_spawn_input_resize_close() {
    let rig = GatewayRig::start().await.expect("rig");
    let _guard = ENV_LOCK.lock().await;
    let home = tempfile::tempdir().expect("home tmp");
    unsafe { std::env::set_var("LOCALAPPDATA", home.path()) };

    let url = format!("{}/api/pty/ws?profile=cmd", ws_url(&rig.base_url));
    let (mut ws, _) = connect_async(&url).await.expect("WS-Connect");

    // 1) Ready-Frame mit Session-Metadaten.
    let ready = wait_for_text(&mut ws, |v| v["type"] == "ready", 30)
        .await
        .expect("Ready-Frame fehlte");
    assert_eq!(ready["profile"], "cmd");
    assert!(!ready["session_id"].as_str().unwrap_or("").is_empty());

    // 2) Input → Output: "echo hello" muss zurückkommen.
    ws.send(WsMsg::Text(json!({ "type": "input", "data": "echo hello\r\n" }).to_string().into()))
        .await
        .expect("send input");
    let out = wait_for_output(&mut ws, b"hello", 30).await;
    assert!(out.windows(5).any(|w| w == b"hello"), "Output fehlte: {:?}", String::from_utf8_lossy(&out));

    // 3) Resize → Session muss weiterleben (zweiter Echo als Beweis).
    ws.send(WsMsg::Text(json!({ "type": "resize", "cols": 120, "rows": 40 }).to_string().into()))
        .await
        .expect("send resize");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    ws.send(WsMsg::Text(json!({ "type": "input", "data": "echo resize-ok\r\n" }).to_string().into()))
        .await
        .expect("send input 2");
    let out2 = wait_for_output(&mut ws, b"resize-ok", 30).await;
    assert!(out2.windows(9).any(|w| w == b"resize-ok"), "Resize tötete die Session: {:?}", String::from_utf8_lossy(&out2));

    // 4) Close → Exit-Frame + Session aus der Registry entfernt.
    ws.send(WsMsg::Text(json!({ "type": "close" }).to_string().into()))
        .await
        .expect("send close");
    let exit = wait_for_text(&mut ws, |v| v["type"] == "exit", 15)
        .await
        .expect("Exit-Frame fehlte");
    assert_eq!(exit["code"], 0);

    unsafe { std::env::remove_var("LOCALAPPDATA") };
    drop(_guard);

    let client = reqwest::Client::new();
    let v: Value = client
        .get(format!("{}/api/pty/sessions", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert!(v["sessions"].as_array().unwrap().is_empty(), "Session überlebt Close: {v}");
    rig.shutdown().await.ok();
}

#[cfg(windows)]
#[tokio::test]
async fn pty_ws_unknown_profile_is_honest_error() {
    let rig = GatewayRig::start().await.expect("rig");
    let url = format!("{}/api/pty/ws?profile=bash", ws_url(&rig.base_url));
    let (mut ws, _) = connect_async(&url).await.expect("WS-Connect");
    let err = wait_for_text(&mut ws, |v| v["type"] == "error", 15)
        .await
        .expect("Error-Frame fehlte");
    assert!(err["message"].as_str().unwrap_or("").contains("Unbekanntes PTY-Profil"));
    rig.shutdown().await.ok();
}

// ─────────────── Vault-CRUD (/api/env) ───────────────

#[tokio::test]
async fn env_crud_roundtrip_via_http() {
    let rig = GatewayRig::start().await.expect("rig");
    let _guard = ENV_LOCK.lock().await;
    let local = tempfile::tempdir().expect("localappdata tmp");
    unsafe { std::env::set_var("LOCALAPPDATA", local.path()) };

    let client = reqwest::Client::new();
    const KEY: &str = "HERMES_TEST_VAULT_KEY_82B";

    // 1) Setzen.
    let set: Value = client
        .put(format!("{}/api/env", rig.base_url))
        .json(&json!({ "key": KEY, "value": "super-secret-42" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(set["is_set"], true, "{set}");

    // 2) Liste: maskiert (kein Rohwert).
    let list: Value = client
        .get(format!("{}/api/env", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(list[KEY]["is_set"], true, "{list}");
    let redacted = list[KEY]["redacted_value"].as_str().unwrap_or("");
    assert!(redacted.starts_with('«') && redacted.ends_with('»'), "Maskierung fehlte: {redacted}");
    assert!(!serde_json::to_string(&list).unwrap().contains("super-secret-42"), "Rohwert leakt in Liste");

    // 3) Reveal: exakter Wert (SPA-Copy-Button).
    let reveal: Value = client
        .get(format!("{}/api/env/reveal?key={KEY}", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(reveal["value"], "super-secret-42", "{reveal}");

    // 4) Ungültiger Key-Name → 400.
    let bad = client
        .put(format!("{}/api/env", rig.base_url))
        .json(&json!({ "key": "bad key!", "value": "x" }))
        .send()
        .await
        .expect("req");
    assert_eq!(bad.status(), 400);

    // 5) Löschen (null) → Reveal 404.
    let del: Value = client
        .put(format!("{}/api/env", rig.base_url))
        .json(&json!({ "key": KEY, "value": null }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(del["is_set"], false, "{del}");
    let gone = client
        .get(format!("{}/api/env/reveal?key={KEY}", rig.base_url))
        .send()
        .await
        .expect("req");
    assert_eq!(gone.status(), 404);

    unsafe { std::env::remove_var("LOCALAPPDATA") };
    drop(_guard);
    rig.shutdown().await.ok();
}

// ─────────────── Browser Real-Profile ───────────────

#[tokio::test]
async fn browser_profile_status_shape_and_snapshot_reset() {
    let rig = GatewayRig::start().await.expect("rig");
    let _guard = ENV_LOCK.lock().await;
    let home = tempfile::tempdir().expect("home tmp");
    let local = tempfile::tempdir().expect("localappdata tmp");
    unsafe {
        std::env::set_var("RUSTY_HERMES_HOME", home.path());
        std::env::set_var("LOCALAPPDATA", local.path());
    }

    let client = reqwest::Client::new();

    // Status: ok + erwartete Felder (leeres LOCALAPPDATA → detected null, ehrlich).
    let st: Value = client
        .get(format!("{}/api/browser/profile", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(st["ok"], true, "{st}");
    for field in ["enabled", "detected", "snapshot", "env_var"] {
        assert!(st.get(field).is_some(), "Feld '{field}' fehlt: {st}");
    }
    assert_eq!(st["snapshot"]["exists"], false, "{st}");

    // Snapshot-Reset ohne bestehenden Snapshot → ok + removed:false.
    let reset: Value = client
        .post(format!("{}/api/browser/profile/snapshot", rig.base_url))
        .json(&json!({ "action": "reset" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(reset["ok"], true, "{reset}");
    assert_eq!(reset["removed"], false);

    // Unbekannte Aktion → ehrlicher Fehler.
    let bad: Value = client
        .post(format!("{}/api/browser/profile/snapshot", rig.base_url))
        .json(&json!({ "action": "explode" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(bad["ok"], false);
    assert!(bad["error"].as_str().unwrap_or("").contains("Unbekannte Aktion"));

    unsafe {
        std::env::remove_var("RUSTY_HERMES_HOME");
        std::env::remove_var("LOCALAPPDATA");
    }
    drop(_guard);
    rig.shutdown().await.ok();
}

// ─────────────── Pairing (HTTP) ───────────────

#[tokio::test]
async fn pairing_http_pending_approve_revoke_lifecycle() {
    let rig = GatewayRig::start().await.expect("rig");
    let _guard = ENV_LOCK.lock().await;
    let home = tempfile::tempdir().expect("home tmp");
    unsafe { std::env::set_var("RUSTY_HERMES_HOME", home.path()) };

    // Pending-Code direkt im Store erzeugen (gleicher Pfad wie die Handler).
    let store_dir = home.path().join("pairing");
    let store = hermes_gateway::pairing::PairingStore::new(store_dir);
    let code = store.generate_code("telegram", "42", "Alice").expect("code");

    let client = reqwest::Client::new();

    // Pending gelistet (ohne Hash).
    let pending: Value = client
        .get(format!("{}/api/pairing/pending?platform=telegram", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(pending["ok"], true, "{pending}");
    let arr = pending["pending"].as_array().unwrap();
    assert_eq!(arr.len(), 1, "{pending}");
    assert_eq!(arr[0]["user_id"], "42");
    assert!(!serde_json::to_string(&arr[0]).unwrap().contains("code_hash"));

    // Falscher Code → ok:false.
    let wrong = if code == "AAAAAAAA" { "BBBBBBBB" } else { "AAAAAAAA" };
    let bad: Value = client
        .post(format!("{}/api/pairing/approve", rig.base_url))
        .json(&json!({ "platform": "telegram", "code": wrong }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(bad["ok"], false, "{bad}");

    // Richtiger Code → Approved.
    let ok: Value = client
        .post(format!("{}/api/pairing/approve", rig.base_url))
        .json(&json!({ "platform": "telegram", "code": code }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(ok["ok"], true, "{ok}");
    assert_eq!(ok["user"]["user_id"], "42");

    let approved: Value = client
        .get(format!("{}/api/pairing/approved?platform=telegram", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(approved["approved"].as_array().unwrap().len(), 1, "{approved}");

    // Revoke → entfernt.
    let rev: Value = client
        .post(format!("{}/api/pairing/revoke", rig.base_url))
        .json(&json!({ "platform": "telegram", "user_id": "42" }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(rev["ok"], true, "{rev}");
    assert_eq!(rev["revoked"], true);

    unsafe { std::env::remove_var("RUSTY_HERMES_HOME") };
    drop(_guard);
    rig.shutdown().await.ok();
}

// ─────────────── Update-Run ───────────────

#[tokio::test]
async fn update_run_rejects_non_git_target() {
    let rig = GatewayRig::start().await.expect("rig");
    let _guard = ENV_LOCK.lock().await;
    let home = tempfile::tempdir().expect("home tmp");
    unsafe { std::env::set_var("RUSTY_HERMES_HOME", home.path()) };

    rig.db.set_config("update.repo_path", home.path().to_string_lossy().as_ref()).ok();
    let client = reqwest::Client::new();
    let v: Value = client
        .post(format!("{}/api/update/run", rig.base_url))
        .json(&json!({ "dry_run": true }))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], false, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains("kein Git-Working-Tree"), "{v}");

    unsafe { std::env::remove_var("RUSTY_HERMES_HOME") };
    drop(_guard);
    rig.shutdown().await.ok();
}

// ─────────────── Telegram getMe (URL-Bau, ohne Netzwerk) ───────────────

#[test]
fn telegram_me_url_respects_api_base_override() {
    use hermes_gateway::GatewayServer;
    assert_eq!(
        GatewayServer::telegram_me_url("123:ABC", None),
        "https://api.telegram.org/bot123:ABC/getMe"
    );
    assert_eq!(
        GatewayServer::telegram_me_url("123:ABC", Some("http://localhost:9999/")),
        "http://localhost:9999/bot123:ABC/getMe"
    );
}

#[tokio::test]
async fn telegram_me_without_token_is_honest_error() {
    let rig = GatewayRig::start().await.expect("rig");
    let client = reqwest::Client::new();
    let v: Value = client
        .get(format!("{}/api/messaging/telegram/me", rig.base_url))
        .send()
        .await
        .expect("req")
        .json()
        .await
        .expect("json");
    assert_eq!(v["ok"], false, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains("Kein Telegram-Bot-Token"));
    rig.shutdown().await.ok();
}
