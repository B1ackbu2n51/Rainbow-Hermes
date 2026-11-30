//! Minimal Chrome DevTools Protocol (CDP) WebSocket client.
//!
//! This is the foundation for the browser tool suite (`browser_exec`,
//! `browser_dialog`, `browser_vault`). It provides a raw CDP connection to an
//! already-running browser's DevTools endpoint — no browser launching, session
//! management or supervisor logic (that stack lives upstream and is out of
//! scope for this run).
//!
//! # Design
//! - [`CdpClient::connect`] opens the WebSocket (`ws://` or `wss://`) and spawns a
//!   single reader task that owns the socket. Commands are written through an
//!   internal channel; each command gets an incrementing `id` (starting at 1) and
//!   its response is matched by that id, so interleaved events never corrupt it.
//! - CDP error objects (`{"error": {...}}`) become `Err` carrying the message text.
//! - Unsolicited event messages (`{method, params}`) are delivered through a single
//!   internal mpsc channel with exactly one consumer (the client), read via
//!   [`CdpClient::next_event`]. Because the reader task pumps events independently
//!   of commands, spontaneous events (console output, dialog openings) arrive even
//!   when no command is in flight. Multiple consumers are not supported and not
//!   required by the browser suite.
//! - Shutdown: dropping the client closes the WebSocket; in-flight commands resolve
//!   with an error. [`CdpClient::close`] sends a best-effort Close frame first.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

/// The concrete socket type behind a CDP connection.
type CdpSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A CDP event message pushed by the browser without a command `id`.
#[derive(Debug, Clone)]
pub struct CdpEvent {
    /// Event method name, e.g. `"Page.javascriptDialogOpening"`.
    pub method: String,
    /// Event parameters (empty object if the event carries none).
    pub params: Value,
}

/// In-flight command responses awaiting delivery to their caller.
type PendingMap = HashMap<u64, oneshot::Sender<Result<Value>>>;

/// Test/diagnostic hook: when `RUSTY_HERMES_CDP_TRACE` is set, the CDP client prints its
/// command/response traffic to stderr (used to debug wedged DevTools sessions).
fn cdp_trace() -> bool {
    std::env::var_os("RUSTY_HERMES_CDP_TRACE").is_some()
}

enum WriterOp {
    Command(Value),
    Close,
}

/// Minimal CDP client: one WebSocket connection with id-matched command/response
/// handling and a single-consumer event channel.
#[derive(Debug)]
pub struct CdpClient {
    writer: mpsc::UnboundedSender<WriterOp>,
    next_id: AtomicU64,
    pending: Arc<Mutex<PendingMap>>,
    events_rx: mpsc::UnboundedReceiver<CdpEvent>,
}

impl CdpClient {
    /// Opens a WebSocket connection to the given DevTools endpoint and starts the
    /// reader task. Fails (without hanging) if the endpoint is unreachable.
    pub async fn connect(ws_url: &str) -> Result<Self> {
        let (socket, _response): (CdpSocket, _) = connect_async(ws_url)
            .await
            .map_err(|e| anyhow!("CDP WebSocket connection to {ws_url} failed: {e}"))?;

        let (writer, mut writer_rx) = mpsc::unbounded_channel::<WriterOp>();
        let (events_tx, events_rx) = mpsc::unbounded_channel::<CdpEvent>();
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(HashMap::new()));
        let reader_pending = Arc::clone(&pending);

        tokio::spawn(async move {
            let mut socket = socket;
            if cdp_trace() {
                eprintln!("[cdp-trace] reader task started");
            }
            loop {
                tokio::select! {
                    incoming = socket.next() => match incoming {
                        Some(Ok(WsMessage::Text(text))) => {
                            if let Ok(msg) = serde_json::from_str::<Value>(&text) {
                                Self::dispatch_message(&reader_pending, &events_tx, msg);
                            } else {
                                tracing::debug!("browser_cdp: dropping non-JSON CDP frame");
                            }
                        }
                        // Control frames: Close is terminal (fail pending commands); Ping/Pong keep pumping.
                        Some(Ok(WsMessage::Close(_))) => break,
                        Some(Ok(_)) => {}
                        Some(Err(e)) => {
                            tracing::warn!("browser_cdp: WebSocket read error: {e}");
                            break;
                        }
                        None => break, // peer closed the connection
                    },
                    op = writer_rx.recv() => match op {
                        Some(WriterOp::Command(cmd)) => {
                            let log_id = cmd.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                            let log_method = cmd.get("method").and_then(|v| v.as_str()).unwrap_or("?");
                            if cdp_trace() {
                                eprintln!("[cdp-trace] writing command id={log_id} method={log_method}");
                            }
                            if socket.send(WsMessage::Text(cmd.to_string().into())).await.is_err() {
                                break;
                            }
                            if cdp_trace() {
                                eprintln!("[cdp-trace] wrote command id={log_id}");
                            }
                        }
                        Some(WriterOp::Close) => {
                            let _ = socket.close(None).await;
                            break;
                        }
                        None => break, // client dropped → all senders gone
                    },
                }
            }
            if cdp_trace() {
                eprintln!("[cdp-trace] reader task exiting");
            }
            Self::fail_pending(&reader_pending);
        });

        Ok(Self {
            writer,
            next_id: AtomicU64::new(1),
            pending,
            events_rx,
        })
    }

    /// Sends a CDP command and awaits the matching response (matched by `id`).
    /// Returns the response's `result` object. A CDP error object becomes `Err`
    /// carrying its message text; a closed connection also yields `Err`.
    pub async fn send_command(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);

        let cmd = json!({ "id": id, "method": method, "params": params });
        if self.writer.send(WriterOp::Command(cmd)).is_err() {
            // Reader task is gone → connection already closed.
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            return Err(anyhow!("CDP connection is closed"));
        }

        rx.await
            .context("CDP response channel dropped (connection closed)")?
    }

    /// Bounded variant of [`CdpClient::send_command`]: errors after `timeout` instead of
    /// awaiting forever. Needed because a renderer blocked by a modal JS dialog (or a wedged
    /// DevTools session) can leave a command unanswered indefinitely — the browser tools must
    /// never hang the agent loop on it. A timed-out command may still complete later; its late
    /// response is dropped (the pending entry resolves against a dead channel).
    pub async fn send_command_timeout(
        &mut self,
        method: &str,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<Value> {
        match tokio::time::timeout(timeout, self.send_command(method, params)).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!(
                "CDP command {} timed out after {}s (renderer may be blocked by a JS dialog — use browser_dialog)",
                method,
                timeout.as_secs()
            )),
        }
    }

    /// Receives the next CDP event pushed by the browser (e.g.
    /// `Page.javascriptDialogOpening`, console events). Single-consumer API: this
    /// is the only reader of the internal event channel. Returns `None` once the
    /// connection has closed and all queued events have been drained.
    pub async fn next_event(&mut self) -> Option<CdpEvent> {
        self.events_rx.recv().await
    }

    /// Non-blocking variant of [`CdpClient::next_event`]: returns the next already-queued
    /// event, or `None` when the queue is empty (the connection may still be open). Used by
    /// the browser session layer to drain spontaneous events without stalling a command.
    pub fn try_next_event(&mut self) -> Option<CdpEvent> {
        self.events_rx.try_recv().ok()
    }

    /// Best-effort graceful shutdown: sends a WebSocket Close frame, then tears down
    /// the connection (in-flight commands resolve with an error). Dropping the
    /// client without calling this also closes the connection.
    pub fn close(&mut self) -> Result<()> {
        self.writer
            .send(WriterOp::Close)
            .map_err(|_| anyhow!("CDP connection is closed"))
    }

    /// Routes one incoming CDP message: command responses (by `id`) go to their
    /// waiting caller, everything else with a `method` is an event.
    fn dispatch_message(
        pending: &Arc<Mutex<PendingMap>>,
        events_tx: &mpsc::UnboundedSender<CdpEvent>,
        msg: Value,
    ) {
        if let Some(id) = msg.get("id").and_then(Value::as_u64) {
            if cdp_trace() {
                eprintln!(
                    "[cdp-trace] got response id={id} has_error={}",
                    msg.get("error").is_some()
                );
            }
            let result = match msg.get("error") {
                Some(err_obj) => {
                    let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(-1);
                    let message = err_obj
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("<no message>");
                    Err(anyhow!("CDP error {code}: {message}"))
                }
                None => Ok(msg.get("result").cloned().unwrap_or(Value::Null)),
            };
            if let Some(tx) = pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
                let _ = tx.send(result); // caller may have cancelled — fine
            } else {
                tracing::debug!("browser_cdp: response for unknown command id {id}");
            }
        } else if let Some(method) = msg.get("method").and_then(Value::as_str) {
            if cdp_trace() {
                eprintln!("[cdp-trace] got event method={method}");
            }
            let event = CdpEvent {
                method: method.to_string(),
                params: msg
                    .get("params")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Default::default())),
            };
            if events_tx.send(event).is_err() {
                tracing::debug!("browser_cdp: no event consumer; dropping event");
            }
        }
    }

    /// Fails all in-flight commands with a connection-closed error.
    fn fail_pending(pending: &Arc<Mutex<PendingMap>>) {
        for (id, tx) in pending.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            let _ = tx.send(Err(anyhow!(
                "CDP connection closed while awaiting response to command id {id}"
            )));
        }
    }
}

// ---------------------------------------------------------------------------
// Command-builder helpers (pure fns returning CDP `params` objects).
// Kept thin; the browser suite composes these with [`CdpClient::send_command`].
// ---------------------------------------------------------------------------

/// Params for `Browser.getVersion`.
pub fn browser_get_version_params() -> Value {
    json!({})
}

/// Params for `Target.createTarget` (opens a new tab at `url`).
pub fn target_create_target_params(url: &str) -> Value {
    json!({ "url": url })
}

/// Params for `Target.closeTarget`.
pub fn target_close_target_params(target_id: &str) -> Value {
    json!({ "targetId": target_id })
}

/// Params for `Page.enable`.
pub fn page_enable_params() -> Value {
    json!({})
}

/// Params for `Page.navigate`.
pub fn page_navigate_params(url: &str) -> Value {
    json!({ "url": url })
}

/// Params for `Page.captureScreenshot` with an optional clip region.
pub fn page_capture_screenshot_params(format: &str, clip: Option<Value>) -> Value {
    let mut params = json!({ "format": format });
    if let Some(clip) = clip {
        params["clip"] = clip;
    }
    params
}

/// Params for `Runtime.evaluate` with `returnByValue` / `awaitPromise` options.
pub fn runtime_evaluate_params(
    expression: &str,
    return_by_value: bool,
    await_promise: bool,
) -> Value {
    json!({
        "expression": expression,
        "returnByValue": return_by_value,
        "awaitPromise": await_promise,
    })
}

/// Params for `Input.dispatchMouseEvent` (e.g. type `"mousePressed"`).
pub fn input_dispatch_mouse_event_params(event_type: &str, x: f64, y: f64) -> Value {
    json!({ "type": event_type, "x": x, "y": y })
}

/// Params for `Input.dispatchKeyEvent`; `key` / `text` are included when provided.
pub fn input_dispatch_key_event_params(
    event_type: &str,
    key: Option<&str>,
    text: Option<&str>,
) -> Value {
    let mut params = json!({ "type": event_type });
    if let Some(key) = key {
        params["key"] = json!(key);
    }
    if let Some(text) = text {
        params["text"] = json!(text);
    }
    params
}

/// Params for `DOM.getDocument`.
pub fn dom_get_document_params() -> Value {
    json!({})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio_tungstenite::accept_async;

    /// Starts an in-process mock CDP server on a random localhost port. Returns the
    /// `ws://` URL plus a log of command ids received (in order). Serves exactly one
    /// connection until it closes. For `Target.createTarget` and dialog-triggering
    /// `Runtime.evaluate`, an unsolicited event is pushed *before* the response so
    /// clients must match responses by id rather than arrival order.
    async fn start_mock_cdp() -> (String, Arc<StdMutex<Vec<u64>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_ids: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
        let task_seen_ids = Arc::clone(&seen_ids);

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                return;
            };
            while let Some(Ok(msg)) = ws.next().await {
                let WsMessage::Text(text) = msg else { continue };
                let Ok(cmd) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };

                if let Some(id) = cmd.get("id").and_then(Value::as_u64) {
                    task_seen_ids.lock().unwrap().push(id);
                }
                let method = cmd.get("method").and_then(|m| m.as_str()).unwrap_or("");

                if method == "Target.createTarget" {
                    let event = json!({
                        "method": "Target.targetCreated",
                        "params": { "targetId": format!("mock-target-{}", param_str(&cmd, "url")) },
                    });
                    let _ = ws.send(WsMessage::Text(event.to_string().into())).await;
                } else if method == "Runtime.evaluate"
                    && param_str(&cmd, "expression") == "__trigger_dialog__"
                {
                    let event = json!({
                        "method": "Page.javascriptDialogOpening",
                        "params": { "message": "mock dialog", "type": "alert" },
                    });
                    let _ = ws.send(WsMessage::Text(event.to_string().into())).await;
                }

                let reply: Value = match method {
                    "Browser.getVersion" => json!({
                        "id": cmd.get("id"),
                        "result": { "product": "MockChrome/1.0", "protocolVersion": "1.3" },
                    }),
                    "Target.createTarget" => json!({
                        "id": cmd.get("id"),
                        "result": { "targetId": format!("mock-target-{}", param_str(&cmd, "url")) },
                    }),
                    "Target.closeTarget" => json!({ "id": cmd.get("id"), "result": true }),
                    "Page.enable" | "DOM.getDocument" => {
                        json!({ "id": cmd.get("id"), "result": {} })
                    }
                    "Page.navigate" => json!({
                        "id": cmd.get("id"),
                        "result": { "frameId": "mock-frame", "loaderId": "mock-loader" },
                    }),
                    "Runtime.evaluate" => json!({
                        "id": cmd.get("id"),
                        "result": { "result": { "type": "string", "value": format!("eval:{}", param_str(&cmd, "expression")) } },
                    }),
                    "FailCommand" => json!({
                        "id": cmd.get("id"),
                        "error": { "code": -32000, "message": "mock failure: bad thing" },
                    }),
                    other => json!({
                        "id": cmd.get("id"),
                        "error": { "code": -32601, "message": format!("Unknown method: {other}") },
                    }),
                };
                let _ = ws.send(WsMessage::Text(reply.to_string().into())).await;
            }
        });

        (format!("ws://{addr}"), seen_ids)
    }

    fn param_str(cmd: &Value, key: &str) -> String {
        cmd.get("params")
            .and_then(|p| p.get(key))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test]
    async fn test_connect_and_roundtrip() {
        let (url, _) = start_mock_cdp().await;
        let mut client = CdpClient::connect(&url).await.unwrap();

        let result = client
            .send_command("Browser.getVersion", browser_get_version_params())
            .await
            .unwrap();
        assert_eq!(
            result.get("product").and_then(Value::as_str),
            Some("MockChrome/1.0")
        );
    }

    #[tokio::test]
    async fn test_cdp_error_maps_to_err() {
        let (url, _) = start_mock_cdp().await;
        let mut client = CdpClient::connect(&url).await.unwrap();

        let err = client
            .send_command("FailCommand", json!({}))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("mock failure: bad thing"),
            "error should carry the CDP message text, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_ids_increment_and_responses_match() {
        let (url, seen_ids) = start_mock_cdp().await;
        let mut client = CdpClient::connect(&url).await.unwrap();

        // The mock interleaves a Target.targetCreated event before each response.
        let r1 = client
            .send_command(
                "Target.createTarget",
                target_create_target_params("http://example.com/a"),
            )
            .await
            .unwrap();
        assert_eq!(
            r1.get("targetId").and_then(Value::as_str),
            Some("mock-target-http://example.com/a")
        );

        let r2 = client
            .send_command(
                "Target.createTarget",
                target_create_target_params("http://example.com/b"),
            )
            .await
            .unwrap();
        assert_eq!(
            r2.get("targetId").and_then(Value::as_str),
            Some("mock-target-http://example.com/b")
        );

        // Client ids start at 1 and increment per command.
        assert_eq!(*seen_ids.lock().unwrap(), vec![1, 2]);
    }

    #[tokio::test]
    async fn test_event_delivery() {
        let (url, _) = start_mock_cdp().await;
        let mut client = CdpClient::connect(&url).await.unwrap();

        let result = client
            .send_command(
                "Runtime.evaluate",
                runtime_evaluate_params("__trigger_dialog__", true, false),
            )
            .await
            .unwrap();
        assert_eq!(
            result.pointer("/result/value").and_then(Value::as_str),
            Some("eval:__trigger_dialog__")
        );

        let event = tokio::time::timeout(std::time::Duration::from_secs(2), client.next_event())
            .await
            .expect("event must arrive within 2s")
            .expect("event channel still open");
        assert_eq!(event.method, "Page.javascriptDialogOpening");
        assert_eq!(
            event.params.get("message").and_then(Value::as_str),
            Some("mock dialog")
        );
    }

    #[test]
    fn test_command_builder_shapes() {
        let shot = page_capture_screenshot_params(
            "png",
            Some(json!({ "x": 0, "y": 0, "width": 10, "height": 20 })),
        );
        assert_eq!(shot.get("format").and_then(Value::as_str), Some("png"));
        assert_eq!(shot["clip"]["width"], 10);

        let eval = runtime_evaluate_params("document.title", true, true);
        assert_eq!(eval["expression"], "document.title");
        assert_eq!(eval["returnByValue"], true);
        assert_eq!(eval["awaitPromise"], true);

        let mouse = input_dispatch_mouse_event_params("mousePressed", 1.5, 2.5);
        assert_eq!(mouse["type"], "mousePressed");
        assert_eq!(mouse["x"], 1.5);
        assert_eq!(mouse["y"], 2.5);

        let key = input_dispatch_key_event_params("keyDown", Some("Enter"), None);
        assert_eq!(key["type"], "keyDown");
        assert_eq!(key["key"], "Enter");
        assert!(key.get("text").is_none());
    }

    #[tokio::test]
    async fn test_connect_to_closed_port_errors() {
        // Grab a port that is definitely closed: bind, read the port, drop.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            CdpClient::connect(&format!("ws://127.0.0.1:{port}")),
        )
        .await
        .expect("connect must not hang")
        .unwrap_err();
        assert!(result.to_string().contains("CDP WebSocket connection"));
    }
}
