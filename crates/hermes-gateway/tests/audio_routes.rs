//! WP-3.1: Integration tests for the audio/TTS/STT gateway endpoints — exercised against a
//! **live** gateway via `GatewayRig` (same pattern as api_parity_routes.rs).
//!
//! Covers all 10 upstream routes from `hermes_cli/web_routers/audio.py`:
//! - POST /api/audio/transcribe (validation, German no-backend envelope, command-provider roundtrip)
//! - GET  /api/audio/voice-config (relay verdicts + streaming flag)
//! - GET  /api/audio/voice-live/status (readiness verdict from config/env)
//! - POST /api/audio/voice-live/session (SDP validation, 503 no-key, real vendor call → 502)
//! - GET  /api/audio/elevenlabs/voices (no key, live fetch with fake key)
//! - POST /api/audio/speak (validation, German no-backend envelope, registry mock roundtrip)
//! - POST /api/audio/tts-lease + stt-lease (acquire/release semantics, profile scoping)
//! - WS   /api/audio/transcribe-stream (bad rate, no live provider, full partial/final roundtrip)
//! - WS   /api/audio/speak-stream (SentenceChunker integration: PCM streamer path, sync WAV path,
//!   fallback on synthesis failure, barge-in stop)

use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use hermes_testkit::GatewayRig;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message as WsMsg;

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// Runs `fut` under a timeout; on expiry fails with `{label} timed out`.
async fn run_with_timeout<F>(secs: u64, label: &str, fut: F) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    tokio::time::timeout(Duration::from_secs(secs), fut)
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out"))?
}

fn data_url(mime: &str, bytes: &[u8]) -> String {
    use base64::Engine;
    format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

/// Byte offset just past the `\r\n\r\n` terminating HTTP headers (None when not yet complete).
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// A minimal valid s16le mono WAV (any content — command STT ignores the input).
fn tiny_wav() -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("audio_test_wav_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("t.wav");
    hermes_tools::audio::write_wav_s16le(&path, 16000, &[0i16; 32]).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

// ─────────────── Mock providers (registered in the process-global registries) ───────────────

/// TTS mock that writes a real s16le mono WAV file (registry roundtrip target).
struct WavTtsMock {
    name: String,
}

impl hermes_tools::tts::TtsProvider for WavTtsMock {
    fn name(&self) -> &str {
        &self.name
    }
    fn is_available(&self) -> bool {
        true
    }
    fn synthesize(&self, text: &str, base_path: &std::path::Path) -> Result<String, String> {
        let out = base_path.with_extension("wav");
        let samples: Vec<i16> = text.bytes().map(|b| b as i16).collect();
        hermes_tools::audio::write_wav_s16le(&out, 24000, &samples).map_err(|e| e.to_string())?;
        Ok(out.to_string_lossy().into_owned())
    }
}

/// PCM-streaming TTS mock (`streams_pcm` + `stream_sample_rate` + `stream_pcm`).
struct PcmTtsMock {
    name: String,
    fail: bool,
}

impl hermes_tools::tts::TtsProvider for PcmTtsMock {
    fn name(&self) -> &str {
        &self.name
    }
    fn is_available(&self) -> bool {
        true
    }
    fn synthesize(&self, _text: &str, _base_path: &std::path::Path) -> Result<String, String> {
        Err("no file path".into()) // streaming mock — the sync path must not be used
    }
    fn streams_pcm(&self) -> bool {
        true
    }
    fn stream_sample_rate(&self) -> Option<u32> {
        Some(24000)
    }
    fn stream_pcm(&self, _text: &str) -> Result<Vec<Vec<u8>>, String> {
        if self.fail {
            return Err("synthesis failed".into());
        }
        Ok(vec![vec![1u8; 64], vec![2u8; 32]]) // two distinct chunks per sentence
    }
}

/// Live STT mock: streaming-capable, accumulates audio bytes, fixed transcript on finalize.
struct LiveSttMock {
    name: String,
}

impl hermes_tools::audio::SttProvider for LiveSttMock {
    fn name(&self) -> &str {
        &self.name
    }
    fn is_available(&self) -> bool {
        true
    }
    fn transcribe(
        &self,
        _file_path: &std::path::Path,
        _model: Option<&str>,
        _language: Option<&str>,
    ) -> hermes_tools::audio::SttResult {
        hermes_tools::audio::SttResult::ok("Hallo Welt", self.name.clone())
    }
    fn streaming_capable(&self) -> bool {
        true
    }
    fn open_stream_session(
        &self,
        _language: Option<&str>,
        _prompt: Option<&str>,
    ) -> Option<Box<dyn hermes_tools::audio::TranscriptionStreamSession>> {
        Some(Box::new(LiveSttSession {
            name: self.name.clone(),
            audio_bytes: 0,
        }))
    }
}

struct LiveSttSession {
    name: String,
    audio_bytes: usize,
}

impl hermes_tools::audio::TranscriptionStreamSession for LiveSttSession {
    fn push_audio(&mut self, chunk: &[u8]) {
        self.audio_bytes += chunk.len();
    }
    fn finalize(&mut self) -> hermes_tools::audio::SttResult {
        if self.audio_bytes == 0 {
            hermes_tools::audio::SttResult::fail("no audio", Some(self.name.clone()))
        } else {
            hermes_tools::audio::SttResult::ok("Hallo Welt", self.name.clone())
        }
    }
    fn partial_transcript(&self) -> String {
        if self.audio_bytes == 0 {
            String::new()
        } else {
            format!("partial-{}", self.audio_bytes / 2)
        }
    }
}

/// Collects WS frames until a text frame with `type` == *stop_type* (or the socket closes).
async fn collect_until<S>(ws: &mut S, stop_type: &str) -> Result<Vec<Value>>
where
    S: futures_util::Stream<
            Item = std::result::Result<WsMsg, tokio_tungstenite::tungstenite::Error>,
        > + Unpin,
{
    let mut frames = Vec::new();
    while let Some(msg) = ws.next().await {
        match msg {
            Ok(WsMsg::Text(t)) => {
                let v: Value = serde_json::from_str(&t.to_string()).context("frame JSON")?;
                if v.get("type").and_then(|x| x.as_str()) == Some(stop_type) {
                    frames.push(v);
                    break;
                }
                frames.push(v);
            }
            Ok(WsMsg::Binary(bytes)) => frames.push(json!({ "binary": bytes.len() })),
            Ok(WsMsg::Close(_)) => break,
            Ok(_) => {} // ping/pong: protocol-level, not surfaced as content
            Err(e) if is_clean_close(&e) => break,
            Err(e) => return Err(anyhow::anyhow!("WS frame: {e}")),
        }
    }
    Ok(frames)
}

/// tungstenite 0.26 surfaces a peer close without a full handshake as an error — treat it as a
/// clean close (the server may drop the socket right after its last frame).
fn is_clean_close(e: &tokio_tungstenite::tungstenite::Error) -> bool {
    use tokio_tungstenite::tungstenite::{Error, error::ProtocolError};
    matches!(
        e,
        Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) | Error::ConnectionClosed
    )
}

/// Reads the next content frame (text → JSON value, binary → `{"binary": len}`); None on close.
async fn recv_frame<S>(ws: &mut S) -> Result<Option<Value>>
where
    S: futures_util::Stream<
            Item = std::result::Result<WsMsg, tokio_tungstenite::tungstenite::Error>,
        > + Unpin,
{
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .map_err(|_| anyhow::anyhow!("frame timeout"))?;
        match msg {
            Some(Ok(WsMsg::Text(t))) => {
                return Ok(Some(
                    serde_json::from_str(&t.to_string()).context("frame JSON")?,
                ));
            }
            Some(Ok(WsMsg::Binary(bytes))) => return Ok(Some(json!({ "binary": bytes.len() }))),
            Some(Ok(_)) => continue, // ping/pong
            Some(Err(e)) if is_clean_close(&e) => return Ok(None),
            Some(Err(e)) => return Err(anyhow::anyhow!("WS error: {e}")),
            None => return Ok(None),
        }
    }
}

// ─────────────── POST /api/audio/transcribe ───────────────

/// Default config (stt.provider=local, built-in unimplemented in the fork) → German
/// "nicht verfügbar" error envelope (400), never a fake success.
#[tokio::test]
async fn transcribe_no_backend_german_error() -> Result<()> {
    run_with_timeout(120, "transcribe no-backend test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        let resp = client
            .post(format!("{base}/api/audio/transcribe"))
            .json(&json!({ "data_url": data_url("audio/wav", &tiny_wav()) }))
            .send()
            .await?;
        assert_eq!(resp.status(), 400);
        let v: Value = resp.json().await?;
        assert_eq!(v["ok"], false);
        let err = v["error"].as_str().context("missing error")?.to_string();
        assert!(
            err.contains("nicht verfügbar"),
            "German envelope expected: {err}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Command STT provider (stt.providers.<name>.type=command) → real roundtrip via the registry
/// dispatch: upload → temp file → shell command writes transcript → 200 with transcript.
#[tokio::test]
async fn transcribe_command_provider_roundtrip() -> Result<()> {
    run_with_timeout(180, "transcribe command-provider test timed out", async {
        let handle = GatewayRig::start().await?;
        handle.db.set_config("stt.provider", "cmdstt")?;
        handle.db.set_config("stt.providers.cmdstt.type", "command")?;
        let cmd = if std::env::consts::OS == "windows" {
            "echo Hallo Welt>{output_path}".to_string()
        } else {
            "printf 'Hallo Welt' > {output_path}".to_string()
        };
        handle.db.set_config("stt.providers.cmdstt.command", &cmd)?;

        let client = client();
        let base = handle.base_url.clone();
        let resp: Value = client
            .post(format!("{base}/api/audio/transcribe"))
            .json(&json!({ "data_url": data_url("audio/wav", &tiny_wav()), "mime_type": "audio/wav" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["transcript"], "Hallo Welt", "{resp}");
        assert_eq!(resp["provider"], "cmdstt", "{resp}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Upload validation: non-data-URL, non-audio MIME and empty payloads are rejected (400).
#[tokio::test]
async fn transcribe_validation() -> Result<()> {
    run_with_timeout(120, "transcribe validation test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Not a data URL.
        let status = client
            .post(format!("{base}/api/audio/transcribe"))
            .json(&json!({ "data_url": "plain-base64,AAAA" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 400);

        // Non-audio MIME.
        let status = client
            .post(format!("{base}/api/audio/transcribe"))
            .json(&json!({ "data_url": data_url("application/pdf", b"%PDF-1.4") }))
            .send()
            .await?
            .status();
        assert_eq!(status, 400);

        // Empty audio payload.
        let status = client
            .post(format!("{base}/api/audio/transcribe"))
            .json(&json!({ "data_url": data_url("audio/wav", b"") }))
            .send()
            .await?
            .status();
        assert_eq!(status, 400);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── GET /api/audio/voice-config ───────────────

/// Relay verdicts (documented fork deviation: every backend is server-host-only) + the live
/// `streaming` capability flag.
#[tokio::test]
async fn voice_config_verdicts() -> Result<()> {
    run_with_timeout(120, "voice-config test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Default: built-in local STT unimplemented → relay + no streaming.
        let v: Value = client
            .get(format!("{base}/api/audio/voice-config"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["stt"]["mode"], "relay", "{v}");
        assert_eq!(v["tts"]["mode"], "relay", "{v}");
        assert_eq!(v["stt"]["streaming"], false, "{v}");
        assert!(v["stt"]["reason"].is_string(), "{v}");

        // Command STT provider configured → still relay (server-host-only), streaming flag from the provider.
        handle.db.set_config("stt.provider", "cmdstt")?;
        handle
            .db
            .set_config("stt.providers.cmdstt.type", "command")?;
        handle
            .db
            .set_config("stt.providers.cmdstt.command", "echo x>{output_path}")?;
        let v: Value = client
            .get(format!("{base}/api/audio/voice-config"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["stt"]["mode"], "relay", "{v}");
        assert_eq!(v["stt"]["streaming"], false, "{v}"); // command providers are not live-streaming

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── GET /api/audio/voice-live/status ───────────────

/// Readiness verdict: mode/model/voice from config, `available` only when a key resolves.
#[tokio::test]
async fn voice_live_status() -> Result<()> {
    run_with_timeout(120, "voice-live status test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        let v: Value = client
            .get(format!("{base}/api/audio/voice-live/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["mode"], "chained", "{v}"); // default mode
        assert_eq!(v["model"], "gpt-live-1", "{v}");
        assert_eq!(v["voice"], "marin", "{v}");

        if std::env::var("OPENAI_API_KEY").is_err() {
            assert_eq!(v["available"], false, "no key anywhere → unavailable: {v}");
            assert!(v["reason"].is_string(), "{v}");
        } else {
            assert_eq!(v["available"], true, "env key present → available: {v}");
        }

        // Config key resolves → available.
        handle.db.set_config("OPENAI_API_KEY", "sk-test-fake")?;
        let v: Value = client
            .get(format!("{base}/api/audio/voice-live/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["available"], true, "{v}");

        // Explicit mode override.
        handle.db.set_config("voice.voice_chat_mode", "gpt_live")?;
        let v: Value = client
            .get(format!("{base}/api/audio/voice-live/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["mode"], "gpt-live", "{v}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/audio/voice-live/session ───────────────

/// SDP validation (400), missing key → 503, and with a key the vendor `POST /live/sessions` is
/// actually called — verified against a local stand-in server that captures the request and
/// answers 401 (→ handler's 502 envelope with the vendor detail).
#[tokio::test]
async fn voice_live_session() -> Result<()> {
    run_with_timeout(180, "voice-live session test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Missing/empty SDP → 400.
        for body in [json!({}), json!({ "sdp": "   " })] {
            let status = client
                .post(format!("{base}/api/audio/voice-live/session"))
                .json(&body)
                .send()
                .await?
                .status();
            assert_eq!(status, 400);
        }

        // No key anywhere → 503 (only assertable when the env var is absent).
        if std::env::var("OPENAI_API_KEY").is_err() {
            let status = client
                .post(format!("{base}/api/audio/voice-live/session"))
                .json(&json!({ "sdp": "v=0\no=- 0 0 IN IP4 127.0.0.1" }))
                .send()
                .await?
                .status();
            assert_eq!(status, 503);
        }

        // Local stand-in for the OpenAI API: captures the vendor call, answers 401.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind mock vendor")?;
        let addr = listener.local_addr().context("mock vendor addr")?;
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let cap_clone = captured.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                // Read until headers + the declared body are complete.
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                        Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
                        _ => break, // EOF or timeout — work with what we have
                    }
                    let head_end = match find_header_end(&buf) {
                        Some(h) => h,
                        None => continue,
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let content_length = head
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.trim().to_lowercase() == "content-length")
                        })
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + content_length {
                        break;
                    }
                }
                *cap_clone.lock().unwrap_or_else(|e| e.into_inner()) =
                    String::from_utf8_lossy(&buf).into_owned();
                let resp =
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        handle.db.set_config("OPENAI_API_KEY", "sk-test-fake")?;
        let vendor_base = format!("http://{addr}/v1");
        handle
            .db
            .set_config("voice.gpt_live.base_url", &vendor_base)?;
        let resp = client
            .post(format!("{base}/api/audio/voice-live/session"))
            .json(&json!({ "sdp": "v=0\no=- 0 0 IN IP4 127.0.0.1", "history": [] }))
            .send()
            .await?;
        let status = resp.status();
        assert_eq!(status, 502, "vendor 401 must surface as a 502 envelope");
        let v: Value = resp.json().await?;
        assert_eq!(v["ok"], false);
        assert!(
            v["error"]
                .as_str()
                .context("missing error")?
                .contains("GPT-Live"),
            "{v}"
        );

        // The vendor call was really made with the right shape and bearer auth.
        let req = captured.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            req.contains("POST /v1/live/sessions HTTP/1.1"),
            "request line: {req}"
        );
        assert!(
            req.to_lowercase()
                .contains("authorization: bearer sk-test-fake"),
            "auth header: {req}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── GET /api/audio/elevenlabs/voices ───────────────

/// No key → `{available: false, voices: []}` (200); with a fake config key the live fetch runs —
/// ElevenLabs answers 401 → `error: "unauthorized"` (network failure would be a 502).
#[tokio::test]
async fn elevenlabs_voices() -> Result<()> {
    run_with_timeout(180, "elevenlabs voices test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        if std::env::var("ELEVENLABS_API_KEY").is_err() {
            let v: Value = client
                .get(format!("{base}/api/audio/elevenlabs/voices"))
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(v["available"], false, "{v}");
            assert_eq!(v["voices"], json!([]), "{v}");
        }

        handle.db.set_config("ELEVENLABS_API_KEY", "sk-test-fake")?;
        let resp = client
            .get(format!("{base}/api/audio/elevenlabs/voices"))
            .send()
            .await?;
        let status = resp.status();
        if status == 200 {
            let v: Value = resp.json().await?;
            assert_eq!(v["available"], false, "{v}");
            assert_eq!(v["error"], "unauthorized", "{v}");
            assert_eq!(v["voices"], json!([]), "{v}");
        } else {
            assert_eq!(
                status, 502,
                "only a network failure may produce non-200 here: {resp:?}"
            );
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/audio/speak ───────────────

/// Default config (tts.provider=edge, built-in unimplemented) → German "nicht verfügbar"
/// envelope via run_text_to_speech (400); empty text → 400.
#[tokio::test]
async fn speak_no_backend_german_error() -> Result<()> {
    run_with_timeout(120, "speak no-backend test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        let status = client
            .post(format!("{base}/api/audio/speak"))
            .json(&json!({ "text": "" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 400);

        let resp: Value = client
            .post(format!("{base}/api/audio/speak"))
            .json(&json!({ "text": "Hallo Welt" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(resp["ok"], false, "{resp}");
        let err = resp["error"].as_str().context("missing error")?.to_string();
        assert!(
            err.contains("nicht verfügbar"),
            "German envelope expected: {err}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// TTS roundtrip against a mock provider registered via `tts_registry()`: real synthesis →
/// WAV file → base64 data-URL response with the upstream MIME mapping.
#[tokio::test]
async fn speak_registry_roundtrip() -> Result<()> {
    run_with_timeout(120, "speak registry roundtrip test timed out", async {
        hermes_tools::audio::tts_registry()
            .register(
                "wavmock",
                std::sync::Arc::new(WavTtsMock {
                    name: "wavmock".into(),
                }),
            )
            .map_err(|e| anyhow::anyhow!("register wavmock: {e}"))?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("tts.provider", "wavmock")?;

        let client = client();
        let base = handle.base_url.clone();
        let resp: Value = client
            .post(format!("{base}/api/audio/speak"))
            .json(&json!({ "text": "Hallo Welt" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["mime_type"], "audio/wav", "{resp}");
        let data_url = resp["data_url"]
            .as_str()
            .context("missing data_url")?
            .to_string();
        assert!(data_url.starts_with("data:audio/wav;base64,"), "{data_url}");

        // The payload decodes to a real RIFF/WAVE file.
        use base64::Engine;
        let encoded = data_url.split_once(',').context("comma")?.1;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("base64 decode")?;
        assert!(bytes.len() > 44, "WAV too small: {} bytes", bytes.len());
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(&bytes[8..12], b"WAVE");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── POST /api/audio/tts-lease + stt-lease ───────────────

/// Lease acquire/release semantics (upstream shapes), empty-lease 400, unknown-profile 404.
#[tokio::test]
async fn tts_and_stt_leases() -> Result<()> {
    run_with_timeout(120, "lease test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // TTS lease: acquire (default provider edge) → release.
        let v: Value = client
            .post(format!("{base}/api/audio/tts-lease"))
            .json(&json!({ "lease": "wp31-tts-lease" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["active"], true, "{v}");
        assert_eq!(v["provider"], "edge", "{v}"); // default tts.provider
        assert!(v["leases"].as_u64().context("leases count")? >= 1, "{v}");

        let v: Value = client
            .post(format!("{base}/api/audio/tts-lease"))
            .json(&json!({ "lease": "wp31-tts-lease", "active": false }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["active"], false, "{v}");

        // STT lease: acquire (default provider local) → release.
        let v: Value = client
            .post(format!("{base}/api/audio/stt-lease"))
            .json(&json!({ "lease": "wp31-stt-lease" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["active"], true, "{v}");
        assert_eq!(v["provider"], "local", "{v}"); // default stt.provider
        assert_eq!(v["warmed"], false, "{v}"); // no resident local engine (fork)
        assert_eq!(v["action"], "noop", "{v}");

        let v: Value = client
            .post(format!("{base}/api/audio/stt-lease"))
            .json(&json!({ "lease": "wp31-stt-lease", "active": false }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(v["active"], false, "{v}");

        // Empty lease → 400.
        let status = client
            .post(format!("{base}/api/audio/tts-lease"))
            .json(&json!({ "lease": "" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 400);

        // Unknown profile + acquire → 404 (release of an unknown profile still succeeds).
        let missing = format!("wp31_missing_{}", uuid::Uuid::new_v4());
        let status = client
            .post(format!("{base}/api/audio/tts-lease?profile={missing}"))
            .json(&json!({ "lease": "wp31-tts-lease" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);
        let status = client
            .post(format!("{base}/api/audio/stt-lease?profile={missing}"))
            .json(&json!({ "lease": "wp31-stt-lease", "active": false }))
            .send()
            .await?
            .status();
        assert_eq!(status, 200);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── WS /api/audio/transcribe-stream ───────────────

/// Bad sample rate → error frame + close (upstream: cancel, no final).
#[tokio::test]
async fn transcribe_stream_bad_sample_rate() -> Result<()> {
    run_with_timeout(120, "transcribe-stream bad-rate test timed out", async {
        let handle = GatewayRig::start().await?;
        let ws_url = format!(
            "{}{}",
            handle.base_url.replace("http://", "ws://"),
            "/api/audio/transcribe-stream"
        );

        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .context("WS connect")?;
        // 96000 is outside the accepted 8000–48000 window.
        ws.send(WsMsg::Text(
            json!({ "sample_rate": 96000 }).to_string().into(),
        ))
        .await
        .context("send rate")?;

        let frames = collect_until(&mut ws, "__never__").await?;
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0]["type"], "error", "{frames:?}");
        assert!(
            frames[0]["message"]
                .as_str()
                .context("message")?
                .contains("unsupported sample_rate"),
            "{frames:?}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// No streaming-capable provider configured (default local built-in unimplemented) → the client
/// gets the error frame and falls back to POST /api/audio/transcribe with its recorded blob.
#[tokio::test]
async fn transcribe_stream_no_live_provider() -> Result<()> {
    run_with_timeout(120, "transcribe-stream no-provider test timed out", async {
        let handle = GatewayRig::start().await?;
        let ws_url = format!(
            "{}{}",
            handle.base_url.replace("http://", "ws://"),
            "/api/audio/transcribe-stream"
        );

        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .context("WS connect")?;
        ws.send(WsMsg::Text(
            json!({ "sample_rate": 16000 }).to_string().into(),
        ))
        .await
        .context("send rate")?;

        let frames = collect_until(&mut ws, "__never__").await?;
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0]["type"], "error", "{frames:?}");
        assert!(
            frames[0]["message"]
                .as_str()
                .context("message")?
                .contains("no live STT"),
            "{frames:?}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Full live-STT roundtrip against a streaming-capable mock registered via `stt_registry()`:
/// sample_rate frame → binary PCM in → partials out → eos → final transcript.
#[tokio::test]
async fn transcribe_stream_live_roundtrip() -> Result<()> {
    run_with_timeout(120, "transcribe-stream roundtrip test timed out", async {
        hermes_tools::audio::stt_registry()
            .register(
                "livemock",
                std::sync::Arc::new(LiveSttMock {
                    name: "livemock".into(),
                }),
            )
            .map_err(|e| anyhow::anyhow!("register livemock: {e}"))?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("stt.provider", "livemock")?;

        let ws_url = format!(
            "{}{}",
            handle.base_url.replace("http://", "ws://"),
            "/api/audio/transcribe-stream"
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .context("WS connect")?;
        ws.send(WsMsg::Text(
            json!({ "sample_rate": 16000 }).to_string().into(),
        ))
        .await
        .context("send rate")?;

        // Three PCM chunks → three changing partials.
        for i in 0..3u8 {
            ws.send(WsMsg::Binary(vec![i, i + 1].into()))
                .await
                .context("send audio")?;
        }
        let mut frames = Vec::new();
        while let Some(Ok(msg)) = ws.next().await {
            if let WsMsg::Text(t) = msg {
                let v: Value = serde_json::from_str(&t.to_string()).context("frame JSON")?;
                frames.push(v);
                if frames.len() == 3 {
                    break; // three partials collected — now end the utterance
                }
            }
        }
        assert_eq!(
            frames.iter().filter(|f| f["type"] == "partial").count(),
            3,
            "{frames:?}"
        );

        ws.send(WsMsg::Text(json!({ "eos": true }).to_string().into()))
            .await
            .context("send eos")?;
        let frames = collect_until(&mut ws, "final").await?;
        let last = frames.last().context("no final frame")?;
        assert_eq!(last["type"], "final", "{frames:?}");
        assert_eq!(last["transcript"], "Hallo Welt", "{frames:?}");
        assert_eq!(last["provider"], "livemock", "{frames:?}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

// ─────────────── WS /api/audio/speak-stream ───────────────

/// SentenceChunker integration over the PCM streamer path: a registered streaming provider is
/// resolved from config, sentences are cut by the chunker (feed + flush on done), and raw PCM
/// frames go out after the start frame.
#[tokio::test]
async fn speak_stream_pcm_roundtrip() -> Result<()> {
    run_with_timeout(120, "speak-stream pcm test timed out", async {
        hermes_tools::audio::tts_registry()
            .register("pcmstream", std::sync::Arc::new(PcmTtsMock { name: "pcmstream".into(), fail: false }))
            .map_err(|e| anyhow::anyhow!("register pcmstream: {e}"))?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("tts.provider", "pcmstream")?;

        let ws_url = format!("{}{}", handle.base_url.replace("http://", "ws://"), "/api/audio/speak-stream");
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.context("WS connect")?;

        // First sentence ≥ min_len(20) → emitted by feed() at the boundary; second via flush(done).
        ws.send(WsMsg::Text(json!({ "text": "Erste Sätze hier, und sie sind lang genug. Zweiter Satz folgt jetzt." }).to_string().into())).await.context("send text")?;

        // Sentence 1 arrives immediately: start frame + two PCM chunks (64 + 32 bytes).
        let mut all = Vec::new();
        for _ in 0..3 {
            all.push(recv_frame(&mut ws).await?.context("sentence-1 frame")?);
        }
        assert_eq!(all[0]["type"], "start", "{all:?}");
        assert_eq!(all[0]["sample_rate"], 24000, "{all:?}"); // provisional rate from the streamer
        assert_eq!(all[1], json!({ "binary": 64 }), "{all:?}");
        assert_eq!(all[2], json!({ "binary": 32 }), "{all:?}");

        ws.send(WsMsg::Text(json!({ "done": true }).to_string().into())).await.context("send done")?;
        let tail = collect_until(&mut ws, "end").await?;
        all.extend(tail);

        // Protocol: start(24000) → 2 chunks (sentence 1) → 2 chunks (sentence 2) → end.
        let binaries: Vec<usize> = all.iter().filter_map(|f| f.get("binary").and_then(|b| b.as_u64())).map(|b| b as usize).collect();
        assert_eq!(binaries, vec![64, 32, 64, 32], "two PCM chunks per sentence: {all:?}");
        assert_eq!(all.last().context("no end frame")?["type"], "end", "{all:?}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Sync path (no chunked provider): per-sentence `run_text_to_speech` against a WAV-writing mock,
/// decoded to PCM via the stdlib WAV decoder — TTS roundtrip over WS.
#[tokio::test]
async fn speak_stream_sync_wav_path() -> Result<()> {
    run_with_timeout(120, "speak-stream sync test timed out", async {
        hermes_tools::audio::tts_registry()
            .register(
                "wavsync",
                std::sync::Arc::new(WavTtsMock {
                    name: "wavsync".into(),
                }),
            )
            .map_err(|e| anyhow::anyhow!("register wavsync: {e}"))?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("tts.provider", "wavsync")?;

        let ws_url = format!(
            "{}{}",
            handle.base_url.replace("http://", "ws://"),
            "/api/audio/speak-stream"
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .context("WS connect")?;
        ws.send(WsMsg::Text(
            json!({ "text": "Hallo Welt, das ist ein Test." })
                .to_string()
                .into(),
        ))
        .await
        .context("send text")?;
        ws.send(WsMsg::Text(json!({ "done": true }).to_string().into()))
            .await
            .context("send done")?;

        let frames = collect_until(&mut ws, "end").await?;
        assert_eq!(
            frames.first().context("no start frame")?["type"],
            "start",
            "{frames:?}"
        );
        assert_eq!(frames[0]["sample_rate"], 24000, "WAV rate: {frames:?}");
        let binaries: Vec<usize> = frames
            .iter()
            .filter_map(|f| f.get("binary").and_then(|b| b.as_u64()))
            .map(|b| b as usize)
            .collect();
        assert_eq!(
            binaries.len(),
            1,
            "one sentence → one PCM frame: {frames:?}"
        );
        // The mock maps each text byte to an i16 sample → len*2 bytes of PCM.
        assert!(binaries[0] > 0 && binaries[0] % 2 == 0, "{frames:?}");
        assert_eq!(
            frames.last().context("no end frame")?["type"],
            "end",
            "{frames:?}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Synthesis failure with no audio produced → `fallback` frame (upstream: the client speaks via
/// its own TTS); no start/end frames.
#[tokio::test]
async fn speak_stream_fallback_on_failure() -> Result<()> {
    run_with_timeout(120, "speak-stream fallback test timed out", async {
        hermes_tools::audio::tts_registry()
            .register(
                "pcmfail",
                std::sync::Arc::new(PcmTtsMock {
                    name: "pcmfail".into(),
                    fail: true,
                }),
            )
            .map_err(|e| anyhow::anyhow!("register pcmfail: {e}"))?;
        let handle = GatewayRig::start().await?;
        handle.db.set_config("tts.provider", "pcmfail")?;

        let ws_url = format!(
            "{}{}",
            handle.base_url.replace("http://", "ws://"),
            "/api/audio/speak-stream"
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .context("WS connect")?;
        ws.send(WsMsg::Text(
            json!({ "text": "Dieser Satz wird nicht gesprochen." })
                .to_string()
                .into(),
        ))
        .await
        .context("send text")?;
        ws.send(WsMsg::Text(json!({ "done": true }).to_string().into()))
            .await
            .context("send done")?;

        let frames = collect_until(&mut ws, "__never__").await?;
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0]["type"], "fallback", "{frames:?}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Barge-in: `stop` closes the stream without end/fallback frames (upstream semantics).
#[tokio::test]
async fn speak_stream_barge_in_stop() -> Result<()> {
    run_with_timeout(120, "speak-stream barge-in test timed out", async {
        let handle = GatewayRig::start().await?;
        let ws_url = format!(
            "{}{}",
            handle.base_url.replace("http://", "ws://"),
            "/api/audio/speak-stream"
        );

        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .context("WS connect")?;
        ws.send(WsMsg::Text(json!({ "stop": true }).to_string().into()))
            .await
            .context("send stop")?;

        // The server closes without protocol frames: no start/end/fallback may arrive.
        let mut saw_protocol_frame = false;
        while let Some(Ok(msg)) = ws.next().await {
            if let WsMsg::Text(t) = msg {
                if serde_json::from_str::<Value>(&t.to_string())
                    .map(|v| {
                        matches!(
                            v.get("type").and_then(|x| x.as_str()),
                            Some("start") | Some("end") | Some("fallback")
                        )
                    })
                    .unwrap_or(false)
                {
                    saw_protocol_frame = true;
                }
            }
        }
        assert!(
            !saw_protocol_frame,
            "barge-in must not emit protocol frames"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
