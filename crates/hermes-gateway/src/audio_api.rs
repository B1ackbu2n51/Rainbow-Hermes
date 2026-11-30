//! WP-3.1: Audio/TTS/STT gateway endpoints — port of upstream `hermes_cli/web_routers/audio.py`.
//!
//! All 10 upstream routes (8 HTTP + 2 WebSocket) are implemented with real handlers on top of the
//! `hermes_tools::audio` provider layer (registries, command providers, [`SentenceChunker`],
//! streaming resolution). The acceptance mapping lives in the module docs of `hermes_tools::audio`.
//!
//! Documented deviations from upstream:
//! - Profile scoping (`?profile=`) resolves the named profile's State-DB config island; an unknown
//!   profile is a 404 (upstream `_config_profile_scope` semantics). There is no per-request .env
//!   scope — env vars are process-global.
//! - `voice-config` always returns `mode: relay` verdicts: every fork backend (unimplemented
//!   built-ins, command/plugin providers) runs on this host, so the client-direct wire shapes never
//!   apply. The live-`streaming` capability flag is still reported for STT.
//! - Leases (`tts-lease`/`stt-lease`) are tracked in an in-memory set with upstream response
//!   shapes; there is no resident local engine to warm/unload (command-provider `warm_command`
//!   hooks still run on a background thread).
//! - WS routes have no socket-ticket check — the fork's token gate covers the upgrade request.
//! - User-facing HTTP error strings are German (fork convention); WS wire-protocol messages stay
//!   byte-compatible with upstream (`partial`/`final`/`error`, `start`/binary PCM/`end`/`fallback`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Json;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};

use hermes_state::StateDb;
use hermes_tools::audio::{
    BuiltinSttProvider, PcmStreamer, SentenceChunker, SttResult, TranscriptionStreamSession,
    active_stt_provider, audio_file_to_pcm, has_open_think_block, no_stt_backend_message,
    resolve_streaming_provider, resolve_stt_provider, set_stt_provider, split_sentences, stt_section,
    tts_section,
};
use hermes_tools::tts::{BuiltinTtsProvider, run_text_to_speech, set_tts_provider, strip_markdown_for_tts};

/// Install the built-in multi-provider TTS backend (`edge` CLI + OS SAPI / `openai` / `elevenlabs`)
/// for runtime host binaries (Desktop + CLI) while leaving library unit-test defaults untouched.
pub fn install_builtin_tts_provider() {
    set_tts_provider(Arc::new(BuiltinTtsProvider));
}

/// Install the built-in multi-provider STT backend (local Faster-Whisper + cloud endpoints).
pub fn install_builtin_stt_provider() {
    set_stt_provider(Some(Arc::new(BuiltinSttProvider)));
}

/// Install built-in TTS/STT, media-gen and native desktop computer-use backends at binary startup.
pub fn install_builtin_audio_providers() {
    install_builtin_tts_provider();
    install_builtin_stt_provider();
    hermes_tools::image_generation::set_image_gen_provider(Arc::new(
        hermes_tools::image_generation::MultiProviderImageGen::from_env(),
    ));
    hermes_tools::video_generation::set_video_gen_provider(Arc::new(
        hermes_tools::video_generation::MultiProviderVideoGen::from_env(),
    ));
    hermes_tools::video_generation::set_xai_video_backend(Arc::new(
        hermes_tools::video_generation::HttpXaiVideoBackend::from_env(),
    ));
    #[cfg(windows)]
    hermes_tools::computer_use::set_computer_use_backend(Arc::new(
        hermes_tools::computer_use::WindowsComputerUseBackend::new(),
    ));
    #[cfg(target_os = "linux")]
    hermes_tools::computer_use::set_computer_use_backend(Arc::new(
        hermes_tools::computer_use::LinuxComputerUseBackend::new(),
    ));
}

/// Build runtime `stt` config from `stt_section`, enriching with root provider API keys.
fn stt_runtime_config(configs: &HashMap<String, String>) -> Value {
    let mut cfg = stt_section(configs);
    if let Value::Object(ref mut map) = cfg {
        for (cfg_key, dst_key) in [
            ("OPENAI_API_KEY", "_openai_api_key"),
            ("GROQ_API_KEY", "_groq_api_key"),
            ("ELEVENLABS_API_KEY", "_elevenlabs_api_key"),
        ] {
            if let Some(val) = configs.get(cfg_key).map(String::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                map.entry(dst_key).or_insert_with(|| Value::String(val.to_string()));
            }
        }
    }
    cfg
}

/// Build runtime `tts` config from `tts_section`, enriching with API keys saved at the root
/// provider level (`OPENAI_API_KEY` / `ELEVENLABS_API_KEY`) when not duplicated under `tts.*`.
fn tts_runtime_config(configs: &HashMap<String, String>) -> Value {
    let mut cfg = tts_section(configs);
    if let Value::Object(ref mut map) = cfg {
        for (cfg_key, dst_key) in [
            ("OPENAI_API_KEY", "_openai_api_key"),
            ("ELEVENLABS_API_KEY", "_elevenlabs_api_key"),
        ] {
            if let Some(val) = configs.get(cfg_key).map(String::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                map.entry(dst_key).or_insert_with(|| Value::String(val.to_string()));
            }
        }
    }
    cfg
}

use crate::AppState;

/// Upstream `_MAX_TRANSCRIPTION_UPLOAD_BYTES`.
const MAX_TRANSCRIPTION_UPLOAD_BYTES: usize = 25 * 1024 * 1024;

/// Upstream speak-stream idle-flush constants (tools/tts_streaming.py producer).
const SPEAK_STREAM_IDLE_POLL_SECS: f64 = 0.5;
const SPEAK_STREAM_FORCE_FLUSH_POLLS: usize = 4; // ~2s of silence

// ─────────────── Shared plumbing ───────────────

#[derive(Deserialize)]
pub struct AudioProfileQuery {
    pub profile: Option<String>,
}

/// Upstream `_run_config_scoped`: the flat config keys of the requested profile island.
/// `None`/`"default"` → main DB; unknown named profile → Err (404).
fn scoped_configs(
    state: &AppState,
    profile: Option<&str>,
) -> Result<HashMap<String, String>, String> {
    let name = profile
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"));
    match name {
        Some(n) => {
            let path = StateDb::profile_db_path(n);
            if !path.exists() {
                return Err(format!("Profil '{n}' nicht gefunden"));
            }
            StateDb::open(&path)
                .map(|db| db.get_all_configs().unwrap_or_default())
                .map_err(|e| e.to_string())
        }
        None => Ok(state.db.get_all_configs().unwrap_or_default()),
    }
}

/// Typed bool leaf from a flat config key (YAML-style "true"/"1"/… parsing).
fn config_flag(configs: &HashMap<String, String>, key: &str, default: bool) -> bool {
    match configs.get(key) {
        Some(v) => matches!(
            v.trim().to_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        None => default,
    }
}

fn config_str(configs: &HashMap<String, String>, key: &str, default: &str) -> String {
    configs
        .get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .unwrap_or(default)
        .to_string()
}

/// Upstream `_audio_extension_for_mime`.
fn audio_extension_for_mime(mime_type: &str) -> &'static str {
    let normalized = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    match normalized.as_str() {
        "audio/aac" => ".aac",
        "audio/flac" => ".flac",
        "audio/m4a" | "audio/x-m4a" => ".m4a",
        "audio/mp3" | "audio/mpeg" => ".mp3",
        "audio/mp4" => ".mp4",
        "audio/ogg" => ".ogg",
        "audio/wav" | "audio/wave" | "audio/x-wav" => ".wav",
        "audio/webm" | "video/webm" => ".webm",
        _ => ".webm",
    }
}

/// Upstream `_SPEAK_MIME_BY_EXT`.
fn speak_mime_by_ext(path: &str) -> &'static str {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_lowercase);
    match ext.as_deref() {
        Some("mp3") => "audio/mpeg",
        Some("ogg" | "opus") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        _ => "audio/mpeg",
    }
}

/// Upstream `_split_text_for_speak_stream` (web_server_gateway.py): sentence-boundary reflow under
/// a provider cap — oversized sentences hard-split at the cap, short ones packed with single spaces.
fn split_text_for_speak_stream(text: &str, cap: usize) -> Vec<String> {
    let cap = if cap > 0 { cap } else { 4000 };
    let mut pieces: Vec<String> = Vec::new();
    let mut buf = String::new();
    for sentence in split_sentences(text) {
        let mut s = sentence;
        while char_count(&s) > cap {
            if !buf.is_empty() {
                pieces.push(std::mem::take(&mut buf));
            }
            let cut = char_boundary_at(&s, cap);
            pieces.push(s[..cut].to_string());
            s = s[cut..].to_string();
        }
        if s.is_empty() {
            continue;
        }
        let joined_len = buf.chars().count() + s.chars().count() + usize::from(!buf.is_empty());
        if !buf.is_empty() && joined_len > cap {
            pieces.push(std::mem::take(&mut buf));
            buf = s;
        } else {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(&s);
        }
    }
    if !buf.is_empty() {
        pieces.push(buf);
    }
    pieces
}

fn char_count(s: &str) -> usize {
    s.chars().count()
}

/// Byte offset of the *n_chars*-th character (clamped to `s.len()`).
fn char_boundary_at(s: &str, n_chars: usize) -> usize {
    s.char_indices()
        .nth(n_chars)
        .map(|(i, _)| i)
        .unwrap_or(s.len())
}

// ─────────────── ElevenLabs voices (upstream GET /api/audio/elevenlabs/voices) ───────────────

/// Upstream `_elevenlabs_voice_label`.
fn elevenlabs_voice_label(name: &str, category: &str) -> String {
    if category.is_empty() {
        name.to_string()
    } else {
        format!("{name} ({category})")
    }
}

/// Parse the vendor payload into `[{voice_id, name, label}]` sorted by label (upstream logic).
fn parse_elevenlabs_voices(payload: &Value) -> Vec<Value> {
    let mut voices: Vec<Value> = Vec::new();
    for voice in payload
        .get("voices")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let Some(obj) = voice.as_object() else {
            continue;
        };
        let voice_id = obj
            .get("voice_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if voice_id.is_empty() {
            continue;
        }
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&voice_id)
            .to_string();
        let category = obj
            .get("category")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        voices.push(json!({
            "voice_id": voice_id,
            "name": name,
            "label": elevenlabs_voice_label(&name, &category),
        }));
    }
    voices.sort_by(|a, b| {
        a["label"]
            .as_str()
            .unwrap_or("")
            .to_lowercase()
            .cmp(&b["label"].as_str().unwrap_or("").to_lowercase())
    });
    voices
}

// ─────────────── GPT-Live (upstream tools/voice_live.py) ───────────────

/// Upstream `LIVE_PERSONA` — verbatim port (model instructions stay English by design).
const GPT_LIVE_PERSONA: &str = "You are Hermes, a calm and friendly voice assistant. Speak naturally at an unhurried pace. \
Be clear and direct, not overly cheerful. If the user is frustrated, acknowledge it briefly and focus on the next helpful step.\n\n\
Backchannel policy: Use moderate backchannels. Acknowledge naturally without competing with the main response.\n\n\
Interruption policy: Stop speaking when the user interrupts. Listen to what they say.\n\n\
Delegation policy:\nBackend tools:\n- Hermes agent: a full AI agent with tools — it can run commands, read and edit files, \
browse the web, search the web, remember things across sessions, schedule tasks, and reason carefully about anything. It is the one who actually does work and knows facts.\n\n\
Delegate to the backend when:\n- The user asks a question that needs facts, current information, or careful reasoning.\n- The user asks you to do, check, find, make, fix, run or remember anything.\n- A correction changes work already requested.\n\n\
Do not delegate to the backend when:\n- The user greets you, makes small talk, or asks you to repeat a result already provided.\n- You need a brief clarification to understand the request.\n\n\
Delegate before giving an answer that depends on backend work. Do not guess the result while waiting; say briefly that you are checking, then wait for the result.";

/// Upstream `_resolve_credentials` (fork): `voice.gpt_live.api_key` → env OPENAI_API_KEY → config OPENAI_API_KEY.
fn resolve_live_api_key(configs: &HashMap<String, String>) -> Option<String> {
    if let Some(k) = configs
        .get("voice.gpt_live.api_key")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    {
        return Some(k.to_string());
    }
    if let Ok(v) = std::env::var("OPENAI_API_KEY") {
        let v = v.trim();
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    configs
        .get("OPENAI_API_KEY")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(String::from)
}

/// Upstream `voice_chat_mode`: `chained` (default) or `gpt-live`.
fn voice_chat_mode(configs: &HashMap<String, String>) -> &'static str {
    let raw = configs
        .get("voice.voice_chat_mode")
        .map(|v| v.as_str())
        .unwrap_or("");
    let mode = raw.trim().to_lowercase().replace('_', "-");
    if matches!(mode.as_str(), "gpt-live" | "gptlive" | "live") {
        "gpt-live"
    } else {
        "chained"
    }
}

// ─────────────── Leases (upstream tools/tts_tool_lifecycle.py + stt_lease.py) ───────────────

static TTS_LEASES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static STT_LEASES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn tts_lease_set() -> &'static Mutex<HashSet<String>> {
    TTS_LEASES.get_or_init(|| Mutex::new(HashSet::new()))
}

fn stt_lease_set() -> &'static Mutex<HashSet<String>> {
    STT_LEASES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Upstream lease core (fork): set membership + holder count. Returns the new holder count.
fn lease_apply(set: &Mutex<HashSet<String>>, lease: &str, active: bool) -> usize {
    let mut s = set.lock().unwrap_or_else(|e| e.into_inner());
    if active {
        s.insert(lease.to_string());
    } else {
        s.remove(lease);
    }
    s.len()
}

/// Upstream `_signal_user_tts_provider` (fork subset): run the configured command provider's
/// `warm_command` template on a background thread so a toggle never waits; returns Some("warmed")
/// when signalled, None otherwise.
fn signal_tts_warm(tts_config: &Value, provider_name: &str) -> Option<&'static str> {
    let cfg = hermes_tools::tts::resolve_command_provider_config(tts_config, Some(provider_name))?;
    let template = cfg
        .get("warm_command")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let placeholders: HashMap<String, String> = [
        (
            "voice".to_string(),
            cfg.get("voice")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
        (
            "model".to_string(),
            cfg.get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
        (
            "speed".to_string(),
            cfg.get("speed")
                .or_else(|| tts_config.get("speed"))
                .map(|v| {
                    if v.is_string() {
                        v.as_str().unwrap_or("").to_string()
                    } else {
                        v.to_string()
                    }
                })
                .unwrap_or_default(),
        ),
    ]
    .into_iter()
    .collect();
    let command = hermes_tools::tts::render_command_template(template, &placeholders);
    let timeout = hermes_tools::tts::command_tts_timeout(
        &cfg,
        hermes_tools::tts::DEFAULT_COMMAND_TTS_TIMEOUT_SECONDS,
    );
    std::thread::spawn(move || {
        if let Err(e) = hermes_tools::tts::run_command_provider(&command, timeout) {
            tracing::debug!("TTS warm_command failed: {e}");
        }
    });
    Some("warmed")
}

// ─────────────── HTTP handlers ───────────────

#[derive(Deserialize)]
pub struct AudioTranscriptionRequest {
    pub data_url: String,
    #[serde(default)]
    pub mime_type: Option<String>,
}

/// POST /api/audio/transcribe — audio upload (data URL) → STT transcript.
pub async fn transcribe_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
    Json(req): Json<AudioTranscriptionRequest>,
) -> (StatusCode, Json<Value>) {
    let data_url = req.data_url.trim();
    if !data_url.starts_with("data:") || !data_url.contains(',') {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Ungültiges Audio-Payload" })),
        );
    }
    let (header, encoded) = data_url.split_once(',').expect("comma checked");
    if !header.contains(";base64") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Audio-Payload muss base64-kodiert sein" })),
        );
    }
    let mime_type = req
        .mime_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| header[5..].split(';').next().unwrap_or("audio/webm").trim());
    let normalized_mime = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !(normalized_mime.starts_with("audio/") || normalized_mime == "video/webm") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Payload muss eine Audio-Aufnahme sein" })),
        );
    }
    let audio_bytes = match base64::engine::general_purpose::STANDARD.decode(encoded) {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Audio-Payload ist kein gültiges Base64" })),
            );
        }
    };
    if audio_bytes.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Audio-Aufnahme ist leer" })),
        );
    }
    if audio_bytes.len() > MAX_TRANSCRIPTION_UPLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "ok": false, "error": "Audio-Aufnahme ist zu groß" })),
        );
    }

    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
    };
    let stt_config = stt_runtime_config(&configs);

    // Upstream `transcribe_recording` semantics: provider round-trip on a temp file.
    let ext = audio_extension_for_mime(mime_type);
    let temp_path = std::env::temp_dir().join(format!(
        "hermes-desktop-voice-{uuid}{ext}",
        uuid = uuid::Uuid::new_v4()
    ));
    let result: SttResult = match std::fs::write(&temp_path, &audio_bytes) {
        Ok(()) => match resolve_stt_provider(&stt_config) {
            Some(p) => {
                let name = p.name().to_string();
                let model = stt_config
                    .get(name.as_str())
                    .and_then(|s| s.get("model").or_else(|| s.get("model_id")))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let language = stt_config
                    .get("language")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let tp = temp_path.clone();
                let cfg = stt_config.clone();
                tokio::task::spawn_blocking(move || {
                    p.transcribe_with_config(&tp, model.as_deref(), language.as_deref(), &cfg)
                })
                .await
                .unwrap_or_else(|e| SttResult::fail(format!("STT-Task fehlgeschlagen: {e}"), None))
            }
            None => SttResult::fail(no_stt_backend_message().to_string(), None),
        },
        Err(e) => SttResult::fail(
            format!("Temporäre Audio-Datei konnte nicht geschrieben werden: {e}"),
            None,
        ),
    };
    let _ = std::fs::remove_file(&temp_path);

    if !result.success {
        let err = result
            .error
            .clone()
            .unwrap_or_else(|| "Transkription fehlgeschlagen".to_string());
        // Upstream: "empty transcript" is a normal silence outcome → ok + empty transcript, so the
        // voice loop re-listens instead of surfacing an error on every quiet turn.
        if err.to_lowercase().contains("empty transcript") {
            return (
                StatusCode::OK,
                Json(json!({ "ok": true, "transcript": "", "provider": result.provider })),
            );
        }
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        );
    }
    (
        StatusCode::OK,
        Json(
            json!({ "ok": true, "transcript": result.transcript.trim(), "provider": result.provider }),
        ),
    )
}

/// GET /api/audio/voice-config — client-direct voice verdicts (upstream `resolve_client_voice_config`).
pub async fn voice_config_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
) -> (StatusCode, Json<Value>) {
    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
    };
    let stt_config = stt_section(&configs);
    let tts_config = tts_runtime_config(&configs);

    // Upstream gate: voice.client_direct (default true).
    if !config_flag(&configs, "voice.client_direct", true) {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "stt": { "mode": "relay", "reason": "voice.client_direct deaktiviert" },
                "tts": { "mode": "relay", "reason": "voice.client_direct deaktiviert" },
            })),
        );
    }

    // STT verdict: every fork backend runs on this host → relay (documented deviation). The
    // `streaming` flag mirrors upstream's live-dictation capability probe.
    let stt_disabled = stt_config.get("enabled").and_then(|v| v.as_bool()) == Some(false);
    let name = hermes_tools::audio::configured_stt_provider_name(&stt_config);
    let reason = if stt_disabled || name.is_empty() || name == "none" {
        "STT deaktiviert".to_string()
    } else if matches!(name.as_str(), "local" | "local_command") {
        if active_stt_provider().is_some_and(|p| p.is_available()) {
            "lokaler Whisper-Provider läuft auf dem Host".to_string()
        } else {
            "lokaler Provider".to_string()
        }
    } else if hermes_tools::audio::BUILTIN_STT_PROVIDERS.contains(&name.as_str()) {
        if active_stt_provider().is_some_and(|p| p.is_available()) {
            "eingebautes STT-Backend läuft auf dem Host".to_string()
        } else {
            "eingebautes STT-Backend nicht implementiert".to_string()
        }
    } else {
        "Command-/Plugin-Provider läuft auf dem Host".to_string()
    };
    let streaming = resolve_stt_provider(&stt_config)
        .map(|p| p.streaming_capable())
        .unwrap_or(false);

    // TTS verdict: same rule.
    let tts_name = hermes_tools::audio::configured_tts_provider_name(&tts_config);
    let tts_reason = if hermes_tools::tts::BUILTIN_TTS_PROVIDERS.contains(&tts_name.as_str()) {
        if hermes_tools::tts::active_tts_provider().is_available() {
            "eingebautes TTS-Backend läuft auf dem Host".to_string()
        } else {
            "eingebautes TTS-Backend nicht implementiert".to_string()
        }
    } else {
        "Command-/Plugin-Provider läuft auf dem Host".to_string()
    };

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "stt": { "mode": "relay", "reason": reason, "streaming": streaming },
            "tts": { "mode": "relay", "reason": tts_reason },
        })),
    )
}

/// GET /api/audio/voice-live/status — GPT-Live readiness verdict (upstream `resolve_gpt_live_status`).
pub async fn voice_live_status_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
) -> (StatusCode, Json<Value>) {
    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
    };
    let mode = voice_chat_mode(&configs);
    let available = resolve_live_api_key(&configs).is_some();
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "mode": mode,
            "available": available,
            "reason": if available {
                Value::Null
            } else {
                json!("Kein OpenAI API-Key gesetzt (OPENAI_API_KEY oder voice.gpt_live.api_key)")
            },
            "model": config_str(&configs, "voice.gpt_live.model", "gpt-live-1"),
            "voice": config_str(&configs, "voice.gpt_live.voice", "marin"),
        })),
    )
}

#[derive(Deserialize)]
pub struct VoiceLiveSessionRequest {
    pub sdp: Option<String>,
    #[serde(default)]
    pub history: Option<Vec<Value>>,
}

/// POST /api/audio/voice-live/session — SDP offer → GPT-Live session answer (upstream `create_webrtc_session`).
pub async fn voice_live_session_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
    Json(req): Json<VoiceLiveSessionRequest>,
) -> (StatusCode, Json<Value>) {
    // Upstream validates emptiness only: the vendor's SDP parser needs the offer byte-exact.
    let sdp = req.sdp.clone().unwrap_or_default();
    if sdp.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "SDP-Angebot ist erforderlich" })),
        );
    }
    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
    };
    // Upstream: missing key → ValueError → 503.
    let Some(api_key) = resolve_live_api_key(&configs) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                json!({ "ok": false, "error": "GPT-Live benötigt einen OpenAI API-Key (OPENAI_API_KEY oder voice.gpt_live.api_key)" }),
            ),
        );
    };

    // Upstream `build_session_config` (client delegation, WebRTC).
    let instructions_extra = configs
        .get("voice.gpt_live.instructions")
        .map(|v| v.trim())
        .filter(|s| !s.is_empty());
    let instructions = match instructions_extra {
        Some(extra) => format!("{GPT_LIVE_PERSONA}\n\n{extra}"),
        None => GPT_LIVE_PERSONA.to_string(),
    };
    let mut session_cfg = json!({
        "model": config_str(&configs, "voice.gpt_live.model", "gpt-live-1"),
        "instructions": instructions,
        "audio": { "output": { "voice": config_str(&configs, "voice.gpt_live.voice", "marin") } },
        "delegation": { "type": "client" },
    });
    if let Some(history) = &req.history
        && !history.is_empty()
    {
        session_cfg["input"] = Value::Array(history.clone());
    }

    let base_url = config_str(
        &configs,
        "voice.gpt_live.base_url",
        "https://api.openai.com/v1",
    )
    .trim_end_matches('/')
    .to_string();
    let body = json!({ "session": session_cfg, "transport": { "type": "webrtc", "sdp": sdp } });

    // Upstream: vendor failure → RuntimeError → 502 with status/detail.
    let result = hermes_tools::shared_http_client()
        .post(format!("{base_url}/live/sessions"))
        .timeout(Duration::from_secs(30))
        .bearer_auth(&api_key)
        .json(&body)
        .send()
        .await;
    match result {
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(
                json!({ "ok": false, "error": format!("GPT-Live-Session konnte nicht erstellt werden: {e}") }),
            ),
        ),
        Ok(resp) if !resp.status().is_success() => {
            let code = resp.status();
            let detail = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(600)
                .collect::<String>();
            (
                StatusCode::BAD_GATEWAY,
                Json(
                    json!({ "ok": false, "error": format!("GPT-Live-Session konnte nicht erstellt werden ({code}): {detail}") }),
                ),
            )
        }
        Ok(resp) => match resp.json::<Value>().await {
            Ok(payload) => {
                let mut out = json!({ "ok": true });
                if let Some(obj) = payload.as_object() {
                    for (k, v) in obj {
                        out[k.as_str()] = v.clone();
                    }
                }
                (StatusCode::OK, Json(out))
            }
            Err(e) => (
                StatusCode::BAD_GATEWAY,
                Json(
                    json!({ "ok": false, "error": format!("GPT-Live-Session konnte nicht erstellt werden: {e}") }),
                ),
            ),
        },
    }
}

/// GET /api/audio/elevenlabs/voices — live voice list from the ElevenLabs API (key stays server-side).
pub async fn elevenlabs_voices_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
) -> (StatusCode, Json<Value>) {
    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
    };
    // Upstream: profile .env first, then the process env. Fork: flat config key, then env var.
    let api_key = configs
        .get("ELEVENLABS_API_KEY")
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("ELEVENLABS_API_KEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let Some(api_key) = api_key else {
        return (
            StatusCode::OK,
            Json(json!({ "available": false, "voices": [] })),
        );
    };

    let request = hermes_tools::shared_http_client()
        .get("https://api.elevenlabs.io/v1/voices")
        .timeout(Duration::from_secs(10))
        .header("Accept", "application/json")
        .header("xi-api-key", &api_key);
    match request.send().await {
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(
                json!({ "ok": false, "error": format!("ElevenLabs-Stimmen konnten nicht geladen werden: {e}") }),
            ),
        ),
        // Upstream: 401/403 is a persistent user-fixable state → 200 with `error: "unauthorized"`.
        Ok(resp)
            if resp.status() == StatusCode::UNAUTHORIZED
                || resp.status() == StatusCode::FORBIDDEN =>
        {
            (
                StatusCode::OK,
                Json(json!({ "available": false, "voices": [], "error": "unauthorized" })),
            )
        }
        Ok(resp) if !resp.status().is_success() => (
            StatusCode::BAD_GATEWAY,
            Json(
                json!({ "ok": false, "error": format!("ElevenLabs-Stimmen konnten nicht geladen werden (HTTP {})", resp.status()) }),
            ),
        ),
        Ok(resp) => match resp.json::<Value>().await {
            Ok(payload) => (
                StatusCode::OK,
                Json(json!({ "available": true, "voices": parse_elevenlabs_voices(&payload) })),
            ),
            Err(e) => (
                StatusCode::BAD_GATEWAY,
                Json(
                    json!({ "ok": false, "error": format!("ElevenLabs-Stimmen konnten nicht geladen werden: {e}") }),
                ),
            ),
        },
    }
}

#[derive(Deserialize)]
pub struct TTSSpeakRequest {
    pub text: String,
}

/// POST /api/audio/speak — synthesize speech and return it as a base64 data URL.
pub async fn speak_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
    Json(req): Json<TTSSpeakRequest>,
) -> (StatusCode, Json<Value>) {
    let text = req.text.trim().to_string();
    if text.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Text ist erforderlich" })),
        );
    }
    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
    };
    let tts_config = tts_runtime_config(&configs);

    // Upstream `text_to_speech_tool` under the config scope; blocking work off the event loop.
    let out_json = tokio::task::spawn_blocking(move || {
        run_text_to_speech(&json!({ "text": text }), None, &tts_config)
    })
    .await
    .unwrap_or_else(|_| {
        hermes_tools::tts::run_text_to_speech(&json!({ "text": "" }), None, &Value::Null)
    });
    let result: Value = match serde_json::from_str(&out_json) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "Ungültige TTS-Antwort" })),
            );
        }
    };
    if !result
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let err = result
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Sprachausgabe fehlgeschlagen");
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        );
    }

    let file_path = match result.get("file_path").and_then(|v| v.as_str()) {
        Some(p) if !p.trim().is_empty() && std::path::Path::new(p).is_file() => p.to_string(),
        _ => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "Audio-Datei fehlt" })),
            );
        }
    };
    let mime_type = speak_mime_by_ext(&file_path);

    // Upstream `_read_and_unlink`: read off the event loop so a multi-MB file never blocks it.
    let bytes: Result<Vec<u8>, String> = tokio::task::spawn_blocking(move || {
        let data = std::fs::read(&file_path).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&file_path); // the temp file must not outlive this response
        Ok(data)
    })
    .await
    .unwrap_or_else(|_| Err("Audio-Datei konnte nicht gelesen werden".to_string()));
    let audio_bytes = match bytes {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e })),
            );
        }
    };

    let encoded = base64::engine::general_purpose::STANDARD.encode(&audio_bytes);
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "data_url": format!("data:{mime_type};base64,{encoded}"),
            "mime_type": mime_type,
            "provider": result.get("provider"),
        })),
    )
}

#[derive(Deserialize)]
pub struct TTSLeaseRequest {
    pub lease: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

fn default_true() -> bool {
    true
}

/// POST /api/audio/tts-lease — TTS warm-up/release signal (upstream `acquire_tts_lease`/`release_tts_lease`).
pub async fn tts_lease_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
    Json(req): Json<TTSLeaseRequest>,
) -> (StatusCode, Json<Value>) {
    let lease = req.lease.trim();
    if lease.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Lease ist erforderlich" })),
        );
    }
    // Upstream: release must drop the lease even when the profile is gone; acquire needs the scope.
    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) if req.active => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
        Err(_) => HashMap::new(),
    };

    let holders = lease_apply(tts_lease_set(), lease, req.active);
    if req.active {
        let tts_config = tts_runtime_config(&configs);
        let provider_name = hermes_tools::audio::configured_tts_provider_name(&tts_config);
        // Fork: no resident local engine to warm — command-provider `warm_command` hooks still run.
        let action = signal_tts_warm(&tts_config, &provider_name).unwrap_or("noop");
        (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "lease": lease,
                "active": true,
                "provider": provider_name,
                "warmed": action == "warmed",
                "action": action,
                "leases": holders,
            })),
        )
    } else {
        (
            StatusCode::OK,
            Json(
                json!({ "ok": true, "lease": lease, "active": false, "leases": holders, "released": 0 }),
            ),
        )
    }
}

#[derive(Deserialize)]
pub struct STTLeaseRequest {
    pub lease: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

/// POST /api/audio/stt-lease — STT warm-up/release signal (upstream `acquire_stt_lease`/`release_stt_lease`).
pub async fn stt_lease_handler(
    State(state): State<AppState>,
    Query(q): Query<AudioProfileQuery>,
    Json(req): Json<STTLeaseRequest>,
) -> (StatusCode, Json<Value>) {
    let lease = req.lease.trim();
    if lease.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Lease ist erforderlich" })),
        );
    }
    let configs = match scoped_configs(&state, q.profile.as_deref()) {
        Ok(c) => c,
        Err(e) if req.active => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": e })),
            );
        }
        Err(_) => HashMap::new(),
    };

    let holders = lease_apply(stt_lease_set(), lease, req.active);
    if req.active {
        // Fork: no resident local STT engine to warm (upstream `warm_stt_provider` → noop).
        let stt_config = stt_section(&configs);
        let provider_name = hermes_tools::audio::configured_stt_provider_name(&stt_config);
        (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "lease": lease,
                "active": true,
                "provider": provider_name,
                "warmed": false,
                "action": "noop",
                "leases": holders,
            })),
        )
    } else {
        (
            StatusCode::OK,
            Json(json!({ "ok": true, "lease": lease, "active": false, "leases": holders })),
        )
    }
}

// ─────────────── WebSocket handlers ───────────────

/// WS /api/audio/transcribe-stream — live STT: mic PCM in, partial + final text out.
pub async fn transcribe_stream_ws(
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
    Query(q): Query<AudioProfileQuery>,
) -> Response {
    ws.on_upgrade(move |socket| handle_transcribe_stream(socket, state, q.profile))
}

async fn handle_transcribe_stream(mut socket: WebSocket, state: AppState, profile: Option<String>) {
    // 1) First frame must be {"sample_rate": N} (8000–48000).
    let first = match recv_first_text(&mut socket).await {
        Some(t) => t,
        None => return,
    };
    let rate = serde_json::from_str::<Value>(&first)
        .ok()
        .and_then(|v| v.get("sample_rate").and_then(|r| r.as_u64()))
        .unwrap_or(0);
    if !(8000..=48000).contains(&rate) {
        let _ = socket
            .send(WsMessage::Text(
                json!({ "type": "error", "message": format!("unsupported sample_rate {rate}") })
                    .to_string()
                    .into(),
            ))
            .await;
        let _ = socket.send(WsMessage::Close(None)).await; // graceful close (upstream: cancel + close)
        return;
    }

    // 2) Open the live session under the config scope (upstream runs this in an executor).
    let stt_config = match scoped_configs(&state, profile.as_deref()) {
        Ok(configs) => stt_section(&configs),
        Err(_) => Value::Object(serde_json::Map::new()), // unknown profile → default config (WS has no 404 channel)
    };
    let provider = resolve_stt_provider(&stt_config);
    let language = stt_config
        .get("language")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let prompt = stt_config
        .get("prompt")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let session: Option<Box<dyn TranscriptionStreamSession>> = match &provider {
        Some(p) if p.streaming_capable() => {
            let p2 = Arc::clone(p);
            tokio::task::spawn_blocking(move || {
                p2.open_stream_session(language.as_deref(), prompt.as_deref())
            })
            .await
            .ok()
            .flatten()
        }
        _ => None,
    };
    let Some(mut session) = session else {
        // Upstream: the client falls back to POST /api/audio/transcribe with its recorded blob.
        let _ = socket
            .send(WsMessage::Text(
                json!({ "type": "error", "message": "no live STT for the configured provider" })
                    .to_string()
                    .into(),
            ))
            .await;
        let _ = socket.send(WsMessage::Close(None)).await; // graceful close
        return;
    };

    // 3) Audio in → partials out; {"eos": true} ends, disconnect cancels.
    session.set_input_rate(rate as u32);
    let mut last_partial = String::new();
    let mut ended = false;
    while let Some(Ok(msg)) = socket.recv().await {
        match msg {
            WsMessage::Binary(bytes) => {
                session.push_audio(&bytes);
                // Pull-based partials (fork): forward the latest non-final text when it changes.
                let partial = session.partial_transcript();
                if !partial.is_empty() && partial != last_partial {
                    last_partial = partial.clone();
                    let _ = socket
                        .send(WsMessage::Text(
                            json!({ "type": "partial", "text": partial })
                                .to_string()
                                .into(),
                        ))
                        .await;
                }
            }
            WsMessage::Text(text) => {
                if serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v.get("eos").and_then(|e| e.as_bool()))
                    == Some(true)
                {
                    ended = true;
                    break;
                }
            }
            WsMessage::Close(_) => break,
            _ => {}
        }
    }
    if !ended {
        return; // cancel: no final frame (upstream semantics)
    }

    let result = tokio::task::spawn_blocking(move || session.finalize())
        .await
        .unwrap_or_else(|_| SttResult::fail("transcription failed".to_string(), None));
    if result.success {
        let _ = socket
            .send(WsMessage::Text(
                json!({ "type": "final", "transcript": result.transcript, "provider": result.provider.unwrap_or_default() })
                    .to_string()
                    .into(),
            ))
            .await;
    } else {
        let message = result
            .error
            .clone()
            .unwrap_or_else(|| "transcription failed".to_string());
        let _ = socket
            .send(WsMessage::Text(
                json!({ "type": "error", "message": message })
                    .to_string()
                    .into(),
            ))
            .await;
    }
    let _ = socket.send(WsMessage::Close(None)).await; // graceful close after the final frame
}

async fn recv_first_text(socket: &mut WebSocket) -> Option<String> {
    while let Some(Ok(msg)) = socket.recv().await {
        if let WsMessage::Text(t) = msg {
            return Some(t.to_string());
        }
    }
    None
}

/// WS /api/audio/speak-stream — streaming TTS: text in, raw int16 PCM frames out.
pub async fn speak_stream_ws(
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
    Query(q): Query<AudioProfileQuery>,
) -> Response {
    ws.on_upgrade(move |socket| handle_speak_stream(socket, state, q.profile))
}

/// Per-session synthesis bookkeeping (upstream `start_sent` / `produced_audio` / `synthesis_failed`).
struct SpeakStreamState {
    start_sent: bool,
    produced_audio: bool,
    synthesis_failed: bool,
}

async fn handle_speak_stream(mut socket: WebSocket, state: AppState, profile: Option<String>) {
    let tts_config = match scoped_configs(&state, profile.as_deref()) {
        Ok(configs) => tts_runtime_config(&configs),
        Err(_) => Value::Object(serde_json::Map::new()), // unknown profile → default config (WS has no 404 channel)
    };

    let mut chunker = SentenceChunker::from_config(&tts_config);
    let streamer: Option<Arc<dyn PcmStreamer>> = resolve_streaming_provider(&tts_config);
    let cap = tts_config
        .get("max_text_length")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(0);

    let mut st = SpeakStreamState {
        start_sent: false,
        produced_audio: false,
        synthesis_failed: false,
    };
    let mut idle_polls = 0usize;
    let mut end_of_text = false;

    loop {
        let recv = tokio::time::timeout(
            Duration::from_secs_f64(SPEAK_STREAM_IDLE_POLL_SECS),
            socket.recv(),
        );
        match recv.await {
            Ok(Some(Ok(WsMessage::Text(text)))) => {
                idle_polls = 0;
                let frame: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                if let Some(delta) = frame.get("text").and_then(|v| v.as_str()) {
                    for sentence in chunker.feed(delta) {
                        speak_stream_synth_sentence(
                            &mut socket,
                            &mut st,
                            &sentence,
                            &tts_config,
                            streamer.as_ref(),
                            cap,
                        )
                        .await;
                    }
                }
                if frame.get("stop").and_then(|v| v.as_bool()) == Some(true) {
                    break; // barge-in: no end/fallback frames (upstream semantics)
                }
                if frame.get("done").and_then(|v| v.as_bool()) == Some(true) {
                    for sentence in chunker.flush() {
                        speak_stream_synth_sentence(
                            &mut socket,
                            &mut st,
                            &sentence,
                            &tts_config,
                            streamer.as_ref(),
                            cap,
                        )
                        .await;
                    }
                    end_of_text = true;
                    break;
                }
            }
            Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) => break, // disconnect = barge-in
            Ok(Some(Err(_))) => break,
            Ok(Some(Ok(_))) => {} // binary/ping/pong: ignore
            Err(_elapsed) => {
                // Upstream idle flush: a punctuation-terminated buffer speaks immediately; after
                // ~2s of silence the tail is force-flushed (tool-call gaps in agent turns).
                let buffered = chunker.buf.trim();
                if buffered.is_empty() || has_open_think_block(&chunker.buf) {
                    continue;
                }
                let ends_punct = matches!(
                    buffered.chars().next_back(),
                    Some('.' | '!' | '?' | '…' | ':')
                );
                if ends_punct || idle_polls >= SPEAK_STREAM_FORCE_FLUSH_POLLS {
                    for sentence in chunker.flush() {
                        speak_stream_synth_sentence(
                            &mut socket,
                            &mut st,
                            &sentence,
                            &tts_config,
                            streamer.as_ref(),
                            cap,
                        )
                        .await;
                    }
                } else {
                    idle_polls += 1;
                }
            }
        }
    }

    if end_of_text {
        // Upstream: `fallback` only when synthesis was asked for and produced nothing.
        if st.synthesis_failed && !st.produced_audio {
            let _ = socket
                .send(WsMessage::Text(
                    json!({ "type": "fallback" }).to_string().into(),
                ))
                .await;
        } else {
            if !st.start_sent {
                // Start frame deferred to end-of-speech: the provisional rate (upstream default 24000).
                let rate = streamer.as_ref().map(|s| s.sample_rate()).unwrap_or(24000);
                let _ = socket
                    .send(WsMessage::Text(
                        json!({ "type": "start", "sample_rate": rate, "channels": 1 })
                            .to_string()
                            .into(),
                    ))
                    .await;
            }
            let _ = socket
                .send(WsMessage::Text(json!({ "type": "end" }).to_string().into()))
                .await;
        }
    }
    // Graceful close on every exit path (barge-in included — the client is usually already gone,
    // in which case this fails silently).
    let _ = socket.send(WsMessage::Close(None)).await;
}

/// Synthesize one ready sentence and stream its PCM (chunked provider or per-sentence sync path).
async fn speak_stream_synth_sentence(
    socket: &mut WebSocket,
    st: &mut SpeakStreamState,
    sentence: &str,
    tts_config: &Value,
    streamer: Option<&Arc<dyn PcmStreamer>>,
    cap: usize,
) {
    // Upstream `_strip_markdown_for_tts` before the provider sees the text.
    let cleaned = strip_markdown_for_tts(sentence);
    if cleaned.trim().is_empty() {
        return;
    }
    for piece in split_text_for_speak_stream(&cleaned, cap) {
        match streamer {
            Some(s) => {
                let s2 = Arc::clone(s);
                let text = piece.clone();
                let chunks = tokio::task::spawn_blocking(move || s2.stream(&text))
                    .await
                    .ok()
                    .and_then(|r| r.ok());
                match chunks {
                    Some(chunks) => {
                        for chunk in chunks {
                            if !st.start_sent {
                                st.start_sent = true;
                                let _ = socket.send(WsMessage::Text(json!({ "type": "start", "sample_rate": s.sample_rate(), "channels": 1 }).to_string().into())).await;
                            }
                            st.produced_audio = true;
                            if socket.send(WsMessage::Binary(chunk.into())).await.is_err() {
                                return; // client gone → barge-in
                            }
                        }
                    }
                    None => {
                        st.synthesis_failed = true;
                        return;
                    }
                }
            }
            None => {
                let cfg = tts_config.clone();
                let text = piece.clone();
                let decoded: Result<(Vec<u8>, u32), String> =
                    tokio::task::spawn_blocking(move || sync_sentence_to_pcm(&text, &cfg))
                        .await
                        .unwrap_or_else(|_| Err("Synthese-Task fehlgeschlagen".to_string()));
                match decoded {
                    Ok((pcm, rate)) => {
                        if !st.start_sent {
                            st.start_sent = true;
                            let _ = socket
                                .send(WsMessage::Text(
                                    json!({ "type": "start", "sample_rate": rate, "channels": 1 })
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                        }
                        st.produced_audio = true;
                        if socket.send(WsMessage::Binary(pcm.into())).await.is_err() {
                            return; // client gone → barge-in
                        }
                    }
                    Err(e) => {
                        tracing::warn!("speak-stream synthesis failed: {e}");
                        st.synthesis_failed = true;
                        return;
                    }
                }
            }
        }
    }
}

/// Upstream `_sync_sentence_to_pcm`: synthesize one sentence with the configured sync provider and
/// decode the written file to int16 mono PCM (WAV via stdlib, anything else via ffmpeg).
fn sync_sentence_to_pcm(text: &str, tts_config: &Value) -> Result<(Vec<u8>, u32), String> {
    let tmp_path =
        std::env::temp_dir().join(format!("hermes_speak_stream_{}.mp3", uuid::Uuid::new_v4()));
    let out_json = run_text_to_speech(
        &json!({ "text": text, "output_path": tmp_path.to_string_lossy() }),
        None,
        tts_config,
    );
    let payload: Value =
        serde_json::from_str(&out_json).map_err(|e| format!("Invalid TTS response: {e}"))?;
    if !payload
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Err(payload
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Speech synthesis failed")
            .to_string());
    }
    let written = payload
        .get("file_path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| tmp_path.to_string_lossy().into_owned());
    if !std::path::Path::new(&written).is_file()
        || std::fs::metadata(&written).map(|m| m.len()).unwrap_or(0) == 0
    {
        return Err("Audio file missing".to_string());
    }
    let extra = (std::fs::canonicalize(&written).ok().as_ref()
        != std::fs::canonicalize(&tmp_path).ok().as_ref())
    .then(|| written.clone());
    let pcm_rate = audio_file_to_pcm(std::path::Path::new(&written))
        .ok_or_else(|| "TTS audio decoded to silence".to_string())?;
    let _ = std::fs::remove_file(&tmp_path);
    if let Some(p) = extra {
        let _ = std::fs::remove_file(p);
    }
    Ok(pcm_rate)
}

// ─────────────── Tests (pure helpers — route tests live in tests/audio_routes.rs) ───────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_mappings() {
        assert_eq!(audio_extension_for_mime("audio/wav"), ".wav");
        assert_eq!(audio_extension_for_mime("audio/x-wav;rate=16000"), ".wav");
        assert_eq!(audio_extension_for_mime("video/webm"), ".webm");
        assert_eq!(audio_extension_for_mime("audio/mpeg"), ".mp3");
        assert_eq!(audio_extension_for_mime("application/pdf"), ".webm"); // default

        assert_eq!(speak_mime_by_ext("/tmp/speech.mp3"), "audio/mpeg");
        assert_eq!(speak_mime_by_ext("/tmp/speech.WAV"), "audio/wav");
        assert_eq!(speak_mime_by_ext("/tmp/speech.opus"), "audio/ogg");
        assert_eq!(speak_mime_by_ext("/tmp/noext"), "audio/mpeg"); // default
    }

    #[test]
    fn split_for_speak_stream_packs_and_hard_splits() {
        // Two short sentences pack under the cap.
        let pieces = split_text_for_speak_stream("Erste Sätze hier. Zweite Sätze da.", 100);
        assert_eq!(
            pieces,
            vec!["Erste Sätze hier. Zweite Sätze da.".to_string()]
        );

        // Cap forces a break between sentences.
        let pieces = split_text_for_speak_stream("Erste Sätze hier. Zweite Sätze da.", 20);
        assert_eq!(pieces.len(), 2, "{pieces:?}");
        assert!(pieces[0].starts_with("Erste"));

        // A single oversized sentence hard-splits at the cap (code points).
        let long = "a".repeat(50);
        let pieces = split_text_for_speak_stream(&long, 20);
        assert_eq!(pieces.len(), 3, "{pieces:?}");
        assert_eq!(char_count(&pieces[0]), 20);

        // Empty input → no pieces; cap 0 → default 4000.
        assert!(split_text_for_speak_stream("", 100).is_empty());
        let pieces = split_text_for_speak_stream("Kurz.", 0);
        assert_eq!(pieces, vec!["Kurz.".to_string()]);
    }

    #[test]
    fn split_sentences_boundaries() {
        // Same boundaries as SentenceChunker cuts on: whitespace after .!?, blank lines.
        assert_eq!(
            split_sentences("Erste Sätze hier. Zweite Sätze da."),
            vec![
                "Erste Sätze hier.".to_string(),
                "Zweite Sätze da.".to_string()
            ]
        );
        // Blank line is a boundary too; empty pieces are dropped.
        assert_eq!(
            split_sentences("Satz eins.\n\nSatz zwei?"),
            vec!["Satz eins.".to_string(), "Satz zwei?".to_string()]
        );
        // No boundary → the whole text (trimmed) as one piece; empty input → no pieces.
        assert_eq!(
            split_sentences("Kein Punkt am Ende"),
            vec!["Kein Punkt am Ende".to_string()]
        );
        assert!(split_sentences("").is_empty());
    }

    #[test]
    fn elevenlabs_voice_parsing_and_sorting() {
        let payload = json!({
            "voices": [
                { "voice_id": "v2", "name": "Zoe", "category": "cloned" },
                { "voice_id": "v1", "name": "" },          // empty name → voice_id
                { "name": "no id" },                        // skipped (no voice_id)
                "not-an-object",                            // skipped
                { "voice_id": "v3", "name": "Alpha" }       // no category → plain label
            ]
        });
        let voices = parse_elevenlabs_voices(&payload);
        assert_eq!(voices.len(), 3, "{voices:?}");
        // Sorted by label (case-insensitive): Alpha < v1 < Zoe (cloned).
        assert_eq!(voices[0]["voice_id"], "v3");
        assert_eq!(voices[0]["label"], "Alpha");
        assert_eq!(voices[1]["name"], "v1");
        assert_eq!(voices[2]["label"], "Zoe (cloned)");

        // Missing voices key → empty list.
        assert!(parse_elevenlabs_voices(&json!({})).is_empty());
    }

    #[test]
    fn voice_chat_mode_parsing() {
        let mut configs = HashMap::new();
        assert_eq!(voice_chat_mode(&configs), "chained"); // default
        configs.insert("voice.voice_chat_mode".to_string(), "GPT_LIVE".to_string());
        assert_eq!(voice_chat_mode(&configs), "gpt-live");
        configs.insert("voice.voice_chat_mode".to_string(), "live".to_string());
        assert_eq!(voice_chat_mode(&configs), "gpt-live");
        configs.insert("voice.voice_chat_mode".to_string(), "chained".to_string());
        assert_eq!(voice_chat_mode(&configs), "chained");
    }

    #[test]
    fn lease_apply_semantics() {
        let set = Mutex::new(HashSet::new());
        assert_eq!(lease_apply(&set, "a", true), 1);
        assert_eq!(lease_apply(&set, "a", true), 1); // idempotent re-acquire
        assert_eq!(lease_apply(&set, "b", true), 2);
        assert_eq!(lease_apply(&set, "never-held", false), 2); // no-op release keeps count
        assert_eq!(lease_apply(&set, "a", false), 1);
        assert_eq!(lease_apply(&set, "b", false), 0);
    }

    #[test]
    fn config_flag_parsing() {
        let mut configs = HashMap::new();
        assert!(config_flag(&configs, "x.enabled", true)); // missing → default
        configs.insert("x.enabled".to_string(), "false".to_string());
        assert!(!config_flag(&configs, "x.enabled", true));
        configs.insert("x.enabled".to_string(), "1".to_string());
        assert!(config_flag(&configs, "x.enabled", false));
    }

    #[test]
    fn live_api_key_resolution_order() {
        let mut configs = HashMap::new();
        assert!(resolve_live_api_key(&configs).is_none()); // no key anywhere (env checked in handler tests)
        configs.insert("OPENAI_API_KEY".to_string(), "cfg-key".to_string());
        assert_eq!(resolve_live_api_key(&configs), Some("cfg-key".to_string()));
        configs.insert("voice.gpt_live.api_key".to_string(), "live-key".to_string());
        assert_eq!(resolve_live_api_key(&configs), Some("live-key".to_string())); // explicit wins
    }
}
