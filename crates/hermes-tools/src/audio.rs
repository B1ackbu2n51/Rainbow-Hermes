//! WP-3.1: Audio/TTS/STT provider layer — port of the upstream registries and streaming core.
//!
//! Upstream sources (read-only reference): `agent/tts_registry.py`, `agent/transcription_registry.py`,
//! `agent/tts_provider.py`, `agent/transcription_provider.py`, `tools/tts_streaming.py`
//! (`SentenceChunker` + `resolve_streaming_provider`), `tools/transcription_command.py`.
//!
//! ## Step-0 inventory (upstream)
//!
//! ### TTS providers — `tts_registry._BUILTIN_NAMES` (= `BUILTIN_TTS_PROVIDERS`, tools/tts_tool.py)
//! | Name | Kind in fork |
//! |---|---|
//! | edge, elevenlabs, openai, minimax, xai, mistral, gemini, neutts, kittentts, piper, deepinfra (11 built-ins) | reserved names; unimplemented backends → active seam (`NotAvailableTtsProvider`, German error — WP-1.3a documented deviation) |
//! | `tts.providers.<name>` with `type: command` | REAL ([`CommandTtsProvider`] via tts.rs) |
//! | plugin-registered names (non-built-in) | REAL registry lookup ([`tts_registry`]) |
//!
//! ### STT/transcription providers — `transcription_registry._BUILTIN_NAMES` (= `BUILTIN_STT_PROVIDERS`)
//! | Name | Kind in fork |
//! |---|---|
//! | local, local_command, groq, openai, mistral, xai, elevenlabs, deepinfra (8 built-ins) | reserved names; unimplemented → no backend (clear error envelope — documented deviation) |
//! | `stt.providers.<name>` with `type: command` | REAL ([`CommandSttProvider`]) |
//! | plugin-registered names (non-built-in) | REAL registry lookup ([`stt_registry`]) |
//!
//! ### Config keys (upstream families; the fork stores them as flat dotted StateDb keys, see [`fold_section`])
//! - `tts.provider` (default "edge"; "nous" → openai path), `tts.speed`, `tts.streaming.min_len` (20),
//!   `tts.streaming.provider` (`auto` | name)
//! - `tts.providers.<name>.{type, command, format/output_format, timeout/timeout_seconds, max_text_length, voice_compatible, voice, model, speed}`
//! - per-provider sections: `tts.elevenlabs.voice_id`, `tts.openai.{api_key, base_url}`, …
//! - `stt.enabled` (default true), `stt.provider` (default "local"), `stt.language`, `stt.prompt`
//! - `stt.local.{device, compute_type, vad, cloud_trim_silence, unload_after_idle_seconds}`
//! - `stt.<provider>.{model | model_id, language}` (elevenlabs uses `model_id`)
//! - `voice.client_direct` (default true) — gate for the client-direct voice mode
//!
//! ### Endpoint inventory → fork routes (WP-3.1 acceptance mapping)
//!
//! All 10 upstream endpoints from `hermes_cli/web_routers/audio.py` are implemented as real
//! handlers in `crates/hermes-gateway/src/audio_api.rs` (same paths). None deferred:
//!
//! | # | Upstream endpoint | Fork route / handler | Notes |
//! |---|---|---|---|
//! | 1 | POST `/api/audio/transcribe` | `transcribe_handler` | STT registry + command providers; built-in backends unimplemented → German "nicht verfügbar" envelope (400) |
//! | 2 | GET `/api/audio/voice-config` | `voice_config_handler` | Always `mode: relay` verdicts — every fork backend is server-host-only (documented deviation); carries the live-`streaming` capability flag |
//! | 3 | GET `/api/audio/voice-live/status` | `voice_live_status_handler` | Real readiness verdict from config/env keys; GPT-Live vendor call not implemented → `available: false` with reason unless a key resolves |
//! | 4 | POST `/api/audio/voice-live/session` | `voice_live_session_handler` | Route shape + validation real; no key → 503 German error; with key the vendor `POST /live/sessions` is actually called (502 on failure) |
//! | 5 | GET `/api/audio/elevenlabs/voices` | `elevenlabs_voices_handler` | No key → `{available: false, voices: []}`; with key the live ElevenLabs fetch runs for real (401/403 → `error: "unauthorized"`, other failures → 502) |
//! | 6 | POST `/api/audio/speak` | `speak_handler` | Real synthesis via [`crate::tts::run_text_to_speech`] + registry; base64 data-URL response with upstream MIME mapping |
//! | 7 | POST `/api/audio/tts-lease` | `tts_lease_handler` | In-memory lease set (upstream shape); command-provider `warm_command` hooks run for real; no resident local engines → `action: noop` otherwise |
//! | 8 | POST `/api/audio/stt-lease` | `stt_lease_handler` | In-memory lease set, upstream response shape (`leases` count) |
//! | 9 | WS `/api/audio/transcribe-stream` | `transcribe_stream_ws` | Full protocol (sample_rate frame → binary PCM → eos; partial/final/error out); live sessions via [`SttProvider::open_stream_session`] |
//! | 10 | WS `/api/audio/speak-stream` | `speak_stream_ws` | Full protocol (`text`/`done`/`stop` in; start + PCM chunks + end/fallback out) with [`SentenceChunker`] idle-flush semantics and the per-sentence sync fallback path |

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};

use regex::Regex;
use serde_json::{Value, json};

use crate::tts::{
    BUILTIN_TTS_PROVIDERS, CommandTtsProvider, TtsProvider, active_tts_provider,
    resolve_command_provider_config,
};

fn normalize_key(key: &str) -> String {
    key.trim().to_lowercase()
}

// ── TTS registry (upstream agent/tts_registry.py) ────────────────────────────────────────

/// Upstream `ProviderRegistry[TTSProvider]`: case-insensitive, whitespace-tolerant keys; built-in
/// names are reserved — a colliding registration is rejected with the upstream warning text.
#[derive(Default)]
pub struct TtsRegistry {
    map: Mutex<HashMap<String, Arc<dyn TtsProvider>>>,
}

impl TtsRegistry {
    /// Register a plugin TTS provider under *name*. Err (upstream: warn + ignore) when the name
    /// shadows a built-in.
    pub fn register(&self, name: &str, provider: Arc<dyn TtsProvider>) -> Result<(), String> {
        let key = normalize_key(name);
        if BUILTIN_TTS_PROVIDERS.contains(&key.as_str()) {
            return Err(format!(
                "TTS provider '{}' shadows a built-in name; registration ignored. Built-in TTS providers ({}) always win — pick a different name.",
                name,
                BUILTIN_TTS_PROVIDERS.join(", ")
            ));
        }
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, provider);
        Ok(())
    }

    /// Look up a registered provider (case-insensitive). Built-in names are never stored.
    pub fn get(&self, name: &str) -> Option<Arc<dyn TtsProvider>> {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&normalize_key(name))
            .cloned()
    }

    /// Registered (non-built-in) provider names, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        v.sort();
        v
    }
}

static GLOBAL_TTS_REGISTRY: OnceLock<TtsRegistry> = OnceLock::new();

/// Process-wide TTS plugin registry (upstream `agent.tts_registry._registry`).
pub fn tts_registry() -> &'static TtsRegistry {
    GLOBAL_TTS_REGISTRY.get_or_init(TtsRegistry::default)
}

/// Upstream `_get_provider`: configured provider or the free default; "nous" is serviced by the
/// OpenAI path (managed openai-audio gateway).
pub fn configured_tts_provider_name(tts_config: &Value) -> String {
    let provider = tts_config
        .get("provider")
        .and_then(|v| v.as_str())
        .unwrap_or("edge");
    let p = normalize_key(provider);
    if p == "nous" { "openai".to_string() } else { p }
}

/// Upstream dispatch order (`tts_tool._text_to_speech_single`): command providers resolve BEFORE
/// built-in dispatch, but built-in names short-circuit; plugin-registered backends fire only for
/// non-built-in names that are not command entries. Built-ins and unknown names fall through to
/// the active seam (fork default: `NotAvailableTtsProvider`).
pub fn resolve_tts_provider(tts_config: &Value) -> Arc<dyn TtsProvider> {
    let name = configured_tts_provider_name(tts_config);
    if let Some(cfg) = resolve_command_provider_config(tts_config, Some(&name)) {
        return Arc::new(CommandTtsProvider {
            name,
            config: cfg,
            tts_config: tts_config.clone(),
        });
    }
    if !BUILTIN_TTS_PROVIDERS.contains(&name.as_str())
        && let Some(p) = tts_registry().get(&name)
    {
        return p;
    }
    active_tts_provider()
}

/// Registry-only lookup for the tool handler: a registered provider only when *provider_name* is
/// non-empty, not a built-in name, and present in the registry. Explicit providers and command
/// configs keep their precedence at the call site (upstream dispatch order).
pub fn tts_registry_lookup(provider_name: Option<&str>) -> Option<Arc<dyn TtsProvider>> {
    let name = provider_name?.trim().to_lowercase();
    if name.is_empty() || BUILTIN_TTS_PROVIDERS.contains(&name.as_str()) {
        return None;
    }
    tts_registry().get(&name)
}

// ── STT/transcription (upstream agent/transcription_provider.py + transcription_registry.py) ──

/// Upstream `BUILTIN_STT_PROVIDERS` (tools/transcription_common.py). Kept in sync with the
/// registry's reserved names below.
pub const BUILTIN_STT_PROVIDERS: [&str; 8] = [
    "local",
    "local_command",
    "groq",
    "openai",
    "mistral",
    "xai",
    "elevenlabs",
    "deepinfra",
];

/// Upstream `CLOUD_STT_PROVIDERS`: built-ins that upload audio to a remote API.
pub const CLOUD_STT_PROVIDERS: [&str; 6] = [
    "groq",
    "openai",
    "mistral",
    "xai",
    "elevenlabs",
    "deepinfra",
];

/// Upstream `DEFAULT_COMMAND_STT_TIMEOUT_SECONDS` / `_LANGUAGE` / output formats.
pub const DEFAULT_COMMAND_STT_TIMEOUT_SECONDS: f64 = 300.0;
pub const DEFAULT_COMMAND_STT_LANGUAGE: &str = "en";
pub const COMMAND_STT_OUTPUT_FORMATS: [&str; 4] = ["txt", "json", "srt", "vtt"];

/// Upstream STT result envelope (`_ok_result` / `_error_result`).
#[derive(Debug, Clone)]
pub struct SttResult {
    pub success: bool,
    /// Empty on failure (upstream invariant).
    pub transcript: String,
    pub provider: Option<String>,
    /// Only when `success == false`.
    pub error: Option<String>,
}

impl SttResult {
    /// Upstream `_ok_result`.
    pub fn ok(transcript: impl Into<String>, provider: impl Into<String>) -> Self {
        Self {
            success: true,
            transcript: transcript.into(),
            provider: Some(provider.into()),
            error: None,
        }
    }

    /// Upstream `_error_result`: `success=false`, empty transcript.
    pub fn fail(error: impl Into<String>, provider: Option<String>) -> Self {
        Self {
            success: false,
            transcript: String::new(),
            provider,
            error: Some(error.into()),
        }
    }

    /// The upstream JSON envelope shape (`{success, transcript, provider?, error?}`).
    pub fn to_value(&self) -> Value {
        let mut v = json!({ "success": self.success, "transcript": self.transcript });
        if let Some(p) = &self.provider {
            v["provider"] = json!(p);
        }
        if let Some(e) = &self.error {
            v["error"] = json!(e);
        }
        v
    }
}

/// Upstream no-backend error, adapted to the fork (German) — mirrors [`crate::tts::no_tts_backend_message`].
pub fn no_stt_backend_message() -> &'static str {
    "Spracherkennung ist in dieser Umgebung nicht verfügbar. Kein STT-Backend konfiguriert \
     (keine API-Keys für die eingebauten Provider und kein Command-Provider unter stt.providers). \
     Konfigurieren Sie einen Provider über `hermes tools` → Speech to Text oder definieren Sie \
     stt.providers.<name> mit type=command."
}

/// Upstream `TranscriptionProvider` ABC: a pluggable speech-to-text backend.
pub trait SttProvider: Send + Sync {
    fn name(&self) -> &str;

    /// Upstream availability check (credentials/package presence).
    fn is_available(&self) -> bool;

    /// Upstream `transcribe(file_path, model=..., language=...)` — must NOT raise: convert
    /// failures to the error envelope. File existence/size are validated by the caller.
    fn transcribe(
        &self,
        file_path: &Path,
        model: Option<&str>,
        language: Option<&str>,
    ) -> SttResult;

    /// Config-aware variant so built-in multi-provider STT backends can inspect `stt.*` settings
    /// (API keys, Python/model overrides) while keeping existing mock/command `transcribe` impls.
    fn transcribe_with_config(
        &self,
        file_path: &Path,
        model: Option<&str>,
        language: Option<&str>,
        _stt_config: &Value,
    ) -> SttResult {
        self.transcribe(file_path, model, language)
    }

    /// Upstream `streaming_capable`: live 16 kHz mono s16le PCM sessions (`stt.streaming`).
    fn streaming_capable(&self) -> bool {
        false
    }

    /// Upstream `open_stream_session` — None when unsupported (upstream raises NotImplementedError).
    fn open_stream_session(
        &self,
        _language: Option<&str>,
        _prompt: Option<&str>,
    ) -> Option<Box<dyn TranscriptionStreamSession>> {
        None
    }
}

/// Upstream `TranscriptionStreamSession`: live audio → transcript for one utterance.
pub trait TranscriptionStreamSession: Send {
    /// Upstream `set_input_rate`: the client's actual capture rate (8000–48000). Default no-op —
    /// providers that need resampling override this.
    fn set_input_rate(&mut self, _rate: u32) {}

    /// Feed one chunk of 16 kHz mono s16le PCM (any chunk size, single feeder).
    fn push_audio(&mut self, chunk: &[u8]);

    /// End the session and return the transcription envelope (must not raise; blocks until final).
    fn finalize(&mut self) -> SttResult;

    /// Latest non-final text for live captions. Default: none.
    fn partial_transcript(&self) -> String {
        String::new()
    }
}

/// Upstream `transcription_registry._BUILTIN_NAMES` — same reserved-name semantics as the TTS registry.
#[derive(Default)]
pub struct SttRegistry {
    map: Mutex<HashMap<String, Arc<dyn SttProvider>>>,
}

impl SttRegistry {
    /// Register a plugin STT provider under *name*. Err when the name shadows a built-in.
    pub fn register(&self, name: &str, provider: Arc<dyn SttProvider>) -> Result<(), String> {
        let key = normalize_key(name);
        if BUILTIN_STT_PROVIDERS.contains(&key.as_str()) {
            return Err(format!(
                "Transcription provider '{}' shadows a built-in name; registration ignored. Built-in STT providers ({}) always win — pick a different name.",
                name,
                BUILTIN_STT_PROVIDERS.join(", ")
            ));
        }
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, provider);
        Ok(())
    }

    /// Look up a registered provider (case-insensitive). Built-in names are never stored.
    pub fn get(&self, name: &str) -> Option<Arc<dyn SttProvider>> {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&normalize_key(name))
            .cloned()
    }

    /// Registered (non-built-in) provider names, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        v.sort();
        v
    }
}

static GLOBAL_STT_REGISTRY: OnceLock<SttRegistry> = OnceLock::new();

/// Process-wide STT plugin registry (upstream `agent.transcription_registry._registry`).
pub fn stt_registry() -> &'static SttRegistry {
    GLOBAL_STT_REGISTRY.get_or_init(SttRegistry::default)
}

/// Upstream `_transcribe_command_stt`: a user-declared `stt.providers.<name>: type: command`
/// backend. Placeholders (quote-aware, same grammar as the TTS layer): `{input_path}`,
/// `{output_path}`, `{output_dir}`, `{format}` (txt/json/srt/vtt), `{language}` (default "en"),
/// `{model}`. Transcript = non-empty output file > non-empty stdout.
pub struct CommandSttProvider {
    pub name: String,
    pub config: Value,
}

impl SttProvider for CommandSttProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_available(&self) -> bool {
        true // command providers are available as soon as they are configured (upstream check_fn)
    }

    fn transcribe(
        &self,
        file_path: &Path,
        _model: Option<&str>,
        language_override: Option<&str>,
    ) -> SttResult {
        let fail = |error: String| SttResult::fail(error, Some(self.name.clone()));
        let command_template = self
            .config
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if command_template.is_empty() {
            return fail(format!(
                "stt.providers.{}.command is not configured",
                self.name
            ));
        }
        if !file_path.exists() {
            return fail(format!("Audio file not found: {}", file_path.display()));
        }

        let timeout =
            crate::tts::command_tts_timeout(&self.config, DEFAULT_COMMAND_STT_TIMEOUT_SECONDS);
        // Upstream `_get_command_stt_output_format`: validated `format`/`output_format`, else default.
        let output_format = self
            .config
            .get("format")
            .or_else(|| self.config.get("output_format"))
            .and_then(|v| v.as_str())
            .map(|f| f.trim().trim_start_matches('.').to_lowercase())
            .filter(|f| COMMAND_STT_OUTPUT_FORMATS.contains(&f.as_str()))
            .unwrap_or_else(|| "txt".to_string());
        let language = language_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.config
                    .get("language")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(DEFAULT_COMMAND_STT_LANGUAGE);

        let tmpdir = std::env::temp_dir().join(format!(
            "hermes_cmd_stt_{}_{}",
            self.name,
            uuid::Uuid::new_v4()
        ));
        if std::fs::create_dir_all(&tmpdir).is_err() {
            return fail("cannot create temp dir for command STT provider".to_string());
        }
        // Fork deviation: upstream `normalize: true` re-encodes to 16 kHz mono m4a first; the fork
        // passes the original file through (no ffmpeg dependency in this layer).
        let input_path = file_path.to_path_buf();
        let output_path = tmpdir.join(format!("transcript.{output_format}"));

        let placeholders: HashMap<String, String> = [
            ("input_path", input_path.to_string_lossy().into_owned()),
            ("output_path", output_path.to_string_lossy().into_owned()),
            ("output_dir", tmpdir.to_string_lossy().into_owned()),
            ("format", output_format.clone()),
            ("language", language.to_string()),
            (
                "model",
                self.config
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();

        let command = crate::tts::render_command_template(&command_template, &placeholders);
        let result = crate::tts::run_command_provider(&command, timeout);
        let transcript_text: Result<String, String> = match result {
            Ok(output) => {
                // Upstream `_read_command_stt_output`: non-empty output file > non-empty stdout.
                let file_content = std::fs::read_to_string(&output_path).unwrap_or_default();
                if !file_content.trim().is_empty() {
                    Ok(file_content.trim().to_string())
                } else if !output.stdout.trim().is_empty() {
                    Ok(output.stdout.trim().to_string())
                } else {
                    Err(format!(
                        "Command STT provider wrote no output file at {} and produced no stdout",
                        output_path.display()
                    ))
                }
            }
            Err(crate::tts::CommandProviderError::Timeout { timeout_secs, .. }) => Err(format!(
                "STT command provider '{}' timed out after {timeout_secs}s",
                self.name
            )),
            Err(crate::tts::CommandProviderError::Failed { code, detail }) => Err(format!(
                "STT command provider '{}' exited with code {code}: {detail}",
                self.name
            )),
        };

        let _ = std::fs::remove_dir_all(&tmpdir);
        match transcript_text {
            Ok(text) => SttResult::ok(text, self.name.clone()),
            Err(e) => fail(e),
        }
    }
}

/// Upstream `_get_provider` for STT: configured provider name or default ("local").
pub fn configured_stt_provider_name(stt_config: &Value) -> String {
    normalize_key(
        stt_config
            .get("provider")
            .and_then(|v| v.as_str())
            .unwrap_or("local"),
    )
}

/// Upstream dispatch order for `stt.provider`: an explicit "none" (or missing backend) disables;
/// command providers resolve before built-ins but built-in names short-circuit (`stt.providers.openai.command`
/// cannot override the built-in OpenAI); plugin backends fire only for non-built-in names. Built-in
/// STT handlers are unimplemented in the fork → None (documented deviation, mirrors WP-1.3a TTS).
pub fn resolve_stt_provider(stt_config: &Value) -> Option<Arc<dyn SttProvider>> {
    if stt_config.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let name = normalize_key(
        stt_config
            .get("provider")
            .and_then(|v| v.as_str())
            .unwrap_or("local"),
    );
    if name.is_empty() || name == "none" {
        return None;
    }
    if !BUILTIN_STT_PROVIDERS.contains(&name.as_str()) {
        let candidate = stt_config["providers"]
            .get(&name)
            .cloned()
            .filter(|v| v.is_object())
            .or_else(|| stt_config.get(&name).filter(|v| v.is_object()).cloned());
        if let Some(cfg) = candidate.filter(crate::tts::is_command_provider_config) {
            return Some(Arc::new(CommandSttProvider {
                name: name.clone(),
                config: cfg,
            }));
        }
        if let Some(p) = stt_registry().get(&name) {
            return Some(p);
        }
    }
    active_stt_provider()
}

/// Optional runtime STT backend seam (None by default in unit/integration tests so documented
/// "nicht verfügbar" checks pass; Desktop/CLI binaries install [`BuiltinSttProvider`]).
static STT_BACKEND: OnceLock<Mutex<Option<Arc<dyn SttProvider>>>> = OnceLock::new();

fn stt_backend_slot() -> &'static Mutex<Option<Arc<dyn SttProvider>>> {
    STT_BACKEND.get_or_init(|| Mutex::new(None))
}

/// Inject or clear the active built-in STT backend.
pub fn set_stt_provider(provider: Option<Arc<dyn SttProvider>>) {
    *stt_backend_slot().lock().unwrap_or_else(|e| e.into_inner()) = provider;
}

/// Currently active built-in STT backend, if installed.
pub fn active_stt_provider() -> Option<Arc<dyn SttProvider>> {
    stt_backend_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Built-in multi-provider STT backend: local Faster-Whisper (using the workspace/C:\AI Python
/// venv + cached Whisper models) as well as cloud OpenAI/Groq/Mistral/ElevenLabs endpoints.
#[derive(Default)]
pub struct BuiltinSttProvider;

fn stt_config_str<'a>(stt_config: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = stt_config;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn find_local_whisper_snapshot(model_name: &str) -> Option<PathBuf> {
    let as_path = Path::new(model_name);
    if as_path.is_dir() && as_path.join("model.bin").is_file() {
        return Some(as_path.to_path_buf());
    }
    let clean = model_name
        .trim()
        .strip_prefix("Systran/faster-whisper-")
        .unwrap_or(model_name.trim());
    let repo_dir = format!("models--Systran--faster-whisper-{clean}");

    let mut hub_roots: Vec<PathBuf> = Vec::new();
    for state_root in crate::tts::hermes_state_roots() {
        let wr = state_root.join("models").join("whisper");
        if wr.is_dir() {
            hub_roots.push(wr);
        }
    }
    if let Ok(hf_home) = std::env::var("HF_HOME") {
        let p = PathBuf::from(hf_home.trim());
        if p.is_dir() {
            hub_roots.push(p.join("hub"));
            hub_roots.push(p);
        }
    }
    if let Ok(models_dir) = std::env::var("HERMES_MODELS_DIR")
        && !models_dir.trim().is_empty()
    {
        let p = PathBuf::from(models_dir.trim());
        hub_roots.push(p.join("hub"));
        hub_roots.push(p);
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        hub_roots.push(PathBuf::from(home).join(".cache").join("huggingface").join("hub"));
    }
    for root in crate::tts::hermes_state_roots() {
        hub_roots.push(root.join("models"));
        hub_roots.push(root.join("hub"));
    }

    for root in hub_roots {
        let snapshots = root.join(&repo_dir).join("snapshots");
        if let Ok(entries) = std::fs::read_dir(&snapshots) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && p.join("model.bin").is_file() {
                    return Some(p);
                }
            }
        }
        let direct = root.join(format!("faster-whisper-{clean}"));
        if direct.is_dir() && direct.join("model.bin").is_file() {
            return Some(direct);
        }
    }
    None
}

fn whisper_python_candidates(stt_config: &Value) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = stt_config_str(stt_config, &["local", "python"]) {
        out.push(PathBuf::from(p));
    }
    if let Ok(p) = std::env::var("HERMES_WHISPER_PYTHON") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            out.push(PathBuf::from(trimmed));
        }
    }
    let venv_py_name = if cfg!(windows) { "python" } else { "python3" };
    out.extend(crate::tts::hermes_venv_tool_candidates(venv_py_name));
    #[cfg(windows)]
    {
        out.push(PathBuf::from("python"));
        out.push(PathBuf::from("python3"));
    }
    #[cfg(not(windows))]
    {
        out.push(PathBuf::from("python3"));
        out.push(PathBuf::from("python"));
    }
    out
}

fn transcribe_local_whisper(
    file_path: &Path,
    model: Option<&str>,
    language: Option<&str>,
    stt_config: &Value,
) -> SttResult {
    let model_name = model
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| stt_config_str(stt_config, &["local", "model"]))
        .map(str::to_string)
        .or_else(|| {
            std::env::var("HERMES_WHISPER_MODEL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "base".to_string());

    let model_arg = find_local_whisper_snapshot(&model_name)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| model_name.clone());
    let local_only = if Path::new(&model_arg).is_dir() { "1" } else { "0" };

    let lang_arg = language
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        .unwrap_or("");

    let py_script = concat!(
        "import os, sys\n",
        "try:\n",
        "    import av as _av\n",
        "    _orig_av_open = _av.open\n",
        "    def _compat_av_open(*a, **kw):\n",
        "        try:\n",
        "            return _orig_av_open(*a, **kw)\n",
        "        except TypeError:\n",
        "            kw.pop('metadata_errors', None)\n",
        "            return _orig_av_open(*a, **kw)\n",
        "    _av.open = _compat_av_open\n",
        "except Exception:\n",
        "    pass\n",
        "from faster_whisper import WhisperModel\n",
        "audio, model_id, local_only, lang, out_path = sys.argv[1:6]\n",
        "try:\n",
        "    m = WhisperModel(model_id, device='cpu', compute_type='int8', local_files_only=(local_only == '1'))\n",
        "except Exception:\n",
        "    m = WhisperModel(model_id, device='cpu', compute_type='int8', local_files_only=False)\n",
        "kw = {'beam_size': 1}\n",
        "if lang:\n",
        "    kw['language'] = lang\n",
        "segs, _ = m.transcribe(audio, **kw)\n",
        "txt = ' '.join(s.text.strip() for s in segs if s.text and s.text.strip())\n",
        "with open(out_path, 'w', encoding='utf-8') as f:\n",
        "    f.write(txt)\n",
    );

    let out_txt = std::env::temp_dir().join(format!("hermes_whisper_out_{}.txt", uuid::Uuid::new_v4()));
    let mut last_err = String::from("Kein Python mit faster-whisper gefunden.");

    for py in whisper_python_candidates(stt_config) {
        if py.is_absolute() && !py.is_file() {
            continue;
        }
        let mut cmd = crate::tts::tts_spawn_hidden(&py.to_string_lossy());
        cmd.env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .args(["-c", py_script])
            .arg(file_path)
            .arg(&model_arg)
            .arg(local_only)
            .arg(lang_arg)
            .arg(&out_txt);
        match cmd.output() {
            Ok(res) if res.status.success() => {
                let text = std::fs::read_to_string(&out_txt)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let _ = std::fs::remove_file(&out_txt);
                return SttResult::ok(text, "local");
            }
            Ok(res) => {
                let stderr = String::from_utf8_lossy(&res.stderr).trim().to_string();
                if stderr.contains("No module named 'faster_whisper'") {
                    last_err = format!("{} hat kein faster_whisper installiert", py.display());
                    continue;
                }
                last_err = if stderr.is_empty() {
                    format!("Whisper beendet mit Status {}", res.status)
                } else {
                    stderr.chars().take(500).collect()
                };
                break;
            }
            Err(e) => {
                last_err = format!("{} nicht ausführbar: {e}", py.display());
            }
        }
    }
    let _ = std::fs::remove_file(&out_txt);
    SttResult::fail(last_err, Some("local".to_string()))
}

fn transcribe_cloud_multipart(
    provider: &str,
    url: &str,
    auth_header: (&str, String),
    default_model: &str,
    file_path: &Path,
    model: Option<&str>,
    language: Option<&str>,
) -> SttResult {
    let audio_bytes = match std::fs::read(file_path) {
        Ok(b) => b,
        Err(e) => return SttResult::fail(format!("Audio-Datei unlesbar: {e}"), Some(provider.into())),
    };
    let filename = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("audio.webm")
        .to_string();
    let model_val = model
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_model)
        .to_string();

    let boundary = format!("----HermesBoundary{}", uuid::Uuid::new_v4().simple());
    let mut body: Vec<u8> = Vec::with_capacity(audio_bytes.len() + 1024);
    let append_field = |buf: &mut Vec<u8>, name: &str, val: &str| {
        buf.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        buf.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").as_bytes(),
        );
    };
    let model_field = if provider == "elevenlabs" { "model_id" } else { "model" };
    append_field(&mut body, model_field, &model_val);
    if let Some(lang) = language.map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto")) {
        let lang_field = if provider == "elevenlabs" { "language_code" } else { "language" };
        append_field(&mut body, lang_field, lang);
    }
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(&audio_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let res = crate::tts::tts_run_future(async {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(90))
            .build()
            .map_err(|e| format!("STT HTTP-Client Fehler: {e}"))?;
        let resp = client
            .post(url)
            .header(auth_header.0, auth_header.1.as_str())
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
            .map_err(|e| format!("STT API-Aufruf fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let preview: String = text.chars().take(240).collect();
            return Err(format!("STT API HTTP {status}: {preview}"));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("Ungültige STT-API-Antwort: {e}"))?;
        let transcript = v
            .get("text")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        Ok(transcript)
    });

    match res {
        Ok(t) => SttResult::ok(t, provider),
        Err(e) => SttResult::fail(e, Some(provider.to_string())),
    }
}

fn resolve_stt_key(stt_config: &Value, prov: &str, env_var: &str, injected_key: &str) -> Option<String> {
    stt_config_str(stt_config, &[prov, "api_key"])
        .or_else(|| stt_config_str(stt_config, &[injected_key]))
        .map(str::to_string)
        .or_else(|| {
            std::env::var(env_var)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

impl SttProvider for BuiltinSttProvider {
    fn name(&self) -> &str {
        "local"
    }
    fn is_available(&self) -> bool {
        whisper_python_candidates(&Value::Null)
            .into_iter()
            .any(|p| !p.is_absolute() || p.is_file())
    }
    fn transcribe(&self, file_path: &Path, model: Option<&str>, language: Option<&str>) -> SttResult {
        self.transcribe_with_config(file_path, model, language, &Value::Null)
    }
    fn transcribe_with_config(
        &self,
        file_path: &Path,
        model: Option<&str>,
        language: Option<&str>,
        stt_config: &Value,
    ) -> SttResult {
        let prov = configured_stt_provider_name(stt_config);
        match prov.as_str() {
            "openai" => match resolve_stt_key(stt_config, "openai", "OPENAI_API_KEY", "_openai_api_key") {
                Some(k) => transcribe_cloud_multipart(
                    "openai",
                    "https://api.openai.com/v1/audio/transcriptions",
                    ("Authorization", format!("Bearer {k}")),
                    "whisper-1",
                    file_path,
                    model,
                    language,
                ),
                None => SttResult::fail("OpenAI STT benötigt OPENAI_API_KEY.", Some("openai".into())),
            },
            "groq" => match resolve_stt_key(stt_config, "groq", "GROQ_API_KEY", "_groq_api_key") {
                Some(k) => transcribe_cloud_multipart(
                    "groq",
                    "https://api.groq.com/openai/v1/audio/transcriptions",
                    ("Authorization", format!("Bearer {k}")),
                    "whisper-large-v3-turbo",
                    file_path,
                    model,
                    language,
                ),
                None => SttResult::fail("Groq STT benötigt GROQ_API_KEY.", Some("groq".into())),
            },
            "elevenlabs" => {
                match resolve_stt_key(stt_config, "elevenlabs", "ELEVENLABS_API_KEY", "_elevenlabs_api_key") {
                    Some(k) => transcribe_cloud_multipart(
                        "elevenlabs",
                        "https://api.elevenlabs.io/v1/speech-to-text",
                        ("xi-api-key", k),
                        "scribe_v1",
                        file_path,
                        model,
                        language,
                    ),
                    None => SttResult::fail(
                        "ElevenLabs STT benötigt ELEVENLABS_API_KEY.",
                        Some("elevenlabs".into()),
                    ),
                }
            }
            _ => transcribe_local_whisper(file_path, model, language, stt_config),
        }
    }
}

/// Registry-only lookup for the tool/handler path (same precedence rules as [`tts_registry_lookup`]).
pub fn stt_registry_lookup(provider_name: Option<&str>) -> Option<Arc<dyn SttProvider>> {
    let name = provider_name?.trim().to_lowercase();
    if name.is_empty() || BUILTIN_STT_PROVIDERS.contains(&name.as_str()) {
        return None;
    }
    stt_registry().get(&name)
}

// ── Sentence chunking (upstream tools/tts_streaming.py::SentenceChunker) ──────────────────

/// Upstream `THINK_TAG_NAMES` (agent/think_scrubber.py): the one canonical reasoning-tag list.
const THINK_TAG_NAMES: [&str; 9] = [
    "think",
    "thinking",
    "reasoning",
    "thought",
    "REASONING_SCRATCHPAD",
    "思考",
    "反思",
    "推理",
    "推敲",
];

fn think_block_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Upstream: <name[\s>].*?</name> (case-insensitive, DOTALL) with a backreference. The Rust
        // `regex` crate has no backreferences — expand the 9 fixed tag names into per-name pairs
        // (semantically identical for this closed set).
        let alts: Vec<String> = THINK_TAG_NAMES
            .iter()
            .map(|n| format!(r#"<{}[\s>].*?</{}>"#, regex::escape(n), regex::escape(n)))
            .collect();
        Regex::new(&format!("(?is)(?:{})", alts.join("|"))).expect("think block regex")
    })
}

fn think_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Upstream: <name(?=[\s>]|$) (case-insensitive). The Rust `regex` crate has no lookahead —
        // match the following char directly (equivalent: Python's `$`-before-final-newline is
        // covered by \s, since a newline IS whitespace).
        let alts: Vec<String> = THINK_TAG_NAMES
            .iter()
            .map(|n| format!(r#"<{}(?:[\s>]|$)"#, regex::escape(n)))
            .collect();
        Regex::new(&format!("(?i)(?:{})", alts.join("|"))).expect("think open regex")
    })
}

/// True when *buf* contains an opened-but-unclosed reasoning tag.
pub fn has_open_think_block(buf: &str) -> bool {
    think_open_re().is_match(buf)
}

/// Upstream `SENTENCE_BOUNDARY_RE` = `(?<=[.!?])(?:\s|\n)|(\n\n)` — manual scan (the Rust `regex`
/// crate has no lookbehind): a boundary ends after the single whitespace char following `.!?`, or
/// at a blank line (`\n\n`). Returns `(start, end)` byte offsets of the next boundary at/after *from*.
fn sentence_boundary(buf: &str, from: usize) -> Option<(usize, usize)> {
    let mut offsets = vec![0usize];
    for c in buf.chars() {
        offsets.push(offsets[offsets.len() - 1] + c.len_utf8());
    }
    let n = offsets.len() - 1; // char count
    let mut i = from.min(n);
    while i < n {
        let b = offsets[i];
        if buf[b..].starts_with("\n\n") {
            return Some((b, b + 2));
        }
        if matches!(buf.as_bytes()[b], b'.' | b'!' | b'?') && i + 1 < n {
            let next = buf[offsets[i + 1]..].chars().next().unwrap();
            if next.is_whitespace() {
                return Some((b, offsets[i + 2])); // boundary ends after ONE whitespace char (upstream m.end())
            }
        }
        i += 1;
    }
    None
}

/// Upstream `SentenceChunker`: incremental sentence cutter for LLM token deltas. Strips think
/// blocks (even split across deltas) and merges fragments shorter than *min_len* into the
/// following sentence. Shared by every speak-stream surface so speech is cut identically.
#[derive(Debug)]
pub struct SentenceChunker {
    pub min_len: usize,
    /// Upstream `buf` — exposed for the idle-flush logic (speak-stream producer).
    pub buf: String,
}

impl SentenceChunker {
    /// Upstream `from_config`: honours `tts.streaming.min_len` (default 20; floor 1 — 0 would emit
    /// every boundary). Non-numeric values fall back to the default.
    pub fn from_config(tts_config: &Value) -> Self {
        let raw = tts_config
            .get("streaming")
            .and_then(|s| s.get("min_len"))
            .map(|v| {
                v.as_f64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
            });
        // Upstream: any numeric value is floored at 1 (min_len=0 → 1); only missing/non-numeric
        // falls back to the default 20.
        let min_len = match raw {
            Some(Some(v)) if v.is_finite() => (v as usize).max(1),
            _ => 20,
        };
        Self::new(min_len)
    }

    pub fn new(min_len: usize) -> Self {
        Self {
            min_len: min_len.max(1),
            buf: String::new(),
        }
    }

    /// Upstream `feed`: absorb *delta*; return every complete sentence now ready to speak.
    pub fn feed(&mut self, delta: &str) -> Vec<String> {
        self.buf.push_str(delta);
        let stripped = think_block_re().replace_all(&self.buf, "").to_string();
        self.buf = stripped;
        if has_open_think_block(&self.buf) {
            return Vec::new(); // open think tag — the closing tag may arrive in a later delta
        }
        let mut out: Vec<String> = Vec::new();
        let mut from = 0usize; // byte offset (upstream `start`)
        while let Some((_bstart, bend)) = sentence_boundary(&self.buf, from) {
            // Upstream: len(head.strip()) in code points.
            if self.buf[..bend].trim().chars().count() < self.min_len {
                from = bend; // skip boundaries that would leave the head too short
                continue;
            }
            out.push(self.buf[..bend].to_string());
            self.buf = self.buf[bend..].to_string();
            from = 0;
        }
        out
    }

    /// Upstream `flush`: drain the tail (end-of-text or long-idle flush).
    pub fn flush(&mut self) -> Vec<String> {
        let mut tail = think_block_re().replace_all(&self.buf, "").to_string();
        self.buf.clear();
        if let Some(open) = think_open_re().find(&tail) {
            tail.truncate(open.start()); // unterminated reasoning block: never speak it
        }
        let tail = tail.trim().to_string();
        if tail.is_empty() {
            Vec::new()
        } else {
            vec![tail]
        }
    }
}

/// Upstream `SENTENCE_BOUNDARY_RE.split` semantics: split *text* into sentences at the same
/// boundaries [`SentenceChunker`] cuts on (the whitespace after `.!?`, blank lines); empty
/// pieces are dropped. Shared by every speak-stream surface so reflow matches chunking.
pub fn split_sentences(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some((_bstart, bend)) = sentence_boundary(rest, 0) {
        let piece = rest[..bend].trim().to_string();
        if !piece.is_empty() {
            out.push(piece);
        }
        rest = &rest[bend..];
    }
    let tail = rest.trim().to_string();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

// ── Streaming TTS (upstream tools/tts_streaming.py) ───────────────────────────────────────

/// Upstream `_PROVIDER_PRIORITY` for `tts.streaming.provider: auto` — best chunked latency/quality
/// first. Deliberately hard-coded; edge is absent (no chunked-PCM API).
pub const STREAMING_PROVIDER_PRIORITY: [&str; 4] = ["elevenlabs", "gemini", "openai", "xai"];

/// Upstream `StreamingTTSProvider`: yields raw int16 little-endian mono PCM chunks at
/// *sample_rate* (provisional until the first chunk — upstream semantics).
pub trait PcmStreamer: Send + Sync {
    fn sample_rate(&self) -> u32;
    fn channels(&self) -> u16 {
        1
    }
    /// Upstream `stream(text)` — Err on failure (caller logs and marks synthesis failed).
    fn stream(&self, text: &str) -> Result<Vec<Vec<u8>>, String>;
}

/// A registry TTS provider that opted into raw PCM (`streams_pcm` + `stream_sample_rate`).
pub struct RegistryPcmStreamer {
    provider: Arc<dyn TtsProvider>,
    sample_rate: u32,
}

impl PcmStreamer for RegistryPcmStreamer {
    fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn stream(&self, text: &str) -> Result<Vec<Vec<u8>>, String> {
        self.provider.stream_pcm(text)
    }
}

fn try_registry_streamer(name: &str) -> Option<Arc<dyn PcmStreamer>> {
    let p = tts_registry().get(name)?;
    if !p.streams_pcm() || !p.is_available() {
        return None;
    }
    Some(Arc::new(RegistryPcmStreamer {
        provider: Arc::clone(&p),
        sample_rate: p.stream_sample_rate()?,
    }))
}

/// Upstream `resolve_streaming_provider`: a ready streamer for the configured provider, else None.
/// `tts.streaming.provider` when set: a name pins that exact streamer (None if unusable); `auto`
/// returns the first usable in [`STREAMING_PROVIDER_PRIORITY`]. Otherwise the configured TTS
/// provider — None means "no chunked API": the dispatcher speaks per sentence via the sync path,
/// preserving the user's chosen voice. We never silently swap providers just to get streaming.
pub fn resolve_streaming_provider(tts_config: &Value) -> Option<Arc<dyn PcmStreamer>> {
    let pinned = tts_config
        .get("streaming")
        .and_then(|s| s.get("provider"))
        .and_then(|v| v.as_str())
        .map(normalize_key)
        .filter(|p| !p.is_empty());
    match pinned.as_deref() {
        Some("auto") => STREAMING_PROVIDER_PRIORITY
            .iter()
            .find_map(|n| try_registry_streamer(n)),
        _ => {
            let name = pinned.unwrap_or_else(|| configured_tts_provider_name(tts_config));
            try_registry_streamer(&name)
        }
    }
}

// ── Config assembly (fork flat keys → upstream sections) ──────────────────────────────────

fn typed_leaf(value: &str) -> Value {
    let v = value.trim();
    if v == "true" {
        return json!(true);
    }
    if v == "false" {
        return json!(false);
    }
    if let Ok(n) = v.parse::<i64>() {
        return json!(n);
    }
    if let Ok(f) = v.parse::<f64>() {
        return json!(f);
    }
    json!(value)
}

fn insert_nested(root: &mut serde_json::Map<String, Value>, segments: &[&str], value: &str) {
    if segments.len() == 1 {
        root.insert(segments[0].to_string(), typed_leaf(value));
        return;
    }
    let next = root
        .entry(segments[0].to_string())
        .or_insert_with(|| json!({}));
    if !next.is_object() {
        *next = json!({}); // a leaf shadowing a section is replaced (documented)
    }
    insert_nested(
        next.as_object_mut().expect("object ensured"),
        &segments[1..],
        value,
    );
}

/// Fold the fork's flat config keys (`tts.provider`, `stt.local.device`, …) under *prefix* into
/// the nested section Value that upstream modules consume. Leaf strings are typed when
/// unambiguous ("true"/"false" → bool, numeric → number), mirroring YAML typing in config.yaml.
pub fn fold_section(configs: &HashMap<String, String>, prefix: &str) -> Value {
    let mut root = serde_json::Map::new();
    for (key, value) in configs {
        let Some(rest) = key.strip_prefix(prefix) else {
            continue;
        };
        let rest = rest.trim_start_matches('.');
        if rest.is_empty() {
            continue;
        }
        let segments: Vec<&str> = rest.split('.').collect();
        insert_nested(&mut root, &segments, value);
    }
    Value::Object(root)
}

/// The `tts` config section from flat StateDb keys ({} when nothing is configured).
pub fn tts_section(configs: &HashMap<String, String>) -> Value {
    fold_section(configs, "tts.")
}

/// The `stt` config section from flat StateDb keys ({} when nothing is configured).
pub fn stt_section(configs: &HashMap<String, String>) -> Value {
    fold_section(configs, "stt.")
}

// ── Audio file helpers (upstream audio.py::_wav_s16le_mono / _ffmpeg_s16le_mono) ───────────

/// Upstream `_wav_s16le_mono`: decode a 16-bit mono PCM WAV to raw bytes + rate. None when the
/// file is not a valid s16le mono WAV (upstream returns empty → falls through to ffmpeg).
pub fn wav_s16le_mono(path: &Path) -> Option<(Vec<u8>, u32)> {
    let data = std::fs::read(path).ok()?;
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return None;
    }
    let mut pos = 12usize;
    let (mut rate, mut channels, mut bits) = (0u32, 0u16, 0u16);
    let mut data_chunk: Option<&[u8]> = None;
    while pos + 8 <= data.len() {
        let id = String::from_utf8_lossy(&data[pos..pos + 4]).into_owned();
        let size = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let body_start = pos + 8;
        if body_start > data.len() {
            break;
        }
        let body_end = (body_start + size).min(data.len());
        match id.as_str() {
            "fmt " => {
                let b = &data[body_start..body_end];
                if b.len() >= 16 {
                    let audio_format = u16::from_le_bytes([b[0], b[1]]);
                    channels = u16::from_le_bytes([b[2], b[3]]);
                    rate = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                    bits = u16::from_le_bytes([b[14], b[15]]);
                    if audio_format != 1 {
                        return None; // non-PCM WAV → not s16le (upstream wave module would fail)
                    }
                }
            }
            "data" => data_chunk = Some(&data[body_start..body_end]),
            _ => {}
        }
        pos = body_end + size % 2; // chunks are word-aligned
    }
    let pcm = data_chunk?;
    if channels != 1 || bits != 16 || rate == 0 {
        return None;
    }
    Some((pcm.to_vec(), rate))
}

/// Write a minimal valid 16-bit mono PCM WAV (test helper + fallback path).
pub fn write_wav_s16le(path: &Path, sample_rate: u32, samples: &[i16]) -> std::io::Result<()> {
    let data_len = samples.len() * 2;
    let mut buf = Vec::with_capacity(44 + data_len);
    buf.extend_from_slice(b"RIFF");
    buf.extend_from_slice(&(36u32 + data_len as u32).to_le_bytes());
    buf.extend_from_slice(b"WAVEfmt ");
    buf.extend_from_slice(&16u32.to_le_bytes()); // fmt chunk size
    buf.extend_from_slice(&1u16.to_le_bytes()); // PCM
    buf.extend_from_slice(&1u16.to_le_bytes()); // mono
    buf.extend_from_slice(&sample_rate.to_le_bytes());
    buf.extend_from_slice(&(sample_rate.saturating_mul(2)).to_le_bytes()); // byte rate
    buf.extend_from_slice(&2u16.to_le_bytes()); // block align
    buf.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    buf.extend_from_slice(b"data");
    buf.extend_from_slice(&(data_len as u32).to_le_bytes());
    for s in samples {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    std::fs::write(path, buf)
}

fn which_ffmpeg() -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(if cfg!(windows) {
            "ffmpeg.exe"
        } else {
            "ffmpeg"
        });
        if cand.is_file() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

/// Upstream `_ffmpeg_s16le_mono`: decode any audio to 24 kHz mono s16le via ffmpeg. None when
/// ffmpeg is absent, exceeds the 60s wall-clock timeout or 64 MiB PCM cap, or fails.
pub fn ffmpeg_s16le_mono(path: &Path) -> Option<(Vec<u8>, u32)> {
    use std::io::Read;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const FFMPEG_TIMEOUT: Duration = Duration::from_secs(60);
    const FFMPEG_MAX_PCM_BYTES: usize = 64 * 1024 * 1024;

    let ffmpeg = which_ffmpeg()?;
    let mut child = std::process::Command::new(&ffmpeg)
        .args([
            "-i",
            &path.to_string_lossy(),
            "-f",
            "s16le",
            "-ac",
            "1",
            "-ar",
            "24000",
            "-loglevel",
            "error",
            "pipe:1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let exceeded = Arc::new(AtomicBool::new(false));
    let exceeded_reader = Arc::clone(&exceeded);
    let reader_handle = std::thread::spawn(move || {
        let mut pcm = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if pcm.len().saturating_add(n) > FFMPEG_MAX_PCM_BYTES {
                        exceeded_reader.store(true, Ordering::Relaxed);
                        break;
                    }
                    pcm.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        pcm
    });

    let started = Instant::now();
    let status = loop {
        if exceeded.load(Ordering::Relaxed) || started.elapsed() >= FFMPEG_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_handle.join();
            return None;
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                return None;
            }
        }
    };

    let pcm = reader_handle.join().ok()?;
    if exceeded.load(Ordering::Relaxed) || !status.success() || pcm.is_empty() {
        return None;
    }
    Some((pcm, 24000))
}

/// Upstream `_audio_file_to_pcm`: WAV via the stdlib path, anything else via ffmpeg.
pub fn audio_file_to_pcm(path: &Path) -> Option<(Vec<u8>, u32)> {
    wav_s16le_mono(path).or_else(|| ffmpeg_s16le_mono(path))
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal TTS provider that writes a real WAV file (registry roundtrip target).
    struct FileTtsMock {
        name: String,
    }

    impl TtsProvider for FileTtsMock {
        fn name(&self) -> &str {
            &self.name
        }
        fn is_available(&self) -> bool {
            true
        }
        fn synthesize(&self, text: &str, base_path: &Path) -> Result<String, String> {
            let out = base_path.with_extension("wav");
            let samples: Vec<i16> = text.bytes().map(|b| b as i16).collect();
            write_wav_s16le(&out, 24000, &samples).map_err(|e| e.to_string())?;
            Ok(out.to_string_lossy().into_owned())
        }
    }

    /// TTS registry: built-in names are reserved; keys are case-insensitive.
    #[test]
    fn tts_registry_reserves_builtins_and_normalizes_keys() {
        let reg = TtsRegistry::default();
        assert!(
            reg.register("edge", Arc::new(FileTtsMock { name: "x".into() }))
                .is_err()
        );
        assert!(
            reg.register("openai", Arc::new(FileTtsMock { name: "y".into() }))
                .is_err()
        );

        reg.register(
            "MyEngine",
            Arc::new(FileTtsMock {
                name: "myengine".into(),
            }),
        )
        .unwrap();
        assert!(reg.get("myengine").is_some());
        assert!(reg.get("  MYENGINE ").is_some()); // whitespace-tolerant, like upstream lower_key
        assert_eq!(reg.names(), vec!["myengine"]);
    }

    /// Dispatch: a command provider entry wins over a same-named plugin registration.
    #[test]
    fn resolve_tts_provider_command_wins_over_plugin() {
        let dir = std::env::temp_dir().join(format!("audio_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        tts_registry()
            .register(
                "cmdwins",
                Arc::new(FileTtsMock {
                    name: "cmdwins".into(),
                }),
            )
            .unwrap();

        let tts_config = json!({
            "provider": "cmdwins",
            "providers": {
                "cmdwins": {
                    "type": "command",
                    "command": if std::env::consts::OS == "windows" {
                        "copy /Y {input_path} {output_path}".to_string()
                    } else {
                        "cp {input_path} {output_path}".to_string()
                    },
                    "format": "mp3",
                }
            }
        });

        let provider = resolve_tts_provider(&tts_config);
        // The command provider must win: synthesizing runs the shell command, not the mock.
        let out = dir.join("speech.mp3");
        let res = provider.synthesize("Hallo", &out.with_extension(""));
        assert!(res.is_ok(), "command provider should run: {res:?}");

        // And the tool handler end-to-end (registry lookup must NOT bypass the command entry).
        let out_json =
            crate::tts::run_text_to_speech(&json!({ "text": "Hallo Welt" }), None, &tts_config);
        let v: Value = serde_json::from_str(&out_json).unwrap();
        assert_eq!(v["success"], true, "{out_json}");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Dispatch: built-in names short-circuit to the active seam (never a plugin lookup).
    #[test]
    fn resolve_tts_provider_builtin_falls_to_seam() {
        let provider = resolve_tts_provider(&json!({ "provider": "edge" }));
        assert_eq!(provider.name(), active_tts_provider().name());

        // "nous" maps to the openai path (upstream NOUS_MANAGED_PROVIDER).
        assert_eq!(
            configured_tts_provider_name(&json!({ "provider": "Nous" })),
            "openai"
        );
        assert_eq!(configured_tts_provider_name(&json!({})), "edge");
    }

    /// Registry lookup skips built-in names, empty names and unknown providers.
    #[test]
    fn tts_registry_lookup_rules() {
        assert!(tts_registry_lookup(None).is_none());
        assert!(tts_registry_lookup(Some("")).is_none());
        assert!(tts_registry_lookup(Some("edge")).is_none()); // built-in reserved
        assert!(tts_registry_lookup(Some("definitely_not_registered_xyz")).is_none());

        tts_registry()
            .register(
                "lookup_probe",
                Arc::new(FileTtsMock {
                    name: "lookup_probe".into(),
                }),
            )
            .unwrap();
        assert!(tts_registry_lookup(Some("LOOKUP_PROBE")).is_some());
    }

    /// STT registry: built-in names are reserved; case-insensitive lookup.
    #[test]
    fn stt_registry_reserves_builtins() {
        struct DummyStt;
        impl SttProvider for DummyStt {
            fn name(&self) -> &str {
                "dummy"
            }
            fn is_available(&self) -> bool {
                true
            }
            fn transcribe(&self, _p: &Path, _m: Option<&str>, _l: Option<&str>) -> SttResult {
                SttResult::ok("x", "dummy")
            }
        }

        let reg = SttRegistry::default();
        assert!(reg.register("local", Arc::new(DummyStt)).is_err());
        assert!(reg.register("groq", Arc::new(DummyStt)).is_err());
        reg.register("MyStt", Arc::new(DummyStt)).unwrap();
        assert!(reg.get("mystt").is_some());

        // Global registry: built-in lookup never returns a provider.
        assert!(stt_registry_lookup(Some("openai")).is_none());
    }

    /// STT dispatch: command providers run for real; disabled/none configs resolve to None.
    #[test]
    fn resolve_stt_provider_command_and_gates() {
        let stt_config = json!({
            "provider": "cmdstt",
            "providers": {
                "cmdstt": {
                    "type": "command",
                    "command": if std::env::consts::OS == "windows" {
                        // Literal template — `{output_path}` is a placeholder, not Rust interpolation.
                        "echo Hallo Welt>{output_path}".to_string()
                    } else {
                        "printf 'Hallo Welt' > {output_path}".to_string()
                    },
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("audio_stt_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let audio = dir.join("recording.wav");
        write_wav_s16le(&audio, 16000, &[0i16; 32]).unwrap();

        let provider = resolve_stt_provider(&stt_config).expect("command STT provider resolves");
        assert_eq!(provider.name(), "cmdstt");
        let result = provider.transcribe(&audio, None, None);
        assert!(result.success, "{:?}", result.to_value());
        assert_eq!(result.transcript.trim(), "Hallo Welt");

        // Gates: stt.enabled=false and explicit "none" disable.
        assert!(resolve_stt_provider(&json!({ "enabled": false, "provider": "cmdstt", "providers": stt_config["providers"] })).is_none());
        assert!(resolve_stt_provider(&json!({ "provider": "none" })).is_none());
        // Built-in names are unimplemented in the fork → None (documented deviation).
        assert!(resolve_stt_provider(&json!({ "provider": "local" })).is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    /// SentenceChunker: min_len merging, boundary semantics and think-block stripping.
    #[test]
    fn sentence_chunker_feed_and_flush() {
        let mut c = SentenceChunker::new(10);
        // "Hello world." (12 stripped chars ≥ 10) emits at the first boundary; the tail needs flush().
        assert_eq!(
            c.feed("Hello world. Second sentence here."),
            vec!["Hello world. ".to_string()]
        );
        // Upstream flush(): only .strip() (whitespace) — the trailing period stays.
        assert_eq!(c.flush(), vec!["Second sentence here.".to_string()]);

        // Short heads merge into the following sentence (min_len).
        let mut c = SentenceChunker::new(20);
        assert_eq!(
            c.feed("Hi. A much longer sentence follows now."),
            Vec::<String>::new()
        );
        assert_eq!(
            c.flush(),
            vec!["Hi. A much longer sentence follows now.".to_string()]
        );

        // Think blocks are stripped even when split across deltas; open tags hold output.
        let mut c = SentenceChunker::new(5);
        assert!(c.feed("Before <th").is_empty());
        assert!(
            c.feed("ink>secret</think> after. More text follows now.")
                .iter()
                .any(|s| s == "Before  after. ")
        );
        assert!(!c.buf.contains("secret"));

        // Unterminated think block at flush: never spoken.
        let mut c = SentenceChunker::new(5);
        c.feed("Spoken part here. <thinking>hidden");
        assert_eq!(c.flush(), vec!["Spoken part here.".to_string()]);
    }

    /// from_config honours tts.streaming.min_len (default 20, floor 1).
    #[test]
    fn sentence_chunker_from_config() {
        assert_eq!(
            SentenceChunker::from_config(&json!({ "streaming": { "min_len": 5 } })).min_len,
            5
        );
        assert_eq!(SentenceChunker::from_config(&json!({})).min_len, 20);
        assert_eq!(
            SentenceChunker::from_config(&json!({ "streaming": { "min_len": 0 } })).min_len,
            1
        );
        assert_eq!(
            SentenceChunker::from_config(&json!({ "streaming": { "min_len": "abc" } })).min_len,
            20
        );
    }

    /// Streaming resolution: pinned names and `auto` priority; non-PCM providers never stream.
    #[test]
    fn resolve_streaming_provider_rules() {
        struct PcmMock {
            name: String,
        }
        impl TtsProvider for PcmMock {
            fn name(&self) -> &str {
                &self.name
            }
            fn is_available(&self) -> bool {
                true
            }
            fn synthesize(&self, _t: &str, _p: &Path) -> Result<String, String> {
                Err("no file path".into())
            }
            fn streams_pcm(&self) -> bool {
                true
            }
            fn stream_sample_rate(&self) -> Option<u32> {
                Some(24000)
            }
            fn stream_pcm(&self, text: &str) -> Result<Vec<Vec<u8>>, String> {
                Ok(vec![vec![text.len() as u8]])
            }
        }

        tts_registry()
            .register(
                "pcm_probe",
                Arc::new(PcmMock {
                    name: "pcm_probe".into(),
                }),
            )
            .unwrap();

        // Pinned to a registered PCM provider → streamer.
        let s = resolve_streaming_provider(&json!({ "streaming": { "provider": "PCM_PROBE" } }));
        assert!(s.is_some());
        assert_eq!(s.unwrap().sample_rate(), 24000);

        // Configured provider name (no pin) → same streamer.
        let s = resolve_streaming_provider(&json!({ "provider": "pcm_probe" }));
        assert!(s.is_some());

        // `auto` walks the priority list — nothing registered there, and the configured
        // non-priority provider is not substituted (upstream: never silently swap voices).
        assert!(
            resolve_streaming_provider(
                &json!({ "provider": "pcm_probe", "streaming": { "provider": "auto" } })
            )
            .is_none()
        );

        // Built-in names are reserved → no streamer.
        assert!(resolve_streaming_provider(&json!({ "provider": "elevenlabs" })).is_none());
    }

    /// WAV roundtrip: write_wav_s16le → wav_s16le_mono; non-WAV input → None.
    #[test]
    fn wav_roundtrip() {
        let dir = std::env::temp_dir().join(format!("audio_wav_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let path = dir.join("t.wav");
        let samples: Vec<i16> = (0..100).map(|i| i as i16 * 3).collect();
        write_wav_s16le(&path, 24000, &samples).unwrap();
        let (pcm, rate) = wav_s16le_mono(&path).expect("valid s16le mono WAV decodes");
        assert_eq!(rate, 24000);
        let decoded: Vec<i16> = pcm
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(decoded, samples);

        // Non-WAV bytes → None (falls through to ffmpeg upstream; here just None).
        let bad = dir.join("bad.wav");
        std::fs::write(&bad, b"not a wav file at all").unwrap();
        assert!(wav_s16le_mono(&bad).is_none());

        // Stereo WAV → None (upstream requires mono s16le).
        let stereo = dir.join("stereo.wav");
        write_wav_s16le(&stereo, 24000, &samples).unwrap();
        let mut bytes = std::fs::read(&stereo).unwrap();
        bytes[22] = 2; // channels = 2
        std::fs::write(&stereo, &bytes).unwrap();
        assert!(wav_s16le_mono(&stereo).is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    /// fold_section: flat dotted keys → nested section with typed leaves.
    #[test]
    fn fold_section_typed_leaves() {
        let mut configs = HashMap::new();
        configs.insert("tts.provider".to_string(), "edge".to_string());
        configs.insert("tts.speed".to_string(), "1.5".to_string());
        configs.insert("tts.streaming.min_len".to_string(), "7".to_string());
        configs.insert("stt.enabled".to_string(), "true".to_string());
        configs.insert(
            "stt.providers.myengine.command".to_string(),
            "piper -f {output_path}".to_string(),
        );
        configs.insert("unrelated.key".to_string(), "x".to_string());

        let tts = fold_section(&configs, "tts.");
        assert_eq!(tts["provider"], "edge");
        assert_eq!(tts["speed"], 1.5);
        assert_eq!(tts["streaming"]["min_len"], 7);

        let stt = fold_section(&configs, "stt.");
        assert_eq!(stt["enabled"], true);
        assert_eq!(
            stt["providers"]["myengine"]["command"],
            "piper -f {output_path}"
        );
    }

    /// SttResult envelope shape (upstream _ok_result/_error_result).
    #[test]
    fn stt_result_envelope() {
        let ok = SttResult::ok("Hallo", "mock");
        assert_eq!(
            ok.to_value(),
            json!({ "success": true, "transcript": "Hallo", "provider": "mock" })
        );

        let err = SttResult::fail("boom", Some("mock".into()));
        assert!(!err.success);
        assert_eq!(err.transcript, "");
        assert_eq!(err.to_value()["error"], "boom");
    }

    #[test]
    fn builtin_whisper_stt_roundtrip_with_tts_wav() {
        let dir = std::env::temp_dir().join(format!("hermes_whisper_rt_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let stt = BuiltinSttProvider;
        let has_whisper_venv = std::env::var("HERMES_WHISPER_PYTHON")
            .ok()
            .is_some_and(|p| Path::new(p.trim()).is_file())
            || crate::tts::hermes_venv_tool_candidates(if cfg!(windows) { "python" } else { "python3" })
                .into_iter()
                .any(|p| p.is_file());
        if cfg!(windows) && has_whisper_venv {
            let wav = crate::tts::BuiltinTtsProvider
                .synthesize_with_config(
                    "Hallo Welt, Whisper Test.",
                    &dir.join("speech"),
                    &json!({ "provider": "windows" }),
                )
                .expect("Windows SAPI TTS wav");
            let res = stt.transcribe_with_config(
                Path::new(&wav),
                Some("base"),
                Some("de"),
                &json!({ "provider": "local" }),
            );
            assert!(res.success, "Whisper STT failed: {:?}", res.error);
            let lower = res.transcript.to_lowercase();
            assert!(
                lower.contains("hallo") || lower.contains("welt") || lower.contains("test"),
                "unexpected Whisper transcript: {:?}",
                res.transcript
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_local_whisper_snapshot_and_venv_candidates_honor_hermes_home() {
        let _guard = crate::tts::VOICE_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_home = std::env::var_os("RUSTY_HERMES_HOME");
        let tmp = std::env::temp_dir().join(format!("hermes_audio_venv_{}", uuid::Uuid::new_v4()));
        let snap = tmp
            .join("models")
            .join("whisper")
            .join("models--Systran--faster-whisper-base")
            .join("snapshots")
            .join("rev1");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("model.bin"), b"dummy").unwrap();
        let venv_py = if cfg!(windows) {
            tmp.join("venv").join("Scripts").join("python.exe")
        } else {
            tmp.join("venv").join("bin").join("python3")
        };
        std::fs::create_dir_all(venv_py.parent().unwrap()).unwrap();
        std::fs::write(&venv_py, b"").unwrap();

        unsafe { std::env::set_var("RUSTY_HERMES_HOME", &tmp) };
        let found_snap = find_local_whisper_snapshot("base").expect("snapshot under models/whisper");
        assert_eq!(found_snap, snap);
        let py_cands = whisper_python_candidates(&Value::Null);
        assert!(py_cands.contains(&venv_py), "cands: {py_cands:?}");

        unsafe {
            match old_home {
                Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
                None => std::env::remove_var("RUSTY_HERMES_HOME"),
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
