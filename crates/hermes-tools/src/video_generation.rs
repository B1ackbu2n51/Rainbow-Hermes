//! WP-1.3a: Video generation suites — port of upstream `tools/video_generation_tool.py` and
//! `tools/xai_video_tools.py`.
//!
//! Upstream parity (what is ported):
//! - The static `VIDEO_GENERATE_SCHEMA` (prompt required; duration/aspect_ratio/resolution with
//!   the enum hints and defaults from `agent/video_gen_provider.py`) and the dynamic schema
//!   builder (`_build_dynamic_video_schema`: capability-gated args advertised only when honored).
//! - Handler ordering: coercion BEFORE validation, prompt-required check, the
//!   text/image/reference-to-video-only guard (edit/extend rejected with a pointer to the
//!   provider-specific tools), missing-provider errors, and the uniform `error_response` dict.
//! - The xAI Imagine edit/extend pair (`xai_video_edit`, `xai_video_extend`) with their exact
//!   schemas, arg validation (public-HTTPS-only video_url) and the not-configured error path.
//!
//! Documented deviations (fork constraints):
//! - Provider discovery (plugin registry), source-image confinement and config-file reads are
//!   provider plumbing — they live behind the [`VideoGenProvider`] / [`XaiVideoBackend`] seams.
//!   The default backends are documented not-available stubs returning clear German errors in
//!   the upstream JSON shapes; they NEVER fake success.

use serde_json::{Value, json};
use std::sync::{Arc, Mutex, OnceLock};

/// Upstream `agent/video_gen_provider.py` constants (enum hints; providers clamp).
pub const COMMON_ASPECT_RATIOS: [&str; 8] =
    ["16:9", "9:16", "1:1", "4:3", "3:4", "3:2", "2:3", "21:9"];
pub const DEFAULT_ASPECT_RATIO: &str = "16:9";
pub const COMMON_RESOLUTIONS: [&str; 5] = ["480p", "540p", "720p", "768p", "1080p"];
pub const DEFAULT_RESOLUTION: &str = "720p";

/// Upstream `agent/video_gen_provider.py::error_response` — the uniform error dict.
pub fn video_error_response(
    error: &str,
    error_type: &str,
    provider: &str,
    model: &str,
    prompt: &str,
) -> Value {
    json!({
        "success": false,
        "video": Value::Null,
        "error": error,
        "error_type": error_type,
        "model": model,
        "prompt": prompt,
        "aspect_ratio": "",
        "provider": provider
    })
}

/// Upstream `tools/registry.py::tool_error`: `{"error": "<message>"}` with bounded text.
pub fn tool_error(message: &str) -> String {
    let mut msg = message.to_string();
    if msg.len() > 2000 {
        let cut = msg.floor_char_boundary(2000);
        msg.truncate(cut);
    }
    json!({"error": msg}).to_string()
}

// ── Coercion helpers (upstream _coerce_int / _coerce_bool / _normalize_reference_images) ──

const BOOL_WORDS: [(&str, bool); 8] = [
    ("true", true),
    ("1", true),
    ("yes", true),
    ("on", true),
    ("false", false),
    ("0", false),
    ("no", false),
    ("off", false),
];

/// Upstream `video_generation_tool._coerce_int`: None for null/empty, else int(value).
pub fn coerce_int(v: &Value) -> Option<i64> {
    if v.is_null() || (v.is_string() && v.as_str().unwrap_or("").is_empty()) {
        return None;
    }
    v.as_i64()
}

/// Upstream `xai_video_tools._coerce_int`: bools are REJECTED so duration=true never becomes 1.
pub fn xai_coerce_int(v: &Value) -> Option<i64> {
    if v.is_null() || v.is_boolean() {
        return None;
    }
    v.as_i64()
}

/// Upstream `_coerce_bool`: bools pass through, strings match the BOOL_WORDS table.
pub fn coerce_bool(v: &Value) -> Option<bool> {
    if let Some(b) = v.as_bool() {
        return Some(b);
    }
    v.as_str().and_then(|s| {
        BOOL_WORDS
            .iter()
            .find(|(w, _)| *w == s.trim().to_lowercase())
            .map(|(_, b)| *b)
    })
}

/// Upstream `_normalize_reference_images`: string → single-item list; non-lists → None.
pub fn normalize_reference_images(v: &Value) -> Option<Vec<String>> {
    let items: Vec<&Value> = if v.is_string() {
        vec![v]
    } else {
        let a = v.as_array()?;
        a.iter().collect()
    };
    let out: Vec<String> = items
        .iter()
        .filter_map(|i| i.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if out.is_empty() { None } else { Some(out) }
}

// ── Provider seams ────────────────────────────────────────────────────────────────────────

/// A backend that can generate videos (upstream: xAI, FAL, OpenRouter, DeepInfra plugins).
pub trait VideoGenProvider: Send + Sync {
    fn name(&self) -> &str;

    /// Upstream `provider.is_available()`.
    fn is_available(&self) -> bool;

    /// Upstream `provider.default_model()` (config value wins when set — the fork has no
    /// config file yet, so this is the only source).
    fn default_model(&self) -> String {
        String::new()
    }

    /// Upstream `provider.capabilities()`: supports_negative_prompt / supports_audio /
    /// supports_seed / supports_upscale flags. Empty object when unknown.
    fn capabilities(&self) -> Value {
        json!({})
    }

    /// Upstream `provider.generate(prompt=..., **kwargs)` — kwargs carry model, image_url,
    /// reference_image_urls and the coerced optional args (None entries dropped). Returns the
    /// upstream result dict (`{"success": true, "video": <url-or-path>, ...}`); Err is a raised
    /// exception message.
    fn generate(&self, prompt: &str, kwargs: &Value) -> Result<Value, String>;
}

/// Default backend: documented not-available stub (German error, upstream JSON shape).
#[derive(Default)]
pub struct NotAvailableVideoGenProvider;

impl VideoGenProvider for NotAvailableVideoGenProvider {
    fn name(&self) -> &str {
        "not-available"
    }
    fn is_available(&self) -> bool {
        false
    }
    fn generate(&self, _prompt: &str, _kwargs: &Value) -> Result<Value, String> {
        Err("Video-Backend nicht verfügbar".to_string())
    }
}

/// Upstream `_missing_provider_error`, adapted to the fork (German).
pub fn missing_provider_error(configured: Option<&str>) -> String {
    match configured {
        Some(name) => video_error_response(
            &format!(
                "video_gen.provider='{name}' ist gesetzt, aber kein Plugin mit diesem Namen \
                 registriert. Führe `hermes plugins list` aus, um installierte Video-Backends zu sehen, \
                 oder wähle eines unter `hermes tools` → Video Generation."
            ),
            "provider_not_registered",
            name,
            "",
            "",
        )
        .to_string(),
        None => video_error_response(
            "Kein Video-Generierungs-Backend konfiguriert. Aktiviere eines unter `hermes tools` \
             → Video Generation (xAI, FAL, OpenRouter oder DeepInfra).",
            "no_provider_configured",
            "",
            "",
            "",
        )
        .to_string(),
    }
}

/// The active video backend seam. Defaults to [`NotAvailableVideoGenProvider`].
static VIDEO_GEN_BACKEND: OnceLock<Mutex<Arc<dyn VideoGenProvider>>> = OnceLock::new();

fn video_backend_slot() -> &'static Mutex<Arc<dyn VideoGenProvider>> {
    VIDEO_GEN_BACKEND.get_or_init(|| Mutex::new(Arc::new(NotAvailableVideoGenProvider)))
}

/// Inject the active video-generation backend (test hook / later WP).
pub fn set_video_gen_provider(provider: Arc<dyn VideoGenProvider>) {
    *video_backend_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = provider;
}

/// The currently active video backend.
pub fn active_video_gen_provider() -> Arc<dyn VideoGenProvider> {
    video_backend_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

// ── xAI Imagine seam (upstream plugins/video_gen/xai.py) ──────────────────────────────────

/// The xAI Imagine edit/extend backend (upstream `run_xai_video_edit` / `run_xai_video_extend`).
pub trait XaiVideoBackend: Send + Sync {
    fn name(&self) -> &str {
        "custom-xai"
    }

    /// Upstream `_configured_for_xai_video()`: video_gen.provider == "xai".
    fn is_configured(&self) -> bool;

    /// Upstream `has_xai_video_credentials()`.
    fn has_credentials(&self) -> bool;

    /// Run an edit; returns the plugin's result dict (upstream JSON shape).
    fn run_edit(&self, prompt: &str, video_url: &str) -> Value;

    /// Run an extend with optional duration in seconds.
    fn run_extend(&self, prompt: &str, video_url: &str, duration: Option<i64>) -> Value;
}

/// Default xAI backend: documented not-available stub (never fakes success).
#[derive(Default)]
pub struct NotAvailableXaiVideoBackend;

impl XaiVideoBackend for NotAvailableXaiVideoBackend {
    fn name(&self) -> &str {
        "not-available"
    }
    fn is_configured(&self) -> bool {
        false
    }
    fn has_credentials(&self) -> bool {
        false
    }
    fn run_edit(&self, _prompt: &str, _video_url: &str) -> Value {
        json!({"success": false, "error": "xAI-Video-Credentials fehlen (XAI_API_KEY nicht gesetzt).", "error_type": "missing_credentials"})
    }
    fn run_extend(&self, _prompt: &str, _video_url: &str, _duration: Option<i64>) -> Value {
        json!({"success": false, "error": "xAI-Video-Credentials fehlen (XAI_API_KEY nicht gesetzt).", "error_type": "missing_credentials"})
    }
}

/// The active xAI backend seam. Defaults to [`NotAvailableXaiVideoBackend`].
static XAI_VIDEO_BACKEND: OnceLock<Mutex<Arc<dyn XaiVideoBackend>>> = OnceLock::new();

fn xai_backend_slot() -> &'static Mutex<Arc<dyn XaiVideoBackend>> {
    XAI_VIDEO_BACKEND.get_or_init(|| Mutex::new(Arc::new(NotAvailableXaiVideoBackend)))
}

/// Inject the active xAI video backend (test hook / later WP).
pub fn set_xai_video_backend(backend: Arc<dyn XaiVideoBackend>) {
    *xai_backend_slot().lock().unwrap_or_else(|e| e.into_inner()) = backend;
}

async fn check_media_api_url(
    raw: &str,
    allow_private: bool,
) -> Result<(String, Option<(String, Vec<std::net::SocketAddr>)>), String> {
    crate::image_generation::check_media_api_url(raw, allow_private)
        .await
        .map_err(|(msg, _)| msg)
}

fn default_video_model_for_provider(provider: &str) -> &'static str {
    match provider.trim().to_ascii_lowercase().as_str() {
        "xai" => "grok-imagine-video",
        "openai" => "sora-2",
        "krea" => "krea-video",
        "fal" => "fal-ai/kling-video/v1.6/standard/text-to-video",
        "runway" => "gen3a_turbo",
        "openrouter" => "google/veo-2",
        "deepinfra" => "wan-ai/Wan2.1-T2V-14B",
        _ => "grok-imagine-video",
    }
}

/// Echtes Multi-Provider-Video-Backend (xAI, FAL, OpenRouter, DeepInfra, Runway, OpenAI, Krea).
#[derive(Debug, Clone, Default)]
pub struct MultiProviderVideoGen {
    pub preferred_provider: Option<String>,
    pub api_key_override: Option<String>,
    pub base_url_override: Option<String>,
    pub allow_private_endpoints: bool,
    pub config_overrides: std::collections::HashMap<String, String>,
}

impl MultiProviderVideoGen {
    pub fn from_env() -> Self {
        Self::default()
    }

    pub fn from_configs(configs: &std::collections::HashMap<String, String>) -> Self {
        let get = |keys: &[&str]| -> Option<String> {
            keys.iter().find_map(|k| {
                configs
                    .get(*k)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
        };
        let allow_private = get(&[
            "video_gen.allow_private_endpoints",
            "video_generation.allow_private_endpoints",
        ])
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true"));
        Self {
            preferred_provider: get(&["video_gen.provider", "video_generation.provider"]),
            api_key_override: get(&["video_gen.api_key", "video_generation.api_key"]),
            base_url_override: get(&["video_gen.base_url", "video_generation.base_url"]),
            allow_private_endpoints: allow_private,
            config_overrides: configs.clone(),
        }
    }

    fn resolve_key(&self, cfg_keys: &[&str], env_key: &str) -> Option<String> {
        if let Some(k) = self
            .api_key_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(k.to_string());
        }
        for k in cfg_keys {
            if let Some(v) = self
                .config_overrides
                .get(*k)
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(v.to_string());
            }
        }
        std::env::var(env_key)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn resolve_provider(&self) -> Option<(String, String, String)> {
        let order: Vec<&str> = match self.preferred_provider.as_deref() {
            Some(p) if !p.trim().is_empty() => vec![p.trim()],
            _ => vec!["xai", "fal", "runway", "openrouter", "deepinfra", "openai", "krea"],
        };
        for pid in order {
            let norm = pid.to_ascii_lowercase();
            let (base, key) = match norm.as_str() {
                "xai" => (
                    "https://api.x.ai",
                    self.resolve_key(
                        &["XAI_API_KEY", "video_gen.xai_api_key", "video_generation.xai_api_key"],
                        "XAI_API_KEY",
                    ),
                ),
                "fal" => (
                    "https://fal.run",
                    self.resolve_key(
                        &["FAL_KEY", "video_gen.fal_api_key", "video_generation.fal_api_key"],
                        "FAL_KEY",
                    ),
                ),
                "runway" => (
                    "https://api.dev.runwayml.com",
                    self.resolve_key(
                        &[
                            "RUNWAY_API_KEY",
                            "video_gen.runway_api_key",
                            "video_generation.runway_api_key",
                        ],
                        "RUNWAY_API_KEY",
                    ),
                ),
                "openrouter" => (
                    "https://openrouter.ai/api",
                    self.resolve_key(
                        &[
                            "OPENROUTER_API_KEY",
                            "video_gen.openrouter_api_key",
                            "video_generation.openrouter_api_key",
                        ],
                        "OPENROUTER_API_KEY",
                    ),
                ),
                "deepinfra" => (
                    "https://api.deepinfra.com",
                    self.resolve_key(
                        &[
                            "DEEPINFRA_API_KEY",
                            "video_gen.deepinfra_api_key",
                            "video_generation.deepinfra_api_key",
                        ],
                        "DEEPINFRA_API_KEY",
                    ),
                ),
                "openai" => (
                    "https://api.openai.com",
                    self.resolve_key(
                        &[
                            "OPENAI_API_KEY",
                            "video_gen.openai_api_key",
                            "video_generation.openai_api_key",
                        ],
                        "OPENAI_API_KEY",
                    ),
                ),
                "krea" => (
                    "https://api.krea.ai",
                    self.resolve_key(
                        &[
                            "KREA_API_KEY",
                            "video_gen.krea_api_key",
                            "video_generation.krea_api_key",
                        ],
                        "KREA_API_KEY",
                    ),
                ),
                _ => continue,
            };
            if let Some(k) = key {
                let eff_base = self
                    .base_url_override
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| base.to_string());
                return Some((norm, eff_base.trim_end_matches('/').to_string(), k));
            }
        }
        None
    }
}

impl VideoGenProvider for MultiProviderVideoGen {
    fn name(&self) -> &str {
        self.preferred_provider.as_deref().unwrap_or("multi-video")
    }

    fn is_available(&self) -> bool {
        self.resolve_provider().is_some()
    }

    fn default_model(&self) -> String {
        if let Some((pid, _, _)) = self.resolve_provider() {
            return default_video_model_for_provider(&pid).to_string();
        }
        if let Some(pref) = self.preferred_provider.as_deref() {
            return default_video_model_for_provider(pref).to_string();
        }
        "grok-imagine-video".to_string()
    }

    fn capabilities(&self) -> Value {
        json!({ "supports_audio": true, "supports_seed": true, "supports_negative_prompt": true })
    }

    fn generate(&self, prompt: &str, kwargs: &Value) -> Result<Value, String> {
        let Some((pid, base, key)) = self.resolve_provider() else {
            return Err("Kein Video-Provider konfiguriert (XAI_API_KEY/FAL_KEY/RUNWAY_API_KEY fehlt)".to_string());
        };
        let prompt_s = prompt.to_string();
        let kw = kwargs.clone();
        let allow_priv = self.allow_private_endpoints;
        let provider_default_model = default_video_model_for_provider(&pid);
        crate::image_generation::run_sync_http(async move {
            let (base, pinned) = check_media_api_url(&base, allow_priv)
                .await
                .map_err(|e| (e, "ssrf".into()))?;
            let client = crate::image_generation::build_pinned_media_client(120, pinned.as_ref())
                .map_err(|e| (e, "client".into()))?;
            let effective_model = match kw["model"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(m) if pid != "xai" && m == "grok-imagine-video" => provider_default_model,
                Some(m) => m,
                None => provider_default_model,
            };
            let (url, auth_hdr, mut payload) = match pid.as_str() {
                "fal" => (
                    format!("{base}/fal-ai/kling-video/v1.6/standard/text-to-video"),
                    format!("Key {key}"),
                    json!({ "prompt": prompt_s }),
                ),
                "runway" => (
                    format!("{base}/v1/image_to_video"),
                    format!("Bearer {key}"),
                    json!({ "model": effective_model, "promptText": prompt_s }),
                ),
                "openai" => {
                    let ar = kw["aspect_ratio"].as_str().unwrap_or("16:9");
                    let res = kw["resolution"].as_str().unwrap_or("720p");
                    let size = match (ar, res) {
                        ("9:16", "1080p") => "1080x1920",
                        ("9:16", _) => "720x1280",
                        ("1:1", _) => "1024x1024",
                        (_, "1080p") => "1920x1080",
                        _ => "1280x720",
                    };
                    let mut obj = json!({
                        "model": effective_model,
                        "prompt": prompt_s,
                        "size": size,
                    });
                    if let Some(d) = kw.get("duration").and_then(Value::as_i64) {
                        obj["seconds"] = json!(d);
                    }
                    if let Some(img) = kw.get("image_url").and_then(Value::as_str) {
                        obj["input_reference"] = json!(img);
                    }
                    (
                        format!("{base}/v1/videos/generations"),
                        format!("Bearer {key}"),
                        obj,
                    )
                }
                "krea" => {
                    let mut obj = json!({
                        "model": effective_model,
                        "prompt": prompt_s,
                    });
                    for k in ["duration", "aspect_ratio", "image_url", "seed"] {
                        if let Some(v) = kw.get(k)
                            && !v.is_null()
                        {
                            obj[k] = v.clone();
                        }
                    }
                    (
                        format!("{base}/v1/videos/generations"),
                        format!("Bearer {key}"),
                        obj,
                    )
                }
                _ => (
                    format!("{base}/v1/videos/generations"),
                    format!("Bearer {key}"),
                    json!({ "model": effective_model, "prompt": prompt_s }),
                ),
            };
            if !matches!(pid.as_str(), "openai" | "krea")
                && let (Some(dst), Some(src)) = (payload.as_object_mut(), kw.as_object())
            {
                for k in ["duration", "aspect_ratio", "resolution", "image_url", "negative_prompt", "seed", "audio"] {
                    if let Some(v) = src.get(k) && !v.is_null() {
                        dst.insert(k.to_string(), v.clone());
                    }
                }
            }
            let resp = client
                .post(&url)
                .header("Authorization", auth_hdr)
                .json(&payload)
                .send()
                .await
                .map_err(|e| (format!("Video-Anfrage fehlgeschlagen: {e}"), "network".into()))?;
            let status = resp.status();
            let v: Value = resp
                .json()
                .await
                .map_err(|e| (format!("Video JSON-Fehler ({status}): {e}"), "parse".into()))?;
            if !status.is_success() {
                return Err((format!("Video-API HTTP {}: {v}", status.as_u16()), "api".into()));
            }
            let video_url = v["video"]["url"]
                .as_str()
                .or_else(|| v["video"].as_str())
                .or_else(|| v["url"].as_str())
                .or_else(|| v["data"][0]["url"].as_str())
                .ok_or_else(|| (format!("Keine Video-URL in Antwort ({v})"), "empty".into()))?;
            Ok(json!({ "success": true, "provider": pid, "video": video_url }))
        })
        .map_err(|(msg, _)| msg)
    }
}

/// Echtes HTTP-Backend für `xai_video_edit` und `xai_video_extend`.
#[derive(Debug, Clone, Default)]
pub struct HttpXaiVideoBackend {
    pub api_key_override: Option<String>,
    pub base_url_override: Option<String>,
    pub allow_private_endpoints: bool,
    pub config_overrides: std::collections::HashMap<String, String>,
}

impl HttpXaiVideoBackend {
    pub fn from_env() -> Self {
        Self::default()
    }

    pub fn from_configs(configs: &std::collections::HashMap<String, String>) -> Self {
        let get = |keys: &[&str]| -> Option<String> {
            keys.iter().find_map(|k| {
                configs
                    .get(*k)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
        };
        let allow_private = get(&[
            "video_gen.allow_private_endpoints",
            "video_generation.allow_private_endpoints",
        ])
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true"));
        Self {
            api_key_override: get(&[
                "video_gen.xai_api_key",
                "video_generation.xai_api_key",
                "XAI_API_KEY",
                "video_gen.api_key",
                "video_generation.api_key",
            ]),
            base_url_override: get(&[
                "video_gen.xai_base_url",
                "video_generation.xai_base_url",
                "video_gen.base_url",
                "video_generation.base_url",
            ]),
            allow_private_endpoints: allow_private,
            config_overrides: configs.clone(),
        }
    }

    fn resolve_key(&self) -> Option<String> {
        self.api_key_override
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                [
                    "XAI_API_KEY",
                    "video_gen.xai_api_key",
                    "video_generation.xai_api_key",
                    "video_gen.api_key",
                    "video_generation.api_key",
                ]
                .iter()
                .find_map(|k| {
                    self.config_overrides
                        .get(*k)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
            })
            .or_else(|| {
                std::env::var("XAI_API_KEY")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    }

    fn base_url(&self) -> String {
        self.base_url_override
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://api.x.ai".to_string())
            .trim_end_matches('/')
            .to_string()
    }

    fn call_endpoint(&self, path: &str, payload: Value) -> Value {
        let Some(key) = self.resolve_key() else {
            return json!({"success": false, "error": "XAI_API_KEY fehlt", "error_type": "missing_credentials"});
        };
        let base = self.base_url();
        let allow_priv = self.allow_private_endpoints;
        let p = path.to_string();
        match crate::image_generation::run_sync_http(async move {
            let (base, pinned) = check_media_api_url(&base, allow_priv)
                .await
                .map_err(|e| (e, "ssrf".into()))?;
            let client = crate::image_generation::build_pinned_media_client(120, pinned.as_ref())
                .map_err(|e| (e, "client".into()))?;
            let resp = client
                .post(format!("{base}{p}"))
                .bearer_auth(&key)
                .json(&payload)
                .send()
                .await
                .map_err(|e| (format!("xAI-Video-Anfrage fehlgeschlagen: {e}"), "network".into()))?;
            let status = resp.status();
            let v: Value = resp
                .json()
                .await
                .map_err(|e| (format!("xAI JSON-Fehler ({status}): {e}"), "parse".into()))?;
            if !status.is_success() {
                return Err((format!("xAI HTTP {}: {v}", status.as_u16()), "api".into()));
            }
            Ok(v)
        }) {
            Ok(mut v) => {
                if v.get("success").is_none() {
                    v["success"] = json!(true);
                }
                v
            }
            Err((err, etype)) => json!({"success": false, "error": err, "error_type": etype}),
        }
    }
}

impl XaiVideoBackend for HttpXaiVideoBackend {
    fn name(&self) -> &str {
        "http-xai"
    }

    fn is_configured(&self) -> bool {
        self.has_credentials()
    }

    fn has_credentials(&self) -> bool {
        self.resolve_key().is_some()
    }

    fn run_edit(&self, prompt: &str, video_url: &str) -> Value {
        self.call_endpoint("/v1/videos/edits", json!({ "model": "grok-imagine-video", "prompt": prompt, "video_url": video_url }))
    }

    fn run_extend(&self, prompt: &str, video_url: &str, duration: Option<i64>) -> Value {
        let mut body = json!({ "model": "grok-imagine-video", "prompt": prompt, "video_url": video_url });
        if let Some(d) = duration {
            body["duration"] = json!(d);
        }
        self.call_endpoint("/v1/videos/extensions", body)
    }
}

/// The currently active xAI video backend.
pub fn active_xai_video_backend() -> Arc<dyn XaiVideoBackend> {
    xai_backend_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

// ── Schemas (upstream VIDEO_GENERATE_SCHEMA + dynamic builder) ────────────────────────────

/// Upstream `VIDEO_GENERATE_SCHEMA` (static base; capability-gated args added dynamically).
pub fn video_generate_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "video_generate",
        "description": "(rebuilt at get_definitions() time — see _build_dynamic_video_schema)",
        "parameters": {
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "Text instruction describing the desired video, motion, subject, style, camera movement, etc."
                },
                "duration": {
                    "type": "integer",
                    "description": "Desired video duration in seconds. Providers clamp to their supported range. Omit for the provider default."
                },
                "aspect_ratio": {
                    "type": "string",
                    "enum": ["16:9", "9:16", "1:1", "4:3", "3:4", "3:2", "2:3", "21:9"],
                    "description": "Output aspect ratio.",
                    "default": "16:9"
                },
                "resolution": {
                    "type": "string",
                    "enum": ["480p", "540p", "720p", "768p", "1080p"],
                    "description": "Output resolution.",
                    "default": "720p"
                }
            },
            "required": ["prompt"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("video_generate schema is valid JSON")
}

/// Upstream `_build_dynamic_video_schema`: capability-gated args advertised only when the
/// active backend honors them (order = upstream `_CAPABILITY_PARAMS`).
pub fn build_dynamic_video_schema(caps: &Value) -> Value {
    let mut schema = video_generate_schema();
    let props = schema["parameters"]["properties"]
        .as_object_mut()
        .expect("schema properties object");

    // Upstream `_CAPABILITY_PARAMS` (order preserved).
    let capability_params: Vec<(&str, &str, Value)> = vec![
        (
            "supports_negative_prompt",
            "negative_prompt",
            json!({"type": "string", "description": "Content to avoid in the output."}),
        ),
        (
            "supports_audio",
            "audio",
            json!({"type": "boolean", "description": "Enable native audio generation (affects pricing tier)."}),
        ),
        (
            "supports_seed",
            "seed",
            json!({"type": "integer", "description": "Seed for reproducible outputs."}),
        ),
        (
            "supports_upscale",
            "upscale",
            json!({"type": "boolean", "description": "High-resolution pass via the backend's video upscaler (~2x, extra cost/latency). Omit for native resolution."}),
        ),
    ];
    for (flag, param, def) in &capability_params {
        if caps[flag].as_bool().unwrap_or(false) {
            props.insert((*param).to_string(), def.clone());
        }
    }

    schema["description"] = json!(
        "Generate video from text, a still image or reference images (configured model). \
         Pass `image_url` to animate an image or `reference_image_urls` for reference-to-video. \
         Video edit/extend workflows are not part of this unified surface; use a dedicated \
         provider-specific tool when one is available. The backend and model family are \
         user-configured via `hermes tools` → Video Generation; the agent does not pick them. \
         Long-running generations may take 30 seconds to several minutes — the call blocks \
         until the video is ready. Returns the result in the `video` field — either an HTTP URL \
         or an absolute file path; reference it in your response using the current platform's \
         file-delivery convention."
    );
    schema
}

// ── Handlers (upstream _handle_video_generate / xai handlers) ─────────────────────────────

/// Run `video_generate` using SQLite/env `configs` unless an explicit custom provider was injected.
pub fn run_video_generate_with_configs(
    args: &Value,
    configs: &std::collections::HashMap<String, String>,
) -> String {
    let active = active_video_gen_provider();
    let active_name = active.name();
    if active_name != "not-available"
        && active_name != "multi-video"
        && !matches!(
            active_name,
            "xai" | "fal" | "runway" | "openrouter" | "deepinfra" | "openai" | "krea"
        )
    {
        return run_video_generate(args, Some(active.as_ref()));
    }
    let cfg_backend = MultiProviderVideoGen::from_configs(configs);
    run_video_generate(args, Some(&cfg_backend))
}

/// Run the `video_generate` tool against an explicit provider (or the active seam when None).
/// Returns upstream-format JSON.
pub fn run_video_generate(args: &Value, provider: Option<&dyn VideoGenProvider>) -> String {
    let prompt = args["prompt"].as_str().unwrap_or("").trim();
    let image_url = args["image_url"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let reference_image_urls = normalize_reference_images(&args["reference_image_urls"]);

    // Coerced BEFORE validation (upstream ordering parity).
    let optional: Value = json!({
        "duration": coerce_int(&args["duration"]),
        "aspect_ratio": args["aspect_ratio"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_ASPECT_RATIO),
        "resolution": args["resolution"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_RESOLUTION),
        "negative_prompt": args["negative_prompt"].as_str().map(str::trim).filter(|s| !s.is_empty()),
        "audio": coerce_bool(&args["audio"]),
        "seed": coerce_int(&args["seed"]),
        "upscale": coerce_bool(&args["upscale"])
    });

    // Soft validation — providers do their own; our surface never accepts image-only.
    if prompt.is_empty() {
        return tool_error("prompt is required for video generation");
    }
    if args.get("operation").is_some() || args.get("video_url").is_some() {
        return tool_error(
            "video_generate only supports text-to-video, image-to-video, and reference-to-video; \
             use a provider-specific tool for video edit/extend",
        );
    }

    let owned_backend = if provider.is_none() {
        Some(active_video_gen_provider())
    } else {
        None
    };
    let backend: &dyn VideoGenProvider = match provider {
        Some(p) => p,
        None => owned_backend.as_ref().expect("backend set").as_ref(),
    };
    if !backend.is_available() {
        return missing_provider_error(None);
    }

    // Config value would win (fork: no config file yet), then provider default. A `model` in
    // args is ignored — models do not choose models (#83080 ruling).
    let model = backend.default_model();
    let mut kwargs = json!({
        "model": if model.is_empty() { Value::Null } else { Value::String(model.clone()) },
        "image_url": image_url,
        "reference_image_urls": reference_image_urls,
    });
    // Merge the coerced optionals (None entries dropped so providers see clean defaults).
    if let (Some(kw_obj), Some(opt_obj)) = (kwargs.as_object_mut(), optional.as_object()) {
        for (k, v) in opt_obj {
            if !v.is_null() {
                kw_obj.insert(k.clone(), v.clone());
            }
        }
    }

    match backend.generate(prompt, &kwargs) {
        Ok(result) if result.is_object() => result.to_string(),
        Ok(_) => video_error_response(
            "Provider hat ein nicht-Objekt-Ergebnis zurückgegeben.",
            "provider_contract",
            backend.name(),
            &model,
            prompt,
        )
        .to_string(),
        Err(e) => video_error_response(
            &format!("Fehler des Providers '{}': {e}", backend.name()),
            "provider_exception",
            backend.name(),
            &model,
            prompt,
        )
        .to_string(),
    }
}

/// Upstream `_xai_video_schema` (shared by edit and extend).
fn xai_video_schema(name: &str, verb: &str, noun: &str, prompt_verb: &str, extra: Value) -> Value {
    let mut props = serde_json::Map::new();
    props.insert(
        "prompt".into(),
        json!({"type": "string", "description": format!("Instruction for how xAI should {prompt_verb} the source video.")}),
    );
    props.insert(
        "video_url".into(),
        json!({
            "type": "string",
            "description": "Public HTTPS MP4 URL of the source video — the `video` or `public_url` from a prior xAI Imagine result."
        }),
    );
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            props.insert(k.clone(), v.clone());
        }
    }
    json!({
        "name": name,
        "description": format!(
            "{verb} an existing video with xAI Imagine. This is separate from `video_generate` \
             because video {noun} is provider-specific. `video_url` must be the public HTTPS MP4 URL \
             from a prior Imagine result (`video` or `public_url` on files-cdn)."
        ),
        "parameters": {
            "type": "object",
            "properties": props,
            "required": ["prompt", "video_url"]
        }
    })
}

/// Upstream `XAI_VIDEO_EDIT_SCHEMA`.
pub fn xai_video_edit_schema() -> Value {
    xai_video_schema("xai_video_edit", "Edit", "editing", "modify", json!({}))
}

/// Upstream `XAI_VIDEO_EXTEND_SCHEMA` (adds the duration param).
pub fn xai_video_extend_schema() -> Value {
    xai_video_schema(
        "xai_video_extend",
        "Extend",
        "extension",
        "continue",
        json!({
            "duration": {
                "type": "integer",
                "description": "Desired extension duration in seconds. xAI clamps this to its supported range."
            }
        }),
    )
}

/// Upstream `_run_xai_video_tool` (shared by edit and extend). `op` is "edit" or "extend".
pub fn run_xai_video_tool(args: &Value, op: &str, backend: Option<&dyn XaiVideoBackend>) -> String {
    let prompt = args["prompt"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let video_url = args["video_url"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if prompt.is_none() {
        return tool_error(&format!("prompt is required for xAI video {op}"));
    }
    // Public URL only (upstream: http:// or https:// prefix check on the lowercased value).
    let url_ok = video_url
        .map(|u| {
            let lu = u.to_lowercase();
            lu.starts_with("http://") || lu.starts_with("https://")
        })
        .unwrap_or(false);
    if !url_ok {
        return tool_error(
            "video_url must be a public HTTPS MP4 URL (the `video`/`public_url` from a prior \
             Imagine result)",
        );
    }

    let owned_backend = if backend.is_none() {
        Some(active_xai_video_backend())
    } else {
        None
    };
    let backend: &dyn XaiVideoBackend = match backend {
        Some(b) => b,
        None => owned_backend.as_ref().expect("backend set").as_ref(),
    };
    if !backend.is_configured() {
        return json!({
            "success": false,
            "error": "Die xAI-Video-Werkzeuge (Edit/Extend) erfordern, dass `video_gen.provider` \
                      über `hermes tools` → Video Generation auf `xai` gesetzt ist.",
            "error_type": "provider_not_configured",
            "provider": "xai"
        })
        .to_string();
    }

    let (prompt, video_url) = (prompt.unwrap(), video_url.unwrap());
    if op == "extend" {
        backend
            .run_extend(prompt, video_url, xai_coerce_int(&args["duration"]))
            .to_string()
    } else {
        backend.run_edit(prompt, video_url).to_string()
    }
}

/// Upstream `_handle_xai_video_edit`.
pub fn run_xai_video_edit(args: &Value, backend: Option<&dyn XaiVideoBackend>) -> String {
    run_xai_video_tool(args, "edit", backend)
}

/// Upstream `_handle_xai_video_extend`.
pub fn run_xai_video_extend(args: &Value, backend: Option<&dyn XaiVideoBackend>) -> String {
    run_xai_video_tool(args, "extend", backend)
}

fn run_xai_with_configs(
    args: &Value,
    op: &str,
    configs: &std::collections::HashMap<String, String>,
) -> String {
    let active = active_xai_video_backend();
    if active.name() != "not-available" && active.name() != "http-xai" {
        return run_xai_video_tool(args, op, Some(active.as_ref()));
    }
    if let Some(pref) = configs
        .get("video_gen.provider")
        .or_else(|| configs.get("video_generation.provider"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && !pref.eq_ignore_ascii_case("xai")
    {
        return json!({
            "success": false,
            "error": "Die xAI-Video-Werkzeuge (Edit/Extend) erfordern, dass `video_gen.provider` \
                      auf `xai` gesetzt ist (aktuell anderes Backend konfiguriert).",
            "error_type": "provider_not_configured",
            "provider": "xai"
        })
        .to_string();
    }
    let cfg_backend = HttpXaiVideoBackend::from_configs(configs);
    run_xai_video_tool(args, op, Some(&cfg_backend))
}

/// Config-aware `xai_video_edit` entry point for `tool_dispatch`.
pub fn run_xai_video_edit_with_configs(
    args: &Value,
    configs: &std::collections::HashMap<String, String>,
) -> String {
    run_xai_with_configs(args, "edit", configs)
}

/// Config-aware `xai_video_extend` entry point for `tool_dispatch`.
pub fn run_xai_video_extend_with_configs(
    args: &Value,
    configs: &std::collections::HashMap<String, String>,
) -> String {
    run_xai_with_configs(args, "extend", configs)
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A test double that records kwargs and returns a canned upstream result.
    struct FakeVideoProvider {
        available: bool,
        last_kwargs: Mutex<Option<Value>>,
    }

    impl VideoGenProvider for FakeVideoProvider {
        fn name(&self) -> &str {
            "fake"
        }
        fn is_available(&self) -> bool {
            self.available
        }
        fn default_model(&self) -> String {
            "fake-model-1".into()
        }
        fn capabilities(&self) -> Value {
            json!({"supports_audio": true, "supports_seed": true})
        }
        fn generate(&self, _prompt: &str, kwargs: &Value) -> Result<Value, String> {
            *self.last_kwargs.lock().unwrap() = Some(kwargs.clone());
            Ok(json!({"success": true, "video": "https://example.com/v.mp4"}))
        }
    }

    /// Schema validity: upstream name/required prompt and the aspect/resolution enums.
    #[test]
    fn video_schema_is_upstream_format() {
        let s = video_generate_schema();
        assert_eq!(s["name"], "video_generate");
        assert_eq!(s["parameters"]["required"][0], "prompt");
        let ar = &s["parameters"]["properties"]["aspect_ratio"];
        assert_eq!(ar["enum"][0], "16:9");
        assert_eq!(ar["default"], "16:9");
        assert_eq!(
            s["parameters"]["properties"]["resolution"]["default"],
            "720p"
        );
    }

    /// Dynamic schema: capability flags gate the optional args.
    #[test]
    fn dynamic_video_schema_reflects_capabilities() {
        let none = build_dynamic_video_schema(&json!({}));
        assert!(none["parameters"]["properties"].get("audio").is_none());
        assert!(none["parameters"]["properties"].get("seed").is_none());

        let some =
            build_dynamic_video_schema(&json!({"supports_audio": true, "supports_seed": true}));
        assert!(some["parameters"]["properties"].get("audio").is_some());
        assert!(some["parameters"]["properties"].get("seed").is_some());
    }

    /// Missing prompt → tool_error; edit/extend args are rejected with the pointer message.
    #[test]
    fn video_arg_validation() {
        let out = run_video_generate(&json!({"duration": 5}), None);
        assert!(out.contains("prompt is required for video generation"));

        let out = run_video_generate(
            &json!({"prompt": "x", "operation": "extend", "video_url": "https://e.com/v.mp4"}),
            None,
        );
        assert!(out.contains("use a provider-specific tool for video edit/extend"));
    }

    /// No backend configured → German not-available error in the upstream error_response shape.
    #[test]
    fn missing_provider_returns_german_error() {
        let out = run_video_generate(&json!({"prompt": "a wave"}), None);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
        assert_eq!(v["video"], Value::Null);
        assert_eq!(v["error_type"], "no_provider_configured");
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("Video-Generierungs-Backend")
        );
    }

    /// Dispatch reaches the provider with clean kwargs (None dropped, model injected).
    #[test]
    fn dispatch_reaches_provider_with_clean_kwargs() {
        let p = FakeVideoProvider {
            available: true,
            last_kwargs: Mutex::new(None),
        };
        let out = run_video_generate(
            &json!({"prompt": "a wave", "duration": 8, "audio": "yes"}),
            Some(&p),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["video"], "https://example.com/v.mp4");

        let kw = p.last_kwargs.lock().unwrap().clone().unwrap();
        assert_eq!(kw["model"], "fake-model-1");
        assert_eq!(kw["duration"], 8);
        assert_eq!(kw["audio"], true); // "yes" coerced via BOOL_WORDS
        assert!(!kw.get("negative_prompt").is_some() || kw["negative_prompt"].is_null());
    }

    /// xAI edit: missing video_url → tool_error; not configured → upstream JSON error shape.
    #[test]
    fn xai_edit_validation_and_not_configured() {
        let out = run_xai_video_edit(&json!({"prompt": "make it blue"}), None);
        assert!(out.contains("video_url must be a public HTTPS MP4 URL"));

        let out = run_xai_video_edit(
            &json!({"prompt": "make it blue", "video_url": "https://files-cdn.x.ai/v.mp4"}),
            None,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
        assert_eq!(v["error_type"], "provider_not_configured");
        assert_eq!(v["provider"], "xai");
    }

    /// xAI extend dispatch reaches the injected backend with coerced duration (bool rejected).
    #[test]
    fn xai_extend_dispatch_with_duration() {
        struct FakeXai;
        impl XaiVideoBackend for FakeXai {
            fn is_configured(&self) -> bool {
                true
            }
            fn has_credentials(&self) -> bool {
                true
            }
            fn run_edit(&self, _p: &str, _u: &str) -> Value {
                json!({"success": true})
            }
            fn run_extend(&self, p: &str, u: &str, duration: Option<i64>) -> Value {
                json!({"success": true, "prompt": p, "url": u, "duration": duration})
            }
        }
        let out = run_xai_video_extend(
            &json!({"prompt": "continue", "video_url": "https://files-cdn.x.ai/v.mp4", "duration": 6}),
            Some(&FakeXai),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["duration"], 6);

        // duration=true must NOT become 1 (upstream xai _coerce_int rejects bools).
        let out = run_xai_video_extend(
            &json!({"prompt": "continue", "video_url": "https://files-cdn.x.ai/v.mp4", "duration": true}),
            Some(&FakeXai),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v["duration"].is_null());
    }

    /// xAI schemas: edit has no duration, extend does; both require prompt + video_url.
    #[test]
    fn xai_schemas_match_upstream() {
        let edit = xai_video_edit_schema();
        assert_eq!(edit["name"], "xai_video_edit");
        assert!(edit["parameters"]["properties"].get("duration").is_none());

        let extend = xai_video_extend_schema();
        assert_eq!(extend["name"], "xai_video_extend");
        assert_eq!(
            extend["parameters"]["properties"]["duration"]["type"],
            "integer"
        );
        for s in [&edit, &extend] {
            let req: Vec<&str> = s["parameters"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert_eq!(req, vec!["prompt", "video_url"]);
        }
    }

    #[test]
    fn multi_provider_video_and_xai_http_mock_roundtrip() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut sock = stream;
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("/v1/videos/edits") {
                        r#"{"video":{"url":"https://cdn.x.ai/edited.mp4"}}"#
                    } else if req.contains("/v1/videos/extensions") {
                        r#"{"video":{"url":"https://cdn.x.ai/extended.mp4"}}"#
                    } else {
                        r#"{"video":{"url":"https://cdn.x.ai/gen.mp4"}}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let vgen = MultiProviderVideoGen {
            preferred_provider: Some("xai".into()),
            api_key_override: Some("xai-test".into()),
            base_url_override: Some(base.clone()),
            allow_private_endpoints: true,
            ..Default::default()
        };
        let out = run_video_generate(&json!({"prompt": "ocean waves", "duration": 5}), Some(&vgen));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true, "{out}");
        assert_eq!(v["video"], "https://cdn.x.ai/gen.mp4");

        let xai = HttpXaiVideoBackend {
            api_key_override: Some("xai-test".into()),
            base_url_override: Some(base),
            allow_private_endpoints: true,
            ..Default::default()
        };
        let ed: Value = serde_json::from_str(&run_xai_video_edit(
            &json!({"prompt": "colorize", "video_url": "https://cdn.x.ai/in.mp4"}),
            Some(&xai),
        ))
        .unwrap();
        assert_eq!(ed["success"], true);
        assert_eq!(ed["video"]["url"], "https://cdn.x.ai/edited.mp4");

        let ex: Value = serde_json::from_str(&run_xai_video_extend(
            &json!({"prompt": "more", "video_url": "https://cdn.x.ai/in.mp4", "duration": 4}),
            Some(&xai),
        ))
        .unwrap();
        assert_eq!(ex["video"]["url"], "https://cdn.x.ai/extended.mp4");
    }

    #[test]
    fn video_gen_and_xai_from_configs_read_sqlite_without_env_and_propagate_errors() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let headers_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let hs_srv = std::sync::Arc::clone(&headers_seen);
        let fail_http = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fh_srv = std::sync::Arc::clone(&fail_http);
        std::thread::spawn(move || {
            for stream in l.incoming().flatten() {
                let hs = std::sync::Arc::clone(&hs_srv);
                let fh = std::sync::Arc::clone(&fh_srv);
                std::thread::spawn(move || {
                    let mut sock = stream;
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut buf).unwrap_or(0);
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
                        let n = sock.read(&mut buf).unwrap_or(0);
                        if n == 0 { break; }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    hs.lock().unwrap().push(head.clone());
                    let (status, body) = if fh.load(std::sync::atomic::Ordering::SeqCst) {
                        ("502 Bad Gateway", r#"{"error":"upstream fail"}"#)
                    } else if head.contains("/v1/videos/edits") {
                        ("200 OK", r#"{"video":{"url":"https://cdn.x.ai/cfg-edit.mp4"}}"#)
                    } else if head.contains("/v1/videos/extensions") {
                        ("200 OK", r#"{"video":{"url":"https://cdn.x.ai/cfg-extend.mp4"}}"#)
                    } else if head.contains("/v1/videos/generations") && head.contains("Bearer kr-v2") {
                        ("200 OK", r#"{"video":{"url":"https://api.krea.ai/cfg-gen.mp4"}}"#)
                    } else if head.contains("/v1/videos/generations") {
                        ("200 OK", r#"{"video":{"url":"https://cdn.openai.com/cfg-gen.mp4"}}"#)
                    } else if head.contains("fal-ai") {
                        ("200 OK", r#"{"video":{"url":"https://cdn.fal.ai/cfg-gen.mp4"}}"#)
                    } else {
                        ("200 OK", r#"{"video":{"url":"https://api.krea.ai/cfg-gen.mp4"}}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                    let _ = sock.shutdown(std::net::Shutdown::Write);
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        for (pid, key_k, key_v, exp_url) in [
            ("openai", "video_gen.openai_api_key", "oa-v1", "https://cdn.openai.com/cfg-gen.mp4"),
            ("krea", "video_gen.krea_api_key", "kr-v2", "https://api.krea.ai/cfg-gen.mp4"),
            ("fal", "video_gen.fal_api_key", "fal-v3", "https://cdn.fal.ai/cfg-gen.mp4"),
        ] {
            let mut cfgs = std::collections::HashMap::new();
            cfgs.insert("video_gen.provider".into(), pid.into());
            cfgs.insert("video_gen.base_url".into(), base.clone());
            cfgs.insert("video_gen.allow_private_endpoints".into(), "true".into());
            cfgs.insert(key_k.into(), key_v.into());
            let out = run_video_generate_with_configs(&json!({"prompt":"sunrise","duration":4}), &cfgs);
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["success"], true, "{pid}: {out}");
            assert_eq!(v["video"], exp_url, "{pid}: {out}");
        }

        let mut xai_cfg = std::collections::HashMap::new();
        xai_cfg.insert("video_gen.xai_api_key".into(), "xai-sqlite-key".into());
        xai_cfg.insert("video_gen.xai_base_url".into(), base.clone());
        xai_cfg.insert("video_gen.allow_private_endpoints".into(), "true".into());
        let ed: Value = serde_json::from_str(&run_xai_video_edit_with_configs(
            &json!({"prompt":"neon","video_url":"https://cdn.x.ai/src.mp4"}),
            &xai_cfg,
        ))
        .unwrap();
        assert_eq!(ed["success"], true);
        assert_eq!(ed["video"]["url"], "https://cdn.x.ai/cfg-edit.mp4");

        let ex: Value = serde_json::from_str(&run_xai_video_extend_with_configs(
            &json!({"prompt":"longer","video_url":"https://cdn.x.ai/src.mp4","duration":3}),
            &xai_cfg,
        ))
        .unwrap();
        assert_eq!(ex["video"]["url"], "https://cdn.x.ai/cfg-extend.mp4");

        // HTTP error propagation
        fail_http.store(true, std::sync::atomic::Ordering::SeqCst);
        let err_v: Value = serde_json::from_str(&run_xai_video_edit_with_configs(
            &json!({"prompt":"neon","video_url":"https://cdn.x.ai/src.mp4"}),
            &xai_cfg,
        ))
        .unwrap();
        assert_eq!(err_v["success"], false);

        // SSRF metadata block
        let mut ssrf_cfg = std::collections::HashMap::new();
        ssrf_cfg.insert("video_gen.provider".into(), "xai".into());
        ssrf_cfg.insert("video_gen.xai_api_key".into(), "k".into());
        ssrf_cfg.insert("video_gen.base_url".into(), "http://169.254.169.254".into());
        let blocked: Value = serde_json::from_str(&run_video_generate_with_configs(&json!({"prompt":"hi"}), &ssrf_cfg)).unwrap();
        assert_eq!(blocked["success"], false);

        // video_generation.<prov>_api_key aliases + provider-appropriate models (never grok-imagine-video on openai/krea)
        let mut oa_alias = std::collections::HashMap::new();
        oa_alias.insert("video_generation.provider".into(), "openai".into());
        oa_alias.insert("video_generation.openai_api_key".into(), "oa-alias-k".into());
        let oa_gen = MultiProviderVideoGen::from_configs(&oa_alias);
        assert!(oa_gen.is_available());
        assert_eq!(oa_gen.default_model(), "sora-2");

        let mut kr_alias = std::collections::HashMap::new();
        kr_alias.insert("video_generation.provider".into(), "krea".into());
        kr_alias.insert("video_generation.krea_api_key".into(), "kr-alias-k".into());
        let kr_gen = MultiProviderVideoGen::from_configs(&kr_alias);
        assert!(kr_gen.is_available());
        assert_eq!(kr_gen.default_model(), "krea-video");

        let mut xai_alias = std::collections::HashMap::new();
        xai_alias.insert("video_generation.xai_api_key".into(), "xai-alias-k".into());
        assert!(HttpXaiVideoBackend::from_configs(&xai_alias).has_credentials());

        // SSRF hostnames/userinfo/trailing-dot checks on video_generation
        for bad_base in [
            "http://localhost:9000",
            "http://sub.localhost.",
            "http://nas.local.",
            "http://metadata.goog.",
            "https://evil@api.x.ai",
        ] {
            let mut c = std::collections::HashMap::new();
            c.insert("video_generation.provider".into(), "openai".into());
            c.insert("video_generation.openai_api_key".into(), "k".into());
            c.insert("video_generation.base_url".into(), bad_base.into());
            let r: Value = serde_json::from_str(&run_video_generate_with_configs(&json!({"prompt":"hi"}), &c)).unwrap();
            assert_eq!(r["success"], false, "{bad_base}");
        }
    }
}
