//! WP-1.3a: Image generation suite — port of upstream `tools/image_generation_tool.py`.
//!
//! Upstream parity (what is ported):
//! - The static `IMAGE_GENERATE_SCHEMA` (prompt required, aspect_ratio enum with the
//!   landscape/square/portrait values and default from `agent/image_gen_provider.py`).
//! - The dynamic schema builder (`_build_dynamic_image_schema`): edit/reference/upscale args
//!   are advertised only when the active backend's capabilities support them.
//! - The provider-dispatch envelope: `_provider_error` / success result shape
//!   (`{"success", "image", ...}`) and `tool_error` for argument validation.
//! - Aspect-ratio clamping (invalid values coerce to landscape, upstream
//!   `agent/image_gen_provider.py`).
//!
//! Documented deviations (fork constraints):
//! - The FAL client, managed-gateway routing (Krea/Portal), plugin-provider discovery and the
//!   post-processing pipeline (`_postprocess_image_generate_result`, upscaling) are provider
//!   plumbing — they live behind the [`ImageGenProvider`] seam. The default backend is a
//!   documented not-available stub that returns a clear German error; it NEVER fakes success.
//! - Sibling files `image_generation_catalog.py` / `_managed.py` / `_source.py` (model catalog,
//!   managed gateway resolution, source-image confinement) are stubbed as documented behavior:
//!   the seam's `capabilities()` carries what they would resolve.

use serde_json::{Value, json};
use std::sync::{Arc, Mutex, OnceLock};

/// Upstream `agent/image_gen_provider.py` constants.
pub const VALID_ASPECT_RATIOS: [&str; 3] = ["landscape", "square", "portrait"];
pub const DEFAULT_ASPECT_RATIO: &str = "landscape";

/// Clamp to `VALID_ASPECT_RATIOS`; invalid values coerce to landscape (upstream semantics).
pub fn clamp_aspect_ratio(v: Option<&str>) -> String {
    match v {
        Some(x) if VALID_ASPECT_RATIOS.contains(&x) => x.to_string(),
        _ => DEFAULT_ASPECT_RATIO.to_string(),
    }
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

/// Upstream `_provider_error` — the JSON error envelope shared by every provider-dispatch
/// failure path.
pub fn provider_error(error: &str, error_type: &str) -> String {
    json!({
        "success": false,
        "image": Value::Null,
        "error": error,
        "error_type": error_type
    })
    .to_string()
}

// ── Provider seam ─────────────────────────────────────────────────────────────────────────

/// A backend that can generate images (upstream: FAL in-tree client, managed Krea/Portal
/// gateways, or a plugin provider). The fork keeps this behind a trait; the default is a
/// documented not-available stub.
pub trait ImageGenProvider: Send + Sync {
    fn name(&self) -> &str;

    /// Upstream `provider.is_available()` — False means "configured but unusable".
    fn is_available(&self) -> bool;

    /// Upstream `provider.capabilities()`: modalities, max_reference_images, supports_upscale,
    /// creative_controls. Empty object when unknown.
    fn capabilities(&self) -> Value {
        json!({})
    }

    /// Generate an image. Returns the upstream result dict on success
    /// (`{"success": true, "image": <url-or-path>, ...}`); `(error, error_type)` on failure.
    fn generate(
        &self,
        prompt: &str,
        aspect_ratio: &str,
        image_url: Option<&str>,
        reference_image_urls: Option<Vec<String>>,
        upscale: Option<bool>,
    ) -> Result<Value, (String, String)>;
}

/// Default backend: documented not-available stub. NEVER fakes success — every call returns a
/// clear German setup error in the upstream `_provider_error` envelope.
#[derive(Default)]
pub struct NotAvailableImageGenProvider;

impl ImageGenProvider for NotAvailableImageGenProvider {
    fn name(&self) -> &str {
        "not-available"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn generate(
        &self,
        _prompt: &str,
        _aspect_ratio: &str,
        _image_url: Option<&str>,
        _reference_image_urls: Option<Vec<String>>,
        _upscale: Option<bool>,
    ) -> Result<Value, (String, String)> {
        Err((no_backend_message(), "no_backend".to_string()))
    }
}

/// Upstream `_build_no_backend_setup_message`, adapted to the fork (German).
pub fn no_backend_message() -> String {
    "Bildgenerierung ist in dieser Umgebung nicht verfügbar.\n\n\
     Fehlende Voraussetzungen:\n\
       - Kein Bildgenerierungs-Backend konfiguriert (kein FAL_KEY, kein Plugin-Provider)\n\n\
     Um Bildgenerierung zu aktivieren, tun Sie eines der folgenden:\n\
       1. Erhalten Sie einen kostenlosen API-Key unter https://fal.ai und setzen Sie \
FAL_KEY=<Ihr-Schluessel> (dann Session neu starten)\n\
       2. Konfigurieren Sie einen anderen image_gen-Provider \
(hermes tools → Image Generation)"
        .to_string()
}

/// The active backend seam. Defaults to [`NotAvailableImageGenProvider`]; a later WP (or an
/// embedding application) injects a real backend via [`set_image_gen_provider`].
static IMAGE_GEN_BACKEND: OnceLock<Mutex<Arc<dyn ImageGenProvider>>> = OnceLock::new();

fn backend_slot() -> &'static Mutex<Arc<dyn ImageGenProvider>> {
    IMAGE_GEN_BACKEND.get_or_init(|| Mutex::new(Arc::new(NotAvailableImageGenProvider)))
}

/// Inject the active image-generation backend (test hook / later WP).
pub fn set_image_gen_provider(provider: Arc<dyn ImageGenProvider>) {
    *backend_slot().lock().unwrap_or_else(|e| e.into_inner()) = provider;
}

/// The currently active backend.
pub fn active_image_gen_provider() -> Arc<dyn ImageGenProvider> {
    backend_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

pub(crate) async fn check_media_api_url(
    raw: &str,
    allow_private: bool,
) -> Result<(String, Option<(String, Vec<std::net::SocketAddr>)>), (String, String)> {
    let trimmed = raw.trim();
    let mut parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| (format!("Ungültige Media-API-URL: {e}"), "invalid_url".to_string()))?;
    let addrs = crate::guardrails::GuardrailConfig::validate_outbound_url_dns(trimmed, allow_private)
        .await
        .map_err(|e| (e, "ssrf_blocked".to_string()))?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| ("Media-API-URL ohne Host".to_string(), "invalid_url".to_string()))?
        .to_string();
    let host_clean = crate::guardrails::GuardrailConfig::normalize_url_host(&host_raw);
    let pinned = if host_clean.parse::<std::net::IpAddr>().is_err() && !addrs.is_empty() {
        if host_raw.ends_with('.') {
            let _ = parsed.set_host(Some(&host_clean));
        }
        Some((host_clean, addrs))
    } else {
        None
    };
    let clean_base = parsed.as_str().trim_end_matches('/').to_string();
    Ok((clean_base, pinned))
}

pub(crate) fn build_pinned_media_client(
    timeout_secs: u64,
    pinned: Option<&(String, Vec<std::net::SocketAddr>)>,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none());
    if let Some((host, addrs)) = pinned
        && !addrs.is_empty()
    {
        builder = if addrs.len() == 1 {
            builder.resolve(host, addrs[0])
        } else {
            builder.resolve_to_addrs(host, addrs)
        };
    }
    builder.build().map_err(|e| e.to_string())
}

pub(crate) fn run_sync_http<F, T>(fut: F) -> Result<T, (String, String)>
where
    F: std::future::Future<Output = Result<T, (String, String)>> + Send + 'static,
    T: Send + 'static,
{
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| (format!("Async-Runtime-Fehler: {e}"), "runtime_error".to_string()))?;
        rt.block_on(fut)
    });
    handle
        .join()
        .map_err(|_| ("HTTP-Worker-Thread abgestürzt".to_string(), "panic".to_string()))?
}

/// Echte Multi-Provider-Bildgenerierung (OpenAI, OpenRouter, xAI, DeepInfra, FAL, Krea, Meta-AI).
#[derive(Debug, Clone, Default)]
pub struct MultiProviderImageGen {
    pub preferred_provider: Option<String>,
    pub api_key_override: Option<String>,
    pub base_url_override: Option<String>,
    pub allow_private_endpoints: bool,
    pub config_overrides: std::collections::HashMap<String, String>,
}

impl MultiProviderImageGen {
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
            "image_generation.allow_private_endpoints",
            "image_gen.allow_private_endpoints",
        ])
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true"));
        Self {
            preferred_provider: get(&["image_generation.provider", "image_gen.provider"]),
            api_key_override: get(&["image_generation.api_key", "image_gen.api_key"]),
            base_url_override: get(&["image_generation.base_url", "image_gen.base_url"]),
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
            _ => vec!["fal", "openai", "xai", "openrouter", "deepinfra", "krea", "meta_ai"],
        };
        for pid in order {
            let norm = pid.to_ascii_lowercase();
            let (default_base, key) = match norm.as_str() {
                "fal" => (
                    "https://fal.run",
                    self.resolve_key(&["FAL_KEY", "image_generation.fal_api_key", "image_gen.fal_api_key"], "FAL_KEY"),
                ),
                "openai" => (
                    "https://api.openai.com",
                    self.resolve_key(&["OPENAI_API_KEY", "image_generation.openai_api_key", "image_gen.openai_api_key"], "OPENAI_API_KEY"),
                ),
                "xai" => (
                    "https://api.x.ai",
                    self.resolve_key(&["XAI_API_KEY", "image_generation.xai_api_key", "image_gen.xai_api_key"], "XAI_API_KEY"),
                ),
                "openrouter" => (
                    "https://openrouter.ai/api",
                    self.resolve_key(&["OPENROUTER_API_KEY", "image_generation.openrouter_api_key", "image_gen.openrouter_api_key"], "OPENROUTER_API_KEY"),
                ),
                "deepinfra" => (
                    "https://api.deepinfra.com",
                    self.resolve_key(&["DEEPINFRA_API_KEY", "image_generation.deepinfra_api_key", "image_gen.deepinfra_api_key"], "DEEPINFRA_API_KEY"),
                ),
                "krea" => (
                    "https://api.krea.ai",
                    self.resolve_key(&["KREA_API_KEY", "image_generation.krea_api_key", "image_gen.krea_api_key"], "KREA_API_KEY"),
                ),
                "meta_ai" | "meta" => (
                    "https://api.meta.ai",
                    self.resolve_key(
                        &[
                            "META_AI_API_KEY",
                            "image_generation.meta_ai_api_key",
                            "image_gen.meta_ai_api_key",
                        ],
                        "META_AI_API_KEY",
                    ),
                ),
                _ => continue,
            };
            if let Some(k) = key {
                let base = self
                    .base_url_override
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| default_base.to_string());
                return Some((norm, base.trim_end_matches('/').to_string(), k));
            }
        }
        None
    }
}

impl ImageGenProvider for MultiProviderImageGen {
    fn name(&self) -> &str {
        "multi-provider-image"
    }

    fn is_available(&self) -> bool {
        self.resolve_provider().is_some()
    }

    fn capabilities(&self) -> Value {
        json!({
            "modalities": ["text", "image"],
            "max_reference_images": 4,
            "supports_upscale": true
        })
    }

    fn generate(
        &self,
        prompt: &str,
        aspect_ratio: &str,
        image_url: Option<&str>,
        reference_image_urls: Option<Vec<String>>,
        upscale: Option<bool>,
    ) -> Result<Value, (String, String)> {
        let Some((pid, base, api_key)) = self.resolve_provider() else {
            return Err((no_backend_message(), "no_backend".to_string()));
        };
        let prompt_s = prompt.to_string();
        let ar = aspect_ratio.to_string();
        let img_u = image_url.map(str::to_string);
        let refs = reference_image_urls;
        let allow_priv = self.allow_private_endpoints;
        run_sync_http(async move {
            let (base, pinned) = check_media_api_url(&base, allow_priv).await?;
            let size = match ar.as_str() {
                "square" => "1024x1024",
                "portrait" => "1024x1536",
                _ => "1536x1024",
            };
            let client = build_pinned_media_client(90, pinned.as_ref())
                .map_err(|e| (e, "client_error".to_string()))?;

            let (url, auth_header, payload) = match pid.as_str() {
                "fal" => (
                    format!("{base}/fal-ai/flux-pro/v1.1"),
                    format!("Key {api_key}"),
                    json!({
                        "prompt": prompt_s,
                        "aspect_ratio": match ar.as_str() { "square" => "1:1", "portrait" => "9:16", _ => "16:9" },
                        "image_url": img_u,
                        "image_urls": refs,
                        "enable_upscale": upscale.unwrap_or(false),
                    }),
                ),
                "openrouter" => (
                    format!("{base}/v1/chat/completions"),
                    format!("Bearer {api_key}"),
                    json!({
                        "model": "google/gemini-2.5-flash-image-preview",
                        "modalities": ["image", "text"],
                        "messages": [{ "role": "user", "content": prompt_s }],
                    }),
                ),
                "deepinfra" => (
                    format!("{base}/v1/openai/images/generations"),
                    format!("Bearer {api_key}"),
                    json!({
                        "model": "black-forest-labs/FLUX-1-schnell",
                        "prompt": prompt_s,
                        "size": size,
                    }),
                ),
                "krea" => (
                    format!("{base}/v1/generate"),
                    format!("Bearer {api_key}"),
                    json!({ "prompt": prompt_s, "aspect_ratio": ar, "upscale": upscale.unwrap_or(false) }),
                ),
                "xai" => (
                    format!("{base}/v1/images/generations"),
                    format!("Bearer {api_key}"),
                    json!({ "model": "grok-2-image", "prompt": prompt_s }),
                ),
                _ => (
                    format!("{base}/v1/images/generations"),
                    format!("Bearer {api_key}"),
                    json!({ "model": "gpt-image-1", "prompt": prompt_s, "size": size }),
                ),
            };

            let resp = client
                .post(&url)
                .header("Authorization", auth_header)
                .json(&payload)
                .send()
                .await
                .map_err(|e| (format!("Bildgenerierung fehlgeschlagen: {e}"), "network_error".to_string()))?;
            let status = resp.status();
            let v: Value = resp
                .json()
                .await
                .map_err(|e| (format!("Ungültige Bild-Antwort ({status}): {e}"), "parse_error".to_string()))?;
            if !status.is_success() {
                return Err((format!("Bild-API HTTP {}: {v}", status.as_u16()), "api_error".to_string()));
            }
            let image_out = v["data"][0]["url"]
                .as_str()
                .or_else(|| v["images"][0]["url"].as_str())
                .or_else(|| v["url"].as_str())
                .or_else(|| v["choices"][0]["message"]["images"][0]["image_url"]["url"].as_str())
                .map(str::to_string)
                .or_else(|| {
                    v["data"][0]["b64_json"]
                        .as_str()
                        .map(|b| format!("data:image/png;base64,{b}"))
                })
                .ok_or_else(|| (format!("Keine Bild-URL in API-Antwort ({v})"), "empty_result".to_string()))?;
            Ok(json!({
                "success": true,
                "provider": pid,
                "image": image_out,
                "aspect_ratio": ar,
            }))
        })
    }
}

// ── Schemas (upstream IMAGE_GENERATE_SCHEMA + dynamic builder) ────────────────────────────

/// Upstream `IMAGE_GENERATE_SCHEMA` (static base; edit-only args are added dynamically).
pub fn image_generate_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "image_generate",
        "description": "Generate or edit images with the configured model. Edit/reference capabilities are rendered at serving time.",
        "parameters": {
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "The text prompt describing the desired image (text-to-image) or the edit to apply (image-to-image). Be detailed and descriptive."
                },
                "aspect_ratio": {
                    "type": "string",
                    "enum": ["landscape", "square", "portrait"],
                    "description": "The aspect ratio of the generated image. 'landscape' is 16:9 wide, 'portrait' is 16:9 tall, 'square' is 1:1.",
                    "default": "landscape"
                }
            },
            "required": ["prompt"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("image_generate schema is valid JSON")
}

/// Upstream `_build_dynamic_image_schema`: render description AND params from the active
/// backend's capabilities; args it cannot honor are NOT advertised (the handler still accepts
/// them for replay compat).
pub fn build_dynamic_image_schema(caps: &Value) -> Value {
    let mut schema = image_generate_schema();
    let modalities: Vec<String> = caps["modalities"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_else(|| vec!["text".into()]);
    let max_refs = caps["max_reference_images"].as_u64().unwrap_or(0) as usize;
    let can_edit = modalities.iter().any(|m| m == "image");

    let props = schema["parameters"]["properties"]
        .as_object_mut()
        .expect("schema properties object");

    if can_edit {
        props.insert(
            "image_url".into(),
            json!({
                "type": "string",
                "description": "Source image to edit/transform (image-to-image). A public URL or an absolute local file path from the conversation. Omit for text-to-image."
            }),
        );
    }
    if max_refs > 0 {
        props.insert(
            "reference_image_urls".into(),
            json!({
                "type": "array",
                "items": {"type": "string"},
                "description": format!("Up to {max_refs} reference images for the edit. URLs or absolute local paths.")
            }),
        );
    }
    if caps["supports_upscale"].as_bool().unwrap_or(false) {
        props.insert(
            "upscale".into(),
            json!({
                "type": "boolean",
                "description": "Post-generation high-resolution pass (~2x, extra cost/latency), off by default. A creative enhancer that can alter fine detail (rendered text, faces) — use only when resolution matters more than fidelity."
            }),
        );
    }
    // Creative controls: advertise exactly the names the backend declares.
    const CONTROLS: &[&str] = &[
        "creativity",
        "thinking",
        "resolution",
        "intensity",
        "complexity",
        "movement",
    ];
    if let Some(declared) = caps["creative_controls"].as_array() {
        for name in declared.iter().filter_map(|v| v.as_str()) {
            if let Some(pos) = CONTROLS.iter().position(|c| *c == name) {
                props.insert(name.to_string(), control_param(CONTROLS[pos]));
            }
        }
    }

    // Description lead (upstream `_build_dynamic_image_schema`).
    let edit_clause = if can_edit {
        "Edit/reference images via image_url. "
    } else {
        ""
    };
    schema["description"] = json!(format!(
        "Generate or edit images using the configured model. {edit_clause}Use this rather than \
         calling image APIs or scripts directly. Returns the result in the `image` field — a URL \
         or an absolute file path; reference it in your response using the current platform's \
         file-delivery convention."
    ));
    schema
}

fn control_param(name: &str) -> Value {
    match name {
        "creativity" => {
            json!({"type": "string", "enum": ["raw", "low", "medium", "high"], "description": "Prompt expansion: raw (none), low, medium or high."})
        }
        "thinking" => {
            json!({"type": "string", "enum": ["fast", "high"], "description": "How much the model plans before generating: fast (default) or high for complex multi-step edits."})
        }
        "resolution" => {
            json!({"type": "string", "enum": ["1K", "2K"], "description": "Output size: 1K (default) or 2K when small text or fine detail matters."})
        }
        _ => {
            json!({"type": "integer", "minimum": -100, "maximum": 100, "description": format!("{name}, -100 to 100. 0 neutral.")})
        }
    }
}

// ── Handler (upstream _handle_image_generate dispatch) ────────────────────────────────────

/// Dispatch to one backend with the upstream availability check + result/error envelopes.
fn dispatch_generate(
    backend: &dyn ImageGenProvider,
    prompt: &str,
    aspect_ratio: &str,
    image_url: Option<&str>,
    reference_image_urls: Option<Vec<String>>,
    upscale: Option<bool>,
) -> String {
    if !backend.is_available() {
        return provider_error(&no_backend_message(), "no_backend");
    }
    match backend.generate(
        prompt,
        aspect_ratio,
        image_url,
        reference_image_urls,
        upscale,
    ) {
        Ok(result) if result.is_object() => result.to_string(),
        Ok(_) => provider_error(
            "Provider hat kein gültiges Ergebnis-Objekt zurückgegeben.",
            "provider_contract",
        ),
        Err((error, error_type)) => provider_error(&error, &error_type),
    }
}

/// Run `image_generate` using SQLite/env `configs` unless an explicit custom provider was injected.
pub fn run_image_generate_with_configs(
    args: &Value,
    configs: &std::collections::HashMap<String, String>,
) -> String {
    let active = active_image_gen_provider();
    if active.name() != "not-available" && active.name() != "multi-provider-image" {
        return run_image_generate(args, Some(active.as_ref()));
    }
    let cfg_backend = MultiProviderImageGen::from_configs(configs);
    run_image_generate(args, Some(&cfg_backend))
}

/// Run the `image_generate` tool against an explicit provider (or the active seam when None).
/// Returns upstream-format JSON: success result dict, `_provider_error` envelope, or
/// `tool_error` for argument validation.
pub fn run_image_generate(args: &Value, provider: Option<&dyn ImageGenProvider>) -> String {
    let prompt = args["prompt"].as_str().unwrap_or("").trim();
    if prompt.is_empty() {
        return tool_error("prompt is required for image generation");
    }
    let aspect_ratio = clamp_aspect_ratio(args["aspect_ratio"].as_str());
    let image_url = args["image_url"].as_str().map(str::to_string);
    let reference_image_urls: Option<Vec<String>> =
        args["reference_image_urls"].as_array().map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        });
    let upscale = args["upscale"].as_bool();

    match provider {
        Some(p) => dispatch_generate(
            p,
            prompt,
            &aspect_ratio,
            image_url.as_deref(),
            reference_image_urls,
            upscale,
        ),
        None => {
            let backend = active_image_gen_provider();
            dispatch_generate(
                backend.as_ref(),
                prompt,
                &aspect_ratio,
                image_url.as_deref(),
                reference_image_urls,
                upscale,
            )
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A test double that records its arguments and returns a canned upstream result.
    struct FakeProvider {
        available: bool,
        last_call: Mutex<Option<(String, String)>>,
    }

    impl ImageGenProvider for FakeProvider {
        fn name(&self) -> &str {
            "fake"
        }
        fn is_available(&self) -> bool {
            self.available
        }
        fn capabilities(&self) -> Value {
            json!({"modalities": ["text", "image"], "max_reference_images": 2, "supports_upscale": true})
        }
        fn generate(
            &self,
            prompt: &str,
            aspect_ratio: &str,
            _image_url: Option<&str>,
            _reference_image_urls: Option<Vec<String>>,
            _upscale: Option<bool>,
        ) -> Result<Value, (String, String)> {
            *self.last_call.lock().unwrap() = Some((prompt.to_string(), aspect_ratio.to_string()));
            Ok(json!({"success": true, "image": "https://example.com/img.png", "modality": "text"}))
        }
    }

    /// Schema validity: upstream name/description/parameters with required prompt and the
    /// aspect-ratio enum.
    #[test]
    fn schema_is_upstream_format() {
        let s = image_generate_schema();
        assert_eq!(s["name"], "image_generate");
        assert!(!s["description"].as_str().unwrap_or("").is_empty());
        assert_eq!(s["parameters"]["type"], "object");
        assert_eq!(s["parameters"]["required"][0], "prompt");
        let ar = &s["parameters"]["properties"]["aspect_ratio"];
        assert_eq!(ar["enum"][0], "landscape");
        assert_eq!(ar["default"], "landscape");
    }

    /// Dynamic schema: edit/upscale args appear only when capabilities allow them.
    #[test]
    fn dynamic_schema_reflects_capabilities() {
        let text_only = build_dynamic_image_schema(&json!({"modalities": ["text"]}));
        assert!(
            text_only["parameters"]["properties"]
                .get("image_url")
                .is_none()
        );
        assert!(
            text_only["parameters"]["properties"]
                .get("upscale")
                .is_none()
        );

        let full = build_dynamic_image_schema(
            &json!({"modalities": ["text", "image"], "max_reference_images": 2, "supports_upscale": true}),
        );
        assert!(full["parameters"]["properties"].get("image_url").is_some());
        assert!(
            full["parameters"]["properties"]
                .get("reference_image_urls")
                .is_some()
        );
        assert!(full["parameters"]["properties"].get("upscale").is_some());
    }

    /// Missing prompt → upstream tool_error envelope (never a fake result).
    #[test]
    fn missing_prompt_is_tool_error() {
        let out = run_image_generate(&json!({"aspect_ratio": "square"}), None);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v["error"].as_str().unwrap().contains("prompt is required"));
    }

    /// Default seam (no backend configured) → German not-available error, never fake success.
    #[test]
    fn default_stub_returns_german_not_available() {
        let out = run_image_generate(&json!({"prompt": "a red fox"}), None);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
        assert_eq!(v["image"], Value::Null);
        assert_eq!(v["error_type"], "no_backend");
        assert!(v["error"].as_str().unwrap().contains("nicht verfügbar"));
    }

    /// Dispatch reaches the injected provider with clamped args and returns its upstream shape.
    #[test]
    fn dispatch_reaches_provider_with_clamped_args() {
        let p = FakeProvider {
            available: true,
            last_call: Mutex::new(None),
        };
        let out = run_image_generate(
            &json!({"prompt": "a red fox", "aspect_ratio": "bogus-value"}),
            Some(&p),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["image"], "https://example.com/img.png");
        // Invalid aspect ratio coerced to landscape (upstream clamp semantics).
        let (prompt, ar) = p.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(prompt, "a red fox");
        assert_eq!(ar, DEFAULT_ASPECT_RATIO);
    }

    /// Provider failure → upstream `_provider_error` envelope with the provider's error type.
    #[test]
    fn provider_failure_uses_provider_error_envelope() {
        struct Failing;
        impl ImageGenProvider for Failing {
            fn name(&self) -> &str {
                "failing"
            }
            fn is_available(&self) -> bool {
                true
            }
            fn generate(
                &self,
                _p: &str,
                _a: &str,
                _i: Option<&str>,
                _r: Option<Vec<String>>,
                _u: Option<bool>,
            ) -> Result<Value, (String, String)> {
                Err(("FAL request timed out".to_string(), "timeout".to_string()))
            }
        }
        let out = run_image_generate(&json!({"prompt": "x"}), Some(&Failing));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
        assert_eq!(v["error_type"], "timeout");
        assert_eq!(v["error"], "FAL request timed out");
    }

    #[test]
    fn multi_provider_image_gen_mock_roundtrip() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut sock = stream;
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("fal-ai") {
                        r#"{"images":[{"url":"https://cdn.fal.ai/out.png"}]}"#
                    } else if req.contains("chat/completions") {
                        r#"{"choices":[{"message":{"images":[{"image_url":{"url":"https://or.example/or.png"}}]}}]}"#
                    } else {
                        r#"{"data":[{"url":"https://cdn.openai.com/gen.png"}]}"#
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
        for (pid, expected) in [
            ("openai", "https://cdn.openai.com/gen.png"),
            ("fal", "https://cdn.fal.ai/out.png"),
            ("openrouter", "https://or.example/or.png"),
            ("xai", "https://cdn.openai.com/gen.png"),
        ] {
            let p = MultiProviderImageGen {
                preferred_provider: Some(pid.into()),
                api_key_override: Some("key-test".into()),
                base_url_override: Some(base.clone()),
                allow_private_endpoints: true,
                ..Default::default()
            };
            assert!(p.is_available());
            let out = run_image_generate(&json!({"prompt": "mountain sunset"}), Some(&p));
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["success"], true, "{pid}: {out}");
            assert_eq!(v["image"], expected, "{pid}");
        }
    }

    #[test]
    fn multi_provider_image_gen_from_configs_reads_sqlite_map_without_env() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured_headers = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap_srv = std::sync::Arc::clone(&captured_headers);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let cap_req = std::sync::Arc::clone(&cap_srv);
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
                    cap_req.lock().unwrap().push(head.clone());
                    let body = if head.contains("images/generations") {
                        r#"{"data":[{"url":"https://cdn.example/sqlite-img.png"}]}"#
                    } else if head.contains("fal-ai") {
                        r#"{"images":[{"url":"https://cdn.fal.ai/sqlite.png"}]}"#
                    } else if head.contains("v1/generate") {
                        r#"{"url":"https://api.krea.ai/k.png"}"#
                    } else {
                        r#"{"choices":[{"message":{"images":[{"image_url":{"url":"https://or.example/sqlite.png"}}]}}]}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                    let _ = sock.shutdown(std::net::Shutdown::Write);
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        for (pid, key_name, key_val, expected_url) in [
            ("deepinfra", "image_gen.deepinfra_api_key", "di-sqlite-1", "https://cdn.example/sqlite-img.png"),
            ("krea", "image_gen.krea_api_key", "kr-sqlite-2", "https://api.krea.ai/k.png"),
            ("openai", "image_gen.openai_api_key", "oa-sqlite-3", "https://cdn.example/sqlite-img.png"),
            ("fal", "image_gen.fal_api_key", "fal-sqlite-4", "https://cdn.fal.ai/sqlite.png"),
        ] {
            let mut cfgs = std::collections::HashMap::new();
            cfgs.insert("image_gen.provider".into(), pid.into());
            cfgs.insert("image_gen.base_url".into(), base.clone());
            cfgs.insert("image_gen.allow_private_endpoints".into(), "true".into());
            cfgs.insert(key_name.into(), key_val.into());
            let out = run_image_generate_with_configs(
                &json!({"prompt": "cyberpunk owl", "aspect_ratio": "square"}),
                &cfgs,
            );
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["success"], true, "{pid}: {out}");
            assert_eq!(v["image"], expected_url, "{pid}: {out}");
        }
        let hdrs = captured_headers.lock().unwrap();
        assert!(hdrs.iter().any(|h| h.contains("Bearer di-sqlite-1")));
        assert!(hdrs.iter().any(|h| h.contains("Key fal-sqlite-4")));
    }

    #[test]
    fn image_gen_from_configs_blocks_ssrf_and_propagates_http_errors() {
        use std::io::{Read, Write};
        let mut ssrf_cfg = std::collections::HashMap::new();
        ssrf_cfg.insert("image_gen.provider".into(), "openai".into());
        ssrf_cfg.insert("image_gen.openai_api_key".into(), "k".into());
        ssrf_cfg.insert("image_gen.base_url".into(), "http://169.254.169.254".into());
        let blocked = run_image_generate_with_configs(&json!({"prompt": "test"}), &ssrf_cfg);
        let bv: Value = serde_json::from_str(&blocked).unwrap();
        assert_eq!(bv["success"], false);
        assert_eq!(bv["error_type"], "ssrf_blocked");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf);
                let body = r#"{"error":"bad key"}"#;
                let resp = format!("HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.shutdown(std::net::Shutdown::Write);
            }
        });
        let mut err_cfg = std::collections::HashMap::new();
        err_cfg.insert("image_gen.provider".into(), "openai".into());
        err_cfg.insert("image_gen.openai_api_key".into(), "bad".into());
        err_cfg.insert("image_gen.base_url".into(), format!("http://127.0.0.1:{port}"));
        err_cfg.insert("image_gen.allow_private_endpoints".into(), "true".into());
        let out = run_image_generate_with_configs(&json!({"prompt": "test"}), &err_cfg);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);

        // Meta AI must NOT fall back to CUSTOM_API_KEY
        let mut meta_cfg = std::collections::HashMap::new();
        meta_cfg.insert("image_gen.provider".into(), "meta_ai".into());
        meta_cfg.insert("CUSTOM_API_KEY".into(), "should-not-be-used".into());
        let meta_prov = MultiProviderImageGen::from_configs(&meta_cfg);
        if std::env::var("META_AI_API_KEY").ok().filter(|s| !s.trim().is_empty()).is_none() {
            assert!(!meta_prov.is_available(), "meta_ai must ignore CUSTOM_API_KEY");
        }
        meta_cfg.insert("image_generation.meta_ai_api_key".into(), "meta-real-key".into());
        assert!(MultiProviderImageGen::from_configs(&meta_cfg).is_available());

        // SSRF hardening: localhost, *.localhost, *.local, metadata.goog, trailing dots, @ userinfo
        for bad_url in [
            "http://localhost:8080",
            "http://api.localhost.:8080",
            "http://box.local",
            "http://BOX.LOCAL.",
            "http://metadata.goog",
            "http://METADATA.GOOGLE.INTERNAL.",
            "https://user:pass@api.openai.com",
        ] {
            let mut c = std::collections::HashMap::new();
            c.insert("image_gen.provider".into(), "openai".into());
            c.insert("image_gen.openai_api_key".into(), "k".into());
            c.insert("image_gen.base_url".into(), bad_url.into());
            let r: Value = serde_json::from_str(&run_image_generate_with_configs(&json!({"prompt": "x"}), &c)).unwrap();
            assert_eq!(r["success"], false, "{bad_url}");
            assert_eq!(r["error_type"], "ssrf_blocked", "{bad_url}: {r}");
        }
    }
}
