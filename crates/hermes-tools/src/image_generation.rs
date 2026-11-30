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
}

impl MultiProviderImageGen {
    pub fn from_env() -> Self {
        Self::default()
    }

    fn resolve_provider(&self) -> Option<(String, String, String)> {
        let env = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let order: Vec<&str> = match self.preferred_provider.as_deref() {
            Some(p) if !p.trim().is_empty() => vec![p.trim()],
            _ => vec!["fal", "openai", "xai", "openrouter", "deepinfra", "krea", "meta_ai"],
        };
        for pid in order {
            let norm = pid.to_ascii_lowercase();
            let (default_base, key) = match norm.as_str() {
                "fal" => ("https://fal.run", self.api_key_override.clone().or_else(|| env("FAL_KEY"))),
                "openai" => ("https://api.openai.com", self.api_key_override.clone().or_else(|| env("OPENAI_API_KEY"))),
                "xai" => ("https://api.x.ai", self.api_key_override.clone().or_else(|| env("XAI_API_KEY"))),
                "openrouter" => ("https://openrouter.ai/api", self.api_key_override.clone().or_else(|| env("OPENROUTER_API_KEY"))),
                "deepinfra" => ("https://api.deepinfra.com", self.api_key_override.clone().or_else(|| env("DEEPINFRA_API_KEY"))),
                "krea" => ("https://api.krea.ai", self.api_key_override.clone().or_else(|| env("KREA_API_KEY"))),
                "meta_ai" | "meta" => (
                    "https://api.meta.ai",
                    self.api_key_override
                        .clone()
                        .or_else(|| env("META_AI_API_KEY"))
                        .or_else(|| env("CUSTOM_API_KEY")),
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
            let parsed = reqwest::Url::parse(&base)
                .map_err(|e| (format!("Ungültige Image-API-URL: {e}"), "invalid_url".to_string()))?;
            if let Some(h) = parsed.host_str()
                && let Ok(ip) = h.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>()
            {
                if crate::guardrails::GuardrailConfig::is_cloud_metadata_ip(ip) {
                    return Err(("Cloud-Metadata-IP blockiert".to_string(), "ssrf_blocked".to_string()));
                }
                if !allow_priv && crate::guardrails::GuardrailConfig::is_ssrf_blocked_ip(ip) {
                    return Err(("Private/Loopback-IP für Image-API blockiert".to_string(), "ssrf_blocked".to_string()));
                }
            }
            let size = match ar.as_str() {
                "square" => "1024x1024",
                "portrait" => "1024x1536",
                _ => "1536x1024",
            };
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(90))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| (e.to_string(), "client_error".to_string()))?;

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
            };
            assert!(p.is_available());
            let out = run_image_generate(&json!({"prompt": "mountain sunset"}), Some(&p));
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["success"], true, "{pid}: {out}");
            assert_eq!(v["image"], expected, "{pid}");
        }
    }
}
