//! Local inference discovery and provider clients for Hermes.
//!
//! `InferenceProvider` probes a host for running local servers (LM Studio on :1234,
//! Ollama on :11434, vLLM/llama.cpp on :8000/:8080) and lists their models; it also
//! speaks OpenAI-compatible /v1/chat/completions plus the native Anthropic
//! /v1/messages protocol. `ProviderErrorKind` classifies call failures so the agent
//! loop can decide whether to retry, wait or fall back to another model.

use anyhow::Result;
use reqwest::Client;
use serde_json::{Value, json};
use std::time::Duration;

// WP-K1: Vendored schema sanitizer (hermes-agent-ultra / Lumio-Research). Applied to
// local-provider tool schemas after `relax_json_schema` — see module docs.
pub mod catalog;
pub mod protocols;
pub mod schema_sanitizer;

mod discovery;
mod types;
#[cfg(test)]
mod tests;

pub use catalog::{
    PROVIDER_CATALOG, ProviderProtocol, ProviderSpec, lookup_provider, resolve_provider_defaults,
};
pub use types::*;
/// Client for one inference endpoint (OpenAI-compatible or Anthropic); `base_url` may already include a /v1 suffix — both forms are handled.
pub struct InferenceProvider {
    client: Client,
    pub base_url: String,
    pub api_key: Option<String>,
}

impl InferenceProvider {
    /// Öffentliche Variante der Local-Erkennung für Config-Entscheidungen außerhalb des Providers
    /// (z. B. `agent.reasoning_echo`-Default im Agent-Turn-Loop). Logik identisch zu vorher:
    /// lokaler Host ODER bekannter Inferenz-Port (1234 LM Studio, 11434 Ollama, 8080/8000 llama.cpp/vLLM).
    pub fn is_local_openai_url(base_url: &str) -> bool {
        let Ok(url) = reqwest::Url::parse(base_url.trim()) else {
            return false;
        };
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let clean = host.trim_start_matches('[').trim_end_matches(']');
        matches!(clean, "127.0.0.1" | "localhost" | "::1")
            || matches!(url.port(), Some(1234 | 11434 | 8080 | 8000))
    }
    /// Create with the default 600s idle-read timeout (matches streaming LLM workloads).
    pub fn new(base_url: String, api_key: Option<String>) -> Self {
        Self::new_with_timeout(base_url, api_key, 600)
    }

    fn build_no_redirect_client(connect_secs: u64, idle_secs: u64) -> Client {
        match Client::builder()
            .connect_timeout(Duration::from_secs(connect_secs))
            .read_timeout(Duration::from_secs(idle_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(
                    "InferenceProvider HTTP client build failed ({err}); falling back to minimal no-proxy, no-redirect client"
                );
                Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .expect("minimal no-redirect reqwest::Client must build")
            }
        }
    }

    /// Create with an explicit idle-read timeout in seconds (and bounded connect timeout) so
    /// slow-but-active SSE streams are never killed mid-generation by a whole-request deadline.
    pub fn new_with_timeout(base_url: String, api_key: Option<String>, timeout_secs: u64) -> Self {
        let idle_secs = timeout_secs.max(1);
        let connect_secs = idle_secs.min(15);
        let client = Self::build_no_redirect_client(connect_secs, idle_secs);

        Self {
            client,
            base_url,
            api_key,
        }
    }

    fn classify_reqwest_error(
        err: &reqwest::Error,
        default_kind: ProviderErrorKind,
    ) -> (ProviderErrorKind, String) {
        use std::error::Error as _;
        let mut msg = err.to_string();
        let mut is_timeout = err.is_timeout();
        let mut cur = err.source();
        let mut causes = Vec::new();
        while let Some(src) = cur {
            let s = src.to_string();
            let lower = s.to_ascii_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                is_timeout = true;
            }
            if !msg.contains(&s) && causes.last().map(|p: &String| p != &s).unwrap_or(true) {
                causes.push(s);
            }
            cur = src.source();
        }
        if !causes.is_empty() {
            msg = format!("{}: {}", msg, causes.join(": "));
        }
        let kind = if is_timeout {
            ProviderErrorKind::Timeout
        } else {
            default_kind
        };
        (kind, msg)
    }

    /// Schema-Relaxation für lokale Qwen / llama.cpp Modelle (Entfernen von $ref, Bounds-Checks)
    pub fn relax_json_schema(mut schema: Value) -> Value {
        Self::clean_schema_node(&mut schema);
        schema
    }

    fn clean_schema_node(val: &mut Value) {
        match val {
            Value::Object(map) => {
                // $ref auflösen bzw. entfernen falls nicht aufgelöst
                map.remove("$schema");
                map.remove("$ref");

                // Bounds-Check für Qwen
                // Local Qwen models reject maximum > 1999, so clamp larger bounds down.
                if let Some(max_val) = map.get_mut("maximum")
                    && let Some(num) = max_val.as_i64()
                    && num > 1999
                {
                    *max_val = json!(1999);
                }

                for (_k, v) in map.iter_mut() {
                    Self::clean_schema_node(v);
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    Self::clean_schema_node(item);
                }
            }
            _ => {}
        }
    }

    /// VRAM-Auto-Load vor Prompt-Start (Preload)
    pub async fn preload_model_vram(&self, model: &str) -> Result<()> {
        let url = format!(
            "{}/v1/chat/completions",
            self.base_url.trim_end_matches('/')
        );
        // A 1-token completion forces the server to load the model weights into VRAM.
        let body = json!({
            "model": model,
            "messages": [{"role": "system", "content": "ping"}],
            "max_tokens": 1
        });

        let mut req = self.client.post(&url).json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }

        // L-07: Fehler und HTTP-Status werden jetzt gemeldet statt stillschweigend verworfen.
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            anyhow::bail!(
                "VRAM-Preload fehlgeschlagen (HTTP {}): {}",
                status,
                err_text
            );
        }
        Ok(())
    }

    /// Führt eine Chat-Completion Anfrage aus (OpenAI-kompatibel für LM Studio, Ollama, vLLM).
    /// H-07: Anthropic-Endpoints werden jetzt mit dem nativen /v1/messages-Protokoll angesprochen.
    pub async fn chat_completion(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
    ) -> Result<Value> {
        self.chat_completion_typed(model, messages, tools, temperature, max_tokens)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e))
    }

    fn openai_chat_completions_url(&self) -> String {
        let base = protocols::strip_protocol_fragment(&self.base_url);
        if base.ends_with("/v1") {
            format!("{}/chat/completions", base)
        } else if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{}/v1/chat/completions", base)
        }
    }

    fn is_local_openai_endpoint(&self) -> bool {
        Self::is_local_openai_url(&self.base_url)
    }

    fn is_anthropic_host(&self) -> bool {
        reqwest::Url::parse(self.base_url.trim())
            .ok()
            .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case("api.anthropic.com")))
            .unwrap_or(false)
    }

    /// Blocks leaking packed AWS Bedrock credentials (`AKIA...:secret:region`) as an OpenAI/Anthropic/Vertex Bearer or API key.
    pub(crate) fn is_packed_aws_key(key: &str) -> bool {
        let t = key.trim();
        (t.starts_with("AKIA") || t.starts_with("ASIA")) && t.split(':').count() >= 3
    }

    fn is_qwen4_model(model: &str) -> bool {
        model.trim().to_ascii_lowercase().contains("qwen4")
    }

    fn apply_reasoning_options(
        &self,
        body: &mut Value,
        model: &str,
        effort: Option<ReasoningEffort>,
    ) {
        if self.is_local_openai_endpoint() && Self::is_qwen4_model(model) {
            // LM Studio & OpenAI-compatible HTTP validators accept ONLY OpenAI-standard
            // `reasoning_effort` values (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`)
            // and reject `"off"` with HTTP 400 (`invalid_value`). Always send `"none"` at top
            // level while keeping `enable_thinking: false` + `preserve_thinking: true` in
            // `chat_template_kwargs` so multi-turn KV-cache prefixes stay intact.
            match effort {
                Some(ReasoningEffort::None) => {
                    body["reasoning_effort"] = json!("none");
                    body["chat_template_kwargs"] = json!({
                        "enable_thinking": false,
                        "preserve_thinking": true
                    });
                }
                Some(ReasoningEffort::Minimal | ReasoningEffort::Low) => {
                    body["reasoning_effort"] = json!("low");
                    body["chat_template_kwargs"] = json!({ "preserve_thinking": true });
                }
                Some(ReasoningEffort::Medium | ReasoningEffort::High) => {
                    body["reasoning_effort"] = json!("high");
                    body["chat_template_kwargs"] = json!({ "preserve_thinking": true });
                }
                None => {
                    body["chat_template_kwargs"] = json!({ "preserve_thinking": true });
                }
            }
            return;
        }
        let Some(eff) = effort else { return; };
        match eff {
            ReasoningEffort::None => {
                if self.is_local_openai_endpoint() {
                    body["reasoning_effort"] = json!("none");
                    body["chat_template_kwargs"] = json!({ "enable_thinking": false });
                } else {
                    body["reasoning_effort"] = json!("minimal");
                }
            }
            other => {
                body["reasoning_effort"] = json!(other.as_openai_str());
            }
        }
    }

    fn anthropic_messages_url(&self) -> String {
        let base = protocols::strip_protocol_fragment(&self.base_url);
        if base.ends_with("/v1") || (self.is_anthropic_host() && base.contains("api.anthropic.com/v1")) {
            format!("{}/messages", base)
        } else {
            format!("{}/v1/messages", base)
        }
    }

    /// Phase 2.2: Typisierte Variante mit Error-Classification für die Fallback-Kette.
    pub async fn chat_completion_typed(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
    ) -> std::result::Result<Value, ProviderCallError> {
        let opts = InferenceOptions {
            temperature,
            max_tokens,
            ..Default::default()
        };
        self.chat_completion_typed_with_options(model, messages, tools, opts)
            .await
    }

    /// Wie [`Self::chat_completion_typed`], erlaubt aber explizite `InferenceOptions`
    /// (z. B. `cache_prompt: Some(false)` & `reasoning_effort: Some(ReasoningEffort::None)` für
    /// Hintergrund-Summarizer, damit kein fremder KV-Cache-Slot verdrängt wird).
    pub async fn chat_completion_typed_with_options(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: InferenceOptions,
    ) -> std::result::Result<Value, ProviderCallError> {
        match protocols::detect_protocol(&self.base_url) {
            ProviderProtocol::AnthropicMessages => {
                return self
                    .chat_completion_anthropic(model, messages, tools, opts.temperature, opts.max_tokens)
                    .await;
            }
            ProviderProtocol::OpenAiResponses => {
                return self
                    .chat_completion_responses(model, messages, tools, &opts, None)
                    .await;
            }
            ProviderProtocol::BedrockConverse => {
                return self
                    .chat_completion_bedrock(model, messages, tools, &opts, None)
                    .await;
            }
            ProviderProtocol::VertexAi => {
                return self
                    .chat_completion_vertex(model, messages, tools, &opts, None)
                    .await;
            }
            ProviderProtocol::OpenAiChat | ProviderProtocol::Gemini => {}
        }

        let normalized = normalize_openai_messages(messages);
        let url = self.openai_chat_completions_url();
        let mut body = json!({
            "model": model,
            "messages": normalized,
            "temperature": opts.temperature.unwrap_or(0.7),
            "max_tokens": opts.max_tokens.unwrap_or(2048),
        });
        if let Some(tp) = opts.top_p {
            body["top_p"] = json!(tp);
        }
        if opts.reasoning_effort.is_some() {
            self.apply_reasoning_options(&mut body, model, opts.reasoning_effort);
        }

        if self.is_local_openai_endpoint() {
            match opts.cache_prompt {
                Some(false) => body["cache_prompt"] = json!(false),
                Some(true) | None => body["cache_prompt"] = json!(true),
            }
            if let Some(slot) = opts.kv_cache_slot {
                body["id_slot"] = json!(slot);
            }
        }
        if let Some(t) = tools
            && !t.is_empty()
        {
            let mut sanitized = t.to_vec();
            crate::schema_sanitizer::sanitize_tool_schemas_in_place(&mut sanitized);
            body["tools"] = json!(sanitized);
        }

        let mut req = self.client.post(&url).json(&body);
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            if Self::is_packed_aws_key(key) {
                return Err(ProviderCallError {
                    kind: ProviderErrorKind::Auth,
                    status: Some(401),
                    message: "AWS Bedrock-Credentials dürfen nicht als OpenAI-Bearer-Token gesendet werden (URL/Protokoll prüfen).".to_string(),
                });
            }
            req = req.bearer_auth(key);
        }

        let mut val = self.send_and_check(req, "Inferenz").await?;
        Self::normalize_local_cache_usage(&mut val, None);
        Ok(val)
    }

    /// WP-5.1: SSE-Streaming-Variante von `chat_completion_typed` (Content-Callback-Kurzform).
    pub async fn chat_completion_stream(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
        on_chunk: Option<StreamTextCallback>,
    ) -> std::result::Result<Value, ProviderCallError> {
        self.chat_completion_stream_with_events(
            model,
            messages,
            tools,
            temperature,
            max_tokens,
            StreamCallbacks {
                on_content: on_chunk,
                on_reasoning: None,
                on_tool_start: None,
            },
        )
        .await
    }

    /// Streaming chat completion emitting live content and reasoning/thinking deltas for OpenAI and Anthropic SSE.
    pub async fn chat_completion_stream_with_events(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
        callbacks: StreamCallbacks,
    ) -> std::result::Result<Value, ProviderCallError> {
        self.chat_completion_stream_with_options(
            model,
            messages,
            tools,
            InferenceOptions {
                temperature,
                top_p: None,
                max_tokens,
                reasoning_effort: None,
                service_tier: None,
                ..Default::default()
            },
            callbacks,
        )
        .await
    }

    /// Streaming chat completion supporting full inference options (`temperature`, `top_p`, `max_tokens`)
    /// and capturing token `usage` across OpenAI & Anthropic SSE endpoints.
    pub async fn chat_completion_stream_with_options(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: InferenceOptions,
        mut callbacks: StreamCallbacks,
    ) -> std::result::Result<Value, ProviderCallError> {
        match protocols::detect_protocol(&self.base_url) {
            ProviderProtocol::AnthropicMessages => {
                return self
                    .chat_completion_anthropic_stream_with_events(
                        model,
                        messages,
                        tools,
                        opts,
                        callbacks,
                    )
                    .await;
            }
            ProviderProtocol::OpenAiResponses => {
                return self
                    .chat_completion_responses(model, messages, tools, &opts, Some(callbacks))
                    .await;
            }
            ProviderProtocol::BedrockConverse => {
                return self
                    .chat_completion_bedrock(model, messages, tools, &opts, Some(callbacks))
                    .await;
            }
            ProviderProtocol::VertexAi => {
                return self
                    .chat_completion_vertex(model, messages, tools, &opts, Some(callbacks))
                    .await;
            }
            ProviderProtocol::OpenAiChat | ProviderProtocol::Gemini => {}
        }

        let normalized = normalize_openai_messages(messages);
        let url = self.openai_chat_completions_url();
        let mut body = json!({
            "model": model,
            "messages": normalized,
            "temperature": opts.temperature.unwrap_or(0.7),
            "max_tokens": opts.max_tokens.unwrap_or(2048),
            "stream": true,
            "stream_options": {"include_usage": true},
        });
        if let Some(tp) = opts.top_p {
            body["top_p"] = json!(tp);
        }
        if let Some(tier) = opts.service_tier
            && let Some(api_tier) = tier.as_api_str()
            && !self.is_local_openai_endpoint()
        {
            body["service_tier"] = json!(api_tier);
        }
        self.apply_reasoning_options(&mut body, model, opts.reasoning_effort);
        if self.is_local_openai_endpoint() {
            if opts.cache_prompt.unwrap_or(true) {
                body["cache_prompt"] = json!(true);
            }
            if let Some(slot) = opts.kv_cache_slot {
                body["id_slot"] = json!(slot);
            }
        } else if let Some(ref cache_key) = opts.prompt_cache_key {
            let trimmed: String = cache_key.trim().chars().take(64).collect();
            if !trimmed.is_empty() && !self.is_anthropic_host() {
                body["prompt_cache_key"] = json!(trimmed);
            }
        }
        if let Some(t) = tools
            && !t.is_empty()
        {
            let mut sanitized = t.to_vec();
            crate::schema_sanitizer::sanitize_tool_schemas_in_place(&mut sanitized);
            body["tools"] = json!(sanitized);
        }

        let mut req = self.client.post(&url).json(&body);
        if let Some(ref cache_key) = opts.prompt_cache_key {
            let trimmed: String = cache_key.trim().chars().take(64).collect();
            if !trimmed.is_empty() {
                req = req.header("x-client-request-id", trimmed);
            }
        }
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            if Self::is_packed_aws_key(key) {
                return Err(ProviderCallError {
                    kind: ProviderErrorKind::Auth,
                    status: Some(401),
                    message: "AWS Bedrock-Credentials dürfen nicht als OpenAI-Bearer-Token gesendet werden (URL/Protokoll prüfen).".to_string(),
                });
            }
            req = req.bearer_auth(key);
        }

        let req_started = std::time::Instant::now();
        let (status_u16, is_sse, resp) = self.post_for_stream(req, "Inferenz").await?;
        if !is_sse {
            return Self::read_json_fallback(resp, status_u16, "Inferenz").await;
        }

        let mut content = String::new();
        let mut reasoning = String::new();
        let mut tool_calls: std::collections::BTreeMap<usize, Value> =
            std::collections::BTreeMap::new();
        let mut emitted_tool_starts: std::collections::HashSet<usize> = std::collections::HashSet::new();
        let mut finish_reason: Option<String> = None;
        let mut usage: Option<Value> = None;
        let mut first_token_at: Option<std::time::Instant> = None;
        let mut last_token_at: Option<std::time::Instant> = None;
        let mut provider_tps: Option<f64> = None;
        let mut provider_ttft_secs: Option<f64> = None;
        let mut provider_prefill_tps: Option<f64> = None;
        let mut splitter = ThinkStreamSplitter::default();
        let mut stream_err: Option<ProviderCallError> = None;
        let mut done = false;
        let mut provider_cache_n: Option<u64> = None;

        Self::consume_sse_lines(resp, status_u16, "Inferenz", |line| {
            if done || stream_err.is_some() {
                return;
            }
            let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
                return;
            };
            if payload == "[DONE]" {
                done = true;
                return;
            }
            let Ok(evt) = serde_json::from_str::<Value>(payload) else {
                return;
            };
            if let Some(err) = evt.get("error") {
                let (kind, message) = format_stream_error_message(err);
                stream_err = Some(ProviderCallError {
                    kind,
                    status: Some(status_u16),
                    message,
                });
                return;
            }
            if let Some(st) = evt.get("stats").and_then(|v| v.as_object()) {
                if let Some(tps) = st.get("tokens_per_second").and_then(|v| v.as_f64()).filter(|v| *v > 0.0) {
                    provider_tps = Some(tps);
                }
                if let Some(ttft) = st.get("time_to_first_token").and_then(|v| v.as_f64()).filter(|v| *v >= 0.0) {
                    provider_ttft_secs = Some(ttft);
                }
                if let Some(cn) = st
                    .get("cached_prompt_tokens")
                    .or_else(|| st.get("cachedTokensCount"))
                    .or_else(|| st.get("cachedTokenCount"))
                    .or_else(|| st.get("cached_tokens"))
                    .and_then(|v| v.as_u64())
                    .filter(|v| *v > 0)
                {
                    provider_cache_n = Some(cn);
                }
            }
            if let Some(tm) = evt.get("timings").and_then(|v| v.as_object()) {
                if let Some(tps) = tm.get("predicted_per_second").and_then(|v| v.as_f64()).filter(|v| *v > 0.0) {
                    provider_tps = Some(tps);
                }
                if let Some(ptps) = tm.get("prompt_per_second").and_then(|v| v.as_f64()).filter(|v| *v > 0.0) {
                    provider_prefill_tps = Some(ptps);
                }
                if let Some(pms) = tm.get("prompt_ms").and_then(|v| v.as_f64()).filter(|v| *v >= 0.0) {
                    provider_ttft_secs = Some(pms / 1000.0);
                }
                // Phase 5 (K6): llama.cpp / LM Studio meldet wiederverwendete Prefix-Tokens in `timings.cache_n`
                if let Some(cn) = tm.get("cache_n").and_then(|v| v.as_u64()).filter(|v| *v > 0) {
                    provider_cache_n = Some(cn);
                }
            }
            if let Some(delta) = evt["choices"].get(0).and_then(|c| c.get("delta")) {
                let has_r = delta["reasoning_content"]
                    .as_str()
                    .or_else(|| delta["reasoning"].as_str())
                    .is_some_and(|s| !s.is_empty());
                let has_c = delta["content"].as_str().is_some_and(|s| !s.is_empty());
                let has_tc = delta["tool_calls"].as_array().is_some_and(|a| !a.is_empty());
                if has_r || has_c || has_tc {
                    let now_tok = std::time::Instant::now();
                    if first_token_at.is_none() {
                        first_token_at = Some(now_tok);
                    }
                    last_token_at = Some(now_tok);
                }
                if let Some(r) = delta["reasoning_content"]
                    .as_str()
                    .or_else(|| delta["reasoning"].as_str())
                {
                    reasoning.push_str(r);
                    callbacks.emit_reasoning(r);
                }
                if let Some(c) = delta["content"].as_str() {
                    splitter.feed(c, &mut |is_r, text| {
                        if is_r {
                            reasoning.push_str(text);
                            callbacks.emit_reasoning(text);
                        } else {
                            content.push_str(text);
                            callbacks.emit_content(text);
                        }
                    });
                }
                for tc in delta["tool_calls"].as_array().into_iter().flatten() {
                    let idx = tc["index"].as_u64().unwrap_or(0) as usize;
                    let slot = tool_calls.entry(idx).or_insert_with(|| {
                        json!({"type": "function", "id": "", "function": {"name": "", "arguments": ""}})
                    });
                    if let Some(id) = tc["id"].as_str()
                        && !id.is_empty()
                    {
                        slot["id"] = json!(id);
                    }
                    if let Some(name) = tc["function"]["name"].as_str()
                        && !name.is_empty()
                    {
                        let existing = slot["function"]["name"].as_str().unwrap_or("");
                        if existing.is_empty() || name.starts_with(existing) {
                            slot["function"]["name"] = json!(name);
                        } else if existing != name {
                            slot["function"]["name"] = Value::String(format!("{existing}{name}"));
                        }
                        let current_name = slot["function"]["name"].as_str().unwrap_or("");
                        if !current_name.trim().is_empty() && emitted_tool_starts.insert(idx) {
                            let call_id_now = slot["id"].as_str().unwrap_or("");
                            callbacks.emit_tool_start(idx, call_id_now, current_name);
                        }
                    }
                    if let Some(args) = tc["function"]["arguments"].as_str() {
                        slot["function"]["arguments"] = Value::String(
                            slot["function"]["arguments"]
                                .as_str()
                                .unwrap_or("")
                                .to_string()
                                + args,
                        );
                    }
                }
            }
            if let Some(u) = evt.get("usage").filter(|v| v.is_object()) {
                usage = Some(u.clone());
            }
            if let Some(fr) = evt["choices"]
                .get(0)
                .and_then(|c| c.get("finish_reason"))
                .and_then(|v| v.as_str())
            {
                finish_reason = Some(fr.to_string());
            }
        })
        .await?;

        if let Some(err) = stream_err {
            return Err(err);
        }

        splitter.finish(&mut |is_r, text| {
            if is_r {
                reasoning.push_str(text);
                callbacks.emit_reasoning(text);
            } else {
                content.push_str(text);
                callbacks.emit_content(text);
            }
        });

        let ttft_secs = provider_ttft_secs.or_else(|| {
            first_token_at.map(|ft| ft.saturating_duration_since(req_started).as_secs_f64())
        });
        let decode_secs = match (first_token_at, last_token_at) {
            (Some(ft), Some(lt)) => Some(lt.saturating_duration_since(ft).as_secs_f64().max(0.01)),
            _ => None,
        };

        let mut out = Self::assemble_stream_response(
            model,
            content,
            reasoning,
            tool_calls,
            finish_reason,
            usage,
        );
        Self::normalize_local_cache_usage(&mut out, provider_cache_n);
        out["_stream_metrics"] = json!({
            "ttft_secs": ttft_secs,
            "decode_secs": decode_secs,
            "provider_tps": provider_tps,
            "prefill_tps": provider_prefill_tps,
            "cache_n": provider_cache_n,
        });
        Ok(out)
    }

    /// Phase 5 (K6): Normalisiert llama.cpp-/LM-Studio-Cache-Telemetrie (`timings.cache_n` /
    /// `stats.cached_prompt_tokens`) in `usage.cache_read_tokens`, falls der Server es nicht bereits
    /// über `usage.prompt_tokens_details.cached_tokens` ausweist.
    pub fn normalize_local_cache_usage(resp: &mut Value, streamed_cache_n: Option<u64>) {
        let already = resp["usage"]["cache_read_tokens"]
            .as_u64()
            .or_else(|| resp["usage"]["prompt_tokens_details"]["cached_tokens"].as_u64())
            .or_else(|| resp["usage"]["prompt_cache_hit_tokens"].as_u64())
            .unwrap_or(0);
        if already > 0 {
            return;
        }
        let cache_n = streamed_cache_n
            .or_else(|| resp["timings"]["cache_n"].as_u64())
            .or_else(|| resp["stats"]["cached_prompt_tokens"].as_u64())
            .or_else(|| resp["stats"]["cachedTokensCount"].as_u64())
            .or_else(|| resp["stats"]["cachedTokenCount"].as_u64())
            .or_else(|| resp["stats"]["cached_tokens"].as_u64())
            .or_else(|| resp["usage"]["cachedTokensCount"].as_u64())
            .or_else(|| resp["usage"]["cached_tokens"].as_u64())
            .unwrap_or(0);
        if cache_n > 0 {
            if !resp["usage"].is_object() {
                resp["usage"] = json!({});
            }
            resp["usage"]["cache_read_tokens"] = json!(cache_n);
        }
    }

    fn assemble_stream_response(
        model: &str,
        content: String,
        reasoning: String,
        tool_calls: std::collections::BTreeMap<usize, Value>,
        finish_reason: Option<String>,
        usage: Option<Value>,
    ) -> Value {
        let has_tools = !tool_calls.is_empty();
        let mut message = json!({ "role": "assistant", "content": content });
        if !reasoning.is_empty() {
            message["reasoning_content"] = json!(reasoning);
        }
        if has_tools {
            let tcs: Vec<Value> = tool_calls.into_values().collect();
            message["tool_calls"] = Value::Array(tcs);
        }
        let mut out = json!({
            "id": "stream",
            "object": "chat.completion",
            "model": model,
            "choices": [{
                "message": message,
                "finish_reason": finish_reason.unwrap_or_else(|| {
                    if has_tools { "tool_calls".to_string() } else { "stop".to_string() }
                }),
            }],
        });
        if let Some(u) = usage {
            out["usage"] = u;
        }
        out
    }

    async fn post_for_stream(
        &self,
        req: reqwest::RequestBuilder,
        label: &str,
    ) -> std::result::Result<(u16, bool, reqwest::Response), ProviderCallError> {
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let (kind, detail) = Self::classify_reqwest_error(&e, ProviderErrorKind::Unavailable);
                return Err(ProviderCallError {
                    kind,
                    status: None,
                    message: format!("{}-Verbindung fehlgeschlagen: {}", label, detail),
                });
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(ProviderCallError {
                kind: ProviderErrorKind::from_status(status.as_u16()),
                status: Some(status.as_u16()),
                message: format!("{}fehler HTTP {}: {}", label, status, err_text),
            });
        }

        let is_sse = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/event-stream");
        Ok((status.as_u16(), is_sse, resp))
    }

    async fn read_json_fallback(
        resp: reqwest::Response,
        status_u16: u16,
        label: &str,
    ) -> std::result::Result<Value, ProviderCallError> {
        match resp.json::<Value>().await {
            Ok(val) => Ok(val),
            Err(e) => {
                let (kind, detail) = Self::classify_reqwest_error(&e, ProviderErrorKind::Other);
                Err(ProviderCallError {
                    kind,
                    status: Some(status_u16),
                    message: format!("{}-Antwort ist kein gültiges JSON: {}", label, detail),
                })
            }
        }
    }

    async fn consume_sse_lines(
        resp: reqwest::Response,
        status_u16: u16,
        label: &str,
        mut on_line: impl FnMut(&str),
    ) -> std::result::Result<(), ProviderCallError> {
        use futures_util::StreamExt;
        let mut stream = resp.bytes_stream();
        let mut buf: Vec<u8> = Vec::new();
        const MAX_SSE_LINE_BYTES: usize = 8 * 1024 * 1024;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                let (kind, detail) =
                    Self::classify_reqwest_error(&e, ProviderErrorKind::Unavailable);
                ProviderCallError {
                    kind,
                    status: Some(status_u16),
                    message: format!("{}-Stream-Fehler: {}", label, detail),
                }
            })?;
            buf.extend_from_slice(&chunk);
            while let Some(pos) = Self::memchr_line_end(&buf) {
                let line_bytes = buf[..=pos].to_vec();
                buf.drain(..=pos);
                let line = String::from_utf8_lossy(&line_bytes).trim().to_string();
                on_line(&line);
            }
            if buf.len() > MAX_SSE_LINE_BYTES {
                return Err(ProviderCallError {
                    kind: ProviderErrorKind::Other,
                    status: Some(status_u16),
                    message: format!("{label}-Stream-Fehler: Einzelzeile überschreitet {MAX_SSE_LINE_BYTES} Bytes"),
                });
            }
        }
        if !buf.is_empty() {
            let tail = String::from_utf8_lossy(&buf).trim().to_string();
            if !tail.is_empty() {
                on_line(&tail);
            }
        }
        Ok(())
    }

    /// Erste Zeilenumbruch-Position (LF oder CRLF) in `buf` als Index des letzten Bytes der Zeile.
    fn memchr_line_end(buf: &[u8]) -> Option<usize> {
        for (i, b) in buf.iter().enumerate() {
            if *b == b'\n' {
                return Some(i);
            }
        }
        None
    }

    /// Phase 2.2: Sendet einen Request und klassifiziert Fehler (Auth/RateLimit/Timeout/Unavailable/BadRequest).
    async fn send_and_check(
        &self,
        req: reqwest::RequestBuilder,
        label: &str,
    ) -> std::result::Result<Value, ProviderCallError> {
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let (kind, detail) = Self::classify_reqwest_error(&e, ProviderErrorKind::Unavailable);
                return Err(ProviderCallError {
                    kind,
                    status: None,
                    message: format!("{}-Verbindung fehlgeschlagen: {}", label, detail),
                });
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            let err_prefix = if label.eq_ignore_ascii_case("inferenz") {
                "Inferenzfehler".to_string()
            } else {
                format!("{}-Inferenzfehler", label)
            };
            return Err(ProviderCallError {
                kind: ProviderErrorKind::from_status(status.as_u16()),
                status: Some(status.as_u16()),
                message: format!("{} HTTP {}: {}", err_prefix, status, err_text),
            });
        }

        Self::read_json_fallback(resp, status.as_u16(), label).await
    }

    fn openai_content_to_anthropic(content: Option<&Value>) -> Value {
        let Some(val) = content else {
            return Value::String(String::new());
        };
        let Some(parts) = val.as_array() else {
            return val.clone();
        };
        let converted: Vec<Value> = parts
            .iter()
            .filter_map(|p| match p.get("type").and_then(|t| t.as_str()) {
                Some("image_url") => {
                    let url = p
                        .get("image_url")
                        .and_then(|u| u.get("url"))
                        .and_then(|v| v.as_str())
                        .or_else(|| p.get("image_url").and_then(|v| v.as_str()))
                        .unwrap_or("")
                        .trim();
                    if let Some((meta, b64)) = url.strip_prefix("data:").and_then(|s| s.split_once(";base64,")) {
                        let media_type = if meta.is_empty() { "image/png" } else { meta };
                        Some(json!({
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": media_type,
                                "data": b64
                            }
                        }))
                    } else if url.starts_with("http://") || url.starts_with("https://") {
                        Some(json!({
                            "type": "image",
                            "source": { "type": "url", "url": url }
                        }))
                    } else {
                        None
                    }
                }
                Some("text") => Some(json!({
                    "type": "text",
                    "text": p.get("text").and_then(|v| v.as_str()).unwrap_or("")
                })),
                _ => Some(p.clone()),
            })
            .collect();
        Value::Array(converted)
    }

    /// Ruft ein OpenAI-kompatibles `/v1/embeddings`-Endpoint für lokales Hybrid-RAG auf.
    pub async fn embed_text(&self, model: &str, input: &str) -> Result<Vec<f32>> {
        let trimmed_input: String = input.chars().take(8192).collect();
        if trimmed_input.trim().is_empty() {
            return Err(anyhow::anyhow!("Embeddings-Eingabe darf nicht leer sein"));
        }
        let base = protocols::strip_protocol_fragment(&self.base_url);
        let url = if base.ends_with("/v1") {
            format!("{}/embeddings", base)
        } else {
            format!("{}/v1/embeddings", base)
        };
        let mut req = self.client.post(&url).json(&serde_json::json!({
            "model": model,
            "input": trimmed_input,
        }));
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            if Self::is_packed_aws_key(key) {
                return Err(anyhow::anyhow!(
                    "AWS Bedrock-Credentials dürfen nicht als Embeddings-Bearer-Token gesendet werden"
                ));
            }
            req = req.bearer_auth(key.trim());
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!("Embeddings HTTP {}: {}", status, txt));
        }
        let val: Value = resp.json().await?;
        let arr = val["data"][0]["embedding"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Embeddings-Antwort enthält kein data[0].embedding"))?;
        if arr.is_empty() {
            return Err(anyhow::anyhow!("Embeddings-Vektor ist leer"));
        }
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            let Some(f) = v.as_f64().map(|x| x as f32).filter(|x| x.is_finite()) else {
                return Err(anyhow::anyhow!(
                    "Embeddings-Vektor enthält ungültigen/nicht-endlichen Float-Wert"
                ));
            };
            out.push(f);
        }
        Ok(out)
    }

    fn build_anthropic_request(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: &InferenceOptions,
        stream: bool,
    ) -> std::result::Result<reqwest::RequestBuilder, ProviderCallError> {
        let url = self.anthropic_messages_url();
        let mut system_parts: Vec<String> = Vec::new();
        let mut msgs: Vec<Value> = Vec::new();
        for m in messages {
            match m["role"].as_str() {
                Some("system") => {
                    if let Some(c) = m["content"].as_str() {
                        system_parts.push(c.to_string());
                    }
                }
                Some("assistant") => {
                    let mut blocks = Vec::new();
                    if let Some(txt) = m.get("content").and_then(|v| v.as_str())
                        && !txt.is_empty()
                    {
                        blocks.push(json!({ "type": "text", "text": txt }));
                    } else if let Some(arr) = m.get("content").and_then(|v| v.as_array()) {
                        for b in arr {
                            blocks.push(b.clone());
                        }
                    }
                    if let Some(tcs) = m.get("tool_calls").and_then(|v| v.as_array()) {
                        for tc in tcs {
                            let id = tc["id"].as_str().unwrap_or("toolu_0");
                            let name = tc["function"]["name"]
                                .as_str()
                                .or_else(|| tc["name"].as_str())
                                .unwrap_or("tool");
                            let input: Value = tc["function"]["arguments"]
                                .as_str()
                                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                .or_else(|| tc["function"]["arguments"].clone().as_object().map(|o| Value::Object(o.clone())))
                                .unwrap_or_else(|| json!({}));
                            blocks.push(json!({
                                "type": "tool_use",
                                "id": id,
                                "name": name,
                                "input": input,
                            }));
                        }
                    }
                    if blocks.is_empty() {
                        blocks.push(json!({ "type": "text", "text": "" }));
                    }
                    msgs.push(json!({
                        "role": "assistant",
                        "content": blocks,
                    }));
                }
                Some("tool") => {
                    let tool_use_id = m["tool_call_id"].as_str().unwrap_or("toolu_0");
                    let content_str = m["content"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| m["content"].to_string());
                    let block = json!({
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": content_str,
                    });
                    // Aufeinanderfolgende Tool-Ergebnisse in einer einzelnen Anthropic-User-Nachricht bündeln.
                    let can_merge = msgs
                        .last()
                        .is_some_and(|prev| {
                            prev["role"].as_str() == Some("user")
                                && prev["content"]
                                    .as_array()
                                    .is_some_and(|arr| {
                                        arr.first()
                                            .and_then(|b| b["type"].as_str())
                                            == Some("tool_result")
                                    })
                        });
                    if can_merge {
                        if let Some(arr) = msgs
                            .last_mut()
                            .and_then(|p| p.get_mut("content"))
                            .and_then(|c| c.as_array_mut())
                        {
                            arr.push(block);
                        }
                    } else {
                        msgs.push(json!({
                            "role": "user",
                            "content": [block],
                        }));
                    }
                }
                _ => msgs.push(json!({
                    "role": m.get("role").cloned().unwrap_or(Value::String("user".into())),
                    "content": Self::openai_content_to_anthropic(m.get("content"))
                })),
            }
        }

        if let Some(last_msg) = msgs.last_mut()
            && let Some(arr) = last_msg.get_mut("content").and_then(|c| c.as_array_mut())
            && let Some(last_block) = arr.last_mut().and_then(|b| b.as_object_mut())
        {
            last_block.insert("cache_control".to_string(), json!({ "type": "ephemeral" }));
        }

        let mut body = json!({
            "model": model,
            "max_tokens": opts.max_tokens.unwrap_or(2048),
            "messages": msgs,
        });
        if stream {
            body["stream"] = json!(true);
        }
        if !system_parts.is_empty() {
            body["system"] = json!([{
                "type": "text",
                "text": system_parts.join("\n"),
                "cache_control": { "type": "ephemeral" }
            }]);
        }
        if let Some(temp) = opts.temperature {
            body["temperature"] = json!(temp);
        }
        if let Some(tp) = opts.top_p {
            body["top_p"] = json!(tp);
        }

        if let Some(t) = tools
            && !t.is_empty()
        {
            let mut atools: Vec<Value> = t
                .iter()
                .map(|tool| {
                    let f = &tool["function"];
                    json!({
                        "name": f.get("name").cloned().unwrap_or(Value::Null),
                        "description": f.get("description").cloned().unwrap_or(Value::String(String::new())),
                        "input_schema": f.get("parameters").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}}))
                    })
                })
                .collect();
            // Phase 5: Anthropic Prompt-Cache-Breakpoint auf das letzte Tool setzen,
            // damit System-Prompt + statische Tool-Schemata vollständig gecacht werden.
            if let Some(last_tool) = atools.last_mut().and_then(|v| v.as_object_mut()) {
                last_tool.insert(
                    "cache_control".to_string(),
                    json!({ "type": "ephemeral" }),
                );
            }
            if !atools.is_empty() {
                body["tools"] = Value::Array(atools);
            }
        }

        let mut req = self.client.post(&url).json(&body);
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            if Self::is_packed_aws_key(key) {
                return Err(ProviderCallError {
                    kind: ProviderErrorKind::Auth,
                    status: Some(401),
                    message: "AWS Bedrock-Credentials dürfen nicht als Anthropic x-api-key gesendet werden (URL/Protokoll prüfen).".to_string(),
                });
            }
            req = req.header("x-api-key", key.as_str());
        }
        Ok(req.header("anthropic-version", "2023-06-01"))
    }

    fn anthropic_response_to_openai(val: &Value) -> Value {
        let mut content = String::new();
        let mut reasoning = String::new();
        let mut tool_calls: Vec<Value> = Vec::new();
        let content_blocks: Vec<&Value> = val["content"]
            .as_array()
            .map(|arr| arr.iter().collect())
            .unwrap_or_default();
        for (i, block) in content_blocks.iter().enumerate() {
            match block["type"].as_str() {
                Some("thinking") => {
                    if let Some(t) = block["thinking"].as_str() {
                        reasoning.push_str(t);
                    }
                }
                Some("text") => content.push_str(block["text"].as_str().unwrap_or("")),
                Some("tool_use") => tool_calls.push(json!({
                    "id": block.get("id").cloned().unwrap_or_else(|| Value::String(format!("call_anthropic_{}", i))),
                    "type": "function",
                    "function": {
                        "name": block.get("name").cloned().unwrap_or(Value::Null),
                        "arguments": block.get("input").map(|v| v.to_string()).unwrap_or_else(|| "{}".into())
                    }
                })),
                _ => {}
            }
        }

        let mut message = json!({
            "role": "assistant",
            "content": content,
            "tool_calls": if tool_calls.is_empty() { Value::Null } else { Value::Array(tool_calls) }
        });
        if !reasoning.is_empty() {
            message["reasoning_content"] = json!(reasoning);
        }

        let mut out = json!({
            "choices": [{
                "message": message,
                "finish_reason": val.get("stop_reason").cloned().unwrap_or(Value::String("stop".into()))
            }]
        });
        if let Some(u) = val.get("usage").filter(|v| v.is_object()) {
            let pt = u["input_tokens"].as_u64().unwrap_or(0);
            let ct = u["output_tokens"].as_u64().unwrap_or(0);
            let cache_read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
            let cache_write = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
            out["usage"] = json!({
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": pt + ct,
                "cache_read_tokens": cache_read,
                "cache_write_tokens": cache_write
            });
        }
        out
    }

    /// H-07: Natives Anthropic /v1/messages Protokoll (x-api-key, system-Feld, content blocks).
    async fn chat_completion_anthropic(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
    ) -> std::result::Result<Value, ProviderCallError> {
        let opts = InferenceOptions {
            temperature,
            top_p: None,
            max_tokens,
            reasoning_effort: None,
            service_tier: None,
            ..Default::default()
        };
        let req = self.build_anthropic_request(model, messages, tools, &opts, false)?;
        let val: Value = self.send_and_check(req, "Anthropic-Inferenz").await?;
        Ok(Self::anthropic_response_to_openai(&val))
    }

    /// Streaming Anthropic `/v1/messages` SSE consumer emitting live thinking, text, and tool_use deltas.
    async fn chat_completion_anthropic_stream_with_events(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: InferenceOptions,
        mut callbacks: StreamCallbacks,
    ) -> std::result::Result<Value, ProviderCallError> {
        let req = self.build_anthropic_request(model, messages, tools, &opts, true)?;
        let (status_u16, is_sse, resp) = self.post_for_stream(req, "Anthropic-Inferenz").await?;
        if !is_sse {
            let val = Self::read_json_fallback(resp, status_u16, "Anthropic-Inferenz").await?;
            return Ok(Self::anthropic_response_to_openai(&val));
        }

        let mut content = String::new();
        let mut reasoning = String::new();
        let mut tool_calls: std::collections::BTreeMap<usize, Value> =
            std::collections::BTreeMap::new();
        let mut finish_reason: Option<String> = None;
        let mut prompt_tokens: Option<u64> = None;
        let mut completion_tokens: Option<u64> = None;
        let mut cache_read_tokens: Option<u64> = None;
        let mut cache_write_tokens: Option<u64> = None;
        let mut splitter = ThinkStreamSplitter::default();
        let mut stream_err: Option<ProviderCallError> = None;
        let mut stopped = false;

        Self::consume_sse_lines(resp, status_u16, "Anthropic-Inferenz", |line| {
            if stopped || stream_err.is_some() {
                return;
            }
            let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
                return;
            };
            let Ok(evt) = serde_json::from_str::<Value>(payload) else {
                return;
            };
            let evt_type = evt["type"].as_str().unwrap_or("");
            if evt_type == "error" || evt.get("error").is_some() {
                stream_err = Some(ProviderCallError {
                    kind: ProviderErrorKind::Other,
                    status: Some(status_u16),
                    message: format!("Anthropic-Stream-Fehler: {}", evt),
                });
                return;
            }
            match evt_type {
                "content_block_start" => {
                    let idx = evt["index"].as_u64().unwrap_or(0) as usize;
                    let cb = &evt["content_block"];
                    match cb["type"].as_str() {
                        Some("tool_use") => {
                            let cid = cb
                                .get("id")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("call_anthropic_{}", idx));
                            let cname = cb.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            if !cname.trim().is_empty() {
                                callbacks.emit_tool_start(idx, &cid, cname);
                            }
                            tool_calls.insert(
                                idx,
                                json!({
                                    "type": "function",
                                    "id": cid,
                                    "function": {
                                        "name": cb.get("name").cloned().unwrap_or(Value::Null),
                                        "arguments": ""
                                    }
                                }),
                            );
                        }
                        Some("text") => {
                            if let Some(t) = cb["text"].as_str()
                                && !t.is_empty()
                            {
                                splitter.feed(t, &mut |is_r, s| {
                                    if is_r {
                                        reasoning.push_str(s);
                                        callbacks.emit_reasoning(s);
                                    } else {
                                        content.push_str(s);
                                        callbacks.emit_content(s);
                                    }
                                });
                            }
                        }
                        Some("thinking") => {
                            if let Some(t) = cb["thinking"].as_str()
                                && !t.is_empty()
                            {
                                reasoning.push_str(t);
                                callbacks.emit_reasoning(t);
                            }
                        }
                        _ => {}
                    }
                }
                "content_block_delta" => {
                    let idx = evt["index"].as_u64().unwrap_or(0) as usize;
                    let d = &evt["delta"];
                    match d["type"].as_str() {
                        Some("text_delta") => {
                            if let Some(t) = d["text"].as_str() {
                                splitter.feed(t, &mut |is_r, s| {
                                    if is_r {
                                        reasoning.push_str(s);
                                        callbacks.emit_reasoning(s);
                                    } else {
                                        content.push_str(s);
                                        callbacks.emit_content(s);
                                    }
                                });
                            }
                        }
                        Some("thinking_delta") => {
                            if let Some(t) = d["thinking"].as_str() {
                                reasoning.push_str(t);
                                callbacks.emit_reasoning(t);
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(part) = d["partial_json"].as_str()
                                && let Some(slot) = tool_calls.get_mut(&idx)
                            {
                                let prev = slot["function"]["arguments"].as_str().unwrap_or("");
                                slot["function"]["arguments"] =
                                    Value::String(format!("{}{}", prev, part));
                            }
                        }
                        _ => {}
                    }
                }
                "content_block_stop" => {
                    let idx = evt["index"].as_u64().unwrap_or(0) as usize;
                    if let Some(slot) = tool_calls.get_mut(&idx)
                        && slot["function"]["arguments"].as_str().unwrap_or("").is_empty()
                    {
                        slot["function"]["arguments"] = Value::String("{}".to_string());
                    }
                }
                "message_start" => {
                    if let Some(pt) = evt["message"]["usage"]["input_tokens"].as_u64() {
                        prompt_tokens = Some(pt);
                    }
                    if let Some(cr) = evt["message"]["usage"]["cache_read_input_tokens"].as_u64() {
                        cache_read_tokens = Some(cr);
                    }
                    if let Some(cw) = evt["message"]["usage"]["cache_creation_input_tokens"].as_u64() {
                        cache_write_tokens = Some(cw);
                    }
                }
                "message_delta" => {
                    if let Some(ct) = evt["usage"]["output_tokens"].as_u64() {
                        completion_tokens = Some(ct);
                    }
                    if let Some(cr) = evt["usage"]["cache_read_input_tokens"].as_u64() {
                        cache_read_tokens = Some(cr);
                    }
                    if let Some(cw) = evt["usage"]["cache_creation_input_tokens"].as_u64() {
                        cache_write_tokens = Some(cw);
                    }
                    if let Some(sr) = evt["delta"]["stop_reason"].as_str() {
                        finish_reason = Some(sr.to_string());
                    }
                }
                "message_stop" => {
                    stopped = true;
                }
                _ => {}
            }
        })
        .await?;

        if let Some(err) = stream_err {
            return Err(err);
        }

        splitter.finish(&mut |is_r, s| {
            if is_r {
                reasoning.push_str(s);
                callbacks.emit_reasoning(s);
            } else {
                content.push_str(s);
                callbacks.emit_content(s);
            }
        });

        let usage = match (prompt_tokens, completion_tokens) {
            (Some(pt), Some(ct)) => Some(json!({
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": pt + ct,
                "cache_read_tokens": cache_read_tokens.unwrap_or(0),
                "cache_write_tokens": cache_write_tokens.unwrap_or(0)
            })),
            (Some(pt), None) => Some(json!({
                "prompt_tokens": pt,
                "completion_tokens": 0,
                "total_tokens": pt,
                "cache_read_tokens": cache_read_tokens.unwrap_or(0),
                "cache_write_tokens": cache_write_tokens.unwrap_or(0)
            })),
            (None, Some(ct)) => Some(json!({
                "prompt_tokens": 0,
                "completion_tokens": ct,
                "total_tokens": ct,
                "cache_read_tokens": cache_read_tokens.unwrap_or(0),
                "cache_write_tokens": cache_write_tokens.unwrap_or(0)
            })),
            (None, None) => None,
        };

        Ok(Self::assemble_stream_response(
            model,
            content,
            reasoning,
            tool_calls,
            finish_reason,
            usage,
        ))
    }
}

#[cfg(test)]
mod no_redirect_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn v059_provider_client_never_follows_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let leaked = Arc::new(AtomicBool::new(false));
        let leaked_srv = Arc::clone(&leaked);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let flag = Arc::clone(&leaked_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let resp = if path == "/leaked" {
                        flag.store(true, Ordering::SeqCst);
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        "HTTP/1.1 302 Found\r\nLocation: /leaked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let provider = InferenceProvider::new_with_timeout(
            format!("http://127.0.0.1:{port}"),
            Some("sk-secret-token".to_string()),
            10,
        );
        let resp = provider
            .client
            .get(format!("http://127.0.0.1:{port}/start"))
            .bearer_auth("sk-secret-token")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        assert!(
            !leaked.load(Ordering::SeqCst),
            "InferenceProvider client must never follow HTTP redirects"
        );
    }
}
