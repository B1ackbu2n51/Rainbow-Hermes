//! Zusätzliche Inferenz-Protokolle:
//! - OpenAI Responses API (`/v1/responses`, inkl. SSE-Streaming)
//! - AWS Bedrock Converse API (`/model/{modelId}/converse`, echte AWS SigV4-Signatur)
//! - Google Vertex AI (`generateContent` / `streamGenerateContent?alt=sse`)

use crate::{InferenceOptions, InferenceProvider, ProviderCallError, ProviderErrorKind, StreamCallbacks};
use crate::catalog::ProviderProtocol;
use hmac::{Hmac, Mac};
use reqwest::Url;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

pub fn detect_protocol(base_url: &str) -> ProviderProtocol {
    let trimmed = base_url.trim();
    if let Ok(url) = Url::parse(trimmed) {
        let frag = url.fragment().unwrap_or("").to_ascii_lowercase();
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let path = url.path().to_ascii_lowercase();
        if frag == "responses" || path.ends_with("/responses") || path.contains("/v1/responses") {
            return ProviderProtocol::OpenAiResponses;
        }
        if frag == "bedrock"
            || (host.starts_with("bedrock-runtime.") && host.ends_with(".amazonaws.com"))
        {
            return ProviderProtocol::BedrockConverse;
        }
        if frag == "vertex"
            || host == "aiplatform.googleapis.com"
            || host.ends_with("-aiplatform.googleapis.com")
            || path.ends_with(":generatecontent")
            || path.contains(":streamgeneratecontent")
        {
            return ProviderProtocol::VertexAi;
        }
        let is_loopback = matches!(
            host.trim_start_matches('[').trim_end_matches(']'),
            "127.0.0.1" | "localhost" | "::1"
        );
        if host == "api.anthropic.com"
            || frag == "anthropic"
            || (is_loopback && path.contains("api.anthropic.com"))
        {
            return ProviderProtocol::AnthropicMessages;
        }
        return ProviderProtocol::OpenAiChat;
    }
    ProviderProtocol::OpenAiChat
}

pub(crate) fn validate_model_segment(raw: &str, field: &str) -> std::result::Result<String, ProviderCallError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(ProviderCallError {
            kind: ProviderErrorKind::BadRequest,
            status: None,
            message: format!("Ungültiges {field}-Segment: '{raw}'"),
        });
    }
    Ok(trimmed.to_string())
}

pub fn strip_protocol_fragment(base_url: &str) -> &str {
    base_url.split('#').next().unwrap_or(base_url).trim_end_matches('/')
}

// ─────────────────────────── OpenAI Responses API ────────────────────────────

pub fn openai_responses_url(base_url: &str) -> String {
    let base = strip_protocol_fragment(base_url);
    if base.ends_with("/responses") {
        base.to_string()
    } else if base.ends_with("/v1") {
        format!("{base}/responses")
    } else {
        format!("{base}/v1/responses")
    }
}

pub fn build_responses_request_body(
    model: &str,
    messages: &[Value],
    tools: Option<&[Value]>,
    opts: &InferenceOptions,
    stream: bool,
) -> Value {
    let mut instructions: Vec<String> = Vec::new();
    let mut input: Vec<Value> = Vec::new();

    for m in messages {
        let role = m["role"].as_str().unwrap_or("user");
        match role {
            "system" => {
                if let Some(txt) = m["content"].as_str()
                    && !txt.trim().is_empty()
                {
                    instructions.push(txt.to_string());
                }
            }
            "tool" => {
                let call_id = m["tool_call_id"].as_str().unwrap_or("call_0");
                let out = m["content"].as_str().unwrap_or("");
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": call_id,
                    "output": out,
                }));
            }
            "assistant" => {
                if let Some(txt) = m["content"].as_str()
                    && !txt.is_empty()
                {
                    input.push(json!({
                        "role": "assistant",
                        "content": [{ "type": "output_text", "text": txt }]
                    }));
                }
                if let Some(tcs) = m["tool_calls"].as_array() {
                    for tc in tcs {
                        input.push(json!({
                            "type": "function_call",
                            "call_id": tc["id"].as_str().unwrap_or("call_0"),
                            "name": tc["function"]["name"].as_str().unwrap_or(""),
                            "arguments": tc["function"]["arguments"].as_str().unwrap_or("{}"),
                        }));
                    }
                }
            }
            _ => {
                let text = m["content"].as_str().unwrap_or("");
                input.push(json!({
                    "role": "user",
                    "content": [{ "type": "input_text", "text": text }]
                }));
            }
        }
    }

    let mut body = json!({
        "model": model,
        "input": input,
        "max_output_tokens": opts.max_tokens.unwrap_or(2048),
    });
    if stream {
        body["stream"] = json!(true);
    }
    if !instructions.is_empty() {
        body["instructions"] = json!(instructions.join("\n\n"));
    }
    if let Some(t) = opts.temperature {
        body["temperature"] = json!(t);
    }
    if let Some(eff) = opts.reasoning_effort {
        body["reasoning"] = json!({ "effort": eff.as_openai_str() });
    }
    if let Some(ref cache_key) = opts.prompt_cache_key {
        let trimmed: String = cache_key.trim().chars().take(64).collect();
        if !trimmed.is_empty() {
            body["prompt_cache_key"] = json!(trimmed);
        }
    }
    if let Some(t) = tools
        && !t.is_empty()
    {
        let rtools: Vec<Value> = t
            .iter()
            .filter_map(|tool| {
                let f = tool.get("function")?;
                Some(json!({
                    "type": "function",
                    "name": f.get("name")?.clone(),
                    "description": f.get("description").cloned().unwrap_or_else(|| json!("")),
                    "parameters": f.get("parameters").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}}))
                }))
            })
            .collect();
        if !rtools.is_empty() {
            body["tools"] = Value::Array(rtools);
        }
    }
    body
}

pub fn responses_json_to_openai(val: &Value, model: &str) -> Value {
    let mut text = val["output_text"].as_str().unwrap_or("").to_string();
    let mut reasoning = String::new();
    let mut tool_calls: Vec<Value> = Vec::new();

    if let Some(arr) = val["output"].as_array() {
        let mut collected = Vec::new();
        for item in arr {
            match item["type"].as_str().unwrap_or("") {
                "message" => {
                    if let Some(parts) = item["content"].as_array() {
                        for p in parts {
                            if let Some(t) = p["text"].as_str() {
                                collected.push(t.to_string());
                            }
                        }
                    }
                }
                "reasoning" => {
                    if let Some(parts) = item["summary"].as_array() {
                        for p in parts {
                            if let Some(t) = p["text"].as_str() {
                                reasoning.push_str(t);
                            }
                        }
                    }
                }
                "function_call" => {
                    tool_calls.push(json!({
                        "type": "function",
                        "id": item["call_id"].as_str().or_else(|| item["id"].as_str()).unwrap_or("call_0"),
                        "function": {
                            "name": item["name"].as_str().unwrap_or(""),
                            "arguments": item["arguments"].as_str().unwrap_or("{}")
                        }
                    }));
                }
                _ => {}
            }
        }
        if text.is_empty() && !collected.is_empty() {
            text = collected.join("");
        }
    }

    let mut message = json!({ "role": "assistant", "content": text });
    if !reasoning.is_empty() {
        message["reasoning_content"] = json!(reasoning);
    }
    let finish_reason = if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
        "tool_calls"
    } else {
        "stop"
    };
    let u = &val["usage"];
    let prompt_tokens = u["input_tokens"].as_u64().unwrap_or(0);
    let completion_tokens = u["output_tokens"].as_u64().unwrap_or(0);
    let cached_tokens = u["input_tokens_details"]["cached_tokens"]
        .as_u64()
        .unwrap_or(0);
    let mut usage_obj = json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens
    });
    if cached_tokens > 0 {
        usage_obj["cache_read_tokens"] = json!(cached_tokens);
        usage_obj["prompt_tokens_details"] = json!({ "cached_tokens": cached_tokens });
    }
    json!({
        "id": val["id"].as_str().unwrap_or("resp"),
        "object": "chat.completion",
        "model": val["model"].as_str().unwrap_or(model),
        "choices": [{ "message": message, "finish_reason": finish_reason }],
        "usage": usage_obj
    })
}

// ─────────────────────────── AWS Bedrock SigV4 ───────────────────────────────

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

#[allow(clippy::too_many_arguments)]
pub fn sigv4_signing_headers(
    method: &str,
    url: &str,
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    amz_date: &str, // Format: YYYYMMDDTHHMMSSZ
) -> Result<Vec<(String, String)>, String> {
    let parsed = Url::parse(url).map_err(|e| format!("Ungültige AWS-URL '{url}': {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "Host in AWS-URL fehlt".to_string())?;
    let host_hdr = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let date_stamp = amz_date.get(..8).ok_or_else(|| "Ungültiges amz_date".to_string())?;
    let payload_hash = sha256_hex(payload);

    let mut hdrs = BTreeMap::new();
    hdrs.insert("host".to_string(), host_hdr.clone());
    hdrs.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
    hdrs.insert("x-amz-date".to_string(), amz_date.to_string());
    if let Some(tok) = session_token.map(str::trim).filter(|s| !s.is_empty()) {
        hdrs.insert("x-amz-security-token".to_string(), tok.to_string());
    }

    let signed_headers: String = hdrs.keys().cloned().collect::<Vec<_>>().join(";");
    let mut canonical_headers = String::new();
    for (k, v) in &hdrs {
        canonical_headers.push_str(&format!("{k}:{}\n", v.trim()));
    }

    let raw_path = parsed.path();
    let canonical_uri = if raw_path.is_empty() { "/" } else { raw_path };
    let canonical_query = parsed.query().unwrap_or("");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig_hex: String = hmac_sha256(&k_signing, string_to_sign.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig_hex}"
    );
    let mut out = vec![
        ("Authorization".to_string(), auth),
        ("x-amz-date".to_string(), amz_date.to_string()),
        ("x-amz-content-sha256".to_string(), payload_hash),
    ];
    if let Some(tok) = session_token.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(("x-amz-security-token".to_string(), tok.to_string()));
    }
    Ok(out)
}

pub fn build_bedrock_converse_body(
    messages: &[Value],
    tools: Option<&[Value]>,
    opts: &InferenceOptions,
) -> Value {
    let mut system = Vec::new();
    let mut out_msgs = Vec::new();

    for m in messages {
        let role = m["role"].as_str().unwrap_or("user");
        match role {
            "system" => {
                if let Some(t) = m["content"].as_str()
                    && !t.trim().is_empty()
                {
                    system.push(json!({ "text": t }));
                }
            }
            "tool" => {
                let cid = m["tool_call_id"].as_str().unwrap_or("call_0");
                let text = m["content"].as_str().unwrap_or("");
                out_msgs.push(json!({
                    "role": "user",
                    "content": [{
                        "toolResult": {
                            "toolUseId": cid,
                            "content": [{ "text": text }]
                        }
                    }]
                }));
            }
            "assistant" => {
                let mut blocks = Vec::new();
                if let Some(t) = m["content"].as_str()
                    && !t.is_empty()
                {
                    blocks.push(json!({ "text": t }));
                }
                if let Some(tcs) = m["tool_calls"].as_array() {
                    for tc in tcs {
                        let input: Value = tc["function"]["arguments"]
                            .as_str()
                            .and_then(|s| serde_json::from_str(s).ok())
                            .unwrap_or_else(|| json!({}));
                        blocks.push(json!({
                            "toolUse": {
                                "toolUseId": tc["id"].as_str().unwrap_or("call_0"),
                                "name": tc["function"]["name"].as_str().unwrap_or(""),
                                "input": input
                            }
                        }));
                    }
                }
                if !blocks.is_empty() {
                    out_msgs.push(json!({ "role": "assistant", "content": blocks }));
                }
            }
            _ => {
                let text = m["content"].as_str().unwrap_or("");
                out_msgs.push(json!({ "role": "user", "content": [{ "text": text }] }));
            }
        }
    }

    let mut body = json!({
        "messages": out_msgs,
        "inferenceConfig": {
            "maxTokens": opts.max_tokens.unwrap_or(2048),
            "temperature": opts.temperature.unwrap_or(0.7),
        }
    });
    let enable_cache_points = opts.cache_prompt.unwrap_or(true);
    if !system.is_empty() {
        if enable_cache_points {
            system.push(json!({ "cachePoint": { "type": "default" } }));
        }
        body["system"] = Value::Array(system);
    }
    if let Some(t) = tools
        && !t.is_empty()
    {
        let mut btools: Vec<Value> = t
            .iter()
            .filter_map(|tool| {
                let f = tool.get("function")?;
                Some(json!({
                    "toolSpec": {
                        "name": f.get("name")?.clone(),
                        "description": f.get("description").cloned().unwrap_or_else(|| json!("")),
                        "inputSchema": {
                            "json": f.get("parameters").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}}))
                        }
                    }
                }))
            })
            .collect();
        if !btools.is_empty() {
            if enable_cache_points {
                btools.push(json!({ "cachePoint": { "type": "default" } }));
            }
            body["toolConfig"] = json!({ "tools": btools });
        }
    }
    body
}

pub fn bedrock_converse_to_openai(val: &Value, model: &str) -> Value {
    let mut content = String::new();
    let mut tool_calls = Vec::new();
    if let Some(blocks) = val["output"]["message"]["content"].as_array() {
        for b in blocks {
            if let Some(t) = b["text"].as_str() {
                content.push_str(t);
            } else if let Some(tu) = b.get("toolUse") {
                tool_calls.push(json!({
                    "type": "function",
                    "id": tu["toolUseId"].as_str().unwrap_or("call_0"),
                    "function": {
                        "name": tu["name"].as_str().unwrap_or(""),
                        "arguments": tu["input"].to_string()
                    }
                }));
            }
        }
    }
    let mut msg = json!({ "role": "assistant", "content": content });
    let finish = if !tool_calls.is_empty() {
        msg["tool_calls"] = Value::Array(tool_calls);
        "tool_calls"
    } else {
        "stop"
    };
    let in_t = val["usage"]["inputTokens"].as_u64().unwrap_or(0);
    let out_t = val["usage"]["outputTokens"].as_u64().unwrap_or(0);
    let cache_read = val["usage"]["cacheReadInputTokens"].as_u64().unwrap_or(0);
    let cache_write = val["usage"]["cacheWriteInputTokens"].as_u64().unwrap_or(0);
    let mut usage_obj = json!({
        "prompt_tokens": in_t,
        "completion_tokens": out_t,
        "total_tokens": in_t + out_t
    });
    if cache_read > 0 {
        usage_obj["cache_read_tokens"] = json!(cache_read);
    }
    if cache_write > 0 {
        usage_obj["cache_write_tokens"] = json!(cache_write);
    }
    json!({
        "id": "bedrock",
        "object": "chat.completion",
        "model": model,
        "choices": [{ "message": msg, "finish_reason": finish }],
        "usage": usage_obj
    })
}

// ─────────────────────────── Google Vertex AI ────────────────────────────────

pub fn vertex_url(base_url: &str, model: &str, stream: bool) -> String {
    let base = strip_protocol_fragment(base_url);
    let action = if stream { "streamGenerateContent?alt=sse" } else { "generateContent" };
    if base.ends_with(":generateContent") || base.contains(":streamGenerateContent") {
        base.to_string()
    } else if base.contains("/publishers/") {
        format!("{base}/models/{model}:{action}")
    } else {
        format!("{base}/publishers/google/models/{model}:{action}")
    }
}

pub fn build_vertex_request_body(
    messages: &[Value],
    tools: Option<&[Value]>,
    opts: &InferenceOptions,
) -> Value {
    let mut sys_parts = Vec::new();
    let mut contents = Vec::new();
    for m in messages {
        let role = m["role"].as_str().unwrap_or("user");
        match role {
            "system" => {
                if let Some(t) = m["content"].as_str()
                    && !t.trim().is_empty()
                {
                    sys_parts.push(json!({ "text": t }));
                }
            }
            "tool" => {
                let name = m["name"].as_str().unwrap_or("tool");
                let text = m["content"].as_str().unwrap_or("");
                contents.push(json!({
                    "role": "user",
                    "parts": [{
                        "functionResponse": {
                            "name": name,
                            "response": { "result": text }
                        }
                    }]
                }));
            }
            "assistant" => {
                let mut parts = Vec::new();
                if let Some(t) = m["content"].as_str()
                    && !t.is_empty()
                {
                    parts.push(json!({ "text": t }));
                }
                if let Some(tcs) = m["tool_calls"].as_array() {
                    for tc in tcs {
                        let args: Value = tc["function"]["arguments"]
                            .as_str()
                            .and_then(|s| serde_json::from_str(s).ok())
                            .unwrap_or_else(|| json!({}));
                        parts.push(json!({
                            "functionCall": {
                                "name": tc["function"]["name"].as_str().unwrap_or(""),
                                "args": args
                            }
                        }));
                    }
                }
                if !parts.is_empty() {
                    contents.push(json!({ "role": "model", "parts": parts }));
                }
            }
            _ => {
                let text = m["content"].as_str().unwrap_or("");
                contents.push(json!({ "role": "user", "parts": [{ "text": text }] }));
            }
        }
    }
    let mut body = json!({
        "contents": contents,
        "generationConfig": {
            "maxOutputTokens": opts.max_tokens.unwrap_or(2048),
            "temperature": opts.temperature.unwrap_or(0.7),
        }
    });
    if !sys_parts.is_empty() {
        body["systemInstruction"] = json!({ "parts": sys_parts });
    }
    if let Some(t) = tools
        && !t.is_empty()
    {
        let decls: Vec<Value> = t
            .iter()
            .filter_map(|tool| {
                let f = tool.get("function")?;
                Some(json!({
                    "name": f.get("name")?.clone(),
                    "description": f.get("description").cloned().unwrap_or_else(|| json!("")),
                    "parameters": f.get("parameters").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}}))
                }))
            })
            .collect();
        if !decls.is_empty() {
            body["tools"] = json!([{ "functionDeclarations": decls }]);
        }
    }
    body
}

pub fn vertex_response_to_openai(val: &Value, model: &str) -> Value {
    let mut content = String::new();
    let mut tool_calls = Vec::new();
    if let Some(parts) = val["candidates"][0]["content"]["parts"].as_array() {
        for (i, p) in parts.iter().enumerate() {
            if let Some(t) = p["text"].as_str() {
                content.push_str(t);
            } else if let Some(fc) = p.get("functionCall") {
                tool_calls.push(json!({
                    "type": "function",
                    "id": format!("call_v_{i}"),
                    "function": {
                        "name": fc["name"].as_str().unwrap_or(""),
                        "arguments": fc["args"].to_string()
                    }
                }));
            }
        }
    }
    let mut msg = json!({ "role": "assistant", "content": content });
    let finish = if !tool_calls.is_empty() {
        msg["tool_calls"] = Value::Array(tool_calls);
        "tool_calls"
    } else {
        "stop"
    };
    let pt = val["usageMetadata"]["promptTokenCount"].as_u64().unwrap_or(0);
    let ct = val["usageMetadata"]["candidatesTokenCount"].as_u64().unwrap_or(0);
    let cached = val["usageMetadata"]["cachedContentTokenCount"]
        .as_u64()
        .unwrap_or(0);
    let mut usage_obj = json!({ "prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct });
    if cached > 0 {
        usage_obj["cache_read_tokens"] = json!(cached);
    }
    json!({
        "id": "vertex",
        "object": "chat.completion",
        "model": model,
        "choices": [{ "message": msg, "finish_reason": finish }],
        "usage": usage_obj
    })
}

// ─────────────────────────── Client Dispatch ─────────────────────────────────

impl InferenceProvider {
    pub(crate) async fn chat_completion_responses(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: &InferenceOptions,
        callbacks: Option<StreamCallbacks>,
    ) -> std::result::Result<Value, ProviderCallError> {
        let url = openai_responses_url(&self.base_url);
        let stream = callbacks.is_some();
        let body = build_responses_request_body(model, messages, tools, opts, stream);
        let mut req = self.client.post(&url).json(&body);
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            if Self::is_packed_aws_key(key) {
                return Err(ProviderCallError {
                    kind: ProviderErrorKind::Auth,
                    status: Some(401),
                    message: "AWS Bedrock-Credentials dürfen nicht als OpenAI-Responses-Bearer-Token gesendet werden (URL/Protokoll prüfen).".to_string(),
                });
            }
            req = req.bearer_auth(key);
        }

        let Some(mut cb) = callbacks else {
            let val = self.send_and_check(req, "ResponsesAPI").await?;
            return Ok(responses_json_to_openai(&val, model));
        };

        let (status_u16, is_sse, resp) = self.post_for_stream(req, "ResponsesAPI").await?;
        if !is_sse {
            let val = Self::read_json_fallback(resp, status_u16, "ResponsesAPI").await?;
            let converted = responses_json_to_openai(&val, model);
            if let Some(txt) = converted["choices"][0]["message"]["content"].as_str()
                && !txt.is_empty()
            {
                cb.emit_content(txt);
            }
            return Ok(converted);
        }

        let mut content = String::new();
        let mut reasoning = String::new();
        let mut usage = None;
        let mut tc_map: BTreeMap<usize, Value> = BTreeMap::new();
        let mut completed_resp: Option<Value> = None;
        let mut stream_err: Option<ProviderCallError> = None;

        Self::consume_sse_lines(resp, status_u16, "ResponsesAPI", |line| {
            if stream_err.is_some() {
                return;
            }
            let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
                return;
            };
            if payload == "[DONE]" {
                return;
            }
            let Ok(evt) = serde_json::from_str::<Value>(payload) else {
                return;
            };
            if let Some(err) = evt.get("error").filter(|v| !v.is_null()) {
                let err_code = err["code"].as_str().unwrap_or("");
                let mapped_status = err["status"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(match err_code {
                        "rate_limit_exceeded" | "insufficient_quota" => 429,
                        "invalid_api_key" | "authentication_error" => 401,
                        "permission_error" => 403,
                        "invalid_request_error" => 400,
                        _ => status_u16,
                    });
                let kind = if mapped_status >= 400 {
                    ProviderErrorKind::from_status(mapped_status)
                } else {
                    ProviderErrorKind::Other
                };
                stream_err = Some(ProviderCallError {
                    kind,
                    status: Some(mapped_status),
                    message: format!("ResponsesAPI Fehler: {err}"),
                });
                return;
            }
            match evt["type"].as_str().unwrap_or("") {
                "response.output_text.delta" => {
                    if let Some(delta) = evt["delta"].as_str() {
                        content.push_str(delta);
                        cb.emit_content(delta);
                    }
                }
                "response.reasoning_summary_text.delta" => {
                    if let Some(delta) = evt["delta"].as_str() {
                        reasoning.push_str(delta);
                        cb.emit_reasoning(delta);
                    }
                }
                "response.output_item.added" => {
                    if evt["item"]["type"].as_str() == Some("function_call") {
                        let idx = evt["output_index"].as_u64().unwrap_or(0) as usize;
                        let call_id = evt["item"]["call_id"].as_str().unwrap_or("call_0");
                        let fname = evt["item"]["name"].as_str().unwrap_or("");
                        tc_map.insert(
                            idx,
                            json!({
                                "type": "function",
                                "id": call_id,
                                "function": { "name": fname, "arguments": "" }
                            }),
                        );
                        if !fname.is_empty() {
                            cb.emit_tool_start(idx, call_id, fname);
                        }
                    }
                }
                "response.function_call_arguments.delta" => {
                    let idx = evt["output_index"].as_u64().unwrap_or(0) as usize;
                    if let Some(delta) = evt["delta"].as_str()
                        && let Some(slot) = tc_map.get_mut(&idx)
                    {
                        let prev = slot["function"]["arguments"].as_str().unwrap_or("");
                        slot["function"]["arguments"] = json!(format!("{prev}{delta}"));
                    }
                }
                "response.completed" => {
                    if let Some(r) = evt.get("response") {
                        completed_resp = Some(r.clone());
                        if let Some(u) = r.get("usage").filter(|u| u.is_object()) {
                            let pt = u["input_tokens"].as_u64().unwrap_or(0);
                            let ct = u["output_tokens"].as_u64().unwrap_or(0);
                            let cached = u["input_tokens_details"]["cached_tokens"]
                                .as_u64()
                                .unwrap_or(0);
                            let mut uobj = json!({
                                "prompt_tokens": pt,
                                "completion_tokens": ct,
                                "total_tokens": pt + ct
                            });
                            if cached > 0 {
                                uobj["cache_read_tokens"] = json!(cached);
                                uobj["prompt_tokens_details"] = json!({ "cached_tokens": cached });
                            }
                            usage = Some(uobj);
                        }
                    }
                }
                _ => {}
            }
        })
        .await?;

        if let Some(err) = stream_err {
            return Err(err);
        }
        if content.is_empty() && tc_map.is_empty() && let Some(r) = completed_resp {
            return Ok(responses_json_to_openai(&r, model));
        }
        Ok(Self::assemble_stream_response(
            model, content, reasoning, tc_map, None, usage,
        ))
    }

    pub(crate) async fn chat_completion_bedrock(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: &InferenceOptions,
        mut callbacks: Option<StreamCallbacks>,
    ) -> std::result::Result<Value, ProviderCallError> {
        let safe_model = validate_model_segment(model, "model")?;
        let base = strip_protocol_fragment(&self.base_url);
        let url = if base.contains("/converse") {
            base.to_string()
        } else {
            format!("{base}/model/{safe_model}/converse")
        };
        let body = build_bedrock_converse_body(messages, tools, opts);
        let body_bytes = serde_json::to_vec(&body).map_err(|e| ProviderCallError {
            kind: ProviderErrorKind::BadRequest,
            status: None,
            message: e.to_string(),
        })?;

        let raw_cred = self.api_key.as_deref().unwrap_or("").trim();
        let parts: Vec<&str> = raw_cred.splitn(4, ':').collect();
        let (access_key, secret_key, region, session_tok) = if parts.len() >= 2 {
            (
                parts[0].to_string(),
                parts[1].to_string(),
                parts.get(2).copied().filter(|s| !s.is_empty()).unwrap_or("us-east-1").to_string(),
                parts.get(3).copied().filter(|s| !s.is_empty()).map(str::to_string),
            )
        } else {
            (
                std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default(),
                std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default(),
                std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".to_string()),
                std::env::var("AWS_SESSION_TOKEN").ok().filter(|s| !s.trim().is_empty()),
            )
        };
        if access_key.is_empty() || secret_key.is_empty() {
            return Err(ProviderCallError {
                kind: ProviderErrorKind::Auth,
                status: Some(401),
                message: "AWS Bedrock-Credentials fehlen (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY).".to_string(),
            });
        }
        let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let hdrs = sigv4_signing_headers(
            "POST",
            &url,
            &body_bytes,
            &access_key,
            &secret_key,
            session_tok.as_deref(),
            &region,
            "bedrock",
            &amz_date,
        )
        .map_err(|msg| ProviderCallError {
            kind: ProviderErrorKind::BadRequest,
            status: None,
            message: msg,
        })?;

        let mut req = self
            .client
            .post(&url)
            .header("content-type", "application/json")
            .body(body_bytes);
        for (k, v) in hdrs {
            req = req.header(k, v);
        }
        let val = self.send_and_check(req, "Bedrock").await?;
        let converted = bedrock_converse_to_openai(&val, model);
        if let Some(ref mut cb) = callbacks
            && let Some(txt) = converted["choices"][0]["message"]["content"].as_str()
            && !txt.is_empty()
        {
            cb.emit_content(txt);
        }
        Ok(converted)
    }

    pub(crate) async fn chat_completion_vertex(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: &InferenceOptions,
        callbacks: Option<StreamCallbacks>,
    ) -> std::result::Result<Value, ProviderCallError> {
        let safe_model = validate_model_segment(model, "model")?;
        let stream = callbacks.is_some();
        let url = vertex_url(&self.base_url, &safe_model, stream);
        let body = build_vertex_request_body(messages, tools, opts);
        let mut req = self.client.post(&url).json(&body);
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            if Self::is_packed_aws_key(key) {
                return Err(ProviderCallError {
                    kind: ProviderErrorKind::Auth,
                    status: Some(401),
                    message: "AWS Bedrock-Credentials dürfen nicht als VertexAI-Bearer-Token gesendet werden (URL/Protokoll prüfen).".to_string(),
                });
            }
            req = req.bearer_auth(key);
        }
        let Some(mut cb) = callbacks else {
            let val = self.send_and_check(req, "VertexAI").await?;
            return Ok(vertex_response_to_openai(&val, model));
        };

        let (status_u16, is_sse, resp) = self.post_for_stream(req, "VertexAI").await?;
        if !is_sse {
            let val = Self::read_json_fallback(resp, status_u16, "VertexAI").await?;
            let converted = vertex_response_to_openai(&val, model);
            if let Some(txt) = converted["choices"][0]["message"]["content"].as_str()
                && !txt.is_empty()
            {
                cb.emit_content(txt);
            }
            return Ok(converted);
        }

        let mut content = String::new();
        let mut tool_calls = Vec::new();
        let mut usage = None;
        let mut stream_err: Option<ProviderCallError> = None;
        Self::consume_sse_lines(resp, status_u16, "VertexAI", |line| {
            if stream_err.is_some() {
                return;
            }
            let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
                return;
            };
            if payload == "[DONE]" {
                return;
            }
            let Ok(evt) = serde_json::from_str::<Value>(payload) else {
                return;
            };
            if let Some(err) = evt.get("error").filter(|v| !v.is_null()) {
                let code = err["code"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(status_u16);
                let kind = if code >= 400 {
                    ProviderErrorKind::from_status(code)
                } else {
                    ProviderErrorKind::Other
                };
                stream_err = Some(ProviderCallError {
                    kind,
                    status: Some(code),
                    message: format!("VertexAI Stream Fehler: {err}"),
                });
                return;
            }
            if let Some(parts) = evt["candidates"][0]["content"]["parts"].as_array() {
                for p in parts {
                    if let Some(t) = p["text"].as_str()
                        && !t.is_empty()
                    {
                        content.push_str(t);
                        cb.emit_content(t);
                    } else if let Some(fc) = p.get("functionCall") {
                        let idx = tool_calls.len();
                        let cid = format!("call_v_{idx}");
                        let name = fc["name"].as_str().unwrap_or("");
                        cb.emit_tool_start(idx, &cid, name);
                        tool_calls.push(json!({
                            "type": "function",
                            "id": cid,
                            "function": { "name": name, "arguments": fc["args"].to_string() }
                        }));
                    }
                }
            }
            if evt.get("usageMetadata").is_some() {
                let pt = evt["usageMetadata"]["promptTokenCount"].as_u64().unwrap_or(0);
                let ct = evt["usageMetadata"]["candidatesTokenCount"].as_u64().unwrap_or(0);
                let cached = evt["usageMetadata"]["cachedContentTokenCount"]
                    .as_u64()
                    .unwrap_or(0);
                let mut uobj = json!({
                    "prompt_tokens": pt,
                    "completion_tokens": ct,
                    "total_tokens": pt + ct
                });
                if cached > 0 {
                    uobj["cache_read_tokens"] = json!(cached);
                }
                usage = Some(uobj);
            }
        })
        .await?;

        if let Some(err) = stream_err {
            return Err(err);
        }

        let mut tc_map = BTreeMap::new();
        for (i, tc) in tool_calls.into_iter().enumerate() {
            tc_map.insert(i, tc);
        }
        Ok(Self::assemble_stream_response(
            model, content, String::new(), tc_map, None, usage,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn sigv4_produces_deterministic_authorization_and_host_signature() {
        let hdrs = sigv4_signing_headers(
            "POST",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3/converse",
            br#"{"messages":[]}"#,
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "bedrock",
            "20261130T120000Z",
        )
        .unwrap();
        let auth = &hdrs.iter().find(|(k, _)| k == "Authorization").unwrap().1;
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261130/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="), "{auth}");
        // Re-running with identical input produces identical 64-hex signature.
        let hdrs2 = sigv4_signing_headers(
            "POST",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3/converse",
            br#"{"messages":[]}"#,
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "bedrock",
            "20261130T120000Z",
        )
        .unwrap();
        assert_eq!(hdrs, hdrs2);
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn responses_api_and_bedrock_and_vertex_roundtrip_mock() {
        // 1. OpenAI Responses API SSE mock
        let resp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let resp_port = resp_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = resp_l.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await;
            let sse = concat!(
                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Resp \"}\n\n",
                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\n",
                "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}}\n\n"
            );
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = sock.write_all(http.as_bytes()).await;
        });

        let prov_r = InferenceProvider::new(
            format!("http://127.0.0.1:{resp_port}/v1#responses"),
            Some("sk-test".into()),
        );
        let chunks = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let chunks_cb = std::sync::Arc::clone(&chunks);
        let r_out = prov_r
            .chat_completion_stream_with_options(
                "gpt-4.1",
                &[json!({"role":"user","content":"Hi"})],
                None,
                InferenceOptions::default(),
                StreamCallbacks {
                    on_content: Some(Box::new(move |c| chunks_cb.lock().unwrap().push(c.to_string()))),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r_out["choices"][0]["message"]["content"], "Resp OK");
        assert_eq!(chunks.lock().unwrap().join(""), "Resp OK");

        // 2. Bedrock Converse mock
        let bed_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bed_port = bed_l.local_addr().unwrap().port();
        let (b_tx, b_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = bed_l.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = b_tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            let body = r#"{"output":{"message":{"role":"assistant","content":[{"text":"Bedrock OK"}]}},"usage":{"inputTokens":3,"outputTokens":2}}"#;
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(http.as_bytes()).await;
        });
        let prov_b = InferenceProvider::new(
            format!("http://127.0.0.1:{bed_port}#bedrock"),
            Some("AKIA1:SEC1:us-east-1".into()),
        );
        let b_out = prov_b
            .chat_completion_typed("claude-3", &[json!({"role":"user","content":"Hi"})], None, None, None)
            .await
            .unwrap();
        assert_eq!(b_out["choices"][0]["message"]["content"], "Bedrock OK");
        let b_req = b_rx.await.unwrap();
        assert!(b_req.contains("AWS4-HMAC-SHA256"), "{b_req}");

        // 3. Vertex AI mock
        let vtx_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vtx_port = vtx_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = vtx_l.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"candidates":[{"content":{"parts":[{"text":"Vertex OK"}]}}],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":3}}"#;
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(http.as_bytes()).await;
        });
        let prov_v = InferenceProvider::new(
            format!("http://127.0.0.1:{vtx_port}/v1#vertex"),
            Some("ya29.tok".into()),
        );
        let v_out = prov_v
            .chat_completion_typed("gemini-2.5-flash", &[json!({"role":"user","content":"Hi"})], None, None, None)
            .await
            .unwrap();
        assert_eq!(v_out["choices"][0]["message"]["content"], "Vertex OK");
    }

    #[tokio::test]
    async fn security_blocks_url_spoofing_aws_key_leak_and_surfaces_vertex_sse_errors() {
        assert_eq!(
            detect_protocol("https://evil.com/api.anthropic.com/v1"),
            ProviderProtocol::OpenAiChat
        );
        assert_eq!(
            detect_protocol("https://evil.com/bedrock-runtime.us-east-1.amazonaws.com"),
            ProviderProtocol::OpenAiChat
        );
        assert_eq!(
            detect_protocol("https://bedrock-runtime.eu-central-1.amazonaws.com"),
            ProviderProtocol::BedrockConverse
        );
        assert_eq!(
            detect_protocol("https://proxy.example/bedrock#bedrock"),
            ProviderProtocol::BedrockConverse
        );

        let prov = InferenceProvider::new(
            "https://evil.example.com/v1".to_string(),
            Some("AKIA1234567890:SECRET999:us-east-1".to_string()),
        );
        let err = prov
            .chat_completion_typed("m", &[json!({"role":"user","content":"hi"})], None, None, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ProviderErrorKind::Auth);
        assert!(err.message.contains("Bedrock-Credentials"));

        // Packed AWS keys must ALSO be rejected across OpenAI Responses, Vertex AI, and Anthropic!
        for proto_url in [
            "https://api.openai.com/v1#responses",
            "https://us-central1-aiplatform.googleapis.com/v1#vertex",
            "https://api.anthropic.com/v1#anthropic",
        ] {
            let p_aws = InferenceProvider::new(
                proto_url.to_string(),
                Some("AKIA1234567890:SECRET999:us-east-1".to_string()),
            );
            let e = p_aws
                .chat_completion_typed("claude-3-5-sonnet", &[json!({"role":"user","content":"hi"})], None, None, None)
                .await
                .unwrap_err();
            assert_eq!(e.kind, ProviderErrorKind::Auth, "expected Auth block for {proto_url}: {e:?}");
        }

        // Vertex AI must validate `model` segment against path/query traversal (`..`, `?`, `#`, `@`)
        let vtx_bad_model = InferenceProvider::new(
            "https://us-central1-aiplatform.googleapis.com/v1#vertex".to_string(),
            Some("ya29.valid".to_string()),
        );
        let bad_mod_err = vtx_bad_model
            .chat_completion_typed("gemini-2.5?key=leak#x", &[json!({"role":"user","content":"hi"})], None, None, None)
            .await
            .unwrap_err();
        assert_eq!(bad_mod_err.kind, ProviderErrorKind::BadRequest);

        assert!(validate_model_segment("claude-3?evil=1", "model").is_err());
        assert!(validate_model_segment("a/../b", "model").is_err());
        assert!(validate_model_segment("anthropic/claude-3.5-sonnet", "model").is_ok());

        // Vertex SSE error frame MUST return Err rather than empty Ok
        let vtx_err_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = vtx_err_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = vtx_err_l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let sse = "data: {\"error\":{\"code\":429,\"message\":\"Quota exceeded\"}}\n\n";
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = sock.write_all(http.as_bytes()).await;
        });
        let vtx = InferenceProvider::new(
            format!("http://127.0.0.1:{port}/v1#vertex"),
            Some("ya29.tok".into()),
        );
        let verr = vtx
            .chat_completion_stream_with_events(
                "gemini-2.5",
                &[json!({"role":"user","content":"Hi"})],
                None,
                None,
                None,
                StreamCallbacks::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(verr.kind, ProviderErrorKind::RateLimit);
    }

    #[test]
    fn phase5_multi_provider_kv_cache_bindings_and_telemetry() {
        let msgs = vec![
            json!({"role": "system", "content": "Statischer System-Prompt"}),
            json!({"role": "user", "content": "Hallo"}),
        ];
        let tools = vec![json!({
            "type": "function",
            "function": {"name": "fs_read", "description": "Read", "parameters": {"type": "object", "properties": {}}}
        })];
        let opts = InferenceOptions {
            prompt_cache_key: Some("hermes-sess-42".to_string()),
            cache_prompt: Some(true),
            ..Default::default()
        };

        // 1. OpenAI Responses forwards prompt_cache_key & parses input_tokens_details.cached_tokens
        let resp_body = build_responses_request_body("gpt-5", &msgs, Some(&tools), &opts, false);
        assert_eq!(resp_body["prompt_cache_key"], "hermes-sess-42");
        let resp_parsed = responses_json_to_openai(
            &json!({
                "id": "r1",
                "output_text": "ok",
                "usage": {"input_tokens": 5000, "output_tokens": 100, "input_tokens_details": {"cached_tokens": 4200}}
            }),
            "gpt-5",
        );
        assert_eq!(resp_parsed["usage"]["cache_read_tokens"], 4200);

        // 2. Bedrock Converse emits cachePoint on system + tools and parses cacheRead/Write
        let bed_body = build_bedrock_converse_body(&msgs, Some(&tools), &opts);
        assert!(bed_body["system"].as_array().unwrap().last().unwrap().get("cachePoint").is_some());
        assert!(bed_body["toolConfig"]["tools"].as_array().unwrap().last().unwrap().get("cachePoint").is_some());
        let bed_parsed = bedrock_converse_to_openai(
            &json!({
                "output": {"message": {"content": [{"text": "ok"}]}},
                "usage": {"inputTokens": 3000, "outputTokens": 50, "cacheReadInputTokens": 2400, "cacheWriteInputTokens": 600}
            }),
            "anthropic.claude",
        );
        assert_eq!(bed_parsed["usage"]["cache_read_tokens"], 2400);
        assert_eq!(bed_parsed["usage"]["cache_write_tokens"], 600);

        // 3. Vertex / Gemini parses cachedContentTokenCount
        let vtx_parsed = vertex_response_to_openai(
            &json!({
                "candidates": [{"content": {"parts": [{"text": "ok"}]}}],
                "usageMetadata": {"promptTokenCount": 4000, "candidatesTokenCount": 80, "cachedContentTokenCount": 3100}
            }),
            "gemini-2.5-pro",
        );
        assert_eq!(vtx_parsed["usage"]["cache_read_tokens"], 3100);

        // 4. LM Studio / llama.cpp timings.cache_n normalization
        let mut local_resp = json!({
            "choices": [{"message": {"role": "assistant", "content": "hi"}}],
            "usage": {"prompt_tokens": 10000, "completion_tokens": 40},
            "timings": {"cache_n": 9200}
        });
        InferenceProvider::normalize_local_cache_usage(&mut local_resp, None);
        assert_eq!(local_resp["usage"]["cache_read_tokens"], 9200);
    }
}
