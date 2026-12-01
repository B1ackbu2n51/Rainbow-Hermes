//! Comprehensive Provider Catalog, Schema Sanitizer, SSE Tool-Call Delta Reassembly,
//! Multi-Protocol Payload Builders & Converters, ThinkStreamSplitter, and Wire Matrix (>= 280 tests).

use hermes_providers::catalog::{
    PROVIDER_CATALOG, ProviderProtocol, lookup_provider, resolve_provider_defaults,
};
use hermes_providers::protocols::{
    bedrock_converse_to_openai, build_bedrock_converse_body, build_responses_request_body,
    build_vertex_request_body, detect_protocol, openai_responses_url, responses_json_to_openai,
    sigv4_signing_headers, strip_protocol_fragment, vertex_response_to_openai, vertex_url,
};
use hermes_providers::schema_sanitizer::{
    normalize_schema_definitions_refs, sanitize_tool_parameters, sanitize_tool_schemas,
    sanitize_tool_schemas_in_place, strip_pattern_and_format, strip_slash_enum,
};
use hermes_providers::{
    InferenceOptions, InferenceProvider, ProviderCallError, ProviderErrorKind, ReasoningEffort,
    ServiceTier, StreamCallbacks, ThinkStreamSplitter, format_stream_error_message,
    normalize_openai_messages,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

fn cfg_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn openai_tool(name: &str, parameters: Value) -> Value {
    json!({
        "type": "function",
        "function": {
            "name": name,
            "description": format!("Tool {name}"),
            "parameters": parameters
        }
    })
}

async fn start_capture_mock(
    status_line: &'static str,
    content_type: &'static str,
    chunks: Vec<String>,
) -> (u16, Arc<Mutex<Option<Value>>>, Arc<Mutex<String>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let captured_body = Arc::new(Mutex::new(None::<Value>));
    let captured_headers = Arc::new(Mutex::new(String::new()));
    let body_clone = captured_body.clone();
    let hdr_clone = captured_headers.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 || buf.len() > 256 * 1024 {
                return;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        *hdr_clone.lock().unwrap() = headers.clone();
        let content_len: usize = headers
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                break;
            }
        }
        let body_slice = &buf[header_end..buf.len().min(header_end + content_len)];
        if let Ok(val) = serde_json::from_slice::<Value>(body_slice) {
            *body_clone.lock().unwrap() = Some(val);
        }
        let head = format!(
            "HTTP/1.1 {status_line}\r\ncontent-type: {content_type}\r\nconnection: close\r\n\r\n"
        );
        let _ = sock.write_all(head.as_bytes()).await;
        for part in chunks {
            let _ = sock.write_all(part.as_bytes()).await;
        }
        let _ = sock.shutdown().await;
    });

    (port, captured_body, captured_headers)
}

// ============================================================================
// Section A: All 40 PROVIDER_CATALOG entries + aliases + metadata (55 tests)
// ============================================================================

macro_rules! catalog_entry_cases {
    ($(($test_name:ident, $id:expr, $proto:expr, $local:expr, $req_key:expr)),* $(,)?) => {
        $(
            #[test]
            fn $test_name() {
                let spec = lookup_provider($id).expect("catalog provider must be found");
                assert_eq!(spec.id, $id);
                assert_eq!(spec.protocol, $proto);
                assert_eq!(spec.local, $local);
                assert_eq!(spec.requires_api_key, $req_key);
                assert!(!spec.display_name.is_empty());
                assert!(!spec.env_keys.is_empty());
                if $id != "custom" {
                    assert!(
                        spec.default_base_url.starts_with("http://")
                            || spec.default_base_url.starts_with("https://"),
                        "invalid default_base_url for {}: {}",
                        $id,
                        spec.default_base_url
                    );
                }
                // Case-insensitive & whitespace lookup parity
                let upper = format!("  {}  ", $id.to_ascii_uppercase());
                assert_eq!(lookup_provider(&upper).unwrap().id, $id);
            }
        )*
    };
}

catalog_entry_cases!(
    (cat_01_openai, "openai", ProviderProtocol::OpenAiChat, false, true),
    (cat_02_anthropic, "anthropic", ProviderProtocol::AnthropicMessages, false, true),
    (cat_03_gemini, "gemini", ProviderProtocol::OpenAiChat, false, true),
    (cat_04_openrouter, "openrouter", ProviderProtocol::OpenAiChat, false, true),
    (cat_05_nous, "nous", ProviderProtocol::OpenAiChat, false, true),
    (cat_06_xai, "xai", ProviderProtocol::OpenAiChat, false, true),
    (cat_07_deepseek, "deepseek", ProviderProtocol::OpenAiChat, false, true),
    (cat_08_mistral, "mistral", ProviderProtocol::OpenAiChat, false, true),
    (cat_09_groq, "groq", ProviderProtocol::OpenAiChat, false, true),
    (cat_10_together, "together", ProviderProtocol::OpenAiChat, false, true),
    (cat_11_fireworks, "fireworks", ProviderProtocol::OpenAiChat, false, true),
    (cat_12_perplexity, "perplexity", ProviderProtocol::OpenAiChat, false, true),
    (cat_13_cohere, "cohere", ProviderProtocol::OpenAiChat, false, true),
    (cat_14_cerebras, "cerebras", ProviderProtocol::OpenAiChat, false, true),
    (cat_15_sambanova, "sambanova", ProviderProtocol::OpenAiChat, false, true),
    (cat_16_bedrock, "bedrock", ProviderProtocol::BedrockConverse, false, true),
    (cat_17_vertex, "vertex", ProviderProtocol::VertexAi, false, true),
    (cat_18_azure_openai, "azure_openai", ProviderProtocol::OpenAiChat, false, true),
    (cat_19_ollama, "ollama", ProviderProtocol::OpenAiChat, true, false),
    (cat_20_lmstudio, "lmstudio", ProviderProtocol::OpenAiChat, true, false),
    (cat_21_vllm, "vllm", ProviderProtocol::OpenAiChat, true, false),
    (cat_22_llamacpp, "llamacpp", ProviderProtocol::OpenAiChat, true, false),
    (cat_23_huggingface, "huggingface", ProviderProtocol::OpenAiChat, false, true),
    (cat_24_deepinfra, "deepinfra", ProviderProtocol::OpenAiChat, false, true),
    (cat_25_replicate, "replicate", ProviderProtocol::OpenAiChat, false, true),
    (cat_26_nvidia_nim, "nvidia_nim", ProviderProtocol::OpenAiChat, false, true),
    (cat_27_novita, "novita", ProviderProtocol::OpenAiChat, false, true),
    (cat_28_siliconflow, "siliconflow", ProviderProtocol::OpenAiChat, false, true),
    (cat_29_dashscope, "dashscope", ProviderProtocol::OpenAiChat, false, true),
    (cat_30_zhipu, "zhipu", ProviderProtocol::OpenAiChat, false, true),
    (cat_31_moonshot, "moonshot", ProviderProtocol::OpenAiChat, false, true),
    (cat_32_minimax, "minimax", ProviderProtocol::OpenAiChat, false, true),
    (cat_33_baichuan, "baichuan", ProviderProtocol::OpenAiChat, false, true),
    (cat_34_stepfun, "stepfun", ProviderProtocol::OpenAiChat, false, true),
    (cat_35_yi, "yi", ProviderProtocol::OpenAiChat, false, true),
    (cat_36_ai21, "ai21", ProviderProtocol::OpenAiChat, false, true),
    (cat_37_cloudflare_ai, "cloudflare_ai", ProviderProtocol::OpenAiChat, false, true),
    (cat_38_github_models, "github_models", ProviderProtocol::OpenAiChat, false, true),
    (cat_39_venice, "venice", ProviderProtocol::OpenAiChat, false, true),
    (cat_40_custom, "custom", ProviderProtocol::OpenAiChat, false, false),
);

macro_rules! alias_cases {
    ($(($test_name:ident, $alias:expr, $canonical:expr)),* $(,)?) => {
        $(
            #[test]
            fn $test_name() {
                assert_eq!(lookup_provider($alias).unwrap().id, $canonical);
            }
        )*
    };
}

alias_cases!(
    (alias_local_to_lmstudio, "local", "lmstudio"),
    (alias_zhipuai_to_zhipu, "zhipuai", "zhipu"),
    (alias_glm_to_zhipu, "glm", "zhipu"),
    (alias_kimi_to_moonshot, "kimi", "moonshot"),
    (alias_vertex_ai_to_vertex, "vertex_ai", "vertex"),
    (alias_google_vertex_to_vertex, "google_vertex", "vertex"),
    (alias_aws_bedrock_to_bedrock, "aws_bedrock", "bedrock"),
    (alias_azure_to_azure_openai, "azure", "azure_openai"),
    (alias_hf_to_huggingface, "hf", "huggingface"),
    (alias_cloudflare_to_cloudflare_ai, "cloudflare", "cloudflare_ai"),
);

#[test]
fn catalog_length_is_40_and_ids_unique() {
    assert_eq!(PROVIDER_CATALOG.len(), 40);
    let unique: HashSet<&str> = PROVIDER_CATALOG.iter().map(|p| p.id).collect();
    assert_eq!(unique.len(), 40);
}

#[test]
fn catalog_unknown_provider_returns_none() {
    assert!(lookup_provider("definitely_not_a_provider").is_none());
    assert!(lookup_provider("").is_none());
    assert!(lookup_provider("   ").is_none());
}

#[test]
fn catalog_exactly_four_local_providers() {
    let locals: Vec<&str> = PROVIDER_CATALOG
        .iter()
        .filter(|p| p.local)
        .map(|p| p.id)
        .collect();
    assert_eq!(locals, vec!["ollama", "lmstudio", "vllm", "llamacpp"]);
}

#[test]
fn provider_protocol_as_str_values() {
    assert_eq!(ProviderProtocol::OpenAiChat.as_str(), "openai_chat");
    assert_eq!(ProviderProtocol::OpenAiResponses.as_str(), "openai_responses");
    assert_eq!(ProviderProtocol::AnthropicMessages.as_str(), "anthropic_messages");
    assert_eq!(ProviderProtocol::Gemini.as_str(), "gemini");
    assert_eq!(ProviderProtocol::BedrockConverse.as_str(), "bedrock_converse");
    assert_eq!(ProviderProtocol::VertexAi.as_str(), "vertex_ai");
}

#[test]
fn catalog_all_default_urls_parse_except_custom() {
    for spec in PROVIDER_CATALOG {
        if spec.id == "custom" {
            assert!(spec.default_base_url.is_empty());
        } else {
            assert!(
                reqwest::Url::parse(spec.default_base_url).is_ok(),
                "unparseable URL for {}: {}",
                spec.id,
                spec.default_base_url
            );
        }
    }
}

// ============================================================================
// Section B: resolve_provider_defaults URL & credential resolution (30 tests)
// ============================================================================

#[test]
fn resolve_defaults_unknown_returns_none() {
    assert!(resolve_provider_defaults(&HashMap::new(), "nope").is_none());
}

#[test]
fn resolve_defaults_ollama_custom_base_url() {
    let cfgs = cfg_map(&[("OLLAMA_BASE_URL", "http://10.0.0.5:11434/v1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "ollama").unwrap();
    assert_eq!(url, "http://10.0.0.5:11434/v1");
}

#[test]
fn resolve_defaults_lmstudio_custom_base_url() {
    let cfgs = cfg_map(&[("LMSTUDIO_BASE_URL", "http://192.168.1.9:1234/v1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "local").unwrap();
    assert_eq!(url, "http://192.168.1.9:1234/v1");
}

#[test]
fn resolve_defaults_vllm_custom_base_url() {
    let cfgs = cfg_map(&[("VLLM_BASE_URL", "http://127.0.0.1:9000/v1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "vllm").unwrap();
    assert_eq!(url, "http://127.0.0.1:9000/v1");
}

#[test]
fn resolve_defaults_llamacpp_custom_base_url() {
    let cfgs = cfg_map(&[("LLAMACPP_BASE_URL", "http://127.0.0.1:8081/v1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "llamacpp").unwrap();
    assert_eq!(url, "http://127.0.0.1:8081/v1");
}

#[test]
fn resolve_defaults_nous_portal_url_precedence() {
    let cfgs = cfg_map(&[
        ("portal.inference_url", "https://portal.nous.example/v1"),
        ("NOUS_BASE_URL", "https://fallback.nous.example/v1"),
        ("NOUS_API_KEY", "nk-123"),
    ]);
    let (url, key) = resolve_provider_defaults(&cfgs, "nous").unwrap();
    assert_eq!(url, "https://portal.nous.example/v1");
    assert_eq!(key.as_deref(), Some("nk-123"));
}

#[test]
fn resolve_defaults_nous_base_url_fallback() {
    let cfgs = cfg_map(&[("NOUS_BASE_URL", "https://custom.nous.example/v1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "nous").unwrap();
    assert_eq!(url, "https://custom.nous.example/v1");
}

#[test]
fn resolve_defaults_azure_openai_endpoint() {
    let cfgs = cfg_map(&[
        ("AZURE_OPENAI_ENDPOINT", "https://corp.openai.azure.com/openai/v1"),
        ("AZURE_OPENAI_API_KEY", "az-key"),
    ]);
    let (url, key) = resolve_provider_defaults(&cfgs, "azure").unwrap();
    assert_eq!(url, "https://corp.openai.azure.com/openai/v1");
    assert_eq!(key.as_deref(), Some("az-key"));
}

#[test]
fn resolve_defaults_openai_base_url_override_and_key() {
    let cfgs = cfg_map(&[
        ("OPENAI_BASE_URL", "https://proxy.example.com/v1"),
        ("OPENAI_API_KEY", "sk-test-1"),
    ]);
    let (url, key) = resolve_provider_defaults(&cfgs, "openai").unwrap();
    assert_eq!(url, "https://proxy.example.com/v1");
    assert_eq!(key.as_deref(), Some("sk-test-1"));
}

#[test]
fn resolve_defaults_openai_responses_flag_appends_fragment() {
    let cfgs = cfg_map(&[("OPENAI_USE_RESPONSES_API", "true")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "openai").unwrap();
    assert_eq!(url, "https://api.openai.com/v1#responses");
    assert_eq!(detect_protocol(&url), ProviderProtocol::OpenAiResponses);
}

#[test]
fn resolve_defaults_model_protocol_responses_applies_to_compatible_provider() {
    let cfgs = cfg_map(&[("model.protocol", "responses")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "openrouter").unwrap();
    assert!(url.ends_with("#responses"));
}

#[test]
fn resolve_defaults_model_protocol_openai_responses_replaces_existing_fragment() {
    let cfgs = cfg_map(&[
        ("OPENAI_BASE_URL", "https://proxy.local/v1#old"),
        ("model.protocol", "openai_responses"),
    ]);
    let (url, _) = resolve_provider_defaults(&cfgs, "openai").unwrap();
    assert_eq!(url, "https://proxy.local/v1#responses");
}

#[test]
fn resolve_defaults_bedrock_default_region_and_session_token() {
    let cfgs = cfg_map(&[
        ("AWS_ACCESS_KEY_ID", "ASIAEXAMPLE"),
        ("AWS_SECRET_ACCESS_KEY", "sec"),
        ("AWS_REGION", "us-west-2"),
        ("AWS_SESSION_TOKEN", "tok123"),
    ]);
    let (url, key) = resolve_provider_defaults(&cfgs, "bedrock").unwrap();
    assert_eq!(url, "https://bedrock-runtime.us-west-2.amazonaws.com");
    assert_eq!(key.as_deref(), Some("ASIAEXAMPLE:sec:us-west-2:tok123"));
}

#[test]
fn resolve_defaults_bedrock_sanitizes_malicious_region_chars() {
    let cfgs = cfg_map(&[("AWS_REGION", "eu-west-1/../evil?x=1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "bedrock").unwrap();
    assert!(!url.contains(".."));
    assert!(!url.contains('?'));
    assert!(url.starts_with("https://bedrock-runtime."));
}

#[test]
fn resolve_defaults_bedrock_explicit_url_adds_fragment_when_non_aws_host() {
    let cfgs = cfg_map(&[("BEDROCK_BASE_URL", "https://gateway.corp.local/bedrock")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "bedrock").unwrap();
    assert_eq!(url, "https://gateway.corp.local/bedrock#bedrock");
    assert_eq!(detect_protocol(&url), ProviderProtocol::BedrockConverse);
}

#[test]
fn resolve_defaults_bedrock_explicit_aws_host_keeps_url_clean() {
    let cfgs = cfg_map(&[(
        "BEDROCK_BASE_URL",
        "https://bedrock-runtime.ap-northeast-1.amazonaws.com",
    )]);
    let (url, _) = resolve_provider_defaults(&cfgs, "bedrock").unwrap();
    assert_eq!(url, "https://bedrock-runtime.ap-northeast-1.amazonaws.com");
}

#[test]
fn resolve_defaults_vertex_with_project_and_location() {
    let cfgs = cfg_map(&[
        ("GOOGLE_CLOUD_PROJECT", "prod-ai-01"),
        ("GOOGLE_CLOUD_LOCATION", "europe-west3"),
        ("VERTEX_ACCESS_TOKEN", "ya29.tok"),
    ]);
    let (url, key) = resolve_provider_defaults(&cfgs, "vertex").unwrap();
    assert_eq!(
        url,
        "https://europe-west3-aiplatform.googleapis.com/v1/projects/prod-ai-01/locations/europe-west3"
    );
    assert_eq!(key.as_deref(), Some("ya29.tok"));
}

#[test]
fn resolve_defaults_vertex_rejects_dotdot_project_traversal() {
    let cfgs = cfg_map(&[
        ("GOOGLE_CLOUD_PROJECT", "../../evil"),
        ("GOOGLE_CLOUD_LOCATION", "us-central1"),
    ]);
    let (url, _) = resolve_provider_defaults(&cfgs, "vertex").unwrap();
    assert_eq!(url, "https://us-central1-aiplatform.googleapis.com/v1");
}

#[test]
fn resolve_defaults_vertex_explicit_proxy_url_appends_fragment() {
    let cfgs = cfg_map(&[("VERTEX_BASE_URL", "https://vertex-proxy.internal/v1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "vertex").unwrap();
    assert_eq!(url, "https://vertex-proxy.internal/v1#vertex");
    assert_eq!(detect_protocol(&url), ProviderProtocol::VertexAi);
}

#[test]
fn resolve_defaults_vertex_without_project() {
    let cfgs = cfg_map(&[("VERTEX_LOCATION", "asia-east1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "vertex").unwrap();
    assert_eq!(url, "https://asia-east1-aiplatform.googleapis.com/v1");
}

#[test]
fn resolve_defaults_custom_api_key_fallback() {
    let cfgs = cfg_map(&[("CUSTOM_API_KEY", "fallback-k")]);
    let (_, key) = resolve_provider_defaults(&cfgs, "deepseek").unwrap();
    assert_eq!(key.as_deref(), Some("fallback-k"));
}

#[test]
fn resolve_defaults_gemini_secondary_google_api_key() {
    let cfgs = cfg_map(&[("GOOGLE_API_KEY", "g-key-2")]);
    let (_, key) = resolve_provider_defaults(&cfgs, "gemini").unwrap();
    assert_eq!(key.as_deref(), Some("g-key-2"));
}

#[test]
fn resolve_defaults_cohere_secondary_co_api_key() {
    let cfgs = cfg_map(&[("CO_API_KEY", "co-key-2")]);
    let (_, key) = resolve_provider_defaults(&cfgs, "cohere").unwrap();
    assert_eq!(key.as_deref(), Some("co-key-2"));
}

#[test]
fn resolve_defaults_huggingface_hf_token() {
    let cfgs = cfg_map(&[("HF_TOKEN", "hf_abc123")]);
    let (_, key) = resolve_provider_defaults(&cfgs, "hf").unwrap();
    assert_eq!(key.as_deref(), Some("hf_abc123"));
}

#[test]
fn resolve_defaults_nvidia_ngc_key() {
    let cfgs = cfg_map(&[("NGC_API_KEY", "nvapi-xyz")]);
    let (_, key) = resolve_provider_defaults(&cfgs, "nvidia_nim").unwrap();
    assert_eq!(key.as_deref(), Some("nvapi-xyz"));
}

#[test]
fn resolve_defaults_moonshot_kimi_key() {
    let cfgs = cfg_map(&[("KIMI_API_KEY", "kimi-xyz")]);
    let (_, key) = resolve_provider_defaults(&cfgs, "kimi").unwrap();
    assert_eq!(key.as_deref(), Some("kimi-xyz"));
}

#[test]
fn resolve_defaults_zhipu_glm_key() {
    let cfgs = cfg_map(&[("GLM_API_KEY", "glm-xyz")]);
    let (_, key) = resolve_provider_defaults(&cfgs, "glm").unwrap();
    assert_eq!(key.as_deref(), Some("glm-xyz"));
}

#[test]
fn resolve_defaults_generic_provider_base_url_env() {
    let cfgs = cfg_map(&[("MISTRAL_BASE_URL", "https://eu.mistral.proxy/v1")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "mistral").unwrap();
    assert_eq!(url, "https://eu.mistral.proxy/v1");
}

#[test]
fn resolve_defaults_anthropic_url_and_key() {
    let cfgs = cfg_map(&[("ANTHROPIC_API_KEY", "sk-ant-123")]);
    let (url, key) = resolve_provider_defaults(&cfgs, "anthropic").unwrap();
    assert_eq!(url, "https://api.anthropic.com/v1");
    assert_eq!(key.as_deref(), Some("sk-ant-123"));
}

#[test]
fn resolve_defaults_custom_empty_url_does_not_get_responses_fragment() {
    let cfgs = cfg_map(&[("model.protocol", "responses")]);
    let (url, _) = resolve_provider_defaults(&cfgs, "custom").unwrap();
    assert!(url.is_empty());
}

// ============================================================================
// Section C: schema_sanitizer & relax_json_schema matrix (50 tests)
// ============================================================================

macro_rules! top_level_forbidden_cases {
    ($(($name:ident, $key:expr, $val:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let raw = json!({
                    "type": "object",
                    "properties": {"x": {"type": "string"}},
                    $key: $val
                });
                let out = sanitize_tool_parameters(&raw);
                assert!(out.get($key).is_none(), "top-level forbidden key {} must be removed", $key);
                assert_eq!(out["type"], "object");
                assert_eq!(out["properties"]["x"]["type"], "string");
            }
        )*
    };
}

top_level_forbidden_cases!(
    (san_strip_top_allof, "allOf", json!([{"type": "object"}])),
    (san_strip_top_oneof, "oneOf", json!([{"type": "object"}])),
    (san_strip_top_anyof, "anyOf", json!([{"type": "object"}])),
    (san_strip_top_enum, "enum", json!(["a", "b"])),
    (san_strip_top_not, "not", json!({"type": "null"})),
);

macro_rules! nullable_type_union_cases {
    ($(($name:ident, $types:expr, $expected_type:expr, $expected_nullable:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let raw = json!({
                    "type": "object",
                    "properties": {
                        "field": { "type": $types }
                    }
                });
                let out = sanitize_tool_parameters(&raw);
                assert_eq!(out["properties"]["field"]["type"], $expected_type);
                assert_eq!(out["properties"]["field"].get("nullable").and_then(Value::as_bool), $expected_nullable);
            }
        )*
    };
}

nullable_type_union_cases!(
    (san_union_string_null, json!(["string", "null"]), "string", Some(true)),
    (san_union_null_integer, json!(["null", "integer"]), "integer", Some(true)),
    (san_union_boolean_null, json!(["boolean", "null"]), "boolean", Some(true)),
    (san_union_number_null, json!(["number", "null"]), "number", Some(true)),
    (san_union_array_null, json!(["array", "null"]), "array", Some(true)),
    (san_union_object_null, json!(["object", "null"]), "object", Some(true)),
    (san_union_string_integer_no_null, json!(["string", "integer"]), "string", None),
    (san_union_three_with_null, json!(["null", "string", "number"]), "string", Some(true)),
);

#[test]
fn san_object_without_properties_gets_empty_properties() {
    let out = sanitize_tool_parameters(&json!({"type": "object"}));
    assert_eq!(out["properties"], json!({}));
}

#[test]
fn san_properties_without_type_gets_object_type() {
    let out = sanitize_tool_parameters(&json!({"properties": {"a": {"type": "string"}}}));
    assert_eq!(out["type"], "object");
}

#[test]
fn san_null_type_with_properties_coerced_to_object() {
    let out = sanitize_tool_parameters(&json!({"type": null, "properties": {"a": {"type": "integer"}}}));
    assert_eq!(out["type"], "object");
}

#[test]
fn san_empty_string_type_with_properties_coerced_to_object() {
    let out = sanitize_tool_parameters(&json!({"type": "", "properties": {"a": {"type": "integer"}}}));
    assert_eq!(out["type"], "object");
}

#[test]
fn san_bare_string_parameters_coerced() {
    assert_eq!(sanitize_tool_parameters(&json!("object")), json!({"type": "object", "properties": {}}));
    assert_eq!(sanitize_tool_parameters(&json!("string")), json!({"type": "string"}));
    assert_eq!(sanitize_tool_parameters(&json!("")), json!({"type": "object", "properties": {}}));
}

#[test]
fn san_non_object_parameters_default_to_object() {
    assert_eq!(sanitize_tool_parameters(&json!(123)), json!({"type": "object", "properties": {}}));
    assert_eq!(sanitize_tool_parameters(&json!(null)), json!({"type": "object", "properties": {}}));
    assert_eq!(sanitize_tool_parameters(&json!([1, 2])), json!({"type": "object", "properties": {}}));
}

#[test]
fn san_bare_string_property_value_coerced_to_schema() {
    let out = sanitize_tool_parameters(&json!({
        "type": "object",
        "properties": {"q": "string", "nested": "object"}
    }));
    assert_eq!(out["properties"]["q"], json!({"type": "string"}));
    assert_eq!(out["properties"]["nested"], json!({"type": "object", "properties": {}}));
}

#[test]
fn san_required_prunes_unknown_fields() {
    let out = sanitize_tool_parameters(&json!({
        "type": "object",
        "properties": {"a": {"type": "string"}},
        "required": ["a", "ghost", "missing"]
    }));
    assert_eq!(out["required"], json!(["a"]));
}

#[test]
fn san_required_removed_entirely_when_none_exist() {
    let out = sanitize_tool_parameters(&json!({
        "type": "object",
        "properties": {"a": {"type": "string"}},
        "required": ["ghost"]
    }));
    assert!(out.get("required").is_none());
}

#[test]
fn san_nested_anyof_branches_are_sanitized() {
    let out = sanitize_tool_parameters(&json!({
        "type": "object",
        "properties": {
            "target": {
                "anyOf": [
                    {"type": "object"},
                    {"type": ["string", "null"]},
                    "integer"
                ]
            }
        }
    }));
    let branches = out["properties"]["target"]["anyOf"].as_array().unwrap();
    assert_eq!(branches[0]["properties"], json!({}));
    assert_eq!(branches[1]["type"], "string");
    assert_eq!(branches[1]["nullable"], true);
    assert_eq!(branches[2], json!({"type": "integer"}));
}

#[test]
fn san_items_object_and_string_are_sanitized() {
    let out = sanitize_tool_parameters(&json!({
        "type": "object",
        "properties": {
            "objs": {"type": "array", "items": {"type": "object"}},
            "strs": {"type": "array", "items": "string"}
        }
    }));
    assert_eq!(out["properties"]["objs"]["items"]["properties"], json!({}));
    assert_eq!(out["properties"]["strs"]["items"], json!({"type": "string"}));
}

#[test]
fn san_additional_properties_object_and_bool_preserved() {
    let out = sanitize_tool_parameters(&json!({
        "type": "object",
        "properties": {
            "map": {"type": "object", "additionalProperties": {"type": "object"}},
            "strict": {"type": "object", "additionalProperties": false}
        }
    }));
    assert_eq!(out["properties"]["map"]["additionalProperties"]["properties"], json!({}));
    assert_eq!(out["properties"]["strict"]["additionalProperties"], json!(false));
}

#[test]
fn san_defs_children_are_sanitized() {
    let out = sanitize_tool_parameters(&json!({
        "type": "object",
        "properties": {},
        "$defs": {
            "Node": {"type": "object"}
        }
    }));
    assert_eq!(out["$defs"]["Node"]["properties"], json!({}));
}

#[test]
fn san_normalize_draft7_definitions_and_refs() {
    let raw = json!({
        "definitions": {"Item": {"type": "string"}},
        "properties": {"x": {"$ref": "#/definitions/Item"}}
    });
    let norm = normalize_schema_definitions_refs(&raw);
    assert!(norm.get("definitions").is_none());
    assert_eq!(norm["$defs"]["Item"]["type"], "string");
    assert_eq!(norm["properties"]["x"]["$ref"], "#/$defs/Item");
}

#[test]
fn san_normalize_merges_definitions_into_existing_defs_without_clobbering() {
    let raw = json!({
        "$defs": {"A": {"type": "integer"}},
        "definitions": {"A": {"type": "string"}, "B": {"type": "boolean"}}
    });
    let norm = normalize_schema_definitions_refs(&raw);
    assert_eq!(norm["$defs"]["A"]["type"], "integer");
    assert_eq!(norm["$defs"]["B"]["type"], "boolean");
}

#[test]
fn san_normalize_preserves_non_definitions_ref() {
    let raw = json!({"properties": {"x": {"$ref": "#/$defs/AlreadyModern"}}});
    let norm = normalize_schema_definitions_refs(&raw);
    assert_eq!(norm["properties"]["x"]["$ref"], "#/$defs/AlreadyModern");
}

#[test]
fn san_strip_pattern_and_format_counts_all_nested_sites() {
    let mut tools = json!([openai_tool(
        "t",
        json!({
            "type": "object",
            "properties": {
                "email": {"type": "string", "format": "email", "pattern": "^.+@.+$"},
                "tags": {"type": "array", "items": {"type": "string", "pattern": "^[a-z]+$"}},
                "alt": {"oneOf": [{"type": "string", "format": "uri"}]},
                "meta": {"type": "object", "additionalProperties": {"type": "string", "format": "uuid"}}
            },
            "$defs": {
                "Slug": {"type": "string", "pattern": "^[a-z-]+$"}
            }
        })
    )]);
    let removed = strip_pattern_and_format(Some(&mut tools));
    assert_eq!(removed, 6);
    assert_eq!(strip_pattern_and_format(Some(&mut tools)), 0);
}

#[test]
fn san_strip_pattern_and_format_none_and_empty() {
    assert_eq!(strip_pattern_and_format(None), 0);
    let mut empty = json!([]);
    assert_eq!(strip_pattern_and_format(Some(&mut empty)), 0);
}

#[test]
fn san_strip_slash_enum_removes_slash_and_keeps_clean_enum() {
    let mut tools = json!([openai_tool(
        "t",
        json!({
            "type": "object",
            "properties": {
                "model": {"type": "string", "enum": ["Qwen/Qwen3-32B", "NousResearch/Hermes-3"]},
                "mode": {"type": "string", "enum": ["fast", "accurate"]}
            }
        })
    )]);
    let removed = strip_slash_enum(Some(&mut tools));
    assert_eq!(removed, 1);
    assert!(tools[0]["function"]["parameters"]["properties"]["model"].get("enum").is_none());
    assert_eq!(
        tools[0]["function"]["parameters"]["properties"]["mode"]["enum"],
        json!(["fast", "accurate"])
    );
}

#[test]
fn san_strip_slash_enum_recurses_into_allof_and_items() {
    let mut tools = json!([openai_tool(
        "t",
        json!({
            "type": "object",
            "properties": {
                "arr": {"type": "array", "items": {"type": "string", "enum": ["a/b"]}},
                "combo": {"allOf": [{"type": "string", "enum": ["x/y"]}]}
            }
        })
    )]);
    assert_eq!(strip_slash_enum(Some(&mut tools)), 2);
}

#[test]
fn san_strip_slash_enum_none_returns_zero() {
    assert_eq!(strip_slash_enum(None), 0);
}

#[test]
fn san_sanitize_tool_schemas_none_returns_none() {
    assert!(sanitize_tool_schemas(None).is_none());
}

#[test]
fn san_sanitize_tool_schemas_inserts_missing_parameters() {
    let tools = json!([{"type": "function", "function": {"name": "ping"}}]);
    let out = sanitize_tool_schemas(Some(&tools)).unwrap();
    assert_eq!(
        out[0]["function"]["parameters"],
        json!({"type": "object", "properties": {}})
    );
}

#[test]
fn san_sanitize_tool_schemas_handles_responses_shape() {
    let tools = json!([{"type": "function", "name": "ping", "parameters": {"type": "object"}}]);
    let out = sanitize_tool_schemas(Some(&tools)).unwrap();
    assert_eq!(out[0]["parameters"], json!({"type": "object", "properties": {}}));
}

#[test]
fn san_in_place_full_pipeline_all_four_stages() {
    let mut tools = vec![openai_tool(
        "complex",
        json!({
            "oneOf": [{"type": "object"}],
            "definitions": {"M": {"type": "string", "pattern": "^a$", "enum": ["org/model"]}},
            "properties": {
                "ref_field": {"$ref": "#/definitions/M"},
                "opt": {"type": ["string", "null"], "format": "date-time"},
                "bag": {"type": "object"}
            },
            "required": ["ref_field", "nonexistent"]
        }),
    )];
    sanitize_tool_schemas_in_place(&mut tools);
    let p = &tools[0]["function"]["parameters"];
    assert!(p.get("oneOf").is_none());
    assert!(p.get("definitions").is_none());
    assert_eq!(p["properties"]["ref_field"]["$ref"], "#/$defs/M");
    assert!(p["$defs"]["M"].get("pattern").is_none());
    assert!(p["$defs"]["M"].get("enum").is_none());
    assert_eq!(p["properties"]["opt"]["type"], "string");
    assert_eq!(p["properties"]["opt"]["nullable"], true);
    assert!(p["properties"]["opt"].get("format").is_none());
    assert_eq!(p["properties"]["bag"]["properties"], json!({}));
    assert_eq!(p["required"], json!(["ref_field"]));
}

#[test]
fn san_in_place_empty_vec_stays_empty() {
    let mut tools: Vec<Value> = Vec::new();
    sanitize_tool_schemas_in_place(&mut tools);
    assert!(tools.is_empty());
}

#[test]
fn san_in_place_is_idempotent_on_complex_tools() {
    let mut tools = vec![openai_tool(
        "t",
        json!({
            "type": "object",
            "properties": {"a": {"type": ["integer", "null"], "format": "int32"}},
            "required": ["a", "missing"]
        }),
    )];
    sanitize_tool_schemas_in_place(&mut tools);
    let once = tools.clone();
    sanitize_tool_schemas_in_place(&mut tools);
    assert_eq!(tools, once);
}

macro_rules! relax_schema_cases {
    ($(($name:ident, $max:expr, $expected:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let raw = json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "$ref": "#/defs/Foo",
                    "type": "object",
                    "properties": {
                        "n": {"type": "integer", "maximum": $max}
                    }
                });
                let relaxed = InferenceProvider::relax_json_schema(raw);
                assert!(relaxed.get("$schema").is_none());
                assert!(relaxed.get("$ref").is_none());
                assert_eq!(relaxed["properties"]["n"]["maximum"], $expected);
            }
        )*
    };
}

relax_schema_cases!(
    (relax_max_500_unchanged, 500, 500),
    (relax_max_1999_boundary_unchanged, 1999, 1999),
    (relax_max_2000_clamped, 2000, 1999),
    (relax_max_100000_clamped, 100000, 1999),
    (relax_max_0_unchanged, 0, 0),
);

#[test]
fn relax_then_sanitize_preserves_clamped_maximum_and_strips_pattern() {
    let raw = json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {
            "limit": {"type": "integer", "maximum": 9999},
            "tag": {"type": "string", "pattern": "^[a-z]+$"}
        }
    });
    let relaxed = InferenceProvider::relax_json_schema(raw);
    let mut tools = vec![openai_tool("search", relaxed)];
    sanitize_tool_schemas_in_place(&mut tools);
    let p = &tools[0]["function"]["parameters"];
    assert_eq!(p["properties"]["limit"]["maximum"], 1999);
    assert!(p["properties"]["tag"].get("pattern").is_none());
}

#[test]
fn san_preserves_descriptions_and_defaults() {
    let mut tools = vec![openai_tool(
        "t",
        json!({
            "type": "object",
            "properties": {
                "timeout": {"type": "integer", "description": "Seconds", "default": 30}
            }
        }),
    )];
    sanitize_tool_schemas_in_place(&mut tools);
    assert_eq!(tools[0]["function"]["parameters"]["properties"]["timeout"]["description"], "Seconds");
    assert_eq!(tools[0]["function"]["parameters"]["properties"]["timeout"]["default"], 30);
}

#[test]
fn san_nested_allof_inside_property_survives_while_top_level_removed() {
    let raw = json!({
        "allOf": [{"type": "object"}],
        "type": "object",
        "properties": {
            "nested": {"allOf": [{"type": "string"}]}
        }
    });
    let out = sanitize_tool_parameters(&raw);
    assert!(out.get("allOf").is_none());
    assert!(out["properties"]["nested"].get("allOf").is_some());
}

#[test]
fn san_multiple_tools_all_sanitized_in_place() {
    let mut tools = vec![
        openai_tool("t1", json!({"type": "object", "properties": {"a": {"type": "string", "format": "uri"}}})),
        openai_tool("t2", json!({"type": "object", "properties": {"b": {"type": ["integer", "null"]}}})),
        openai_tool("t3", json!({"type": "object"})),
    ];
    sanitize_tool_schemas_in_place(&mut tools);
    assert!(tools[0]["function"]["parameters"]["properties"]["a"].get("format").is_none());
    assert_eq!(tools[1]["function"]["parameters"]["properties"]["b"]["nullable"], true);
    assert_eq!(tools[2]["function"]["parameters"]["properties"], json!({}));
}

#[test]
fn san_nested_array_of_arrays_items_sanitized() {
    let raw = json!({
        "type": "object",
        "properties": {
            "matrix": {
                "type": "array",
                "items": {"type": "array", "items": {"type": "object"}}
            }
        }
    });
    let out = sanitize_tool_parameters(&raw);
    assert_eq!(out["properties"]["matrix"]["items"]["items"]["properties"], json!({}));
}

// ============================================================================
// Section D: SSE Tool-Call Delta Reassembly & Wire Sanitization (35 tests)
// ============================================================================

#[tokio::test]
async fn sse_empty_id_and_empty_name_delta_never_overwrite_existing() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_keep_1\",\"function\":{\"name\":\"fs_read\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"\",\"arguments\":\"\\\"Cargo.toml\\\"}\"}}]}}],\"finish_reason\":\"tool_calls\"}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"hi"})], None, None, None, None)
        .await
        .unwrap();
    let tc = &resp["choices"][0]["message"]["tool_calls"][0];
    assert_eq!(tc["id"], "call_keep_1");
    assert_eq!(tc["function"]["name"], "fs_read");
    assert_eq!(tc["function"]["arguments"], "{\"path\":\"Cargo.toml\"}");
}

#[tokio::test]
async fn sse_incremental_function_name_chunks_reassemble() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_inc\",\"function\":{\"name\":\"web_\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"search\",\"arguments\":\"{\\\"q\\\":\\\"ok\\\"}\"}}]}}],\"finish_reason\":\"tool_calls\"}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"go"})], None, None, None, None)
        .await
        .unwrap();
    let tc = &resp["choices"][0]["message"]["tool_calls"][0];
    assert_eq!(tc["id"], "call_inc");
    assert_eq!(tc["function"]["name"], "web_search");
    assert_eq!(tc["function"]["arguments"], "{\"q\":\"ok\"}");
}

#[tokio::test]
async fn sse_repeated_full_function_name_does_not_duplicate() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"patch\",\"arguments\":\"{\\\"a\\\":\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"patch\",\"arguments\":\"1}\"}}]}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"go"})], None, None, None, None)
        .await
        .unwrap();
    assert_eq!(resp["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "patch");
}

#[tokio::test]
async fn sse_cumulative_function_name_updates_cleanly() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"fs_\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"fs_read\",\"arguments\":\"{}\"}}]}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"go"})], None, None, None, None)
        .await
        .unwrap();
    assert_eq!(resp["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "fs_read");
}

#[tokio::test]
async fn sse_multiple_parallel_tool_calls_interleaved_with_empty_deltas() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c0\",\"function\":{\"name\":\"a\",\"arguments\":\"{\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"c1\",\"function\":{\"name\":\"b\",\"arguments\":\"{\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"\",\"arguments\":\"\\\"x\\\":1}\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"\",\"function\":{\"name\":\"\",\"arguments\":\"\\\"y\\\":2}\"}}]}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"go"})], None, None, None, None)
        .await
        .unwrap();
    let tcs = resp["choices"][0]["message"]["tool_calls"].as_array().unwrap();
    assert_eq!(tcs.len(), 2);
    assert_eq!(tcs[0]["id"], "c0");
    assert_eq!(tcs[0]["function"]["name"], "a");
    assert_eq!(tcs[0]["function"]["arguments"], "{\"x\":1}");
    assert_eq!(tcs[1]["id"], "c1");
    assert_eq!(tcs[1]["function"]["name"], "b");
    assert_eq!(tcs[1]["function"]["arguments"], "{\"y\":2}");
}

#[tokio::test]
async fn sse_late_id_after_empty_first_chunk_is_applied() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_late\",\"function\":{\"name\":\"git_status\",\"arguments\":\"{}\"}}]}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"go"})], None, None, None, None)
        .await
        .unwrap();
    let tc = &resp["choices"][0]["message"]["tool_calls"][0];
    assert_eq!(tc["id"], "call_late");
    assert_eq!(tc["function"]["name"], "git_status");
}

#[tokio::test]
async fn chat_completion_sanitizes_outgoing_tools_in_place() {
    let ok_json = json!({
        "id": "cmpl_1",
        "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
    })
    .to_string();
    let (port, cap, _) = start_capture_mock("200 OK", "application/json", vec![ok_json]).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

    let dirty_tools = vec![openai_tool(
        "search",
        json!({
            "oneOf": [{"type": "object"}],
            "definitions": {"Q": {"type": "string", "pattern": "^[a-z]+$", "format": "uri"}},
            "properties": {
                "q": {"$ref": "#/definitions/Q"},
                "model": {"type": "string", "enum": ["Qwen/Qwen3"]},
                "opt": {"type": ["string", "null"]}
            },
            "required": ["q", "ghost"]
        }),
    )];
    let _ = provider
        .chat_completion("m1", &[json!({"role":"user","content":"hi"})], Some(&dirty_tools), None, None)
        .await
        .unwrap();

    let sent = cap.lock().unwrap().clone().expect("request body captured");
    let params = &sent["tools"][0]["function"]["parameters"];
    assert!(params.get("oneOf").is_none());
    assert!(params.get("definitions").is_none());
    assert_eq!(params["properties"]["q"]["$ref"], "#/$defs/Q");
    assert!(params["$defs"]["Q"].get("pattern").is_none());
    assert!(params["$defs"]["Q"].get("format").is_none());
    assert!(params["properties"]["model"].get("enum").is_none());
    assert_eq!(params["properties"]["opt"]["type"], "string");
    assert_eq!(params["properties"]["opt"]["nullable"], true);
    assert_eq!(params["required"], json!(["q"]));
}

#[tokio::test]
async fn chat_completion_stream_sanitizes_outgoing_tools_in_place() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"content\":\"done\"}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, cap, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

    let dirty_tools = vec![openai_tool(
        "patch",
        json!({
            "anyOf": [{"type": "object"}],
            "properties": {
                "path": {"type": "string", "pattern": "^.+$", "format": "uri-reference"},
                "meta": {"type": "object"}
            },
            "required": ["path", "missing_field"]
        }),
    )];
    let _ = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"hi"})], Some(&dirty_tools), None, None, None)
        .await
        .unwrap();

    let sent = cap.lock().unwrap().clone().expect("stream body captured");
    let params = &sent["tools"][0]["function"]["parameters"];
    assert!(params.get("anyOf").is_none());
    assert!(params["properties"]["path"].get("pattern").is_none());
    assert!(params["properties"]["path"].get("format").is_none());
    assert_eq!(params["properties"]["meta"]["properties"], json!({}));
    assert_eq!(params["required"], json!(["path"]));
}

#[tokio::test]
async fn packed_aws_key_rejected_on_openai_chat() {
    let provider = InferenceProvider::new(
        "http://127.0.0.1:1/v1".into(),
        Some("AKIAIOSFODNN7EXAMPLE:secret:us-east-1".into()),
    );
    let err = provider
        .chat_completion_typed("gpt-4o", &[json!({"role":"user","content":"hi"})], None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Auth);
}

#[tokio::test]
async fn packed_aws_key_rejected_on_openai_stream() {
    let provider = InferenceProvider::new(
        "http://127.0.0.1:1/v1".into(),
        Some("ASIAIOSFODNN7EXAMPLE:secret:eu-central-1".into()),
    );
    let err = provider
        .chat_completion_stream("gpt-4o", &[json!({"role":"user","content":"hi"})], None, None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Auth);
}

#[tokio::test]
async fn packed_aws_key_rejected_on_anthropic() {
    let provider = InferenceProvider::new(
        "http://127.0.0.1:1/v1#anthropic".into(),
        Some("AKIAIOSFODNN7EXAMPLE:secret:us-east-1".into()),
    );
    let err = provider
        .chat_completion_typed("claude-3-5-sonnet", &[json!({"role":"user","content":"hi"})], None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Auth);
}

#[tokio::test]
async fn packed_aws_key_rejected_on_responses() {
    let provider = InferenceProvider::new(
        "http://127.0.0.1:1/v1#responses".into(),
        Some("AKIAIOSFODNN7EXAMPLE:secret:us-east-1".into()),
    );
    let err = provider
        .chat_completion_typed("o3", &[json!({"role":"user","content":"hi"})], None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Auth);
}

#[tokio::test]
async fn packed_aws_key_rejected_on_embeddings() {
    let provider = InferenceProvider::new(
        "http://127.0.0.1:1/v1".into(),
        Some("AKIAIOSFODNN7EXAMPLE:secret:us-east-1".into()),
    );
    assert!(provider.embed_text("text-embedding-3-small", "hello").await.is_err());
}

macro_rules! http_status_wire_cases {
    ($(($name:ident, $status_line:expr, $expected_kind:expr, $expected_code:expr)),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $name() {
                let (port, _, _) = start_capture_mock(
                    $status_line,
                    "application/json",
                    vec![r#"{"error":"boom"}"#.to_string()],
                )
                .await;
                let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
                let err = provider
                    .chat_completion_typed("m1", &[json!({"role":"user","content":"hi"})], None, None, None)
                    .await
                    .unwrap_err();
                assert_eq!(err.kind, $expected_kind);
                assert_eq!(err.status, Some($expected_code));
            }
        )*
    };
}

http_status_wire_cases!(
    (wire_http_400_bad_request, "400 Bad Request", ProviderErrorKind::BadRequest, 400),
    (wire_http_401_auth, "401 Unauthorized", ProviderErrorKind::Auth, 401),
    (wire_http_403_auth, "403 Forbidden", ProviderErrorKind::Auth, 403),
    (wire_http_404_bad_request, "404 Not Found", ProviderErrorKind::BadRequest, 404),
    (wire_http_429_rate_limit, "429 Too Many Requests", ProviderErrorKind::RateLimit, 429),
    (wire_http_500_unavailable, "500 Internal Server Error", ProviderErrorKind::Unavailable, 500),
    (wire_http_502_unavailable, "502 Bad Gateway", ProviderErrorKind::Unavailable, 502),
    (wire_http_503_unavailable, "503 Service Unavailable", ProviderErrorKind::Unavailable, 503),
    (wire_http_529_overloaded, "529 Overloaded", ProviderErrorKind::Unavailable, 529),
);

#[tokio::test]
async fn sse_stream_error_event_terminated_classifies_unavailable() {
    let chunks = vec![
        "data: {\"error\":{\"message\":\"stream terminated unexpectedly\"}}\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let err = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"hi"})], None, None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Unavailable);
}

#[tokio::test]
async fn sse_stream_skips_malformed_json_and_comments() {
    let chunks = vec![
        ": keepalive\n\ndata: {not valid json\n\n".to_string(),
        "data: {\"choices\":[{\"delta\":{\"content\":\"Clean\"}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"hi"})], None, None, None, None)
        .await
        .unwrap();
    assert_eq!(resp["choices"][0]["message"]["content"], "Clean");
}

#[tokio::test]
async fn sse_stream_captures_timings_and_stats_metrics() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}],\"stats\":{\"tokens_per_second\":42.5,\"time_to_first_token\":0.15}}\n\n".to_string(),
        "data: {\"choices\":[],\"timings\":{\"predicted_per_second\":55.0,\"prompt_per_second\":200.0,\"prompt_ms\":120.0}}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let resp = provider
        .chat_completion_stream("m1", &[json!({"role":"user","content":"hi"})], None, None, None, None)
        .await
        .unwrap();
    assert_eq!(resp["_stream_metrics"]["provider_tps"], 55.0);
    assert_eq!(resp["_stream_metrics"]["prefill_tps"], 200.0);
}

#[tokio::test]
async fn sse_local_options_forward_cache_prompt_and_kv_slot_and_client_req_id() {
    let chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (port, cap, hdrs) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), Some("sk-k".into()));
    let long_key = "k".repeat(100);
    let _ = provider
        .chat_completion_stream_with_options(
            "m1",
            &[json!({"role":"user","content":"hi"})],
            None,
            InferenceOptions {
                cache_prompt: Some(true),
                kv_cache_slot: Some(3),
                prompt_cache_key: Some(long_key),
                ..Default::default()
            },
            StreamCallbacks::default(),
        )
        .await
        .unwrap();
    let sent = cap.lock().unwrap().clone().unwrap();
    assert_eq!(sent["cache_prompt"], true);
    assert_eq!(sent["id_slot"], 3);
    let h = hdrs.lock().unwrap().to_ascii_lowercase();
    assert!(h.contains("authorization: bearer sk-k"));
    assert!(h.contains(&format!("x-client-request-id: {}", "k".repeat(64))));
}

#[tokio::test]
async fn anthropic_sse_empty_tool_args_defaults_to_empty_object_and_captures_cache_usage() {
    let chunks = vec![
        "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":40,\"cache_creation_input_tokens\":10}}}\n\n".to_string(),
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_empty\",\"name\":\"git_status\"}}\n\n".to_string(),
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n".to_string(),
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":25},\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n".to_string(),
        "data: {\"type\":\"message_stop\"}\n\n".to_string(),
    ];
    let (port, _, hdrs) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1#anthropic"), Some("sk-ant-1".into()));
    let resp = provider
        .chat_completion_stream("claude-sonnet-4", &[json!({"role":"user","content":"status"})], None, None, None, None)
        .await
        .unwrap();
    assert_eq!(resp["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"], "{}");
    assert_eq!(resp["usage"]["prompt_tokens"], 100);
    assert_eq!(resp["usage"]["completion_tokens"], 25);
    assert_eq!(resp["usage"]["cache_read_tokens"], 40);
    assert_eq!(resp["usage"]["cache_write_tokens"], 10);
    let h = hdrs.lock().unwrap().to_ascii_lowercase();
    assert!(h.contains("x-api-key: sk-ant-1"));
    assert!(h.contains("anthropic-version: 2023-06-01"));
}

#[tokio::test]
async fn anthropic_non_sse_json_fallback_converts_blocks() {
    let body = json!({
        "content": [
            {"type": "thinking", "thinking": "plan"},
            {"type": "text", "text": "answer"},
            {"type": "tool_use", "id": "tu_1", "name": "fs_read", "input": {"path": "a.rs"}}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 10, "output_tokens": 5}
    })
    .to_string();
    let (port, _, _) = start_capture_mock("200 OK", "application/json", vec![body]).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1#anthropic"), None);
    let resp = provider
        .chat_completion_typed("claude-3-7", &[json!({"role":"user","content":"go"})], None, None, None)
        .await
        .unwrap();
    assert_eq!(resp["choices"][0]["message"]["content"], "answer");
    assert_eq!(resp["choices"][0]["message"]["reasoning_content"], "plan");
    assert_eq!(resp["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "fs_read");
    assert_eq!(resp["usage"]["total_tokens"], 15);
}

#[tokio::test]
async fn responses_api_sse_streams_text_reasoning_and_function_call() {
    let chunks = vec![
        "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"Thinking...\"}\n\n".to_string(),
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello \"}\n\n".to_string(),
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"world\"}\n\n".to_string(),
        "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_1\",\"name\":\"fs_list\"}}\n\n".to_string(),
        "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"dir\\\":\\\".\\\"}\"}\n\n".to_string(),
        "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":12,\"output_tokens\":8}}}\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1#responses"), None);
    let resp = provider
        .chat_completion_stream("o4-mini", &[json!({"role":"user","content":"hi"})], None, None, None, None)
        .await
        .unwrap();
    assert_eq!(resp["choices"][0]["message"]["content"], "Hello world");
    assert_eq!(resp["choices"][0]["message"]["reasoning_content"], "Thinking...");
    assert_eq!(resp["choices"][0]["message"]["tool_calls"][0]["id"], "fc_1");
    assert_eq!(resp["usage"]["total_tokens"], 20);
}

#[tokio::test]
async fn responses_api_sse_error_maps_rate_limit_code() {
    let chunks = vec![
        "data: {\"error\":{\"code\":\"rate_limit_exceeded\",\"message\":\"slow down\"}}\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1#responses"), None);
    let err = provider
        .chat_completion_stream("o4-mini", &[json!({"role":"user","content":"hi"})], None, None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::RateLimit);
    assert_eq!(err.status, Some(429));
}

#[tokio::test]
async fn embed_text_roundtrip_and_empty_input_guard() {
    let provider_bad = InferenceProvider::new("http://127.0.0.1:1/v1".into(), None);
    assert!(provider_bad.embed_text("m", "   ").await.is_err());

    let body = json!({"data": [{"embedding": [0.1, 0.25, -0.5]}]}).to_string();
    let (port, _, _) = start_capture_mock("200 OK", "application/json", vec![body]).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
    let vec = provider.embed_text("embed-1", "hello").await.unwrap();
    assert_eq!(vec.len(), 3);
    assert!((vec[1] - 0.25).abs() < 1e-5);
}

#[tokio::test]
async fn preload_model_vram_ok_and_http_error() {
    let (port_ok, _, _) = start_capture_mock("200 OK", "application/json", vec!["{}".to_string()]).await;
    let p_ok = InferenceProvider::new(format!("http://127.0.0.1:{port_ok}"), None);
    assert!(p_ok.preload_model_vram("qwen3").await.is_ok());

    let (port_err, _, _) = start_capture_mock("500 Internal Server Error", "text/plain", vec!["oom".to_string()]).await;
    let p_err = InferenceProvider::new(format!("http://127.0.0.1:{port_err}"), None);
    assert!(p_err.preload_model_vram("qwen3").await.is_err());
}

#[tokio::test]
async fn anthropic_sse_error_event_propagates_err() {
    let chunks = vec![
        "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\"}}\n\n".to_string(),
    ];
    let (port, _, _) = start_capture_mock("200 OK", "text/event-stream", chunks).await;
    let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1#anthropic"), None);
    assert!(
        provider
            .chat_completion_stream("claude-sonnet-4", &[json!({"role":"user","content":"hi"})], None, None, None, None)
            .await
            .is_err()
    );
}

// ============================================================================
// Section E: Protocol Detection, URL Builders, Payload Builders, Converters (50 tests)
// ============================================================================

macro_rules! detect_protocol_cases {
    ($(($name:ident, $url:expr, $expected:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(detect_protocol($url), $expected, "url: {}", $url);
            }
        )*
    };
}

detect_protocol_cases!(
    (proto_openai_default, "https://api.openai.com/v1", ProviderProtocol::OpenAiChat),
    (proto_openai_responses_frag, "https://api.openai.com/v1#responses", ProviderProtocol::OpenAiResponses),
    (proto_openai_responses_path, "https://api.openai.com/v1/responses", ProviderProtocol::OpenAiResponses),
    (proto_anthropic_host, "https://api.anthropic.com/v1", ProviderProtocol::AnthropicMessages),
    (proto_anthropic_frag, "http://127.0.0.1:9999/v1#anthropic", ProviderProtocol::AnthropicMessages),
    (proto_anthropic_loopback_path, "http://127.0.0.1:8080/api.anthropic.com/v1", ProviderProtocol::AnthropicMessages),
    (proto_bedrock_aws_host, "https://bedrock-runtime.us-east-1.amazonaws.com", ProviderProtocol::BedrockConverse),
    (proto_bedrock_eu_host, "https://bedrock-runtime.eu-central-1.amazonaws.com", ProviderProtocol::BedrockConverse),
    (proto_bedrock_frag, "https://proxy.corp/v1#bedrock", ProviderProtocol::BedrockConverse),
    (proto_vertex_global_host, "https://aiplatform.googleapis.com/v1", ProviderProtocol::VertexAi),
    (proto_vertex_regional_host, "https://us-central1-aiplatform.googleapis.com/v1", ProviderProtocol::VertexAi),
    (proto_vertex_frag, "http://127.0.0.1:9000/v1#vertex", ProviderProtocol::VertexAi),
    (proto_vertex_generate_path, "https://proxy.local/models/gemini:generateContent", ProviderProtocol::VertexAi),
    (proto_vertex_stream_path, "https://proxy.local/models/gemini:streamGenerateContent", ProviderProtocol::VertexAi),
    (proto_local_ollama, "http://127.0.0.1:11434/v1", ProviderProtocol::OpenAiChat),
    (proto_local_lmstudio, "http://localhost:1234/v1", ProviderProtocol::OpenAiChat),
    (proto_invalid_url_defaults_openai, "not a url", ProviderProtocol::OpenAiChat),
);

#[test]
fn strip_protocol_fragment_trims_slashes_and_hash() {
    assert_eq!(strip_protocol_fragment("https://api.openai.com/v1/#responses"), "https://api.openai.com/v1");
    assert_eq!(strip_protocol_fragment("https://a.test///#bedrock"), "https://a.test");
    assert_eq!(strip_protocol_fragment("https://a.test/v1"), "https://a.test/v1");
}

#[test]
fn openai_responses_url_handles_all_suffixes() {
    assert_eq!(openai_responses_url("https://api.openai.com"), "https://api.openai.com/v1/responses");
    assert_eq!(openai_responses_url("https://api.openai.com/v1"), "https://api.openai.com/v1/responses");
    assert_eq!(openai_responses_url("https://api.openai.com/v1/responses"), "https://api.openai.com/v1/responses");
    assert_eq!(openai_responses_url("https://api.openai.com/v1#responses"), "https://api.openai.com/v1/responses");
}

#[test]
fn build_responses_request_body_maps_system_user_assistant_tools() {
    let msgs = vec![
        json!({"role": "system", "content": "Be concise."}),
        json!({"role": "user", "content": "Read a.rs"}),
        json!({
            "role": "assistant",
            "content": "Reading",
            "tool_calls": [{"id": "c1", "function": {"name": "fs_read", "arguments": "{\"path\":\"a.rs\"}"}}]
        }),
        json!({"role": "tool", "tool_call_id": "c1", "content": "fn main() {}"}),
    ];
    let tools = vec![openai_tool("fs_read", json!({"type":"object","properties":{"path":{"type":"string"}}}))];
    let opts = InferenceOptions {
        temperature: Some(0.3),
        max_tokens: Some(512),
        reasoning_effort: Some(ReasoningEffort::High),
        ..Default::default()
    };
    let body = build_responses_request_body("o3", &msgs, Some(&tools), &opts, true);
    assert_eq!(body["model"], "o3");
    assert_eq!(body["instructions"], "Be concise.");
    assert_eq!(body["stream"], true);
    assert_eq!(body["max_output_tokens"], 512);
    assert_eq!(body["reasoning"]["effort"], "high");
    assert_eq!(body["tools"][0]["name"], "fs_read");
    assert_eq!(body["input"].as_array().unwrap().len(), 4);
}

#[test]
fn responses_json_to_openai_handles_output_text_reasoning_and_function_call() {
    let raw = json!({
        "id": "resp_1",
        "model": "o3",
        "output": [
            {"type": "reasoning", "summary": [{"text": "step 1"}]},
            {"type": "message", "content": [{"text": "hello"}]},
            {"type": "function_call", "call_id": "c9", "name": "ls", "arguments": "{}"}
        ],
        "usage": {"input_tokens": 20, "output_tokens": 10}
    });
    let out = responses_json_to_openai(&raw, "fallback");
    assert_eq!(out["choices"][0]["message"]["content"], "hello");
    assert_eq!(out["choices"][0]["message"]["reasoning_content"], "step 1");
    assert_eq!(out["choices"][0]["message"]["tool_calls"][0]["id"], "c9");
    assert_eq!(out["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(out["usage"]["total_tokens"], 30);
}

#[test]
fn responses_json_to_openai_prefers_top_level_output_text() {
    let raw = json!({"id": "r2", "output_text": "direct", "output": [], "usage": {}});
    let out = responses_json_to_openai(&raw, "m");
    assert_eq!(out["choices"][0]["message"]["content"], "direct");
    assert_eq!(out["choices"][0]["finish_reason"], "stop");
}

#[test]
fn sigv4_signing_headers_deterministic_and_includes_optional_session_token() {
    let h1 = sigv4_signing_headers(
        "POST",
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/claude/converse",
        b"{}",
        "AKIAEXAMPLE",
        "secretkey",
        None,
        "us-east-1",
        "bedrock",
        "20260101T000000Z",
    )
    .unwrap();
    let h2 = sigv4_signing_headers(
        "POST",
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/claude/converse",
        b"{}",
        "AKIAEXAMPLE",
        "secretkey",
        Some("sess_tok"),
        "us-east-1",
        "bedrock",
        "20260101T000000Z",
    )
    .unwrap();
    assert_eq!(h1.len(), 3);
    assert_eq!(h2.len(), 4);
    assert!(h1[0].1.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20260101/us-east-1/bedrock/aws4_request"));
    assert!(h2[0].1.contains("x-amz-security-token"));
    assert_ne!(h1[0].1, h2[0].1);
}

#[test]
fn sigv4_signing_headers_rejects_bad_url_and_short_date() {
    assert!(sigv4_signing_headers("POST", "not-a-url", b"{}", "a", "b", None, "r", "s", "20260101T000000Z").is_err());
    assert!(sigv4_signing_headers("POST", "https://example.com/", b"{}", "a", "b", None, "r", "s", "2026").is_err());
}

#[test]
fn build_bedrock_converse_body_maps_system_tools_and_tool_results() {
    let msgs = vec![
        json!({"role": "system", "content": "Sys"}),
        json!({"role": "user", "content": "Run"}),
        json!({"role": "assistant", "content": "Ok", "tool_calls": [{"id": "tu1", "function": {"name": "ping", "arguments": "{\"n\":1}"}}]}),
        json!({"role": "tool", "tool_call_id": "tu1", "content": "pong"}),
    ];
    let tools = vec![openai_tool("ping", json!({"type": "object", "properties": {}}))];
    let body = build_bedrock_converse_body(&msgs, Some(&tools), &InferenceOptions::default());
    assert_eq!(body["system"][0]["text"], "Sys");
    assert_eq!(body["toolConfig"]["tools"][0]["toolSpec"]["name"], "ping");
    assert_eq!(body["messages"].as_array().unwrap().len(), 3);
}

#[test]
fn bedrock_converse_to_openai_converts_text_tool_use_and_usage() {
    let raw = json!({
        "output": {
            "message": {
                "content": [
                    {"text": "Checking"},
                    {"toolUse": {"toolUseId": "id1", "name": "fs_read", "input": {"path": "x"}}}
                ]
            }
        },
        "usage": {"inputTokens": 30, "outputTokens": 12}
    });
    let out = bedrock_converse_to_openai(&raw, "anthropic.claude");
    assert_eq!(out["choices"][0]["message"]["content"], "Checking");
    assert_eq!(out["choices"][0]["message"]["tool_calls"][0]["id"], "id1");
    assert_eq!(out["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(out["usage"]["total_tokens"], 42);
}

#[test]
fn vertex_url_variants_streaming_and_non_streaming() {
    assert_eq!(
        vertex_url("https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1", "gemini-2.5-pro", false),
        "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent"
    );
    assert_eq!(
        vertex_url("https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1", "gemini-2.5-pro", true),
        "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );
    assert_eq!(
        vertex_url("https://p.local/publishers/google#vertex", "m", false),
        "https://p.local/publishers/google/models/m:generateContent"
    );
    assert_eq!(
        vertex_url("https://p.local/models/m:generateContent", "m", false),
        "https://p.local/models/m:generateContent"
    );
}

#[test]
fn build_vertex_request_body_maps_system_model_tool_and_declarations() {
    let msgs = vec![
        json!({"role": "system", "content": "Help"}),
        json!({"role": "user", "content": "Hi"}),
        json!({"role": "assistant", "content": "Calling", "tool_calls": [{"id": "c1", "function": {"name": "search", "arguments": "{\"q\":\"rust\"}"}}]}),
        json!({"role": "tool", "name": "search", "content": "found"}),
    ];
    let tools = vec![openai_tool("search", json!({"type": "object", "properties": {"q": {"type": "string"}}}))];
    let body = build_vertex_request_body(&msgs, Some(&tools), &InferenceOptions::default());
    assert_eq!(body["systemInstruction"]["parts"][0]["text"], "Help");
    assert_eq!(body["tools"][0]["functionDeclarations"][0]["name"], "search");
    assert_eq!(body["contents"][1]["role"], "model");
    assert_eq!(body["contents"][2]["parts"][0]["functionResponse"]["name"], "search");
}

#[test]
fn vertex_response_to_openai_converts_text_function_call_and_usage() {
    let raw = json!({
        "candidates": [{
            "content": {
                "parts": [
                    {"text": "Working"},
                    {"functionCall": {"name": "web_search", "args": {"query": "hermes"}}}
                ]
            }
        }],
        "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 15}
    });
    let out = vertex_response_to_openai(&raw, "gemini-2.5-flash");
    assert_eq!(out["choices"][0]["message"]["content"], "Working");
    assert_eq!(out["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "web_search");
    assert_eq!(out["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(out["usage"]["total_tokens"], 65);
}

#[test]
fn vertex_response_to_openai_text_only_sets_stop() {
    let raw = json!({"candidates": [{"content": {"parts": [{"text": "Done"}]}}]});
    let out = vertex_response_to_openai(&raw, "gemini");
    assert_eq!(out["choices"][0]["finish_reason"], "stop");
    assert!(out["choices"][0]["message"].get("tool_calls").is_none());
}

macro_rules! normalize_messages_cases {
    ($(($name:ident, $input:expr, $expected_len:expr, $first_role:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let input: &[Value] = $input;
                let out = normalize_openai_messages(input);
                assert_eq!(out.len(), $expected_len);
                if let Some(first) = out.first() {
                    assert_eq!(first["role"], $first_role);
                }
                // No system message may ever appear at index > 0
                for (i, m) in out.iter().enumerate().skip(1) {
                    assert_ne!(m["role"], "system", "system message leaked at index {i}");
                }
            }
        )*
    };
}

normalize_messages_cases!(
    (norm_msg_empty, &[], 0, ""),
    (norm_msg_single_user, &[json!({"role":"user","content":"hi"})], 1, "user"),
    (norm_msg_single_system_and_user, &[json!({"role":"system","content":"s1"}), json!({"role":"user","content":"u1"})], 2, "system"),
    (norm_msg_merges_two_leading_systems, &[json!({"role":"system","content":"s1"}), json!({"role":"system","content":"s2"}), json!({"role":"user","content":"u"})], 2, "system"),
    (norm_msg_converts_mid_history_system_to_user, &[json!({"role":"system","content":"s0"}), json!({"role":"user","content":"u1"}), json!({"role":"system","content":"compaction note"})], 3, "system"),
    (norm_msg_skips_empty_system_messages, &[json!({"role":"system","content":"   "}), json!({"role":"user","content":"u1"})], 1, "user"),
    (norm_msg_mid_history_empty_system_dropped, &[json!({"role":"user","content":"u1"}), json!({"role":"system","content":""}), json!({"role":"assistant","content":"a1"})], 2, "user"),
    (norm_msg_preserves_tool_messages, &[json!({"role":"user","content":"u"}), json!({"role":"tool","tool_call_id":"c1","content":"ok"})], 2, "user"),
);

#[test]
fn normalize_messages_concatenates_leading_system_with_blank_line() {
    let out = normalize_openai_messages(&[
        json!({"role": "system", "content": "Part A"}),
        json!({"role": "system", "content": "Part B"}),
        json!({"role": "user", "content": "Hi"}),
    ]);
    assert_eq!(out[0]["content"], "Part A\n\nPart B");
}

#[test]
fn normalize_messages_wraps_mid_system_with_system_kontext() {
    let out = normalize_openai_messages(&[
        json!({"role": "user", "content": "Hi"}),
        json!({"role": "system", "content": "Summary"}),
    ]);
    assert_eq!(out[1]["role"], "user");
    assert!(out[1]["content"].as_str().unwrap().contains("[System-Kontext]"));
    assert!(out[1]["content"].as_str().unwrap().contains("Summary"));
}

#[test]
fn bedrock_body_omits_system_and_tools_when_empty() {
    let body = build_bedrock_converse_body(&[json!({"role":"user","content":"hi"})], None, &InferenceOptions::default());
    assert!(body.get("system").is_none());
    assert!(body.get("toolConfig").is_none());
}

#[test]
fn vertex_body_omits_system_and_tools_when_empty() {
    let body = build_vertex_request_body(&[json!({"role":"user","content":"hi"})], None, &InferenceOptions::default());
    assert!(body.get("systemInstruction").is_none());
    assert!(body.get("tools").is_none());
}

#[test]
fn responses_body_omits_instructions_and_tools_when_empty() {
    let body = build_responses_request_body("gpt-5", &[json!({"role":"user","content":"hi"})], None, &InferenceOptions::default(), false);
    assert!(body.get("instructions").is_none());
    assert!(body.get("tools").is_none());
    assert!(body.get("stream").is_none());
}

#[test]
fn bedrock_converse_to_openai_text_only_sets_stop() {
    let raw = json!({"output": {"message": {"content": [{"text": "Pure answer"}]}}});
    let out = bedrock_converse_to_openai(&raw, "m");
    assert_eq!(out["choices"][0]["finish_reason"], "stop");
    assert_eq!(out["choices"][0]["message"]["content"], "Pure answer");
}

#[test]
fn responses_body_skips_malformed_tool_without_function_key() {
    let bad = vec![json!({"type": "other"})];
    let body = build_responses_request_body("o3", &[json!({"role":"user","content":"hi"})], Some(&bad), &InferenceOptions::default(), false);
    assert!(body.get("tools").is_none());
}

#[test]
fn bedrock_body_skips_malformed_tool_without_function_key() {
    let bad = vec![json!({"type": "other"})];
    let body = build_bedrock_converse_body(&[json!({"role":"user","content":"hi"})], Some(&bad), &InferenceOptions::default());
    assert!(body.get("toolConfig").is_none());
}

#[test]
fn vertex_body_skips_malformed_tool_without_function_key() {
    let bad = vec![json!({"type": "other"})];
    let body = build_vertex_request_body(&[json!({"role":"user","content":"hi"})], Some(&bad), &InferenceOptions::default());
    assert!(body.get("tools").is_none());
}

#[test]
fn sigv4_signing_headers_handles_custom_port_and_query_string() {
    let hdrs = sigv4_signing_headers(
        "POST",
        "https://bedrock-runtime.us-east-1.amazonaws.com:8443/model/m/converse?foo=bar",
        b"payload",
        "AKIA1",
        "sec1",
        None,
        "us-east-1",
        "bedrock",
        "20260501T120000Z",
    )
    .unwrap();
    assert_eq!(hdrs[1].0, "x-amz-date");
    assert_eq!(hdrs[1].1, "20260501T120000Z");
    assert_eq!(hdrs[2].0, "x-amz-content-sha256");
    assert_eq!(hdrs[2].1.len(), 64);
}

#[test]
fn sigv4_signing_headers_different_payloads_yield_different_signatures() {
    let a = sigv4_signing_headers("POST", "https://bedrock-runtime.us-east-1.amazonaws.com/x", b"A", "k", "s", None, "us-east-1", "bedrock", "20260101T000000Z").unwrap();
    let b = sigv4_signing_headers("POST", "https://bedrock-runtime.us-east-1.amazonaws.com/x", b"B", "k", "s", None, "us-east-1", "bedrock", "20260101T000000Z").unwrap();
    assert_ne!(a[0].1, b[0].1);
    assert_ne!(a[2].1, b[2].1);
}

// ============================================================================
// Section F: ThinkStreamSplitter, ReasoningEffort, ServiceTier, Error Classification (70 tests)
// ============================================================================

fn run_splitter(chunks: &[&str]) -> (String, String) {
    let mut s = ThinkStreamSplitter::default();
    let mut content = String::new();
    let mut reasoning = String::new();
    for ch in chunks {
        s.feed(ch, &mut |is_r, slice| {
            if is_r {
                reasoning.push_str(slice);
            } else {
                content.push_str(slice);
            }
        });
    }
    s.finish(&mut |is_r, slice| {
        if is_r {
            reasoning.push_str(slice);
        } else {
            content.push_str(slice);
        }
    });
    (content, reasoning)
}

macro_rules! splitter_cases {
    ($(($name:ident, $chunks:expr, $exp_content:expr, $exp_reason:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let (c, r) = run_splitter($chunks);
                assert_eq!(c, $exp_content, "content mismatch");
                assert_eq!(r, $exp_reason, "reasoning mismatch");
            }
        )*
    };
}

splitter_cases!(
    (split_empty, &[], "", ""),
    (split_empty_chunk, &[""], "", ""),
    (split_plain_single, &["Hello world"], "Hello world", ""),
    (split_plain_multi, &["Hello ", "world!"], "Hello world!", ""),
    (split_whole_think_one_chunk, &["<think>plan</think>Answer"], "Answer", "plan"),
    (split_prefix_think_suffix, &["Pre<think>mid</think>Post"], "PrePost", "mid"),
    (split_uppercase_tags, &["<THINK>R</THINK>C"], "C", "R"),
    (split_mixed_case_tags, &["<ThInK>R</tHiNk>C"], "C", "R"),
    (split_char_by_char_open_tag, &["<", "t", "h", "i", "n", "k", ">", "x", "<", "/", "t", "h", "i", "n", "k", ">", "y"], "y", "x"),
    (split_two_think_blocks, &["A<think>1</think>B<think>2</think>C"], "ABC", "12"),
    (split_unclosed_think_routes_rest_to_reasoning, &["Hi<think>unfinished"], "Hi", "unfinished"),
    (split_false_prefix_lt_t, &["a <t b"], "a <t b", ""),
    (split_false_prefix_lt_thi_x, &["a <thi", "x> b"], "a <thix> b", ""),
    (split_trailing_lt_flushed_on_finish, &["a <"], "a <", ""),
    (split_trailing_lt_thi_flushed_on_finish, &["a <thi"], "a <thi", ""),
    (split_lt_inside_think_preserved, &["<think>1 < 2 < 3</think>ok"], "ok", "1 < 2 < 3"),
    (split_false_close_inside_think, &["<think>a </thi", "x> b</think>done"], "done", "a </thix> b"),
    (split_utf8_emoji_across_chunks, &["🚀", "<thi", "nk>🧠äöü", "</th", "ink>✅"], "🚀✅", "🧠äöü"),
    (split_cjk_inside_and_outside_think, &["前<think>思考中</think>後"], "前後", "思考中"),
    (split_empty_think_block, &["A<think></think>B"], "AB", ""),
    (split_only_think_block, &["<think>secret</think>"], "", "secret"),
    (split_adjacent_think_blocks, &["<think>a</think><think>b</think>"], "", "ab"),
    (split_angle_brackets_html_untouched, &["<div>hello</div>"], "<div>hello</div>", ""),
    (split_tool_call_tags_stay_in_content, &["<think>plan</think><tool_call>{}</tool_call>"], "<tool_call>{}</tool_call>", "plan"),
    (split_partial_close_at_eof_in_think, &["<think>abc</thi"], "", "abc</thi"),
);

macro_rules! reasoning_effort_cases {
    ($(($name:ident, $raw:expr, $expected:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(ReasoningEffort::from_config_str($raw), $expected);
            }
        )*
    };
}

reasoning_effort_cases!(
    (re_none, "none", Some(ReasoningEffort::None)),
    (re_false, "false", Some(ReasoningEffort::None)),
    (re_disabled, "disabled", Some(ReasoningEffort::None)),
    (re_off, "OFF", Some(ReasoningEffort::None)),
    (re_minimal, "minimal", Some(ReasoningEffort::Minimal)),
    (re_low, "low", Some(ReasoningEffort::Low)),
    (re_niedrig, "niedrig", Some(ReasoningEffort::Low)),
    (re_medium, "medium", Some(ReasoningEffort::Medium)),
    (re_mittel, "MITTEL", Some(ReasoningEffort::Medium)),
    (re_high, "high", Some(ReasoningEffort::High)),
    (re_xhigh, "xhigh", Some(ReasoningEffort::High)),
    (re_max, "max", Some(ReasoningEffort::High)),
    (re_ultra, "ultra", Some(ReasoningEffort::High)),
    (re_hoch, "hoch", Some(ReasoningEffort::High)),
    (re_unknown, "invalid_level", None),
    (re_empty, "", None),
);

#[test]
fn reasoning_effort_as_openai_str_values() {
    assert_eq!(ReasoningEffort::None.as_openai_str(), "none");
    assert_eq!(ReasoningEffort::Minimal.as_openai_str(), "minimal");
    assert_eq!(ReasoningEffort::Low.as_openai_str(), "low");
    assert_eq!(ReasoningEffort::Medium.as_openai_str(), "medium");
    assert_eq!(ReasoningEffort::High.as_openai_str(), "high");
}

macro_rules! service_tier_cases {
    ($(($name:ident, $raw:expr, $expected:expr, $api:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let parsed = ServiceTier::from_config_str($raw);
                assert_eq!(parsed, $expected);
                assert_eq!(parsed.and_then(|t| t.as_api_str()), $api);
            }
        )*
    };
}

service_tier_cases!(
    (tier_auto, "auto", Some(ServiceTier::Auto), Some("auto")),
    (tier_default, "default", Some(ServiceTier::Default), Some("default")),
    (tier_flex, "flex", Some(ServiceTier::Flex), Some("flex")),
    (tier_priority_alias, "PRIORITY", Some(ServiceTier::Flex), Some("flex")),
    (tier_whitespace, "  auto  ", Some(ServiceTier::Auto), Some("auto")),
    (tier_unknown, "turbo", None, None),
    (tier_empty, "", None, None),
);

macro_rules! error_status_cases {
    ($(($name:ident, $code:expr, $kind:expr, $label:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let k = ProviderErrorKind::from_status($code);
                assert_eq!(k, $kind);
                assert_eq!(k.label(), $label);
            }
        )*
    };
}

error_status_cases!(
    (err_status_200, 200, ProviderErrorKind::Other, "other"),
    (err_status_302, 302, ProviderErrorKind::Other, "other"),
    (err_status_400, 400, ProviderErrorKind::BadRequest, "bad_request"),
    (err_status_401, 401, ProviderErrorKind::Auth, "auth"),
    (err_status_403, 403, ProviderErrorKind::Auth, "auth"),
    (err_status_404, 404, ProviderErrorKind::BadRequest, "bad_request"),
    (err_status_422, 422, ProviderErrorKind::BadRequest, "bad_request"),
    (err_status_429, 429, ProviderErrorKind::RateLimit, "rate_limit"),
    (err_status_500, 500, ProviderErrorKind::Unavailable, "unavailable"),
    (err_status_502, 502, ProviderErrorKind::Unavailable, "unavailable"),
    (err_status_503, 503, ProviderErrorKind::Unavailable, "unavailable"),
    (err_status_504, 504, ProviderErrorKind::Unavailable, "unavailable"),
    (err_status_529, 529, ProviderErrorKind::Unavailable, "unavailable"),
    (err_status_599, 599, ProviderErrorKind::Unavailable, "unavailable"),
    (err_status_600, 600, ProviderErrorKind::Other, "other"),
);

#[test]
fn provider_error_kind_timeout_label() {
    assert_eq!(ProviderErrorKind::Timeout.label(), "timeout");
}

#[test]
fn provider_call_error_display_and_std_error() {
    let err = ProviderCallError {
        kind: ProviderErrorKind::RateLimit,
        status: Some(429),
        message: "rate limited".into(),
    };
    let dyn_err: &dyn std::error::Error = &err;
    assert_eq!(dyn_err.to_string(), "rate limited");
}

#[test]
fn format_stream_error_message_terminated_vs_generic() {
    let (k1, m1) = format_stream_error_message(&json!({"message": "Connection TERMINATED by peer"}));
    assert_eq!(k1, ProviderErrorKind::Unavailable);
    assert!(m1.contains("VRAM"));

    let (k2, m2) = format_stream_error_message(&json!({"message": "invalid model"}));
    assert_eq!(k2, ProviderErrorKind::Other);
    assert!(m2.contains("invalid model"));
}

#[test]
fn inference_provider_new_preserves_base_url_and_key() {
    let p = InferenceProvider::new("http://127.0.0.1:1234/v1".into(), Some("key-1".into()));
    assert_eq!(p.base_url, "http://127.0.0.1:1234/v1");
    assert_eq!(p.api_key.as_deref(), Some("key-1"));
}

#[test]
fn inference_provider_zero_timeout_clamped_safely() {
    let p = InferenceProvider::new_with_timeout("http://127.0.0.1:1234/v1".into(), None, 0);
    assert_eq!(p.base_url, "http://127.0.0.1:1234/v1");
}

#[test]
fn inference_options_default_all_none() {
    let o = InferenceOptions::default();
    assert!(o.temperature.is_none());
    assert!(o.top_p.is_none());
    assert!(o.max_tokens.is_none());
    assert!(o.reasoning_effort.is_none());
    assert!(o.service_tier.is_none());
    assert!(o.prompt_cache_key.is_none());
    assert!(o.kv_cache_slot.is_none());
    assert!(o.cache_prompt.is_none());
}
