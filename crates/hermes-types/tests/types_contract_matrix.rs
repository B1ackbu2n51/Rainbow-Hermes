//! Comprehensive contract matrix for `hermes-types`.
//! Exercises every public struct/enum, defaults, aliases, round-trips, and error cases.

use std::collections::HashMap;

use chrono::{TimeZone, Utc};
use hermes_types::{
    Attachment, DiscoveredEndpoint, FunctionCall, GatewayEvent, JsonRpcError, JsonRpcRequest,
    JsonRpcResponse, Message, ModelProfile, Role, ToolCall,
};
use serde_json::{Value, json};

// ── 1. Role (8 tests) ───────────────────────────────────────────────────────

#[test]
fn role_system_serde() {
    let s = serde_json::to_string(&Role::System).unwrap();
    assert_eq!(s, "\"system\"");
    assert_eq!(serde_json::from_str::<Role>(&s).unwrap(), Role::System);
}

#[test]
fn role_user_serde() {
    let s = serde_json::to_string(&Role::User).unwrap();
    assert_eq!(s, "\"user\"");
    assert_eq!(serde_json::from_str::<Role>(&s).unwrap(), Role::User);
}

#[test]
fn role_assistant_serde() {
    let s = serde_json::to_string(&Role::Assistant).unwrap();
    assert_eq!(s, "\"assistant\"");
    assert_eq!(serde_json::from_str::<Role>(&s).unwrap(), Role::Assistant);
}

#[test]
fn role_tool_serde() {
    let s = serde_json::to_string(&Role::Tool).unwrap();
    assert_eq!(s, "\"tool\"");
    assert_eq!(serde_json::from_str::<Role>(&s).unwrap(), Role::Tool);
}

#[test]
fn role_rejects_uppercase_variant() {
    assert!(serde_json::from_str::<Role>("\"User\"").is_err());
    assert!(serde_json::from_str::<Role>("\"SYSTEM\"").is_err());
}

#[test]
fn role_rejects_unknown_variant() {
    assert!(serde_json::from_str::<Role>("\"function\"").is_err());
    assert!(serde_json::from_str::<Role>("\"developer\"").is_err());
}

#[test]
fn role_rejects_non_string_json() {
    assert!(serde_json::from_str::<Role>("123").is_err());
    assert!(serde_json::from_str::<Role>("null").is_err());
}

#[test]
fn role_equality_and_clone() {
    let r = Role::Assistant;
    assert_eq!(r.clone(), Role::Assistant);
    assert_ne!(r, Role::User);
}

// ── 2. ToolCall & FunctionCall (8 tests) ────────────────────────────────────

#[test]
fn tool_call_roundtrip_explicit_type() {
    let tc = ToolCall {
        id: "call_01".into(),
        call_type: "function".into(),
        function: FunctionCall {
            name: "terminal_exec".into(),
            arguments: r#"{"cmd":"ls"}"#.into(),
        },
    };
    let val = serde_json::to_value(&tc).unwrap();
    assert_eq!(val["type"], "function");
    let decoded: ToolCall = serde_json::from_value(val).unwrap();
    assert_eq!(decoded, tc);
}

#[test]
fn tool_call_missing_type_defaults_to_function() {
    let raw = r#"{"id":"call_02","function":{"name":"read_file","arguments":"{\"path\":\"a\"}"}}"#;
    let tc: ToolCall = serde_json::from_str(raw).unwrap();
    assert_eq!(tc.call_type, "function");
    assert_eq!(tc.function.name, "read_file");
}

#[test]
fn tool_call_preserves_custom_type() {
    let raw = r#"{"id":"call_03","type":"custom_tool","function":{"name":"x","arguments":""}}"#;
    let tc: ToolCall = serde_json::from_str(raw).unwrap();
    assert_eq!(tc.call_type, "custom_tool");
}

#[test]
fn tool_call_preserves_unparsed_malformed_arguments_string() {
    let raw = r#"{"id":"call_04","function":{"name":"x","arguments":"{not-json"}}"#;
    let tc: ToolCall = serde_json::from_str(raw).unwrap();
    assert_eq!(tc.function.arguments, "{not-json");
}

#[test]
fn tool_call_missing_id_fails() {
    let raw = r#"{"function":{"name":"x","arguments":"{}"}}"#;
    assert!(serde_json::from_str::<ToolCall>(raw).is_err());
}

#[test]
fn tool_call_missing_function_fails() {
    let raw = r#"{"id":"c1"}"#;
    assert!(serde_json::from_str::<ToolCall>(raw).is_err());
}

#[test]
fn function_call_roundtrip_with_unicode_args() {
    let fc = FunctionCall {
        name: "search".into(),
        arguments: r#"{"q":"Äpfel 🌈"}"#.into(),
    };
    let raw = serde_json::to_string(&fc).unwrap();
    let decoded: FunctionCall = serde_json::from_str(&raw).unwrap();
    assert_eq!(decoded, fc);
}

#[test]
fn function_call_missing_name_or_arguments_fails() {
    assert!(serde_json::from_str::<FunctionCall>(r#"{"name":"x"}"#).is_err());
    assert!(serde_json::from_str::<FunctionCall>(r#"{"arguments":"{}"}"#).is_err());
}

// ── 3. Attachment (12 tests) ────────────────────────────────────────────────

#[test]
fn attachment_default_is_empty_and_not_image() {
    let a = Attachment::default();
    assert!(a.name.is_none());
    assert!(a.mime.is_none());
    assert!(a.data_url.is_empty());
    assert!(a.text_content.is_none());
    assert!(a.size.is_none());
    assert!(a.local_path.is_none());
    assert!(!a.is_image());
}

#[test]
fn attachment_empty_json_object_uses_defaults() {
    let a: Attachment = serde_json::from_str("{}").unwrap();
    assert_eq!(a, Attachment::default());
}

#[test]
fn attachment_is_image_by_mime_png_jpeg_gif_webp_svg() {
    for mime in ["image/png", "image/jpeg", "image/gif", "image/webp", "IMAGE/SVG+XML"] {
        let a = Attachment {
            mime: Some(mime.into()),
            ..Default::default()
        };
        assert!(a.is_image(), "expected image for mime {mime}");
    }
}

#[test]
fn attachment_is_image_by_data_url_prefix() {
    let a = Attachment {
        data_url: "data:image/png;base64,AAAA".into(),
        ..Default::default()
    };
    assert!(a.is_image());
}

#[test]
fn attachment_is_image_by_filename_extensions() {
    for ext in [".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"] {
        let a = Attachment {
            name: Some(format!("pic{ext}")),
            ..Default::default()
        };
        assert!(a.is_image(), "expected image for {ext}");
    }
}

#[test]
fn attachment_non_image_extensions_return_false() {
    for name in ["doc.txt", "archive.zip", "code.rs", "data.json", "img.png.txt"] {
        let a = Attachment {
            name: Some(name.into()),
            ..Default::default()
        };
        assert!(!a.is_image(), "did not expect image for {name}");
    }
}

#[test]
fn attachment_aliases_data_url_and_url() {
    let a1: Attachment = serde_json::from_str(r#"{"data_url":"https://a/1"}"#).unwrap();
    let a2: Attachment = serde_json::from_str(r#"{"url":"https://a/2"}"#).unwrap();
    let a3: Attachment = serde_json::from_str(r#"{"dataUrl":"https://a/3"}"#).unwrap();
    assert_eq!(a1.data_url, "https://a/1");
    assert_eq!(a2.data_url, "https://a/2");
    assert_eq!(a3.data_url, "https://a/3");
}

#[test]
fn attachment_alias_mime_type() {
    let a: Attachment = serde_json::from_str(r#"{"mime_type":"application/pdf"}"#).unwrap();
    assert_eq!(a.mime.as_deref(), Some("application/pdf"));
}

#[test]
fn attachment_alias_text_content_and_camel_case() {
    let a1: Attachment = serde_json::from_str(r#"{"text_content":"abc"}"#).unwrap();
    let a2: Attachment = serde_json::from_str(r#"{"textContent":"xyz"}"#).unwrap();
    assert_eq!(a1.text_content.as_deref(), Some("abc"));
    assert_eq!(a2.text_content.as_deref(), Some("xyz"));
}

#[test]
fn attachment_alias_local_path_and_camel_case() {
    let a1: Attachment = serde_json::from_str(r#"{"local_path":"/tmp/1"}"#).unwrap();
    let a2: Attachment = serde_json::from_str(r#"{"localPath":"/tmp/2"}"#).unwrap();
    assert_eq!(a1.local_path.as_deref(), Some("/tmp/1"));
    assert_eq!(a2.local_path.as_deref(), Some("/tmp/2"));
}

#[test]
fn attachment_skips_none_fields_on_serialize() {
    let val = serde_json::to_value(Attachment::default()).unwrap();
    let obj = val.as_object().unwrap();
    assert!(obj.contains_key("dataUrl"));
    assert!(!obj.contains_key("name"));
    assert!(!obj.contains_key("mime"));
    assert!(!obj.contains_key("textContent"));
    assert!(!obj.contains_key("size"));
    assert!(!obj.contains_key("localPath"));
}

#[test]
fn attachment_full_roundtrip_preserves_size_u64() {
    let a = Attachment {
        name: Some("huge.bin".into()),
        mime: Some("application/octet-stream".into()),
        data_url: String::new(),
        text_content: None,
        size: Some(u64::MAX),
        local_path: Some("/var/tmp/huge.bin".into()),
    };
    let s = serde_json::to_string(&a).unwrap();
    let back: Attachment = serde_json::from_str(&s).unwrap();
    assert_eq!(back, a);
}

// ── 4. Message (10 tests) ───────────────────────────────────────────────────

#[test]
fn message_minimal_generates_unique_uuid_ids() {
    let m1: Message = serde_json::from_str(r#"{"role":"user"}"#).unwrap();
    let m2: Message = serde_json::from_str(r#"{"role":"user"}"#).unwrap();
    assert_ne!(m1.id, m2.id);
    assert!(uuid::Uuid::parse_str(&m1.id).is_ok());
    assert!(uuid::Uuid::parse_str(&m2.id).is_ok());
}

#[test]
fn message_explicit_timestamp_preserved() {
    let ts = Utc.with_ymd_and_hms(2026, 5, 1, 12, 30, 0).unwrap();
    let msg = Message {
        id: "m-fixed".into(),
        role: Role::System,
        content: Some("sys".into()),
        reasoning: None,
        tool_calls: None,
        tool_call_id: None,
        name: None,
        attachments: None,
        timestamp: ts,
    };
    let json = serde_json::to_string(&msg).unwrap();
    let back: Message = serde_json::from_str(&json).unwrap();
    assert_eq!(back.timestamp, ts);
}

#[test]
fn message_tool_role_with_tool_call_id_and_name() {
    let msg = Message {
        id: "m-tool".into(),
        role: Role::Tool,
        content: Some("output".into()),
        reasoning: None,
        tool_calls: None,
        tool_call_id: Some("call_9".into()),
        name: Some("terminal".into()),
        attachments: None,
        timestamp: Utc::now(),
    };
    let val = serde_json::to_value(&msg).unwrap();
    assert_eq!(val["role"], "tool");
    assert_eq!(val["tool_call_id"], "call_9");
    assert_eq!(val["name"], "terminal");
    let decoded: Message = serde_json::from_value(val).unwrap();
    assert_eq!(decoded, msg);
}

#[test]
fn message_assistant_with_tool_calls_and_reasoning() {
    let msg = Message {
        id: "m-asst".into(),
        role: Role::Assistant,
        content: None,
        reasoning: Some("Let me check files".into()),
        tool_calls: Some(vec![ToolCall {
            id: "tc1".into(),
            call_type: "function".into(),
            function: FunctionCall {
                name: "ls".into(),
                arguments: "{}".into(),
            },
        }]),
        tool_call_id: None,
        name: None,
        attachments: None,
        timestamp: Utc::now(),
    };
    let val = serde_json::to_value(&msg).unwrap();
    assert!(val.get("content").is_none());
    assert_eq!(val["reasoning"], "Let me check files");
    assert_eq!(val["tool_calls"][0]["id"], "tc1");
}

#[test]
fn message_omits_all_none_optional_fields() {
    let msg: Message = serde_json::from_str(r#"{"role":"user"}"#).unwrap();
    let val = serde_json::to_value(&msg).unwrap();
    for key in ["content", "reasoning", "tool_calls", "tool_call_id", "name", "attachments"] {
        assert!(val.get(key).is_none(), "unexpected key {key}");
    }
}

#[test]
fn message_rejects_missing_role() {
    assert!(serde_json::from_str::<Message>(r#"{"content":"hi"}"#).is_err());
}

#[test]
fn message_handles_multiple_attachments() {
    let msg = Message {
        id: "m-att".into(),
        role: Role::User,
        content: Some("see files".into()),
        reasoning: None,
        tool_calls: None,
        tool_call_id: None,
        name: None,
        attachments: Some(vec![
            Attachment {
                name: Some("a.png".into()),
                ..Default::default()
            },
            Attachment {
                name: Some("b.txt".into()),
                text_content: Some("hello".into()),
                ..Default::default()
            },
        ]),
        timestamp: Utc::now(),
    };
    let back: Message = serde_json::from_str(&serde_json::to_string(&msg).unwrap()).unwrap();
    let atts = back.attachments.unwrap();
    assert_eq!(atts.len(), 2);
    assert!(atts[0].is_image());
    assert!(!atts[1].is_image());
}

#[test]
fn message_empty_string_content_is_preserved() {
    let msg: Message = serde_json::from_str(r#"{"role":"assistant","content":""}"#).unwrap();
    assert_eq!(msg.content.as_deref(), Some(""));
}

#[test]
fn message_preserves_multiline_unicode_content() {
    let text = "Zeile 1\nZeile 2 — 日本語 🌈";
    let msg: Message =
        serde_json::from_value(json!({"role": "user", "content": text})).unwrap();
    assert_eq!(msg.content.as_deref(), Some(text));
}

#[test]
fn message_equality_compares_all_fields() {
    let ts = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let a = Message {
        id: "1".into(),
        role: Role::User,
        content: Some("hi".into()),
        reasoning: None,
        tool_calls: None,
        tool_call_id: None,
        name: None,
        attachments: None,
        timestamp: ts,
    };
    let mut b = a.clone();
    assert_eq!(a, b);
    b.reasoning = Some("diff".into());
    assert_ne!(a, b);
}

// ── 5. JsonRpcRequest / Response / Error (8 tests) ──────────────────────────

#[test]
fn jsonrpc_request_numeric_string_and_null_ids() {
    for id in [json!(1), json!("req-abc"), Value::Null] {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: id.clone(),
            method: "ping".into(),
            params: Value::Null,
        };
        let back: JsonRpcRequest = serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(back.id, id);
    }
}

#[test]
fn jsonrpc_request_params_defaults_to_null() {
    let req: JsonRpcRequest =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":9,"method":"status"}"#).unwrap();
    assert_eq!(req.params, Value::Null);
}

#[test]
fn jsonrpc_request_complex_params_roundtrip() {
    let req = JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: json!(42),
        method: "prompt.submit".into(),
        params: json!({"text": "hello", "nested": [1, 2, {"k": true}]}),
    };
    let back: JsonRpcRequest = serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
    assert_eq!(back, req);
}

#[test]
fn jsonrpc_request_rejects_missing_jsonrpc_field() {
    assert!(serde_json::from_str::<JsonRpcRequest>(r#"{"id":1,"method":"ping"}"#).is_err());
}

#[test]
fn jsonrpc_response_success_omits_error() {
    let resp = JsonRpcResponse {
        jsonrpc: "2.0".into(),
        id: json!(1),
        result: Some(json!({"pong": true})),
        error: None,
    };
    let v = serde_json::to_value(&resp).unwrap();
    assert!(v.get("error").is_none());
    assert_eq!(v["result"]["pong"], true);
}

#[test]
fn jsonrpc_response_error_omits_result() {
    let resp = JsonRpcResponse {
        jsonrpc: "2.0".into(),
        id: json!(1),
        result: None,
        error: Some(JsonRpcError {
            code: -32600,
            message: "Invalid Request".into(),
            data: None,
        }),
    };
    let v = serde_json::to_value(&resp).unwrap();
    assert!(v.get("result").is_none());
    assert!(v["error"].get("data").is_none());
}

#[test]
fn jsonrpc_error_with_structured_data_roundtrip() {
    let err = JsonRpcError {
        code: -32001,
        message: "Provider timeout".into(),
        data: Some(json!({"retry_after_ms": 500})),
    };
    let back: JsonRpcError = serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
    assert_eq!(back, err);
}

#[test]
fn jsonrpc_error_rejects_non_integer_code() {
    assert!(serde_json::from_str::<JsonRpcError>(r#"{"code":"bad","message":"x"}"#).is_err());
}

// ── 6. GatewayEvent, ModelProfile, DiscoveredEndpoint (8 tests) ─────────────

#[test]
fn gateway_event_auto_timestamp_and_payload() {
    let ev: GatewayEvent =
        serde_json::from_str(r#"{"event":"turn.complete","payload":{"tokens":42}}"#).unwrap();
    assert_eq!(ev.event, "turn.complete");
    assert_eq!(ev.payload["tokens"], 42);
}

#[test]
fn gateway_event_explicit_timestamp_roundtrip() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 1, 8, 0, 0).unwrap();
    let ev = GatewayEvent {
        event: "approval.request".into(),
        payload: json!({"id": "p1"}),
        timestamp: ts,
    };
    let back: GatewayEvent = serde_json::from_str(&serde_json::to_string(&ev).unwrap()).unwrap();
    assert_eq!(back, ev);
}

#[test]
fn gateway_event_rejects_missing_event_name() {
    assert!(serde_json::from_str::<GatewayEvent>(r#"{"payload":{}}"#).is_err());
}

#[test]
fn model_profile_extra_map_roundtrip() {
    let mut extra = HashMap::new();
    extra.insert("temperature".into(), json!(0.7));
    extra.insert("top_p".into(), json!(0.95));
    let mp = ModelProfile {
        id: "prof-1".into(),
        name: "Qwen 3 27B".into(),
        provider: "lm_studio".into(),
        endpoint: Some("http://127.0.0.1:1234/v1".into()),
        api_key: None,
        context_length: 65536,
        is_local: true,
        extra,
    };
    let back: ModelProfile = serde_json::from_str(&serde_json::to_string(&mp).unwrap()).unwrap();
    assert_eq!(back, mp);
    assert_eq!(back.extra["temperature"], json!(0.7));
}

#[test]
fn model_profile_cloud_provider_with_api_key() {
    let mp = ModelProfile {
        id: "cloud-1".into(),
        name: "GPT-5".into(),
        provider: "openai".into(),
        endpoint: None,
        api_key: Some("env:OPENAI_API_KEY".into()),
        context_length: 128000,
        is_local: false,
        extra: HashMap::new(),
    };
    let back: ModelProfile = serde_json::from_str(&serde_json::to_string(&mp).unwrap()).unwrap();
    assert!(!back.is_local);
    assert_eq!(back.api_key.as_deref(), Some("env:OPENAI_API_KEY"));
}

#[test]
fn model_profile_defaults_empty_extra_when_absent() {
    let raw = r#"{"id":"x","name":"X","provider":"ollama","endpoint":null,"api_key":null,"context_length":8192,"is_local":true}"#;
    let mp: ModelProfile = serde_json::from_str(raw).unwrap();
    assert!(mp.extra.is_empty());
}

#[test]
fn discovered_endpoint_unavailable_empty_models() {
    let ep = DiscoveredEndpoint {
        host: "127.0.0.1".into(),
        port: 11434,
        provider_type: "ollama".into(),
        is_available: false,
        models: vec![],
    };
    let back: DiscoveredEndpoint =
        serde_json::from_str(&serde_json::to_string(&ep).unwrap()).unwrap();
    assert_eq!(back, ep);
    assert!(!back.is_available);
}

#[test]
fn discovered_endpoint_multiple_models_order_preserved() {
    let ep = DiscoveredEndpoint {
        host: "localhost".into(),
        port: 1234,
        provider_type: "lm_studio".into(),
        is_available: true,
        models: vec!["model-a".into(), "model-b".into(), "model-c".into()],
    };
    let back: DiscoveredEndpoint =
        serde_json::from_str(&serde_json::to_string(&ep).unwrap()).unwrap();
    assert_eq!(back.models, vec!["model-a", "model-b", "model-c"]);
}
