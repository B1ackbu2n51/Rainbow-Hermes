//! Shared core types for the Hermes Rust workspace.
//!
//! This crate is the common vocabulary used by every other crate (gateway,
//! desktop host, CLI, providers): chat roles/messages, tool-call structures,
//! JSON-RPC 2.0 request/response envelopes for Desktop- & Gateway communication,
//! gateway streaming events, model profiles and the local-inference discovery
//! result type. It contains no runtime logic — only serde (de)serialization shapes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Chat roles within a conversation turn; serialized lowercase ("system", "user", ...).
/// Rollen innerhalb eines Chat-Turns
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

/// A single function/tool call emitted by the model; `call_type` defaults to "function" when missing in JSON.
/// Struktur für Function / Tool Calls eines Modells
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type", default = "default_tool_type")]
    pub call_type: String,
    pub function: FunctionCall,
}

fn default_tool_type() -> String {
    "function".to_string()
}

/// Name + raw JSON argument string of a tool call; `arguments` is kept unparsed here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionCall {
    pub name: String,
    pub arguments: String,
}

/// Bild-/Datei-Anhang einer Chat-Nachricht (Bilder als Data-URL, Text/Code oder Binärdatei).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, alias = "mime_type", skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Data URL (`data:<mime>;base64,...`) oder HTTP(S)-URL; Frontend erwartet `dataUrl`.
    #[serde(default, rename = "dataUrl", alias = "data_url", alias = "url")]
    pub data_url: String,
    /// Optional direkt gelesener Textinhalt (für Text-/Code-/JSON-/CSV-/Log-Dateien).
    #[serde(
        default,
        rename = "textContent",
        alias = "text_content",
        skip_serializing_if = "Option::is_none"
    )]
    pub text_content: Option<String>,
    /// Optional Dateigröße in Bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Optional lokaler Ablagepfad auf Disk (für Binärdateien/PDFs oder sehr große Textdateien).
    #[serde(
        default,
        rename = "localPath",
        alias = "local_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_path: Option<String>,
}

impl Attachment {
    /// Prüft, ob der Anhang ein Bild ist (anhand MIME, Data-URL-Header oder Dateiendung).
    pub fn is_image(&self) -> bool {
        if let Some(m) = &self.mime
            && m.trim().to_ascii_lowercase().starts_with("image/")
        {
            return true;
        }
        let lower_url = self.data_url.trim().to_ascii_lowercase();
        if lower_url.starts_with("data:image/") {
            return true;
        }
        if let Some(name) = &self.name {
            let lower_name = name.trim().to_ascii_lowercase();
            return [".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"]
                .iter()
                .any(|ext| lower_name.ends_with(ext));
        }
        false
    }
}

/// A single chat message exchanged between user and model; carries optional reasoning (CoT), tool calls,
/// optional multimodal attachments, plus an auto-generated id/timestamp when deserialized from JSON that lacks them.
/// Repräsentiert eine Chat-Nachricht
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    #[serde(default = "uuid_v4_string")]
    pub id: String,
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Denkprozess / Chain-of-Thought des Modells (wird im UI als 🧠-Block visualisiert)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<Attachment>>,
    #[serde(default = "Utc::now")]
    pub timestamp: DateTime<Utc>,
}

fn uuid_v4_string() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// JSON-RPC 2.0 request envelope; `params` defaults to null so parameter-less methods still parse.
/// JSON-RPC 2.0 Request für Desktop- & Gateway-Kommunikation
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

/// JSON-RPC 2.0 response envelope; exactly one of `result`/`error` is expected to be set.
/// JSON-RPC 2.0 Response
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// JSON-RPC 2.0 error object carried by `JsonRpcResponse::error`; `data` is an optional provider-specific payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// Server-to-client streaming event pushed by the gateway; `payload` is free-form JSON.
/// Gateway Event (Server-to-Client Streaming Events wie stream, approval.request etc.)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayEvent {
    pub event: String,
    pub payload: serde_json::Value,
    #[serde(default = "Utc::now")]
    pub timestamp: DateTime<Utc>,
}

/// Configuration of one inference model (local or external); `endpoint`/`api_key` are optional for local servers,
/// `extra` holds provider-specific knobs.
/// Konfigurationsdefinition für lokale und externe Inferenz-Modelle
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelProfile {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub endpoint: Option<String>,
    pub api_key: Option<String>,
    pub context_length: usize,
    pub is_local: bool,
    #[serde(default)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// One endpoint found by local auto-discovery; `provider_type` is "ollama", "lm_studio" or a custom OpenAI-compatible server.
/// Ergebnis der lokalen REST-Inferenz Auto-Discovery (Port 1234 LM Studio, Port 11434 Ollama)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    pub host: String,
    pub port: u16,
    pub provider_type: String, // "ollama", "lm_studio", "custom"
    pub is_available: bool,
    pub models: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_serialization_roundtrip() {
        let msg = Message {
            id: "msg_test_1".to_string(),
            role: Role::User,
            content: Some("Hallo Hermes".to_string()),
            reasoning: Some("Denkprozess-Test".to_string()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: Some(vec![Attachment {
                name: Some("test.png".to_string()),
                mime: Some("image/png".to_string()),
                data_url: "data:image/png;base64,iVBORw0KGgo=".to_string(),
                ..Default::default()
            }]),
            timestamp: Utc::now(),
        };

        let json = serde_json::to_string(&msg).expect("Serialize ok");
        assert!(json.contains("\"role\":\"user\""));
        assert!(json.contains("\"content\":\"Hallo Hermes\""));
        // Phase 4: Reasoning/CoT wird serialisiert (🧠-Block im UI)
        assert!(json.contains("\"reasoning\":\"Denkprozess-Test\""));
        assert!(json.contains("\"dataUrl\":\"data:image/png;base64,iVBORw0KGgo=\""));

        let deserialized: Message = serde_json::from_str(&json).expect("Deserialize ok");
        assert_eq!(deserialized.id, msg.id);
        assert_eq!(deserialized.role, Role::User);
        assert_eq!(deserialized.attachments.as_ref().map(|a| a.len()), Some(1));
    }

    #[test]
    fn test_jsonrpc_request_parity() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"prompt.submit","params":{"prompt":"Wer bist du?"}}"#;
        let req: JsonRpcRequest = serde_json::from_str(raw).expect("JsonRpc parsed");
        assert_eq!(req.method, "prompt.submit");
        assert_eq!(req.params["prompt"], "Wer bist du?");
    }

    #[test]
    fn test_discovered_endpoint_serialization() {
        let endpoint = DiscoveredEndpoint {
            host: "127.0.0.1".to_string(),
            port: 1234,
            provider_type: "lm_studio".to_string(),
            is_available: true,
            models: vec!["qwen2.5-7b-instruct".to_string()],
        };
        let json = serde_json::to_string(&endpoint).expect("Serialize ok");
        assert!(json.contains("lm_studio"));
        assert!(json.contains("1234"));
    }
}
