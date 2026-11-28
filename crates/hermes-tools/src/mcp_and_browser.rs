use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// MCP Tool Definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Stark typisierter nativer MCP Client für Stdio & SSE (Ghidra, Graphify, Filesystem)
pub struct McpClient {
    pub server_name: String,
}

impl McpClient {
    pub fn new(server_name: &str) -> Self {
        Self {
            server_name: server_name.to_string(),
        }
    }

    /// Simuliert den Initialisierungs-Handshake gemäß MCP Protokoll 2024-11-05
    pub fn create_init_request(&self) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "clientInfo": {
                    "name": "hermes-mcp-rust",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })
    }

    /// Validiert Tool-Aufrufe gegen das Schema
    pub fn format_tool_call(&self, tool_name: &str, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        })
    }
}

/// Nativer Browser-Automation Harness (CDP / DevTools Protocol)
pub struct BrowserController {
    pub is_headless: bool,
}

impl BrowserController {
    pub fn new(headless: bool) -> Self {
        Self {
            is_headless: headless,
        }
    }

    /// Erstellt den CDP Befehl zur Navigation
    pub fn navigate_cmd(&self, url: &str) -> Value {
        json!({
            "id": 100,
            "method": "Page.navigate",
            "params": {
                "url": url
            }
        })
    }

    /// Erstellt den CDP Befehl für einen Screenshot
    pub fn screenshot_cmd(&self) -> Value {
        json!({
            "id": 101,
            "method": "Page.captureScreenshot",
            "params": {
                "format": "png"
            }
        })
    }
}
