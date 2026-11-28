// Vendored from https://github.com/sheawinkler/hermes-agent-ultra (crates/hermes-core/src/tool_call_parser.rs), originally Lumio-Research/hermes-agent-rs. MIT License — Copyright Shea Winkler / Lumio Research contributors. Adapted for the Hermes Rust fork (WP-K1).
//
// Adaptation notes:
// - `crate::types::{ToolCall, FunctionCall}` → local minimal structs below (same shape/fields).
// - `crate::errors::AgentError::InvalidToolCall` → local `ToolCallParseError::InvalidToolCall`.
// - Added `repair_json_args` plus its helper stages: the upstream file has no dedicated
//   arguments-repair function, so it is composed from strict parsing plus the WP-K1 fallbacks
//   (single quotes, unquoted keys, trailing commas, truncated objects/arrays). Parsing logic
//   and regexes of the vendored code are kept intact.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Error returned by the tool-call parser (vendored equivalent of upstream `AgentError::InvalidToolCall`).
#[derive(Debug, thiserror::Error)]
pub enum ToolCallParseError {
    #[error("invalid tool call: {0}")]
    InvalidToolCall(String),
}

/// Function payload of a tool call (name + arguments as JSON string).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionCall {
    pub name: String,
    pub arguments: String,
}

/// A tool call emitted by the assistant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    #[serde(default)]
    pub id: String,
    #[serde(flatten)]
    pub function: FunctionCall,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_content: Option<serde_json::Value>,
}

// ---------------------------------------------------------------------------
// ToolCallParser trait
// ---------------------------------------------------------------------------

/// Trait for extensible tool call parsers.
pub trait ToolCallParser: Send + Sync {
    /// Parse tool calls from raw LLM text content.
    fn parse(&self, content: &str) -> Result<Vec<ToolCall>, ToolCallParseError>;

    /// Clone this parser into a boxed value.
    fn clone_box(&self) -> Box<dyn ToolCallParser>;
}

// ---------------------------------------------------------------------------
// Hermes XML parser implementation
// ---------------------------------------------------------------------------

/// The default Hermes-format tool call parser.
///
/// Parses `<function_calls>` XML blocks containing `<invoke>` and
/// `<parameter>` elements.
#[derive(Clone)]
pub struct HermesToolCallParser;

static CALL_ID_COUNTER: LazyLock<Mutex<u64>> = LazyLock::new(|| Mutex::new(0));

fn next_call_id() -> String {
    let mut guard = CALL_ID_COUNTER.lock().unwrap();
    *guard += 1;
    format!("call_{}", guard)
}

fn tool_calls_from_json_value(value: &serde_json::Value) -> Vec<ToolCall> {
    fn parse_one(obj: &serde_json::Map<String, serde_json::Value>) -> Option<ToolCall> {
        let name = obj.get("name")?.as_str()?.trim();
        if name.is_empty() {
            return None;
        }
        let arguments = obj
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()))
            .to_string();
        Some(ToolCall {
            id: next_call_id(),
            function: FunctionCall {
                name: name.to_string(),
                arguments,
            },
            extra_content: None,
        })
    }

    match value {
        serde_json::Value::Object(map) => parse_one(map).into_iter().collect(),
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_object().and_then(parse_one))
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_json_string_value_from_key(raw: &str, key_idx: usize) -> Option<String> {
    let after_key = raw.get(key_idx..)?;
    let colon_rel = after_key.find(':')?;
    let mut i = key_idx + colon_rel + 1;
    let bytes = raw.as_bytes();
    while i < raw.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= raw.len() || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    let start = i;
    let mut escaped = false;
    while i < raw.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(raw[start..i].to_string());
        }
        i += 1;
    }
    None
}

fn find_balanced_json_object_bounds(raw: &str, open_idx: usize) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    if open_idx >= raw.len() || bytes[open_idx] != b'{' {
        return None;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in raw[open_idx..].char_indices() {
        let abs = open_idx + idx;
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some((open_idx, abs + ch.len_utf8()));
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_loose_json_tool_calls(raw: &str) -> Vec<ToolCall> {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        let strict = tool_calls_from_json_value(&value);
        if !strict.is_empty() {
            return strict;
        }
    }

    let mut calls = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(name_rel) = raw[cursor..].find("\"name\"") else {
            break;
        };
        let name_key_idx = cursor + name_rel;
        let Some(name) = extract_json_string_value_from_key(raw, name_key_idx) else {
            cursor = name_key_idx + 6;
            continue;
        };
        let Some(args_key_rel) = raw[name_key_idx..].find("\"arguments\"") else {
            cursor = name_key_idx + 6;
            continue;
        };
        let args_key_idx = name_key_idx + args_key_rel;
        let Some(open_rel) = raw[args_key_idx..].find('{') else {
            cursor = args_key_idx + 11;
            continue;
        };
        let open_idx = args_key_idx + open_rel;
        let Some((_, end_idx)) = find_balanced_json_object_bounds(raw, open_idx) else {
            cursor = open_idx + 1;
            continue;
        };
        let args_slice = &raw[open_idx..end_idx];
        let arguments = serde_json::from_str::<serde_json::Value>(args_slice)
            .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()))
            .to_string();
        calls.push(ToolCall {
            id: next_call_id(),
            function: FunctionCall { name, arguments },
            extra_content: None,
        });
        cursor = end_idx;
    }
    calls
}

impl ToolCallParser for HermesToolCallParser {
    fn parse(&self, content: &str) -> Result<Vec<ToolCall>, ToolCallParseError> {
        let mut calls = Vec::new();

        // F-03/Upstream-Parität (_TOOL_CALL_TAG_NAMES): Container-Tags function_calls/tool_calls
        // mit optionalem Namespace-Prefix (z. B. <ns:function_calls>).
        // F-03: optionales Namespace-Präfix — ohne Präfix muss der Tag ebenfalls matchen (Upstream-Parität)
        let ns = r"(?:[\w.-]+:)?";
        for tag in ["function_calls", "tool_calls"] {
            if !calls.is_empty() {
                break;
            }
            let re = Regex::new(&format!(r"(?s){ns}{tag}\b[^>]*>(.*?)</{ns}{tag}>")).unwrap();
            for caps in re.captures_iter(content) {
                calls.extend(HermesToolCallParser::parse_container_block(caps.get(1).unwrap().as_str()));
            }
        }

        // Benannte Singular-Blocke: tool_call (bestehend, +NS-Prefix; Name als Attribut) und
        // function_call (+NS; Name aus Attribut oder <name>-Kind).
        if calls.is_empty() {
            let re = Regex::new(&format!(
                r#"(?s){ns}tool_call\s+name=['"]([^'"]+)['"]\s*>(.*?)</{ns}tool_call>"#,
                ns = ns
            )).unwrap();
            for call_caps in re.captures_iter(content) {
                calls.extend(HermesToolCallParser::parse_named_block(
                    call_caps.get(1).unwrap().as_str(),
                    call_caps.get(2).unwrap().as_str(),
                ));
            }
        }
        if calls.is_empty() {
            let re = Regex::new(&format!(r"(?s){ns}function_call\b([^>]*)>(.*?)</{ns}function_call>")).unwrap();
            // G2: Regexes außerhalb des Loops kompilieren (clippy::regex_creation_in_loops)
            let name_attr_re = Regex::new(r#"name\s*=\s*['"]([^'"]+)['"]"#).unwrap();
            let name_child_re = Regex::new(r#"(?s)<name>\s*([^<]+?)\s*</name>"#).unwrap();
            for caps in re.captures_iter(content) {
                let attrs = caps.get(1).unwrap().as_str();
                let block = caps.get(2).unwrap().as_str();
                let name = if let Some(nm) = name_attr_re.captures(attrs) {
                    nm.get(1).unwrap().as_str().to_string()
                } else if let Some(nc) = name_child_re.captures(block) {
                    nc.get(1).unwrap().as_str().trim().to_string()
                } else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                calls.extend(HermesToolCallParser::parse_named_block(&name, block));
            }
        }

        // Bestehend: tool_use (Name + arguments) — Original-Regexen unverändert
        if calls.is_empty() {
            let tool_use_re = Regex::new(r#"(?s)<tool_use>\s*(.*?)\s*</tool_use>"#).unwrap();
            let tool_use_name_re = Regex::new(r#"(?s)<name>\s*([^<]+?)\s*</name>"#).unwrap();
            for use_caps in tool_use_re.captures_iter(content) {
                let block = use_caps.get(1).unwrap().as_str();
                let Some(name_caps) = tool_use_name_re.captures(block) else {
                    continue;
                };
                let name = name_caps.get(1).unwrap().as_str().trim().to_string();
                if name.is_empty() {
                    continue;
                }
                calls.extend(HermesToolCallParser::parse_named_block(&name, block));
            }
        }

        // Bestehend: bare tool_call-JSON-Payloads (loose JSON) — Original-Regex unverändert
        if calls.is_empty() {
            let bare_tool_call_re = Regex::new(r"(?s)<tool_call>\s*(.*?)\s*</tool_call>").unwrap();
            for call_caps in bare_tool_call_re.captures_iter(content) {
                let payload = call_caps.get(1).unwrap().as_str().trim();
                calls.extend(parse_loose_json_tool_calls(payload));
            }
        }

        // Bestehend: ```tool_call-Fences (JSON-Objekt oder -Array; ungültiges JSON → Err) — unverändert
        if calls.is_empty() {
            let tool_call_re = Regex::new(r"(?s)```tool_call\s*\n(.*?)\n```").unwrap();
            for caps in tool_call_re.captures_iter(content) {
                let raw = caps.get(1).unwrap().as_str().trim();
                let parsed: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
                    ToolCallParseError::InvalidToolCall(format!(
                        "Invalid JSON in tool_call block: {}",
                        e
                    ))
                })?;
                let mut parsed_calls = tool_calls_from_json_value(&parsed);
                if parsed_calls.is_empty() {
                    return Err(ToolCallParseError::InvalidToolCall(
                        "Missing 'name' field in tool_call block".to_string(),
                    ));
                }
                calls.append(&mut parsed_calls);
            }
        }

        Ok(calls)
    }

    fn clone_box(&self) -> Box<dyn ToolCallParser> {
        Box::new(self.clone())
    }
}

impl HermesToolCallParser {
    /// F-03: Container-Block (function_calls/tool_calls) — <invoke>/<parameter>-Kinder (bestehend) plus
    /// loose-JSON-Fallback für bare JSON-Payloads im Container.
    fn parse_container_block(block: &str) -> Vec<ToolCall> {
        let mut calls = Vec::new();
        let invoke_re = Regex::new(r#"(?s)<invoke\s+name="([^"]+)">(.*?)</invoke>"#).unwrap();
        let param_re = Regex::new(r#"<parameter\s+name="([^"]+)">(.*?)</parameter>"#).unwrap();
        for inv_caps in invoke_re.captures_iter(block) {
            let name = inv_caps.get(1).unwrap().as_str().to_string();
            let params_block = inv_caps.get(2).unwrap().as_str();

            let mut args = serde_json::Map::new();
            for param_caps in param_re.captures_iter(params_block) {
                let pname = param_caps.get(1).unwrap().as_str().to_string();
                let pval = param_caps.get(2).unwrap().as_str().trim().to_string();
                let val: serde_json::Value =
                    serde_json::from_str(&pval).unwrap_or(serde_json::Value::String(pval));
                args.insert(pname, val);
            }

            calls.push(ToolCall {
                id: next_call_id(),
                function: FunctionCall {
                    name,
                    arguments: serde_json::Value::Object(args).to_string(),
                },
                extra_content: None,
            });
        }
        if calls.is_empty() {
            let trimmed = block.trim();
            if !trimmed.is_empty() {
                calls.extend(parse_loose_json_tool_calls(trimmed));
            }
        }
        calls
    }

    /// F-03: Benannter Block (tool_call/function_call/tool_use) — <arguments>-Block (mit value-Fallback) oder
    /// einzelne <argument>-Elemente; ohne Argumente → leeres Objekt.
    fn parse_named_block(name: &str, block: &str) -> Vec<ToolCall> {
        let arguments_re = Regex::new(r#"(?s)<arguments>\s*(.*?)\s*</arguments>"#).unwrap();
        let argument_re = Regex::new(r#"(?s)<argument\s+name=['"]([^'"]+)['"]\s*>(.*?)</argument>"#).unwrap();

        let arguments: serde_json::Value = if let Some(arguments_caps) = arguments_re.captures(block) {
            let raw_value = arguments_caps.get(1).unwrap().as_str().trim();
            let parsed_value = serde_json::from_str(raw_value)
                .unwrap_or_else(|_| serde_json::Value::String(raw_value.to_string()));
            if let serde_json::Value::Object(map) = parsed_value {
                serde_json::Value::Object(map)
            } else {
                let mut fallback = serde_json::Map::new();
                fallback.insert("value".to_string(), parsed_value);
                serde_json::Value::Object(fallback)
            }
        } else {
            let mut args = serde_json::Map::new();
            for arg_caps in argument_re.captures_iter(block) {
                let arg_name = arg_caps.get(1).unwrap().as_str().to_string();
                let raw_value = arg_caps.get(2).unwrap().as_str().trim();
                let parsed = serde_json::from_str(raw_value)
                    .unwrap_or_else(|_| serde_json::Value::String(raw_value.to_string()));
                args.insert(arg_name, parsed);
            }
            if !args.is_empty() {
                serde_json::Value::Object(args)
            } else {
                // Kein <arguments>/<argument>: loose-JSON-Payload versuchen (z. B. function_call mit JSON)
                let calls2 = parse_loose_json_tool_calls(block);
                if calls2.len() == 1 {
                    serde_json::from_str(&calls2[0].function.arguments)
                        .unwrap_or(serde_json::Value::Object(serde_json::Map::new()))
                } else {
                    serde_json::Value::Object(serde_json::Map::new())
                }
            }
        };

        vec![ToolCall {
            id: next_call_id(),
            function: FunctionCall {
                name: name.to_string(),
                arguments: arguments.to_string(),
            },
            extra_content: None,
        }]
    }
}

// ---------------------------------------------------------------------------
// Public parsing functions
// ---------------------------------------------------------------------------

/// Parse all tool calls from LLM text content using the default Hermes parser.
pub fn parse_tool_calls(content: &str) -> Result<Vec<ToolCall>, ToolCallParseError> {
    let parser = HermesToolCallParser;
    parser.parse(content)
}

/// Separate plain text from tool calls in LLM output content.
///
/// Returns a tuple of (plain_text, tool_calls).
pub fn separate_text_and_calls(content: &str) -> (String, Vec<ToolCall>) {
    let calls = parse_tool_calls(content).unwrap_or_default();
    let mut result = content.to_string();

    // F-03/Upstream-Parität (_TOOL_CALL_TAG_NAMES): alle Container-/Singular-Tags mit optionalem
    // Namespace-Prefix entfernen (tool_result wird nur gestrippt, nie geparst).
    // F-03: optionales Namespace-Präfix — ohne Präfix muss der Tag ebenfalls matchen (Upstream-Parität)
        let ns = r"(?:[\w.-]+:)?";
    for tag in ["function_calls", "tool_calls", "tool_result", "function_call"] {
        let re = Regex::new(&format!(r"(?s){ns}{tag}\b[^>]*>.*?</{ns}{tag}>")).unwrap();
        result = re.replace_all(&result, "").to_string();
    }

    // Bestehend: tool_call-Blocke (mit Name-Attribut), tool_use-Blocke, bare tool_call-Blocke, ```tool_call-Fences
    let alt_tool_call_re = Regex::new(r#"(?s)<tool_call\s+name=['"][^'"]+['"]\s*>.*?(?:</<tool_call>|</tool_call>)"#).unwrap();
    result = alt_tool_call_re.replace_all(&result, "").to_string();
    let tool_use_re = Regex::new(r"(?s)<tool_use>\s*.*?\s*</tool_use>").unwrap();
    result = tool_use_re.replace_all(&result, "").to_string();
    let bare_tool_call_re = Regex::new(r"(?s)<tool_call>\s*.*?\s*</tool_call>").unwrap();
    result = bare_tool_call_re.replace_all(&result, "").to_string();
    let tool_call_re = Regex::new(r"(?s)```tool_call\s*\n.*?\n```").unwrap();
    result = tool_call_re.replace_all(&result, "").to_string();

    // Upstream-Parität: verwaiste schließende Tags + ungeschlossene Blocke (ab Zeilenanfang) entfernen
    let stray_closer_re = Regex::new(
        &format!(r"</(?:{ns}(?:function_calls|tool_calls|tool_result|function_call|function))>\s*"),
    ).unwrap();
    result = stray_closer_re.replace_all(&result, "").to_string();
    let unterminated_re = Regex::new(
        &format!(r"(?s)(?:^|\n)[ \t]*<{ns}(?:function_calls|tool_calls|tool_result|function_call)\b[^>]*>.*$"),
    ).unwrap();
    result = unterminated_re.replace_all(&result, "").to_string();

    // Trim excessive whitespace left behind
    let result = result.trim().to_string();

    (result, calls)
}

// ---------------------------------------------------------------------------
// Extensible parser registry
// ---------------------------------------------------------------------------

static PARSER_REGISTRY: LazyLock<Mutex<HashMap<String, Box<dyn ToolCallParser>>>> =
    LazyLock::new(|| {
        let mut map: HashMap<String, Box<dyn ToolCallParser>> = HashMap::new();
        map.insert("hermes".to_string(), Box::new(HermesToolCallParser));
        Mutex::new(map)
    });

/// Register a custom parser by name.
pub fn register_parser(name: impl Into<String>, parser: Box<dyn ToolCallParser>) {
    let mut registry = PARSER_REGISTRY.lock().unwrap();
    registry.insert(name.into(), parser);
}

/// Retrieve a parser by name from the global registry.
pub fn get_parser(name: &str) -> Option<Box<dyn ToolCallParser>> {
    let registry = PARSER_REGISTRY.lock().unwrap();
    registry.get(name).map(|p| p.clone_box())
}

// ---------------------------------------------------------------------------
// Round-trip formatting
// ---------------------------------------------------------------------------

/// Format a list of tool calls back into the Hermes `<function_calls>` XML format.
///
/// This enables round-trip fidelity: parsing then formatting should be
/// semantically equivalent to the original input.
pub fn format_tool_calls(calls: &[ToolCall]) -> String {
    if calls.is_empty() {
        return String::new();
    }

    let mut buf = String::from("<function_calls>\n");
    for tc in calls {
        buf.push_str(&format!("<invoke name=\"{}\">\n", tc.function.name));
        let args: serde_json::Value =
            serde_json::from_str(&tc.function.arguments).unwrap_or(serde_json::Value::Null);
        if let serde_json::Value::Object(map) = &args {
            for (key, val) in map {
                let val_str = match val {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                buf.push_str(&format!(
                    "<parameter name=\"{}\">{}</parameter>\n",
                    key, val_str
                ));
            }
        }
        buf.push_str("</invoke>\n");
    }
    buf.push_str("</function_calls>");
    buf
}

// ---------------------------------------------------------------------------
// Hardened arguments repair (WP-K1)
// ---------------------------------------------------------------------------
// The upstream file has no dedicated args-repair function; `repair_json_args` is
// composed from strict parsing plus cumulative repair stages:
//   1. single-quoted strings/keys → double quotes,
//   2. unquoted object keys → quoted,
//   3. trailing commas before '}' / ']' (or end of input) removed,
//   4. unterminated objects/arrays closed by appending missing closers.
// Each stage is applied on top of the previous one and the candidate is re-parsed
// after every stage, so combined defects (e.g. trailing comma + truncated object)
// are recovered as well. Returns None only when unrecoverable.

/// Hardened parse of a tool-call arguments string.
///
/// Tries strict JSON first; on failure applies the cumulative repair stages above.
/// Returns `Some(value)` for any recoverable input, `None` otherwise.
pub fn repair_json_args(s: &str) -> Option<serde_json::Value> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Stage 0: strict parse.
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return Some(v);
    }

    let mut candidate = trimmed.to_string();

    // Stage 0b: escape literal unescaped newlines/tabs inside double-quoted strings.
    candidate = escape_raw_control_chars_in_strings(&candidate);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&candidate) {
        return Some(v);
    }

    // Stage 1: single-quoted strings/keys → double quotes.
    candidate = fix_single_quotes(&candidate);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&candidate) {
        return Some(v);
    }

    // Stage 2: unquoted object keys → quoted.
    candidate = quote_unquoted_keys(&candidate);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&candidate) {
        return Some(v);
    }

    // Stage 3: trailing commas before '}' / ']' (or end of input).
    candidate = strip_trailing_commas(&candidate);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&candidate) {
        return Some(v);
    }

    // Stage 4: close unterminated objects/arrays.
    candidate = balance_brackets(&candidate);
    serde_json::from_str::<serde_json::Value>(&candidate).ok()
}

/// Convert single-quoted strings to double-quoted JSON strings (escape-aware;
/// double-quoted strings are copied verbatim, so apostrophes inside them survive).
fn fix_single_quotes(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' {
            // Copy double-quoted string as-is.
            out.push(c);
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                out.push(d);
                if d == '\\' && i + 1 < chars.len() {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                i += 1;
                if d == '"' {
                    break;
                }
            }
            continue;
        }
        if c == '\'' {
            // Single-quoted string: collect the raw interior, re-emit as a JSON string.
            let mut inner = String::new();
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                let d = chars[i];
                if d == '\\' && i + 1 < chars.len() {
                    inner.push(d);
                    inner.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if d == '\'' {
                    closed = true;
                    i += 1;
                    break;
                }
                inner.push(d);
                i += 1;
            }
            if !closed {
                // Unterminated single quote: no reliable fix, emit as-is.
                out.push(c);
                continue;
            }
            let mut json_str = String::new();
            let mut it = inner.chars().peekable();
            while let Some(ch) = it.next() {
                match ch {
                    '\\' => {
                        if let Some(next) = it.peek() {
                            if *next == '\'' {
                                // \' → ' (no escaping needed in a double-quoted string)
                                it.next();
                                json_str.push('\'');
                            } else {
                                // Keep other escape pairs (\n, \", \\, ...) verbatim.
                                json_str.push('\\');
                                json_str.push(*next);
                                it.next();
                            }
                        } else {
                            json_str.push('\\');
                        }
                    }
                    '"' => {
                        json_str.push('\\');
                        json_str.push('"');
                    }
                    '\n' => json_str.push_str("\\n"),
                    '\r' => json_str.push_str("\\r"),
                    '\t' => json_str.push_str("\\t"),
                    other => json_str.push(other),
                }
            }
            out.push('"');
            out.push_str(&json_str);
            out.push('"');
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Quote bare identifier keys (`{a: 1}` → `{"a": 1}`). String literals (both quote
/// styles) are copied verbatim, so their contents are never touched.
fn quote_unquoted_keys(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            // Copy string literal as-is.
            let quote = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                out.push(d);
                if d == '\\' && i + 1 < chars.len() {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                i += 1;
                if d == quote {
                    break;
                }
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '$')
            {
                i += 1;
            }
            // Identifier followed by ':' → object key, quote it.
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && chars[j] == ':' {
                out.push('"');
                out.push_str(&chars[start..i].iter().collect::<String>());
                out.push('"');
            } else {
                out.push_str(&chars[start..i].iter().collect::<String>());
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Remove trailing commas: a comma outside string literals that is followed only by
/// whitespace and then '}', ']' or end-of-input.
fn strip_trailing_commas(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            // Copy string literal as-is.
            let quote = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                out.push(d);
                if d == '\\' && i + 1 < chars.len() {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                i += 1;
                if d == quote {
                    break;
                }
            }
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j >= chars.len() || chars[j] == '}' || chars[j] == ']' {
                // Drop the trailing comma.
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Append closers for unterminated objects/arrays (string-literal aware). Mismatched
/// or surplus closers are left untouched.
fn escape_raw_control_chars_in_strings(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_double = false;
    let mut escaped = false;
    for ch in s.chars() {
        if in_double {
            if escaped {
                escaped = false;
                out.push(ch);
                continue;
            }
            match ch {
                '\\' => {
                    escaped = true;
                    out.push(ch);
                }
                '"' => {
                    in_double = false;
                    out.push(ch);
                }
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ => out.push(ch),
            }
        } else {
            if ch == '"' {
                in_double = true;
            }
            out.push(ch);
        }
    }
    out
}

fn balance_brackets(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut stack: Vec<char> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                if d == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                i += 1;
                if d == quote {
                    break;
                }
            }
            continue;
        }
        match c {
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' if stack.last() == Some(&c) => {
                stack.pop();
            }
            _ => {}
        }
        i += 1;
    }
    let mut out = s.to_string();
    for closer in stack.iter().rev() {
        out.push(*closer);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hermes_xml_format() {
        let content = r#"
I'll look that up for you.

<function_calls>
<invoke name="search">
<parameter name="query">rust async traits</parameter>
</invoke>
</function_calls>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "search");
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args["query"], "rust async traits");
    }

    #[test]
    fn test_parse_tool_call_json_format() {
        let content = r#"
Let me run that.
```tool_call
{"name": "calculator", "arguments": {"expr": "2+2"}}
```
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "calculator");
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args["expr"], "2+2");
    }

    #[test]
    fn test_invalid_json_in_tool_call_tags() {
        let content = r#"
```tool_call
{bad json!!!}
```
"#;
        let result = parse_tool_calls(content);
        assert!(result.is_err());
        match result.unwrap_err() {
            ToolCallParseError::InvalidToolCall(msg) => {
                assert!(msg.contains("Invalid JSON"));
            }
        }
    }

    #[test]
    fn test_separate_text_and_calls() {
        let content = r#"
Hello! Let me search for that.

<function_calls>
<invoke name="search">
<parameter name="query">test</parameter>
</invoke>
</function_calls>
"#;
        let (text, calls) = separate_text_and_calls(content);
        assert!(!calls.is_empty());
        assert!(!text.contains("function_calls"));
        assert!(text.contains("Hello"));
    }

    #[test]
    fn test_no_tool_calls() {
        let content = "Just a plain message.";
        let calls = parse_tool_calls(content).unwrap();
        assert!(calls.is_empty());
    }

    #[test]
    fn test_parse_tool_call_xml_variant() {
        let content = r#"
<tool_call name="skill_view">
<argument name="skill">contextlattice-master-router</argument>
</tool_call>
<tool_call name="terminal">
<argument name="command">"pwd"</argument>
</tool_call>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].function.name, "skill_view");
        let args0: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args0["skill"], "contextlattice-master-router");
        assert_eq!(calls[1].function.name, "terminal");
        let args1: serde_json::Value = serde_json::from_str(&calls[1].function.arguments).unwrap();
        assert_eq!(args1["command"], "pwd");
    }

    #[test]
    fn test_parse_tool_call_xml_arguments_payload_variant() {
        let content = r#"
<tool_call name="contextlattice_context_pack">
<arguments>{"query":"repo state","max_items":20}</arguments>
</tool_call>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "contextlattice_context_pack");
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args["query"], "repo state");
        assert_eq!(args["max_items"], 20);
    }

    #[test]
    fn test_parse_tool_use_name_arguments_variant() {
        let content = r#"
<tool_use>
<name>shell_exec</name>
<arguments>{"cmd":"pwd","timeout_ms":10000}</arguments>
</tool_use>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "shell_exec");
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args["cmd"], "pwd");
        assert_eq!(args["timeout_ms"], 10000);
    }

    #[test]
    fn test_parse_bare_tool_call_json_payload() {
        let content = r#"
Proceeding.
<tool_call>
{"name":"terminal","arguments":{"command":"pwd"}}
</tool_call>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "terminal");
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args["command"], "pwd");
    }

    #[test]
    fn test_parse_tool_call_code_fence_json_array_payload() {
        let content = r#"
```tool_call
[{"name":"terminal","arguments":{"command":"pwd"}},{"name":"skill_view","arguments":{"skill":"solana"}}]
```
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].function.name, "terminal");
        assert_eq!(calls[1].function.name, "skill_view");
    }

    #[test]
    fn test_separate_text_and_calls_removes_tool_call_xml_variant() {
        let content = r#"
Proceeding with discovery now.
<tool_call name="skill_view">
<argument name="skill">contextlattice-local-runtime-check</argument>
</tool_call>
"#;
        let (text, calls) = separate_text_and_calls(content);
        assert_eq!(calls.len(), 1);
        assert!(!text.contains("<tool_call"));
        assert!(text.contains("Proceeding with discovery now."));
    }

    #[test]
    fn test_separate_text_and_calls_removes_bare_tool_call_block() {
        let content = r#"
Ready.
<tool_call>
{"name":"terminal","arguments":{"command":"pwd"}}
</tool_call>
"#;
        let (text, calls) = separate_text_and_calls(content);
        assert_eq!(calls.len(), 1);
        assert_eq!(text.trim(), "Ready.");
    }

    #[test]
    fn test_separate_text_and_calls_removes_tool_use_block() {
        let content = r#"
Proceeding now.
<tool_use>
<name>contextlattice_search</name>
<arguments>{"query":"connectivity probe","limit":5}</arguments>
</tool_use>
"#;
        let (text, calls) = separate_text_and_calls(content);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "contextlattice_search");
        assert_eq!(text.trim(), "Proceeding now.");
        assert!(!text.contains("<tool_use>"));
    }

    #[test]
    fn test_round_trip_format() {
        let calls = vec![ToolCall {
            id: "call_1".to_string(),
            function: FunctionCall {
                name: "read_file".to_string(),
                arguments: r#"{"path":"/tmp/test.txt"}"#.to_string(),
            },
            extra_content: None,
        }];
        let formatted = format_tool_calls(&calls);
        assert!(formatted.contains("<function_calls>"));
        assert!(formatted.contains("<invoke name=\"read_file\">"));
        assert!(formatted.contains("<parameter name=\"path\">"));
    }

    #[test]
    fn test_multiple_tool_calls_xml() {
        let content = r#"
<function_calls>
<invoke name="search">
<parameter name="query">rust</parameter>
</invoke>
<invoke name="read_file">
<parameter name="path">/tmp/a.txt</parameter>
</invoke>
</function_calls>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].function.name, "search");
        assert_eq!(calls[1].function.name, "read_file");
    }

    #[test]
    fn test_get_parser_registry() {
        let parser = get_parser("hermes");
        assert!(parser.is_some());

        let parser = get_parser("nonexistent");
        assert!(parser.is_none());
    }

    #[test]
    fn test_parameter_json_value_parsing() {
        let content = r#"
<function_calls>
<invoke name="configure">
<parameter name="count">42</parameter>
<parameter name="enabled">true</parameter>
<parameter name="label">hello world</parameter>
</invoke>
</function_calls>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        // "42" is not valid JSON object value, so it should be a string
        assert_eq!(args["count"], 42);
        assert_eq!(args["enabled"], true);
        assert_eq!(args["label"], "hello world");
    }

    // ── WP-K1: repair_json_args unit tests (required cases) ────────────────

    #[test]
    fn test_repair_truncated_object() {
        let v = repair_json_args(r#"{"a":1,"#).expect("truncated object must be recoverable");
        assert_eq!(v["a"], 1);
    }

    #[test]
    fn test_repair_single_quoted() {
        let v = repair_json_args("{'a': 'b'}").expect("single-quoted JSON must be recoverable");
        assert_eq!(v["a"], "b");
    }

    #[test]
    fn test_repair_garbage_is_none() {
        assert!(repair_json_args("not json at all").is_none());
    }

    // ── WP-K1: repair_json_args extra coverage ─────────────────────────────

    #[test]
    fn test_repair_strict_passthrough() {
        let v = repair_json_args(r#"{"a": [1, 2], "b": null}"#).unwrap();
        assert_eq!(v["a"][0], 1);
        assert!(v["b"].is_null());
    }

    #[test]
    fn test_repair_unquoted_keys() {
        let v =
            repair_json_args(r#"{cmd: "pwd", n: 3}"#).expect("unquoted keys must be recoverable");
        assert_eq!(v["cmd"], "pwd");
        assert_eq!(v["n"], 3);
    }

    #[test]
    fn test_repair_trailing_comma() {
        let v = repair_json_args(r#"{"a": 1,}"#).expect("trailing comma must be recoverable");
        assert_eq!(v["a"], 1);
    }

    #[test]
    fn test_repair_truncated_array_and_nested_object() {
        let v = repair_json_args(r#"{"a": [1, {"b": 2"#)
            .expect("truncated nested structure must be recoverable");
        assert_eq!(v["a"][0], 1);
        assert_eq!(v["a"][1]["b"], 2);
    }

    #[test]
    fn test_repair_combined_defects() {
        // Single quotes + trailing comma + truncation, all at once.
        let v = repair_json_args("{'cmd': 'pwd',").expect("combined defects must be recoverable");
        assert_eq!(v["cmd"], "pwd");
    }

    #[test]
    fn test_repair_bare_string_value_is_unrecoverable() {
        // Bare (unquoted) string values are not part of the WP-K1 fallback set.
        assert!(repair_json_args("{cmd: pwd}").is_none());
    }

    #[test]
    fn test_repair_empty_and_whitespace_is_none() {
        assert!(repair_json_args("").is_none());
        assert!(repair_json_args("   \n  ").is_none());
    }

    // ── WP-K1: property tests (proptest) ───────────────────────────────────

    #[cfg(test)]
    mod proptests {
        use super::*;
        use proptest::prelude::*;

        fn value_strategy() -> impl Strategy<Value = serde_json::Value> {
            prop_oneof![
                any::<i32>().prop_map(serde_json::Value::from),
                any::<bool>().prop_map(serde_json::Value::from),
                "[a-z0-9 ]{0,16}".prop_map(|s: String| serde_json::Value::String(s)),
            ]
        }

        proptest! {
            /// Any strict JSON object string must round-trip through repair unchanged.
            #[test]
            fn prop_repair_preserves_valid_json(
                key in "[a-z_]{1,8}",
                value in value_strategy()
            ) {
                let mut obj = serde_json::Map::new();
                obj.insert(key.clone(), value.clone());
                let expected = serde_json::Value::Object(obj);
                let s = expected.to_string();
                prop_assert_eq!(repair_json_args(&s), Some(expected));
            }

            /// Repairing an already-repaired string must be a no-op (idempotency).
            #[test]
            fn prop_repair_is_idempotent(
                key in "[a-z_]{1,8}",
                value in value_strategy(),
                cut in 0usize..64
            ) {
                let mut obj = serde_json::Map::new();
                obj.insert(key.clone(), value);
                let s = serde_json::Value::Object(obj).to_string();
                // Generated content is ASCII, so byte slicing at any offset is safe.
                let truncated = &s[..cut.min(s.len())];
                if let Some(first) = repair_json_args(truncated) {
                    prop_assert_eq!(repair_json_args(&first.to_string()), Some(first));
                }
            }

            /// Single-quoted JSON objects with simple content must always be recovered.
            #[test]
            fn prop_repair_single_quoted_json(
                key in "[a-z_]{1,8}",
                value in "[a-z0-9 ]{0,16}"
            ) {
                let s = format!("{{'{}': '{}'}}", key, value);
                let repaired = repair_json_args(&s)
                    .unwrap_or_else(|| panic!("single-quoted JSON must be recoverable: {}", s));
                prop_assert_eq!(&repaired[key], &serde_json::Value::String(value));
            }

            /// Plain text without any JSON structure is unrecoverable.
            #[test]
            fn prop_repair_garbage_is_none(text in "[ab ]{1,40}") {
                // Alphabet cannot form a valid JSON scalar (no digits/quotes/braces),
                // and no ':' exists for unquoted-key quoting to act on.
                prop_assert!(repair_json_args(&text).is_none());
            }
        }
    }

    // ── F-03/Upstream-Parität: volles Tag-Spektrum + Namespace-Prefix ─────────────────────

    #[test]
    fn test_parse_ns_prefixed_function_calls() {
        let content = r#"
<hermes:function_calls>
<invoke name="search">
<parameter name="query">rust async traits</parameter>
</invoke>
</hermes:function_calls>
"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "search");
    }

    #[test]
    fn test_parse_function_call_singular_name_attr() {
        let content = r#"<function_call name="fs_read"><arguments>{"path":"/tmp/a.txt"}</arguments></function_call>"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "fs_read");
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args["path"], "/tmp/a.txt");
    }

    #[test]
    fn test_parse_function_call_singular_name_child() {
        // Anthropic-Stil: Name als <name>-Kind statt Attribut
        let content = r#"<function_call><name>shell_exec</name><arguments>{"cmd":"pwd"}</arguments></function_call>"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "shell_exec");
    }

    #[test]
    fn test_parse_tool_calls_container_json_array() {
        // Plural-Container mit bare JSON-Array-Payload (loose-JSON-Fallback)
        let content = r#"<tool_calls>[{"name":"terminal","arguments":{"command":"pwd"}}]</tool_calls>"#;
        let calls = parse_tool_calls(content).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "terminal");
    }

    #[test]
    fn test_separate_strips_ns_and_all_tag_names() {
        let content = r#"
Vorwort.
<ns:function_calls><invoke name="a"></invoke></ns:function_calls>
Mittelteil.
<tool_result>ergebnis</tool_result>
Nachwort.
"#;
        let (text, calls) = separate_text_and_calls(content);
        assert_eq!(calls.len(), 1);
        assert!(!text.contains("function_calls"));
        assert!(!text.contains("tool_result"));
        assert!(text.contains("Vorwort.") && text.contains("Mittelteil.") && text.contains("Nachwort."));
    }

    #[test]
    fn test_separate_strips_unterminated_block() {
        // Upstream: ungeschlossener Tool-Call-Block (ab Zeilenanfang) wird entfernt (#101899)
        let content = r#"Anfang.
<function_calls>
<invoke name="x">
"#;
        let text = separate_text_and_calls(content).0;
        assert!(!text.contains("function_calls"));
        assert!(text.starts_with("Anfang."));
    }

}