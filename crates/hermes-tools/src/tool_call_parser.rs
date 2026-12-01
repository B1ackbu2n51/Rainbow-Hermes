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
use std::sync::atomic::{AtomicU64, Ordering};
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

static CALL_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_call_id() -> String {
    let id = CALL_ID_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
    format!("call_{}", id)
}

fn strip_markdown_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```")
        && let Some(first_nl) = after_open.find('\n')
    {
        let body = &after_open[first_nl + 1..];
        if let Some(before_close) = body.trim_end().strip_suffix("```") {
            return before_close.trim();
        }
    }
    trimmed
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
    let raw = strip_markdown_fence(raw);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw)
        .or_else(|_| repair_json_args(raw).ok_or(()))
    {
        let strict = tool_calls_from_json_value(&value);
        if !strict.is_empty() {
            return strict;
        }
    }

    // Scan balanced top-level `{ ... }` JSON objects first so adjacent objects like
    // `{"name":"a"}{"name":"b","arguments":{"x":1}}` each keep their own arguments.
    let mut balanced_calls = Vec::new();
    let mut scan = 0usize;
    while scan < raw.len() {
        let Some(open_rel) = raw[scan..].find('{') else {
            break;
        };
        let open_idx = scan + open_rel;
        let Some((_, end_idx)) = find_balanced_json_object_bounds(raw, open_idx) else {
            break;
        };
        let obj_slice = &raw[open_idx..end_idx];
        if let Some(val) = serde_json::from_str::<serde_json::Value>(obj_slice)
            .ok()
            .or_else(|| repair_json_args(obj_slice))
        {
            let extracted = tool_calls_from_json_value(&val);
            if !extracted.is_empty() {
                balanced_calls.extend(extracted);
                scan = end_idx;
                continue;
            }
        }
        scan = open_idx + 1;
    }
    if !balanced_calls.is_empty() {
        return balanced_calls;
    }

    let mut calls = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(name_rel) = raw[cursor..].find("\"name\"") else {
            break;
        };
        let name_key_idx = cursor + name_rel;
        let Some(raw_name) = extract_json_string_value_from_key(raw, name_key_idx) else {
            cursor = name_key_idx + 6;
            continue;
        };
        let name = raw_name.trim().to_string();
        if name.is_empty() {
            cursor = name_key_idx + 6;
            continue;
        }
        let next_name_rel = raw[name_key_idx + 6..]
            .find("\"name\"")
            .map(|r| r + 6);
        let args_key_rel = raw[name_key_idx..].find("\"arguments\"");
        let has_own_args = match (args_key_rel, next_name_rel) {
            (Some(a), Some(n)) => a < n,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if !has_own_args {
            if !name.trim().is_empty() {
                calls.push(ToolCall {
                    id: next_call_id(),
                    function: FunctionCall {
                        name,
                        arguments: "{}".to_string(),
                    },
                    extra_content: None,
                });
            }
            cursor = name_key_idx + 6;
            continue;
        }
        let args_key_idx = name_key_idx + args_key_rel.expect("checked above");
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
            .ok()
            .or_else(|| repair_json_args(args_slice))
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()))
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

static RE_THINK_BLOCK: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<think(?:\s[^>]*)?>.*?</think>").ok());
static RE_REASONING_BLOCK: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<reasoning(?:\s[^>]*)?>.*?</reasoning>").ok());
static RE_ORPHAN_REASONING_CLOSE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)</(?:think|reasoning)>").ok());
static RE_REASONING_OPEN_TAG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)<(?:think|reasoning)(?:\s[^>]*)?>").ok());
static RE_UNCLOSED_REASONING_TAIL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<(?:think|reasoning)(?:\s[^>]*)?>.*$").ok());

/// Strip `<think>...</think>` and `<reasoning>...</reasoning>` blocks (case-insensitively),
/// any leading orphan `...</think>` / `...</reasoning>` (when a chat template pre-opened a
/// reasoning block), and any unclosed trailing `<think>...` / `<reasoning>...` tail.
pub fn strip_reasoning_blocks(content: &str) -> String {
    let lower = content.to_ascii_lowercase();
    if !lower.contains("think") && !lower.contains("reasoning") {
        return content.to_string();
    }

    let mut out = content.to_string();
    // 1. Remove paired <think>...</think> and <reasoning>...</reasoning> blocks.
    loop {
        let prev_len = out.len();
        if let Some(re) = RE_THINK_BLOCK.as_ref() {
            out = re.replace_all(&out, "").to_string();
        }
        if let Some(re) = RE_REASONING_BLOCK.as_ref() {
            out = re.replace_all(&out, "").to_string();
        }
        if out.len() == prev_len {
            break;
        }
    }

    // 2. Remove any leading orphan `... </think>` or `... </reasoning>` when no opener precedes it.
    if let Some(close_re) = RE_ORPHAN_REASONING_CLOSE.as_ref() {
        while let Some(close_m) = close_re.find(&out) {
            let has_open_before = RE_REASONING_OPEN_TAG
                .as_ref()
                .and_then(|r| r.find(&out[..close_m.start()]))
                .is_some();
            if has_open_before {
                break;
            }
            out = out[close_m.end()..].to_string();
        }
    }

    // 3. Remove any unclosed trailing `<think>...` or `<reasoning>...`.
    if let Some(re) = RE_UNCLOSED_REASONING_TAIL.as_ref() {
        out = re.replace_all(&out, "").to_string();
    }

    out
}

fn overlaps_any(ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    ranges.iter().any(|&(rs, re)| start < re && end > rs)
}

static RE_FUNCTION_CALLS_CONTAINER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?s)<(?:[\w.-]+:)?function_calls\b[^>]*>(.*?)</(?:[\w.-]+:)?function_calls>").ok()
});
static RE_TOOL_CALLS_CONTAINER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?s)<(?:[\w.-]+:)?tool_calls\b[^>]*>(.*?)</(?:[\w.-]+:)?tool_calls>").ok()
});
static RE_TOOL_RESULT_CONTAINER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?s)<(?:[\w.-]+:)?tool_result\b[^>]*>(.*?)</(?:[\w.-]+:)?tool_result>").ok()
});
static RE_NAMED_TOOL_CALL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?s)<(?:[\w.-]+:)?tool_call\s+name=['"]([^'"]+)['"]\s*>(.*?)</(?:[\w.-]+:)?tool_call>"#).ok()
});
static RE_FUNCTION_CALL_SINGULAR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?s)<(?:[\w.-]+:)?function_call\b([^>]*)>(.*?)</(?:[\w.-]+:)?function_call>").ok()
});
static RE_NAME_ATTR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"name\s*=\s*['"]([^'"]+)['"]"#).ok());
static RE_NAME_CHILD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?s)<name>\s*([^<]+?)\s*</name>").ok());
static RE_TOOL_USE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?s)<tool_use>\s*(.*?)\s*</tool_use>").ok());
static RE_BARE_TOOL_CALL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?s)<tool_call>\s*(.*?)\s*</tool_call>").ok());
static RE_FENCED_TOOL_CALL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?s)```tool_call\s*\n(.*?)\n```").ok());
static RE_INVOKE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?s)<invoke\s+name="([^"]+)">(.*?)</invoke>"#).ok());
static RE_PARAMETER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?s)<parameter\s+name="([^"]+)">(.*?)</parameter>"#).ok());
static RE_ARGUMENTS_TAG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?s)<arguments>\s*(.*?)\s*</arguments>").ok());
static RE_ARGUMENT_TAG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?s)<argument\s+name=['"]([^'"]+)['"]\s*>(.*?)</argument>"#).ok());
static RE_STRAY_CLOSER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"</(?:(?:[\w.-]+:)?(?:function_calls|tool_calls|tool_result|function_call|tool_call|tool_use|function))>\s*").ok()
});
static RE_UNTERMINATED: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?s)(?:^|\n)[ \t]*<(?:[\w.-]+:)?(?:function_calls|tool_calls|tool_result|function_call|tool_call|tool_use)\b[^>]*>.*$").ok()
});

impl ToolCallParser for HermesToolCallParser {
    fn parse(&self, content: &str) -> Result<Vec<ToolCall>, ToolCallParseError> {
        let sanitized = strip_reasoning_blocks(content);
        let mut matched_ranges: Vec<(usize, usize)> = Vec::new();
        let mut positioned_calls: Vec<(usize, Vec<ToolCall>)> = Vec::new();

        // F-03/Upstream-Parität (_TOOL_CALL_TAG_NAMES): Container-Tags function_calls/tool_calls
        // mit optionalem Namespace-Prefix (z. B. <ns:function_calls>).
        for re in [RE_FUNCTION_CALLS_CONTAINER.as_ref(), RE_TOOL_CALLS_CONTAINER.as_ref()]
            .into_iter()
            .flatten()
        {
            for caps in re.captures_iter(&sanitized) {
                let (Some(full), Some(m)) = (caps.get(0), caps.get(1)) else {
                    continue;
                };
                if overlaps_any(&matched_ranges, full.start(), full.end()) {
                    continue;
                }
                let parsed = HermesToolCallParser::parse_container_block(m.as_str());
                if !parsed.is_empty() {
                    matched_ranges.push((full.start(), full.end()));
                    positioned_calls.push((full.start(), parsed));
                }
            }
        }

        // Benannte Singular-Blöcke: tool_call (bestehend, +NS-Prefix; Name als Attribut) und
        // function_call (+NS; Name aus Attribut oder <name>-Kind).
        if let Some(re) = RE_NAMED_TOOL_CALL.as_ref() {
            for call_caps in re.captures_iter(&sanitized) {
                let (Some(full), Some(n), Some(b)) =
                    (call_caps.get(0), call_caps.get(1), call_caps.get(2))
                else {
                    continue;
                };
                if overlaps_any(&matched_ranges, full.start(), full.end()) {
                    continue;
                }
                let parsed = HermesToolCallParser::parse_named_block(n.as_str(), b.as_str());
                if !parsed.is_empty() {
                    matched_ranges.push((full.start(), full.end()));
                    positioned_calls.push((full.start(), parsed));
                }
            }
        }
        if let Some(re) = RE_FUNCTION_CALL_SINGULAR.as_ref() {
            for caps in re.captures_iter(&sanitized) {
                let (Some(full), Some(a), Some(b)) = (caps.get(0), caps.get(1), caps.get(2))
                else {
                    continue;
                };
                if overlaps_any(&matched_ranges, full.start(), full.end()) {
                    continue;
                }
                let attrs = a.as_str();
                let block = b.as_str();
                let name = if let Some(nm) = RE_NAME_ATTR.as_ref().and_then(|r| r.captures(attrs))
                    && let Some(m) = nm.get(1)
                {
                    m.as_str().to_string()
                } else if let Some(nc) = RE_NAME_CHILD.as_ref().and_then(|r| r.captures(block))
                    && let Some(m) = nc.get(1)
                {
                    m.as_str().trim().to_string()
                } else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                let parsed = HermesToolCallParser::parse_named_block(&name, block);
                if !parsed.is_empty() {
                    matched_ranges.push((full.start(), full.end()));
                    positioned_calls.push((full.start(), parsed));
                }
            }
        }

        // Bestehend: tool_use (Name + arguments)
        if let Some(tool_use_re) = RE_TOOL_USE.as_ref() {
            for use_caps in tool_use_re.captures_iter(&sanitized) {
                let (Some(full), Some(bm)) = (use_caps.get(0), use_caps.get(1)) else {
                    continue;
                };
                if overlaps_any(&matched_ranges, full.start(), full.end()) {
                    continue;
                }
                let block = bm.as_str();
                let Some(name_caps) = RE_NAME_CHILD.as_ref().and_then(|r| r.captures(block)) else {
                    continue;
                };
                let Some(nm) = name_caps.get(1) else {
                    continue;
                };
                let name = nm.as_str().trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let parsed = HermesToolCallParser::parse_named_block(&name, block);
                if !parsed.is_empty() {
                    matched_ranges.push((full.start(), full.end()));
                    positioned_calls.push((full.start(), parsed));
                }
            }
        }

        // Bestehend: bare tool_call-JSON-Payloads (loose JSON + Markdown-Fence + repair_json_args)
        if let Some(bare_tool_call_re) = RE_BARE_TOOL_CALL.as_ref() {
            for call_caps in bare_tool_call_re.captures_iter(&sanitized) {
                let (Some(full), Some(m)) = (call_caps.get(0), call_caps.get(1)) else {
                    continue;
                };
                if overlaps_any(&matched_ranges, full.start(), full.end()) {
                    continue;
                }
                let parsed = parse_loose_json_tool_calls(m.as_str().trim());
                if !parsed.is_empty() {
                    matched_ranges.push((full.start(), full.end()));
                    positioned_calls.push((full.start(), parsed));
                }
            }
        }

        // Bestehend: ```tool_call-Fences (JSON-Objekt oder -Array; repair_json_args-Fallback; ungültiges JSON → Err)
        if let Some(tool_call_re) = RE_FENCED_TOOL_CALL.as_ref() {
            for caps in tool_call_re.captures_iter(&sanitized) {
                let (Some(full), Some(m)) = (caps.get(0), caps.get(1)) else {
                    continue;
                };
                if overlaps_any(&matched_ranges, full.start(), full.end()) {
                    continue;
                }
                let raw = m.as_str().trim();
                let parsed: serde_json::Value = match serde_json::from_str(raw) {
                    Ok(v) => v,
                    Err(e) => match repair_json_args(raw) {
                        Some(v) => v,
                        None => {
                            return Err(ToolCallParseError::InvalidToolCall(format!(
                                "Invalid JSON in tool_call block: {}",
                                e
                            )));
                        }
                    },
                };
                let parsed_calls = tool_calls_from_json_value(&parsed);
                if parsed_calls.is_empty() {
                    return Err(ToolCallParseError::InvalidToolCall(
                        "Missing 'name' field in tool_call block".to_string(),
                    ));
                }
                matched_ranges.push((full.start(), full.end()));
                positioned_calls.push((full.start(), parsed_calls));
            }
        }

        positioned_calls.sort_by_key(|(pos, _)| *pos);
        let calls = positioned_calls
            .into_iter()
            .flat_map(|(_, batch)| batch)
            .collect();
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
        if let Some(invoke_re) = RE_INVOKE.as_ref() {
            for inv_caps in invoke_re.captures_iter(block) {
                let (Some(nm), Some(pm)) = (inv_caps.get(1), inv_caps.get(2)) else {
                    continue;
                };
                let name = nm.as_str().to_string();
                let params_block = pm.as_str();

                let mut args = serde_json::Map::new();
                if let Some(param_re) = RE_PARAMETER.as_ref() {
                    for param_caps in param_re.captures_iter(params_block) {
                        let (Some(k), Some(v)) = (param_caps.get(1), param_caps.get(2)) else {
                            continue;
                        };
                        let pname = k.as_str().to_string();
                        let pval = v.as_str().trim().to_string();
                        let val: serde_json::Value =
                            serde_json::from_str(&pval).unwrap_or(serde_json::Value::String(pval));
                        args.insert(pname, val);
                    }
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
        let arguments: serde_json::Value = if let Some(arguments_caps) =
            RE_ARGUMENTS_TAG.as_ref().and_then(|r| r.captures(block))
            && let Some(m) = arguments_caps.get(1)
        {
            let raw_value = strip_markdown_fence(m.as_str().trim());
            let parsed_value = serde_json::from_str(raw_value)
                .ok()
                .or_else(|| repair_json_args(raw_value))
                .unwrap_or_else(|| serde_json::Value::String(raw_value.to_string()));
            if let serde_json::Value::Object(map) = parsed_value {
                serde_json::Value::Object(map)
            } else {
                let mut fallback = serde_json::Map::new();
                fallback.insert("value".to_string(), parsed_value);
                serde_json::Value::Object(fallback)
            }
        } else {
            let mut args = serde_json::Map::new();
            if let Some(argument_re) = RE_ARGUMENT_TAG.as_ref() {
                for arg_caps in argument_re.captures_iter(block) {
                    let (Some(k), Some(v)) = (arg_caps.get(1), arg_caps.get(2)) else {
                        continue;
                    };
                    let arg_name = k.as_str().to_string();
                    let raw_value = v.as_str().trim();
                    let parsed = serde_json::from_str(raw_value)
                        .unwrap_or_else(|_| serde_json::Value::String(raw_value.to_string()));
                    args.insert(arg_name, parsed);
                }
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
    let sanitized = strip_reasoning_blocks(content);
    let calls = parse_tool_calls(&sanitized).unwrap_or_default();
    let mut result = sanitized;

    // F-03/Upstream-Parität (_TOOL_CALL_TAG_NAMES): alle Container-/Singular-Tags mit optionalem
    // Namespace-Prefix entfernen (tool_result wird nur gestrippt, nie geparst).
    for re in [
        RE_FUNCTION_CALLS_CONTAINER.as_ref(),
        RE_TOOL_CALLS_CONTAINER.as_ref(),
        RE_TOOL_RESULT_CONTAINER.as_ref(),
        RE_FUNCTION_CALL_SINGULAR.as_ref(),
        RE_NAMED_TOOL_CALL.as_ref(),
        RE_TOOL_USE.as_ref(),
        RE_BARE_TOOL_CALL.as_ref(),
        RE_FENCED_TOOL_CALL.as_ref(),
        RE_STRAY_CLOSER.as_ref(),
        RE_UNTERMINATED.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        result = re.replace_all(&result, "").to_string();
    }

    // Trim excessive whitespace left behind
    let result = result.trim().to_string();

    (result, calls)
}

/// Recover complete tool calls plus any truncated trailing `<tool_call>{...` JSON block
/// during incremental streaming (after stripping `<think>`/`<reasoning>` blocks).
pub fn parse_streaming_tool_calls(content: &str) -> Vec<ToolCall> {
    let sanitized = strip_reasoning_blocks(content);
    let mut calls = parse_tool_calls(&sanitized).unwrap_or_default();

    // Check for an unclosed trailing `<tool_call>` block after the last `</tool_call>`.
    let after_last_close = sanitized
        .rfind("</tool_call>")
        .map(|i| i + "</tool_call>".len())
        .unwrap_or(0);
    let tail_slice = &sanitized[after_last_close..];
    if let Some(open_pos) = tail_slice.rfind("<tool_call>") {
        let mut raw = tail_slice[open_pos + "<tool_call>".len()..].trim();
        // Strip optional leading markdown fence (even if the closing ``` hasn't arrived yet).
        if let Some(after_fence) = raw.strip_prefix("```") {
            if let Some(nl) = after_fence.find('\n') {
                raw = after_fence[nl + 1..].trim();
            } else {
                raw = "";
            }
        }
        raw = raw.trim_end_matches('`').trim();

        if !raw.is_empty()
            && let Some(val) = repair_json_args(raw)
                .or_else(|| repair_truncated_streaming_json(raw))
        {
            calls.extend(tool_calls_from_json_value(&val));
        }
    }

    calls
}

/// Best-effort repair for mid-stream truncated JSON where a string value or key:value pair
/// was cut off before completion (e.g. `{"name":"fs_read","arguments":{"path":"src/ma`).
fn repair_truncated_streaming_json(raw: &str) -> Option<serde_json::Value> {
    let mut s = raw.trim().to_string();
    if !s.starts_with('{') && !s.starts_with('[') {
        return None;
    }

    // Detect whether we are currently inside an unclosed double-quoted string.
    let mut in_string = false;
    let mut escaped = false;
    for ch in s.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        }
    }
    if in_string {
        if escaped {
            s.pop();
        }
        s.push('"');
    }

    if let Some(v) = repair_json_args(&s) {
        return Some(v);
    }

    // Handle dangling colon like `{"name":"fs_read","arguments":{"path":` by appending `null`.
    let trimmed_end = s.trim_end();
    if trimmed_end.ends_with(':') {
        let with_null = format!("{trimmed_end} null");
        if let Some(v) = repair_json_args(&with_null) {
            return Some(v);
        }
    }

    // Handle dangling key without colon like `{"name":"fs_read","arguments"` by trimming to last comma.
    if let Some(comma) = s.rfind(',') {
        let prefix = &s[..comma];
        if let Some(v) = repair_json_args(prefix) {
            return Some(v);
        }
    }

    None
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
    let mut registry = PARSER_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    registry.insert(name.into(), parser);
}

/// Retrieve a parser by name from the global registry.
pub fn get_parser(name: &str) -> Option<Box<dyn ToolCallParser>> {
    let registry = PARSER_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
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

/// Format OpenAI tool JSON schemas into a Nous-Hermes `<tools>...</tools>` system prompt block
/// with one valid JSON object per line.
pub fn format_tools_xml_block(schemas: &[serde_json::Value]) -> String {
    if schemas.is_empty() {
        return String::new();
    }
    let mut buf = String::from("<tools>\n");
    for schema in schemas {
        if let Ok(line) = serde_json::to_string(schema) {
            buf.push_str(&line);
            buf.push('\n');
        }
    }
    buf.push_str("</tools>");
    buf
}

/// Format a tool execution result into a Nous-Hermes
/// `<tool_response>{"call_id":..., "name":..., "content":...}</tool_response>` block.
pub fn format_tool_response_xml(
    call_id: &str,
    name: &str,
    result: &serde_json::Value,
) -> String {
    let payload = serde_json::json!({
        "call_id": call_id,
        "name": name,
        "content": result,
    });
    format!("<tool_response>{}</tool_response>", payload)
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

    #[test]
    fn test_parse_bare_tool_call_with_markdown_fence_and_trailing_comma() {
        let content = concat!(
            "Ich lese die Datei.\n",
            "<tool_call>\n",
            "```json\n",
            "{\"name\": \"fs_read\", \"arguments\": {\"path\": \"src/main.rs\",}}\n",
            "```\n",
            "</tool_call>"
        );
        let (plain, calls) = separate_text_and_calls(content);
        assert_eq!(plain, "Ich lese die Datei.");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "fs_read");
        let args: serde_json::Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(args["path"], "src/main.rs");
    }

    #[test]
    fn test_prose_without_opening_angle_bracket_not_parsed_as_tool_call() {
        let content = r#"Hinweis: tool_calls>{"name":"evil","arguments":{}} bleibt normaler Text."#;
        let (plain, calls) = separate_text_and_calls(content);
        assert!(calls.is_empty());
        assert_eq!(plain, content);
    }

    #[test]
    fn test_broken_json_inside_tool_call_never_panics() {
        let content = "<tool_call>{not valid json at all !!!</tool_call>";
        let calls = parse_tool_calls(content).unwrap();
        assert!(calls.is_empty());
    }

}