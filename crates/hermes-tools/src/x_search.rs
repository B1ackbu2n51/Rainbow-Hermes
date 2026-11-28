//! WP-1.3a: Port of upstream `tools/x_search_tool.py` — X (Twitter) search via xAI's built-in
//! `x_search` Responses-API tool.
//!
//! Upstream semantics preserved:
//! - query required; handle filters normalized (`@` stripped, max 10 per list);
//!   `allowed_x_handles` and `excluded_x_handles` are mutually exclusive;
//! - date filters validated client-side (strict YYYY-MM-DD, from <= to, from not after today UTC)
//!   so malformed windows fail fast instead of burning a billable call;
//! - POST `{base}/responses` with `tools: [{"type": "x_search", ...active filters}]`,
//!   retries on 5xx / timeout / connection errors (upstream `_post_with_retries`);
//! - result JSON carries `answer`, `citations`, `inline_citations` and the `degraded` flag
//!   (narrowing filter active but no citations in either channel → answer came from model
//!   knowledge, not the X index).
//!
//! Fork seams:
//! - Credentials: upstream resolves `XAI_API_KEY` or SuperGrok OAuth (`resolve_xai_http_credentials`,
//!   prefer_api_key=True). The fork reads `XAI_API_KEY` (env); missing key → clear German error.
//!   OAuth is not ported (documented, never faked).
//! - Config: upstream reads `x_search.{model,reasoning_effort,timeout_seconds,retries}` from
//!   config.yaml; the fork reads env overrides `X_SEARCH_MODEL` / `X_SEARCH_REASONING_EFFORT`
//!   with the same defaults and validation.

use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};

pub const X_SEARCH_TOOL_NAME: &str = "x_search";

const DEFAULT_XAI_BASE_URL: &str = "https://api.x.ai/v1";
const DEFAULT_X_SEARCH_MODEL: &str = "grok-4.5";
const DEFAULT_TIMEOUT_SECS: u64 = 180;
const DEFAULT_RETRIES: u32 = 2;
pub const X_SEARCH_REASONING_EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];
const MAX_HANDLES: usize = 10;

/// Upstream `X_SEARCH_SCHEMA` (verbatim).
pub fn x_search_schema() -> Value {
    json!({
        "name": X_SEARCH_TOOL_NAME,
        "description": concat!(
            "Search X (Twitter) posts, profiles and threads via xAI's built-in X Search. Read-only discovery only: use this for current ",
            "discussion, reactions, or claims on public X rather than general web ",
            "pages. Do not use it to post, reply, like, DM, upload media, delete, ",
            "or inspect the user's authenticated X account — those require a ",
            "separate authenticated X API surface outside this tool. Available ",
            "when xAI credentials are configured (SuperGrok OAuth or XAI_API_KEY)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "What to look up on X."
                },
                "allowed_x_handles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of X handles to include exclusively (max 10)."
                },
                "excluded_x_handles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of X handles to exclude (max 10)."
                },
                "from_date": {
                    "type": "string",
                    "description": "Optional start date in YYYY-MM-DD format."
                },
                "to_date": {
                    "type": "string",
                    "description": "Optional end date in YYYY-MM-DD format."
                },
                "enable_image_understanding": {
                    "type": "boolean",
                    "description": "Whether xAI should analyze images attached to matching X posts.",
                    "default": false
                },
                "enable_video_understanding": {
                    "type": "boolean",
                    "description": "Whether xAI should analyze videos attached to matching X posts.",
                    "default": false
                }
            },
            "required": ["query"]
        }
    })
}

/// Upstream `tool_error` shape: `{"error": "<message>"}` with bounded text.
pub fn tool_error(message: &str) -> String {
    let mut msg = message.to_string();
    if msg.len() > 2000 {
        // Truncate on a char boundary (upstream `_bound_error_text` caps at 2000 chars).
        let mut end = 2000;
        while end > 0 && !msg.is_char_boundary(end) {
            end -= 1;
        }
        msg.truncate(end);
    }
    json!({"error": msg}).to_string()
}

/// Upstream `_normalize_handles`: strip `@`, drop empties, enforce the max.
pub fn normalize_handles(handles: Option<&Value>, field_name: &str) -> Result<Vec<String>, String> {
    let arr = handles
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let cleaned: Vec<String> = arr
        .iter()
        .map(|h| {
            h.as_str()
                .unwrap_or("")
                .trim()
                .trim_start_matches('@')
                .to_string()
        })
        .filter(|h| !h.is_empty())
        .collect();
    if cleaned.len() > MAX_HANDLES {
        return Err(format!(
            "{field_name} supports at most {MAX_HANDLES} handles"
        ));
    }
    Ok(cleaned)
}

/// Upstream `_parse_iso_date`: strict YYYY-MM-DD, `None` for blank.
pub fn parse_iso_date(value: &str, field_name: &str) -> Result<Option<NaiveDate>, String> {
    let raw = value.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        .map(Some)
        .map_err(|_| format!("{field_name} must be YYYY-MM-DD (got {raw:?})"))
}

/// Upstream `_validate_date_range`: both parse; from <= to; from not after today UTC.
pub fn validate_date_range(from_date: &str, to_date: &str) -> Result<(), String> {
    let parsed_from = parse_iso_date(from_date, "from_date")?;
    let parsed_to = parse_iso_date(to_date, "to_date")?;
    if let (Some(f), Some(t)) = (parsed_from, parsed_to)
        && f > t
    {
        return Err(format!(
            "from_date ({}) must be on or before to_date ({})",
            f.format("%Y-%m-%d"),
            t.format("%Y-%m-%d")
        ));
    }
    let today_utc = Utc::now().date_naive();
    if let Some(f) = parsed_from
        && f > today_utc
    {
        return Err(format!(
            "from_date ({}) is in the future; X Search only indexes past posts (today UTC is {})",
            f.format("%Y-%m-%d"),
            today_utc.format("%Y-%m-%d")
        ));
    }
    Ok(())
}

/// Upstream `_build_x_search_tool_def` → `(tool_def, active_filters)`.
pub fn build_x_search_tool_def(
    allowed: Option<&Value>,
    excluded: Option<&Value>,
    from_date: &str,
    to_date: &str,
    enable_image_understanding: bool,
    enable_video_understanding: bool,
) -> Result<(Value, Vec<String>), String> {
    let allowed = normalize_handles(allowed, "allowed_x_handles")?;
    let excluded = normalize_handles(excluded, "excluded_x_handles")?;
    if !allowed.is_empty() && !excluded.is_empty() {
        return Err("allowed_x_handles and excluded_x_handles cannot be used together".to_string());
    }
    validate_date_range(from_date, to_date)?;

    let mut tool_def = json!({ "type": "x_search" });
    let mut active_filters: Vec<String> = Vec::new();
    if !allowed.is_empty() {
        tool_def["allowed_x_handles"] = json!(allowed);
        active_filters.push("allowed_x_handles".to_string());
    }
    if !excluded.is_empty() {
        tool_def["excluded_x_handles"] = json!(excluded);
        active_filters.push("excluded_x_handles".to_string());
    }
    for (key, raw) in [("from_date", from_date), ("to_date", to_date)] {
        let v = raw.trim();
        if !v.is_empty() {
            tool_def[key] = json!(v);
            active_filters.push(key.to_string());
        }
    }
    if enable_image_understanding {
        tool_def["enable_image_understanding"] = json!(true);
    }
    if enable_video_understanding {
        tool_def["enable_video_understanding"] = json!(true);
    }
    Ok((tool_def, active_filters))
}

/// Upstream `_message_contents` + `_extract_response_text`.
pub fn extract_response_text(payload: &Value) -> String {
    let output_text = payload
        .get("output_text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if !output_text.is_empty() {
        return output_text.to_string();
    }
    let mut parts: Vec<String> = Vec::new();
    for item in payload
        .get("output")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        if item.get("type").and_then(|t| t.as_str()) == Some("message") {
            for c in item
                .get("content")
                .and_then(|c| c.as_array())
                .cloned()
                .unwrap_or_default()
            {
                if matches!(
                    c.get("type").and_then(|t| t.as_str()),
                    Some("output_text") | Some("text")
                ) {
                    let text = c.get("text").and_then(|t| t.as_str()).unwrap_or("").trim();
                    if !text.is_empty() {
                        parts.push(text.to_string());
                    }
                }
            }
        }
    }
    parts.join("\n\n")
}

/// Upstream `_extract_inline_citations`.
pub fn extract_inline_citations(payload: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for item in payload
        .get("output")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        if item.get("type").and_then(|t| t.as_str()) == Some("message") {
            for c in item
                .get("content")
                .and_then(|c| c.as_array())
                .cloned()
                .unwrap_or_default()
            {
                for a in c
                    .get("annotations")
                    .and_then(|a| a.as_array())
                    .cloned()
                    .unwrap_or_default()
                {
                    if a.get("type").and_then(|t| t.as_str()) == Some("url_citation") {
                        out.push(json!({
                            "url": a.get("url").and_then(|v| v.as_str()).unwrap_or(""),
                            "title": a.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                            "start_index": a.get("start_index").cloned().unwrap_or(Value::Null),
                            "end_index": a.get("end_index").cloned().unwrap_or(Value::Null),
                        }));
                    }
                }
            }
        }
    }
    out
}

/// Fork credential seam: upstream `resolve_xai_http_credentials(prefer_api_key=True)` resolves an
/// explicit `XAI_API_KEY` first, then SuperGrok OAuth. The fork supports the API-key path only;
/// a missing key yields the German not-configured error (never faked results).
pub fn resolve_xai_bearer() -> Result<(String, String), String> {
    let api_key = std::env::var("XAI_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match api_key {
        Some(k) => Ok((k, DEFAULT_XAI_BASE_URL.to_string())),
        None => Err(
            "x_search ist nicht konfiguriert: kein xAI-Credential vorhanden. \
             Setze XAI_API_KEY (SuperGrok-OAuth wird im Fork noch nicht unterstützt)."
                .to_string(),
        ),
    }
}

/// Upstream `_get_x_search_reasoning_effort` — fork seam via env `X_SEARCH_REASONING_EFFORT`.
pub fn reasoning_effort() -> Result<Option<String>, String> {
    let raw = std::env::var("X_SEARCH_REASONING_EFFORT")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(None);
    }
    if !X_SEARCH_REASONING_EFFORTS.contains(&raw.as_str()) {
        let allowed = X_SEARCH_REASONING_EFFORTS.join(", ");
        return Err(format!(
            "x_search.reasoning_effort must be one of: {allowed} (got {raw:?})"
        ));
    }
    Ok(Some(raw))
}

/// Upstream `x_search_tool` dispatch. Real HTTP via reqwest; error envelopes mirror upstream
/// (`_error_json`: success/provider/tool/error + error_type).
pub async fn run_x_search(args: &Value) -> String {
    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
    if query.trim().is_empty() {
        return tool_error("query is required for x_search");
    }

    let (api_key, base_url) = match resolve_xai_bearer() {
        Ok(v) => v,
        Err(e) => return tool_error(&e),
    };

    let (tool_def, active_filters) = match build_x_search_tool_def(
        args.get("allowed_x_handles"),
        args.get("excluded_x_handles"),
        args.get("from_date").and_then(|v| v.as_str()).unwrap_or(""),
        args.get("to_date").and_then(|v| v.as_str()).unwrap_or(""),
        args.get("enable_image_understanding")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        args.get("enable_video_understanding")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    ) {
        Ok(v) => v,
        Err(e) => return tool_error(&e),
    };

    let effort = match reasoning_effort() {
        Ok(v) => v,
        Err(e) => return tool_error(&e),
    };

    let model = std::env::var("X_SEARCH_MODEL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_X_SEARCH_MODEL.to_string());

    let mut payload = json!({
        "model": model,
        "input": [{ "role": "user", "content": query.trim() }],
        "tools": [tool_def],
        "store": false
    });
    if let Some(e) = &effort {
        payload["reasoning"] = json!({ "effort": e });
    }

    // Upstream `_post_with_retries`: retries on 5xx / timeout / connection errors.
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(DEFAULT_TIMEOUT_SECS))
        .build()
    {
        Ok(c) => c,
        Err(e) => return error_json(&format!("xAI x_search client failed: {e}"), "ClientError"),
    };
    let url = format!("{base_url}/responses");
    let mut last_error: Option<(String, &str)> = None;
    for attempt in 0..=DEFAULT_RETRIES {
        match client
            .post(&url)
            .header("Authorization", format!("Bearer {api_key}"))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
        {
            Ok(response) => {
                let status = response.status();
                if status.is_server_error() && attempt < DEFAULT_RETRIES {
                    last_error = Some((format!("HTTP {status}"), "upstream"));
                    tokio::time::sleep(std::time::Duration::from_secs_f64(
                        1.5 * (attempt as f64 + 1.0),
                    ))
                    .await;
                    continue;
                }
                match response.json::<Value>().await {
                    Ok(data) if status.is_success() => {
                        return success_json(
                            &data,
                            &payload["model"].to_string(),
                            query.trim(),
                            &active_filters,
                        );
                    }
                    Ok(data) => {
                        let body = data.get("error").and_then(|e| e.as_str()).unwrap_or("");
                        let code = data.get("code").and_then(|c| c.as_str()).unwrap_or("");
                        let detail =
                            if !body.is_empty() && !(!code.is_empty() && body.contains(code)) {
                                format!("{code}: {body}")
                            } else if !body.is_empty() {
                                body.to_string()
                            } else {
                                data.to_string().chars().take(500).collect()
                            };
                        return error_json(&detail, "HTTPError");
                    }
                    Err(e) => {
                        last_error = Some((format!("response decode: {e}"), "transient"));
                        if attempt >= DEFAULT_RETRIES {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs_f64(
                            1.5 * (attempt as f64 + 1.0),
                        ))
                        .await;
                    }
                }
            }
            Err(e) => {
                last_error = Some((format!("request failed: {e}"), "transient"));
                if attempt >= DEFAULT_RETRIES {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs_f64(
                    1.5 * (attempt as f64 + 1.0),
                ))
                .await;
            }
        }
    }
    let (detail, _kind) = last_error.unwrap_or_else(|| {
        (
            "x_search request did not return a response".to_string(),
            "transient",
        )
    });
    error_json(&detail, "RequestError")
}

/// Upstream success envelope.
fn success_json(data: &Value, model: &str, query: &str, active_filters: &[String]) -> String {
    let citations = data
        .get("citations")
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    let inline_citations = extract_inline_citations(data);
    // xAI returns 200 with a synthesized answer even when no posts match the narrowing filters;
    // with both citation channels empty the answer came from training data.
    let degraded = !active_filters.is_empty()
        && citations.as_array().map(|a| a.is_empty()).unwrap_or(true)
        && inline_citations.is_empty();
    let degraded_reason = if degraded {
        Value::String(format!(
            "no citations returned despite filters: {}",
            active_filters.join(", ")
        ))
    } else {
        Value::Null
    };
    json!({
        "success": true,
        "provider": "xai",
        "credential_source": "xai",
        "tool": X_SEARCH_TOOL_NAME,
        "model": model,
        "query": query,
        "answer": extract_response_text(data),
        "citations": citations,
        "inline_citations": inline_citations,
        "degraded": degraded,
        "degraded_reason": degraded_reason
    })
    .to_string()
}

/// Upstream `_error_json`.
fn error_json(error: &str, error_type: &str) -> String {
    json!({
        "success": false,
        "provider": "xai",
        "tool": X_SEARCH_TOOL_NAME,
        "error": error,
        "error_type": error_type
    })
    .to_string()
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Schema validity: upstream name/description/parameters + required query.
    #[test]
    fn schema_shape_matches_upstream() {
        let s = x_search_schema();
        assert_eq!(s["name"].as_str().unwrap(), "x_search");
        assert!(!s["description"].as_str().unwrap().is_empty());
        assert_eq!(s["parameters"]["type"].as_str().unwrap(), "object");
        for prop in [
            "query",
            "allowed_x_handles",
            "excluded_x_handles",
            "from_date",
            "to_date",
            "enable_image_understanding",
            "enable_video_understanding",
        ] {
            assert!(
                s["parameters"]["properties"].get(prop).is_some(),
                "missing property {prop}"
            );
        }
        let required = s["parameters"]["required"].as_array().unwrap();
        assert_eq!(required, &vec![json!("query")]);
    }

    /// Missing/blank query → upstream error text (checked before credential resolution).
    #[tokio::test]
    async fn missing_query_error() {
        let out = run_x_search(&json!({"query": "   "})).await;
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["error"].as_str().unwrap(),
            "query is required for x_search"
        );
    }

    /// No credentials → clear German not-configured error (never faked results).
    #[tokio::test]
    async fn unconfigured_returns_german_error() {
        // Save/restore so the host environment is left untouched.
        let saved = std::env::var("XAI_API_KEY").ok();
        // SAFETY: test-only env mutation; this is the only test touching XAI_API_KEY.
        unsafe { std::env::remove_var("XAI_API_KEY") };
        let out = run_x_search(&json!({"query": "rust"})).await;
        match saved {
            Some(v) => unsafe { std::env::set_var("XAI_API_KEY", v) },
            None => {}
        }
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["error"].as_str().unwrap().contains("nicht konfiguriert"),
            "got: {out}"
        );
    }

    /// Filter validation: mutual exclusion, strict dates, future from_date, handle limits.
    #[test]
    fn filter_validation_semantics() {
        // allowed + excluded together → error (upstream message).
        let err = build_x_search_tool_def(
            Some(&json!(["a"])),
            Some(&json!(["b"])),
            "",
            "",
            false,
            false,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "allowed_x_handles and excluded_x_handles cannot be used together"
        );

        // Malformed date → strict YYYY-MM-DD error.
        let err = build_x_search_tool_def(None, None, "2026-13-40", "", false, false).unwrap_err();
        assert!(err.contains("from_date must be YYYY-MM-DD"), "got: {err}");

        // from after to → error.
        let err = build_x_search_tool_def(None, None, "2026-01-02", "2026-01-01", false, false)
            .unwrap_err();
        assert!(err.contains("must be on or before"), "got: {err}");

        // Future from_date → error (today UTC guard).
        let err = build_x_search_tool_def(None, None, "2999-01-01", "", false, false).unwrap_err();
        assert!(err.contains("is in the future"), "got: {err}");

        // Valid window → tool_def carries both filters.
        let (def, active) =
            build_x_search_tool_def(None, None, "2026-01-01", "2026-01-31", true, false).unwrap();
        assert_eq!(def["type"].as_str().unwrap(), "x_search");
        assert_eq!(def["from_date"].as_str().unwrap(), "2026-01-01");
        assert_eq!(def["to_date"].as_str().unwrap(), "2026-01-31");
        assert_eq!(def["enable_image_understanding"].as_bool().unwrap(), true);
        assert_eq!(active, vec!["from_date".to_string(), "to_date".to_string()]);

        // Handle normalization: @ stripped, empties dropped, max 10 enforced.
        let handles =
            normalize_handles(Some(&json!(["@alice", "", "@bob"])), "allowed_x_handles").unwrap();
        assert_eq!(handles, vec!["alice".to_string(), "bob".to_string()]);
        let too_many: Vec<Value> = (0..11).map(|i| json!(format!("h{i}"))).collect();
        let err =
            normalize_handles(Some(&Value::Array(too_many)), "excluded_x_handles").unwrap_err();
        assert_eq!(err, "excluded_x_handles supports at most 10 handles");
    }

    /// Response extraction: output_text preferred; message contents joined; inline citations.
    #[test]
    fn response_extraction() {
        let payload = json!({
            "output": [
                {"type": "message", "content": [
                    {"type": "output_text", "text": "First part."},
                    {"type": "text", "text": "Second part.", "annotations": [
                        {"type": "url_citation", "url": "https://x.com/a/status/1", "title": "Post 1", "start_index": 0, "end_index": 5}
                    ]},
                    {"type": "refusal", "text": "ignored"}
                ]}
            ]
        });
        assert_eq!(
            extract_response_text(&payload),
            "First part.\n\nSecond part."
        );
        let cites = extract_inline_citations(&payload);
        assert_eq!(cites.len(), 1);
        assert_eq!(
            cites[0]["url"].as_str().unwrap(),
            "https://x.com/a/status/1"
        );

        // output_text wins when present.
        let payload2 = json!({"output_text": "Direct", "output": []});
        assert_eq!(extract_response_text(&payload2), "Direct");
    }
}
