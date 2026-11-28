//! WP-1.3a: Port of upstream `tools/feishu_doc_tool.py` + `tools/feishu_drive_tool.py`
//! (shared plumbing from `tools/feishu_lark.py`).
//!
//! Upstream semantics preserved:
//! - `feishu_doc_read`: GET `/open-apis/docx/v1/documents/:document_id/raw_content`; content is
//!   taken from the raw JSON body (`data.content`) with a fallback to the typed response data.
//! - `feishu_drive_*`: document comment operations via the generic BaseRequest path — list
//!   comments / list replies (paged queries, `is_whole` flag), reply-to-comment (rich
//!   `content.elements[text_run]` body) and add whole-document comment (flat
//!   `reply_elements[text]` body with `file_type`).
//! - Error envelopes: upstream `tool_error` shape `{"error": "<message>"}`; success results are
//!   the raw API `data` object (reads) or `{"success": true, "data": ...}` (writes).
//!
//! Fork seams:
//! - Upstream injects a per-thread `lark_oapi` client from the feishu_comment event handler
//!   (`threading.local`). The fork has no lark SDK; instead it exposes the [`FeishuLarkClient`]
//!   trait plus a process-global registry ([`set_feishu_client`]). When no client is registered,
//!   every tool returns the German not-available error — never faked success.

use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

// ── Upstream canonical tool names ────────────────────────────────────────────────────────────

pub const FEISHU_DOC_READ: &str = "feishu_doc_read";
pub const FEISHU_DRIVE_LIST_COMMENTS: &str = "feishu_drive_list_comments";
pub const FEISHU_DRIVE_LIST_REPLIES: &str = "feishu_drive_list_comment_replies";
pub const FEISHU_DRIVE_REPLY_COMMENT: &str = "feishu_drive_reply_comment";
pub const FEISHU_DRIVE_ADD_COMMENT: &str = "feishu_drive_add_comment";

const RAW_CONTENT_URI: &str = "/open-apis/docx/v1/documents/:document_id/raw_content";
const COMMENTS_URI: &str = "/open-apis/drive/v1/files/:file_token/comments";
const REPLIES_URI: &str = "/open-apis/drive/v1/files/:file_token/comments/:comment_id/replies";
const ADD_COMMENT_URI: &str = "/open-apis/drive/v1/files/:file_token/new_comments";

/// German not-available error (fork seam): no lark client registered for this process.
pub const FEISHU_NOT_AVAILABLE: &str =
    "Feishu ist nicht verfügbar (kein Feishu-Client registriert — kein Feishu-Kommentar-Kontext).";

// ── Client seam (upstream `tools/feishu_lark.py`) ─────────────────────────────────────────────

/// A tenant-token BaseRequest in the shape upstream `build_request` produces.
#[derive(Debug, Clone)]
pub struct FeishuRequest {
    pub method: String, // "GET" | "POST"
    pub uri: String,
    /// URI path params (e.g. `document_id`, `file_token`, `comment_id`).
    pub paths: Vec<(String, String)>,
    /// Query params in order (`page_token` last for the paged endpoints).
    pub queries: Vec<(String, String)>,
    /// JSON body for POSTs.
    pub body: Option<Value>,
}

/// A lark response as the tool handlers consume it (upstream `lark_call` / `raw_body`).
#[derive(Debug, Clone)]
pub struct FeishuResponse {
    /// API code; 0 = success.
    pub code: i64,
    /// API message on failure.
    pub msg: String,
    /// Parsed raw JSON body (upstream `raw_body`), when present and a dict.
    pub raw_body: Option<Value>,
    /// Typed `response.data` fallback (upstream `getattr(response, "data", None)`).
    pub data: Value,
}

/// The lark API surface the tools call. Upstream this is the blocking `lark_oapi` client;
/// the fork wires a real implementation in a later WP (documented seam).
pub trait FeishuLarkClient: Send + Sync {
    fn request(&self, req: &FeishuRequest) -> FeishuResponse;
}

static FEISHU_CLIENT: Mutex<Option<Arc<dyn FeishuLarkClient>>> = Mutex::new(None);

/// Register the process-wide lark client (upstream `set_client`, per-thread → global seam).
pub fn set_feishu_client(client: Arc<dyn FeishuLarkClient>) {
    *FEISHU_CLIENT.lock().expect("feishu client lock poisoned") = Some(client);
}

/// Clear the registered lark client (test seam / session teardown).
pub fn clear_feishu_client() {
    *FEISHU_CLIENT.lock().expect("feishu client lock poisoned") = None;
}

fn active_client() -> Option<Arc<dyn FeishuLarkClient>> {
    FEISHU_CLIENT
        .lock()
        .expect("feishu client lock poisoned")
        .clone()
}

// ── Request building + response unpacking (upstream `build_request` / `response_data`) ───────

/// Upstream `build_request`: tenant-token BaseRequest with paths/queries/body.
pub fn build_request(
    method: &str,
    uri: &str,
    paths: Vec<(String, String)>,
    queries: Option<Vec<(String, String)>>,
    body: Option<Value>,
) -> FeishuRequest {
    FeishuRequest {
        method: if method == "GET" {
            "GET".to_string()
        } else {
            "POST".to_string()
        },
        uri: uri.to_string(),
        paths,
        queries: queries.unwrap_or_default(),
        body,
    }
}

/// Upstream `response_data`: prefer the raw JSON body's `data` (when non-empty), fall back to
/// the typed `.data`.
pub fn response_data(resp: &FeishuResponse) -> Value {
    if let Some(body) = &resp.raw_body
        && let Some(data) = body.get("data")
    {
        // Python `if data:` — non-empty objects/arrays count; empty dict / null fall through.
        let non_empty = match data {
            Value::Object(m) => !m.is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Null => false,
            _ => true,
        };
        if non_empty {
            return data.clone();
        }
    }
    resp.data.clone()
}

/// Upstream `lark_call`: build + execute; returns `(code, msg, data)`.
fn lark_call(
    client: &dyn FeishuLarkClient,
    method: &str,
    uri: &str,
    paths: Vec<(String, String)>,
    queries: Option<Vec<(String, String)>>,
    body: Option<Value>,
) -> (i64, String, Value) {
    let req = build_request(method, uri, paths, queries, body);
    let resp = client.request(&req);
    // Unpack before moving fields out (resp.msg is not Copy).
    let data = response_data(&resp);
    (resp.code, resp.msg, data)
}

// ── Schemas (upstream, verbatim) ──────────────────────────────────────────────────────────────

/// Upstream `FEISHU_DOC_READ_SCHEMA`.
pub fn feishu_doc_read_schema() -> Value {
    json!({
        "name": FEISHU_DOC_READ,
        "description": concat!(
            "Read the full content of a Feishu/Lark document as plain text. ",
            "Useful when you need more context beyond the quoted text in a comment."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "doc_token": {
                    "type": "string",
                    "description": "The document token (from the document URL or comment context)."
                }
            },
            "required": ["doc_token"]
        }
    })
}

fn file_token_prop() -> Value {
    json!({"type": "string", "description": "The document file token."})
}
fn file_type_prop() -> Value {
    json!({
        "type": "string",
        "description": "File type (default: docx).",
        "default": "docx"
    })
}
fn page_token_prop() -> Value {
    json!({"type": "string", "description": "Pagination token for next page."})
}

/// Upstream `FEISHU_DRIVE_LIST_COMMENTS_SCHEMA`.
pub fn feishu_drive_list_comments_schema() -> Value {
    let mut props = serde_json::Map::new();
    props.insert("file_token".into(), file_token_prop());
    props.insert("file_type".into(), file_type_prop());
    props.insert(
        "is_whole".into(),
        json!({"type": "boolean", "description": "If true, only return whole-document comments.", "default": false}),
    );
    props.insert(
        "page_size".into(),
        json!({"type": "integer", "description": "Number of comments per page (max 100).", "default": 100}),
    );
    props.insert("page_token".into(), page_token_prop());
    json!({
        "name": FEISHU_DRIVE_LIST_COMMENTS,
        "description": concat!(
            "List comments on a Feishu document. ",
            "Use is_whole=true to list whole-document comments only."
        ),
        "parameters": {
            "type": "object",
            "properties": props,
            "required": ["file_token"]
        }
    })
}

/// Upstream `FEISHU_DRIVE_LIST_REPLIES_SCHEMA`.
pub fn feishu_drive_list_replies_schema() -> Value {
    let mut props = serde_json::Map::new();
    props.insert("file_token".into(), file_token_prop());
    props.insert(
        "comment_id".into(),
        json!({"type": "string", "description": "The comment ID to list replies for."}),
    );
    props.insert("file_type".into(), file_type_prop());
    props.insert(
        "page_size".into(),
        json!({"type": "integer", "description": "Number of replies per page (max 100).", "default": 100}),
    );
    props.insert("page_token".into(), page_token_prop());
    json!({
        "name": FEISHU_DRIVE_LIST_REPLIES,
        "description": "List all replies in a comment thread on a Feishu document.",
        "parameters": {
            "type": "object",
            "properties": props,
            "required": ["file_token", "comment_id"]
        }
    })
}

/// Upstream `FEISHU_DRIVE_REPLY_SCHEMA`.
pub fn feishu_drive_reply_schema() -> Value {
    let mut props = serde_json::Map::new();
    props.insert("file_token".into(), file_token_prop());
    props.insert(
        "comment_id".into(),
        json!({"type": "string", "description": "The comment ID to reply to."}),
    );
    props.insert(
        "content".into(),
        json!({"type": "string", "description": "The reply text content (plain text only, no markdown)."}),
    );
    props.insert("file_type".into(), file_type_prop());
    json!({
        "name": FEISHU_DRIVE_REPLY_COMMENT,
        "description": concat!(
            "Reply to a local comment thread on a Feishu document. ",
            "Use this for local (quoted-text) comments. ",
            "For whole-document comments, use feishu_drive_add_comment instead."
        ),
        "parameters": {
            "type": "object",
            "properties": props,
            "required": ["file_token", "comment_id", "content"]
        }
    })
}

/// Upstream `FEISHU_DRIVE_ADD_COMMENT_SCHEMA`.
pub fn feishu_drive_add_comment_schema() -> Value {
    let mut props = serde_json::Map::new();
    props.insert("file_token".into(), file_token_prop());
    props.insert(
        "content".into(),
        json!({"type": "string", "description": "The comment text content (plain text only, no markdown)."}),
    );
    props.insert("file_type".into(), file_type_prop());
    json!({
        "name": FEISHU_DRIVE_ADD_COMMENT,
        "description": concat!(
            "Add a new whole-document comment on a Feishu document. ",
            "Use this for whole-document comments or as a fallback when ",
            "reply_comment fails with code 1069302."
        ),
        "parameters": {
            "type": "object",
            "properties": props,
            "required": ["file_token", "content"]
        }
    })
}

// ── Handlers (upstream `_handle_feishu_doc_read` + `_comment_op`) ─────────────────────────────

/// Upstream `tool_error`: `{"error": "<message>"}` with bounded text.
pub fn tool_error(message: &str) -> String {
    let mut msg = message.to_string();
    if msg.len() > 2000 {
        let mut end = 2000;
        while end > 0 && !msg.is_char_boundary(end) {
            end -= 1;
        }
        msg.truncate(end);
    }
    json!({ "error": msg }).to_string()
}

fn file_type(args: &Value) -> String {
    args.get("file_type")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("docx")
        .to_string()
}

/// Upstream `_paged_queries`: shared listing query params; `page_token` goes last.
fn paged_queries(args: &Value, extra: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut queries = vec![
        ("file_type".to_string(), file_type(args)),
        ("user_id_type".to_string(), "open_id".to_string()),
        (
            "page_size".to_string(),
            args.get("page_size")
                .and_then(|v| v.as_i64())
                .unwrap_or(100)
                .to_string(),
        ),
    ];
    queries.extend(extra);
    if let Some(pt) = args.get("page_token").and_then(|v| v.as_str())
        && !pt.is_empty()
    {
        queries.push(("page_token".to_string(), pt.to_string()));
    }
    queries
}

/// Upstream `_handle_feishu_doc_read` (global-client variant).
pub fn run_feishu_doc_read(args: &Value) -> String {
    run_feishu_doc_read_with_client(args, active_client().as_deref())
}

/// Test seam with an explicit client (`None` = not registered → German error).
pub fn run_feishu_doc_read_with_client(
    args: &Value,
    client: Option<&dyn FeishuLarkClient>,
) -> String {
    let doc_token = args
        .get("doc_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if doc_token.is_empty() {
        return tool_error("doc_token is required");
    }
    let Some(client) = client else {
        return tool_error(FEISHU_NOT_AVAILABLE);
    };

    // Single request (upstream calls the blocking client once).
    let req = build_request(
        "GET",
        RAW_CONTENT_URI,
        vec![("document_id".to_string(), doc_token.to_string())],
        None,
        None,
    );
    let resp = client.request(&req);
    if resp.code != 0 {
        return tool_error(&format!(
            "Failed to read document: code={} msg={}",
            resp.code, resp.msg
        ));
    }

    // Prefer the raw body's data.content (upstream `raw_body` path).
    if let Some(body) = &resp.raw_body
        && body.is_object()
    {
        let content = body
            .get("data")
            .and_then(|d| d.get("content"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        return json!({ "success": true, "content": content }).to_string();
    }
    // Fallback: the typed response data.
    let data = resp.data;
    if !data.is_null() {
        let content = match &data {
            Value::Object(_) => data
                .get("content")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .to_string(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        return json!({ "success": true, "content": content }).to_string();
    }
    tool_error("No content returned from document API")
}

/// Upstream `_comment_op` factory body: client check → required keys (stripped) → lark_call.
#[allow(clippy::too_many_arguments)]
fn run_comment_op(
    client: Option<&dyn FeishuLarkClient>,
    args: &Value,
    keys: &[&str],
    missing_msg: &str,
    label: &str,
    method: &str,
    uri: &str,
    queries: Option<Vec<(String, String)>>,
    body: Option<Value>,
    flag_success: bool,
) -> String {
    let Some(client) = client else {
        return tool_error(FEISHU_NOT_AVAILABLE);
    };
    let values: Vec<String> = keys
        .iter()
        .map(|k| {
            args.get(*k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .collect();
    if values.iter().any(|v| v.is_empty()) {
        return tool_error(missing_msg);
    }
    // All keys except `content` are URI path params (upstream `_comment_op`).
    let mut paths = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        if *k != "content" {
            paths.push((k.to_string(), values[i].clone()));
        }
    }

    let (code, msg, data) = lark_call(client, method, uri, paths, queries, body);
    if code != 0 {
        return tool_error(&format!("{label} failed: code={code} msg={msg}"));
    }
    if flag_success {
        json!({ "success": true, "data": data }).to_string()
    } else {
        // Upstream `tool_result(data)`: the raw API data object.
        data.to_string()
    }
}

/// Upstream `_handle_list_comments`.
pub fn run_feishu_drive_list_comments(args: &Value) -> String {
    run_feishu_drive_list_comments_with_client(args, active_client().as_deref())
}

pub fn run_feishu_drive_list_comments_with_client(
    args: &Value,
    client: Option<&dyn FeishuLarkClient>,
) -> String {
    let extra = if args
        .get("is_whole")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        vec![("is_whole".to_string(), "true".to_string())]
    } else {
        Vec::new()
    };
    run_comment_op(
        client,
        args,
        &["file_token"],
        "file_token is required",
        "List comments",
        "GET",
        COMMENTS_URI,
        Some(paged_queries(args, extra)),
        None,
        false,
    )
}

/// Upstream `_handle_list_replies`.
pub fn run_feishu_drive_list_comment_replies(args: &Value) -> String {
    run_feishu_drive_list_comment_replies_with_client(args, active_client().as_deref())
}

pub fn run_feishu_drive_list_comment_replies_with_client(
    args: &Value,
    client: Option<&dyn FeishuLarkClient>,
) -> String {
    run_comment_op(
        client,
        args,
        &["file_token", "comment_id"],
        "file_token and comment_id are required",
        "List replies",
        "GET",
        REPLIES_URI,
        Some(paged_queries(args, Vec::new())),
        None,
        false,
    )
}

/// Upstream `_handle_reply_comment` (rich `content.elements[text_run]` body; file_type as query).
pub fn run_feishu_drive_reply_comment(args: &Value) -> String {
    run_feishu_drive_reply_comment_with_client(args, active_client().as_deref())
}

pub fn run_feishu_drive_reply_comment_with_client(
    args: &Value,
    client: Option<&dyn FeishuLarkClient>,
) -> String {
    let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    run_comment_op(
        client,
        args,
        &["file_token", "comment_id", "content"],
        "file_token, comment_id, and content are required",
        "Reply comment",
        "POST",
        REPLIES_URI,
        Some(vec![("file_type".to_string(), file_type(args))]),
        Some(json!({
            "content": { "elements": [{ "type": "text_run", "text_run": { "text": content } }] }
        })),
        true,
    )
}

/// Upstream `_handle_add_comment` (flat `reply_elements[text]` body with file_type in the body).
pub fn run_feishu_drive_add_comment(args: &Value) -> String {
    run_feishu_drive_add_comment_with_client(args, active_client().as_deref())
}

pub fn run_feishu_drive_add_comment_with_client(
    args: &Value,
    client: Option<&dyn FeishuLarkClient>,
) -> String {
    let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    run_comment_op(
        client,
        args,
        &["file_token", "content"],
        "file_token and content are required",
        "Add comment",
        "POST",
        ADD_COMMENT_URI,
        None,
        Some(json!({
            "file_type": file_type(args),
            "reply_elements": [{ "type": "text", "text": content }]
        })),
        true,
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Test double: records the last request and returns a canned response.
    struct FakeClient {
        last_request: Mutex<Option<FeishuRequest>>,
        response: FeishuResponse,
    }

    impl FakeClient {
        fn new(response: FeishuResponse) -> Self {
            Self {
                last_request: Mutex::new(None),
                response,
            }
        }
        fn ok(data: Value) -> Self {
            Self::new(FeishuResponse {
                code: 0,
                msg: String::new(),
                raw_body: None,
                data,
            })
        }
    }

    impl FeishuLarkClient for FakeClient {
        fn request(&self, req: &FeishuRequest) -> FeishuResponse {
            *self.last_request.lock().expect("fake client lock poisoned") = Some(req.clone());
            self.response.clone()
        }
    }

    /// All five schemas carry upstream name/description/parameters + required lists.
    #[test]
    fn schemas_match_upstream() {
        let cases: [(&Value, &str, Vec<&str>); 5] = [
            (
                &feishu_doc_read_schema(),
                FEISHU_DOC_READ,
                vec!["doc_token"],
            ),
            (
                &feishu_drive_list_comments_schema(),
                FEISHU_DRIVE_LIST_COMMENTS,
                vec!["file_token"],
            ),
            (
                &feishu_drive_list_replies_schema(),
                FEISHU_DRIVE_LIST_REPLIES,
                vec!["file_token", "comment_id"],
            ),
            (
                &feishu_drive_reply_schema(),
                FEISHU_DRIVE_REPLY_COMMENT,
                vec!["file_token", "comment_id", "content"],
            ),
            (
                &feishu_drive_add_comment_schema(),
                FEISHU_DRIVE_ADD_COMMENT,
                vec!["file_token", "content"],
            ),
        ];
        for (schema, name, required) in cases {
            assert_eq!(schema["name"].as_str().unwrap(), name);
            assert!(!schema["description"].as_str().unwrap().is_empty());
            assert_eq!(schema["parameters"]["type"].as_str().unwrap(), "object");
            let req: Vec<String> = schema["parameters"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(req, required, "required list for {name}");
        }
    }

    /// No registered client → German not-available error on every tool (never faked success).
    #[test]
    fn no_client_returns_german_error() {
        let out = run_feishu_doc_read_with_client(&json!({"doc_token": "abc"}), None);
        assert!(out.contains("nicht verfügbar"), "got: {out}");

        for (name, out) in [
            (
                FEISHU_DRIVE_LIST_COMMENTS,
                run_feishu_drive_list_comments_with_client(&json!({"file_token": "f"}), None),
            ),
            (
                FEISHU_DRIVE_LIST_REPLIES,
                run_feishu_drive_list_comment_replies_with_client(
                    &json!({"file_token": "f", "comment_id": "c"}),
                    None,
                ),
            ),
            (
                FEISHU_DRIVE_REPLY_COMMENT,
                run_feishu_drive_reply_comment_with_client(
                    &json!({"file_token": "f", "comment_id": "c", "content": "hi"}),
                    None,
                ),
            ),
            (
                FEISHU_DRIVE_ADD_COMMENT,
                run_feishu_drive_add_comment_with_client(
                    &json!({"file_token": "f", "content": "hi"}),
                    None,
                ),
            ),
        ] {
            let v: Value = serde_json::from_str(&out).unwrap();
            assert!(
                v["error"].as_str().unwrap().contains("nicht verfügbar"),
                "{name}: {out}"
            );
        }
    }

    /// doc_read: raw-body content path, typed-data fallback, API error and empty result.
    #[test]
    fn doc_read_paths() {
        // Raw body wins (upstream `raw_body` → data.content).
        let client = FakeClient::new(FeishuResponse {
            code: 0,
            msg: String::new(),
            raw_body: Some(json!({"data": {"content": "Hello doc"}})),
            data: json!({}),
        });
        let out =
            run_feishu_doc_read_with_client(&json!({"doc_token": "  tok123 "}), Some(&client));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["content"].as_str().unwrap(), "Hello doc");
        // Path param carries the stripped token.
        let req = client.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(
            req.paths,
            vec![("document_id".to_string(), "tok123".to_string())]
        );

        // Typed-data fallback when no raw body.
        let client = FakeClient::ok(json!({"content": "typed content"}));
        let out = run_feishu_doc_read_with_client(&json!({"doc_token": "t"}), Some(&client));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["content"].as_str().unwrap(), "typed content");

        // API error → upstream message shape.
        let client = FakeClient::new(FeishuResponse {
            code: 999,
            msg: "not found".into(),
            raw_body: None,
            data: Value::Null,
        });
        let out = run_feishu_doc_read_with_client(&json!({"doc_token": "t"}), Some(&client));
        assert_eq!(
            out,
            r#"{"error":"Failed to read document: code=999 msg=not found"}"#
        );

        // Nothing at all → upstream error.
        let client = FakeClient::new(FeishuResponse {
            code: 0,
            msg: String::new(),
            raw_body: None,
            data: Value::Null,
        });
        let out = run_feishu_doc_read_with_client(&json!({"doc_token": "t"}), Some(&client));
        assert_eq!(out, r#"{"error":"No content returned from document API"}"#);

        // Missing token → upstream validation error (before any client call).
        let out = run_feishu_doc_read_with_client(&json!({"doc_token": "  "}), None);
        assert_eq!(out, r#"{"error":"doc_token is required"}"#);
    }

    /// Drive request shapes: paged queries (+is_whole), rich reply body, flat add-comment body.
    #[test]
    fn drive_request_shapes() {
        // list_comments with is_whole + page_token → query order (page_token last).
        let client = FakeClient::ok(json!({"items": []}));
        let out = run_feishu_drive_list_comments_with_client(
            &json!({"file_token": "f1", "is_whole": true, "page_size": 50, "page_token": "pt9"}),
            Some(&client),
        );
        assert_eq!(out, r#"{"items":[]}"#); // reads return the raw data object
        let req = client.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.uri, COMMENTS_URI);
        assert_eq!(
            req.paths,
            vec![("file_token".to_string(), "f1".to_string())]
        );
        assert_eq!(
            req.queries,
            vec![
                ("file_type".into(), "docx".into()),
                ("user_id_type".into(), "open_id".into()),
                ("page_size".into(), "50".into()),
                ("is_whole".into(), "true".into()),
                ("page_token".into(), "pt9".into()),
            ]
        );

        // reply_comment → rich text_run body, file_type as query, success envelope.
        let client = FakeClient::ok(json!({"comment_id": "r1"}));
        let out = run_feishu_drive_reply_comment_with_client(
            &json!({"file_token": "f2", "comment_id": "c2", "content": "  hello ", "file_type": "sheet"}),
            Some(&client),
        );
        // Writes carry the success envelope (key order is BTreeMap-sorted; compare parsed).
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["data"], json!({"comment_id": "r1"}));
        let req = client.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.uri, REPLIES_URI);
        assert_eq!(
            req.paths,
            vec![
                ("file_token".into(), "f2".into()),
                ("comment_id".into(), "c2".into())
            ]
        );
        assert_eq!(req.queries, vec![("file_type".into(), "sheet".into())]);
        assert_eq!(
            req.body.as_ref().unwrap()["content"]["elements"][0],
            json!({"type": "text_run", "text_run": {"text": "hello"}})
        );

        // add_comment → flat reply_elements body with file_type in the body.
        let client = FakeClient::ok(json!({}));
        let out = run_feishu_drive_add_comment_with_client(
            &json!({"file_token": "f3", "content": "whole-doc note"}),
            Some(&client),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"].as_bool(), Some(true));
        assert_eq!(v["data"], json!({}));
        let req = client.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(req.uri, ADD_COMMENT_URI);
        assert_eq!(req.paths, vec![("file_token".into(), "f3".into())]);
        assert_eq!(req.queries.len(), 0);
        assert_eq!(
            req.body.as_ref().unwrap(),
            &json!({"file_type": "docx", "reply_elements": [{"type": "text", "text": "whole-doc note"}]})
        );
    }

    /// Validation + API-failure envelopes (upstream messages verbatim).
    #[test]
    fn drive_validation_and_errors() {
        // Missing required keys → upstream messages.
        let out = run_feishu_drive_list_comments_with_client(
            &json!({}),
            Some(&FakeClient::ok(json!({}))),
        );
        assert_eq!(out, r#"{"error":"file_token is required"}"#);
        let out = run_feishu_drive_list_comment_replies_with_client(
            &json!({"file_token": "f"}),
            Some(&FakeClient::ok(json!({}))),
        );
        assert_eq!(out, r#"{"error":"file_token and comment_id are required"}"#);
        let out = run_feishu_drive_reply_comment_with_client(
            &json!({"file_token": "f", "comment_id": "c"}),
            Some(&FakeClient::ok(json!({}))),
        );
        assert_eq!(
            out,
            r#"{"error":"file_token, comment_id, and content are required"}"#
        );
        let out = run_feishu_drive_add_comment_with_client(
            &json!({"content": "x"}),
            Some(&FakeClient::ok(json!({}))),
        );
        assert_eq!(out, r#"{"error":"file_token and content are required"}"#);

        // API failure → "{label} failed: code=... msg=..." (e.g. the 1069302 fallback case).
        let client = FakeClient::new(FeishuResponse {
            code: 1069302,
            msg: "comment not found".into(),
            raw_body: None,
            data: Value::Null,
        });
        let out = run_feishu_drive_reply_comment_with_client(
            &json!({"file_token": "f", "comment_id": "c", "content": "x"}),
            Some(&client),
        );
        assert_eq!(
            out,
            r#"{"error":"Reply comment failed: code=1069302 msg=comment not found"}"#
        );

        // response_data prefers the raw body's non-empty data over typed data.
        let resp = FeishuResponse {
            code: 0,
            msg: String::new(),
            raw_body: Some(json!({"data": {"items": [1]}})),
            data: json!({"stale": true}),
        };
        assert_eq!(response_data(&resp), json!({"items": [1]}));
        // Empty raw data falls back to typed.
        let resp = FeishuResponse {
            code: 0,
            msg: String::new(),
            raw_body: Some(json!({"data": {}})),
            data: json!({"typed": true}),
        };
        assert_eq!(response_data(&resp), json!({"typed": true}));
    }
}
