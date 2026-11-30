//! WP-1.2: `session_search` — port of upstream `tools/session_search_tool.py`.
//!
//! Single-shape tool; the mode is inferred from the args: DISCOVERY (`query`; FTS5 deduped by
//! lineage, adaptive detail hydrates only the top result), SCROLL (`session_id` +
//! `around_message_id`; ±window around the anchor), READ (`session_id` alone; whole session or
//! head/tail), BROWSE (no args). No LLM calls — every shape returns actual DB messages.
//!
//! Documented deviations from upstream:
//! - Single state root: the `profile` parameter is accepted for schema compatibility but ignored,
//!   and `_session_link` always emits `@session:<id>` (no profile segment).
//! - No compaction archive rows (`compacted` column): in-place-compaction sub-cases never fire;
//!   visibility is `active = 1`.
//! - No FTS rebuild status: the discover payload omits `index_rebuild`.
//! - Core FTS5 route only (no CJK/trigram/LIKE fallback); FTS syntax errors yield empty results.
//! - Timestamps are formatted in UTC (upstream uses local time).
//! - Browse query is simplified (no recursive compression-chain resolution, no cooperative timeout).

use std::collections::{HashMap, HashSet};

use hermes_state::{DiscoverHit, StateDb};
use regex::Regex;
use serde_json::{Map, Value, json};

/// Hidden from browsing/searching — integrations, delegate subagent runs, kanban workers.
const HIDDEN_SESSION_SOURCES: &[&str] = &["kanban", "subagent", "delegation", "tool"];
/// Searchable but demoted below interactive sessions in discover ranking (upstream #19434).
const DEMOTED_SESSION_SOURCES: &[&str] = &["cron"];
/// Read-shape per-message content cap.
const READ_MAX_CONTENT: usize = 2000;
/// FTS rows scanned before dedup-by-lineage.
const DISCOVER_SCAN_LIMIT: i64 = 300;
/// exclude_session_ids cap (runaway lists must not fan out lineage walks).
const EXCLUDE_SESSION_IDS_CAP: usize = 20;
/// Upstream `_BOUNDARY_END_REASONS` (hermes_state_common.py): reset set + "new_session".
const BOUNDARY_END_REASONS: &[&str] = &[
    "session_reset",
    "session_switch",
    "idle",
    "daily",
    "suspended",
    "resume_pending_expired",
    "new_session",
];
/// Compaction handoff summaries; excluded from bookends.
const COMPACTION_PREFIXES: &[&str] = &[
    "[CONTEXT COMPACTION",
    "[CONTEXT-COMPACTION]",
    "[MICRO-COMPACTION]",
    "[CONTEXT SUMMARY]:",
];

static RELATIVE_BOUND_RE: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r"^(\d+)\s*([hdwHDW])$").unwrap());

/// Upstream `tool_error`: `{"error": "<message>", "success": false}`.
pub fn tool_error(message: &str) -> String {
    json!({ "error": message, "success": false }).to_string()
}

fn ok_payload(payload: Map<String, Value>) -> String {
    let mut out = Map::new();
    out.insert("success".into(), json!(true));
    for (k, v) in payload {
        out.insert(k, v);
    }
    Value::Object(out).to_string()
}

// ── Formatting helpers ────────────────────────────────────────────────────────────────────────

/// Unix timestamp -> readable date; "unknown" for None. UTC (upstream: local time — deviation).
fn format_timestamp(ts: Option<f64>) -> String {
    match ts {
        Some(t) => chrono::DateTime::<chrono::Utc>::from_timestamp(t as i64, 0)
            .map(|d| d.format("%B %d, %Y at %I:%M %p").to_string())
            .unwrap_or_else(|| t.to_string()),
        None => "unknown".to_string(),
    }
}

fn session_meta_block(meta: &hermes_state::SessionMeta) -> Value {
    json!({
        "when": format_timestamp(Some(meta.started_at)),
        "source": meta.source,
        "model": meta.model,
        "title": meta.title,
    })
}

/// Strip ANSI escape sequences (archived terminal output carries them).
fn strip_ansi(content: &str) -> String {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").unwrap());
    RE.replace_all(content, "").into_owned()
}

fn role_name(role: &hermes_types::Role) -> &'static str {
    match role {
        hermes_types::Role::System => "system",
        hermes_types::Role::User => "user",
        hermes_types::Role::Assistant => "assistant",
        hermes_types::Role::Tool => "tool",
    }
}

/// Upstream `_shape_message`: slim a message row; keeps `content` even when empty.
fn shape_message(
    rowid: i64,
    m: &hermes_types::Message,
    anchor_id: Option<i64>,
    max_content_len: Option<usize>,
) -> Value {
    let mut content = m.content.clone();
    if let Some(c) = &content
        && c.contains('\x1b')
    {
        content = Some(strip_ansi(c));
    }

    let mut entry = Map::new();
    entry.insert("id".into(), json!(rowid));
    entry.insert("role".into(), json!(role_name(&m.role)));
    entry.insert(
        "content".into(),
        content.clone().map(Value::String).unwrap_or(Value::Null),
    );
    entry.insert("timestamp".into(), json!(m.timestamp.timestamp() as f64));
    if let Some(tn) = &m.name
        && !tn.is_empty()
    {
        entry.insert("tool_name".into(), Value::String(tn.clone()));
    }
    if let Some(tc) = &m.tool_calls
        && !tc.is_empty()
    {
        entry.insert(
            "tool_calls".into(),
            serde_json::to_value(tc).unwrap_or(Value::Null),
        );
    }
    if let Some(tci) = &m.tool_call_id
        && !tci.is_empty()
    {
        entry.insert("tool_call_id".into(), Value::String(tci.clone()));
    }
    if anchor_id == Some(rowid) {
        entry.insert("anchor".into(), json!(true));
    }
    if let (Some(max), Some(c)) = (max_content_len, &content)
        && !c.is_empty()
        && c.chars().count() > max
    {
        let cut: String = c.chars().take(max).collect();
        entry.insert("content".into(), json!(format!("{cut}…")));
        entry.insert("content_truncated".into(), json!(true));
        entry.insert("original_content_chars".into(), json!(c.chars().count()));
    }

    // Drop nulls except content (upstream: `v is not None or k == "content"`).
    let cleaned: Map<String, Value> = entry
        .into_iter()
        .filter(|(k, v)| !v.is_null() || k == "content")
        .collect();
    Value::Object(cleaned)
}

/// Upstream `_session_link` (fork: no profile segment — deviation).
fn session_link(session_id: &str) -> String {
    format!("@session:{session_id}")
}

fn is_compaction_summary(content: &str) -> bool {
    let c = content.trim_start();
    COMPACTION_PREFIXES.iter().any(|p| c.starts_with(p))
}

// ── Lineage helpers (upstream `_resolve_to_parent` / `_same_lineage` / ...) ───────────────────

/// Walk parent_session_id to the root -> `(root_id, has_compression_hop)`.
fn resolve_to_parent(db: &StateDb, session_id: &str) -> (String, bool) {
    let mut visited = HashSet::new();
    let mut cur = session_id.to_string();
    let mut has_compression = false;
    while !cur.is_empty() && visited.insert(cur.clone()) {
        match db.get_session_meta(&cur) {
            Some(s) => {
                if s.end_reason.as_deref() == Some("compression") {
                    has_compression = true;
                }
                match s.parent_session_id {
                    Some(p) => cur = p,
                    None => break,
                }
            }
            None => break,
        }
    }
    (cur, has_compression)
}

fn resolve_lineage(db: &StateDb, session_id: &str) -> String {
    resolve_to_parent(db, session_id).0
}

fn same_lineage(db: &StateDb, a: &str, b: &str) -> bool {
    let a_root = resolve_lineage(db, a);
    !a_root.is_empty() && a_root == resolve_lineage(db, b)
}

/// True when the transcript left everyone's live context (compression or fresh reset).
fn session_left_live_context(db: &StateDb, session_id: &str) -> bool {
    if session_id.is_empty() {
        return false;
    }
    match db.get_session_meta(session_id).and_then(|m| m.end_reason) {
        Some(r) => r == "compression" || BOUNDARY_END_REASONS.contains(&r.as_str()),
        None => false,
    }
}

// ── Time bounds (upstream `_parse_iso_bound` / `_in_time_window`) ─────────────────────────────

/// Parse an ISO date/datetime OR a relative duration into a UTC unix timestamp.
fn parse_iso_bound(value: Option<&str>) -> Result<Option<i64>, String> {
    let Some(raw) = value else { return Ok(None) };
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    // Relative: "7d", "24h", "2w" = now minus N hours/days/weeks.
    if let Some(caps) = RELATIVE_BOUND_RE.captures(text) {
        let n: i64 = caps
            .get(1)
            .map(|m| m.as_str().parse().unwrap_or(0))
            .unwrap_or(0);
        let unit_secs: i64 = match &caps[2].to_ascii_lowercase()[..] {
            "h" => 3600,
            "d" => 86_400,
            _ => 604_800,
        };
        return Ok(Some(chrono::Utc::now().timestamp() - n * unit_secs));
    }
    // ISO date/datetime; naive values are UTC (upstream: local — deviation).
    let parsed = (|| -> Option<chrono::DateTime<chrono::Utc>> {
        if let Ok(d) = chrono::DateTime::parse_from_rfc3339(text) {
            return Some(d.with_timezone(&chrono::Utc));
        }
        for fmt in [
            "%Y-%m-%d",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%d %H:%M",
        ] {
            if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(text, fmt) {
                return Some(chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(
                    naive,
                    chrono::Utc,
                ));
            }
        }
        None
    })()
    .ok_or_else(|| {
        format!(
            "invalid time bound: '{raw}' (expected ISO date/datetime like 2026-07-01, or a relative duration like 7d, 24h, 2w)"
        )
    })?;
    Ok(Some(parsed.timestamp()))
}

fn in_time_window(started_ts: Option<i64>, after_ts: Option<i64>, before_ts: Option<i64>) -> bool {
    if after_ts.is_none() && before_ts.is_none() {
        return true;
    }
    let Some(s) = started_ts else { return false };
    (after_ts.map(|a| s >= a).unwrap_or(true)) && (before_ts.map(|b| s < b).unwrap_or(true))
}

/// Deduped, stripped session ids from a str or list, capped at `EXCLUDE_SESSION_IDS_CAP`.
fn normalize_exclude_session_ids(raw: Option<&Value>) -> Vec<String> {
    let items: Vec<Value> = match raw {
        Some(Value::String(s)) => vec![Value::String(s.clone())],
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in items {
        let sid = item.as_str().map(str::trim).unwrap_or("").to_string();
        if !sid.is_empty() && !out.contains(&sid) {
            out.push(sid);
        }
        if out.len() >= EXCLUDE_SESSION_IDS_CAP {
            break;
        }
    }
    out
}

fn excluded_lineage_roots(db: &StateDb, exclude_session_ids: &[String]) -> HashSet<String> {
    let mut roots = HashSet::new();
    for sid in exclude_session_ids {
        roots.insert(sid.clone());
        roots.insert(resolve_lineage(db, sid));
    }
    roots
}

// ── Discovery shape (upstream `_discover` + helpers) ──────────────────────────────────────────

/// Canonical key order; `parent_session_id` set when the hit lives in a child.
fn discovery_entry(lineage_root: Option<&str>, fields: &Map<String, Value>) -> Map<String, Value> {
    const ENTRY_KEYS: [&str; 14] = [
        "session_id",
        "when",
        "source",
        "model",
        "title",
        "matched_role",
        "match_message_id",
        "snippet",
        "bookend_start",
        "messages",
        "bookend_end",
        "messages_before",
        "messages_after",
        "detail",
    ];
    let mut entry = Map::new();
    for k in ENTRY_KEYS {
        if let Some(v) = fields.get(k) {
            entry.insert(k.to_string(), v.clone());
        }
    }
    if let (Some(root), Some(Value::String(sid))) = (lineage_root, entry.get("session_id"))
        && root != sid
    {
        entry.insert("parent_session_id".into(), json!(root));
    }
    entry
}

/// Upstream `_title_match_result`: discovery-shaped result when the query matches a session title.
fn title_match_result(
    db: &StateDb,
    query: &str,
    current_lineage_root: Option<&str>,
) -> Option<Map<String, Value>> {
    let title_query = query
        .trim()
        .trim_matches(|c| c == '`' || c == '\'' || c == '"');
    if title_query.is_empty() {
        return None;
    }
    let session_id = db.resolve_session_by_title(title_query)?;
    let lineage_root = resolve_lineage(db, &session_id);
    // Same-lineage title hits are in-context only while the session is live.
    if let Some(cur) = current_lineage_root
        && lineage_root == cur
        && !session_left_live_context(db, &session_id)
    {
        return None;
    }
    let session_meta = db
        .get_session_meta(&lineage_root)
        .or_else(|| db.get_session_meta(&session_id))?;
    if HIDDEN_SESSION_SOURCES.contains(&session_meta.source.as_str()) {
        return None;
    }
    let messages = db.get_messages_with_ids(&session_id).unwrap_or_default();
    let anchor_id = messages.first().map(|(id, _)| *id);

    let view = match anchor_id {
        Some(a) => db
            .get_anchored_view(&session_id, a, 5, 3, Some(&["user", "assistant"]))
            .unwrap_or_default(),
        None => hermes_state::AnchoredView {
            window: Vec::new(),
            messages_before: 0,
            messages_after: 0,
            bookend_start: Vec::new(),
            bookend_end: Vec::new(),
        },
    };

    let title = session_meta
        .title
        .clone()
        .unwrap_or_else(|| title_query.to_string());
    // Same caps as FTS hits (_bookend / _hydrate_hit): a title match is a discovery entry too.
    // Upstream `shape(key, fallback)`: view rows when present, else the message-list fallback.
    let bookend_start: Vec<Value> = if !view.bookend_start.is_empty() {
        view.bookend_start
            .iter()
            .map(|(i, m)| shape_message(*i, m, None, Some(1200)))
            .collect()
    } else {
        messages
            .iter()
            .take(3)
            .map(|(i, m)| shape_message(*i, m, None, Some(1200)))
            .collect()
    };
    let window_msgs: Vec<Value> = if !view.window.is_empty() {
        view.window
            .iter()
            .map(|(i, m)| shape_message(*i, m, anchor_id, Some(4000)))
            .collect()
    } else {
        messages
            .iter()
            .take(5)
            .map(|(i, m)| shape_message(*i, m, anchor_id, Some(4000)))
            .collect()
    };
    let bookend_end: Vec<Value> = if !view.bookend_end.is_empty() {
        view.bookend_end
            .iter()
            .map(|(i, m)| shape_message(*i, m, None, Some(1200)))
            .collect()
    } else {
        messages
            .iter()
            .rev()
            .take(3)
            .map(|(i, m)| shape_message(*i, m, None, Some(1200)))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    };

    let mut fields = Map::new();
    fields.insert("session_id".into(), json!(session_id));
    fields.insert(
        "when".into(),
        json!(format_timestamp(Some(session_meta.started_at))),
    );
    fields.insert("source".into(), json!(session_meta.source));
    fields.insert(
        "model".into(),
        json!(
            session_meta
                .model
                .clone()
                .unwrap_or_else(|| "unknown".into())
        ),
    );
    fields.insert("title".into(), json!(title));
    fields.insert("matched_role".into(), json!("session_title"));
    fields.insert(
        "match_message_id".into(),
        anchor_id.map(Value::from).unwrap_or(Value::Null),
    );
    fields.insert(
        "snippet".into(),
        json!(format!("Session title matched: {title}")),
    );
    fields.insert("bookend_start".into(), Value::Array(bookend_start));
    fields.insert("messages".into(), Value::Array(window_msgs));
    fields.insert("bookend_end".into(), Value::Array(bookend_end));
    fields.insert("messages_before".into(), json!(view.messages_before));
    fields.insert(
        "messages_after".into(),
        json!(if view.window.is_empty() {
            messages.len().saturating_sub(5) as i64
        } else {
            view.messages_after
        }),
    );
    fields.insert("detail".into(), json!("full"));

    let mut entry = discovery_entry(Some(&lineage_root), &fields);
    entry.insert("_lineage_root".into(), json!(lineage_root));
    Some(entry)
}

/// Upstream `_bookend`: shaped bookends, compaction summaries excluded.
fn bookend(view: &hermes_state::AnchoredView, key: &str) -> Vec<Value> {
    let rows = if key == "bookend_start" {
        &view.bookend_start
    } else {
        &view.bookend_end
    };
    rows.iter()
        .map(|(rowid, m)| shape_message(*rowid, m, None, Some(1200)))
        .filter(|v| !is_compaction_summary(v.get("content").and_then(Value::as_str).unwrap_or("")))
        .collect()
}

/// Upstream `_hydrate_hit`: discovery result from a surviving FTS row.
fn hydrate_hit(
    db: &StateDb,
    lineage_root: &str,
    match_info: &DiscoverHit,
    result_detail: &str,
) -> Option<Map<String, Value>> {
    let hit_sid = if match_info.session_id.is_empty() {
        lineage_root.to_string()
    } else {
        match_info.session_id.clone()
    };
    let view = db
        .get_anchored_view(&hit_sid, match_info.id, 5, 3, Some(&["user", "assistant"]))
        .ok()?;
    let session_meta = db.get_session_meta(lineage_root);
    let full = result_detail == "full";

    let when = format_timestamp(
        session_meta
            .as_ref()
            .map(|m| m.started_at)
            .or(match_info.session_started),
    );
    let source = session_meta
        .as_ref()
        .map(|m| m.source.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            match_info
                .source
                .clone()
                .unwrap_or_else(|| "unknown".into())
        });
    let title = session_meta.as_ref().and_then(|m| m.title.clone());
    let model = session_meta
        .and_then(|m| m.model)
        .or(match_info.model.clone())
        .unwrap_or_else(|| "unknown".into());

    let mut messages = Vec::new();
    for (rowid, m) in &view.window {
        // Adaptive: only the anchor message for lower-ranked results; full: the whole window.
        if full || *rowid == match_info.id {
            messages.push(shape_message(*rowid, m, Some(match_info.id), Some(4000)));
        }
    }

    let mut fields = Map::new();
    fields.insert("session_id".into(), json!(hit_sid));
    fields.insert("when".into(), json!(when));
    fields.insert("source".into(), json!(source));
    fields.insert("model".into(), json!(model));
    fields.insert(
        "title".into(),
        title.map(Value::String).unwrap_or(Value::Null),
    );
    fields.insert(
        "matched_role".into(),
        Value::String(match_info.role.clone()),
    );
    fields.insert("match_message_id".into(), json!(match_info.id));
    fields.insert("snippet".into(), json!(match_info.snippet));
    fields.insert(
        "bookend_start".into(),
        Value::Array(if full {
            bookend(&view, "bookend_start")
        } else {
            Vec::new()
        }),
    );
    fields.insert("messages".into(), Value::Array(messages));
    fields.insert(
        "bookend_end".to_string(),
        Value::Array(if full {
            bookend(&view, "bookend_end")
        } else {
            Vec::new()
        }),
    );
    fields.insert("messages_before".into(), json!(view.messages_before));
    fields.insert("messages_after".into(), json!(view.messages_after));
    fields.insert("detail".into(), json!(result_detail));

    Some(discovery_entry(Some(lineage_root), &fields))
}

/// Upstream `_discover_payload` (fork: no `index_rebuild` — deviation).
fn discover_payload(
    query: &str,
    detail: &str,
    results: Vec<Map<String, Value>>,
    extra: Map<String, Value>,
) -> String {
    let mut payload = Map::new();
    payload.insert("mode".into(), json!("discover"));
    payload.insert("query".into(), json!(query));
    payload.insert("detail".into(), json!(detail));
    let count = results.len();
    payload.insert(
        "results".into(),
        Value::Array(results.into_iter().map(Value::Object).collect()),
    );
    payload.insert("count".into(), json!(count));
    for (k, v) in extra {
        payload.insert(k, v);
    }
    ok_payload(payload)
}

#[allow(clippy::too_many_arguments)]
fn discover(
    db: &StateDb,
    query: &str,
    role_filter: Option<Vec<String>>,
    limit: i64,
    sort: Option<&str>,
    detail: &str,
    current_session_id: Option<&str>,
    after_ts: Option<i64>,
    before_ts: Option<i64>,
    exclude_session_ids: &[String],
) -> String {
    let current_lineage_root = current_session_id.map(|s| resolve_lineage(db, s));
    let excluded_roots = excluded_lineage_roots(db, exclude_session_ids);

    let mut title_result = title_match_result(db, query, current_lineage_root.as_deref());
    // The title match bypasses the SQL time bounds; re-check in Python (upstream parity).
    if let Some(tr) = &title_result {
        let title_sid = tr
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let title_root = tr
            .get("_lineage_root")
            .and_then(Value::as_str)
            .unwrap_or(&title_sid)
            .to_string();
        let started = db
            .get_session_meta(&title_root)
            .or_else(|| db.get_session_meta(&title_sid))
            .map(|m| m.started_at as i64);
        if excluded_roots.contains(&title_sid)
            || excluded_roots.contains(&title_root)
            || !in_time_window(started, after_ts, before_ts)
        {
            title_result = None;
        }
    }

    let role_filter: Vec<String> =
        role_filter.unwrap_or_else(|| vec!["user".into(), "assistant".into()]);
    let hidden: Vec<String> = HIDDEN_SESSION_SOURCES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let raw_results = match db.search_messages_discover(
        query,
        Some(&role_filter),
        &hidden,
        DISCOVER_SCAN_LIMIT,
        0,
        sort,
        after_ts,
        before_ts,
    ) {
        Ok(rows) => rows,
        Err(e) => return tool_error(&format!("Search failed: {e}")),
    };

    // Demote cron rows below interactive ones BEFORE dedup (stable sort keeps BM25 order).
    let mut raw_results = raw_results;
    raw_results
        .sort_by_key(|r| DEMOTED_SESSION_SOURCES.contains(&r.source.as_deref().unwrap_or("")));

    if raw_results.is_empty() && title_result.is_none() {
        let mut extra = Map::new();
        extra.insert(
            "message".into(),
            json!("No matching sessions found. FTS5 ANDs all terms by default — broaden with OR (`alpha OR beta`), exact-match with quoted phrases, exclude with NOT, or prefix-match with `deploy*`."),
        );
        return discover_payload(query, detail, Vec::new(), extra);
    }

    // Dedupe by lineage (lineage_root -> first surviving FTS row) up to `limit`. Insertion order
    // is preserved (upstream iterates a dict in insertion order — the BM25 ranking).
    let mut seen_sessions: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut seen_order: Vec<String> = Vec::new();
    let mut results: Vec<Map<String, Value>> = Vec::new();
    if let Some(mut tr) = title_result {
        // Upstream pops `_lineage_root` before the entry enters the response.
        let root = tr
            .get("_lineage_root")
            .and_then(Value::as_str)
            .map(String::from);
        tr.remove("_lineage_root");
        results.push(tr.clone());
        if let Some(root) = root {
            let mut marker = Map::new();
            marker.insert("_title_only".into(), json!(true));
            seen_sessions.insert(root.clone(), marker);
            seen_order.push(root);
        }
    }

    for r in &raw_results {
        if seen_sessions.len() >= limit as usize {
            break;
        }
        let raw_sid = r.session_id.clone();
        let resolved_sid = resolve_lineage(db, &raw_sid);
        if excluded_roots.contains(&raw_sid) || excluded_roots.contains(&resolved_sid) {
            continue;
        }
        // Skip the current session lineage — UNLESS the transcript left live context.
        // (In-place compaction sub-case: no `compacted` column in the fork — deviation.)
        let is_compacted_hit = false;
        if let Some(cur) = &current_lineage_root
            && resolved_sid == *cur
            && !session_left_live_context(db, &raw_sid)
            && !is_compacted_hit
        {
            continue;
        }
        if let Some(cur_id) = current_session_id
            && raw_sid == cur_id
            && !is_compacted_hit
        {
            continue;
        }
        if !seen_sessions.contains_key(&resolved_sid) {
            let mut m = Map::new();
            m.insert("id".into(), json!(r.id));
            m.insert("session_id".into(), json!(r.session_id));
            m.insert("role".into(), json!(r.role));
            m.insert("snippet".into(), json!(r.snippet));
            m.insert(
                "source".into(),
                r.source.clone().map(Value::String).unwrap_or(Value::Null),
            );
            m.insert(
                "model".into(),
                r.model.clone().map(Value::String).unwrap_or(Value::Null),
            );
            m.insert(
                "session_started".to_string(),
                r.session_started
                    .map(|t| Value::from(t as i64))
                    .unwrap_or(Value::Null),
            );
            let root_for_map = resolved_sid.clone();
            m.insert("_lineage_root".into(), json!(root_for_map));
            seen_sessions.insert(resolved_sid.clone(), m);
            seen_order.push(resolved_sid);
        }
    }

    // Adaptive: only the top-ranked result is fully hydrated.
    for lineage_root in &seen_order {
        let Some(match_info) = seen_sessions.get(lineage_root) else {
            continue;
        };
        if match_info.get("_title_only").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let detail_for_hit = if detail == "full" || results.is_empty() {
            "full"
        } else {
            "compact"
        };
        // Rebuild a DiscoverHit from the stored map (upstream keeps the raw row).
        let hit = DiscoverHit {
            id: match_info.get("id").and_then(Value::as_i64).unwrap_or(0),
            session_id: match_info
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            role: match_info
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            snippet: match_info
                .get("snippet")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            timestamp: 0.0,
            tool_name: None,
            source: match_info
                .get("source")
                .and_then(Value::as_str)
                .map(String::from),
            model: match_info
                .get("model")
                .and_then(Value::as_str)
                .map(String::from),
            session_started: match_info
                .get("session_started")
                .and_then(Value::as_i64)
                .map(|t| t as f64),
        };
        if let Some(entry) = hydrate_hit(db, lineage_root, &hit, detail_for_hit) {
            results.push(entry);
        }
    }

    for entry in &mut results {
        if let Some(sid) = entry.get("session_id").and_then(Value::as_str) {
            entry.insert("link".into(), json!(session_link(sid)));
        }
    }

    let mut extra = Map::new();
    extra.insert("sessions_searched".into(), json!(seen_sessions.len()));
    extra.insert(
        "link_hint".to_string(),
        json!("When referring the user to a session, write its `link` value verbatim inline mid-sentence (it renders as a titled link) — never as markdown, in backticks, on its own line, or next to the title/id/date. To read more around a compact result, scroll: session_search(session_id=..., around_message_id=match_message_id)."),
    );
    discover_payload(query, detail, results, extra)
}

// ── Read shape (upstream `_read_session`) ─────────────────────────────────────────────────────

fn read_session(db: &StateDb, session_id: &str) -> String {
    let Some(meta) = db.get_session_meta(session_id) else {
        return tool_error(&format!("session_id not found: {session_id}"));
    };
    let rows = match db.get_messages_with_ids(session_id) {
        Ok(r) => r,
        Err(e) => return tool_error(&format!("failed to load session: {e}")),
    };
    let shaped: Vec<Value> = rows
        .iter()
        .map(|(rowid, m)| shape_message(*rowid, m, None, Some(READ_MAX_CONTENT)))
        .collect();
    const HEAD: usize = 20;
    const TAIL: usize = 10;
    let total = shaped.len();
    let truncated = total > HEAD + TAIL;

    let mut payload = Map::new();
    payload.insert("mode".into(), json!("read"));
    payload.insert("session_id".into(), json!(session_id));
    payload.insert("link".into(), json!(session_link(session_id)));
    payload.insert("session_meta".into(), session_meta_block(&meta));
    payload.insert("message_count".into(), json!(total));
    payload.insert("truncated".into(), json!(truncated));
    if truncated {
        // Upstream keeps head + tail in original order (head first, then tail ascending).
        let mut msgs: Vec<Value> = shaped.iter().take(HEAD).cloned().collect();
        msgs.extend(shaped.iter().skip(total - TAIL).cloned());
        payload.insert("messages".into(), Value::Array(msgs));
        payload.insert(
            "message".to_string(),
            json!(format!("Session has {total} messages; showing first {HEAD} + last {TAIL}. Pass around_message_id (any id above) to scroll the middle.")),
        );
    } else {
        payload.insert("messages".into(), Value::Array(shaped));
    }
    ok_payload(payload)
}

// ── Browse shape (upstream `_list_recent_sessions`) ───────────────────────────────────────────

fn list_recent_sessions(db: &StateDb, limit: i64, current_session_id: Option<&str>) -> String {
    let hidden_sources: Vec<String> = HIDDEN_SESSION_SOURCES
        .iter()
        .map(|s| s.to_string())
        .collect();
    // Extra so we can skip current / compression roots.
    let sessions = db.list_recent_sessions_bounded(limit + 15, &hidden_sources);

    let (current_root, has_compression_hop) = match current_session_id {
        Some(sid) => resolve_to_parent(db, sid),
        None => (String::new(), false),
    };
    // Compression continuation: the root was summarised into the live child, so hide it.
    let mut hidden: HashSet<String> = HashSet::new();
    if let Some(sid) = current_session_id {
        hidden.insert(sid.to_string());
    }
    if has_compression_hop && !current_root.is_empty() {
        hidden.insert(current_root);
    }

    let results: Vec<Value> = sessions
        .iter()
        .filter(|s| !hidden.contains(&s.id))
        .take(limit as usize)
        .map(|s| {
            json!({
                "session_id": s.id,
                "link": session_link(&s.id),
                "title": s.title,
                "source": s.source,
                "started_at": s.started_at,
                "last_active": s.last_active,
                "message_count": s.message_count,
                "preview": s.preview,
            })
        })
        .collect();

    let mut payload = Map::new();
    payload.insert("mode".into(), json!("browse"));
    payload.insert("results".into(), Value::Array(results.clone()));
    payload.insert("count".into(), json!(results.len()));
    payload.insert(
        "message".to_string(),
        json!(format!(
            "Showing {} most recent sessions. Pass a query= to search, or session_id+around_message_id to scroll.",
            results.len()
        )),
    );
    ok_payload(payload)
}

// ── Scroll shape (upstream `_scroll`) ─────────────────────────────────────────────────────────

fn clamp_int(value: Option<&Value>, default: i64, lo: i64, hi: i64) -> i64 {
    let v = value.and_then(Value::as_i64).unwrap_or(default);
    v.clamp(lo, hi)
}

/// Upstream `_anchor_in_live_context`: true when the scroll anchor is still in the caller's
/// active context (reject). The fork has no `compacted` column — deviation.
fn anchor_in_live_context(
    db: &StateDb,
    anchor_state: Option<(&str, bool)>,
    anchor_sid: &str,
    current_session_id: &str,
) -> bool {
    if !same_lineage(db, anchor_sid, current_session_id) {
        return false;
    }
    let active_zero = anchor_state.map(|(_, active)| !active).unwrap_or(false);
    active_zero || !session_left_live_context(db, anchor_sid)
}

fn scroll(
    db: &StateDb,
    session_id: &str,
    around_message_id_raw: Option<&Value>,
    window_raw: Option<&Value>,
    current_session_id: Option<&str>,
) -> String {
    let Some(around_message_id) = around_message_id_raw.and_then(Value::as_i64).or_else(|| {
        around_message_id_raw
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse::<i64>().ok())
    }) else {
        return tool_error("scroll requires integer around_message_id");
    };
    let window = clamp_int(window_raw, 5, 1, 20);

    // Locate the anchor BEFORE the current-lineage guard.
    let anchor_state = db.get_message_storage_state(around_message_id);
    let owning = anchor_state.as_ref().map(|(sid, _)| sid.clone());
    if let Some(cur) = current_session_id
        && anchor_in_live_context(
            db,
            anchor_state.as_ref().map(|(s, a)| (s.as_str(), *a)),
            owning.as_deref().unwrap_or(session_id),
            cur,
        )
    {
        return tool_error(
            "scroll rejected: anchor lives in the current session lineage (already in your active context)",
        );
    }

    let Some(mut session_meta) = db.get_session_meta(session_id) else {
        return tool_error(&format!("session_id not found: {session_id}"));
    };

    let mut view = match db.get_messages_around(session_id, around_message_id, window as usize) {
        Ok(v) => v,
        Err(e) => return tool_error(&format!("failed to load messages: {e}")),
    };
    let mut session_id_owned = session_id.to_string();
    let mut extra = Map::new();

    if view.window.is_empty()
        && let Some(owning_sid) = &owning
        && owning_sid != session_id
        && same_lineage(db, session_id, owning_sid)
    {
        // Lineage rebind: the caller paired a parent session_id with a message id
        // living in a descendant — serve the owner's window transparently.
        if let Ok(rebind_view) =
            db.get_messages_around(owning_sid, around_message_id, window as usize)
            && !rebind_view.window.is_empty()
        {
            extra.insert(
                            "warning".into(),
                            json!(format!("around_message_id {around_message_id} lives in {owning_sid} (child of {session_id_owned}); rebound transparently")),
                        );
            view = rebind_view;
            session_id_owned = owning_sid.clone();
            if let Some(m) = db.get_session_meta(owning_sid) {
                session_meta = m;
            }
        }
    }

    if view.window.is_empty() {
        return tool_error(&format!(
            "around_message_id {around_message_id} not in session_id {session_id_owned}"
        ));
    }

    let messages: Vec<Value> = view
        .window
        .iter()
        .map(|(rowid, m)| shape_message(*rowid, m, Some(around_message_id), None))
        .collect();

    let mut payload = Map::new();
    payload.insert("mode".into(), json!("scroll"));
    payload.insert("session_id".into(), json!(session_id_owned));
    payload.insert("around_message_id".into(), json!(around_message_id));
    payload.insert("session_meta".into(), session_meta_block(&session_meta));
    payload.insert("window".into(), json!(window));
    payload.insert("messages".into(), Value::Array(messages));
    payload.insert("messages_before".into(), json!(view.messages_before));
    payload.insert("messages_after".into(), json!(view.messages_after));
    payload.insert(
        "hint".to_string(),
        json!("Scroll forward: re-call with around_message_id = the LAST message's id; backward: the FIRST message's id (the boundary message repeats as an orientation marker). messages_before/messages_after < window means you've hit that end of the session."),
    );
    for (k, v) in extra {
        payload.insert(k, v);
    }
    ok_payload(payload)
}

// ── Dispatch (upstream `_dispatch` + `session_search`) ───────────────────────────────────────

fn dispatch(db: &StateDb, args: &Value, current_session_id: Option<&str>) -> String {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::to_string);
    let role_filter = args
        .get("role_filter")
        .and_then(Value::as_str)
        .map(str::to_string);
    let limit_raw = args.get("limit");
    let session_id_arg = args
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim);
    let around_message_id = args.get("around_message_id");
    let window_raw = args.get("window");
    let sort = args.get("sort").and_then(Value::as_str).map(str::to_string);
    // `profile` is accepted for schema compatibility but ignored (single state root — deviation).
    let detail = args
        .get("detail")
        .and_then(Value::as_str)
        .map(str::to_string);
    let after = args.get("after").and_then(Value::as_str);
    let before = args.get("before").and_then(Value::as_str);
    let exclude_session_ids = normalize_exclude_session_ids(args.get("exclude_session_ids"));

    // A raw `@session:<profile>/<id>` link as session_id: ids never contain "/", so split on it.
    let (session_id, _embedded_profile) = match session_id_arg {
        Some(sid) if sid.contains('/') => {
            let (emb_profile, emb_id) = sid.split_once('/').unwrap_or(("", ""));
            (Some(emb_id), Some(emb_profile.to_string()))
        }
        other => (other.filter(|s| !s.is_empty()), None),
    };

    if let Some(sid) = session_id {
        if around_message_id.is_some() {
            return scroll(db, sid, around_message_id, window_raw, current_session_id);
        }
        return read_session(db, sid);
    }

    let limit = clamp_int(limit_raw, 3, 1, 10);
    match query.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        None => list_recent_sessions(db, limit, current_session_id),
        Some(q) => {
            let sort_norm = sort.as_deref().map(str::trim).map(str::to_lowercase);
            let (after_ts, before_ts) = match (parse_iso_bound(after), parse_iso_bound(before)) {
                (Ok(a), Ok(b)) => (a, b),
                (_, Err(e)) | (Err(e), _) => return tool_error(&e),
            };
            let role_filter_vec: Option<Vec<String>> = role_filter
                .as_deref()
                .map(|rf| {
                    rf.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .filter(|v: &Vec<String>| !v.is_empty());
            discover(
                db,
                q,
                role_filter_vec,
                limit,
                sort_norm
                    .as_deref()
                    .filter(|s| *s == "newest" || *s == "oldest"),
                if detail.as_deref().map(str::trim).map(str::to_lowercase) == Some("full".into()) {
                    "full"
                } else {
                    "adaptive"
                },
                current_session_id,
                after_ts,
                before_ts,
                &exclude_session_ids,
            )
        }
    }
}

/// Tool entry point: `session_search` over the fork's state DB.
pub fn run_session_search(db: &StateDb, args: &Value, current_session_id: Option<&str>) -> String {
    dispatch(db, args, current_session_id)
}

// ── Tests (mock state: in-memory SQLite fixture) ──────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_state::StateDb;
    use hermes_types::{Message, Role};

    fn mk_msg(role: Role, content: &str) -> Message {
        Message {
            id: uuid::Uuid::new_v4().to_string(),
            role,
            content: Some(content.to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        }
    }

    /// Seed two sessions with distinct vocabulary; returns (db, anchor rowid in s1).
    fn fixture() -> (StateDb, i64) {
        let db = StateDb::open_in_memory().expect("in-memory DB");
        db.create_session("ss_s1", "test", None).unwrap();
        db.create_session("ss_s2", "test", None).unwrap();

        db.append_message(
            "ss_s1",
            &mk_msg(Role::User, "Wie konfiguriere ich den Docker Compose Stack?"),
        )
        .unwrap();
        let anchor = db
            .append_message(
                "ss_s1",
                &Message {
                    id: uuid::Uuid::new_v4().to_string(),
                    role: Role::Assistant,
                    content: Some("Du nutzt docker compose up -d im Projektverzeichnis.".into()),
                    reasoning: None,
                    tool_calls: None,
                    tool_call_id: None,
                    name: Some("terminal".into()),
                    attachments: None,
                    timestamp: chrono::Utc::now(),
                },
            )
            .unwrap();
        db.append_message(
            "ss_s1",
            &Message {
                id: uuid::Uuid::new_v4().to_string(),
                role: Role::Tool,
                content: Some("docker compose version 2.24".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: Some("terminal".into()),
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )
        .unwrap();

        db.append_message(
            "ss_s2",
            &mk_msg(Role::User, "Was ist der Plan für die Datenbankmigration?"),
        )
        .unwrap();
        db.append_message(
            "ss_s2",
            &mk_msg(Role::Assistant, "Migration läuft über Flyway."),
        )
        .unwrap();
        (db, anchor)
    }

    /// Discovery: FTS query returns the right session with upstream result shape + link.
    #[test]
    fn discover_returns_hits_with_upstream_shape() {
        let (db, _anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "query": "docker" }),
            Some("current"),
        ))
        .unwrap();

        assert_eq!(out["success"], true);
        assert_eq!(out["mode"], "discover");
        assert_eq!(out["query"], "docker");
        assert_eq!(out["count"], 1, "only ss_s1 matches 'docker': {out}");
        let hit = &out["results"][0];
        assert_eq!(hit["session_id"], "ss_s1");
        assert_eq!(hit["link"], "@session:ss_s1");
        assert!(hit["match_message_id"].is_i64(), "anchor id present: {hit}");
        assert!(!hit["snippet"].as_str().unwrap_or("").is_empty());
        // Adaptive detail: top result fully hydrated.
        assert_eq!(hit["detail"], "full");
        let anchor_msg = hit["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m.get("anchor") == Some(&json!(true)))
            .expect("anchored message present");
        assert_eq!(anchor_msg["id"], hit["match_message_id"]);
    }

    /// Role filter: tool-only search finds the tool output, not user/assistant text.
    #[test]
    fn discover_role_filter_tool_only() {
        let (db, _anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "query": "compose version", "role_filter": "tool" }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], true);
        assert_eq!(out["count"], 1, "{out}");
        assert_eq!(out["results"][0]["session_id"], "ss_s1");
    }

    /// Empty discovery: success=true with the upstream guidance message.
    #[test]
    fn discover_empty_result_shape() {
        let (db, _anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "query": "quantum entanglement" }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], true);
        assert_eq!(out["mode"], "discover");
        assert_eq!(out["count"], 0);
        let msg = out["message"].as_str().unwrap_or("");
        assert!(msg.contains("FTS5 ANDs all terms"), "{msg}");
    }

    /// Scroll: window centered on the anchor with upstream shape + counts.
    #[test]
    fn scroll_window_shape() {
        let (db, anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "session_id": "ss_s1", "around_message_id": anchor, "window": 1 }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], true);
        assert_eq!(out["mode"], "scroll");
        assert_eq!(out["session_id"], "ss_s1");
        assert_eq!(out["around_message_id"], anchor);
        let msgs = out["messages"].as_array().unwrap();
        // window=1 → up to 1 before (incl. anchor) + 1 after = at most 3 messages.
        assert!(!msgs.is_empty() && msgs.len() <= 3, "{:?}", msgs);
        assert!(
            msgs.iter().any(|m| m.get("anchor") == Some(&json!(true))),
            "anchor flagged: {out}"
        );
        // ss_s1 has 3 messages; anchor is the middle one.
        assert_eq!(out["messages_before"], 1);
        assert_eq!(out["messages_after"], 1);
    }

    /// Scroll error paths: non-integer anchor + unknown session.
    #[test]
    fn scroll_error_paths() {
        let (db, _anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "session_id": "ss_s1", "around_message_id": "abc" }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], false);
        assert_eq!(out["error"], "scroll requires integer around_message_id");

        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "session_id": "nope", "around_message_id": 1 }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], false);
        assert_eq!(out["error"], "session_id not found: nope");

        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "session_id": "ss_s1", "around_message_id": 999_999 }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], false);
        assert_eq!(
            out["error"],
            "around_message_id 999999 not in session_id ss_s1"
        );
    }

    /// Read shape: whole small session, upstream result keys.
    #[test]
    fn read_shape_whole_session() {
        let (db, _anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "session_id": "ss_s2" }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], true);
        assert_eq!(out["mode"], "read");
        assert_eq!(out["message_count"], 2);
        assert_eq!(out["truncated"], false);
        let msgs = out["messages"].as_array().unwrap();
        assert!(msgs.iter().any(|m| {
            m["content"]
                .as_str()
                .is_some_and(|c| c.contains("Migration läuft über Flyway"))
        }));
    }

    /// Browse shape: recent sessions with metadata + upstream message text.
    #[test]
    fn browse_shape_lists_recent_sessions() {
        let (db, _anchor) = fixture();
        let out: Value =
            serde_json::from_str(&run_session_search(&db, &json!({}), Some("current"))).unwrap();
        assert_eq!(out["success"], true);
        assert_eq!(out["mode"], "browse");
        let results = out["results"].as_array().unwrap();
        let ids: Vec<&str> = results
            .iter()
            .filter_map(|r| r["session_id"].as_str())
            .collect();
        assert!(ids.contains(&"ss_s1") && ids.contains(&"ss_s2"), "{out}");
        assert_eq!(out["count"], 2);
        let msg = out["message"].as_str().unwrap_or("");
        assert!(msg.starts_with("Showing 2 most recent sessions."), "{msg}");
    }

    /// Current-lineage guard: scrolling an anchor of the CURRENT session is rejected.
    #[test]
    fn scroll_rejects_current_session_anchor() {
        let (db, _anchor) = fixture();
        // Add a message to "current" and try to scroll it.
        db.create_session("current", "test", None).unwrap();
        let mid = db
            .append_message("current", &mk_msg(Role::User, "hello there"))
            .unwrap();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "session_id": "current", "around_message_id": mid }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], false);
        assert_eq!(
            out["error"],
            "scroll rejected: anchor lives in the current session lineage (already in your active context)"
        );
    }

    /// Invalid time bound: exact upstream error string.
    #[test]
    fn invalid_time_bound_error() {
        let (db, _anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "query": "docker", "after": "yesterday-ish" }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], false);
        let err = out["error"].as_str().unwrap_or("");
        assert!(
            err.starts_with("invalid time bound: 'yesterday-ish'"),
            "{err}"
        );
    }

    /// exclude_session_ids hides the named session and its lineage.
    #[test]
    fn exclude_session_ids_hides_lineage() {
        let (db, _anchor) = fixture();
        let out: Value = serde_json::from_str(&run_session_search(
            &db,
            &json!({ "query": "docker", "exclude_session_ids": ["ss_s1"] }),
            Some("current"),
        ))
        .unwrap();
        assert_eq!(out["success"], true);
        let ids: Vec<&str> = out["results"]
            .as_array()
            .map(|r| r.iter().filter_map(|e| e["session_id"].as_str()).collect())
            .unwrap_or_default();
        assert!(!ids.contains(&"ss_s1"), "{out}");
    }
}
