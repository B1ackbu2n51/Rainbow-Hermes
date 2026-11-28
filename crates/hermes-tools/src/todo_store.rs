//! WP-1.2: Todo tool — verbatim port of upstream `tools/todo_tool.py` (336 lines).
//!
//! Upstream semantics mirrored 1:1:
//! - One list per session; items are `{id, content, status, parent?}`; list position is priority.
//! - `write(todos)` replaces the whole list, `merge=true` updates by id / appends new items.
//! - A rejected write (empty content) leaves the previous list untouched and bumps no revision.
//! - Caps: 4000 chars per item content (head kept + truncation marker), 256 items total.
//! - `format_for_injection` renders only pending/in_progress items (plus parents with active
//!   descendants) under the stable compression header.
//!
//! Deviation from upstream, documented: upstream keeps state in memory on the AIAgent (no
//! persistence). Per the WP-1.2 brief this port persists per-session JSON files under the
//! state root (`<state_root>/todos/<session>.json`) so state survives across store instances.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Upstream `VALID_STATUSES`.
pub const VALID_STATUSES: [&str; 4] = ["pending", "in_progress", "completed", "cancelled"];
/// Upstream `MAX_TODO_CONTENT_CHARS`.
pub const MAX_TODO_CONTENT_CHARS: usize = 4000;
/// Upstream `MAX_TODO_ITEMS`.
pub const MAX_TODO_ITEMS: usize = 256;
/// Upstream `_TRUNCATION_MARKER`.
const TRUNCATION_MARKER: &str = "… [truncated]";
/// Upstream `TODO_INJECTION_HEADER` (stable key for the context compressor).
pub const TODO_INJECTION_HEADER: &str =
    "[Your active task list was preserved across context compression]";
/// Upstream `_STATUS_MARKERS`.
const STATUS_MARKERS: [&str; 4] = ["[x]", "[>]", "[ ]", "[~]"]; // completed, in_progress, pending, cancelled
/// Upstream `_ACTIVE_STATUSES`.
const ACTIVE_STATUSES: [&str; 2] = ["pending", "in_progress"];

fn status_marker(status: &str) -> &'static str {
    match status {
        "completed" => STATUS_MARKERS[0],
        "in_progress" => STATUS_MARKERS[1],
        "pending" => STATUS_MARKERS[2],
        _ => "[~]",
    }
}

/// One todo item (upstream `{id, content, status, parent?}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TodoItem {
    pub id: String,
    pub content: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// In-memory todo list with a monotonic revision (upstream `TodoStore`).
#[derive(Debug, Clone)]
pub struct TodoStore {
    items: Vec<TodoItem>,
    revision: u64,
}

impl Default for TodoStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TodoStore {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            revision: 0,
        }
    }

    /// Validate, dedupe and order a whole new list (replace / restore).
    fn fresh_items(todos: &[Value]) -> Result<Vec<TodoItem>, String> {
        let deduped = Self::dedupe_by_id(todos);
        let validated: Vec<TodoItem> = deduped
            .iter()
            .map(Self::validate)
            .collect::<Result<_, _>>()?;
        Ok(Self::normalize_order(validated))
    }

    /// Replace the list (default) or merge by id; returns the full list after writing.
    /// An invalid item rejects the whole write, leaving the previous list untouched.
    pub fn write(&mut self, todos: &[Value], merge: bool) -> Result<Vec<TodoItem>, String> {
        let before = self.read();
        let next = if merge {
            self.merged(todos)?
        } else {
            Self::fresh_items(todos)?
        };
        // Commit only on success (upstream restores `before` and re-raises).
        let mut items: Vec<TodoItem> = next.into_iter().take(MAX_TODO_ITEMS).collect();
        Self::sanitize_parents(&mut items);
        if items != before {
            self.revision += 1;
        }
        self.items = items;
        Ok(self.read())
    }

    /// Update existing items only in the fields provided; append new ones (validated).
    fn merged(&self, todos: &[Value]) -> Result<Vec<TodoItem>, String> {
        let mut existing: HashMap<String, TodoItem> = self
            .items
            .iter()
            .map(|i| (i.id.clone(), i.clone()))
            .collect();
        // New items are appended in the order they appear in `todos` (upstream appends to the list).
        let mut appended: Vec<TodoItem> = Vec::new();
        for t in Self::dedupe_by_id(todos) {
            let item_id = t
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if item_id.is_empty() {
                continue; // can't merge without an id
            }
            match existing.get_mut(&item_id) {
                None => {
                    let validated = Self::validate(&t)?;
                    appended.push(validated.clone());
                    existing.insert(validated.id.clone(), validated);
                }
                Some(cur) => {
                    if let Some(content) = t.get("content").and_then(Value::as_str)
                        && !content.trim().is_empty()
                    {
                        cur.content = cap_content(content.trim());
                    }
                    if let Some(status) = t.get("status").and_then(Value::as_str) {
                        let s = status.trim().to_lowercase();
                        if VALID_STATUSES.contains(&s.as_str()) {
                            cur.status = s;
                        }
                    }
                    // `"parent" in t` — key presence (even null) clears/sets the parent.
                    if let Some(obj) = t.as_object()
                        && obj.contains_key("parent")
                    {
                        let parent = t
                            .get("parent")
                            .map(|v| v.as_str().unwrap_or("").trim().to_string())
                            .filter(|s| !s.is_empty());
                        cur.parent = parent;
                    }
                }
            }
        }
        // Rebuild preserving original order for existing items (first occurrence wins), then
        // the appended new items in their authored order.
        let mut rebuilt: Vec<TodoItem> = self
            .items
            .iter()
            .map(|item| {
                existing
                    .get(&item.id)
                    .cloned()
                    .unwrap_or_else(|| item.clone())
            })
            .collect();
        rebuilt.extend(appended);
        Ok(Self::normalize_order(rebuilt))
    }

    /// A copy of the current list.
    pub fn read(&self) -> Vec<TodoItem> {
        self.items.clone()
    }

    pub fn has_items(&self) -> bool {
        !self.items.is_empty()
    }

    /// Full state clients can reconcile atomically: `{todos, revision}`.
    pub fn snapshot(&self) -> Value {
        json!({ "todos": self.read(), "revision": self.revision })
    }

    /// Restore a trusted snapshot without manufacturing a new revision.
    pub fn restore(&mut self, todos: &[Value], revision: Option<i64>) -> Vec<TodoItem> {
        let items = Self::fresh_items(todos)
            .unwrap_or_default()
            .into_iter()
            .take(MAX_TODO_ITEMS)
            .collect();
        self.revision = revision.filter(|r| *r >= 0).unwrap_or(0) as u64;
        self.items = items;
        self.read()
    }

    /// Render the list for post-compression injection, or None if nothing active. Only
    /// pending/in_progress items are injected — finished ones make the model re-do work after
    /// compression. A parent is kept (with its real status marker) when any descendant is
    /// active so subtasks keep context.
    pub fn format_for_injection(&self) -> Option<String> {
        if self.items.is_empty() {
            return None;
        }
        let mut children: HashMap<&str, Vec<&TodoItem>> = HashMap::new();
        for item in &self.items {
            if let Some(parent) = &item.parent {
                children.entry(parent).or_default().push(item);
            }
        }

        fn render(
            item: &TodoItem,
            depth: usize,
            out: &mut Vec<String>,
            children: &HashMap<&str, Vec<&TodoItem>>,
        ) -> bool {
            let mut kid_lines: Vec<String> = Vec::new();
            let mut has_active_kid = false;
            for kid in children.get(item.id.as_str()).into_iter().flatten() {
                has_active_kid |= render(kid, depth + 1, &mut kid_lines, children);
            }
            let keep = ACTIVE_STATUSES.contains(&item.status.as_str()) || has_active_kid;
            if keep {
                out.push(format!(
                    "{}- {} {}. {} ({})",
                    "  ".repeat(depth),
                    status_marker(&item.status),
                    item.id,
                    item.content,
                    item.status
                ));
                out.extend(kid_lines);
            }
            keep
        }

        let mut lines = vec![TODO_INJECTION_HEADER.to_string()];
        for item in &self.items {
            if item.parent.is_none() {
                render(item, 0, &mut lines, &children);
            }
        }
        (lines.len() > 1).then(|| lines.join("\n"))
    }

    /// Normalize one item to `{id, content, status, parent?}` (placeholders when missing).
    fn validate(item: &Value) -> Result<TodoItem, String> {
        let obj = match item.as_object() {
            Some(o) => o,
            None => {
                return Ok(TodoItem {
                    id: "?".to_string(),
                    content: "(invalid item)".to_string(),
                    status: "pending".to_string(),
                    parent: None,
                });
            }
        };
        let item_id = obj
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let item_id = if item_id.is_empty() {
            "?".to_string()
        } else {
            item_id
        };
        let content = obj
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if content.is_empty() {
            return Err(format!(
                "Todo item '{item_id}' has empty or missing content. Each item must have a non-empty description."
            ));
        }
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending")
            .trim()
            .to_lowercase();
        let mut result = TodoItem {
            id: item_id.clone(),
            content: cap_content(&content),
            status: if VALID_STATUSES.contains(&status.as_str()) {
                status
            } else {
                "pending".to_string()
            },
            parent: None,
        };
        let parent = obj
            .get("parent")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if !parent.is_empty() && parent != item_id {
            result.parent = Some(parent);
        }
        Ok(result)
    }

    /// Drop dangling parent refs and break cycles in place (such items become roots).
    fn sanitize_parents(items: &mut [TodoItem]) {
        // Pass 1: drop dangling parent refs.
        let ids: HashSet<String> = items.iter().map(|i| i.id.clone()).collect();
        for item in items.iter_mut() {
            if let Some(parent) = &item.parent
                && !ids.contains(parent.as_str())
            {
                item.parent = None;
            }
        }
        // Pass 2: break cycles (walk the id→parent graph via cloned pairs).
        let graph: Vec<(String, Option<String>)> = items
            .iter()
            .map(|i| (i.id.clone(), i.parent.clone()))
            .collect();
        for item in items.iter_mut() {
            let mut seen: HashSet<String> = [item.id.clone()].into_iter().collect();
            let mut node_id = item.id.clone();
            loop {
                let parent = graph
                    .iter()
                    .find(|(id, _)| *id == node_id)
                    .and_then(|(_, p)| p.clone());
                let Some(parent) = parent else { break };
                if seen.contains(&parent) {
                    item.parent = None;
                    break;
                }
                seen.insert(parent.clone());
                node_id = parent;
            }
        }
    }

    /// Collapse duplicate ids, keeping the last occurrence in its position.
    fn dedupe_by_id(todos: &[Value]) -> Vec<Value> {
        let mut last_index: HashMap<String, usize> = HashMap::new();
        for (i, item) in todos.iter().enumerate() {
            let key = if let Some(obj) = item.as_object() {
                obj.get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            } else {
                format!("__invalid_{i}")
            };
            last_index.insert(if key.is_empty() { "?".to_string() } else { key }, i);
        }
        let mut indices: Vec<usize> = last_index.values().copied().collect();
        indices.sort_unstable();
        indices.into_iter().map(|i| todos[i].clone()).collect()
    }

    /// Lift the in_progress step ahead of any earlier pending placeholder. Nested lists keep
    /// authored order — reordering would tear a subtask from its siblings.
    fn normalize_order(items: Vec<TodoItem>) -> Vec<TodoItem> {
        let statuses: Vec<&str> = items.iter().map(|i| i.status.as_str()).collect();
        if items.iter().any(|i| i.parent.is_some()) || !statuses.contains(&"in_progress") {
            return items;
        }
        let active_index = match statuses.iter().position(|s| *s == "in_progress") {
            Some(i) => i,
            None => return items,
        };
        if !statuses[..active_index].contains(&"pending") {
            return items;
        }
        let pending_index = match statuses.iter().position(|s| *s == "pending") {
            Some(i) => i,
            None => return items,
        };
        let mut normalized = items.clone();
        let item = normalized.remove(active_index);
        normalized.insert(pending_index, item);
        normalized
    }
}

/// Truncate to MAX_TODO_CONTENT_CHARS keeping the head (the actionable part) + marker.
fn cap_content(content: &str) -> String {
    if content.chars().count() > MAX_TODO_CONTENT_CHARS {
        let keep = MAX_TODO_CONTENT_CHARS - TRUNCATION_MARKER.chars().count();
        let head: String = content.chars().take(keep).collect();
        format!("{head}{TRUNCATION_MARKER}")
    } else {
        content.to_string()
    }
}

/// Python-style type name for the `todos must be a list, got <type>` error.
fn py_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// Upstream `tool_error`: `{"error": "<message>"}`.
pub fn tool_error(message: &str) -> String {
    json!({ "error": message }).to_string()
}

/// The `todo_list` tool (upstream `todo_tool`): write `todos` (replace, or merge by id) or read
/// when absent → list + summary JSON. Every call returns the full current list.
pub fn run_todo_list(args: &Value, store: Option<&mut TodoStore>) -> String {
    let store = match store {
        Some(s) => s,
        None => return tool_error("TodoStore not initialized"),
    };
    let merge = args.get("merge").and_then(Value::as_bool).unwrap_or(false);
    let items: Vec<TodoItem> = match args.get("todos") {
        None | Some(Value::Null) => store.read(),
        Some(todos) if todos.is_array() => match store.write(todos.as_array().unwrap(), merge) {
            Ok(items) => items,
            Err(e) => return tool_error(&e),
        },
        Some(other) => {
            return tool_error(&format!(
                "todos must be a list, got {}",
                py_type_name(other)
            ));
        }
    };

    let mut summary = serde_json::Map::new();
    summary.insert("total".to_string(), json!(items.len()));
    for status in VALID_STATUSES {
        summary.insert(
            status.to_string(),
            json!(items.iter().filter(|i| i.status == status).count()),
        );
    }
    json!({
        "todos": items,
        "revision": store.snapshot()["revision"],
        "summary": Value::Object(summary),
    })
    .to_string()
}

/// Upstream `todo_tool` entry point against the per-session JSON store (WP-1.2 storage choice):
/// no/empty `todos` reads the current list; a list writes (replace or merge) and persists.
pub fn run_todo_list_file(args: &Value, file: &mut TodoFileStore) -> String {
    let merge = args.get("merge").and_then(Value::as_bool).unwrap_or(false);
    match args.get("todos") {
        None | Some(Value::Null) => file.read_result(),
        Some(todos) if todos.is_array() => {
            match file.write_and_save(todos.as_array().unwrap(), merge) {
                Ok(s) => s,
                Err(e) => tool_error(&e),
            }
        }
        Some(other) => tool_error(&format!(
            "todos must be a list, got {}",
            py_type_name(other)
        )),
    }
}

/// Sanitize a session id for use as a file name (upstream has no persistence; this is the
/// WP-1.2 storage choice: JSON under the state root keyed by session id).
pub fn sanitize_session_id(session_id: &str) -> String {
    let s: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "_".to_string() } else { s }
}

/// Per-session todo persistence: `<root>/todos/<session>.json` holding `{todos, revision}`.
pub struct TodoFileStore {
    path: PathBuf,
    store: TodoStore,
}

impl TodoFileStore {
    /// Open (or start fresh) the todo state for one session under `root`.
    pub fn open(root: &Path, session_id: &str) -> Self {
        let path = root
            .join("todos")
            .join(format!("{}.json", sanitize_session_id(session_id)));
        let mut store = TodoStore::new();
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
        {
            let todos = v.get("todos").cloned().unwrap_or_else(|| json!([]));
            let revision = v.get("revision").and_then(Value::as_i64);
            store.restore(todos.as_array().unwrap(), revision);
        }
        Self { path, store }
    }

    /// Persist the current state (called after every write/restore).
    pub fn save(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, self.store.snapshot().to_string())?;
        std::fs::rename(&tmp, &self.path)
    }

    pub fn read(&self) -> Vec<TodoItem> {
        self.store.read()
    }

    /// Write (replace or merge) and persist; returns the upstream tool result JSON.
    pub fn write_and_save(&mut self, todos: &[Value], merge: bool) -> Result<String, String> {
        let items = self.store.write(todos, merge)?;
        self.save()
            .map_err(|e| format!("failed to persist todo state: {e}"))?;
        Ok(json!({
            "todos": items,
            "revision": self.store.snapshot()["revision"],
            "summary": summary_of(&items),
        })
        .to_string())
    }

    /// Read the current list as the upstream tool result JSON.
    pub fn read_result(&self) -> String {
        let items = self.store.read();
        json!({
            "todos": items,
            "revision": self.store.snapshot()["revision"],
            "summary": summary_of(&items),
        })
        .to_string()
    }

    pub fn store(&self) -> &TodoStore {
        &self.store
    }
}

fn summary_of(items: &[TodoItem]) -> Value {
    let mut summary = serde_json::Map::new();
    summary.insert("total".to_string(), json!(items.len()));
    for status in VALID_STATUSES {
        summary.insert(
            status.to_string(),
            json!(items.iter().filter(|i| i.status == status).count()),
        );
    }
    Value::Object(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, content: &str, status: &str) -> Value {
        json!({ "id": id, "content": content, "status": status })
    }

    /// add/update/remove/list roundtrip through the tool entry point.
    #[test]
    fn todo_roundtrip_add_update_remove_list() {
        let mut store = TodoStore::new();
        // Write (replace) a fresh plan:
        let out = run_todo_list(
            &json!({ "todos": [item("1", "Plan phase A", "in_progress"), item("2", "Implement", "pending")] }),
            Some(&mut store),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!(v["revision"], 1);

        // Merge-update status of item 1 and append a subtask under it:
        let out = run_todo_list(
            &json!({ "todos": [ { "id": "1", "status": "completed" }, { "id": "3", "content": "Subtask", "status": "pending", "parent": "2" } ], "merge": true }),
            Some(&mut store),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["summary"]["total"], 3);
        assert_eq!(v["revision"], 2);
        let by_id: HashMap<String, Value> = v["todos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| (t["id"].as_str().unwrap().to_string(), t.clone()))
            .collect();
        assert_eq!(by_id["1"]["status"], "completed");
        assert_eq!(by_id["3"]["parent"], "2");

        // Read with no parameters returns the full list:
        let out = run_todo_list(&json!({}), Some(&mut store));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["todos"].as_array().unwrap().len(), 3);

        // Replace with a single cancelled item (acts as remove-all):
        let out = run_todo_list(
            &json!({ "todos": [item("9", "Done deal", "cancelled")] }),
            Some(&mut store),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["summary"]["total"], 1);
        assert_eq!(v["summary"]["cancelled"], 1);
    }

    /// Persistence across two store instances (same root, same session id).
    #[test]
    fn todo_persists_across_store_instances() {
        let dir = std::env::temp_dir().join(format!("hermes_wp12_todo_{}", uuid::Uuid::new_v4()));
        let sid = "sess-abc/123"; // needs sanitizing for the file name

        let mut a = TodoFileStore::open(&dir, sid);
        a.write_and_save(
            &[
                item("1", "First task", "pending"),
                item("2", "Second task", "in_progress"),
            ],
            false,
        )
        .unwrap();

        // A second instance (simulating a new process/session) sees the same state:
        let b = TodoFileStore::open(&dir, sid);
        assert_eq!(b.read().len(), 2);
        let v: Value = serde_json::from_str(&b.read_result()).unwrap();
        assert_eq!(v["revision"], 1);
        // Upstream `_normalize_order` lifts the in_progress step ahead of earlier pending items.
        assert_eq!(v["todos"][0]["id"], "2");

        // And writes from the second instance are visible to a third:
        let mut c = TodoFileStore::open(&dir, sid);
        c.write_and_save(&[json!({ "id": "2", "status": "completed" })], true)
            .unwrap();
        let d = TodoFileStore::open(&dir, sid);
        assert_eq!(d.read().get(0).unwrap().status, "completed");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Invalid input error paths: non-list todos and empty content (write rejected, list untouched).
    #[test]
    fn todo_invalid_input_error_paths() {
        let mut store = TodoStore::new();
        run_todo_list(
            &json!({ "todos": [item("1", "Keep me", "pending")] }),
            Some(&mut store),
        );

        // Non-list todos → typed error, list untouched:
        let out = run_todo_list(&json!({ "todos": { "id": "x" } }), Some(&mut store));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["error"], "todos must be a list, got dict");
        assert_eq!(store.read().len(), 1);

        // Empty content → ValueError text; the rejected write leaves the previous list intact:
        let out = run_todo_list(
            &json!({ "todos": [item("2", "", "pending")] }),
            Some(&mut store),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("has empty or missing content"),
            "{v}"
        );
        assert_eq!(
            store.read(),
            vec![TodoItem {
                id: "1".into(),
                content: "Keep me".into(),
                status: "pending".into(),
                parent: None
            }]
        );

        // No store at all → initialization error:
        let out = run_todo_list(&json!({}), None);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["error"],
            "TodoStore not initialized"
        );
    }

    /// normalize_order lifts in_progress ahead of an earlier pending placeholder.
    #[test]
    fn todo_normalize_order_lifts_in_progress() {
        let items = vec![
            json!({ "id": "1", "content": "a", "status": "pending" }),
            json!({ "id": "2", "content": "b", "status": "in_progress" }),
            json!({ "id": "3", "content": "c", "status": "pending" }),
        ];
        let mut store = TodoStore::new();
        store.write(&items, false).unwrap();
        assert_eq!(store.read()[0].id, "2");
        assert_eq!(store.read()[1].id, "1");

        // Nested lists keep authored order:
        let nested = vec![
            json!({ "id": "1", "content": "a", "status": "pending" }),
            json!({ "id": "2", "content": "b", "status": "in_progress", "parent": "1" }),
        ];
        let mut store = TodoStore::new();
        store.write(&nested, false).unwrap();
        assert_eq!(store.read()[0].id, "1");
    }

    /// format_for_injection: only active items (plus parents with active kids) under the header.
    #[test]
    fn todo_format_for_injection_only_active() {
        let mut store = TodoStore::new();
        store
            .write(
                &[
                    item("1", "Done thing", "completed"),
                    json!({ "id": "2", "content": "Parent", "status": "pending" }),
                    json!({ "id": "3", "content": "Active kid", "status": "in_progress", "parent": "2" }),
                ],
                false,
            )
            .unwrap();
        let text = store.format_for_injection().expect("active items exist");
        assert!(text.starts_with(TODO_INJECTION_HEADER));
        assert!(
            !text.contains("Done thing"),
            "completed items are not injected: {text}"
        );
        assert!(text.contains("[ ] 2. Parent (pending)"));
        assert!(text.contains("[>] 3. Active kid (in_progress)"));

        // All finished → None:
        let mut store = TodoStore::new();
        store.write(&[item("1", "x", "completed")], false).unwrap();
        assert!(store.format_for_injection().is_none());
    }
}
