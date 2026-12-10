//! WP-1.4 — Kanban board & dispatcher (port of the upstream kanban system).
//!
//! Upstream sources (read-only reference):
//! - `plugins/kanban/` + `hermes_cli/kanban_db.py`      → SQLite schema, CRUD, state machine
//! - `hermes_cli/kanban_workflow.py`                    → manual status-move matrix
//! - `hermes_cli/kanban_db_dispatch.py`                 → claim/dispatch semantics (TTL, breaker)
//! - `tools/kanban_tools_schemas.py`                    → 15 tool schemas (byte-frozen upstream)
//! - `cron/jobs.py`                                     → job status state machine semantics
//!
//! Fork deviations (documented):
//! - Board DB lives under the State-Root (`<root>/kanban.db`, boards at
//!   `<root>/kanban/boards/<slug>/kanban.db`) instead of upstream's kanban home;
//!   `RUSTY_HERMES_STATE_ROOT` relocates it for tests (WP-1.2 hook).
//! - No live worker registry: stale claims are reclaimed purely by TTL expiry,
//!   and the dispatcher is a deterministic `dispatch_tick(now)` with an injected
//!   spawn function (no real timers/processes).
//! - The static "kanban" toolset includes `kanban_schedule` because upstream's
//!   live registry registers it under toolset="kanban" even though its static
//!   `_HERMES_CORE_TOOLS` list omits it; the fork has no live registry.

use std::path::{Path, PathBuf};

use anyhow::Result;
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};
use thiserror::Error;

// ── Upstream constants (parity) ───────────────────────────────────────────────

/// Default board slug (upstream `DEFAULT_BOARD`).
pub const DEFAULT_BOARD: &str = "default";
/// Archived is a status value but not a workflow column.
pub const ARCHIVED: &str = "archived";
/// Workflow columns in lane order (upstream `WORKFLOW_COLUMNS`).
pub const WORKFLOW_COLUMNS: [&str; 8] = [
    "triage",
    "todo",
    "scheduled",
    "ready",
    "running",
    "blocked",
    "review",
    "done",
];
/// All valid statuses incl. archived (upstream `VALID_STATUSES`).
pub const VALID_STATUSES: [&str; 9] = [
    "triage",
    "todo",
    "scheduled",
    "ready",
    "running",
    "blocked",
    "review",
    "done",
    ARCHIVED,
];
/// Block kinds accepted by `kanban_block` (upstream `VALID_BLOCK_KINDS`).
pub const VALID_BLOCK_KINDS: [&str; 4] = ["dependency", "needs_input", "capability", "transient"];
/// Re-blocking the same kind this many times escalates to triage.
pub const BLOCK_RECURRENCE_LIMIT: i64 = 2;
/// Consecutive failures before a task is auto-blocked (upstream `DEFAULT_FAILURE_LIMIT`).
pub const DEFAULT_FAILURE_LIMIT: i64 = 2;
/// Default claim TTL in seconds (upstream `DEFAULT_CLAIM_TTL_SECONDS` = 15 min).
pub const DEFAULT_CLAIM_TTL_SECONDS: i64 = 15 * 60;
/// Max attachment size (upstream `KANBAN_ATTACHMENT_MAX_BYTES`, 25 MiB).
pub const KANBAN_ATTACHMENT_MAX_BYTES: usize = 25 * 1024 * 1024;

/// Upstream schema, verbatim from `hermes_cli/kanban_db.py::SCHEMA_SQL` (7 tables + 9 indexes — byte-for-byte parity).
const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS tasks (
    id                   TEXT PRIMARY KEY,
    title                TEXT NOT NULL,
    body                 TEXT,
    assignee             TEXT,
    status               TEXT NOT NULL,
    priority             INTEGER DEFAULT 0,
    created_by           TEXT,
    created_at           INTEGER NOT NULL,
    started_at           INTEGER,
    completed_at         INTEGER,
    workspace_kind       TEXT NOT NULL DEFAULT 'scratch',
    workspace_path       TEXT,
    branch_name          TEXT,
    -- Optional link to a first-class Project (hermes_cli/projects_db). When set,
    -- the task's worktree is anchored under the project's primary repo with a
    -- deterministic branch name instead of a random wt/<task-id> fallback.
    project_id           TEXT,
    claim_lock           TEXT,
    claim_expires        INTEGER,
    tenant               TEXT,
    result               TEXT,
    idempotency_key      TEXT,
    -- Unified consecutive-failure counter. Incremented on spawn
    -- failure, timeout, or crash; reset only on successful completion.
    -- The circuit breaker in _record_task_failure trips when this
    -- exceeds DEFAULT_FAILURE_LIMIT consecutive non-successes.
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    worker_pid           INTEGER,
    -- Restart-stable fingerprint of worker_pid ("<boot/instantiation epoch>|<start time>",
    -- kanban_db_dispatch._process_fingerprint) recorded at spawn: liveness and kills require pid
    -- AND fingerprint to agree, so a PID recycled after a reboot is never read as our worker or
    -- signalled. NULL = legacy row (pre-fingerprint spawn); 'unverified' = capture failed at
    -- spawn (held while live, never signalled). Column keeps its INTEGER affinity for the
    -- start-time-only integer values older rows carry.
    worker_started_at    INTEGER,
    -- Short excerpt of the most recent failure's error text.
    last_failure_error   TEXT,
    max_runtime_seconds  INTEGER,
    last_heartbeat_at    INTEGER,
    -- Pointer into task_runs for the currently-active run (NULL if no
    -- run is in-flight). Denormalised for cheap reads.
    current_run_id       INTEGER,
    -- Forward-compat for v2 workflow routing. In v1 the kernel writes
    -- these when the task is opted into a template but otherwise ignores
    -- them; the dispatcher doesn't consult them for routing yet.
    workflow_template_id TEXT,
    current_step_key     TEXT,
    -- Force-loaded skills for the worker on this task, stored as JSON.
    -- Passed to the worker via `--skills`. NULL or empty array = no extras.
    skills               TEXT,
    -- Per-task model override. When set, the dispatcher passes -m <model>
    -- to the worker, overriding the profile's default model. NULL = use
    -- the profile default.
    model_override       TEXT,
    -- Provider the model override belongs to. When set (alongside
    -- model_override), the dispatcher passes --provider <name> so the
    -- worker resolves the model against the right backend instead of the
    -- profile's configured provider. NULL = profile provider.
    provider_override    TEXT,
    -- Per-task reasoning effort for the worker (minimal|low|medium|high|
    -- xhigh|max|ultra, or 'none' for thinking off). When set, the dispatcher
    -- passes --reasoning <level> so the worker runs at that depth regardless
    -- of the profile's agent.reasoning_effort. NULL = profile setting.
    reasoning_effort     TEXT,
    -- Per-task override for the consecutive-failure circuit breaker.
    -- The value is the failure count at which the breaker trips — e.g.
    -- ``max_retries=1`` blocks on the first failure. NULL (the common
    -- case) falls through to the dispatcher-level ``kanban.failure_limit``
    -- config and then ``DEFAULT_FAILURE_LIMIT``.
    max_retries          INTEGER,
    -- When 1, the dispatched worker runs in a Ralph-style goal loop: an
    -- auxiliary judge re-evaluates the worker's response against the
    -- card title/body after each turn and feeds a continuation prompt
    -- back into the SAME session until the judge agrees the work is done
    -- or ``goal_max_turns`` is exhausted. NULL/0 = classic single-shot
    -- worker (the default).
    goal_mode            INTEGER NOT NULL DEFAULT 0,
    -- Goal-loop turn budget for ``goal_mode`` workers. NULL = use the
    -- goals-engine default.
    goal_max_turns       INTEGER,
    -- Originating chat/agent session id when the task was created from
    -- inside an agent loop that propagated ``HERMES_SESSION_ID``. NULL
    -- for tasks created from the CLI, dashboard, or any path that doesn't
    -- set the env var, and for an id with no ``sessions`` row in this
    -- profile's state.db (kanban_create verifies before stamping). Indexed
    -- so per-session list queries stay cheap on larger boards.
    session_id           TEXT,
    -- Typed block reason set by ``block_task`` (one of VALID_BLOCK_KINDS, or
    -- NULL for legacy/un-typed blocks). Drives routing: ``dependency`` never
    -- sits in ``blocked`` (goes to ``todo`` for parent-gating); the others go
    -- to ``blocked`` for a human. Preserved across unblock so a re-block for
    -- the SAME kind can be recognised as a loop.
    block_kind           TEXT,
    -- Unblock-loop counter. Incremented each time a task is re-blocked for the
    -- same truly-blocked reason after having been unblocked. When it reaches
    -- BLOCK_RECURRENCE_LIMIT the task is routed to ``triage`` instead of
    -- ``blocked`` so a cron can't spin it forever. Reset to 0 only on a
    -- successful completion — NOT on unblock (resetting on unblock is exactly
    -- the amnesia that let the loop run unbounded).
    block_recurrences    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS task_links (
    parent_id  TEXT NOT NULL,
    child_id   TEXT NOT NULL,
    PRIMARY KEY (parent_id, child_id)
);

CREATE TABLE IF NOT EXISTS task_comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL,
    author     TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS task_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL,
    run_id     INTEGER,
    kind       TEXT NOT NULL,
    payload    TEXT,
    created_at INTEGER NOT NULL
);

-- Historical attempt record. Each time the dispatcher claims a task, a
-- new row is created here; claim state, PID, heartbeat, runtime cap,
-- and structured summary all live on the run, not the task. Multiple
-- rows per task id when the task was retried after crash/timeout/block.
-- v2 of the kanban schema will use ``step_key`` to drive per-stage
-- workflow routing; in v1 the column is nullable and unused (kernel
-- ignores it).
CREATE TABLE IF NOT EXISTS task_runs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id             TEXT NOT NULL,
    profile             TEXT,
    step_key            TEXT,
    status              TEXT NOT NULL,
    -- status: running | done | blocked | crashed | timed_out | failed | released
    claim_lock          TEXT,
    claim_expires       INTEGER,
    worker_pid          INTEGER,
    -- Spawn-time start fingerprint of worker_pid (see tasks.worker_started_at). Retained with
    -- worker_pid after the run ends so a worker that outlives its terminal transition can
    -- still be found and reaped; NULL = legacy row, never signalled.
    worker_started_at   INTEGER,
    max_runtime_seconds INTEGER,
    last_heartbeat_at   INTEGER,
    started_at          INTEGER NOT NULL,
    ended_at            INTEGER,
    outcome             TEXT,
    -- outcome: completed | blocked | crashed | timed_out | spawn_failed |
    --          gave_up | reclaimed | (null while still running)
    summary             TEXT,
    metadata            TEXT,
    error               TEXT
);

-- Files attached to a task (PDFs, images, source documents). The blob
-- lives on disk under ``attachments_root(board)/<task_id>/<stored_name>``;
-- this row carries metadata + the absolute ``stored_path`` so the
-- dashboard can list/download and ``build_worker_context`` can surface
-- the absolute path to the worker (which has full file-tool access). See
-- #35338.
CREATE TABLE IF NOT EXISTS task_attachments (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id      TEXT NOT NULL,
    filename     TEXT NOT NULL,
    stored_path  TEXT NOT NULL,
    content_type TEXT,
    size         INTEGER NOT NULL DEFAULT 0,
    uploaded_by  TEXT,
    created_at   INTEGER NOT NULL
);

-- Subscription from a gateway source (platform + chat + thread) to a
-- task. The gateway's kanban-notifier watcher tails task_events and
-- pushes ``completed`` / ``blocked`` / ``spawn_auto_blocked`` events to
-- the original requester so human-in-the-loop workflows close the loop.
CREATE TABLE IF NOT EXISTS kanban_notify_subs (
    task_id       TEXT NOT NULL,
    platform      TEXT NOT NULL,
    chat_id       TEXT NOT NULL,
    thread_id     TEXT NOT NULL DEFAULT '',
    user_id       TEXT,
    user_id_alt   TEXT,
    chat_type     TEXT,
    notifier_profile TEXT,
    delivery_mode TEXT NOT NULL DEFAULT 'notify',
    delivery_metadata TEXT,
    created_at    INTEGER NOT NULL,
    last_event_id INTEGER NOT NULL DEFAULT 0,
    last_ping_event_id INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (task_id, platform, chat_id, thread_id)
);

CREATE INDEX IF NOT EXISTS idx_tasks_status          ON tasks(status);
CREATE INDEX IF NOT EXISTS idx_links_child           ON task_links(child_id);
CREATE INDEX IF NOT EXISTS idx_links_parent          ON task_links(parent_id);
CREATE INDEX IF NOT EXISTS idx_comments_task         ON task_comments(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_events_task           ON task_events(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_runs_task             ON task_runs(task_id, started_at);
CREATE INDEX IF NOT EXISTS idx_runs_status           ON task_runs(status);
CREATE INDEX IF NOT EXISTS idx_attachments_task      ON task_attachments(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notify_task           ON kanban_notify_subs(task_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idempotency_key ON tasks(idempotency_key) WHERE idempotency_key IS NOT NULL;
"#;

// ── Errors (clear messages — never silent success) ────────────────────────────

#[derive(Debug, Error)]
pub enum KanbanError {
    #[error("unknown task `{0}`")]
    UnknownTask(String),
    #[error(
        "illegal status transition '{src}' -> '{dst}' for task `{id}` (allowed from '{src}': {allowed})"
    )]
    IllegalTransition {
        id: String,
        src: String,
        dst: String,
        allowed: String,
    },
    #[error(
        "task `{0}` is running under a live claim; pass expected_run_id or force=true to override"
    )]
    LiveClaim(String),
    #[error(
        "empty completion for task `{id}`: no result/summary and no evidence in the run metadata (artifacts, test_output, verification). Provide --result/--summary or record evidence before completing."
    )]
    EmptyCompletion { id: String },
    #[error("unknown parent task(s): {0}")]
    UnknownParents(String),
    #[error("dependency cycle detected involving `{0}`")]
    CycleDetected(String),
    #[error("{0}")]
    Other(String),
}

impl From<KanbanError> for String {
    fn from(e: KanbanError) -> Self {
        e.to_string()
    }
}

// ── Data structs (serde-serializable tool payloads) ───────────────────────────

/// A board task. Field set mirrors the upstream `Task` dataclass (subset of
/// columns that tools/CLI surface; the DDL itself is 1:1 with upstream).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Task {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub status: String,
    pub priority: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub workspace_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_lock: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_expires: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_run_id: Option<i64>,
    pub consecutive_failures: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_kind: Option<String>,
    pub block_recurrences: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Comment {
    pub id: i64,
    pub task_id: String,
    pub author: String,
    pub body: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Event {
    pub id: i64,
    pub task_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<i64>,
    pub kind: String,
    pub payload: Value,
    pub created_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Run {
    pub id: i64,
    pub task_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_pid: Option<i64>,
    pub started_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Attachment {
    pub id: i64,
    pub task_id: String,
    pub filename: String,
    /// Absolute path of the stored blob (upstream `stored_path`).
    pub stored_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uploaded_by: Option<String>,
    pub created_at: i64,
}

// ── State-Root integration (WP-1.2 hook) ──────────────────────────────────────

/// Resolve the kanban state root: `RUSTY_HERMES_STATE_ROOT` override first
/// (test isolation), then the shared hermes-state root.
pub fn kanban_state_root() -> PathBuf {
    if let Ok(v) = std::env::var("RUSTY_HERMES_STATE_ROOT") {
        let v = v.trim();
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    hermes_state::StateDb::state_root_dir()
}

/// Board DB path: default board at `<root>/kanban.db`, named boards under
/// `<root>/kanban/boards/<slug>/kanban.db` (upstream layout, relocated to the
/// State-Root).
pub fn kanban_db_path(board: Option<&str>) -> PathBuf {
    let root = kanban_state_root();
    match board.map(str::trim).filter(|b| !b.is_empty()) {
        Some(slug)
            if slug != DEFAULT_BOARD
                && !slug.contains("..")
                && !slug.contains(['/', '\\', ':', '\0']) =>
        {
            root.join("kanban")
                .join("boards")
                .join(slug)
                .join("kanban.db")
        }
        _ => root.join("kanban.db"),
    }
}

/// Attachment storage root for a board (upstream: `<board_dir>/attachments`).
pub fn kanban_attachments_root(board: Option<&str>) -> PathBuf {
    let db = kanban_db_path(board);
    db.parent()
        .map(|p| p.join("attachments"))
        .unwrap_or_else(|| PathBuf::from("attachments"))
}

// ── Board store ───────────────────────────────────────────────────────────────

/// Options for `create_task` (upstream `kanban_create` handler).
#[derive(Debug, Default)]
pub struct CreateTaskOpts {
    pub title: String,
    pub body: Option<String>,
    pub assignee: Option<String>,
    pub created_by: Option<String>,
    pub priority: i64,
    pub parents: Vec<String>,
    pub triage: bool,
    /// "running" (normal path) or "blocked" (park for human ops).
    pub initial_status: &'static str,
    pub idempotency_key: Option<String>,
    pub tenant: Option<String>,
}

/// Filter options for `list_tasks` (upstream `kanban_list`).
#[derive(Debug, Default)]
pub struct ListFilter {
    pub status: Option<String>,
    pub assignee: Option<String>,
    pub tenant: Option<String>,
    pub include_archived: bool,
    pub limit: usize,
}

/// Options for `complete_task` (upstream `kanban_complete`).
#[derive(Debug, Default)]
pub struct CompleteOpts {
    pub result: Option<String>,
    pub summary: Option<String>,
    pub metadata: Option<Value>,
    pub expected_run_id: Option<i64>,
    pub force: bool,
}

/// Options for `block_task` (upstream `kanban_block`).
#[derive(Debug, Default)]
pub struct BlockOpts {
    pub reason: String,
    pub kind: Option<String>,
    pub expected_run_id: Option<i64>,
}

/// Result of one dispatcher tick.
#[derive(Debug, Default, Clone)]
pub struct DispatchResult {
    pub promoted: usize,
    pub spawned: usize,
    pub reclaimed: usize,
    pub timed_out: usize,
    pub auto_blocked: usize,
    pub skipped_unassigned: usize,
}

/// SQLite kanban board with the upstream schema and state machine.
pub struct KanbanBoard {
    conn: Connection,
    /// Attachment root for this board (None = in-memory/temp boards).
    attachments_root: Option<PathBuf>,
}

impl KanbanBoard {
    /// Open (creating if needed) a board DB at `path`, applying the upstream schema.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(SCHEMA_SQL)?;
        // Attachments live next to the board DB (upstream layout: <board_dir>/attachments).
        Ok(Self {
            conn,
            attachments_root: path.parent().map(|p| p.join("attachments")),
        })
    }

    /// Open a board at the canonical State-Root location for `board` slug.
    pub fn open_for_board(board: Option<&str>) -> Result<Self> {
        Self::open(&kanban_db_path(board))
    }

    /// In-memory board (tests). Attachments are not persisted to disk.
    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn,
            attachments_root: None,
        })
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    fn row_to_task(row: &rusqlite::Row) -> rusqlite::Result<Task> {
        Ok(Task {
            id: row.get("id")?,
            title: row.get("title")?,
            body: row.get::<_, Option<String>>("body")?.unwrap_or_default(),
            assignee: row.get("assignee")?,
            created_by: row.get("created_by")?,
            status: row.get("status")?,
            priority: row.get("priority")?,
            workspace_kind: row
                .get::<_, Option<String>>("workspace_kind")?
                .unwrap_or_else(|| "scratch".into()),
            tenant: row.get("tenant")?,
            created_at: row.get("created_at")?,
            started_at: row.get("started_at")?,
            completed_at: row.get("completed_at")?,
            result: row.get("result")?,
            claim_lock: row.get("claim_lock")?,
            claim_expires: row.get("claim_expires")?,
            current_run_id: row.get("current_run_id")?,
            consecutive_failures: row.get("consecutive_failures")?,
            last_failure_error: row.get("last_failure_error")?,
            block_kind: row.get("block_kind")?,
            block_recurrences: row.get("block_recurrences")?,
        })
    }

    fn get_task_row(&self, id: &str) -> Result<Option<Task>> {
        let mut stmt = self.conn.prepare("SELECT * FROM tasks WHERE id = ?1")?;
        let mut rows = stmt.query_map(params![id], Self::row_to_task)?;
        Ok(rows.next().transpose()?)
    }

    fn require_task(&self, id: &str) -> Result<Task> {
        self.get_task_row(id)?
            .ok_or_else(|| anyhow::anyhow!(KanbanError::UnknownTask(id.to_string())))
    }

    fn append_event(
        tx: &rusqlite::Transaction,
        task_id: &str,
        run_id: Option<i64>,
        kind: &str,
        payload: Value,
        now: i64,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO task_events (task_id, run_id, kind, payload, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![task_id, run_id, kind, payload.to_string(), now],
        )?;
        Ok(())
    }

    fn latest_run(&self, task_id: &str) -> Result<Option<Run>> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM task_runs WHERE task_id = ?1 ORDER BY id DESC LIMIT 1")?;
        let mut rows = stmt.query_map(params![task_id], |row| {
            Ok(Run {
                id: row.get("id")?,
                task_id: row.get("task_id")?,
                profile: row.get("profile")?,
                status: row.get("status")?,
                worker_pid: row.get("worker_pid")?,
                started_at: row.get("started_at")?,
                ended_at: row.get("ended_at")?,
                outcome: row.get("outcome")?,
                summary: row.get("summary")?,
                error: row.get("error")?,
            })
        })?;
        Ok(rows.next().transpose()?)
    }

    /// `review` when the run's `claimed` event payload says `source_status=review`,
    /// else `ready` (upstream `_retry_status_for_run`) — one place, so crash/timeout/
    /// reclaim can't silently turn a reviewer run into an implementation run.
    fn retry_status_for_run(&self, task_id: &str) -> String {
        let Some(run) = self.latest_run(task_id).ok().flatten() else {
            return "ready".to_string();
        };
        match self.conn.query_row(
            "SELECT payload FROM task_events WHERE task_id = ?1 AND run_id = ?2 AND kind = 'claimed' ORDER BY id DESC LIMIT 1",
            params![task_id, run.id],
            |r| r.get::<_, String>(0),
        ) {
            Ok(payload) => {
                let v: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
                if v.get("source_status").and_then(Value::as_str) == Some("review") {
                    "review".to_string()
                } else {
                    "ready".to_string()
                }
            }
            Err(_) => "ready".to_string(),
        }
    }

    /// `review` when the newest lifecycle event carries a review
    /// `resume_status`/`retry_status`/`source_status`, else `ready` (upstream
    /// `_resume_status_from_events`).
    fn resume_status_from_events(&self, task_id: &str) -> String {
        let payload = self.conn.query_row(
            "SELECT payload FROM task_events WHERE task_id = ?1 AND kind IN (\
             'blocked', 'block_loop_detected', 'dependency_wait', 'gave_up', \
             'unblocked', 'changes_requested', 'review_reopened', 'status', 'reclaimed', \
             'stale', 'timed_out', 'crashed', 'spawn_failed', 'rate_limited') ORDER BY id DESC LIMIT 1",
            params![task_id],
            |r| r.get::<_, String>(0),
        );
        match payload {
            Ok(p) => {
                let v: Value = serde_json::from_str(&p).unwrap_or(Value::Null);
                for key in ["resume_status", "retry_status", "source_status"] {
                    if v.get(key).and_then(Value::as_str) == Some("review") {
                        return "review".to_string();
                    }
                }
                "ready".to_string()
            }
            Err(_) => "ready".to_string(),
        }
    }

    /// Latest event kind for a task (used for sticky-block detection).
    fn latest_event_kind(&self, task_id: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT kind FROM task_events WHERE task_id = ?1 ORDER BY id DESC LIMIT 1")?;
        let mut rows = stmt.query_map(params![task_id], |r| r.get::<_, String>(0))?;
        Ok(rows.next().transpose()?)
    }

    fn parent_ids(&self, child: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT parent_id FROM task_links WHERE child_id = ?1 ORDER BY parent_id")?;
        Ok(stmt
            .query_map(params![child], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Child task ids for a parent (upstream dependency graph).
    pub fn child_ids(&self, parent: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT child_id FROM task_links WHERE parent_id = ?1 ORDER BY child_id")?;
        Ok(stmt
            .query_map(params![parent], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// True when every parent of `child` is done or archived (upstream `_parents_all_done`).
    fn parents_all_done_on(conn: &Connection, child: &str) -> Result<bool> {
        let mut stmt = conn.prepare(
            "SELECT COUNT(*) FROM task_links d JOIN tasks t ON t.id = d.parent_id WHERE d.child_id = ?1 AND t.status NOT IN ('done', 'archived')",
        )?;
        let count: i64 = stmt.query_row(params![child], |r| r.get(0))?;
        Ok(count == 0)
    }

    fn parents_all_done(&self, child: &str) -> Result<bool> {
        Self::parents_all_done_on(&self.conn, child)
    }

    /// Close a run with an outcome (upstream `_end_run` / `_synthesize_run`).
    pub fn end_run(
        &self,
        task_id: &str,
        run_id: Option<i64>,
        now: i64,
        outcome: &str,
        summary: Option<&str>,
    ) -> Result<()> {
        let rid = match run_id {
            Some(rid) => rid,
            None => match self.latest_run(task_id)?.filter(|r| r.status == "active") {
                Some(r) => r.id,
                None => return Ok(()), // nothing to close
            },
        };
        let updated = self.conn.execute(
            "UPDATE task_runs SET status='finished', ended_at=?1, outcome=?2, summary=COALESCE(?3, summary) WHERE id=?4 AND status='active'",
            params![now, outcome, summary, rid],
        )?;
        if updated == 0 {
            // Run already closed (e.g. by a prior transition): synthesize for audit parity.
            self.conn.execute(
                "INSERT INTO task_runs (task_id, status, started_at, ended_at, outcome, summary) VALUES (?1, 'finished', ?2, ?2, ?3, ?4)",
                params![task_id, now, outcome, summary],
            )?;
        }
        Ok(())
    }

    // ── CRUD ──────────────────────────────────────────────────────────────────

    /// Create a task. Status resolution mirrors upstream `initial_task_state`:
    /// blocked → triage → todo-if-parents-open → ready. Idempotent on key.
    pub fn create_task(&mut self, opts: &CreateTaskOpts, now: i64) -> Result<String> {
        let idempotency_key: Option<&str> = opts
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(key) = idempotency_key {
            let existing: Option<String> = self
                .conn
                .query_row(
                    "SELECT id FROM tasks WHERE idempotency_key = ?1",
                    params![key],
                    |r| r.get(0),
                )
                .ok();
            if let Some(id) = existing {
                return Ok(id);
            }
        }

        // Validate parents (never dangle links).
        for pid in &opts.parents {
            match self.get_task_row(pid)? {
                Some(_) => {}
                None => return Err(KanbanError::UnknownParents(opts.parents.join(", ")).into()),
            }
        }

        let id = format!("t_{}", uuid_v4());
        // Tenant: explicit wins, else inherit from first parent that has one.
        let tenant: Option<String> = match &opts.tenant {
            Some(t) if !t.trim().is_empty() => Some(t.clone()),
            _ => {
                let mut inherited = None;
                for pid in &opts.parents {
                    if let Some(p) = self.get_task_row(pid)?
                        && let Some(t) = p.tenant
                    {
                        inherited = Some(t);
                        break;
                    }
                }
                inherited
            }
        };

        // initial_task_state (upstream kanban_db_graph.py):
        let status = if opts.initial_status == "blocked" {
            "blocked".to_string()
        } else if opts.triage {
            "triage".to_string()
        } else if opts.parents.iter().any(|pid| {
            self.get_task_row(pid)
                .ok()
                .flatten()
                .map(|p| p.status != "done")
                .unwrap_or(true)
        }) {
            "todo".to_string()
        } else {
            "ready".to_string()
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let insert_res = tx.execute(
            "INSERT INTO tasks (id, title, body, assignee, created_by, status, priority, tenant, created_at, idempotency_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                opts.title,
                opts.body.clone().unwrap_or_default(),
                opts.assignee.as_deref(),
                opts.created_by.as_deref(),
                status,
                opts.priority,
                tenant,
                now,
                idempotency_key
            ],
        );
        if let Err(e) = insert_res {
            if matches!(
                &e,
                rusqlite::Error::SqliteFailure(inner, _)
                    if inner.code == rusqlite::ErrorCode::ConstraintViolation
            ) && let Some(key) = idempotency_key
                && let Ok(existing_id) = tx.query_row(
                    "SELECT id FROM tasks WHERE idempotency_key = ?1",
                    params![key],
                    |r| r.get::<_, String>(0),
                )
            {
                tx.rollback()?;
                return Ok(existing_id);
            }
            return Err(e.into());
        }
        for pid in &opts.parents {
            tx.execute(
                "INSERT OR IGNORE INTO task_links (parent_id, child_id) VALUES (?1, ?2)",
                params![pid, id],
            )?;
        }
        Self::append_event(&tx, &id, None, "created", json!({"status": status}), now)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn get_task(&self, id: &str) -> Result<Option<Task>> {
        self.get_task_row(id)
    }

    /// List tasks (upstream `list_tasks`): default order priority DESC, created_at ASC.
    pub fn list_tasks(&self, filter: &ListFilter) -> Result<Vec<Task>> {
        let mut sql = String::from("SELECT * FROM tasks WHERE 1=1");
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if !filter.include_archived {
            sql.push_str(" AND status != 'archived'");
        }
        if let Some(s) = &filter.status {
            sql.push_str(&format!(" AND status = ?{}", args.len() + 1));
            args.push(Box::new(s.clone()));
        }
        if let Some(a) = &filter.assignee {
            sql.push_str(&format!(" AND assignee = ?{}", args.len() + 1));
            args.push(Box::new(a.clone()));
        }
        if let Some(t) = &filter.tenant {
            sql.push_str(&format!(" AND tenant = ?{}", args.len() + 1));
            args.push(Box::new(t.clone()));
        }
        sql.push_str(" ORDER BY priority DESC, created_at ASC");
        sql.push_str(&format!(" LIMIT {}", filter.limit.max(1)));

        let mut stmt = self.conn.prepare(&sql)?;
        let tasks = stmt
            .query_map(
                rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())),
                Self::row_to_task,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(tasks)
    }

    /// Add a comment (upstream `kanban_comment`). Returns the comment id.
    pub fn add_comment(
        &mut self,
        task_id: &str,
        author: &str,
        body: &str,
        now: i64,
    ) -> Result<i64> {
        self.require_task(task_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO task_comments (task_id, author, body, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![task_id, author, body, now],
        )?;
        let id = tx.last_insert_rowid();
        Self::append_event(
            &tx,
            task_id,
            None,
            "commented",
            json!({"author": author}),
            now,
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn list_comments(&self, task_id: &str) -> Result<Vec<Comment>> {
        let mut stmt = self.conn.prepare(
            "SELECT * FROM task_comments WHERE task_id = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![task_id], |r| {
            Ok(Comment {
                id: r.get(0)?,
                task_id: r.get(1)?,
                author: r.get(2)?,
                body: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Link parent → child (upstream `link_tasks`): rejects self-links and
    /// cycles; demotes ready children to todo so the dispatcher re-gates them.
    pub fn link(&mut self, parent_id: &str, child_id: &str) -> Result<bool> {
        if parent_id == child_id {
            return Err(anyhow::anyhow!(KanbanError::Other(
                "cannot link a task to itself".to_string()
            )));
        }
        self.require_task(parent_id)?;
        let child = self.require_task(child_id)?;

        // Cycle check: linking would create a cycle iff the parent is already
        // reachable from the child (child → ... → parent).
        if self.reachable_from(child_id, parent_id)? {
            return Err(anyhow::anyhow!(KanbanError::CycleDetected(
                parent_id.to_string()
            )));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO task_links (parent_id, child_id) VALUES (?1, ?2)",
            params![parent_id, child_id],
        )?;
        if child.status == "ready" {
            tx.execute(
                "UPDATE tasks SET status='todo' WHERE id = ?1 AND status='ready'",
                params![child_id],
            )?;
        }
        Self::append_event(
            &tx,
            child_id,
            None,
            "linked",
            json!({"parent": parent_id}),
            now_ts(),
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Unlink (upstream `unlink_tasks`); re-gates the child afterwards.
    pub fn unlink(&mut self, parent_id: &str, child_id: &str, now: i64) -> Result<bool> {
        let removed = self.conn.execute(
            "DELETE FROM task_links WHERE parent_id = ?1 AND child_id = ?2",
            params![parent_id, child_id],
        )?;
        if removed > 0 {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            Self::append_event(
                &tx,
                child_id,
                None,
                "unlinked",
                json!({"parent": parent_id}),
                now,
            )?;
            tx.commit()?;
            let _ = self.recompute_ready(now);
        }
        Ok(removed > 0)
    }

    /// BFS: is `target` reachable from `start` following child→parent edges?
    fn reachable_from(&self, start: &str, target: &str) -> Result<bool> {
        let mut seen = std::collections::HashSet::new();
        let mut queue = vec![start.to_string()];
        while let Some(node) = queue.pop() {
            if node == target {
                return Ok(true);
            }
            if !seen.insert(node.clone()) {
                continue;
            }
            for pid in self.parent_ids(&node)? {
                if seen.insert(pid.clone()) {
                    queue.push(pid);
                }
            }
        }
        Ok(false)
    }

    // ── Readiness recompute (upstream `recompute_ready`) ─────────────────────

    /// Promote todo/blocked tasks whose parents are all done/archived to ready.
    /// Sticky blocks (latest event is 'blocked') and failure-limited tasks stay put.
    pub fn recompute_ready(&mut self, now: i64) -> usize {
        let mut stmt = match self
            .conn
            .prepare("SELECT id, status FROM tasks WHERE status IN ('todo', 'blocked')")
        {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let candidates: Vec<(String, String)> =
            match stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
                Err(_) => return 0,
            };
        drop(stmt); // release the borrow on self.conn before per-candidate queries

        let mut promoted = 0usize;
        for (id, status) in candidates {
            if !self.parents_all_done(&id).unwrap_or(false) {
                continue;
            }
            // Sticky block: a human/orchestrator parked it explicitly.
            if self.latest_event_kind(&id).ok().flatten().as_deref() == Some("blocked")
                && status == "blocked"
            {
                continue;
            }
            let task = match self.get_task_row(&id).ok().flatten() {
                Some(t) => t,
                None => continue,
            };
            if task.consecutive_failures >= DEFAULT_FAILURE_LIMIT {
                continue; // breaker tripped — needs human unblock
            }
            let tx = match self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
            {
                Ok(tx) => tx,
                Err(_) => break,
            };
            let updated = tx
                .execute("UPDATE tasks SET status='ready' WHERE id = ?1 AND status IN ('todo', 'blocked')", params![id])
                .unwrap_or(0);
            if updated > 0 {
                let _ =
                    Self::append_event(&tx, &id, None, "promoted", json!({"from": status}), now);
                promoted += 1;
            }
            if tx.commit().is_err() {
                break;
            }
        }
        promoted
    }

    // ── Claim / dispatch (upstream `claim_task` + dispatcher) ────────────────

    /// CAS `source`→running with a run row and claim event (upstream `_claim_and_open_run`).
    fn claim_from(
        &mut self,
        task_id: &str,
        source: &str,
        claimer: Option<&str>,
        ttl_seconds: i64,
        now: i64,
    ) -> Result<Option<i64>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Parent re-check INSIDE the IMMEDIATE write transaction so a concurrent
        // parent reopen cannot race with the claim CAS.
        if !Self::parents_all_done_on(&tx, task_id)? {
            tx.execute(
                "UPDATE tasks SET status='todo' WHERE id = ?1 AND status = ?2",
                params![task_id, source],
            )?;
            if source == "review" {
                Self::append_event(
                    &tx,
                    task_id,
                    None,
                    "dependency_wait",
                    json!({"reason": "parent_reopened", "source_status": "review"}),
                    now,
                )?;
            } else {
                Self::append_event(
                    &tx,
                    task_id,
                    None,
                    "claim_rejected",
                    json!({"reason": "parents_not_done"}),
                    now,
                )?;
            }
            tx.commit()?;
            return Ok(None);
        }

        tx.execute(
            "INSERT INTO task_runs (task_id, profile, status, started_at) VALUES (?1, ?2, 'active', ?3)",
            params![task_id, claimer, now],
        )?;
        let rid = tx.last_insert_rowid();

        let updated = tx.execute(
            "UPDATE tasks SET status='running', current_run_id=?1, started_at=COALESCE(started_at, ?2), claim_lock=?3, claim_expires=?4 WHERE id=?5 AND status=?6",
            params![rid, now, claimer, now + ttl_seconds, task_id, source],
        )?;
        if updated == 0 {
            // Lost the CAS race (or not in `source`): roll back.
            tx.rollback()?;
            return Ok(None);
        }
        let payload = if source == "review" {
            json!({"claimer": claimer, "source_status": "review"})
        } else {
            json!({"claimer": claimer})
        };
        Self::append_event(&tx, task_id, Some(rid), "claimed", payload, now)?;
        tx.commit()?;
        Ok(Some(rid))
    }

    /// CAS ready→running with a run row and claim event (upstream `claim_task`).
    /// Returns the new run id, or None if the task was not claimable.
    pub fn claim_task(
        &mut self,
        task_id: &str,
        claimer: Option<&str>,
        ttl_seconds: i64,
        now: i64,
    ) -> Result<Option<i64>> {
        self.claim_from(task_id, "ready", claimer, ttl_seconds, now)
    }

    /// Atomic review→running (upstream `claim_review_task`): parents are re-checked and a
    /// NEW run tracks the reviewer separately from the implementer. The claimed event
    /// carries `source_status=review` so reclaim/unblock land back in the review lane.
    pub fn claim_review_task(
        &mut self,
        task_id: &str,
        claimer: Option<&str>,
        ttl_seconds: i64,
        now: i64,
    ) -> Result<Option<i64>> {
        self.claim_from(task_id, "review", claimer, ttl_seconds, now)
    }

    /// Record a worker PID on the active run (upstream `set_worker_pid`).
    pub fn set_worker_pid(&mut self, task_id: &str, pid: i64) -> Result<()> {
        if let Some(run) = self.latest_run(task_id)?.filter(|r| r.status == "active") {
            self.conn.execute(
                "UPDATE task_runs SET worker_pid = ?1 WHERE id = ?2",
                params![pid, run.id],
            )?;
        }
        Ok(())
    }

    // ── Completion / blocking / review (state machine) ───────────────────────

    /// running|ready|blocked|review → done (upstream `complete_task`).
    /// Enforces the live-claim fence and the empty-completion gate.
    pub fn complete_task(&mut self, task_id: &str, opts: &CompleteOpts, now: i64) -> Result<bool> {
        let task = self.require_task(task_id)?;
        if !matches!(
            task.status.as_str(),
            "running" | "ready" | "blocked" | "review"
        ) {
            return Ok(false); // not in a completable state — no-op, matches upstream `ok=False`
        }

        let active_run = self.latest_run(task_id)?.filter(|r| r.status == "active");
        if task.status == "running" && !opts.force {
            match (task.current_run_id, opts.expected_run_id) {
                (Some(cur), Some(exp)) if cur == exp => {} // proven worker
                _ => return Err(KanbanError::LiveClaim(task_id.to_string()).into()),
            }
        }

        // Empty-completion gate (worker path): a running task completing with no
        // result/summary must carry evidence in its run metadata. Manual moves of
        // ready/blocked tasks are orchestrator actions and stay ungated.
        let has_evidence = opts
            .metadata
            .as_ref()
            .map(|m| {
                m.get("artifacts")
                    .and_then(Value::as_array)
                    .map(|a| !a.is_empty())
                    == Some(true)
                    || m.get("test_output").is_some()
                    || m.get("verification").is_some()
            })
            .unwrap_or(false);
        if task.status == "running"
            && opts
                .result
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            && opts
                .summary
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            && !has_evidence
        {
            return Err(KanbanError::EmptyCompletion {
                id: task_id.to_string(),
            }
            .into());
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(run) = &active_run {
            // Close the run with outcome completed.
            tx.execute(
                "UPDATE task_runs SET status='finished', ended_at=?1, outcome='completed', summary=COALESCE(?2, summary), metadata=COALESCE(?3, metadata) WHERE id=?4 AND status='active'",
                params![now, opts.summary.as_deref(), opts.metadata.as_ref().map(|m| m.to_string()), run.id],
            )?;
        } else {
            tx.execute(
                "INSERT INTO task_runs (task_id, status, started_at, ended_at, outcome, summary) VALUES (?1, 'finished', ?2, ?2, 'completed', ?3)",
                params![task_id, now, opts.summary.as_deref()],
            )?;
        }
        let updated = tx.execute(
            "UPDATE tasks SET status='done', completed_at=?1, result=COALESCE(?2, result), consecutive_failures=0, last_failure_error=NULL, block_kind=NULL, block_recurrences=0 WHERE id=?3 AND status IN ('running','ready','blocked','review')",
            params![now, opts.result.as_deref(), task_id],
        )?;
        if updated == 0 {
            tx.rollback()?;
            return Ok(false);
        }
        Self::append_event(
            &tx,
            task_id,
            None,
            "completed",
            json!({"result": opts.result}),
            now,
        )?;
        tx.commit()?;

        let _ = self.recompute_ready(now); // unblock children
        Ok(true)
    }

    /// running|ready → blocked/todo with upstream `_route_block` semantics:
    /// dependency blocks rekind to needs_input when no open parents remain;
    /// repeated same-kind blocks escalate to triage (block_loop_detected).
    pub fn block_task(&mut self, task_id: &str, opts: &BlockOpts, now: i64) -> Result<bool> {
        // Validate kind first (upstream validates args before DB state).
        let kind = match &opts.kind {
            Some(k) => {
                if !VALID_BLOCK_KINDS.contains(&k.as_str()) {
                    return Err(anyhow::anyhow!(KanbanError::Other(format!(
                        "invalid block kind `{k}` (expected one of: {})",
                        VALID_BLOCK_KINDS.join(", ")
                    ))));
                }
                k.clone()
            }
            None => "needs_input".to_string(),
        };

        let task = self.require_task(task_id)?;
        if !matches!(task.status.as_str(), "running" | "ready") {
            return Ok(false);
        }

        // Live-claim fence (upstream `_worker_run_fence`).
        if task.status == "running"
            && task.current_run_id.is_some()
            && opts.expected_run_id != task.current_run_id
        {
            return Err(KanbanError::LiveClaim(task_id.to_string()).into());
        }

        // Route: dependency with no open parents → needs_input.
        let mut routed_kind = kind;
        if routed_kind == "dependency" && self.parents_all_done(task_id)? {
            routed_kind = "needs_input".to_string();
        }

        // Recurrence escalation (upstream `_route_block`): consecutive same-kind
        // blocks reaching BLOCK_RECURRENCE_LIMIT escalate to triage with a
        // block_loop_detected event instead of looping forever.
        let new_recurrences = if task.block_kind.as_deref() == Some(routed_kind.as_str()) {
            task.block_recurrences + 1
        } else {
            1
        };
        let escalate_to_triage = new_recurrences >= BLOCK_RECURRENCE_LIMIT;

        let active_run = self.latest_run(task_id)?.filter(|r| r.status == "active");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(run) = &active_run {
            tx.execute(
                "UPDATE task_runs SET status='finished', ended_at=?1, outcome='blocked', summary=COALESCE(?2, summary), error=COALESCE(?3, error) WHERE id=?4 AND status='active'",
                params![now, Some(opts.reason.as_str()), Some(opts.reason.as_str()), run.id],
            )?;
        } else {
            tx.execute(
                "INSERT INTO task_runs (task_id, status, started_at, ended_at, outcome, summary) VALUES (?1, 'finished', ?2, ?2, 'blocked', ?3)",
                params![task_id, now, opts.reason],
            )?;
        }

        let new_status = if escalate_to_triage {
            "triage"
        } else {
            "blocked"
        };
        tx.execute(
            "UPDATE tasks SET status=?1, block_kind=?2, block_recurrences=?3, last_failure_error=?4 WHERE id=?5",
            params![new_status, routed_kind, new_recurrences, opts.reason, task_id],
        )?;
        Self::append_event(
            &tx,
            task_id,
            None,
            if escalate_to_triage {
                "block_loop_detected"
            } else {
                "blocked"
            },
            json!({"reason": opts.reason, "kind": routed_kind}),
            now,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// running|ready → review (upstream `request_review`). Implementer and reviewer are
    /// recorded on the event so requested changes route back to the right profile; a
    /// live claim is only cleared with proof of ownership (`expected_run_id`) or force.
    #[allow(clippy::too_many_arguments)]
    pub fn request_review(
        &mut self,
        task_id: &str,
        summary: &str,
        reviewer: Option<&str>,
        metadata: Option<Value>,
        expected_run_id: Option<i64>,
        force: bool,
        now: i64,
    ) -> Result<(bool, Option<String>)> {
        let task = self.require_task(task_id)?;
        if !matches!(task.status.as_str(), "running" | "ready") {
            return Ok((
                false,
                Some(format!(
                    "task {task_id} is not in a reviewable state (status={})",
                    task.status
                )),
            ));
        }
        // Live-claim fence: refuse to clear a live worker's claim without proof of
        // ownership (expected_run_id) or an explicit override (force).
        if task.status == "running"
            && !force
            && task.current_run_id.is_some()
            && expected_run_id != task.current_run_id
        {
            return Err(KanbanError::LiveClaim(task_id.to_string()).into());
        }

        // Implementer = profile of the run that did the work; on a never-claimed card it
        // is the assignee — unless the assignee IS the reviewer (upstream parity).
        let mut implementer: Option<String> = None;
        if let Some(rid) = task.current_run_id {
            implementer = self
                .conn
                .query_row(
                    "SELECT profile FROM task_runs WHERE id=?1",
                    params![rid],
                    |r| r.get::<_, String>(0),
                )
                .ok();
        }
        if implementer.is_none() && task.assignee.as_deref() != reviewer {
            implementer = task.assignee.clone();
        }

        let active_run = self.latest_run(task_id)?.filter(|r| r.status == "active");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(run) = &active_run {
            // Close the run with outcome review_requested (upstream `_end_or_synthesize_run`).
            tx.execute(
                "UPDATE task_runs SET status='finished', ended_at=?1, outcome='review_requested', summary=COALESCE(?2, summary), metadata=COALESCE(?3, metadata) WHERE id=?4 AND status='active'",
                params![now, Some(summary), metadata.as_ref().map(|m| m.to_string()), run.id],
            )?;
        } else {
            tx.execute(
                "INSERT INTO task_runs (task_id, profile, status, started_at, ended_at, outcome, summary) VALUES (?1, ?2, 'finished', ?3, ?3, 'review_requested', ?4)",
                params![task_id, implementer.as_deref(), now, Some(summary)],
            )?;
        }
        // Upstream: status='review' + claim fields cleared (+ assignee reassign when a
        // reviewer is named); the run guard makes the CAS race-safe.
        let mut sql = String::from(
            "UPDATE tasks SET status='review', claim_lock=NULL, claim_expires=NULL, worker_pid=NULL, \
             assignee=COALESCE(?1, assignee) WHERE id=?2 AND status IN ('running','ready')",
        );
        if expected_run_id.is_some() {
            sql.push_str(" AND current_run_id = ?3");
        }
        let updated = match expected_run_id {
            Some(exp) => tx.execute(&sql, params![reviewer, task_id, exp])?,
            None => tx.execute(&sql, params![reviewer, task_id])?,
        };
        if updated == 0 {
            tx.rollback()?;
            return Ok((
                false,
                Some(format!("task {task_id} is not in a reviewable state")),
            ));
        }
        // First line of the summary (upstream `_first_line(summary, 400)`).
        let summary_short: String = summary
            .split('\n')
            .next()
            .unwrap_or("")
            .chars()
            .take(400)
            .collect();
        Self::append_event(
            &tx,
            task_id,
            None,
            "review_requested",
            json!({"summary": summary_short, "implementer": implementer, "reviewer": reviewer}),
            now,
        )?;
        tx.commit()?;
        Ok((true, None))
    }

    /// Close an active reviewer run (claimed from `review`) and hand the task back to the
    /// implementer from the latest `review_requested` event, parent gating reapplied
    /// (upstream `request_changes`). Returns `(ok, implementer | reason)`.
    pub fn request_changes(
        &mut self,
        task_id: &str,
        reason: &str,
        expected_run_id: Option<i64>,
        now: i64,
    ) -> Result<(bool, Option<String>)> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Ok((false, Some("reason is required".into())));
        }

        let task = self.require_task(task_id)?;
        // The reviewer must hold an active run (upstream: status running + current_run_id).
        match (task.status.as_str(), task.current_run_id) {
            ("running", Some(_)) => {}
            _ => return Ok((false, Some("task is not in an active review run".into()))),
        }
        if let Some(exp) = expected_run_id
            && exp != task.current_run_id.unwrap()
        {
            return Ok((false, Some("run_id mismatch".into())));
        }
        // The current run's `claimed` event must say source_status=review.
        if self.retry_status_for_run(task_id) != "review" {
            return Ok((false, Some("active run was not claimed from review".into())));
        }
        // Prior review_requested event with implementer provenance (upstream gate).
        let payload = self.conn.query_row(
            "SELECT payload FROM task_events WHERE task_id=?1 AND kind='review_requested' ORDER BY id DESC LIMIT 1",
            params![task_id],
            |r| r.get::<_, String>(0),
        );
        let implementer = match payload {
            Ok(p) => serde_json::from_str::<Value>(&p)
                .ok()
                .and_then(|v| {
                    v.get("implementer")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .filter(|s| !s.trim().is_empty()),
            Err(_) => None,
        };
        let Some(implementer) = implementer else {
            return Ok((
                false,
                Some("review handoff has no valid implementer provenance".into()),
            ));
        };

        // Landing: ready if parents done, else todo (upstream `_landing_status_after_parents`).
        // Computed before the write txn so the immutable self-borrow ends first.
        let landing = if self.parents_all_done(task_id)? {
            "ready"
        } else {
            "todo"
        };
        let reviewer = task.assignee.clone();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE tasks SET status=?1, assignee=COALESCE(?2, assignee), claim_lock=NULL, claim_expires=NULL, worker_pid=NULL, worker_started_at=NULL WHERE id=?3 AND status='running' AND current_run_id=?4",
            params![landing, Some(implementer.as_str()), task_id, task.current_run_id.unwrap()],
        )?;
        if updated != 1 {
            tx.rollback()?;
            return Ok((false, Some("task changed during review handoff".into())));
        }
        // Close the reviewer run with outcome changes_requested (upstream `_end_run`).
        tx.execute(
            "UPDATE task_runs SET status='finished', ended_at=?1, outcome='changes_requested', summary=COALESCE(?2, summary) WHERE id=?3 AND status='active'",
            params![now, Some(reason), task.current_run_id.unwrap()],
        )?;
        Self::append_event(
            &tx,
            task_id,
            None,
            "changes_requested",
            json!({"reason": reason, "implementer": implementer, "reviewer": reviewer, "status": landing}),
            now,
        )?;
        tx.commit()?;
        Ok((true, Some(implementer)))
    }

    /// blocked|scheduled → ready (upstream `unblock_task`), re-gated on parents.
    pub fn unblock_task(&mut self, task_id: &str, now: i64) -> bool {
        let Ok(Some(task)) = self.get_task_row(task_id) else {
            return false;
        };
        if !matches!(task.status.as_str(), "blocked" | "scheduled") {
            return false;
        }
        // Where it left off (upstream `_resume_status_from_events`): review when the
        // newest lifecycle event carries a review provenance key.
        let landing = self.resume_status_from_events(task_id);
        let tx = match self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(tx) => tx,
            Err(_) => return false,
        };
        let updated = tx
            .execute(
                "UPDATE tasks SET status=?1, consecutive_failures=0 WHERE id=?2 AND status IN ('blocked','scheduled')",
                params![landing, task_id],
            )
            .unwrap_or(0);
        if updated > 0 {
            let _ =
                Self::append_event(&tx, task_id, None, "unblocked", json!({"to": landing}), now);
        }
        tx.commit().is_ok() && updated > 0
    }

    /// todo|blocked → ready with parent check + audit event (upstream `promote_task`).
    pub fn promote_task(
        &mut self,
        task_id: &str,
        actor: Option<&str>,
        reason: Option<&str>,
        now: i64,
    ) -> Result<(bool, Option<String>)> {
        let task = self.require_task(task_id)?;
        if !matches!(task.status.as_str(), "todo" | "blocked") {
            return Ok((
                false,
                Some(format!(
                    "task {task_id} is not promotable (status={})",
                    task.status
                )),
            ));
        }
        if !self.parents_all_done(task_id)? {
            return Ok((false, Some("parents are not all done".into())));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE tasks SET status='ready' WHERE id=?1 AND status IN ('todo','blocked')",
            params![task_id],
        )?;
        if updated == 0 {
            tx.rollback()?;
            return Ok((false, Some(format!("task {task_id} is not promotable"))));
        }
        Self::append_event(
            &tx,
            task_id,
            None,
            "promoted",
            json!({"actor": actor, "reason": reason}),
            now,
        )?;
        tx.commit()?;
        Ok((true, None))
    }

    /// todo|ready|running|blocked → scheduled (upstream `schedule_task`): parks
    /// the task and ends the current run.
    pub fn schedule_task(
        &mut self,
        task_id: &str,
        reason: Option<&str>,
        expected_run_id: Option<i64>,
        now: i64,
    ) -> Result<bool> {
        let task = self.require_task(task_id)?;
        if !matches!(
            task.status.as_str(),
            "todo" | "ready" | "running" | "blocked"
        ) {
            return Ok(false);
        }
        // Live-claim fence for running tasks.
        if task.status == "running"
            && task.current_run_id.is_some()
            && expected_run_id != task.current_run_id
        {
            return Err(KanbanError::LiveClaim(task_id.to_string()).into());
        }
        let active_run = self.latest_run(task_id)?.filter(|r| r.status == "active");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(run) = &active_run {
            tx.execute(
                "UPDATE task_runs SET status='finished', ended_at=?1, outcome='blocked', summary=COALESCE(?2, summary) WHERE id=?3 AND status='active'",
                params![now, reason, run.id],
            )?;
        } else {
            tx.execute(
                "INSERT INTO task_runs (task_id, status, started_at, ended_at, outcome, summary) VALUES (?1, 'finished', ?2, ?2, 'blocked', ?3)",
                params![task_id, now, reason],
            )?;
        }
        let updated = tx.execute(
            "UPDATE tasks SET status='scheduled' WHERE id=?1 AND status IN ('todo','ready','running','blocked')",
            params![task_id],
        )?;
        if updated == 0 {
            tx.rollback()?;
            return Ok(false);
        }
        Self::append_event(
            &tx,
            task_id,
            None,
            "scheduled",
            json!({"reason": reason}),
            now,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Manual status move enforcing the upstream workflow matrix
    /// (`kanban_workflow.py` DEFAULT_WORKFLOW.manual). Illegal moves return a
    /// clear error — never silent success.
    pub fn set_status_manual(&mut self, task_id: &str, dst: &str, now: i64) -> Result<String> {
        if !VALID_STATUSES.contains(&dst) {
            return Err(anyhow::anyhow!(KanbanError::Other(format!(
                "invalid status `{dst}` (expected one of: {})",
                VALID_STATUSES.join(", ")
            ))));
        }
        let task = self.require_task(task_id)?;
        let src = task.status.clone();
        if src == dst {
            return Ok(dst.to_string()); // no-op move is legal
        }

        let allowed = manual_moves_allowed(&src);
        // Archiving is always legal from any status (upstream: archive is not part of the move matrix).
        if dst != ARCHIVED && !allowed.contains(&dst) {
            let err = KanbanError::IllegalTransition {
                id: task_id.to_string(),
                src,
                dst: dst.to_string(),
                allowed: allowed.join(", "),
            };
            return Err(anyhow::anyhow!(err));
        }

        // Upstream quirk: review → todo lands in ready (reopen path ignores target).
        let landing = if src == "review" && dst == "todo" {
            "ready"
        } else {
            dst
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE tasks SET status=?1, completed_at=CASE WHEN ?2='done' THEN ?3 ELSE completed_at END WHERE id=?4",
            params![landing, landing, now, task_id],
        )?;
        if updated == 0 {
            tx.rollback()?;
            return Err(anyhow::anyhow!(KanbanError::UnknownTask(
                task_id.to_string()
            )));
        }
        Self::append_event(
            &tx,
            task_id,
            None,
            "status_changed",
            json!({"from": src, "to": landing}),
            now,
        )?;
        tx.commit()?;

        if landing == "done" {
            let _ = self.recompute_ready(now);
        }
        Ok(landing.to_string())
    }

    /// Heartbeat: append a progress note AND extend active lease (upstream `kanban_heartbeat`).
    pub fn heartbeat(&mut self, task_id: &str, note: Option<&str>, now: i64) -> Result<bool> {
        let task = self.require_task(task_id)?;
        if !matches!(task.status.as_str(), "running" | "ready" | "claimed") {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let new_expires = now + DEFAULT_CLAIM_TTL_SECONDS;
        tx.execute(
            "UPDATE tasks SET claim_expires = MAX(COALESCE(claim_expires, 0), ?2), last_heartbeat_at = ?3 WHERE id = ?1",
            params![task_id, new_expires, now],
        )?;
        Self::append_event(&tx, task_id, None, "heartbeat", json!({"note": note}), now)?;
        tx.commit()?;
        Ok(true)
    }

    // ── Attachments (upstream `kanban_attach` / `store_attachment_bytes`) ────

    /// Store attachment bytes on disk + index row. Returns the attachment id.
    pub fn store_attachment(
        &mut self,
        task_id: &str,
        filename: &str,
        data: &[u8],
        content_type: Option<&str>,
        uploaded_by: Option<&str>,
        now: i64,
    ) -> Result<i64> {
        if data.len() > KANBAN_ATTACHMENT_MAX_BYTES {
            return Err(anyhow::anyhow!(KanbanError::Other(format!(
                "attachment exceeds {} bytes",
                KANBAN_ATTACHMENT_MAX_BYTES
            ))));
        }
        // Security: Verhindert Path-Traversal (`../` oder absolute Pfade) in `filename` & `task_id`.
        if task_id.contains("..") || task_id.contains(['/', '\\', ':', '\0']) {
            return Err(anyhow::anyhow!(KanbanError::Other(
                "invalid task_id for attachment storage".into()
            )));
        }
        let raw_name = filename.trim();
        if raw_name.is_empty()
            || raw_name.contains("..")
            || raw_name.contains(['/', '\\', ':', '\0'])
        {
            return Err(anyhow::anyhow!(KanbanError::Other(format!(
                "invalid attachment filename (path traversal rejected): {filename}"
            ))));
        }
        let safe_filename = std::path::Path::new(raw_name)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .ok_or_else(|| {
                anyhow::anyhow!(KanbanError::Other(format!(
                    "invalid attachment filename: {filename}"
                )))
            })?;
        self.require_task(task_id)?;
        let stored_path = match &self.attachments_root {
            Some(root) => {
                let dir = root.join(task_id);
                std::fs::create_dir_all(&dir)?;
                let path = dir.join(safe_filename);
                std::fs::write(&path, data)?;
                path
            }
            None => PathBuf::from(format!("<memory>/{task_id}/{safe_filename}")),
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO task_attachments (task_id, filename, stored_path, content_type, size, uploaded_by, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![task_id, safe_filename, stored_path.to_string_lossy(), content_type, data.len() as i64, uploaded_by, now],
        )?;
        let id = tx.last_insert_rowid();
        Self::append_event(
            &tx,
            task_id,
            None,
            "attached",
            json!({"filename": filename}),
            now,
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn list_attachments(&self, task_id: &str) -> Result<Vec<Attachment>> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM task_attachments WHERE task_id = ?1 ORDER BY id ASC")?;
        let rows = stmt.query_map(params![task_id], |r| {
            Ok(Attachment {
                id: r.get("id")?,
                task_id: r.get("task_id")?,
                filename: r.get("filename")?,
                stored_path: r.get("stored_path")?,
                content_type: r.get("content_type")?,
                size: r.get("size")?,
                uploaded_by: r.get("uploaded_by")?,
                created_at: r.get("created_at")?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_events(&self, task_id: &str) -> Result<Vec<Event>> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM task_events WHERE task_id = ?1 ORDER BY id ASC")?;
        let rows = stmt.query_map(params![task_id], |r| {
            let payload_str: String = r.get(4)?;
            Ok(Event {
                id: r.get(0)?,
                task_id: r.get(1)?,
                run_id: r.get(2)?,
                kind: r.get(3)?,
                payload: serde_json::from_str(&payload_str).unwrap_or(Value::Null),
                created_at: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Attempt history for a task, newest first (upstream `hermes kanban runs`).
    pub fn list_runs(&self, task_id: &str) -> Result<Vec<Run>> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM task_runs WHERE task_id = ?1 ORDER BY id DESC")?;
        let rows = stmt.query_map(params![task_id], |row| {
            Ok(Run {
                id: row.get("id")?,
                task_id: row.get("task_id")?,
                profile: row.get("profile")?,
                status: row.get("status")?,
                worker_pid: row.get("worker_pid")?,
                started_at: row.get("started_at")?,
                ended_at: row.get("ended_at")?,
                outcome: row.get("outcome")?,
                summary: row.get("summary")?,
                error: row.get("error")?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Assign or reassign a task (upstream `hermes kanban assign`); `None` clears the assignee.
    pub fn assign_task(&mut self, task_id: &str, profile: Option<&str>) -> Result<bool> {
        let updated = self.conn.execute(
            "UPDATE tasks SET assignee=?1 WHERE id=?2",
            params![profile, task_id],
        )?;
        Ok(updated == 1)
    }

    /// Per-status counts (upstream `hermes kanban stats`).
    pub fn status_counts(&self) -> Result<Vec<(String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM tasks GROUP BY status ORDER BY status")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Read-only preview of one dispatcher tick at time `now` (upstream
    /// `hermes kanban dispatch --dry-run`): what would be promoted, reclaimed and
    /// picked up. No state is mutated.
    pub fn dispatch_preview(&self, now: i64, cfg: &DispatcherConfig) -> DispatchResult {
        let mut res = DispatchResult::default();

        // 1. Would-be promotions (read-only mirror of `recompute_ready`).
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT id, status FROM tasks WHERE status IN ('todo', 'blocked')")
            && let Ok(candidates) =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            for c in candidates.flatten() {
                let (id, status) = c;
                if !self.parents_all_done(&id).unwrap_or(false) {
                    continue;
                }
                // Sticky block: latest event is an explicit 'blocked'.
                if self.latest_event_kind(&id).ok().flatten().as_deref() == Some("blocked")
                    && status == "blocked"
                {
                    continue;
                }
                if let Ok(Some(task)) = self.get_task_row(&id)
                    && task.consecutive_failures < DEFAULT_FAILURE_LIMIT
                {
                    res.promoted += 1;
                }
            }
        }

        // 2. Stale claims that would be reclaimed (TTL expired).
        let stale = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM tasks WHERE status='running' AND claim_expires IS NOT NULL AND claim_expires <= ?1",
                params![now],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        res.reclaimed = stale as usize;

        // 3. Ready tasks that would be picked up (priority DESC, created_at ASC).
        let mut running: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM tasks WHERE status='running'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, assignee FROM tasks WHERE status='ready' ORDER BY priority DESC, created_at ASC",
        )
            && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))) {
                for row in rows.flatten() {
                    let (_id, assignee) = row;
                    match &assignee {
                        Some(_) => {
                            if let Some(max) = cfg.max_in_progress
                                && running as usize >= max {
                                    break;
                                }
                            res.spawned += 1;
                            running += 1;
                        }
                        None => res.skipped_unassigned += 1,
                    }
                }
            }

        res
    }

    // ── Dispatcher (deterministic tick — no real timers) ─────────────────────

    fn reclaim_stale_task(
        &mut self,
        task_id: &str,
        active_run_id: Option<i64>,
        retry_status: &str,
        failures: i64,
        failure_limit: i64,
        now: i64,
    ) -> Result<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(run_id) = active_run_id {
            tx.execute(
                "UPDATE task_runs SET status='finished', ended_at=?1, outcome='reclaimed' WHERE id=?2 AND status='active'",
                params![now, run_id],
            )?;
        }
        let auto_blocked = if failures >= failure_limit {
            tx.execute(
                "UPDATE tasks SET status='blocked', consecutive_failures=?1, last_failure_error='claim expired (reclaimed)', current_run_id=NULL, claim_lock=NULL, claim_expires=NULL, worker_pid=NULL WHERE id=?2",
                params![failures, task_id],
            )?;
            // Upstream `_record_task_failure` carries the provenance so a later
            // unblock lands back in the review lane when applicable.
            Self::append_event(
                &tx,
                task_id,
                active_run_id,
                "gave_up",
                json!({"reason": "failure_limit", "source_status": retry_status}),
                now,
            )?;
            true
        } else {
            tx.execute(
                "UPDATE tasks SET status=?1, consecutive_failures=?2, current_run_id=NULL, claim_lock=NULL, claim_expires=NULL, worker_pid=NULL WHERE id=?3",
                params![retry_status, failures, task_id],
            )?;
            Self::append_event(
                &tx,
                task_id,
                active_run_id,
                "reclaimed",
                json!({"reason": "ttl_expired", "retry_status": retry_status}),
                now,
            )?;
            false
        };
        tx.commit()?;
        Ok(auto_blocked)
    }

    fn rollback_failed_spawn(
        &mut self,
        task_id: &str,
        run_id: i64,
        failures: i64,
        failure_limit: i64,
        now: i64,
    ) -> Result<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE task_runs SET status='finished', ended_at=?1, outcome='spawn_failed' WHERE id=?2 AND status='active'",
            params![now, run_id],
        )?;
        let auto_blocked = if failures >= failure_limit {
            tx.execute(
                "UPDATE tasks SET status='blocked', consecutive_failures=?1, last_failure_error='spawn failed', current_run_id=NULL, claim_lock=NULL, claim_expires=NULL, worker_pid=NULL WHERE id=?2",
                params![failures, task_id],
            )?;
            true
        } else {
            tx.execute(
                "UPDATE tasks SET status='ready', consecutive_failures=?1, current_run_id=NULL, claim_lock=NULL, claim_expires=NULL, worker_pid=NULL WHERE id=?2",
                params![failures, task_id],
            )?;
            false
        };
        tx.commit()?;
        Ok(auto_blocked)
    }

    /// One deterministic dispatcher tick at time `now` (epoch seconds).
    ///
    /// Mirrors upstream dispatch semantics (`kanban_db_dispatch.py`):
    /// 1. recompute readiness (promote todo/blocked with done parents),
    /// 2. reclaim stale claims (TTL expired) — count failures, trip the breaker,
    /// 3. pick up ready tasks in priority DESC / created_at ASC order while
    ///    running count < max_in_progress; spawn via `spawn_fn` (injected).
    pub fn dispatch_tick(
        &mut self,
        now: i64,
        cfg: &DispatcherConfig,
        spawn_fn: &mut dyn FnMut(&Task) -> Result<Option<i64>>,
    ) -> DispatchResult {
        let mut res = DispatchResult {
            promoted: self.recompute_ready(now),
            ..Default::default()
        };

        // 2. Reclaim stale claims (upstream `_reclaim_stale_claims`).
        let mut stmt = match self.conn.prepare(
            "SELECT id FROM tasks WHERE status='running' AND claim_expires IS NOT NULL AND claim_expires <= ?1",
        ) {
            Ok(s) => s,
            Err(_) => return res,
        };
        let stale: Vec<String> = match stmt.query_map(params![now], |r| r.get::<_, String>(0)) {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => return res,
        };
        drop(stmt);

        for row in stale {
            let task = match self.get_task_row(&row).ok().flatten() {
                Some(t) => t,
                None => continue,
            };
            // Where it was claimed from (upstream `_retry_status_for_run`): the run's
            // `claimed` event payload decides review vs ready.
            let retry_status = self.retry_status_for_run(&row);
            let active_run_id = self
                .latest_run(&row)
                .ok()
                .flatten()
                .filter(|r| r.status == "active")
                .map(|r| r.id);
            let failures = task.consecutive_failures + 1;
            match self.reclaim_stale_task(
                &row,
                active_run_id,
                &retry_status,
                failures,
                cfg.failure_limit,
                now,
            ) {
                Ok(auto_blocked) => {
                    if auto_blocked {
                        res.auto_blocked += 1;
                    }
                    res.reclaimed += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        task_id = %row,
                        error = %e,
                        "kanban reclaim transaction failed"
                    );
                    break;
                }
            }
        }

        // 3. Pick up ready tasks (upstream `_dispatch_lane_task` ordering).
        let mut stmt = match self.conn.prepare(
            "SELECT * FROM tasks WHERE status='ready' AND assignee IS NOT NULL ORDER BY priority DESC, created_at ASC",
        ) {
            Ok(s) => s,
            Err(_) => return res,
        };
        let ready: Vec<Task> = match stmt.query_map([], Self::row_to_task) {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => return res,
        };
        drop(stmt);

        let mut running_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM tasks WHERE status='running'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        for task in ready {
            if let Some(max) = cfg.max_in_progress
                && running_count as usize >= max
            {
                break;
            }
            match self.claim_task(
                &task.id,
                task.assignee.as_deref(),
                cfg.claim_ttl_seconds,
                now,
            ) {
                Ok(Some(run_id)) => match spawn_fn(&task) {
                    Ok(Some(pid)) => {
                        let _ = self.set_worker_pid(&task.id, pid);
                        running_count += 1;
                        res.spawned += 1;
                    }
                    Ok(None) | Err(_) => {
                        // Spawn failed: atomically close the run as spawn_failed, requeue/block,
                        // and clear current_run_id, claim_lock, claim_expires, worker_pid.
                        let failures = task.consecutive_failures + 1;
                        match self.rollback_failed_spawn(
                            &task.id,
                            run_id,
                            failures,
                            cfg.failure_limit,
                            now,
                        ) {
                            Ok(true) => res.auto_blocked += 1,
                            Ok(false) => {}
                            Err(e) => {
                                tracing::warn!(
                                    task_id = %task.id,
                                    run_id,
                                    error = %e,
                                    "kanban spawn-failure rollback transaction failed"
                                );
                            }
                        }
                    }
                },
                Ok(None) => continue, // lost CAS race / parents not done
                Err(_) => continue,
            }
        }

        res.skipped_unassigned = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM tasks WHERE status='ready' AND assignee IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0) as usize;

        res
    }
}

/// Dispatcher configuration (upstream `DispatcherConfig` subset).
#[derive(Debug, Clone)]
pub struct DispatcherConfig {
    /// Max concurrent running tasks per lane (None = unlimited).
    pub max_in_progress: Option<usize>,
    /// Consecutive failures before auto-block (upstream DEFAULT_FAILURE_LIMIT=2).
    pub failure_limit: i64,
    /// Claim TTL in seconds (upstream DEFAULT_CLAIM_TTL_SECONDS=900).
    pub claim_ttl_seconds: i64,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            max_in_progress: None,
            failure_limit: DEFAULT_FAILURE_LIMIT,
            claim_ttl_seconds: DEFAULT_CLAIM_TTL_SECONDS,
        }
    }
}

// ── Manual-move matrix (upstream kanban_workflow.py DEFAULT_WORKFLOW.manual) ──

/// Legal manual status moves from `src` (the measured PATCH /tasks/{id} matrix).
pub fn manual_moves_allowed(src: &str) -> Vec<&'static str> {
    match src {
        "triage" => vec!["todo", "ready"],
        "todo" => vec!["triage", "scheduled", "ready"],
        "scheduled" => vec!["triage", "todo", "ready"],
        "ready" => vec!["triage", "todo", "scheduled", "blocked", "review", "done"],
        "running" => vec![
            "triage",
            "todo",
            "scheduled",
            "ready",
            "blocked",
            "review",
            "done",
        ],
        "blocked" => vec!["triage", "todo", "scheduled", "ready", "done"],
        // Upstream quirk: review → todo lands in ready (reopen path).
        "review" => vec!["triage", "todo", "ready", "done"],
        "done" => vec!["triage", "todo", "ready"],
        ARCHIVED => vec!["triage", "todo", "ready"], // restore from archive
        _ => Vec::new(),
    }
}

// ── Tool schemas (upstream kanban_tools_schemas.py, byte-frozen) ──────────────

fn board_property() -> Value {
    json!({
        "type": "string",
        "description": "Board slug. Omit for the default board — same tool works on any board without a `boards` parameter."
    })
}

/// Upstream's `_schema` helper adds the `board` property to EVERY schema; mirror that so all
/// tools accept an optional board slug (parity with kanban_tools_schemas.py).
fn ensure_board_property(schema: &mut Value) {
    if let Some(props) = schema
        .get_mut("parameters")
        .and_then(|p| p.get_mut("properties"))
        && let Some(obj) = props.as_object_mut()
    {
        obj.entry("board".to_string())
            .or_insert_with(board_property);
    }
}

/// All 15 kanban tool schemas in upstream registration order.
pub fn kanban_tool_schemas() -> Vec<Value> {
    let mut v = vec![
        json!({
            "name": "kanban_show",
            "description": "Show one Kanban task's full state (comments included, comments limited to the 20 most recent by default). When the task is in `review`, the review details are included from the store.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string", "description": "Task ID (e.g. 't_abc123')."},
                    "comment_limit": {"type": ["integer", "null"], "minimum": 0, "description": "Max number of comments to include (0 = unset, default cap 20)."},
                    "board": board_property()
                },
                "required": ["task_id"]
            }
        }),
        json!({
            "name": "kanban_list",
            "description": "List Kanban task IDs and status for a board (the default board, or a specific tenant via `tenant=`).",
            "parameters": {
                "type": "object",
                "properties": {
                    "assignee": {"type": ["string", "null"], "description": "Optional assignee/profile filter."},
                    "status": {"type": "string", "enum": ["triage","todo","scheduled","ready","running","blocked","review","done","archived"], "description": "Optional task status filter."},
                    "tenant": {"type": ["string", "null"], "description": "Optional tenant slug (e.g. 'acme'); filters to that tenant's board."},
                    "include_archived": {"type": "boolean", "default": false, "description": "Include archived tasks when present."},
                    "limit": {"type": ["integer", "null"], "minimum": 1, "description": "Optional maximum rows to return (default 50, max 200)."},
                    "board": board_property()
                },
                "required": []
            }
        }),
        json!({
            "name": "kanban_complete",
            "description": "Mark a task done by default, or send it to review when `reviewer` is set. Use `block_reason` to block instead of completing.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "result": {"type": ["string", "null"], "description": "One-line outcome for the ledger."},
                    "summary": {"type": ["string", "null"], "description": "Optional short summary of what was produced."},
                    "metadata": {"type": ["object", "null"], "description": "Optional dict of structured facts about the attempt — files changed, metrics, decisions, anything useful to a reviewer. Pure JSON scalars/lists/dicts only."},
                    "reviewer": {"type": ["string", "null"], "description": "Profile name that must approve this task. Routed to `review` when set (or to that reviewer's review queue when `kanban.review_gates` is on); stored as request metadata otherwise."},
                    "expected_run_id": {"type": ["integer", "null"], "description": "When set, the completion only lands if this worker still owns the task's active run. If the run was reclaimed or replaced elsewhere, exit with a handoff note instead of writing state."},
                    "force": {"type": "boolean", "default": false, "description": "Force completion even when the task is not in an active state (e.g. already blocked)."}
                },
                "required": ["task_id"]
            }
        }),
        json!({
            "name": "kanban_block",
            "description": "Block a task — park it with a `reason` (no `kind` needed) or declare a hard dependency with `kind=\"dependency\"`. A blocked task is parked: its run ends and the dispatcher stops retrying it until an orchestrator unblocks it, promotes it, or schedules it. When you are waiting on another task to finish first, use `kind=\"dependency\"` so the board can record the edge and re-gate the child when the parent lands.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "reason": {"type": "string", "description": "What you are waiting for / what stopped forward motion, in one sentence."},
                    "kind": {"type": ["string", "null"], "enum": ["dependency","needs_input","capability","transient", null], "description": "Why the task is blocked. `\"dependency\"` = waiting on another task (the board re-gates this child automatically when the parent lands); `\"needs_input\"` = waiting on human input/clarification; `\"capability\"` = worker cannot make progress (tooling, access, skill). Defaults to `\"needs_input\"`."},
                    "expected_run_id": {"type": ["integer", "null"], "description": "When set, the block only lands if this worker still owns the task's active run. If the run was reclaimed or replaced elsewhere, exit with a handoff note instead of writing state."}
                },
                "required": ["task_id", "reason"]
            }
        }),
        json!({
            "name": "kanban_request_review",
            "description": "Request human review for a task — the default landing spot when work finishes unless the profile is set to auto-verify (auto-complete) or auto-manage (auto-promote). Everything the reviewer needs — what was built, how it was verified, and any artifacts or screenshots — must be in the `summary`, attached as files, or quoted in their paths. The reviewer has only this text on the other side.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "summary": {"type": "string", "description": "Human-facing review note: what was done, how it was verified, and anything the reviewer should focus on."},
                    "metadata": {"type": ["object", "null"], "description": "Optional dict of structured facts about the attempt (files changed, commands run, follow-ups)."},
                    "artifacts": {"type": ["array", "null"], "items": {"type": "string"}, "description": "Optional list of file paths or URLs worth reviewing. Each entry is stored verbatim in metadata — artifacts with no `artifact://` URI are non-clickable."},
                    "reviewer": {"type": ["string", "null"], "description": "Profile name the human review should route to, when known (e.g. a curator persona like \"Garuda\"). Stored as provenance; the orchestrator decides whether it can honor it."},
                    "expected_run_id": {"type": ["integer", "null"], "description": "When set, the transition only lands if this worker still owns the task's active run. If the run was reclaimed or replaced elsewhere, exit with a handoff note instead of writing state."},
                    "force": {"type": "boolean", "default": false, "description": "Force the review request even when the task is not in an active state (e.g. already blocked)."}
                },
                "required": ["task_id", "summary"]
            }
        }),
        json!({
            "name": "kanban_request_changes",
            "description": "Ask for changes on a review-phase task: record the concrete problems in the run, then send the task back to its implementer. The reason is stored with the run and shown to the implementer when they pick it up again.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "reason": {"type": "string", "description": "What must be changed, in one or two sentences."},
                    "expected_run_id": {"type": ["integer", "null"], "description": "When set, the transition only lands if this worker still owns the task's active run. If the run was reclaimed or replaced elsewhere, exit with a handoff note instead of writing state."}
                },
                "required": ["task_id", "reason"]
            }
        }),
        json!({
            "name": "kanban_heartbeat",
            "description": "Emit a heartbeat for a long-running task: append a short 'still working' note so the orchestrator (and humans) can see progress. Use it during bulky work — big generations, long loops, extensive tool calls — to separate you from a stuck worker.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "note": {"type": ["string", "null"], "description": "Optional short note of what is being done right now."}
                },
                "required": ["task_id"]
            }
        }),
        json!({
            "name": "kanban_comment",
            "description": "Append a comment to a task's thread — use for non-progress updates on the Kanban board: human replies, orchestration decisions, discussion. For plain progress events inside a running worker prefer `heartbeat`.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "body": {"type": "string"},
                    "author": {"type": ["string", "null"], "description": "Author name to record (defaults to the current profile)."}
                },
                "required": ["task_id", "body"]
            }
        }),
        json!({
            "name": "kanban_create",
            "description": "Create a Kanban task, optionally as a whole DAG of tasks. `tasks` is either a single task object or a list of them; each task gets an optional `parents` list of dependency edges within the batch. Returns `{task_id: ...}` for one task or `{task_ids: [...]}` for many.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "body": {"type": ["string", "null"]},
                    "assignee": {"type": ["string", "null"], "description": "Profile name that should run this task, for a concrete profile like 'sonnet' or 'opus'. For multi-agent profiles set `workspace_kind='worktree'` and pass `branch_name`; bare 'worktree' is not a valid assignee."},
                    "parents": {"type": ["array", "null"], "items": {"type": "string"}, "description": "Parent task IDs that must finish first."},
                    "priority": {"type": "integer", "default": 0, "description": "Priority; larger = more urgent."},
                    "tenant": {"type": ["string", "null"], "description": "Optional tenant slug for routing. Defaults to the active default tenant."},
                    "initial_status": {"type": ["string", "null"], "enum": ["running","blocked", null], "description": "Initial state: 'running' (default) or 'blocked' (parked for orchestrator ops)."},
                    "triage": {"type": "boolean", "default": false, "description": "True = the task needs a triage-phase owner look at it before it reaches ready."},
                    "idempotency_key": {"type": ["string", "null"], "description": "If set, a duplicate create with the same key returns the existing task instead of a new one."},
                    "skills": {"type": ["array", "null"], "items": {"type": "string"}, "description": "Skill names to bake into this task's worker brief. Because skills are loaded in the worker's own process, they only take effect when the assignee is a concrete profile (e.g. 'sonnet', 'opus') — not for generic roles."},
                    "max_runtime_seconds": {"type": ["integer", "null"], "minimum": 1, "description": "Per-task runtime cap (seconds). Worker overwrites its profile default when set; leave unset for the profile default."},
                    "project": {"type": ["string", "null"], "description": "Project code (e.g. 'wxp2') — teams / routing lane. Sets the project lane without requiring a full tenant."},
                    "created_by": {"type": ["string", "null"], "description": "Author to record on the created task(s). Defaults to the current profile."},
                    "tasks": {
                        "type": ["array", "object", "null"],
                        "items": {
                            "type": "object",
                            "properties": {
                                "title": {"type": "string"},
                                "body": {"type": ["string", "null"]},
                                "assignee": {"type": ["string", "null"]},
                                "parents": {"type": ["array", "null"], "items": {"type": "string"}},
                                "priority": {"type": "integer"},
                                "initial_status": {"type": ["string", "null"], "enum": ["running","blocked", null]},
                                "triage": {"type": "boolean"},
                                "skills": {"type": ["array", "null"], "items": {"type": "string"}},
                                "max_runtime_seconds": {"type": ["integer", "null"]},
                                "created_by": {"type": ["string", "null"]}
                            },
                            "required": ["title"]
                        },
                        "description": "Batch form: a list of task specs (each like the top-level fields) to create as one DAG. Parent/child links inside the batch are by array index."
                    }
                },
                "required": []
            }
        }),
        json!({
            "name": "kanban_link",
            "description": "Add a MUST-EXIST parent→child dependency edge between two Kanban tasks (both must exist). After linking, the child will not reach `ready` until the parent is `done`. Linking demotes the child from `ready` to `todo` automatically if it was already ready. Refuses self-links and cycles.",
            "parameters": {
                "type": "object",
                "properties": {
                    "parent_id": {"type": "string"},
                    "child_id": {"type": "string"}
                },
                "required": ["parent_id", "child_id"]
            }
        }),
        json!({
            "name": "kanban_unblock",
            "description": "Return a blocked/scheduled task to ready — or back to review when it left off in the review lane. Use after unblocking an external dependency, or to re-gate a parked task.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"}
                },
                "required": ["task_id"]
            }
        }),
        json!({
            "name": "kanban_attach",
            "description": "Attach a local file to a Kanban task by copying it into the task's attachment storage (content-hashed, deduplicated).",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "path": {"type": "string", "description": "Local file path to copy."},
                    "filename": {"type": ["string", "null"], "description": "Optional display filename override (binary-safe)."}
                },
                "required": ["task_id", "path"]
            }
        }),
        json!({
            "name": "kanban_attach_url",
            "description": "Attach an external URL to a Kanban task.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "url": {"type": "string"},
                    "title": {"type": ["string", "null"], "description": "Optional display title; defaults to the URL."}
                },
                "required": ["task_id", "url"]
            }
        }),
        json!({
        "name": "kanban_attachments",
        "description": "List a task's attachments.",
        "parameters": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"}
            },
            "required": ["task_id"]
            }
            }),
    ];
    for s in &mut v {
        ensure_board_property(s);
    }
    v
}

/// The 15 canonical kanban tool names in upstream registration order.
pub const KANBAN_TOOL_NAMES: [&str; 15] = [
    "kanban_show",
    "kanban_list",
    "kanban_complete",
    "kanban_block",
    "kanban_request_review",
    "kanban_request_changes",
    "kanban_heartbeat",
    "kanban_comment",
    "kanban_create",
    "kanban_link",
    "kanban_unblock",
    "kanban_attach",
    "kanban_attach_url",
    "kanban_attachments",
    "kanban_schedule",
];

/// Schema for `kanban_schedule` (upstream `_schedule_schema`).
pub fn kanban_schedule_schema() -> Value {
    json!({
        "name": "kanban_schedule",
        "description": "Park your task as 'scheduled' while waiting for time or an external event. This ends the current run and makes the task non-dispatchable until the orchestrator unblocks it.",
        "parameters": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "reason": {"type": ["string", "null"], "description": "Why the task is being scheduled (e.g. 'waiting for 03:00 run', 'retry after backoff')."}
            },
            "required": ["task_id"]
        }
    })
}

/// All 15 tool schemas including kanban_schedule (registration order).
pub fn all_kanban_tool_schemas() -> Vec<Value> {
    let mut v = kanban_tool_schemas();
    let mut sched = kanban_schedule_schema();
    ensure_board_property(&mut sched);
    v.push(sched);
    v
}

// ── Tool execution layer ──────────────────────────────────────────────────────

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Upstream `tool_error` shape.
fn tool_error(msg: &str) -> String {
    json!({"error": msg, "success": false}).to_string()
}

fn ok_payload(fields: Value) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert("ok".into(), Value::Bool(true));
    if let Some(obj_fields) = fields.as_object() {
        for (k, v) in obj_fields {
            obj.insert(k.clone(), v.clone());
        }
    }
    serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| tool_error("internal error"))
}

fn task_payload(task: &Task) -> Value {
    serde_json::to_value(task).unwrap_or(Value::Null)
}

/// Execute a kanban tool by canonical name (upstream `_handle_*` dispatch).
/// Returns the JSON string payload (`{"ok": true, ...}` or `tool_error`).
pub fn run_kanban_tool(name: &str, args: &Value) -> String {
    let board = args.get("board").and_then(Value::as_str);
    let now = now_ts();

    let mut kb = match KanbanBoard::open_for_board(board) {
        Ok(kb) => kb,
        Err(e) => return tool_error(&format!("failed to open kanban board: {e}")),
    };

    let result: Result<Value, String> = match name {
        "kanban_show" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() {
                return tool_error("task_id is required");
            }
            let Some(task) = kb.get_task(task_id).ok().flatten() else {
                return tool_error(&format!("task {task_id} not found"));
            };
            let comment_limit: i64 = args
                .get("comment_limit")
                .and_then(Value::as_u64)
                .map(|v| v as i64)
                .unwrap_or(20);
            let mut comments = kb.list_comments(task_id).ok().unwrap_or_default();
            let shown: Vec<Comment> = if comment_limit > 0 {
                let n = (comments.len() as i64).min(comment_limit);
                comments.split_off(comments.len() - n as usize)
            } else {
                vec![]
            };
            Ok(json!({
                "task": task_payload(&task),
                "comments": shown,
            }))
        }
        "kanban_list" => {
            let filter = ListFilter {
                status: args
                    .get("status")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                assignee: args
                    .get("assignee")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                tenant: args
                    .get("tenant")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                include_archived: args
                    .get("include_archived")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                limit: args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|v| (v as usize).clamp(1, 200))
                    .unwrap_or(50),
            };
            match kb.list_tasks(&filter) {
                Ok(tasks) => Ok(json!({"tasks": tasks, "count": tasks.len()})),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_complete" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() {
                return tool_error("task_id is required");
            }
            let opts = CompleteOpts {
                result: args
                    .get("result")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                summary: args
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                metadata: args.get("metadata").cloned(),
                expected_run_id: args.get("expected_run_id").and_then(Value::as_i64),
                force: args.get("force").and_then(Value::as_bool).unwrap_or(false),
            };
            match kb.complete_task(task_id, &opts, now) {
                Ok(true) => {
                    let task = kb.get_task(task_id).ok().flatten();
                    Ok(json!({"task": task.as_ref().map(task_payload)}))
                }
                Ok(false) => Err(format!(
                    "could not complete {task_id} (unknown id or not in an active state)"
                )),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_block" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            let reason = args.get("reason").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() || reason.is_empty() {
                return tool_error("task_id and reason are required");
            }
            let opts = BlockOpts {
                reason: reason.to_string(),
                kind: args.get("kind").and_then(Value::as_str).map(str::to_string),
                expected_run_id: args.get("expected_run_id").and_then(Value::as_i64),
            };
            match kb.block_task(task_id, &opts, now) {
                Ok(true) => {
                    let task = kb.get_task(task_id).ok().flatten();
                    Ok(json!({"task": task.as_ref().map(task_payload)}))
                }
                Ok(false) => Err(format!(
                    "could not block {task_id} (unknown id or not in an active state)"
                )),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_request_review" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            let summary = args.get("summary").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() || summary.is_empty() {
                return tool_error("task_id and summary are required");
            }
            match kb.request_review(
                task_id,
                summary,
                args.get("reviewer").and_then(Value::as_str),
                args.get("metadata").cloned(),
                args.get("expected_run_id").and_then(Value::as_i64),
                args.get("force").and_then(Value::as_bool).unwrap_or(false),
                now,
            ) {
                Ok((true, _)) => {
                    let task = kb.get_task(task_id).ok().flatten();
                    Ok(json!({"task": task.as_ref().map(task_payload)}))
                }
                Ok((false, reason)) => {
                    Err(reason.unwrap_or_else(|| format!("could not request review for {task_id}")))
                }
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_request_changes" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            let reason = args.get("reason").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() || reason.is_empty() {
                return tool_error("task_id and reason are required");
            }
            match kb.request_changes(
                task_id,
                reason,
                args.get("expected_run_id").and_then(Value::as_i64),
                now,
            ) {
                Ok((true, landing)) => Ok(json!({"landed": landing})),
                Ok((false, reason)) => {
                    Err(reason.unwrap_or_else(|| format!("could not request changes on {task_id}")))
                }
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_heartbeat" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() {
                return tool_error("task_id is required");
            }
            match kb.heartbeat(task_id, args.get("note").and_then(Value::as_str), now) {
                Ok(true) => Ok(json!({"task_id": task_id})),
                Ok(false) => Err(format!(
                    "could not heartbeat {task_id} (unknown id or not in an active state)"
                )),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_comment" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            let body = args.get("body").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() || body.is_empty() {
                return tool_error("task_id and body are required");
            }
            match kb.add_comment(
                task_id,
                args.get("author")
                    .and_then(Value::as_str)
                    .unwrap_or("agent"),
                body,
                now,
            ) {
                Ok(id) => Ok(json!({"comment_id": id})),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_create" => {
            // Single-task form (top-level fields) or batch form (`tasks`).
            if let Some(batch) = args.get("tasks").and_then(Value::as_array) {
                if batch.is_empty() {
                    return tool_error("tasks must not be empty");
                }
                let mut ids = Vec::new();
                for (i, spec) in batch.iter().enumerate() {
                    let title = spec.get("title").and_then(Value::as_str).unwrap_or("");
                    if title.is_empty() {
                        return tool_error(&format!("tasks[{i}].title is required"));
                    }
                    let opts = CreateTaskOpts {
                        title: title.to_string(),
                        body: spec.get("body").and_then(Value::as_str).map(str::to_string),
                        assignee: spec
                            .get("assignee")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        created_by: spec
                            .get("created_by")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        priority: spec.get("priority").and_then(Value::as_i64).unwrap_or(0),
                        parents: spec
                            .get("parents")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        triage: spec.get("triage").and_then(Value::as_bool).unwrap_or(false),
                        initial_status: if spec.get("initial_status").and_then(Value::as_str)
                            == Some("blocked")
                        {
                            "blocked"
                        } else {
                            "running"
                        },
                        idempotency_key: None,
                        tenant: args
                            .get("tenant")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    };
                    match kb.create_task(&opts, now) {
                        Ok(id) => ids.push(id),
                        Err(e) => return tool_error(&e.to_string()),
                    }
                }
                // Intra-batch parent links by index (upstream `_validate_children_graph` shape).
                for (i, spec) in batch.iter().enumerate() {
                    if let Some(parents) = spec.get("parents").and_then(Value::as_array) {
                        for p in parents {
                            if let Some(pi) = p.as_i64()
                                && pi >= 0
                                && pi < ids.len() as i64
                                && (pi as usize) != i
                            {
                                let _ = kb.link(&ids[pi as usize], &ids[i]);
                            }
                        }
                    }
                }
                return ok_payload(json!({"task_ids": ids}));
            }

            let title = args.get("title").and_then(Value::as_str).unwrap_or("");
            if title.is_empty() {
                return tool_error("title is required");
            }
            let opts = CreateTaskOpts {
                title: title.to_string(),
                body: args.get("body").and_then(Value::as_str).map(str::to_string),
                assignee: args
                    .get("assignee")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                created_by: args
                    .get("created_by")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                priority: args.get("priority").and_then(Value::as_i64).unwrap_or(0),
                parents: args
                    .get("parents")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                triage: args.get("triage").and_then(Value::as_bool).unwrap_or(false),
                initial_status: if args.get("initial_status").and_then(Value::as_str)
                    == Some("blocked")
                {
                    "blocked"
                } else {
                    "running"
                },
                idempotency_key: args
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                tenant: args
                    .get("tenant")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            match kb.create_task(&opts, now) {
                Ok(id) => Ok(json!({"task_id": id})),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_link" => {
            let parent = args.get("parent_id").and_then(Value::as_str).unwrap_or("");
            let child = args.get("child_id").and_then(Value::as_str).unwrap_or("");
            if parent.is_empty() || child.is_empty() {
                return tool_error("parent_id and child_id are required");
            }
            match kb.link(parent, child) {
                Ok(true) => Ok(json!({"parent_id": parent, "child_id": child})),
                Ok(false) => Err(format!("could not link {parent} -> {child}")),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_unblock" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() {
                return tool_error("task_id is required");
            }
            match kb.unblock_task(task_id, now) {
                true => Ok(json!({"task_id": task_id})),
                false => Err(format!(
                    "could not unblock {task_id} (unknown id or not blocked/scheduled)"
                )),
            }
        }
        "kanban_attach" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            let path = args.get("path").and_then(Value::as_str).unwrap_or("").trim();
            if task_id.is_empty() || path.is_empty() {
                return tool_error("task_id and path are required");
            }
            let guard = crate::guardrails::GuardrailConfig::from_configs(&std::collections::HashMap::new());
            if guard.path_blocked(path) {
                return tool_error(&format!(
                    "Pfad ist gesperrt (permissions.blocked_paths): {path}"
                ));
            }
            const MAX_KANBAN_ATTACH_BYTES: u64 = 50 * 1024 * 1024;
            let data = {
                use std::io::Read;
                // Audit NEW-2: `O_NOFOLLOW` + Regular-File-Check gegen Symlink-TOCTOU & FIFO-Hang.
                let file = match crate::file_ops::open_file_read_no_symlink(std::path::Path::new(path)) {
                    Ok(f) => f,
                    Err(e) => return tool_error(&format!("cannot read {path}: {e}")),
                };
                let mut buf = Vec::new();
                if let Err(e) = file
                    .take(MAX_KANBAN_ATTACH_BYTES.saturating_add(1))
                    .read_to_end(&mut buf)
                {
                    return tool_error(&format!("cannot read {path}: {e}"));
                }
                if (buf.len() as u64) > MAX_KANBAN_ATTACH_BYTES {
                    return tool_error(&format!(
                        "attachment too large (> {} bytes, limit {} MiB)",
                        MAX_KANBAN_ATTACH_BYTES,
                        MAX_KANBAN_ATTACH_BYTES / (1024 * 1024)
                    ));
                }
                buf
            };
            let filename = args
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    std::path::Path::new(path)
                        .file_name()
                        .map(|f| f.to_string_lossy().into_owned())
                });
            match kb.store_attachment(
                task_id,
                &filename.unwrap_or_else(|| "attachment".into()),
                &data,
                None,
                None,
                now,
            ) {
                Ok(id) => Ok(json!({"attachment_id": id})),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_attach_url" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            let url = args.get("url").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() || url.is_empty() {
                return tool_error("task_id and url are required");
            }
            // URL attachments are indexed as zero-byte rows (no disk bytes).
            match kb.store_attachment(
                task_id,
                &url.replace(
                    |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_',
                    "truncated",
                ),
                b"",
                Some("text/uri-list"),
                None,
                now,
            ) {
                Ok(id) => Ok(json!({"attachment_id": id})),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_attachments" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() {
                return tool_error("task_id is required");
            }
            match kb.list_attachments(task_id) {
                Ok(atts) => Ok(json!({"attachments": atts})),
                Err(e) => Err(e.to_string()),
            }
        }
        "kanban_schedule" => {
            let task_id = args.get("task_id").and_then(Value::as_str).unwrap_or("");
            if task_id.is_empty() {
                return tool_error("task_id is required");
            }
            match kb.schedule_task(
                task_id,
                args.get("reason").and_then(Value::as_str),
                args.get("expected_run_id").and_then(Value::as_i64),
                now,
            ) {
                Ok(true) => Ok(json!({"task_id": task_id})),
                Ok(false) => Err(format!(
                    "could not schedule {task_id} (unknown id or not in todo/ready/running/blocked)"
                )),
                Err(e) => Err(e.to_string()),
            }
        }
        _ => return tool_error(&format!("unknown kanban tool `{name}`")),
    };

    match result {
        Ok(fields) => ok_payload(fields),
        Err(msg) => tool_error(&msg),
    }
}

// ── Small helpers ─────────────────────────────────────────────────────────────

/// RFC4122-ish v4 UUID (no external dep; board task ids only).
fn uuid_v4() -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    now_ts().hash(&mut h);
    std::process::id().hash(&mut h);
    (0..8).for_each(|i| i.hash(&mut h));
    let a = h.finish();
    // Mix in randomness from the system time nanos for uniqueness.
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!(
        "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
        a & 0xffff_ffff,
        n & 0xffff,
        (n >> 16) & 0xfff,
        ((a >> 32) & 0xfff),
        (a ^ n as u64)
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Mutex, MutexGuard};

    /// Tests that relocate RUSTY_HERMES_STATE_ROOT share one process-global env var;
    /// serialize them to avoid cross-test races.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_env() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn temp_state_root() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kanban_test_{}_{}", std::process::id(), uuid_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        // Point the kanban state root at our temp dir for this test (serialized via ENV_LOCK).
        unsafe { std::env::set_var("RUSTY_HERMES_STATE_ROOT", &dir) };
        dir
    }

    fn board() -> KanbanBoard {
        KanbanBoard::open_in_memory().unwrap()
    }

    #[test]
    fn schema_matches_upstream_tables_and_columns() {
        let kb = board();
        // All 7 upstream tables exist (verbatim SCHEMA_SQL).
        for table in [
            "tasks",
            "task_links",
            "task_comments",
            "task_events",
            "task_runs",
            "task_attachments",
            "kanban_notify_subs",
        ] {
            let exists: bool = kb
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    params![table],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
                > 0;
            assert!(exists, "missing table {table}");
        }
        // Spot-check upstream columns on tasks (verbatim SCHEMA_SQL).
        let cols: Vec<String> = kb
            .conn
            .prepare("PRAGMA table_info(tasks)")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for col in [
            "id",
            "title",
            "body",
            "assignee",
            "status",
            "priority",
            "created_by",
            "created_at",
            "started_at",
            "completed_at",
            "workspace_kind",
            "workspace_path",
            "branch_name",
            "project_id",
            "claim_lock",
            "claim_expires",
            "tenant",
            "result",
            "idempotency_key",
            "consecutive_failures",
            "worker_pid",
            "worker_started_at",
            "last_failure_error",
            "max_runtime_seconds",
            "last_heartbeat_at",
            "current_run_id",
            "workflow_template_id",
            "current_step_key",
            "skills",
            "model_override",
            "provider_override",
            "reasoning_effort",
            "max_retries",
            "goal_mode",
            "goal_max_turns",
            "session_id",
            "block_kind",
            "block_recurrences",
        ] {
            assert!(
                cols.contains(&col.to_string()),
                "tasks missing column {col}"
            );
        }
        // task_attachments uses the upstream column names (stored_path/size/uploaded_by).
        let att_cols: Vec<String> = kb
            .conn
            .prepare("PRAGMA table_info(task_attachments)")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for col in [
            "id",
            "task_id",
            "filename",
            "stored_path",
            "content_type",
            "size",
            "uploaded_by",
            "created_at",
        ] {
            assert!(
                att_cols.contains(&col.to_string()),
                "task_attachments missing column {col}"
            );
        }
        // All 9 upstream indexes exist.
        for idx in [
            "idx_tasks_status",
            "idx_links_child",
            "idx_links_parent",
            "idx_comments_task",
            "idx_events_task",
            "idx_runs_task",
            "idx_runs_status",
            "idx_attachments_task",
            "idx_notify_task",
        ] {
            let exists: bool = kb
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?1",
                    params![idx],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
                > 0;
            assert!(exists, "missing index {idx}");
        }
    }

    #[test]
    fn board_crud_roundtrip_on_temp_state_root() {
        let _env = lock_env();
        let root = temp_state_root();
        // Board opens at <root>/kanban.db.
        let mut kb = KanbanBoard::open_for_board(None).unwrap();
        assert!(root.join("kanban.db").exists());

        let id = kb
            .create_task(
                &CreateTaskOpts {
                    title: "Test task".into(),
                    body: Some("body text".into()),
                    assignee: Some("worker-a".into()),
                    ..Default::default()
                },
                100,
            )
            .unwrap();

        let t = kb.get_task(&id).unwrap().unwrap();
        assert_eq!(t.title, "Test task");
        assert_eq!(t.status, "ready"); // no parents → ready
        assert_eq!(t.assignee.as_deref(), Some("worker-a"));

        // Comment roundtrip.
        let cid = kb.add_comment(&id, "human", "hello", 101).unwrap();
        let comments = kb.list_comments(&id).unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].id, cid);

        // Link roundtrip: parent done → child stays ready; parent open → todo.
        let pid = kb
            .create_task(
                &CreateTaskOpts {
                    title: "Parent".into(),
                    ..Default::default()
                },
                102,
            )
            .unwrap();
        assert!(kb.link(&pid, &id).unwrap());
        // Parent is ready (not done) → child demoted to todo.
        assert_eq!(kb.get_task(&id).unwrap().unwrap().status, "todo");

        let listed = kb
            .list_tasks(&ListFilter {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(listed.len(), 2);
    }

    #[test]
    fn idempotency_key_returns_existing_task() {
        let mut kb = board();
        let a = kb
            .create_task(
                &CreateTaskOpts {
                    title: "A".into(),
                    idempotency_key: Some("k1".into()),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        let b = kb
            .create_task(
                &CreateTaskOpts {
                    title: "B".into(),
                    idempotency_key: Some("k1".into()),
                    ..Default::default()
                },
                2,
            )
            .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn dispatcher_picks_up_ready_tasks_in_priority_order() {
        let mut kb = board();
        // Two ready tasks with different priorities; one unassigned.
        let low = kb
            .create_task(
                &CreateTaskOpts {
                    title: "low".into(),
                    assignee: Some("w".into()),
                    priority: 1,
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        let high = kb
            .create_task(
                &CreateTaskOpts {
                    title: "high".into(),
                    assignee: Some("w".into()),
                    priority: 9,
                    ..Default::default()
                },
                2,
            )
            .unwrap();
        let _unassigned = kb
            .create_task(
                &CreateTaskOpts {
                    title: "no-assignee".into(),
                    ..Default::default()
                },
                3,
            )
            .unwrap();

        let mut order: Vec<String> = vec![];
        let cfg = DispatcherConfig {
            max_in_progress: None,
            failure_limit: 2,
            claim_ttl_seconds: 900,
        };
        let res = kb.dispatch_tick(1000, &cfg, &mut |task| {
            order.push(task.id.clone());
            Ok(Some(42))
        });

        assert_eq!(res.spawned, 2);
        assert_eq!(order[0], high, "higher priority must be picked first");
        assert_eq!(kb.get_task(&high).unwrap().unwrap().status, "running");
        assert_eq!(kb.get_task(&low).unwrap().unwrap().status, "running");
        // Unassigned task stays ready and is counted as skipped.
        assert_eq!(res.skipped_unassigned, 1);
    }

    #[test]
    fn dispatcher_respects_max_in_progress() {
        let mut kb = board();
        for i in 0..3 {
            kb.create_task(
                &CreateTaskOpts {
                    title: format!("t{i}"),
                    assignee: Some("w".into()),
                    ..Default::default()
                },
                i as i64 + 1,
            )
            .unwrap();
        }
        let cfg = DispatcherConfig {
            max_in_progress: Some(2),
            failure_limit: 2,
            claim_ttl_seconds: 900,
        };
        let res = kb.dispatch_tick(1000, &cfg, &mut |_| Ok(Some(1)));
        assert_eq!(res.spawned, 2);
    }

    #[test]
    fn dispatcher_reclaims_stale_claims_and_trips_breaker() {
        let mut kb = board();
        let id = kb
            .create_task(
                &CreateTaskOpts {
                    title: "flaky".into(),
                    assignee: Some("w".into()),
                    ..Default::default()
                },
                1,
            )
            .unwrap();

        // Tick 1 at t=0: claim + spawn.
        let cfg = DispatcherConfig {
            max_in_progress: None,
            failure_limit: DEFAULT_FAILURE_LIMIT,
            claim_ttl_seconds: 60,
        };
        kb.dispatch_tick(0, &cfg, &mut |_| Ok(Some(1)));
        assert_eq!(kb.get_task(&id).unwrap().unwrap().status, "running");

        // Tick 2 at t=30 (within TTL): nothing reclaimed.
        let res = kb.dispatch_tick(30, &cfg, &mut |_| Ok(Some(1)));
        assert_eq!(res.reclaimed, 0);

        // Tick 3 at t=61 (TTL expired): reclaim → ready with failure count 1, then re-spawned in the same tick.
        let res = kb.dispatch_tick(61, &cfg, &mut |_| Ok(Some(2)));
        assert_eq!(res.reclaimed, 1);

        // Tick 4 at t=122 (second expiry): failure count hits limit → blocked.
        let res = kb.dispatch_tick(122, &cfg, &mut |_| Ok(Some(3)));
        assert_eq!(res.auto_blocked, 1);
        let t = kb.get_task(&id).unwrap().unwrap();
        assert_eq!(t.status, "blocked");
        assert_eq!(t.consecutive_failures, DEFAULT_FAILURE_LIMIT);
    }

    #[test]
    fn illegal_status_transition_returns_error() {
        let mut kb = board();
        let id = kb
            .create_task(
                &CreateTaskOpts {
                    title: "x".into(),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        // ready → running is NOT in the manual matrix (only via claim/dispatcher).
        let err = kb.set_status_manual(&id, "running", 2).unwrap_err();
        assert!(
            err.to_string().contains("illegal status transition"),
            "got: {err}"
        );
        assert!(err.to_string().contains("'ready' -> 'running'"));
        // State unchanged.
        assert_eq!(kb.get_task(&id).unwrap().unwrap().status, "ready");

        // done → running also illegal.
        kb.set_status_manual(&id, "done", 3).unwrap();
        let err = kb.set_status_manual(&id, "running", 4).unwrap_err();
        assert!(err.to_string().contains("illegal status transition"));
    }

    #[test]
    fn legal_manual_moves_follow_matrix() {
        let mut kb = board();
        let id = kb
            .create_task(
                &CreateTaskOpts {
                    title: "x".into(),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        // ready → blocked (manual) is legal.
        assert_eq!(kb.set_status_manual(&id, "blocked", 2).unwrap(), "blocked");
        // blocked → scheduled is legal.
        assert_eq!(
            kb.set_status_manual(&id, "scheduled", 3).unwrap(),
            "scheduled"
        );
        // scheduled → done is NOT in the matrix (must go through ready/running/review).
        assert!(kb.set_status_manual(&id, "done", 4).is_err());
        // Archive + restore.
        kb.set_status_manual(&id, "ready", 5).unwrap();
        kb.set_status_manual(&id, ARCHIVED, 6).unwrap();
        assert_eq!(kb.get_task(&id).unwrap().unwrap().status, ARCHIVED);
        assert_eq!(kb.set_status_manual(&id, "todo", 7).unwrap(), "todo"); // restore

        // review → todo lands in ready (upstream quirk).
        let id2 = kb
            .create_task(
                &CreateTaskOpts {
                    title: "y".into(),
                    ..Default::default()
                },
                8,
            )
            .unwrap();
        kb.set_status_manual(&id2, "review", 9).unwrap();
        assert_eq!(kb.set_status_manual(&id2, "todo", 10).unwrap(), "ready");
    }

    #[test]
    fn block_routing_dependency_vs_needs_input_and_loop_escalation() {
        let mut kb = board();
        // Task with an open parent: dependency block stays 'dependency'.
        let pid = kb
            .create_task(
                &CreateTaskOpts {
                    title: "p".into(),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        let cid = kb
            .create_task(
                &CreateTaskOpts {
                    title: "c".into(),
                    parents: vec![pid.clone()],
                    assignee: Some("w".into()),
                    ..Default::default()
                },
                2,
            )
            .unwrap();
        // Child is todo (parent open); promote to ready manually for the block test.
        kb.set_status_manual(&cid, "ready", 3).unwrap();

        let ok = kb
            .block_task(
                &cid,
                &BlockOpts {
                    reason: "waiting on parent".into(),
                    kind: Some("dependency".into()),
                    ..Default::default()
                },
                4,
            )
            .unwrap();
        assert!(ok);
        // Parent still open → stays 'blocked' with kind dependency.
        let t = kb.get_task(&cid).unwrap().unwrap();
        assert_eq!(t.status, "blocked");
        assert_eq!(t.block_kind.as_deref(), Some("dependency"));

        // Invalid kind is rejected clearly.
        let err = kb
            .block_task(
                &cid,
                &BlockOpts {
                    reason: "x".into(),
                    kind: Some("bogus".into()),
                    ..Default::default()
                },
                5,
            )
            .unwrap_err();
        assert!(err.to_string().contains("invalid block kind"));

        // Loop escalation: re-block same kind twice → triage.
        let id2 = kb
            .create_task(
                &CreateTaskOpts {
                    title: "loop".into(),
                    assignee: Some("w".into()),
                    ..Default::default()
                },
                6,
            )
            .unwrap();
        kb.block_task(
            &id2,
            &BlockOpts {
                reason: "r1".into(),
                kind: Some("needs_input".into()),
                ..Default::default()
            },
            7,
        )
        .unwrap();
        // Unblock to get back to ready.
        assert!(kb.unblock_task(&id2, 8));
        kb.block_task(
            &id2,
            &BlockOpts {
                reason: "r2".into(),
                kind: Some("needs_input".into()),
                ..Default::default()
            },
            9,
        )
        .unwrap();
        let t = kb.get_task(&id2).unwrap().unwrap();
        assert_eq!(
            t.status, "triage",
            "second same-kind block must escalate to triage"
        );
    }

    #[test]
    fn complete_task_requires_evidence_and_clears_counters() {
        let mut kb = board();
        let id = kb
            .create_task(
                &CreateTaskOpts {
                    title: "x".into(),
                    assignee: Some("w".into()),
                    ..Default::default()
                },
                1,
            )
            .unwrap();

        // Claim it so there is an active run (worker path).
        let run_id = kb
            .claim_task(&id, Some("w"), 900, 2)
            .unwrap()
            .expect("claim");

        // Empty completion by the proven worker without evidence → clear error.
        let err = kb
            .complete_task(
                &id,
                &CompleteOpts {
                    expected_run_id: Some(run_id),
                    ..Default::default()
                },
                3,
            )
            .unwrap_err();
        assert!(err.to_string().contains("empty completion"), "got: {err}");

        // With a result it completes and clears failure + block counters.
        kb.conn.execute("UPDATE tasks SET consecutive_failures=3, block_kind='needs_input', block_recurrences=1 WHERE id=?1", params![id]).unwrap();
        let ok = kb
            .complete_task(
                &id,
                &CompleteOpts {
                    result: Some("done".into()),
                    expected_run_id: Some(run_id),
                    ..Default::default()
                },
                4,
            )
            .unwrap();
        assert!(ok);
        let t = kb.get_task(&id).unwrap().unwrap();
        assert_eq!(t.status, "done");
        assert_eq!(t.consecutive_failures, 0);
        assert_eq!(t.block_recurrences, 0);

        // Completing a done task is a no-op (false), not an error.
        assert!(
            !kb.complete_task(
                &id,
                &CompleteOpts {
                    result: Some("again".into()),
                    ..Default::default()
                },
                5
            )
            .unwrap()
        );
    }

    #[test]
    fn review_flow_request_review_changes_complete() {
        let mut kb = board();
        let id = kb
            .create_task(
                &CreateTaskOpts {
                    title: "x".into(),
                    assignee: Some("w".into()),
                    ..Default::default()
                },
                1,
            )
            .unwrap();

        // Claim it (dispatcher-style) so there is an active run.
        let run_id = kb
            .claim_task(&id, Some("w"), 900, 2)
            .unwrap()
            .expect("claim");

        // Request review with the worker's run id → ok.
        let (ok, _fail) = kb
            .request_review(&id, "built it", None, None, Some(run_id), false, 3)
            .unwrap();
        assert!(ok);
        assert_eq!(kb.get_task(&id).unwrap().unwrap().status, "review");

        // Reviewer claims the review run.
        let review_run =
            claim_from_review(&mut kb, &id, Some("reviewer"), 900, 4).expect("review claim");

        // Request changes → back to implementer (upstream returns the implementer profile;
        // landing is ready because there are no parents).
        let (ok, implementer) = kb
            .request_changes(&id, "fix the tests", Some(review_run), 5)
            .unwrap();
        assert!(ok);
        assert_eq!(implementer.as_deref(), Some("w"));
        assert_eq!(kb.get_task(&id).unwrap().unwrap().status, "ready");

        // Re-claim and complete from review lane.
        let run2 = kb
            .claim_task(&id, Some("w"), 900, 6)
            .unwrap()
            .expect("reclaim");
        let (ok, _) = kb
            .request_review(&id, "fixed", None, None, Some(run2), false, 7)
            .unwrap();
        assert!(ok);
    }

    /// Claim a task from the review lane (upstream `claim_review_task`).
    fn claim_from_review(
        kb: &mut KanbanBoard,
        id: &str,
        claimer: Option<&str>,
        ttl: i64,
        now: i64,
    ) -> Result<i64> {
        kb.claim_review_task(id, claimer, ttl, now)?.ok_or_else(|| {
            anyhow::anyhow!("review claim lost (task not in review or parents reopened)")
        })
    }

    #[test]
    fn tool_schemas_shape_for_all_15_tools() {
        let schemas = all_kanban_tool_schemas();
        assert_eq!(schemas.len(), 15);
        for (schema, expected_name) in schemas.iter().zip(KANBAN_TOOL_NAMES.iter()) {
            assert_eq!(schema["name"].as_str().unwrap(), *expected_name);
            let params = &schema["parameters"];
            assert_eq!(params["type"].as_str().unwrap(), "object");
            // Every schema carries the board property (upstream parity).
            assert!(
                params["properties"]["board"].is_object(),
                "{expected_name} missing board property"
            );
        }
        // Spot-check required fields.
        let by_name: HashMap<&str, &Value> = schemas
            .iter()
            .map(|s| (s["name"].as_str().unwrap(), s))
            .collect();
        assert_eq!(
            by_name["kanban_show"]["parameters"]["required"],
            json!(["task_id"])
        );
        assert_eq!(
            by_name["kanban_block"]["parameters"]["required"],
            json!(["task_id", "reason"])
        );
        assert_eq!(
            by_name["kanban_request_review"]["parameters"]["required"],
            json!(["task_id", "summary"])
        );
        // kanban_list status enum matches upstream (8 workflow + archived).
        let status_enum = by_name["kanban_list"]["parameters"]["properties"]["status"]["enum"]
            .as_array()
            .unwrap();
        assert_eq!(status_enum.len(), 9);
    }

    #[test]
    fn all_kanban_tool_names_resolve_in_toolsets() {
        use crate::toolsets::{fork_tool_upstream_name, get_all_toolsets};
        let registry = get_all_toolsets();
        for name in KANBAN_TOOL_NAMES.iter() {
            // Identity mapping (kanban_* names are unchanged upstream).
            assert_eq!(fork_tool_upstream_name(name), *name);
            // Must resolve in at least one toolset's membership.
            let mut found = false;
            for info in &registry {
                if crate::toolsets::fork_tool_in_resolved_set(&info.resolved_tools, name) {
                    found = true;
                    break;
                }
            }
            assert!(found, "kanban tool `{name}` not present in any toolset");
        }
    }

    #[test]
    fn run_kanban_tool_end_to_end_on_temp_root() {
        let _env = lock_env();
        let _root = temp_state_root();
        // Create via the tool layer.
        let out = run_kanban_tool("kanban_create", &json!({"title": "e2e task"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true);
        let id = v["task_id"].as_str().unwrap().to_string();

        // Show it.
        let out = run_kanban_tool("kanban_show", &json!({"task_id": id}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["task"]["title"].as_str().unwrap(), "e2e task");

        // List it.
        let out = run_kanban_tool("kanban_list", &json!({}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["count"], 1);

        // Unknown tool → clear error, never fake success.
        let out = run_kanban_tool("kanban_bogus", &json!({}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
    }

    #[test]
    fn named_board_lives_under_boards_dir() {
        let _env = lock_env();
        let root = temp_state_root();
        KanbanBoard::open_for_board(Some("acme")).unwrap();
        assert!(
            root.join("kanban")
                .join("boards")
                .join("acme")
                .join("kanban.db")
                .exists()
        );
    }

    #[test]
    fn store_attachment_rejects_path_traversal_and_accepts_safe_names() {
        let mut b = KanbanBoard::open_in_memory().unwrap();
        let tid = b
            .create_task(
                &CreateTaskOpts {
                    title: "Attach test".into(),
                    ..Default::default()
                },
                100,
            )
            .unwrap();

        for bad in [
            "../evil.txt",
            "..\\evil.txt",
            "sub/dir.txt",
            "sub\\dir.txt",
            "C:evil.txt",
            "",
            "   ",
            "foo\0bar.txt",
        ] {
            assert!(
                b.store_attachment(&tid, bad, b"payload", None, None, 101)
                    .is_err(),
                "must reject dangerous attachment filename: {bad:?}"
            );
        }

        // Bad task_id with traversal is also rejected
        assert!(
            b.store_attachment("../escape", "ok.txt", b"payload", None, None, 101)
                .is_err()
        );

        let id = b
            .store_attachment(&tid, "report-v1.txt", b"hello", Some("text/plain"), Some("bot"), 102)
            .unwrap();
        assert!(id > 0);
        let list = b.list_attachments(&tid).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].filename, "report-v1.txt");
    }

    #[test]
    fn heartbeat_extends_claim_expires_and_updates_task_heartbeat_timestamp() {
        let mut b = KanbanBoard::open_in_memory().unwrap();
        let tid = b
            .create_task(
                &CreateTaskOpts {
                    title: "Long job".into(),
                    ..Default::default()
                },
                100,
            )
            .unwrap();
        b.assign_task(&tid, Some("worker")).unwrap();
        let run_id = b.claim_task(&tid, Some("worker"), 60, 100).unwrap();
        assert!(run_id.is_some(), "task must be claimed");

        let before = b.get_task(&tid).unwrap().unwrap();
        assert_eq!(before.claim_expires, Some(160));

        // Heartbeat at t=150 extends lease by DEFAULT_CLAIM_TTL_SECONDS & sets last_heartbeat_at
        let ok = b.heartbeat(&tid, Some("still working"), 150).unwrap();
        assert!(ok);

        let after = b.get_task(&tid).unwrap().unwrap();
        assert_eq!(after.claim_expires, Some(150 + DEFAULT_CLAIM_TTL_SECONDS));

        let hb_ts: Option<i64> = b
            .conn
            .query_row(
                "SELECT last_heartbeat_at FROM tasks WHERE id = ?1",
                params![tid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hb_ts, Some(150));
    }

    #[test]
    fn idempotency_unique_index_and_atomic_reclaim_rollback_clear_claim_fields() {
        let mut kb = KanbanBoard::open_in_memory().unwrap();
        let idx_exists: i64 = kb
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_tasks_idempotency_key'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_exists, 1);

        // Partial unique index allows multiple NULL idempotency_key rows, enforces uniqueness for non-NULL.
        let t1 = kb
            .create_task(
                &CreateTaskOpts {
                    title: "no-key-1".into(),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        let t2 = kb
            .create_task(
                &CreateTaskOpts {
                    title: "no-key-2".into(),
                    ..Default::default()
                },
                2,
            )
            .unwrap();
        assert_ne!(t1, t2);

        // Spawn failure rollback clears current_run_id, claim_expires, worker_pid atomically.
        let tid = kb
            .create_task(
                &CreateTaskOpts {
                    title: "spawn-fail".into(),
                    assignee: Some("worker".into()),
                    ..Default::default()
                },
                10,
            )
            .unwrap();
        let cfg = DispatcherConfig {
            max_in_progress: None,
            failure_limit: 2,
            claim_ttl_seconds: 60,
        };
        let res = kb.dispatch_tick(100, &cfg, &mut |_| Ok(None));
        assert_eq!(res.spawned, 0);
        let (status, cur_run, expires, wpid): (String, Option<i64>, Option<i64>, Option<i64>) = kb
            .conn
            .query_row(
                "SELECT status, current_run_id, claim_expires, worker_pid FROM tasks WHERE id = ?1",
                params![tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(status, "ready");
        assert_eq!(cur_run, None);
        assert_eq!(expires, None);
        assert_eq!(wpid, None);

        // Reclaim on TTL expiry also clears current_run_id, claim_expires, worker_pid when auto-blocked.
        kb.dispatch_tick(200, &cfg, &mut |_| Ok(Some(4242)));
        let res2 = kb.dispatch_tick(300, &cfg, &mut |_| Ok(Some(9999)));
        assert_eq!(res2.reclaimed, 1);
        assert_eq!(res2.auto_blocked, 1);
        let (status2, cur_run2, expires2, wpid2): (String, Option<i64>, Option<i64>, Option<i64>) =
            kb.conn
                .query_row(
                    "SELECT status, current_run_id, claim_expires, worker_pid FROM tasks WHERE id = ?1",
                    params![tid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
        assert_eq!(status2, "blocked");
        assert_eq!(cur_run2, None);
        assert_eq!(expires2, None);
        assert_eq!(wpid2, None);
    }
}
