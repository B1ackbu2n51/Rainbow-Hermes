//! Phase 2.7: Delegation Supervisor (Subagenten) & Session-Delegations-Tracking.

use super::*;

/// Anzahl aktuell laufender Subagent-Delegationen (globaler Concurrency-Cap).
pub(crate) static DELEGATION_RUNNING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Anzahl seriell in der Warteschlange wartender Subagent-Delegationen (`P1-10`).
pub(crate) static DELEGATION_QUEUED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Benachrichtigung, sobald ein laufender Subagent seinen Concurrency-Slot freigibt.
static DELEGATION_SLOT_NOTIFY: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

pub(crate) struct DelegationRunningGuard;

impl Drop for DelegationRunningGuard {
    fn drop(&mut self) {
        DELEGATION_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        DELEGATION_SLOT_NOTIFY.notify_waiters();
    }
}

struct DelegationQueuedGuard {
    active: bool,
}

impl Drop for DelegationQueuedGuard {
    fn drop(&mut self) {
        if self.active {
            DELEGATION_QUEUED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Maximale inline zurückgegebene Zeichenzahl in `result_summary` (v0.6.1: 4k -> 16k +
/// expliziter Kürzungshinweis & `delegate_task(action="result", offset, limit)`).
pub const DELEGATION_INLINE_SUMMARY_MAX_CHARS: usize = 16_000;

/// Eine Delegation, die von einem Subagenten im Hintergrund ausgeführt wird.
pub(crate) struct DelegationJob {
    pub(crate) id: String,
    pub(crate) parent_session_id: String,
    pub(crate) child_session_id: String,
    pub(crate) role: String,
    pub(crate) prompt: String,
    pub(crate) timeout_secs: u64,
    pub(crate) overrides: HashMap<String, String>,
    pub(crate) profile_db: Option<Arc<StateDb>>,
    /// `true`, wenn der Aufrufer `DELEGATION_RUNNING` bereits reserviert hat;
    /// `false`, wenn der Job in `DELEGATION_QUEUED` wartet und seriell startet (`P1-10`).
    pub(crate) slot_pre_acquired: bool,
    /// Effektives Concurrency-Limit, das beim Warten auf einen freien Slot gilt.
    pub(crate) max_concurrent: usize,
}

/// Begrenzter In-Memory-Cache für ungekürzte Subagent-Antworten (64 Einträge FIFO, Fallback ist Child-Session-DB).
static DELEGATION_FULL_RESULTS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::VecDeque<(String, String)>>,
> = std::sync::OnceLock::new();

pub(crate) fn cache_delegation_full_result(delegation_id: &str, full_response: &str) {
    let store = DELEGATION_FULL_RESULTS
        .get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::with_capacity(64)));
    if let Ok(mut guard) = store.lock() {
        guard.retain(|(k, _)| k != delegation_id);
        if guard.len() >= 64 {
            guard.pop_front();
        }
        guard.push_back((delegation_id.to_string(), full_response.to_string()));
    }
}

pub(crate) fn get_cached_delegation_full_result(delegation_id: &str) -> Option<String> {
    let store = DELEGATION_FULL_RESULTS
        .get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::with_capacity(64)));
    store
        .lock()
        .ok()
        .and_then(|g| g.iter().rev().find(|(k, _)| k == delegation_id).map(|(_, v)| v.clone()))
}

pub(crate) fn format_inline_delegation_summary(job_id: &str, response: &str) -> String {
    let total_chars = response.chars().count();
    if total_chars <= DELEGATION_INLINE_SUMMARY_MAX_CHARS {
        return response.to_string();
    }
    let head: String = response
        .chars()
        .take(DELEGATION_INLINE_SUMMARY_MAX_CHARS)
        .collect();
    format!(
        "{head}\n\n[… gekürzt bei {max}/{total_chars} Zeichen — nutze delegate_task(action=\"result\", id=\"{job_id}\", offset={max}, limit={max}) für den Rest]",
        max = DELEGATION_INLINE_SUMMARY_MAX_CHARS
    )
}

#[derive(Debug, Clone)]
pub(crate) struct CompletedDelegationNotice {
    pub(crate) id: String,
    pub(crate) role: String,
    pub(crate) status: String,
}

static COMPLETED_DELEGATION_NOTICES: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, Vec<CompletedDelegationNotice>>>,
> = std::sync::OnceLock::new();

fn completed_notices_map()
-> &'static std::sync::Mutex<HashMap<String, Vec<CompletedDelegationNotice>>> {
    COMPLETED_DELEGATION_NOTICES.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub(crate) fn push_completed_delegation_notice(
    parent_session_id: &str,
    id: &str,
    role: &str,
    status: &str,
) {
    if let Ok(mut guard) = completed_notices_map().lock() {
        let list = guard.entry(parent_session_id.to_string()).or_default();
        if !list.iter().any(|n| n.id == id) {
            list.push(CompletedDelegationNotice {
                id: id.to_string(),
                role: role.to_string(),
                status: status.to_string(),
            });
        }
    }
}

pub(crate) fn clear_completed_delegation_notice(parent_session_id: &str, delegation_id: &str) {
    if let Ok(mut guard) = completed_notices_map().lock()
        && let Some(list) = guard.get_mut(parent_session_id)
    {
        list.retain(|n| n.id != delegation_id);
        if list.is_empty() {
            guard.remove(parent_session_id);
        }
    }
}

pub(crate) fn take_completed_delegation_notices(
    parent_session_id: &str,
) -> Vec<CompletedDelegationNotice> {
    completed_notices_map()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(parent_session_id))
        .unwrap_or_default()
}

pub fn is_tracked_delegation_id(session_id: &str, delegation_id: &str) -> bool {
    session_delegations_map()
        .lock()
        .ok()
        .is_some_and(|g| {
            g.get(session_id)
                .is_some_and(|list| list.iter().any(|x| x == delegation_id))
        })
}

/// Warteschlange für Delegation-Jobs (Supervisor wird genau einmal gestartet).
static DELEGATION_QUEUE: std::sync::LazyLock<
    std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<DelegationJob>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

/// Startet den Delegation-Supervisor (idempotent). Muss aus einem Tokio-Runtime-Kontext aufgerufen werden.
pub fn start_delegation_supervisor(db: SwappedDb) {
    let mut guard = clarify_lock(&DELEGATION_QUEUE);
    if guard.is_none() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        *guard = Some(tx.clone());
        drop(guard);
        // Der Supervisor empfängt Jobs und spawnt pro Job einen Task außerhalb der Agent-Futures,
        // damit kein Send-Zyklus (execute_tool -> run_turn -> execute_tool) entsteht.
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let db_clone = db.clone();
                let scoped = job.profile_db.clone();
                tokio::spawn(async move {
                    if let Some(p_db) = scoped {
                        hermes_state::scope_profile_db(p_db, run_delegation_job(db_clone, job))
                            .await;
                    } else {
                        run_delegation_job(db_clone, job).await;
                    }
                });
            }
        });
    }
}

const FINISH_DELEGATION_MAX_RETRIES: usize = 3;

async fn finish_delegation_with_retry_async(
    db: &Arc<StateDb>,
    id: &str,
    status: &str,
    summary: Option<&str>,
    error: Option<&str>,
) {
    let mut last_err: Option<String> = None;
    for attempt in 0..FINISH_DELEGATION_MAX_RETRIES {
        match db.finish_delegation(id, status, summary, error) {
            Ok(_) => return,
            Err(e) => {
                last_err = Some(e.to_string());
                if attempt + 1 < FINISH_DELEGATION_MAX_RETRIES {
                    let delay_ms = 25u64 * (1u64 << attempt);
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
    if let Some(err) = last_err {
        hermes_state::runtime_log::append_log(
            "ERROR",
            "delegation",
            &format!(
                "db.finish_delegation('{id}', status='{status}') nach {FINISH_DELEGATION_MAX_RETRIES} Versuchen fehlgeschlagen: {err}"
            ),
        );
    }
}

fn finish_delegation_with_retry_sync(
    db: &Arc<StateDb>,
    id: &str,
    status: &str,
    summary: Option<&str>,
    error: Option<&str>,
) {
    let mut last_err: Option<String> = None;
    for attempt in 0..FINISH_DELEGATION_MAX_RETRIES {
        match db.finish_delegation(id, status, summary, error) {
            Ok(_) => return,
            Err(e) => {
                last_err = Some(e.to_string());
                if attempt + 1 < FINISH_DELEGATION_MAX_RETRIES {
                    let delay_ms = 25u64 * (1u64 << attempt);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
            }
        }
    }
    if let Some(err) = last_err {
        hermes_state::runtime_log::append_log(
            "ERROR",
            "delegation",
            &format!(
                "db.finish_delegation('{id}', status='{status}') im Drop-Guard nach {FINISH_DELEGATION_MAX_RETRIES} Versuchen fehlgeschlagen: {err}"
            ),
        );
    }
}

/// RAII-Guard, der garantiert, dass eine Delegation auch bei Panic oder Task-Cancel
/// nicht dauerhaft im Status `"running"` stecken bleibt.
struct DelegationCompletionGuard {
    target_db: Arc<StateDb>,
    delegation_id: String,
    parent_session_id: String,
    child_session_id: String,
    finished: bool,
}

impl Drop for DelegationCompletionGuard {
    fn drop(&mut self) {
        clear_child_session_overrides(&self.child_session_id);
        if !self.finished {
            let err_msg = "Subagent-Task abgebrochen oder abgestürzt (Panic/Cancel)";
            finish_delegation_with_retry_sync(
                &self.target_db,
                &self.delegation_id,
                "failed",
                None,
                Some(err_msg),
            );
            emit_agent_event(json!({
                "type": "delegation_completed",
                "session_id": self.parent_session_id,
                "delegation_id": self.delegation_id,
                "child_session": self.child_session_id,
                "child_session_id": self.child_session_id,
                "status": "failed",
                "result_summary": Value::Null,
                "error": err_msg,
                "timestamp": chrono::Utc::now().to_rfc3339()
            }));
        }
    }
}

/// Führt eine Delegation aus: eigene Agent-Instanz + Session, Timeout und Status-Persistenz.
async fn run_delegation_job(db: SwappedDb, job: DelegationJob) {
    let mut queued_guard = DelegationQueuedGuard {
        active: !job.slot_pre_acquired,
    };
    if !job.slot_pre_acquired {
        let cap = job.max_concurrent.max(1);
        loop {
            let db_cur = db.current();
            let already_done = db_cur
                .get_delegation(&job.id)
                .ok()
                .flatten()
                .is_some_and(|d| d.status != "running");
            if already_done || crate::turn_runtime::is_turn_cancelled(&job.child_session_id) {
                if !already_done {
                    let err_msg = "Subagent vor Start gestoppt";
                    finish_delegation_with_retry_async(
                        &db_cur,
                        &job.id,
                        "stopped",
                        None,
                        Some(err_msg),
                    )
                    .await;
                    emit_agent_event(json!({
                        "type": "delegation_completed",
                        "session_id": job.parent_session_id,
                        "delegation_id": job.id,
                        "child_session": job.child_session_id,
                        "child_session_id": job.child_session_id,
                        "status": "stopped",
                        "result_summary": Value::Null,
                        "error": err_msg,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    }));
                }
                clear_child_session_overrides(&job.child_session_id);
                return;
            }
            let notified = DELEGATION_SLOT_NOTIFY.notified();
            let cur = DELEGATION_RUNNING.load(std::sync::atomic::Ordering::SeqCst);
            if cur < cap
                && DELEGATION_RUNNING
                    .compare_exchange(
                        cur,
                        cur + 1,
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                    )
                    .is_ok()
            {
                break;
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
            }
        }
        queued_guard.active = false;
        DELEGATION_QUEUED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
    drop(queued_guard);
    let _running_guard = DelegationRunningGuard;
    let target_db = db.current();
    let mut completion_guard = DelegationCompletionGuard {
        target_db: Arc::clone(&target_db),
        delegation_id: job.id.clone(),
        parent_session_id: job.parent_session_id.clone(),
        child_session_id: job.child_session_id.clone(),
        finished: false,
    };
    register_child_session_overrides(&job.child_session_id, job.overrides.clone());
    let agent = AgentLoop::from_swapped(db.clone());
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(job.timeout_secs),
        agent.run_turn_with_overrides(&job.child_session_id, &job.prompt, &job.overrides),
    )
    .await;

    let (status, summary, error) = match result {
        Ok(Ok(out)) if out.aborted => {
            if !out.response.trim().is_empty() {
                cache_delegation_full_result(&job.id, &out.response);
            }
            (
                "stopped",
                if out.response.trim().is_empty() {
                    None
                } else {
                    Some(format_inline_delegation_summary(&job.id, &out.response))
                },
                Some("Subagent wurde gestoppt".to_string()),
            )
        }
        Ok(Ok(out)) => {
            cache_delegation_full_result(&job.id, &out.response);
            (
                "completed",
                Some(format_inline_delegation_summary(&job.id, &out.response)),
                None,
            )
        }
        Ok(Err(e)) => ("failed", None, Some(format!("{}", e))),
        Err(_) => {
            request_abort(&job.child_session_id);
            (
                "timed_out",
                None,
                Some(format!("Timeout nach {} s", job.timeout_secs)),
            )
        }
    };
    finish_delegation_with_retry_async(
        &target_db,
        &job.id,
        status,
        summary.as_deref(),
        error.as_deref(),
    )
    .await;
    completion_guard.finished = true;
    if is_tracked_delegation_id(&job.parent_session_id, &job.id) {
        push_completed_delegation_notice(&job.parent_session_id, &job.id, &job.role, status);
    }

    emit_agent_event(json!({
        "type": "delegation_completed",
        "session_id": job.parent_session_id,
        "delegation_id": job.id,
        "child_session": job.child_session_id,
        "child_session_id": job.child_session_id,
        "status": status,
        "result_summary": summary,
        "error": error,
        "timestamp": chrono::Utc::now().to_rfc3339()
    }));
}

/// Stellt ein Delegation-Job in die Warteschlange. `false` = Supervisor nicht gestartet.
pub(crate) fn queue_delegation_job(job: DelegationJob) -> bool {
    let guard = clarify_lock(&DELEGATION_QUEUE);
    match guard.as_ref() {
        Some(tx) => tx.send(job).is_ok(),
        None => false,
    }
}

static SESSION_DELEGATIONS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Vec<String>>>> =
    std::sync::OnceLock::new();

fn session_delegations_map() -> &'static std::sync::Mutex<HashMap<String, Vec<String>>> {
    SESSION_DELEGATIONS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub fn track_session_delegation(session_id: &str, delegation_id: &str) {
    if let Ok(mut guard) = session_delegations_map().lock() {
        let list = guard.entry(session_id.to_string()).or_default();
        if !list.iter().any(|x| x == delegation_id) {
            list.push(delegation_id.to_string());
        }
    }
}

pub fn clear_session_delegation(session_id: &str, delegation_id: &str) {
    if let Ok(mut guard) = session_delegations_map().lock()
        && let Some(list) = guard.get_mut(session_id)
    {
        list.retain(|x| x != delegation_id);
        if list.is_empty() {
            guard.remove(session_id);
        }
    }
    clear_completed_delegation_notice(session_id, delegation_id);
}

/// Entnimmt alle in dieser Session noch nicht eingesammelten Subagent-Delegation-IDs (nach Turn-Ende).
pub fn take_session_delegations(session_id: &str) -> Vec<String> {
    let _ = take_completed_delegation_notices(session_id);
    session_delegations_map()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(session_id))
        .unwrap_or_default()
}

/// Maps `child_session_id -> root_session_id` so nested subagents inherit the root session's
/// total spawn budget and external-protocol/platform security boundary.
static DELEGATION_ROOT_BY_CHILD: std::sync::OnceLock<std::sync::Mutex<HashMap<String, String>>> =
    std::sync::OnceLock::new();

/// Process-local total spawn counter keyed by root session (`delegation.max_total_spawns_per_tree`).
static DELEGATION_TREE_SPAWNS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, usize>>> =
    std::sync::OnceLock::new();

fn delegation_root_map() -> &'static std::sync::Mutex<HashMap<String, String>> {
    DELEGATION_ROOT_BY_CHILD.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn delegation_tree_spawns_map() -> &'static std::sync::Mutex<HashMap<String, usize>> {
    DELEGATION_TREE_SPAWNS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub fn resolve_root_session(session_id: &str) -> String {
    let guard = clarify_lock(delegation_root_map());
    let mut cur = session_id.to_string();
    for _ in 0..8 {
        match guard.get(&cur) {
            Some(parent) if parent != &cur => cur = parent.clone(),
            _ => break,
        }
    }
    cur
}

pub fn register_child_root(child_session_id: &str, root_session_id: &str) {
    let mut guard = clarify_lock(delegation_root_map());
    guard.insert(child_session_id.to_string(), root_session_id.to_string());
}

/// Reserves one spawn slot against `root_session_id`'s total tree cap (`max_total`).
/// Returns `Ok(new_count)` or `Err(current_count)` when cap is reached.
pub fn try_reserve_tree_spawn(
    root_session_id: &str,
    max_total: usize,
) -> std::result::Result<usize, usize> {
    let mut guard = clarify_lock(delegation_tree_spawns_map());
    let entry = guard.entry(root_session_id.to_string()).or_insert(0);
    if *entry >= max_total {
        return Err(*entry);
    }
    *entry += 1;
    Ok(*entry)
}

/// Rolls back one reserved spawn slot when job creation/enqueue fails before execution.
pub fn release_tree_spawn_on_error(root_session_id: &str) {
    let mut guard = clarify_lock(delegation_tree_spawns_map());
    if let Some(cnt) = guard.get_mut(root_session_id) {
        *cnt = cnt.saturating_sub(1);
    }
}

/// Aufgelöste Session-Standard-Policy für Subagents (1× pro Root-Session abgefragt oder via Matrix).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionSubagentPolicy {
    pub workspace_scope: String,
    pub sandbox_policy: String,
    pub approval_policy: String,
}

impl Default for SessionSubagentPolicy {
    fn default() -> Self {
        Self {
            workspace_scope: "inherit".to_string(),
            sandbox_policy: "inherit".to_string(),
            approval_policy: "inherit".to_string(),
        }
    }
}

impl SessionSubagentPolicy {
    pub fn strict_fail_closed() -> Self {
        Self {
            workspace_scope: "parent_cwd_only".to_string(),
            sandbox_policy: "strict_sandbox".to_string(),
            approval_policy: "inherit".to_string(),
        }
    }
}

/// Thread-sicherer pro-Session-Cache für die 1×-Abfrage beim ersten Subagenten (Key: `root_session_id`).
static SESSION_SUBAGENT_POLICY: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, SessionSubagentPolicy>>,
> = std::sync::OnceLock::new();

fn session_subagent_policy_map()
-> &'static std::sync::Mutex<HashMap<String, SessionSubagentPolicy>> {
    SESSION_SUBAGENT_POLICY.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub fn get_session_subagent_policy(root_session_id: &str) -> Option<SessionSubagentPolicy> {
    let key = root_session_id.trim();
    if key.is_empty() {
        return None;
    }
    clarify_lock(session_subagent_policy_map()).get(key).cloned()
}

pub fn set_session_subagent_policy(root_session_id: &str, policy: SessionSubagentPolicy) {
    let key = root_session_id.trim();
    if key.is_empty() {
        return;
    }
    clarify_lock(session_subagent_policy_map()).insert(key.to_string(), policy);
}

pub fn clear_session_subagent_policy(root_session_id: &str) -> bool {
    let key = root_session_id.trim();
    if key.is_empty() {
        return false;
    }
    clarify_lock(session_subagent_policy_map())
        .remove(key)
        .is_some()
}

/// Laufzeit-Override-Registry für aktive Subagent-Sessions, sodass `execute_tool_guarded` und
/// `execute_tool_guarded_inner` die Subagent-Overrides (`permissions.sandbox_mode`,
/// `terminal.workspace_dirs`, `terminal.cwd`, `security.approval_mode`,
/// `security.inherit_parent_live_lease_session`) ohne globalen DB-Schreibzugriff konsistent anwenden.
static CHILD_SESSION_OVERRIDES: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, HashMap<String, String>>>,
> = std::sync::OnceLock::new();

fn child_session_overrides_map()
-> &'static std::sync::Mutex<HashMap<String, HashMap<String, String>>> {
    CHILD_SESSION_OVERRIDES.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub fn register_child_session_overrides(
    child_session_id: &str,
    overrides: HashMap<String, String>,
) {
    let key = child_session_id.trim();
    if key.is_empty() {
        return;
    }
    clarify_lock(child_session_overrides_map()).insert(key.to_string(), overrides);
}

pub fn get_child_session_overrides(session_id: &str) -> Option<HashMap<String, String>> {
    let key = session_id.trim();
    if key.is_empty() {
        return None;
    }
    clarify_lock(child_session_overrides_map()).get(key).cloned()
}

pub fn clear_child_session_overrides(child_session_id: &str) {
    let key = child_session_id.trim();
    if key.is_empty() {
        return;
    }
    clarify_lock(child_session_overrides_map()).remove(key);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn track_clear_and_take_session_delegations_are_isolated() {
        let s1 = format!("del_s1_{}", uuid::Uuid::new_v4().simple());
        let s2 = format!("del_s2_{}", uuid::Uuid::new_v4().simple());

        track_session_delegation(&s1, "d1");
        track_session_delegation(&s1, "d1"); // duplicate ignored
        track_session_delegation(&s1, "d2");
        track_session_delegation(&s2, "d3");

        clear_session_delegation(&s1, "d1");
        assert_eq!(take_session_delegations(&s1), vec!["d2".to_string()]);
        assert!(take_session_delegations(&s1).is_empty());
        assert_eq!(take_session_delegations(&s2), vec!["d3".to_string()]);
    }

    #[test]
    fn delegation_completion_guard_marks_running_delegation_failed_on_drop() {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let parent = "parent-guard-test";
        let child = "subagent_guard01";
        let del_id = "del-guard-001";
        db.create_session(parent, "chat", None).unwrap();
        db.create_session(child, "delegation", None).unwrap();
        db.create_delegation(del_id, parent, child, "test goal", None)
            .unwrap();

        {
            let _guard = DelegationCompletionGuard {
                target_db: Arc::clone(&db),
                delegation_id: del_id.to_string(),
                parent_session_id: parent.to_string(),
                child_session_id: child.to_string(),
                finished: false,
            };
            // Drop without marking finished -> simulates panic or task cancellation
        }

        let rec = db.get_delegation(del_id).unwrap().expect("delegation exists");
        assert_eq!(rec.status, "failed");
        assert!(rec.error.as_deref().unwrap_or("").contains("Panic/Cancel"));
    }

    #[test]
    fn delegation_tree_spawn_cap_tracks_root_across_nested_children() {
        let root = format!("root_tree_{}", uuid::Uuid::new_v4().simple());
        let child1 = format!("subagent_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let child2 = format!("subagent_d2_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);

        assert_eq!(resolve_root_session(&root), root);
        assert_eq!(try_reserve_tree_spawn(&root, 2), Ok(1));
        register_child_root(&child1, &root);
        assert_eq!(resolve_root_session(&child1), root);

        assert_eq!(try_reserve_tree_spawn(&resolve_root_session(&child1), 2), Ok(2));
        register_child_root(&child2, &resolve_root_session(&child1));
        assert_eq!(resolve_root_session(&child2), root);

        // Cap reached for root tree
        assert_eq!(try_reserve_tree_spawn(&resolve_root_session(&child2), 2), Err(2));

        // Rollback frees slot on enqueue error
        release_tree_spawn_on_error(&root);
        assert_eq!(try_reserve_tree_spawn(&root, 2), Ok(2));
    }

    #[test]
    fn v059_session_subagent_policy_cache_and_child_overrides_are_isolated_and_cleaned() {
        let root_a = format!("root_pol_a_{}", uuid::Uuid::new_v4().simple());
        let root_b = format!("root_pol_b_{}", uuid::Uuid::new_v4().simple());
        assert!(get_session_subagent_policy(&root_a).is_none());

        let chosen = SessionSubagentPolicy {
            workspace_scope: "parent_cwd_only".to_string(),
            sandbox_policy: "strict_sandbox".to_string(),
            approval_policy: "ask_always".to_string(),
        };
        set_session_subagent_policy(&root_a, chosen.clone());
        assert_eq!(get_session_subagent_policy(&root_a), Some(chosen));
        assert!(get_session_subagent_policy(&root_b).is_none());
        assert!(clear_session_subagent_policy(&root_a));
        assert!(get_session_subagent_policy(&root_a).is_none());

        let child = format!("subagent_ov_{}", uuid::Uuid::new_v4().simple());
        let mut ov = HashMap::new();
        ov.insert("permissions.sandbox_mode".to_string(), "project".to_string());
        register_child_session_overrides(&child, ov);
        assert_eq!(
            get_child_session_overrides(&child)
                .and_then(|m| m.get("permissions.sandbox_mode").cloned())
                .as_deref(),
            Some("project")
        );
        clear_child_session_overrides(&child);
        assert!(get_child_session_overrides(&child).is_none());
    }
}
