//! Phase 2.7: Delegation Supervisor (Subagenten) & Session-Delegations-Tracking.

use super::*;

/// Anzahl aktuell laufender Subagent-Delegationen (globaler Concurrency-Cap).
pub(crate) static DELEGATION_RUNNING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub(crate) struct DelegationRunningGuard;

impl Drop for DelegationRunningGuard {
    fn drop(&mut self) {
        DELEGATION_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Eine Delegation, die von einem Subagenten im Hintergrund ausgeführt wird.
pub(crate) struct DelegationJob {
    pub(crate) id: String,
    pub(crate) parent_session_id: String,
    pub(crate) child_session_id: String,
    pub(crate) prompt: String,
    pub(crate) timeout_secs: u64,
    pub(crate) overrides: HashMap<String, String>,
    pub(crate) profile_db: Option<Arc<StateDb>>,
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

/// Führt eine Delegation aus: eigene Agent-Instanz + Session, Timeout und Status-Persistenz.
async fn run_delegation_job(db: SwappedDb, job: DelegationJob) {
    let _running_guard = DelegationRunningGuard;
    let agent = AgentLoop::from_swapped(db.clone());
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(job.timeout_secs),
        agent.run_turn_with_overrides(&job.child_session_id, &job.prompt, &job.overrides),
    )
    .await;

    let (status, summary, error) = match result {
        Ok(Ok(out)) if out.aborted => (
            "stopped",
            if out.response.trim().is_empty() {
                None
            } else {
                Some(out.response.chars().take(4000).collect::<String>())
            },
            Some("Subagent wurde gestoppt".to_string()),
        ),
        Ok(Ok(out)) => (
            "completed",
            Some(out.response.chars().take(4000).collect::<String>()),
            None,
        ),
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
    let _ = db.finish_delegation(&job.id, status, summary.as_deref(), error.as_deref());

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
}

/// Entnimmt alle in dieser Session noch nicht eingesammelten Subagent-Delegation-IDs (nach Turn-Ende).
pub fn take_session_delegations(session_id: &str) -> Vec<String> {
    session_delegations_map()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(session_id))
        .unwrap_or_default()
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
}
