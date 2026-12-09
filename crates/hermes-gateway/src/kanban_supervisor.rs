use hermes_agent::AgentLoop;
use hermes_state::SwappedDb;
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Default, Clone)]
pub struct DispatchOnceOutcome {
    pub promoted: usize,
    pub reclaimed: usize,
    pub spawned: usize,
    pub completed: usize,
    pub blocked: usize,
    pub skipped_unassigned: usize,
    pub task_ids: Vec<String>,
}

/// Führt einen einzelnen Live-Kanban-Dispatch-Tick aus (`spawn()`-Supervisor und CLI `hermes kanban dispatch`).
/// Bei `await_workers == true` wartet der Aufruf auf alle gestarteten Worker-Turns und zählt
/// abgeschlossene vs. blockierte Tasks exakt zurück.
pub async fn dispatch_once_now(
    board_name: Option<&str>,
    cfg: &hermes_tools::DispatcherConfig,
    agent: Arc<AgentLoop>,
    event_bus: Option<&tokio::sync::broadcast::Sender<String>>,
    await_workers: bool,
) -> anyhow::Result<DispatchOnceOutcome> {
    let mut board = hermes_tools::KanbanBoard::open_for_board(board_name)?;
    let now_secs = chrono::Utc::now().timestamp();
    let mut spawned_tasks: Vec<(String, String, Option<String>, String)> = Vec::new();
    let tick_res = board.dispatch_tick(now_secs, cfg, &mut |task| {
        let sid = format!("kanban-{}", task.id);
        if hermes_agent::is_turn_active(&sid) {
            return Ok(None);
        }
        spawned_tasks.push((
            task.id.clone(),
            task.title.clone(),
            Some(task.body.clone()),
            sid,
        ));
        // Echte Worker-PID zurückgeben (nie Ok(None)!), damit der Claim aktiv bleibt.
        Ok(Some(std::process::id() as i64))
    });

    let mut outcome = DispatchOnceOutcome {
        promoted: tick_res.promoted,
        reclaimed: tick_res.reclaimed,
        spawned: spawned_tasks.len(),
        skipped_unassigned: tick_res.skipped_unassigned,
        task_ids: spawned_tasks.iter().map(|(id, _, _, _)| id.clone()).collect(),
        ..Default::default()
    };

    let mut handles: Vec<tokio::task::JoinHandle<Option<bool>>> = Vec::new();
    for (task_id, title, body, sid) in spawned_tasks {
        let a = Arc::clone(&agent);
        let bname = board_name.map(str::to_string);
        if let Some(b) = event_bus {
            let _ = b.send(
                json!({
                    "type": "kanban_dispatched",
                    "task_id": task_id,
                    "title": title,
                    "session_id": sid,
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
                .to_string(),
            );
        }
        let h = tokio::spawn(async move {
            let body_block = body
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("\nDetails:\n{s}\n"))
                .unwrap_or_default();
            let prompt = format!(
                "[KANBAN-TASK {}]\nTitel: {}\n{}\nFühre diese Aufgabe aus, dokumentiere Ergebnisse und schließe sie über `kanban_complete` oder `kanban_block` ab (oder fasse das Ergebnis knapp zusammen).",
                task_id, title, body_block
            );
            let turn_res = a.run_turn(&sid, &prompt).await;
            let finished_now = chrono::Utc::now().timestamp();
            if let Ok(mut post_board) =
                hermes_tools::KanbanBoard::open_for_board(bname.as_deref())
            {
                let cur = post_board.get_task(&task_id).ok().flatten();
                let still_running = cur.as_ref().is_some_and(|t| t.status == "running");
                if still_running {
                    match turn_res {
                        Ok(turn) => {
                            let summary: String = turn.response.chars().take(1200).collect();
                            let ok = post_board
                                .complete_task(
                                    &task_id,
                                    &hermes_tools::kanban::CompleteOpts {
                                        result: Some("Abgeschlossen durch Kanban-Supervisor".to_string()),
                                        summary: Some(if summary.trim().is_empty() {
                                            "Turn ohne Textausgabe abgeschlossen".to_string()
                                        } else {
                                            summary
                                        }),
                                        metadata: None,
                                        expected_run_id: None,
                                        force: true,
                                    },
                                    finished_now,
                                )
                                .is_ok();
                            return Some(ok);
                        }
                        Err(e) => {
                            let active_run_id = cur.and_then(|t| t.current_run_id);
                            let _ = post_board.block_task(
                                &task_id,
                                &hermes_tools::kanban::BlockOpts {
                                    reason: format!("Worker-Turn fehlgeschlagen: {e}"),
                                    kind: Some("transient".to_string()),
                                    expected_run_id: active_run_id,
                                },
                                finished_now,
                            );
                            return Some(false);
                        }
                    }
                } else {
                    return cur.map(|t| t.status == "done");
                }
            }
            None
        });
        handles.push(h);
    }

    if await_workers {
        for h in handles {
            match h.await {
                Ok(Some(true)) => outcome.completed += 1,
                Ok(Some(false)) => outcome.blocked += 1,
                _ => outcome.blocked += 1,
            }
        }
    }
    Ok(outcome)
}

async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    let _ = rx.wait_for(|&v| v).await;
}

/// Startet den Hintergrund-Supervisor für:
/// 1. Periodisches Live-Kanban-Dispatching (`kanban.auto_dispatch=true`)
/// 2. Zeitgesteuerte Goal-Wakeups (`wake_at <= now`)
/// 3. Event-gesteuerte Goal-Wakeups (`wake_event` über `event_bus`)
///
/// Abonniert automatisch das Gateway-Daemon-Shutdown-Signal (`subscribe_daemon_shutdown`),
/// sodass beide Hintergrund-Tasks beim Herunterfahren sauber über `tokio::select!` enden.
pub fn spawn(
    db: SwappedDb,
    agent: Arc<AgentLoop>,
    event_bus: tokio::sync::broadcast::Sender<String>,
) {
    let shutdown_rx = crate::gateway_server::subscribe_daemon_shutdown();
    let _ = spawn_with_shutdown(db, agent, event_bus, shutdown_rx);
}

/// Startet Tick- und Event-Loop des Kanban-/Goal-Supervisors mit explizitem Shutdown-Receiver
/// (für sauberen Daemon-Shutdown und deterministische Unit-Tests).
pub fn spawn_with_shutdown(
    db: SwappedDb,
    agent: Arc<AgentLoop>,
    event_bus: tokio::sync::broadcast::Sender<String>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let db_tick = db.clone();
    let agent_tick = Arc::clone(&agent);
    let bus_tick = event_bus.clone();
    let mut shutdown_tick = shutdown_rx.clone();
    let tick_handle = tokio::spawn(async move {
        loop {
            if *shutdown_tick.borrow() {
                tracing::info!("Kanban-Supervisor Tick-Loop sauber per Shutdown-Signal beendet");
                break;
            }
            let cur_db = db_tick.current();
            let configs = cur_db.get_all_configs().unwrap_or_default();
            let interval_secs = configs
                .get("kanban.dispatch_interval_secs")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(15)
                .max(2);
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_tick) => {
                    tracing::info!("Kanban-Supervisor Tick-Loop sauber per Shutdown-Signal beendet");
                    break;
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(interval_secs)) => {}
            }

            // Globaler Not-Aus / Pause-Flag respektieren (ESTOP)
            if hermes_agent::goals::is_system_paused(&cur_db) {
                continue;
            }

            // 1. Live-Kanban-Dispatcher (Opt-in über `kanban.auto_dispatch=true`)
            let auto_dispatch = configs
                .get("kanban.auto_dispatch")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
                .unwrap_or(false);
            if auto_dispatch {
                let board_name = configs
                    .get("kanban.board")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let cfg = hermes_tools::DispatcherConfig::default();
                let _ = dispatch_once_now(
                    board_name.as_deref(),
                    &cfg,
                    Arc::clone(&agent_tick),
                    Some(&bus_tick),
                    false,
                )
                .await;
            }

            // 2. Zeitgesteuerte Goal-Wakeups
            let now_f64 = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
            if let Ok(due) = cur_db.list_due_goals(now_f64) {
                for g in due {
                    if hermes_agent::is_turn_active(&g.session_id) {
                        continue;
                    }
                    let _ = cur_db.set_goal_wake(&g.id, None, g.wake_event.as_deref());
                    let a = Arc::clone(&agent_tick);
                    let d = Arc::clone(&cur_db);
                    let gid = g.id.clone();
                    tokio::spawn(async move {
                        let _ = hermes_agent::goals::run_goal_step(&a, &d, &gid).await;
                    });
                }
            }
        }
    });

    // 3. Event-gesteuerte Goal-Wakeups
    let mut rx = event_bus.subscribe();
    let mut shutdown_evt = shutdown_rx;
    let event_handle = tokio::spawn(async move {
        loop {
            let recv_res = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_evt) => {
                    tracing::info!("Kanban-Supervisor Event-Loop sauber per Shutdown-Signal beendet");
                    break;
                }
                res = rx.recv() => res,
            };
            match recv_res {
                Ok(raw) => {
                    let Ok(evt) = serde_json::from_str::<serde_json::Value>(&raw) else {
                        continue;
                    };
                    let Some(evt_type) = evt["type"].as_str() else {
                        continue;
                    };
                    if evt_type == "goal_updated" {
                        continue;
                    }
                    let cur_db = db.current();
                    if hermes_agent::goals::is_system_paused(&cur_db) {
                        continue;
                    }
                    if let Ok(waiting) = cur_db.list_goals_waiting_for_event(evt_type) {
                        for g in waiting {
                            if hermes_agent::is_turn_active(&g.session_id) {
                                continue;
                            }
                            let _ = cur_db.set_goal_wake(&g.id, g.wake_at, None);
                            let a = Arc::clone(&agent);
                            let d = Arc::clone(&cur_db);
                            let gid = g.id.clone();
                            tokio::spawn(async move {
                                let _ = hermes_agent::goals::run_goal_step(&a, &d, &gid).await;
                            });
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    (tick_handle, event_handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dispatch_once_now_claims_runs_turn_and_completes_task() {
        let _guard = crate::test_env::ENV_LOCK.lock().await;
        struct EnvRestore(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                unsafe {
                    match &self.0 {
                        Some(v) => std::env::set_var("RUSTY_HERMES_STATE_ROOT", v),
                        None => std::env::remove_var("RUSTY_HERMES_STATE_ROOT"),
                    }
                    match &self.1 {
                        Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
                        None => std::env::remove_var("RUSTY_HERMES_HOME"),
                    }
                }
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let _restore = EnvRestore(
            std::env::var_os("RUSTY_HERMES_STATE_ROOT"),
            std::env::var_os("RUSTY_HERMES_HOME"),
        );
        unsafe {
            std::env::set_var("RUSTY_HERMES_STATE_ROOT", tmp.path());
            std::env::set_var("RUSTY_HERMES_HOME", tmp.path());
        }

        let llm_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_port = llm_l.local_addr().unwrap().port();
        let llm_app = axum::Router::new().fallback(axum::routing::any(|_b: axum::body::Bytes| async {
            axum::Json(json!({
                "id": "k1",
                "object": "chat.completion",
                "choices": [{ "message": { "role": "assistant", "content": "Kanban worker completed cleanly" }, "finish_reason": "stop" }],
                "usage": { "prompt_tokens": 6, "completion_tokens": 4 }
            }))
        }));
        let llm_srv = tokio::spawn(async move {
            let _ = axum::serve(llm_l, llm_app).await;
        });

        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("model.name", "test-model").unwrap();
        db.set_config("custom.endpoint.url", &format!("http://127.0.0.1:{llm_port}/v1"))
            .unwrap();
        db.set_config("OPENAI_API_KEY", "test-key").unwrap();
        let agent = Arc::new(AgentLoop::new(db));

        let mut kb = hermes_tools::KanbanBoard::open_for_board(Some("cli-dispatch-test")).unwrap();
        let now = chrono::Utc::now().timestamp();
        let task_id = kb
            .create_task(
                &hermes_tools::kanban::CreateTaskOpts {
                    title: "Live CLI dispatch test task".to_string(),
                    body: Some("Bearbeite dieses Arbeitspaket.".to_string()),
                    assignee: Some("worker-1".to_string()),
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        drop(kb);

        let cfg = hermes_tools::DispatcherConfig::default();
        let outcome = dispatch_once_now(Some("cli-dispatch-test"), &cfg, agent, None, true)
            .await
            .unwrap();
        assert_eq!(outcome.spawned, 1, "expected 1 spawned task: {outcome:?}");
        assert_eq!(outcome.completed, 1, "expected 1 completed task: {outcome:?}");
        assert_eq!(outcome.blocked, 0);
        assert_eq!(outcome.task_ids, vec![task_id.clone()]);

        let post = hermes_tools::KanbanBoard::open_for_board(Some("cli-dispatch-test")).unwrap();
        let task = post.get_task(&task_id).unwrap().unwrap();
        assert_eq!(task.status, "done");
        llm_srv.abort();
    }

    #[tokio::test]
    async fn spawn_with_shutdown_exits_tick_and_event_loops_cleanly_on_signal() {
        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let sw = SwappedDb::new(Arc::clone(&db));
        let agent = Arc::new(AgentLoop::new(db));
        let (bus_tx, _bus_rx) = tokio::sync::broadcast::channel::<String>(8);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let (tick_handle, event_handle) = spawn_with_shutdown(sw, agent, bus_tx, shutdown_rx);
        let _ = shutdown_tx.send_replace(true);

        tokio::time::timeout(std::time::Duration::from_secs(2), tick_handle)
            .await
            .expect("kanban tick loop must exit cleanly on shutdown signal")
            .expect("kanban tick loop must not panic");
        tokio::time::timeout(std::time::Duration::from_secs(2), event_handle)
            .await
            .expect("kanban event loop must exit cleanly on shutdown signal")
            .expect("kanban event loop must not panic");
    }
}
