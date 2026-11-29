use hermes_agent::AgentLoop;
use hermes_state::SwappedDb;
use serde_json::json;
use std::sync::Arc;

/// Startet den Hintergrund-Supervisor für:
/// 1. Periodisches Live-Kanban-Dispatching (`kanban.auto_dispatch=true`)
/// 2. Zeitgesteuerte Goal-Wakeups (`wake_at <= now`)
/// 3. Event-gesteuerte Goal-Wakeups (`wake_event` über `event_bus`)
pub fn spawn(
    db: SwappedDb,
    agent: Arc<AgentLoop>,
    event_bus: tokio::sync::broadcast::Sender<String>,
) {
    let db_tick = db.clone();
    let agent_tick = Arc::clone(&agent);
    let bus_tick = event_bus.clone();
    tokio::spawn(async move {
        loop {
            let cur_db = db_tick.current();
            let configs = cur_db.get_all_configs().unwrap_or_default();
            let interval_secs = configs
                .get("kanban.dispatch_interval_secs")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(15)
                .max(2);
            tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;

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
                if let Ok(mut board) = hermes_tools::KanbanBoard::open_for_board(board_name.as_deref())
                {
                    let now_secs = chrono::Utc::now().timestamp();
                    let cfg = hermes_tools::DispatcherConfig::default();
                    let mut spawned_tasks: Vec<(String, String, String)> = Vec::new();
                    let _res = board.dispatch_tick(now_secs, &cfg, &mut |task| {
                        let sid = format!("kanban-{}", task.id);
                        spawned_tasks.push((task.id.clone(), task.title.clone(), sid));
                        Ok(None)
                    });
                    for (task_id, title, sid) in spawned_tasks {
                        let a = Arc::clone(&agent_tick);
                        let b = bus_tick.clone();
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
                        tokio::spawn(async move {
                            let prompt = format!(
                                "[KANBAN-TASK {}]\n{}\nFühre diese Aufgabe aus und fasse das Ergebnis knapp zusammen.",
                                task_id, title
                            );
                            let _ = a.run_turn(&sid, &prompt).await;
                        });
                    }
                }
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
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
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
}
