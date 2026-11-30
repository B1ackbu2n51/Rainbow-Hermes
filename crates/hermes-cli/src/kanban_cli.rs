//! WP-1.4: `hermes kanban` CLI subcommand (Parität zu upstream `hermes_cli/kanban.py`).
//!
//! Mirrors the core board operations of the upstream parser tree for everything the Rust
//! store supports: init, create, list, show, assign, link/unlink, claim, comment, runs,
//! complete, block, unblock, schedule, request-review, request-changes, promote, heartbeat,
//! stats and dispatch (dry-run preview). Subcommands that depend on features not yet ported
//! (multi-board management, swarm graphs, LLM triage specify/decompose, gateway notify-*,
//! worker logs/tail/watch) are intentionally omitted.

use anyhow::{Result, anyhow};
use clap::Subcommand;
use hermes_tools::kanban::{
    BlockOpts, CompleteOpts, CreateTaskOpts, DispatcherConfig, KanbanBoard, ListFilter,
};
use serde_json::json;

/// Current epoch seconds (the store's time base).
fn now_secs() -> Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64)
}

/// Active profile from the environment (upstream uses $HERMES_PROFILE).
fn profile_env() -> Option<String> {
    std::env::var("HERMES_PROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

#[derive(Subcommand)]
pub enum KanbanAction {
    /// Create kanban.db if missing (idempotent)
    Init,
    /// Create a new task
    Create {
        /// Task title
        title: String,
        /// Optional opening post
        #[arg(long)]
        body: Option<String>,
        /// Profile name to assign
        #[arg(long)]
        assignee: Option<String>,
        /// Parent task id (repeatable)
        #[arg(long)]
        parent: Vec<String>,
        /// Tenant namespace
        #[arg(long)]
        tenant: Option<String>,
        /// Priority tiebreaker
        #[arg(long, default_value_t = 0)]
        priority: i64,
        /// Park in triage — a specifier will flesh out the spec and promote to todo
        #[arg(long)]
        triage: bool,
        /// Author name recorded on the task (default: user)
        #[arg(long, default_value = "user")]
        created_by: String,
        /// Initial card status ('blocked' parks for human ops; default 'running')
        #[arg(long, value_parser = ["running", "blocked"], default_value = "running")]
        initial_status: &'static str,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
    /// List tasks
    List {
        /// Filter by $HERMES_PROFILE as assignee
        #[arg(long)]
        mine: bool,
        /// Assignee/profile filter
        #[arg(long)]
        assignee: Option<String>,
        /// Status filter (triage|todo|scheduled|ready|running|blocked|review|done|archived)
        #[arg(long)]
        status: Option<String>,
        /// Tenant namespace
        #[arg(long)]
        tenant: Option<String>,
        /// Include archived tasks
        #[arg(long)]
        archived: bool,
        /// Maximum rows to return (default 50, max 200)
        #[arg(long)]
        limit: Option<usize>,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show a task with comments + events
    Show {
        task_id: String,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
    /// Assign or reassign a task ('none' unassigns)
    Assign {
        task_id: String,
        /// Profile name (or 'none' to unassign)
        profile: String,
    },
    /// Add a parent->child dependency
    Link { parent_id: String, child_id: String },
    /// Remove a parent->child dependency
    Unlink { parent_id: String, child_id: String },
    /// Atomically claim a ready task (prints the new run id)
    Claim {
        task_id: String,
        /// Claim TTL in seconds (default: 900)
        #[arg(long, default_value_t = 900)]
        ttl: i64,
    },
    /// Append a comment
    Comment {
        task_id: String,
        /// Comment body
        text: Vec<String>,
        /// Author name (default: $HERMES_PROFILE or 'user')
        #[arg(long)]
        author: Option<String>,
    },
    /// Show attempt history for a task (one row per run)
    Runs {
        task_id: String,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
    /// Mark one or more tasks done
    Complete {
        /// One or more task ids
        task_ids: Vec<String>,
        /// Result summary
        #[arg(long)]
        result: Option<String>,
        /// Structured handoff summary for downstream tasks (falls back to --result)
        #[arg(long)]
        summary: Option<String>,
        /// JSON dict of structured facts stored on the closing run
        #[arg(long)]
        metadata: Option<String>,
        /// Override the live-claim guard (complete a running, claimed task without owning its run)
        #[arg(long)]
        force: bool,
    },
    /// Mark one or more tasks blocked
    Block {
        task_id: String,
        /// Reason (also appended as a comment)
        reason: Vec<String>,
        /// Typed block kind (dependency|needs_input|capability|transient)
        #[arg(long)]
        kind: Option<String>,
    },
    /// Return blocked/scheduled tasks to ready, or todo while parents remain open
    Unblock { task_ids: Vec<String> },
    /// Park a task in Scheduled (waiting on time, not human input)
    Schedule {
        task_id: String,
        /// Reason/timing note (also appended as a comment)
        reason: Vec<String>,
    },
    /// Move a task to 'review' (implementation done, awaiting review) — NOT a block
    RequestReview {
        task_id: String,
        /// What was implemented and how it was verified — shown to the reviewer
        #[arg(long)]
        summary: Option<String>,
        /// Optional reviewer profile; reassigns the task before review dispatch
        #[arg(long)]
        reviewer: Option<String>,
        /// Override the live-claim guard (move a running, claimed task without owning its run)
        #[arg(long)]
        force: bool,
    },
    /// Reviewer verdict: return the active review run to its implementer
    RequestChanges {
        task_id: String,
        /// Concrete changes required before re-review
        reason: Vec<String>,
    },
    /// Manually move a todo/blocked task to ready (recovery path)
    Promote {
        task_id: String,
        /// Audit-trail reason (recorded on the task_events row)
        reason: Vec<String>,
    },
    /// Emit a heartbeat event for a running task (worker liveness signal)
    Heartbeat {
        task_id: String,
        /// Optional short note attached to the heartbeat event
        #[arg(long)]
        note: Option<String>,
    },
    /// Per-status counts
    Stats {
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
    /// One dispatcher pass preview: reclaim stale, promote ready, pick up workers
    Dispatch {
        /// Don't actually mutate state; just print what would happen
        #[arg(long)]
        dry_run: bool,
        /// Cap number of spawns this pass
        #[arg(long)]
        max: Option<usize>,
        /// Auto-block a task after this many consecutive non-success attempts (default: 2)
        #[arg(long, default_value_t = 2)]
        failure_limit: i64,
    },
}

/// Entry point for `hermes kanban …` (mirrors upstream `kanban_command`).
pub async fn cmd_kanban(
    db: std::sync::Arc<hermes_state::StateDb>,
    agent: std::sync::Arc<hermes_agent::AgentLoop>,
    board: Option<String>,
    action: KanbanAction,
) -> Result<()> {
    let now = now_secs()?;
    match action {
        KanbanAction::Init => {
            let kb = KanbanBoard::open_for_board(board.as_deref())?;
            // Touch the DB so an empty board file exists (idempotent).
            kb.status_counts()?;
            println!(
                "Kanban-DB initialisiert: {}",
                hermes_tools::kanban::kanban_db_path(board.as_deref()).display()
            );
        }

        KanbanAction::Create {
            title,
            body,
            assignee,
            parent,
            tenant,
            priority,
            triage,
            created_by,
            initial_status,
            json: as_json,
        } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            let opts = CreateTaskOpts {
                title,
                body,
                assignee,
                created_by: Some(created_by),
                priority,
                parents: parent,
                triage,
                initial_status,
                idempotency_key: None,
                tenant,
            };
            let id = kb.create_task(&opts, now)?;
            if as_json {
                println!("{}", json!({"id": id}));
            } else {
                match kb.get_task(&id)? {
                    Some(t) => println!("Erstellt: {} [{}] {}", t.id, t.status, t.title),
                    None => println!("Erstellt: {id}"),
                }
            }
        }

        KanbanAction::List {
            mine,
            assignee,
            status,
            tenant,
            archived,
            limit,
            json: as_json,
        } => {
            let kb = KanbanBoard::open_for_board(board.as_deref())?;
            let mut filter = ListFilter {
                status,
                assignee,
                tenant,
                include_archived: archived,
                limit: limit.unwrap_or(50).clamp(1, 200),
            };
            if mine {
                filter.assignee = Some(
                    profile_env()
                        .ok_or_else(|| anyhow!("HERMES_PROFILE ist nicht gesetzt (für --mine)"))?,
                );
            }
            let tasks = kb.list_tasks(&filter)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&tasks)?);
            } else if tasks.is_empty() {
                println!("(keine Tasks gefunden)");
            } else {
                for t in &tasks {
                    let assignee = t.assignee.as_deref().unwrap_or("-");
                    println!(
                        "{}  {:<9} prio={:<3} {}  {}",
                        t.id,
                        t.status,
                        t.priority,
                        assignee,
                        truncate(&t.title, 60)
                    );
                }
            }
        }

        KanbanAction::Show {
            task_id,
            json: as_json,
        } => {
            let kb = KanbanBoard::open_for_board(board.as_deref())?;
            let t = kb
                .get_task(&task_id)?
                .ok_or_else(|| anyhow!("Task nicht gefunden: {task_id}"))?;
            if as_json {
                let comments = kb.list_comments(&t.id)?;
                let events = kb.list_events(&t.id)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "task": t,
                        "comments": comments,
                        "events": events,
                    }))?
                );
            } else {
                println!(
                    "{}  [{}] prio={} assignee={}",
                    t.id,
                    t.status,
                    t.priority,
                    t.assignee.as_deref().unwrap_or("-")
                );
                println!("Titel:   {}", t.title);
                if !t.body.trim().is_empty() {
                    println!("Body:\n{}", indent(&t.body));
                }
                let comments = kb.list_comments(&t.id)?;
                if !comments.is_empty() {
                    println!("\nKommentare (letzte 20):");
                    for c in comments.iter().rev().take(20).rev() {
                        println!(
                            "  [{}] {}: {}",
                            c.created_at,
                            c.author,
                            truncate(&c.body, 120)
                        );
                    }
                }
                let events = kb.list_events(&t.id)?;
                if !events.is_empty() {
                    println!("\nEvents (letzte 10):");
                    for e in events.iter().rev().take(10).rev() {
                        println!("  [{}] {}", e.created_at, e.kind);
                    }
                }
            }
        }

        KanbanAction::Assign { task_id, profile } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            let target = if profile == "none" {
                None
            } else {
                Some(profile.as_str())
            };
            if !kb.assign_task(&task_id, target)? {
                return Err(anyhow!("Task nicht gefunden: {task_id}"));
            }
            println!(
                "{} → {}",
                task_id,
                match target {
                    Some(p) => format!("assignee={p}"),
                    None => "unassigned".to_string(),
                }
            );
        }

        KanbanAction::Link {
            parent_id,
            child_id,
        } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            if !kb.link(&parent_id, &child_id)? {
                return Err(anyhow!(
                    "Link nicht angelegt (Task fehlt oder Link existiert bereits)"
                ));
            }
            println!("{parent_id} → {child_id} verknüpft");
        }

        KanbanAction::Unlink {
            parent_id,
            child_id,
        } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            if !kb.unlink(&parent_id, &child_id, now)? {
                return Err(anyhow!("Link nicht entfernt (existiert nicht)"));
            }
            println!("{parent_id} → {child_id} getrennt");
        }

        KanbanAction::Claim { task_id, ttl } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            match kb.claim_task(&task_id, profile_env().as_deref(), ttl, now)? {
                Some(run_id) => println!("Geklämt: {} (Run #{run_id}, TTL {ttl}s)", task_id),
                None => println!("Nicht claimbar: {task_id} (Status/Abhängigkeiten nicht erfüllt)"),
            }
        }

        KanbanAction::Comment {
            task_id,
            text,
            author,
        } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            if text.is_empty() {
                return Err(anyhow!("Kein Kommentar-Text angegeben"));
            }
            let who = author
                .or(profile_env())
                .unwrap_or_else(|| "user".to_string());
            let id = kb.add_comment(&task_id, &who, &text.join(" "), now)?;
            println!("Kommentar #{id} hinzugefügt");
        }

        KanbanAction::Runs {
            task_id,
            json: as_json,
        } => {
            let kb = KanbanBoard::open_for_board(board.as_deref())?;
            if kb.get_task(&task_id)?.is_none() {
                return Err(anyhow!("Task nicht gefunden: {task_id}"));
            }
            let runs = kb.list_runs(&task_id)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&runs)?);
            } else if runs.is_empty() {
                println!("(keine Runs)");
            } else {
                for r in &runs {
                    let outcome = r.outcome.as_deref().unwrap_or(r.status.as_str());
                    println!(
                        "#{}  {:<10} {:<12} {} → {} (t={})",
                        r.id,
                        r.profile.as_deref().unwrap_or("-"),
                        r.status,
                        outcome,
                        r.summary
                            .as_deref()
                            .map(|s| truncate(s, 60))
                            .unwrap_or_default(),
                        r.started_at
                    );
                }
            }
        }

        KanbanAction::Complete {
            task_ids,
            result,
            summary,
            metadata,
            force,
        } => {
            if task_ids.is_empty() {
                return Err(anyhow!("Mindestens eine Task-ID erforderlich"));
            }
            let metadata = match &metadata {
                Some(m) => Some(
                    serde_json::from_str::<serde_json::Value>(m)
                        .map_err(|e| anyhow!("--metadata ist kein gültiges JSON: {e}"))?,
                ),
                None => None,
            };
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            let mut failed = 0usize;
            for id in &task_ids {
                let opts = CompleteOpts {
                    result: result.clone(),
                    summary: summary.clone(),
                    metadata: metadata.clone(),
                    expected_run_id: None,
                    force,
                };
                match kb.complete_task(id, &opts, now) {
                    Ok(true) => println!("Done: {id}"),
                    Ok(false) => {
                        failed += 1;
                        println!("Fehlgeschlagen: {id} (Status/Claim-Bedingung nicht erfüllt)");
                    }
                    Err(e) => {
                        failed += 1;
                        println!("Fehler: {id}: {e}");
                    }
                }
            }
            if failed > 0 {
                return Err(anyhow!(
                    "{failed} von {} Tasks nicht abgeschlossen",
                    task_ids.len()
                ));
            }
        }

        KanbanAction::Block {
            task_id,
            reason,
            kind,
        } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            let opts = BlockOpts {
                reason: reason.join(" "),
                kind,
                expected_run_id: None,
            };
            if !kb.block_task(&task_id, &opts, now)? {
                return Err(anyhow!(
                    "Block fehlgeschlagen für {task_id} (Status/Claim-Bedingung nicht erfüllt)"
                ));
            }
            println!("Blocked: {task_id}");
        }

        KanbanAction::Unblock { task_ids } => {
            if task_ids.is_empty() {
                return Err(anyhow!("Mindestens eine Task-ID erforderlich"));
            }
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            for id in &task_ids {
                if !kb.unblock_task(id, now) {
                    return Err(anyhow!(
                        "Unblock fehlgeschlagen für {id} (nicht blocked/scheduled)"
                    ));
                }
                println!("Unblocked: {id}");
            }
        }

        KanbanAction::Schedule { task_id, reason } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            let reason_str = reason.join(" ");
            if !kb.schedule_task(&task_id, Some(&reason_str), None, now)? {
                return Err(anyhow!(
                    "Schedule fehlgeschlagen für {task_id} (Status/Claim-Bedingung nicht erfüllt)"
                ));
            }
            println!("Scheduled: {task_id}");
        }

        KanbanAction::RequestReview {
            task_id,
            summary,
            reviewer,
            force,
        } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            match kb.request_review(
                &task_id,
                &summary.unwrap_or_default(),
                reviewer.as_deref(),
                None,
                None,
                force,
                now,
            ) {
                Ok((true, _)) => println!("Review angefordert: {task_id}"),
                Ok((false, reason)) => {
                    return Err(anyhow!(
                        "Review nicht möglich für {task_id}: {}",
                        reason.unwrap_or_else(|| "unbekannter Fehler".into())
                    ));
                }
                Err(e) => return Err(anyhow!("Review nicht möglich für {task_id}: {e}")),
            }
        }

        KanbanAction::RequestChanges { task_id, reason } => {
            if reason.is_empty() {
                return Err(anyhow!("Kein Grund angegeben"));
            }
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            match kb.request_changes(&task_id, &reason.join(" "), None, now) {
                Ok((true, implementer)) => println!(
                    "Changes angefordert: {} → zurück an {}",
                    task_id,
                    implementer.unwrap_or_else(|| "?".into())
                ),
                Ok((false, reason)) => {
                    return Err(anyhow!(
                        "Request-changes fehlgeschlagen für {task_id}: {}",
                        reason.unwrap_or_default()
                    ));
                }
                Err(e) => return Err(anyhow!("Request-changes fehlgeschlagen für {task_id}: {e}")),
            }
        }

        KanbanAction::Promote { task_id, reason } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            let reason_str = reason.join(" ");
            match kb.promote_task(&task_id, profile_env().as_deref(), Some(&reason_str), now) {
                Ok((true, _)) => println!("Promoted: {task_id}"),
                Ok((false, reason)) => {
                    return Err(anyhow!(
                        "Promote fehlgeschlagen für {task_id}: {}",
                        reason.unwrap_or_default()
                    ));
                }
                Err(e) => return Err(anyhow!("Promote fehlgeschlagen für {task_id}: {e}")),
            }
        }

        KanbanAction::Heartbeat { task_id, note } => {
            let mut kb = KanbanBoard::open_for_board(board.as_deref())?;
            if !kb.heartbeat(&task_id, note.as_deref(), now)? {
                return Err(anyhow!(
                    "Heartbeat fehlgeschlagen für {task_id} (nicht running)"
                ));
            }
            println!("Heartbeat: {task_id}");
        }

        KanbanAction::Stats { json: as_json } => {
            let kb = KanbanBoard::open_for_board(board.as_deref())?;
            let counts = kb.status_counts()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&counts)?);
            } else if counts.is_empty() {
                println!("(leeres Board)");
            } else {
                for (status, n) in &counts {
                    println!("{:<10} {}", status, n);
                }
            }
        }

        KanbanAction::Dispatch {
            dry_run,
            max,
            failure_limit,
        } => {
            // WP-6.2 ESTOP (`hermes pause`): Dispatch wird während der Pause übersprungen.
            let paused = db
                .get_config("pause.active")
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .map(|v| v.get("at").is_some())
                .unwrap_or(false);
            if paused {
                println!("⏸ Kanban-Dispatch ist pausiert (hermes pause) — keine Tasks werden vergeben.");
                return Ok(());
            }
            let cfg = DispatcherConfig {
                max_in_progress: max,
                failure_limit,
                claim_ttl_seconds: 900,
            };
            if dry_run {
                let kb = KanbanBoard::open_for_board(board.as_deref())?;
                let res = kb.dispatch_preview(now, &cfg);
                println!(
                    "Dry-Run: promoted={} reclaimed={} spawned={} skipped_unassigned={}",
                    res.promoted, res.reclaimed, res.spawned, res.skipped_unassigned
                );
                println!("(keine Änderungen vorgenommen)");
            } else {
                let outcome = hermes_gateway::kanban_supervisor::dispatch_once_now(
                    board.as_deref(),
                    &cfg,
                    agent,
                    None,
                    true,
                )
                .await?;
                println!(
                    "Kanban-Dispatch: promoted={} reclaimed={} spawned={} completed={} blocked={} skipped_unassigned={}",
                    outcome.promoted,
                    outcome.reclaimed,
                    outcome.spawned,
                    outcome.completed,
                    outcome.blocked,
                    outcome.skipped_unassigned
                );
                if !outcome.task_ids.is_empty() {
                    println!("  Bearbeitete Tasks: {}", outcome.task_ids.join(", "));
                }
            }
        }
    }
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    let s = s.replace('\n', " ");
    if s.chars().count() <= max {
        s
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("  {}", l.trim_end()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn cmd_kanban_full_lifecycle_and_pause_gate() {
        let _lock = crate::test_env::ENV_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let _guard = crate::test_env::EnvGuard::set_isolated(tmp.path());

        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = Arc::new(hermes_agent::AgentLoop::new(db.clone()));
        let board = Some("cli-unit-board".to_string());

        cmd_kanban(db.clone(), agent.clone(), board.clone(), KanbanAction::Init)
            .await
            .unwrap();
        cmd_kanban(
            db.clone(),
            agent.clone(),
            board.clone(),
            KanbanAction::Create {
                title: "Build test".into(),
                body: Some("Details".into()),
                assignee: Some("worker".into()),
                parent: vec![],
                tenant: None,
                priority: 1,
                triage: false,
                created_by: "tester".into(),
                initial_status: "running",
                json: true,
            },
        )
        .await
        .unwrap();

        let kb = KanbanBoard::open_for_board(board.as_deref()).unwrap();
        let tasks = kb.list_tasks(&ListFilter::default()).unwrap();
        assert_eq!(tasks.len(), 1);
        let tid = tasks[0].id.clone();
        drop(kb);

        cmd_kanban(
            db.clone(),
            agent.clone(),
            board.clone(),
            KanbanAction::Comment {
                task_id: tid.clone(),
                text: vec!["progress".into()],
                author: Some("worker".into()),
            },
        )
        .await
        .unwrap();
        cmd_kanban(
            db.clone(),
            agent.clone(),
            board.clone(),
            KanbanAction::Complete {
                task_ids: vec![tid.clone()],
                result: Some("done".into()),
                summary: Some("verified".into()),
                metadata: None,
                force: false,
            },
        )
        .await
        .unwrap();

        let kb = KanbanBoard::open_for_board(board.as_deref()).unwrap();
        assert_eq!(kb.get_task(&tid).unwrap().unwrap().status, "done");
        drop(kb);

        // pause.active ESTOP skips dispatch cleanly
        db.set_config("pause.active", r#"{"at":"2026-11-30"}"#).unwrap();
        cmd_kanban(
            db,
            agent,
            board,
            KanbanAction::Dispatch {
                dry_run: false,
                max: Some(2),
                failure_limit: 2,
            },
        )
        .await
        .unwrap();
    }
}
