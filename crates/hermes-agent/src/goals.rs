use crate::AgentLoop;
use crate::turn_runtime::emit_agent_event;
use anyhow::{Context, Result};
use hermes_state::{GoalRecord, StateDb};
use hermes_tools::{GuardrailConfig, ToolExecutor};
use serde_json::json;
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex};

/// Per-Goal Concurrency-Guard verhindert parallele Doppel-Schritte auf demselben Ziel.
static ACTIVE_GOAL_STEPS: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

struct GoalStepGuard {
    goal_id: String,
}

impl GoalStepGuard {
    fn try_acquire(goal_id: &str) -> Option<Self> {
        let mut set = ACTIVE_GOAL_STEPS.lock().unwrap_or_else(|e| e.into_inner());
        if set.insert(goal_id.to_string()) {
            Some(Self {
                goal_id: goal_id.to_string(),
            })
        } else {
            None
        }
    }
}

impl Drop for GoalStepGuard {
    fn drop(&mut self) {
        let mut set = ACTIVE_GOAL_STEPS.lock().unwrap_or_else(|e| e.into_inner());
        set.remove(&self.goal_id);
    }
}

/// Prüft, ob ein globaler Not-Aus / Pause-Flag (`pause.active`) gesetzt ist.
pub fn is_system_paused(db: &StateDb) -> bool {
    let Ok(Some(raw)) = db.get_config("pause.active") else {
        return false;
    };
    let trimmed = raw.trim();
    if matches!(trimmed.to_ascii_lowercase().as_str(), "true" | "1") {
        return true;
    }
    serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .is_some_and(|v| v.get("at").is_some())
}

pub fn emit_goal_updated(goal: &GoalRecord) {
    emit_agent_event(json!({
        "type": "goal_updated",
        "goal_id": goal.id,
        "session_id": goal.session_id,
        "title": goal.title,
        "status": goal.status,
        "steps_used": goal.steps_used,
        "max_steps": goal.max_steps,
        "tokens_used": goal.tokens_used,
        "max_tokens": goal.max_tokens,
        "last_verification": goal.last_verification,
        "timestamp": chrono::Utc::now().to_rfc3339()
    }));
}

/// Führt den optionalen `verify_command` eines Ziels unter Guardrails + Sandbox aus.
/// Ohne `verify_command` wird `("achieved", true, Some("Manuell / ohne Verifikationsbefehl abgeschlossen"))` zurückgegeben,
/// wenn `mark_achieved_without_command` true ist.
pub async fn verify_goal_completion(
    db: &Arc<StateDb>,
    goal: &GoalRecord,
    mark_achieved_without_command: bool,
) -> (&'static str, bool, Option<String>) {
    let Some(vcmd) = goal
        .verify_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return if mark_achieved_without_command {
            ("achieved", true, Some("Abgeschlossen (kein verify_command konfiguriert)".to_string()))
        } else {
            ("active", false, None)
        };
    };

    let configs = db.get_all_configs().unwrap_or_default();
    let guardrails = GuardrailConfig::from_configs(&configs);
    if let Some(reason) = guardrails
        .destructive_block_reason(vcmd)
        .or_else(|| guardrails.command_blocked_path_reason(vcmd))
    {
        return (
            "blocked",
            false,
            Some(format!("verify_command durch Guardrails blockiert: {}", reason)),
        );
    }
    if let Some(ref wp) = goal.worktree_path
        && !wp.trim().is_empty()
        && guardrails.path_blocked(wp)
    {
        return (
            "blocked",
            false,
            Some(format!("worktree_path durch Guardrails blockiert: {}", wp)),
        );
    }

    let sb_backend = hermes_tools::sandbox::SandboxBackend::from_configs(&configs);
    let sb_limits = hermes_tools::sandbox::SandboxLimits::from_configs(&configs)
        .with_working_dir(goal.worktree_path.as_deref());
    match ToolExecutor::execute_sandboxed_command(
        vcmd,
        goal.worktree_path.as_deref(),
        &sb_backend,
        &sb_limits,
        120,
    )
    .await
    {
        Ok(res) if res.exit_code == 0 => (
            "achieved",
            true,
            Some(format!(
                "PASS (exit 0): {}",
                ToolExecutor::clip_tool_output(&guardrails.redact_output(&res.output), 1500)
            )),
        ),
        Ok(res) => (
            "active",
            false,
            Some(format!(
                "FAIL (exit {}): {}",
                res.exit_code,
                ToolExecutor::clip_tool_output(&guardrails.redact_output(&res.output), 1500)
            )),
        ),
        Err(e) => ("active", false, Some(format!("ERROR: {}", e))),
    }
}

/// Führt einen autonomen Ziel-Zyklus aus:
/// 1. Concurrency- & ESTOP-Guard (`ACTIVE_GOAL_STEPS`, `pause.active`)
/// 2. Budget-Check (`max_steps`, `max_tokens`, `max_duration_secs`) → `paused_budget`
/// 3. Checkpoint-Snapshot + Agent-Turn
/// 4. Unabhängiges `verify_command`-Verifier-Gate (unter Guardrails) → `achieved` / `active` / `blocked`
/// 5. Auto-Run-Scheduling (`wake_at` setzen, wenn `goals.auto_run != "false"` und noch aktiv).
pub async fn run_goal_step(
    agent: &AgentLoop,
    db: &Arc<StateDb>,
    goal_id: &str,
) -> Result<GoalRecord> {
    let goal = db
        .get_goal(goal_id)?
        .with_context(|| format!("Goal nicht gefunden: {}", goal_id))?;

    if matches!(goal.status.as_str(), "achieved" | "cancelled" | "failed") {
        return Ok(goal);
    }
    if is_system_paused(db) {
        return Ok(goal);
    }
    let Some(_step_guard) = GoalStepGuard::try_acquire(&goal.id) else {
        return Ok(goal);
    };

    let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
    if goal.steps_used >= goal.max_steps
        || goal.tokens_used >= goal.max_tokens
        || (now - goal.created_at) >= goal.max_duration_secs as f64
    {
        let reason = format!(
            "Budget erreicht (Steps {}/{}, Tokens {}/{}, Dauer {}s/{}s)",
            goal.steps_used,
            goal.max_steps,
            goal.tokens_used,
            goal.max_tokens,
            (now - goal.created_at).max(0.0) as i64,
            goal.max_duration_secs
        );
        let updated = db
            .update_goal_status(&goal.id, "paused_budget", Some(&reason))?
            .unwrap_or(goal);
        emit_goal_updated(&updated);
        return Ok(updated);
    }

    let _ = db.ensure_session(&goal.session_id, "goal", None);
    let _ = db.create_checkpoint(
        &goal.session_id,
        Some(&format!("goal:{}:step-{}", goal.id, goal.steps_used + 1)),
        20,
    );

    let prev_verif = goal
        .last_verification
        .as_deref()
        .map(|v| format!("\nLetzte Verifikation:\n{}\n", v))
        .unwrap_or_default();
    let step_prompt = format!(
        "[AUTONOMES ZIEL '{}' (ID: {}) | Zyklus {}/{}]\n\
         Zielsetzung: {}\n\
         Definition of Done: {}\n\
         {}\
         Führe den nächsten konkreten Arbeitsschritt aus, prüfe das Ergebnis und berichte knapp den aktuellen Stand. \
         Wenn die Definition of Done vollständig erfüllt ist, kannst du das Ziel über `goal_manage(action=\"complete\", goal_id=\"{}\")` abschließen.",
        goal.title,
        goal.id,
        goal.steps_used + 1,
        goal.max_steps,
        goal.objective,
        if goal.definition_of_done.trim().is_empty() {
            "(nicht näher spezifiziert)"
        } else {
            goal.definition_of_done.trim()
        },
        prev_verif,
        goal.id
    );

    let out = agent.run_turn(&goal.session_id, &step_prompt).await?;
    let tokens_delta = out.prompt_tokens.saturating_add(out.completion_tokens) as i64;

    // Prüfen, ob das Modell das Ziel bereits selbst via `goal_manage(complete/cancel/pause)` beendet hat.
    if let Ok(Some(latest)) = db.get_goal(&goal.id)
        && matches!(latest.status.as_str(), "achieved" | "cancelled" | "paused")
    {
        let updated = db
            .record_goal_cycle(
                &goal.id,
                tokens_delta,
                &latest.status,
                latest.last_verification.as_deref(),
                matches!(latest.status.as_str(), "achieved" | "cancelled"),
            )?
            .unwrap_or(latest);
        emit_goal_updated(&updated);
        return Ok(updated);
    }

    let (new_status, finished, verification_note) = verify_goal_completion(db, &goal, false).await;

    let mut updated = db
        .record_goal_cycle(
            &goal.id,
            tokens_delta,
            new_status,
            verification_note.as_deref(),
            finished,
        )?
        .unwrap_or(goal);

    // Auto-Run: nächstes Wakeup planen, wenn noch aktiv und Budget nicht ausgeschöpft
    if updated.status == "active"
        && updated.steps_used < updated.max_steps
        && updated.tokens_used < updated.max_tokens
        && updated.wake_at.is_none()
        && updated.wake_event.is_none()
    {
        let configs = db.get_all_configs().unwrap_or_default();
        let auto_run = configs
            .get("goals.auto_run")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0"))
            .unwrap_or(true);
        if auto_run {
            let interval_secs = configs
                .get("goals.step_interval_secs")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(30)
                .clamp(5, 3600) as f64;
            let next_wake = (chrono::Utc::now().timestamp_millis() as f64 / 1000.0) + interval_secs;
            if let Ok(Some(w)) = db.set_goal_wake(&updated.id, Some(next_wake), None) {
                updated = w;
            }
        }
    }

    emit_goal_updated(&updated);
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_state::CreateGoalInput;

    async fn start_mock_provider(body: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = Arc::new(body.to_string());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body = Arc::clone(&body);
                tokio::spawn(async move {
                    let mut buf = [0u8; 65536];
                    let mut data = Vec::new();
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                data.extend_from_slice(&buf[..n]);
                                if String::from_utf8_lossy(&data).contains("\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn goal_step_respects_budget_and_verifier_gate() {
        let port =
            start_mock_provider(r#"{"choices":[{"message":{"role":"assistant","content":"Schritt erledigt."}}]}"#)
                .await;
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "lmstudio").unwrap();
        db.set_config("LMSTUDIO_BASE_URL", &format!("http://127.0.0.1:{}/v1", port))
            .unwrap();
        db.set_config("model", "test-model").unwrap();
        let agent = AgentLoop::new(db.clone());

        // 1. Failing verifier keeps goal active, then hitting max_steps pauses it
        let g_fail = db
            .create_goal(&CreateGoalInput {
                session_id: "sess-goal-fail".into(),
                title: "Fail gate".into(),
                objective: "Test failing verify".into(),
                definition_of_done: "exit 0".into(),
                verify_command: Some("exit 1".into()),
                max_steps: Some(1),
                ..Default::default()
            })
            .unwrap();
        let after1 = run_goal_step(&agent, &db, &g_fail.id).await.unwrap();
        assert_eq!(after1.status, "active");
        assert_eq!(after1.steps_used, 1);
        assert!(after1.last_verification.unwrap_or_default().contains("FAIL"));

        let after2 = run_goal_step(&agent, &db, &g_fail.id).await.unwrap();
        assert_eq!(after2.status, "paused_budget");

        // 2. Passing verifier marks goal achieved
        let g_pass = db
            .create_goal(&CreateGoalInput {
                session_id: "sess-goal-pass".into(),
                title: "Pass gate".into(),
                objective: "Test passing verify".into(),
                definition_of_done: "exit 0".into(),
                verify_command: Some("echo verified".into()),
                max_steps: Some(3),
                ..Default::default()
            })
            .unwrap();
        let achieved = run_goal_step(&agent, &db, &g_pass.id).await.unwrap();
        assert_eq!(achieved.status, "achieved");
        assert!(achieved.finished_at.is_some());

        // 3. Destructive verifier is blocked by guardrails
        let g_block = db
            .create_goal(&CreateGoalInput {
                session_id: "sess-goal-block".into(),
                title: "Blocked gate".into(),
                objective: "Test guardrail".into(),
                definition_of_done: "safe".into(),
                verify_command: Some("rm -rf /".into()),
                max_steps: Some(2),
                ..Default::default()
            })
            .unwrap();
        let blocked = run_goal_step(&agent, &db, &g_block.id).await.unwrap();
        assert_eq!(blocked.status, "blocked");
    }
}
