use crate::AgentLoop;
use crate::turn_runtime::emit_agent_event;
use anyhow::{Context, Result};
use hermes_state::{GoalRecord, StateDb};
use hermes_tools::{GuardrailConfig, ToolExecutor};
use serde_json::json;
use std::sync::Arc;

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

/// Führt einen autonomen Ziel-Zyklus aus:
/// 1. Budget-Check (`max_steps`, `max_tokens`, `max_duration_secs`) → `paused_budget`
/// 2. Checkpoint-Snapshot + Agent-Turn
/// 3. Unabhängiges `verify_command`-Verifier-Gate (unter Guardrails) → `achieved` / `active` / `blocked`.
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
         Führe den nächsten konkreten Arbeitsschritt aus, prüfe das Ergebnis und berichte knapp den aktuellen Stand.",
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
        prev_verif
    );

    let out = agent.run_turn(&goal.session_id, &step_prompt).await?;
    let tokens_delta = out.prompt_tokens.saturating_add(out.completion_tokens) as i64;

    let mut new_status = "active";
    let mut finished = false;
    let mut verification_note: Option<String> = None;

    if let Some(ref vcmd) = goal
        .verify_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let configs = db.get_all_configs().unwrap_or_default();
        let guardrails = GuardrailConfig::from_configs(&configs);
        if let Some(reason) = guardrails
            .destructive_block_reason(vcmd)
            .or_else(|| guardrails.command_blocked_path_reason(vcmd))
        {
            new_status = "blocked";
            verification_note = Some(format!("verify_command durch Guardrails blockiert: {}", reason));
        } else {
            match ToolExecutor::execute_command_with_timeout(
                vcmd,
                goal.worktree_path.as_deref(),
                120,
            )
            .await
            {
                Ok(res) if res.exit_code == 0 => {
                    new_status = "achieved";
                    finished = true;
                    verification_note = Some(format!(
                        "PASS (exit 0): {}",
                        ToolExecutor::clip_tool_output(&res.output, 1500)
                    ));
                }
                Ok(res) => {
                    verification_note = Some(format!(
                        "FAIL (exit {}): {}",
                        res.exit_code,
                        ToolExecutor::clip_tool_output(&res.output, 1500)
                    ));
                }
                Err(e) => {
                    verification_note = Some(format!("ERROR: {}", e));
                }
            }
        }
    }

    let updated = db
        .record_goal_cycle(
            &goal.id,
            tokens_delta,
            new_status,
            verification_note.as_deref(),
            finished,
        )?
        .unwrap_or(goal);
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
