use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use crate::StateDb;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GoalRecord {
    pub id: String,
    pub session_id: String,
    pub title: String,
    pub objective: String,
    pub definition_of_done: String,
    pub verify_command: Option<String>,
    pub status: String,
    pub max_steps: i64,
    pub max_tokens: i64,
    pub max_duration_secs: i64,
    pub tokens_used: i64,
    pub steps_used: i64,
    pub worktree_path: Option<String>,
    pub wake_at: Option<f64>,
    pub wake_event: Option<String>,
    pub last_verification: Option<String>,
    pub created_at: f64,
    pub updated_at: f64,
    pub finished_at: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateGoalInput {
    pub session_id: String,
    pub title: String,
    pub objective: String,
    pub definition_of_done: String,
    pub verify_command: Option<String>,
    pub max_steps: Option<i64>,
    pub max_tokens: Option<i64>,
    pub max_duration_secs: Option<i64>,
    pub worktree_path: Option<String>,
    pub wake_at: Option<f64>,
    pub wake_event: Option<String>,
}

fn now_unix_secs() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

fn row_to_goal(r: &rusqlite::Row<'_>) -> rusqlite::Result<GoalRecord> {
    Ok(GoalRecord {
        id: r.get(0)?,
        session_id: r.get(1)?,
        title: r.get(2)?,
        objective: r.get(3)?,
        definition_of_done: r.get(4)?,
        verify_command: r.get(5)?,
        status: r.get(6)?,
        max_steps: r.get(7)?,
        max_tokens: r.get(8)?,
        max_duration_secs: r.get(9)?,
        tokens_used: r.get(10)?,
        steps_used: r.get(11)?,
        worktree_path: r.get(12)?,
        wake_at: r.get(13)?,
        wake_event: r.get(14)?,
        last_verification: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
        finished_at: r.get(18)?,
    })
}

const GOAL_COLUMNS: &str = "id, session_id, title, objective, definition_of_done, verify_command, status, max_steps, max_tokens, max_duration_secs, tokens_used, steps_used, worktree_path, wake_at, wake_event, last_verification, created_at, updated_at, finished_at";

impl StateDb {
    pub fn create_goal(&self, input: &CreateGoalInput) -> Result<GoalRecord> {
        let id = format!("goal-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let now = now_unix_secs();
        let max_steps = input.max_steps.unwrap_or(25).max(1);
        let max_tokens = input.max_tokens.unwrap_or(500_000).max(1000);
        let max_duration_secs = input.max_duration_secs.unwrap_or(3600).max(30);
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO goals (
                id, session_id, title, objective, definition_of_done, verify_command,
                status, max_steps, max_tokens, max_duration_secs, tokens_used, steps_used,
                worktree_path, wake_at, wake_event, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?9, 0, 0, ?10, ?11, ?12, ?13, ?13)",
            params![
                id,
                input.session_id,
                input.title,
                input.objective,
                input.definition_of_done,
                input.verify_command,
                max_steps,
                max_tokens,
                max_duration_secs,
                input.worktree_path,
                input.wake_at,
                input.wake_event,
                now,
            ],
        )?;
        Ok(GoalRecord {
            id,
            session_id: input.session_id.clone(),
            title: input.title.clone(),
            objective: input.objective.clone(),
            definition_of_done: input.definition_of_done.clone(),
            verify_command: input.verify_command.clone(),
            status: "active".to_string(),
            max_steps,
            max_tokens,
            max_duration_secs,
            tokens_used: 0,
            steps_used: 0,
            worktree_path: input.worktree_path.clone(),
            wake_at: input.wake_at,
            wake_event: input.wake_event.clone(),
            last_verification: None,
            created_at: now,
            updated_at: now,
            finished_at: None,
        })
    }

    pub fn get_goal(&self, id: &str) -> Result<Option<GoalRecord>> {
        let conn = self.read_conn();
        let sql = format!("SELECT {GOAL_COLUMNS} FROM goals WHERE id = ?1");
        conn.query_row(&sql, params![id], row_to_goal)
            .optional()
            .map_err(Into::into)
    }

    pub fn list_goals(&self, status_filter: Option<&str>) -> Result<Vec<GoalRecord>> {
        let conn = self.read_conn();
        let mut out = Vec::new();
        if let Some(st) = status_filter.map(str::trim).filter(|s| !s.is_empty()) {
            let sql = format!(
                "SELECT {GOAL_COLUMNS} FROM goals WHERE status = ?1 ORDER BY updated_at DESC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![st], row_to_goal)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let sql = format!("SELECT {GOAL_COLUMNS} FROM goals ORDER BY updated_at DESC");
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], row_to_goal)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn update_goal_status(
        &self,
        id: &str,
        status: &str,
        last_verification: Option<&str>,
    ) -> Result<Option<GoalRecord>> {
        let now = now_unix_secs();
        let finished_at = if matches!(status, "achieved" | "cancelled" | "failed") {
            Some(now)
        } else {
            None
        };
        let updated = {
            let conn = self.conn.lock();
            conn.execute(
                "UPDATE goals
                 SET status = ?2,
                     last_verification = COALESCE(?3, last_verification),
                     updated_at = ?4,
                     finished_at = COALESCE(?5, finished_at)
                 WHERE id = ?1",
                params![id, status, last_verification, now, finished_at],
            )?
        };
        if updated == 0 {
            return Ok(None);
        }
        self.get_goal(id)
    }

    pub fn record_goal_cycle(
        &self,
        id: &str,
        tokens_delta: i64,
        new_status: &str,
        verification: Option<&str>,
        finished: bool,
    ) -> Result<Option<GoalRecord>> {
        let now = now_unix_secs();
        let finished_at = if finished { Some(now) } else { None };
        let updated = {
            let conn = self.conn.lock();
            conn.execute(
                "UPDATE goals
                 SET steps_used = steps_used + 1,
                     tokens_used = tokens_used + ?2,
                     status = ?3,
                     last_verification = COALESCE(?4, last_verification),
                     updated_at = ?5,
                     finished_at = COALESCE(?6, finished_at)
                 WHERE id = ?1",
                params![id, tokens_delta.max(0), new_status, verification, now, finished_at],
            )?
        };
        if updated == 0 {
            return Ok(None);
        }
        self.get_goal(id)
    }

    pub fn set_goal_wake(
        &self,
        id: &str,
        wake_at: Option<f64>,
        wake_event: Option<&str>,
    ) -> Result<Option<GoalRecord>> {
        let now = now_unix_secs();
        let updated = {
            let conn = self.conn.lock();
            conn.execute(
                "UPDATE goals SET wake_at = ?2, wake_event = ?3, updated_at = ?4 WHERE id = ?1",
                params![id, wake_at, wake_event, now],
            )?
        };
        if updated == 0 {
            return Ok(None);
        }
        self.get_goal(id)
    }

    pub fn list_due_goals(&self, now_secs: f64) -> Result<Vec<GoalRecord>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT {GOAL_COLUMNS} FROM goals
             WHERE status = 'active' AND wake_at IS NOT NULL AND wake_at <= ?1
             ORDER BY wake_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![now_secs], row_to_goal)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_goals_waiting_for_event(&self, event_name: &str) -> Result<Vec<GoalRecord>> {
        let conn = self.read_conn();
        let sql = format!(
            "SELECT {GOAL_COLUMNS} FROM goals
             WHERE status = 'active' AND wake_event = ?1
             ORDER BY updated_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![event_name], row_to_goal)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_goal(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let deleted = conn.execute("DELETE FROM goals WHERE id = ?1", params![id.trim()])?;
        Ok(deleted > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goal_lifecycle_cycle_and_wakeups() {
        let db = StateDb::open_in_memory().unwrap();
        let g = db
            .create_goal(&CreateGoalInput {
                session_id: "sess-g1".into(),
                title: "Fix tests".into(),
                objective: "Make cargo test green".into(),
                definition_of_done: "0 failures".into(),
                verify_command: Some("echo ok".into()),
                max_steps: Some(5),
                max_tokens: Some(10000),
                max_duration_secs: Some(600),
                worktree_path: None,
                wake_at: Some(100.0),
                wake_event: Some("turn_complete".into()),
            })
            .unwrap();
        assert_eq!(g.status, "active");
        assert_eq!(db.list_due_goals(200.0).unwrap().len(), 1);
        assert_eq!(db.list_goals_waiting_for_event("turn_complete").unwrap().len(), 1);

        let cleared = db.set_goal_wake(&g.id, None, None).unwrap().unwrap();
        assert!(cleared.wake_at.is_none());
        assert!(db.list_due_goals(200.0).unwrap().is_empty());

        let after = db
            .record_goal_cycle(&g.id, 420, "achieved", Some("PASS"), true)
            .unwrap()
            .unwrap();
        assert_eq!(after.steps_used, 1);
        assert_eq!(after.tokens_used, 420);
        assert_eq!(after.status, "achieved");
        assert!(after.finished_at.is_some());

        // delete_goal removes the goal cleanly and returns false on second delete
        assert!(db.delete_goal(&g.id).unwrap());
        assert!(db.get_goal(&g.id).unwrap().is_none());
        assert!(!db.delete_goal(&g.id).unwrap());
    }
}
