use crate::StateDb;
use anyhow::Result;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunRecord {
    pub id: String,
    pub session_id: String,
    pub prompt: String,
    pub status: String,
    pub result: Option<String>,
    pub error: Option<String>,
    pub created_at: f64,
    pub updated_at: f64,
}

fn map_run_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    Ok(RunRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        prompt: row.get(2)?,
        status: row.get(3)?,
        result: row.get(4)?,
        error: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

impl StateDb {
    pub fn create_run(&self, id: &str, session_id: &str, prompt: &str) -> Result<RunRecord> {
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO runs (id, session_id, prompt, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'queued', ?4, ?4)",
            params![id, session_id, prompt, now],
        )?;
        Ok(RunRecord {
            id: id.to_string(),
            session_id: session_id.to_string(),
            prompt: prompt.to_string(),
            status: "queued".to_string(),
            result: None,
            error: None,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn get_run(&self, id: &str) -> Result<Option<RunRecord>> {
        let conn = self.conn.lock();
        let rec = conn
            .query_row(
                "SELECT id, session_id, prompt, status, result, error, created_at, updated_at
                 FROM runs WHERE id = ?1",
                params![id],
                map_run_row,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn list_runs(&self, limit: usize) -> Result<Vec<RunRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, session_id, prompt, status, result, error, created_at, updated_at
             FROM runs ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 500) as i64], map_run_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn update_run_status(
        &self,
        id: &str,
        status: &str,
        result: Option<&str>,
        error: Option<&str>,
    ) -> Result<Option<RunRecord>> {
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        {
            let conn = self.conn.lock();
            conn.execute(
                "UPDATE runs SET status = ?2, result = COALESCE(?3, result),
                 error = COALESCE(?4, error), updated_at = ?5 WHERE id = ?1",
                params![id, status, result, error, now],
            )?;
        }
        self.get_run(id)
    }

    pub fn cancel_run(&self, id: &str) -> Result<Option<RunRecord>> {
        self.update_run_status(id, "cancelled", None, Some("Durch Nutzer abgebrochen"))
    }

    /// Marks any `queued` or `running` runs orphaned by a previous process exit/restart as
    /// `interrupted` and returns the number of affected rows.
    pub fn recover_orphaned_runs(&self) -> Result<usize> {
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let conn = self.conn.lock();
        let affected = conn.execute(
            "UPDATE runs
             SET status = 'interrupted',
                 error = 'interrupted by process restart',
                 updated_at = ?1
             WHERE status IN ('queued', 'running')",
            params![now],
        )?;
        Ok(affected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_crud_lifecycle_works() {
        let db = StateDb::open_in_memory().unwrap();
        let created = db.create_run("run-1", "sess-1", "Analysiere Cargo.toml").unwrap();
        assert_eq!(created.status, "queued");
        assert_eq!(db.list_runs(10).unwrap().len(), 1);

        let updated = db
            .update_run_status("run-1", "completed", Some("Fertig"), None)
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, "completed");
        assert_eq!(updated.result.as_deref(), Some("Fertig"));

        let cancelled = db.cancel_run("run-1").unwrap().unwrap();
        assert_eq!(cancelled.status, "cancelled");
        assert!(cancelled.error.is_some());
    }

    #[test]
    fn recover_orphaned_runs_marks_only_queued_and_running_interrupted() {
        let db = StateDb::open_in_memory().unwrap();
        db.create_run("r-queued", "s1", "q").unwrap();
        db.create_run("r-running", "s1", "r").unwrap();
        db.update_run_status("r-running", "running", None, None)
            .unwrap();
        db.create_run("r-done", "s1", "d").unwrap();
        db.update_run_status("r-done", "completed", Some("ok"), None)
            .unwrap();
        db.create_run("r-cancelled", "s1", "c").unwrap();
        db.cancel_run("r-cancelled").unwrap();

        let recovered = db.recover_orphaned_runs().unwrap();
        assert_eq!(recovered, 2);

        let q = db.get_run("r-queued").unwrap().unwrap();
        assert_eq!(q.status, "interrupted");
        assert_eq!(q.error.as_deref(), Some("interrupted by process restart"));

        let r = db.get_run("r-running").unwrap().unwrap();
        assert_eq!(r.status, "interrupted");
        assert_eq!(r.error.as_deref(), Some("interrupted by process restart"));

        assert_eq!(db.get_run("r-done").unwrap().unwrap().status, "completed");
        assert_eq!(
            db.get_run("r-cancelled").unwrap().unwrap().status,
            "cancelled"
        );
    }
}
