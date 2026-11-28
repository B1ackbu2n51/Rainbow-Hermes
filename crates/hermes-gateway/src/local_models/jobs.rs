//! WP-3.2: Job records for long-running local-models work — port of the upstream `_JOBS` /
//! `_RUNNING` machinery in `web_routers/local_models.py`.
//!
//! Upstream keeps jobs process-local (in-memory only) and this fork does the same: a job is a
//! real record with byte progress, phase/detail text, smoothed rate + ETA from a trailing sample
//! window, pause/resume control for download phases, and terminal `done`/`error` states. Nothing
//! here fakes progress — every field is written by the worker as it runs.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{Value, json};

/// Upstream `_DOWNLOAD_PHASES` — the phases where pausing makes sense.
pub const DOWNLOAD_PHASES: [&str; 4] = [
    "starting",
    "installing-runtime",
    "downloading-runtime",
    "downloading",
];

/// Upstream `_RATE_WINDOW`: trailing window the transfer rate averages over.
const RATE_WINDOW_S: f64 = 8.0;
/// Below this a two-sample slope is noise, not a rate (upstream `_RATE_MIN_ELAPSED`).
const RATE_MIN_ELAPSED_S: f64 = 0.5;

/// Worker control-flow signal: the job was paused (not an error).
#[derive(Debug)]
pub struct JobPaused;

impl std::fmt::Display for JobPaused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "download paused")
    }
}

/// The work a resumable job re-runs on resume. Upstream keeps the same closure alive; this fork
/// stores its inputs so a resume re-dispatches an identical worker (the downloader itself reuses
/// verified files and durable partials).
#[derive(Debug, Clone)]
pub enum JobBody {
    RuntimeInstall {
        backend: String,
        profile: Option<String>,
    },
    ModelDownload {
        plan: Vec<super::hf::PlanRow>,
        label: String,
        entry_id: Option<String>,
    },
    Quickstart {
        model_id: Option<String>,
        backend: String,
        profile: Option<String>,
    },
}

/// One job record (upstream `_job` dict + the derived rate fields).
#[derive(Debug, Clone)]
pub struct JobRecord {
    pub job_id: String,
    pub kind: String,
    pub target: String,
    /// Catalog id for downloads; None otherwise.
    pub model_id: Option<String>,
    /// running | paused | done | error
    pub status: String,
    /// Human-readable step name.
    pub phase: String,
    pub detail: String,
    pub total_bytes: Option<u64>,
    pub done_bytes: u64,
    /// Unix seconds (upstream `time.time()`).
    pub started_at: f64,
    pub error: Option<String>,
    /// Resumable jobs keep their work description so a resume re-runs the same worker.
    pub resumable: bool,
    body: Option<JobBody>,
    // Derived (upstream `bytes_per_sec` / `eta_seconds`, popped when not running):
    bytes_per_sec: Option<f64>,
    eta_seconds: Option<u64>,
}

struct RunningEntry {
    pause: Arc<AtomicBool>,
    /// Trailing (monotonic seconds, done bytes) samples — dies with the transfer.
    samples: VecDeque<(f64, u64)>,
}

/// The in-memory job registry (upstream `_JOBS` + `_RUNNING`).
#[derive(Default)]
pub struct JobRegistry {
    jobs: Mutex<HashMap<String, JobRecord>>,
    running: Mutex<HashMap<String, RunningEntry>>,
}

impl JobRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a job and register it (upstream `_job`). Returns the 12-hex-char id.
    pub fn create(&self, kind: &str, target: &str, model_id: Option<String>) -> String {
        let job_id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        let record = JobRecord {
            job_id: job_id.clone(),
            kind: kind.to_string(),
            target: target.to_string(),
            model_id,
            status: "running".into(),
            phase: "starting".into(),
            detail: String::new(),
            total_bytes: None,
            done_bytes: 0,
            started_at: now_unix(),
            error: None,
            resumable: false,
            body: None,
            bytes_per_sec: None,
            eta_seconds: None,
        };
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(job_id.clone(), record);
        job_id
    }

    /// Mark a job resumable and register its running entry (upstream `_spawn_job(resumable=True)`).
    pub fn mark_resumable(&self, job_id: &str) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            job.resumable = true;
        }
        drop(jobs);
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        running
            .entry(job_id.to_string())
            .or_insert_with(|| RunningEntry {
                pause: Arc::new(AtomicBool::new(false)),
                samples: VecDeque::new(),
            });
    }

    /// Store the work description a resume re-runs (see [`JobBody`]).
    pub fn store_body(&self, job_id: &str, body: JobBody) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            job.body = Some(body);
        }
    }

    /// The stored work description (for re-dispatch on resume).
    pub fn resume_body(&self, job_id: &str) -> Option<JobBody> {
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .and_then(|j| j.body.clone())
    }

    /// The worker's pause flag (upstream `_RUNNING[job_id]["pause"]`).
    pub fn pause_flag(&self, job_id: &str) -> Option<Arc<AtomicBool>> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .map(|r| Arc::clone(&r.pause))
    }

    /// Upstream `_step`: set phase/detail; leaving a download phase while paused raises the pause.
    pub fn step(&self, job_id: &str, phase: &str, detail: &str) -> Result<(), JobPaused> {
        // Read the current phase first (the borrow must end before the pause check re-locks).
        let leaving_download_phase = {
            let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            matches!(jobs.get(job_id), Some(j) if DOWNLOAD_PHASES.contains(&j.phase.as_str()))
                && !DOWNLOAD_PHASES.contains(&phase)
        };
        if leaving_download_phase {
            self.check_pause(job_id)?;
        }
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            job.phase = phase.to_string();
            job.detail = detail.to_string();
        }
        Ok(())
    }

    /// Upstream `_check_job_pause`.
    pub fn check_pause(&self, job_id: &str) -> Result<(), JobPaused> {
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = running.get(job_id)
            && entry.pause.load(Ordering::Relaxed)
        {
            return Err(JobPaused);
        }
        Ok(())
    }

    /// Upstream `_finish` plus the worker's terminal-status publication (upstream `_spawn_job`'s
    /// finally branch sets `job["status"] = "done"` on success — like [`fail`] and [`set_paused`]
    /// publish their own states). A pause that wins the race still surfaces as [`JobPaused`].
    pub fn finish(&self, job_id: &str, detail: &str) -> Result<(), JobPaused> {
        self.step(job_id, "done", detail)?;
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            job.status = "done".into();
        }
        Ok(())
    }

    /// Record a terminal error (upstream worker `except` branch).
    pub fn fail(&self, job_id: &str, message: String) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            job.status = "error".into();
            job.error = Some(message);
        }
    }

    /// Mark the job paused (upstream worker `except DownloadPaused` branch). The running entry —
    /// and with it the pause flag — survives so a resume can clear it.
    pub fn set_paused(&self, job_id: &str) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            job.status = "paused".into();
        }
    }

    /// Worker finished (done or error): release the running entry (upstream `finally` branch).
    pub fn release(&self, job_id: &str) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(job_id);
    }

    /// Byte-progress tick (upstream `_download_progress_hook`): update counters + smoothed rate.
    pub fn progress(&self, job_id: &str, done: u64, total: Option<u64>) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let Some(job) = jobs.get_mut(job_id) else {
            return;
        };
        job.done_bytes = done;
        job.total_bytes = total;
        drop(jobs);

        // Rate + ETA from the trailing sample window (upstream `_record_rate`).
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = running.get_mut(job_id) else {
            return;
        };
        entry.samples.push_back((now_secs(), done));
        while entry.samples.len() > 1
            && now_secs() - entry.samples.front().unwrap().0 > RATE_WINDOW_S
        {
            entry.samples.pop_front();
        }
        drop(running);

        let (rate, eta) = self.rate_and_eta(job_id, done, total);
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            match rate {
                None => {
                    job.bytes_per_sec = None;
                    job.eta_seconds = None;
                }
                Some(r) => {
                    job.bytes_per_sec = Some(r);
                    job.eta_seconds = eta;
                }
            }
        }
    }

    /// Upstream `_rate_and_eta`: slope across the window, not the last two ticks.
    fn rate_and_eta(
        &self,
        job_id: &str,
        done: u64,
        total: Option<u64>,
    ) -> (Option<f64>, Option<u64>) {
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = running.get(job_id) else {
            return (None, None);
        };
        if entry.samples.len() < 2 {
            return (None, None);
        }
        let (first_at, first_done) = entry.samples.front().unwrap();
        let (last_at, _) = entry.samples.back().unwrap();
        let elapsed = last_at - first_at;
        if elapsed < RATE_MIN_ELAPSED_S || done <= *first_done {
            return (None, None);
        }
        let rate = (done as f64 - *first_done as f64) / elapsed;
        match total {
            Some(t) if t > 0 => {
                let remaining = t.saturating_sub(done) as f64;
                (Some(rate), Some((remaining / rate).round().max(0.0) as u64))
            }
            _ => (Some(rate), None),
        }
    }

    /// Upstream `_is_paused`: the job exists and its status is "paused".
    pub fn is_paused(&self, job_id: &str) -> bool {
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .is_some_and(|j| j.status == "paused")
    }

    /// Upstream `_job_view`: the wire payload with derived pause/percent facts.
    pub fn view(&self, job_id: &str) -> Option<Value> {
        let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let job = jobs.get(job_id)?;
        let snapshot = job.clone();
        drop(jobs);
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        Some(build_view(&snapshot, running.get(job_id)))
    }

    /// Upstream `local_models_jobs`: all recent jobs, running first (active + last 20 settled).
    pub fn list(&self) -> Value {
        let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let mut all: Vec<&JobRecord> = jobs.values().collect();
        all.sort_by(|a, b| {
            b.started_at
                .partial_cmp(&a.started_at)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let active: Vec<Value> = all
            .iter()
            .filter(|j| matches!(j.status.as_str(), "running" | "paused"))
            .map(|j| build_view(j, running.get(&j.job_id)))
            .collect();
        let recent: Vec<Value> = all
            .iter()
            .filter(|j| matches!(j.status.as_str(), "done" | "error"))
            .take(20)
            .map(|j| build_view(j, running.get(&j.job_id)))
            .collect();
        // One flat list: active first, then the recent settled jobs (upstream `_JOBS` shape).
        let mut jobs = active;
        jobs.extend(recent);
        json!({ "jobs": jobs })
    }

    /// Upstream `local_models_download_pause` core: set the pause flag when pausable.
    pub fn request_pause(&self, job_id: &str) -> bool {
        let can = {
            let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            let Some(job) = jobs.get(job_id) else {
                return false;
            };
            let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
            let entry = running.get(job_id);
            entry.is_some()
                && job.status == "running"
                && DOWNLOAD_PHASES.contains(&job.phase.as_str())
                && !entry.unwrap().pause.load(Ordering::Relaxed)
        };
        if can {
            let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = running.get(job_id) {
                entry.pause.store(true, Ordering::Relaxed);
            }
        }
        can
    }

    /// Upstream `local_models_download_resume` core: re-arm a paused resumable job. The caller
    /// re-spawns the worker; this only flips state (fresh rate window, cleared error).
    pub fn prepare_resume(&self, job_id: &str) -> bool {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let Some(job) = jobs.get_mut(job_id) else {
            return false;
        };
        if !job.resumable || job.status != "paused" {
            return false;
        }
        // A resume starts a fresh window: the parked gap would read as ~0 bytes/sec.
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = running.get_mut(job_id) {
            entry.pause.store(false, Ordering::Relaxed);
            entry.samples.clear();
        }
        job.status = "running".into();
        job.error = None;
        true
    }

    /// The kind of a job (resume re-dispatches on it).
    pub fn kind(&self, job_id: &str) -> Option<String> {
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .map(|j| j.kind.clone())
    }

    /// Upstream `_repriced_quickstart`'s `job.update(target=..., model_id=...)`.
    pub fn update_target(&self, job_id: &str, target: &str, model_id: Option<String>) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = jobs.get_mut(job_id) {
            job.target = target.to_string();
            job.model_id = model_id;
        }
    }

    /// The current phase (the quickstart counter-reset guard checks for "downloading").
    pub fn phase_of(&self, job_id: &str) -> Option<String> {
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .map(|j| j.phase.clone())
    }

    /// The model id of a job (resume re-dispatches on it).
    pub fn job_model_id(&self, job_id: &str) -> Option<Option<String>> {
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .map(|j| j.model_id.clone())
    }

    /// Test helper: drop all jobs.
    #[doc(hidden)]
    pub fn clear(&self) {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

/// Build the wire view for one record (upstream `_job_view`). Shared by `view` and `list`.
fn build_view(job: &JobRecord, entry: Option<&RunningEntry>) -> Value {
    let pause_requested = entry
        .map(|r| r.pause.load(Ordering::Relaxed))
        .unwrap_or(false)
        && job.status == "running";
    let can_pause = entry.is_some()
        && job.status == "running"
        && DOWNLOAD_PHASES.contains(&job.phase.as_str())
        && !pause_requested;
    let can_resume = job.status == "paused" && job.resumable;

    let mut out = json!({
        "job_id": job.job_id,
        "kind": job.kind,
        "target": job.target,
        "model_id": job.model_id,
        "status": job.status,
        "phase": job.phase,
        "detail": job.detail,
        "total_bytes": job.total_bytes,
        "done_bytes": job.done_bytes,
        "started_at": job.started_at,
        "error": job.error,
    });
    out["pause_requested"] = json!(pause_requested);
    out["can_pause"] = json!(can_pause);
    out["can_resume"] = json!(can_resume);
    if let Some(total) = job.total_bytes
        && total > 0
    {
        out["percent"] = json!(
            (job.done_bytes as f64 / total as f64 * 100.0)
                .round()
                .min(100.0)
        );
    }
    // A rate and ETA describe a transfer in motion; a parked or settled job would freeze a
    // stale speed that reads as the live one (upstream comment, same behavior).
    if job.status == "running" {
        if let Some(r) = job.bytes_per_sec {
            out["bytes_per_sec"] = json!(r);
        }
        if let Some(eta) = job.eta_seconds {
            out["eta_seconds"] = json!(eta);
        }
    }
    out
}

fn now_unix() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Monotonic seconds (for the rate window).
fn now_secs() -> f64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = EPOCH.get_or_init(Instant::now);
    start.elapsed().as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_lifecycle_and_view() {
        let reg = JobRegistry::new();
        let id = reg.create(
            "model-download",
            "Test Model (Q4_K_M)",
            Some("test-model".into()),
        );
        assert_eq!(id.len(), 12);

        reg.mark_resumable(&id);
        reg.progress(&id, 50, Some(100));
        let view = reg.view(&id).unwrap();
        assert_eq!(view["status"], "running");
        assert_eq!(view["percent"], 50.0);
        assert_eq!(view["can_pause"], true);
        assert_eq!(view["pause_requested"], false);

        // Pause → can_pause clears, pause_requested sets.
        assert!(reg.request_pause(&id));
        let view = reg.view(&id).unwrap();
        assert_eq!(view["pause_requested"], true);
        assert_eq!(view["can_pause"], false);

        // Leaving a download phase while paused raises the pause signal (upstream `_step`).
        let err = reg.step(&id, "starting-server", "x").err();
        assert!(matches!(err, Some(JobPaused)));

        // Paused state: can_resume true for resumable jobs.
        reg.set_paused(&id);
        let view = reg.view(&id).unwrap();
        assert_eq!(view["status"], "paused");
        assert_eq!(view["can_resume"], true);

        // Resume re-arms; a second resume is refused (no longer paused).
        assert!(reg.prepare_resume(&id));
        assert!(!reg.prepare_resume(&id));
        let view = reg.view(&id).unwrap();
        assert_eq!(view["status"], "running");
    }

    #[test]
    fn settled_jobs_drop_rate_fields() {
        let reg = JobRegistry::new();
        let id = reg.create("quickstart", "X", None);
        reg.mark_resumable(&id); // a running job with samples — the rate window needs it
        reg.progress(&id, 10, Some(20));
        // Force a rate sample pair with elapsed time.
        std::thread::sleep(std::time::Duration::from_millis(600));
        reg.progress(&id, 20, Some(20));
        let view = reg.view(&id).unwrap();
        assert!(
            view.get("bytes_per_sec").is_some(),
            "running job carries a rate"
        );

        reg.finish(&id, "done").ok();
        let view = reg.view(&id).unwrap();
        assert_eq!(view["status"], "done");
        assert!(
            view.get("bytes_per_sec").is_none(),
            "settled jobs drop the stale rate"
        );
    }

    #[test]
    fn list_orders_active_first() {
        let reg = JobRegistry::new();
        let a = reg.create("model-download", "A", None);
        reg.finish(&a, "done").ok();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = reg.create("quickstart", "B", None); // still running
        let list = reg.list();
        let jobs = list["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0]["job_id"], b, "active job first");
        assert_eq!(jobs[1]["job_id"], a);
    }

    #[test]
    fn unknown_jobs_are_absent() {
        let reg = JobRegistry::new();
        assert!(reg.view("nope").is_none());
        assert!(!reg.request_pause("nope"));
        assert!(!reg.prepare_resume("nope"));
    }
}
