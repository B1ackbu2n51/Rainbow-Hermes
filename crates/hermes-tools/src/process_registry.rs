//! Phase 1: Prozess-Registry für Hintergrund-Jobs (Tool `process_manage`).
//!
//! - [`PROCESS_REGISTRY`]: globale Registry (LazyLock), geteilt über den Agenten-Laufzeitraum.
//! - Jobs werden wie `terminal_exec` gestartet (Windows: powershell, sonst bash), laufen aber
//!   im Hintergrund; stdout/stderr fließen in einen Ring-Buffer (256 KB pro Job).
//! - Exit-Status wird lazy geerntet (`try_wait`) — kein Watcher-Task nötig.

use parking_lot::Mutex;
use std::collections::HashMap;
#[cfg(not(windows))]
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use tokio::io::AsyncReadExt;
#[cfg(not(windows))]
use tokio::process::Command;

/// Ring-Buffer-Grenze pro Job (Bytes).
const OUTPUT_CAP: usize = 256 * 1024;

pub static PROCESS_REGISTRY: LazyLock<Arc<ProcessRegistry>> = LazyLock::new(|| {
    Arc::new(ProcessRegistry {
        jobs: Mutex::new(HashMap::new()),
        on_close: Mutex::new(None),
    })
});

static JOB_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Desktop-Gateway-Sink (upstream `process_registry.on_close`): drops a read-only terminal tab
/// without killing the process. `(session_or_none, process_id)` — the session may already be
/// finished or pruned; the tab can still linger and be closed.
pub type OnCloseFn = Arc<dyn Fn(Option<&JobInfo>, &str) -> Result<(), String> + Send + Sync>;

/// Status eines Hintergrund-Jobs.
#[derive(Debug, Clone, PartialEq)]
pub enum JobStatus {
    Running,
    Exited(i32),
    Killed,
}

impl JobStatus {
    pub fn label(&self) -> String {
        match self {
            JobStatus::Running => "running".to_string(),
            JobStatus::Exited(code) => format!("exited (code {})", code),
            JobStatus::Killed => "killed".to_string(),
        }
    }

    pub fn is_finished(&self) -> bool {
        !matches!(self, JobStatus::Running)
    }
}

/// Öffentliche Info eines Jobs.
#[derive(Debug, Clone)]
pub struct JobInfo {
    pub id: String,
    pub cmd: String,
    /// Unix-Timestamp (Sekunden) des Starts.
    pub started_at: f64,
    pub status: JobStatus,
    /// Eigentümer-Session (für Cross-Session-/Subagent-Isolation).
    pub owner_session: Option<String>,
}

struct ReaderGuard {
    open_readers: Arc<AtomicUsize>,
    readers_done: Arc<tokio::sync::Notify>,
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        if self.open_readers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.readers_done.notify_waiters();
        }
    }
}

struct ManagedJob {
    info: JobInfo,
    output: Vec<u8>,
    /// Cursor für `poll()`: neue Ausgabe seit letztem Abruf.
    read_pos: usize,
    #[cfg(windows)]
    child: Option<crate::sandbox::win_restricted_token::SuspendedJobChild>,
    #[cfg(not(windows))]
    child: Option<tokio::process::Child>,
    #[cfg(not(windows))]
    _job_guard: Option<crate::sandbox::ChildJobGuard>,
    pgid: Option<u32>,
    open_readers: Arc<AtomicUsize>,
    readers_done: Arc<tokio::sync::Notify>,
}

impl ManagedJob {
    fn poll_exit_code(&mut self) -> Option<i32> {
        #[cfg(windows)]
        {
            self.child.as_ref().and_then(|c| c.try_exit_code())
        }
        #[cfg(not(windows))]
        {
            self.child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten())
                .map(|s| s.code().unwrap_or(-1))
        }
    }
}

pub struct ProcessRegistry {
    jobs: Mutex<HashMap<String, ManagedJob>>,
    /// Desktop-Gateway-Sink für `request_close_terminal` (None = kein Desktop-UI verbunden).
    on_close: Mutex<Option<OnCloseFn>>,
}

impl ProcessRegistry {
    /// Installiert (oder mit `None` entfernt) den `on_close`-Sink — das Äquivalent zu
    /// upstreams `process_registry.on_close`, das der Desktop-Gateway verdrahtet.
    pub fn set_on_close(&self, sink: Option<OnCloseFn>) {
        *self.on_close.lock() = sink;
    }

    /// Upstream `request_close_terminal`: fragt die Desktop-UI um das Schließen der read-only
    /// Terminal-Tabs an — killt den Prozess NICHT (Output bleibt gepuffert, Tab reopenbar).
    /// Fehler, wenn kein UI-Sink verdrahtet ist; ein fehlender Session-Eintrag ist KEIN Fehler.
    pub fn request_close_terminal(&self, session_id: &str) -> serde_json::Value {
        let sink = self.on_close.lock().clone();
        let Some(sink) = sink else {
            return serde_json::json!({
                "status": "error",
                "error": "close_terminal is only available in the Hermes desktop app."
            });
        };
        // Session (falls vorhanden) Klonen und Lock freigeben, bevor der Sink aufgerufen wird.
        let job = self.refresh(session_id);
        match sink(job.as_ref(), session_id) {
            Ok(()) => serde_json::json!({
                "status": "ok",
                "closed": session_id,
                "note": "Closed the read-only terminal tab. The process was not killed; its output remains available and the user can reopen the tab from the status stack."
            }),
            Err(e) => serde_json::json!({ "status": "error", "error": e }),
        }
    }

    /// Startet einen Hintergrund-Job (gleiche Shell wie `terminal_exec`) und liefert seine Info.
    pub fn spawn(&self, cmd: &str, working_dir: Option<&str>) -> anyhow::Result<JobInfo> {
        self.spawn_for_session(cmd, working_dir, None)
    }

    /// Startet einen Hintergrund-Job mit expliziter Eigentümer-Session für Cross-Task-Isolation.
    pub fn spawn_for_session(
        &self,
        cmd: &str,
        working_dir: Option<&str>,
        owner_session: Option<&str>,
    ) -> anyhow::Result<JobInfo> {
        let limits = crate::sandbox::SandboxLimits::default().with_working_dir(working_dir);
        self.spawn_for_session_with_limits(cmd, working_dir, owner_session, &limits)
    }

    /// Startet einen Hintergrund-Job mit expliziten OS-Sandbox-Limits (Job Objects / Landlock / RLIMIT_AS).
    pub fn spawn_for_session_with_limits(
        &self,
        cmd: &str,
        working_dir: Option<&str>,
        owner_session: Option<&str>,
        limits: &crate::sandbox::SandboxLimits,
    ) -> anyhow::Result<JobInfo> {
        self.spawn_for_session_sandboxed(
            cmd,
            working_dir,
            owner_session,
            &crate::sandbox::SandboxBackend::Os,
            limits,
        )
    }

    /// Startet einen Hintergrund-Job unter `SandboxBackend` (`os`/`bwrap`/`docker`/`podman`) und `SandboxLimits`.
    pub fn spawn_for_session_sandboxed(
        &self,
        cmd: &str,
        working_dir: Option<&str>,
        owner_session: Option<&str>,
        backend: &crate::sandbox::SandboxBackend,
        limits: &crate::sandbox::SandboxLimits,
    ) -> anyhow::Result<JobInfo> {
        let mut effective_limits = limits.clone().with_working_dir(working_dir);
        effective_limits
            .validate_for_backend(backend)
            .map_err(|e| anyhow::anyhow!(e))?;
        if !matches!(backend, crate::sandbox::SandboxBackend::Os) {
            // Landlock würde Container-Launcher (bwrap/docker/podman) selbst einschränken.
            effective_limits.sandbox_mode = None;
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let id = format!(
            "job_{:08x}",
            JOB_COUNTER.fetch_add(1, Ordering::Relaxed) ^ (now as u64).wrapping_mul(2654435761)
        );
        let info = JobInfo {
            id: id.clone(),
            cmd: cmd.to_string(),
            started_at: now,
            status: JobStatus::Running,
            owner_session: owner_session.map(str::to_string),
        };

        #[cfg(windows)]
        {
            // RH43-03: Zero-Race `CREATE_SUSPENDED` → `ChildJobGuard::try_new` → `assign_handle` → `ResumeThread`.
            let (prog, args) = if let Some((prog, args)) =
                crate::sandbox::wrap_command_for_backend_with_limits(
                    backend,
                    cmd,
                    working_dir,
                    &effective_limits,
                )
            {
                (prog, args)
            } else if !matches!(backend, crate::sandbox::SandboxBackend::Os) {
                anyhow::bail!(
                    "Sandbox-Backend {:?} konnte Hintergrund-Befehl nicht kapseln (Fail-Closed, Arbeitsverzeichnis ungültig?)",
                    backend
                );
            } else {
                let ps_script = crate::ToolExecutor::build_powershell_utf8_script(cmd);
                (
                    "powershell.exe".to_string(),
                    vec![
                        "-NoProfile".to_string(),
                        "-NonInteractive".to_string(),
                        "-ExecutionPolicy".to_string(),
                        "Bypass".to_string(),
                        "-Command".to_string(),
                        ps_script,
                    ],
                )
            };
            let mut env_overrides = vec![
                ("PYTHONUTF8".to_string(), "1".to_string()),
                ("PYTHONIOENCODING".to_string(), "utf-8".to_string()),
            ];
            if matches!(backend, crate::sandbox::SandboxBackend::Os) {
                if let Some((_, sandbox_vars)) =
                    crate::sandbox::prepare_windows_sandbox_env_vars(&effective_limits)
                {
                    env_overrides.extend(sandbox_vars);
                }
                if let Some(att_host) = crate::sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_attachments_dir.as_deref(),
                ) {
                    env_overrides.push(("HERMES_ATTACHMENTS_DIR".to_string(), att_host));
                }
                if let Some(sb_host) = crate::sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_sandbox_dir.as_deref(),
                ) {
                    env_overrides.push(("HERMES_SANDBOX_DIR".to_string(), sb_host));
                }
                if let Some(psb_host) = crate::sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.parent_sandbox_dir.as_deref(),
                ) {
                    env_overrides.push(("HERMES_PARENT_SANDBOX_DIR".to_string(), psb_host));
                }
                if let Some((sh_host, _)) = crate::sandbox::resolve_safe_shared_mount_dir(
                    effective_limits.always_mount_dir.as_deref(),
                    &effective_limits.always_mount_mode,
                    &effective_limits.blocked_paths,
                )
                .filter(|(sh, _)| !effective_limits.path_overlaps_skills(sh))
                {
                    env_overrides.push(("HERMES_SHARED_DIR".to_string(), sh_host));
                }
                if let Some(sk_host) = crate::sandbox::resolve_safe_skills_mount_dir(
                    effective_limits.skills_dir.as_deref(),
                    &effective_limits.blocked_paths,
                ) {
                    env_overrides.push(("HERMES_SKILLS_DIR".to_string(), sk_host));
                }
            }
            let cwd = if matches!(backend, crate::sandbox::SandboxBackend::Os) {
                working_dir.map(std::path::Path::new)
            } else {
                None
            };
            let mut child = crate::sandbox::win_restricted_token::spawn_in_job_suspended(
                &prog,
                &args,
                cwd,
                &env_overrides,
                false,
                crate::sandbox::win_restricted_token::StderrMode::Piped,
                &effective_limits,
                false,
                false,
            )
            .map_err(|e| anyhow::anyhow!("Start fehlgeschlagen: {}", e))?;
            let pid = Some(child.pid);
            let stdout_pipe = child.stdout.take().map(tokio::fs::File::from_std);
            let stderr_pipe = child.stderr.take().map(tokio::fs::File::from_std);
            let reader_count =
                usize::from(stdout_pipe.is_some()) + usize::from(stderr_pipe.is_some());
            let open_readers = Arc::new(AtomicUsize::new(reader_count));
            let readers_done = Arc::new(tokio::sync::Notify::new());

            PROCESS_REGISTRY.jobs.lock().insert(
                id.clone(),
                ManagedJob {
                    info: info.clone(),
                    output: Vec::new(),
                    read_pos: 0,
                    child: Some(child),
                    pgid: pid,
                    open_readers: Arc::clone(&open_readers),
                    readers_done: Arc::clone(&readers_done),
                },
            );
            if let Some(pipe) = stdout_pipe {
                Self::spawn_reader(
                    id.clone(),
                    pipe,
                    Arc::clone(&open_readers),
                    Arc::clone(&readers_done),
                );
            }
            if let Some(pipe) = stderr_pipe {
                Self::spawn_reader(id, pipe, open_readers, readers_done);
            }
            Ok(info)
        }

        #[cfg(not(windows))]
        {
            let mut c = if let Some((prog, args)) =
                crate::sandbox::wrap_command_for_backend_with_limits(
                    backend,
                    cmd,
                    working_dir,
                    &effective_limits,
                )
            {
                let mut c = Command::new(prog);
                c.args(args);
                c
            } else if !matches!(backend, crate::sandbox::SandboxBackend::Os) {
                anyhow::bail!(
                    "Sandbox-Backend {:?} konnte Hintergrund-Befehl nicht kapseln (Fail-Closed, Arbeitsverzeichnis ungültig?)",
                    backend
                );
            } else {
                let mut c = Command::new("bash");
                c.args(["-c", cmd]);
                c
            };
            if matches!(backend, crate::sandbox::SandboxBackend::Os)
                && let Some(dir) = working_dir
            {
                c.current_dir(dir);
            }
            c.env("PYTHONUTF8", "1")
                .env("PYTHONIOENCODING", "utf-8")
                .env_remove("HERMES_ATTACHMENTS_DIR")
                .env_remove("HERMES_SANDBOX_DIR")
                .env_remove("HERMES_PARENT_SANDBOX_DIR")
                .env_remove("HERMES_SHARED_DIR")
                .env_remove("HERMES_SKILLS_DIR");
            if matches!(backend, crate::sandbox::SandboxBackend::Os) {
                if let Some(att_host) = crate::sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_attachments_dir.as_deref(),
                ) {
                    c.env("HERMES_ATTACHMENTS_DIR", att_host);
                }
                if let Some(sb_host) = crate::sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.session_sandbox_dir.as_deref(),
                ) {
                    c.env("HERMES_SANDBOX_DIR", sb_host);
                }
                if let Some(psb_host) = crate::sandbox::resolve_safe_attachment_mount_dir(
                    effective_limits.parent_sandbox_dir.as_deref(),
                ) {
                    c.env("HERMES_PARENT_SANDBOX_DIR", psb_host);
                }
                if let Some((sh_host, _)) = crate::sandbox::resolve_safe_shared_mount_dir(
                    effective_limits.always_mount_dir.as_deref(),
                    &effective_limits.always_mount_mode,
                    &effective_limits.blocked_paths,
                )
                .filter(|(sh, _)| !effective_limits.path_overlaps_skills(sh))
                {
                    c.env("HERMES_SHARED_DIR", sh_host);
                }
                if let Some(sk_host) = crate::sandbox::resolve_safe_skills_mount_dir(
                    effective_limits.skills_dir.as_deref(),
                    &effective_limits.blocked_paths,
                ) {
                    c.env("HERMES_SKILLS_DIR", sk_host);
                }
            }
            crate::sanitize_child_env(&mut c);
            c.stdout(Stdio::piped()).stderr(Stdio::piped());
            c.kill_on_drop(true);
            crate::sandbox::configure_unix_process_group(&mut c, &effective_limits);
            let mut job_guard = Some(crate::sandbox::ChildJobGuard::try_new(&effective_limits).map_err(
                |e| anyhow::anyhow!("Fail-Closed (RH-A02): ChildJobGuard fehlgeschlagen: {e}"),
            )?);

            let mut child = c
                .spawn()
                .map_err(|e| anyhow::anyhow!("Start fehlgeschlagen: {}", e))?;
            let pid = child.id();
            if let (Some(g), Some(p)) = (job_guard.as_mut(), pid) {
                let _ = g.assign_pid(p);
            }
            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();
            let reader_count =
                usize::from(stdout_pipe.is_some()) + usize::from(stderr_pipe.is_some());
            let open_readers = Arc::new(AtomicUsize::new(reader_count));
            let readers_done = Arc::new(tokio::sync::Notify::new());

            PROCESS_REGISTRY.jobs.lock().insert(
                id.clone(),
                ManagedJob {
                    info: info.clone(),
                    output: Vec::new(),
                    read_pos: 0,
                    child: Some(child),
                    _job_guard: job_guard,
                    pgid: pid,
                    open_readers: Arc::clone(&open_readers),
                    readers_done: Arc::clone(&readers_done),
                },
            );

            // Output-Capture (stdout + stderr → Ring-Buffer)
            if let Some(pipe) = stdout_pipe {
                Self::spawn_reader(
                    id.clone(),
                    pipe,
                    Arc::clone(&open_readers),
                    Arc::clone(&readers_done),
                );
            }
            if let Some(pipe) = stderr_pipe {
                Self::spawn_reader(id, pipe, open_readers, readers_done);
            }
            Ok(info)
        }
    }

    /// Startet einen Reader-Task, der Pipe-Ausgabe in den Ring-Buffer schreibt (stdout + stderr).
    fn spawn_reader<R: tokio::io::AsyncRead + std::marker::Unpin + Send + 'static>(
        id: String,
        mut pipe: R,
        open_readers: Arc<AtomicUsize>,
        readers_done: Arc<tokio::sync::Notify>,
    ) {
        tokio::spawn(async move {
            let _guard = ReaderGuard {
                open_readers,
                readers_done,
            };
            let mut buf = [0u8; 8192];
            loop {
                match pipe.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => Self::append_output(&id, &buf[..n]),
                }
            }
        });
    }

    async fn await_readers_drained(
        open_readers: &Arc<AtomicUsize>,
        readers_done: &Arc<tokio::sync::Notify>,
    ) {
        let drain = async {
            loop {
                let notified = readers_done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if open_readers.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), drain).await;
    }

    fn append_output(id: &str, chunk: &[u8]) {
        let mut jobs = PROCESS_REGISTRY.jobs.lock();
        if let Some(job) = jobs.get_mut(id) {
            job.output.extend_from_slice(chunk);
            if job.output.len() > OUTPUT_CAP {
                let mut excess = job.output.len() - OUTPUT_CAP;
                while excess < job.output.len() && (job.output[excess] & 0b1100_0000) == 0b1000_0000
                {
                    excess += 1;
                }
                job.output.drain(..excess);
                job.read_pos = job.read_pos.saturating_sub(excess);
            }
        }
    }

    /// Erntet den Exit-Status (falls fertig) und liefert die Job-Info.
    fn refresh(&self, id: &str) -> Option<JobInfo> {
        let mut jobs = self.jobs.lock();
        let job = jobs.get_mut(id)?;
        if let Some(code) = job.poll_exit_code() {
            job.info.status = JobStatus::Exited(code);
            job.pgid = None;
            job.child = None;
        }
        Some(job.info.clone())
    }

    /// Listet alle Jobs (älteste zuerst) und erntet Exit-Statuses.
    pub fn list(&self) -> Vec<JobInfo> {
        let mut jobs = self.jobs.lock();
        for job in jobs.values_mut() {
            if let Some(code) = job.poll_exit_code() {
                job.info.status = JobStatus::Exited(code);
                job.pgid = None;
                job.child = None;
            }
        }
        let mut infos: Vec<JobInfo> = jobs.values().map(|j| j.info.clone()).collect();
        drop(jobs);
        infos.sort_by(|a, b| {
            a.started_at
                .partial_cmp(&b.started_at)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        infos
    }

    /// Listet nur Hintergrund-Jobs, die zu `session_id` gehören.
    pub fn list_for_session(&self, session_id: &str) -> Vec<JobInfo> {
        self.list()
            .into_iter()
            .filter(|j| j.owner_session.as_deref() == Some(session_id))
            .collect()
    }

    /// Prüft, ob Job `id` existiert und `session_id` gehört.
    pub fn is_owned_by(&self, id: &str, session_id: &str) -> bool {
        self.jobs
            .lock()
            .get(id)
            .is_some_and(|j| j.info.owner_session.as_deref() == Some(session_id))
    }

    /// Liefert Status + neue Ausgabe seit dem letzten `poll` (Cursor wird vorgerückt).
    pub fn poll(&self, id: &str) -> Option<(JobInfo, String)> {
        let mut jobs = self.jobs.lock();
        let job = jobs.get_mut(id)?;
        if let Some(code) = job.poll_exit_code() {
            job.info.status = JobStatus::Exited(code);
            job.pgid = None;
            job.child = None;
        }
        let info = job.info.clone();
        let new_output = crate::ToolExecutor::decode_windows_console_bytes(&job.output[job.read_pos..]);
        job.read_pos = job.output.len();
        Some((info, new_output))
    }

    /// Wartet bis der Job fertig ist oder `timeout_secs` abgelaufen sind.
    /// Wartet nach Prozessende kurz (max. 2s) auf das vollständige Leeren der stdout/stderr-Reader,
    /// damit abschließende Output-Zeilen schnell endender Prozesse nie verloren gehen.
    /// Liefert (Info, timed_out).
    pub async fn wait(&self, id: &str, timeout_secs: u64) -> Option<(JobInfo, bool)> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
        loop {
            let (info, drain_handles) = {
                let mut jobs = self.jobs.lock();
                let job = jobs.get_mut(id)?;
                if let Some(code) = job.poll_exit_code() {
                    job.info.status = JobStatus::Exited(code);
                    job.pgid = None;
                    job.child = None;
                }
                let info = job.info.clone();
                let handles = if info.status.is_finished() {
                    Some((Arc::clone(&job.open_readers), Arc::clone(&job.readers_done)))
                } else {
                    None
                };
                (info, handles)
            };
            if let Some((open_readers, readers_done)) = drain_handles {
                Self::await_readers_drained(&open_readers, &readers_done).await;
                let final_info = self.refresh(id).unwrap_or(info);
                return Some((final_info, false));
            }
            if std::time::Instant::now() >= deadline {
                let info = self.refresh(id)?;
                return Some((info, true));
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Tötet einen laufenden Job. Liefert true nur wenn der Prozess tatsächlich beendet wurde
    /// (nie false-positive für bereits beendete Prozesse und kein SIGKILL auf recycelte PIDs).
    pub async fn kill(&self, id: &str) -> bool {
        #[cfg(windows)]
        {
            let child = {
                let mut jobs = self.jobs.lock();
                let Some(j) = jobs.get_mut(id) else {
                    return false;
                };
                if j.info.status.is_finished() {
                    j.pgid = None;
                    j.child = None;
                    return false;
                }
                if let Some(code) = j.poll_exit_code() {
                    j.info.status = JobStatus::Exited(code);
                    j.pgid = None;
                    j.child = None;
                    return false;
                }
                j.pgid = None;
                j.child.take()
            };
            let killed = if let Some(child) = child {
                child.terminate();
                drop(child); // Drop closes Job Object (`KILL_ON_JOB_CLOSE`) for entire process tree.
                true
            } else {
                false
            };
            if killed
                && let Some(job) = self.jobs.lock().get_mut(id)
            {
                job.info.status = JobStatus::Killed;
            }
            killed
        }
        #[cfg(not(windows))]
        {
            let (child, pgid, guard) = {
                let mut jobs = self.jobs.lock();
                let Some(j) = jobs.get_mut(id) else {
                    return false;
                };
                if j.info.status.is_finished() {
                    j.pgid = None;
                    j.child = None;
                    return false;
                }
                if let Some(code) = j.poll_exit_code() {
                    j.info.status = JobStatus::Exited(code);
                    j.pgid = None;
                    j.child = None;
                    return false;
                }
                (j.child.take(), j.pgid.take(), j._job_guard.take())
            };
            let mut child_ok = false;
            if let Some(mut child) = child {
                child_ok = child.kill().await.is_ok();
                let _ = child.wait().await;
            }
            let pg_ok = pgid.is_some_and(crate::sandbox::kill_process_group);
            drop(guard);
            let killed = child_ok || pg_ok;
            if killed
                && let Some(job) = self.jobs.lock().get_mut(id)
            {
                job.info.status = JobStatus::Killed;
            }
            killed
        }
    }

    /// Kompletter Output-Buffer des Jobs (UTF-8 / Windows-CP850/CP1252 dekodiert).
    pub fn log(&self, id: &str) -> Option<String> {
        let jobs = self.jobs.lock();
        Some(crate::ToolExecutor::decode_windows_console_bytes(&jobs.get(id)?.output))
    }

    /// Entfernt einen Job aus der Registry (z. B. nach Abschluss + Abruf).
    pub fn remove(&self, id: &str) -> bool {
        self.jobs.lock().remove(id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_spawn_poll_wait() {
        let info = PROCESS_REGISTRY
            .spawn("echo hermes_bg_test_123", None)
            .unwrap();
        assert_eq!(info.status, JobStatus::Running);

        // Warten bis fertig (max. 10s)
        let (final_info, timed_out) = PROCESS_REGISTRY.wait(&info.id, 10).await.unwrap();
        assert!(!timed_out);
        assert!(final_info.status.is_finished());

        let (polled, output) = PROCESS_REGISTRY.poll(&info.id).unwrap();
        assert!(
            output.contains("hermes_bg_test_123"),
            "Output war: {:?}",
            output
        );
        assert!(polled.status.is_finished());

        // Zweites poll liefert keine neue Ausgabe mehr
        let (_, again) = PROCESS_REGISTRY.poll(&info.id).unwrap();
        assert!(!again.contains("hermes_bg_test_123"));

        // kill eines nicht existierenden Jobs → false
        assert!(!PROCESS_REGISTRY.kill("job_nicht_da").await);

        // Cleanup
        PROCESS_REGISTRY.remove(&info.id);
    }

    #[tokio::test]
    async fn test_kill_running_job() {
        let cmd = if cfg!(target_os = "windows") {
            "ping -n 30 127.0.0.1"
        } else {
            "sleep 30"
        };
        let info = PROCESS_REGISTRY.spawn(cmd, None).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        assert!(PROCESS_REGISTRY.kill(&info.id).await);
        let (polled, _) = PROCESS_REGISTRY.poll(&info.id).unwrap();
        assert_eq!(polled.status, JobStatus::Killed);

        PROCESS_REGISTRY.remove(&info.id);
    }

    #[tokio::test]
    async fn session_isolation_hides_and_protects_other_session_jobs() {
        let info = PROCESS_REGISTRY
            .spawn_for_session("echo isolated_job", None, Some("sess-owner-a"))
            .unwrap();
        assert!(PROCESS_REGISTRY.is_owned_by(&info.id, "sess-owner-a"));
        assert!(!PROCESS_REGISTRY.is_owned_by(&info.id, "sess-other-b"));
        assert!(
            PROCESS_REGISTRY
                .list_for_session("sess-owner-a")
                .iter()
                .any(|j| j.id == info.id)
        );
        assert!(
            !PROCESS_REGISTRY
                .list_for_session("sess-other-b")
                .iter()
                .any(|j| j.id == info.id)
        );
        let _ = PROCESS_REGISTRY.wait(&info.id, 5).await;
        // Killing an already-exited job must return false and leave status Exited (not Killed)
        assert!(
            !PROCESS_REGISTRY.kill(&info.id).await,
            "kill on already-exited job must return false"
        );
        let (after_kill, _) = PROCESS_REGISTRY.poll(&info.id).unwrap();
        assert!(matches!(after_kill.status, JobStatus::Exited(_)));
        PROCESS_REGISTRY.remove(&info.id);
    }

    #[tokio::test]
    async fn wait_drains_stdout_and_stderr_tails_before_returning() {
        let cmd = if cfg!(target_os = "windows") {
            "Write-Output 'TAIL_STDOUT_FINAL'; [Console]::Error.WriteLine('TAIL_STDERR_FINAL')"
        } else {
            "echo TAIL_STDOUT_FINAL; echo TAIL_STDERR_FINAL >&2"
        };
        for iter in 0..3 {
            let info = PROCESS_REGISTRY.spawn(cmd, None).unwrap();
            let (final_info, timed_out) = PROCESS_REGISTRY.wait(&info.id, 10).await.unwrap();
            assert!(!timed_out, "iteration {iter} timed out");
            assert!(final_info.status.is_finished());
            let (_, out) = PROCESS_REGISTRY.poll(&info.id).unwrap();
            assert!(
                out.contains("TAIL_STDOUT_FINAL"),
                "iteration {iter} missing stdout tail: {out:?}"
            );
            assert!(
                out.contains("TAIL_STDERR_FINAL"),
                "iteration {iter} missing stderr tail: {out:?}"
            );
            PROCESS_REGISTRY.remove(&info.id);
        }
    }
}
