//! WP-0.2: The plain-JSON auth store (`auth.json`) plus an advisory cross-process lock.
//!
//! Upstream parity note: like upstream Hermes, this is a **plain JSON file — no
//! encryption at rest**. Borrowed credential rows are sanitized to SHA-256
//! fingerprints before they reach disk (see `crate::sanitize`), so the plaintext
//! exposure is limited to owned credentials.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthStoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("auth store lock not acquired within timeout: {0}")]
    LockTimeout(String),
}

pub type Result<T> = std::result::Result<T, AuthStoreError>;

fn default_version() -> u32 {
    1
}

/// The `auth.json` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthStore {
    #[serde(default = "default_version")]
    pub version: u32,
    /// ISO-8601 UTC timestamp stamped on every save.
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub active_provider: Option<String>,
    /// Free-form per-provider config (e.g. OAuth `tokens` sub-maps used for pool seeding).
    #[serde(default)]
    pub providers: HashMap<String, serde_json::Value>,
    /// Pool key → entry dicts (rows are sanitized at the write boundary by `pool`).
    #[serde(default)]
    pub credential_pool: HashMap<String, Vec<serde_json::Value>>,
    /// Provider → list of suppressed source strings.
    #[serde(default)]
    pub suppressed_sources: HashMap<String, Vec<String>>,
}

impl AuthStore {
    /// An empty store (version 1, no data).
    pub fn empty() -> Self {
        Self {
            version: 1,
            updated_at: None,
            active_provider: None,
            providers: HashMap::new(),
            credential_pool: HashMap::new(),
            suppressed_sources: HashMap::new(),
        }
    }

    /// Loads the store from `path`.
    ///
    /// - Missing file → `Ok(empty)` (nothing to load).
    /// - Corrupt JSON → the file is renamed to `<path>.corrupt` (best effort) and an
    ///   empty store is returned — a bad file must never take down credential loading.
    /// - I/O error reading an EXISTING file → `Err` (fail closed: we must not erase or
    ///   overwrite data we could not read).
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::empty());
        }
        let raw = std::fs::read_to_string(path)?; // existing file + IO error → Err (fail closed)
        match serde_json::from_str::<AuthStore>(&raw) {
            Ok(store) => Ok(store),
            Err(_) => {
                let corrupt_path = Self::corrupt_sidecar_path(path);
                let _ = std::fs::rename(path, &corrupt_path); // best effort
                Ok(Self::empty())
            }
        }
    }

    /// `<path>.corrupt` sidecar name for a corrupted store file.
    fn corrupt_sidecar_path(path: &Path) -> PathBuf {
        let fname = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("auth.json");
        let mut p = path.to_path_buf();
        p.set_file_name(format!("{fname}.corrupt"));
        p
    }

    /// Atomically saves the store to `path`: writes pretty JSON to a temp file in the
    /// same directory, sets 0o600 permissions (best effort; ignored on Windows), then
    /// renames over the target. Stamps `updated_at` with the current UTC time.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut store = self.clone();
        store.updated_at = Some(chrono::Utc::now().to_rfc3339());

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&store)?;

        let fname = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("auth.json");
        let tmp_path = path.with_file_name(format!(
            "{fname}.tmp-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let write_res: Result<()> = (|| {
            use std::io::Write as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(not(windows))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            let _ = f.sync_all();
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        // 0o600 best effort (Unix only — Windows file permissions are ignored here).
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }

        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AuthStoreError::Io(e));
        }
        Ok(())
    }
}

type InProcessSlot = std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

static IN_PROCESS_STORE_LOCKS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<PathBuf, InProcessSlot>>,
> = std::sync::OnceLock::new();

struct InProcessLockGuard {
    slot: InProcessSlot,
}

impl InProcessLockGuard {
    fn canonical_key(lock_path: &Path) -> PathBuf {
        let resolved = if let Ok(canon) = std::fs::canonicalize(lock_path) {
            canon
        } else if let (Some(parent), Some(fname)) = (lock_path.parent(), lock_path.file_name()) {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                canon_parent.join(fname)
            } else {
                lock_path.to_path_buf()
            }
        } else {
            lock_path.to_path_buf()
        };
        #[cfg(windows)]
        {
            PathBuf::from(resolved.to_string_lossy().to_ascii_lowercase())
        }
        #[cfg(not(windows))]
        {
            resolved
        }
    }

    fn acquire(lock_path: &Path, deadline: Instant) -> Result<Self> {
        let key = Self::canonical_key(lock_path);
        let map_mutex =
            IN_PROCESS_STORE_LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
        let slot = {
            let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
            std::sync::Arc::clone(map.entry(key).or_insert_with(|| {
                std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()))
            }))
        };
        let (mtx, cvar) = &*slot;
        let mut held = mtx.lock().unwrap_or_else(|e| e.into_inner());
        while *held {
            let now = Instant::now();
            if now >= deadline {
                return Err(AuthStoreError::LockTimeout(
                    lock_path.display().to_string(),
                ));
            }
            let wait_for = deadline.saturating_duration_since(now);
            let (next_held, timeout_res) = cvar
                .wait_timeout(held, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            held = next_held;
            if timeout_res.timed_out() && *held {
                return Err(AuthStoreError::LockTimeout(
                    lock_path.display().to_string(),
                ));
            }
        }
        *held = true;
        drop(held);
        Ok(Self { slot })
    }
}

impl Drop for InProcessLockGuard {
    fn drop(&mut self) {
        let (mtx, cvar) = &*self.slot;
        let mut held = mtx.lock().unwrap_or_else(|e| e.into_inner());
        *held = false;
        cvar.notify_one();
    }
}

/// Advisory cross-process AND in-process lock on the sidecar file `<path>.lock`.
///
/// Same-process threads serialize per canonical lock path via `IN_PROCESS_STORE_LOCKS`
/// before touching the filesystem. Cross-process holders write `<pid>:<uuid>` into the
/// sidecar; empty sidecars are treated as live unless older than 2 seconds (preventing
/// TOCTOU between `create_new` and `write_all`), and `Drop` only unlinks the sidecar if
/// its contents still match this lock instance's `<pid>:<uuid>` token.
pub struct StoreLock {
    path: PathBuf,
    token: String,
    in_proc: Option<InProcessLockGuard>,
}

impl StoreLock {
    /// Acquires the lock for `path` (sidecar `<path>.lock`), waiting up to 5 s.
    pub fn acquire(path: &Path) -> Result<Self> {
        let lock_path = Self::lock_path_for(path);
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let in_proc = InProcessLockGuard::acquire(&lock_path, deadline)?;
        let token = format!("{}:{}", std::process::id(), uuid::Uuid::new_v4());

        loop {
            use std::io::Write as _;
            if !Self::held_by_other(&lock_path) {
                if Self::can_break_lock(&lock_path) {
                    let _ = std::fs::remove_file(&lock_path);
                }
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(not(windows))]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                if let Ok(mut f) = opts.open(&lock_path) {
                    if let Err(e) = f.write_all(token.as_bytes()) {
                        let _ = std::fs::remove_file(&lock_path);
                        return Err(AuthStoreError::Io(e));
                    }
                    let _ = f.sync_all();
                    return Ok(Self {
                        path: lock_path,
                        token,
                        in_proc: Some(in_proc),
                    });
                }
            }
            if Instant::now() >= deadline {
                return Err(AuthStoreError::LockTimeout(lock_path.display().to_string()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn can_break_lock(lock_path: &Path) -> bool {
        lock_path.exists() && !Self::held_by_other(lock_path)
    }

    fn lock_path_for(path: &Path) -> PathBuf {
        let fname = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("auth.json");
        let mut p = path.to_path_buf();
        p.set_file_name(format!("{fname}.lock"));
        p
    }

    /// True when the sidecar exists and is held by another live process (or a fresh <2s write).
    fn held_by_other(lock_path: &Path) -> bool {
        let raw = match std::fs::read_to_string(lock_path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(_) => return true,
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            // Only treat an empty lock file as stale if its modified() age exceeds 2 seconds
            // (prevents breaking a concurrent process's lock between create_new and write_all).
            let is_stale_empty = std::fs::metadata(lock_path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|mtime| std::time::SystemTime::now().duration_since(mtime).ok())
                .is_some_and(|age| age > Duration::from_secs(2));
            return !is_stale_empty;
        }
        let pid_str = trimmed.split(':').next().unwrap_or("");
        let pid: u32 = match pid_str.parse() {
            Ok(p) if p > 0 => p,
            _ => return true, // unparseable foreign content → conservatively assume held
        };
        if let Some((_, token_uuid)) = trimmed.split_once(':')
            && uuid::Uuid::parse_str(token_uuid).is_err()
        {
            return true;
        }
        if pid == std::process::id() {
            return false; // same-process concurrency is serialized by InProcessLockGuard
        }
        Self::pid_alive(pid)
    }

    /// Best-effort liveness check for a PID without external dependencies.
    fn pid_alive(pid: u32) -> bool {
        #[cfg(windows)]
        {
            let tasklist_exe = std::env::var_os("SystemRoot")
                .map(|r| PathBuf::from(r).join("System32").join("tasklist.exe"))
                .filter(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\tasklist.exe"));
            let out = std::process::Command::new(tasklist_exe)
                .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    text.lines()
                        .any(|line| line.split_whitespace().any(|f| f == pid.to_string()))
                }
                // Cannot verify → conservatively assume the holder is alive.
                _ => true,
            }
        }
        #[cfg(unix)]
        {
            let Ok(pid_i32) = i32::try_from(pid) else {
                return false;
            };
            if pid_i32 <= 0 {
                return false;
            }
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            // SAFETY: `pid_i32` is validated to fit in `i32` and be strictly positive (`> 0`),
            // avoiding negative/zero PID broadcast semantics; signal `0` checks existence only.
            let rc = unsafe { kill(pid_i32, 0) };
            if rc == 0 {
                true
            } else {
                // EPERM (1 on Linux/macOS/BSD): process exists but is not ours → alive.
                std::io::Error::last_os_error().raw_os_error() == Some(1)
            }
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        if let Ok(raw) = std::fs::read_to_string(&self.path)
            && raw.trim() == self.token
        {
            let _ = std::fs::remove_file(&self.path);
        }
        drop(self.in_proc.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hermes_auth_store_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn store_roundtrip_with_pool_row_and_extra_keys() {
        let dir = temp_dir();
        let path = dir.join("auth.json");

        let mut row = crate::model::PooledCredential::new("openrouter");
        row.access_token = "sk-abc".to_string();
        row.extra
            .insert("custom_flag".to_string(), serde_json::Value::Bool(true));
        let row_value = serde_json::to_value(&row).unwrap();

        let mut store = AuthStore::empty();
        store.active_provider = Some("openrouter".to_string());
        store
            .credential_pool
            .insert("openrouter".to_string(), vec![row_value.clone()]);
        store.save(&path).unwrap();

        // Save stamps updated_at (ISO-8601/RFC3339 UTC) and the file exists.
        assert!(path.exists());
        let loaded = AuthStore::load(&path).unwrap();
        assert_eq!(loaded.version, 1);
        assert!(
            loaded.updated_at.is_some(),
            "updated_at must be stamped on save"
        );
        assert_eq!(loaded.active_provider.as_deref(), Some("openrouter"));

        // Pool row round-trips — including the flattened extra key.
        let rows = &loaded.credential_pool["openrouter"];
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0], row_value, "row must survive save/load unchanged");
        let back: crate::model::PooledCredential = serde_json::from_value(rows[0].clone()).unwrap();
        assert_eq!(
            back.extra.get("custom_flag"),
            Some(&serde_json::Value::Bool(true))
        );

        // No temp file left behind.
        assert!(
            !path
                .with_file_name(format!("auth.json.tmp-{}", std::process::id()))
                .exists()
        );
    }

    #[test]
    fn corrupt_file_is_quarantined_and_loads_empty() {
        let dir = temp_dir();
        let path = dir.join("auth.json");
        std::fs::write(&path, "{ this is not json !!!").unwrap();

        let store = AuthStore::load(&path).unwrap(); // must NOT error
        assert_eq!(store.credential_pool.len(), 0);
        assert!(store.active_provider.is_none());

        // Original gone, .corrupt sidecar present.
        assert!(!path.exists());
        assert!(dir.join("auth.json.corrupt").exists());
    }

    #[test]
    fn missing_file_loads_empty_without_error() {
        let dir = temp_dir();
        let path = dir.join("does-not-exist.json");
        let store = AuthStore::load(&path).unwrap();
        assert_eq!(store.version, 1);
        assert!(!path.exists(), "load must not create the file");
    }

    #[test]
    fn lock_acquire_write_drop_removes_sidecar() {
        let dir = temp_dir();
        let path = dir.join("auth.json");
        let lock_path = dir.join("auth.json.lock");

        {
            let _lock = StoreLock::acquire(&path).unwrap();
            assert!(lock_path.exists());
            // Sidecar contains `<pid>:<uuid>` token.
            let content = std::fs::read_to_string(&lock_path).unwrap();
            let (pid_s, uuid_s) = content
                .trim()
                .split_once(':')
                .expect("expected <pid>:<uuid> token");
            assert_eq!(pid_s, std::process::id().to_string());
            assert!(uuid::Uuid::parse_str(uuid_s).is_ok());
        }
        assert!(!lock_path.exists(), "drop must remove the lock sidecar");

        // Re-acquire after release works; Drop must NOT unlink if sidecar token belongs to someone else.
        {
            let _lock2 = StoreLock::acquire(&path).unwrap();
            std::fs::write(&lock_path, format!("{}:{}", std::process::id(), uuid::Uuid::new_v4()))
                .unwrap();
        }
        assert!(
            lock_path.exists(),
            "Drop must NOT delete a sidecar whose <pid>:<uuid> token was overwritten"
        );
        let _ = std::fs::remove_file(&lock_path);
        let _lock3 = StoreLock::acquire(&path).unwrap();
    }

    #[test]
    fn held_by_other_liveness_matrix() {
        let dir = temp_dir();
        let path = dir.join("auth.json");
        let lock_path = dir.join("auth.json.lock");

        // No sidecar → not held.
        assert!(!StoreLock::held_by_other(&lock_path));

        // Fresh empty sidecar (< 2s old, concurrent writer between create_new and write) → treated as HELD!
        std::fs::write(&lock_path, "").unwrap();
        assert!(
            StoreLock::held_by_other(&lock_path),
            "fresh empty sidecar (< 2s) must be treated as held to prevent TOCTOU"
        );

        // Stale empty sidecar (> 2s old, crashed writer) → treated as free.
        {
            let f = std::fs::OpenOptions::new().write(true).open(&lock_path).unwrap();
            f.set_modified(std::time::SystemTime::now() - Duration::from_secs(4))
                .unwrap();
        }
        assert!(
            !StoreLock::held_by_other(&lock_path),
            "empty sidecar older than 2s must be treated as stale/free"
        );

        // Our own PID (stale self-lock) → not held by other.
        std::fs::write(&lock_path, format!("{}:{}", std::process::id(), uuid::Uuid::new_v4()))
            .unwrap();
        assert!(!StoreLock::held_by_other(&lock_path));

        // Unparseable foreign content → conservatively assumed held.
        std::fs::write(&lock_path, "not-a-pid").unwrap();
        assert!(StoreLock::held_by_other(&lock_path));

        // A live FOREIGN pid → held. Spawn a short-lived child and use its PID —
        // reliable cross-platform (PID 1 does not exist on Windows). Streams go to null so
        // the child cannot pollute test output.
        let mut spawn = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.args(["/c", "ping", "-n", "30", "127.0.0.1"]);
            c.stdout(std::process::Stdio::null());
            c.stderr(std::process::Stdio::null());
            c
        } else {
            let mut c = std::process::Command::new("sleep");
            c.arg("30");
            c.stdout(std::process::Stdio::null());
            c.stderr(std::process::Stdio::null());
            c
        };
        let mut child = spawn.spawn().unwrap();
        let foreign_pid = child.id();
        std::fs::write(&lock_path, format!("{foreign_pid}:{}", uuid::Uuid::new_v4())).unwrap();
        assert!(
            StoreLock::held_by_other(&lock_path),
            "live foreign pid must count as held"
        );
        let _ = child.kill(); // best-effort cleanup
        let _ = child.wait();

        // A PID in the valid range but far beyond any realistic process table entry →
        // dead → not held. (Out-of-range PIDs make `tasklist` error out, which this check
        // conservatively treats as "alive" — so stay inside the accepted filter range.)
        std::fs::write(&lock_path, format!("99999999:{}", uuid::Uuid::new_v4())).unwrap();
        assert!(!StoreLock::held_by_other(&lock_path));

        // With a free sidecar, acquire succeeds and writes `<pid>:<uuid>`.
        let _lock = StoreLock::acquire(&path).unwrap();
        let written = std::fs::read_to_string(&lock_path).unwrap();
        assert!(
            written.trim().starts_with(&format!("{}:", std::process::id())),
            "got: {written}"
        );
    }

    #[test]
    fn store_lock_serializes_concurrent_same_process_threads_without_lost_updates() {
        let dir = temp_dir();
        let path = dir.join("auth.json");
        AuthStore::empty().save(&path).unwrap();

        let active_in_crit = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let overlap_detected = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut handles = Vec::new();
        for i in 0..8 {
            let p = path.clone();
            let active = std::sync::Arc::clone(&active_in_crit);
            let overlap = std::sync::Arc::clone(&overlap_detected);
            handles.push(std::thread::spawn(move || {
                let _lock = StoreLock::acquire(&p).expect("same-process thread lock");
                let prev = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if prev > 0 {
                    overlap.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let mut store = AuthStore::load(&p).unwrap();
                store
                    .providers
                    .insert(format!("prov_{i}"), serde_json::json!({"idx": i}));
                std::thread::sleep(Duration::from_millis(10));
                store.save(&p).unwrap();
                active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(
            !overlap_detected.load(std::sync::atomic::Ordering::SeqCst),
            "same-process StoreLock must never allow concurrent critical sections"
        );
        let final_store = AuthStore::load(&path).unwrap();
        assert_eq!(final_store.providers.len(), 8, "all 8 concurrent updates must be preserved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_store_serializes_with_defaults() {
        let v = serde_json::to_value(AuthStore::empty()).unwrap();
        assert_eq!(v.get("version"), Some(&serde_json::json!(1)));
        assert!(v.get("credential_pool").is_some());
        // Reload of the serialized form works.
        let back: AuthStore = serde_json::from_value(v).unwrap();
        assert_eq!(back.version, 1);
    }
}
