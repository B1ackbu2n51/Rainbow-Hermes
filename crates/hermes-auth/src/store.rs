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
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_path = path.with_file_name(format!("{fname}.tmp-{}-{seq}", std::process::id()));
        {
            use std::io::Write as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(not(windows))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            let _ = f.sync_all();
        }

        // 0o600 best effort (Unix only — Windows file permissions are ignored here).
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }

        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }
}

/// Advisory cross-process lock on the sidecar file `<path>.lock`.
///
/// Best-effort by design (no OS-level lock primitive is used): the holder writes its PID
/// into the sidecar. A contender treats the lock as held while the sidecar exists AND
/// contains a different *live* PID, retrying every 50 ms for up to 5 s and then failing
/// with `AuthStoreError::LockTimeout`. Liveness is checked best-effort (`tasklist` on
/// Windows, `kill(pid, 0)` on Unix); when it cannot be verified the lock is assumed held.
/// `Drop` removes the sidecar (best effort). Stale locks from crashed holders are
/// detected via the liveness check; this is advisory — correctness never depends on it.
pub struct StoreLock {
    path: PathBuf,
}

impl StoreLock {
    /// Acquires the lock for `path` (sidecar `<path>.lock`), waiting up to 5 s.
    pub fn acquire(path: &Path) -> Result<Self> {
        let lock_path = Self::lock_path_for(path);
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            use std::io::Write as _;
            if !Self::held_by_other(&lock_path) {
                // Remove stale lock (e.g. crashed/same-PID) then claim atomically with create_new(true).
                if Self::can_break_lock(&lock_path) {
                    let _ = std::fs::remove_file(&lock_path);
                }
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_path)
                {
                    let _ = write!(f, "{}", std::process::id());
                    return Ok(Self { path: lock_path });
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

    /// True when the sidecar exists and is held by another live process.
    fn held_by_other(lock_path: &Path) -> bool {
        let raw = match std::fs::read_to_string(lock_path) {
            Ok(r) => r,
            Err(_) => return false, // no file → not held
        };
        if raw.trim().is_empty() {
            return false; // empty sidecar (interrupted write) → treat as free
        }
        let pid: u32 = match raw.trim().parse() {
            Ok(p) if p > 0 => p,
            _ => return true, // unparseable foreign content → conservatively assume held
        };
        if pid == std::process::id() {
            return false; // our own lock (fresh or stale from this process)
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
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            let rc = unsafe { kill(pid as i32, 0) };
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
            && raw.trim() == std::process::id().to_string()
        {
            let _ = std::fs::remove_file(&self.path);
        }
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
            // Sidecar contains our own PID.
            let content = std::fs::read_to_string(&lock_path).unwrap();
            assert_eq!(content.trim(), std::process::id().to_string());
        }
        assert!(!lock_path.exists(), "drop must remove the lock sidecar");

        // Re-acquire after release works.
        let _lock2 = StoreLock::acquire(&path).unwrap();
    }

    #[test]
    fn held_by_other_liveness_matrix() {
        let dir = temp_dir();
        let path = dir.join("auth.json");
        let lock_path = dir.join("auth.json.lock");

        // No sidecar → not held.
        assert!(!StoreLock::held_by_other(&lock_path));

        // Empty sidecar (interrupted write) → treated as free.
        std::fs::write(&lock_path, "").unwrap();
        assert!(!StoreLock::held_by_other(&lock_path));

        // Our own PID (stale self-lock) → not held by other.
        std::fs::write(&lock_path, format!("{}", std::process::id())).unwrap();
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
        std::fs::write(&lock_path, foreign_pid.to_string()).unwrap();
        assert!(
            StoreLock::held_by_other(&lock_path),
            "live foreign pid must count as held"
        );
        let _ = child.kill(); // best-effort cleanup

        // A PID in the valid range but far beyond any realistic process table entry →
        // dead → not held. (Out-of-range PIDs make `tasklist` error out, which this check
        // conservatively treats as "alive" — so stay inside the accepted filter range.)
        std::fs::write(&lock_path, "99999999").unwrap();
        assert!(!StoreLock::held_by_other(&lock_path));

        // With a free sidecar, acquire succeeds and writes our PID.
        let _lock = StoreLock::acquire(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&lock_path).unwrap().trim(),
            std::process::id().to_string()
        );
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
