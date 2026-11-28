//! In-memory ringbuffer and optional rotating file logger exposed via `/api/system/logs`.

use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::LazyLock;

const MAX_RING_ENTRIES: usize = 500;
const MAX_LINE_CHARS: usize = 1000;

#[derive(Clone)]
struct LogFileConfig {
    path: PathBuf,
    max_bytes: u64,
}

static LOG_RING: LazyLock<Mutex<VecDeque<String>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_RING_ENTRIES)));

static LOG_FILE: LazyLock<Mutex<Option<LogFileConfig>>> = LazyLock::new(|| Mutex::new(None));

/// Configures the target log file and byte-size rotation threshold.
pub fn init_log_file(path: PathBuf, max_bytes: u64) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut guard = LOG_FILE.lock();
    *guard = Some(LogFileConfig {
        path,
        max_bytes: max_bytes.max(1024),
    });
}

/// Returns the currently configured runtime log file path, if any.
pub fn log_file_path() -> Option<PathBuf> {
    LOG_FILE.lock().as_ref().map(|c| c.path.clone())
}

fn sanitize_single_line(msg: &str) -> String {
    let cleaned: String = msg
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= MAX_LINE_CHARS {
        return trimmed.to_string();
    }
    let mut clipped: String = trimmed.chars().take(MAX_LINE_CHARS).collect();
    clipped.push('…');
    clipped
}

/// Appends one formatted log line to the in-memory ringbuffer and configured rotating file.
pub fn append_log(level: &str, target: &str, message: &str) {
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let lvl_upper = level.trim().to_ascii_uppercase();
    let lvl = if lvl_upper.is_empty() {
        "INFO"
    } else {
        lvl_upper.as_str()
    };
    let tgt_trim = target.trim();
    let tgt = if tgt_trim.is_empty() {
        "hermes"
    } else {
        tgt_trim
    };
    let body = sanitize_single_line(message);
    let line = format!("[{ts}] [{lvl}] [{tgt}] {body}");

    {
        let mut ring = LOG_RING.lock();
        while ring.len() >= MAX_RING_ENTRIES {
            ring.pop_front();
        }
        ring.push_back(line.clone());
    }

    let file_cfg = LOG_FILE.lock().clone();
    if let Some(cfg) = file_cfg {
        if let Ok(meta) = std::fs::metadata(&cfg.path)
            && meta.len() >= cfg.max_bytes
        {
            let mut rotated_os = cfg.path.as_os_str().to_os_string();
            rotated_os.push(".1");
            let rotated = PathBuf::from(rotated_os);
            let _ = std::fs::remove_file(&rotated);
            let _ = std::fs::rename(&cfg.path, &rotated);
        }
        if let Some(parent) = cfg.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&cfg.path) {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Returns up to `limit` most recent log lines in chronological order, optionally filtered by level.
pub fn recent_logs(limit: usize, level_filter: Option<&str>) -> Vec<String> {
    let cap = limit.clamp(1, MAX_RING_ENTRIES);
    let want_level = level_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let ring = LOG_RING.lock();
    let filtered: Vec<String> = ring
        .iter()
        .filter(|line| match &want_level {
            Some(lvl) => line.contains(&format!("] [{lvl}] ")),
            None => true,
        })
        .cloned()
        .collect();
    if filtered.len() <= cap {
        filtered
    } else {
        filtered[filtered.len() - cap..].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_log_ringbuffer_filters_and_rotates_file() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("hermes.log");
        let prev = LOG_FILE.lock().clone();

        init_log_file(log_path.clone(), 1024);
        append_log("info", "test_rt", "erster eintrag\nmit zeilenumbruch");
        for i in 0..25 {
            append_log(
                "warn",
                "guardrail",
                &format!("warnung nummer {i} mit etwas fuelltext zum testen der dateirotation"),
            );
        }

        let warns = recent_logs(10, Some("warn"));
        assert_eq!(warns.len(), 10);
        assert!(warns.iter().all(|l| l.contains("] [WARN] [guardrail]")));

        let all = recent_logs(50, None);
        assert!(all.iter().any(|l| l.contains("mit zeilenumbruch")));
        assert!(!all.iter().any(|l| l.contains('\n')));

        let mut rot_os = log_path.as_os_str().to_os_string();
        rot_os.push(".1");
        let rotated = PathBuf::from(rot_os);
        assert!(log_path.exists());
        assert!(rotated.exists(), "log file should rotate to .1 above max_bytes");

        *LOG_FILE.lock() = prev;
    }
}
