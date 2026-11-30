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
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' || c.is_control() {
                ' '
            } else {
                c
            }
        })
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
    let lvl_upper = sanitize_single_line(level).to_ascii_uppercase();
    let lvl = if lvl_upper.is_empty() {
        "INFO"
    } else {
        lvl_upper.as_str()
    };
    let tgt_clean = sanitize_single_line(target);
    let tgt = if tgt_clean.is_empty() {
        "hermes"
    } else {
        tgt_clean.as_str()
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
    if std::env::var_os("HERMES_LOG_JSON").is_some_and(|v| v == "1" || v == "true") {
        let json_line = serde_json::json!({
            "ts": ts,
            "level": lvl,
            "target": tgt,
            "msg": body,
        });
        eprintln!("{json_line}");
    }
}

/// Zero-dep `tracing::Subscriber` forwarding crate logs into `runtime_log::append_log`.
struct RuntimeLogSubscriber {
    max_level: tracing::Level,
}

impl RuntimeLogSubscriber {
    fn from_env() -> Self {
        let raw = std::env::var("HERMES_LOG_LEVEL")
            .or_else(|_| std::env::var("RUST_LOG"))
            .unwrap_or_else(|_| "info".to_string())
            .to_ascii_lowercase();
        let max_level = if raw.contains("trace") {
            tracing::Level::TRACE
        } else if raw.contains("debug") {
            tracing::Level::DEBUG
        } else if raw.contains("warn") {
            tracing::Level::WARN
        } else if raw.contains("error") {
            tracing::Level::ERROR
        } else {
            tracing::Level::INFO
        };
        Self { max_level }
    }
}

#[derive(Default)]
struct FieldBuf {
    msg: Option<String>,
    fields: Vec<String>,
}

impl tracing::field::Visit for FieldBuf {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.msg = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.msg = Some(value.to_string());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

impl tracing::Subscriber for RuntimeLogSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= self.max_level
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let meta = event.metadata();
        if !self.enabled(meta) {
            return;
        }
        let mut buf = FieldBuf::default();
        event.record(&mut buf);
        let text = match (buf.msg, buf.fields.is_empty()) {
            (Some(m), true) => m,
            (Some(m), false) => format!("{m} ({})", buf.fields.join(", ")),
            (None, false) => buf.fields.join(", "),
            (None, true) => String::new(),
        };
        append_log(meta.level().as_str(), meta.target(), &text);
    }

    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Installs the global `tracing` subscriber forwarding into `runtime_log` (idempotent).
pub fn init_tracing_subscriber() {
    static INIT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INIT.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(RuntimeLogSubscriber::from_env());
    });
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
