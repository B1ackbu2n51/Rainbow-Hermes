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

const REDACTED: &str = "[REDACTED]";

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn is_sensitive_kv_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.starts_with("permissions.")
        || lower == "security.encrypt_secrets"
        || lower.contains("max_tokens")
        || lower.contains("total_tokens")
        || lower.contains("prompt_tokens")
        || lower.contains("completion_tokens")
        || lower.contains("context_length")
    {
        return false;
    }
    matches!(
        lower.as_str(),
        "api_key"
            | "apikey"
            | "x-api-key"
            | "x_api_key"
            | "token"
            | "access_token"
            | "refresh_token"
            | "bot_token"
            | "app_token"
            | "auth_token"
            | "oauth_token"
            | "id_token"
            | "session_token"
            | "password"
            | "passwd"
            | "pwd"
            | "passphrase"
            | "secret"
            | "client_secret"
            | "signing_secret"
            | "webhook_secret"
            | "app_secret"
            | "api_secret"
            | "private_key"
            | "master_key"
            | "authorization"
    ) || lower.ends_with("_api_key")
        || lower.ends_with(".api_key")
        || lower.ends_with("-api-key")
        || lower.ends_with("_token")
        || lower.ends_with(".token")
        || lower.ends_with("-token")
        || lower.ends_with("_secret")
        || lower.ends_with(".secret")
        || lower.ends_with("-secret")
        || lower.ends_with("_password")
        || lower.ends_with(".password")
        || lower.ends_with("-password")
        || lower.ends_with("_passwd")
        || lower.ends_with("_passphrase")
        || lower.ends_with("_private_key")
        || lower.ends_with(".private_key")
        || lower.ends_with("_master_key")
}

fn match_prefixed_secret(rest: &str) -> Option<usize> {
    const PREFIXES: &[(&str, usize)] = &[
        ("sk-ant-", 6),
        ("sk-proj-", 6),
        ("sk-live-", 6),
        ("sk-test-", 6),
        ("sk-", 8),
        ("github_pat_", 8),
        ("ghp_", 8),
        ("gho_", 8),
        ("ghu_", 8),
        ("ghs_", 8),
        ("ghr_", 8),
        ("xoxb-", 8),
        ("xoxp-", 8),
        ("xoxa-", 8),
        ("xoxr-", 8),
        ("xapp-", 8),
        ("AIza", 12),
        ("hf_", 8),
        ("gsk_", 8),
        ("pplx-", 8),
        ("pk_live_", 8),
        ("rk_live_", 8),
        ("glpat-", 8),
        ("npm_", 8),
        ("sbp_", 8),
        ("sq0atp-", 8),
        ("sq0csp-", 8),
        ("whsec_", 8),
        ("dckr_pat_", 8),
        ("SG.", 12),
    ];
    let bytes = rest.as_bytes();
    for &(prefix, min_tail) in PREFIXES {
        if rest.starts_with(prefix) {
            let mut end = prefix.len();
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            while end > prefix.len() && matches!(bytes[end - 1], b'.' | b',' | b';' | b')' | b']') {
                end -= 1;
            }
            if end >= prefix.len() + min_tail {
                return Some(end);
            }
        }
    }
    // AWS access key IDs: AKIA/ASIA + 16 uppercase alphanumeric characters.
    if (rest.starts_with("AKIA") || rest.starts_with("ASIA")) && bytes.len() >= 20 {
        let mut end = 4;
        while end < bytes.len() && (bytes[end].is_ascii_uppercase() || bytes[end].is_ascii_digit()) {
            end += 1;
        }
        if end == 20 {
            return Some(end);
        }
    }
    // JWTs: eyJ<b64>.<b64>.<b64>
    if rest.starts_with("eyJ") {
        let mut end = 3;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_' | b'.'))
        {
            end += 1;
        }
        let cand = &rest[..end];
        let mut parts = cand.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && h.len() >= 6
            && p.len() >= 6
            && s.len() >= 6
        {
            return Some(end);
        }
    }
    None
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_pos..];
        let Some(header_end) = after_begin.find("PRIVATE KEY-----") else {
            out.push_str(&rest[..begin_pos + 11]);
            rest = &rest[begin_pos + 11..];
            continue;
        };
        out.push_str(&rest[..begin_pos]);
        out.push_str(REDACTED);
        let search_from = header_end + "PRIVATE KEY-----".len();
        if let Some(end_rel) = after_begin[search_from..].find("-----END ") {
            let tail = &after_begin[search_from + end_rel..];
            if let Some(close_rel) = tail.find("PRIVATE KEY-----") {
                rest = &tail[close_rel + "PRIVATE KEY-----".len()..];
                continue;
            }
        }
        rest = "";
        break;
    }
    out.push_str(rest);
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = &rest[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '}'))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if userinfo.contains(':') && userinfo != REDACTED {
                out.push_str(&rest[..scheme_pos + 3]);
                out.push_str(REDACTED);
                out.push('@');
                rest = &after_scheme[at_pos + 1..];
                continue;
            }
        }
        out.push_str(&rest[..scheme_pos + 3]);
        rest = after_scheme;
    }
    out.push_str(rest);
    out
}

fn redact_kv_assignments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii() {
            let ch = input[i..].chars().next().expect("valid utf8");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if is_word_boundary_before(bytes, i) && (b.is_ascii_alphabetic() || b == b'_') {
            let mut key_end = i;
            while key_end < bytes.len()
                && (bytes[key_end].is_ascii_alphanumeric()
                    || matches!(bytes[key_end], b'_' | b'-' | b'.'))
            {
                key_end += 1;
            }
            let key = &input[i..key_end];
            if is_sensitive_kv_key(key) {
                let mut j = key_end;
                let key_quoted = i > 0 && matches!(bytes[i - 1], b'"' | b'\'');
                if key_quoted && j < bytes.len() && bytes[j] == bytes[i - 1] {
                    j += 1;
                }
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                    let sep_end = j + 1;
                    let mut val_start = sep_end;
                    while val_start < bytes.len() && bytes[val_start] == b' ' {
                        val_start += 1;
                    }
                    if val_start < bytes.len() {
                        // Preserve `Bearer ` / `Basic ` prefix inside Authorization headers (handled cleanly).
                        let val_rest = &input[val_start..];
                        if key.eq_ignore_ascii_case("authorization")
                            && let Some(scheme_len) = val_rest
                                .get(..7)
                                .filter(|h| h.eq_ignore_ascii_case("bearer "))
                                .map(|_| 7)
                                .or_else(|| {
                                    val_rest
                                        .get(..6)
                                        .filter(|h| h.eq_ignore_ascii_case("basic "))
                                        .map(|_| 6)
                                })
                                .or_else(|| {
                                    val_rest
                                        .get(..6)
                                        .filter(|h| h.eq_ignore_ascii_case("token "))
                                        .map(|_| 6)
                                })
                        {
                            let tok_start = val_start + scheme_len;
                            if input[tok_start..].starts_with(REDACTED) {
                                out.push_str(&input[i..tok_start + REDACTED.len()]);
                                i = tok_start + REDACTED.len();
                                continue;
                            }
                            let mut tok_end = tok_start;
                            while tok_end < bytes.len()
                                && !bytes[tok_end].is_ascii_whitespace()
                                && !matches!(
                                    bytes[tok_end],
                                    b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}'
                                )
                            {
                                tok_end += 1;
                            }
                            if tok_end > tok_start {
                                out.push_str(&input[i..tok_start]);
                                out.push_str(REDACTED);
                                i = tok_end;
                                continue;
                            }
                        }

                        if matches!(bytes[val_start], b'"' | b'\'') {
                            let quote = bytes[val_start];
                            let mut val_end = val_start + 1;
                            while val_end < bytes.len() && bytes[val_end] != quote {
                                if bytes[val_end] == b'\\' && val_end + 1 < bytes.len() {
                                    val_end += 2;
                                } else {
                                    val_end += 1;
                                }
                            }
                            if val_end < bytes.len() && bytes[val_end] == quote {
                                let inner = &input[val_start + 1..val_end];
                                out.push_str(&input[i..=val_start]);
                                if inner.is_empty() || inner == REDACTED {
                                    out.push_str(inner);
                                } else if key.eq_ignore_ascii_case("authorization")
                                    && inner
                                        .get(..7)
                                        .is_some_and(|h| h.eq_ignore_ascii_case("bearer "))
                                {
                                    out.push_str(&inner[..7]);
                                    out.push_str(REDACTED);
                                } else {
                                    out.push_str(REDACTED);
                                }
                                out.push(quote as char);
                                i = val_end + 1;
                                continue;
                            }
                        } else {
                            if input[val_start..].starts_with(REDACTED) {
                                out.push_str(&input[i..val_start + REDACTED.len()]);
                                i = val_start + REDACTED.len();
                                continue;
                            }
                            let mut val_end = val_start;
                            while val_end < bytes.len()
                                && !bytes[val_end].is_ascii_whitespace()
                                && !matches!(
                                    bytes[val_end],
                                    b',' | b';' | b'&' | b')' | b']' | b'}' | b'"' | b'\''
                                )
                            {
                                val_end += 1;
                            }
                            let val = &input[val_start..val_end];
                            if !val.is_empty()
                                && !val.eq_ignore_ascii_case("null")
                                && !val.eq_ignore_ascii_case("none")
                                && val != REDACTED
                            {
                                out.push_str(&input[i..val_start]);
                                out.push_str(REDACTED);
                                i = val_end;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        out.push(b as char);
        i += 1;
    }
    out
}

/// Redacts credentials, bearer tokens, provider API keys, PEM keys, URL userinfo,
/// and sensitive key-value assignments before log lines are stored or emitted.
pub fn redact_log_secrets(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let stage1 = redact_pem_blocks(input);
    let stage2 = redact_url_userinfo(&stage1);
    let stage3 = redact_kv_assignments(&stage2);

    let bytes = stage3.as_bytes();
    let mut out = String::with_capacity(stage3.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii() {
            let ch = stage3[i..].chars().next().expect("valid utf8");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if is_word_boundary_before(bytes, i) {
            let rest = &stage3[i..];
            // Bearer <token>
            if let Some(head) = rest.get(..7)
                && head.eq_ignore_ascii_case("bearer ")
            {
                let mut tok_start = i + 7;
                while tok_start < bytes.len() && bytes[tok_start] == b' ' {
                    tok_start += 1;
                }
                if stage3[tok_start..].starts_with(REDACTED) {
                    out.push_str(&stage3[i..tok_start + REDACTED.len()]);
                    i = tok_start + REDACTED.len();
                    continue;
                }
                let mut tok_end = tok_start;
                while tok_end < bytes.len()
                    && !bytes[tok_end].is_ascii_whitespace()
                    && !matches!(
                        bytes[tok_end],
                        b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}'
                    )
                {
                    tok_end += 1;
                }
                if tok_end > tok_start {
                    out.push_str(&stage3[i..tok_start]);
                    out.push_str(REDACTED);
                    i = tok_end;
                    continue;
                }
            }
            // Prefixed API keys / provider tokens / AWS keys / JWTs
            if let Some(len) = match_prefixed_secret(rest) {
                out.push_str(REDACTED);
                i += len;
                continue;
            }
        }
        out.push(b as char);
        i += 1;
    }
    out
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
    let redacted = redact_log_secrets(message);
    let body = sanitize_single_line(&redacted);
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
