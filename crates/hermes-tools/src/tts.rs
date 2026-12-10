//! WP-1.3a: TTS suite — port of upstream `tools/tts_tool.py` + `tools/tts_command_provider.py`,
//! with the text-normalization core from `tools/tts_text_normalize.py`.
//!
//! Upstream parity (what is ported):
//! - The COMMAND-PROVIDER path, implemented for real: quote-aware template rendering
//!   (`shell_quote_context` / `quote_command_placeholder` / `render_command_template`, incl. the
//!   `{{`/`}}` literal braces and `$`-escaped placeholders), the idle-timeout process runner
//!   (deadline reset on every output chunk; stalled commands are killed), and
//!   `_generate_command_tts` (temp input file, placeholder set, timeout/exit/no-output errors).
//! - The `tts.providers.<name>` config layer: built-in name reservation, command-type detection,
//!   timeout/format validation (`COMMAND_TTS_OUTPUT_FORMATS`).
//! - The tool handler envelope: text normalization → provider-safe chunking (never silently
//!   truncated) → sequential synthesis → the upstream result JSON with `media_tag`
//!   (`MEDIA:<path>` lines + optional `[[audio_as_voice]]`) and error envelopes.
//! - Text-normalization core: think-block/verifier-footer stripping, Markdown stripping, symbol
//!   expansion (degrees/units/currency/percent/arrows), identifier-dense token pruning,
//!   whitespace smoothing and newline flattening.
//!
//! Active providers in this crate:
//! - Cloud HTTP providers: `openai` / `nous` (`POST /audio/speech`) and `elevenlabs`
//!   (`POST /v1/text-to-speech/{voice_id}`), plus local OpenAI-compatible HTTP endpoints
//!   (`kokoro` / `piper-http`, configurable via `tts.kokoro.base_url`).
//! - Local CLI & OS-native providers: `edge` (`edge-tts`), `piper` (bundled/local binary),
//!   and OS-native speech (`Windows SAPI`, `macOS say`, Linux `espeak-ng`/`espeak`), plus
//!   custom command providers under `tts.providers.<name>`.

use regex::Regex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

// ── Command-provider template rendering (upstream tts_command_provider.py) ────────────────

/// Upstream `shell_quote_context`: the shell quote char (`'`/`"`) active right before
/// *position*, or None. Single quotes toggle; double quotes honor backslash escapes; outside
/// quotes a backslash escapes the next character.
pub fn shell_quote_context(command_template: &str, position: usize) -> Option<char> {
    let chars: Vec<char> = command_template.chars().collect();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < position && i < chars.len() {
        let c = chars[i];
        match (quote, c) {
            (Some('\''), '\'') => quote = None,
            (Some('"'), _) if escaped => escaped = false,
            (Some('"'), '\\') => escaped = true,
            (Some('"'), '"') => quote = None,
            _ => match c {
                '\'' | '"' => quote = Some(c),
                '\\' if quote.is_none() => i += 1, // backslash escapes the next char
                _ => {}
            },
        }
        i += 1;
    }
    quote
}

/// Upstream `quote_command_placeholder`: quote a value for its position in a shell template.
pub fn quote_command_placeholder(value: &str, quote_context: Option<char>) -> String {
    match quote_context {
        Some('\'') => value.replace('\'', "'\\''"),
        Some('"') => value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "\\$")
            .replace('`', "\\`"),
        _ if std::env::consts::OS == "windows" => {
            // subprocess.list2cmdline: quote when whitespace/quotes present, double inner quotes.
            if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c == '"') {
                format!("\"{}\"", value.replace('"', "\\\""))
            } else {
                value.to_string()
            }
        }
        _ => shlex_quote(value), // POSIX shlex.quote semantics
    }
}

/// POSIX `shlex.quote`: bare when safe, else single-quoted with `'` → `'\''`.
fn shlex_quote(value: &str) -> String {
    if !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
        })
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Upstream `render_command_template`: replace `{name}` placeholders (quote-aware) while
/// preserving `{{`/`}}` as literal braces. The Rust `regex` crate has no lookbehind, so the
/// upstream `(?<!\$)` guard is implemented with a manual scan: at each `{`, try the double-brace
/// form first (upstream regex precedence), read the name up to the closing brace(s), and only
/// substitute when the exact name is in *placeholders* and not immediately preceded by `$`.
pub fn render_command_template(
    command_template: &str,
    placeholders: &HashMap<String, String>,
) -> String {
    let chars: Vec<char> = command_template.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(command_template.len());
    let mut i = 0usize;
    while i < n {
        if chars[i] == '{' {
            let is_double = i + 1 < n && chars[i + 1] == '{';
            let open_len = if is_double { 2 } else { 1 };
            // Read the candidate name up to the closing brace run (names contain no braces).
            let mut j = i + open_len;
            while j < n && chars[j] != '}' && chars[j] != '{' {
                j += 1;
            }
            if j < n && chars[j] == '}' {
                // Verify the full closing run (double needs `}}`).
                let close_ok = if is_double {
                    j + 1 < n && chars[j + 1] == '}'
                } else {
                    true
                };
                let name: String = chars[i + open_len..j].iter().collect();
                let preceded_by_dollar = i > 0 && chars[i - 1] == '$';
                if close_ok && !preceded_by_dollar && placeholders.contains_key(&name) {
                    if is_double {
                        // {{name}} → literal {name} (no substitution).
                        out.push('{');
                        out.push_str(&name);
                        out.push('}');
                    } else if let Some(val) = placeholders.get(&name) {
                        let quoted = quote_command_placeholder(
                            val,
                            shell_quote_context(command_template, i),
                        );
                        out.push_str(&quoted);
                    }
                    i = j + open_len;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

// ── Command runner with idle timeout (upstream run_command_provider) ──────────────────────

/// Captured output of a command-provider run.
#[derive(Debug, Default)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
}

/// Failure of a command-provider run (upstream TimeoutExpired / CalledProcessError).
#[derive(Debug)]
pub enum CommandProviderError {
    /// Idle timeout: no output for `timeout_secs` seconds.
    Timeout {
        command: String,
        timeout_secs: f64,
        output: CommandOutput,
    },
    /// Non-zero exit code with the upstream failure detail (`stderr: ...; stdout: ...`).
    Failed { code: i32, detail: String },
}

impl std::fmt::Display for CommandProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout {
                command,
                timeout_secs,
                ..
            } => write!(f, "command timed out after {timeout_secs}s: {command}"),
            Self::Failed { code, detail } => write!(f, "exited with code {code}: {detail}"),
        }
    }
}

/// Upstream `command_failure_detail`: `stderr: ...; stdout: ...` or `no command output`.
pub fn command_failure_detail(stdout: &str, stderr: &str) -> String {
    let mut parts = Vec::new();
    if !stderr.trim().is_empty() {
        parts.push(format!("stderr: {}", stderr.trim()));
    }
    if !stdout.trim().is_empty() {
        parts.push(format!("stdout: {}", stdout.trim()));
    }
    if parts.is_empty() {
        "no command output".to_string()
    } else {
        parts.join("; ")
    }
}

/// Upstream `run_command_provider`: run a shell command with an IDLE timeout (reset whenever
/// the command emits output — a slow-but-alive provider survives, a silently stalled one is
/// killed). The child runs in its own process group where possible so the tree can be signalled.
pub fn run_command_provider(
    command: &str,
    timeout_secs: f64,
) -> Result<CommandOutput, CommandProviderError> {
    let (program, arg) = if std::env::consts::OS == "windows" {
        ("cmd", "/C")
    } else {
        ("sh", "-c")
    };

    let mut child = std::process::Command::new(program)
        .arg(arg)
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CommandProviderError::Failed {
            code: -1,
            detail: format!("spawn failed: {e}"),
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Reader threads push (stream, chunk) into a shared queue; None marks EOF.
    type Item = (String, Option<String>);
    let (tx, rx) = std::sync::mpsc::channel::<Item>();
    let streams: Vec<(String, Box<dyn std::io::Read + Send>)> = vec![
        (
            "stdout".to_string(),
            stdout_pipe
                .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>)
                .unwrap_or_else(|| Box::new(std::io::empty())),
        ),
        (
            "stderr".to_string(),
            stderr_pipe
                .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>)
                .unwrap_or_else(|| Box::new(std::io::empty())),
        ),
    ];
    let mut readers = Vec::new();
    for (name, mut pipe) in streams {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 65536];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        // Flush on newline, a full buffer, or a short read (writer paused — keeps
                        // the idle timeout reset timely for slow-but-alive providers).
                        let has_newline = buf.contains(&b'\n');
                        if buf.len() >= 65536 || has_newline || n < chunk.len() {
                            let text = String::from_utf8_lossy(&buf).into_owned();
                            let _ = tx.send((name.to_string(), Some(text)));
                            buf.clear();
                        }
                    }
                    Err(_) => break,
                }
            }
            if !buf.is_empty() {
                let text = String::from_utf8_lossy(&buf).into_owned();
                let _ = tx.send((name.to_string(), Some(text)));
            }
            let _ = tx.send((name.to_string(), None));
        }));
    }
    drop(tx);

    let mut chunks: HashMap<String, String> = HashMap::new();
    let mut open_streams = 2usize;
    let timeout = Duration::from_secs_f64(timeout_secs.max(0.01));
    let mut deadline = Instant::now() + timeout;
    let mut timed_out = false;

    while open_streams > 0 {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        let wait = (deadline - Instant::now())
            .min(Duration::from_millis(50))
            .max(Duration::from_millis(1));
        match rx.recv_timeout(wait) {
            Ok((name, Some(text))) => {
                chunks.entry(name).or_default().push_str(&text);
                deadline = Instant::now() + timeout; // idle reset on output
            }
            Ok((_name, None)) => open_streams -= 1,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break, // all readers gone
        }
    }

    if !timed_out {
        let _ = child.wait();
    } else {
        kill_process_tree(child.id());
        let _ = child.wait();
        // Drain whatever the readers captured before the kill.
        while let Ok((name, Some(text))) = rx.try_recv() {
            chunks.entry(name).or_default().push_str(&text);
        }
    }

    let output = CommandOutput {
        stdout: chunks.get("stdout").cloned().unwrap_or_default(),
        stderr: chunks.get("stderr").cloned().unwrap_or_default(),
    };
    if timed_out {
        return Err(CommandProviderError::Timeout {
            command: command.to_string(),
            timeout_secs,
            output,
        });
    }
    match child.try_wait() {
        Ok(Some(status)) => {
            let code = status.code().unwrap_or(1);
            if code != 0 {
                return Err(CommandProviderError::Failed {
                    code,
                    detail: command_failure_detail(&output.stdout, &output.stderr),
                });
            }
            Ok(output)
        }
        _ => Ok(output),
    }
}

/// Best-effort kill of a child and its descendants (upstream `terminate_command_process_tree`).
fn kill_process_tree(pid: u32) {
    if std::env::consts::OS == "windows" {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .spawn();
    } else {
        // Signal the process group first (covers descendants), then the child itself.
        #[cfg(unix)]
        unsafe {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            if let Ok(ip) = i32::try_from(pid)
                && ip > 0
            {
                let _ = kill(-ip, 9); // whole group (if the child leads one)
                let _ = kill(ip, 9); // the shell itself
            }
        }
    }
}

// ── tts.providers.<name> config layer (upstream command-provider readers) ────────────────

/// Upstream `BUILTIN_TTS_PROVIDERS`: any `tts.provider` value NOT in this set refers to
/// `tts.providers.<name>`. Built-in names always win over a same-named providers entry.
pub const BUILTIN_TTS_PROVIDERS: [&str; 11] = [
    "edge",
    "elevenlabs",
    "openai",
    "minimax",
    "xai",
    "mistral",
    "gemini",
    "neutts",
    "kittentts",
    "piper",
    "deepinfra",
];

pub const DEFAULT_COMMAND_TTS_TIMEOUT_SECONDS: f64 = 120.0;
pub const DEFAULT_COMMAND_TTS_OUTPUT_FORMAT: &str = "mp3";
/// Upstream `COMMAND_TTS_OUTPUT_FORMATS`.
pub const COMMAND_TTS_OUTPUT_FORMATS: [&str; 8] =
    ["mp3", "wav", "ogg", "flac", "m4a", "aac", "amr", "opus"];

/// Upstream `_is_command_provider_config`: type "" or "command" + a non-empty command string.
pub fn is_command_provider_config(cfg: &Value) -> bool {
    let Some(obj) = cfg.as_object() else {
        return false;
    };
    let ptype = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !ptype.is_empty() && ptype != "command" {
        return false;
    }
    matches!(obj.get("command"), Some(Value::String(s)) if !s.trim().is_empty())
}

/// Upstream `_resolve_command_provider_config`: config of a user-declared command provider, or
/// None for reserved (built-in) names, unknown providers, or non-command entries. `tts.providers.<name>`
/// is canonical; the legacy `<section>.<name>` form works only for non-built-in names.
pub fn resolve_command_provider_config(
    tts_config: &Value,
    provider: Option<&str>,
) -> Option<Value> {
    let key = provider.unwrap_or("").trim().to_lowercase();
    if key.is_empty() || BUILTIN_TTS_PROVIDERS.contains(&key.as_str()) {
        return None;
    }
    let named = tts_config["providers"].get(&key).cloned();
    let candidate = named
        .filter(|v| v.is_object())
        .or_else(|| tts_config.get(&key).filter(|v| v.is_object()).cloned());
    candidate.filter(is_command_provider_config)
}

/// Upstream `_command_timeout`: `timeout` > `timeout_seconds`; invalid or non-positive → default.
pub fn command_tts_timeout(cfg: &Value, default: f64) -> f64 {
    let raw = cfg.get("timeout").or_else(|| cfg.get("timeout_seconds"));
    match raw.and_then(|v| v.as_f64()) {
        Some(v) if v > 0.0 => v,
        _ => default,
    }
}

/// Upstream `_get_command_tts_output_format`: the output path's suffix wins, then validated
/// `format`/`output_format`, else the default.
pub fn command_tts_output_format(cfg: &Value, output_path: Option<&str>) -> String {
    if let Some(path) = output_path {
        let suffix = Path::new(path)
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if COMMAND_TTS_OUTPUT_FORMATS.contains(&suffix.as_str()) {
            return suffix;
        }
    }
    let raw = cfg.get("format").or_else(|| cfg.get("output_format"));
    if let Some(f) = raw.and_then(|v| v.as_str()) {
        let f = f.trim().trim_start_matches('.').to_lowercase();
        if COMMAND_TTS_OUTPUT_FORMATS.contains(&f.as_str()) {
            return f;
        }
    }
    DEFAULT_COMMAND_TTS_OUTPUT_FORMAT.to_string()
}

/// Upstream `_is_command_tts_voice_compatible`: true only on explicit opt-in.
pub fn is_command_tts_voice_compatible(cfg: &Value) -> bool {
    cfg.get("voice_compatible")
        .map(|v| v.as_bool().unwrap_or(false))
        .unwrap_or(false)
}

// ── _generate_command_tts (the real command-provider path) ────────────────────────────────

/// Audit NEW-2: Blockiert Symlinks auf Ziel- und ALLEN existierenden Vorfahrenpfaden
/// (inkl. abgeleiteter `_partN`/Extension-Ziele sowie Großeltern-Symlinks vor `create_dir_all`).
fn ensure_tts_output_not_symlink(path: &Path) -> Result<(), String> {
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() {
            break;
        }
        // Auf macOS sind `/var` und `/tmp` systemweite OS-Root-Symlinks (`/private/var`, `/private/tmp`).
        #[cfg(target_os = "macos")]
        if matches!(anc.to_str(), Some("/var" | "/tmp")) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "TTS-Ausgabepfad enthält einen Symlink (blockiert): {}",
                anc.display()
            ));
        }
    }
    Ok(())
}

/// Upstream `_generate_command_tts`: run the user-configured shell command with the text in a
/// temp input file; returns the audio path it wrote. Errors mirror upstream: missing template,
/// timeout, non-zero exit (with failure detail), or no/empty output.
pub fn generate_command_tts(
    text: &str,
    output_path: &Path,
    provider_name: &str,
    cfg: &Value,
    tts_config: &Value,
) -> Result<String, String> {
    let command_template = cfg
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if command_template.is_empty() {
        return Err(format!(
            "tts.providers.{provider_name}.command is not configured"
        ));
    }

    // Audit NEW-2: Symlink-Ziel vor `remove_file`/Provider-Ausführung ablehnen.
    ensure_tts_output_not_symlink(output_path)?;
    // Output path: create parent, remove any stale file (upstream behavior).
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "TTS provider '{provider_name}': cannot create {}: {e}",
                parent.display()
            )
        })?;
    }
    if output_path.exists() {
        let _ = std::fs::remove_file(output_path);
    }

    let timeout = command_tts_timeout(cfg, DEFAULT_COMMAND_TTS_TIMEOUT_SECONDS);
    let tmpdir = std::env::temp_dir().join(format!("hermes_tts_cmd_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmpdir)
        .map_err(|e| format!("TTS provider '{provider_name}': temp dir: {e}"))?;

    let result = (|| -> Result<String, String> {
        let text_path = tmpdir.join("input.txt");
        std::fs::write(&text_path, text)
            .map_err(|e| format!("TTS provider '{provider_name}': cannot write input: {e}"))?;

        let placeholders: HashMap<String, String> = [
            ("input_path", text_path.to_string_lossy().into_owned()),
            ("text_path", text_path.to_string_lossy().into_owned()),
            ("output_path", output_path.to_string_lossy().into_owned()),
            (
                "format",
                command_tts_output_format(cfg, Some(&output_path.to_string_lossy())),
            ),
            (
                "voice",
                cfg.get("voice")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ),
            (
                "model",
                cfg.get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ),
            (
                "speed",
                cfg.get("speed")
                    .or_else(|| tts_config.get("speed"))
                    .map(|v| {
                        if v.is_string() {
                            v.as_str().unwrap_or("").to_string()
                        } else {
                            v.to_string()
                        }
                    })
                    .unwrap_or_default(),
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();

        let command = render_command_template(&command_template, &placeholders);
        match run_command_provider(&command, timeout) {
            Ok(_) => Ok(()),
            Err(CommandProviderError::Timeout { timeout_secs, .. }) => Err(format!(
                "TTS provider '{provider_name}' timed out after {timeout_secs}s"
            )),
            Err(CommandProviderError::Failed { code, detail }) => Err(format!(
                "TTS provider '{provider_name}' exited with code {code}: {detail}"
            )),
        }?;

        if !output_path.exists()
            || std::fs::metadata(output_path).map(|m| m.len()).unwrap_or(0) == 0
        {
            return Err(format!(
                "TTS provider '{provider_name}' produced no output at {}",
                output_path.display()
            ));
        }
        Ok(output_path.to_string_lossy().into_owned())
    })();

    let _ = std::fs::remove_dir_all(&tmpdir);
    result
}

// ── Provider seam (upstream built-in providers + plugins) ─────────────────────────────────

/// A backend that can synthesize speech. Upstream: edge/openai/elevenlabs/minimax/xai/gemini/
/// mistral/deepinfra/neutts/kittentts/piper built-ins, plugin backends, and command providers.
pub trait TtsProvider: Send + Sync {
    fn name(&self) -> &str;

    /// Upstream availability check (credentials/package presence).
    fn is_available(&self) -> bool;

    /// Upstream `voice_compatible`: the platform may render a voice bubble.
    fn voice_compatible(&self) -> bool {
        false
    }

    /// Synthesize *text* to an audio file under *base_path* (the provider chooses the final
    /// extension); returns the written path. Err is the upstream failure message.
    fn synthesize(&self, text: &str, base_path: &Path) -> Result<String, String>;

    /// Config-aware variant so built-in multi-provider backends can read `tts.*` settings
    /// (voice, model, provider, API keys) while preserving mock/command `synthesize` impls.
    fn synthesize_with_config(
        &self,
        text: &str,
        base_path: &Path,
        _tts_config: &Value,
    ) -> Result<String, String> {
        self.synthesize(text, base_path)
    }

    // ── WP-3.1 streaming opt-in (upstream TTSProvider.streams_pcm / stream_sample_rate / stream) ──

    /// Upstream `streams_pcm`: the provider yields raw int16 little-endian mono PCM via
    /// [`Self::stream_pcm`] at [`Self::stream_sample_rate`]. Default false (opt in).
    fn streams_pcm(&self) -> bool {
        false
    }

    /// Upstream `stream_sample_rate` — None means "no chunked API" (per-sentence synthesize fallback).
    fn stream_sample_rate(&self) -> Option<u32> {
        None
    }

    /// Upstream `TTSProvider.stream(text, format="pcm")`: PCM chunks for *text*. Err when the
    /// backend does not support streaming synthesis (upstream raises NotImplementedError).
    fn stream_pcm(&self, _text: &str) -> Result<Vec<Vec<u8>>, String> {
        Err(format!(
            "TTS provider {} does not implement streaming synthesis. Use synthesize() instead.",
            self.name()
        ))
    }
}

/// Default backend: documented not-available stub (German error; NEVER fakes success).
#[derive(Default)]
pub struct NotAvailableTtsProvider;

impl TtsProvider for NotAvailableTtsProvider {
    fn name(&self) -> &str {
        "not-available"
    }
    fn is_available(&self) -> bool {
        false
    }
    fn synthesize(&self, _text: &str, _base_path: &Path) -> Result<String, String> {
        Err(no_tts_backend_message().to_string())
    }
}

/// Upstream no-backend error, adapted to the fork (German).
pub fn no_tts_backend_message() -> &'static str {
    "Sprachausgabe ist in dieser Umgebung nicht verfügbar. Kein TTS-Backend konfiguriert \
     (keine API-Keys für die eingebauten Provider und kein Command-Provider unter tts.providers). \
     Konfigurieren Sie einen Provider über `hermes tools` → Text to Speech oder definieren Sie \
     tts.providers.<name> mit type=command."
}

/// A user-configured command provider (upstream `_generate_command_tts`) — fully functional.
pub struct CommandTtsProvider {
    pub name: String,
    pub config: Value,
    pub tts_config: Value,
}

impl TtsProvider for CommandTtsProvider {
    fn name(&self) -> &str {
        &self.name
    }
    fn is_available(&self) -> bool {
        true // command providers are available as soon as they are configured (upstream check_fn)
    }
    fn voice_compatible(&self) -> bool {
        is_command_tts_voice_compatible(&self.config)
    }
    fn synthesize(&self, text: &str, base_path: &Path) -> Result<String, String> {
        let format = command_tts_output_format(&self.config, None);
        let output = base_path.with_extension(format);
        generate_command_tts(text, &output, &self.name, &self.config, &self.tts_config)
    }
}

/// Native multi-provider TTS backend (`edge` CLI + OS SAPI fallback, `openai`, `elevenlabs`).
/// Installed at runtime by the desktop/CLI hosts; unit tests keep [`NotAvailableTtsProvider`].
#[derive(Default)]
pub struct BuiltinTtsProvider;

fn tts_looks_german(text: &str) -> bool {
    if text
        .chars()
        .any(|c| matches!(c, 'ä' | 'ö' | 'ü' | 'ß' | 'Ä' | 'Ö' | 'Ü'))
    {
        return true;
    }
    let lower = text.to_lowercase();
    lower.split_whitespace().any(|w| {
        let clean = w.trim_matches(|c: char| !c.is_alphabetic());
        matches!(
            clean,
            "der" | "die" | "das" | "und" | "ist" | "nicht" | "für" | "mit" | "ein" | "eine"
                | "ich" | "auf" | "auch" | "wir" | "sind" | "wie" | "hallo"
        )
    })
}

fn tts_config_str<'a>(tts_config: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = tts_config;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str().map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn tts_run_future<F, T>(fut: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, String>> + Send,
    T: Send,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(fut));
        }
        return std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("Tokio-Runtime für TTS fehlgeschlagen: {e}"))?;
                rt.block_on(fut)
            })
            .join()
            .unwrap_or_else(|_| Err("TTS-Worker-Thread abgebrochen".to_string()))
        });
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Tokio-Runtime für TTS fehlgeschlagen: {e}"))?;
    rt.block_on(fut)
}

fn tts_http_post_audio(
    url: &str,
    headers: &[(&str, String)],
    body: &Value,
    output: &Path,
) -> Result<String, String> {
    let bytes = tts_run_future(async {
        let mut req = crate::shared_http_client()
            .post(url)
            .timeout(Duration::from_secs(60))
            .json(body);
        for (k, v) in headers {
            req = req.header(*k, v.as_str());
        }
        let resp = req.send().await.map_err(|e| format!("TTS API-Aufruf fehlgeschlagen: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let err_txt = resp.text().await.unwrap_or_default();
            let preview: String = err_txt.chars().take(240).collect();
            return Err(format!("TTS API HTTP {status}: {preview}"));
        }
        let data = resp.bytes().await.map_err(|e| format!("TTS Antwort unlesbar: {e}"))?;
        if data.is_empty() {
            return Err("TTS API lieferte leere Audio-Antwort".to_string());
        }
        Ok(data.to_vec())
    })?;
    ensure_tts_output_not_symlink(output)?;
    if let Some(parent) = output.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    crate::file_ops::write_file_no_symlink(output, &bytes, false)
        .map_err(|e| format!("Audio-Datei konnte nicht gespeichert werden: {e}"))?;
    Ok(output.to_string_lossy().into_owned())
}

fn synthesize_openai_tts(text: &str, base_path: &Path, tts_config: &Value) -> Result<String, String> {
    let api_key = tts_config_str(tts_config, &["openai", "api_key"])
        .or_else(|| tts_config_str(tts_config, &["_openai_api_key"]))
        .map(str::to_string)
        .or_else(|| {
            std::env::var("OPENAI_API_KEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| "OpenAI TTS benötigt OPENAI_API_KEY in den Einstellungen.".to_string())?;
    let base_url = tts_config_str(tts_config, &["openai", "base_url"])
        .unwrap_or("https://api.openai.com/v1")
        .trim_end_matches('/');
    let model = tts_config_str(tts_config, &["openai", "model"]).unwrap_or("tts-1");
    let voice = tts_config_str(tts_config, &["openai", "voice"])
        .or_else(|| tts_config_str(tts_config, &["voice"]))
        .unwrap_or("alloy");
    let output = base_path.with_extension("mp3");
    let url = format!("{base_url}/audio/speech");
    let body = json!({
        "model": model,
        "input": text,
        "voice": voice,
        "response_format": "mp3"
    });
    tts_http_post_audio(
        &url,
        &[("Authorization", format!("Bearer {api_key}"))],
        &body,
        &output,
    )
}

fn synthesize_kokoro_http_tts(
    text: &str,
    base_path: &Path,
    tts_config: &Value,
) -> Result<String, String> {
    let base_url = tts_config_str(tts_config, &["kokoro", "base_url"])
        .unwrap_or("http://127.0.0.1:8880/v1")
        .trim_end_matches('/');
    let model = tts_config_str(tts_config, &["kokoro", "model"]).unwrap_or("kokoro");
    let voice = tts_config_str(tts_config, &["kokoro", "voice"])
        .or_else(|| tts_config_str(tts_config, &["voice"]))
        .unwrap_or("af_heart");
    let output = base_path.with_extension("mp3");
    let url = format!("{base_url}/audio/speech");
    let body = json!({
        "model": model,
        "input": text,
        "voice": voice,
        "response_format": "mp3"
    });
    let mut headers: Vec<(&str, String)> = Vec::new();
    if let Some(key) = tts_config_str(tts_config, &["kokoro", "api_key"]) {
        headers.push(("Authorization", format!("Bearer {key}")));
    }
    tts_http_post_audio(&url, &headers, &body, &output)
}

fn synthesize_elevenlabs_tts(
    text: &str,
    base_path: &Path,
    tts_config: &Value,
) -> Result<String, String> {
    let api_key = tts_config_str(tts_config, &["elevenlabs", "api_key"])
        .or_else(|| tts_config_str(tts_config, &["_elevenlabs_api_key"]))
        .map(str::to_string)
        .or_else(|| {
            std::env::var("ELEVENLABS_API_KEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| "ElevenLabs TTS benötigt ELEVENLABS_API_KEY.".to_string())?;
    let voice_id =
        tts_config_str(tts_config, &["elevenlabs", "voice_id"]).unwrap_or("21m00Tcm4TlvDq8ikWAM");
    if voice_id.is_empty()
        || !voice_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(format!("Ungültige ElevenLabs voice_id '{voice_id}'"));
    }
    let model_id = tts_config_str(tts_config, &["elevenlabs", "model_id"])
        .unwrap_or("eleven_multilingual_v2");
    let output = base_path.with_extension("mp3");
    let url = format!("https://api.elevenlabs.io/v1/text-to-speech/{voice_id}");
    let body = json!({
        "text": text,
        "model_id": model_id
    });
    tts_http_post_audio(
        &url,
        &[
            ("xi-api-key", api_key),
            ("Accept", "audio/mpeg".to_string()),
        ],
        &body,
        &output,
    )
}

pub(crate) fn hermes_state_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !roots.iter().any(|x| x == &p) {
            roots.push(p);
        }
    };
    if let Ok(rh) = std::env::var("RUSTY_HERMES_HOME") {
        let t = rh.trim();
        if !t.is_empty() {
            push_unique(PathBuf::from(t));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        push_unique(dir.to_path_buf());
        if let Some(parent) = dir.parent() {
            push_unique(parent.to_path_buf());
        }
    }
    #[cfg(windows)]
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let t = local_app.trim();
        if !t.is_empty() {
            push_unique(PathBuf::from(t).join("rusty-hermes"));
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let t = home.trim();
        if !t.is_empty() {
            push_unique(PathBuf::from(t).join(".hermes"));
        }
    }
    roots
}

pub(crate) fn hermes_venv_tool_candidates(tool_name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for root in hermes_state_roots() {
        for venv_dir in ["venv", ".venv"] {
            #[cfg(windows)]
            {
                let scripts = root.join(venv_dir).join("Scripts");
                out.push(scripts.join(format!("{tool_name}.exe")));
                out.push(scripts.join(tool_name));
            }
            #[cfg(not(windows))]
            {
                out.push(root.join(venv_dir).join("bin").join(tool_name));
            }
        }
    }
    out
}

pub(crate) fn resolve_hermes_venv_tool(tool_name: &str) -> String {
    hermes_venv_tool_candidates(tool_name)
        .into_iter()
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| tool_name.to_string())
}

fn find_piper_voice_model(text: &str, tts_config: &Value) -> Option<PathBuf> {
    if let Some(explicit) = tts_config_str(tts_config, &["piper", "model"])
        .or_else(|| tts_config_str(tts_config, &["voice"]))
    {
        let p = PathBuf::from(explicit);
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("onnx"))
        {
            return Some(p);
        }
    }
    let want_de = tts_looks_german(text);
    let mut all_models: Vec<PathBuf> = Vec::new();
    for root in hermes_state_roots() {
        let vdir = root.join("voices");
        if let Ok(entries) = std::fs::read_dir(&vdir) {
            let mut local: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("onnx"))
                })
                .collect();
            local.sort();
            all_models.extend(local);
        }
    }
    if all_models.is_empty() {
        return None;
    }
    let preferred_prefix = if want_de { "de" } else { "en" };
    all_models
        .iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.to_ascii_lowercase())
                .is_some_and(|n| n.starts_with(preferred_prefix) || n.contains(&format!("{preferred_prefix}_")))
        })
        .cloned()
        .or_else(|| all_models.into_iter().next())
}

pub(crate) fn tts_spawn_hidden(program: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = std::process::Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new(program)
    }
}

fn synthesize_edge_cli_tts(
    text: &str,
    base_path: &Path,
    tts_config: &Value,
) -> Result<String, String> {
    let voice = tts_config_str(tts_config, &["edge", "voice"])
        .or_else(|| tts_config_str(tts_config, &["voice"]))
        .unwrap_or_else(|| {
            if tts_looks_german(text) {
                "de-DE-KatjaNeural"
            } else {
                "en-US-AriaNeural"
            }
        });
    let output = base_path.with_extension("mp3");
    ensure_tts_output_not_symlink(&output)?;
    if let Some(parent) = output.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp_txt = std::env::temp_dir().join(format!("hermes_edge_in_{}.txt", uuid::Uuid::new_v4()));
    std::fs::write(&tmp_txt, text).map_err(|e| format!("Edge-TTS Tempdatei Fehler: {e}"))?;
    let edge_bin = resolve_hermes_venv_tool("edge-tts");
    let status = tts_spawn_hidden(&edge_bin)
        .arg("--voice")
        .arg(voice)
        .arg("--file")
        .arg(&tmp_txt)
        .arg("--write-media")
        .arg(&output)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = std::fs::remove_file(&tmp_txt);
    match status {
        Ok(s) if s.success()
            && std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0) > 128 =>
        {
            Ok(output.to_string_lossy().into_owned())
        }
        Ok(s) => Err(format!("edge-tts beendet mit Status {s}")),
        Err(e) => Err(format!("edge-tts nicht verfügbar: {e}")),
    }
}

fn synthesize_piper_cli_tts(
    text: &str,
    base_path: &Path,
    tts_config: &Value,
) -> Result<String, String> {
    use std::io::Write;
    let model_path = find_piper_voice_model(text, tts_config)
        .ok_or_else(|| "Kein Piper-Sprachmodell (.onnx) unter voices/ gefunden".to_string())?;
    let output = base_path.with_extension("wav");
    ensure_tts_output_not_symlink(&output)?;
    if let Some(parent) = output.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let piper_bin = resolve_hermes_venv_tool("piper");
    let mut child = tts_spawn_hidden(&piper_bin)
        .arg("--model")
        .arg(&model_path)
        .arg("--output_file")
        .arg(&output)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("piper nicht verfügbar: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(text.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("piper Prozessfehler: {e}"))?;
    if out.status.success() && std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0) > 44 {
        Ok(output.to_string_lossy().into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            format!("piper beendet mit Status {}", out.status)
        } else {
            format!("piper Fehler: {err}")
        })
    }
}

fn synthesize_os_native_tts(
    text: &str,
    base_path: &Path,
    tts_config: &Value,
) -> Result<String, String> {
    #[cfg(windows)]
    {
        let output = base_path.with_extension("wav");
        ensure_tts_output_not_symlink(&output)?;
        if let Some(parent) = output.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp_txt =
            std::env::temp_dir().join(format!("hermes_sapi_in_{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&tmp_txt, text).map_err(|e| format!("SAPI Tempdatei Fehler: {e}"))?;

        let requested_voice = tts_config_str(tts_config, &["edge", "voice"])
            .or_else(|| tts_config_str(tts_config, &["voice"]))
            .unwrap_or("");
        let prefer_culture = if tts_looks_german(text) { "de" } else { "en" };
        // Audit NEW-7: Konstantes PowerShell-Skript ohne String-Interpolation — alle Pfade und
        // Voice-Werte werden ausschließlich über Env-Variablen übergeben (immun gegen Smart-Quote-RCE).
        const SAPI_SCRIPT: &str = "\
            Add-Type -AssemblyName System.Speech; \
            $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; \
            $req = $env:HERMES_TTS_VOICE; \
            $voices = $s.GetInstalledVoices() | Where-Object { $_.Enabled }; \
            $picked = $null; \
            if ($req -ne '') { $picked = $voices | Where-Object { $_.VoiceInfo.Name -like ('*' + $req + '*') } | Select-Object -First 1 }; \
            if (-not $picked) { $picked = $voices | Where-Object { $_.VoiceInfo.Culture.Name -like ($env:HERMES_TTS_CULTURE + '*') } | Select-Object -First 1 }; \
            if ($picked) { $s.SelectVoice($picked.VoiceInfo.Name) }; \
            $txt = [System.IO.File]::ReadAllText($env:HERMES_TTS_IN, [System.Text.Encoding]::UTF8); \
            $s.SetOutputToWaveFile($env:HERMES_TTS_OUT); \
            $s.Speak($txt); \
            $s.Dispose()";

        let res = tts_spawn_hidden("powershell.exe")
            .env("HERMES_TTS_VOICE", requested_voice)
            .env("HERMES_TTS_CULTURE", prefer_culture)
            .env("HERMES_TTS_IN", &tmp_txt)
            .env("HERMES_TTS_OUT", &output)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                SAPI_SCRIPT,
            ])
            .output();
        let _ = std::fs::remove_file(&tmp_txt);
        match res {
            Ok(out) if out.status.success() => {
                let len = std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0);
                if len > 44 {
                    Ok(output.to_string_lossy().into_owned())
                } else {
                    Err("Windows SAPI erzeugte eine leere WAV-Datei".to_string())
                }
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(format!("Windows SAPI TTS fehlgeschlagen: {err}"))
            }
            Err(e) => Err(format!("PowerShell SAPI konnte nicht gestartet werden: {e}")),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (tts_config,);
        let output = base_path.with_extension("wav");
        ensure_tts_output_not_symlink(&output)?;
        let status = tts_spawn_hidden("say")
            .args(["--data-format=LEI16@22050", "-o"])
            .arg(&output)
            .arg(text)
            .status()
            .map_err(|e| format!("macOS `say` fehlgeschlagen: {e}"))?;
        if status.success() && std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0) > 44 {
            Ok(output.to_string_lossy().into_owned())
        } else {
            Err("macOS `say` erzeugte keine gültige Audio-Datei".to_string())
        }
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = tts_config;
        let output = base_path.with_extension("wav");
        ensure_tts_output_not_symlink(&output)?;
        for (bin, args) in [
            ("espeak-ng", vec!["-w"]),
            ("espeak", vec!["-w"]),
        ] {
            if let Ok(st) = tts_spawn_hidden(bin)
                .args(&args)
                .arg(&output)
                .arg(text)
                .status()
                && st.success()
                && std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0) > 44
            {
                return Ok(output.to_string_lossy().into_owned());
            }
        }
        Err("Kein lokales TTS-Backend installiert (edge-tts/espeak-ng)".to_string())
    }
}

impl TtsProvider for BuiltinTtsProvider {
    fn name(&self) -> &str {
        "builtin"
    }
    fn is_available(&self) -> bool {
        cfg!(windows)
            || cfg!(target_os = "macos")
            || !std::env::var("OPENAI_API_KEY").unwrap_or_default().trim().is_empty()
            || Path::new(&resolve_hermes_venv_tool("edge-tts")).is_file()
            || Path::new(&resolve_hermes_venv_tool("piper")).is_file()
    }
    fn synthesize(&self, text: &str, base_path: &Path) -> Result<String, String> {
        self.synthesize_with_config(text, base_path, &Value::Null)
    }
    fn synthesize_with_config(
        &self,
        text: &str,
        base_path: &Path,
        tts_config: &Value,
    ) -> Result<String, String> {
        let raw_prov = tts_config_str(tts_config, &["provider"]).unwrap_or("edge");
        let prov = raw_prov.to_lowercase();
        match prov.as_str() {
            "openai" | "nous" => synthesize_openai_tts(text, base_path, tts_config),
            "elevenlabs" => synthesize_elevenlabs_tts(text, base_path, tts_config),
            "kokoro" | "piper-http" => synthesize_kokoro_http_tts(text, base_path, tts_config)
                .or_else(|_| synthesize_piper_cli_tts(text, base_path, tts_config))
                .or_else(|_| synthesize_os_native_tts(text, base_path, tts_config)),
            "piper" => synthesize_piper_cli_tts(text, base_path, tts_config)
                .or_else(|_| synthesize_os_native_tts(text, base_path, tts_config)),
            "windows" | "sapi" | "local" => synthesize_os_native_tts(text, base_path, tts_config),
            // Default (`edge` or unrecognized built-in): prefer edge-tts CLI when installed,
            // then offline Piper neural voice if bundled, otherwise OS speech synthesis.
            _ => synthesize_edge_cli_tts(text, base_path, tts_config)
                .or_else(|_| synthesize_piper_cli_tts(text, base_path, tts_config))
                .or_else(|_| synthesize_os_native_tts(text, base_path, tts_config)),
        }
    }
}

/// The active TTS backend seam. Defaults to [`NotAvailableTtsProvider`]; a later WP (or the
/// config loader) injects real backends via [`set_tts_provider`].
static TTS_BACKEND: OnceLock<Mutex<Arc<dyn TtsProvider>>> = OnceLock::new();

fn tts_backend_slot() -> &'static Mutex<Arc<dyn TtsProvider>> {
    TTS_BACKEND.get_or_init(|| Mutex::new(Arc::new(NotAvailableTtsProvider)))
}

/// Inject the active TTS backend (test hook / later WP).
pub fn set_tts_provider(provider: Arc<dyn TtsProvider>) {
    *tts_backend_slot().lock().unwrap_or_else(|e| e.into_inner()) = provider;
}

/// The currently active TTS backend.
pub fn active_tts_provider() -> Arc<dyn TtsProvider> {
    tts_backend_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

// ── Text normalization core (upstream tools/tts_text_normalize.py) ────────────────────────

/// Upstream `prepare_spoken_text`: deterministic cleanup turning assistant Markdown into a
/// spoken script. Core pipeline ported: non-spoken blocks → Markdown → symbols/units →
/// identifier-dense tokens → whitespace smoothing → newline flattening, then max_chars.
pub fn prepare_spoken_text(text: &str, max_chars: Option<usize>) -> String {
    let mut spoken = strip_nonspoken_blocks(text);
    spoken = strip_markdown_for_tts(&spoken);
    spoken = normalize_symbols_for_tts(&spoken);
    spoken = prune_identifier_tokens_for_tts(&spoken);
    spoken = smooth_whitespace_for_tts(&spoken);
    spoken = flatten_newlines_for_payload(&spoken);
    if let Some(max) = max_chars
        && max > 0
        && spoken.len() > max
    {
        // Truncate at a char boundary (upstream: spoken[:max_chars].rstrip()).
        let mut i = max;
        while i > 0 && !spoken.is_char_boundary(i) {
            i -= 1;
        }
        spoken.truncate(i);
        spoken = spoken.trim_end().to_string();
    }
    spoken
}

/// Upstream `strip_nonspoken_blocks`: remove think blocks and the file-mutation verifier footer.
pub fn strip_nonspoken_blocks(text: &str) -> String {
    use std::sync::LazyLock;
    static RE_THINK_CLOSED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<think[\s>].*?</think>").expect("valid regex"));
    static RE_THINK_OPEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("(?is)<think[\\s>]\\S.*$").expect("valid regex"));
    static RE_VERIFIER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^\s*⚠️?\s*File-mutation verifier:.*(?:\n[ \t]+•.*)*")
            .expect("valid regex")
    });
    if text.is_empty() {
        return String::new();
    }
    let out = RE_THINK_CLOSED.replace_all(text, " ");
    let out = RE_THINK_OPEN.replace_all(&out, " ");
    RE_VERIFIER.replace_all(&out, " ").into_owned()
}

/// Upstream `strip_markdown_for_tts`: strip Markdown/Telegram formatting while preserving words.
pub fn strip_markdown_for_tts(text: &str) -> String {
    use std::sync::LazyLock;
    static RE_CODE_BLOCK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"```[\s\S]*?```").expect("valid regex"));
    static RE_DIRECTIVES: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"::(?:preview|artifact|mermaid)\{[^}]*\}").expect("valid regex"));
    static RE_HR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^\s*[-*_]{3,}\s*$").expect("valid regex"));
    static RE_IMG: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"!\[([^\]]*)\]\((?:[^()]|\([^)]*\))*\)").expect("valid regex")
    });
    static RE_LINK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\[([^\]]+)\]\((?:[^()]|\([^)]*\))*\)").expect("valid regex")
    });
    static RE_URL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"https?://\S+").expect("valid regex"));
    static RE_MEDIA: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"MEDIA:[^.,;:!?)\]\s]*").expect("valid regex"));
    static RE_INLINE_CODE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"`([^`]+)`").expect("valid regex"));
    static RE_BOLD_STAR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\*\*(.+?)\*\*").expect("valid regex"));
    static RE_BOLD_UNDER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"__(.+?)__").expect("valid regex"));
    static RE_ITALIC_STAR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)\*([^\*\n]+?)\*").expect("valid regex"));
    static RE_ITALIC_UNDER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)_([^_\n]+?)_").expect("valid regex"));
    static RE_STRIKE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"~~(.+?)~~").expect("valid regex"));
    static RE_HEADING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^[ \t]{0,3}#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$").expect("valid regex")
    });
    static RE_QUOTE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("(?m)^\\s*>\\s?").expect("valid regex"));
    static RE_LIST: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("(?m)^\\s*(?:[-*+]|\\d+[.)])\\s+").expect("valid regex"));
    static RE_PIPE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\s*\|\s*").expect("valid regex"));

    if text.is_empty() {
        return String::new();
    }
    let mut t = html_unescape_basic(text);

    // Code blocks → space; UI preview/artifact directives drop; images keep alt text; links keep label; URLs and MEDIA paths drop.
    for (re, repl) in [
        (&*RE_CODE_BLOCK, " "),
        (&*RE_DIRECTIVES, " "),
        (&*RE_HR, ""),
    ] {
        t = re.replace_all(&t, repl).into_owned();
    }
    t = RE_IMG
        .replace_all(&t, |c: &regex::Captures| {
            c.get(1)
                .map(|m| format!(" {} ", m.as_str()))
                .unwrap_or_else(|| " ".into())
        })
        .into_owned();
    t = RE_LINK.replace_all(&t, "$1").into_owned();
    t = RE_URL.replace_all(&t, "").into_owned();
    t = RE_MEDIA.replace_all(&t, " ").into_owned();
    // Inline code / bold / italic / strike keep their content. (Upstream's lookaround-guarded
    // italic patterns are approximated without nesting — the Rust `regex` crate has no
    // lookarounds; bold/underscore-bold run first so single markers only see plain text.)
    for (re, repl) in [
        (&*RE_INLINE_CODE, "$1"),
        (&*RE_BOLD_STAR, "$1"),
        (&*RE_BOLD_UNDER, "$1"),
        (&*RE_ITALIC_STAR, "$1"),
        (&*RE_ITALIC_UNDER, "$1"),
        (&*RE_STRIKE, "$1"),
    ] {
        t = re.replace_all(&t, repl).into_owned();
    }
    // Headings keep their text and mark a sentence break; blockquotes/list markers/HR drop.
    const HEAD: &str = "\u{0000}";
    t = RE_HEADING
        .replace_all(&t, |c: &regex::Captures| {
            format!(
                "{}{}",
                c.get(1).map(|m| m.as_str().trim_end()).unwrap_or(""),
                HEAD
            )
        })
        .into_owned();
    t = RE_QUOTE.replace_all(&t, "").into_owned();
    t = RE_LIST.replace_all(&t, "").into_owned();
    // Table pipes → "; ".
    t = RE_PIPE.replace_all(&t, "; ").into_owned();
    t
}

/// Minimal HTML entity unescape (upstream uses html.unescape; the fork covers the common set).
fn html_unescape_basic(text: &str) -> String {
    use std::sync::LazyLock;
    static RE_NUM_ENTITY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"&#(\d+);|&#x([0-9a-fA-F]+);").expect("valid regex"));

    let mut out = text.to_string();
    for (entity, ch) in [
        ("&amp;", "&"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&apos;", "'"),
    ] {
        while let Some(pos) = out.find(entity) {
            out.replace_range(pos..pos + entity.len(), ch);
        }
    }
    // Numeric references: &#123; / &#x1F600;
    out = RE_NUM_ENTITY
        .replace_all(&out, |c: &regex::Captures| {
            let codepoint = c
                .get(1)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .or_else(|| {
                    c.get(2)
                        .and_then(|m| u32::from_str_radix(m.as_str(), 16).ok())
                });
            codepoint
                .and_then(char::from_u32)
                .map(|ch| ch.to_string())
                .unwrap_or_default()
        })
        .into_owned();
    out
}

/// Apply replacements with an upstream-style `(?<!\w)` guard (the Rust `regex` crate has no
/// lookbehind): matches whose start is preceded by a word character are skipped.
fn replace_with_word_boundary(
    re: &Regex,
    text: &str,
    repl: impl Fn(&regex::Captures) -> String,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in re.captures_iter(text) {
        let Some(m0) = caps.get(0) else {
            continue;
        };
        if m0.start() > 0
            && text[..m0.start()]
                .chars()
                .next_back()
                .map(|c| c.is_alphanumeric() || c == '_')
                .unwrap_or(false)
        {
            continue;
        }
        out.push_str(&text[last..m0.start()]);
        out.push_str(&repl(&caps));
        last = m0.end();
    }
    out.push_str(&text[last..]);
    out
}

/// Upstream `normalize_symbols_for_tts`: expand symbols/shorthand into speakable words.
pub fn normalize_symbols_for_tts(text: &str) -> String {
    use std::sync::LazyLock;
    static RE_TEMP_RANGE_C: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)([-+]?\d+(?:\.\d+)?)\s*[–—-]\s*([-+]?\d+(?:\.\d+)?)\s*°\s*C\b")
            .expect("valid regex")
    });
    static RE_TEMP_RANGE_F: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)([-+]?\d+(?:\.\d+)?)\s*[–—-]\s*([-+]?\d+(?:\.\d+)?)\s*°\s*F\b")
            .expect("valid regex")
    });
    static RE_TEMP_C: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)([-+]?\d+(?:\.\d+)?)\s*°\s*C\b").expect("valid regex")
    });
    static RE_TEMP_F: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)([-+]?\d+(?:\.\d+)?)\s*°\s*F\b").expect("valid regex")
    });
    static RE_TEMP_DEG: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"([-+]?\d+(?:\.\d+)?)\s*°").expect("valid regex"));
    static RE_KMH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(\d)\s*km\s*/\s*h\b").expect("valid regex"));
    static RE_MM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(\d)\s*mm\b").expect("valid regex"));
    static RE_CM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(\d)\s*cm\b").expect("valid regex"));
    static RE_M: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(\d)\s*m\b").expect("valid regex"));
    static RE_PER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(\d)\s*/\s*([A-Za-z])").expect("valid regex"));
    static RE_CUR_NZ: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)NZ\$\s*([\d,]*\d(?:\.\d+)?)").expect("valid regex"));
    static RE_CUR_AU: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)A\$\s*([\d,]*\d(?:\.\d+)?)").expect("valid regex"));
    static RE_CUR_US: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)US\$\s*([\d,]*\d(?:\.\d+)?)").expect("valid regex"));
    static RE_CUR_EUR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"€\s*([\d,]*\d(?:\.\d+)?)").expect("valid regex"));
    static RE_CUR_GBP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"£\s*([\d,]*\d(?:\.\d+)?)").expect("valid regex"));
    static RE_CUR_USD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$\s*([\d,]*\d(?:\.\d+)?)").expect("valid regex"));
    static RE_PERCENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(\d)\s*%").expect("valid regex"));
    static RE_EMOJI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            "[\u{1F1E6}-\u{1F1FF}\u{1F300}-\u{1F5FF}\u{1F600}-\u{1F64F}\u{1F680}-\u{1F6FF}\u{1F700}-\u{1F77F}\u{1F780}-\u{1F7FF}\u{1F800}-\u{1F8FF}\u{1F900}-\u{1F9FF}\u{1FA00}-\u{1FAFF}\u{2600}-\u{27BF}]",
        )
        .expect("valid regex")
    });
    static RE_VAR_SEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("[\u{FE0F}\u{FE0E}]").expect("valid regex"));

    if text.is_empty() {
        return String::new();
    }
    let mut t = text.to_string();
    // Non-breaking / thin spaces → space; unicode minus and ellipsis normalized.
    for ch in ['\u{00A0}', '\u{2007}', '\u{202F}'] {
        t = t.replace(ch, " ");
    }
    t = t.replace('\u{2212}', "-").replace('…', "...");

    // Temperature ranges: 11-17°C → 11 to 17 degrees Celsius (word-boundary guard replaces the
    // upstream `(?<!\w)` lookbehind).
    for (re, word) in [(&*RE_TEMP_RANGE_C, "Celsius"), (&*RE_TEMP_RANGE_F, "Fahrenheit")] {
        t = replace_with_word_boundary(re, &t, |c: &regex::Captures| {
            format!(
                "{} to {} degrees {}",
                c.get(1).map(|m| m.as_str()).unwrap_or(""),
                c.get(2).map(|m| m.as_str()).unwrap_or(""),
                word
            )
        });
    }
    // Single temperatures and bare degree signs.
    for (re, word) in [(&*RE_TEMP_C, "Celsius"), (&*RE_TEMP_F, "Fahrenheit")] {
        t = replace_with_word_boundary(re, &t, |c: &regex::Captures| {
            format!("{} degrees {}", c.get(1).map(|m| m.as_str()).unwrap_or(""), word)
        });
    }
    t = replace_with_word_boundary(&RE_TEMP_DEG, &t, |c: &regex::Captures| {
        format!("{} degrees", c.get(1).map(|m| m.as_str()).unwrap_or(""))
    });
    t = t.replace('°', " degrees");

    // Unit words after digits (digit-anchored capture groups replace upstream `(?<=\d)` lookbehinds).
    for (re, word) in [
        (&*RE_KMH, "$1 kilometres per hour"),
        (&*RE_MM, "$1 millimetres"),
        (&*RE_CM, "$1 centimetres"),
        (&*RE_M, "$1 metres"),
    ] {
        t = re.replace_all(&t, word).into_owned();
    }
    // "X / Y" → "X per Y".
    t = RE_PER.replace_all(&t, "$1 per $2").into_owned();

    // Currency words.
    for (re, word) in [
        (&*RE_CUR_NZ, "New Zealand dollars"),
        (&*RE_CUR_AU, "Australian dollars"),
        (&*RE_CUR_US, "US dollars"),
        (&*RE_CUR_EUR, "euros"),
        (&*RE_CUR_GBP, "pounds"),
        (&*RE_CUR_USD, "dollars"),
    ] {
        t = re
            .replace_all(&t, |c: &regex::Captures| {
                format!("{} {}", c.get(1).map(|m| m.as_str()).unwrap_or(""), word)
            })
            .into_owned();
    }

    // Percent (digit-anchored capture group replaces upstream `(?<=\d)` lookbehind).
    t = RE_PERCENT.replace_all(&t, "$1 percent").into_owned();
    for ch in ['•', '◦', '▪', '▫'] {
        t = t.replace(ch, " ");
    }
    t = t.replace('&', " and ");
    for (symbol, word) in [
        ("→", " to "),
        ("⇒", " to "),
        ("≈", " about "),
        ("~", " about "),
    ] {
        t = t.replace(symbol, word);
    }

    // Emoji ranges + variation selectors.
    t = RE_EMOJI.replace_all(&t, "").into_owned();
    RE_VAR_SEL.replace_all(&t, "").into_owned()
}

/// Upstream `prune_identifier_tokens_for_tts`: silence identifier-dense tokens (paths, model
/// IDs, hashes) that a voice would spell out character by character.
pub fn prune_identifier_tokens_for_tts(text: &str) -> String {
    use std::sync::LazyLock;
    static RE_HASH_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:sha(?:-?256|-?512|-?1|3)?|blake2[ab]?|md5|crc32?)[:\s]+[0-9a-fA-F]{7,64}")
            .expect("valid regex")
    });
    static RE_TOKEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[A-Za-z0-9_./~@-]+").expect("valid regex"));

    if text.is_empty() {
        return String::new();
    }
    let t = RE_HASH_PREFIX.replace_all(text, " ");
    RE_TOKEN
        .replace_all(&t, |c: &regex::Captures| {
            let tok = c.get(0).map(|m| m.as_str()).unwrap_or("");
            if dense_identifier_check(tok) {
                " ".to_string()
            } else {
                tok.to_string()
            }
        })
        .into_owned()
}

/// Upstream `_is_dense_identifier`: true for machine tokens a voice would spell out.
fn dense_identifier_check(token: &str) -> bool {
    if token.contains('@') || is_date_token(token) {
        return false; // email addresses, dates ("2026-09-28")
    }
    if token.starts_with("~/")
        || token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with('/')
    {
        return true; // filesystem paths
    }
    let (ext_re, uuid_re, hex_run_re, hex_full_re) = identifier_regexes();
    let has_filename_ext = ext_re.is_match(token);
    if token.contains('/') && (has_filename_ext || token.chars().any(|c: char| c.is_ascii_digit()))
    {
        return true; // paths and dense model IDs ("meta-llama/Llama-3.3-70B-Instruct")
    }
    if has_filename_ext || uuid_re.is_match(token) {
        return true;
    }
    if hex_run_re.is_match(token)
        && hex_full_re.is_match(token)
        && token.chars().any(|c: char| c.is_ascii_digit())
    {
        return true; // full-token hex run containing a digit
    }
    let digits = token.chars().any(|c: char| c.is_ascii_digit());
    if !digits {
        return false;
    }
    let seps = ["_", ".", "/"]
        .iter()
        .filter(|s| token.contains(**s))
        .count();
    let hyphens = token.matches('-').count();
    if seps >= 2 || hyphens >= 2 {
        return true; // v2.1.0-beta.3, Llama-3.3-70B, dated filename slugs
    }
    token.contains('/') || (hyphens >= 1 && seps >= 1)
}

static FILENAME_EXT_RE: OnceLock<Regex> = OnceLock::new();
static UUID_RE: OnceLock<Regex> = OnceLock::new();
static HEX_RUN_RE: OnceLock<Regex> = OnceLock::new();
static HEX_FULL_RE: OnceLock<Regex> = OnceLock::new();

/// Lazily-initialized identifier regexes (upstream module-level patterns).
fn identifier_regexes() -> (
    &'static Regex,
    &'static Regex,
    &'static Regex,
    &'static Regex,
) {
    let ext = FILENAME_EXT_RE.get_or_init(|| {
        Regex::new(
            r"[A-Za-z0-9._-]{0,60}\.(?:wav|ogg|mp3|flac|m4a|aac|py|pyc|ts|tsx|js|jsx|mjs|cjs|json|yaml|yml|toml|md|mdx|txt|csv|xlsx|xls|pdf|png|jpg|jpeg|gif|webp|svg|log|sql|sh|bash|zsh|rs|go|java|rb|php|html|css|lock|tar|gz|zip|db|sqlite|sqlite3|onnx|pt|bin|env|ini|conf|cfg|xml)\b",
        )
        .expect("filename extension regex")
    });
    let uuid = UUID_RE.get_or_init(|| {
        Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
            .expect("uuid regex")
    });
    // Unanchored hex run: combined with the full-token check below this is equivalent to
    // upstream's lookaround-guarded `fullmatch` (the Rust `regex` crate has no lookarounds).
    let hex = HEX_RUN_RE.get_or_init(|| Regex::new(r"[0-9a-fA-F]{7,64}").expect("hex run regex"));
    let hex_full =
        HEX_FULL_RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{7,64}$").expect("full hex regex"));
    (ext, uuid, hex, hex_full)
}

fn is_date_token(token: &str) -> bool {
    let re = DATE_TOKEN_RE
        .get_or_init(|| Regex::new(r"\d{4}[-/]\d{1,2}(?:[-/]\d{1,2})?").expect("date token regex"));
    re.is_match(token)
}

static DATE_TOKEN_RE: OnceLock<Regex> = OnceLock::new();

/// Upstream `smooth_whitespace_for_tts` (core): collapse visual formatting into calm spoken
/// paragraphs; a heading folds into the next content line as a lead-in.
pub fn smooth_whitespace_for_tts(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    const HEAD: &str = "\u{0000}";
    let raw_lines: Vec<&str> = text.split('\n').collect();
    let mut lines: Vec<String> = Vec::new();
    let mut pending_heading: Option<String> = None;

    for raw_line in raw_lines {
        if raw_line.trim_end().ends_with(HEAD) {
            // Heading line: remember as a lead-in (the HEAD marker sits at the end).
            pending_heading = Some(
                raw_line
                    .trim_end()
                    .trim_end_matches(HEAD)
                    .trim()
                    .to_string(),
            );
            continue;
        }
        let cleaned = raw_line.replace(HEAD, "");
        let content = cleaned.trim();
        if content.is_empty() {
            continue;
        }
        match pending_heading.take() {
            Some(h) => lines.push(format!("{h}, {content}")), // heading folds into the next line as a lead-in
            None => lines.push(content.to_string()),
        }
    }
    if let Some(h) = pending_heading {
        lines.push(format!("{}. ", h.trim_end_matches(['.', ':', ';', ','])));
    }

    let mut out: Vec<String> = Vec::new();
    for line in &lines {
        // Collapse runs of whitespace.
        let collapsed = collapse_whitespace(line);
        if !collapsed.is_empty() {
            out.push(collapsed);
        }
    }
    out.join(". ")
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Upstream `flatten_newlines_for_payload`: single-line payloads for newline-sensitive backends.
/// (The upstream `(?<=[.!?;:,])\n` lookbehind is implemented with a manual scan.)
pub fn flatten_newlines_for_payload(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\n' {
            // Count the newline run.
            let mut j = i;
            while j < chars.len() && chars[j] == '\n' {
                j += 1;
            }
            let count = j - i;
            let prev_is_punct = i > 0 && matches!(chars[i - 1], '.' | '!' | '?' | ';' | ':' | ',');
            if count >= 2 || !prev_is_punct {
                out.push_str(". "); // paragraph break, or mid-sentence line wrap
            } else {
                out.push(' '); // sentence-ending punctuation already present
            }
            i = j;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    use std::sync::LazyLock;
    static RE_DBL_DOT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\.\s*\.").expect("valid regex"));
    static RE_MULTI_SPACE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[ \t]{2,}").expect("valid regex"));
    let t = RE_DBL_DOT.replace_all(&out, ".");
    let t = RE_MULTI_SPACE.replace_all(&t, " ");
    t.trim().to_string()
}

// ── Chunking (upstream tts_tool_delivery.py::_split_text_for_tts) ─────────────────────────

/// Upstream `_split_text_for_tts`: split text under a provider cap without dropping content.
pub fn split_text_for_tts(text: &str, max_chars: usize) -> Vec<String> {
    let max_chars = if max_chars == 0 { 4000 } else { max_chars }; // FALLBACK_MAX_TEXT_LENGTH
    let normalized = collapse_whitespace(text);
    if normalized.is_empty() {
        return Vec::new();
    }
    if normalized.len() <= max_chars {
        return vec![normalized];
    }

    // Sentence split on trailing punctuation + whitespace (manual scan — the Rust `regex` crate
    // has no lookbehind for upstream's `(?<=[.!?;:,])\s+`).
    let mut expanded: Vec<String> = Vec::new();
    let chars: Vec<char> = normalized.chars().collect();
    let n = chars.len();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < n {
        if matches!(chars[i], '.' | '!' | '?' | ';' | ':' | ',')
            && i + 1 < n
            && chars[i + 1].is_whitespace()
        {
            // Find the end of the whitespace run.
            let mut j = i + 1;
            while j < n && chars[j].is_whitespace() {
                j += 1;
            }
            let sentence: String = chars[start..=i].iter().collect();
            start = j;
            i = j;
            let s = sentence.trim().to_string();
            if s.is_empty() {
                continue;
            }
            if s.len() <= max_chars {
                expanded.push(s);
            } else {
                expanded.extend(split_oversized_sentence(&s, max_chars));
            }
        } else {
            i += 1;
        }
    }
    let tail: String = chars[start..].iter().collect();
    let s = tail.trim().to_string();
    if !s.is_empty() {
        if s.len() <= max_chars {
            expanded.push(s);
        } else {
            expanded.extend(split_oversized_sentence(&s, max_chars));
        }
    }
    pack_under_cap(expanded, max_chars)
}

/// Greedy word packing for a sentence longer than the cap.
fn split_oversized_sentence(sentence: &str, max_chars: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for word in sentence.split_whitespace() {
        if !current.is_empty() && current.len() + 1 + word.len() > max_chars {
            out.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Greedy bin-packing of parts under the cap (upstream `_pack_under_cap`).
fn pack_under_cap(parts: Vec<String>, max_chars: usize) -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    let mut current = String::new();
    for part in parts {
        if !current.is_empty() && current.len() + 1 + part.len() > max_chars {
            groups.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(&part);
    }
    if !current.is_empty() {
        groups.push(current);
    }
    groups
}

// ── Media tag + schema + handler (upstream tts_tool.py) ───────────────────────────────────

/// Upstream `_media_tag`: `MEDIA:<path>` lines; the `[[audio_as_voice]]` marker asks the
/// platform for a voice bubble.
pub fn media_tag(paths: &[String], voice_compatible: bool) -> String {
    let tag = paths
        .iter()
        .map(|p| format!("MEDIA:{p}"))
        .collect::<Vec<_>>()
        .join("\n");
    if voice_compatible {
        format!("[[audio_as_voice]]\n{tag}")
    } else {
        tag
    }
}

/// Upstream `TTS_SCHEMA` (with the configured-voice sentence in the description).
pub fn text_to_speech_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "text_to_speech",
        "description": "Convert text to speech audio. Returns a MEDIA: path that the platform delivers as native audio. Compatible providers render as a voice bubble on Telegram; otherwise audio is sent as a regular attachment. In CLI mode, saves to ~/voice-memos/. Voice and provider are user-configured (built-in providers like edge/openai or custom command providers under tts.providers.<name>), not model-selected.",
        "parameters": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "The text to convert to speech. Provider-specific per-request character caps apply automatically (OpenAI 4096, xAI 15000, MiniMax 10000, ElevenLabs 5k-40k depending on model); longer input is split into ordered chunks without silent truncation."
                },
                "output_path": {
                    "type": "string",
                    "description": "Optional custom file path to save the audio. Defaults to a per-session directory under the profile HERMES_HOME."
                },
                "speed": {
                    "type": "number",
                    "description": "Playback speed multiplier. 1.0 = normal, 0.5 = very slow (language learning), 2.0 = fast. Range: 0.25-4.0. Overrides the speed configured in config.yaml."
                },
                "instructions": {
                    "type": "string",
                    "description": "Optional voice-design guidance: tone, emotion, pacing, accent, whispering, impressions (e.g. 'Speak in a cheerful, excited whisper'). Forwarded to the OpenAI backend (gpt-4o-mini-tts and OpenAI-compatible voice-design servers). Silently ignored by backends that don't support it."
                }
            },
            "required": ["text"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("text_to_speech schema is valid JSON")
}

/// Upstream `tool_error` with the success flag: `{"error": msg, "success": false}`.
fn tts_tool_error(message: &str) -> String {
    let mut msg = message.to_string();
    if msg.len() > 2000 {
        let cut = msg.floor_char_boundary(2000);
        msg.truncate(cut);
    }
    json!({"error": msg, "success": false}).to_string()
}

/// Run the `text_to_speech` tool (upstream `text_to_speech_tool`). Returns the upstream JSON
/// envelope. The provider is taken from *provider* or the active seam; command providers are
/// resolved from *tts_config* when no explicit provider is given.
pub fn run_text_to_speech(
    args: &Value,
    provider: Option<&dyn TtsProvider>,
    tts_config: &Value,
) -> String {
    let raw_text = args["text"].as_str().unwrap_or("");
    if raw_text.trim().is_empty() {
        return tts_tool_error("Text is required");
    }

    // Shared cleaner (upstream prepare_spoken_text); on failure fall back to a plain trim.
    let text = match prepare_spoken_text(raw_text, None) {
        t if !t.is_empty() => t,
        _ => raw_text.trim().to_string(),
    };
    if text.is_empty() {
        return tts_tool_error("Text is empty after TTS cleanup");
    }

    // Provider resolution: explicit > command provider from config > WP-3.1 plugin registry
    // (upstream tts_registry dispatch) > active seam. The registry lookup is a pure addition:
    // with an empty registry the behavior is byte-for-byte identical to before WP-3.1 (G1).
    let owned_provider = match provider {
        Some(_) => None,
        None => {
            let cfg_name = tts_config.get("provider").and_then(|v| v.as_str());
            if let Some(cfg) = resolve_command_provider_config(tts_config, cfg_name) {
                Some(Arc::new(CommandTtsProvider {
                    name: cfg_name.unwrap_or("").to_string(),
                    config: cfg,
                    tts_config: tts_config.clone(),
                }) as Arc<dyn TtsProvider>)
            } else if let Some(p) = crate::audio::tts_registry_lookup(cfg_name) {
                Some(p)
            } else {
                Some(active_tts_provider())
            }
        }
    };
    let backend: &dyn TtsProvider = match provider {
        Some(p) => p,
        None => match owned_provider.as_deref() {
            Some(p) => p,
            None => return tts_tool_error("TTS provider unavailable"),
        },
    };

    if !backend.is_available() {
        return tts_tool_error(&format!(
            "TTS long-form generation failed ({}): {}",
            backend.name(),
            no_tts_backend_message()
        ));
    }

    // Chunking: provider-safe, never silently truncated. The fork uses the command-provider
    // default cap for unknown providers (upstream _resolve_max_text_length).
    let max_len = 5000usize;
    let chunks = split_text_for_tts(&text, max_len);
    if chunks.is_empty() {
        return tts_tool_error("Text is required");
    }

    // Output base: explicit path or a per-session temp dir (fork default; upstream uses the
    // profile HERMES_HOME / voice-memos).
    let base_path = match args["output_path"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => {
            // Audit NEW-5: Verzeichnisziele (`"/sandbox"`, `"/sandbox/"`, `"."`, etc.) ablehnen,
            // damit `with_extension`/`with_file_name` niemals außerhalb des Zielordners schreibt.
            let candidate = PathBuf::from(p);
            if p.ends_with('/')
                || p.ends_with('\\')
                || p == "."
                || p == ".."
                || p.ends_with("/.")
                || p.ends_with(r"\.")
                || p.ends_with("/..")
                || p.ends_with(r"\..")
                || candidate.file_name().is_none()
                || candidate.is_dir()
            {
                return tts_tool_error(
                    "output_path must be a concrete file path (not a directory)",
                );
            }
            candidate
        }
        None => {
            let tmp_base = std::fs::canonicalize(std::env::temp_dir())
                .unwrap_or_else(|_| std::env::temp_dir());
            tmp_base.join(format!("hermes_tts_{}", uuid::Uuid::new_v4()))
        }
    };

    let mut final_paths: Vec<String> = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let target = if chunks.len() == 1 {
            base_path.clone()
        } else {
            let stem = base_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("tts");
            let ext_suffix = base_path
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| !e.is_empty())
                .map(|e| format!(".{e}"))
                .unwrap_or_default();
            base_path.with_file_name(format!("{stem}_part{}{ext_suffix}", i + 1))
        };
        // Audit NEW-2: Jeder abgeleitete Zielpfad (`target`, `_partN` und übliche Audio-Extensions)
        // wird vorab gegen Symlinks geprüft.
        if let Err(e) = ensure_tts_output_not_symlink(&target) {
            return tts_tool_error(&e);
        }
        for ext in COMMAND_TTS_OUTPUT_FORMATS {
            if let Err(e) = ensure_tts_output_not_symlink(&target.with_extension(ext)) {
                return tts_tool_error(&e);
            }
        }
        match backend.synthesize_with_config(chunk, &target, tts_config) {
            Ok(path) => final_paths.push(path),
            Err(e) => {
                return tts_tool_error(&format!(
                    "TTS long-form generation failed ({}): {}",
                    backend.name(),
                    e
                ));
            }
        }
    }

    let voice_compatible = backend.voice_compatible();
    json!({
        "success": true,
        "file_path": final_paths[0],
        "file_paths": final_paths,
        "media_tag": media_tag(&final_paths, voice_compatible),
        "provider": backend.name(),
        "voice_compatible": voice_compatible,
        "chunk_count": chunks.len(),
        "delivery_file_count": final_paths.len(),
        "combined_chunks": false,
        // Fork delivery profile: local files, no platform byte cap (upstream profiles are
        // platform plumbing — Telegram/WhatsApp limits + opus conversion live in a later WP).
        "delivery_profile": {"platform": "local", "max_file_bytes": null, "target_file_bytes": null}
    })
    .to_string()
}

#[cfg(test)]
pub(crate) static VOICE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Template rendering: bare values stay unquoted in an unquoted context.
    #[test]
    fn template_rendering_bare_value() {
        let mut ph = HashMap::new();
        ph.insert("output_path".to_string(), "/tmp/out.mp3".to_string());
        let rendered = render_command_template("piper -f {output_path} < {input_path}", &ph);
        // input_path is not in the map → left as-is; output_path quoted for POSIX.
        assert!(rendered.contains("/tmp/out.mp3"), "got: {rendered}");
    }

    /// Template rendering: values inside single quotes get `'`-context quoting (no outer quotes).
    #[test]
    fn template_rendering_single_quote_context() {
        let mut ph = HashMap::new();
        ph.insert("text_path".to_string(), "/tmp/it's.txt".to_string());
        let rendered = render_command_template("cat '{text_path}'", &ph);
        // Inside single quotes: ' → '\'' (no extra wrapping).
        assert!(rendered.contains(r"'/tmp/it'\''s.txt'"), "got: {rendered}");
    }

    /// Template rendering: double-brace placeholders stay literal braces.
    #[test]
    fn template_rendering_double_braces_literal() {
        let mut ph = HashMap::new();
        ph.insert("voice".to_string(), "en-US-AriaNeural".to_string());
        let rendered = render_command_template("edge-tts --voice {{voice}} --text x", &ph);
        assert!(rendered.contains("{voice}"), "got: {rendered}");
    }

    /// Template rendering: a value with spaces in an unquoted context gets quoted — single
    /// quotes (POSIX shlex.quote) or double quotes (Windows list2cmdline), per upstream.
    #[test]
    fn template_rendering_quotes_spaces() {
        let mut ph = HashMap::new();
        ph.insert("output_path".to_string(), "/tmp/my file.mp3".to_string());
        let rendered = render_command_template("piper -f {output_path}", &ph);
        if std::env::consts::OS == "windows" {
            assert!(
                rendered.contains("\"/tmp/my file.mp3\""),
                "expected double quoting, got: {rendered}"
            );
        } else {
            assert!(
                rendered.contains("'"),
                "expected single quoting, got: {rendered}"
            );
        }
    }

    /// Command provider end-to-end: a fake command writes an audio file → MEDIA path returned.
    #[test]
    fn command_provider_writes_audio_file() {
        let dir = std::env::temp_dir().join(format!("hermes_tts_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let output = dir.join("speech.mp3");

        // Fake TTS engine: copy the input text into the output file (unquoted placeholders —
        // list2cmdline quoting keeps Windows paths intact).
        let cfg = json!({
            "type": "command",
            "command": if std::env::consts::OS == "windows" {
                "copy /Y {input_path} {output_path}".to_string()
            } else {
                "cp {input_path} {output_path}".to_string()
            },
            "format": "mp3",
        });

        let path =
            generate_command_tts("Hallo Welt", &output, "fake-engine", &cfg, &json!({})).unwrap();
        assert_eq!(Path::new(&path), output.as_path());
        assert!(output.exists(), "audio file must exist");
        assert!(std::fs::metadata(&output).unwrap().len() > 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Command provider: a failing command → error with exit code and stderr detail.
    #[test]
    fn command_provider_failure_reports_detail() {
        let dir = std::env::temp_dir().join(format!("hermes_tts_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let output = dir.join("speech.mp3");

        let cfg = json!({
            "command": if std::env::consts::OS == "windows" {
                "exit 3"
            } else {
                "echo boom >&2; exit 3"
            },
        });
        let err = generate_command_tts("text", &output, "broken", &cfg, &json!({})).unwrap_err();
        assert!(err.contains("exited with code 3"), "got: {err}");
        if std::env::consts::OS != "windows" {
            assert!(err.contains("boom"), "stderr detail expected in: {err}");
        }

        // No output produced → the no-output error when exit is 0.
        let cfg2 = json!({
            "command": if std::env::consts::OS == "windows" {
                "exit 0"
            } else {
                "true"
            }
        });
        let err2 = generate_command_tts("text", &output, "silent", &cfg2, &json!({})).unwrap_err();
        assert!(err2.contains("produced no output"), "got: {err2}");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Command provider: missing command template → the upstream config error.
    #[test]
    fn command_provider_missing_template() {
        let err = generate_command_tts(
            "text",
            Path::new("/tmp/x.mp3"),
            "empty",
            &json!({"type": "command"}),
            &json!({}),
        )
        .unwrap_err();
        assert!(err.contains("tts.providers.empty.command is not configured"));
    }

    /// Config layer: built-in names are reserved; command-type detection works.
    #[test]
    fn config_layer_reserves_builtins() {
        let tts_config = json!({
            "provider": "myengine",
            "providers": {
                "myengine": {"type": "command", "command": "piper -f {output_path}"},
                "openai": {"type": "command", "command": "should-not-win"}
            }
        });
        // Non-built-in name resolves.
        let cfg = resolve_command_provider_config(&tts_config, Some("myengine")).unwrap();
        assert!(is_command_provider_config(&cfg));
        // Built-in names never resolve to command providers (OpenAI stays OpenAI).
        assert!(resolve_command_provider_config(&tts_config, Some("openai")).is_none());
        // Unknown provider → None.
        assert!(resolve_command_provider_config(&tts_config, Some("nope")).is_none());

        // Format validation: output path suffix wins; invalid format falls back to mp3.
        let cfg = json!({"format": "flac"});
        assert_eq!(command_tts_output_format(&cfg, Some("/tmp/x.wav")), "wav");
        assert_eq!(command_tts_output_format(&cfg, None), "flac");
        assert_eq!(
            command_tts_output_format(&json!({"format": "xyz"}), None),
            "mp3"
        );
    }

    /// Text normalization: Markdown is stripped and symbols expanded.
    #[test]
    fn text_normalization_core() {
        let input = "**Hello** world, it's 25°C and 10 km/h.\n\n- item one\n- item two";
        let out = prepare_spoken_text(input, None);
        assert!(!out.contains('*'), "bold markers must go: {out}");
        assert!(out.contains("degrees Celsius"), "got: {out}");
        assert!(out.contains("kilometres per hour"), "got: {out}");
        // Newlines flattened to sentence breaks.
        assert!(!out.contains('\n'), "got: {out:?}");

        // Think blocks are removed.
        let out = prepare_spoken_text("Before <think>secret reasoning</think> after", None);
        assert!(!out.to_lowercase().contains("secret"), "got: {out}");
    }

    /// Chunking: long text splits under the cap without dropping content.
    #[test]
    fn chunking_respects_cap() {
        let text = (0..50)
            .map(|i| format!("Sentence number {i}."))
            .collect::<Vec<_>>()
            .join(" ");
        let chunks = split_text_for_tts(&text, 100);
        assert!(chunks.len() > 1);
        for c in &chunks {
            assert!(c.len() <= 100, "chunk over cap: {} chars", c.len());
        }
        // No content lost (word multiset preserved).
        let joined_words: Vec<&str> = chunks.iter().flat_map(|c| c.split_whitespace()).collect();
        let orig_words: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(joined_words.len(), orig_words.len());

        // Short text → single chunk.
        assert_eq!(split_text_for_tts("short", 100), vec!["short".to_string()]);
    }

    /// Media tag: MEDIA lines + voice-bubble marker when compatible.
    #[test]
    fn media_tag_shape() {
        let paths = vec!["/tmp/a.mp3".to_string(), "/tmp/b.mp3".to_string()];
        assert_eq!(
            media_tag(&paths, false),
            "MEDIA:/tmp/a.mp3\nMEDIA:/tmp/b.mp3"
        );
        assert!(media_tag(&paths, true).starts_with("[[audio_as_voice]]\n"));
    }

    /// Handler: missing text → tool_error; default stub → German not-available error.
    #[test]
    fn handler_validation_and_default_stub() {
        let out = run_text_to_speech(&json!({}), None, &json!({}));
        assert!(out.contains("Text is required"));

        let out = run_text_to_speech(&json!({"text": "Hallo"}), None, &json!({}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
        assert!(v["error"].as_str().unwrap().contains("nicht verfügbar"));
    }

    /// Handler end-to-end with a command provider from config → MEDIA path + file exists.
    #[test]
    fn handler_command_provider_end_to_end() {
        let dir = std::env::temp_dir().join(format!("hermes_tts_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let tts_config = json!({
            "provider": "fake-engine",
            "providers": {
                "fake-engine": {
                    "type": "command",
                    "command": if std::env::consts::OS == "windows" {
                        "copy /Y {input_path} {output_path}".to_string()
                    } else {
                        "cp {input_path} {output_path}".to_string()
                    },
                    "format": "mp3",
                }
            }
        });

        let out = run_text_to_speech(&json!({"text": "Hallo Welt"}), None, &tts_config);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true, "unexpected error: {}", v["error"]);
        let path = v["file_path"].as_str().unwrap().to_string();
        assert!(Path::new(&path).exists(), "audio file must exist at {path}");
        assert!(v["media_tag"].as_str().unwrap().starts_with("MEDIA:"));
        assert_eq!(v["provider"], "fake-engine");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WP-3.1 (G1 + registry): TTS roundtrip against a MockProvider registered in the plugin
    /// registry — `tts.provider` names it, synthesis writes a real file, envelope is upstream-shaped.
    #[test]
    fn handler_registry_mock_provider_roundtrip() {
        struct RoundTripMock;
        impl super::TtsProvider for RoundTripMock {
            fn name(&self) -> &str {
                "mock_roundtrip"
            }
            fn is_available(&self) -> bool {
                true
            }
            fn synthesize(&self, text: &str, base_path: &Path) -> Result<String, String> {
                let out = base_path.with_extension("mp3");
                std::fs::write(&out, format!("MOCK-AUDIO:{text}")).map_err(|e| e.to_string())?;
                Ok(out.to_string_lossy().into_owned())
            }
        }

        crate::audio::tts_registry()
            .register("mock_roundtrip", Arc::new(RoundTripMock))
            .expect("non-built-in name registers");

        let out = run_text_to_speech(
            &json!({"text": "Hallo Welt"}),
            None,
            &json!({ "provider": "mock_roundtrip" }),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true, "unexpected error: {}", v["error"]);
        assert_eq!(v["provider"], "mock_roundtrip");
        let path = Path::new(v["file_path"].as_str().unwrap());
        assert!(path.exists(), "audio file must exist at {}", path.display());
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "MOCK-AUDIO:Hallo Welt"
        );
        assert!(v["media_tag"].as_str().unwrap().starts_with("MEDIA:"));

        // Unknown provider name still falls through to the active seam (unchanged G1 behavior).
        let out = run_text_to_speech(
            &json!({"text": "x"}),
            None,
            &json!({ "provider": "no_such_provider_xyz" }),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
    }

    #[test]
    fn strip_markdown_removes_preview_directives() {
        let cleaned = strip_markdown_for_tts(
            "Hier ist das **Wetter**.\n\n::preview{title=\"Wetter\"}\nAlles klar.",
        );
        assert!(cleaned.contains("Hier ist das Wetter."));
        assert!(!cleaned.contains("::preview"));
        assert!(cleaned.contains("Alles klar."));
    }

    #[test]
    fn builtin_tts_provider_synthesizes_playable_wav() {
        let provider = BuiltinTtsProvider;
        let dir = std::env::temp_dir().join(format!("hermes_builtin_tts_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("sample");
        let res = provider.synthesize_with_config(
            "Hallo Welt, das ist ein Test für die Sprachausgabe.",
            &base,
            &json!({ "provider": "windows" }),
        );
        #[cfg(windows)]
        {
            let path = res.expect("Windows SAPI TTS must succeed out of the box");
            let bytes = std::fs::read(&path).expect("WAV file must exist");
            assert!(bytes.len() > 44, "WAV file too small: {}", bytes.len());
            assert_eq!(&bytes[0..4], b"RIFF");
            assert_eq!(&bytes[8..12], b"WAVE");
        }
        #[cfg(not(windows))]
        let _ = res;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hermes_venv_tool_candidates_and_piper_voice_discovery() {
        let _guard = VOICE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old_home = std::env::var_os("RUSTY_HERMES_HOME");
        let tmp = std::env::temp_dir().join(format!("hermes_tts_venv_{}", uuid::Uuid::new_v4()));
        let voices_dir = tmp.join("voices");
        let bin_dir = if cfg!(windows) {
            tmp.join("venv").join("Scripts")
        } else {
            tmp.join("venv").join("bin")
        };
        std::fs::create_dir_all(&voices_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        let edge_file = bin_dir.join(if cfg!(windows) { "edge-tts.exe" } else { "edge-tts" });
        let de_onnx = voices_dir.join("de_DE-thorsten-medium.onnx");
        let en_onnx = voices_dir.join("en_US-lessac-medium.onnx");
        std::fs::write(&edge_file, "bin").unwrap();
        std::fs::write(&de_onnx, "onnx").unwrap();
        std::fs::write(&en_onnx, "onnx").unwrap();

        unsafe { std::env::set_var("RUSTY_HERMES_HOME", &tmp) };
        let resolved = resolve_hermes_venv_tool("edge-tts");
        assert_eq!(PathBuf::from(&resolved), edge_file);
        assert_eq!(
            find_piper_voice_model("Hallo, wie geht es dir?", &Value::Null).as_deref(),
            Some(de_onnx.as_path())
        );
        assert_eq!(
            find_piper_voice_model("Hello world status report.", &Value::Null).as_deref(),
            Some(en_onnx.as_path())
        );

        unsafe {
            match old_home {
                Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
                None => std::env::remove_var("RUSTY_HERMES_HOME"),
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn multi_chunk_tts_preserves_stem_and_extension_without_overwriting() {
        struct WritingMockTts;
        impl TtsProvider for WritingMockTts {
            fn name(&self) -> &str {
                "mock-mp3"
            }
            fn is_available(&self) -> bool {
                true
            }
            fn synthesize(&self, text: &str, base_path: &Path) -> Result<String, String> {
                let final_path = base_path.with_extension("mp3");
                if let Some(parent) = final_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&final_path, text.as_bytes()).map_err(|e| e.to_string())?;
                Ok(final_path.to_string_lossy().into_owned())
            }
        }

        let dir = std::env::temp_dir().join(format!("hermes_tts_parts_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let out_base = dir.join("speech.mp3");
        // Create text long enough (> 5000 chars) to split into 2+ chunks
        let s1 = format!("{}. ", "Erster Satz mit Inhalt".repeat(150));
        let s2 = format!("{}.", "Zweiter Satz mit Inhalt".repeat(150));
        let long_text = format!("{s1}{s2}");

        let raw = run_text_to_speech(
            &json!({
                "text": long_text,
                "output_path": out_base.to_string_lossy(),
            }),
            Some(&WritingMockTts),
            &Value::Null,
        );
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["success"], true, "{raw}");
        let paths: Vec<String> = parsed["file_paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(paths.len() >= 2, "expected multiple chunks, got: {paths:?}");
        assert!(paths[0].ends_with("speech_part1.mp3"), "got: {}", paths[0]);
        assert!(paths[1].ends_with("speech_part2.mp3"), "got: {}", paths[1]);
        assert_ne!(paths[0], paths[1], "chunks must never overwrite speech.mp3");
        assert!(Path::new(&paths[0]).exists() && Path::new(&paths[1]).exists());
        let c1 = std::fs::read_to_string(&paths[0]).unwrap();
        let c2 = std::fs::read_to_string(&paths[1]).unwrap();
        assert!(c1.contains("Erster Satz"));
        assert!(c2.contains("Zweiter Satz"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
