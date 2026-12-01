//! WP-3.2: Local-models registry + managed-runtime state machine — port of upstream
//! `hermes_cli/local_runtime/bootstrap.py` (models dir, staged models, supervisor) and the
//! server-lifecycle helpers in `web_routers/local_models.py`.
//!
//! Design decisions (WP brief):
//! - Storage lives under the profile-aware HERMES_HOME (`<home>/models`, `<home>/assets`) —
//!   upstream's models dir is machine-scoped; this fork resolves it per profile like every other
//!   state path (documented deviation).
//! - The managed runtime is a **configured command**: `local_runtime.command` names the engine
//!   executable (llama.cpp server or any OpenAI-compatible router). Starting it spawns a real,
//!   detached process and records `{pid, base_url}` in `<models_dir>/.runtime.json`; stopping
//!   terminates that pid. With no configured command the lifecycle routes return the fork's
//!   established German "nicht verfügbar" envelope — never a faked success.
//! - `local_runtime.server_url` (optional) points at an externally owned server; it is probed,
//!   never spawned or killed by us.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Upstream `_SERVER_START_FAILED`.
pub const SERVER_START_FAILED: &str =
    "The local server could not start — check the runtime is installed";

/// Fork convention (audio_api): user-facing error when a required external component is absent.
pub fn unavailable_error(what: &str) -> String {
    format!("{what} ist nicht verfügbar")
}

// ── profile-aware home / models dirs ────────────────────────────────────────────────

/// Profile-aware HERMES_HOME (mirrors `hermes_auth::home`): env override → LOCALAPPDATA root,
/// named profiles nested under `profiles/<NAME>`.
pub fn home_dir(profile: Option<&str>) -> PathBuf {
    let base = std::env::var("RUSTY_HERMES_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("LOCALAPPDATA")
                .ok()
                .map(|p| PathBuf::from(p).join("rusty-hermes"))
        })
        .unwrap_or_else(|| {
            let home = std::env::var("USERPROFILE")
                .or_else(|_| std::env::var("HOME"))
                .unwrap_or_default();
            PathBuf::from(home).join(".hermes")
        });
    match profile
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"))
    {
        Some(name) => base.join("profiles").join(sanitize_profile_name(name)),
        None => base,
    }
}

fn sanitize_profile_name(name: &str) -> String {
    let out: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if out.is_empty() {
        "profile".to_string()
    } else {
        out
    }
}

/// Managed models dir (upstream `bootstrap.models_dir`).
pub fn models_dir(profile: Option<&str>) -> PathBuf {
    home_dir(profile).join("models")
}

/// Private companion assets dir (mmproj / draft / MTP head; upstream `bootstrap.assets_dir`).
pub fn assets_dir(profile: Option<&str>) -> PathBuf {
    home_dir(profile).join("assets")
}

fn runtime_state_path(profile: Option<&str>) -> PathBuf {
    models_dir(profile).join(".runtime.json")
}

// ── staged-model registry (upstream `bootstrap.staged_models` / `staged_model_ids`) ──

/// Model id from a GGUF file stem (split-part suffix stripped) — upstream `gguf.model_id_from_stem`.
/// The suffix `-NNNNN-of-MMMMM` is fixed-length, so it is checked by hand (no regex dependency).
pub fn model_id_from_stem(stem: &str) -> String {
    const SUFFIX_LEN: usize = 15; // "-NNNNN-of-MMMMM"
    let b = stem.as_bytes();
    if b.len() >= SUFFIX_LEN {
        let start = b.len() - SUFFIX_LEN;
        let tail = &b[start..];
        let is_suffix = tail[0] == b'-'
            && tail[1..6].iter().all(|c| c.is_ascii_digit())
            && tail[6] == b'-'
            && &tail[7..9] == b"of"
            && tail[9] == b'-'
            && tail[10..15].iter().all(|c| c.is_ascii_digit());
        if is_suffix && stem.is_char_boundary(start) {
            return stem[..start].to_string();
        }
    }
    stem.to_string()
}

/// Variant model id for a staged file — strips the trailing split-part suffix (upstream
/// `_model_id_for`).
pub fn model_id_for(gguf: &Path) -> String {
    let stem = gguf
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    model_id_from_stem(&stem)
}

/// Every on-disk part of the split model `gguf` belongs to, first part first; `None` when it is
/// not a split member or no other part is present (upstream `gguf.split_parts`). A split is priced
/// as the set, never as one file: publishers lay shards out so the first part can hold little more
/// than metadata.
pub fn split_parts(gguf: &Path) -> Option<Vec<PathBuf>> {
    let name = gguf.file_name()?.to_str()?;
    // Upstream `SPLIT_PART_RE`: "-(\d{5})-of-(\d{5})\.gguf$" (case-sensitive), fixed-length.
    const SUFFIX_LEN: usize = 20; // "-NNNNN-of-MMMMM.gguf"
    let raw = name.as_bytes();
    if raw.len() < SUFFIX_LEN {
        return None;
    }
    let start = raw.len() - SUFFIX_LEN;
    let b = &raw[start..];
    let is_suffix = b[0] == b'-'
        && b[1..6].iter().all(|c| c.is_ascii_digit())
        && b[6] == b'-'
        && &b[7..9] == b"of"
        && b[9] == b'-'
        && b[10..15].iter().all(|c| c.is_ascii_digit())
        && &b[15..] == b".gguf";
    if !is_suffix || !name.is_char_boundary(start) {
        return None;
    }
    let stem = &name[..start];
    let total: u32 = std::str::from_utf8(&b[10..15]).ok()?.parse().ok()?;
    let mut parts = Vec::new();
    for i in 1..=total {
        let p = gguf.with_file_name(format!("{stem}-{i:05}-of-{total:05}.gguf"));
        if p.is_file() {
            parts.push(p);
        }
    }
    (parts.len() > 1).then_some(parts)
}

/// `split_parts` with the upstream fallback used by `_staged_row`: `[file]` when not a split.
pub fn staged_files(gguf: &Path) -> Vec<PathBuf> {
    split_parts(gguf).unwrap_or_else(|| vec![gguf.to_path_buf()])
}

/// Every staged model file (one row per family: the first part of a split model) — upstream
/// `bootstrap.staged_models`.
pub fn staged_models(profile: Option<&str>) -> Vec<PathBuf> {
    let dir = models_dir(profile);
    if !dir.is_dir() {
        return vec![];
    }
    let mut by_family: std::collections::HashMap<String, PathBuf> =
        std::collections::HashMap::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("gguf") {
                continue;
            }
            let id = model_id_for(&path);
            // Keep the lexicographically first part (…-00001-of-…) as the family representative.
            match by_family.get(&id) {
                Some(existing) if existing.to_string_lossy() < path.to_string_lossy() => {}
                _ => {
                    by_family.insert(id, path);
                }
            }
        }
    }
    let mut rows: Vec<PathBuf> = by_family.into_values().collect();
    rows.sort();
    rows
}

/// Staged model ids (upstream `bootstrap.staged_model_ids`).
pub fn staged_model_ids(profile: Option<&str>) -> std::collections::HashSet<String> {
    staged_models(profile)
        .into_iter()
        .map(|p| model_id_for(&p))
        .collect()
}

/// Every local file of a staged model: all split parts plus catalog-declared companion assets
/// (mmproj/draft/MTP head) when present — upstream `_variant_files_on_disk`.
pub fn variant_files_on_disk(
    profile: Option<&str>,
    model_id: &str,
    entry_assets: &[crate::local_models::catalog::AssetFile],
) -> Vec<PathBuf> {
    let mut files = staged_models(profile)
        .into_iter()
        .filter(|p| model_id_for(p) == model_id)
        .flat_map(|p| staged_files(&p))
        .collect::<Vec<_>>();
    // De-duplicate (a family representative and its parts overlap).
    files.sort();
    files.dedup();
    let assets = assets_dir(profile);
    for a in entry_assets {
        let p = assets.join(a.local_name());
        if p.exists() && !files.contains(&p) {
            files.push(p);
        }
    }
    files
}

/// One staged-model row (upstream `_staged_row`).
pub fn staged_row(gguf: &Path) -> serde_json::Value {
    let parts = staged_files(gguf);
    let size: u64 = parts
        .iter()
        .map(|p| p.metadata().map(|m| m.len()).unwrap_or(0))
        .sum();
    serde_json::json!({
        "id": model_id_for(gguf),
        "size_bytes": size,
        "size_label": human_gb(size as f64),
    })
}

/// Upstream `_human_gb`.
pub fn human_gb(n: f64) -> String {
    format!("{:.1} GB", n / (1u64 << 30) as f64)
}

/// Upstream `_k_label`.
pub fn k_label(tokens: u64) -> String {
    format!("{}K", tokens / 1024)
}

// ── runtime state file + process lifecycle ───────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeState {
    pub pid: u32,
    pub command: String,
    /// Base URL without the `/v1` suffix (upstream endpoint shape).
    pub base_url: String,
    pub started_at: f64,
}

fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Read the persisted runtime state (None when absent/corrupt — a stale file is not an error,
/// the liveness probe below decides).
pub fn read_runtime_state(profile: Option<&str>) -> Option<RuntimeState> {
    let text = fs::read_to_string(runtime_state_path(profile)).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_runtime_state(profile: Option<&str>, state: &RuntimeState) -> std::io::Result<()> {
    let path = runtime_state_path(profile);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text =
        serde_json::to_string_pretty(state).map_err(|e| std::io::Error::other(e.to_string()))?;
    fs::write(&path, text)
}

pub fn clear_runtime_state(profile: Option<&str>) {
    let _ = fs::remove_file(runtime_state_path(profile));
}

/// Is the recorded pid still alive (Windows via `tasklist`, Unix via `kill -0`)?
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                String::from_utf8_lossy(&o.stdout).contains(&format!("{pid:>12}"))
            }
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Terminate the recorded pid (best-effort; a dead pid is already fine).
fn terminate_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
}

// ── router requests against a live server (upstream `_router_request`) ───────────────

/// Call the local router with its base URL: GET → parsed JSON, POST → None. Tries `/v1`-prefixed
/// and bare paths so both llama.cpp-style routers and LM Studio answer.
pub async fn router_request(
    client: &reqwest::Client,
    base_url: &str,
    path: &str,
    payload: Option<&serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let base = base_url.trim().trim_end_matches('/');
    let candidates = if base.ends_with("/v1") {
        vec![
            base.to_string(),
            base.strip_suffix("/v1").unwrap_or(base).to_string(),
        ]
    } else {
        vec![format!("{base}/v1"), base.to_string()]
    };
    let mut last_err = String::new();
    for c in candidates {
        let url = format!("{c}{path}");
        let result: Result<serde_json::Value, String> = if let Some(payload) = payload {
            client
                .post(&url)
                .json(payload)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::Value::Null)
        } else {
            client
                .get(&url)
                .send()
                .await
                .map_err(|e| e.to_string())?
                .error_for_status()
                .map_err(|e| e.to_string())?
                .json::<serde_json::Value>()
                .await
                .map_err(|e| e.to_string())
        };
        match result {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Resident models right now (upstream `_loaded_models`, without the preset-decision garnish —
/// this fork has no presets subsystem; `placement` is always `{}`).
pub async fn loaded_models(
    client: &reqwest::Client,
    base_url: &str,
) -> Result<(std::collections::HashMap<String, String>, serde_json::Value), String> {
    let data = router_request(client, base_url, "/models", None).await?;
    let mut loaded = std::collections::HashMap::new();
    if let Some(arr) = data.get("data").and_then(|v| v.as_array()) {
        for m in arr {
            let id = m
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let value = m
                .get("status")
                .and_then(|s| s.get("value"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            if matches!(value, "loaded" | "ready" | "loading") {
                loaded.insert(id, value.to_string());
            }
        }
    }
    Ok((loaded, serde_json::json!({})))
}

// ── lifecycle operations (upstream `_start_server` / `_stop_server` / eject) ──────────

/// The configured runtime command (`local_runtime.command`), split into program + args.
pub fn configured_command(
    configs: &std::collections::HashMap<String, String>,
) -> Option<(String, Vec<String>)> {
    let raw = configs.get("local_runtime.command")?.trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let mut parts = raw.split_whitespace();
    let program = parts.next()?.to_string();
    Some((program, parts.map(String::from).collect()))
}

/// The configured external server URL (`local_runtime.server_url`), if any.
pub fn configured_server_url(
    configs: &std::collections::HashMap<String, String>,
) -> Option<String> {
    configs
        .get("local_runtime.server_url")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Start the managed runtime (upstream `_start_local_server`): spawn the configured command,
/// record it, and verify a live endpoint. Returns the base URL of the serving server.
pub async fn start_runtime(
    profile: Option<&str>,
    configs: &std::collections::HashMap<String, String>,
) -> Result<String, String> {
    // An externally owned server counts as running when it answers.
    if let Some(url) = configured_server_url(configs) {
        return Ok(url);
    }
    let (program, args) = configured_command(configs)
        .ok_or_else(|| unavailable_error("Das lokale Laufzeit-Programm"))?;

    // Already spawned by us and alive → reuse.
    if let Some(state) = read_runtime_state(profile)
        && pid_alive(state.pid)
    {
        return Ok(state.base_url);
    }

    #[cfg(windows)]
    let child = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new(&program)
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
    };
    #[cfg(not(windows))]
    let child = Command::new(&program).args(&args).spawn();

    let child = child.map_err(|e| format!("Runtime-Start fehlgeschlagen: {e}"))?;
    let pid = child.id();
    std::mem::forget(child); // detached: the engine outlives this call

    let base_url = "http://127.0.0.1:8080".to_string();
    let state = RuntimeState {
        pid,
        command: program.clone(),
        base_url: base_url.clone(),
        started_at: now_unix(),
    };
    write_runtime_state(profile, &state)
        .map_err(|e| format!("Runtime-Zustand nicht speicherbar: {e}"))?;

    // Verify the endpoint comes up (bounded wait — a dead binary must not read as running).
    if !probe_server(&base_url).await {
        terminate_pid(pid);
        clear_runtime_state(profile);
        return Err(SERVER_START_FAILED.to_string());
    }
    Ok(base_url)
}

/// Stop the managed runtime (upstream `_stop_server`): kill our pid, clear state. An externally
/// owned server is left alone — only its config flag flips.
pub fn stop_runtime(profile: Option<&str>) {
    if let Some(state) = read_runtime_state(profile) {
        terminate_pid(state.pid);
    }
    clear_runtime_state(profile);
}

async fn probe_server(base_url: &str) -> bool {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build();
    match client {
        Ok(client) => router_request(&client, base_url, "/models", None)
            .await
            .is_ok(),
        Err(_) => false,
    }
}

/// Cheap live-server resolution for status/eject (upstream `_state_endpoint`, no network probe):
/// our recorded state when the pid is alive, else the configured external URL.
pub fn endpoint_for_status(
    profile: Option<&str>,
    configs: &std::collections::HashMap<String, String>,
) -> Option<String> {
    if let Some(state) = read_runtime_state(profile) {
        if pid_alive(state.pid) {
            return Some(state.base_url);
        }
        clear_runtime_state(profile);
    }
    configured_server_url(configs)
}

/// Eject a loaded model from the live server (upstream `local_models_eject` body): unload via the
/// router; [`EjectError::NoServer`] when no server is reachable.
#[derive(Debug)]
pub enum EjectError {
    /// No reachable local server (upstream 409).
    NoServer,
    /// The router failed or rejected the unload request (upstream 502).
    Request(String),
}

pub async fn eject_model(
    profile: Option<&str>,
    configs: &std::collections::HashMap<String, String>,
    model_id: &str,
) -> Result<(), EjectError> {
    let Some(base_url) = endpoint_for_status(profile, configs) else {
        return Err(EjectError::NoServer);
    };
    crate::custom_endpoints::validate_probe_url_dns(&base_url, true)
        .await
        .map_err(EjectError::Request)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| EjectError::Request(e.to_string()))?;
    router_request(
        &client,
        &base_url,
        "/models/unload",
        Some(&serde_json::json!({ "model": model_id })),
    )
    .await
    .map_err(EjectError::Request)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_home<T>(f: impl FnOnce() -> T) -> T {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::TempDir::new().unwrap();
        crate::test_env::with_var("RUSTY_HERMES_HOME", tmp.path(), f)
    }

    #[test]
    fn model_id_for_strips_split_suffix() {
        let p = Path::new("/models/model-UD-Q4_K_M-00002-of-00003.gguf");
        assert_eq!(model_id_for(p), "model-UD-Q4_K_M");
        let plain = Path::new("/models/small-Q8_0.gguf");
        assert_eq!(model_id_for(plain), "small-Q8_0");
    }

    #[test]
    fn split_parts_groups_siblings() {
        let tmp = tempfile::TempDir::new().unwrap();
        for name in [
            "fam-UD-Q4_K_M-00001-of-00003.gguf",
            "fam-UD-Q4_K_M-00002-of-00003.gguf",
            "fam-UD-Q4_K_M-00003-of-00003.gguf",
            "other-Q8_0.gguf",
        ] {
            fs::write(tmp.path().join(name), b"x").unwrap();
        }
        let first = tmp.path().join("fam-UD-Q4_K_M-00001-of-00003.gguf");
        let parts = split_parts(&first).expect("three parts on disk");
        assert_eq!(parts.len(), 3);
        assert_eq!(
            parts[0].file_name().unwrap(),
            "fam-UD-Q4_K_M-00001-of-00003.gguf"
        );

        // A lone part with no siblings is not a split (upstream returns None).
        let single = tmp.path().join("other-Q8_0.gguf");
        assert!(split_parts(&single).is_none());
        assert_eq!(staged_files(&single), vec![single.clone()]);

        // A missing part breaks the set: only two of three on disk.
        fs::remove_file(tmp.path().join("fam-UD-Q4_K_M-00003-of-00003.gguf")).unwrap();
        let parts = split_parts(&first).expect("two parts on disk");
        assert_eq!(parts.len(), 2);
    }

    #[test]
    fn staged_models_one_row_per_family() {
        with_home(|| {
            let dir = models_dir(None);
            fs::create_dir_all(&dir).unwrap();
            for name in ["a-00001-of-00002.gguf", "a-00002-of-00002.gguf", "b.gguf"] {
                fs::write(dir.join(name), b"x").unwrap();
            }
            let rows = staged_models(None);
            assert_eq!(rows.len(), 2);
            let ids: std::collections::HashSet<String> = staged_model_ids(None);
            assert!(ids.contains("a"));
            assert!(ids.contains("b"));
        });
    }

    #[test]
    fn human_gb_and_k_label() {
        assert_eq!(human_gb(1.5 * (1u64 << 30) as f64), "1.5 GB");
        assert_eq!(k_label(65536), "64K");
    }

    #[test]
    fn configured_command_parsing() {
        let mut configs = std::collections::HashMap::new();
        assert!(configured_command(&configs).is_none());
        configs.insert(
            "local_runtime.command".into(),
            "C:/bin/llama-server --port 8080".into(),
        );
        let (prog, args) = configured_command(&configs).unwrap();
        assert_eq!(prog, "C:/bin/llama-server");
        assert_eq!(args, vec!["--port", "8080"]);
    }

    #[test]
    fn runtime_state_roundtrip() {
        with_home(|| {
            let state = RuntimeState {
                pid: 42,
                command: "x".into(),
                base_url: "http://127.0.0.1:8080".into(),
                started_at: 1.0,
            };
            write_runtime_state(None, &state).unwrap();
            assert_eq!(read_runtime_state(None).unwrap().pid, 42);
            clear_runtime_state(None);
            assert!(read_runtime_state(None).is_none());
        });
    }
}
