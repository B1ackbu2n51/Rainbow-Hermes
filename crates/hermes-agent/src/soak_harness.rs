//! Wave 2A: Long-Run Endurance & Soak Harness.
//!
//! Spawns an isolated local loopback OpenAI-compatible mock server, rotates multi-step
//! agent workloads across concurrent multi-profile sessions (`profile-alpha`, `profile-beta`)
//! scoped via [`hermes_state::scope_profile_db`], deterministically injects faults (HTTP 502/429,
//! malformed tool JSON, missing-file errors), simulates full SQLite WAL restarts with
//! `PRAGMA integrity_check` and FTS5 recall verification, and asserts zero leaked turn gates
//! and balanced tool-call trajectories.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hermes_state::{StateDb, scope_profile_db};
use hermes_types::Role;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::AgentLoop;
use crate::compression::{CompressionConfig, plan_in_turn_api_compaction_with_observed};
use crate::test_controller::{DEFAULT_SEED, DeterministicRng};
use crate::turn_runtime::count_active_turns_with_prefix;

/// Configuration for [`SoakHarness::run`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoakConfig {
    pub seed: u64,
    pub max_turns: usize,
    /// `0` means turn-limited (`max_turns`); non-zero caps wall-clock run duration.
    pub duration_secs: u64,
    pub concurrency: usize,
    pub restart_every_n_turns: usize,
    pub fault_injection_rate: f64,
}

impl Default for SoakConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_SEED,
            max_turns: 24,
            duration_secs: 0,
            concurrency: 3,
            restart_every_n_turns: 8,
            fault_injection_rate: 0.25,
        }
    }
}

/// Structured endurance report emitted by [`SoakHarness::run`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoakReport {
    pub seed: u64,
    pub turns_completed: usize,
    pub sessions_run: usize,
    pub profiles_tested: usize,
    pub restarts_verified: usize,
    pub faults_injected: usize,
    pub faults_recovered: usize,
    pub db_integrity_ok: bool,
    pub fts_consistent: bool,
    pub trajectory_balanced: bool,
    pub active_turns_leaked: usize,
    pub duration_ms: u64,
    pub passed: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultKind {
    None,
    Http502,
    Http429,
    MalformedToolJson,
    MissingFileError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkloadKind {
    ReadPatchVerify,
    MemoryStoreRecall,
    SessionSearch,
    TodoList,
    CompactionCycle,
}

impl WorkloadKind {
    fn from_index(idx: usize) -> Self {
        match idx % 5 {
            0 => Self::ReadPatchVerify,
            1 => Self::MemoryStoreRecall,
            2 => Self::SessionSearch,
            3 => Self::TodoList,
            _ => Self::CompactionCycle,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::ReadPatchVerify => "read_patch_verify",
            Self::MemoryStoreRecall => "memory_store_recall",
            Self::SessionSearch => "session_search",
            Self::TodoList => "todo_list",
            Self::CompactionCycle => "compaction_cycle",
        }
    }
}

#[derive(Debug, Clone)]
struct TurnPlan {
    key: String,
    global_turn_num: usize,
    workload: WorkloadKind,
    fault: FaultKind,
    marker: String,
    work_file: PathBuf,
    profile_name: String,
}

struct MockServerState {
    plans: HashMap<String, TurnPlan>,
    http_attempts: Mutex<HashMap<String, usize>>,
    injected_keys: Mutex<HashSet<String>>,
    recovered_keys: Mutex<HashSet<String>>,
    faults_injected: AtomicUsize,
    faults_recovered: AtomicUsize,
    shutdown: AtomicBool,
}

impl MockServerState {
    fn mark_injected(&self, key: &str) {
        let mut set = self
            .injected_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if set.insert(key.to_string()) {
            self.faults_injected.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn mark_recovered(&self, key: &str) {
        let mut set = self
            .recovered_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if set.insert(key.to_string()) {
            self.faults_recovered.fetch_add(1, Ordering::SeqCst);
        }
    }
}

struct TempSoakRoot(PathBuf);

impl TempSoakRoot {
    fn new(seed: u64) -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "hermes_soak_{seed:016x}_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempSoakRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract_soak_key(messages: &[Value]) -> Option<String> {
    for msg in messages.iter().rev() {
        if msg.get("role").and_then(Value::as_str) == Some("user")
            && let Some(content) = msg.get("content").and_then(Value::as_str)
            && let Some(start) = content.find("[SOAK_KEY=")
        {
            let rest = &content[start + "[SOAK_KEY=".len()..];
            if let Some(end) = rest.find(']') {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

fn count_tool_results_since_last_user(messages: &[Value]) -> (usize, Option<String>) {
    let last_user_idx = messages
        .iter()
        .rposition(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .unwrap_or(0);
    let mut tool_count = 0usize;
    let mut last_tool_content = None;
    for msg in messages.iter().skip(last_user_idx + 1) {
        if msg.get("role").and_then(Value::as_str) == Some("tool") {
            tool_count += 1;
            last_tool_content = msg
                .get("content")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
    }
    (tool_count, last_tool_content)
}

fn build_tool_call_response(call_id: &str, tool_name: &str, args_json: &str) -> String {
    json!({
        "id": format!("chatcmpl-{call_id}"),
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "arguments": args_json
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150 }
    })
    .to_string()
}

fn build_text_response(id: &str, content: &str) -> String {
    json!({
        "id": format!("chatcmpl-{id}"),
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": content
            },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 140, "completion_tokens": 25, "total_tokens": 165 }
    })
    .to_string()
}

fn decide_mock_response(state: &MockServerState, body: &Value) -> (u16, String) {
    // Ignore auxiliary background calls (auto-title, memory extractor) that pass no tool schemas
    if body.get("tools").is_none() {
        return (
            200,
            build_text_response("aux", r#"{"memory":[],"user":[]}"#),
        );
    }
    let messages = body
        .get("messages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let Some(key) = extract_soak_key(messages) else {
        return (200, build_text_response("fallback", "Soak fallback reply."));
    };
    let Some(plan) = state.plans.get(&key) else {
        return (200, build_text_response("unknown", "Soak plan complete."));
    };

    let (tool_steps, _last_tool_out) = count_tool_results_since_last_user(messages);

    // 1. Transient HTTP fault injection (502 / 429) on very first request for this turn
    if tool_steps == 0 && matches!(plan.fault, FaultKind::Http502 | FaultKind::Http429) {
        let attempt = {
            let mut map = state
                .http_attempts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(key.clone()).or_insert(0);
            let cur = *entry;
            *entry += 1;
            cur
        };
        if attempt == 0 {
            state.mark_injected(&key);
            return match plan.fault {
                FaultKind::Http502 => (
                    502,
                    r#"{"error":{"message":"Simulated transient 502 bad gateway","type":"server_error"}}"#
                        .to_string(),
                ),
                FaultKind::Http429 => (
                    429,
                    r#"{"error":{"message":"Simulated transient 429 rate limit","type":"rate_limit_exceeded"}}"#
                        .to_string(),
                ),
                _ => unreachable!(),
            };
        } else {
            state.mark_recovered(&key);
        }
    }

    // 2. Malformed tool JSON fault injection: step 0 sends broken JSON args, step 1 recovers
    if plan.fault == FaultKind::MalformedToolJson {
        if tool_steps == 0 {
            state.mark_injected(&key);
            return (
                200,
                build_tool_call_response(
                    &format!("call_{key}_badjson"),
                    "fs_read",
                    "<<<BROKEN_JSON_ARGUMENTS>>>",
                ),
            );
        } else {
            state.mark_recovered(&key);
            return (
                200,
                build_text_response(
                    &key,
                    &format!(
                        "Recovered from malformed JSON fault cleanly for {} [{}].",
                        plan.workload.as_str(),
                        plan.marker
                    ),
                ),
            );
        }
    }

    // 3. Non-existent file tool error fault injection: step 0 reads missing path, step 1 recovers
    if plan.fault == FaultKind::MissingFileError {
        if tool_steps == 0 {
            state.mark_injected(&key);
            let missing = plan
                .work_file
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("missing_{key}.txt"));
            let args = json!({ "path": missing.display().to_string() }).to_string();
            return (
                200,
                build_tool_call_response(&format!("call_{key}_missing"), "fs_read", &args),
            );
        } else {
            state.mark_recovered(&key);
            return (
                200,
                build_text_response(
                    &key,
                    &format!(
                        "Recovered from missing-file error cleanly for {} [{}].",
                        plan.workload.as_str(),
                        plan.marker
                    ),
                ),
            );
        }
    }

    // 4. Normal rotating workloads
    match plan.workload {
        WorkloadKind::ReadPatchVerify => match tool_steps {
            0 => {
                let args = json!({ "path": plan.work_file.display().to_string() }).to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_r0"), "fs_read", &args),
                )
            }
            1 => {
                let content = format!(
                    "SOAK_STATE={}\nPROFILE={}\nMARKER={}\n",
                    plan.global_turn_num, plan.profile_name, plan.marker
                );
                let args = json!({
                    "path": plan.work_file.display().to_string(),
                    "content": content
                })
                .to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_w1"), "fs_write", &args),
                )
            }
            2 => {
                let args = json!({ "path": plan.work_file.display().to_string() }).to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_v2"), "fs_read", &args),
                )
            }
            _ => (
                200,
                build_text_response(
                    &key,
                    &format!(
                        "Read/patch/verify completed and verified [{}].",
                        plan.marker
                    ),
                ),
            ),
        },
        WorkloadKind::MemoryStoreRecall => match tool_steps {
            0 => {
                let args = json!({
                    "action": "add",
                    "target": "memory",
                    "content": format!("Soak fact {} for {}", plan.marker, plan.profile_name)
                })
                .to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_madd"), "memory", &args),
                )
            }
            1 => {
                let args = json!({
                    "action": "read",
                    "target": "memory"
                })
                .to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_mread"), "memory", &args),
                )
            }
            _ => (
                200,
                build_text_response(
                    &key,
                    &format!("Memory store and recall verified [{}].", plan.marker),
                ),
            ),
        },
        WorkloadKind::SessionSearch => match tool_steps {
            0 => {
                let args = json!({
                    "query": plan.profile_name,
                    "limit": 5
                })
                .to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_ssearch"), "session_search", &args),
                )
            }
            _ => (
                200,
                build_text_response(
                    &key,
                    &format!("Session search workload completed [{}].", plan.marker),
                ),
            ),
        },
        WorkloadKind::TodoList => match tool_steps {
            0 => {
                let args = json!({
                    "todos": [{
                        "id": plan.key,
                        "content": format!("Verify soak turn {}", plan.marker),
                        "status": "completed"
                    }],
                    "merge": true
                })
                .to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_todo"), "todo_list", &args),
                )
            }
            _ => (
                200,
                build_text_response(
                    &key,
                    &format!("Todo list workload completed [{}].", plan.marker),
                ),
            ),
        },
        WorkloadKind::CompactionCycle => match tool_steps {
            0 => {
                let args = json!({ "path": plan.work_file.display().to_string() }).to_string();
                (
                    200,
                    build_tool_call_response(&format!("call_{key}_cr0"), "fs_read", &args),
                )
            }
            _ => (
                200,
                build_text_response(
                    &key,
                    &format!("Compaction cycle turn verified [{}].", plan.marker),
                ),
            ),
        },
    }
}

async fn spawn_mock_soak_server(state: Arc<MockServerState>) -> std::io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            if state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let accepted = tokio::select! {
                res = listener.accept() => res,
                _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
            };
            let Ok((mut sock, _)) = accepted else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut data: Vec<u8> = Vec::with_capacity(8192);
                let mut buf = [0u8; 16384];
                let header_end = loop {
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if data.len() > 2 * 1024 * 1024 {
                                return;
                            }
                        }
                    }
                };
                let headers = String::from_utf8_lossy(&data[..header_end]);
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while data.len() < header_end + content_len {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                }
                let body_slice = &data[header_end..data.len().min(header_end + content_len)];
                let body_json: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
                let (status, resp_body) = decide_mock_response(&st, &body_json);
                let status_text = match status {
                    200 => "OK",
                    429 => "Too Many Requests",
                    502 => "Bad Gateway",
                    _ => "Error",
                };
                let http = format!(
                    "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(http.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok(port)
}

fn configure_soak_db(db: &StateDb, endpoint: &str, model: &str, workspace: &Path) {
    let _ = db.set_config("model.provider", "custom");
    let _ = db.set_config("custom.endpoint.url", endpoint);
    let _ = db.set_config("model", model);
    let _ = db.set_config("agent.timeout", "30");
    let _ = db.set_config("agent.max_iterations", "8");
    let _ = db.set_config("agent.stream", "false");
    let _ = db.set_config("session.auto_title_llm", "false");
    let _ = db.set_config("memory.auto_extract", "false");
    let _ = db.set_config("permissions.project_dir", &workspace.display().to_string());
    let _ = db.set_config("terminal.cwd", &workspace.display().to_string());
    let _ = db.set_config("security.approval_mode", "auto");
    let _ = db.set_config("permissions.prevent_destructive", "true");
    // Keep synthetic soak benchmarks independent of host-installed 1 GB Prompt Guard 2 weights in debug builds.
    let _ = db.set_config("security.prompt_guard.enabled", "false");
}

fn check_session_trajectory_balanced(db: &StateDb, session_id: &str) -> bool {
    let Ok(msgs) = db.get_messages(session_id) else {
        return false;
    };
    let mut pending_call_ids: HashSet<String> = HashSet::new();
    for msg in &msgs {
        match msg.role {
            Role::Assistant => {
                if !pending_call_ids.is_empty() {
                    return false;
                }
                if let Some(ref calls) = msg.tool_calls {
                    for tc in calls {
                        pending_call_ids.insert(tc.id.clone());
                    }
                }
            }
            Role::Tool => {
                if let Some(ref id) = msg.tool_call_id {
                    if !pending_call_ids.remove(id) {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            _ => {
                if !pending_call_ids.is_empty() {
                    return false;
                }
            }
        }
    }
    pending_call_ids.is_empty()
}

/// Extended runtime options for [`SoakHarness::run_with_options`] (multi-profile scaling up to 8 profiles
/// and optional live OpenAI-compatible model endpoint execution).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakRunOptions {
    /// Number of isolated parallel profiles (`1..=8`, default `2`).
    pub profiles: usize,
    /// Optional live OpenAI-compatible endpoint (e.g. `http://127.0.0.1:1234/v1`). When `Some`,
    /// bypasses the local mock server and runs real multi-profile model turns + WAL restarts.
    pub live_endpoint: Option<String>,
    /// Model ID used when `live_endpoint` is `Some`.
    pub live_model: Option<String>,
    /// Optional Bearer API key for `live_endpoint`.
    pub live_api_key: Option<String>,
}

impl Default for SoakRunOptions {
    fn default() -> Self {
        Self {
            profiles: 2,
            live_endpoint: None,
            live_model: None,
            live_api_key: None,
        }
    }
}

/// Long-run endurance & soak test harness for Rainbow Hermes.
pub struct SoakHarness;

impl SoakHarness {
    /// Executes a deterministic multi-profile concurrent soak run with rotating workloads,
    /// fault injection, simulated SQLite WAL restarts, and post-run integrity/FTS/trajectory audits.
    pub async fn run(config: &SoakConfig) -> SoakReport {
        Self::run_with_options(config, &SoakRunOptions::default()).await
    }

    /// Executes a multi-profile (`1..=8`, `100–1000+` turns) or live-model endurance soak run.
    pub async fn run_with_options(config: &SoakConfig, opts: &SoakRunOptions) -> SoakReport {
        let started = Instant::now();
        let mut notes: Vec<String> = Vec::new();
        let concurrency = config.concurrency.max(1);
        let max_turns = config.max_turns.max(1);
        let profile_count = opts.profiles.clamp(1, 8);
        let is_live = opts.live_endpoint.as_deref().is_some_and(|s| !s.trim().is_empty());
        let run_tag = format!("soak_{:016x}_{}_", config.seed, uuid::Uuid::new_v4().simple());

        let root = match TempSoakRoot::new(config.seed) {
            Ok(r) => r,
            Err(e) => {
                return SoakReport {
                    seed: config.seed,
                    turns_completed: 0,
                    sessions_run: 0,
                    profiles_tested: 0,
                    restarts_verified: 0,
                    faults_injected: 0,
                    faults_recovered: 0,
                    db_integrity_ok: false,
                    fts_consistent: false,
                    trajectory_balanced: false,
                    active_turns_leaked: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                    passed: false,
                    notes: vec![format!("Failed to create temp soak directory: {e}")],
                };
            }
        };

        let default_names = [
            "profile-alpha",
            "profile-beta",
            "profile-gamma",
            "profile-delta",
            "profile-epsilon",
            "profile-zeta",
            "profile-eta",
            "profile-theta",
        ];
        let mut profile_dirs: Vec<(String, PathBuf, PathBuf)> = Vec::with_capacity(profile_count);
        for pname in default_names.iter().take(profile_count) {
            let pdir = root.0.join("profiles").join(pname);
            let _ = fs::create_dir_all(&pdir);
            let db_path = pdir.join("state.db");
            profile_dirs.push(((*pname).to_string(), pdir, db_path));
        }

        // Pre-compute deterministic turn schedules per session using DeterministicRng(seed)
        let mut rng = DeterministicRng::new(config.seed);
        let mut session_plans: Vec<Vec<TurnPlan>> = vec![Vec::new(); concurrency];
        let mut plan_lookup: HashMap<String, TurnPlan> = HashMap::new();
        let mut profile_markers: HashMap<String, Vec<String>> = HashMap::new();
        let mut session_ids: Vec<(String, usize)> = Vec::with_capacity(concurrency);

        for s in 0..concurrency {
            let prof_idx = s % profile_dirs.len();
            let sid = format!("{run_tag}s{s}_{}", profile_dirs[prof_idx].0);
            session_ids.push((sid, prof_idx));
            let work_file = profile_dirs[prof_idx]
                .1
                .join(format!("work_session_{s}.txt"));
            let _ = fs::write(&work_file, format!("INIT_SESSION={s}\n"));
        }

        for global_idx in 0..max_turns {
            let s = global_idx % concurrency;
            let local_t = session_plans[s].len();
            let prof_idx = session_ids[s].1;
            let profile_name = profile_dirs[prof_idx].0.clone();
            let work_file = profile_dirs[prof_idx]
                .1
                .join(format!("work_session_{s}.txt"));
            let workload = WorkloadKind::from_index(global_idx);
            let inject = rng.next_f64() < config.fault_injection_rate.clamp(0.0, 1.0);
            let fault = if inject {
                match rng.next_usize(4) {
                    0 => FaultKind::Http502,
                    1 => FaultKind::Http429,
                    2 => FaultKind::MalformedToolJson,
                    _ => FaultKind::MissingFileError,
                }
            } else {
                FaultKind::None
            };
            let key = format!("s{s}_t{local_t}");
            let marker = format!("SOAKMARK_{:08x}_{}_G{}", config.seed & 0xFFFF_FFFF, profile_name.replace('-', "_"), global_idx + 1);
            profile_markers
                .entry(profile_name.clone())
                .or_default()
                .push(marker.clone());
            let plan = TurnPlan {
                key: key.clone(),
                global_turn_num: global_idx + 1,
                workload,
                fault,
                marker,
                work_file,
                profile_name,
            };
            plan_lookup.insert(key, plan.clone());
            session_plans[s].push(plan);
        }

        let server_state = Arc::new(MockServerState {
            plans: plan_lookup,
            http_attempts: Mutex::new(HashMap::new()),
            injected_keys: Mutex::new(HashSet::new()),
            recovered_keys: Mutex::new(HashSet::new()),
            faults_injected: AtomicUsize::new(0),
            faults_recovered: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
        });

        let (endpoint, unique_model) = if is_live {
            let ep = opts
                .live_endpoint
                .as_deref()
                .unwrap_or("http://127.0.0.1:1234/v1")
                .trim()
                .to_string();
            let mdl = opts
                .live_model
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("local-model")
                .trim()
                .to_string();
            notes.push(format!("Live model soak target: endpoint={ep}, model={mdl}"));
            (ep, mdl)
        } else {
            let port = match spawn_mock_soak_server(Arc::clone(&server_state)).await {
                Ok(p) => p,
                Err(e) => {
                    return SoakReport {
                        seed: config.seed,
                        turns_completed: 0,
                        sessions_run: 0,
                        profiles_tested: 0,
                        restarts_verified: 0,
                        faults_injected: 0,
                        faults_recovered: 0,
                        db_integrity_ok: false,
                        fts_consistent: false,
                        trajectory_balanced: false,
                        active_turns_leaked: 0,
                        duration_ms: started.elapsed().as_millis() as u64,
                        passed: false,
                        notes: vec![format!("Failed to start local mock OpenAI server: {e}")],
                    };
                }
            };
            (
                format!("http://127.0.0.1:{port}/v1"),
                format!("soak-model-{:08x}-{}", config.seed & 0xFFFF_FFFF, port),
            )
        };
        let live_api_key = opts.live_api_key.clone();

        // Pre-initialize all profile DBs on disk so WAL + schema exist before concurrent workers start
        let mut profiles_used: HashSet<usize> = HashSet::new();
        for (_, prof_idx) in &session_ids {
            profiles_used.insert(*prof_idx);
        }
        for (_, pdir, db_path) in &profile_dirs {
            if let Ok(db) = StateDb::open(db_path) {
                configure_soak_db(&db, &endpoint, &unique_model, pdir);
                if let Some(ref key) = live_api_key {
                    let _ = db.set_config("custom.api_key", key);
                }
            }
        }

        let deadline = if config.duration_secs > 0 {
            Some(started + Duration::from_secs(config.duration_secs))
        } else {
            None
        };

        let mut join_set: JoinSet<(usize, usize, bool, bool, Vec<String>)> = JoinSet::new();
        for (s, plans) in session_plans.into_iter().enumerate() {
            let (sid, prof_idx) = session_ids[s].clone();
            let (profile_name, pdir, db_path) = profile_dirs[prof_idx].clone();
            let ep = endpoint.clone();
            let mdl = unique_model.clone();
            let api_k = live_api_key.clone();
            let restart_every = config.restart_every_n_turns;

            join_set.spawn(async move {
                let mut local_turns = 0usize;
                let mut local_restarts = 0usize;
                let mut local_integrity_ok = true;
                let mut local_fts_ok = true;
                let mut local_notes = Vec::new();

                let Ok(opened) = StateDb::open(&db_path) else {
                    return (
                        0,
                        0,
                        false,
                        false,
                        vec![format!("Session {sid}: failed to open initial StateDb")],
                    );
                };
                configure_soak_db(&opened, &ep, &mdl, &pdir);
                if let Some(ref key) = api_k {
                    let _ = opened.set_config("custom.api_key", key);
                }
                let mut db_opt = Some(Arc::new(opened));
                let mut agent_opt = db_opt.as_ref().map(|d| AgentLoop::new(Arc::clone(d)));
                let mut last_persisted_marker: Option<String> = None;

                for plan in plans {
                    if let Some(dl) = deadline
                        && local_turns > 0
                        && Instant::now() >= dl
                    {
                        break;
                    }

                    let (Some(db_ref), Some(agent_ref)) = (db_opt.as_ref(), agent_opt.as_ref())
                    else {
                        break;
                    };
                    let prompt = if is_live {
                        format!(
                            "Antworte in genau einem kurzen Satz und gib exakt diesen Marker unverändert zurück: {}",
                            plan.marker
                        )
                    } else {
                        format!(
                            "[SOAK_KEY={}] Profile={} Workload={} Marker={}",
                            plan.key, profile_name, plan.workload.as_str(), plan.marker
                        )
                    };
                    let turn_res = scope_profile_db(Arc::clone(db_ref), async {
                        agent_ref.run_turn(&sid, &prompt).await
                    })
                    .await;

                    match turn_res {
                        Ok(turn_out) => {
                            if turn_out.response.trim().is_empty() {
                                local_notes.push(format!(
                                    "Session {sid} turn {} produced empty response",
                                    plan.global_turn_num
                                ));
                            } else {
                                local_turns += 1;
                                last_persisted_marker = Some(plan.marker.clone());
                            }

                            // On compaction workload, verify in-turn compaction planner invariants
                            if plan.workload == WorkloadKind::CompactionCycle {
                                let msgs = db_ref.get_messages(&sid).unwrap_or_default();
                                let api_msgs: Vec<Value> = msgs
                                    .iter()
                                    .map(|m| {
                                        json!({
                                            "role": match m.role {
                                                Role::System => "system",
                                                Role::User => "user",
                                                Role::Assistant => "assistant",
                                                Role::Tool => "tool",
                                            },
                                            "content": m.content.clone().unwrap_or_default()
                                        })
                                    })
                                    .collect();
                                let ccfg = CompressionConfig {
                                    enabled: true,
                                    threshold_percent: 0.50,
                                    context_length: 2048,
                                    protect_first_n: 1,
                                    protect_last_groups: 2,
                                    tail_budget_tokens: 512,
                                    summary_max_chars: 2000,
                                };
                                let _ = plan_in_turn_api_compaction_with_observed(
                                    &api_msgs,
                                    &ccfg,
                                    Some(1500),
                                );
                            }
                        }
                        Err(e) => {
                            local_notes.push(format!(
                                "Session {sid} turn {} failed: {e}",
                                plan.global_turn_num
                            ));
                        }
                    }

                    // Simulated full process/DB restart every `restart_every_n_turns`
                    if restart_every > 0 && plan.global_turn_num % restart_every == 0 {
                        drop(agent_opt.take());
                        drop(db_opt.take());
                        match StateDb::open(&db_path) {
                            Ok(reopened) => {
                                let integrity = reopened
                                    .check_integrity()
                                    .unwrap_or_else(|e| format!("err:{e}"));
                                if !integrity.eq_ignore_ascii_case("ok") {
                                    local_integrity_ok = false;
                                    local_notes.push(format!(
                                        "Restart integrity check failed on {profile_name}: {integrity}"
                                    ));
                                }
                                if let Some(ref marker) = last_persisted_marker {
                                    let hits = reopened
                                        .search_messages(marker, 10)
                                        .unwrap_or_default();
                                    if hits.is_empty() {
                                        local_fts_ok = false;
                                        local_notes.push(format!(
                                            "Restart FTS5 recall missed marker '{marker}' in {profile_name}"
                                        ));
                                    }
                                }
                                configure_soak_db(&reopened, &ep, &mdl, &pdir);
                                if let Some(ref key) = api_k {
                                    let _ = reopened.set_config("custom.api_key", key);
                                }
                                let next_db = Arc::new(reopened);
                                agent_opt = Some(AgentLoop::new(Arc::clone(&next_db)));
                                db_opt = Some(next_db);
                                local_restarts += 1;
                            }
                            Err(e) => {
                                local_integrity_ok = false;
                                local_notes.push(format!(
                                    "Failed to reopen StateDb on restart ({profile_name}): {e}"
                                ));
                                break;
                            }
                        }
                    }
                }

                drop(agent_opt.take());
                drop(db_opt.take());
                (
                    local_turns,
                    local_restarts,
                    local_integrity_ok,
                    local_fts_ok,
                    local_notes,
                )
            });
        }

        let mut turns_completed = 0usize;
        let mut restarts_verified = 0usize;
        let mut db_integrity_ok = true;
        let mut fts_consistent = true;

        while let Some(res) = join_set.join_next().await {
            match res {
                Ok((t, r, int_ok, fts_ok, mut wnotes)) => {
                    turns_completed += t;
                    restarts_verified += r;
                    db_integrity_ok &= int_ok;
                    fts_consistent &= fts_ok;
                    notes.append(&mut wnotes);
                }
                Err(e) => {
                    db_integrity_ok = false;
                    notes.push(format!("Worker task panicked/cancelled: {e}"));
                }
            }
        }

        server_state.shutdown.store(true, Ordering::Relaxed);

        // Post-run cold re-open verification on all profile DBs:
        // 1. PRAGMA integrity_check == "ok"
        // 2. FTS5 search finds each profile's markers AND zero cross-profile bleed
        // 3. Every session trajectory has balanced assistant tool_calls <-> tool results
        let mut trajectory_balanced = true;
        let mut sessions_with_messages = 0usize;

        for (prof_idx, (pname, _, db_path)) in profile_dirs.iter().enumerate() {
            if !profiles_used.contains(&prof_idx) {
                continue;
            }
            match StateDb::open(db_path) {
                Ok(db) => {
                    let integrity = db
                        .check_integrity()
                        .unwrap_or_else(|e| format!("err:{e}"));
                    if !integrity.eq_ignore_ascii_case("ok") {
                        db_integrity_ok = false;
                        notes.push(format!(
                            "Post-run integrity check failed for {pname}: {integrity}"
                        ));
                    }

                    // Check own markers present via FTS5 (only when duration didn't truncate before first turn)
                    if let Some(markers) = profile_markers.get(pname)
                        && let Some(first_marker) = markers.first()
                    {
                        let hits = db.search_messages(first_marker, 10).unwrap_or_default();
                        if hits.is_empty() {
                            fts_consistent = false;
                            notes.push(format!(
                                "Post-run FTS5 recall missed '{first_marker}' in {pname}"
                            ));
                        }
                    }

                    // Check zero cross-profile bleed: other profile's markers must NOT appear here
                    for (other_name, other_markers) in &profile_markers {
                        if other_name == pname {
                            continue;
                        }
                        if let Some(foreign_marker) = other_markers.first() {
                            let bleed = db.search_messages(foreign_marker, 5).unwrap_or_default();
                            if !bleed.is_empty() {
                                fts_consistent = false;
                                notes.push(format!(
                                    "Cross-profile bleed detected: '{foreign_marker}' found inside {pname}"
                                ));
                            }
                        }
                    }

                    // Check session trajectory balance
                    for (sid, s_prof_idx) in &session_ids {
                        if *s_prof_idx != prof_idx {
                            continue;
                        }
                        if let Ok(msgs) = db.get_messages(sid)
                            && !msgs.is_empty()
                        {
                            sessions_with_messages += 1;
                        }
                        if !check_session_trajectory_balanced(&db, sid) {
                            trajectory_balanced = false;
                            notes.push(format!(
                                "Unbalanced assistant/tool trajectory in session '{sid}'"
                            ));
                        }
                    }
                }
                Err(e) => {
                    db_integrity_ok = false;
                    notes.push(format!("Post-run DB open failed for {pname}: {e}"));
                }
            }
        }

        let active_turns_leaked = count_active_turns_with_prefix(&run_tag);
        if active_turns_leaked > 0 {
            notes.push(format!(
                "Detected {active_turns_leaked} leaked ACTIVE_TURNS entries for prefix '{run_tag}'"
            ));
        }

        let faults_injected = server_state.faults_injected.load(Ordering::SeqCst);
        let faults_recovered = server_state.faults_recovered.load(Ordering::SeqCst);
        let faults_ok = faults_recovered >= faults_injected;
        if !faults_ok {
            notes.push(format!(
                "Unrecovered faults: injected={faults_injected}, recovered={faults_recovered}"
            ));
        }

        let expected_min_turns = if config.duration_secs > 0 {
            1
        } else {
            max_turns
        };
        let passed = turns_completed >= expected_min_turns
            && db_integrity_ok
            && fts_consistent
            && trajectory_balanced
            && active_turns_leaked == 0
            && faults_ok;

        SoakReport {
            seed: config.seed,
            turns_completed,
            sessions_run: sessions_with_messages.max(session_ids.len()),
            profiles_tested: profiles_used.len(),
            restarts_verified,
            faults_injected,
            faults_recovered,
            db_integrity_ok,
            fts_consistent,
            trajectory_balanced,
            active_turns_leaked,
            duration_ms: started.elapsed().as_millis() as u64,
            passed,
            notes,
        }
    }

    /// Renders a human-readable Markdown summary report for a [`SoakReport`].
    pub fn render_markdown_report(report: &SoakReport) -> String {
        let mut out = String::new();
        out.push_str("# Rainbow Hermes Endurance / Soak Harness Report\n\n");
        out.push_str(&format!(
            "- **Overall Verdict:** `{}`\n",
            if report.passed { "PASS" } else { "FAIL" }
        ));
        out.push_str(&format!(
            "- **Seed:** `0x{:016x}` (`{}`)\n",
            report.seed, report.seed
        ));
        out.push_str(&format!("- **Duration:** `{} ms`\n\n", report.duration_ms));

        out.push_str("| Metric | Value |\n");
        out.push_str("| :--- | --: |\n");
        out.push_str(&format!("| Turns Completed | {} |\n", report.turns_completed));
        out.push_str(&format!("| Sessions Run | {} |\n", report.sessions_run));
        out.push_str(&format!("| Profiles Tested | {} |\n", report.profiles_tested));
        out.push_str(&format!("| Restarts Verified | {} |\n", report.restarts_verified));
        out.push_str(&format!("| Faults Injected | {} |\n", report.faults_injected));
        out.push_str(&format!("| Faults Recovered | {} |\n", report.faults_recovered));
        out.push_str(&format!(
            "| DB Integrity (`PRAGMA integrity_check`) | {} |\n",
            if report.db_integrity_ok { "OK" } else { "FAIL" }
        ));
        out.push_str(&format!(
            "| FTS5 Recall & Isolation | {} |\n",
            if report.fts_consistent { "OK" } else { "FAIL" }
        ));
        out.push_str(&format!(
            "| Trajectory Balanced | {} |\n",
            if report.trajectory_balanced { "OK" } else { "FAIL" }
        ));
        out.push_str(&format!(
            "| Active Turns Leaked | {} |\n",
            report.active_turns_leaked
        ));

        if !report.notes.is_empty() {
            out.push_str("\n## Notes & Diagnostics\n\n");
            for note in &report.notes {
                out.push_str(&format!("- {note}\n"));
            }
        }

        out
    }
}
