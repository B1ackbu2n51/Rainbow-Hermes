//! WP-2.2 real-plugin E2E — REAL upstream plugin code executed through the Rust trait API (no mocks).
//!
//! The plugins under `tests/data/` are verbatim copies of the live hermes-agent tree:
//! - `holographic`  ← catalog plugin (memory); HRR fact encoding needs numpy (test venv).
//! - `byterover`    ← `plugins/memory/byterover`, drives the external `brv` CLI via subprocess;
//!   the test puts a minimal local `brv` executable on PATH so the real plugin code path
//!   (binary resolution, subprocess invocation, output formatting) runs end-to-end. The npm
//!   package itself is an external service dependency and is not installed in CI.
//! - `retaindb`     ← `plugins/memory/retaindb`, a REST client; the test points it at a local
//!   mock of the RetainDB API (in-process std HTTP server) via `RETAINDB_BASE_URL`.
//! - `custom`       ← `plugins/model-providers/custom`, profile metadata only (no live inference).
//!
//! Environments used (documented per brief):
//! - byterover / custom: vendored CPython (`tools/python-*/python.exe`) — both are stdlib-only;
//!   contract modules (`agent.*`, `tools.*`, `providers`, `utils`, `hermes_cli.*`) resolve from the
//!   live upstream checkout via `extra_sys_path`.
//! - holographic: test-scoped venv `tests/data/.venv-plugins` (Python + numpy — HRR fact encoding
//!   requires real numpy; built on demand if missing) plus the same upstream contract modules.
//! - retaindb: the same venv (requests for its REST client).
//!
//! Tests skip with a clear message only when the live upstream checkout or the Python environment
//! genuinely cannot be found/built on this host.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use hermes_plugins::providers::{
    BridgeMemoryProvider, BridgeModelProvider, MemoryProvider, ModelProvider,
};
use hermes_plugins::runtime::{PluginRuntime, ShimConfig};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Handshake budget: real provider plugins import repo-level packages and may load dictionaries.
const HANDSHAKE_HEADROOM: Duration = Duration::from_secs(60);
/// Per-call budget for the E2E roundtrips (search/recall can touch disk or a local HTTP server).
const CALL_BUDGET: Duration = Duration::from_secs(30);

fn data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
}

/// The live upstream hermes-agent checkout (read-only reference for contract modules).
fn upstream_root() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("HERMES_AGENT_ROOT") {
        let path = PathBuf::from(path);
        if path.join("agent").is_dir() && path.join("plugins").is_dir() {
            return Some(path);
        }
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    [
        Path::new(&home)
            .join("AppData")
            .join("Local")
            .join("hermes")
            .join("hermes-agent"),
        Path::new(&home).join(".hermes").join("hermes-agent"),
    ]
    .into_iter()
    .find(|candidate| candidate.join("agent").is_dir() && candidate.join("plugins").is_dir())
}

fn require_upstream() -> Result<PathBuf> {
    upstream_root().context(
        "live hermes-agent checkout not found (set HERMES_AGENT_ROOT) — real-plugin E2E skipped",
    )
}

/// Spawn a memory-provider plugin from `tests/data/<name>` with the upstream root on sys.path.
async fn spawn_memory_plugin(
    name: &str,
    interpreter: Option<&Path>,
    extra_envs: Vec<(String, String)>,
    work_dir: &Path,
    allow_network: bool,
) -> Result<PluginRuntime> {
    let upstream = require_upstream()?;
    let mut config = ShimConfig::new(data_dir().join(name), "memory-provider")
        .with_timeouts(HANDSHAKE_HEADROOM, CALL_BUDGET)
        .with_extra_sys_path(upstream)
        .with_sandbox_work_dir(work_dir)
        .with_sandbox_allow_network(allow_network);
    if let Some(interpreter) = interpreter {
        config = config.with_interpreter(interpreter);
    }
    for (key, value) in extra_envs {
        config = config.with_env(key, value);
    }
    PluginRuntime::spawn(&config)
        .await
        .with_context(|| format!("failed to load real plugin '{name}'"))
}

// ---------------------------------------------------------------------------
// 1. holographic — memory provider with HRR fact encoding (needs real numpy):
//    store a fact, search it back. Environment: test-scoped venv .venv-plugins + upstream
//    contract modules via extra_sys_path.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn e2e_holographic_memory_roundtrip() -> Result<()> {
    let interpreter = ensure_plugins_venv_python().context(
        "no Python with numpy available (tests/data/.venv-plugins missing and venv build failed) — holographic E2E skipped",
    )?;
    let tmp = TempDir::new()?;

    let runtime =
        spawn_memory_plugin("holographic", Some(&interpreter), Vec::new(), tmp.path(), false)
            .await?;
    assert_eq!(runtime.info().await["provider_name"], "holographic");

    let provider = BridgeMemoryProvider::new(runtime);
    assert_eq!(provider.name(), "holographic");
    assert!(
        provider.is_available().await?,
        "SQLite-backed provider must be available"
    );

    provider.initialize("e2e-session", tmp.path()).await?;
    let prompt_block = provider.system_prompt_block().await?;
    assert!(
        prompt_block.contains("Holographic Memory"),
        "prompt block: {prompt_block:?}"
    );

    let schemas = provider.get_tool_schemas().await?;
    let names: Vec<&str> = schemas.iter().filter_map(|s| s["name"].as_str()).collect();
    assert!(names.contains(&"fact_store"), "tool schemas: {names:?}");

    // Store a fact through the real tool interface (origin is validated by the plugin).
    let stored = provider
        .call_tool(
            "fact_store",
            &json!({"action": "add", "content": "The lighthouse keeper's cat is named Marmalade.", "origin": "said"}),
        )
        .await?;
    let parsed: Value = serde_json::from_str(&stored)
        .with_context(|| format!("fact_store add returned: {stored}"))?;
    assert!(
        parsed.get("error").is_none(),
        "fact_store add failed: {parsed}"
    );

    // Search it back through the real retrieval path.
    let found = provider
        .call_tool(
            "fact_store",
            &json!({"action": "search", "query": "lighthouse keeper cat"}),
        )
        .await?;
    assert!(
        found.contains("Marmalade"),
        "search did not recall the stored fact: {found}"
    );

    // Recall for an upcoming turn (may be empty on a fresh store — must not error).
    let _recall = provider
        .prefetch("what is the lighthouse keeper's cat called?")
        .await?;

    provider.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. byterover — drives the external `brv` CLI through subprocess. A minimal local
//    `brv` executable (JSONL store + keyword search) stands in for the npm package so the
//    plugin's real code path runs end-to-end without network installs.
//    Environment: vendored CPython (stdlib-only plugin), upstream contract modules via extra_sys_path.
// ---------------------------------------------------------------------------

/// Write a minimal `brv` CLI (curate/query/status over a JSONL file in cwd) into `bin_dir`.
fn write_brv_stub(bin_dir: &Path, interpreter: &Path) -> Result<()> {
    let stub_py = r##"
import json, os, re, sys

def main() -> int:
    args = sys.argv[1:]
    if not args:
        print("usage: brv <curate|query|status> [-- text]", file=sys.stderr)
        return 2
    cmd, rest = args[0], args[1:]
    if rest and rest[0] == "--":
        rest = rest[1:]
    store_path = os.path.join(os.getcwd(), "brv_store.jsonl")
    entries: list[str] = []
    if os.path.exists(store_path):
        with open(store_path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    entry = json.loads(line)
                    if isinstance(entry.get("content"), str):
                        entries.append(entry["content"])
                except Exception:
                    pass
    if cmd == "curate":
        content = " ".join(rest).strip()
        with open(store_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"content": content}) + "\n")
        print(f"Curated. {len(entries) + 1} entries in the context tree.")
    elif cmd == "query":
        terms = [t for t in re.findall(r"[a-z0-9]+", " ".join(rest).lower()) if len(t) > 2]
        scored = []
        for entry in entries:
            text = entry.lower()
            score = sum(1 for term in terms if term in text)
            if score:
                scored.append((score, entry))
        scored.sort(key=lambda pair: -pair[0])
        print("\n".join(entry for _, entry in scored[:5]) or "No matching memories.")
    elif cmd == "status":
        print(f"brv 1.0 (local test stub) — {len(entries)} entries, local mode")
    else:
        print(f"unknown command: {cmd}", file=sys.stderr)
        return 1
    return 0

sys.exit(main())
"##;
    std::fs::write(bin_dir.join("brv_stub.py"), stub_py)?;
    write_brv_launcher(bin_dir, interpreter)?;
    Ok(())
}

/// Platform launcher that puts the stub on PATH (`brv.cmd` on Windows, `brv` script elsewhere).
#[cfg(windows)]
fn write_brv_launcher(bin_dir: &Path, interpreter: &Path) -> Result<()> {
    let launcher = format!(
        "@echo off\r\n\"{}\" \"{}\" %*\r\n",
        interpreter.display(),
        bin_dir.join("brv_stub.py").display()
    );
    std::fs::write(bin_dir.join("brv.cmd"), launcher)?;
    Ok(())
}

#[cfg(not(windows))]
fn write_brv_launcher(bin_dir: &Path, interpreter: &Path) -> Result<()> {
    let launcher = format!(
        "#!/bin/sh\nexec \"{}\" \"{}\" \"$@\"\n",
        interpreter.display(),
        bin_dir.join("brv_stub.py").display()
    );
    let path = bin_dir.join("brv");
    std::fs::write(&path, launcher)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[tokio::test]
async fn e2e_byterover_memory_roundtrip() -> Result<()> {
    let tmp = TempDir::new()?;
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir)?;
    let interpreter = hermes_plugins::runtime::resolve_interpreter(&None)?;
    write_brv_stub(&bin_dir, &interpreter)?;

    // Put the stub CLI on PATH for the child process only.
    let path_env = if cfg!(windows) { ";" } else { ":" };
    let envs = vec![(
        "PATH".to_string(),
        format!(
            "{}{sep}{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default(),
            sep = path_env
        ),
    )];

    let runtime = spawn_memory_plugin("byterover", None, envs, tmp.path(), false).await?;
    assert_eq!(runtime.info().await["provider_name"], "byterover");

    let provider = BridgeMemoryProvider::new(runtime);
    assert!(
        provider.is_available().await?,
        "brv CLI must be resolvable on PATH"
    );

    provider.initialize("e2e-session", tmp.path()).await?;
    let prompt_block = provider.system_prompt_block().await?;
    assert!(
        prompt_block.contains("ByteRover"),
        "prompt block: {prompt_block:?}"
    );

    // Store a memory through the real tool interface (subprocess -> brv curate).
    let curated = provider
        .call_tool(
            "brv_curate",
            &json!({"content": "The deploy pipeline uses canary releases with a ten percent rollout."}),
        )
        .await?;
    let parsed: Value = serde_json::from_str(&curated)
        .with_context(|| format!("brv_curate returned: {curated}"))?;
    assert!(parsed.get("error").is_none(), "brv_curate failed: {parsed}");

    // Search it back (subprocess -> brv query, keyword scoring in the stub store).
    let found = provider
        .call_tool("brv_query", &json!({"query": "deploy pipeline canary"}))
        .await?;
    let parsed: Value =
        serde_json::from_str(&found).with_context(|| format!("brv_query returned: {found}"))?;
    assert!(parsed.get("error").is_none(), "brv_query failed: {parsed}");
    assert!(
        found.contains("canary"),
        "query did not recall the curated memory: {found}"
    );

    // Turn-start prefetch runs a synchronous brv query and formats the context block.
    let recalled = provider
        .prefetch("how does the deploy pipeline work?")
        .await?;
    assert!(
        recalled.starts_with("## ByteRover Context"),
        "prefetch: {recalled:?}"
    );
    assert!(
        recalled.contains("canary"),
        "prefetch did not recall the curated memory: {recalled}"
    );

    provider.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. retaindb — REST client pointed at a local mock of the RetainDB API via
//    RETAINDB_BASE_URL (the plugin's real env-var override). The async write queue
//    (SQLite + background thread) is exercised through sync_turn -> ingest_session.
//    Environment: test-scoped venv tests/data/.venv-plugins (Python + requests).
// ---------------------------------------------------------------------------

/// Minimal in-process mock of the RetainDB REST API (std TCP, one request per connection).
struct MockRetainDb {
    port: u16,
    memories: Arc<Mutex<Vec<String>>>,
    ingests: Arc<AtomicUsize>,
}

impl MockRetainDb {
    fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let memories: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let ingests = Arc::new(AtomicUsize::new(0));
        let accept_memories = memories.clone();
        let accept_ingests = ingests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (memories, ingests) = (accept_memories.clone(), accept_ingests.clone());
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, memories, ingests);
                });
            }
        });
        Ok(Self {
            port,
            memories,
            ingests,
        })
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

fn handle_connection(
    mut stream: TcpStream,
    memories: Arc<Mutex<Vec<String>>>,
    ingests: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream.try_clone()?);

    // Request line + headers.
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        let lower = header.to_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        use std::io::Read;
        reader.read_exact(&mut body)?;
    }

    // "METHOD /path HTTP/1.1" — take the raw path, drop any query string.
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path_owned = parts.next().unwrap_or("").to_string();
    let path_only = path_owned.split('?').next().unwrap_or("").to_string();

    let body_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let (status, payload) = route(method.as_str(), &path_only, &body_json, &memories, &ingests);

    let body_bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    let response = format!(
        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body_bytes.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.write_all(&body_bytes)?;
    Ok(())
}

fn route(
    method: &str,
    path: &str,
    body: &Value,
    memories: &Mutex<Vec<String>>,
    ingests: &AtomicUsize,
) -> (u16, Value) {
    if method == "POST" && (path == "/v1/memory" || path == "/v1/memories") {
        let content = body
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut list = memories.lock().unwrap();
        list.push(content.clone());
        return (
            200,
            json!({"id": format!("mem-{}", list.len()), "status": "accepted", "content": content}),
        );
    }
    if method == "POST" && path == "/v1/memory/search" {
        let query = body
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        let terms: Vec<String> = query
            .split_whitespace()
            .filter(|t| t.len() > 2)
            .map(str::to_string)
            .collect();
        let list = memories.lock().unwrap();
        let results: Vec<Value> = list
            .iter()
            .filter_map(|content| {
                let text = content.to_lowercase();
                let score = terms
                    .iter()
                    .filter(|term| text.contains(term.as_str()))
                    .count();
                (score > 0).then(|| json!({"id": "mem", "content": content, "score": 0.9}))
            })
            .collect();
        return (200, json!({"results": results}));
    }
    if method == "POST" && path == "/v1/context/query" {
        let query = body
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        let terms: Vec<String> = query
            .split_whitespace()
            .filter(|t| t.len() > 2)
            .map(str::to_string)
            .collect();
        let list = memories.lock().unwrap();
        let results: Vec<Value> = list
            .iter()
            .filter_map(|content| {
                let text = content.to_lowercase();
                (terms.iter().any(|term| text.contains(term.as_str())))
                    .then(|| json!({"id": "mem", "content": content, "score": 0.9}))
            })
            .collect();
        return (200, json!({"results": results, "context": ""}));
    }
    if method == "POST" && path.starts_with("/v1/memory/profile/") && path.ends_with("/ask") {
        return (200, json!({"answer": ""}));
    }
    if method == "GET" && path.starts_with("/v1/memory/profile/") {
        let list = memories.lock().unwrap();
        return (
            200,
            json!({"memories": list.iter().map(|c| json!({"content": c})).collect::<Vec<_>>()}),
        );
    }
    if method == "GET" && path.starts_with("/v1/memory/agent/") && path.ends_with("/model") {
        return (200, json!({"memory_count": 0}));
    }
    if method == "POST" && path == "/v1/memory/ingest/session" {
        ingests.fetch_add(1, Ordering::SeqCst);
        return (200, json!({}));
    }
    (
        404,
        json!({"message": format!("mock: no route for {method} {path}")}),
    )
}

/// Interpreter with `requests` + `numpy`: the prebuilt test venv, or a freshly built one.
fn ensure_plugins_venv_python() -> Option<PathBuf> {
    static VENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = VENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let data = data_dir();
    for candidate in [
        data.join(".venv-plugins")
            .join("Scripts")
            .join("python.exe"),
        data.join(".venv-plugins").join("bin").join("python"),
    ] {
        if candidate.is_file() && python_has_packages(&candidate, &["requests", "numpy"]) {
            return Some(candidate);
        }
    }
    // Build on demand: <base python> -m venv + pip install requests numpy.
    // Ignore MSYS/MinGW Python where wheel installs (numpy) fail or emit POSIX venv layouts.
    let mut base_candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("RUSTY_HERMES_PYTHON") {
        base_candidates.push(PathBuf::from(p));
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let py_root = PathBuf::from(local).join("Programs").join("Python");
            for ver in ["Python312", "Python311", "Python313", "Python314"] {
                let p = py_root.join(ver).join("python.exe");
                if p.is_file() {
                    base_candidates.push(p);
                }
            }
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let p = PathBuf::from(profile).join("miniconda3").join("python.exe");
            if p.is_file() {
                base_candidates.push(p);
            }
        }
    }
    base_candidates.push(PathBuf::from("python"));
    base_candidates.push(PathBuf::from("python3"));

    let venv_dir = data.join(".venv-plugins");
    for base in &base_candidates {
        let base_str = base.to_string_lossy().to_ascii_lowercase();
        if base_str.contains("msys64") || base_str.contains("mingw") {
            continue;
        }
        let Ok(out) = std::process::Command::new(base).arg("--version").output() else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        if venv_dir.exists() {
            let _ = std::fs::remove_dir_all(&venv_dir);
        }
        let create = std::process::Command::new(base)
            .args(["-m", "venv"])
            .arg(&venv_dir)
            .status();
        if !create.map(|s| s.success()).unwrap_or(false) {
            continue;
        }
        let Some(venv_python) = [
            venv_dir.join("Scripts").join("python.exe"),
            venv_dir.join("bin").join("python"),
        ]
        .into_iter()
        .find(|candidate| candidate.is_file()) else {
            continue;
        };
        let pip = std::process::Command::new(&venv_python)
            .args(["-m", "pip", "install", "--quiet", "requests", "numpy"])
            .status();
        if pip.map(|s| s.success()).unwrap_or(false)
            && python_has_packages(&venv_python, &["requests", "numpy"])
        {
            return Some(venv_python);
        }
    }
    None
}

fn python_has_packages(python: &Path, packages: &[&str]) -> bool {
    let code = format!("import {}", packages.join(", "));
    std::process::Command::new(python)
        .arg("-c")
        .arg(&code)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

#[tokio::test]
async fn e2e_retaindb_memory_roundtrip() -> Result<()> {
    let interpreter = ensure_plugins_venv_python().context(
        "no Python with `requests` available (tests/data/.venv-plugins missing and venv build failed) — retaindb E2E skipped",
    )?;

    let mock = MockRetainDb::start()?;
    let tmp = TempDir::new()?;

    let envs = vec![
        ("RETAINDB_API_KEY".to_string(), "e2e-test-key".to_string()),
        ("RETAINDB_BASE_URL".to_string(), mock.base_url()),
    ];
    let runtime =
        spawn_memory_plugin("retaindb", Some(&interpreter), envs, tmp.path(), true).await?;
    assert_eq!(runtime.info().await["provider_name"], "retaindb");

    let provider = BridgeMemoryProvider::new(runtime);
    assert!(
        provider.is_available().await?,
        "RETAINDB_API_KEY must be visible to the plugin"
    );

    provider.initialize("e2e-session", tmp.path()).await?;
    let prompt_block = provider.system_prompt_block().await?;
    assert!(
        prompt_block.contains("RetainDB"),
        "prompt block: {prompt_block:?}"
    );

    // Store a memory through the real tool interface (POST /v1/memory on the mock API).
    let remembered = provider
        .call_tool(
            "retaindb_remember",
            &json!({"content": "The deploy pipeline uses canary releases with a ten percent rollout."}),
        )
        .await?;
    let parsed: Value = serde_json::from_str(&remembered)
        .with_context(|| format!("retaindb_remember returned: {remembered}"))?;
    assert!(
        parsed.get("error").is_none(),
        "retaindb_remember failed: {parsed}"
    );

    // Search it back (POST /v1/memory/search on the mock API, real client code path).
    let found = provider
        .call_tool("retaindb_search", &json!({"query": "deploy pipeline"}))
        .await?;
    assert!(
        found.contains("canary"),
        "search did not recall the stored memory: {found}"
    );

    // sync_turn enqueues into the SQLite write queue; the background writer POSTs ingest_session.
    provider
        .sync_turn(
            "user asked about deploys",
            "assistant explained canary releases",
        )
        .await?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        mock.ingests.load(Ordering::SeqCst) >= 1,
        "async write queue never reached the API"
    );

    // The real content must have landed in the mock (not just a request count).
    {
        let stored = mock.memories.lock().unwrap();
        assert!(
            stored.iter().any(|m| m.contains("canary")),
            "mock received no memory containing the stored text: {stored:?}"
        );
    } // drop the guard before the next await point

    provider.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. custom model-provider — profile metadata through the trait API (no live inference).
//    Environment: vendored CPython, upstream `providers` registry via extra_sys_path.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn e2e_custom_model_provider_profile() -> Result<()> {
    let upstream = require_upstream()?;
    let config = ShimConfig::new(data_dir().join("custom"), "model-provider")
        .with_timeouts(HANDSHAKE_HEADROOM, CALL_BUDGET)
        .with_extra_sys_path(upstream);
    let runtime = PluginRuntime::spawn(&config)
        .await
        .context("failed to load real model provider 'custom'")?;

    let info = runtime.info().await;
    assert_eq!(info["kind"], "model-provider");
    assert!(
        !info["profiles"].as_array().unwrap().is_empty(),
        "no profiles registered: {info}"
    );

    // The `capabilities` surface before wrapping (the wrapper takes ownership of the runtime).
    let caps = runtime.capabilities().await?;
    assert_eq!(caps["loaded"], json!(true));
    assert_eq!(caps["kind"], "model-provider");

    let provider = BridgeModelProvider::new(runtime);
    let profile = provider.profile().await?;
    assert_eq!(profile.name, "custom");
    assert!(
        profile.aliases.contains(&"ollama".to_string()),
        "aliases: {:?}",
        profile.aliases
    );
    assert!(
        profile.aliases.contains(&"local".to_string()),
        "aliases: {:?}",
        profile.aliases
    );
    Ok(())
}
