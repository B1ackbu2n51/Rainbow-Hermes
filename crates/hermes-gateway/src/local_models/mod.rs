//! WP-3.2: Local-models management — model registry + HuggingFace download engine + the 18
//! upstream `/api/local-models/*` routes (port of `hermes_cli/web_routers/local_models.py`).
//!
//! Layout:
//! - [`catalog`] — curated catalog (vendored `catalog.json`, verbatim from upstream) with variant
//!   selection, launch planning and the recommendation logic.
//! - [`estimator`] — memory estimator + context-window policy (advisory, like upstream).
//! - [`hardware`] — VRAM/RAM budget probe (best-effort on Windows; documented seams below).
//! - [`hf`] — Hugging Face browse API + ranged-resume download engine.
//! - [`runtime`] — staged-model registry under the profile-aware HERMES_HOME + managed-runtime
//!   lifecycle (spawn/kill of a configured command, persisted pid state).
//! - [`jobs`] — in-memory job records with byte progress, rate/ETA and pause/resume.
//! - [`api`] — the 18 axum route handlers.
//!
//! Design decisions (WP brief):
//! - Storage under `HERMES_HOME/models` (+ `/assets`) with profile-aware home resolution as used
//!   elsewhere in this fork. Upstream's models dir is machine-scoped; per-profile here is a
//!   documented deviation.
//! - The HF base URL is config-overridable (`local_runtime.hf_base_url`, default
//!   `https://huggingface.co`) so tests run against a local mock server and self-hosted mirrors
//!   work; upstream hardcodes huggingface.co.
//! - The managed runtime is the configured command `local_runtime.command` (any OpenAI-compatible
//!   router, e.g. llama.cpp or LM Studio). Lifecycle routes spawn/kill that process with real pid
//!   state under `<models_dir>/.runtime.json`; with no configured command they return the fork's
//!   established German "nicht verfügbar" envelope — never a faked success. `local_runtime.server_url`
//!   points at an externally owned server (probed, never spawned).
//! - Jobs are real records (in-memory, like upstream) driven by tokio workers; pause/resume is
//!   job state + durable partial files in `<models_dir>/.partials`.
//!
//! Documented seams vs. upstream:
//! - No PM package registry for pinned llama.cpp builds: `runtime/install` verifies the configured
//!   command and records a marker (`<models_dir>/.engine.json`) instead of downloading a pinned
//!   archive; `update_available` is always false and tags are config-driven (`local_runtime.tag`).
//! - No supervisor/preset/growth subsystems: `loading`, `placement` and the post-download router
//!   bounce degrade to empty no-ops (the file effects — staged models, assets, config writes — all
//!   happen for real).
//! - Hardware probe is best-effort on Windows (nvidia-smi + GlobalMemoryStatusEx); CUDA allocator
//!   pool probes and engine `--list-devices` fallbacks are not ported.

pub mod api;
pub mod catalog;
pub mod estimator;
pub mod hardware;
pub mod hf;
pub mod jobs;
pub mod runtime;

use std::sync::{Arc, atomic::AtomicBool};

/// Shared state for all `/api/local-models/*` routes (held in `AppState`).
#[derive(Clone)]
pub struct LocalModelsState {
    /// Curated catalog with TTL-gated refresh (packaged JSON is the offline truth).
    pub catalog: Arc<catalog::CatalogStore>,
    /// In-memory job records (upstream `_JOBS`/`_RUNNING`).
    pub jobs: Arc<jobs::JobRegistry>,
    /// One quickstart at a time (upstream `_QUICKSTART_LOCK`) — held for the job's lifetime.
    pub quickstart_running: Arc<AtomicBool>,
}

impl Default for LocalModelsState {
    fn default() -> Self {
        Self {
            catalog: Arc::new(catalog::CatalogStore::new()),
            jobs: Arc::new(jobs::JobRegistry::new()),
            quickstart_running: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl LocalModelsState {
    pub fn new() -> Self {
        Self::default()
    }
}
