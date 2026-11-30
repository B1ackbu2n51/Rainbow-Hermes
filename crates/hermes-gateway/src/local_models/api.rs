//! WP-3.2: The 18 `/api/local-models/*` route handlers — port of upstream
//! `hermes_cli/web_routers/local_models.py`.
//!
//! Every payload carries plain-language, pre-formatted facts the UI shows verbatim (what will this
//! model do ON THIS MACHINE, how big is the download, what is the runtime doing), never raw
//! internals. Long jobs follow the repo's job pattern: start-POST → `{job_id}` → GET poll with
//! byte progress.
//!
//! Documented deviations from upstream (fork conventions + seams):
//! - User-facing error strings and phase details are German; wire keys, status codes and response
//!   shapes stay upstream-compatible.
//! - Profile scoping (`?profile=` on runtime/install, quickstart, activate) resolves the named
//!   profile's State-DB config island; an unknown profile is a 404 (upstream `_config_profile_scope`
//!   semantics). File storage uses the default home for all routes, mirroring upstream where only
//!   those three routes take a profile.
//! - The managed runtime is the configured command `local_runtime.command`; with none set the
//!   lifecycle/install routes fail with the established German "nicht verfügbar" envelope instead
//!   of faking success (see module docs in `mod.rs`).
//! - `loading`/`placement` garnish and the post-download router bounce are no-ops (no supervisor /
//!   preset subsystems in this fork); every file effect — staged models, assets, config writes —
//!   is real.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use hermes_state::StateDb;

use crate::AppState;

use super::LocalModelsState;
use super::catalog::{self, CatalogEntry, QuantVariant};
use super::estimator::HardwareBudget;
use super::hardware;
use super::hf::{self, HfClient, PlanRow};
use super::jobs::{JobBody, JobPaused};
use super::runtime;

// ── request bodies (upstream pydantic models) ────────────────────────────────────────

#[derive(Deserialize)]
pub struct RuntimeInstallBody {
    /// None/auto → detect.
    backend: Option<String>,
}

#[derive(Deserialize)]
pub struct ModelDownloadBody {
    model_id: String,
}

#[derive(Deserialize)]
pub struct JobIdBody {
    job_id: String,
}

#[derive(Deserialize)]
pub struct QuickstartBody {
    /// Default: the catalog's recommended entry.
    model_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ServerActionBody {
    /// "stop" | "start".
    action: String,
}

#[derive(Deserialize)]
pub struct ModelEjectBody {
    model_id: String,
}

#[derive(Deserialize)]
pub struct ModelActivateBody {
    /// Exact variant id (a staged .gguf stem).
    model_id: String,
}

#[derive(Deserialize)]
pub struct BrowsedDownloadBody {
    repo: String,
    /// One GGUF, or every part of a split, in order.
    paths: Vec<String>,
}

#[derive(Deserialize)]
pub struct SideloadBody {
    /// Absolute path to a .gguf on this machine.
    path: String,
}

#[derive(Deserialize)]
pub struct ProfileQuery {
    profile: Option<String>,
}

fn default_limit() -> usize {
    20
}

#[derive(Deserialize)]
pub struct SearchQuery {
    q: String,
    #[serde(default = "default_limit")]
    limit: usize,
}

#[derive(Deserialize)]
pub struct RepoQuery {
    repo: String,
}

// ── error + config plumbing (fork conventions; cf. audio_api) ────────────────────────

type ApiError = (StatusCode, String);

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "ok": false, "error": msg.into() }))).into_response()
}

/// Read-only flat config for a profile island; `None`/`"default"` → main DB. Unknown named
/// profiles are an error (upstream `_config_profile_scope`).
fn read_configs(
    state: &AppState,
    profile: Option<&str>,
) -> Result<HashMap<String, String>, String> {
    let name = profile
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"));
    match name {
        Some(n) => {
            let path = StateDb::profile_db_path(n);
            if !path.exists() {
                return Err(format!("Profil '{n}' nicht gefunden"));
            }
            StateDb::open(&path)
                .map(|db| db.get_all_configs().unwrap_or_default())
                .map_err(|e| e.to_string())
        }
        None => Ok(state.db.get_all_configs().unwrap_or_default()),
    }
}

/// Write one flat config key into the requested profile island (upstream `_set_runtime_enabled` /
/// model-assignment writes).
fn set_scoped_config(
    state: &AppState,
    profile: Option<&str>,
    key: &str,
    value: &str,
) -> Result<(), ApiError> {
    let name = profile
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("default"));
    match name {
        Some(n) => {
            let path = StateDb::profile_db_path(n);
            if !path.exists() {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("Profil '{n}' nicht gefunden"),
                ));
            }
            let db = StateDb::open(&path)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            db.set_config(key, value)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
                .map(drop)
        }
        None => state
            .db
            .set_config(key, value)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            .map(drop),
    }
}

fn config_flag(configs: &HashMap<String, String>, key: &str, default: bool) -> bool {
    match configs.get(key) {
        Some(v) => matches!(
            v.trim().to_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        None => default,
    }
}

fn config_str(configs: &HashMap<String, String>, key: &str, default: &str) -> String {
    configs
        .get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .unwrap_or(default)
        .to_string()
}

/// The `local_runtime.*` section of the flat config (upstream `_runtime_section`).
fn runtime_section(configs: &HashMap<String, String>) -> HashMap<String, String> {
    const PREFIX: &str = "local_runtime.";
    configs
        .iter()
        .filter(|(k, _)| k.starts_with(PREFIX))
        .map(|(k, v)| (k[PREFIX.len()..].to_string(), v.clone()))
        .collect()
}

fn hf_client(configs: &HashMap<String, String>) -> HfClient {
    let base = config_str(
        &runtime_section(configs),
        "hf_base_url",
        hf::DEFAULT_HF_BASE_URL,
    );
    HfClient::new(&base)
}

/// The pinned engine tag (fork seam: no PM package registry — the tag is informational and
/// config-driven, `local_runtime.tag`).
fn pinned_tag(configs: &HashMap<String, String>) -> String {
    config_str(&runtime_section(configs), "tag", "b0")
}

/// Upstream `binaries.resolve_backend` (fork seam: no PM availability check — every known backend
/// resolves; auto prefers nvidia → cuda, macOS → metal, else vulkan).
fn resolve_backend(requested: Option<&str>) -> Result<String, ApiError> {
    const KNOWN: [&str; 5] = ["cuda", "vulkan", "metal", "hip", "cpu"];
    let requested = requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_lowercase();
    if requested == "auto" {
        if hardware::cached_nvidia_gpu_query(None).is_some() {
            return Ok("cuda".into());
        }
        #[cfg(target_os = "macos")]
        {
            return Ok("metal".into());
        }
        #[cfg(not(target_os = "macos"))]
        {
            return Ok("vulkan".into());
        }
    }
    if KNOWN.contains(&requested.as_str()) {
        Ok(requested)
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            format!("unknown backend {requested}"),
        ))
    }
}

/// The installed engine as (tag, backend): the install marker written by the runtime-install job,
/// or a configured command that exists on disk.
fn installed_engine(configs: &HashMap<String, String>) -> Option<(String, String)> {
    let marker = runtime::home_dir(None).join("models").join(".engine.json");
    if let Ok(text) = std::fs::read_to_string(&marker)
        && let Ok(v) = serde_json::from_str::<Value>(&text)
    {
        return Some((
            v.get("tag")
                .and_then(|t| t.as_str())
                .unwrap_or("b0")
                .to_string(),
            v.get("backend")
                .and_then(|t| t.as_str())
                .unwrap_or("auto")
                .to_string(),
        ));
    }
    if let Some((program, _)) = runtime::configured_command(configs)
        && Path::new(&program).exists()
    {
        return Some((pinned_tag(configs), "auto".into()));
    }
    None
}

fn parse_build(tag: &str) -> i64 {
    tag.trim_start_matches('b').parse().unwrap_or(0)
}

/// Upstream `_engine_too_old`: the entry needs a newer llama.cpp than what is installed/pinned.
fn engine_too_old(min_engine: &str, configs: &HashMap<String, String>) -> bool {
    if min_engine.is_empty() {
        return false;
    }
    let tag = installed_engine(configs)
        .map(|(t, _)| t)
        .unwrap_or_else(|| pinned_tag(configs));
    parse_build(&tag) < parse_build(min_engine)
}

/// Upstream `_active_llamacpp_model_id`: the active main model when it is one of ours.
fn active_llamacpp_model_id(configs: &HashMap<String, String>) -> Option<String> {
    const PROVIDERS: [&str; 3] = ["llamacpp", "llama.cpp", "llama-cpp"];
    let provider = configs
        .get("model.provider")
        .map(|v| v.trim().to_lowercase())
        .unwrap_or_default();
    if !PROVIDERS.contains(&provider.as_str()) {
        return None;
    }
    configs
        .get("model")
        .or_else(|| configs.get("model.default"))
        .or_else(|| configs.get("model.name"))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Make `model_id` the main model via the same config keys /api/model/set writes (upstream
/// `_assign_default`).
fn assign_default(state: &AppState, profile: Option<&str>, model_id: &str) -> Result<(), ApiError> {
    set_scoped_config(state, profile, "model.provider", "llamacpp")?;
    set_scoped_config(state, profile, "model.default", model_id)?;
    set_scoped_config(state, profile, "model", model_id)?;
    Ok(())
}

// ── download plans (upstream `_download_plan` / `_installed`) ────────────────────────

fn partials_dir(profile: Option<&str>) -> PathBuf {
    runtime::models_dir(profile).join(".partials")
}

/// Everything a variant needs: split parts + mmproj/draft/MTP head assets (upstream `_download_plan`).
fn download_plan(client: &HfClient, entry: &CatalogEntry, variant: &QuantVariant) -> Vec<PlanRow> {
    let mut plan = Vec::new();
    for a in &variant.files {
        plan.push(PlanRow {
            url: client.resolve_url(&entry.repo, &a.path, &a.revision),
            dest: runtime::models_dir(None).join(a.local_name()),
            size_bytes: a.size_bytes,
        });
    }
    for a in [
        entry.mmproj.as_ref(),
        entry.draft.as_ref(),
        entry.mtp_head.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        let repo = a.repo.clone().unwrap_or_else(|| entry.repo.clone());
        plan.push(PlanRow {
            url: client.resolve_url(&repo, &a.path, &a.revision),
            dest: runtime::assets_dir(None).join(a.local_name()),
            size_bytes: a.size_bytes,
        });
    }
    plan
}

/// Every file the variant needs is on disk; the draft is optional (upstream `_installed`).
fn installed_variant(entry: &CatalogEntry, variant: &QuantVariant) -> bool {
    let model_names: HashSet<String> = variant.files.iter().map(|f| f.local_name()).collect();
    entry.install_files(variant).iter().all(|f| {
        let dir = if model_names.contains(&f.local_name()) {
            runtime::models_dir(None)
        } else {
            runtime::assets_dir(None)
        };
        dir.join(f.local_name()).is_file()
    })
}

// ── worker plumbing: pause-aware job bodies ───────────────────────────────────────────

/// Worker control-flow outcome. `Paused` is a signal, not an error (upstream `DownloadPaused`).
enum WorkerError {
    Paused,
    Failed(String),
}

impl From<JobPaused> for WorkerError {
    fn from(_: JobPaused) -> Self {
        Self::Paused
    }
}

fn download_error(e: hf::HfDownloadError) -> WorkerError {
    match e {
        hf::HfDownloadError::Paused => WorkerError::Paused,
        other => WorkerError::Failed(other.to_string()),
    }
}

/// Publish the terminal job state (upstream `_spawn_job` finally-branch semantics: every outcome
/// sets `job["status"]`; non-pause outcomes release the running entry, pauses keep it so a resume
/// can clear the flag).
fn settle(lm: &LocalModelsState, job_id: &str, result: Result<String, WorkerError>) {
    match result {
        Ok(detail) => match lm.jobs.finish(job_id, &detail) {
            // A pause that won the race at the last step reads as paused (upstream except branch).
            Err(JobPaused) => lm.jobs.set_paused(job_id),
            Ok(()) => lm.jobs.release(job_id),
        },
        Err(WorkerError::Paused) => lm.jobs.set_paused(job_id),
        Err(WorkerError::Failed(msg)) => {
            lm.jobs.fail(job_id, msg);
            lm.jobs.release(job_id);
        }
    }
}

fn progress_hook<'a>(lm: &'a LocalModelsState, job_id: &'a str) -> impl FnMut(u64, u64) + 'a {
    move |done, total| lm.jobs.progress(job_id, done, (total > 0).then_some(total))
}

/// The downloader counts completed files and every part of this plan. A catalog entry's draft
/// downloads last and only speeds generation up, so a draft that fails costs the model nothing
/// (upstream `_run_download_plan`).
async fn run_download_plan(
    state: &AppState,
    profile: Option<&str>,
    job_id: &str,
    plan: Vec<PlanRow>,
    label: &str,
    draft_dest: Option<PathBuf>,
) -> Result<(), WorkerError> {
    let lm = &state.local_models;
    let configs = read_configs(state, profile).map_err(WorkerError::Failed)?;
    let client = hf_client(&configs);
    let pause = lm
        .jobs
        .pause_flag(job_id)
        .unwrap_or_else(|| Arc::new(std::sync::atomic::AtomicBool::new(false)));

    let required: Vec<PlanRow> = plan
        .iter()
        .filter(|r| Some(r.dest.clone()) != draft_dest)
        .cloned()
        .collect();
    lm.jobs
        .step(job_id, "downloading", &format!("Lade {label} herunter"))?;
    let mut hook = progress_hook(lm, job_id);
    hf::download_rows(
        client.inner(),
        &required,
        &partials_dir(profile),
        &pause,
        &mut hook,
    )
    .await
    .map_err(download_error)?;

    if let Some(d) = draft_dest {
        let optional: Vec<PlanRow> = plan.iter().filter(|r| r.dest == d).cloned().collect();
        if !optional.is_empty() {
            // Upstream resets the counters before the optional phase.
            lm.jobs.progress(job_id, 0, None);
            lm.jobs.step(
                job_id,
                "downloading",
                "Lade das Draft-Modell nach, das die Generierung beschleunigt",
            )?;
            let mut hook2 = progress_hook(lm, job_id);
            match hf::download_rows(
                client.inner(),
                &optional,
                &partials_dir(profile),
                &pause,
                &mut hook2,
            )
            .await
            {
                Ok(()) => {}
                Err(hf::HfDownloadError::Paused) => return Err(WorkerError::Paused),
                // A failure leaves the model running without it (upstream `_download_optional`).
                Err(e) => tracing::warn!("optional download failed; continuing without it: {e}"),
            }
        }
    }
    Ok(())
}

/// The install leg shared by runtime/install and quickstart (upstream `_install_engine_job`):
/// verify the configured command exists, then record the engine marker. `profile` scopes the
/// config read; the engine marker itself is host-wide (file storage uses the default home).
async fn install_runtime_core(
    state: &AppState,
    job_id: &str,
    backend: &str,
    profile: Option<&str>,
) -> Result<String, WorkerError> {
    let lm = &state.local_models;
    lm.jobs.step(
        job_id,
        "installing-runtime",
        "Bereite die gepinnte lokale Engine vor",
    )?;
    let configs = read_configs(state, profile).map_err(WorkerError::Failed)?;
    let (program, _args) = runtime::configured_command(&configs)
        .ok_or_else(|| WorkerError::Failed(runtime::unavailable_error("Die lokale Laufzeit")))?;
    if !Path::new(&program).exists() {
        return Err(WorkerError::Failed(format!(
            "Runtime-Binary nicht gefunden: {program}"
        )));
    }
    // Real registry effect: record the installed engine (upstream PM package state).
    let tag = pinned_tag(&configs);
    let marker = runtime::home_dir(None).join("models").join(".engine.json");
    if let Some(parent) = marker.parent() {
        std::fs::create_dir_all(parent).map_err(|e| WorkerError::Failed(e.to_string()))?;
    }
    let doc = json!({ "tag": tag, "backend": backend });
    std::fs::write(
        &marker,
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
    )
    .map_err(|e| WorkerError::Failed(e.to_string()))?;
    Ok(format!("llama.cpp {tag} bereit ({backend})"))
}

// ── job workers (one tokio task per job, like upstream threads) ───────────────────────

async fn run_model_download_worker(
    state: Arc<AppState>,
    job_id: String,
    plan: Vec<PlanRow>,
    label: String,
    entry: Option<CatalogEntry>,
) {
    let result = async {
        let draft_dest = entry
            .as_ref()
            .and_then(|e| e.draft.as_ref())
            .map(|d| runtime::assets_dir(None).join(d.local_name()));
        run_download_plan(&state, None, &job_id, plan, &label, draft_dest).await?;
        Ok(format!("{label} bereit"))
    }
    .await;
    settle(&state.local_models, &job_id, result);
}

/// Upstream `_quickstart_target`: resolve an explicit model or the machine's automatic
/// recommendation.
fn quickstart_target(
    entries: &[CatalogEntry],
    model_id: Option<&str>,
    budget: &HardwareBudget,
    configs: &HashMap<String, String>,
) -> Result<(CatalogEntry, QuantVariant), ApiError> {
    let candidates: Vec<CatalogEntry> = match model_id {
        Some(id) => vec![entry_or_404(entries, id)?],
        None => {
            let backend = config_str(&runtime_section(configs), "backend", "auto");
            // Engine-gated entries can't be the recommendation either (upstream `_eligible_entries`).
            let eligible: Vec<CatalogEntry> = entries
                .iter()
                .filter(|e| !engine_too_old(&e.min_engine, configs))
                .cloned()
                .collect();
            let (rec_entry, _reason) = catalog::recommended_entry(budget, &eligible, &backend).ok_or_else(|| {
                (
                    StatusCode::CONFLICT,
                    "Keine automatische Empfehlung für diese Maschine — öffne Lokale Modelle zum Durchsuchen oder wähle ein Modell explizit aus".to_string(),
                )
            })?;
            let rec_id = rec_entry.id.clone();
            let mut c = vec![rec_entry];
            c.extend(
                entries
                    .iter()
                    .filter(|e| e.id != rec_id && e.recommend)
                    .cloned(),
            );
            c
        }
    };
    for candidate in &candidates {
        if let Some(choice) = catalog::select_variant(candidate, budget)
            && !engine_too_old(&candidate.min_engine, configs)
        {
            return Ok((candidate.clone(), choice.variant));
        }
    }
    Err((
        StatusCode::CONFLICT,
        "Kein Katalogmodell passt auf diese Maschine — öffne Lokale Modelle und suche nach einem kleineren Build".to_string(),
    ))
}

fn entry_or_404(entries: &[CatalogEntry], model_id: &str) -> Result<CatalogEntry, ApiError> {
    entries
        .iter()
        .find(|e| e.id == model_id)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Unbekanntes Modell {model_id}"),
            )
        })
}

async fn run_quickstart_worker(
    state: Arc<AppState>,
    profile: Option<String>,
    job_id: String,
    model_id: Option<String>,
    backend: String,
) {
    let lm = &state.local_models;
    let result = async {
        // Preflight already validated the target; re-resolve inside the job (upstream `_run`).
        let configs0 = read_configs(&state, profile.as_deref()).map_err(WorkerError::Failed)?;
        let entries = state.local_models.catalog.get();
        let budget = hardware::probe_budget(true);
        let mut entry_variant =
            quickstart_target(&entries, model_id.as_deref(), &budget, &configs0)
                .map_err(|e| WorkerError::Failed(e.1))?;

        if installed_engine(&configs0).is_none() {
            // Install leg (same code as the individual route), then re-price before any bytes are
            // committed (upstream `_repriced_quickstart`).
            install_runtime_core(&state, &job_id, &backend, profile.as_deref()).await?;
            let configs1 = read_configs(&state, profile.as_deref()).map_err(WorkerError::Failed)?;
            let entries1 = state.local_models.catalog.get();
            let budget1 = hardware::probe_budget(true);
            let repicked = quickstart_target(&entries1, model_id.as_deref(), &budget1, &configs1)
                .map_err(|e| WorkerError::Failed(e.1))?;
            if repicked.1.model_id() != entry_variant.1.model_id() {
                lm.jobs.update_target(
                    &job_id,
                    &repicked.0.display_name,
                    Some(repicked.0.id.clone()),
                );
            }
            entry_variant = repicked;
        }

        // Download leg: each phase has its own complete download plan (upstream comment).
        let configs2 = read_configs(&state, profile.as_deref()).map_err(WorkerError::Failed)?;
        let client = hf_client(&configs2);
        let plan = download_plan(&client, &entry_variant.0, &entry_variant.1);
        if plan.iter().any(|r| !r.dest.is_file()) {
            // Resume within a phase retains counters until the downloader reports durable bytes.
            if lm.jobs.phase_of(&job_id).as_deref() != Some("downloading") {
                lm.jobs.progress(&job_id, 0, None);
            }
            let draft_dest = entry_variant
                .0
                .draft
                .as_ref()
                .map(|d| runtime::assets_dir(None).join(d.local_name()));
            run_download_plan(
                &state,
                profile.as_deref(),
                &job_id,
                plan,
                &entry_variant.0.display_name,
                draft_dest,
            )
            .await?;
        }

        // Server leg + default assignment (profile-scoped config writes, upstream `_run` tail).
        lm.jobs
            .step(&job_id, "starting-server", "Starte den lokalen Server")?;
        let configs3 = read_configs(&state, profile.as_deref()).map_err(WorkerError::Failed)?;
        set_scoped_config(&state, profile.as_deref(), "local_runtime.enabled", "true")
            .map_err(|e| WorkerError::Failed(e.1))?;
        runtime::start_runtime(None, &configs3)
            .await
            .map_err(WorkerError::Failed)?;
        let default_id = entry_variant.1.model_id();
        assign_default(&state, profile.as_deref(), &default_id)
            .map_err(|e| WorkerError::Failed(e.1))?;
        Ok(format!(
            "{} ist bereit — neue Chats verwenden es",
            entry_variant.0.display_name
        ))
    }
    .await;

    settle(lm, &job_id, result);
    // Upstream `on_exit`: the quickstart lock is released for every terminal outcome (not pauses).
    if !lm.jobs.is_paused(&job_id) {
        lm.quickstart_running.store(false, Ordering::Relaxed);
    }
}

async fn run_activate_worker(
    state: Arc<AppState>,
    profile: Option<String>,
    job_id: String,
    model_id: String,
) {
    let result = async {
        let lm = &state.local_models;
        // Upstream `_ensure_server`: the job's config island (the server itself is host-wide).
        lm.jobs
            .step(&job_id, "starting-server", "Starte den lokalen Server")?;
        let configs = read_configs(&state, profile.as_deref()).map_err(WorkerError::Failed)?;
        runtime::start_runtime(None, &configs)
            .await
            .map_err(WorkerError::Failed)?;
        // Profile-scoped: "my default model" is a config write for the named profile.
        lm.jobs.step(
            &job_id,
            "setting-default",
            "Mache es zu deinem Standardmodell",
        )?;
        set_scoped_config(&state, profile.as_deref(), "local_runtime.enabled", "true")
            .map_err(|e| WorkerError::Failed(e.1))?;
        assign_default(&state, profile.as_deref(), &model_id)
            .map_err(|e| WorkerError::Failed(e.1))?;
        Ok(format!("{model_id} ist der Standard für neue Chats"))
    }
    .await;
    settle(&state.local_models, &job_id, result);
}

/// Re-dispatch a resumed job's worker from its stored body (upstream resume re-runs the same closure).
fn spawn_resumed(state: Arc<AppState>, job_id: String, body: JobBody) {
    match body {
        JobBody::RuntimeInstall { backend, profile } => {
            tokio::spawn(run_runtime_install_worker_with_profile(
                state, job_id, backend, profile,
            ));
        }
        JobBody::ModelDownload {
            plan,
            label,
            entry_id,
        } => {
            let entries = state.local_models.catalog.get();
            let entry = entry_id.and_then(|id| entries.iter().find(|e| e.id == id).cloned());
            tokio::spawn(run_model_download_worker(state, job_id, plan, label, entry));
        }
        JobBody::Quickstart {
            model_id,
            backend,
            profile,
        } => {
            tokio::spawn(run_quickstart_worker(
                state, profile, job_id, model_id, backend,
            ));
        }
    }
}

/// Runtime-install worker with an explicit profile scope (POST + resume paths share it).
async fn run_runtime_install_worker_with_profile(
    state: Arc<AppState>,
    job_id: String,
    backend: String,
    profile: Option<String>,
) {
    // The install itself is host-wide (the engine binary); the profile only scopes config reads.
    let result = install_runtime_core(&state, &job_id, &backend, profile.as_deref()).await;
    settle(&state.local_models, &job_id, result);
}

// ── route handlers: status / hardware / catalog ───────────────────────────────────────

/// Cheap, immediate: config state + installed runtime + staged models + supervisor state (GPU
/// facts live in /hardware). Upstream `local_models_status`.
pub async fn status_handler(State(state): State<AppState>) -> Response {
    let configs = read_configs(&state, None).unwrap_or_default(); // `_load_config`: never 500
    let section = runtime_section(&configs);
    let enabled = config_flag(&section, "enabled", false);

    let engine = installed_engine(&configs);
    let runtime_backend = engine.as_ref().map(|(_, b)| b.clone());
    let configured_tag = pinned_tag(&configs);
    let tag = engine
        .as_ref()
        .map(|(t, _)| t.clone())
        .unwrap_or_else(|| configured_tag.clone());

    // Resident models from the live router ({} when down): validate probe URL against SSRF first.
    let server_base_url = runtime::endpoint_for_status(None, &configs);
    let allow_private = config_flag(&configs, "security.allow_private_urls", true);
    let mut loaded: HashMap<String, String> = HashMap::new();
    if let Some(base) = &server_base_url
        && crate::custom_endpoints::validate_probe_url_dns(base, allow_private)
            .await
            .is_ok()
    {
        static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        let client = CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(3))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default()
        });
        if let Ok((l, _)) = runtime::loaded_models(client, base).await {
            loaded = l;
        }
    }

    let mdir = runtime::models_dir(None);
    let models: Vec<Value> = if mdir.is_dir() {
        runtime::staged_models(None)
            .into_iter()
            .map(|p| runtime::staged_row(&p))
            .collect()
    } else {
        vec![]
    };

    Json(json!({
        "enabled": enabled,
        "tag": tag,
        "configured_tag": configured_tag,
        // Fork seam: no PM package registry → nothing to update.
        "update_available": false,
        "runtime_installed": engine.is_some(),
        "runtime_backend": runtime_backend,
        "server_running": server_base_url.is_some(),
        "server_base_url": server_base_url,
        "active_model_id": active_llamacpp_model_id(&configs),
        "loaded_models": loaded,
        // Fork seam: no SSE load progress (the chat's loading bar polls this upstream).
        "loading": json!({}),
        // Fork seam: no preset decisions.
        "placement": json!({}),
        "models": models,
        "models_dir": mdir.to_string_lossy().to_string(),
    }))
    .into_response()
}

/// The budget as plain facts, polled by the pane and statusbar (upstream `local_models_hardware`).
pub async fn hardware_handler() -> Response {
    let budget = hardware::probe_budget(false);
    let (ram_total, ram_avail) = hardware::ram_bytes();
    let mut out = json!({
        "uma": budget.uma,
        "vram_total_bytes": budget.total_device_bytes,
        "vram_usable_bytes": budget.usable_vram_bytes,
        "ram_total_bytes": ram_total,
        "ram_available_bytes": ram_avail,
        "vram_label": runtime::human_gb(budget.total_device_bytes as f64),
        "gpu_name": Value::Null,
        "gpu_util_percent": Value::Null,
        "vram_used_bytes": Value::Null,
    });
    // NVIDIA-only garnish; other vendors degrade to nulls and the UI hides those readouts.
    if let Some(q) = hardware::cached_nvidia_gpu_query(None) {
        out["gpu_name"] = json!(q.gpu_name);
        out["gpu_util_percent"] = json!(q.gpu_util_percent);
        out["vram_used_bytes"] = json!(q.used_bytes);
    }
    Json(out).into_response()
}

/// Upstream `_QUANT_REASONS` (German per fork convention).
const QUANT_REASON_BEST_LARGE_WINDOW: &str = "Empfohlener Build ({quant}) — die Quant-Klasse, für die diese Engine optimiert ist; läuft vollständig auf deiner GPU mit großem Kontextfenster";
const QUANT_REASON_BEST_FITS: &str = "Empfohlener Build ({quant}) — die Quant-Klasse, für die diese Engine optimiert ist; läuft vollständig auf deiner GPU";
const QUANT_REASON_COMPACT: &str = "Kompakter Build, passend für diese Maschine ({quant}) — größer als der GPU-Speicher, läuft langsamer";

/// Upstream `_catalog_row`: every entry answers up front — how big is the download, will it fit,
/// what context/speed shape will I get. No entry is hidden; unaffordable models show WHY.
fn catalog_row(
    entry: &CatalogEntry,
    budget: &HardwareBudget,
    recommended_id: Option<&str>,
    recommended_reason: Option<&str>,
    staged_ids: &HashSet<String>,
    configs: &HashMap<String, String>,
) -> Value {
    let choice = catalog::select_variant(entry, budget);
    // Any variant of this family on disk counts as downloaded.
    let dl = entry
        .variants
        .iter()
        .find(|v| staged_ids.contains(&v.model_id()) && installed_variant(entry, v));

    let is_recommended = Some(entry.id.as_str()) == recommended_id;
    let mut row = json!({
        "id": entry.id,
        "display_name": entry.display_name,
        "description": entry.description,
        "native_context": entry.n_ctx_train,
        "native_context_label": runtime::k_label(entry.n_ctx_train as u64),
        "recommended": is_recommended,
        "recommended_reason": if is_recommended { recommended_reason } else { None },
        "downloaded": dl.is_some(),
        "downloaded_model_id": dl.as_ref().map(|v| v.model_id()),
        "downloaded_quant": dl.as_ref().map(|v| v.quant.clone()),
        "mtp": entry.mtp_capable(),
        "vision": entry.mmproj.is_some(),
        // Day-0 architectures need the llama.cpp release where their support landed.
        "needs_engine": engine_too_old(&entry.min_engine, configs),
        "min_engine": if entry.min_engine.is_empty() { None } else { Some(entry.min_engine.clone()) },
    });

    let Some(choice) = choice else {
        let Some(smallest) = entry.variants.iter().min_by_key(|v| v.size_bytes()) else {
            row["fits"] = json!(false);
            row["size_bytes"] = json!(0);
            row["size_label"] = json!("0 GB");
            row["fit_summary"] = json!("Keine GGUF-Varianten im Katalog hinterlegt");
            row["fit_detail"] = json!("Dieser Katalog-Eintrag enthält derzeit keine herunterladbare Variante.");
            return row;
        };
        let smallest_total = entry.download_bytes(smallest);
        row["fits"] = json!(false);
        row["size_bytes"] = json!(smallest_total);
        row["size_label"] = json!(runtime::human_gb(smallest_total as f64));
        row["fit_summary"] = json!("Braucht mehr Speicher, als diese Maschine hat");
        row["fit_detail"] = json!(format!(
            "selbst der kompakteste Build ({} , {}) überschreitet GPU- + Systemspeicher",
            smallest.quant,
            runtime::human_gb(smallest_total as f64)
        ));
        return row;
    };

    let variant = &choice.variant;
    let decision = entry.launch_plan(variant, budget).decision;
    let download_total = entry.download_bytes(variant);
    let quant_reason = match choice.reason_key {
        "best-large-window" => QUANT_REASON_BEST_LARGE_WINDOW.replace("{quant}", &variant.quant),
        "best-fits" => QUANT_REASON_BEST_FITS.replace("{quant}", &variant.quant),
        _ => QUANT_REASON_COMPACT.replace("{quant}", &variant.quant),
    };

    row["fits"] = json!(true);
    row["model_id"] = json!(variant.model_id());
    row["quant"] = json!(variant.quant);
    row["quant_validated"] = json!(variant.validated);
    row["size_bytes"] = json!(download_total);
    row["size_label"] = json!(runtime::human_gb(download_total as f64));
    row["variant_count"] = json!(entry.variants.len());
    row["quant_reason"] = json!(quant_reason);

    let Ok(decision) = decision else {
        // PhysicsRefusal: the quant reason already explains why.
        row["fit_summary"] = json!(row["quant_reason"].clone());
        return row;
    };

    row["start_window"] = json!(decision.window);
    row["start_window_label"] = json!(runtime::k_label(decision.window as u64));
    row["spilled"] = json!(decision.spilled());
    let shape = if decision.window >= entry.n_ctx_train {
        format!(
            "läuft mit vollem {}-Kontext",
            runtime::k_label(entry.n_ctx_train as u64)
        )
    } else {
        format!(
            "startet bei {} und wächst beim Nutzen Richtung {}",
            runtime::k_label(decision.window as u64),
            runtime::k_label(entry.n_ctx_train as u64)
        )
    };
    row["fit_summary"] = json!(
        shape
            + if decision.spilled() {
                " (größer als dein GPU-Speicher — läuft langsamer)"
            } else {
                ""
            }
    );
    row
}

/// Every entry priced for THIS machine before download (upstream `local_models_catalog`).
pub async fn catalog_handler(State(state): State<AppState>) -> Response {
    let lm = &state.local_models;
    // Serve the in-memory catalog; a TTL-gated background refresh lands new entries next call.
    lm.catalog.refresh_soon();

    let configs = read_configs(&state, None).unwrap_or_default();
    // Planning budget: machine capacity, not live-free VRAM (upstream comment).
    let budget = hardware::probe_budget(true);
    let backend = config_str(&runtime_section(&configs), "backend", "auto");

    // Engine-gated entries can't be the recommendation either (upstream `_eligible_entries`).
    let entries = lm.catalog.get();
    let eligible: Vec<CatalogEntry> = entries
        .iter()
        .filter(|e| !engine_too_old(&e.min_engine, &configs))
        .cloned()
        .collect();
    let recommended = catalog::recommended_entry(&budget, &eligible, &backend);
    let (recommended_id, recommended_reason) = match &recommended {
        Some((entry, reason)) => (Some(entry.id.clone()), Some(reason.clone())),
        None => (None, None),
    };

    // Completeness-checked staging — a mid-download model never reads as downloaded.
    let staged_ids = runtime::staged_model_ids(None);
    let models: Vec<Value> = entries
        .iter()
        .map(|e| {
            catalog_row(
                e,
                &budget,
                recommended_id.as_deref(),
                recommended_reason.as_deref(),
                &staged_ids,
                &configs,
            )
        })
        .collect();
    Json(json!({ "models": models })).into_response()
}

// ── route handlers: runtime install / downloads ───────────────────────────────────────

/// Install the pinned local engine (job) — upstream `local_models_runtime_install`.
pub async fn runtime_install_handler(
    State(state): State<AppState>,
    Query(q): Query<ProfileQuery>,
    Json(body): Json<RuntimeInstallBody>,
) -> Response {
    let backend = match resolve_backend(body.backend.as_deref()) {
        Ok(b) => b,
        Err(e) => return err(e.0, e.1),
    };
    let configs = read_configs(&state, None).unwrap_or_default();
    let tag = pinned_tag(&configs);

    let lm = &state.local_models;
    let job_id = lm.jobs.create(
        "runtime-install",
        &format!("llama.cpp {tag} ({backend})"),
        None,
    );
    lm.jobs.mark_resumable(&job_id);
    lm.jobs.store_body(
        &job_id,
        JobBody::RuntimeInstall {
            backend: backend.clone(),
            profile: q.profile.clone(),
        },
    );

    let state_arc = Arc::new(state.clone());
    tokio::spawn(run_runtime_install_worker_with_profile(
        Arc::clone(&state_arc),
        job_id.clone(),
        backend.clone(),
        q.profile,
    ));
    Json(json!({ "job_id": job_id, "backend": backend, "tag": tag })).into_response()
}

/// Upstream `_download_target`: a family id (this machine's selected variant) or an exact variant.
fn download_target(
    entries: &[CatalogEntry],
    model_id: &str,
    configs: &HashMap<String, String>,
) -> Result<(CatalogEntry, QuantVariant), ApiError> {
    if let Some(entry) = entries.iter().find(|e| e.id == model_id).cloned() {
        if engine_too_old(&entry.min_engine, configs) {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "{} benötigt llama.cpp {} oder neuer — aktualisiere zuerst die Engine",
                    entry.display_name, entry.min_engine
                ),
            ));
        }
        let budget = hardware::probe_budget(true);
        match catalog::select_variant(&entry, &budget) {
            Some(choice) => Ok((entry, choice.variant)),
            None => Err((
                StatusCode::CONFLICT,
                format!("Keine Variante von {} passt auf diese Maschine", entry.id),
            )),
        }
    } else if let Some((entry, variant)) = catalog::find_entry_for_model(entries, model_id) {
        Ok((entry, variant))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            format!("Unbekanntes Modell {model_id}"),
        ))
    }
}

/// Download a catalog model (job with byte progress) — upstream `local_models_download`.
pub async fn download_handler(
    State(state): State<AppState>,
    Json(body): Json<ModelDownloadBody>,
) -> Response {
    let configs = read_configs(&state, None).unwrap_or_default();
    let entries = state.local_models.catalog.get();
    let (entry, variant) = match download_target(&entries, &body.model_id, &configs) {
        Ok(t) => t,
        Err(e) => return err(e.0, e.1),
    };

    let client = hf_client(&configs);
    let plan = download_plan(&client, &entry, &variant);
    if !plan.is_empty() && plan.iter().all(|r| r.dest.is_file()) {
        return Json(json!({ "job_id": Value::Null, "already_downloaded": true, "model_id": variant.model_id() })).into_response();
    }

    let lm = &state.local_models;
    let job_id = lm.jobs.create(
        "model-download",
        &format!("{} ({})", entry.display_name, variant.quant),
        Some(entry.id.clone()),
    );
    lm.jobs.mark_resumable(&job_id);
    lm.jobs.store_body(
        &job_id,
        JobBody::ModelDownload {
            plan: plan.clone(),
            label: entry.display_name.clone(),
            entry_id: Some(entry.id.clone()),
        },
    );

    let state_arc = Arc::new(state.clone());
    tokio::spawn(run_model_download_worker(
        Arc::clone(&state_arc),
        job_id.clone(),
        plan,
        entry.display_name.clone(),
        Some(entry),
    ));
    Json(json!({ "job_id": job_id, "model_id": variant.model_id() })).into_response()
}

/// Pause the download phase of a model, component or quickstart job (upstream `local_models_download_pause`).
pub async fn download_pause_handler(
    State(state): State<AppState>,
    Json(body): Json<JobIdBody>,
) -> Response {
    let lm = &state.local_models;
    if lm.jobs.view(&body.job_id).is_none() {
        return err(StatusCode::NOT_FOUND, "Unbekannter Download-Job");
    }
    let paused = lm.jobs.request_pause(&body.job_id);
    Json(json!({ "ok": true, "paused": paused })).into_response()
}

/// Restart the same job; the downloader reuses verified files and durable ranges (upstream
/// `local_models_download_resume`).
pub async fn download_resume_handler(
    State(state): State<AppState>,
    Json(body): Json<JobIdBody>,
) -> Response {
    let lm = &state.local_models;
    if lm.jobs.view(&body.job_id).is_none() {
        return err(StatusCode::NOT_FOUND, "Unbekannter Download-Job");
    }
    let body_ = lm.jobs.resume_body(&body.job_id);
    let resumed = lm.jobs.prepare_resume(&body.job_id);
    if resumed && let Some(body_) = body_ {
        spawn_resumed(Arc::new(state.clone()), body.job_id, body_);
    }
    Json(json!({ "ok": true, "resumed": resumed })).into_response()
}

/// Remove every split part plus private assets (upstream `local_models_delete`).
pub async fn delete_model_handler(
    State(state): State<AppState>,
    AxumPath(model_id): AxumPath<String>,
) -> Response {
    let entries = state.local_models.catalog.get();
    // Companion assets of the owning entry (mmproj/draft/MTP head) when present on disk.
    let assets: Vec<catalog::AssetFile> = catalog::find_entry_for_model(&entries, &model_id)
        .map(|(entry, _)| {
            [
                entry.mmproj.clone(),
                entry.draft.clone(),
                entry.mtp_head.clone(),
            ]
            .into_iter()
            .flatten()
            .collect()
        })
        .unwrap_or_default();

    let files = runtime::variant_files_on_disk(None, &model_id, &assets);
    if files.is_empty() {
        return err(StatusCode::NOT_FOUND, "Modell nicht gefunden");
    }
    for path in &files {
        let _ = std::fs::remove_file(path);
    }
    // Fork seam: growth window overrides don't exist here (no growth subsystem).
    Json(json!({ "ok": true })).into_response()
}

// ── route handlers: quickstart / server lifecycle / eject / activate ──────────────────

/// One click from nothing to a working default (upstream `local_models_quickstart`).
pub async fn quickstart_handler(
    State(state): State<AppState>,
    Query(q): Query<ProfileQuery>,
    Json(body): Json<QuickstartBody>,
) -> Response {
    let configs = read_configs(&state, None).unwrap_or_default();
    let entries = state.local_models.catalog.get();
    let budget = hardware::probe_budget(true);

    let (entry, variant) =
        match quickstart_target(&entries, body.model_id.as_deref(), &budget, &configs) {
            Ok(t) => t,
            Err(e) => return err(e.0, e.1),
        };

    let backend = match resolve_backend(None) {
        Ok(b) => b,
        Err(e) => return err(e.0, e.1),
    };
    let need_runtime = installed_engine(&configs).is_none();
    let client = hf_client(&configs);
    let mut plan = download_plan(&client, &entry, &variant);
    let need_download = plan.iter().any(|r| !r.dest.is_file());
    if !need_download {
        plan.clear();
    }
    let download_bytes: u64 = plan.iter().map(|r| r.size_bytes).sum();

    // One quickstart at a time (upstream `_QUICKSTART_LOCK`, non-blocking acquire → 409).
    let lm = &state.local_models;
    if !lm
        .quickstart_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        return err(StatusCode::CONFLICT, "Setup läuft bereits");
    }

    let job_id = lm
        .jobs
        .create("quickstart", &entry.display_name, Some(entry.id.clone()));
    lm.jobs.mark_resumable(&job_id);
    let profile = q.profile;
    lm.jobs.store_body(
        &job_id,
        JobBody::Quickstart {
            model_id: body.model_id.clone(),
            backend: backend.clone(),
            profile: profile.clone(),
        },
    );

    let state_arc = Arc::new(state.clone());
    tokio::spawn(run_quickstart_worker(
        Arc::clone(&state_arc),
        profile,
        job_id.clone(),
        body.model_id.clone(),
        backend,
    ));
    Json(json!({
        "job_id": job_id,
        "model_id": entry.id,
        "display_name": entry.display_name,
        "needs_runtime": need_runtime,
        "needs_download": need_download,
        "download_bytes": download_bytes,
    }))
    .into_response()
}

/// Turn the local engine off or back on (upstream `local_models_server`). The off switch IS
/// durable: the user said off, so boots stay off until they say on.
pub async fn server_handler(
    State(state): State<AppState>,
    Json(body): Json<ServerActionBody>,
) -> Response {
    let action = body.action.trim().to_lowercase();
    if action != "stop" && action != "start" {
        return err(
            StatusCode::BAD_REQUEST,
            "Aktion muss 'stop' oder 'start' sein",
        );
    }
    match action.as_str() {
        "start" => {
            if let Err(e) = set_scoped_config(&state, None, "local_runtime.enabled", "true") {
                return err(e.0, e.1);
            }
            let configs = read_configs(&state, None).unwrap_or_default();
            match runtime::start_runtime(None, &configs).await {
                Ok(_base) => Json(json!({ "ok": true, "action": action })).into_response(),
                Err(msg) => err(StatusCode::BAD_GATEWAY, msg),
            }
        }
        _ => {
            runtime::stop_runtime(None);
            if let Err(e) = set_scoped_config(&state, None, "local_runtime.enabled", "false") {
                return err(e.0, e.1);
            }
            Json(json!({ "ok": true, "action": action })).into_response()
        }
    }
}

/// Free a loaded model's GPU memory now (upstream `local_models_eject`).
pub async fn eject_handler(
    State(state): State<AppState>,
    Json(body): Json<ModelEjectBody>,
) -> Response {
    let configs = read_configs(&state, None).unwrap_or_default();
    match runtime::eject_model(None, &configs, &body.model_id).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(runtime::EjectError::NoServer) => {
            err(StatusCode::CONFLICT, "Der lokale Server läuft nicht")
        }
        Err(runtime::EjectError::Request(e)) => err(
            StatusCode::BAD_GATEWAY,
            format!("Server-Antwort fehlgeschlagen: {e}"),
        ),
    }
}

/// Make a downloaded model the default for new chats (upstream `local_models_activate`). NO model
/// loading — models load on first inference; an empty router costs nothing. Kept as a job for UI
/// continuity.
pub async fn activate_handler(
    State(state): State<AppState>,
    Query(q): Query<ProfileQuery>,
    Json(body): Json<ModelActivateBody>,
) -> Response {
    if !runtime::staged_model_ids(None).contains(&body.model_id) {
        return err(
            StatusCode::NOT_FOUND,
            format!("{} ist nicht heruntergeladen", body.model_id),
        );
    }
    let lm = &state.local_models;
    let job_id = lm.jobs.create(
        "model-activate",
        &body.model_id,
        Some(body.model_id.clone()),
    );

    let state_arc = Arc::new(state.clone());
    tokio::spawn(run_activate_worker(
        Arc::clone(&state_arc),
        q.profile,
        job_id.clone(),
        body.model_id,
    ));
    Json(json!({ "job_id": job_id })).into_response()
}

// ── route handlers: job polling ───────────────────────────────────────────────────────

/// All recent jobs, running first (upstream `local_models_jobs`).
pub async fn jobs_list_handler(State(state): State<AppState>) -> Response {
    Json(state.local_models.jobs.list()).into_response()
}

/// One job by id (upstream `local_models_job`).
pub async fn job_get_handler(
    State(state): State<AppState>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    match state.local_models.jobs.view(&job_id) {
        Some(view) => Json(view).into_response(),
        None => err(StatusCode::NOT_FOUND, "Job nicht gefunden"),
    }
}

// ── route handlers: Hugging Face browser ──────────────────────────────────────────────

/// Full-text HF search over GGUF models (upstream `local_models_search`).
pub async fn search_handler(
    State(state): State<AppState>,
    Query(q): Query<SearchQuery>,
) -> Response {
    if q.q.trim().is_empty() {
        return Json(json!({ "hits": [] })).into_response();
    }
    let configs = read_configs(&state, None).unwrap_or_default();
    let client = hf_client(&configs);
    match client.search_models(&q.q, q.limit).await {
        Ok(hits) => Json(json!({ "hits": hits })).into_response(),
        Err(e) => err(
            StatusCode::BAD_GATEWAY,
            format!("Hugging Face-Suche nicht verfügbar: {e}"),
        ),
    }
}

/// Servable GGUFs in one HF repo with a rough pre-download fit verdict per quant (upstream
/// `local_models_search_files`).
pub async fn search_files_handler(
    State(state): State<AppState>,
    Query(q): Query<RepoQuery>,
) -> Response {
    let configs = read_configs(&state, None).unwrap_or_default();
    let client = hf_client(&configs);
    let budget = hardware::probe_budget(true);
    match client.priced_repo_files(&q.repo, &budget).await {
        Ok(groups) => Json(json!({ "files": groups })).into_response(),
        Err(e) => err(
            StatusCode::BAD_GATEWAY,
            format!("Konnte {} nicht auflisten: {e}", q.repo),
        ),
    }
}

/// Upstream `_download_browsed`'s model-id derivation (regex `(?:-\d{5}-of-\d{5})?\.gguf$`, case-
/// insensitive) without a regex dependency.
fn browsed_model_id(base: &str) -> String {
    let lower = base.to_ascii_lowercase();
    let stem = match lower.rfind(".gguf") {
        Some(pos) if base.is_char_boundary(pos) => &base[..pos],
        _ => base,
    };
    // Split part "model-00001-of-00003" → "model".
    if let Some(pos) = stem.rfind('-') {
        let tail = &stem[pos + 1..];
        let tb = tail.as_bytes();
        let is_split_suffix = tb.len() == 14
            && tb[..5].iter().all(|b| b.is_ascii_digit())
            && tb[5] == b'-'
            && &tb[6..8] == b"of"
            && tb[8] == b'-'
            && tb[9..].iter().all(|b| b.is_ascii_digit());
        if is_split_suffix {
            return stem[..pos].to_string();
        }
    }
    stem.to_string()
}

/// Sanitized single-segment GGUF filename preventing path traversal (`..`, `/`, `\`, drive prefixes).
fn safe_gguf_basename(raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let name = trimmed.rsplit(['/', '\\']).next()?.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains(':')
        || name.starts_with('.')
        || !name.to_ascii_lowercase().ends_with(".gguf")
    {
        return None;
    }
    Some(name.to_string())
}

/// Download an arbitrary HF GGUF into the managed models dir (upstream `local_models_download_browsed`).
pub async fn download_browsed_handler(
    State(state): State<AppState>,
    Json(body): Json<BrowsedDownloadBody>,
) -> Response {
    let paths: Vec<String> = body
        .paths
        .into_iter()
        .filter(|p| p.to_lowercase().ends_with(".gguf"))
        .collect();
    if paths.is_empty() {
        return err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Keine .gguf-Dateien angegeben",
        );
    }

    let models_root = runtime::models_dir(None);
    let mut validated: Vec<(String, String, PathBuf)> = Vec::with_capacity(paths.len());
    for p in &paths {
        let Some(base_name) = safe_gguf_basename(p) else {
            return err(
                StatusCode::BAD_REQUEST,
                format!("Ungültiger GGUF-Dateiname: {p}"),
            );
        };
        let dest = models_root.join(&base_name);
        if dest.parent() != Some(models_root.as_path()) {
            return err(
                StatusCode::BAD_REQUEST,
                format!("Zielpfad verlässt das Modell-Verzeichnis: {p}"),
            );
        }
        validated.push((p.clone(), base_name, dest));
    }

    // Upstream: strip an optional split suffix + the .gguf from the first path's basename.
    let model_id = browsed_model_id(&validated[0].1);

    if runtime::staged_model_ids(None).contains(&model_id) {
        return Json(
            json!({ "job_id": Value::Null, "already_downloaded": true, "model_id": model_id }),
        )
        .into_response();
    }

    let configs = read_configs(&state, None).unwrap_or_default();
    let client = hf_client(&configs);
    let plan: Vec<PlanRow> = validated
        .into_iter()
        .map(|(path, _base_name, dest)| PlanRow {
            url: client.resolve_url(&body.repo, &path, "main"),
            dest,
            size_bytes: 0, // browsed downloads have no declared size — the probe is the authority
        })
        .collect();

    let lm = &state.local_models;
    let job_id = lm.jobs.create(
        "model-download",
        &format!("{model_id} (aus {})", body.repo),
        Some(model_id.clone()),
    );
    lm.jobs.mark_resumable(&job_id);
    lm.jobs.store_body(
        &job_id,
        JobBody::ModelDownload {
            plan: plan.clone(),
            label: model_id.clone(),
            entry_id: None,
        },
    );

    let state_arc = Arc::new(state.clone());
    tokio::spawn(run_model_download_worker(
        Arc::clone(&state_arc),
        job_id.clone(),
        plan,
        model_id.clone(),
        None,
    ));
    Json(json!({ "job_id": job_id, "model_id": model_id })).into_response()
}

/// Register a GGUF already on this machine (upstream `local_models_sideload`): link it into the
/// managed models dir (copy only when linking is impossible). The original stays put.
pub async fn sideload_handler(
    State(_state): State<AppState>,
    Json(body): Json<SideloadBody>,
) -> Response {
    let src = PathBuf::from(&body.path);
    let is_gguf = src
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("gguf"));
    if !src.is_file() || !is_gguf {
        return err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Wähle eine .gguf-Modelldatei aus",
        );
    }
    let dest = runtime::models_dir(None).join(src.file_name().unwrap_or_default());
    if dest.exists() {
        let model_id = dest
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        return Json(json!({ "ok": true, "model_id": model_id, "already_present": true }))
            .into_response();
    }
    if let Some(parent) = dest.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    // Hardlink: instant, no extra disk. Cross-volume → symlink. Last resort → copy.
    let linked = std::fs::hard_link(&src, &dest).is_ok() || {
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&src, &dest).is_ok()
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&src, &dest).is_ok()
        }
    };
    if !linked && let Err(e) = std::fs::copy(&src, &dest) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    // Fork seam: no router to bounce — the staged scan picks it up on next status/catalog call.
    let model_id = dest
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    Json(json!({ "ok": true, "model_id": model_id })).into_response()
}
