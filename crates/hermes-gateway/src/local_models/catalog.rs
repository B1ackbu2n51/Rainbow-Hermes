//! WP-3.2: Curated starter catalog for the managed local runtime — port of upstream
//! `hermes_cli/local_runtime/catalog.py`.
//!
//! The catalog data ships as package data (`catalog.json`, vendored verbatim from upstream) and is
//! parsed at startup (no network on the import path). A TTL-gated background refresh fetches the
//! same file from the repo's main branch and swaps it in MEMORY only — nothing on disk changes, so
//! the packaged copy remains the offline truth.
//!
//! Documented seams vs. upstream:
//! - The N1X PCI-ID resolution inside `_hardware_key` is not ported (no `hermes_platform.host`
//!   facts module); GPU identity comes from nvidia-smi's name only, so the shipped measured-rate /
//!   product-default tables match on name alone.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use serde_json::Value;

use super::estimator::{
    FLOOR, HardwareBudget, LaunchPlan, LayerKind, ModelProfile, RUNTIME_OVERHEAD_BYTES,
    TARGET_WINDOW, plan_launch,
};

/// One downloadable file: repo-relative path and exact bytes (upstream `AssetFile`).
#[derive(Debug, Clone)]
pub struct AssetFile {
    /// Repo-relative (may include a subdir).
    pub path: String,
    pub size_bytes: u64,
    /// On-disk name override (repos reuse generic names like mmproj-BF16.gguf).
    pub local: Option<String>,
    /// HF repo when it is not the entry's own.
    pub repo: Option<String>,
    /// Commit whose bytes size_bytes and the entry's pricing describe.
    pub revision: String,
}

impl AssetFile {
    pub fn local_name(&self) -> String {
        self.local.clone().unwrap_or_else(|| {
            self.path
                .rsplit('/')
                .next()
                .map(str::to_string)
                .unwrap_or_default()
        })
    }
}

/// One downloadable build. Split GGUFs list every part in files; the model loads from the first.
#[derive(Debug, Clone)]
pub struct QuantVariant {
    /// e.g. "UD-Q4_K_M".
    pub quant: String,
    /// AssetFile, first = the load target.
    pub files: Vec<AssetFile>,
    /// Proven end-to-end on real hardware.
    pub validated: bool,
    /// Bytes of tensors the engine reads from the file on demand instead of loading.
    pub lazy_bytes: u64,
}

impl QuantVariant {
    /// Variant model id (split-part suffix stripped) — upstream `model_id_from_stem`.
    pub fn model_id(&self) -> String {
        let name = self
            .files
            .first()
            .and_then(|f| f.path.rsplit('/').next())
            .unwrap_or_default();
        let stem = name.strip_suffix(".gguf").unwrap_or(name);
        super::runtime::model_id_from_stem(stem)
    }

    pub fn size_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size_bytes).sum()
    }

    /// Pre-download estimate of the weights the engine loads (upstream `weights_bytes`).
    pub fn weights_bytes(&self) -> u64 {
        self.size_bytes().saturating_sub(self.lazy_bytes)
    }
}

/// A catalog family with its estimator inputs (upstream `CatalogEntry`).
#[derive(Debug, Clone)]
pub struct CatalogEntry {
    /// Stable family id (variant-independent).
    pub id: String,
    pub display_name: String,
    /// One line, plain language.
    pub description: String,
    /// HF repo.
    pub repo: String,
    pub variants: Vec<QuantVariant>,
    pub n_ctx_train: usize,
    pub full_layers: u32,
    pub recurrent_layers: u32,
    /// KV bytes/token per full-attention layer.
    pub per_layer_f16: u64,
    pub swa_layers: u32,
    pub swa_window: usize,
    pub moe: bool,
    pub mtp: bool,
    pub mtp_draft_depth: u32,
    pub n_vocab: u64,
    pub architecture: String,
    /// Vision projector, downloads with model.
    pub mmproj: Option<AssetFile>,
    /// Spec-decode draft model (e.g. DSpark).
    pub draft: Option<AssetFile>,
    /// How the draft decodes ("draft-dspark" | "draft-dflash").
    pub draft_spec_type: String,
    pub draft_depth: u32,
    /// Oldest llama.cpp release that loads the draft.
    pub draft_min_engine: String,
    /// MTP head shipped as its own file (the model carries none).
    pub mtp_head: Option<AssetFile>,
    /// INI long-form launch defaults.
    #[allow(dead_code)] // parsed for catalog fidelity; not consumed by the router surface yet
    pub sampling: Value,
    /// Oldest llama.cpp release tag that can load this model (day-0 architectures).
    pub min_engine: String,
    /// Editorial quality ordering (higher = smarter); never displayed as a score.
    pub quality: i64,
    /// Fraction of the build's bytes read per decoded token (1.0 dense, active slice for MoE).
    pub decode_fraction: f64,
    /// False lists the entry for explicit choice only — never the automatic recommendation.
    pub recommend: bool,
}

impl CatalogEntry {
    /// MTP spec decode runs, from heads built into the model or shipped beside it.
    pub fn mtp_capable(&self) -> bool {
        self.mtp || self.mtp_head.is_some()
    }

    /// Companion files the engine loads beside the weights (vision projector, MTP head).
    pub fn companion_bytes(&self) -> u64 {
        [self.mmproj.as_ref(), self.mtp_head.as_ref()]
            .into_iter()
            .flatten()
            .map(|a| a.size_bytes)
            .sum()
    }

    /// The estimator profile for one variant (upstream `profile`).
    pub fn profile(&self, variant: &QuantVariant) -> ModelProfile {
        let mut layers = Vec::with_capacity(
            self.full_layers as usize + self.swa_layers as usize + self.recurrent_layers as usize,
        );
        for _ in 0..self.full_layers {
            layers.push((LayerKind::Full, self.per_layer_f16));
        }
        for _ in 0..self.swa_layers {
            layers.push((LayerKind::Swa, self.per_layer_f16));
        }
        for _ in 0..self.recurrent_layers {
            layers.push((LayerKind::Recurrent, 0));
        }
        ModelProfile {
            name: variant.model_id(),
            weights_bytes: variant.weights_bytes(),
            n_ctx_train: self.n_ctx_train,
            layers,
            swa_window: self.swa_window,
            moe: self.moe,
            architecture: self.architecture.clone(),
            n_vocab: self.n_vocab,
            kv_scale: if self.mtp_capable() { 1.2 } else { 1.0 },
            lazy_bytes: variant.lazy_bytes,
            window_compute_per_token: 0,
        }
    }

    /// Window planning for a variant against a budget (upstream `launch_plan`).
    pub fn launch_plan(&self, variant: &QuantVariant, budget: &HardwareBudget) -> LaunchPlan {
        let profile = self.profile(variant).as_loaded(budget.lazy_reads);
        plan_launch(
            &profile,
            budget,
            self.mtp_capable(),
            RUNTIME_OVERHEAD_BYTES.saturating_add(self.companion_bytes()),
        )
    }

    /// Everything a download job fetches for this variant, in order (upstream `download_files`).
    pub fn download_files(&self, variant: &QuantVariant) -> Vec<AssetFile> {
        let mut files = variant.files.clone();
        files.extend(
            [
                self.mmproj.as_ref(),
                self.draft.as_ref(),
                self.mtp_head.as_ref(),
            ]
            .into_iter()
            .flatten()
            .cloned(),
        );
        files
    }

    pub fn download_bytes(&self, variant: &QuantVariant) -> u64 {
        self.download_files(variant)
            .iter()
            .map(|f| f.size_bytes)
            .sum()
    }

    /// The files a variant needs to count as downloaded. The draft is optional (upstream `install_files`).
    pub fn install_files(&self, variant: &QuantVariant) -> Vec<AssetFile> {
        let mut files = variant.files.clone();
        files.extend(
            [self.mmproj.as_ref(), self.mtp_head.as_ref()]
                .into_iter()
                .flatten()
                .cloned(),
        );
        files
    }
}

/// Which build this machine should download and why (upstream `VariantChoice`).
#[derive(Debug, Clone)]
pub struct VariantChoice {
    pub variant: QuantVariant,
    pub zero_spill: bool,
    /// "best-large-window" | "best-fits" | "smallest-fits-spilled".
    pub reason_key: &'static str,
}

/// Fit the entry's build to this machine (upstream `select_variant`).
pub fn select_variant(entry: &CatalogEntry, budget: &HardwareBudget) -> Option<VariantChoice> {
    let variant = entry.variants.last()?;
    match entry.launch_plan(variant, budget).decision {
        Err(_) => None, // physics refuses
        Ok(decision) if decision.spilled() => Some(VariantChoice {
            variant: variant.clone(),
            zero_spill: false,
            reason_key: "smallest-fits-spilled",
        }),
        Ok(decision) => {
            let target = TARGET_WINDOW.min(entry.n_ctx_train.max(FLOOR));
            let reason_key = if decision.window >= target {
                "best-large-window"
            } else {
                "best-fits"
            };
            Some(VariantChoice {
                variant: variant.clone(),
                zero_spill: true,
                reason_key,
            })
        }
    }
}

// ── recommendation: best quality that fits and isn't miserably slow ────────────────

const DISCRETE_BANDWIDTH_GB_S: f64 = 1000.0; // representative GDDR6X/GDDR7 class
const UMA_BANDWIDTH_GB_S: f64 = 210.0; // measured on unified-memory NVIDIA
const HOST_BANDWIDTH_GB_S: f64 = 80.0; // spilled weights stream over host DRAM

/// Below this predicted decode speed a model stops feeling pleasant for agentic use.
pub const PLEASANT_FLOOR_TOK_S: f64 = 20.0;

/// Shipped short-context reference rates (upstream `_MEASURED_DECODE_TOK_S`).
const MEASURED_DECODE_TOK_S: [(&str, &str, &str, &str, &str, u32, f64); 1] = [(
    "win32",
    "cuda",
    "NVIDIA RTX Spark N1X",
    "qwen3.8-27b",
    "UD-Q4_K_M",
    2,
    21.9,
)];

/// Product defaults the maker chose (upstream `_PRODUCT_DEFAULTS`).
const PRODUCT_DEFAULTS: [(&str, &str, &str, &str); 1] =
    [("win32", "cuda", "NVIDIA RTX Spark N1X", "qwen3.8-27b")];

/// (platform, backend, reference GPU name) for the shipped tables; the name is empty when the
/// GPU is not recognized (upstream `_hardware_key`, PCI-ID resolution seam documented above).
fn hardware_key(budget: &HardwareBudget, backend: &str) -> (String, String, String) {
    // Drivers may append a parenthesized description to the stable device name.
    let gpu_name = budget.gpu_name.split(" (").next().unwrap_or("").to_string();
    let effective_backend = if backend == "auto" && !gpu_name.is_empty() {
        "cuda".to_string()
    } else {
        backend.to_string()
    };
    (budget.platform.clone(), effective_backend, gpu_name)
}

/// Shipped measured baseline where matched, otherwise the memory-bound estimate.
pub fn predicted_decode_tok_s(
    entry: &CatalogEntry,
    variant: &QuantVariant,
    budget: &HardwareBudget,
    spilled: bool,
    backend: &str,
) -> f64 {
    let key = hardware_key(budget, backend);
    if budget.uma && entry.mtp && !spilled {
        for (platform, be, gpu, model_id, quant, depth, rate) in MEASURED_DECODE_TOK_S {
            if platform == key.0
                && be == key.1
                && gpu == key.2
                && model_id == entry.id
                && quant == variant.quant
                && depth == entry.mtp_draft_depth
            {
                return rate;
            }
        }
    }
    let bandwidth = if spilled {
        HOST_BANDWIDTH_GB_S
    } else if budget.uma {
        UMA_BANDWIDTH_GB_S
    } else {
        DISCRETE_BANDWIDTH_GB_S
    };
    let bytes_per_token = (variant.size_bytes() as f64 * entry.decode_fraction).max(1.0);
    bandwidth * 1e9 / bytes_per_token
}

/// The catalog's default pick for THIS machine, with its reason key (upstream `recommended_entry`).
pub fn recommended_entry(
    budget: &HardwareBudget,
    entries: &[CatalogEntry],
    backend: &str,
) -> Option<(CatalogEntry, String)> {
    let pool: Vec<&CatalogEntry> = entries.iter().filter(|e| e.recommend).collect();
    let mut fitting: Vec<(&CatalogEntry, VariantChoice)> = Vec::new();
    for entry in pool {
        if let Some(choice) = select_variant(entry, budget) {
            fitting.push((entry, choice));
        }
    }
    if fitting.is_empty() {
        return None;
    }

    fn speed(t: &(&CatalogEntry, VariantChoice), budget: &HardwareBudget, backend: &str) -> f64 {
        predicted_decode_tok_s(t.0, &t.1.variant, budget, !t.1.zero_spill, backend)
    }

    let resident: Vec<(&CatalogEntry, VariantChoice)> = fitting
        .iter()
        .filter(|(_, c)| c.zero_spill)
        .cloned()
        .collect();
    if resident.is_empty() {
        return None;
    }

    let key = hardware_key(budget, backend);
    for (platform, be, gpu, model_id) in PRODUCT_DEFAULTS {
        if platform == key.0 && be == key.1 && gpu == key.2 {
            for (entry, _) in &resident {
                if entry.id == model_id {
                    return Some(((*entry).clone(), "product-default".to_string()));
                }
            }
        }
    }

    let pleasant: Vec<&(&CatalogEntry, VariantChoice)> = resident
        .iter()
        .filter(|t| speed(t, budget, backend) >= PLEASANT_FLOOR_TOK_S)
        .collect();
    if !pleasant.is_empty() {
        let pick = pleasant
            .iter()
            .max_by(|a, b| {
                a.0.quality
                    .cmp(&b.0.quality)
                    .then_with(|| b.1.variant.size_bytes().cmp(&a.1.variant.size_bytes()))
            })
            .unwrap();
        let floor_gated = resident.iter().any(|(e, _)| e.quality > pick.0.quality);
        return Some((
            (*pick.0).clone(),
            if floor_gated {
                "speed-gated-quality".to_string()
            } else {
                "best-quality-resident".to_string()
            },
        ));
    }
    // A slow or spilled model may be usable, but it is not a recommendation.
    None
}

// ── catalog data: packaged JSON, refreshed from GitHub in memory ───────────────────

const CATALOG_URL: &str = "https://raw.githubusercontent.com/NousResearch/hermes-agent/main/hermes_cli/local_runtime/catalog.json";
const SCHEMA_VERSION: u64 = 3;
/// TTL for the background refresh (upstream `_REFRESH_TTL_S`).
pub const REFRESH_TTL_SECS: u64 = 6 * 3600;

fn asset_from(d: &serde_json::Map<String, Value>) -> Option<AssetFile> {
    let path = d.get("path")?.as_str()?.to_string();
    let size_bytes = d.get("size_bytes")?.as_u64()?;
    Some(AssetFile {
        local: d.get("local").and_then(|v| v.as_str()).map(str::to_string),
        repo: d.get("repo").and_then(|v| v.as_str()).map(str::to_string),
        revision: d
            .get("revision")
            .and_then(|v| v.as_str())
            .unwrap_or("main")
            .to_string(),
        path,
        size_bytes,
    })
}

/// Optional asset field of a catalog entry (mmproj/draft/mtp_head).
fn asset_field(m: &Value, key: &str) -> Option<AssetFile> {
    m.get(key).and_then(|v| v.as_object()).and_then(asset_from)
}

/// Parse a catalog document. Unknown fields are ignored (newer catalogs stay readable by older
/// apps); a major schema bump is the signal that they wouldn't be (upstream `_load_catalog`).
pub fn load_catalog(doc: &Value) -> Result<Vec<CatalogEntry>, String> {
    let obj = doc
        .as_object()
        .ok_or_else(|| "catalog document is not an object".to_string())?;
    let schema_version = obj
        .get("schema_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if schema_version != SCHEMA_VERSION {
        return Err(format!(
            "catalog schema {} (this build reads {SCHEMA_VERSION})",
            schema_version
        ));
    }
    let models = obj
        .get("models")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "catalog has no models".to_string())?;

    let mut entries = Vec::with_capacity(models.len());
    for m in models {
        let get_str = |k: &str| m.get(k).and_then(|v| v.as_str()).map(str::to_string);
        let id = get_str("id").ok_or_else(|| "catalog entry without id".to_string())?;
        let display_name = get_str("display_name").unwrap_or_default();
        let description = get_str("description").unwrap_or_default();
        let repo = get_str("repo").unwrap_or_default();

        let variants_raw = m
            .get("variants")
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("entry {id} has no variants"))?;
        let mut variants = Vec::with_capacity(variants_raw.len());
        for v in variants_raw {
            let quant = v
                .get("quant")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            let files_raw = v
                .get("files")
                .and_then(|x| x.as_array())
                .ok_or_else(|| "variant without files".to_string())?;
            let mut files = Vec::with_capacity(files_raw.len());
            for f in files_raw {
                if let Some(a) = f.as_object().and_then(asset_from) {
                    files.push(a);
                }
            }
            variants.push(QuantVariant {
                quant,
                validated: v
                    .get("validated")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false),
                lazy_bytes: v.get("lazy_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                files,
            });
        }

        let int = |k: &str, default: u64| m.get(k).and_then(|v| v.as_u64()).unwrap_or(default);
        entries.push(CatalogEntry {
            id,
            display_name,
            description,
            repo,
            variants,
            n_ctx_train: int("n_ctx_train", 0) as usize,
            full_layers: int("full_layers", 0) as u32,
            recurrent_layers: int("recurrent_layers", 0) as u32,
            per_layer_f16: int("per_layer_f16", 0),
            swa_layers: int("swa_layers", 0) as u32,
            swa_window: int("swa_window", 0) as usize,
            moe: m.get("moe").and_then(|v| v.as_bool()).unwrap_or(false),
            mtp: m.get("mtp").and_then(|v| v.as_bool()).unwrap_or(false),
            mtp_draft_depth: int("mtp_draft_depth", 3) as u32,
            n_vocab: int("n_vocab", 0),
            architecture: get_str("architecture").unwrap_or_default(),
            mmproj: asset_field(m, "mmproj"),
            draft: asset_field(m, "draft"),
            mtp_head: asset_field(m, "mtp_head"),
            draft_spec_type: get_str("draft_spec_type")
                .unwrap_or_else(|| "draft-dspark".to_string()),
            draft_depth: int("draft_depth", 3) as u32,
            draft_min_engine: get_str("draft_min_engine").unwrap_or_default(),
            sampling: m
                .get("sampling")
                .cloned()
                .unwrap_or(Value::Object(Default::default())),
            min_engine: get_str("min_engine").unwrap_or_default(),
            quality: int("quality", 0) as i64,
            decode_fraction: m
                .get("decode_fraction")
                .and_then(|v| v.as_f64())
                .unwrap_or(1.0),
            recommend: m.get("recommend").and_then(|v| v.as_bool()).unwrap_or(true),
        });
    }
    Ok(entries)
}

/// The packaged catalog (vendored verbatim from upstream `catalog.json`).
pub fn default_catalog() -> Vec<CatalogEntry> {
    let raw = include_str!("catalog.json");
    match serde_json::from_str::<Value>(raw) {
        Ok(doc) => load_catalog(&doc).expect("packaged catalog must parse"),
        Err(e) => panic!("packaged catalog is not valid JSON: {e}"),
    }
}

/// In-memory catalog store with TTL-gated background refresh (upstream `CATALOG` +
/// `refresh_catalog_soon`). The current request serves the catalog it already has — the refresh
/// lands for the next one. Internally reference-counted so a spawned refresh task can hold the
/// store without an external Arc.
#[derive(Debug, Clone)]
pub struct CatalogStore {
    inner: std::sync::Arc<CatalogInner>,
}

#[derive(Debug)]
struct CatalogInner {
    entries: Mutex<Vec<CatalogEntry>>,
    last_refresh_attempt: Mutex<Option<Instant>>,
}

impl Default for CatalogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CatalogStore {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(CatalogInner {
                entries: Mutex::new(default_catalog()),
                last_refresh_attempt: Mutex::new(None),
            }),
        }
    }

    /// The current catalog (a clone — the store may be swapped by a background refresh).
    pub fn get(&self) -> Vec<CatalogEntry> {
        self.inner
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// TTL-gated background refresh; returns immediately. Best-effort: any failure (offline,
    /// GitHub down, unreadable schema) leaves the running catalog untouched and retries after
    /// the TTL (upstream `refresh_catalog_soon` + `refresh_catalog`).
    pub fn refresh_soon(&self) {
        let last = *self
            .inner
            .last_refresh_attempt
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(t) = last
            && t.elapsed().as_secs() < REFRESH_TTL_SECS
        {
            return;
        }
        // Claim the attempt slot first so concurrent callers don't stack fetches.
        *self
            .inner
            .last_refresh_attempt
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        let inner = std::sync::Arc::clone(&self.inner);
        tokio::spawn(async move {
            if let Ok(entries) = fetch_remote_catalog().await {
                *inner.entries.lock().unwrap_or_else(|e| e.into_inner()) = entries;
            }
        });
    }
}

/// Fetch the current catalog from the repo and parse it (upstream `refresh_catalog` body).
async fn fetch_remote_catalog() -> Result<Vec<CatalogEntry>, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(CATALOG_URL)
        .header("User-Agent", "hermes-local-runtime")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("catalog fetch status {}", resp.status()));
    }
    let doc: Value = resp.json().await.map_err(|e| e.to_string())?;
    load_catalog(&doc)
}

/// Locate the entry + variant that owns a staged model id (upstream `find_entry_for_model`).
pub fn find_entry_for_model(
    entries: &[CatalogEntry],
    model_id: &str,
) -> Option<(CatalogEntry, QuantVariant)> {
    for entry in entries {
        for variant in &entry.variants {
            if variant.model_id() == model_id {
                return Some((entry.clone(), variant.clone()));
            }
        }
    }
    None
}

/// Catalog lookup by family id (upstream `catalog_by_id`).
pub fn catalog_by_id(entries: &[CatalogEntry]) -> HashMap<String, &CatalogEntry> {
    entries.iter().map(|e| (e.id.clone(), e)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_catalog_parses_five_entries() {
        let entries = default_catalog();
        assert_eq!(entries.len(), 5);
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains(&"qwen3.8-27b"));
        assert!(ids.contains(&"deepseek-v4-flash"));
    }

    #[test]
    fn variant_model_id_strips_split_suffix() {
        let entries = default_catalog();
        let flash_next = entries
            .iter()
            .find(|e| e.id == "qwen3.8-flash-next")
            .unwrap();
        assert_eq!(
            flash_next.variants[0].model_id(),
            "Qwen3.8-Flash-Next-UD-IQ4_XS"
        );
    }

    #[test]
    fn find_entry_for_model_roundtrip() {
        let entries = default_catalog();
        let hit = find_entry_for_model(&entries, "Qwen3.6-35B-A3B-UD-Q4_K_M")
            .expect("staged id resolves");
        assert_eq!(hit.0.id, "qwen3.6-35b-a3b");
        assert!(find_entry_for_model(&entries, "no-such-model").is_none());
    }

    #[test]
    fn select_variant_refuses_when_physics_says_no() {
        let entries = default_catalog();
        let entry = &entries[0]; // qwen3.8-27b: ~16 GiB weights + mmproj
        let tiny = HardwareBudget::new(
            1 << 30,
            1 << 30,
            2 << 30,
            true,
            "tiny",
            "windows",
            None,
            true,
        );
        assert!(select_variant(entry, &tiny).is_none());
    }

    #[test]
    fn select_variant_zero_spill_on_big_card() {
        let entries = default_catalog();
        let entry = &entries[0];
        let big = HardwareBudget::new(
            48 << 30,
            48 << 30,
            64 << 30,
            false,
            "big",
            "windows",
            None,
            true,
        );
        let choice = select_variant(entry, &big).expect("fits on a 48 GiB card");
        assert!(choice.zero_spill);
        assert_eq!(choice.reason_key, "best-large-window");
    }

    #[test]
    fn recommended_entry_prefers_quality_among_resident() {
        let entries = default_catalog();
        // Big enough that every entry (incl. the 94 GiB flash-next) is resident; then the highest
        // quality wins among the pleasant ones.
        let big = HardwareBudget::new(
            256 << 30,
            256 << 30,
            512 << 30,
            false,
            "big",
            "windows",
            None,
            true,
        );
        let (entry, reason) =
            recommended_entry(&big, &entries, "auto").expect("a recommendation exists");
        assert_eq!(reason.as_str(), "best-quality-resident");
        // qwen3.8-flash-next has quality 95 — the highest in the catalog.
        assert_eq!(entry.id, "qwen3.8-flash-next");
    }

    #[test]
    fn recommended_entry_none_on_tiny_machine() {
        let entries = default_catalog();
        let tiny = HardwareBudget::new(
            1 << 30,
            1 << 30,
            2 << 30,
            true,
            "tiny",
            "windows",
            None,
            true,
        );
        assert!(recommended_entry(&tiny, &entries, "auto").is_none());
    }

    #[test]
    fn schema_version_mismatch_is_rejected() {
        let doc = serde_json::json!({ "schema_version": 99, "models": [] });
        assert!(load_catalog(&doc).is_err());
    }

    #[test]
    fn download_bytes_includes_companions() {
        let entries = default_catalog();
        let entry = &entries[0]; // qwen3.8-27b: model + mmproj + draft
        let variant = &entry.variants[0];
        let total = entry.download_bytes(variant);
        assert!(total > variant.size_bytes());
        // install_files excludes the optional draft.
        let install = entry
            .install_files(variant)
            .iter()
            .map(|f| f.size_bytes)
            .sum::<u64>();
        assert_eq!(
            install,
            variant.size_bytes() + entry.mmproj.as_ref().unwrap().size_bytes
        );
    }

    #[test]
    fn predicted_decode_tok_s_uses_class_bandwidths() {
        let entries = default_catalog();
        let entry = &entries[0];
        let variant = &entry.variants[0];
        let discrete = HardwareBudget::new(
            24 << 30,
            24 << 30,
            32 << 30,
            false,
            "RTX 4090",
            "windows",
            None,
            true,
        );
        let uma = HardwareBudget::new(
            16 << 30,
            16 << 30,
            32 << 30,
            true,
            "Arc A770",
            "windows",
            None,
            true,
        );
        let d = predicted_decode_tok_s(entry, variant, &discrete, false, "auto");
        let u = predicted_decode_tok_s(entry, variant, &uma, false, "auto");
        assert!(d > u * 3.0); // discrete class is ~5x the UMA bandwidth
    }
}
