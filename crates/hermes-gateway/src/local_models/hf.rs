//! WP-3.2: Hugging Face browse + download engine — port of upstream
//! `hermes_cli/local_runtime/hf_browse.py` plus the ranged-resume transfer semantics of
//! `pm/downloader.py`.
//!
//! The curated catalog is the front page; this module is the firehose behind it — day-0 models
//! not yet in the catalog, community quants, anything. Acquisition only: nothing here serves a
//! model. A browsed download lands in the machine-scoped models dir and from that moment the
//! normal machinery owns it.
//!
//! Design decisions (WP brief):
//! - The HF base URL is config-overridable (`local_runtime.hf_base_url`, default
//!   `https://huggingface.co`) so tests run against a local mock server and self-hosted mirrors
//!   work; upstream hardcodes huggingface.co.
//! - Downloads stream with `Range` requests: a partial file plus an identity sidecar (total +
//!   ETag) makes resume durable across pause/resume and process restarts, mirroring the PM
//!   downloader's "verified files are reused, ranges are durable" contract. Unpinned model files
//!   have no hash check by design — a corrupt file surfaces as an engine load error (upstream).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest, Sha256};

/// Default HF base URL (upstream `_HF`).
pub const DEFAULT_HF_BASE_URL: &str = "https://huggingface.co";
const TIMEOUT_S: u64 = 15;
/// Rough-fit fill-in for pre-download pricing (upstream `_ROUGH_KV_AND_OVERHEAD` lives in the
/// hardware module's `rough_fit`).
const UA: &str = "hermes-local-models";

// ── tiny TTL cache (pane fires a search per keystroke pause) ────────────────────────

static HF_CACHE: Mutex<Option<(Instant, HashMap<String, serde_json::Value>)>> = Mutex::new(None);
const CACHE_TTL_S: f64 = 300.0;
const CACHE_MAX: usize = 128;

fn cache_get(url: &str) -> Option<serde_json::Value> {
    let guard = HF_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let (stamp, map) = guard.as_ref()?;
    if stamp.elapsed().as_secs_f64() >= CACHE_TTL_S {
        return None;
    }
    map.get(url).cloned()
}

fn cache_put(url: &str, value: serde_json::Value) {
    let mut guard = HF_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let (stamp, map) = guard.get_or_insert_with(|| (Instant::now(), HashMap::new()));
    if map.len() >= CACHE_MAX && !map.contains_key(url) {
        // Evict the oldest entry by insertion order is not tracked — drop any one.
        if let Some(key) = map.keys().next().cloned() {
            map.remove(&key);
        }
    }
    *stamp = Instant::now();
    map.insert(url.to_string(), value);
}

/// Force the cache to expire (tests only).
#[doc(hidden)]
pub fn invalidate_hf_cache() {
    if let Ok(mut guard) = HF_CACHE.lock() {
        *guard = None;
    }
}

// ── browse API ────────────────────────────────────────────────────────────────────────

/// One search hit (upstream `HFModelHit`).
#[derive(Debug, Clone, Serialize)]
pub struct HfModelHit {
    /// e.g. "unsloth/Qwen3.8-27B-GGUF".
    pub repo: String,
    pub downloads: u64,
    pub likes: u64,
    /// ISO date from HF.
    pub updated: String,
    pub gated: bool,
}

/// One downloadable quant: a single GGUF or all parts of a split one (upstream `HFFileGroup`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct HfFileGroup {
    /// e.g. "Q4_K_M" or the file stem.
    pub label: String,
    /// Repo-relative, split parts in order.
    pub paths: Vec<String>,
    pub total_bytes: u64,
    /// fits-gpu | needs-ram | too-big | unknown (upstream `fit`).
    pub fit: &'static str,
}

/// Percent-encode one URL path segment (unreserved set only).
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Percent-encode a repo-relative path, keeping `/` separators.
fn encode_path(path: &str) -> String {
    path.split('/')
        .map(encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Hugging Face API + file client (upstream `hf_browse` module functions).
#[derive(Debug, Clone)]
pub struct HfClient {
    base_url: String,
    client: reqwest::Client,
}

impl HfClient {
    pub fn new(base_url: &str) -> Self {
        let base = base_url.trim().trim_end_matches('/');
        let base = if base.is_empty() {
            DEFAULT_HF_BASE_URL
        } else {
            base
        };
        let client = reqwest::Client::builder()
            .user_agent(UA)
            .timeout(Duration::from_secs(TIMEOUT_S))
            .build()
            .expect("reqwest client builds");
        Self {
            base_url: base.to_string(),
            client,
        }
    }

    /// The configured base URL (tests assert the mock is actually used).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The underlying HTTP client (the download engine works on plain clients too — tests use it).
    pub fn inner(&self) -> &reqwest::Client {
        &self.client
    }

    async fn get_json(&self, url: &str) -> Result<serde_json::Value, String> {
        if let Some(hit) = cache_get(url) {
            return Ok(hit);
        }
        let resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HF request failed with status {status}"));
        }
        let value: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        cache_put(url, value.clone());
        Ok(value)
    }

    /// Full-text search over HF models that ship GGUF files, most downloaded first (upstream
    /// `search_models`).
    pub async fn search_models(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<HfModelHit>, String> {
        let q = encode_segment(query.trim());
        let limit = limit.clamp(1, 50);
        let url = format!(
            "{}/api/models?search={}&filter=gguf&sort=downloads&direction=-1&limit={limit}",
            self.base_url, q
        );
        let data = self.get_json(&url).await?;
        let arr = data
            .as_array()
            .ok_or_else(|| "HF search did not return a list".to_string())?;
        Ok(arr
            .iter()
            .map(|m| HfModelHit {
                repo: m
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                downloads: m.get("downloads").and_then(|v| v.as_u64()).unwrap_or(0),
                likes: m.get("likes").and_then(|v| v.as_u64()).unwrap_or(0),
                updated: m
                    .get("lastModified")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                gated: m.get("gated").and_then(|v| v.as_bool()).unwrap_or(false),
            })
            .collect())
    }

    /// The servable GGUFs in a repo, grouped: split parts collapse into one entry (first part is
    /// what llama.cpp loads); mmproj/draft/MTP-head companions are excluded. Largest quant first
    /// (upstream `repo_files`).
    pub async fn repo_files(&self, repo: &str) -> Result<Vec<HfFileGroup>, String> {
        let url = format!(
            "{}/api/models/{}/tree/main?recursive=true",
            self.base_url,
            encode_segment(repo)
        );
        let files = self.get_json(&url).await?;
        let arr = files
            .as_array()
            .ok_or_else(|| "HF tree did not return a list".to_string())?;
        Ok(group_repo_files(arr))
    }

    /// `repo_files` with a rough pre-download fit verdict per quant (upstream `priced_repo_files`).
    pub async fn priced_repo_files(
        &self,
        repo: &str,
        budget: &super::estimator::HardwareBudget,
    ) -> Result<Vec<HfFileGroup>, String> {
        let groups = self.repo_files(repo).await?;
        Ok(groups
            .into_iter()
            .map(|g| HfFileGroup {
                fit: super::hardware::rough_fit(g.total_bytes, budget),
                ..g
            })
            .collect())
    }

    /// Resolve a repo file to its download URL (upstream `_hf_url`).
    pub fn resolve_url(&self, repo: &str, path: &str, revision: &str) -> String {
        format!(
            "{}/{}/resolve/{}/{}",
            self.base_url,
            encode_segment(repo),
            encode_segment(revision),
            encode_path(path)
        )
    }
}

/// Upstream `_QUANT_RE`: `(?:IQ|Q)\d[_A-Z0-9]* | F16 | BF16 | F32`, case-insensitive, first match.
/// Ported without a regex dependency (G9): the pattern is small enough to scan by hand.
fn quant_label(filename: &str) -> String {
    let lower = filename.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !lower.is_char_boundary(i) {
            i += 1;
            continue;
        }
        if lower[i..].starts_with("bf16") {
            return lower[i..i + 4].to_ascii_uppercase();
        }
        if lower[i..].starts_with("f16") || lower[i..].starts_with("f32") {
            return lower[i..i + 3].to_ascii_uppercase();
        }
        // (IQ|Q)\d followed by the quant token's [_A-Z0-9] run.
        let digit_at = if i + 2 < b.len() && b[i] == b'i' && b[i + 1] == b'q' {
            Some(i + 2)
        } else if b[i] == b'q' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(d) = digit_at.filter(|&d| d < b.len() && b[d].is_ascii_digit()) {
            let mut end = d + 1;
            while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_') {
                end += 1;
            }
            return lower[i..end].to_ascii_uppercase();
        }
        i += 1;
    }
    // No quant token: the file name itself is the label (upstream fallback).
    filename.to_string()
}

/// Group a repo's file listing into servable quant groups (upstream `repo_files` body, pure for
/// tests).
pub fn group_repo_files(files: &[serde_json::Value]) -> Vec<HfFileGroup> {
    let mut singles: Vec<(String, u64)> = Vec::new();
    // stem -> sorted parts (index, path, size)
    let mut splits: HashMap<String, Vec<(u32, String, u64)>> = HashMap::new();

    for f in files {
        let path = f
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if !path.to_lowercase().ends_with(".gguf") {
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(&path).to_lowercase();
        // An MTP head (unsloth's mtp-<model>-<quant>.gguf) drafts for its model; it cannot serve.
        if name.starts_with("mmproj")
            || name.starts_with("dspark")
            || name.starts_with("mtp-")
            || name.contains("draft")
        {
            continue;
        }
        let size = f.get("size").and_then(|v| v.as_u64()).unwrap_or(0);

        // Split suffix: "-NNNNN-of-MMMMM.gguf" at the end of the path.
        if let Some((stem, index, _total)) = split_suffix(&path) {
            splits.entry(stem).or_default().push((index, path, size));
        } else {
            singles.push((path, size));
        }
    }

    let mut groups: Vec<HfFileGroup> = singles
        .into_iter()
        .map(|(path, size)| HfFileGroup {
            label: quant_label(&path),
            paths: vec![path],
            total_bytes: size,
            fit: "unknown",
        })
        .collect();

    for (stem, mut parts) in splits {
        parts.sort_unstable_by_key(|(i, _, _)| *i);
        let total_bytes: u64 = parts.iter().map(|(_, _, s)| *s).sum();
        groups.push(HfFileGroup {
            label: quant_label(&stem),
            paths: parts.into_iter().map(|(_, p, _)| p).collect(),
            total_bytes,
            fit: "unknown",
        });
    }

    groups.sort_unstable_by_key(|g| std::cmp::Reverse(g.total_bytes));
    groups
}

/// Split the trailing `-NNNNN-of-MMMMM.gguf` off a path (upstream `_SPLIT_RE`, case-insensitive).
/// Ported without a regex dependency: the suffix is fixed-length, so it is checked by hand.
fn split_suffix(path: &str) -> Option<(String, u32, u32)> {
    const SUFFIX_LEN: usize = 20; // "-NNNNN-of-MMMMM.gguf"
    let raw = path.as_bytes();
    if raw.len() < SUFFIX_LEN {
        return None;
    }
    let start = raw.len() - SUFFIX_LEN;
    let b = &raw[start..];
    let is_suffix = b[0] == b'-'
        && b[1..6].iter().all(|c| c.is_ascii_digit())
        && b[6] == b'-'
        && b[7..9].eq_ignore_ascii_case(b"of")
        && b[9] == b'-'
        && b[10..15].iter().all(|c| c.is_ascii_digit())
        && b[15..].eq_ignore_ascii_case(b".gguf");
    if !is_suffix || !path.is_char_boundary(start) {
        return None;
    }
    let index: u32 = std::str::from_utf8(&b[1..6]).ok()?.parse().ok()?;
    let total: u32 = std::str::from_utf8(&b[10..15]).ok()?.parse().ok()?;
    Some((path[..start].to_string(), index, total))
}

// ── download engine: ranged parallel streams with pause/resume ───────────────────────

/// One planned file (upstream `_download_plan` row).
#[derive(Debug, Clone)]
pub struct PlanRow {
    pub url: String,
    pub dest: PathBuf,
    /// Declared size from the catalog (0 for browsed downloads — the probe is the authority).
    pub size_bytes: u64,
}

/// Download engine failures. `Paused` is a control-flow signal, not an error (upstream
/// `DownloadPaused`).
#[derive(Debug, thiserror::Error)]
pub enum HfDownloadError {
    #[error("download paused")]
    Paused,
    #[error("download failed from {url}: {reason}")]
    Transport { url: String, reason: String },
    #[error("{0}")]
    Other(String),
}

/// Probe result for one URL (upstream `Remote`).
#[derive(Debug, Clone)]
struct RemoteInfo {
    total: u64,
    ranged: bool,
    etag: String,
}

fn strong_etag(value: &str) -> String {
    if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
        value.to_string()
    } else {
        String::new()
    }
}

/// Probe a URL the way upstream does: `Range: bytes=0-0`. A 206 with a valid Content-Range proves
/// range support and yields the total size; a 200 yields an (possibly unknown) length without
/// range support.
async fn probe(client: &reqwest::Client, url: &str) -> Result<RemoteInfo, HfDownloadError> {
    let response = client
        .get(url)
        .header("User-Agent", UA)
        .header("Accept-Encoding", "identity")
        .header("Range", "bytes=0-0")
        .send()
        .await
        .map_err(|e| HfDownloadError::Transport {
            url: url.to_string(),
            reason: e.to_string(),
        })?;

    let status = response.status().as_u16();
    if status == 206 {
        let content_range = response
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        // "bytes <first>-<last>/<total>" (two whitespace-separated tokens).
        let mut parts = content_range.split_whitespace();
        if parts.next().unwrap_or("") != "bytes" {
            return Err(HfDownloadError::Other(format!(
                "server did not honor the requested byte range: {content_range}"
            )));
        }
        let spec = parts.next().unwrap_or("");
        let (bounds, size_s) = spec.split_once('/').ok_or_else(|| {
            HfDownloadError::Other(format!(
                "server did not honor the requested byte range: {content_range}"
            ))
        })?;
        let total: u64 = size_s.parse().map_err(|_| {
            HfDownloadError::Other(format!(
                "server did not honor the requested byte range: {content_range}"
            ))
        })?;
        match bounds.split('-').collect::<Vec<_>>().as_slice() {
            [first, last] if *first == "0" && *last == "0" => {}
            _ => {
                return Err(HfDownloadError::Other(format!(
                    "server returned a different byte range: {content_range}"
                )));
            }
        }
        let etag = strong_etag(
            response
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        );
        Ok(RemoteInfo {
            total,
            ranged: true,
            etag,
        })
    } else if status == 200 {
        let total = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let etag = strong_etag(
            response
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        );
        Ok(RemoteInfo {
            total,
            ranged: false,
            etag,
        })
    } else {
        Err(HfDownloadError::Transport {
            url: url.to_string(),
            reason: format!("unexpected download probe status: {status}"),
        })
    }
}

/// Rename a finished download into place, waiting out a transient hold on the file (Windows AV
/// scans) — same policy as the PM downloader. Never falls back to copying.
fn replace_when_released(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut delay = Duration::from_millis(100);
    loop {
        match fs::rename(tmp, dest) {
            Ok(()) => return Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(2));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Durable partial state for one URL: the covered prefix plus the identity it was fetched under.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PartialSidecar {
    total: u64,
    etag: String,
}

fn url_key(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Fetch every row of a plan (upstream `_download_job` semantics): existing destinations are
/// reused, partials resume from their durable prefix, and the pause flag is checked between
/// chunks. `progress` receives (done_bytes, total_bytes_known) ticks for the whole job — the
/// denominator comes from probing the whole plan first (PM downloader behavior).
pub async fn download_rows<P: FnMut(u64, u64) + Send>(
    client: &reqwest::Client,
    rows: &[PlanRow],
    partials_dir: &Path,
    pause: &AtomicBool,
    progress: &mut P,
) -> Result<(), HfDownloadError> {
    // Validate the plan before reporting a denominator (upstream policy): every URL must be
    // https or loopback-http for test servers.
    for row in rows {
        if !url_allowed(&row.url) {
            return Err(HfDownloadError::Other(format!(
                "refusing non-https url: {}",
                row.url
            )));
        }
    }

    // Probe the whole plan first so progress has a denominator.
    let mut remotes: Vec<Option<RemoteInfo>> = Vec::with_capacity(rows.len());
    for row in rows {
        if existing_dest_ok(row) {
            remotes.push(None);
            continue;
        }
        match probe(client, &row.url).await {
            Ok(info) => remotes.push(Some(info)),
            Err(e) => return Err(e),
        }
    }

    let total: u64 = rows
        .iter()
        .zip(remotes.iter())
        .map(|(row, remote)| match remote {
            Some(r) if r.total > 0 => r.total,
            _ => row.size_bytes,
        })
        .sum();

    // Bytes of fully completed rows (existing dests + finished transfers).
    let mut completed: u64 = 0;
    for (row, remote) in rows.iter().zip(&remotes) {
        if existing_dest_ok(row) {
            // Unpinned model files are accepted as-is (upstream policy).
            completed += row.dest.metadata().map(|m| m.len()).unwrap_or(0);
            progress(completed, total);
            continue;
        }
        let remote = remote.as_ref().expect("probed above");
        transfer_one(
            client,
            row,
            remote,
            partials_dir,
            pause,
            completed,
            total,
            progress,
        )
        .await?;
        // The destination is in place now — count its real size.
        completed += row.dest.metadata().map(|m| m.len()).unwrap_or(remote.total);
    }

    // Final tick: the whole plan is accounted for (upstream PM's closing `p(done, total)`).
    progress(completed.max(total), total);
    Ok(())
}

fn url_allowed(url: &str) -> bool {
    const LOOPBACK_PREFIXES: [&str; 3] =
        ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"];
    url.starts_with("https://") || LOOPBACK_PREFIXES.iter().any(|p| url.starts_with(p))
}

fn existing_dest_ok(row: &PlanRow) -> bool {
    row.dest.is_file()
}

/// Publish the durable prefix: fsync the data, then atomically write the identity sidecar so a
/// later run can resume from exactly this point (upstream `_write_sidecar`).
fn publish_partial(
    file: &mut File,
    side: &Path,
    remote: &RemoteInfo,
) -> Result<(), HfDownloadError> {
    file.sync_all()
        .map_err(|e| HfDownloadError::Other(format!("partial sync failed: {e}")))?;
    let record = PartialSidecar {
        total: remote.total,
        etag: remote.etag.clone(),
    };
    if let Ok(text) = serde_json::to_string(&record) {
        let tmp = side.with_extension("tmp");
        let _ = fs::write(&tmp, text);
        let _ = fs::rename(tmp, side);
    }
    Ok(())
}

/// Transfer one source to its destination with resume support (upstream `transfer_one`).
/// `base_done` is the job total contributed by earlier rows; ticks report `base_done + written`.
#[allow(clippy::too_many_arguments)] // mirrors upstream `transfer_one`'s parameter list
async fn transfer_one<P: FnMut(u64, u64) + Send>(
    client: &reqwest::Client,
    row: &PlanRow,
    remote: &RemoteInfo,
    partials_dir: &Path,
    pause: &AtomicBool,
    base_done: u64,
    total: u64,
    progress: &mut P,
) -> Result<(), HfDownloadError> {
    fs::create_dir_all(partials_dir).map_err(|e| HfDownloadError::Other(e.to_string()))?;

    let key = url_key(&row.url);
    let part = partials_dir.join(format!("{key}.part"));
    let side = partials_dir.join(format!("{key}.sidecar.json"));

    // Resume from the durable prefix when the representation identity still matches.
    let mut start: u64 = 0;
    if remote.ranged
        && let Ok(text) = fs::read_to_string(&side)
        && let Ok(rec) = serde_json::from_str::<PartialSidecar>(&text)
    {
        if rec.total == remote.total && rec.etag == remote.etag {
            start = fs::metadata(&part)
                .map(|m| m.len())
                .unwrap_or(0)
                .min(remote.total);
        } else {
            // Representation identity changed: restart, don't mix bytes.
            let _ = fs::remove_file(&part);
        }
    }

    let mut request = client.get(&row.url);
    if start > 0 && remote.ranged {
        request = request.header("Range", format!("bytes={start}-"));
    }

    let mut response = request
        .header("User-Agent", UA)
        .header("Accept-Encoding", "identity")
        .send()
        .await
        .map_err(|e| HfDownloadError::Transport {
            url: row.url.clone(),
            reason: e.to_string(),
        })?;

    let status = response.status().as_u16();
    if status != 200 && status != 206 {
        return Err(HfDownloadError::Transport {
            url: row.url.clone(),
            reason: format!("unexpected download status: {status}"),
        });
    }

    // Open the partial without truncating when a durable prefix is resumed; fresh transfers
    // (start == 0) truncate so a stale partial from an earlier run is overwritten from byte zero
    // (upstream opens "w+b" when there is no durable coverage).
    let mut file = File::options()
        .create(true)
        .write(true)
        .truncate(start == 0)
        .open(&part)
        .map_err(|e| HfDownloadError::Other(format!("cannot open partial: {e}")))?;
    if start > 0 && remote.ranged {
        file.seek(std::io::SeekFrom::End(0))
            .map_err(|e| HfDownloadError::Other(format!("cannot seek partial: {e}")))?;
    }

    let mut written = start;
    loop {
        // `chunk()` yields None at end of stream (reqwest 0.12).
        let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| HfDownloadError::Transport {
                url: row.url.clone(),
                reason: e.to_string(),
            })?
        else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        // Pause is checked between chunks — the transfer stops at the next chunk boundary. The
        // durable prefix is published before parking (upstream writes the sidecar before checking
        // pause), so a resume continues from here instead of re-fetching.
        if pause.load(Ordering::Relaxed) {
            publish_partial(&mut file, &side, remote)?;
            return Err(HfDownloadError::Paused);
        }
        file.write_all(&chunk)
            .map_err(|e| HfDownloadError::Other(format!("partial write failed: {e}")))?;
        written += chunk.len() as u64;
        progress(base_done.saturating_add(written), total);
    }

    // Publish the durable prefix before finishing (fsync data first).
    publish_partial(&mut file, &side, remote)?;

    // Complete: a ranged transfer must cover the whole representation.
    if remote.ranged && written < remote.total {
        return Err(HfDownloadError::Other(format!(
            "incomplete transfer for {}: {} of {} bytes",
            row.url, written, remote.total
        )));
    }

    let dest_parent = row.dest.parent();
    if let Some(parent) = dest_parent {
        fs::create_dir_all(parent).map_err(|e| HfDownloadError::Other(e.to_string()))?;
    }
    let part_for_rename = part.clone();
    let dest_for_rename = row.dest.clone();
    tokio::task::spawn_blocking(move || replace_when_released(&part_for_rename, &dest_for_rename))
        .await
        .map_err(|e| HfDownloadError::Other(format!("rename worker failed: {e}")))?
        .map_err(|e| HfDownloadError::Other(format!("rename failed: {e}")))?;
    let _ = fs::remove_file(&side);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_segment_keeps_unreserved() {
        assert_eq!(
            encode_segment("unsloth/Qwen3.8-27B-GGUF"),
            "unsloth%2FQwen3.8-27B-GGUF"
        );
        assert_eq!(encode_segment("a b/c~d_e.f-x"), "a%20b%2Fc~d_e.f-x");
    }

    #[test]
    fn encode_path_keeps_slashes() {
        assert_eq!(
            encode_path("UD-IQ4_XS/model-00001-of-00003.gguf"),
            "UD-IQ4_XS/model-00001-of-00003.gguf"
        );
    }

    #[test]
    fn group_files_singles_and_splits() {
        let files = vec![
            serde_json::json!({"path": "model-Q8_0.gguf", "size": 100}),
            serde_json::json!({"path": "sub/model-UD-Q4_K_M-00002-of-00003.gguf", "size": 300}),
            serde_json::json!({"path": "sub/model-UD-Q4_K_M-00001-of-00003.gguf", "size": 10}),
            serde_json::json!({"path": "sub/model-UD-Q4_K_M-00003-of-00003.gguf", "size": 200}),
            serde_json::json!({"path": "mmproj-BF16.gguf", "size": 50}), // excluded: projector
            serde_json::json!({"path": "mtp-model-Q8_0.gguf", "size": 40}), // excluded: MTP head
            serde_json::json!({"path": "model-draft-Q4.gguf", "size": 30}), // excluded: draft
            serde_json::json!({"path": "README.md", "size": 5}),         // not a GGUF
        ];
        let groups = group_repo_files(&files);
        assert_eq!(groups.len(), 2);
        // Largest quant first. The label is the quant token of the (full) stem — upstream
        // `_quant_label` finds "Q4_K_M" inside "sub/model-UD-Q4_K_M".
        assert_eq!(groups[0].label, "Q4_K_M");
        assert_eq!(groups[0].total_bytes, 510);
        assert_eq!(groups[0].paths.len(), 3);
        assert_eq!(
            groups[0].paths[0],
            "sub/model-UD-Q4_K_M-00001-of-00003.gguf"
        ); // parts in order
        assert_eq!(groups[1].label, "Q8_0");
        assert_eq!(groups[1].total_bytes, 100);
    }

    #[test]
    fn quant_label_extraction() {
        // Upstream `_QUANT_RE` finds the first (IQ|Q)\d[_A-Z0-9]* token — "UD-" is not part of it.
        assert_eq!(quant_label("model-UD-Q4_K_M.gguf"), "Q4_K_M");
        assert_eq!(quant_label("model-IQ2_XXS.gguf"), "IQ2_XXS");
        assert_eq!(quant_label("model-BF16.gguf"), "BF16");
        // No quant token: the file name itself, unchanged (upstream fallback).
        assert_eq!(quant_label("plain-name.gguf"), "plain-name.gguf");
    }

    #[test]
    fn split_suffix_parsing() {
        let (stem, i, total) = split_suffix("a/b/model-00012-of-00034.gguf").unwrap();
        assert_eq!(stem, "a/b/model");
        assert_eq!((i, total), (12, 34));
        assert!(split_suffix("model.gguf").is_none());
    }

    #[test]
    fn url_allowed_policy() {
        assert!(url_allowed("https://huggingface.co/x"));
        assert!(url_allowed("http://127.0.0.1:8000/x"));
        assert!(url_allowed("http://localhost:8000/x"));
        assert!(!url_allowed("http://example.com/x"));
        assert!(!url_allowed("ftp://huggingface.co/x"));
    }

    #[test]
    fn resolve_url_shape() {
        let client = HfClient::new(DEFAULT_HF_BASE_URL);
        assert_eq!(
            client.resolve_url("unsloth/Qwen3.8-27B-GGUF", "Qwen3.8-27B.gguf", "main"),
            "https://huggingface.co/unsloth%2FQwen3.8-27B-GGUF/resolve/main/Qwen3.8-27B.gguf"
        );
    }

    #[test]
    fn strong_etag_requires_quotes() {
        assert_eq!(strong_etag("\"abc123\""), "\"abc123\"");
        assert_eq!(strong_etag("W/\"abc\""), "");
        assert_eq!(strong_etag(""), "");
    }

    #[tokio::test]
    async fn search_and_tree_against_mock_server() {
        // In-test axum mock of the HF API shape. The client sends the repo as one percent-encoded
        // segment ("acme%2FSmall-GGUF"); axum captures it in `{repo}` and decodes it back.
        use axum::{Json, Router, extract::Path, routing::get};

        let app = Router::new()
            .route(
                "/api/models",
                get(|| async {
                    Json(serde_json::json!([
                        {"id": "acme/Small-GGUF", "downloads": 42, "likes": 7, "lastModified": "2026-01-01T00:00:00Z", "gated": false},
                        {"id": "acme/Gated-GGUF", "downloads": 3, "likes": 1, "lastModified": "2026-02-01T00:00:00Z", "gated": true}
                    ]))
                }),
            )
            .route(
                "/api/models/{repo}/tree/main",
                get(|Path(repo): Path<String>| async move {
                    assert_eq!(repo, "acme/Small-GGUF"); // percent-decoded capture
                    Json(serde_json::json!([
                        {"path": "small-Q4_K_M.gguf", "size": 1000},
                        {"path": "mmproj-BF16.gguf", "size": 5}
                    ]))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });

        invalidate_hf_cache();
        let client = HfClient::new(&format!("http://127.0.0.1:{port}"));

        let hits = client
            .search_models("small", 20)
            .await
            .expect("search works");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].repo, "acme/Small-GGUF");
        assert_eq!(hits[0].downloads, 42);
        assert!(!hits[0].gated);
        assert!(hits[1].gated);

        let files = client
            .repo_files("acme/Small-GGUF")
            .await
            .expect("tree works");
        assert_eq!(files.len(), 1); // mmproj excluded
        assert_eq!(files[0].paths, vec!["small-Q4_K_M.gguf".to_string()]);
        assert_eq!(files[0].total_bytes, 1000);
    }

    #[tokio::test]
    async fn download_rows_range_resume_and_pause() {
        use axum::{Router, routing::get};

        // A file server with Range support: 1 KiB of deterministic bytes.
        const SIZE: usize = 1024;
        let payload: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();

        async fn serve_range(
            axum::extract::State(state): axum::extract::State<std::sync::Arc<Vec<u8>>>,
            headers: axum::http::HeaderMap,
        ) -> axum::response::Response {
            use axum::body::Body;
            let range = headers
                .get("range")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if let Some(spec) = range.strip_prefix("bytes=") {
                // The probe asks for the first byte only.
                if spec == "0-0" && !state.is_empty() {
                    return axum::response::Response::builder()
                        .status(206)
                        .header("content-range", format!("bytes 0-0/{}", state.len()))
                        .header("etag", "\"test-etag\"")
                        .body(Body::from(vec![state[0]]))
                        .unwrap();
                }
                // Resume requests use "N-" suffixes.
                if let Ok(start) = spec.trim_end_matches('-').parse::<usize>()
                    && start < payload_len(&state)
                {
                    let body = state[start..].to_vec();
                    return axum::response::Response::builder()
                        .status(206)
                        .header(
                            "content-range",
                            format!(
                                "bytes {start}-/{}/{}",
                                start + body.len() - 1,
                                state.len()
                            ),
                        )
                        .header("etag", "\"test-etag\"")
                        .body(Body::from(body))
                        .unwrap();
                }
            }
            axum::response::Response::builder()
                .status(200)
                .header("content-length", state.len())
                .header("etag", "\"test-etag\"")
                .body(Body::from((*state).clone()))
                .unwrap()
        }

        fn payload_len(p: &[u8]) -> usize {
            p.len()
        }

        let data = std::sync::Arc::new(payload.clone());
        let app = Router::new()
            .route("/resolve/main/file.gguf", get(serve_range))
            .with_state(std::sync::Arc::clone(&data));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });

        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("file.gguf");
        let partials = tmp.path().join(".partials");
        let client = reqwest::Client::new();
        let url = format!("http://127.0.0.1:{port}/resolve/main/file.gguf");

        // 1) Full download with progress ticks.
        let rows = vec![PlanRow {
            url: url.clone(),
            dest: dest.clone(),
            size_bytes: SIZE as u64,
        }];
        let pause = AtomicBool::new(false);
        let mut last_total: Option<u64> = None;
        download_rows(&client, &rows, &partials, &pause, &mut |done, total| {
            last_total = Some(total);
            assert!(done <= SIZE as u64);
        })
        .await
        .expect("download completes");
        assert_eq!(fs::read(&dest).unwrap(), payload);
        assert_eq!(last_total, Some(SIZE as u64));

        // 2) Pause mid-transfer: pre-seed a partial covering half the file, then pause.
        let dest2 = tmp.path().join("file2.gguf");
        let url2 = format!("http://127.0.0.1:{port}/resolve/main/file.gguf"); // same content
        let rows2 = vec![PlanRow {
            url: url2.clone(),
            dest: dest2.clone(),
            size_bytes: SIZE as u64,
        }];

        // Simulate a previous partial run: write the first 512 bytes + sidecar.
        fs::create_dir_all(&partials).unwrap();
        let key = url_key(&url2);
        let part_path = partials.join(format!("{key}.part"));
        fs::write(&part_path, &payload[..512]).unwrap();
        let sidecar = PartialSidecar {
            total: SIZE as u64,
            etag: "\"test-etag\"".into(),
        };
        fs::write(
            partials.join(format!("{key}.sidecar.json")),
            serde_json::to_string(&sidecar).unwrap(),
        )
        .unwrap();

        // Pause immediately → the engine must stop at the first chunk boundary with Paused.
        let pause2 = AtomicBool::new(true);
        let err = download_rows(&client, &rows2, &partials, &pause2, &mut |_, _| {})
            .await
            .expect_err("paused transfer reports Paused");
        assert!(matches!(err, HfDownloadError::Paused));

        // 3) Resume: unpause → the durable prefix is reused and the file completes.
        let pause3 = AtomicBool::new(false);
        download_rows(&client, &rows2, &partials, &pause3, &mut |_, _| {})
            .await
            .expect("resume completes");
        assert_eq!(fs::read(&dest2).unwrap(), payload);

        // 4) Re-run with the destination present: reused without a transfer.
        let pause4 = AtomicBool::new(false);
        download_rows(&client, &rows2, &partials, &pause4, &mut |_, _| {})
            .await
            .expect("existing dest is reused");

        // 5) Stale partial from an interrupted run (no sidecar): the fresh transfer must
        // overwrite it from byte zero — upstream opens "w+b" without durable coverage.
        fs::remove_file(&dest2).unwrap();
        fs::write(part_path, vec![0u8; SIZE + 128]).unwrap(); // stale and longer than the file
        let pause5 = AtomicBool::new(false);
        download_rows(&client, &rows2, &partials, &pause5, &mut |_, _| {})
            .await
            .expect("stale partial is replaced");
        assert_eq!(fs::read(&dest2).unwrap(), payload);
    }

    #[tokio::test]
    async fn download_rejects_non_https() {
        let tmp = tempfile::TempDir::new().unwrap();
        let rows = vec![PlanRow {
            url: "http://example.com/file.gguf".into(),
            dest: tmp.path().join("file.gguf"),
            size_bytes: 0,
        }];
        let client = reqwest::Client::new();
        let pause = AtomicBool::new(false);
        let err = download_rows(&client, &rows, tmp.path(), &pause, &mut |_, _| {})
            .await
            .expect_err("non-https is refused");
        assert!(matches!(err, HfDownloadError::Other(_)));
    }
}
