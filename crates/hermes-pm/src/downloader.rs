//! Resumable, hash-verified downloads (port of upstream `pm/downloader.py`).
//!
//! Every large fetch goes through this one downloader: pm packages (pinned
//! sha256 from lock.json) and unpinned files where the catalog may lag an
//! upstream re-upload (sha256 optional per source).
//!
//! Partial state is the downloader's own. Files land in a managed partials
//! area keyed by sha256(url); complete bytes are copied to destination-local
//! staging before atomic replacement, so a failed copy leaves the old
//! destination intact. A ranged remote with a pinned hash (or strong ETag)
//! resumes from durable ranges recorded in a sidecar; an unidentified data
//! restarts instead of mixing bytes from different upstream versions.
//!
//! Only `https://` URLs are accepted, plus plain-http loopback for test
//! servers (upstream policy).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) hermes-pm-rust/1.0";
const CONNECTIONS: usize = 8;

/// A single download source (upstream `Source`).
#[derive(Debug, Clone)]
pub struct Source {
    pub url: String,
    pub dest: PathBuf,
    /// Pinned sha256; empty = no integrity check.
    pub sha256: String,
    /// Fallback URLs tried in order after the primary (the pinned mirror).
    pub fallbacks: Vec<String>,
}

impl Source {
    pub fn new(url: impl Into<String>, dest: impl Into<PathBuf>) -> Self {
        Self {
            url: url.into(),
            dest: dest.into(),
            sha256: String::new(),
            fallbacks: vec![],
        }
    }

    pub fn with_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.sha256 = sha256.into();
        self
    }

    pub fn with_fallbacks(mut self, fallbacks: Vec<String>) -> Self {
        self.fallbacks = fallbacks;
        self
    }
}

/// Downloader failures (upstream `DownloadError` family).
#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    #[error("sha256 mismatch for {url}: pinned {pinned}, got {actual}")]
    HashMismatch {
        url: String,
        pinned: String,
        actual: String,
    },
    #[error("download failed from {url}: {reason}")]
    Transport {
        url: String,
        reason: String,
        status: Option<u16>,
    },
    #[error("download paused: {0}")]
    Paused(String),
    #[error("{0}")]
    Other(String),
}

impl DownloadError {
    /// Whether a fallback source may be tried after this failure (upstream
    /// `fallback_allowed`): 401/403/404/410, any 5xx — and connection-level
    /// failures with no HTTP status at all (refused/reset/timeout/DNS), which
    /// upstream treats as transient or unresolved: the pinned mirror is a
    /// different host and the hash still guards the bytes.
    pub fn fallback_allowed(&self) -> bool {
        matches!(
            self,
            DownloadError::Transport { status, .. } if status.is_none() || matches!(status, Some(s) if *s == 401 || *s == 403 || *s == 404 || *s == 410 || *s >= 500)
        )
    }
}

#[derive(Debug, Clone)]
struct Remote {
    total: u64,
    ranged: bool,
    etag: String,
}

/// Progress reporting for the whole job (upstream `progress` callback).
pub struct Progress<'a> {
    inner: Option<&'a mut dyn FnMut(u64, u64)>,
    done: u64,
}

impl<'a> Progress<'a> {
    pub fn new(inner: Option<&'a mut dyn FnMut(u64, u64)>) -> Self {
        Self { inner, done: 0 }
    }

    /// Report progress for one source; `done`/`total` are that source's numbers.
    pub fn tick(&mut self, done: u64, total: u64) {
        if let Some(p) = self.inner.as_deref_mut() {
            p(done + self.done, total);
        }
    }

    /// Add a fully completed source to the running total.
    pub fn add_done(&mut self, bytes: u64) {
        self.done += bytes;
    }

    pub fn done_bytes(&self) -> u64 {
        self.done
    }
}

fn is_loopback_url_host(url: &reqwest::Url) -> bool {
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

fn is_blocked_download_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_unspecified()
                || oct[0] == 0
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || oct == [100, 100, 100, 200]
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local() {
                return true;
            }
            if v6.is_loopback() {
                return false;
            }
            let seg = v6.segments();
            let is_aws_imds = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_nat64 = seg[0] == 0x0064
                && seg[1] == 0xff9b
                && ((seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) || seg[2] == 0x0001);
            if is_aws_imds || is_ula || is_nat64 {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_download_ip(std::net::IpAddr::V4(mapped));
            }
            if seg[0..6] == [0, 0, 0, 0, 0, 0] {
                return true;
            }
            false
        }
    }
}

pub(crate) fn url_allowed(raw: &str) -> Result<(), DownloadError> {
    let parsed = reqwest::Url::parse(raw.trim()).map_err(|e| {
        DownloadError::Other(format!("refusing invalid download url '{raw}': {e}"))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DownloadError::Other(format!(
            "refusing url with embedded credentials: {raw}"
        )));
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty()
        || matches!(
            host.as_str(),
            "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data" | "local"
        )
        || host.ends_with(".localhost")
        || host.ends_with(".local")
    {
        return Err(DownloadError::Other(format!(
            "refusing blocked metadata/local hostname in url: {raw}"
        )));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && is_blocked_download_ip(ip)
    {
        return Err(DownloadError::Other(format!(
            "refusing metadata/link-local/reserved ip in url: {raw}"
        )));
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            if matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
                Ok(())
            } else {
                Err(DownloadError::Other(format!("refusing non-https url: {raw}")))
            }
        }
        _ => Err(DownloadError::Other(format!("refusing unsupported scheme in url: {raw}"))),
    }
}

pub(crate) fn redirect_allowed(
    target: &reqwest::Url,
    previous: &[reqwest::Url],
) -> Result<(), &'static str> {
    if previous.len() > 8 {
        return Err("too many redirects");
    }
    if url_allowed(target.as_str()).is_err() {
        return Err("redirect to disallowed url blocked");
    }
    if is_loopback_url_host(target) && previous.iter().any(|prev| !is_loopback_url_host(prev)) {
        return Err("redirect from non-loopback origin to loopback blocked");
    }
    Ok(())
}

fn strong_etag(value: &str) -> String {
    if value.starts_with('"') && value.ends_with('"') {
        value.to_string()
    } else {
        String::new()
    }
}

/// Probe a URL the way upstream does: `Range: bytes=0-0`. A 206 with a valid
/// Content-Range proves range support and yields the total size; a 200 yields
/// an (possibly unknown) length without range support.
fn probe(client: &reqwest::blocking::Client, url: &str) -> Result<Remote, DownloadError> {
    let mut response = client
        .get(url)
        .header("User-Agent", UA)
        .header("Accept-Encoding", "identity")
        .header("Range", "bytes=0-0")
        .send()
        .map_err(|e| DownloadError::Transport {
            url: url.to_string(),
            reason: e.to_string(),
            status: None,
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
        let unit = parts.next().unwrap_or("");
        if unit != "bytes" {
            return Err(DownloadError::Other(format!(
                "server did not honor the requested byte range: {content_range}"
            )));
        }
        let spec = parts.next().unwrap_or("");
        let (bounds, size_s) = match spec.split_once('/') {
            Some(x) => x,
            None => {
                return Err(DownloadError::Other(format!(
                    "server did not honor the requested byte range: {content_range}"
                )));
            }
        };
        let total = match size_s.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                return Err(DownloadError::Other(format!(
                    "server did not honor the requested byte range: {content_range}"
                )));
            }
        };
        match bounds.split('-').collect::<Vec<_>>().as_slice() {
            [first, last] if *first == "0" && *last == "0" => {}
            _ => {
                return Err(DownloadError::Other(format!(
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
        let mut first = [0u8; 1];
        response
            .read_exact(&mut first)
            .map_err(|e| DownloadError::Transport {
                url: url.to_string(),
                reason: e.to_string(),
                status: Some(status),
            })?;
        Ok(Remote {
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
        Ok(Remote {
            total,
            ranged: false,
            etag,
        })
    } else {
        Err(DownloadError::Transport {
            url: url.to_string(),
            reason: format!("unexpected download probe status: {status}"),
            status: Some(status),
        })
    }
}

fn load_sidecar(side: &Path, part: &Path, remote: &Remote, sha256: &str) -> Vec<(u64, u64)> {
    let Ok(text) = fs::read_to_string(side) else {
        return vec![];
    };
    let Ok(data): Result<serde_json::Value, _> = serde_json::from_str(&text) else {
        return vec![];
    };
    if data.get("total").and_then(|v| v.as_u64()) != Some(remote.total)
        || data.get("etag").and_then(|v| v.as_str()) != Some(remote.etag.as_str())
        || data.get("sha256").and_then(|v| v.as_str()) != Some(sha256)
    {
        return vec![]; // representation identity changed: restart, don't mix bytes
    }
    let Ok(size) = fs::metadata(part).map(|m| m.len()) else {
        return vec![];
    };
    let mut ranges: Vec<(u64, u64)> = data
        .get("ranges")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|row| {
                    let row = row.as_array()?;
                    if row.len() != 2 {
                        return None;
                    }
                    let a = row[0].as_u64()?;
                    let b = row[1].as_u64()?;
                    (a < b && b <= size.min(remote.total)).then_some((a, b))
                })
                .collect()
        })
        .unwrap_or_default();
    ranges.sort_unstable();
    coalesce(ranges)
}

fn write_sidecar(
    side: &Path,
    part: &Path,
    covered: &[(u64, u64)],
    remote: &Remote,
    sha256: &str,
) -> std::io::Result<()> {
    // Fsync the data before publishing the durable snapshot.
    if let Ok(file) = File::options().read(true).write(true).open(part) {
        file.sync_all()?;
    }
    let record = serde_json::json!({
        "total": remote.total,
        "etag": remote.etag,
        "sha256": sha256,
        "ranges": covered.iter().map(|(a, b)| serde_json::json!([a, b])).collect::<Vec<_>>(),
    });
    let tmp = side.with_extension("tmp");
    fs::write(&tmp, record.to_string())?;
    fs::rename(&tmp, side)
}

/// Merge half-open [start, end) ranges into sorted, disjoint runs.
fn coalesce(ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut ranges = ranges;
    // Upstream sorts before merging; parallel workers push unsorted.
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (a, b) in ranges
        .into_iter()
        .filter(|(_, b)| *b > 0)
        .map(|(a, b)| (a, b.max(a + 1)))
    {
        if let Some(last) = out.last_mut()
            && a <= last.1
        {
            last.1 = last.1.max(b);
            continue;
        }
        out.push((a, b));
    }
    out
}

/// The gaps in [0, total) not covered by the coalesced bitmap.
fn missing(total: u64, covered: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut missing = Vec::new();
    let mut cursor = 0u64;
    for (a, b) in covered {
        if *a > cursor {
            missing.push((cursor, *a));
        }
        cursor = cursor.max(*b);
    }
    if cursor < total {
        missing.push((cursor, total));
    }
    missing
}

fn existing_dest_ok(source: &Source) -> Result<bool, DownloadError> {
    if !source.dest.exists() {
        return Ok(false);
    }
    if !source.dest.is_file() {
        return Err(DownloadError::Other(format!(
            "download destination is not a file: {}",
            source.dest.display()
        )));
    }
    if source.sha256.is_empty() {
        return Ok(true); // unpinned model files are accepted as-is
    }
    match crate::store::sha256_file(&source.dest) {
        Ok(actual) => Ok(actual == source.sha256),
        Err(_) => Ok(false),
    }
}

/// Rename a finished download into place, waiting out a transient hold on the
/// file (Windows AV scans). Never falls back to copying.
fn replace_when_released(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut delay = Duration::from_millis(100);
    loop {
        match fs::rename(tmp, dest) {
            Ok(()) => return Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(2));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Fetch every source; return the destination paths. `progress` receives
/// (done_bytes, total_bytes_known) ticks for the whole job.
pub fn run_sources(
    sources: &[Source],
    partials_dir: &Path,
    progress: Option<&mut dyn FnMut(u64, u64)>,
) -> Result<Vec<PathBuf>, DownloadError> {
    // Validate the plan before reporting a denominator (upstream policy).
    for source in sources {
        if !source.fallbacks.is_empty() && !is_full_sha256(&source.sha256) {
            return Err(DownloadError::Other(
                "mirror fallback requires a full lowercase SHA256".to_string(),
            ));
        }
        for url in
            std::iter::once(source.url.as_str()).chain(source.fallbacks.iter().map(|s| s.as_str()))
        {
            url_allowed(url)?;
        }
    }

    let client = reqwest::blocking::Client::builder()
        .user_agent(UA)
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(120 * 60))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            match redirect_allowed(attempt.url(), attempt.previous()) {
                Ok(()) => attempt.follow(),
                Err(msg) => attempt.error(msg),
            }
        }))
        .build()
        .map_err(|e| DownloadError::Other(format!("cannot build http client: {e}")))?;

    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut progress = Progress::new(progress);
    for source in sources {
        if existing_dest_ok(source)? {
            progress.add_done(source.dest.metadata().map(|m| m.len()).unwrap_or(0));
            continue;
        }
        // Probe the whole plan first so progress has a denominator.
        let (chosen, remote) =
            try_sources(&source.url, &source.fallbacks, |url| probe(&client, url))?;
        totals.insert(source.dest.to_string_lossy().to_string(), remote.total);

        let size = transfer_one(
            &client,
            &Source {
                url: chosen,
                ..source.clone()
            },
            partials_dir,
            &mut progress,
        )?;
        progress.add_done(size);
    }

    let done = progress.done_bytes();
    if let Some(p) = progress.inner.as_deref_mut() {
        p(done, totals.values().sum());
    }
    Ok(sources.iter().map(|s| s.dest.clone()).collect())
}

fn is_full_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Try the primary URL then each fallback; a transport failure that does not
/// allow a fallback (or the last URL) is returned.
fn try_sources(
    url: &str,
    fallbacks: &[String],
    operation: impl Fn(&str) -> Result<Remote, DownloadError>,
) -> Result<(String, Remote), DownloadError> {
    let urls: Vec<String> = std::iter::once(url.to_string())
        .chain(fallbacks.iter().cloned())
        .collect();
    let mut failures: Vec<DownloadError> = Vec::new();
    for (index, candidate) in urls.iter().enumerate() {
        match operation(candidate) {
            Ok(remote) => return Ok((candidate.clone(), remote)),
            Err(err @ DownloadError::Transport { .. }) => {
                failures.push(err);
                if !failures.last().unwrap().fallback_allowed() || index == urls.len() - 1 {
                    return Err(if failures.len() == 1 {
                        failures.pop().unwrap()
                    } else {
                        DownloadError::Other(
                            failures
                                .iter()
                                .map(|e| e.to_string())
                                .collect::<Vec<_>>()
                                .join("\n"),
                        )
                    });
                }
            }
            Err(other) => return Err(other),
        }
    }
    unreachable!("urls is non-empty")
}

/// Transfer one source to its destination with resume support. Returns the size.
fn transfer_one(
    client: &reqwest::blocking::Client,
    source: &Source,
    partials_dir: &Path,
    progress: &mut Progress,
) -> Result<u64, DownloadError> {
    fs::create_dir_all(partials_dir).map_err(|e| DownloadError::Other(e.to_string()))?;
    let key = crate::store::sha256_hex(source.url.as_bytes());
    let part = partials_dir.join(format!("{key}.part"));
    let side = partials_dir.join(format!("{key}.ranges"));

    if existing_dest_ok(source)? {
        return Ok(source.dest.metadata().map(|m| m.len()).unwrap_or(0));
    }

    // Re-probe after any wait; load durable ranges for resume.
    let remote = probe(client, &source.url)?;
    let resumable =
        remote.total > 0 && (remote.ranged || !remote.etag.is_empty() || !source.sha256.is_empty());
    let covered = if remote.ranged && (!source.sha256.is_empty() || !remote.etag.is_empty()) {
        load_sidecar(&side, &part, &remote, &source.sha256)
    } else {
        vec![]
    };

    // Preallocate the flat .part (ranged writes seek into it).
    if remote.total > 0 && remote.ranged {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&part)
            .map_err(|e| DownloadError::Other(e.to_string()))?;
        file.set_len(remote.total)
            .map_err(|e| DownloadError::Other(e.to_string()))?;
    }

    if remote.ranged && resumable {
        fetch_ranged(client, source, &remote, &part, &side, covered, progress)?;
    } else {
        fetch_single(client, source, &remote, &part, &side, progress)?;
    }

    finalize(source, &part, &side)?;
    Ok(remote.total)
}

/// Stream the whole body sequentially into `part` (no range support).
fn fetch_single(
    client: &reqwest::blocking::Client,
    source: &Source,
    remote: &Remote,
    part: &Path,
    side: &Path,
    progress: &mut Progress,
) -> Result<(), DownloadError> {
    let mut response = client
        .get(&source.url)
        .header("User-Agent", UA)
        .header("Accept-Encoding", "identity")
        .send()
        .map_err(|e| DownloadError::Transport {
            url: source.url.clone(),
            reason: e.to_string(),
            status: None,
        })?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(DownloadError::Transport {
            url: source.url.clone(),
            reason: format!("unexpected download status: {status}"),
            status: Some(status),
        });
    }
    if !remote.etag.is_empty()
        && strong_etag(
            response
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        ) != remote.etag
    {
        return Err(DownloadError::Other(
            "remote representation changed during download".to_string(),
        ));
    }

    let mut file = File::create(part).map_err(|e| DownloadError::Other(e.to_string()))?;
    let declared = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let mut position: u64 = 0;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = response
            .read(&mut buf)
            .map_err(|e| DownloadError::Transport {
                url: source.url.clone(),
                reason: e.to_string(),
                status: None,
            })?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])
            .map_err(|e| DownloadError::Other(e.to_string()))?;
        position += n as u64;
        progress.tick(position, remote.total);
    }
    file.sync_all().ok();
    write_sidecar(side, part, &[(0, position)], remote, &source.sha256)
        .map_err(|e| DownloadError::Other(e.to_string()))?;

    let expected = declared.or(remote.total.checked_mul(1)).filter(|t| *t > 0);
    if let Some(expected) = expected
        && position < expected
    {
        return Err(DownloadError::Other(format!(
            "download incomplete ({position} bytes, expected {expected})"
        )));
    }
    Ok(())
}

/// Fetch the missing ranges in parallel into the preallocated `part`.
fn fetch_ranged(
    client: &reqwest::blocking::Client,
    source: &Source,
    remote: &Remote,
    part: &Path,
    side: &Path,
    mut covered: Vec<(u64, u64)>,
    progress: &mut Progress,
) -> Result<(), DownloadError> {
    // Single pass over the missing ranges. Upstream retries transient network
    // errors inside this loop; the fork returns on first failure and relies on
    // sidecar checkpoint resume (documented seam vs upstream pm/downloader.py).
    let gaps = missing(remote.total, &covered);
    if !gaps.is_empty() {
        // Split the first gap across up to CONNECTIONS byte ranges (upstream policy).
        let mut ranges: Vec<(u64, u64)> = vec![];
        if covered.is_empty() && gaps.len() == 1 {
            let total = remote.total;
            for i in 0..CONNECTIONS as u64 {
                let start = i * total / CONNECTIONS as u64;
                let end = (i + 1) * total / CONNECTIONS as u64;
                if start < end {
                    ranges.push((start, end));
                }
            }
        } else {
            ranges = gaps.clone();
        }

        let file = Arc::new(Mutex::new(
            File::options()
                .read(true)
                .write(true)
                .open(part)
                .map_err(|e| DownloadError::Other(e.to_string()))?,
        ));
        let state: Arc<Mutex<Vec<(u64, u64)>>> = Arc::new(Mutex::new({
            let mut c = covered.clone();
            c.sort_unstable();
            c
        }));

        let mut handles = Vec::new();
        for (start, end) in ranges {
            let file = Arc::clone(&file);
            let state = Arc::clone(&state);
            // Workers are 'static: share the client via Arc, clone the rest.
            let client = reqwest::blocking::Client::clone(client);
            let source = source.clone();
            let remote = remote.clone();
            handles.push(std::thread::spawn(move || {
                read_range(&client, &source, &remote, start, end, &file, &state)
            }));
        }

        let mut errors: Vec<DownloadError> = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => errors.push(e),
                Err(_) => errors.push(DownloadError::Other("range worker panicked".to_string())),
            }
        }

        // Checkpoint the durable snapshot.
        let snapshot = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        write_sidecar(side, part, &snapshot, remote, &source.sha256)
            .map_err(|e| DownloadError::Other(e.to_string()))?;
        covered = coalesce(snapshot);
        progress.tick(covered.iter().map(|(a, b)| b - a).sum(), remote.total);

        if !errors.is_empty() {
            // A protocol-level range error invalidates the partial: restart clean.
            let count = errors.len();
            let fatal = errors.into_iter().find(|e| {
                if let DownloadError::Other(msg) = e {
                    msg.contains("byte range") || msg.contains("representation changed")
                } else {
                    false
                }
            });
            return match fatal {
                Some(e) => {
                    let _ = fs::remove_file(part);
                    let _ = fs::remove_file(side);
                    Err(e)
                }
                None => Err(DownloadError::Other(format!(
                    "range fetch failed: {count} error(s)"
                ))),
            };
        }
    }

    // Final coverage must span the whole file.
    if covered.iter().map(|(a, b)| b - a).sum::<u64>() != remote.total {
        return Err(DownloadError::Other(
            "download incomplete after ranged fetch".to_string(),
        ));
    }
    Ok(())
}

fn read_range(
    client: &reqwest::blocking::Client,
    source: &Source,
    remote: &Remote,
    start: u64,
    end: u64,
    file: &Arc<Mutex<File>>,
    state: &Arc<Mutex<Vec<(u64, u64)>>>,
) -> Result<(), DownloadError> {
    let mut request = client
        .get(&source.url)
        .header("User-Agent", UA)
        .header("Accept-Encoding", "identity")
        .header("Range", format!("bytes={start}-{}", end - 1));
    if !remote.etag.is_empty() {
        request = request.header("If-Range", &remote.etag);
    }
    let mut response = request.send().map_err(|e| DownloadError::Transport {
        url: source.url.clone(),
        reason: e.to_string(),
        status: None,
    })?;
    let status = response.status().as_u16();
    if status != 206 {
        return Err(DownloadError::Other(format!(
            "server did not honor the requested byte range (status {status})"
        )));
    }
    let content_range = response
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !content_range.contains(&format!("{}-{}/", start, end - 1)) {
        return Err(DownloadError::Other(format!(
            "server returned a different byte range or representation size: {content_range}"
        )));
    }

    let mut position = start;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        if position >= end {
            break;
        }
        let n = response
            .read(&mut buf)
            .map_err(|e| DownloadError::Transport {
                url: source.url.clone(),
                reason: e.to_string(),
                status: None,
            })?;
        if n == 0 {
            break;
        }
        let take = (n as u64).min(end - position);
        {
            let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
            file.seek(std::io::SeekFrom::Start(position))
                .map_err(|e| DownloadError::Other(e.to_string()))?;
            file.write_all(&buf[..take as usize])
                .map_err(|e| DownloadError::Other(e.to_string()))?;
        }
        position += take;
        {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.push((start, position));
        }
    }
    if position != end {
        return Err(DownloadError::Other(format!(
            "range body ended early at {position} (expected {end})"
        )));
    }
    Ok(())
}

/// Verify the pinned hash of `part`, then publish it to `source.dest` via a
/// destination-local staged copy + atomic rename.
fn finalize(source: &Source, part: &Path, side: &Path) -> Result<(), DownloadError> {
    if !source.sha256.is_empty() {
        let actual =
            crate::store::sha256_file(part).map_err(|e| DownloadError::Other(e.to_string()))?;
        if actual != source.sha256 {
            let _ = fs::remove_file(part);
            let _ = fs::remove_file(side);
            return Err(DownloadError::HashMismatch {
                url: source.url.clone(),
                pinned: source.sha256.clone(),
                actual,
            });
        }
    }
    if let Some(parent) = source.dest.parent() {
        fs::create_dir_all(parent).map_err(|e| DownloadError::Other(e.to_string()))?;
    }
    let staged = source.dest.with_file_name(format!(
        ".{}-download",
        source
            .dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
    ));
    {
        let mut target = File::create(&staged).map_err(|e| DownloadError::Other(e.to_string()))?;
        let mut incoming = File::open(part).map_err(|e| DownloadError::Other(e.to_string()))?;
        std::io::copy(&mut incoming, &mut target)
            .map_err(|e| DownloadError::Other(e.to_string()))?;
        target
            .sync_all()
            .map_err(|e| DownloadError::Other(e.to_string()))?;
    }
    if staged
        .metadata()
        .map_err(|e| DownloadError::Other(e.to_string()))?
        .len()
        != fs::metadata(part)
            .map_err(|e| DownloadError::Other(e.to_string()))?
            .len()
    {
        let _ = fs::remove_file(&staged);
        return Err(DownloadError::Other(
            "destination copy did not preserve the complete download".to_string(),
        ));
    }
    replace_when_released(&staged, &source.dest)
        .map_err(|e| DownloadError::Other(e.to_string()))?;
    let _ = fs::remove_file(&staged);
    // The published file is what the caller asked for; drop the partial.
    let _ = fs::remove_file(part);
    let _ = fs::remove_file(side);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A minimal in-process HTTP/1.1 mirror: serves one file for any path with
    /// full Range support (206 + Content-Range) and an ETag — enough for the
    /// downloader's probe/ranged/resume paths. One connection per request
    /// (Connection: close). The accept loop runs on its own thread; dropping
    /// the mirror closes the listener so the thread exits.
    struct MockMirror {
        port: u16,
        requests: Arc<AtomicUsize>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockMirror {
        fn start(body: Vec<u8>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(AtomicUsize::new(0));
            let thread_body = body.clone();
            let thread_requests = Arc::clone(&requests);
            let handle = std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let _ = handle_one(stream, &thread_body, &thread_requests);
                }
            });
            Self {
                port,
                requests,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/artifact.bin", self.port)
        }
    }

    impl Drop for MockMirror {
        fn drop(&mut self) {
            // Detach, don't join: the accept loop owns the listener (moved into
            // the thread), so joining would deadlock. Idle threads exit with
            // the test process.
            let _ = self.handle.take();
        }
    }

    fn handle_one(
        mut stream: TcpStream,
        body: &[u8],
        requests: &Arc<AtomicUsize>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line)? == 0 {
            return Ok(());
        }
        requests.fetch_add(1, Ordering::SeqCst);
        let mut headers: Vec<(String, String)> = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_lowercase(), v.trim().to_string()));
            }
        }
        let range = headers
            .iter()
            .find(|(k, _)| k == "range")
            .map(|(_, v)| v.clone());

        let (status, start, end) = match &range {
            Some(r) if r.starts_with("bytes=") => {
                let bounds = r.trim_start_matches("bytes=");
                let mut parts = bounds.split('-');
                let first: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let last: u64 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(body.len() as u64 - 1)
                    .min(body.len() as u64 - 1);
                ("206 Partial Content", first, last)
            }
            _ => ("200 OK", 0u64, (body.len() as u64).saturating_sub(1)),
        };

        let total = body.len();
        let etag = format!("\"mock-{}\"", total);
        let length = end.saturating_sub(start) + 1;
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nETag: {etag}\r\nConnection: close\r\n"
        );
        if status == "206 Partial Content" {
            response.push_str(&format!("Content-Range: bytes {start}-{end}/{total}\r\n"));
        } else {
            response.push_str(&format!("Content-Length: {length}\r\n"));
        }
        response.push_str("\r\n");

        stream.write_all(response.as_bytes())?;
        if status == "206 Partial Content" {
            stream.write_all(&body[start as usize..=end as usize])?;
        } else {
            stream.write_all(body)?;
        }
        Ok(())
    }

    fn payload(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn download_from_mock_mirror_verifies_hash() {
        let body = payload(7, 3 * 1024 * 1024 + 123); // > several chunks: exercises multi-range
        let mirror = MockMirror::start(body.clone());
        let sha = crate::store::sha256_hex(&body);

        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out/artifact.bin");
        let source = Source::new(mirror.url(), &dest).with_sha256(sha.clone());
        run_sources(&[source], &dir.path().join("partials"), None).unwrap();

        assert_eq!(fs::read(&dest).unwrap(), body);
        // The published fetch cache entry is gone from the partials area.
        assert!(
            !dir.path()
                .join(format!(
                    "partials/{}.part",
                    crate::store::sha256_hex(mirror.url().as_bytes())
                ))
                .exists()
        );
    }

    #[test]
    fn hash_mismatch_is_reported() {
        let body = payload(9, 1 << 20);
        let mirror = MockMirror::start(body.clone());
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("artifact.bin");
        let source = Source::new(mirror.url(), &dest).with_sha256("0".repeat(64));
        let err = run_sources(&[source], &dir.path().join("partials"), None).unwrap_err();
        match err {
            DownloadError::HashMismatch { pinned, actual, .. } => {
                assert_eq!(pinned, "0".repeat(64));
                assert_ne!(actual, "0".repeat(64));
            }
            other => panic!("expected HashMismatch, got {other:?}"),
        }
    }

    #[test]
    fn existing_pinned_dest_is_reused_without_download() {
        let body = payload(3, 1 << 20);
        let mirror = MockMirror::start(body.clone());
        let sha = crate::store::sha256_hex(&body);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("artifact.bin");
        fs::write(&dest, &body).unwrap();
        let before = mirror.requests.load(Ordering::SeqCst);
        let source = Source::new(mirror.url(), &dest).with_sha256(sha);
        run_sources(&[source], &dir.path().join("partials"), None).unwrap();
        assert_eq!(
            mirror.requests.load(Ordering::SeqCst),
            before,
            "no request for an already-pinned dest"
        );
    }

    #[test]
    fn non_https_url_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let source = Source::new("ftp://example.com/x", dir.path().join("x"));
        assert!(matches!(
            run_sources(&[source], dir.path(), None),
            Err(DownloadError::Other(_))
        ));
    }

    #[test]
    fn fallback_to_pinned_mirror_after_refused_primary() {
        // Primary: a closed port (connection refused → transport failure that
        // allows a fallback). Fallback: the real file on the mock mirror.
        let body = payload(5, 1 << 20);
        let mirror = MockMirror::start(body.clone());
        let sha = crate::store::sha256_hex(&body);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("artifact.bin");
        let source = Source::new("http://127.0.0.1:1/refused.bin", &dest)
            .with_sha256(sha.clone())
            .with_fallbacks(vec![mirror.url()]);
        run_sources(&[source], &dir.path().join("partials"), None).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn coalesce_and_missing_math() {
        let covered = coalesce(vec![(0, 10), (5, 20), (30, 40)]);
        assert_eq!(covered, vec![(0, 20), (30, 40)]);
        assert_eq!(missing(100, &covered), vec![(20, 30), (40, 100)]);
        assert_eq!(missing(100, &[]), vec![(0, 100)]);
    }

    #[test]
    fn sidecar_identity_change_invalidates_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("k.part");
        fs::write(&part, vec![0u8; 1024]).unwrap();
        let side = dir.path().join("k.ranges");
        let remote_old = Remote {
            total: 1024,
            ranged: true,
            etag: "\"a\"".into(),
        };
        write_sidecar(&side, &part, &[(0, 512)], &remote_old, "").unwrap();
        // Same total but a different ETag → no reusable ranges.
        let remote_new = Remote {
            total: 1024,
            ranged: true,
            etag: "\"b\"".into(),
        };
        assert!(load_sidecar(&side, &part, &remote_new, "").is_empty());
        // Matching identity → ranges survive.
        assert_eq!(load_sidecar(&side, &part, &remote_old, ""), vec![(0, 512)]);
    }

    #[test]
    fn resume_reuses_durable_ranges() {
        let body = payload(4, 2 * 1024 * 1024);
        let mirror = MockMirror::start(body.clone());
        let sha = crate::store::sha256_hex(&body);
        let dir = tempfile::tempdir().unwrap();
        let partials = dir.path().join("partials");
        fs::create_dir_all(&partials).unwrap();

        // Pre-seed the partial with the first half already present + sidecar.
        let key = crate::store::sha256_hex(mirror.url().as_bytes());
        let part = partials.join(format!("{key}.part"));
        fs::write(&part, &body[..1024 * 1024]).unwrap();
        // Extend to full size (ranged layout is preallocated).
        {
            let f = File::options().read(true).write(true).open(&part).unwrap();
            f.set_len(body.len() as u64).unwrap();
        }
        let side = partials.join(format!("{key}.ranges"));
        write_sidecar(
            &side,
            &part,
            &[(0, 1024 * 1024)],
            &Remote {
                total: body.len() as u64,
                ranged: true,
                etag: format!("\"mock-{}\"", body.len()),
            },
            &sha,
        )
        .unwrap();

        let dest = dir.path().join("artifact.bin");
        let source = Source::new(mirror.url(), &dest).with_sha256(sha);
        run_sources(&[source], &partials, None).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn progress_ticks_report_done_and_total() {
        let body = payload(1, 2 << 20);
        let mirror = MockMirror::start(body.clone());
        let sha = crate::store::sha256_hex(&body);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("artifact.bin");
        let source = Source::new(mirror.url(), &dest).with_sha256(sha);

        let mut last_done: u64 = 0;
        let mut saw_total = false;
        run_sources(
            &[source],
            &dir.path().join("partials"),
            Some(&mut |done, total| {
                last_done = done;
                if total == body.len() as u64 {
                    saw_total = true;
                }
            }),
        )
        .unwrap();
        assert!(saw_total, "progress reported the known total");
        assert_eq!(last_done, body.len() as u64);
    }

    #[test]
    fn url_allowed_blocks_userinfo_non_https_and_fragment_spoof() {
        assert!(url_allowed("https://example.com/pkg.tar.gz").is_ok());
        assert!(url_allowed("http://127.0.0.1:8080/a.bin").is_ok());
        assert!(url_allowed("http://[::1]:8080/a.bin").is_ok());
        assert!(url_allowed("http://localhost:8080/a.bin").is_ok());
        assert!(url_allowed("http://example.com/a.bin").is_err());
        assert!(url_allowed("https://user:pass@127.0.0.1/a.bin").is_err());
        assert!(url_allowed("http://127.0.0.1@evil.com/a.bin").is_err());
        assert!(url_allowed("file:///etc/passwd").is_err());
        assert!(url_allowed("http://evil.com#http://127.0.0.1:8080/").is_err());
        // Metadata and link-local IPs must be blocked even over https://
        assert!(url_allowed("https://169.254.169.254/latest/meta-data").is_err());
        assert!(url_allowed("https://[fd00:ec2::254]/latest/meta-data").is_err());
        assert!(url_allowed("https://[::169.254.169.254]/latest/meta-data").is_err());
        assert!(url_allowed("https://metadata.google.internal/v1").is_err());
        assert!(url_allowed("https://metadata.goog./v1").is_err());

        // Redirect policy: external origin -> loopback (http or https) MUST be blocked!
        let ext = reqwest::Url::parse("https://cdn.example.com/pkg.tar.gz").unwrap();
        let lo_http = reqwest::Url::parse("http://127.0.0.1:8808/api/status").unwrap();
        let lo_https = reqwest::Url::parse("https://localhost:8443/internal").unwrap();
        let lo_v6 = reqwest::Url::parse("http://[::1]:8808/internal").unwrap();
        assert!(redirect_allowed(&lo_http, std::slice::from_ref(&ext)).is_err());
        assert!(redirect_allowed(&lo_https, std::slice::from_ref(&ext)).is_err());
        assert!(redirect_allowed(&lo_v6, std::slice::from_ref(&ext)).is_err());
        // Loopback -> loopback redirect in local tests remains allowed
        let lo_mirror = reqwest::Url::parse("http://127.0.0.1:9000/blob.bin").unwrap();
        assert!(redirect_allowed(&lo_mirror, std::slice::from_ref(&lo_http)).is_ok());
    }
}
