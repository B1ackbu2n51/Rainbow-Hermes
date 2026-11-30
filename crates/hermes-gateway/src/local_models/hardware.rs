//! WP-3.2: Live hardware budget probe — port of upstream `hermes_cli/local_runtime/hardware.py`.
//!
//! Budget-source rule (upstream): discrete cards may trust the device query (measured honest
//! within rounding); unified-memory devices must budget from OS free physical memory minus
//! headroom — their device queries have been observed off by 3x in both directions. Every probe
//! here must work under a stripped PATH — gateway and service sessions don't inherit the
//! interactive environment.
//!
//! Documented seams vs. upstream (best-effort on Windows per the WP brief):
//! - The CUDA-driver-allocator pool probe (`nvcuda.dll` via ctypes) and the engine's own
//!   `--list-devices` fallback are not ported — they exist to detect unified-memory NVIDIA behind
//!   a carve-out, which requires the managed engine binary that this fork does not install.
//!   Unified detection therefore degrades to: no nvidia-smi answer → budget from RAM as UMA.
//! - The Vulkan/HIP accelerator device probe and the Windows integrated-GPU memory cap are not
//!   ported (no `hermes_platform.host` facts module); the no-discrete-card path budgets from full
//!   system RAM, which is the conservative direction for fit verdicts.
//! - nvidia-smi CSV parsing, the 4 s shared query cache, margin/headroom constants and the
//!   planning-vs-live split are ported verbatim.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::estimator::HardwareBudget;

const GIB: u64 = 1 << 30;
/// Reserve carved off the card before any grant (upstream `_MARGIN_FLOOR` / `_MARGIN_FRACTION`).
pub const MARGIN_FLOOR: u64 = 2 * GIB;
pub const MARGIN_FRACTION: f64 = 0.09;
/// UMA headroom: on unified-memory machines the model shares physical memory with everything else.
pub const UMA_HEADROOM_FRACTION: f64 = 0.20;

// ── RAM probe ────────────────────────────────────────────────────────────────────────

#[cfg(windows)]
mod winmem {
    use std::os::raw::{c_ulong, c_ulonglong};

    #[repr(C)]
    pub struct MemoryStatusEx {
        pub dw_length: c_ulong,
        pub dw_memory_load: c_ulong,
        pub ull_total_phys: c_ulonglong,
        pub ull_avail_phys: c_ulonglong,
        pub ull_total_page_file: c_ulonglong,
        pub ull_avail_page_file: c_ulonglong,
        pub ull_total_virtual: c_ulonglong,
        pub ull_avail_virtual: c_ulonglong,
        pub ull_avail_extended_virtual: c_ulonglong,
    }

    unsafe extern "system" {
        fn GlobalMemoryStatusEx(lpbuffer: *mut MemoryStatusEx) -> i32;
    }

    /// `GlobalMemoryStatusEx`, or None when the call fails (upstream `_windows_memory_status`).
    pub fn memory_status() -> Option<MemoryStatusEx> {
        let mut stat: MemoryStatusEx = unsafe { std::mem::zeroed() };
        stat.dw_length = std::mem::size_of::<MemoryStatusEx>() as c_ulong;
        // SAFETY: `stat` is a valid, fully initialized buffer of the size the API expects.
        let ok = unsafe { GlobalMemoryStatusEx(&mut stat) };
        if ok == 0 { None } else { Some(stat) }
    }
}

/// (total, available) physical memory, cross-platform stdlib (upstream `_ram_bytes`).
pub fn ram_bytes() -> (u64, u64) {
    #[cfg(windows)]
    if let Some(stat) = winmem::memory_status() {
        return (stat.ull_total_phys, stat.ull_avail_phys);
    }

    #[cfg(not(windows))]
    {
        // Linux: /proc/meminfo is the platform truth.
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            if let Some((total, available)) = linux_ram_from_meminfo(&text) {
                return (total, available);
            }
        }
    }

    // POSIX fallback: getconf PAGE_SIZE / _PHYS_PAGES / _AVPHYS_PAGES.
    fn stdout_of(argv: &[&str]) -> String {
        std::process::Command::new(argv[0])
            .args(&argv[1..])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    }
    let page: u64 = stdout_of(&["getconf", "PAGE_SIZE"]).parse().unwrap_or(4096);
    let total: u64 = stdout_of(&["getconf", "_PHYS_PAGES"])
        .parse::<u64>()
        .unwrap_or(0)
        * page;
    let avail: u64 = match stdout_of(&["getconf", "_AVPHYS_PAGES"]).parse::<u64>() {
        Ok(n) if n > 0 => n * page,
        _ => total / 2, // conservative when _AVPHYS is unavailable
    };
    (total, avail)
}

/// (total, available) from meminfo text, or None if it cannot be trusted — port of upstream
/// `_linux_ram_from_meminfo`. MemAvailable includes reclaimable page cache; kernels that omit it
/// fall back to MemFree. Zero is a real available value — a missing-field check must not treat
/// it as absent.
pub fn linux_ram_from_meminfo(text: &str) -> Option<(u64, u64)> {
    const KEYS: [&str; 3] = ["MemTotal", "MemAvailable", "MemFree"];
    let mut fields: HashMap<&str, u64> = HashMap::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !KEYS.contains(&name.trim()) {
            continue;
        }
        let parts: Vec<&str> = value.split_whitespace().collect();
        if parts.len() != 2 || parts[1] != "kB" {
            continue;
        }
        if let Ok(kb) = parts[0].parse::<u64>() {
            fields.insert(name.trim(), kb * 1024);
        }
    }
    let total = fields.get("MemTotal")?;
    if *total == 0 {
        return None;
    }
    // Key presence, not truthiness: MemAvailable 0 must not fall through to MemFree.
    let available = if fields.contains_key("MemAvailable") {
        fields["MemAvailable"]
    } else {
        *fields.get("MemFree")?
    };
    if !available_le_total(available, *total) {
        return None;
    }
    Some((*total, available))
}

fn available_le_total(available: u64, total: u64) -> bool {
    available <= total
}

// ── nvidia-smi query (shared cache) ───────────────────────────────────────────────────

/// One nvidia-smi read shared by the budget probe and the hardware endpoint. The statusbar polls
/// `/api/local-models/hardware` every 5 s; one shared query (TTL shorter than the poll) serves
/// both, so one poll = one nvidia-smi spawn (upstream `_cached_nvidia_gpu_query`).
#[derive(Debug, Clone)]
pub struct NvidiaGpuQuery {
    pub gpu_name: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub gpu_util_percent: u32,
    /// nvidia-smi's packed PCI device/vendor ID (hex), None when N/A.
    pub gpu_pci_id: Option<u32>,
}

const GPU_QUERY_TTL_S: f64 = 4.0;

static GPU_QUERY_CACHE: Mutex<Option<(Instant, Option<NvidiaGpuQuery>)>> = Mutex::new(None);

/// Absolute path to nvidia-smi, or None (upstream `_nvidia_smi_path`). PATH first (respects user
/// overrides), then the driver's known install locations on Windows and WSL.
pub fn nvidia_smi_path() -> Option<PathBuf> {
    if let Some(found) = which("nvidia-smi") {
        return Some(found);
    }
    #[cfg(windows)]
    {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let candidates = [
            PathBuf::from(&windir)
                .join("System32")
                .join("nvidia-smi.exe"), // DCH drivers (every modern install)
            PathBuf::from(
                std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string()),
            )
            .join("NVIDIA Corporation")
            .join("NVSMI")
            .join("nvidia-smi.exe"), // legacy standalone drivers, never on PATH
        ];
        candidates.iter().find(|c| c.exists()).cloned()
    }
    #[cfg(not(windows))]
    {
        let candidate = std::path::Path::new("/usr/lib/wsl/lib/nvidia-smi"); // WSL: the Windows display driver exposes smi here
        if candidate.exists() {
            return Some(candidate.to_path_buf());
        }
        None
    }
}

/// Find an executable on PATH (works under stripped environments).
fn which(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var("PATH").ok()?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Base-16 with an optional `0x` prefix (upstream `int(raw_id, 16)`); non-hex ("N/A") → None.
fn parse_hex_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    u32::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
}

/// Parse one nvidia-smi CSV row (upstream query format). Exposed for tests.
pub fn parse_nvidia_smi_csv(line: &str) -> Option<NvidiaGpuQuery> {
    // csv.reader with skipinitialspace — split on commas, trim leading spaces.
    let fields: Vec<&str> = line.split(',').map(|f| f.trim_start()).collect();
    if fields.len() < 6 {
        return None;
    }
    let total_mib: u64 = fields[0].parse().ok()?;
    let free_mib: u64 = fields[1].parse().ok()?;
    let name = fields[2].trim();
    if name.is_empty() {
        return None;
    }
    let used_mib: u64 = fields[4].parse().ok()?;
    let util: u32 = fields[5].parse().ok()?;
    // N/A or unsupported identity must not lose memory data. nvidia-smi prints the packed PCI id
    // in hex ("0x2684"); upstream parses it base-16 (`int(raw_id, 16)`).
    let gpu_pci_id = parse_hex_u32(fields[3]);
    Some(NvidiaGpuQuery {
        gpu_name: name.to_string(),
        total_bytes: total_mib << 20,
        free_bytes: free_mib << 20,
        used_bytes: used_mib << 20,
        gpu_util_percent: util,
        gpu_pci_id,
    })
}

/// One nvidia-smi read with a TTL cache (failures cached too — a missing smi must not spawn per
/// poll). `ttl_override` is for tests.
pub fn cached_nvidia_gpu_query(ttl_override: Option<Duration>) -> Option<NvidiaGpuQuery> {
    let ttl = ttl_override.unwrap_or(Duration::from_secs_f64(GPU_QUERY_TTL_S));
    let mut cache = GPU_QUERY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((stamp, query)) = cache.as_ref().cloned()
        && stamp.elapsed() < ttl
    {
        return query; // the inner Option is cached too — failures included
    }

    let result = probe_nvidia_gpu();
    *cache = Some((Instant::now(), result.clone()));
    result
}

/// Force the cache to expire (tests only).
#[doc(hidden)]
pub fn invalidate_gpu_query_cache() {
    if let Ok(mut cache) = GPU_QUERY_CACHE.lock() {
        *cache = None;
    }
}

/// Parse multi-GPU `nvidia-smi` CSV lines (one GPU per line).
pub fn parse_nvidia_smi_multi(stdout: &str) -> Vec<NvidiaGpuQuery> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter_map(parse_nvidia_smi_csv)
        .collect()
}

/// Aggregate total & free VRAM across 1..N NVIDIA GPUs.
pub fn aggregate_nvidia_vram(gpus: &[NvidiaGpuQuery]) -> Option<(u64, u64, String, Option<u32>)> {
    let first = gpus.first()?;
    let total: u64 = gpus.iter().map(|g| g.total_bytes).sum();
    let free: u64 = gpus.iter().map(|g| g.free_bytes).sum();
    let name = if gpus.len() == 1 {
        first.gpu_name.clone()
    } else if gpus.iter().all(|g| g.gpu_name == first.gpu_name) {
        format!("{}x {}", gpus.len(), first.gpu_name)
    } else {
        gpus.iter()
            .map(|g| g.gpu_name.as_str())
            .collect::<Vec<_>>()
            .join(" + ")
    };
    Some((total, free, name, first.gpu_pci_id))
}

/// Best-effort UMA / integrated-GPU / ARM SoC detection when discrete VRAM is unavailable.
pub fn detect_uma_or_igpu_hint() -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    {
        if cfg!(target_arch = "aarch64") {
            return Some("Apple Silicon Unified Memory");
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(model) = std::fs::read_to_string("/proc/device-tree/model") {
            let low = model.to_ascii_lowercase();
            if low.contains("jetson") || low.contains("tegra") || low.contains("grace") {
                return Some("NVIDIA Unified Memory SoC");
            }
        }
        if std::path::Path::new("/sys/class/drm/card0/device/vendor").exists() {
            return Some("Linux DRM iGPU / Unified Memory");
        }
    }
    #[cfg(windows)]
    {
        if cfg!(target_arch = "aarch64") {
            return Some("Windows ARM64 Unified Memory");
        }
    }
    None
}

fn probe_nvidia_gpus() -> Vec<NvidiaGpuQuery> {
    let Some(exe) = nvidia_smi_path() else {
        return Vec::new();
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args([
        "--query-gpu=memory.total,memory.free,name,pci.device_id,memory.used,utilization.gpu",
        "--format=csv,noheader,nounits",
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: a console-less backend must never flash a window (upstream #101895).
        cmd.creation_flags(0x0800_0000);
    }
    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_nvidia_smi_multi(&String::from_utf8_lossy(&out.stdout))
}

fn probe_nvidia_gpu() -> Option<NvidiaGpuQuery> {
    let gpus = probe_nvidia_gpus();
    if gpus.len() <= 1 {
        return gpus.into_iter().next();
    }
    let (total_bytes, free_bytes, gpu_name, gpu_pci_id) = aggregate_nvidia_vram(&gpus)?;
    let used_bytes = gpus.iter().map(|g| g.used_bytes).sum();
    let util_avg = (gpus.iter().map(|g| g.gpu_util_percent).sum::<u32>()) / (gpus.len() as u32);
    Some(NvidiaGpuQuery {
        gpu_name,
        total_bytes,
        free_bytes,
        used_bytes,
        gpu_util_percent: util_avg,
        gpu_pci_id,
    })
}

// ── budget construction ───────────────────────────────────────────────────────────────

/// Discrete-card facts from the shared nvidia-smi query (upstream `_nvidia_vram`).
pub fn nvidia_vram() -> Option<(u64, u64, String, Option<u32>)> {
    let q = cached_nvidia_gpu_query(None)?;
    Some((q.total_bytes, q.free_bytes, q.gpu_name, q.gpu_pci_id))
}

/// UMA budget from a base capacity (upstream `_uma_budget`).
fn uma_budget(
    base: u64,
    total: u64,
    gpu_name: &str,
    gpu_pci_id: Option<u32>,
    lazy_reads: bool,
) -> HardwareBudget {
    let usable = (base as f64 * (1.0 - UMA_HEADROOM_FRACTION)) as u64;
    HardwareBudget::new(
        usable,
        total,
        0,
        true,
        gpu_name,
        platform_tag(),
        gpu_pci_id,
        lazy_reads,
    )
}

fn platform_tag() -> &'static str {
    if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    }
}

/// Construct the budget per the source rules (upstream `probe_budget`).
///
/// `planning=false`: LIVE budget (free VRAM now) for launch-time fit. `planning=true`: CAPACITY
/// budget (total minus margin) for catalog pricing and quant selection — pricing against
/// live-free while a model was loaded made every row read as too large.
pub fn probe_budget(planning: bool) -> HardwareBudget {
    let (ram_total, ram_avail) = ram_bytes();
    let vram = nvidia_vram();

    if let Some((total, free, gpu_name, gpu_pci_id)) = vram {
        // Discrete card: trust the device query.
        let margin = MARGIN_FLOOR.max((total as f64 * MARGIN_FRACTION) as u64);
        return HardwareBudget::new(
            (if planning { total } else { free }).saturating_sub(margin),
            total,
            if planning { ram_total } else { ram_avail },
            false,
            gpu_name,
            platform_tag(),
            gpu_pci_id,
            true,
        );
    }

    // No discrete-card answer (integrated GPU, CPU-only, or probe miss): budget from RAM as
    // unified memory. Seam: the Windows iGPU allocation cap and Vulkan/HIP device probes are not
    // ported — full system RAM is the conservative pool for fit verdicts.
    let pool = ram_total;
    let base = if planning { pool } else { pool.min(ram_avail) };
    let hint = detect_uma_or_igpu_hint().unwrap_or("");
    uma_budget(base, pool, hint, None, true)
}

/// Pure budget construction from probed parts (upstream `probe_budget` decision rules), exposed
/// for tests: no I/O, deterministic.
pub fn budget_from_parts(
    ram_total: u64,
    ram_avail: u64,
    vram: Option<(u64, u64, String, Option<u32>)>, // (total, free, name, pci)
    planning: bool,
) -> HardwareBudget {
    if let Some((total, free, gpu_name, gpu_pci_id)) = vram {
        let margin = MARGIN_FLOOR.max((total as f64 * MARGIN_FRACTION) as u64);
        return HardwareBudget::new(
            (if planning { total } else { free }).saturating_sub(margin),
            total,
            if planning { ram_total } else { ram_avail },
            false,
            gpu_name,
            platform_tag(),
            gpu_pci_id,
            true,
        );
    }
    let pool = ram_total;
    let base = if planning { pool } else { pool.min(ram_avail) };
    let hint = detect_uma_or_igpu_hint().unwrap_or("");
    uma_budget(base, pool, hint, None, true)
}

/// Coarse pre-download verdict from file size alone (upstream `rough_fit` in hf_browse.py).
/// Bands match the catalog pills' language.
pub fn rough_fit(total_bytes: u64, budget: &HardwareBudget) -> &'static str {
    const ROUGH_KV_AND_OVERHEAD: u64 = 4 * GIB;
    let need = total_bytes.saturating_add(ROUGH_KV_AND_OVERHEAD);
    if need <= budget.usable_vram_bytes {
        "fits-gpu"
    } else if need
        <= budget
            .usable_vram_bytes
            .saturating_add(budget.ram_available_bytes)
    {
        "needs-ram"
    } else {
        "too-big"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_parses_total_and_available() {
        let text = "\
MemTotal:       32768000 kB
MemFree:         1024000 kB
MemAvailable:   16384000 kB
Buffers:          512000 kB
";
        assert_eq!(
            linux_ram_from_meminfo(text),
            Some((32_768_000 * 1024, 16_384_000 * 1024))
        );
    }

    #[test]
    fn meminfo_zero_available_is_real() {
        // Key presence, not truthiness: MemAvailable 0 must not fall through to MemFree.
        let text = "\
MemTotal:       32768000 kB
MemFree:         1024000 kB
MemAvailable:            0 kB
";
        assert_eq!(linux_ram_from_meminfo(text), Some((32_768_000 * 1024, 0)));
    }

    #[test]
    fn meminfo_falls_back_to_memfree() {
        let text = "\
MemTotal:       32768000 kB
MemFree:         1024000 kB
";
        assert_eq!(
            linux_ram_from_meminfo(text),
            Some((32_768_000 * 1024, 1_024_000 * 1024))
        );
    }

    #[test]
    fn meminfo_rejects_inconsistent_values() {
        let text = "\
MemTotal:       32768000 kB
MemAvailable:   99999999999 kB
";
        assert_eq!(linux_ram_from_meminfo(text), None);
    }

    #[test]
    fn meminfo_rejects_missing_total() {
        let text = "MemFree:         1024000 kB\n";
        assert_eq!(linux_ram_from_meminfo(text), None);
    }

    #[test]
    fn smi_csv_parses_all_fields() {
        let q = parse_nvidia_smi_csv("24564, 18321, NVIDIA GeForce RTX 4090, 0x2684, 6243, 7")
            .expect("parses");
        assert_eq!(q.gpu_name, "NVIDIA GeForce RTX 4090");
        assert_eq!(q.total_bytes, 24_564 << 20);
        assert_eq!(q.free_bytes, 18_321 << 20);
        assert_eq!(q.used_bytes, 6_243 << 20);
        assert_eq!(q.gpu_util_percent, 7);
        assert_eq!(q.gpu_pci_id, Some(0x2684));
    }

    #[test]
    fn smi_csv_tolerates_na_pci_id() {
        let q =
            parse_nvidia_smi_csv("16392, 15000, NVIDIA A100 (SXM4), N/A, 1392, 0").expect("parses");
        assert_eq!(q.gpu_pci_id, None);
        assert_eq!(q.total_bytes, 16_392 << 20);
    }

    #[test]
    fn smi_csv_rejects_short_rows() {
        assert!(parse_nvidia_smi_csv("1,2,3").is_none());
        assert!(parse_nvidia_smi_csv("").is_none());
    }

    #[test]
    fn budget_discrete_planning_uses_total_minus_margin() {
        let total = 24 * GIB;
        let free = 10 * GIB;
        // planning: usable = total - max(2 GiB, 9%) = 24 - 2.16 ≈ 21.84 GiB
        let b = budget_from_parts(
            32 * GIB,
            16 * GIB,
            Some((total, free, "RTX".into(), None)),
            true,
        );
        assert!(!b.uma);
        assert_eq!(b.total_device_bytes, total);
        let margin = MARGIN_FLOOR.max((total as f64 * MARGIN_FRACTION) as u64);
        assert_eq!(b.usable_vram_bytes, total - margin);
        assert_eq!(b.ram_available_bytes, 32 * GIB); // planning uses RAM total
    }

    #[test]
    fn budget_discrete_live_uses_free_minus_margin() {
        let total = 24 * GIB;
        let free = 10 * GIB;
        let b = budget_from_parts(
            32 * GIB,
            16 * GIB,
            Some((total, free, "RTX".into(), None)),
            false,
        );
        assert_eq!(
            b.usable_vram_bytes,
            free - MARGIN_FLOOR.max((total as f64 * MARGIN_FRACTION) as u64)
        );
        assert_eq!(b.ram_available_bytes, 16 * GIB); // live uses RAM available
    }

    #[test]
    fn budget_no_gpu_is_uma_from_ram() {
        let b = budget_from_parts(32 * GIB, 8 * GIB, None, true);
        assert!(b.uma);
        assert_eq!(b.total_device_bytes, 32 * GIB);
        // planning: base = pool → usable = 0.8 * 32 GiB
        assert_eq!(b.usable_vram_bytes, (32f64 * (GIB as f64) * 0.8) as u64);

        let live = budget_from_parts(32 * GIB, 8 * GIB, None, false);
        // live: base = min(pool, avail) = 8 GiB → usable = 6.4 GiB
        assert_eq!(live.usable_vram_bytes, (8f64 * (GIB as f64) * 0.8) as u64);
    }

    #[test]
    fn rough_fit_bands() {
        let budget = HardwareBudget::new(
            16 * GIB,
            24 * GIB,
            32 * GIB,
            false,
            "gpu",
            "win32",
            None,
            true,
        );
        // need = size + 4 GiB: 8 GiB model → 12 ≤ 16 fits-gpu; 15 → 19 > 16 but ≤ 48 needs-ram;
        // 60 → 64 > 48 too-big.
        assert_eq!(rough_fit(8 * GIB, &budget), "fits-gpu");
        assert_eq!(rough_fit(15 * GIB, &budget), "needs-ram");
        assert_eq!(rough_fit(60 * GIB, &budget), "too-big");
    }

    #[test]
    fn ram_bytes_returns_positive_total() {
        let (total, avail) = ram_bytes();
        assert!(total > 0, "host must report physical memory");
        assert!(avail <= total);
    }

    #[test]
    fn multi_gpu_nvidia_smi_aggregates_total_and_free() {
        let raw = "\
24576, 20000, NVIDIA GeForce RTX 4090, 0x2684, 4576, 5\n\
24576, 18000, NVIDIA GeForce RTX 4090, 0x2684, 6576, 12\n";
        let gpus = parse_nvidia_smi_multi(raw);
        assert_eq!(gpus.len(), 2);
        let (tot, free, name, pci) = aggregate_nvidia_vram(&gpus).unwrap();
        assert_eq!(tot, (24576 + 24576) << 20);
        assert_eq!(free, (20000 + 18000) << 20);
        assert_eq!(name, "2x NVIDIA GeForce RTX 4090");
        assert_eq!(pci, Some(0x2684));
    }
}
