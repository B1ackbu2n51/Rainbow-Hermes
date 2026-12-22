//! LM Studio Monitor ("Nutzungs-Center") — nativer Rust-Port (v2.1.0-Parität).
//!
//! Drei Quellen (ohne PowerShell-Prozess):
//!  1. GPU-Sampler: Nativ via Windows PDH & Registry (Engine-Utilization, Top-Prozess, Dedicated VRAM).
//!  2. Drei parallele `lms log stream`-Streams (`--stats`, `--source server`, `--source runtime`):
//!     Live-Prefill-%, KV-Cache-Telemetrie, Thinking-/Reasoning-Tokens & tok/s/TTFT.
//!  3. Modell-Poller: GET {base}/api/v0/models, /api/v1/models & /v1/models (geladene Modelle,
//!     Kontextfenster, MTP/MoE/Parallel/TTL-Metadaten & Server-Status).
//!
//! Der Snapshot wird von Hintergrund-Threads aktualisiert und über GET /api/lm-monitor ausgeliefert.

use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub struct LmMonitorState {
    pub snapshot: Mutex<Value>,
    pub book: Arc<crate::lm_monitor_book::TrafficBook>,
}

impl LmMonitorState {
    pub fn new(base_url: String) -> Arc<Self> {
        let book = crate::lm_monitor_book::TrafficBook::open_default();
        let initial_requests = book.recent(50);
        let snap = json!({
            "ts": 0,
            "base_url": base_url,
            "server_online": null,
            "gpu": null,
            "lms_status": "starting",
            "current_tps": null,
            "last_run": null,
            "sys_history": [],
            "requests": initial_requests,
            "prefills": [],
            "active_requests": [],
            "models": [],
            "models_detail": [],
            "running_models": [],
            "available_models": [],
            "model_context_lengths": {}
        });
        Arc::new(Self {
            snapshot: Mutex::new(snap),
            book,
        })
    }

    fn update<F: FnOnce(&mut Value)>(&self, f: F) {
        if let Ok(mut s) = self.snapshot.lock() {
            f(&mut s);
            s["ts"] = json!(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            );
        }
    }

    pub fn record_turn_stats(
        &self,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        tps: Option<f64>,
        duration_secs: Option<f64>,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let rec = json!({
            "ts": now,
            "model": model,
            "tps": tps,
            "ttft": Value::Null,
            "prompt_tokens": prompt_tokens,
            "gen_tokens": completion_tokens,
            "dauer": duration_secs,
            "draft": Value::Null,
            "ende": "stop",
            "source": "hermes",
        });
        self.book.record(crate::lm_monitor_book::TrafficPoint {
            ts_ms: crate::lm_monitor_book::now_ms(),
            model: model.to_string(),
            tps,
            ttft: None,
            prompt_tokens: Some(prompt_tokens),
            gen_tokens: Some(completion_tokens),
            dauer: duration_secs,
            source: "hermes".to_string(),
            draft: None,
            ende: Some("stop".to_string()),
            prompt: None,
            ..Default::default()
        });
        self.update(|s| {
            if let Some(t) = tps {
                s["current_tps"] = json!(t);
            }
            s["last_run"] = rec.clone();
            if let Some(arr) = s["requests"].as_array_mut() {
                arr.push(rec);
                while arr.len() > 50 {
                    arr.remove(0);
                }
            }
        });
    }
}

/// Startet die drei Sampler-Threads (GPU, lms-log, Modell-Poller).
pub fn spawn(state: Arc<LmMonitorState>) {
    // In Unit-Tests keine Hintergrundprozesse oder Endlos-Poller starten
    if cfg!(test) || std::env::var_os("RUST_TEST_THREADS").is_some() {
        return;
    }
    let s1 = Arc::clone(&state);
    let s2 = Arc::clone(&state);
    std::thread::spawn(move || gpu_loop(s1));
    std::thread::spawn(move || lms_log_loop(s2));
    std::thread::spawn(move || model_poller_loop(state));
}

#[cfg(windows)]
mod win_native {
    use serde_json::{Value, json};
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;

    #[allow(clippy::upper_case_acronyms)]
    type HANDLE = *mut c_void;
    #[allow(clippy::upper_case_acronyms)]
    type HKEY = *mut c_void;
    #[allow(clippy::upper_case_acronyms)]
    type DWORD = u32;
    #[allow(clippy::upper_case_acronyms)]
    type LONG = i32;
    type PdhHquery = *mut c_void;
    type PdhHcounter = *mut c_void;
    type PdhStatus = u32;

    const HKEY_LOCAL_MACHINE: HKEY = 0x80000002usize as HKEY;
    const KEY_READ: DWORD = 0x20019;
    const PDH_FMT_DOUBLE: DWORD = 0x00000200;
    const PDH_FMT_LARGE: DWORD = 0x00000400;
    const PDH_MORE_DATA: PdhStatus = 0x800007D2;
    const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;

    #[repr(C)]
    #[derive(Copy, Clone)]
    union PdhValueUnion {
        double_value: f64,
        large_value: i64,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct PdhFmtCounterValue {
        c_status: DWORD,
        value: PdhValueUnion,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct PdhFmtCounterValueItemW {
        sz_name: *const u16,
        fmt_value: PdhFmtCounterValue,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimit {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: DWORD,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: DWORD,
        affinity: usize,
        priority_class: DWORD,
        scheduling_class: DWORD,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        f: [u64; 6],
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimit {
        basic: BasicLimit,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct FileTime {
        dw_low_date_time: DWORD,
        dw_high_date_time: DWORD,
    }

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: DWORD,
        dw_memory_load: DWORD,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attr: *const c_void, name: *const u16) -> HANDLE;
        fn SetInformationJobObject(job: HANDLE, class: i32, info: *const c_void, len: DWORD)
        -> i32;
        fn AssignProcessToJobObject(job: HANDLE, proc: HANDLE) -> i32;
        fn OpenProcess(
            dw_desired_access: DWORD,
            b_inherit_handle: i32,
            dw_process_id: DWORD,
        ) -> HANDLE;
        fn QueryFullProcessImageNameW(
            h_process: HANDLE,
            dw_flags: DWORD,
            lp_exe_name: *mut u16,
            lpdw_size: *mut DWORD,
        ) -> i32;
        fn CloseHandle(h_object: HANDLE) -> i32;
        fn GetSystemTimes(
            lp_idle_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    fn process_name_for_pid(pid: u32) -> String {
        if pid == 0 {
            return String::new();
        }
        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` returns NULL or a valid
        // handle that we always close via `CloseHandle`. `buf` is stack-allocated for 512 UTF-16
        // units and `len` is initialized to `buf.len()` and bounded before slicing.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return format!("PID {pid}");
            }
            let mut buf = [0u16; 512];
            let mut len: DWORD = buf.len() as DWORD;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            let _ = CloseHandle(h);
            let n = (len as usize).min(buf.len());
            if ok != 0 && n > 0 {
                let full = String::from_utf16_lossy(&buf[..n]);
                let file = full.rsplit(['\\', '/']).next().unwrap_or(&full);
                file.strip_suffix(".exe")
                    .or_else(|| file.strip_suffix(".EXE"))
                    .unwrap_or(file)
                    .to_string()
            } else {
                format!("PID {pid}")
            }
        }
    }

    fn ft_to_u64(ft: FileTime) -> u64 {
        ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64)
    }

    fn read_cpu_times() -> Option<(u64, u64, u64)> {
        let mut idle = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
        if ok == 0 {
            return None;
        }
        Some((ft_to_u64(idle), ft_to_u64(kernel), ft_to_u64(user)))
    }

    static PREV_CPU: std::sync::Mutex<Option<(u64, u64, u64)>> = std::sync::Mutex::new(None);
    static CACHED_CPU: std::sync::Mutex<Option<(std::time::Instant, f64)>> = std::sync::Mutex::new(None);

    pub(super) fn sample_cpu_ram() -> (Option<f64>, Option<f64>, Option<f64>, Option<f64>) {
        if let Ok(c) = CACHED_CPU.lock()
            && let Some((at, pct)) = *c
            && at.elapsed() < std::time::Duration::from_millis(450)
        {
            let ram = read_ram_stats();
            return (Some(pct), ram.0, ram.1, ram.2);
        }
        let cpu_percent = if let Some(cur) = read_cpu_times() {
            let mut guard = PREV_CPU.lock().ok();
            let prev = guard.as_ref().and_then(|g| **g);
            let prev_val = match prev {
                Some(p) => p,
                None => {
                    if let Some(ref mut g) = guard {
                        **g = Some(cur);
                    }
                    drop(guard);
                    std::thread::sleep(std::time::Duration::from_millis(40));
                    let next = read_cpu_times().unwrap_or(cur);
                    if let Ok(mut g) = PREV_CPU.lock() {
                        *g = Some(next);
                    }
                    let total_diff = (next.1.saturating_sub(cur.1)).saturating_add(next.2.saturating_sub(cur.2));
                    let idle_diff = next.0.saturating_sub(cur.0);
                    let busy_diff = total_diff.saturating_sub(idle_diff);
                    return (
                        if total_diff > 0 {
                            Some(((busy_diff as f64 / total_diff as f64) * 1000.0).round() / 10.0)
                        } else {
                            Some(0.0)
                        },
                        read_ram_stats().0,
                        read_ram_stats().1,
                        read_ram_stats().2,
                    );
                }
            };
            if let Some(ref mut g) = guard {
                **g = Some(cur);
            }
            let total_diff = (cur.1.saturating_sub(prev_val.1)).saturating_add(cur.2.saturating_sub(prev_val.2));
            let idle_diff = cur.0.saturating_sub(prev_val.0);
            let busy_diff = total_diff.saturating_sub(idle_diff);
            if total_diff > 0 {
                let pct = ((busy_diff as f64 / total_diff as f64) * 1000.0).round() / 10.0;
                if let Ok(mut c) = CACHED_CPU.lock() {
                    *c = Some((std::time::Instant::now(), pct));
                }
                Some(pct)
            } else {
                Some(CACHED_CPU.lock().ok().and_then(|c| c.map(|x| x.1)).unwrap_or(0.0))
            }
        } else {
            None
        };
        let (ram_pct, ram_used_gb, ram_total_gb) = read_ram_stats();
        (cpu_percent, ram_pct, ram_used_gb, ram_total_gb)
    }

    fn read_ram_stats() -> (Option<f64>, Option<f64>, Option<f64>) {
        let mut mem: MemoryStatusEx = unsafe { std::mem::zeroed() };
        mem.dw_length = std::mem::size_of::<MemoryStatusEx>() as DWORD;
        let ok = unsafe { GlobalMemoryStatusEx(&mut mem) };
        if ok == 0 || mem.ull_total_phys == 0 {
            return (None, None, None);
        }
        let total = mem.ull_total_phys as f64;
        let used = mem.ull_total_phys.saturating_sub(mem.ull_avail_phys) as f64;
        let gb = 1024.0 * 1024.0 * 1024.0;
        let pct = ((used / total) * 1000.0).round() / 10.0;
        let used_gb = ((used / gb) * 10.0).round() / 10.0;
        let total_gb = ((total / gb) * 10.0).round() / 10.0;
        (Some(pct), Some(used_gb), Some(total_gb))
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            h_key: HKEY,
            lp_sub_key: *const u16,
            ul_options: DWORD,
            sam_desired: DWORD,
            phk_result: *mut HKEY,
        ) -> LONG;
        fn RegEnumKeyExW(
            h_key: HKEY,
            dw_index: DWORD,
            lp_name: *mut u16,
            lpcch_name: *mut DWORD,
            lp_reserved: *mut DWORD,
            lp_class: *mut u16,
            lpcch_class: *mut DWORD,
            lpft_last_write_time: *mut c_void,
        ) -> LONG;
        fn RegQueryValueExW(
            h_key: HKEY,
            lp_value_name: *const u16,
            lp_reserved: *mut DWORD,
            lp_type: *mut DWORD,
            lp_data: *mut u8,
            lpcb_data: *mut DWORD,
        ) -> LONG;
        fn RegCloseKey(h_key: HKEY) -> LONG;
    }

    #[link(name = "pdh")]
    unsafe extern "system" {
        fn PdhOpenQueryW(
            sz_data_source: *const u16,
            dw_user_data: usize,
            ph_query: *mut PdhHquery,
        ) -> PdhStatus;
        fn PdhAddEnglishCounterW(
            h_query: PdhHquery,
            sz_full_counter_path: *const u16,
            dw_user_data: usize,
            ph_counter: *mut PdhHcounter,
        ) -> PdhStatus;
        fn PdhCollectQueryData(h_query: PdhHquery) -> PdhStatus;
        fn PdhGetFormattedCounterArrayW(
            h_counter: PdhHcounter,
            dw_format: DWORD,
            lpdw_buffer_size: *mut DWORD,
            lpdw_item_count: *mut DWORD,
            item_buffer: *mut PdhFmtCounterValueItemW,
        ) -> PdhStatus;
        fn PdhCloseQuery(h_query: PdhHquery) -> PdhStatus;
    }

    struct JobHandle(HANDLE);
    unsafe impl Send for JobHandle {}
    unsafe impl Sync for JobHandle {}

    static JOB: OnceLock<Option<JobHandle>> = OnceLock::new();

    pub fn bind_to_job(child: &std::process::Child) {
        let job_opt = JOB.get_or_init(|| unsafe {
            let j = CreateJobObjectW(null(), null());
            if j.is_null() {
                return None;
            }
            let mut info = ExtendedLimit::default();
            info.basic.limit_flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if SetInformationJobObject(
                j,
                9,
                &info as *const _ as *const c_void,
                std::mem::size_of::<ExtendedLimit>() as DWORD,
            ) != 0
            {
                Some(JobHandle(j))
            } else {
                let _ = CloseHandle(j);
                None
            }
        });
        if let Some(j) = job_opt {
            unsafe {
                let _ = AssignProcessToJobObject(j.0, child.as_raw_handle() as HANDLE);
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn from_wide_ptr(ptr: *const u16) -> String {
        const MAX_WIDE_LEN: usize = 4096;
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0;
        while len < MAX_WIDE_LEN && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)) }
    }

    fn gpu_aus_registry() -> (String, i64) {
        let pfad = to_wide(
            "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}",
        );
        let mut h_class: HKEY = null_mut();
        unsafe {
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, pfad.as_ptr(), 0, KEY_READ, &mut h_class) != 0 {
                return (String::new(), 0);
            }
        }
        let mut max_vram: i64 = 0;
        let mut best_name = String::new();
        let val_mem = to_wide("HardwareInformation.qwMemorySize");
        let val_desc = to_wide("DriverDesc");
        let mut idx: DWORD = 0;
        loop {
            let mut sub_buf = [0u16; 256];
            let mut sub_len: DWORD = sub_buf.len() as DWORD;
            if unsafe {
                RegEnumKeyExW(
                    h_class,
                    idx,
                    sub_buf.as_mut_ptr(),
                    &mut sub_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            } != 0
            {
                break;
            }
            idx += 1;
            let mut h_sub: HKEY = null_mut();
            if unsafe { RegOpenKeyExW(h_class, sub_buf.as_ptr(), 0, KEY_READ, &mut h_sub) } == 0 {
                let mut mem_val: i64 = 0;
                let mut mem_size: DWORD = std::mem::size_of::<i64>() as DWORD;
                let mut reg_type: DWORD = 0;
                if unsafe {
                    RegQueryValueExW(
                        h_sub,
                        val_mem.as_ptr(),
                        null_mut(),
                        &mut reg_type,
                        &mut mem_val as *mut i64 as *mut u8,
                        &mut mem_size,
                    )
                } == 0
                    && mem_val > max_vram
                {
                    max_vram = mem_val;
                    let mut desc_buf = [0u16; 256];
                    let mut desc_bytes: DWORD = (desc_buf.len() * 2) as DWORD;
                    if unsafe {
                        RegQueryValueExW(
                            h_sub,
                            val_desc.as_ptr(),
                            null_mut(),
                            &mut reg_type,
                            desc_buf.as_mut_ptr() as *mut u8,
                            &mut desc_bytes,
                        )
                    } == 0
                    {
                        let chars = (desc_bytes as usize / 2).saturating_sub(1);
                        best_name = String::from_utf16_lossy(&desc_buf[..chars])
                            .trim_end_matches('\0')
                            .to_string();
                    }
                }
                unsafe {
                    RegCloseKey(h_sub);
                }
            }
        }
        unsafe {
            RegCloseKey(h_class);
        }
        (best_name, max_vram)
    }

    fn extrahiere_luid(instanz: &str) -> Option<String> {
        let start = instanz.find("luid_")?;
        let mut teile = instanz[start..].split('_');
        Some(format!(
            "{}_{}_{}",
            teile.next()?,
            teile.next()?,
            teile.next()?
        ))
    }

    pub fn run_pdh_gpu_loop(state: std::sync::Arc<super::LmMonitorState>) {
        let (geraet, kap) = gpu_aus_registry();
        let mut query: PdhHquery = null_mut();
        if unsafe { PdhOpenQueryW(null(), 0, &mut query) } != 0 || query.is_null() {
            state.update(|s| s["gpu"] = json!(null));
            return;
        }
        let mut c_engine: PdhHcounter = null_mut();
        let mut c_mem: PdhHcounter = null_mut();
        let p_eng = to_wide("\\GPU Engine(*)\\Utilization Percentage");
        let p_mem = to_wide("\\GPU Adapter Memory(*)\\Dedicated Usage");
        if unsafe { PdhAddEnglishCounterW(query, p_eng.as_ptr(), 0, &mut c_engine) } != 0
            || unsafe { PdhAddEnglishCounterW(query, p_mem.as_ptr(), 0, &mut c_mem) } != 0
        {
            unsafe {
                PdhCloseQuery(query);
            }
            state.update(|s| s["gpu"] = json!(null));
            return;
        }
        unsafe {
            let _ = PdhCollectQueryData(query);
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));

        let mut mem_buf: Vec<u64> = Vec::with_capacity(4096);
        let mut eng_buf: Vec<u64> = Vec::with_capacity(16384);
        let mut pid_cache: std::collections::HashMap<u32, String> =
            std::collections::HashMap::new();
        let mut pid_cache_ticks: u32 = 0;

        loop {
            if unsafe { PdhCollectQueryData(query) } != 0 {
                std::thread::sleep(std::time::Duration::from_secs(2));
                continue;
            }
            let mut vram: i64 = 0;
            let mut haupt_inst = String::new();
            let mut buf_size: DWORD = 0;
            let mut item_count: DWORD = 0;
            unsafe {
                let r = PdhGetFormattedCounterArrayW(
                    c_mem,
                    PDH_FMT_LARGE,
                    &mut buf_size,
                    &mut item_count,
                    null_mut(),
                );
                if (r == PDH_MORE_DATA || r == 0) && buf_size > 0 {
                    let needed = ((buf_size as usize) + 16384).div_ceil(8);
                    if mem_buf.len() < needed {
                        mem_buf.resize(needed, 0);
                    }
                    buf_size = (mem_buf.len() * 8) as DWORD;
                    if PdhGetFormattedCounterArrayW(
                        c_mem,
                        PDH_FMT_LARGE,
                        &mut buf_size,
                        &mut item_count,
                        mem_buf.as_mut_ptr() as *mut PdhFmtCounterValueItemW,
                    ) == 0
                        && item_count > 0
                        && (item_count as usize)
                            .checked_mul(std::mem::size_of::<PdhFmtCounterValueItemW>())
                            .is_some_and(|need| need <= mem_buf.len() * std::mem::size_of::<u64>())
                    {
                        let items = std::slice::from_raw_parts(
                            mem_buf.as_ptr() as *const PdhFmtCounterValueItemW,
                            item_count as usize,
                        );
                        for item in items {
                            if item.fmt_value.c_status <= 1
                                && item.fmt_value.value.large_value > vram
                            {
                                vram = item.fmt_value.value.large_value;
                                haupt_inst = from_wide_ptr(item.sz_name);
                            }
                        }
                    }
                }
            }
            let luid = extrahiere_luid(&haupt_inst).unwrap_or_default();
            let mut raw_best = 0.0f64;
            let mut by_engine: std::collections::HashMap<String, f64> =
                std::collections::HashMap::new();
            let mut by_pid: std::collections::HashMap<u32, f64> =
                std::collections::HashMap::new();
            buf_size = 0;
            item_count = 0;
            unsafe {
                let r = PdhGetFormattedCounterArrayW(
                    c_engine,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    null_mut(),
                );
                if (r == PDH_MORE_DATA || r == 0) && buf_size > 0 {
                    let needed = ((buf_size as usize) + 32768).div_ceil(8);
                    if eng_buf.len() < needed {
                        eng_buf.resize(needed, 0);
                    }
                    buf_size = (eng_buf.len() * 8) as DWORD;
                    if PdhGetFormattedCounterArrayW(
                        c_engine,
                        PDH_FMT_DOUBLE,
                        &mut buf_size,
                        &mut item_count,
                        eng_buf.as_mut_ptr() as *mut PdhFmtCounterValueItemW,
                    ) == 0
                        && item_count > 0
                        && (item_count as usize)
                            .checked_mul(std::mem::size_of::<PdhFmtCounterValueItemW>())
                            .is_some_and(|need| need <= eng_buf.len() * std::mem::size_of::<u64>())
                    {
                        let items = std::slice::from_raw_parts(
                            eng_buf.as_ptr() as *const PdhFmtCounterValueItemW,
                            item_count as usize,
                        );
                        for item in items {
                            if item.fmt_value.c_status <= 1 {
                                let v = item.fmt_value.value.double_value;
                                if v > 0.0 && v.is_finite() {
                                    let inst = from_wide_ptr(item.sz_name);
                                    if !luid.is_empty() && !inst.contains(&luid) {
                                        continue;
                                    }
                                    if v > raw_best {
                                        raw_best = v;
                                    }
                                    if let Some(eng) =
                                        super::extract_pdh_after_prefix(&inst, "engtype_")
                                    {
                                        *by_engine.entry(eng.to_string()).or_insert(0.0) += v;
                                    }
                                    if let Some(pid_str) =
                                        super::extract_pdh_after_prefix(&inst, "pid_")
                                        && let Ok(pid) = pid_str.parse::<u32>()
                                    {
                                        *by_pid.entry(pid).or_insert(0.0) += v;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let mut best = by_engine
                .values()
                .copied()
                .fold(0.0f64, f64::max)
                .max(raw_best);
            if best > 100.0 {
                best = 100.0;
            }
            let mut top_pid: u32 = 0;
            let mut top_pct_raw = 0.0f64;
            for (&pid, &w) in &by_pid {
                if w > top_pct_raw {
                    top_pct_raw = w;
                    top_pid = pid;
                }
            }
            let mut top_proc = String::new();
            if top_pid != 0 {
                pid_cache_ticks += 1;
                if pid_cache_ticks >= 60 {
                    pid_cache.clear();
                    pid_cache_ticks = 0;
                }
                top_proc = pid_cache
                    .entry(top_pid)
                    .or_insert_with(|| process_name_for_pid(top_pid))
                    .clone();
            }
            let mut engines_map = serde_json::Map::new();
            for (k, v) in by_engine {
                engines_map.insert(k, json!((v.min(100.0) * 10.0).round() / 10.0));
            }
            let gpu_pct = (best * 10.0).round() / 10.0;
            let vram_pct = if kap > 0 {
                (((vram as f64 / kap as f64) * 100.0) * 10.0).round() / 10.0
            } else {
                0.0
            };
            let (cpu_pct, ram_pct, _, _) = sample_cpu_ram();
            let gpu_val: Value = json!({
                "verfuegbar": true,
                "geraet": geraet,
                "gpu_prozent": gpu_pct,
                "engines": Value::Object(engines_map),
                "vram_bytes": vram,
                "vram_gesamt": kap,
                "top_prozess": top_proc,
                "top_prozent": (top_pct_raw.min(100.0) * 10.0).round() / 10.0,
            });
            let hist_pt = json!({
                "t": crate::lm_monitor_book::now_ms(),
                "gpu": gpu_pct,
                "vram": vram_pct,
                "cpu": cpu_pct,
                "ram": ram_pct,
            });
            state.update(|s| {
                s["gpu"] = gpu_val;
                if let Some(arr) = s["sys_history"].as_array_mut() {
                    arr.push(hist_pt);
                    while arr.len() > 120 {
                        arr.remove(0);
                    }
                } else {
                    s["sys_history"] = json!([hist_pt]);
                }
            });
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    }
}

fn no_window_command(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

pub fn sample_system_metrics() -> Value {
    #[cfg(windows)]
    let (cpu_percent, ram_percent, ram_used_gb, ram_total_gb) = win_native::sample_cpu_ram();
    #[cfg(not(windows))]
    let (cpu_percent, ram_percent, ram_used_gb, ram_total_gb) = linux_native::sample_cpu_ram();
    json!({
        "cpu_percent": cpu_percent,
        "ram_percent": ram_percent,
        "ram_used_gb": ram_used_gb,
        "ram_total_gb": ram_total_gb,
    })
}

fn gpu_loop(state: Arc<LmMonitorState>) {
    #[cfg(windows)]
    {
        win_native::run_pdh_gpu_loop(state);
    }
    #[cfg(not(windows))]
    {
        linux_native::run_linux_sys_gpu_loop(state);
    }
}

#[cfg(any(windows, test))]
pub(crate) fn extract_pdh_after_prefix<'a>(inst: &'a str, prefix: &str) -> Option<&'a str> {
    let start = inst.find(prefix)? + prefix.len();
    let rest = &inst[start..];
    let end = rest
        .find(|c: char| !c.is_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    let part = &rest[..end];
    let first = part.split('_').next().unwrap_or(part);
    if first.is_empty() { None } else { Some(first) }
}

/// Findet die aktuellste `lms` / `lms.exe` — im PATH, in `~/.lmstudio/bin` oder im LM-Studio-Programmordner.
pub(crate) fn find_lms() -> Option<std::path::PathBuf> {
    let mut candidates: Vec<(usize, std::path::PathBuf)> = Vec::new();
    let mut push_cand = |p: std::path::PathBuf| {
        if p.is_file() && !candidates.iter().any(|(_, existing)| existing == &p) {
            let idx = candidates.len();
            candidates.push((idx, p));
        }
    };

    if let Ok(path_var) = std::env::var("PATH") {
        let exts: &[&str] = if cfg!(windows) {
            &["lms.exe", "lms.cmd", "lms.bat"]
        } else {
            &["lms"]
        };
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            for bin_name in exts {
                push_cand(dir.join(bin_name));
            }
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let home_path = std::path::PathBuf::from(home);
        let bin_name = if cfg!(windows) { "lms.exe" } else { "lms" };
        push_cand(home_path.join(".lmstudio").join("bin").join(bin_name));
        push_cand(
            home_path
                .join(".cache")
                .join("lm-studio")
                .join("bin")
                .join(bin_name),
        );
    }
    #[cfg(windows)]
    {
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            push_cand(
                std::path::PathBuf::from(pf)
                    .join("LM Studio")
                    .join("resources")
                    .join("app")
                    .join(".webpack")
                    .join("lms.exe"),
            );
        } else if !cfg!(test) {
            push_cand(std::path::PathBuf::from(
                r"C:\Program Files\LM Studio\resources\app\.webpack\lms.exe",
            ));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            push_cand(
                std::path::PathBuf::from(local)
                    .join("Programs")
                    .join("LM Studio")
                    .join("resources")
                    .join("app")
                    .join(".webpack")
                    .join("lms.exe"),
            );
        }
    }

    // Bevorzuge die aktuellste vorhandene lms-Datei; bei gleichem Zeitstempel gewinnt die frühere Suchposition (PATH zuerst).
    candidates
        .into_iter()
        .max_by_key(|(idx, p)| {
            let mtime = std::fs::metadata(p)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            (mtime, std::cmp::Reverse(*idx))
        })
        .map(|(_, p)| p)
}

#[cfg(not(windows))]
mod linux_native {
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    static PREV_CPU: Mutex<Option<(u64, u64)>> = Mutex::new(None);
    static CACHED_CPU: Mutex<Option<(std::time::Instant, f64)>> = Mutex::new(None);

    /// Parst die erste `cpu ...`-Zeile aus `/proc/stat` → `(idle_plus_iowait, total)`.
    pub(super) fn parse_proc_stat_cpu(text: &str) -> Option<(u64, u64)> {
        let line = text.lines().find(|l| l.starts_with("cpu "))?;
        let vals: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .filter_map(|t| t.parse::<u64>().ok())
            .collect();
        if vals.len() < 4 {
            return None;
        }
        let idle = vals[3].saturating_add(*vals.get(4).unwrap_or(&0));
        let total: u64 = vals.iter().copied().sum();
        Some((idle, total))
    }

    fn read_cpu_times() -> Option<(u64, u64)> {
        let text = std::fs::read_to_string("/proc/stat").ok()?;
        parse_proc_stat_cpu(&text)
    }

    pub(super) fn cpu_pct_from_samples(prev: (u64, u64), cur: (u64, u64)) -> f64 {
        let total_diff = cur.1.saturating_sub(prev.1);
        let idle_diff = cur.0.saturating_sub(prev.0);
        let busy_diff = total_diff.saturating_sub(idle_diff);
        if total_diff > 0 {
            ((busy_diff as f64 / total_diff as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        }
    }

    fn read_ram_stats() -> (Option<f64>, Option<f64>, Option<f64>) {
        let (total, avail) = crate::local_models::hardware::ram_bytes();
        if total == 0 {
            return (None, None, None);
        }
        let used = total.saturating_sub(avail) as f64;
        let total_f = total as f64;
        let gb = 1024.0 * 1024.0 * 1024.0;
        let pct = ((used / total_f) * 1000.0).round() / 10.0;
        let used_gb = ((used / gb) * 10.0).round() / 10.0;
        let total_gb = ((total_f / gb) * 10.0).round() / 10.0;
        (Some(pct), Some(used_gb), Some(total_gb))
    }

    pub(super) fn sample_cpu_ram() -> (Option<f64>, Option<f64>, Option<f64>, Option<f64>) {
        if let Ok(c) = CACHED_CPU.lock()
            && let Some((at, pct)) = *c
            && at.elapsed() < std::time::Duration::from_millis(450)
        {
            let ram = read_ram_stats();
            return (Some(pct), ram.0, ram.1, ram.2);
        }
        let cpu_percent = if let Some(cur) = read_cpu_times() {
            let prev = PREV_CPU.lock().ok().and_then(|mut g| {
                let old = *g;
                if old.is_none() {
                    *g = Some(cur);
                }
                old
            });
            let pct = match prev {
                Some(p) => {
                    if let Ok(mut g) = PREV_CPU.lock() {
                        *g = Some(cur);
                    }
                    cpu_pct_from_samples(p, cur)
                }
                None => {
                    std::thread::sleep(std::time::Duration::from_millis(40));
                    let next = read_cpu_times().unwrap_or(cur);
                    if let Ok(mut g) = PREV_CPU.lock() {
                        *g = Some(next);
                    }
                    cpu_pct_from_samples(cur, next)
                }
            };
            if let Ok(mut c) = CACHED_CPU.lock() {
                *c = Some((std::time::Instant::now(), pct));
            }
            Some(pct)
        } else {
            None
        };
        let (ram_pct, ram_used_gb, ram_total_gb) = read_ram_stats();
        (cpu_percent, ram_pct, ram_used_gb, ram_total_gb)
    }

    fn probe_linux_gpu() -> Option<(String, f64, u64, u64)> {
        if let Some(smi) = crate::local_models::hardware::nvidia_smi_path()
            && let Ok(out) = std::process::Command::new(smi)
                .args([
                    "--query-gpu=name,memory.total,memory.free,memory.used,utilization.gpu",
                    "--format=csv,noheader,nounits",
                ])
                .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(first_line) = text.lines().find(|l| !l.trim().is_empty())
                && let Some(q) = crate::local_models::hardware::parse_nvidia_smi_csv(first_line)
            {
                return Some((q.gpu_name, q.gpu_util_percent as f64, q.used_bytes, q.total_bytes));
            }
        }
        // AMD/DRM-sysfs Fallback
        if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.starts_with("card") || name.contains('-') {
                    continue;
                }
                let dev = e.path().join("device");
                let busy_p = dev.join("gpu_busy_percent");
                if !busy_p.is_file() {
                    continue;
                }
                let gpu_pct = std::fs::read_to_string(&busy_p)
                    .ok()
                    .and_then(|s| s.trim().parse::<f64>().ok())
                    .unwrap_or(0.0);
                let vram_used = std::fs::read_to_string(dev.join("mem_info_vram_used"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let vram_total = std::fs::read_to_string(dev.join("mem_info_vram_total"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                return Some((format!("Linux GPU ({name})"), gpu_pct, vram_used, vram_total));
            }
        }
        None
    }

    pub(super) fn run_linux_sys_gpu_loop(state: Arc<super::LmMonitorState>) {
        loop {
            let (cpu_pct, ram_pct, _, _) = sample_cpu_ram();
            let (gpu_val, gpu_pct_opt, vram_pct_opt) = if let Some((geraet, gpu_pct, vram, kap)) = probe_linux_gpu() {
                let vram_pct = if kap > 0 {
                    (((vram as f64 / kap as f64) * 100.0) * 10.0).round() / 10.0
                } else {
                    0.0
                };
                (
                    json!({
                        "verfuegbar": true,
                        "geraet": geraet,
                        "gpu_prozent": gpu_pct,
                        "vram_bytes": vram,
                        "vram_gesamt": kap,
                    }),
                    Some(gpu_pct),
                    Some(vram_pct),
                )
            } else {
                (Value::Null, None, None)
            };
            let hist_pt = json!({
                "t": crate::lm_monitor_book::now_ms(),
                "gpu": gpu_pct_opt,
                "vram": vram_pct_opt,
                "cpu": cpu_pct,
                "ram": ram_pct,
            });
            state.update(|s| {
                s["gpu"] = gpu_val;
                if let Some(arr) = s["sys_history"].as_array_mut() {
                    arr.push(hist_pt);
                    while arr.len() > 120 {
                        arr.remove(0);
                    }
                } else {
                    s["sys_history"] = json!([hist_pt]);
                }
            });
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    }
}

const CACHE_PROBE_TTL_MS: i64 = 600_000;
const USAGE_PROBE_TTL_MS: i64 = 60_000;
const OPEN_REQUEST_TTL_MS: i64 = 7_200_000;

#[derive(Debug, Clone)]
pub(crate) struct CacheProbe {
    pub(crate) ts_ms: i64,
    pub(crate) model: Option<String>,
    pub(crate) eval_tokens: Option<i64>,
    pub(crate) cached_direct: Option<i64>,
    pub(crate) progress_ticks: Option<Vec<f64>>,
}

#[derive(Debug, Clone)]
pub(crate) struct UsageProbe {
    pub(crate) ts_ms: i64,
    pub(crate) model: Option<String>,
    pub(crate) prompt_tokens: Option<i64>,
    pub(crate) gen_tokens: Option<i64>,
    pub(crate) reasoning_tokens: Option<i64>,
    pub(crate) cached_tokens: Option<i64>,
}

#[derive(Debug, Clone)]
pub(crate) struct ProgressTrack {
    pub(crate) model: String,
    pub(crate) last_pct: f64,
    pub(crate) last_step: Option<f64>,
    pub(crate) ticks: Vec<f64>,
    pub(crate) start_ms: i64,
    pub(crate) last_update_ms: i64,
    pub(crate) nr: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct OpenRequestMeta {
    pub(crate) nr: u64,
    pub(crate) started_ms: i64,
    pub(crate) model: String,
    pub(crate) prompt: String,
    pub(crate) messages: u16,
    pub(crate) think_start: bool,
    pub(crate) reasoning_effort: Option<String>,
    pub(crate) prefill_pct: Option<f64>,
}

pub(crate) struct LmsWatcherShared {
    pub(crate) open: Mutex<Vec<OpenRequestMeta>>,
    pub(crate) cache_probes: Mutex<VecDeque<CacheProbe>>,
    pub(crate) usage_probes: Mutex<VecDeque<UsageProbe>>,
    pub(crate) active_tracks: Mutex<Vec<ProgressTrack>>,
    pub(crate) next_id: AtomicU64,
}

impl LmsWatcherShared {
    pub(crate) fn new() -> Self {
        Self {
            open: Mutex::new(Vec::new()),
            cache_probes: Mutex::new(VecDeque::with_capacity(64)),
            usage_probes: Mutex::new(VecDeque::with_capacity(32)),
            active_tracks: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }
    }
}

fn round1_f64(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2_f64(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3_f64(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn truncate_chars(text: &str, limit: usize) -> String {
    let mut chars = text.chars();
    let taken: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        let short: String = taken.chars().take(limit.saturating_sub(3)).collect();
        format!("{short}...")
    } else {
        taken
    }
}

fn first_integer(s: &str) -> Option<(i64, &str)> {
    let s = s.trim_start();
    let len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        return None;
    }
    let val = s[..len].parse::<i64>().ok()?;
    Some((val, &s[len..]))
}

pub(crate) fn parse_runtime_cache_message(msg: &str) -> Option<(Option<i64>, Option<i64>)> {
    let mut eval_tokens: Option<i64> = None;
    let mut cached_direct: Option<i64> = None;

    if let Some(pos) = msg.find("prompt eval time")
        && let Some((_, after_slash)) = msg[pos..].split_once('/')
        && let Some((n, rest)) = first_integer(after_slash)
        && rest.trim_start().to_ascii_lowercase().starts_with("token")
    {
        eval_tokens = Some(n);
    }

    let lower = msg.to_ascii_lowercase();
    if let Some(pos) = lower.find("cache reuse summary:") {
        let after = &msg[pos + "cache reuse summary:".len()..];
        if let Some((n, rest)) = first_integer(after)
            && rest.trim_start().starts_with('/')
        {
            cached_direct = Some(n);
        }
    }

    if eval_tokens.is_some() || cached_direct.is_some() {
        Some((eval_tokens, cached_direct))
    } else {
        None
    }
}

/// Extrahiert `[modell]` und Nachrichtentext aus einer LM-Studio `server.log`-Zeile:
/// `[2026-12-21 17:26:36][INFO][qwen4-35b-a3b] Prompt processing progress: 98.5%`
pub(crate) fn parse_server_log_content(content: &str) -> (Option<String>, &str) {
    let mut rest = content.trim_start();
    let mut brackets: Vec<&str> = Vec::with_capacity(3);
    for _ in 0..3 {
        if let Some(r) = rest.strip_prefix('[')
            && let Some(end) = r.find(']')
        {
            brackets.push(&r[..end]);
            rest = &r[end + 1..];
            continue;
        }
        break;
    }
    let model = if brackets.len() >= 3 {
        let m = brackets[2].trim();
        if !m.is_empty() && !m.eq_ignore_ascii_case("LM STUDIO SERVER") {
            Some(m.to_string())
        } else {
            None
        }
    } else {
        None
    };
    (model, rest.trim_start())
}

pub(crate) fn parse_progress_pct(body: &str) -> Option<f64> {
    let idx = body.find("Prompt processing progress:")?;
    let after = body[idx + "Prompt processing progress:".len()..].trim_start();
    let pct_str = after.split('%').next()?.trim();
    let val = pct_str.parse::<f64>().ok()?;
    if val.is_finite() && (0.0..=100.5).contains(&val) {
        Some(val)
    } else {
        None
    }
}

pub(crate) fn parse_usage_from_server_body(
    body: &str,
    fallback_model: Option<String>,
    now: i64,
) -> Option<UsageProbe> {
    if !body.contains("Generated prediction:") && !body.contains("Generated packet:") {
        return None;
    }
    let start = body.find('{')?;
    let j: Value = serde_json::from_str(&body[start..]).ok()?;
    let usage = j.get("usage")?;
    let prompt_tokens = usage.get("prompt_tokens").and_then(|v| v.as_i64());
    let gen_tokens = usage.get("completion_tokens").and_then(|v| v.as_i64());
    let reasoning_tokens = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(|v| v.as_i64())
        .filter(|&v| v >= 0);
    let cached_tokens = usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(|v| v.as_i64())
        .or_else(|| usage.get("cache_read_input_tokens").and_then(|v| v.as_i64()))
        .or_else(|| usage.get("cached_tokens").and_then(|v| v.as_i64()))
        .or_else(|| {
            j.get("timings")
                .and_then(|t| t.get("cache_n"))
                .and_then(|v| v.as_i64())
        })
        .or_else(|| {
            j.get("stats").and_then(|s| {
                s.get("cached_tokens")
                    .or_else(|| s.get("cachedTokensCount"))
                    .or_else(|| s.get("cachedTokenCount"))
                    .and_then(|v| v.as_i64())
            })
        })
        .filter(|&v| v >= 0);
    if reasoning_tokens.is_none() && cached_tokens.is_none() {
        return None;
    }
    let model = j
        .get("model")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or(fallback_model);
    Some(UsageProbe {
        ts_ms: now,
        model,
        prompt_tokens,
        gen_tokens,
        reasoning_tokens,
        cached_tokens,
    })
}

pub(crate) fn extract_reasoning_effort(text: &str) -> Option<String> {
    let prefix = "Reasoning effort is set to ";
    let pos = text.find(prefix)?;
    let rest = &text[pos + prefix.len()..];
    let word = rest
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .next()?
        .to_ascii_lowercase();
    crate::lm_monitor_book::sanitize_reasoning_effort(&word)
}

pub(crate) fn extract_user_prompt(text: &str, limit: usize) -> String {
    let marker = "<|im_start|>user";
    let raw = if let Some((_, right)) = text.rsplit_once(marker) {
        right.split("<|im_end|>").next().unwrap_or(right)
    } else {
        text
    };
    let cleaned = raw
        .replace("<|vision_start|><|image_pad|><|vision_end|>", " [Bild] ")
        .replace("<|vision_start|><|video_pad|><|vision_end|>", " [Video] ")
        .replace("<|audio_start|><|audio_pad|><|audio_end|>", " [Audio] ")
        .replace("<|image_pad|>", "")
        .replace("<|video_pad|>", "")
        .replace("<|audio_pad|>", "");
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&joined, limit)
}

pub(crate) fn cached_from_progress_ticks(
    ticks: &[f64],
    pt: i64,
    ttft: Option<f64>,
) -> Option<i64> {
    if pt <= 0 {
        return None;
    }
    if ticks.len() >= 2 {
        let p1_tok = (ticks[0] / 100.0 * pt as f64).round() as i64;
        let step_raw =
            (((ticks[1] - ticks[0]).max(0.0) / 100.0 * pt as f64).round() as i64).max(256);
        let batch_ref = step_raw.max(512);
        if p1_tok > ((batch_ref as f64) * 1.25).round() as i64 {
            return Some(p1_tok.clamp(0, pt));
        }
        return Some((p1_tok - batch_ref).clamp(0, pt));
    }
    if ticks.len() == 1 {
        let p1_tok = (ticks[0] / 100.0 * pt as f64).round() as i64;
        if pt - p1_tok >= 6 && (pt > 512 || ticks[0] >= 15.0) {
            return Some(p1_tok.clamp(0, pt));
        }
        if pt > 512 && ttft.map(|t| t < 0.35).unwrap_or(false) {
            return Some(p1_tok.clamp(0, pt));
        }
        if pt <= 512 {
            return Some(0);
        }
        return None;
    }
    None
}

fn consume_usage_probe(
    usage_probes: &Mutex<VecDeque<UsageProbe>>,
    target_model: Option<&str>,
    prompt_tokens: Option<i64>,
    gen_tokens: Option<i64>,
    now: i64,
) -> Option<UsageProbe> {
    let mut guard = usage_probes.lock().unwrap_or_else(|e| e.into_inner());
    while let Some(front) = guard.front() {
        if now - front.ts_ms > USAGE_PROBE_TTL_MS {
            guard.pop_front();
        } else {
            break;
        }
    }
    let matches_exact = |u: &UsageProbe| -> bool {
        if now - u.ts_ms > 20_000 {
            return false;
        }
        if let (Some(tm), Some(um)) = (target_model, u.model.as_deref())
            && um != tm
        {
            return false;
        }
        if let (Some(p1), Some(p2)) = (prompt_tokens, u.prompt_tokens)
            && p1 != p2
        {
            return false;
        }
        if let (Some(g1), Some(g2)) = (gen_tokens, u.gen_tokens)
            && (g1 - g2).abs() > 2
        {
            return false;
        }
        true
    };
    for i in (0..guard.len()).rev() {
        if matches_exact(&guard[i]) {
            return guard.remove(i);
        }
    }
    None
}

pub(crate) fn resolve_cached_tokens(
    st: Option<&Value>,
    usage_probe: Option<&UsageProbe>,
    prompt_tokens: Option<i64>,
    ttft: Option<f64>,
    target_model: Option<&str>,
    cache_probes: &Mutex<VecDeque<CacheProbe>>,
    now: i64,
) -> Option<u64> {
    if let Some(s) = st {
        for key in ["cachedTokensCount", "cachedTokenCount", "cached_tokens"] {
            if let Some(c) = s.get(key).and_then(|v| v.as_i64())
                && c >= 0
            {
                let clamped = match prompt_tokens {
                    Some(pt) if pt >= 0 => c.min(pt),
                    _ => c,
                };
                return Some(clamped as u64);
            }
        }
    }
    if let Some(u) = usage_probe
        && let Some(c) = u.cached_tokens
        && c >= 0
    {
        let clamped = match prompt_tokens {
            Some(pt) if pt >= 0 => c.clamp(0, pt),
            _ => c,
        };
        return Some(clamped as u64);
    }

    let pt = prompt_tokens?;
    if pt <= 0 {
        return None;
    }

    let mut guard = cache_probes.lock().unwrap_or_else(|e| e.into_inner());
    while let Some(front) = guard.front() {
        if now - front.ts_ms > CACHE_PROBE_TTL_MS {
            guard.pop_front();
        } else {
            break;
        }
    }

    let runtime_match = |p: &CacheProbe| -> Option<i64> {
        if let Some(c) = p.cached_direct
            && c >= 0
        {
            return Some(c.clamp(0, pt));
        }
        if let Some(ev) = p.eval_tokens
            && ev >= 0
            && ev <= pt
        {
            return Some((pt - ev).clamp(0, pt));
        }
        None
    };

    // 1. Exakte runtime.log-Messungen bevorzugen
    if let Some(tm) = target_model {
        for i in (0..guard.len()).rev() {
            if guard[i].model.as_deref() == Some(tm)
                && let Some(cached) = runtime_match(&guard[i])
            {
                guard.remove(i);
                return Some(cached.max(0) as u64);
            }
        }
    }
    for i in (0..guard.len()).rev() {
        if let Some(cached) = runtime_match(&guard[i]) {
            guard.remove(i);
            return Some(cached.max(0) as u64);
        }
    }

    // 2. Fallback: server.log Prompt-Processing-Progress-Ticks (LM Studio 0.4.30+)
    if let Some(tm) = target_model {
        for i in (0..guard.len()).rev() {
            if guard[i].model.as_deref() == Some(tm)
                && let Some(ref ticks) = guard[i].progress_ticks
            {
                let cached = cached_from_progress_ticks(ticks, pt, ttft);
                guard.remove(i);
                return cached.map(|v| v.max(0) as u64);
            }
        }
    }
    for i in (0..guard.len()).rev() {
        if let Some(ref ticks) = guard[i].progress_ticks {
            let cached = cached_from_progress_ticks(ticks, pt, ttft);
            guard.remove(i);
            return cached.map(|v| v.max(0) as u64);
        }
    }

    None
}

pub(crate) fn resolve_reasoning_and_answer(
    st: Option<&Value>,
    usage_probe: Option<&UsageProbe>,
    out_raw: &str,
    gen_tokens: Option<i64>,
    think_start: bool,
) -> (Option<u64>, Option<String>) {
    let mut reasoning_tok: Option<i64> = st.and_then(|s| {
        s.get("reasoningTokensCount")
            .or_else(|| s.get("reasoning_tokens"))
            .and_then(|v| v.as_i64())
            .filter(|&v| v >= 0)
    });

    if reasoning_tok.is_none()
        && let Some(u) = usage_probe
        && let Some(rt) = u.reasoning_tokens
        && rt >= 0
    {
        reasoning_tok = Some(match gen_tokens {
            Some(g) if g >= 0 => rt.clamp(0, g),
            _ => rt,
        });
    }

    let trimmed = out_raw.trim_start();
    let (has_think_tag, after_start_tag) = if let Some(rest) = trimmed.strip_prefix("<think>") {
        (true, rest)
    } else {
        (false, out_raw)
    };
    let think_active = has_think_tag || think_start;

    let mut clean_answer: Option<&str> = None;
    if let Some((think_part, ans_part)) = after_start_tag.split_once("</think>") {
        let ans_trim = ans_part.trim();
        if !ans_trim.is_empty() {
            clean_answer = Some(ans_trim);
        }
        if reasoning_tok.is_none() && think_active {
            if think_part.trim().is_empty() {
                reasoning_tok = Some(0);
            } else if let Some(g) = gen_tokens.filter(|&g| g >= 0) {
                let dc = think_part.chars().count();
                let ac = ans_part.chars().count();
                let tot = dc + ac;
                if tot > 0 {
                    reasoning_tok = Some(((g as f64) * (dc as f64 / tot as f64)).round() as i64);
                } else {
                    reasoning_tok = Some(0);
                }
            }
        }
    } else if think_active && reasoning_tok.is_none()
        && let Some(g) = gen_tokens.filter(|&g| g >= 0)
    {
        reasoning_tok = Some(g);
    }

    let answer_str = if let Some(clean) = clean_answer {
        clean.chars().take(400).collect::<String>()
    } else if think_active && !out_raw.trim().is_empty() {
        format!(
            "[Denken] {}",
            after_start_tag.trim().chars().take(390).collect::<String>()
        )
    } else {
        out_raw.trim().chars().take(400).collect::<String>()
    };
    let answer_opt = if answer_str.is_empty() {
        None
    } else {
        Some(answer_str)
    };

    (reasoning_tok.map(|v| v.max(0) as u64), answer_opt)
}

pub(crate) fn sync_live_snapshot(shared: &LmsWatcherShared, state: &LmMonitorState, now: i64) {
    let prefills: Vec<Value> = {
        let mut tracks = shared.active_tracks.lock().unwrap_or_else(|e| e.into_inner());
        tracks.retain(|t| now - t.last_update_ms <= 60_000);
        tracks
            .iter()
            .map(|t| {
                json!({
                    "modell": t.model,
                    "prozent": round1_f64(t.last_pct),
                    "alter_s": round1_f64((now - t.start_ms).max(0) as f64 / 1000.0),
                })
            })
            .collect()
    };
    let active_requests: Vec<Value> = {
        let mut open = shared.open.lock().unwrap_or_else(|e| e.into_inner());
        open.retain(|m| now - m.started_ms <= OPEN_REQUEST_TTL_MS);
        open.iter()
            .map(|m| {
                json!({
                    "nr": m.nr,
                    "t": m.started_ms,
                    "modell": m.model,
                    "prompt": m.prompt,
                    "quelle": "lms-log",
                    "prefill_prozent": m.prefill_pct,
                    "zustand": "laeuft",
                })
            })
            .collect()
    };
    state.update(|s| {
        s["prefills"] = json!(prefills);
        s["active_requests"] = json!(active_requests);
    });
}

pub(crate) fn process_progress(
    shared: &LmsWatcherShared,
    state: &LmMonitorState,
    model: &str,
    pct: f64,
    now: i64,
) {
    {
        let mut tracks = shared.active_tracks.lock().unwrap_or_else(|e| e.into_inner());
        tracks.retain(|t| now - t.last_update_ms <= CACHE_PROBE_TTL_MS);

        let find_free_nr = |tracks_ref: &[ProgressTrack]| -> Option<u64> {
            let open = shared.open.lock().unwrap_or_else(|e| e.into_inner());
            for m in open.iter() {
                if m.model == model && !tracks_ref.iter().any(|t| t.nr == Some(m.nr)) {
                    return Some(m.nr);
                }
            }
            None
        };
        let set_open_pct = |nr_val: u64, pct_val: f64| {
            let mut open = shared.open.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(m) = open.iter_mut().find(|m| m.nr == nr_val) {
                m.prefill_pct = Some(round1_f64(pct_val));
            }
        };

        if pct <= 0.01 {
            let nr = find_free_nr(&tracks);
            if tracks.len() >= 16 {
                tracks.remove(0);
            }
            tracks.push(ProgressTrack {
                model: model.to_string(),
                last_pct: 0.0,
                last_step: None,
                ticks: Vec::with_capacity(4),
                start_ms: now,
                last_update_ms: now,
                nr,
            });
            if let Some(nr_val) = nr {
                set_open_pct(nr_val, 0.0);
            }
        } else if pct >= 99.95 {
            let can_finish = |t: &ProgressTrack| -> bool {
                if let Some(s) = t.last_step {
                    (100.0 - t.last_pct) <= (s * 2.2).max(0.6)
                } else {
                    true
                }
            };
            let best_idx = tracks
                .iter()
                .enumerate()
                .filter(|(_, t)| t.model == model && can_finish(t) && t.last_pct > 0.0)
                .max_by(|(_, a), (_, b)| {
                    a.last_pct
                        .partial_cmp(&b.last_pct)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(i, _)| i)
                .or_else(|| {
                    tracks
                        .iter()
                        .enumerate()
                        .find(|(_, t)| t.model == model && can_finish(t))
                        .map(|(i, _)| i)
                })
                .or_else(|| {
                    tracks
                        .iter()
                        .enumerate()
                        .filter(|(_, t)| t.model == model)
                        .max_by(|(_, a), (_, b)| {
                            a.last_pct
                                .partial_cmp(&b.last_pct)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .map(|(i, _)| i)
                });

            if let Some(idx) = best_idx {
                let track = tracks.remove(idx);
                if let Some(nr_val) = track.nr {
                    set_open_pct(nr_val, 100.0);
                }
                let mut probes = shared
                    .cache_probes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                while let Some(front) = probes.front() {
                    if now - front.ts_ms > CACHE_PROBE_TTL_MS {
                        probes.pop_front();
                    } else {
                        break;
                    }
                }
                if probes.len() >= 64 {
                    probes.pop_front();
                }
                probes.push_back(CacheProbe {
                    ts_ms: now,
                    model: Some(track.model),
                    eval_tokens: None,
                    cached_direct: None,
                    progress_ticks: Some(track.ticks),
                });
            }
        } else {
            // 0.01 < pct < 99.95: passenden aktiven Track finden (unterstützt --parallel 2+)
            let mut target_idx: Option<usize> = None;

            // 1. Stetige Fortsetzung mit bekannter Schrittweite (verhindert Cross-Talk)
            let mut best_diff = f64::INFINITY;
            for (i, t) in tracks.iter().enumerate() {
                if t.model == model
                    && t.last_pct > 0.0
                    && pct >= t.last_pct
                    && let Some(s) = t.last_step
                {
                    let delta = pct - t.last_pct;
                    if delta <= (s * 2.5).max(0.6) {
                        let diff = (delta - s).abs();
                        if diff < best_diff {
                            best_diff = diff;
                            target_idx = Some(i);
                        }
                    }
                }
            }

            // 2. Ältester frisch gestarteter Track bei 0.0%
            if target_idx.is_none() {
                target_idx = tracks
                    .iter()
                    .enumerate()
                    .find(|(_, t)| t.model == model && t.ticks.is_empty() && t.last_pct <= 0.01)
                    .map(|(i, _)| i);
            }

            // 3. 1-Tick-Track ohne bisherige Schrittweite
            if target_idx.is_none() {
                let mut min_delta = f64::INFINITY;
                for (i, t) in tracks.iter().enumerate() {
                    if t.model == model
                        && t.last_step.is_none()
                        && t.last_pct > 0.0
                        && pct >= t.last_pct
                    {
                        let delta = pct - t.last_pct;
                        if delta < min_delta {
                            min_delta = delta;
                            target_idx = Some(i);
                        }
                    }
                }
            }

            // 4. Rückfall: nächstgelegener monoton steigender Track für dieses Modell
            if target_idx.is_none() {
                target_idx = tracks
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| t.model == model && t.last_pct <= pct)
                    .max_by(|(_, a), (_, b)| {
                        a.last_pct
                            .partial_cmp(&b.last_pct)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .map(|(i, _)| i);
            }

            if let Some(idx) = target_idx {
                let found_nr = if tracks[idx].nr.is_none() {
                    find_free_nr(&tracks)
                } else {
                    tracks[idx].nr
                };
                let t = &mut tracks[idx];
                if t.nr.is_none() {
                    t.nr = found_nr;
                }
                if t.ticks.len() < 4 {
                    t.ticks.push(pct);
                }
                if t.last_pct > 0.01 {
                    t.last_step = Some(pct - t.last_pct);
                }
                t.last_pct = pct;
                t.last_update_ms = now;
                if let Some(nr_val) = t.nr {
                    set_open_pct(nr_val, pct);
                }
            }
        }
    }
    sync_live_snapshot(shared, state, now);
}

pub(crate) fn handle_prediction_input(
    d: &Value,
    shared: &LmsWatcherShared,
    state: &LmMonitorState,
) {
    let now = crate::lm_monitor_book::now_ms();
    let text = d.get("input").and_then(|v| v.as_str()).unwrap_or("").trim();
    let model = d
        .get("modelIdentifier")
        .or_else(|| d.get("model"))
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let prompt = extract_user_prompt(text, 400);
    let im_end = text.matches("<|im_end|>").count();
    let im_start = text.matches("<|im_start|>").count();
    let messages = (if im_end > 0 { im_end } else { im_start }).min(u16::MAX as usize) as u16;
    let think_start = text.ends_with("<think>");
    let reasoning_effort = extract_reasoning_effort(text);
    let nr = shared.next_id.fetch_add(1, Ordering::Relaxed);

    {
        let mut open = shared.open.lock().unwrap_or_else(|e| e.into_inner());
        open.retain(|m| now - m.started_ms <= OPEN_REQUEST_TTL_MS);
        open.push(OpenRequestMeta {
            nr,
            started_ms: now,
            model: model.to_string(),
            prompt,
            messages,
            think_start,
            reasoning_effort,
            prefill_pct: None,
        });
    }
    sync_live_snapshot(shared, state, now);
}

pub(crate) fn handle_prediction_output(
    d: &Value,
    shared: &LmsWatcherShared,
    state: &LmMonitorState,
) {
    let now = crate::lm_monitor_book::now_ms();
    let target_model = d
        .get("modelIdentifier")
        .or_else(|| d.get("model"))
        .and_then(|v| v.as_str());

    let meta_opt = {
        let mut open = shared.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.is_empty() {
            None
        } else {
            let mut found_idx = None;
            if let Some(tm) = target_model
                && open.len() > 1
            {
                for (i, cand) in open.iter().enumerate() {
                    if cand.model == tm {
                        found_idx = Some(i);
                        break;
                    }
                }
            }
            Some(open.remove(found_idx.unwrap_or(0)))
        }
    };

    let st = d.get("stats");
    let total_draft = st
        .and_then(|s| {
            s.get("totalDraftTokensCount")
                .or_else(|| s.get("total_draft_tokens_count"))
        })
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let accepted_draft = st
        .and_then(|s| {
            s.get("acceptedDraftTokensCount")
                .or_else(|| s.get("accepted_draft_tokens_count"))
        })
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let draft_val = if total_draft > 0.0 {
        Some(round1_f64((accepted_draft / total_draft) * 100.0))
    } else {
        st.and_then(|s| {
            s.get("draftAcceptanceRate")
                .or_else(|| s.get("draft_acceptance_rate"))
        })
        .and_then(|v| v.as_f64())
        .map(|r| round1_f64(if r <= 1.0 { r * 100.0 } else { r }))
    };

    let ttft = st
        .and_then(|s| s.get("timeToFirstTokenSec"))
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .map(round3_f64);
    let tps = st
        .and_then(|s| s.get("tokensPerSecond"))
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .map(round2_f64);
    let dauer = st
        .and_then(|s| s.get("totalTimeSec"))
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .map(round3_f64);
    let ende_val = st
        .and_then(|s| s.get("stopReason"))
        .or_else(|| d.get("stopReason"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let prompt_i64 = st
        .and_then(|s| s.get("promptTokensCount"))
        .and_then(|v| v.as_i64());
    let gen_i64 = st
        .and_then(|s| s.get("predictedTokensCount"))
        .and_then(|v| v.as_i64());
    let total_tokens = st
        .and_then(|s| s.get("totalTokensCount"))
        .and_then(|v| v.as_u64())
        .or_else(|| match (prompt_i64, gen_i64) {
            (Some(p), Some(g)) if p >= 0 && g >= 0 => Some((p as u64).saturating_add(g as u64)),
            _ => None,
        });

    let model_name = target_model
        .map(str::to_string)
        .or_else(|| meta_opt.as_ref().map(|m| m.model.clone()))
        .unwrap_or_else(|| "?".to_string());

    let usage_probe = consume_usage_probe(
        &shared.usage_probes,
        Some(model_name.as_str()),
        prompt_i64,
        gen_i64,
        now,
    );
    let cached_tokens = resolve_cached_tokens(
        st,
        usage_probe.as_ref(),
        prompt_i64,
        ttft,
        Some(model_name.as_str()),
        &shared.cache_probes,
        now,
    );

    let think_start = meta_opt.as_ref().map(|m| m.think_start).unwrap_or(false);
    let out_raw = d.get("output").and_then(|v| v.as_str()).unwrap_or("");
    let (reasoning_tokens, answer_preview) =
        resolve_reasoning_and_answer(st, usage_probe.as_ref(), out_raw, gen_i64, think_start);

    let prompt_preview = meta_opt
        .as_ref()
        .map(|m| m.prompt.clone())
        .filter(|s| !s.is_empty());
    let messages = meta_opt
        .as_ref()
        .map(|m| m.messages)
        .filter(|&n| n > 0);
    let reasoning_effort = meta_opt.as_ref().and_then(|m| m.reasoning_effort.clone());

    state.book.record(crate::lm_monitor_book::TrafficPoint {
        ts_ms: now,
        model: model_name,
        tps,
        ttft,
        prompt_tokens: prompt_i64.filter(|&v| v >= 0).map(|v| v as u64),
        gen_tokens: gen_i64.filter(|&v| v >= 0).map(|v| v as u64),
        dauer,
        source: "lms-log".to_string(),
        draft: draft_val,
        ende: ende_val,
        prompt: prompt_preview,
        cached_tokens,
        reasoning_tokens,
        reasoning_effort,
        total_tokens,
        messages,
        answer_preview,
        cached_estimated: None,
        cold_prefill_tps: None,
        kv_speedup: None,
    });

    let recent = state.book.recent(50);
    let calibrated_last = recent.last().cloned();
    state.update(|s| {
        if let Some(t) = tps {
            s["current_tps"] = json!(t);
        }
        if let Some(rec) = calibrated_last {
            s["last_run"] = rec;
        }
        s["requests"] = json!(recent);
    });
    sync_live_snapshot(shared, state, now);
}

fn spawn_lms_child(lms: &std::path::Path, args: &[&str]) -> std::io::Result<std::process::Child> {
    let child = no_window_command(
        std::process::Command::new(lms)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null()),
    )
    .spawn()?;
    #[cfg(windows)]
    win_native::bind_to_job(&child);
    Ok(child)
}

fn lms_server_stream_loop(
    lms: std::path::PathBuf,
    shared: Arc<LmsWatcherShared>,
    state: Arc<LmMonitorState>,
) {
    use std::io::BufRead;
    loop {
        let mut child = match spawn_lms_child(&lms, &["log", "stream", "--json", "--source", "server"]) {
            Ok(c) => c,
            Err(_) => {
                std::thread::sleep(std::time::Duration::from_secs(5));
                continue;
            }
        };
        if let Some(out) = child.stdout.take() {
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let raw_line = line.trim();
                // Schneller Rohzeilen-Vorfilter: überspringt >99% ohne JSON-Parsing
                if !raw_line.starts_with('{')
                    || (!raw_line.contains("Prompt processing progress:")
                        && !raw_line.contains("reasoning_tokens")
                        && !raw_line.contains("cached_tokens")
                        && !raw_line.contains("cache_n"))
                {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(raw_line) else {
                    continue;
                };
                let Some(d) = val.get("data").filter(|v| v.is_object()) else {
                    continue;
                };
                if d.get("type").and_then(|t| t.as_str()) != Some("server.log") {
                    continue;
                }
                let Some(content) = d.get("content").and_then(|c| c.as_str()) else {
                    continue;
                };
                let (model_opt, body) = parse_server_log_content(content);
                let now = crate::lm_monitor_book::now_ms();
                if let Some(pct) = parse_progress_pct(body) {
                    let model = model_opt.unwrap_or_else(|| "?".to_string());
                    process_progress(&shared, &state, &model, pct, now);
                } else if let Some(u_probe) = parse_usage_from_server_body(body, model_opt, now) {
                    let mut probes = shared
                        .usage_probes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    while let Some(front) = probes.front() {
                        if now - front.ts_ms > USAGE_PROBE_TTL_MS {
                            probes.pop_front();
                        } else {
                            break;
                        }
                    }
                    if probes.len() >= 32 {
                        probes.pop_front();
                    }
                    probes.push_back(u_probe);
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

fn lms_runtime_stream_loop(lms: std::path::PathBuf, shared: Arc<LmsWatcherShared>) {
    use std::io::BufRead;
    loop {
        let mut child =
            match spawn_lms_child(&lms, &["log", "stream", "--json", "--source", "runtime"]) {
                Ok(c) => c,
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    continue;
                }
            };
        if let Some(out) = child.stdout.take() {
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let raw_line = line.trim();
                if !raw_line.starts_with('{') {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(raw_line) else {
                    continue;
                };
                let Some(d) = val.get("data").filter(|v| v.is_object()) else {
                    continue;
                };
                if d.get("type").and_then(|t| t.as_str()) != Some("runtime.log") {
                    continue;
                }
                let Some(msg) = d.get("message").and_then(|m| m.as_str()) else {
                    continue;
                };
                if let Some((eval_tokens, cached_direct)) = parse_runtime_cache_message(msg) {
                    let model = d
                        .get("modelIdentifier")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let now = crate::lm_monitor_book::now_ms();
                    let mut probes = shared
                        .cache_probes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    while let Some(front) = probes.front() {
                        if now - front.ts_ms > CACHE_PROBE_TTL_MS {
                            probes.pop_front();
                        } else {
                            break;
                        }
                    }
                    if probes.len() >= 64 {
                        probes.pop_front();
                    }
                    probes.push_back(CacheProbe {
                        ts_ms: now,
                        model,
                        eval_tokens,
                        cached_direct,
                        progress_ticks: None,
                    });
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

fn lms_log_loop(state: Arc<LmMonitorState>) {
    use std::io::BufRead;
    let lms = match find_lms() {
        Some(p) => p,
        None => {
            state.update(|s| s["lms_status"] = json!("not-found"));
            return;
        }
    };

    let shared = Arc::new(LmsWatcherShared::new());
    {
        let lms_sv = lms.clone();
        let sh_sv = Arc::clone(&shared);
        let st_sv = Arc::clone(&state);
        std::thread::spawn(move || lms_server_stream_loop(lms_sv, sh_sv, st_sv));
    }
    {
        let lms_rt = lms.clone();
        let sh_rt = Arc::clone(&shared);
        std::thread::spawn(move || lms_runtime_stream_loop(lms_rt, sh_rt));
    }

    loop {
        let mut child = match spawn_lms_child(&lms, &["log", "stream", "--json", "--stats"]) {
            Ok(c) => c,
            Err(_) => {
                state.update(|s| s["lms_status"] = json!("start-failed"));
                std::thread::sleep(std::time::Duration::from_secs(5));
                continue;
            }
        };
        state.update(|s| s["lms_status"] = json!("laeuft"));

        if let Some(out) = child.stdout.take() {
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let raw_line = line.trim();
                if raw_line.is_empty() || !raw_line.starts_with('{') {
                    continue;
                }
                let Ok(raw) = serde_json::from_str::<Value>(raw_line) else {
                    continue;
                };
                // LM Studio `lms log stream --json --stats` kapselt Nutzdaten in `{"data": {...}}`.
                let d = raw.get("data").filter(|v| v.is_object()).unwrap_or(&raw);
                match d.get("type").and_then(|t| t.as_str()) {
                    Some("llm.prediction.input") => {
                        handle_prediction_input(d, &shared, &state);
                    }
                    Some("llm.prediction.output") => {
                        handle_prediction_output(d, &shared, &state);
                    }
                    _ if d.get("stats").is_some_and(|v| v.is_object()) => {
                        handle_prediction_output(d, &shared, &state);
                    }
                    _ => {}
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        {
            let mut open = shared.open.lock().unwrap_or_else(|e| e.into_inner());
            open.clear();
        }
        sync_live_snapshot(&shared, &state, crate::lm_monitor_book::now_ms());
        state.update(|s| s["lms_status"] = json!("verbinde neu..."));
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

const MAX_HTTP_PROBE_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPORTED_CONTEXT_TOKENS: u64 = 16_777_216;

fn decode_http_json_body(raw_response: &[u8]) -> Option<Value> {
    let sep = raw_response.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = &raw_response[..sep];
    let first_line_end = headers
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(headers.len());
    let status_line = std::str::from_utf8(&headers[..first_line_end]).ok()?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())?;
    if !(200..300).contains(&status_code) {
        return None;
    }
    let body = &raw_response[sep + 4..];
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return Some(v);
    }
    // Chunked-Transfer-Encoding-Fallback (z. B. Ollama / llama.cpp HTTP/1.1) — direkt auf Rohbytes
    // vor UTF-8-Dekodierung (Audit HIGH-4: kein Korruptionsfehler bei Chunk-Split mitten im UTF-8-Zeichen).
    let mut dechunked: Vec<u8> = Vec::new();
    let mut rest: &[u8] = body;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let hex_line = std::str::from_utf8(&rest[..pos]).ok()?;
        let len_clean = hex_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(len_clean, 16) else {
            break;
        };
        if chunk_len == 0 {
            break;
        }
        let after_len = &rest[pos + 2..];
        if after_len.len() < chunk_len
            || dechunked.len().saturating_add(chunk_len) > MAX_HTTP_PROBE_BYTES
        {
            break;
        }
        dechunked.extend_from_slice(&after_len[..chunk_len]);
        let rem = &after_len[chunk_len..];
        rest = rem.strip_prefix(b"\r\n").unwrap_or(rem);
    }
    if !dechunked.is_empty() {
        return serde_json::from_slice::<Value>(&dechunked).ok();
    }
    None
}

fn parse_validated_http_probe_target(url: &str) -> Option<(std::net::SocketAddr, String, String)> {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.contains(['\r', '\n', '\0']) || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let rest = trimmed.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty()
        || path.contains(['\r', '\n', '\0'])
        || hostport.contains(['\r', '\n', '\0', '@'])
    {
        return None;
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (hostport, 80),
    };
    let sock_addr: std::net::SocketAddr = format!("{host}:{port}").parse().ok()?;
    // Audit HIGH-4: Link-Local-/Cloud-Metadata-/Unspecified-/Multicast-IPs strikt blockieren (LAN/Loopback erlaubt).
    if crate::custom_endpoints::is_blocked_probe_ip(sock_addr.ip(), true) {
        return None;
    }
    Some((sock_addr, hostport.to_string(), path.to_string()))
}

/// Einfacher HTTP-GET (TcpStream, Connection: close) — ohne externe Abhängigkeit.
pub(crate) fn http_get_json(url: &str) -> Option<Value> {
    let (sock_addr, hostport, path) = parse_validated_http_probe_target(url)?;
    let mut stream = std::net::TcpStream::connect_timeout(
        &sock_addr,
        std::time::Duration::from_secs(2),
    )
    .ok()?;
    use std::io::{Read, Write};
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        path, hostport
    );
    stream.write_all(req.as_bytes()).ok()?;

    let mut buf = Vec::new();
    let _ = stream
        .take((MAX_HTTP_PROBE_BYTES + 1) as u64)
        .read_to_end(&mut buf);
    if buf.len() > MAX_HTTP_PROBE_BYTES {
        return None;
    }
    decode_http_json_body(&buf)
}

/// Einfacher HTTP-POST mit JSON-Body (z. B. Ollama `/api/show`) — ohne externe Abhängigkeit.
pub(crate) fn http_post_json(url: &str, payload: &Value) -> Option<Value> {
    let (sock_addr, hostport, path) = parse_validated_http_probe_target(url)?;
    let mut stream = std::net::TcpStream::connect_timeout(
        &sock_addr,
        std::time::Duration::from_secs(2),
    )
    .ok()?;
    use std::io::{Read, Write};
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let body_bytes = serde_json::to_vec(payload).ok()?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n",
        path,
        hostport,
        body_bytes.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    stream.write_all(&body_bytes).ok()?;

    let mut buf = Vec::new();
    let _ = stream
        .take((MAX_HTTP_PROBE_BYTES + 1) as u64)
        .read_to_end(&mut buf);
    if buf.len() > MAX_HTTP_PROBE_BYTES {
        return None;
    }
    decode_http_json_body(&buf)
}

/// Erkannte Kontextfenster-Metadaten eines Modells aus LM Studio / Ollama.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ModelContextInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_context_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_context_length: Option<u64>,
}

/// Klassifizierte Modellliste aus LM Studio (`/api/v0/models`, `/api/v1/models`, `/v1/models`) oder Ollama.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ParsedLmModels {
    /// Modelle, die aktuell aktiv geladen / im Speicher (VRAM/RAM) laufen.
    pub running: Vec<String>,
    /// Alle auf dem Endpunkt verfügbaren Modelle (Laufende zuerst, Embeddings zuletzt).
    pub available: Vec<String>,
    /// `true`, wenn ein statusfähiger Endpunkt (`/api/v0/models`, `/api/v1/models` oder Ollama `/api/ps`) vorlag.
    pub used_status_api: bool,
    /// Erkannte Kontextfenster pro Modell (`max_context_length`, `loaded_context_length`).
    pub context_lengths: std::collections::BTreeMap<String, ModelContextInfo>,
    /// Strukturierte Detailinfos pro Modell (Arch, Quant, Größe, Status, Einstellungen).
    pub details: std::collections::BTreeMap<String, Value>,
}

fn upsert_model_context(
    map: &mut std::collections::BTreeMap<String, ModelContextInfo>,
    id: &str,
    max_ctx: Option<u64>,
    loaded_ctx: Option<u64>,
) {
    let max_pos = max_ctx.filter(|v| *v > 0 && *v <= MAX_REPORTED_CONTEXT_TOKENS);
    let loaded_pos = loaded_ctx.filter(|v| *v > 0 && *v <= MAX_REPORTED_CONTEXT_TOKENS);
    if max_pos.is_none() && loaded_pos.is_none() {
        return;
    }
    let entry = map.entry(id.to_string()).or_default();
    if let Some(m) = max_pos {
        entry.max_context_length = Some(m);
    }
    if let Some(l) = loaded_pos {
        entry.loaded_context_length = Some(l);
    }
}

fn is_embedding_model_entry(id: &str, kind: Option<&str>) -> bool {
    if matches!(kind, Some(k) if k.eq_ignore_ascii_case("embeddings") || k.eq_ignore_ascii_case("embedding")) {
        return true;
    }
    let lower = id.to_ascii_lowercase();
    lower.contains("embed") || lower.contains("rerank")
}

fn push_unique(out: &mut Vec<String>, id: &str) {
    let trimmed = id.trim();
    if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
        out.push(trimmed.to_string());
    }
}

/// v0.5.18: Extrahiert Kontextfenster-Limits aus einem `/v1/models`-Eintrag
/// (vLLM `max_model_len`, llama.cpp `meta.n_ctx_train` / `n_ctx`, OpenAI-kompatible `context_length`).
pub(crate) fn extract_openai_v1_model_context(m: &Value) -> (Option<u64>, Option<u64>) {
    let vllm_max = m.get("max_model_len").and_then(|v| v.as_u64()).filter(|v| *v > 0);
    let explicit_max = m
        .get("max_context_length")
        .or_else(|| m.pointer("/meta/n_ctx_train"))
        .or_else(|| m.get("n_ctx_train"))
        .and_then(|v| v.as_u64())
        .filter(|v| *v > 0);
    let explicit_loaded = m
        .get("loaded_context_length")
        .or_else(|| m.get("n_ctx"))
        .or_else(|| m.get("context_length"))
        .and_then(|v| v.as_u64())
        .filter(|v| *v > 0);
    // Bei vLLM/SGLang entspricht `max_model_len` dem aktuell geladenen Laufzeit-Kontextlimit.
    let max_ctx = explicit_max.or(vllm_max);
    let loaded_ctx = explicit_loaded.or(vllm_max);
    (max_ctx, loaded_ctx)
}

/// v0.5.18: Liest das aktive Slot-Kontextfenster (`default_generation_settings.n_ctx`) und
/// Trainings-Maximum aus llama.cpp `GET /props`.
pub(crate) fn parse_llamacpp_props_context(props: &Value) -> (Option<u64>, Option<u64>) {
    let loaded_ctx = props
        .pointer("/default_generation_settings/n_ctx")
        .or_else(|| props.get("n_ctx"))
        .and_then(|v| v.as_u64())
        .filter(|v| *v > 0);
    let max_ctx = props
        .pointer("/meta/n_ctx_train")
        .or_else(|| props.get("n_ctx_train"))
        .and_then(|v| v.as_u64())
        .filter(|v| *v > 0);
    (max_ctx, loaded_ctx)
}

/// v0.5.18: Liest das Modell-Kontextfenster aus Ollama `POST /api/show` (`model_info.*.context_length`
/// sowie optionales `num_ctx` aus `parameters`).
pub(crate) fn parse_ollama_show_context(show: &Value) -> (Option<u64>, Option<u64>) {
    let mut max_ctx: Option<u64> = None;
    if let Some(info) = show.get("model_info").and_then(|v| v.as_object()) {
        for (k, v) in info {
            if (k.ends_with(".context_length") || k == "context_length")
                && let Some(n) = v.as_u64().filter(|n| *n > 0)
            {
                max_ctx = Some(max_ctx.map_or(n, |cur| cur.max(n)));
            }
        }
    }
    let mut configured_num_ctx: Option<u64> = None;
    if let Some(params) = show.get("parameters").and_then(|v| v.as_str()) {
        for line in params.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("num_ctx")
                && let Some(val_str) = parts.next()
                && let Ok(n) = val_str.parse::<u64>()
                && n > 0
            {
                configured_num_ctx = Some(n);
            }
        }
    }
    (max_ctx, configured_num_ctx)
}

/// Kombiniert Status-Antworten von LM Studio (`/api/v0/models`, `/api/v1/models`) und `/v1/models`.
#[cfg(test)]
pub(crate) fn parse_lm_models_snapshot(
    v0: Option<&Value>,
    v1: Option<&Value>,
    openai_v1: Option<&Value>,
) -> Option<ParsedLmModels> {
    parse_lm_models_snapshot_with_props(v0, v1, openai_v1, None)
}

/// v0.5.18: Erweiterter Parser inkl. llama.cpp `/props` (`default_generation_settings.n_ctx`)
/// sowie vLLM `/v1/models` (`max_model_len`).
pub(crate) fn parse_lm_models_snapshot_with_props(
    v0: Option<&Value>,
    v1: Option<&Value>,
    openai_v1: Option<&Value>,
    llamacpp_props: Option<&Value>,
) -> Option<ParsedLmModels> {
    if v0.is_none() && v1.is_none() && openai_v1.is_none() && llamacpp_props.is_none() {
        return None;
    }
    let mut running = Vec::new();
    let mut llm_available = Vec::new();
    let mut embed_available = Vec::new();
    let mut used_status_api = false;
    let mut context_lengths = std::collections::BTreeMap::new();
    let mut details: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();

    if let Some(arr) = v0.and_then(|v| v.get("data")).and_then(|d| d.as_array()) {
        used_status_api = true;
        for m in arr {
            let Some(id) = m.get("id").and_then(|i| i.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let state = m.get("state").and_then(|s| s.as_str()).unwrap_or("");
            let kind = m.get("type").and_then(|t| t.as_str());
            upsert_model_context(
                &mut context_lengths,
                id,
                m.get("max_context_length").and_then(|v| v.as_u64()),
                m.get("loaded_context_length").and_then(|v| v.as_u64()),
            );
            details.insert(
                id.to_string(),
                json!({
                    "id": id,
                    "arch": m.get("arch").cloned().unwrap_or(Value::Null),
                    "quant": m.get("quantization").cloned().unwrap_or(Value::Null),
                    "type": kind,
                    "state": if state.is_empty() { "available" } else { state },
                    "max_context_length": m.get("max_context_length").cloned().unwrap_or(Value::Null),
                    "loaded_context_length": m.get("loaded_context_length").cloned().unwrap_or(Value::Null),
                    "size_bytes": m.get("size_bytes").or_else(|| m.get("size")).cloned().unwrap_or(Value::Null),
                }),
            );
            if state.eq_ignore_ascii_case("loaded") {
                push_unique(&mut running, id);
            }
            if is_embedding_model_entry(id, kind) {
                push_unique(&mut embed_available, id);
            } else {
                push_unique(&mut llm_available, id);
            }
        }
    }

    if let Some(arr) = v1.and_then(|v| v.get("models")).and_then(|m| m.as_array()) {
        used_status_api = true;
        for m in arr {
            let Some(id) = m
                .get("key")
                .or_else(|| m.get("id"))
                .and_then(|i| i.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let kind = m.get("type").and_then(|t| t.as_str());
            let instances = m.get("loaded_instances").and_then(|x| x.as_array());
            let first_inst = instances.and_then(|a| a.first());
            let inst_id = first_inst
                .and_then(|i| i.get("id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let loaded_ctx = instances.and_then(|insts| {
                insts.iter().find_map(|inst| {
                    inst.get("config")
                        .and_then(|cfg| cfg.get("context_length"))
                        .and_then(|v| v.as_u64())
                })
            });
            let max_ctx_v1 = m.get("max_context_length").and_then(|v| v.as_u64());
            upsert_model_context(&mut context_lengths, id, max_ctx_v1, loaded_ctx);
            if let Some(iid) = inst_id
                && iid != id
            {
                upsert_model_context(&mut context_lengths, iid, max_ctx_v1, loaded_ctx);
            }

            let loaded_count = instances.map(|a| a.len()).unwrap_or(0);
            let cfg = first_inst.and_then(|i| i.get("config"));
            let caps = m.get("capabilities");
            let ttl_secs = first_inst
                .and_then(|i| i.get("remaining_ttl_seconds"))
                .and_then(|v| {
                    v.as_u64().or_else(|| {
                        v.as_f64()
                            .filter(|f| f.is_finite() && *f > 0.0)
                            .map(|f| f.round() as u64)
                    })
                });
            let size_v1 = m.get("size_bytes").and_then(|v| v.as_u64());
            let params_v1 = m
                .get("params_string")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let arch_v1 = m
                .get("architecture")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let quant_v1 = m
                .get("quantization")
                .and_then(|q| {
                    q.as_object()
                        .and_then(|o| o.get("name").and_then(|v| v.as_str()))
                        .or_else(|| q.as_str())
                })
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let mut features: Vec<String> = Vec::new();
            if let Some(c) = cfg {
                if let Some(p) = c.get("parallel").and_then(|v| v.as_u64()).filter(|&n| n > 0) {
                    features.push(format!("parallel {p}"));
                }
                if c.get("speculative_draft_mtp").and_then(|v| v.as_bool()) == Some(true) {
                    if let Some(mt) = c
                        .get("speculative_draft_max_tokens")
                        .and_then(|v| v.as_u64())
                        .filter(|&n| n > 0)
                    {
                        features.push(format!("MTP×{mt}"));
                    } else {
                        features.push("MTP".to_string());
                    }
                } else if c
                    .get("speculative_draft_model")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    features.push("Draft".to_string());
                }
                if let Some(ex) = c.get("num_experts").and_then(|v| v.as_u64()).filter(|&n| n > 0) {
                    features.push(format!("MoE {ex} Exp"));
                }
                if let Some(ck) = c
                    .get("context_checkpoints")
                    .and_then(|v| v.as_u64())
                    .filter(|&n| n > 0)
                {
                    features.push(format!("Ckpt {ck}"));
                }
                if c.get("flash_attention").and_then(|v| v.as_bool()) == Some(true) {
                    features.push("FlashAttn".to_string());
                }
                if c.get("offload_kv_cache_to_gpu").and_then(|v| v.as_bool()) == Some(true) {
                    features.push("KV auf GPU".to_string());
                }
            }
            if let Some(cp) = caps {
                if cp.get("reasoning").and_then(|v| v.as_bool()) == Some(true) {
                    features.push("Thinking".to_string());
                }
                if cp.get("vision").and_then(|v| v.as_bool()) == Some(true) {
                    features.push("Vision".to_string());
                }
            }
            if let Some(ttl) = ttl_secs.filter(|&t| t > 0) {
                features.push(format!("TTL {} min", (ttl as f64 / 60.0).round() as u64));
            }

            let target_key = if details.contains_key(id) {
                id.to_string()
            } else if let Some(iid) = inst_id
                && details.contains_key(iid)
            {
                iid.to_string()
            } else if let Some(short) = id.rsplit('/').next()
                && details.contains_key(short)
            {
                short.to_string()
            } else {
                id.to_string()
            };

            let entry = details.entry(target_key.clone()).or_insert_with(|| {
                json!({
                    "id": target_key,
                    "arch": Value::Null,
                    "quant": Value::Null,
                    "type": kind,
                    "state": if loaded_count > 0 { "loaded" } else { "not-loaded" },
                    "max_context_length": max_ctx_v1,
                    "loaded_context_length": loaded_ctx,
                    "size_bytes": size_v1,
                })
            });
            if let Some(obj) = entry.as_object_mut() {
                if loaded_count > 0 {
                    obj.insert("state".to_string(), json!("loaded"));
                }
                if let Some(sz) = size_v1 {
                    obj.insert("size_bytes".to_string(), json!(sz));
                }
                if let Some(ps) = params_v1 {
                    obj.insert("params".to_string(), json!(ps));
                }
                if let Some(ar) = arch_v1
                    && obj.get("arch").is_none_or(|v| v.is_null())
                {
                    obj.insert("arch".to_string(), json!(ar));
                }
                if let Some(qt) = quant_v1
                    && obj.get("quant").is_none_or(|v| v.is_null())
                {
                    obj.insert("quant".to_string(), json!(qt));
                }
                if let Some(l) = loaded_ctx {
                    obj.insert("loaded_context_length".to_string(), json!(l));
                }
                if let Some(mx) = max_ctx_v1
                    && obj.get("max_context_length").is_none_or(|v| v.is_null())
                {
                    obj.insert("max_context_length".to_string(), json!(mx));
                }
                if let Some(ttl) = ttl_secs {
                    obj.insert("ttl_seconds".to_string(), json!(ttl));
                }
                if let Some(cp) = caps {
                    obj.insert("capabilities".to_string(), cp.clone());
                }
                if let Some(c) = cfg {
                    obj.insert("config".to_string(), c.clone());
                }
                if !features.is_empty() {
                    obj.insert("features".to_string(), json!(features));
                }
            }

            if loaded_count > 0 {
                push_unique(&mut running, &target_key);
            }
            if is_embedding_model_entry(&target_key, kind) {
                push_unique(&mut embed_available, &target_key);
            } else {
                push_unique(&mut llm_available, &target_key);
            }
        }
    }

    if let Some(arr) = openai_v1.and_then(|v| v.get("data")).and_then(|d| d.as_array()) {
        for m in arr {
            let Some(id) = m.get("id").and_then(|i| i.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let (max_ctx, loaded_ctx) = extract_openai_v1_model_context(m);
            upsert_model_context(&mut context_lengths, id, max_ctx, loaded_ctx);
            details.entry(id.to_string()).or_insert_with(|| {
                json!({
                    "id": id,
                    "type": if is_embedding_model_entry(id, None) { "embeddings" } else { "llm" },
                    "state": if !used_status_api { "loaded" } else { "available" },
                    "max_context_length": max_ctx,
                    "loaded_context_length": loaded_ctx,
                })
            });
            if !used_status_api {
                push_unique(&mut running, id);
            }
            if is_embedding_model_entry(id, None) {
                push_unique(&mut embed_available, id);
            } else {
                push_unique(&mut llm_available, id);
            }
        }
    }

    if let Some(props) = llamacpp_props {
        let (props_max, props_loaded) = parse_llamacpp_props_context(props);
        if props_max.is_some() || props_loaded.is_some() {
            let mut target_ids: Vec<String> = running.clone();
            if target_ids.is_empty() {
                target_ids = llm_available.clone();
            }
            if target_ids.is_empty()
                && let Some(alias) = props
                    .get("model_alias")
                    .or_else(|| props.get("model_path"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                push_unique(&mut running, alias);
                push_unique(&mut llm_available, alias);
                target_ids.push(alias.to_string());
            }
            for id in &target_ids {
                upsert_model_context(&mut context_lengths, id, props_max, props_loaded);
                if let Some(det) = details.get_mut(id)
                    && let Some(obj) = det.as_object_mut()
                {
                    if let Some(m) = props_max {
                        obj.insert("max_context_length".to_string(), json!(m));
                    }
                    if let Some(l) = props_loaded {
                        obj.insert("loaded_context_length".to_string(), json!(l));
                    }
                }
            }
        }
    }

    // Reihenfolge: aktuell laufende Modelle zuerst, danach übrige LLMs, Embeddings zuletzt.
    let mut available = Vec::with_capacity(running.len() + llm_available.len() + embed_available.len());
    for id in &running {
        push_unique(&mut available, id);
    }
    for id in &llm_available {
        push_unique(&mut available, id);
    }
    for id in &embed_available {
        push_unique(&mut available, id);
    }

    Some(ParsedLmModels {
        running,
        available,
        used_status_api,
        context_lengths,
        details,
    })
}

/// Parst Ollama `/api/ps` (laufend) und `/api/tags` (lokal installiert).
pub(crate) fn parse_ollama_models_snapshot(
    ps: Option<&Value>,
    tags: Option<&Value>,
) -> Option<ParsedLmModels> {
    if ps.is_none() && tags.is_none() {
        return None;
    }
    let mut running = Vec::new();
    let mut available = Vec::new();
    let used_status_api = ps.is_some();
    let mut context_lengths = std::collections::BTreeMap::new();
    let mut details: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();

    if let Some(arr) = ps.and_then(|v| v.get("models")).and_then(|d| d.as_array()) {
        for m in arr {
            if let Some(name) = m
                .get("name")
                .or_else(|| m.get("model"))
                .and_then(|v| v.as_str())
            {
                upsert_model_context(
                    &mut context_lengths,
                    name,
                    None,
                    m.get("context_length").and_then(|v| v.as_u64()),
                );
                details.insert(
                    name.to_string(),
                    json!({
                        "id": name,
                        "arch": m.pointer("/details/family").cloned().unwrap_or(Value::Null),
                        "quant": m.pointer("/details/quantization_level").cloned().unwrap_or(Value::Null),
                        "type": "llm",
                        "state": "loaded",
                        "loaded_context_length": m.get("context_length").cloned().unwrap_or(Value::Null),
                        "size_bytes": m.get("size").cloned().unwrap_or(Value::Null),
                    }),
                );
                push_unique(&mut running, name);
                push_unique(&mut available, name);
            }
        }
    }
    if let Some(arr) = tags.and_then(|v| v.get("models")).and_then(|d| d.as_array()) {
        for m in arr {
            if let Some(name) = m.get("name").and_then(|v| v.as_str()) {
                details.entry(name.to_string()).or_insert_with(|| {
                    json!({
                        "id": name,
                        "arch": m.pointer("/details/family").cloned().unwrap_or(Value::Null),
                        "quant": m.pointer("/details/quantization_level").cloned().unwrap_or(Value::Null),
                        "type": "llm",
                        "state": "not-loaded",
                        "size_bytes": m.get("size").cloned().unwrap_or(Value::Null),
                    })
                });
                push_unique(&mut available, name);
            }
        }
    }

    Some(ParsedLmModels {
        running,
        available,
        used_status_api,
        context_lengths,
        details,
    })
}

/// v0.5.18: Ergänzt `ParsedLmModels` um Kontextfenster-Werte aus Ollama `/api/show`.
pub(crate) fn merge_ollama_show_contexts(
    parsed: &mut ParsedLmModels,
    shows: &std::collections::HashMap<String, Value>,
) {
    for (name, show) in shows {
        let (max_ctx, configured_ctx) = parse_ollama_show_context(show);
        // `loaded_context_length` aus `/api/ps` hat Vorrang vor statischem `num_ctx` aus Modelfile.
        let existing_loaded = parsed
            .context_lengths
            .get(name)
            .and_then(|c| c.loaded_context_length);
        upsert_model_context(
            &mut parsed.context_lengths,
            name,
            max_ctx,
            existing_loaded.or(configured_ctx),
        );
        if let Some(det) = parsed.details.get_mut(name)
            && let Some(obj) = det.as_object_mut()
        {
            if let Some(m) = max_ctx {
                obj.insert("max_context_length".to_string(), json!(m));
            }
            if existing_loaded.is_none()
                && let Some(l) = configured_ctx
            {
                obj.insert("loaded_context_length".to_string(), json!(l));
            }
        }
    }
}

fn model_poller_loop(state: Arc<LmMonitorState>) {
    // Cache für Ollama `/api/show` (max_context_length ändert sich selten; verhindert Polling-Spam)
    let mut ollama_show_cache: std::collections::HashMap<(String, String), Value> =
        std::collections::HashMap::new();
    loop {
        let base_url = state
            .snapshot
            .lock()
            .map(|s| {
                s["base_url"]
                    .as_str()
                    .unwrap_or("http://127.0.0.1:1234")
                    .to_string()
            })
            .unwrap_or_else(|_| "http://127.0.0.1:1234".to_string());
        let root = base_url.trim_end_matches('/').trim_end_matches("/v1");

        let parsed = if root.ends_with(":11434") {
            let ps = http_get_json(&format!("{}/api/ps", root));
            let tags = http_get_json(&format!("{}/api/tags", root));
            let mut p_opt = parse_ollama_models_snapshot(ps.as_ref(), tags.as_ref());
            if let Some(ref mut p) = p_opt {
                let mut shows = std::collections::HashMap::new();
                for name in p.available.iter().take(8) {
                    let key = (root.to_string(), name.clone());
                    let show_val = if let Some(cached) = ollama_show_cache.get(&key) {
                        Some(cached.clone())
                    } else if let Some(fresh) =
                        http_post_json(&format!("{}/api/show", root), &json!({ "name": name }))
                    {
                        if ollama_show_cache.len() > 64 {
                            ollama_show_cache.clear();
                        }
                        ollama_show_cache.insert(key, fresh.clone());
                        Some(fresh)
                    } else {
                        None
                    };
                    if let Some(sv) = show_val {
                        shows.insert(name.clone(), sv);
                    }
                }
                merge_ollama_show_contexts(p, &shows);
            }
            p_opt
        } else {
            let v0 = http_get_json(&format!("{}/api/v0/models", root));
            let v1 = http_get_json(&format!("{}/api/v1/models", root));
            let openai_v1 = http_get_json(&format!("{}/v1/models", root));
            // Port-unabhängige Ollama-Erkennung (falls Ollama nicht auf :11434 läuft)
            if v0.is_none() && v1.is_none() {
                let tags = http_get_json(&format!("{}/api/tags", root));
                if tags.as_ref().and_then(|t| t.get("models")).and_then(|m| m.as_array()).is_some()
                {
                    let ps = http_get_json(&format!("{}/api/ps", root));
                    let mut p_opt = parse_ollama_models_snapshot(ps.as_ref(), tags.as_ref());
                    if let Some(ref mut p) = p_opt {
                        let mut shows = std::collections::HashMap::new();
                        for name in p.available.iter().take(8) {
                            let key = (root.to_string(), name.clone());
                            let show_val = if let Some(cached) = ollama_show_cache.get(&key) {
                                Some(cached.clone())
                            } else if let Some(fresh) = http_post_json(
                                &format!("{}/api/show", root),
                                &json!({ "name": name }),
                            ) {
                                if ollama_show_cache.len() > 64 {
                                    ollama_show_cache.clear();
                                }
                                ollama_show_cache.insert(key, fresh.clone());
                                Some(fresh)
                            } else {
                                None
                            };
                            if let Some(sv) = show_val {
                                shows.insert(name.clone(), sv);
                            }
                        }
                        merge_ollama_show_contexts(p, &shows);
                    }
                    p_opt
                } else {
                    let props = http_get_json(&format!("{}/props", root));
                    parse_lm_models_snapshot_with_props(
                        None,
                        None,
                        openai_v1.as_ref(),
                        props.as_ref(),
                    )
                }
            } else {
                parse_lm_models_snapshot_with_props(
                    v0.as_ref(),
                    v1.as_ref(),
                    openai_v1.as_ref(),
                    None,
                )
            }
        };

        state.update(|s| match &parsed {
            Some(p) => {
                s["server_online"] = json!(true);
                let primary_models: Vec<Value> = if p.used_status_api {
                    p.running.iter().map(|id| json!(id)).collect()
                } else {
                    p.available.iter().map(|id| json!(id)).collect()
                };
                s["models"] = json!(primary_models);
                s["running_models"] = json!(p.running);
                s["available_models"] = json!(p.available);
                s["model_context_lengths"] = json!(p.context_lengths);
                let det_list: Vec<Value> = p
                    .available
                    .iter()
                    .map(|id| {
                        let is_run = p.running.iter().any(|r| r == id);
                        let ctx = p.context_lengths.get(id);
                        if let Some(d) = p.details.get(id) {
                            let mut obj = d.clone();
                            if is_run {
                                obj["state"] = json!("loaded");
                            }
                            if let Some(c) = ctx {
                                if let Some(l) = c.loaded_context_length {
                                    obj["loaded_context_length"] = json!(l);
                                }
                                if let Some(mx) = c.max_context_length {
                                    obj["max_context_length"] = json!(mx);
                                }
                            }
                            obj
                        } else {
                            json!({
                                "id": id,
                                "state": if is_run { "loaded" } else { "available" },
                                "loaded_context_length": ctx.and_then(|c| c.loaded_context_length),
                                "max_context_length": ctx.and_then(|c| c.max_context_length),
                            })
                        }
                    })
                    .collect();
                s["models_detail"] = json!(det_list);
            }
            None => {
                s["server_online"] = json!(false);
            }
        });
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}

// ─────────────── Tests ───────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use std::time::Duration;

    /// Initial-Snapshot: alle Felder vorhanden, Server-Status noch unbekannt.
    #[test]
    fn snapshot_initial_shape() {
        let state = LmMonitorState::new("http://127.0.0.1:9999".to_string());
        let s = state.snapshot.lock().unwrap();
        assert_eq!(s["ts"], 0);
        assert_eq!(s["base_url"], "http://127.0.0.1:9999");
        assert!(s["server_online"].is_null(), "noch nie gepollt → null");
        assert!(s["gpu"].is_null());
        assert_eq!(s["lms_status"], "starting");
        assert!(s["current_tps"].is_null());
        assert_eq!(s["requests"], json!([]));
        assert_eq!(s["prefills"], json!([]));
        assert_eq!(s["active_requests"], json!([]));
        assert_eq!(s["models"], json!([]));
        assert_eq!(s["running_models"], json!([]));
        assert_eq!(s["available_models"], json!([]));
        assert_eq!(s["model_context_lengths"], json!({}));
    }

    #[test]
    fn parse_lm_models_snapshot_prioritizes_running_and_demotes_embeddings() {
        let v0 = json!({
            "data": [
                { "id": "text-embedding-nomic", "type": "embeddings", "state": "not-loaded", "max_context_length": 2048 },
                { "id": "qwen3.5-9b", "type": "llm", "state": "not-loaded", "max_context_length": 131072 },
                { "id": "qwen3.8-27b-loaded", "type": "vlm", "state": "loaded", "max_context_length": 262144, "loaded_context_length": 262144 }
            ]
        });
        let openai_v1 = json!({
            "data": [
                { "id": "text-embedding-nomic" },
                { "id": "qwen3.5-9b" },
                { "id": "qwen3.8-27b-loaded" }
            ]
        });
        let parsed = parse_lm_models_snapshot(Some(&v0), None, Some(&openai_v1)).unwrap();
        assert!(parsed.used_status_api);
        assert_eq!(parsed.running, vec!["qwen3.8-27b-loaded"]);
        assert_eq!(
            parsed.available,
            vec!["qwen3.8-27b-loaded", "qwen3.5-9b", "text-embedding-nomic"]
        );
        assert_eq!(
            parsed.context_lengths["qwen3.8-27b-loaded"].max_context_length,
            Some(262144)
        );
        assert_eq!(
            parsed.context_lengths["qwen3.8-27b-loaded"].loaded_context_length,
            Some(262144)
        );
        assert_eq!(
            parsed.context_lengths["qwen3.5-9b"].max_context_length,
            Some(131072)
        );

        let v1 = json!({
            "models": [
                { "key": "idle-model", "type": "llm", "max_context_length": 262144, "loaded_instances": [] },
                { "key": "active-v1", "type": "llm", "max_context_length": 262144, "loaded_instances": [{ "id": "active-v1", "config": { "context_length": 131072 } }] }
            ]
        });
        let parsed_v1 = parse_lm_models_snapshot(None, Some(&v1), None).unwrap();
        assert!(parsed_v1.used_status_api);
        assert_eq!(parsed_v1.running, vec!["active-v1"]);
        assert_eq!(parsed_v1.available, vec!["active-v1", "idle-model"]);
        assert_eq!(parsed_v1.context_lengths["active-v1"].max_context_length, Some(262144));
        assert_eq!(parsed_v1.context_lengths["active-v1"].loaded_context_length, Some(131072));

        let parsed_fallback = parse_lm_models_snapshot(None, None, Some(&openai_v1)).unwrap();
        assert!(!parsed_fallback.used_status_api);
        assert_eq!(parsed_fallback.running.len(), 3);

        let ps = json!({ "models": [{ "name": "qwen2.5:14b" }] });
        let tags = json!({ "models": [{ "name": "llama3.2:latest" }, { "name": "qwen2.5:14b" }] });
        let parsed_ollama = parse_ollama_models_snapshot(Some(&ps), Some(&tags)).unwrap();
        assert_eq!(parsed_ollama.running, vec!["qwen2.5:14b"]);
        assert_eq!(parsed_ollama.available, vec!["qwen2.5:14b", "llama3.2:latest"]);
    }

    /// update() setzt das Feld UND frisches ts (Sekunden seit Epoch).
    #[test]
    fn update_sets_field_and_timestamp() {
        let state = LmMonitorState::new("http://x".to_string());
        state.update(|s| s["gpu"] = json!({ "verfuegbar": true }));
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let s = state.snapshot.lock().unwrap();
        assert_eq!(s["gpu"]["verfuegbar"], true);
        let ts = s["ts"].as_u64().expect("ts muss Zahl sein");
        assert!((before - 5..=before + 5).contains(&ts), "ts={ts} erwartet ≈{before}");
    }

    /// http_get_json liefert das JSON eines lokalen Loopback-Servers.
    /// multi_thread: http_get_json ist blocking (std::net) — auf current_thread würde es den
    /// einzigen Worker blockieren und der Server-Task könnte nie antworten.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_get_json_success_against_local_server() {
        let app = Router::new().route(
            "/v1/models",
            get(|| async { Json(json!({ "data": [{ "id": "m1" }, { "id": "m2" }] })) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let url = format!("http://127.0.0.1:{port}/v1/models");
        let mut got = None;
        for _ in 0..100 {
            if let Some(v) = http_get_json(&url) {
                got = Some(v);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let v = got.expect("lokaler Server muss antworten");
        assert_eq!(v["data"][0]["id"], "m1");
        assert_eq!(v["data"][1]["id"], "m2");
    }

    /// http_get_json: Connection-Refused → None (kein Panic, kein Fehler-Wert).
    #[test]
    fn http_get_json_refused_port_returns_none() {
        // Ephemeral-Port reservieren und wieder freigeben → garantiert frei.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert_eq!(http_get_json(&format!("http://127.0.0.1:{port}/v1/models")), None);
    }

    /// http_get_json: nur http:// wird unterstützt (Scheme/Port-Parsing).
    #[test]
    fn http_get_json_rejects_non_http_scheme() {
        assert_eq!(http_get_json("ftp://127.0.0.1:1/x"), None);
        assert_eq!(http_get_json("https://127.0.0.1:1/x"), None); // nur plain-http-Parser
        assert_eq!(http_get_json(""), None);
    }

    /// find_lms findet lms.exe im PATH (erster Treffer gewinnt).
    #[test]
    fn find_lms_prefers_path_entry() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let lms_name = if cfg!(windows) { "lms.exe" } else { "lms" };
        let lms = tmp.path().join(lms_name);
        std::fs::write(&lms, "@echo off").unwrap();
        let empty_home = tempfile::tempdir().unwrap();

        let found = crate::test_env::with_var("PATH", tmp.path(), || {
            crate::test_env::with_var("USERPROFILE", empty_home.path(), || {
                crate::test_env::with_var("HOME", empty_home.path(), || {
                    crate::test_env::with_var("ProgramFiles", empty_home.path(), || {
                        crate::test_env::with_var("LOCALAPPDATA", empty_home.path(), find_lms)
                    })
                })
            })
        });
        assert_eq!(found, Some(lms), "lms.exe aus PATH muss gefunden werden");
    }

    /// find_lms: Home-Fallback (~/.lmstudio/bin/lms.exe) und Abwesenheit → None.
    #[test]
    fn find_lms_home_fallback_and_absent() {
        let _guard = crate::test_env::ENV_LOCK.blocking_lock();
        let empty_path_dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();

        // 1) Nur Home-Fallback vorhanden → gefunden.
        let bin = home.path().join(".lmstudio").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let lms_name = if cfg!(windows) { "lms.exe" } else { "lms" };
        let lms_home = bin.join(lms_name);
        std::fs::write(&lms_home, "@echo off").unwrap();
        let found = crate::test_env::with_var("PATH", empty_path_dir.path(), || {
            crate::test_env::with_var("USERPROFILE", home.path(), || {
                crate::test_env::with_var("HOME", home.path(), || {
                    crate::test_env::with_var("ProgramFiles", empty_path_dir.path(), || {
                        crate::test_env::with_var("LOCALAPPDATA", empty_path_dir.path(), find_lms)
                    })
                })
            })
        });
        assert_eq!(found, Some(lms_home), "Home-Fallback muss greifen");

        // 2) Nirgends vorhanden → None.
        let empty_home = tempfile::tempdir().unwrap();
        let found = crate::test_env::with_var("PATH", empty_path_dir.path(), || {
            crate::test_env::with_var("USERPROFILE", empty_home.path(), || {
                crate::test_env::with_var("HOME", empty_home.path(), || {
                    crate::test_env::with_var("ProgramFiles", empty_home.path(), || {
                        crate::test_env::with_var("LOCALAPPDATA", empty_home.path(), find_lms)
                    })
                })
            })
        });
        assert_eq!(found, None);
    }

    #[test]
    fn system_metrics_and_turn_stats_populate_expected_fields() {
        let m = sample_system_metrics();
        assert!(m["ram_percent"].is_number(), "ram_percent must be populated: {m}");
        assert!(m["ram_total_gb"].as_f64().unwrap_or(0.0) > 0.0, "ram_total_gb must be > 0: {m}");
        assert!(m["cpu_percent"].is_number(), "cpu_percent must be populated: {m}");

        let st = LmMonitorState::new("http://127.0.0.1:1234".into());
        st.record_turn_stats("test-model", 100, 40, Some(32.5), Some(1.23));
        let snap = st.snapshot.lock().unwrap().clone();
        assert_eq!(snap["current_tps"], 32.5);
        assert_eq!(snap["requests"].as_array().unwrap().len(), 1);
        assert_eq!(snap["requests"][0]["gen_tokens"], 40);
    }

    #[cfg(not(windows))]
    #[test]
    fn linux_proc_stat_cpu_parser_computes_utilization() {
        let s1 = "cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0 0 0\n";
        let s2 = "cpu  150 0 75 975 0 0 0 0 0 0\n";
        let p1 = linux_native::parse_proc_stat_cpu(s1).unwrap();
        let p2 = linux_native::parse_proc_stat_cpu(s2).unwrap();
        assert_eq!(p1, (850, 1000));
        assert_eq!(p2, (975, 1200));
        let pct = linux_native::cpu_pct_from_samples(p1, p2);
        assert!((pct - 37.5).abs() < 0.2, "expected 37.5%, got {pct}");
    }

    #[test]
    fn v0518_inference_context_probes_support_vllm_llamacpp_and_ollama_show() {
        // 1. vLLM `/v1/models` with `max_model_len`
        let vllm_v1 = json!({
            "data": [
                { "id": "Qwen/Qwen3-32B", "max_model_len": 65536 }
            ]
        });
        let parsed_vllm =
            parse_lm_models_snapshot_with_props(None, None, Some(&vllm_v1), None).unwrap();
        let vllm_ctx = parsed_vllm.context_lengths.get("Qwen/Qwen3-32B").unwrap();
        assert_eq!(vllm_ctx.loaded_context_length, Some(65536));
        assert_eq!(vllm_ctx.max_context_length, Some(65536));

        // 2. llama.cpp `/v1/models` (`meta.n_ctx_train`) + `/props` (`default_generation_settings.n_ctx`)
        let llama_v1 = json!({
            "data": [
                { "id": "qwen4-35b.gguf", "meta": { "n_ctx_train": 262144 } }
            ]
        });
        let llama_props = json!({
            "default_generation_settings": { "n_ctx": 32768 },
            "total_slots": 2
        });
        let parsed_llama = parse_lm_models_snapshot_with_props(
            None,
            None,
            Some(&llama_v1),
            Some(&llama_props),
        )
        .unwrap();
        let llama_ctx = parsed_llama.context_lengths.get("qwen4-35b.gguf").unwrap();
        assert_eq!(llama_ctx.loaded_context_length, Some(32768));
        assert_eq!(llama_ctx.max_context_length, Some(262144));

        // 3. Ollama `/api/ps` + `/api/show` (`model_info.*.context_length`) — `/api/ps` loaded wins over Modelfile `num_ctx`
        let ps = json!({
            "models": [{ "name": "qwen3:32b", "context_length": 49152 }]
        });
        let tags = json!({
            "models": [{ "name": "qwen3:32b" }, { "name": "gemma3:27b" }]
        });
        let mut parsed_ol = parse_ollama_models_snapshot(Some(&ps), Some(&tags)).unwrap();
        let mut shows = std::collections::HashMap::new();
        shows.insert(
            "qwen3:32b".to_string(),
            json!({
                "model_info": { "qwen3.context_length": 131072 },
                "parameters": "num_ctx 8192\ntemperature 0.2"
            }),
        );
        shows.insert(
            "gemma3:27b".to_string(),
            json!({
                "model_info": { "gemma3.context_length": 131072 },
                "parameters": "num_ctx 16384"
            }),
        );
        merge_ollama_show_contexts(&mut parsed_ol, &shows);
        let q_ctx = parsed_ol.context_lengths.get("qwen3:32b").unwrap();
        assert_eq!(q_ctx.loaded_context_length, Some(49152));
        assert_eq!(q_ctx.max_context_length, Some(131072));
        let g_ctx = parsed_ol.context_lengths.get("gemma3:27b").unwrap();
        assert_eq!(g_ctx.loaded_context_length, Some(16384));
        assert_eq!(g_ctx.max_context_length, Some(131072));

        // 4. Audit HIGH-4: Chunked raw-byte decoding handles multi-byte UTF-8 split across chunks,
        // rejects non-2xx HTTP status, and blocks link-local/CRLF probe targets.
        let mut raw_chunked: Vec<u8> = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let utf8_json = "{\"ok\":\"Ümlaut\"}".as_bytes(); // 'Ü' = 0xC3 0x9C at bytes 7..9
        let split_at = 8; // split right in the middle of 'Ü'
        raw_chunked.extend_from_slice(format!("{:x}\r\n", split_at).as_bytes());
        raw_chunked.extend_from_slice(&utf8_json[..split_at]);
        raw_chunked.extend_from_slice(b"\r\n");
        raw_chunked.extend_from_slice(format!("{:x}\r\n", utf8_json.len() - split_at).as_bytes());
        raw_chunked.extend_from_slice(&utf8_json[split_at..]);
        raw_chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let dec = decode_http_json_body(&raw_chunked).expect("split UTF-8 chunk must decode");
        assert_eq!(dec["ok"], "Ümlaut");
        assert!(decode_http_json_body(b"HTTP/1.1 500 ERR\r\n\r\n{\"ok\":true}").is_none());
        assert!(parse_validated_http_probe_target("http://169.254.169.254/latest").is_none());
        assert!(parse_validated_http_probe_target("http://127.0.0.1:1234/v1\r\nEvil: 1").is_none());
    }

    #[test]
    fn v21_models_snapshot_merges_v1_features_and_metadata() {
        let v0 = json!({
            "data": [
                {
                    "id": "qwen4-35b-a3b",
                    "type": "vlm",
                    "state": "loaded",
                    "max_context_length": 1048576,
                    "loaded_context_length": 262144
                }
            ]
        });
        let v1 = json!({
            "models": [
                {
                    "key": "lmstudio-community/qwen4-35b-a3b",
                    "type": "vlm",
                    "size_bytes": 21_474_836_480u64,
                    "params_string": "35B",
                    "architecture": "qwen3moe",
                    "quantization": { "name": "Q4_K_M" },
                    "capabilities": { "reasoning": true, "vision": true },
                    "max_context_length": 1048576,
                    "loaded_instances": [
                        {
                            "id": "qwen4-35b-a3b",
                            "remaining_ttl_seconds": 3600,
                            "config": {
                                "context_length": 262144,
                                "parallel": 2,
                                "speculative_draft_mtp": true,
                                "speculative_draft_max_tokens": 4,
                                "num_experts": 8,
                                "context_checkpoints": 4,
                                "flash_attention": true,
                                "offload_kv_cache_to_gpu": true
                            }
                        }
                    ]
                }
            ]
        });
        let parsed = parse_lm_models_snapshot(Some(&v0), Some(&v1), None).unwrap();
        let det = parsed.details.get("qwen4-35b-a3b").expect("v1 must merge into v0 id");
        assert_eq!(det["params"], "35B");
        assert_eq!(det["arch"], "qwen3moe");
        assert_eq!(det["quant"], "Q4_K_M");
        assert_eq!(det["ttl_seconds"], 3600);
        let feats: Vec<&str> = det["features"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            feats,
            vec![
                "parallel 2",
                "MTP×4",
                "MoE 8 Exp",
                "Ckpt 4",
                "FlashAttn",
                "KV auf GPU",
                "Thinking",
                "Vision",
                "TTL 60 min"
            ]
        );
    }

    #[test]
    fn v21_lms_parsers_cover_prompt_usage_runtime_progress_and_think() {
        assert_eq!(
            extract_pdh_after_prefix("pid_4120_luid_0x00000000_0x00010F32_phys_0_eng_2_engtype_Compute", "engtype_"),
            Some("Compute")
        );
        assert_eq!(
            extract_pdh_after_prefix("pid_4120_luid_0x00000000_0x00010F32_phys_0_eng_2_engtype_3D", "pid_"),
            Some("4120")
        );

        let raw_in = "<|im_start|>system\nReasoning effort is set to high.<|im_end|><|im_start|>user\n<|vision_start|><|image_pad|><|vision_end|>Was ist auf dem Bild?<|im_end|><|im_start|>assistant\n<think>";
        assert_eq!(extract_reasoning_effort(raw_in).as_deref(), Some("high"));
        assert_eq!(extract_user_prompt(raw_in, 200), "[Bild] Was ist auf dem Bild?");

        let (m, body) = parse_server_log_content(
            "[2026-12-21 17:26:36][INFO][qwen4-35b-a3b] Prompt processing progress: 74.5%",
        );
        assert_eq!(m.as_deref(), Some("qwen4-35b-a3b"));
        assert_eq!(parse_progress_pct(body), Some(74.5));

        let usage_body = r#"Generated prediction: {"model":"qwen4-35b-a3b","usage":{"prompt_tokens":4000,"completion_tokens":180,"prompt_tokens_details":{"cached_tokens":3200},"completion_tokens_details":{"reasoning_tokens":75}}}"#;
        let up = parse_usage_from_server_body(usage_body, None, 10_000).unwrap();
        assert_eq!(up.cached_tokens, Some(3200));
        assert_eq!(up.reasoning_tokens, Some(75));

        assert_eq!(
            parse_runtime_cache_message("prompt eval time = 420.10 ms / 512 tokens"),
            Some((Some(512), None))
        );
        assert_eq!(
            parse_runtime_cache_message("cache reuse summary: 3072 / 4096 tokens reused"),
            Some((None, Some(3072)))
        );

        // Progress ticks: warm hit starting at 75% (3000/4000) then 87.5% (step 500 -> batch 512)
        assert_eq!(cached_from_progress_ticks(&[75.0, 87.5], 4000, Some(0.3)), Some(3000));

        // Thinking split when output contains <think>...</think>
        let (rt, ans) = resolve_reasoning_and_answer(
            None,
            None,
            "<think>Ueberlegung 1234567890</think>\nFertige Antwort",
            Some(100),
            false,
        );
        assert!(rt.unwrap_or(0) > 40);
        assert_eq!(ans.as_deref(), Some("Fertige Antwort"));
    }

    #[test]
    fn v21_parallel_progress_tracking_and_prediction_roundtrip() {
        let state = LmMonitorState::new("http://127.0.0.1:1234".to_string());
        let shared = LmsWatcherShared::new();
        let now = crate::lm_monitor_book::now_ms();

        // Two parallel requests on the same model
        handle_prediction_input(
            &json!({
                "modelIdentifier": "qwen4-35b",
                "input": "<|im_start|>user\nErste Frage<|im_end|><|im_start|>assistant\n<think>"
            }),
            &shared,
            &state,
        );
        handle_prediction_input(
            &json!({
                "modelIdentifier": "qwen4-35b",
                "input": "<|im_start|>user\nZweite Frage<|im_end|>"
            }),
            &shared,
            &state,
        );

        // Interleaved progress: slot 1 large cold prefill (0 -> 1.0 -> 2.0), then slot 2 warm hit (0 -> 80.0 -> 100.0)
        process_progress(&shared, &state, "qwen4-35b", 0.0, now);
        process_progress(&shared, &state, "qwen4-35b", 1.0, now + 100);
        process_progress(&shared, &state, "qwen4-35b", 2.0, now + 150);
        process_progress(&shared, &state, "qwen4-35b", 0.0, now + 200);
        process_progress(&shared, &state, "qwen4-35b", 80.0, now + 250);
        {
            let snap = state.snapshot.lock().unwrap();
            assert_eq!(snap["prefills"].as_array().unwrap().len(), 2);
            assert_eq!(snap["active_requests"].as_array().unwrap().len(), 2);
        }
        // Finish slot 2 (80% -> 100%) without clobbering slot 1 (still at 2.0%!)
        process_progress(&shared, &state, "qwen4-35b", 100.0, now + 300);
        {
            let snap = state.snapshot.lock().unwrap();
            assert_eq!(snap["prefills"].as_array().unwrap().len(), 1);
            assert_eq!(snap["prefills"][0]["prozent"], 2.0);
        }

        // Complete output event
        handle_prediction_output(
            &json!({
                "modelIdentifier": "qwen4-35b",
                "output": "Gedanke</think>Klare Antwort",
                "stats": {
                    "tokensPerSecond": 92.5,
                    "timeToFirstTokenSec": 0.45,
                    "promptTokensCount": 4000,
                    "predictedTokensCount": 120,
                    "totalTokensCount": 4120,
                    "totalTimeSec": 1.75,
                    "acceptedDraftTokensCount": 40,
                    "totalDraftTokensCount": 50,
                    "stopReason": "eosFound"
                }
            }),
            &shared,
            &state,
        );
        let snap = state.snapshot.lock().unwrap();
        assert_eq!(snap["current_tps"], 92.5);
        assert_eq!(snap["last_run"]["draft"], 80.0);
        assert_eq!(snap["last_run"]["cached_tokens"], 3200);
        assert!(snap["last_run"]["reasoning_tokens"].as_u64().unwrap_or(0) > 0);
        assert_eq!(snap["active_requests"].as_array().unwrap().len(), 1);
    }
}
