//! Traffic ledger (`verkehr.jsonl`), time-window analytics, multi-backend discovery, and
//! live streaming benchmark runner (LM Monitor v2.1.0 parity).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_IN_MEMORY_POINTS: usize = 35_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrafficPoint {
    pub ts_ms: i64,
    pub model: String,
    #[serde(default)]
    pub tps: Option<f64>,
    #[serde(default)]
    pub ttft: Option<f64>,
    #[serde(default)]
    pub prompt_tokens: Option<u64>,
    #[serde(default)]
    pub gen_tokens: Option<u64>,
    #[serde(default)]
    pub dauer: Option<f64>,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub draft: Option<f64>,
    #[serde(default)]
    pub ende: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
    #[serde(default, alias = "denk_tokens", skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, alias = "gesamt_tokens", skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(default, alias = "nachrichten", skip_serializing_if = "Option::is_none")]
    pub messages: Option<u16>,
    #[serde(default, alias = "antwort", skip_serializing_if = "Option::is_none")]
    pub answer_preview: Option<String>,
    // In-memory-only TTFT-calibrated metrics — never persisted to JSONL so historical
    // points re-calibrate cleanly on every load (parity with lm_monitor v2.1.0 buch.rs).
    #[serde(skip)]
    pub cached_estimated: Option<u64>,
    #[serde(skip)]
    pub cold_prefill_tps: Option<f64>,
    #[serde(skip)]
    pub kv_speedup: Option<f64>,
}

fn default_source() -> String {
    "lms".to_string()
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Per-model cold-prefill rate estimator (`ModellKalibrator`, `lm_monitor` v2.1.0 `buch.rs`).
#[derive(Default)]
struct ModelCalibrator {
    fresh: VecDeque<(i64, f64)>,
    all: VecDeque<(i64, f64)>,
}

impl ModelCalibrator {
    const RECENT_MS: i64 = 43_200_000; // 12h
    const MAX_FRESH: usize = 40;
    const MAX_ALL: usize = 80;

    fn observe(
        &mut self,
        ms: i64,
        prompt_tokens: Option<u64>,
        cached_tokens: Option<u64>,
        ttft: Option<f64>,
        messages: u16,
    ) {
        let (Some(pt), Some(t)) = (prompt_tokens, ttft) else {
            return;
        };
        if pt < 512 || !t.is_finite() || t < 0.20 {
            return;
        }
        let raw_rate = pt as f64 / t;
        if !raw_rate.is_finite() || raw_rate <= 0.0 {
            return;
        }
        self.all.push_back((ms, raw_rate));
        while self.all.len() > Self::MAX_ALL {
            self.all.pop_front();
        }
        if let Some(c) = cached_tokens {
            if pt >= c.saturating_add(256) {
                let fresh_rate = (pt - c) as f64 / t;
                if fresh_rate.is_finite() && fresh_rate > 0.0 {
                    self.fresh.push_back((ms, fresh_rate));
                    while self.fresh.len() > Self::MAX_FRESH {
                        self.fresh.pop_front();
                    }
                }
            }
        } else if messages <= 4 {
            self.fresh.push_back((ms, raw_rate));
            while self.fresh.len() > Self::MAX_FRESH {
                self.fresh.pop_front();
            }
        }
    }

    fn estimate_cold_tps(&self, now_ms: i64) -> Option<f64> {
        let mut recent_fr: Vec<f64> = self
            .fresh
            .iter()
            .filter(|(t, _)| (now_ms - *t).abs() <= Self::RECENT_MS)
            .map(|(_, r)| *r)
            .collect();
        let fr = if recent_fr.len() >= 3 {
            &mut recent_fr
        } else {
            recent_fr = self.fresh.iter().map(|(_, r)| *r).collect();
            &mut recent_fr
        };
        if fr.len() >= 3 {
            fr.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let base = fr[(fr.len() - 1) / 2];
            let cluster: Vec<f64> = fr
                .iter()
                .copied()
                .filter(|&v| v >= base * 0.55 && v <= base * 1.45)
                .collect();
            if !cluster.is_empty() {
                let idx = ((cluster.len() - 1) as f64 * 0.50).round() as usize;
                return Some(cluster[idx]);
            }
            return Some(base);
        }

        let mut recent_all: Vec<f64> = self
            .all
            .iter()
            .filter(|(t, _)| (now_ms - *t).abs() <= Self::RECENT_MS)
            .map(|(_, r)| *r)
            .collect();
        let al = if recent_all.len() >= 4 {
            &mut recent_all
        } else {
            recent_all = self.all.iter().map(|(_, r)| *r).collect();
            &mut recent_all
        };
        if al.len() >= 4 {
            al.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let idx = ((al.len() - 1) as f64 * 0.20).round() as usize;
            return Some(al[idx]);
        }
        al.first().copied()
    }
}

fn compute_ttft_cache(
    prompt_tokens: Option<u64>,
    ttft: Option<f64>,
    cold_tps: Option<f64>,
) -> (Option<u64>, Option<f64>) {
    let (Some(p), Some(t), Some(cr)) = (prompt_tokens, ttft, cold_tps) else {
        return (None, None);
    };
    if p < 256 || !t.is_finite() || t <= 0.005 || !cr.is_finite() || cr <= 10.0 {
        return (None, None);
    }
    let expected_cold_s = p as f64 / cr;
    let speedup = expected_cold_s / t;
    if !speedup.is_finite() || speedup <= 0.0 {
        return (None, None);
    }
    if speedup >= 1.45 {
        let eval_est = (t * cr).round() as i64;
        let c_est = (p as i64 - eval_est).clamp(0, p as i64) as u64;
        (Some(c_est), Some(round1(speedup)))
    } else {
        (Some(0), Some(round1(speedup)))
    }
}

fn apply_calibration(calibrators: &mut HashMap<String, ModelCalibrator>, pt: &mut TrafficPoint) {
    let cal = calibrators.entry(pt.model.clone()).or_default();
    cal.observe(
        pt.ts_ms,
        pt.prompt_tokens,
        pt.cached_tokens,
        pt.ttft,
        pt.messages.unwrap_or(0),
    );
    let cold_tps = cal.estimate_cold_tps(pt.ts_ms);
    pt.cold_prefill_tps = cold_tps.map(round1);
    let (c_est, sp) = compute_ttft_cache(pt.prompt_tokens, pt.ttft, cold_tps);
    if pt.cached_tokens.is_none() {
        pt.cached_estimated = c_est;
    } else {
        pt.cached_estimated = None;
    }
    pt.kv_speedup = sp.filter(|&s| s >= 1.35);
}

#[derive(Default)]
struct BookInner {
    points: Vec<TrafficPoint>,
    calibrators: HashMap<String, ModelCalibrator>,
}

fn ledger_path() -> PathBuf {
    let base = std::env::var("RUSTY_HERMES_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("LOCALAPPDATA")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|p| PathBuf::from(p).join("rusty-hermes"))
        })
        .or_else(|| {
            std::env::var("XDG_DATA_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|p| PathBuf::from(p).join("rusty-hermes"))
        })
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|p| PathBuf::from(p).join(".local").join("share").join("rusty-hermes"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("rusty-hermes"));
    let _ = std::fs::create_dir_all(&base);
    base.join("lm_monitor_verkehr.jsonl")
}

fn legacy_lm_monitor_dir() -> Option<PathBuf> {
    std::env::var("HERMES_LEGACY_LM_MONITOR_DIR")
        .ok()
        .map(|v| PathBuf::from(v.trim()))
        .filter(|p| p.is_dir())
}

/// Persistent traffic ledger.
pub struct TrafficBook {
    path: Option<PathBuf>,
    inner: Mutex<BookInner>,
    legacy_tail_len: Mutex<u64>,
    legacy_dir: Option<PathBuf>,
}

impl TrafficBook {
    pub fn open_default() -> Arc<Self> {
        // Isolate unit/integration tests from real host files.
        if cfg!(test) || std::env::var_os("RUST_TEST_THREADS").is_some() {
            return Arc::new(Self {
                path: None,
                inner: Mutex::new(BookInner::default()),
                legacy_tail_len: Mutex::new(0),
                legacy_dir: None,
            });
        }
        let path = ledger_path();
        let legacy_dir = legacy_lm_monitor_dir();
        let mut combined: Vec<TrafficPoint> = Vec::new();
        let mut seen: std::collections::HashSet<(i64, String, Option<u64>, Option<u64>)> =
            std::collections::HashSet::new();

        let mut sources: Vec<PathBuf> = Vec::new();
        if let Some(ref ldir) = legacy_dir {
            sources.push(ldir.join("verkehr-alt.jsonl"));
            sources.push(ldir.join("verkehr.jsonl"));
        }
        sources.push(path.clone());

        for legacy in &sources {
            if legacy.is_file()
                && let Ok(file) = fs::File::open(legacy)
            {
                for line in BufReader::new(file).lines().map_while(Result::ok) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || !trimmed.starts_with('{') {
                        continue;
                    }
                    if let Some(pt) = parse_ledger_line(trimmed)
                        && seen.insert((pt.ts_ms, pt.model.clone(), pt.prompt_tokens, pt.gen_tokens))
                    {
                        combined.push(pt);
                    }
                }
            }
        }
        combined.sort_by_key(|p| p.ts_ms);
        if combined.len() > MAX_IN_MEMORY_POINTS {
            let drop_n = combined.len() - MAX_IN_MEMORY_POINTS;
            combined.drain(0..drop_n);
        }
        let mut calibrators: HashMap<String, ModelCalibrator> = HashMap::new();
        for pt in &mut combined {
            apply_calibration(&mut calibrators, pt);
        }
        let legacy_len = legacy_dir
            .as_ref()
            .and_then(|d| fs::metadata(d.join("verkehr.jsonl")).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        Arc::new(Self {
            path: Some(path),
            inner: Mutex::new(BookInner {
                points: combined,
                calibrators,
            }),
            legacy_tail_len: Mutex::new(legacy_len),
            legacy_dir,
        })
    }

    pub fn open_at(path: Option<PathBuf>) -> Arc<Self> {
        let mut loaded = Vec::new();
        if let Some(ref p) = path
            && p.is_file()
            && let Ok(file) = fs::File::open(p)
        {
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() || !trimmed.starts_with('{') {
                    continue;
                }
                if let Some(pt) = parse_ledger_line(trimmed) {
                    loaded.push(pt);
                }
            }
            loaded.sort_by_key(|p| p.ts_ms);
            if loaded.len() > MAX_IN_MEMORY_POINTS {
                let drop_n = loaded.len() - MAX_IN_MEMORY_POINTS;
                loaded.drain(0..drop_n);
            }
        }
        let mut calibrators: HashMap<String, ModelCalibrator> = HashMap::new();
        for pt in &mut loaded {
            apply_calibration(&mut calibrators, pt);
        }
        Arc::new(Self {
            path,
            inner: Mutex::new(BookInner {
                points: loaded,
                calibrators,
            }),
            legacy_tail_len: Mutex::new(0),
            legacy_dir: None,
        })
    }

    /// Incrementally absorb new entries logged externally if `HERMES_LEGACY_LM_MONITOR_DIR` is configured.
    fn sync_external_tail(&self) {
        let Some(ref ldir) = self.legacy_dir else {
            return;
        };
        let legacy = ldir.join("verkehr.jsonl");
        let Ok(meta) = fs::metadata(&legacy) else { return };
        let cur_len = meta.len();
        let mut tail_guard = self.legacy_tail_len.lock().unwrap_or_else(|e| e.into_inner());
        if cur_len <= *tail_guard {
            return;
        }
        use std::io::Seek;
        let Ok(mut file) = fs::File::open(&legacy) else { return };
        if file.seek(std::io::SeekFrom::Start(*tail_guard)).is_err() {
            return;
        }
        *tail_guard = cur_len;
        drop(tail_guard);

        let mut added = Vec::new();
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && trimmed.starts_with('{')
                && let Some(pt) = parse_ledger_line(trimmed)
            {
                added.push(pt);
            }
        }
        if !added.is_empty()
            && let Ok(mut guard) = self.inner.lock()
        {
            for mut pt in added {
                let dup = guard.points.iter().rev().take(64).any(|e| {
                    e.ts_ms == pt.ts_ms
                        && e.model == pt.model
                        && e.prompt_tokens == pt.prompt_tokens
                        && e.gen_tokens == pt.gen_tokens
                });
                if !dup {
                    apply_calibration(&mut guard.calibrators, &mut pt);
                    guard.points.push(pt);
                }
            }
            while guard.points.len() > MAX_IN_MEMORY_POINTS {
                guard.points.remove(0);
            }
        }
    }

    pub fn record(&self, mut point: TrafficPoint) -> TrafficPoint {
        if let Some(ref p) = self.path {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            // Derived calibration fields are `#[serde(skip)]`, so only raw telemetry is persisted.
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(p)
                && let Ok(line) = serde_json::to_string(&point)
            {
                let _ = writeln!(file, "{line}");
            }
        }
        if let Ok(mut guard) = self.inner.lock() {
            apply_calibration(&mut guard.calibrators, &mut point);
            guard.points.push(point.clone());
            while guard.points.len() > MAX_IN_MEMORY_POINTS {
                guard.points.remove(0);
            }
        }
        point
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.points.clear();
            guard.calibrators.clear();
        }
        if let Some(ref p) = self.path {
            let _ = fs::write(p, b"");
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<Value> {
        self.sync_external_tail();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .points
            .iter()
            .rev()
            .take(limit)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(point_to_legacy_request_json)
            .collect()
    }

    pub fn history(&self, window: &str) -> Value {
        self.sync_external_tail();
        let now = now_ms();
        let (since, until) = window_bounds_ms(window, now);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let total_all = guard.points.len();
        let filtered: Vec<&TrafficPoint> = guard
            .points
            .iter()
            .filter(|p| {
                since.map(|s| p.ts_ms >= s).unwrap_or(true)
                    && until.map(|u| p.ts_ms < u).unwrap_or(true)
            })
            .collect();
        let total_filtered = filtered.len();

        let mut tps_vals: Vec<f64> = filtered
            .iter()
            .filter_map(|p| p.tps)
            .filter(|v| v.is_finite() && *v > 0.0)
            .collect();
        let mut ttft_vals: Vec<f64> = filtered
            .iter()
            .filter_map(|p| p.ttft)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .collect();
        let dauer_vals: Vec<f64> = filtered
            .iter()
            .filter_map(|p| p.dauer)
            .filter(|v| v.is_finite() && *v > 0.0)
            .collect();
        let draft_vals: Vec<f64> = filtered
            .iter()
            .filter_map(|p| p.draft)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .collect();

        let mut prefill_vals: Vec<f64> = Vec::new();
        let mut prefill_prompt_sum: f64 = 0.0;
        let mut prefill_time_sum: f64 = 0.0;
        let mut weighted_gen_sum: f64 = 0.0;
        let mut weighted_dec_secs: f64 = 0.0;
        let mut eos_cnt = 0usize;
        let mut tools_cnt = 0usize;
        let mut limit_cnt = 0usize;
        let mut other_cnt = 0usize;

        // Reasoning / Thinking aggregates
        let mut reasoning_tokens_sum: u64 = 0;
        let mut reasoning_count: usize = 0;

        // Exact & Effective Prompt-Cache aggregates
        let mut cached_tokens_sum: u64 = 0;
        let mut cached_count: usize = 0;
        let mut prompt_with_cache: u64 = 0;
        let mut cache_eff_sum: u64 = 0;
        let mut cache_eff_count: usize = 0;
        let mut cache_estimated_count: usize = 0;
        let mut prompt_with_eff_cache: u64 = 0;

        // KV-Cache Speedup aggregates
        let mut kv_hit_count: usize = 0;
        let mut hit_erw_kalt_s: f64 = 0.0;
        let mut hit_warm_s: f64 = 0.0;
        let mut hit_cached_sum: u64 = 0;
        let mut hit_prompt_sum: u64 = 0;
        let mut kv_speedup_max: f64 = 0.0;
        let mut cold_bases: Vec<f64> = Vec::new();
        let mut max_context_tokens: u64 = 0;

        for p in &filtered {
            let pt_u = p.prompt_tokens.unwrap_or(0);
            let gt_u = p.gen_tokens.unwrap_or(0);
            max_context_tokens = max_context_tokens.max(pt_u.saturating_add(gt_u));

            if let (Some(pt), Some(ttft)) = (p.prompt_tokens, p.ttft)
                && pt > 0
                && ttft.is_finite()
                && ttft > 0.005
            {
                prefill_vals.push(pt as f64 / ttft);
                prefill_prompt_sum += pt as f64;
                prefill_time_sum += ttft;
            }
            if let (Some(gt), Some(tps)) = (p.gen_tokens, p.tps)
                && gt > 0
                && tps.is_finite()
                && tps > 0.0
            {
                weighted_gen_sum += gt as f64;
                weighted_dec_secs += gt as f64 / tps;
            }
            if let Some(dt_raw) = p.reasoning_tokens {
                let dt = if gt_u > 0 { dt_raw.min(gt_u) } else { dt_raw };
                if dt > 0 {
                    reasoning_tokens_sum = reasoning_tokens_sum.saturating_add(dt);
                    reasoning_count += 1;
                }
            }
            if let Some(cr) = p.cold_prefill_tps
                && cr.is_finite()
                && cr > 10.0
            {
                cold_bases.push(cr);
            }
            let eff_c: Option<u64> = if let Some(c) = p.cached_tokens {
                let clamped = if pt_u > 0 { c.min(pt_u) } else { c };
                cached_tokens_sum = cached_tokens_sum.saturating_add(clamped);
                cached_count += 1;
                prompt_with_cache = prompt_with_cache.saturating_add(pt_u);
                cache_eff_sum = cache_eff_sum.saturating_add(clamped);
                cache_eff_count += 1;
                prompt_with_eff_cache = prompt_with_eff_cache.saturating_add(pt_u);
                Some(clamped)
            } else if let Some(ce) = p.cached_estimated {
                let clamped = if pt_u > 0 { ce.min(pt_u) } else { ce };
                cache_eff_sum = cache_eff_sum.saturating_add(clamped);
                cache_eff_count += 1;
                cache_estimated_count += 1;
                prompt_with_eff_cache = prompt_with_eff_cache.saturating_add(pt_u);
                Some(clamped)
            } else {
                None
            };
            if let (Some(c_eff), Some(ttft), Some(cr)) = (eff_c, p.ttft, p.cold_prefill_tps)
                && pt_u > 0
                && ttft > 0.005
                && ttft.is_finite()
                && cr > 10.0
                && cr.is_finite()
            {
                let erw_kalt_s = pt_u as f64 / cr;
                let sp = erw_kalt_s / ttft;
                let is_hit = if p.cached_tokens.is_some() {
                    c_eff >= 64u64.max((pt_u as f64 * 0.15) as u64)
                } else {
                    c_eff > 0 && sp >= 1.45
                };
                if is_hit && sp.is_finite() && sp > 0.0 {
                    kv_hit_count += 1;
                    hit_erw_kalt_s += erw_kalt_s;
                    hit_warm_s += ttft;
                    hit_cached_sum = hit_cached_sum.saturating_add(c_eff);
                    hit_prompt_sum = hit_prompt_sum.saturating_add(pt_u);
                    if sp > kv_speedup_max {
                        kv_speedup_max = sp;
                    }
                }
            }
            match classify_stop_reason(p.ende.as_deref().unwrap_or("")) {
                "eos" => eos_cnt += 1,
                "tools" => tools_cnt += 1,
                "limit" => limit_cnt += 1,
                _ => other_cnt += 1,
            }
        }

        let total_prompt: u64 = filtered.iter().filter_map(|p| p.prompt_tokens).sum();
        let total_gen: u64 = filtered.iter().filter_map(|p| p.gen_tokens).sum();
        let max_prompt_tokens = filtered.iter().filter_map(|p| p.prompt_tokens).max().unwrap_or(0);
        let total_compute_secs: f64 = dauer_vals.iter().sum();

        tps_vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        ttft_vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        cold_bases.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let avg_tps = mean(&tps_vals);
        let avg_tps_weighted = if weighted_dec_secs > 0.05 {
            Some(round1(weighted_gen_sum / weighted_dec_secs))
        } else {
            avg_tps
        };
        let tpot_ms = avg_tps_weighted
            .filter(|&t| t > 0.0)
            .map(|t| round1(1000.0 / t));
        let min_tps = tps_vals.first().copied().map(round1);
        let p50_tps = percentile(&tps_vals, 0.50);
        let p95_tps = percentile(&tps_vals, 0.95);
        let max_tps = tps_vals.last().copied().map(round1);
        let avg_ttft = mean(&ttft_vals).map(round2);
        let p50_ttft = percentile(&ttft_vals, 0.50).map(round2);
        let p95_ttft = percentile(&ttft_vals, 0.95).map(round2);
        let avg_dauer = mean(&dauer_vals).map(round2);
        let avg_prefill_tps = mean(&prefill_vals);
        let avg_prefill_weighted = if prefill_time_sum > 0.05 {
            Some(round1(prefill_prompt_sum / prefill_time_sum))
        } else {
            avg_prefill_tps
        };
        let avg_draft = mean(&draft_vals);
        let draft_count = draft_vals.len();
        let prompt_gen_ratio = if total_gen > 0 {
            Some(round1(total_prompt as f64 / total_gen as f64))
        } else {
            None
        };

        let answer_tokens_sum = total_gen.saturating_sub(reasoning_tokens_sum);
        let reasoning_rate_pct = if total_gen > 0 && reasoning_tokens_sum > 0 {
            Some(round1(reasoning_tokens_sum as f64 / total_gen as f64 * 100.0))
        } else {
            None
        };
        let prompt_new_measured = prompt_with_cache.saturating_sub(cached_tokens_sum);
        let prompt_new_sum = total_prompt.saturating_sub(cached_tokens_sum);
        let cache_rate_pct = if prompt_with_cache > 0 {
            Some(round1(cached_tokens_sum as f64 / prompt_with_cache as f64 * 100.0))
        } else {
            None
        };
        let input_new_rate_pct = if prompt_with_cache > 0 {
            Some(round1(prompt_new_measured as f64 / prompt_with_cache as f64 * 100.0))
        } else {
            None
        };
        let prompt_new_eff = prompt_with_eff_cache.saturating_sub(cache_eff_sum);
        let cache_eff_rate_pct = if prompt_with_eff_cache > 0 {
            Some(round1(cache_eff_sum as f64 / prompt_with_eff_cache as f64 * 100.0))
        } else {
            None
        };
        let input_new_eff_rate_pct = if prompt_with_eff_cache > 0 {
            Some(round1(prompt_new_eff as f64 / prompt_with_eff_cache as f64 * 100.0))
        } else {
            None
        };
        let active_tokens_sum = if cached_count > 0 {
            prompt_new_measured.saturating_add(total_gen)
        } else if cache_eff_count > 0 {
            prompt_new_eff.saturating_add(total_gen)
        } else {
            total_prompt.saturating_add(total_gen)
        };
        let kv_speedup = if kv_hit_count > 0 && hit_warm_s > 0.005 {
            Some(round1(hit_erw_kalt_s / hit_warm_s))
        } else {
            None
        };
        let kv_speedup_max_val = if kv_hit_count > 0 && kv_speedup_max > 0.0 {
            Some(round1(kv_speedup_max))
        } else {
            None
        };
        let kv_hit_rate_pct = if hit_prompt_sum > 0 && kv_hit_count > 0 {
            Some(round1(hit_cached_sum as f64 / hit_prompt_sum as f64 * 100.0))
        } else {
            None
        };
        let kv_cold_avg_ms = if kv_hit_count > 0 {
            Some(((hit_erw_kalt_s / kv_hit_count as f64) * 1000.0).round() as u64)
        } else {
            None
        };
        let kv_warm_avg_ms = if kv_hit_count > 0 {
            Some(((hit_warm_s / kv_hit_count as f64) * 1000.0).round() as u64)
        } else {
            None
        };
        let kv_time_saved_s = if kv_hit_count > 0 {
            Some(round1((hit_erw_kalt_s - hit_warm_s).max(0.0)))
        } else {
            None
        };
        let cold_prefill_base_tps = percentile(&cold_bases, 0.50);

        // Comparable GPT-4o token savings estimate (~$2.50/1M in + $10/1M out in EUR ~ 0.92).
        let saved_eur = round2(((total_prompt as f64 * 2.5 + total_gen as f64 * 10.0) / 1_000_000.0) * 0.92);

        let mut by_model: HashMap<&str, Vec<&TrafficPoint>> = HashMap::new();
        for pt in &filtered {
            by_model.entry(pt.model.as_str()).or_default().push(pt);
        }
        let mut per_model: Vec<Value> = by_model
            .into_iter()
            .map(|(model, pts)| {
                let m_tps: Vec<f64> = pts.iter().filter_map(|p| p.tps).filter(|v| v.is_finite() && *v > 0.0).collect();
                let m_ttft: Vec<f64> = pts.iter().filter_map(|p| p.ttft).filter(|v| v.is_finite() && *v >= 0.0).collect();
                let m_prefill: Vec<f64> = pts
                    .iter()
                    .filter_map(|p| match (p.prompt_tokens, p.ttft) {
                        (Some(pt), Some(t)) if pt > 0 && t.is_finite() && t > 0.005 => Some(pt as f64 / t),
                        _ => None,
                    })
                    .collect();
                let mut m_cold: Vec<f64> = pts
                    .iter()
                    .filter_map(|p| p.cold_prefill_tps)
                    .filter(|v| v.is_finite() && *v > 10.0)
                    .collect();
                m_cold.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let m_cached_exact: u64 = pts.iter().filter_map(|p| p.cached_tokens).sum();
                let mut m_cached_eff: u64 = 0;
                let mut m_prompt_eff: u64 = 0;
                let mut m_hit_cold_s = 0.0f64;
                let mut m_hit_warm_s = 0.0f64;
                let mut m_reasoning: u64 = 0;
                for p in &pts {
                    let pt_u = p.prompt_tokens.unwrap_or(0);
                    let gt_u = p.gen_tokens.unwrap_or(0);
                    if let Some(r) = p.reasoning_tokens {
                        m_reasoning = m_reasoning.saturating_add(if gt_u > 0 { r.min(gt_u) } else { r });
                    }
                    if let Some(c) = p.cached_tokens.or(p.cached_estimated) {
                        let cl = if pt_u > 0 { c.min(pt_u) } else { c };
                        m_cached_eff = m_cached_eff.saturating_add(cl);
                        m_prompt_eff = m_prompt_eff.saturating_add(pt_u);
                        if let (Some(ttft), Some(cr)) = (p.ttft, p.cold_prefill_tps)
                            && pt_u > 0
                            && ttft > 0.005
                            && cr > 10.0
                        {
                            let erw = pt_u as f64 / cr;
                            let sp = erw / ttft;
                            let is_hit = if p.cached_tokens.is_some() {
                                cl >= 64u64.max((pt_u as f64 * 0.15) as u64)
                            } else {
                                cl > 0 && sp >= 1.45
                            };
                            if is_hit {
                                m_hit_cold_s += erw;
                                m_hit_warm_s += ttft;
                            }
                        }
                    }
                }
                let m_cache_pct = if m_prompt_eff > 0 {
                    Some(round1(m_cached_eff as f64 / m_prompt_eff as f64 * 100.0))
                } else {
                    None
                };
                let m_kv_speedup = if m_hit_warm_s > 0.005 {
                    Some(round1(m_hit_cold_s / m_hit_warm_s))
                } else {
                    None
                };
                json!({
                    "model": model,
                    "requests": pts.len(),
                    "avg_tps": mean(&m_tps),
                    "avg_prefill_tps": mean(&m_prefill),
                    "avg_ttft": mean(&m_ttft).map(round2),
                    "prompt_tokens": pts.iter().filter_map(|p| p.prompt_tokens).sum::<u64>(),
                    "gen_tokens": pts.iter().filter_map(|p| p.gen_tokens).sum::<u64>(),
                    "cached_tokens": m_cached_exact,
                    "cached_estimated": m_cached_eff,
                    "reasoning_tokens": m_reasoning,
                    "cache_hit_pct": m_cache_pct,
                    "cold_prefill_tps": percentile(&m_cold, 0.50),
                    "kv_speedup": m_kv_speedup,
                })
            })
            .collect();
        per_model.sort_by(|a, b| {
            b["requests"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["requests"].as_u64().unwrap_or(0))
        });

        let chart_step = (filtered.len() / 180).max(1);
        let chart_points: Vec<Value> = filtered
            .iter()
            .step_by(chart_step)
            .map(|p| {
                let pf = match (p.prompt_tokens, p.ttft) {
                    (Some(pt), Some(t)) if pt > 0 && t > 0.005 => Some(round1(pt as f64 / t)),
                    _ => None,
                };
                json!({
                    "t": p.ts_ms,
                    "tps": p.tps.map(round1),
                    "prefill_tps": pf,
                    "ttft": p.ttft.map(round2),
                    "gen": p.gen_tokens.unwrap_or(0),
                    "prompt_tokens": p.prompt_tokens.unwrap_or(0),
                    "cached": p.cached_tokens,
                    "cached_est": p.cached_estimated,
                    "reasoning": p.reasoning_tokens,
                    "kv_speedup": p.kv_speedup,
                    "draft": p.draft.map(round1),
                    "source": p.source,
                })
            })
            .collect();

        let buckets = build_window_buckets(&filtered);

        let cap = filtered.len().saturating_sub(200);
        let entries: Vec<Value> = filtered
            .into_iter()
            .skip(cap)
            .map(|p| {
                let pf = match (p.prompt_tokens, p.ttft) {
                    (Some(pt), Some(t)) if pt > 0 && t > 0.005 => Some(round1(pt as f64 / t)),
                    _ => None,
                };
                json!({
                    "t": p.ts_ms,
                    "modell": p.model,
                    "tps": p.tps.map(round1),
                    "prefill_tps": pf,
                    "ttft": p.ttft.map(round2),
                    "prompt": p.prompt_tokens,
                    "cached_tokens": p.cached_tokens,
                    "cached_estimated": p.cached_estimated,
                    "cold_prefill_tps": p.cold_prefill_tps,
                    "kv_speedup": p.kv_speedup,
                    "gen": p.gen_tokens,
                    "reasoning_tokens": p.reasoning_tokens,
                    "reasoning_effort": p.reasoning_effort,
                    "total_tokens": p.total_tokens,
                    "dauer": p.dauer.map(round2),
                    "draft": p.draft.map(round1),
                    "ende": p.ende,
                    "prompt_preview": p.prompt,
                    "answer_preview": p.answer_preview,
                    "source": p.source,
                })
            })
            .collect();

        let mut stats = serde_json::Map::new();
        stats.insert("requests".to_string(), json!(total_filtered));
        stats.insert("total_all".to_string(), json!(total_all));
        stats.insert("total_prompt_tokens".to_string(), json!(total_prompt));
        stats.insert("total_gen_tokens".to_string(), json!(total_gen));
        stats.insert("max_prompt_tokens".to_string(), json!(max_prompt_tokens));
        stats.insert("max_context_tokens".to_string(), json!(max_context_tokens));
        stats.insert("prompt_gen_ratio".to_string(), json!(prompt_gen_ratio));
        stats.insert("total_compute_secs".to_string(), json!(round1(total_compute_secs)));
        stats.insert("avg_tps".to_string(), json!(avg_tps));
        stats.insert("avg_tps_weighted".to_string(), json!(avg_tps_weighted));
        stats.insert("tpot_ms".to_string(), json!(tpot_ms));
        stats.insert("min_tps".to_string(), json!(min_tps));
        stats.insert("p50_tps".to_string(), json!(p50_tps));
        stats.insert("p95_tps".to_string(), json!(p95_tps));
        stats.insert("max_tps".to_string(), json!(max_tps));
        stats.insert("avg_ttft".to_string(), json!(avg_ttft));
        stats.insert("p50_ttft".to_string(), json!(p50_ttft));
        stats.insert("p95_ttft".to_string(), json!(p95_ttft));
        stats.insert("avg_dauer".to_string(), json!(avg_dauer));
        stats.insert("avg_prefill_tps".to_string(), json!(avg_prefill_tps));
        stats.insert("avg_prefill_weighted".to_string(), json!(avg_prefill_weighted));
        stats.insert("avg_draft".to_string(), json!(avg_draft));
        stats.insert("draft_count".to_string(), json!(draft_count));
        stats.insert("reasoning_tokens_sum".to_string(), json!(reasoning_tokens_sum));
        stats.insert("reasoning_count".to_string(), json!(reasoning_count));
        stats.insert("reasoning_rate_pct".to_string(), json!(reasoning_rate_pct));
        stats.insert("answer_tokens_sum".to_string(), json!(answer_tokens_sum));
        stats.insert("cached_tokens_sum".to_string(), json!(cached_tokens_sum));
        stats.insert("cached_count".to_string(), json!(cached_count));
        stats.insert("prompt_with_cache".to_string(), json!(prompt_with_cache));
        stats.insert("prompt_new_measured".to_string(), json!(prompt_new_measured));
        stats.insert("prompt_new_sum".to_string(), json!(prompt_new_sum));
        stats.insert("cache_rate_pct".to_string(), json!(cache_rate_pct));
        stats.insert("input_new_rate_pct".to_string(), json!(input_new_rate_pct));
        stats.insert("cache_eff_sum".to_string(), json!(cache_eff_sum));
        stats.insert("cache_eff_count".to_string(), json!(cache_eff_count));
        stats.insert("cache_estimated_count".to_string(), json!(cache_estimated_count));
        stats.insert("prompt_new_eff".to_string(), json!(prompt_new_eff));
        stats.insert("cache_eff_rate_pct".to_string(), json!(cache_eff_rate_pct));
        stats.insert("input_new_eff_rate_pct".to_string(), json!(input_new_eff_rate_pct));
        stats.insert("active_tokens_sum".to_string(), json!(active_tokens_sum));
        stats.insert("kv_hit_count".to_string(), json!(kv_hit_count));
        stats.insert("kv_speedup".to_string(), json!(kv_speedup));
        stats.insert("kv_speedup_max".to_string(), json!(kv_speedup_max_val));
        stats.insert("kv_hit_rate_pct".to_string(), json!(kv_hit_rate_pct));
        stats.insert("kv_cold_avg_ms".to_string(), json!(kv_cold_avg_ms));
        stats.insert("kv_warm_avg_ms".to_string(), json!(kv_warm_avg_ms));
        stats.insert("kv_time_saved_s".to_string(), json!(kv_time_saved_s));
        stats.insert("cold_prefill_base_tps".to_string(), json!(cold_prefill_base_tps));
        stats.insert(
            "stop_counts".to_string(),
            json!({
                "eos": eos_cnt,
                "tools": tools_cnt,
                "limit": limit_cnt,
                "other": other_cnt,
            }),
        );
        stats.insert("saved_eur".to_string(), json!(saved_eur));

        json!({
            "window": window,
            "now_ms": now,
            "stats": Value::Object(stats),
            "per_model": per_model,
            "buckets": buckets,
            "chart_points": chart_points,
            "entries": entries,
        })
    }
}

fn classify_stop_reason(s: &str) -> &'static str {
    let raw = s.to_ascii_lowercase();
    if raw.contains("eos") || raw.contains("stop") {
        "eos"
    } else if raw.contains("tool") || raw.contains("call") {
        "tools"
    } else if raw.contains("max") || raw.contains("length") || raw.contains("limit") || raw.contains("context") {
        "limit"
    } else {
        "other"
    }
}

fn build_window_buckets(filtered: &[&TrafficPoint]) -> Vec<Value> {
    if filtered.is_empty() {
        return Vec::new();
    }
    let min_t = filtered.iter().map(|p| p.ts_ms).min().unwrap_or(0);
    let max_t = filtered.iter().map(|p| p.ts_ms).max().unwrap_or(min_t);
    let span = (max_t - min_t).max(1);
    let n_buckets = filtered.len().clamp(1, 32);
    let step = (span / n_buckets as i64).max(1);

    let mut groups: Vec<Vec<&TrafficPoint>> = vec![Vec::new(); n_buckets];
    for &pt in filtered {
        let idx = (((pt.ts_ms - min_t) / step) as usize).min(n_buckets - 1);
        groups[idx].push(pt);
    }

    groups
        .into_iter()
        .enumerate()
        .filter(|(_, g)| !g.is_empty())
        .map(|(i, g)| {
            let t = min_t + (i as i64) * step;
            let prompt_sum: u64 = g.iter().filter_map(|p| p.prompt_tokens).sum();
            let gen_sum: u64 = g.iter().filter_map(|p| p.gen_tokens).sum();
            let cached_sum: u64 = g.iter().filter_map(|p| p.cached_tokens).sum();
            let cached_eff_sum: u64 = g
                .iter()
                .filter_map(|p| p.cached_tokens.or(p.cached_estimated))
                .sum();
            let reasoning_sum: u64 = g
                .iter()
                .filter_map(|p| {
                    p.reasoning_tokens.map(|r| {
                        let gt = p.gen_tokens.unwrap_or(0);
                        if gt > 0 { r.min(gt) } else { r }
                    })
                })
                .sum();
            let tps_vals: Vec<f64> = g.iter().filter_map(|p| p.tps).filter(|v| v.is_finite() && *v > 0.0).collect();
            let pf_vals: Vec<f64> = g
                .iter()
                .filter_map(|p| match (p.prompt_tokens, p.ttft) {
                    (Some(pt), Some(tt)) if pt > 0 && tt.is_finite() && tt > 0.005 => Some(pt as f64 / tt),
                    _ => None,
                })
                .collect();
            let ttft_sum: f64 = g.iter().filter_map(|p| p.ttft).filter(|v| v.is_finite() && *v >= 0.0).sum();
            json!({
                "t": t,
                "count": g.len(),
                "prompt": prompt_sum,
                "gen": gen_sum,
                "cached": cached_sum,
                "cached_eff": cached_eff_sum,
                "prompt_new": prompt_sum.saturating_sub(cached_sum),
                "prompt_new_eff": prompt_sum.saturating_sub(cached_eff_sum),
                "reasoning": reasoning_sum,
                "avg_tps": mean(&tps_vals),
                "prefill_tps": mean(&pf_vals),
                "ttft_sum": round2(ttft_sum),
            })
        })
        .collect()
}

fn parse_json_i64_ms(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| {
        x.as_i64()
            .or_else(|| x.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
    })
}

fn parse_ledger_line(line: &str) -> Option<TrafficPoint> {
    if let Ok(mut pt) = serde_json::from_str::<TrafficPoint>(line) {
        pt.reasoning_effort = pt
            .reasoning_effort
            .as_deref()
            .and_then(sanitize_reasoning_effort);
        return Some(pt);
    }
    // Import compatibility with standalone lm_monitor verkehr.jsonl (v2.0 + v2.1 schema).
    let v: Value = serde_json::from_str(line).ok()?;
    if let Some(z) = v.get("zustand").and_then(|x| x.as_str())
        && z != "fertig"
    {
        return None;
    }
    let ts_ms = parse_json_i64_ms(&v, "ende_ms")
        .or_else(|| parse_json_i64_ms(&v, "zeit_ms"))
        .or_else(|| parse_json_i64_ms(&v, "ts_ms"))
        .or_else(|| parse_json_i64_ms(&v, "ts").map(|s| s * 1000))
        .or_else(|| {
            v.get("zeit")
                .and_then(|x| x.as_str())
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.timestamp_millis())
        })?;
    let model = v
        .get("modell")
        .or_else(|| v.get("model"))
        .and_then(|x| x.as_str())
        .unwrap_or("?")
        .to_string();
    let source = v
        .get("quelle")
        .or_else(|| v.get("source"))
        .and_then(|x| x.as_str())
        .unwrap_or("imported")
        .to_string();
    let prompt_preview = v
        .get("prompt")
        .and_then(|x| x.as_str())
        .map(|s| s.chars().take(140).collect::<String>())
        .filter(|s| !s.is_empty());
    let answer_preview = v
        .get("answer_preview")
        .or_else(|| v.get("antwort"))
        .and_then(|x| x.as_str())
        .map(|s| s.chars().take(400).collect::<String>())
        .filter(|s| !s.is_empty());
    let cached_tokens = v
        .get("cached_tokens")
        .and_then(|x| x.as_i64())
        .filter(|&c| c >= 0)
        .map(|c| c as u64);
    let reasoning_tokens = v
        .get("reasoning_tokens")
        .or_else(|| v.get("denk_tokens"))
        .and_then(|x| x.as_i64())
        .filter(|&c| c >= 0)
        .map(|c| c as u64);
    let reasoning_effort = v
        .get("reasoning_effort")
        .and_then(|x| x.as_str())
        .and_then(sanitize_reasoning_effort);
    let total_tokens = v
        .get("total_tokens")
        .or_else(|| v.get("gesamt_tokens"))
        .and_then(|x| x.as_u64());
    let messages = v
        .get("messages")
        .or_else(|| v.get("nachrichten"))
        .and_then(|x| x.as_u64())
        .map(|m| m.min(u16::MAX as u64) as u16);
    Some(TrafficPoint {
        ts_ms,
        model,
        tps: v.get("tps").and_then(|x| x.as_f64()),
        ttft: v.get("ttft").and_then(|x| x.as_f64()),
        prompt_tokens: v.get("prompt_tokens").and_then(|x| x.as_u64()),
        gen_tokens: v.get("gen_tokens").and_then(|x| x.as_u64()),
        dauer: v.get("dauer").and_then(|x| x.as_f64()),
        source,
        draft: v.get("draft").and_then(|x| x.as_f64()),
        ende: v.get("ende").and_then(|x| x.as_str()).map(str::to_string),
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
    })
}

fn point_to_legacy_request_json(p: &TrafficPoint) -> Value {
    let prefill_tps = match (p.prompt_tokens, p.ttft) {
        (Some(pt), Some(t)) if pt > 0 && t.is_finite() && t > 0.005 => Some(round1(pt as f64 / t)),
        _ => None,
    };
    json!({
        "ts": p.ts_ms / 1000,
        "ts_ms": p.ts_ms,
        "model": p.model,
        "tps": p.tps.filter(|v| v.is_finite()).map(round1),
        "prefill_tps": prefill_tps,
        "ttft": p.ttft.filter(|v| v.is_finite()).map(round2),
        "prompt_tokens": p.prompt_tokens,
        "cached_tokens": p.cached_tokens,
        "cached_estimated": p.cached_estimated,
        "cold_prefill_tps": p.cold_prefill_tps,
        "kv_speedup": p.kv_speedup,
        "gen_tokens": p.gen_tokens,
        "reasoning_tokens": p.reasoning_tokens,
        "reasoning_effort": p.reasoning_effort,
        "total_tokens": p.total_tokens,
        "dauer": p.dauer.filter(|v| v.is_finite()).map(round2),
        "draft": p.draft.filter(|v| v.is_finite()).map(round1),
        "ende": p.ende,
        "prompt": p.prompt,
        "answer_preview": p.answer_preview,
        "source": p.source,
    })
}

fn window_bounds_ms(window: &str, now: i64) -> (Option<i64>, Option<i64>) {
    match window.trim().to_lowercase().as_str() {
        "5m" => (Some(now - 5 * 60 * 1000), None),
        "1h" => (Some(now - 3_600_000), None),
        "24h" | "today" | "heute" => (Some(now - 86_400_000), None),
        "vorletzter" => {
            // Align to local calendar day [today_00:00 - 2d, today_00:00 - 1d) (lm_monitor v2.1.0 parity).
            let local_now = chrono::Local::now();
            if let Some(today_midnight) = local_now
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .and_then(|ndt| ndt.and_local_timezone(chrono::Local).earliest())
            {
                let start = (today_midnight - chrono::Duration::days(2)).timestamp_millis();
                let end = (today_midnight - chrono::Duration::days(1)).timestamp_millis();
                (Some(start), Some(end))
            } else {
                (Some(now - 2 * 86_400_000), Some(now - 86_400_000))
            }
        }
        "3d" | "3t" => (Some(now - 3 * 86_400_000), None),
        "5d" | "5t" => (Some(now - 5 * 86_400_000), None),
        "7d" | "7t" => (Some(now - 7 * 86_400_000), None),
        "30d" | "30t" => (Some(now - 30 * 86_400_000), None),
        _ => (None, None),
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn mean(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        None
    } else {
        Some(round1(vals.iter().sum::<f64>() / vals.len() as f64))
    }
}

fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted.get(idx).copied().map(round1)
}

async fn read_json_bounded(mut resp: reqwest::Response) -> Option<Value> {
    const MAX_PROBE_JSON_BYTES: usize = 4 * 1024 * 1024;
    if let Some(len) = resp.content_length()
        && len > MAX_PROBE_JSON_BYTES as u64
    {
        return None;
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > MAX_PROBE_JSON_BYTES {
                    return None;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    serde_json::from_slice::<Value>(&buf).ok()
}

/// Probe configured + well-known local LLM backends (`lm_monitor` backends parity).
pub async fn probe_backends(primary_lm_url: &str) -> Vec<Value> {
    let mut specs = vec![
        ("lmstudio".to_string(), "LM Studio".to_string(), primary_lm_url.trim_end_matches('/').to_string()),
        ("ollama".to_string(), "Ollama".to_string(), "http://127.0.0.1:11434".to_string()),
        ("llamacpp".to_string(), "llama.cpp".to_string(), "http://127.0.0.1:8080".to_string()),
        ("vllm".to_string(), "vLLM".to_string(), "http://127.0.0.1:8000".to_string()),
        ("sglang".to_string(), "SGLang".to_string(), "http://127.0.0.1:30000".to_string()),
    ];
    let mut seen_urls = std::collections::HashSet::new();
    specs.retain(|(_, _, u)| seen_urls.insert(u.clone()));

    static FAST_PROBE_CLIENT: std::sync::LazyLock<reqwest::Client> =
        std::sync::LazyLock::new(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_millis(600))
                .timeout(Duration::from_millis(1200))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default()
        });
    let client = FAST_PROBE_CLIENT.clone();

    let futs = specs.into_iter().map(|(name, title, url)| {
        let c = client.clone();
        async move {
            if crate::custom_endpoints::validate_probe_url_dns(&url, true)
                .await
                .is_err()
            {
                return json!({
                    "name": name,
                    "title": title,
                    "url": url,
                    "online": false,
                    "latency_ms": Value::Null,
                    "models": [],
                    "active_model": Value::Null,
                });
            }
            let t0 = Instant::now();
            let probe_url = format!("{url}/v1/models");
            match c.get(&probe_url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let body: Value = read_json_bounded(resp).await.unwrap_or(Value::Null);
                    let parsed = if name == "ollama" {
                        let ps = match c.get(format!("{url}/api/ps")).send().await {
                            Ok(r) if r.status().is_success() => read_json_bounded(r).await,
                            _ => None,
                        };
                        let tags = match c.get(format!("{url}/api/tags")).send().await {
                            Ok(r) if r.status().is_success() => read_json_bounded(r).await,
                            _ => None,
                        };
                        crate::lm_monitor::parse_ollama_models_snapshot(ps.as_ref(), tags.as_ref())
                    } else if name == "lmstudio" {
                        let v0 = match c.get(format!("{url}/api/v0/models")).send().await {
                            Ok(r) if r.status().is_success() => read_json_bounded(r).await,
                            _ => None,
                        };
                        let v1 = match c.get(format!("{url}/api/v1/models")).send().await {
                            Ok(r) if r.status().is_success() => read_json_bounded(r).await,
                            _ => None,
                        };
                        crate::lm_monitor::parse_lm_models_snapshot_with_props(
                            v0.as_ref(),
                            v1.as_ref(),
                            Some(&body),
                            None,
                        )
                    } else {
                        let props = if name == "llamacpp" {
                            match c.get(format!("{url}/props")).send().await {
                                Ok(r) if r.status().is_success() => read_json_bounded(r).await,
                                _ => None,
                            }
                        } else {
                            None
                        };
                        crate::lm_monitor::parse_lm_models_snapshot_with_props(
                            None,
                            None,
                            Some(&body),
                            props.as_ref(),
                        )
                    };
                    let (models, ctx_map) = match parsed {
                        Some(p) => (p.available, p.context_lengths),
                        None => (
                            body["data"]
                                .as_array()
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|m| m["id"].as_str().map(str::to_string))
                                        .collect()
                                })
                                .unwrap_or_default(),
                            std::collections::BTreeMap::new(),
                        ),
                    };
                    json!({
                        "name": name,
                        "title": title,
                        "url": url,
                        "online": true,
                        "latency_ms": t0.elapsed().as_millis() as u64,
                        "models": models,
                        "active_model": models.first().cloned(),
                        "model_context_lengths": ctx_map,
                    })
                }
                _ => json!({
                    "name": name,
                    "title": title,
                    "url": url,
                    "online": false,
                    "latency_ms": Value::Null,
                    "models": [],
                    "active_model": Value::Null,
                    "model_context_lengths": {},
                }),
            }
        }
    });
    futures_util::future::join_all(futs).await
}

/// Strict allowlist for `reasoning_effort` (matches LM Studio / Qwen4 values).
pub fn sanitize_reasoning_effort(raw: &str) -> Option<String> {
    let v = raw.trim().to_ascii_lowercase();
    match v.as_str() {
        "off" | "low" | "medium" | "high" | "xhigh" | "on" => Some(v),
        _ => None,
    }
}

fn extract_cached_tokens_from_chunk(v: &Value) -> Option<u64> {
    let from_u = v.get("usage").and_then(|u| {
        u.get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens"))
            .and_then(|x| x.as_u64())
            .or_else(|| u.get("cache_read_input_tokens").and_then(|x| x.as_u64()))
            .or_else(|| u.get("cached_tokens").and_then(|x| x.as_u64()))
    });
    from_u
        .or_else(|| v.get("timings").and_then(|t| t.get("cache_n")).and_then(|x| x.as_u64()))
        .or_else(|| {
            v.get("stats").and_then(|st| {
                st.get("cached_tokens")
                    .or_else(|| st.get("cachedTokensCount"))
                    .or_else(|| st.get("cachedTokenCount"))
                    .and_then(|x| x.as_u64())
            })
        })
}

fn extract_reasoning_tokens_from_chunk(v: &Value) -> Option<u64> {
    v.get("usage")
        .and_then(|u| {
            u.get("completion_tokens_details")
                .and_then(|d| d.get("reasoning_tokens"))
                .and_then(|x| x.as_u64())
                .or_else(|| u.get("reasoning_tokens").and_then(|x| x.as_u64()))
        })
        .or_else(|| {
            v.get("stats").and_then(|st| {
                st.get("reasoningTokensCount")
                    .or_else(|| st.get("reasoning_tokens"))
                    .and_then(|x| x.as_u64())
            })
        })
}

fn extract_draft_rate_from_stats(st: &serde_json::Map<String, Value>) -> Option<f64> {
    let acc = st
        .get("acceptedDraftTokensCount")
        .or_else(|| st.get("accepted_draft_tokens_count"))
        .and_then(|x| x.as_u64());
    let tot = st
        .get("totalDraftTokensCount")
        .or_else(|| st.get("total_draft_tokens_count"))
        .and_then(|x| x.as_u64());
    if let (Some(a), Some(t)) = (acc, tot)
        && t > 0
    {
        return Some(round1((a as f64 / t as f64) * 100.0));
    }
    st.get("draft_acceptance_rate")
        .or_else(|| st.get("draftAcceptanceRate"))
        .and_then(|x| x.as_f64())
        .map(|dr| round1(if dr <= 1.0 { dr * 100.0 } else { dr }))
}

/// Execute a live streaming benchmark against a backend and log it in `TrafficBook`.
pub async fn run_benchmark(
    url: &str,
    model_opt: Option<&str>,
    max_tokens: u32,
    book: &TrafficBook,
) -> Result<Value, String> {
    run_benchmark_with_reasoning(url, model_opt, max_tokens, None, None, None, book).await
}

pub async fn run_benchmark_with_opts(
    url: &str,
    model_opt: Option<&str>,
    max_tokens: u32,
    prompt_opt: Option<&str>,
    temperature_opt: Option<f64>,
    book: &TrafficBook,
) -> Result<Value, String> {
    run_benchmark_with_reasoning(url, model_opt, max_tokens, prompt_opt, temperature_opt, None, book)
        .await
}

pub async fn run_benchmark_with_reasoning(
    url: &str,
    model_opt: Option<&str>,
    max_tokens: u32,
    prompt_opt: Option<&str>,
    temperature_opt: Option<f64>,
    reasoning_effort_opt: Option<&str>,
    book: &TrafficBook,
) -> Result<Value, String> {
    let base = url.trim().trim_end_matches('/');
    crate::custom_endpoints::validate_probe_url_dns(base, true).await?;
    static BENCH_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        crate::custom_endpoints::probe_http_client(Duration::from_secs(120))
    });
    let client = BENCH_CLIENT.clone();

    let mut chosen_model = model_opt.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if chosen_model.is_none() {
        let resp_models = client
            .get(format!("{base}/v1/models"))
            .send()
            .await
            .map_err(|e| format!("Backend nicht erreichbar: {e}"))?;
        let models_resp: Value = read_json_bounded(resp_models)
            .await
            .unwrap_or(Value::Null);
        chosen_model = models_resp["data"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|m| m["id"].as_str())
            .map(str::to_string);
    }
    let model = chosen_model.ok_or_else(|| "Kein geladenes Modell auf dem Backend gefunden.".to_string())?;
    let prompt_text = prompt_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Zähle flüssig von 1 bis 80 auf und schreibe dazwischen kurze deutsche Wörter.");
    let temp = temperature_opt.unwrap_or(0.2).clamp(0.0, 2.0);
    let clean_effort = reasoning_effort_opt.and_then(sanitize_reasoning_effort);

    let mut body = json!({
        "model": model,
        "messages": [{"role": "user", "content": prompt_text}],
        "max_tokens": max_tokens.clamp(8, 65_536),
        "temperature": temp,
        "stream": true,
        "stream_options": { "include_usage": true }
    });
    if let (Some(eff), Some(obj)) = (&clean_effort, body.as_object_mut()) {
        obj.insert("reasoning_effort".to_string(), json!(eff));
    }

    let t0 = Instant::now();
    let mut resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Benchmark-Anfrage fehlgeschlagen: {e}"))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let err = resp.text().await.unwrap_or_default();
        return Err(format!("Backend antwortete HTTP {code}: {}", err.chars().take(200).collect::<String>()));
    }

    let mut ttft: Option<f64> = None;
    let mut first_tok_at: Option<Instant> = None;
    let mut last_tok_at: Option<Instant> = None;
    let mut chunks = 0u64;
    let mut reasoning_chunks = 0u64;
    let mut in_raw_think = false;
    let mut prompt_tokens: Option<u64> = None;
    let mut cached_tokens: Option<u64> = None;
    let mut completion_tokens: Option<u64> = None;
    let mut reasoning_tokens_usage: Option<u64> = None;
    let mut total_tokens: Option<u64> = None;
    let mut finish_reason: Option<String> = None;
    let mut provider_tps: Option<f64> = None;
    let mut draft_rate: Option<f64> = None;
    let mut output_text = String::new();
    let mut reasoning_output = String::new();
    let mut carry_bytes: Vec<u8> = Vec::new();
    const MAX_SSE_CARRY_BYTES: usize = 1024 * 1024;

    while let Ok(Some(bytes)) = resp.chunk().await {
        if carry_bytes.len().saturating_add(bytes.len()) > MAX_SSE_CARRY_BYTES {
            carry_bytes.clear();
            continue;
        }
        carry_bytes.extend_from_slice(&bytes);
        while let Some(pos) = carry_bytes.iter().position(|&b| b == b'\n') {
            let raw_line: Vec<u8> = carry_bytes.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&raw_line).trim().to_string();
            let Some(data) = line.strip_prefix("data:") else { continue };
            let payload = data.trim();
            if payload.is_empty() || payload == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                let d_content = v["choices"][0]["delta"]["content"].as_str().unwrap_or("");
                let d_reason = v["choices"][0]["delta"]["reasoning_content"]
                    .as_str()
                    .or_else(|| v["choices"][0]["delta"]["reasoning"].as_str())
                    .unwrap_or("");
                if !d_content.is_empty() || !d_reason.is_empty() {
                    let now_t = Instant::now();
                    if ttft.is_none() {
                        ttft = Some(t0.elapsed().as_secs_f64());
                        first_tok_at = Some(now_t);
                    }
                    last_tok_at = Some(now_t);
                    chunks += 1;
                    if !d_reason.is_empty() && d_content.is_empty() {
                        reasoning_chunks += 1;
                        if reasoning_output.len() < 4096 {
                            reasoning_output.push_str(d_reason);
                        }
                    } else {
                        if d_content.contains("<think>") {
                            in_raw_think = true;
                        }
                        if in_raw_think {
                            reasoning_chunks += 1;
                        }
                        if d_content.contains("</think>") {
                            in_raw_think = false;
                        }
                        if !d_reason.is_empty() && reasoning_output.len() < 4096 {
                            reasoning_output.push_str(d_reason);
                        }
                        if output_text.len() < 4096 {
                            output_text.push_str(d_content);
                        }
                    }
                }
                if let Some(fr) = v["choices"][0]["finish_reason"].as_str() {
                    finish_reason = Some(fr.to_string());
                }
                if let Some(st) = v.get("stats").and_then(|x| x.as_object()) {
                    if let Some(tps_v) = st.get("tokens_per_second").and_then(|x| x.as_f64()).filter(|x| *x > 0.0) {
                        provider_tps = Some(tps_v);
                    }
                    if let Some(dr) = extract_draft_rate_from_stats(st) {
                        draft_rate = Some(dr);
                    }
                }
                if let Some(tm) = v.get("timings").and_then(|x| x.as_object())
                    && let Some(tps_v) = tm.get("predicted_per_second").and_then(|x| x.as_f64()).filter(|x| *x > 0.0)
                {
                    provider_tps = Some(tps_v);
                }
                if let Some(ct) = extract_cached_tokens_from_chunk(&v) {
                    cached_tokens = Some(ct);
                }
                if let Some(rt) = extract_reasoning_tokens_from_chunk(&v) {
                    reasoning_tokens_usage = Some(rt);
                }
                if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
                    if let Some(pt) = u.get("prompt_tokens").and_then(|x| x.as_u64()) {
                        prompt_tokens = Some(pt);
                    }
                    if let Some(ct) = u.get("completion_tokens").and_then(|x| x.as_u64()) {
                        completion_tokens = Some(ct);
                    }
                    if let Some(tt) = u.get("total_tokens").and_then(|x| x.as_u64()) {
                        total_tokens = Some(tt);
                    }
                }
            }
        }
    }

    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let generated = completion_tokens.unwrap_or(chunks);
    let reasoning_tokens = reasoning_tokens_usage
        .or_else(|| (reasoning_chunks > 0).then_some(reasoning_chunks))
        .map(|r| if generated > 0 { r.min(generated) } else { r });
    let cached_clamped = cached_tokens.map(|c| match prompt_tokens {
        Some(pt) if pt > 0 => c.min(pt),
        _ => c,
    });
    let decode_secs = match (first_tok_at, last_tok_at) {
        (Some(ft), Some(lt)) => lt.saturating_duration_since(ft).as_secs_f64().max(0.01),
        _ => (elapsed - ttft.unwrap_or(0.0)).max(0.01),
    };
    let tps = provider_tps
        .map(round1)
        .or_else(|| if generated > 0 { Some(round1(generated as f64 / decode_secs)) } else { None });
    let prefill_tps = match (prompt_tokens, ttft) {
        (Some(pt), Some(t)) if pt > 0 && t > 0.005 => Some(round1(pt as f64 / t)),
        _ => None,
    };
    let answer_preview = if !output_text.trim().is_empty() {
        Some(output_text.trim().chars().take(400).collect())
    } else {
        None
    };

    let total_tok_resolved =
        total_tokens.or_else(|| prompt_tokens.map(|pt| pt.saturating_add(generated)));
    let recorded = book.record(TrafficPoint {
        ts_ms: now_ms(),
        model: model.clone(),
        tps,
        ttft: ttft.map(round2),
        prompt_tokens,
        gen_tokens: Some(generated),
        dauer: Some(round2(elapsed)),
        source: "bench".to_string(),
        draft: draft_rate,
        ende: finish_reason.clone(),
        prompt: Some(prompt_text.chars().take(140).collect()),
        cached_tokens: cached_clamped,
        reasoning_tokens,
        reasoning_effort: clean_effort.clone(),
        total_tokens: total_tok_resolved,
        messages: Some(1),
        answer_preview,
        cached_estimated: None,
        cold_prefill_tps: None,
        kv_speedup: None,
    });

    Ok(json!({
        "ok": true,
        "url": base,
        "model": model,
        "tps": tps,
        "prefill_tps": prefill_tps,
        "ttft": ttft.map(round2),
        "prompt_tokens": prompt_tokens,
        "cached_tokens": cached_clamped,
        "cached_estimated": recorded.cached_estimated,
        "cold_prefill_tps": recorded.cold_prefill_tps,
        "kv_speedup": recorded.kv_speedup,
        "gen_tokens": generated,
        "total_tokens": total_tok_resolved,
        "reasoning_tokens": reasoning_tokens,
        "reasoning_effort": clean_effort,
        "dauer": round2(elapsed),
        "draft": draft_rate,
        "ende": finish_reason,
        "output": output_text,
        "reasoning_output": reasoning_output,
    }))
}

pub struct BenchmarkParams {
    pub url: String,
    pub model: Option<String>,
    pub max_tokens: u32,
    pub prompt: Option<String>,
    pub temperature: Option<f64>,
    pub reasoning_effort: Option<String>,
}

pub async fn run_benchmark_streaming(
    params: BenchmarkParams,
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    monitor: Arc<crate::lm_monitor::LmMonitorState>,
) {
    let url = params.url.as_str();
    let model_opt = params.model.as_deref();
    let max_tokens = params.max_tokens;
    let prompt_opt = params.prompt.as_deref();
    let temperature_opt = params.temperature;
    let clean_effort = params
        .reasoning_effort
        .as_deref()
        .and_then(sanitize_reasoning_effort);
    let book = &monitor.book;
    let emit = |ev: &str, data: Value| {
        let frame = format!("event: {ev}\ndata: {data}\n\n");
        let _ = tx.send(frame.into_bytes());
    };

    let base = url.trim().trim_end_matches('/');
    if let Err(msg) = crate::custom_endpoints::validate_probe_url_dns(base, true).await {
        emit("error", json!({ "error": msg }));
        return;
    }
    static STREAM_BENCH_CLIENT: std::sync::LazyLock<reqwest::Client> =
        std::sync::LazyLock::new(|| {
            crate::custom_endpoints::probe_http_client(Duration::from_secs(180))
        });
    let client = STREAM_BENCH_CLIENT.clone();

    let mut chosen_model = model_opt.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if chosen_model.is_none() {
        let Ok(r) = client.get(format!("{base}/v1/models")).send().await else {
            emit("error", json!({ "error": "Backend nicht erreichbar." }));
            return;
        };
        let models_resp: Value = read_json_bounded(r)
            .await
            .unwrap_or(Value::Null);
        chosen_model = models_resp["data"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|m| m["id"].as_str())
            .map(str::to_string);
    }
    let Some(model) = chosen_model else {
        emit("error", json!({ "error": "Kein geladenes Modell auf dem Backend gefunden." }));
        return;
    };

    let prompt_text = prompt_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Erkläre in etwa 150 Wörtern, wie Retrieval Augmented Generation funktioniert.");
    let temp = temperature_opt.unwrap_or(0.7).clamp(0.0, 2.0);
    let mut body = json!({
        "model": model,
        "messages": [{"role": "user", "content": prompt_text}],
        "max_tokens": max_tokens.clamp(8, 65_536),
        "temperature": temp,
        "stream": true,
        "stream_options": { "include_usage": true }
    });
    if let (Some(eff), Some(obj)) = (&clean_effort, body.as_object_mut()) {
        obj.insert("reasoning_effort".to_string(), json!(eff));
    }

    let t0 = Instant::now();
    let mut resp = match client.post(format!("{base}/v1/chat/completions")).json(&body).send().await {
        Ok(r) => r,
        Err(e) => {
            emit("error", json!({ "error": format!("Anfrage fehlgeschlagen: {e}") }));
            return;
        }
    };
    if !resp.status().is_success() {
        let code = resp.status();
        let err = resp.text().await.unwrap_or_default();
        emit("error", json!({ "error": format!("HTTP {code}: {}", err.chars().take(200).collect::<String>()) }));
        return;
    }

    let mut ttft: Option<f64> = None;
    let mut first_tok_at: Option<Instant> = None;
    let mut last_tok_at: Option<Instant> = None;
    let mut chunks = 0u64;
    let mut reasoning_chunks = 0u64;
    let mut in_raw_think = false;
    let mut peak_tps: f64 = 0.0;
    let mut prompt_tokens: Option<u64> = None;
    let mut cached_tokens: Option<u64> = None;
    let mut completion_tokens: Option<u64> = None;
    let mut reasoning_tokens_usage: Option<u64> = None;
    let mut total_tokens: Option<u64> = None;
    let mut finish_reason: Option<String> = None;
    let mut provider_tps: Option<f64> = None;
    let mut draft_rate: Option<f64> = None;
    let mut output_text = String::new();
    let mut reasoning_output = String::new();
    let mut carry_bytes: Vec<u8> = Vec::new();
    const MAX_SSE_CARRY_BYTES: usize = 1024 * 1024;

    while let Ok(Some(bytes)) = resp.chunk().await {
        if tx.is_closed() {
            return;
        }
        if carry_bytes.len().saturating_add(bytes.len()) > MAX_SSE_CARRY_BYTES {
            carry_bytes.clear();
            continue;
        }
        carry_bytes.extend_from_slice(&bytes);
        while let Some(pos) = carry_bytes.iter().position(|&b| b == b'\n') {
            let raw_line: Vec<u8> = carry_bytes.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&raw_line).trim().to_string();
            let Some(data) = line.strip_prefix("data:") else { continue };
            let payload = data.trim();
            if payload.is_empty() || payload == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                let d_content = v["choices"][0]["delta"]["content"].as_str().unwrap_or("");
                let d_reason = v["choices"][0]["delta"]["reasoning_content"]
                    .as_str()
                    .or_else(|| v["choices"][0]["delta"]["reasoning"].as_str())
                    .unwrap_or("");
                if !d_content.is_empty() || !d_reason.is_empty() {
                    let now_t = Instant::now();
                    if ttft.is_none() {
                        ttft = Some(t0.elapsed().as_secs_f64());
                        first_tok_at = Some(now_t);
                    }
                    last_tok_at = Some(now_t);
                    chunks += 1;
                    let is_reasoning_only = !d_reason.is_empty() && d_content.is_empty();
                    if is_reasoning_only {
                        reasoning_chunks += 1;
                        if reasoning_output.len() < 8192 {
                            reasoning_output.push_str(d_reason);
                        }
                    } else {
                        if d_content.contains("<think>") {
                            in_raw_think = true;
                        }
                        if in_raw_think {
                            reasoning_chunks += 1;
                        }
                        if d_content.contains("</think>") {
                            in_raw_think = false;
                        }
                        if !d_reason.is_empty() && reasoning_output.len() < 8192 {
                            reasoning_output.push_str(d_reason);
                        }
                        if output_text.len() < 8192 {
                            output_text.push_str(d_content);
                        }
                    }
                    let gen_elapsed = first_tok_at
                        .map(|ft| now_t.saturating_duration_since(ft).as_secs_f64())
                        .unwrap_or(0.0);
                    let live_tps = if gen_elapsed > 0.08 {
                        let cur = round1(chunks as f64 / gen_elapsed);
                        if cur > peak_tps {
                            peak_tps = cur;
                        }
                        Some(cur)
                    } else {
                        None
                    };
                    emit(
                        "delta",
                        json!({
                            "delta": d_content,
                            "reasoning_delta": d_reason,
                            "is_reasoning": is_reasoning_only || in_raw_think,
                            "tokens": chunks,
                            "reasoning_tokens": reasoning_chunks,
                            "ttft": ttft.map(round2),
                            "elapsed": round2(t0.elapsed().as_secs_f64()),
                            "live_tps": live_tps,
                        }),
                    );
                }
                if let Some(fr) = v["choices"][0]["finish_reason"].as_str() {
                    finish_reason = Some(fr.to_string());
                }
                if let Some(st) = v.get("stats").and_then(|x| x.as_object()) {
                    if let Some(tps_v) = st.get("tokens_per_second").and_then(|x| x.as_f64()).filter(|x| *x > 0.0) {
                        provider_tps = Some(tps_v);
                    }
                    if let Some(dr) = extract_draft_rate_from_stats(st) {
                        draft_rate = Some(dr);
                    }
                }
                if let Some(tm) = v.get("timings").and_then(|x| x.as_object())
                    && let Some(tps_v) = tm.get("predicted_per_second").and_then(|x| x.as_f64()).filter(|x| *x > 0.0)
                {
                    provider_tps = Some(tps_v);
                }
                if let Some(ct) = extract_cached_tokens_from_chunk(&v) {
                    cached_tokens = Some(ct);
                }
                if let Some(rt) = extract_reasoning_tokens_from_chunk(&v) {
                    reasoning_tokens_usage = Some(rt);
                }
                if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
                    if let Some(pt) = u.get("prompt_tokens").and_then(|x| x.as_u64()) {
                        prompt_tokens = Some(pt);
                    }
                    if let Some(ct) = u.get("completion_tokens").and_then(|x| x.as_u64()) {
                        completion_tokens = Some(ct);
                    }
                    if let Some(tt) = u.get("total_tokens").and_then(|x| x.as_u64()) {
                        total_tokens = Some(tt);
                    }
                }
            }
        }
    }

    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let generated = completion_tokens.unwrap_or(chunks);
    let reasoning_tokens = reasoning_tokens_usage
        .or_else(|| (reasoning_chunks > 0).then_some(reasoning_chunks))
        .map(|r| if generated > 0 { r.min(generated) } else { r });
    let cached_clamped = cached_tokens.map(|c| match prompt_tokens {
        Some(pt) if pt > 0 => c.min(pt),
        _ => c,
    });
    let decode_secs = match (first_tok_at, last_tok_at) {
        (Some(ft), Some(lt)) => lt.saturating_duration_since(ft).as_secs_f64().max(0.01),
        _ => (elapsed - ttft.unwrap_or(0.0)).max(0.01),
    };
    let tps = provider_tps
        .map(round1)
        .or_else(|| if generated > 0 { Some(round1(generated as f64 / decode_secs)) } else { None });
    let final_peak_tps = if peak_tps > 0.0 {
        Some(round1(peak_tps.max(tps.unwrap_or(0.0))))
    } else {
        tps
    };
    let prefill_tps = match (prompt_tokens, ttft) {
        (Some(pt), Some(t)) if pt > 0 && t > 0.005 => Some(round1(pt as f64 / t)),
        _ => None,
    };
    let answer_preview = if !output_text.trim().is_empty() {
        Some(output_text.trim().chars().take(400).collect())
    } else {
        None
    };

    let total_tok_resolved =
        total_tokens.or_else(|| prompt_tokens.map(|pt| pt.saturating_add(generated)));
    let recorded = book.record(TrafficPoint {
        ts_ms: now_ms(),
        model: model.clone(),
        tps,
        ttft: ttft.map(round2),
        prompt_tokens,
        gen_tokens: Some(generated),
        dauer: Some(round2(elapsed)),
        source: "monitor".to_string(),
        draft: draft_rate,
        ende: finish_reason.clone(),
        prompt: Some(prompt_text.chars().take(140).collect()),
        cached_tokens: cached_clamped,
        reasoning_tokens,
        reasoning_effort: clean_effort.clone(),
        total_tokens: total_tok_resolved,
        messages: Some(1),
        answer_preview,
        cached_estimated: None,
        cold_prefill_tps: None,
        kv_speedup: None,
    });

    let done_payload = json!({
        "ok": true,
        "url": base,
        "model": model,
        "tps": tps,
        "peak_tps": final_peak_tps,
        "prefill_tps": prefill_tps,
        "ttft": ttft.map(round2),
        "prompt_tokens": prompt_tokens,
        "cached_tokens": cached_clamped,
        "cached_estimated": recorded.cached_estimated,
        "cold_prefill_tps": recorded.cold_prefill_tps,
        "kv_speedup": recorded.kv_speedup,
        "gen_tokens": generated,
        "total_tokens": total_tok_resolved,
        "reasoning_tokens": reasoning_tokens,
        "reasoning_effort": clean_effort,
        "dauer": round2(elapsed),
        "draft": draft_rate,
        "ende": finish_reason,
        "source": "monitor",
        "output": output_text,
        "reasoning_output": reasoning_output,
    });
    let recent = book.recent(50);
    if let Ok(mut snap) = monitor.snapshot.lock() {
        if let Some(t) = tps {
            snap["current_tps"] = json!(t);
        }
        snap["last_run"] = done_payload.clone();
        snap["requests"] = json!(recent);
    }
    emit("done", done_payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_book_records_filters_and_aggregates_percentiles() {
        let dir = std::env::temp_dir().join(format!("hermes_lm_book_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = dir.join("verkehr.jsonl");
        let book = TrafficBook::open_at(Some(ledger.clone()));

        let now = now_ms();
        book.record(TrafficPoint {
            ts_ms: now - 10_000,
            model: "qwen3".into(),
            tps: Some(40.0),
            ttft: Some(0.25),
            prompt_tokens: Some(120),
            gen_tokens: Some(80),
            dauer: Some(2.2),
            source: "hermes".into(),
            draft: None,
            ende: Some("stop".into()),
            prompt: None,
            ..Default::default()
        });
        book.record(TrafficPoint {
            ts_ms: now - 2_000,
            model: "qwen3".into(),
            tps: Some(50.0),
            ttft: Some(0.15),
            prompt_tokens: Some(200),
            gen_tokens: Some(100),
            dauer: Some(2.1),
            source: "bench".into(),
            draft: Some(42.0),
            ende: Some("eosFound".into()),
            prompt: Some("Testprompt".into()),
            ..Default::default()
        });

        let hist = book.history("1h");
        assert_eq!(hist["stats"]["requests"], 2);
        assert_eq!(hist["stats"]["total_gen_tokens"], 180);
        assert_eq!(hist["stats"]["avg_tps"], 45.0);
        assert_eq!(hist["per_model"][0]["model"], "qwen3");

        // Reload from disk verifies persistence.
        let reloaded = TrafficBook::open_at(Some(ledger));
        assert_eq!(reloaded.history("all")["stats"]["requests"], 2);

        reloaded.clear();
        assert_eq!(reloaded.history("all")["stats"]["requests"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn calibrator_estimates_ttft_cache_kv_speedup_and_reasoning_stats() {
        let dir = std::env::temp_dir().join(format!("hermes_lm_cal_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = dir.join("verkehr.jsonl");
        let book = TrafficBook::open_at(Some(ledger));

        let now = now_ms();
        // 3 cold starts at ~2000 tok/s prefill (prompt=4000, ttft=2.0s)
        for i in 0..3 {
            book.record(TrafficPoint {
                ts_ms: now - (60_000 - i * 10_000),
                model: "qwen4-35b".into(),
                tps: Some(80.0),
                ttft: Some(2.0),
                prompt_tokens: Some(4000),
                gen_tokens: Some(200),
                reasoning_tokens: Some(80),
                dauer: Some(4.5),
                source: "lms-log".into(),
                ende: Some("stopString".into()),
                ..Default::default()
            });
        }
        // 1 warm KV-cache hit: prompt=4000, ttft=0.25s => 8x speedup, ~3500 cached_estimated
        book.record(TrafficPoint {
            ts_ms: now - 5_000,
            model: "qwen4-35b".into(),
            tps: Some(100.0),
            ttft: Some(0.25),
            prompt_tokens: Some(4000),
            gen_tokens: Some(150),
            reasoning_tokens: Some(50),
            dauer: Some(1.75),
            source: "lms-log".into(),
            ende: Some("eosFound".into()),
            ..Default::default()
        });

        let hist = book.history("1h");
        let st = &hist["stats"];
        assert_eq!(st["requests"], 4);
        assert_eq!(st["reasoning_tokens_sum"], 290);
        assert_eq!(st["reasoning_count"], 4);
        assert_eq!(st["answer_tokens_sum"], 460);
        assert!(st["tpot_ms"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(st["p50_ttft"].as_f64().unwrap_or(0.0) > 0.0);
        assert_eq!(st["stop_counts"]["eos"], 4, "stopString must classify as eos");
        assert!(st["cold_prefill_base_tps"].as_f64().unwrap_or(0.0) >= 1500.0);
        assert_eq!(st["kv_hit_count"], 1, "warm hit must be detected: {st}");
        assert!(st["kv_speedup"].as_f64().unwrap_or(0.0) >= 5.0);
        assert!(st["cache_eff_sum"].as_u64().unwrap_or(0) >= 3000);
        assert_eq!(st["cache_estimated_count"], 4);
        assert!(st["kv_time_saved_s"].as_f64().unwrap_or(0.0) >= 1.0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_ledger_line_supports_v21_schema_and_skips_incomplete() {
        // Running entry must be skipped
        let running_line = r#"{"zeit_ms":1760000000000,"zustand":"laeuft","modell":"qwen4","tps":0}"#;
        assert!(parse_ledger_line(running_line).is_none());

        // Finished legacy v2.1 entry with RFC3339 zeit, denk_tokens, cached_tokens, reasoning_effort
        let v21_line = r#"{"zeit":"2026-12-21T18:00:00Z","zustand":"fertig","modell":"qwen4-35b","quelle":"lms-log","prompt_tokens":8000,"cached_tokens":6000,"gen_tokens":400,"denk_tokens":120,"gesamt_tokens":8400,"reasoning_effort":"high","tps":95.4,"ttft":0.32,"dauer":4.5,"ende":"stopString","prompt":"Hallo","antwort":"Welt"}"#;
        let pt = parse_ledger_line(v21_line).expect("v2.1 line must parse");
        assert_eq!(pt.model, "qwen4-35b");
        assert_eq!(pt.cached_tokens, Some(6000));
        assert_eq!(pt.reasoning_tokens, Some(120));
        assert_eq!(pt.reasoning_effort.as_deref(), Some("high"));
        assert_eq!(pt.total_tokens, Some(8400));
        assert_eq!(pt.answer_preview.as_deref(), Some("Welt"));
        assert_eq!(classify_stop_reason(pt.ende.as_deref().unwrap_or("")), "eos");
    }

    #[test]
    fn sanitize_reasoning_effort_enforces_strict_allowlist() {
        assert_eq!(sanitize_reasoning_effort("HIGH"), Some("high".to_string()));
        assert_eq!(sanitize_reasoning_effort(" xhigh "), Some("xhigh".to_string()));
        assert_eq!(sanitize_reasoning_effort("off"), Some("off".to_string()));
        assert_eq!(sanitize_reasoning_effort("ultra"), None);
        assert_eq!(sanitize_reasoning_effort("high; drop"), None);
        assert_eq!(sanitize_reasoning_effort(""), None);
    }
}
