//! Traffic ledger (`verkehr.jsonl`), time-window analytics, multi-backend discovery, and
//! live 128-token benchmark runner ported from `C:\AI\lm_monitor`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_IN_MEMORY_POINTS: usize = 35_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    points: Mutex<Vec<TrafficPoint>>,
    legacy_tail_len: Mutex<u64>,
    legacy_dir: Option<PathBuf>,
}

impl TrafficBook {
    pub fn open_default() -> Arc<Self> {
        // Isolate unit/integration tests from real host files.
        if cfg!(test) || std::env::var_os("RUST_TEST_THREADS").is_some() {
            return Arc::new(Self {
                path: None,
                points: Mutex::new(Vec::new()),
                legacy_tail_len: Mutex::new(0),
                legacy_dir: None,
            });
        }
        let path = ledger_path();
        let legacy_dir = legacy_lm_monitor_dir();
        let mut combined: Vec<TrafficPoint> = Vec::new();
        let mut seen: std::collections::HashSet<(i64, String)> = std::collections::HashSet::new();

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
                        && seen.insert((pt.ts_ms, pt.model.clone())) {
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
        let legacy_len = legacy_dir
            .as_ref()
            .and_then(|d| fs::metadata(d.join("verkehr.jsonl")).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        Arc::new(Self {
            path: Some(path),
            points: Mutex::new(combined),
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
            if loaded.len() > MAX_IN_MEMORY_POINTS {
                let drop_n = loaded.len() - MAX_IN_MEMORY_POINTS;
                loaded.drain(0..drop_n);
            }
        }
        Arc::new(Self {
            path,
            points: Mutex::new(loaded),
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
            && let Ok(mut guard) = self.points.lock()
        {
            for pt in added {
                if !guard.iter().rev().take(64).any(|e| e.ts_ms == pt.ts_ms && e.model == pt.model) {
                    guard.push(pt);
                }
            }
            while guard.len() > MAX_IN_MEMORY_POINTS {
                guard.remove(0);
            }
        }
    }

    pub fn record(&self, point: TrafficPoint) {
        if let Some(ref p) = self.path {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(p)
                && let Ok(line) = serde_json::to_string(&point)
            {
                let _ = writeln!(file, "{line}");
            }
        }
        if let Ok(mut guard) = self.points.lock() {
            guard.push(point);
            while guard.len() > MAX_IN_MEMORY_POINTS {
                guard.remove(0);
            }
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.points.lock() {
            guard.clear();
        }
        if let Some(ref p) = self.path {
            let _ = fs::write(p, b"");
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<Value> {
        self.sync_external_tail();
        let guard = self.points.lock().unwrap_or_else(|e| e.into_inner());
        guard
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
        let guard = self.points.lock().unwrap_or_else(|e| e.into_inner());
        let total_all = guard.len();
        let filtered: Vec<&TrafficPoint> = guard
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

        for p in &filtered {
            if let (Some(pt), Some(ttft)) = (p.prompt_tokens, p.ttft)
                && pt > 0
                && ttft > 0.005
            {
                prefill_vals.push(pt as f64 / ttft);
                prefill_prompt_sum += pt as f64;
                prefill_time_sum += ttft;
            }
            if let (Some(gt), Some(tps)) = (p.gen_tokens, p.tps)
                && gt > 0
                && tps > 0.0
            {
                weighted_gen_sum += gt as f64;
                weighted_dec_secs += gt as f64 / tps;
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
        let avg_tps = mean(&tps_vals);
        let avg_tps_weighted = if weighted_dec_secs > 0.05 {
            Some(round1(weighted_gen_sum / weighted_dec_secs))
        } else {
            avg_tps
        };
        let min_tps = tps_vals.first().copied().map(round1);
        let p50_tps = percentile(&tps_vals, 0.50);
        let p95_tps = percentile(&tps_vals, 0.95);
        let max_tps = tps_vals.last().copied().map(round1);
        let avg_ttft = mean(&ttft_vals).map(round2);
        let p95_ttft = percentile(&ttft_vals, 0.95).map(round2);
        let avg_dauer = mean(&dauer_vals).map(round2);
        let avg_prefill_tps = mean(&prefill_vals);
        let avg_prefill_weighted = if prefill_time_sum > 0.05 {
            Some(round1(prefill_prompt_sum / prefill_time_sum))
        } else {
            avg_prefill_tps
        };
        let avg_draft = mean(&draft_vals);
        let prompt_gen_ratio = if total_gen > 0 {
            Some(round1(total_prompt as f64 / total_gen as f64))
        } else {
            None
        };
        // Comparable GPT-4o token savings estimate (~$2.50/1M in + $10/1M out in EUR ~ 0.92).
        let saved_eur = round2(((total_prompt as f64 * 2.5 + total_gen as f64 * 10.0) / 1_000_000.0) * 0.92);

        let mut by_model: HashMap<&str, Vec<&TrafficPoint>> = HashMap::new();
        for pt in &filtered {
            by_model.entry(pt.model.as_str()).or_default().push(pt);
        }
        let mut per_model: Vec<Value> = by_model
            .into_iter()
            .map(|(model, pts)| {
                let m_tps: Vec<f64> = pts.iter().filter_map(|p| p.tps).filter(|v| *v > 0.0).collect();
                let m_ttft: Vec<f64> = pts.iter().filter_map(|p| p.ttft).filter(|v| *v >= 0.0).collect();
                let m_prefill: Vec<f64> = pts
                    .iter()
                    .filter_map(|p| match (p.prompt_tokens, p.ttft) {
                        (Some(pt), Some(t)) if pt > 0 && t > 0.005 => Some(pt as f64 / t),
                        _ => None,
                    })
                    .collect();
                json!({
                    "model": model,
                    "requests": pts.len(),
                    "avg_tps": mean(&m_tps),
                    "avg_prefill_tps": mean(&m_prefill),
                    "avg_ttft": mean(&m_ttft).map(round2),
                    "prompt_tokens": pts.iter().filter_map(|p| p.prompt_tokens).sum::<u64>(),
                    "gen_tokens": pts.iter().filter_map(|p| p.gen_tokens).sum::<u64>(),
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
                    "gen": p.gen_tokens,
                    "dauer": p.dauer.map(round2),
                    "draft": p.draft.map(round1),
                    "ende": p.ende,
                    "prompt_preview": p.prompt,
                    "source": p.source,
                })
            })
            .collect();

        json!({
            "window": window,
            "now_ms": now,
            "stats": {
                "requests": total_filtered,
                "total_all": total_all,
                "total_prompt_tokens": total_prompt,
                "total_gen_tokens": total_gen,
                "max_prompt_tokens": max_prompt_tokens,
                "prompt_gen_ratio": prompt_gen_ratio,
                "total_compute_secs": round1(total_compute_secs),
                "avg_tps": avg_tps,
                "avg_tps_weighted": avg_tps_weighted,
                "min_tps": min_tps,
                "p50_tps": p50_tps,
                "p95_tps": p95_tps,
                "max_tps": max_tps,
                "avg_ttft": avg_ttft,
                "p95_ttft": p95_ttft,
                "avg_dauer": avg_dauer,
                "avg_prefill_tps": avg_prefill_tps,
                "avg_prefill_weighted": avg_prefill_weighted,
                "avg_draft": avg_draft,
                "stop_counts": {
                    "eos": eos_cnt,
                    "tools": tools_cnt,
                    "limit": limit_cnt,
                    "other": other_cnt,
                },
                "saved_eur": saved_eur,
            },
            "per_model": per_model,
            "buckets": buckets,
            "chart_points": chart_points,
            "entries": entries,
        })
    }
}

fn classify_stop_reason(s: &str) -> &'static str {
    let raw = s.to_ascii_lowercase();
    if raw.contains("eos") || raw == "stop" {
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
            let gen_sum: u64 = g.iter().filter_map(|p| p.gen_tokens).sum();
            let tps_vals: Vec<f64> = g.iter().filter_map(|p| p.tps).filter(|v| *v > 0.0).collect();
            let pf_vals: Vec<f64> = g
                .iter()
                .filter_map(|p| match (p.prompt_tokens, p.ttft) {
                    (Some(pt), Some(tt)) if pt > 0 && tt > 0.005 => Some(pt as f64 / tt),
                    _ => None,
                })
                .collect();
            let ttft_sum: f64 = g.iter().filter_map(|p| p.ttft).sum();
            json!({
                "t": t,
                "count": g.len(),
                "gen": gen_sum,
                "avg_tps": mean(&tps_vals),
                "prefill_tps": mean(&pf_vals),
                "ttft_sum": round2(ttft_sum),
            })
        })
        .collect()
}

fn parse_ledger_line(line: &str) -> Option<TrafficPoint> {
    if let Ok(pt) = serde_json::from_str::<TrafficPoint>(line) {
        return Some(pt);
    }
    // Import compatibility with C:\AI\lm_monitor\verkehr.jsonl schema.
    let v: Value = serde_json::from_str(line).ok()?;
    let ts_ms = v
        .get("ende_ms")
        .and_then(|x| x.as_i64())
        .or_else(|| v.get("zeit_ms").and_then(|x| x.as_i64()))
        .or_else(|| v.get("ts_ms").and_then(|x| x.as_i64()))
        .or_else(|| v.get("ts").and_then(|x| x.as_i64()).map(|s| s * 1000))?;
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
    })
}

fn point_to_legacy_request_json(p: &TrafficPoint) -> Value {
    json!({
        "ts": p.ts_ms / 1000,
        "ts_ms": p.ts_ms,
        "model": p.model,
        "tps": p.tps.map(round1),
        "ttft": p.ttft.map(round2),
        "prompt_tokens": p.prompt_tokens,
        "gen_tokens": p.gen_tokens,
        "dauer": p.dauer.map(round2),
        "draft": p.draft.map(round1),
        "ende": p.ende,
        "prompt": p.prompt,
        "source": p.source,
    })
}

fn window_bounds_ms(window: &str, now: i64) -> (Option<i64>, Option<i64>) {
    match window.trim().to_lowercase().as_str() {
        "5m" => (Some(now - 5 * 60 * 1000), None),
        "1h" => (Some(now - 3_600_000), None),
        "24h" | "today" | "heute" => (Some(now - 86_400_000), None),
        "vorletzter" => (Some(now - 2 * 86_400_000), Some(now - 86_400_000)),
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

/// Probe configured + well-known local LLM backends (`C:\AI\lm_monitor\src\backends.rs` parity).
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
                        crate::lm_monitor::parse_lm_models_snapshot_with_props(
                            v0.as_ref(),
                            None,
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

/// Execute a live streaming benchmark against a backend and log it in `TrafficBook`.
pub async fn run_benchmark(
    url: &str,
    model_opt: Option<&str>,
    max_tokens: u32,
    book: &TrafficBook,
) -> Result<Value, String> {
    run_benchmark_with_opts(url, model_opt, max_tokens, None, None, book).await
}

pub async fn run_benchmark_with_opts(
    url: &str,
    model_opt: Option<&str>,
    max_tokens: u32,
    prompt_opt: Option<&str>,
    temperature_opt: Option<f64>,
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
        let models_resp: Value = client
            .get(format!("{base}/v1/models"))
            .send()
            .await
            .map_err(|e| format!("Backend nicht erreichbar: {e}"))?
            .json()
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

    let body = json!({
        "model": model,
        "messages": [{"role": "user", "content": prompt_text}],
        "max_tokens": max_tokens.clamp(8, 8192),
        "temperature": temp,
        "stream": true,
        "stream_options": { "include_usage": true }
    });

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
    let mut prompt_tokens: Option<u64> = None;
    let mut completion_tokens: Option<u64> = None;
    let mut finish_reason: Option<String> = None;
    let mut provider_tps: Option<f64> = None;
    let mut draft_rate: Option<f64> = None;
    let mut output_text = String::new();
    let mut carry = String::new();

    while let Ok(Some(bytes)) = resp.chunk().await {
        carry.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = carry.find('\n') {
            let line = carry[..pos].trim().to_string();
            carry.drain(..=pos);
            let Some(data) = line.strip_prefix("data:") else { continue };
            let payload = data.trim();
            if payload.is_empty() || payload == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                let d_content = v["choices"][0]["delta"]["content"].as_str().unwrap_or("");
                let d_reason = v["choices"][0]["delta"]["reasoning_content"].as_str().unwrap_or("");
                if !d_content.is_empty() || !d_reason.is_empty() {
                    let now_t = Instant::now();
                    if ttft.is_none() {
                        ttft = Some(t0.elapsed().as_secs_f64());
                        first_tok_at = Some(now_t);
                    }
                    last_tok_at = Some(now_t);
                    chunks += 1;
                    if output_text.len() < 4096 {
                        output_text.push_str(if !d_content.is_empty() { d_content } else { d_reason });
                    }
                }
                if let Some(fr) = v["choices"][0]["finish_reason"].as_str() {
                    finish_reason = Some(fr.to_string());
                }
                if let Some(st) = v.get("stats").and_then(|x| x.as_object()) {
                    if let Some(tps_v) = st.get("tokens_per_second").and_then(|x| x.as_f64()).filter(|x| *x > 0.0) {
                        provider_tps = Some(tps_v);
                    }
                    if let Some(dr) = st.get("draft_acceptance_rate").and_then(|x| x.as_f64()) {
                        draft_rate = Some(round1(dr * 100.0));
                    }
                }
                if let Some(tm) = v.get("timings").and_then(|x| x.as_object())
                    && let Some(tps_v) = tm.get("predicted_per_second").and_then(|x| x.as_f64()).filter(|x| *x > 0.0)
                {
                    provider_tps = Some(tps_v);
                }
                if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
                    if let Some(pt) = u.get("prompt_tokens").and_then(|x| x.as_u64()) {
                        prompt_tokens = Some(pt);
                    }
                    if let Some(ct) = u.get("completion_tokens").and_then(|x| x.as_u64()) {
                        completion_tokens = Some(ct);
                    }
                }
            }
        }
    }

    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let generated = completion_tokens.unwrap_or(chunks);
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

    book.record(TrafficPoint {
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
    });

    Ok(json!({
        "ok": true,
        "url": base,
        "model": model,
        "tps": tps,
        "prefill_tps": prefill_tps,
        "ttft": ttft.map(round2),
        "prompt_tokens": prompt_tokens,
        "gen_tokens": generated,
        "dauer": round2(elapsed),
        "draft": draft_rate,
        "ende": finish_reason,
        "output": output_text,
    }))
}

pub struct BenchmarkParams {
    pub url: String,
    pub model: Option<String>,
    pub max_tokens: u32,
    pub prompt: Option<String>,
    pub temperature: Option<f64>,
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
        let models_resp: Value = r.json().await.unwrap_or(Value::Null);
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
    let body = json!({
        "model": model,
        "messages": [{"role": "user", "content": prompt_text}],
        "max_tokens": max_tokens.clamp(8, 8192),
        "temperature": temp,
        "stream": true,
        "stream_options": { "include_usage": true }
    });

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
    let mut prompt_tokens: Option<u64> = None;
    let mut completion_tokens: Option<u64> = None;
    let mut finish_reason: Option<String> = None;
    let mut provider_tps: Option<f64> = None;
    let mut draft_rate: Option<f64> = None;
    let mut output_text = String::new();
    let mut carry = String::new();

    while let Ok(Some(bytes)) = resp.chunk().await {
        if tx.is_closed() {
            return;
        }
        carry.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = carry.find('\n') {
            let line = carry[..pos].trim().to_string();
            carry.drain(..=pos);
            let Some(data) = line.strip_prefix("data:") else { continue };
            let payload = data.trim();
            if payload.is_empty() || payload == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                let d_content = v["choices"][0]["delta"]["content"].as_str().unwrap_or("");
                let d_reason = v["choices"][0]["delta"]["reasoning_content"].as_str().unwrap_or("");
                let piece = if !d_content.is_empty() { d_content } else { d_reason };
                if !piece.is_empty() {
                    let now_t = Instant::now();
                    if ttft.is_none() {
                        ttft = Some(t0.elapsed().as_secs_f64());
                        first_tok_at = Some(now_t);
                    }
                    last_tok_at = Some(now_t);
                    chunks += 1;
                    if output_text.len() < 8192 {
                        output_text.push_str(piece);
                    }
                    let gen_elapsed = first_tok_at
                        .map(|ft| now_t.saturating_duration_since(ft).as_secs_f64())
                        .unwrap_or(0.0);
                    let live_tps = if gen_elapsed > 0.08 {
                        Some(round1(chunks as f64 / gen_elapsed))
                    } else {
                        None
                    };
                    emit(
                        "delta",
                        json!({
                            "delta": piece,
                            "tokens": chunks,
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
                    if let Some(dr) = st.get("draft_acceptance_rate").and_then(|x| x.as_f64()) {
                        draft_rate = Some(round1(if dr <= 1.0 { dr * 100.0 } else { dr }));
                    }
                }
                if let Some(tm) = v.get("timings").and_then(|x| x.as_object())
                    && let Some(tps_v) = tm.get("predicted_per_second").and_then(|x| x.as_f64()).filter(|x| *x > 0.0)
                {
                    provider_tps = Some(tps_v);
                }
                if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
                    if let Some(pt) = u.get("prompt_tokens").and_then(|x| x.as_u64()) {
                        prompt_tokens = Some(pt);
                    }
                    if let Some(ct) = u.get("completion_tokens").and_then(|x| x.as_u64()) {
                        completion_tokens = Some(ct);
                    }
                }
            }
        }
    }

    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let generated = completion_tokens.unwrap_or(chunks);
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

    book.record(TrafficPoint {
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
    });

    let done_payload = json!({
        "ok": true,
        "url": base,
        "model": model,
        "tps": tps,
        "prefill_tps": prefill_tps,
        "ttft": ttft.map(round2),
        "prompt_tokens": prompt_tokens,
        "gen_tokens": generated,
        "dauer": round2(elapsed),
        "draft": draft_rate,
        "ende": finish_reason,
        "source": "monitor",
        "output": output_text,
    });
    if let Ok(mut snap) = monitor.snapshot.lock() {
        if let Some(t) = tps {
            snap["current_tps"] = json!(t);
        }
        snap["last_run"] = done_payload.clone();
        snap["requests"] = json!(book.recent(50));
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
}
