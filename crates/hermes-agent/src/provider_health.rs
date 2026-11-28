//! Per-(provider, model) health tracking with circuit-breaker cooldowns for fallback routing.

use serde::Serialize;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const FAILURE_THRESHOLD: u32 = 2;
const COOLDOWN_SECS: u64 = 60;
const MAX_ERR_CHARS: usize = 240;

#[derive(Debug, Clone)]
struct ProviderHealthRecord {
    provider: String,
    model: String,
    consecutive_failures: u32,
    total_successes: u64,
    total_failures: u64,
    last_error: Option<String>,
    last_success_at: Option<String>,
    last_failure_at: Option<String>,
    cooldown_until: Option<Instant>,
}

/// Read-only status snapshot exposed via `GET /api/providers/health`.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderHealthSnapshot {
    pub provider: String,
    pub model: String,
    pub state: &'static str,
    pub consecutive_failures: u32,
    pub total_successes: u64,
    pub total_failures: u64,
    pub cooldown_remaining_secs: u64,
    pub last_error: Option<String>,
    pub last_success_at: Option<String>,
    pub last_failure_at: Option<String>,
}

static PROVIDER_HEALTH: LazyLock<Mutex<HashMap<String, ProviderHealthRecord>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lock_health() -> std::sync::MutexGuard<'static, HashMap<String, ProviderHealthRecord>> {
    PROVIDER_HEALTH.lock().unwrap_or_else(|e| e.into_inner())
}

fn entry_key(provider: &str, model: &str) -> String {
    format!("{}|{}", provider.trim(), model.trim())
}

fn clip_error(err: &str) -> String {
    let clean: String = err
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let trimmed = clean.trim();
    if trimmed.chars().count() <= MAX_ERR_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_ERR_CHARS).collect();
    out.push('…');
    out
}

/// Records a successful inference call and clears any active circuit cooldown.
pub fn record_success(provider: &str, model: &str) {
    let key = entry_key(provider, model);
    let now_ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut guard = lock_health();
    let rec = guard.entry(key).or_insert_with(|| ProviderHealthRecord {
        provider: provider.trim().to_string(),
        model: model.trim().to_string(),
        consecutive_failures: 0,
        total_successes: 0,
        total_failures: 0,
        last_error: None,
        last_success_at: None,
        last_failure_at: None,
        cooldown_until: None,
    });
    rec.consecutive_failures = 0;
    rec.cooldown_until = None;
    rec.total_successes = rec.total_successes.saturating_add(1);
    rec.last_success_at = Some(now_ts);
}

/// Records an inference failure and opens the circuit breaker after `FAILURE_THRESHOLD` failures.
pub fn record_failure(provider: &str, model: &str, err: &str) {
    let key = entry_key(provider, model);
    let now_ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let now = Instant::now();
    let mut guard = lock_health();
    let rec = guard.entry(key).or_insert_with(|| ProviderHealthRecord {
        provider: provider.trim().to_string(),
        model: model.trim().to_string(),
        consecutive_failures: 0,
        total_successes: 0,
        total_failures: 0,
        last_error: None,
        last_success_at: None,
        last_failure_at: None,
        cooldown_until: None,
    });
    rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
    rec.total_failures = rec.total_failures.saturating_add(1);
    rec.last_error = Some(clip_error(err));
    rec.last_failure_at = Some(now_ts);
    if rec.consecutive_failures >= FAILURE_THRESHOLD {
        rec.cooldown_until = Some(now + Duration::from_secs(COOLDOWN_SECS));
    }
}

/// Returns true when the `(provider, model)` circuit is currently open in cooldown.
pub fn is_in_cooldown(provider: &str, model: &str) -> bool {
    let key = entry_key(provider, model);
    let now = Instant::now();
    let guard = lock_health();
    guard
        .get(&key)
        .and_then(|rec| rec.cooldown_until)
        .is_some_and(|until| until > now)
}

/// Returns a sorted snapshot of all recorded `(provider, model)` health records.
pub fn snapshot() -> Vec<ProviderHealthSnapshot> {
    let now = Instant::now();
    let guard = lock_health();
    let mut list: Vec<ProviderHealthSnapshot> = guard
        .values()
        .map(|rec| {
            let rem = rec
                .cooldown_until
                .map(|until| until.saturating_duration_since(now))
                .unwrap_or(Duration::ZERO);
            let cooldown_remaining_secs = if rem.is_zero() {
                0
            } else {
                rem.as_secs().saturating_add(u64::from(rem.subsec_nanos() > 0))
            };
            let state = if cooldown_remaining_secs > 0 {
                "open"
            } else if rec.consecutive_failures > 0 {
                "degraded"
            } else {
                "healthy"
            };
            ProviderHealthSnapshot {
                provider: rec.provider.clone(),
                model: rec.model.clone(),
                state,
                consecutive_failures: rec.consecutive_failures,
                total_successes: rec.total_successes,
                total_failures: rec.total_failures,
                cooldown_remaining_secs,
                last_error: rec.last_error.clone(),
                last_success_at: rec.last_success_at.clone(),
                last_failure_at: rec.last_failure_at.clone(),
            }
        })
        .collect();
    list.sort_by(|a, b| {
        a.provider
            .cmp(&b.provider)
            .then_with(|| a.model.cmp(&b.model))
    });
    list
}

/// Clears all circuit-breaker health entries and returns the previous entry count.
pub fn reset_all() -> usize {
    let mut guard = lock_health();
    let count = guard.len();
    guard.clear();
    count
}

/// Orders candidate indices with non-cooldown entries first; falls back to all indices if all are open.
pub fn select_ordered_indices(candidates: &[(String, String)]) -> Vec<usize> {
    if candidates.len() <= 1 {
        return (0..candidates.len()).collect();
    }
    let now = Instant::now();
    let guard = lock_health();
    let mut healthy = Vec::with_capacity(candidates.len());
    let mut cooling = Vec::new();
    for (idx, (provider, model)) in candidates.iter().enumerate() {
        let key = entry_key(provider, model);
        let in_cd = guard
            .get(&key)
            .and_then(|rec| rec.cooldown_until)
            .is_some_and(|until| until > now);
        if in_cd {
            cooling.push(idx);
        } else {
            healthy.push(idx);
        }
    }
    if healthy.is_empty() {
        (0..candidates.len()).collect()
    } else {
        healthy.extend(cooling);
        healthy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_health_circuit_opens_after_threshold_and_recovers_on_success() {
        let p1 = "test_ph_primary".to_string();
        let m1 = "model_a".to_string();
        let p2 = "test_ph_fallback".to_string();
        let m2 = "model_b".to_string();

        record_success(&p1, &m1);
        record_success(&p2, &m2);
        assert!(!is_in_cooldown(&p1, &m1));

        // 1st failure -> degraded, not in cooldown yet
        record_failure(&p1, &m1, "timeout 1");
        assert!(!is_in_cooldown(&p1, &m1));
        let snap1 = snapshot()
            .into_iter()
            .find(|s| s.provider == p1 && s.model == m1)
            .unwrap();
        assert_eq!(snap1.state, "degraded");

        // 2nd failure -> circuit open, healthy fallback ranked first
        record_failure(&p1, &m1, "timeout 2");
        assert!(is_in_cooldown(&p1, &m1));
        let order = select_ordered_indices(&[(p1.clone(), m1.clone()), (p2.clone(), m2.clone())]);
        assert_eq!(order, vec![1, 0]);

        // When all candidates are open, all indices remain eligible in original order
        record_failure(&p2, &m2, "down 1");
        record_failure(&p2, &m2, "down 2");
        let order_all_open =
            select_ordered_indices(&[(p1.clone(), m1.clone()), (p2.clone(), m2.clone())]);
        assert_eq!(order_all_open, vec![0, 1]);

        // Recovery clears cooldown and failure counter
        record_success(&p1, &m1);
        assert!(!is_in_cooldown(&p1, &m1));
        let snap_recovered = snapshot()
            .into_iter()
            .find(|s| s.provider == p1 && s.model == m1)
            .unwrap();
        assert_eq!(snap_recovered.state, "healthy");
        assert_eq!(snap_recovered.consecutive_failures, 0);
    }
}
