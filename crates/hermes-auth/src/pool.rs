//! WP-0.2: The credential pool — selection strategy, exhaustion/rotation, CRUD and the
//! store-level read/write boundary (with borrowed-row sanitization).
//!
//! Upstream parity notes:
//! - Rows live in `auth.json` under `credential_pool[provider]`; this module is the only
//!   writer for that map and sanitizes every row at the write boundary.
//! - `current_id` is session-scoped (not persisted); round-robin rotations are made
//!   durable by reordering + persisting the rows instead.
//! - In profile mode, global-store rows are merged in read-side ONLY for providers whose
//!   local pool has zero entries (profiles stay islands unless they act).

use crate::home;
use crate::model::PooledCredential;
use crate::sanitize::sanitize_borrowed_credential_payload;
use crate::store::{AuthStore, Result, StoreLock};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Error reasons that permanently kill a credential (upstream terminal set).
const TERMINAL_ERROR_REASONS: &[&str] = &[
    "token_invalidated",
    "token_revoked",
    "invalid_token",
    "invalid_grant",
    "unauthorized_client",
    "refresh_token_reused",
];

/// Cooldown (seconds) for a 401 exhaustion.
const COOLDOWN_401_SECS: f64 = 300.0;
/// Default cooldown (seconds) for any other exhausted status.
const COOLDOWN_DEFAULT_SECS: f64 = 3600.0;
/// Cap (seconds) applied when the benched row is the only non-dead entry — a single-row
/// pool must never be locked out for an hour on one failure.
const ONLY_ENTRY_CAP_SECS: f64 = 60.0;
/// Max chars kept in `last_error_message`.
const ERROR_MESSAGE_MAX_CHARS: usize = 300;

fn now_epoch() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// The pool of credentials for one provider (rows kept in priority order).
pub struct CredentialPool {
    pub provider: String,
    /// Rows in priority order (0 = highest). `pub(crate)` so in-crate tests can build
    /// and mutate pools directly; external code uses the accessors/mutators.
    pub(crate) entries: Vec<PooledCredential>,
    /// Session-scoped id of the last selected row (not persisted — see module docs).
    pub(crate) current_id: Option<String>,
}

/// Pool selection strategy for a provider.
///
/// TODO(WP-3.x): config key `credential_pool_strategies` wiring lands in a later WP;
/// until then every provider uses the default strategy.
pub fn get_pool_strategy(_provider: &str) -> &'static str {
    "fill_first"
}

impl CredentialPool {
    /// True when at least one row currently yields a usable key (`runtime_api_key` non-empty).
    pub fn has_credentials(&self) -> bool {
        self.entries.iter().any(|e| !e.runtime_api_key().is_empty())
    }

    /// All rows in priority order.
    pub fn entries(&self) -> &[PooledCredential] {
        &self.entries
    }

    /// The last selected row (session-scoped), if any.
    pub fn current(&self) -> Option<&PooledCredential> {
        self.current_id
            .as_ref()
            .and_then(|id| self.entries.iter().find(|e| e.id == *id))
    }

    /// First eligible row without bumping counters or changing state (model-agnostic).
    pub fn peek(&mut self) -> Option<&PooledCredential> {
        let now = now_epoch();
        self.entries.iter().find(|e| self.is_eligible(e, None, now))
    }

    /// Selects the next credential for `model` (None = model-agnostic), bumps its
    /// request counter and sets it as current. Returns None when every row is benched
    /// or keyless. Strategies: fill_first (default) → first eligible by priority;
    /// round_robin → rotate forward from the current row and persist the new order;
    /// random → deterministic pick via sum(request_counts) % len(eligible);
    /// least_used → minimum request_count among eligible rows.
    pub fn select(&mut self, model: Option<&str>) -> Option<&PooledCredential> {
        let strategy = get_pool_strategy(&self.provider);
        self.select_with_strategy(model, strategy)
    }

    /// Strategy-explicit variant of [`Self::select`] (`"fill_first"`, `"round_robin"`, `"random"`, `"least_used"`).
    pub fn select_with_strategy(
        &mut self,
        model: Option<&str>,
        strategy: &str,
    ) -> Option<&PooledCredential> {
        let now = now_epoch();
        let eligible: Vec<usize> = (0..self.entries.len())
            .filter(|&i| self.is_eligible(&self.entries[i], model, now))
            .collect();
        if eligible.is_empty() {
            return None;
        }

        let idx = match strategy {
            "round_robin" => {
                // Scan forward after `current_id` (wrapping around). When `current_id` is None
                // or at the back of the rotated slice, `start_pos + 1 == 0` picks index 0.
                let n = self.entries.len();
                let start_pos = self
                    .current_id
                    .as_ref()
                    .and_then(|cid| self.entries.iter().position(|e| e.id == *cid))
                    .unwrap_or_else(|| n.saturating_sub(1));
                let mut found = None;
                for step in 1..=n {
                    let cand = (start_pos + step) % n;
                    if eligible.contains(&cand) {
                        found = Some(cand);
                        break;
                    }
                }
                found.unwrap_or(eligible[0])
            }
            "random" => {
                // Deterministic pseudo-random: sum of request_counts modulo the number of
                // eligible rows (documented upstream parity — no RNG dependency).
                let total: u64 = self.entries.iter().map(|e| e.request_count).sum();
                eligible[(total as usize) % eligible.len()]
            }
            "least_used" => eligible
                .iter()
                .copied()
                .min_by_key(|&i| (self.entries[i].request_count, i))
                .unwrap(),
            _ => eligible[0], // fill_first: first eligible by priority
        };

        let id = self.entries[idx].id.clone();
        self.entries[idx].request_count += 1;
        self.current_id = Some(id);

        if strategy == "round_robin" {
            // Persist the rotation: move the chosen row to the back of the queue, renumber
            // priorities so all N>=1 entries rotate without starving index 2+.
            let entry = self.entries.remove(idx);
            self.entries.push(entry);
            for (i, e) in self.entries.iter_mut().enumerate() {
                e.priority = i as i32;
            }
            let _ = self.persist(&[]);
        }

        // The rotation may have moved the row — resolve by id.
        let cid = self.current_id.clone()?;
        self.entries.iter().find(|e| e.id == cid)
    }

    /// Marks the failed credential (by `credential_id`, else by runtime-key hint match) as
    /// dead or exhausted, stores the error details, then selects the next row.
    ///
    /// - Terminal reasons (`TERMINAL_ERROR_REASONS`) → `last_status = "dead"` (never
    ///   selected again until reset).
    /// - Otherwise → `last_status = "exhausted"` with a cooldown: 401 → 300 s, else 3600 s;
    ///   capped to 60 s when it is the only non-dead entry; overridden by the provider
    ///   reset epoch (`last_error_reset_at`) when in the future. The expiry epoch is stored
    ///   in `last_status_at` (see model docs).
    /// - Model given + status 429 → per-model cooldown in `model_cooldowns` instead of a
    ///   global bench (other models stay selectable).
    pub fn mark_exhausted_and_rotate(
        &mut self,
        status_code: i32,
        error_reason: Option<&str>,
        api_key_hint: Option<&str>,
        credential_id: Option<&str>,
        model: Option<&str>,
    ) -> Option<&PooledCredential> {
        let now = now_epoch();

        let idx = if let Some(cid) = credential_id {
            self.entries.iter().position(|e| e.id == cid)
        } else if let Some(hint) = api_key_hint.filter(|h| !h.is_empty()) {
            self.entries
                .iter()
                .position(|e| e.runtime_api_key() == hint)
        } else {
            None
        };

        if let Some(i) = idx {
            let terminal = error_reason.is_some_and(|r| TERMINAL_ERROR_REASONS.contains(&r));
            // Cooldown inputs (shared borrows — must be taken before the &mut below).
            let non_dead = self
                .entries
                .iter()
                .filter(|x| x.last_status.as_deref() != Some("dead"))
                .count();
            let reset_at = self.entries[i].last_error_reset_at;

            {
                let e = &mut self.entries[i];

                // Error details (message mirrors the reason in this WP; richer provider
                // messages arrive with the provider integration).
                e.last_error_code = Some(status_code);
                e.last_error_reason = error_reason.map(str::to_string);
                e.last_error_message =
                    error_reason.map(|r| truncate_chars(r, ERROR_MESSAGE_MAX_CHARS));

                if terminal {
                    e.last_status = Some("dead".to_string());
                    e.last_status_at = Some(now); // mark time (no expiry for dead rows)
                } else if model.is_some() && status_code == 429 {
                    // Rate-limit scoped to the model: per-model cooldown instead of a global bench.
                    let until = Self::cooldown_until(Some(status_code), reset_at, non_dead, now);
                    e.model_cooldowns
                        .get_or_insert_with(HashMap::new)
                        .insert(model.unwrap().to_string(), until);
                } else {
                    let until = Self::cooldown_until(Some(status_code), reset_at, non_dead, now);
                    e.last_status = Some("exhausted".to_string());
                    e.last_status_at = Some(until); // expiry epoch (see model docs)
                }
            }
        }

        // Then select() next.
        self.select(model)
    }

    /// Cooldown end for an exhausted row: base by status code (401 → 300 s, else 3600 s),
    /// capped to 60 s when the row is the only non-dead entry, overridden by the provider
    /// reset epoch (`last_error_reset_at`) when in the future.
    fn cooldown_until(
        code: Option<i32>,
        reset_at: Option<f64>,
        non_dead_count: usize,
        now: f64,
    ) -> f64 {
        let base = if code == Some(401) {
            COOLDOWN_401_SECS
        } else {
            COOLDOWN_DEFAULT_SECS
        };
        let mut until = now + base;
        // Cap when it is the only non-dead entry (avoid total lockout of a single-row pool).
        if non_dead_count <= 1 {
            until = until.min(now + ONLY_ENTRY_CAP_SECS);
        }
        // Provider reset epoch overrides when in the future.
        if let Some(reset) = reset_at.filter(|r| *r > now) {
            until = reset;
        }
        until
    }

    /// Adds a row (priority = current length), persists all rows and returns it.
    pub fn add_entry(&mut self, entry: PooledCredential) -> Result<&PooledCredential> {
        let mut e = entry;
        e.provider = self.provider.clone();
        e.priority = self.entries.len() as i32; // append at the end of the priority list
        self.entries.push(e);
        self.persist(&[])?;
        Ok(self.entries.last().expect("entry was just pushed"))
    }

    /// Removes the 1-based row `index1`, renumbers priorities contiguously and persists
    /// (with the removed id so concurrent-write merges do not resurrect it).
    pub fn remove_index(&mut self, index1: usize) -> Option<PooledCredential> {
        let idx = index1.checked_sub(1)?; // 1-based → 0-based
        if idx >= self.entries.len() {
            return None;
        }
        let removed = self.entries.remove(idx);
        for (i, e) in self.entries.iter_mut().enumerate() {
            e.priority = i as i32;
        }
        let id = removed.id.clone();
        let _ = self.persist(&[id]); // best effort — documented
        Some(removed)
    }

    /// Moves the row with `credential_id` to clamped position `priority` (0..len-1),
    /// renumbers priorities and persists.
    pub fn move_entry(&mut self, credential_id: &str, priority: i32) -> Option<&PooledCredential> {
        if self.entries.is_empty() {
            return None;
        }
        let from = self.entries.iter().position(|e| e.id == credential_id)?;
        let to = priority.clamp(0, (self.entries.len() - 1) as i32) as usize;
        let entry = self.entries.remove(from);
        self.entries.insert(to, entry);
        for (i, e) in self.entries.iter_mut().enumerate() {
            e.priority = i as i32;
        }
        let _ = self.persist(&[]); // best effort — documented
        self.entries.get(to)
    }

    /// Resolves a user target to a row: exact id → unique label (case-insensitive,
    /// ambiguity is an error) → numeric string as 1-based index.
    pub fn resolve_target(
        &self,
        target: &str,
    ) -> std::result::Result<(usize, &PooledCredential), String> {
        if let Some(i) = self.entries.iter().position(|e| e.id == target) {
            return Ok((i, &self.entries[i]));
        }
        let label_matches: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.label.eq_ignore_ascii_case(target))
            .map(|(i, _)| i)
            .collect();
        match label_matches.len() {
            1 => return Ok((label_matches[0], &self.entries[label_matches[0]])),
            n if n > 1 => {
                return Err(format!(
                    "label '{target}' is ambiguous ({n} rows) — use the row id instead"
                ));
            }
            _ => {}
        }
        if let Ok(n) = target.parse::<usize>()
            && n >= 1
            && n <= self.entries.len()
        {
            return Ok((n - 1, &self.entries[n - 1]));
        }
        Err(format!(
            "target '{target}' not found (expected a row id, unique label or 1-based index)"
        ))
    }

    /// Clears status/error/cooldown state of one row and stamps `status_cleared_at`.
    pub fn reset_status(&mut self, credential_id: &str) -> Option<&PooledCredential> {
        let i = self.entries.iter().position(|e| e.id == credential_id)?;
        Self::clear_entry_status(&mut self.entries[i]);
        let _ = self.persist(&[]); // best effort — documented (store-level state is cleared now)
        Some(&self.entries[i])
    }

    /// Clears status/error/cooldown state of ALL rows and returns how many were reset.
    pub fn reset_statuses(&mut self) -> usize {
        for e in &mut self.entries {
            Self::clear_entry_status(e);
        }
        let _ = self.persist(&[]); // best effort — documented
        self.entries.len()
    }

    fn clear_entry_status(e: &mut PooledCredential) {
        e.last_status = None;
        e.last_error_code = None;
        e.last_error_reason = None;
        e.last_error_message = None;
        e.last_error_reset_at = None;
        e.model_cooldowns = None;
        e.status_cleared_at = Some(now_epoch());
    }

    /// Eligibility for selection: needs a usable key; dead rows are never eligible;
    /// exhausted rows are benched until their expiry epoch (`last_status_at`); per-model
    /// cooldowns bench only the affected model.
    fn is_eligible(&self, e: &PooledCredential, model: Option<&str>, now: f64) -> bool {
        if e.runtime_api_key().is_empty() {
            return false;
        }
        match e.last_status.as_deref() {
            Some("dead") => return false,
            Some("exhausted") => {
                // last_status_at holds the expiry epoch for exhausted rows.
                if let Some(until) = e.last_status_at
                    && until > now
                {
                    return false;
                }
            }
            _ => {}
        }
        if let Some(m) = model
            && let Some(until) = e.model_cooldowns.as_ref().and_then(|c| c.get(m)).copied()
            && until > now
        {
            return false;
        }
        true
    }

    /// Persists all rows to the active profile-aware store (convenience boundary).
    fn persist(&self, removed_ids: &[String]) -> Result<()> {
        let path = home::auth_store_path();
        write_credential_pool_at(&path, &self.provider, self.entries.clone(), removed_ids)
            .map(|_| ())
    }
}

// ── Store-level functions (explicit-path variants for testability) ────────────────

/// Merges local pool rows with global-store fallback rows: global rows are used ONLY for
/// providers whose local pool has zero entries. Best effort — a corrupt/unreadable global
/// store never breaks the profile load.
fn merged_pool_rows(
    store: &AuthStore,
    local_path: &Path,
    global_path: Option<&Path>,
) -> HashMap<String, Vec<Value>> {
    let mut rows = store.credential_pool.clone();
    if let Some(gp) = global_path
        && gp != local_path
        && gp.exists()
        && let Ok(gstore) = AuthStore::load(gp)
    {
        for (prov, grows) in &gstore.credential_pool {
            let needs_fallback =
                !rows.contains_key(prov) || rows.get(prov).map(Vec::is_empty).unwrap_or(true);
            if needs_fallback {
                rows.insert(prov.clone(), grows.clone());
            }
        }
    }
    rows
}

/// Reads the whole `credential_pool` map (provider = None) or one provider's rows from the
/// active store, with global fallback merging as in `load_pool`.
pub fn read_credential_pool(provider: Option<&str>) -> Result<Value> {
    let path = home::auth_store_path();
    let global = home::global_root_auth_path();
    read_credential_pool_at(&path, provider, global.as_deref())
}

/// Path-explicit variant of `read_credential_pool`.
pub fn read_credential_pool_at(
    path: &Path,
    provider: Option<&str>,
    global_path: Option<&Path>,
) -> Result<Value> {
    let store = AuthStore::load(path)?;
    let rows = merged_pool_rows(&store, path, global_path);
    match provider {
        Some(p) => Ok(Value::Array(rows.get(p).cloned().unwrap_or_default())),
        None => {
            let mut map = Map::new();
            for (k, v) in &rows {
                map.insert(k.clone(), Value::Array(v.clone()));
            }
            Ok(Value::Object(map))
        }
    }
}

/// Serializes a row and sanitizes it at the boundary (borrowed rows → fingerprint).
fn sanitized_row(e: &PooledCredential, provider: &str) -> Option<Value> {
    let mut v = serde_json::to_value(e).ok()?;
    if let Value::Object(m) = &mut v {
        sanitize_borrowed_credential_payload(m, Some(provider));
    }
    Some(v)
}

/// Writes the pool rows for `provider` to the active store under the advisory lock:
/// every entry is sanitized at the boundary (borrowed rows lose plaintext secrets), disk
/// rows whose id is neither in the payload nor in `removed_ids` are merged back (concurrent
/// adds survive), and the store is saved with a fresh `updated_at`. Returns the merged rows.
pub fn write_credential_pool(
    provider: &str,
    entries: Vec<PooledCredential>,
    removed_ids: &[String],
) -> Result<Vec<PooledCredential>> {
    let path = home::auth_store_path();
    write_credential_pool_at(&path, provider, entries, removed_ids)
}

/// Path-explicit variant of `write_credential_pool`.
pub fn write_credential_pool_at(
    path: &Path,
    provider: &str,
    entries: Vec<PooledCredential>,
    removed_ids: &[String],
) -> Result<Vec<PooledCredential>> {
    let _lock = StoreLock::acquire(path)?; // advisory cross-process lock on <path>.lock

    let mut store = AuthStore::load(path)?;

    // Sanitize EVERY entry at the boundary (no plaintext secrets for borrowed rows).
    let mut payload_rows: Vec<Value> = entries
        .iter()
        .filter_map(|e| sanitized_row(e, provider))
        .collect();

    let payload_ids: HashSet<String> = entries.iter().map(|e| e.id.clone()).collect();
    let removed: HashSet<&str> = removed_ids.iter().map(String::as_str).collect();

    // Merge back disk rows whose id is not in the payload and not removed (concurrent adds survive).
    if let Some(disk_rows) = store.credential_pool.get(provider) {
        for row in disk_rows {
            if let Some(id) = row.get("id").and_then(Value::as_str)
                && !payload_ids.contains(id)
                && !removed.contains(id)
            {
                payload_rows.push(row.clone());
            }
        }
    }

    store
        .credential_pool
        .insert(provider.to_string(), payload_rows.clone());
    store.save(path)?; // stamps updated_at (ISO-8601 UTC)

    Ok(payload_rows
        .iter()
        .filter_map(|v| serde_json::from_value::<PooledCredential>(v.clone()).ok())
        .map(|mut e| {
            e.provider = provider.to_string();
            e
        })
        .collect())
}

/// Suppresses a source for a provider (suppressed rows/sources are skipped on load).
pub fn suppress_credential_source(provider: &str, source: &str) -> Result<()> {
    let path = home::auth_store_path();
    suppress_credential_source_at(&path, provider, source)
}

/// Path-explicit variant of `suppress_credential_source`.
pub fn suppress_credential_source_at(path: &Path, provider: &str, source: &str) -> Result<()> {
    let _lock = StoreLock::acquire(path)?;
    let mut store = AuthStore::load(path)?;
    let list = store
        .suppressed_sources
        .entry(provider.to_string())
        .or_default();
    if !list.iter().any(|s| s == source) {
        list.push(source.to_string());
    }
    store.save(path)
}

/// True when `source` is suppressed for `provider` (read-only; fails open to false).
pub fn is_source_suppressed(provider: &str, source: &str) -> bool {
    let path = home::auth_store_path();
    is_source_suppressed_at(&path, provider, source)
}

/// Path-explicit variant of `is_source_suppressed`.
fn is_source_suppressed_at(path: &Path, provider: &str, source: &str) -> bool {
    AuthStore::load(path)
        .ok()
        .map(|s| {
            s.suppressed_sources
                .get(provider)
                .map(|l| l.iter().any(|x| x == source))
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

/// Removes a suppression; returns true when something was removed.
pub fn unsuppress_credential_source(provider: &str, source: &str) -> Result<bool> {
    let path = home::auth_store_path();
    unsuppress_credential_source_at(&path, provider, source)
}

/// Path-explicit variant of `unsuppress_credential_source`.
pub fn unsuppress_credential_source_at(path: &Path, provider: &str, source: &str) -> Result<bool> {
    let _lock = StoreLock::acquire(path)?;
    let mut store = AuthStore::load(path)?;
    let removed = match store.suppressed_sources.get_mut(provider) {
        Some(list) => {
            let before = list.len();
            list.retain(|s| s != source);
            list.len() < before
        }
        None => false,
    };
    if removed {
        store.save(path)?;
    }
    Ok(removed)
}

/// Persists the "current row" marker for a provider under `providers[provider].pool_current_id`
/// (read by the CLI to mark the current row). Session-scoped selection state is not
/// otherwise persisted in this WP.
pub fn set_pool_current(provider: &str, credential_id: Option<&str>) -> Result<()> {
    let path = home::auth_store_path();
    let _lock = StoreLock::acquire(&path)?;
    let mut store = AuthStore::load(&path)?;
    let entry = store
        .providers
        .entry(provider.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    match credential_id {
        Some(id) => {
            *entry = merge_into_object(entry, "pool_current_id", Value::String(id.to_string()))
        }
        None => {
            if let Value::Object(m) = entry {
                m.remove("pool_current_id");
            }
        }
    }
    store.save(&path)
}

/// Reads the persisted current-row marker for a provider (if any).
pub fn read_pool_current(provider: &str) -> Option<String> {
    let path = home::auth_store_path();
    AuthStore::load(&path).ok().and_then(|s| {
        s.providers
            .get(provider)?
            .get("pool_current_id")
            .and_then(Value::as_str)
            .map(str::to_string)
    })
}

fn merge_into_object(entry: &Value, key: &str, value: Value) -> Value {
    let mut m = match entry {
        Value::Object(m) => m.clone(),
        _ => Map::new(),
    };
    m.insert(key.to_string(), value);
    Value::Object(m)
}

/// Resolves an env-sourced credential: process environment first, then a simple
/// `KEY=VALUE` parser over the optional `.env` file (comments/blank lines skipped,
/// optional `export ` prefix and surrounding quotes stripped).
fn read_env_value(var: &str, env_file: Option<&Path>) -> Option<String> {
    if let Ok(v) = std::env::var(var) {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Some(file) = env_file
        && let Ok(content) = std::fs::read_to_string(file)
    {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let body = line.strip_prefix("export ").unwrap_or(line).trim();
            if let Some((k, v)) = body.split_once('=')
                && k.trim() == var
            {
                let mut val = v.trim();
                // Strip one pair of surrounding quotes (ASCII → safe slicing).
                if val.len() >= 2 {
                    let cs: Vec<char> = val.chars().collect();
                    if (cs.first() == Some(&'"') && cs.last() == Some(&'"'))
                        || (cs.first() == Some(&'\'') && cs.last() == Some(&'\''))
                    {
                        val = &val[1..val.len() - 1];
                    }
                }
                if !val.trim().is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Loads the pool for `provider` from the active profile-aware store: merges global-store
/// fallback rows (profile mode only, providers with zero local entries), seeds a row from
/// the provider's `tokens` sub-map when present, hydrates borrowed `env:` sources, prunes
/// external rows whose source no longer yields a value, normalizes priorities to
/// contiguous 0..n and persists if anything changed.
pub fn load_pool(provider: &str) -> Result<CredentialPool> {
    let path = home::auth_store_path();
    let global = home::global_root_auth_path();
    let env_file = Some(home::state_root().join(".env"));
    load_pool_at(&path, provider, global.as_deref(), env_file.as_deref())
}

/// Path-explicit variant of `load_pool` (no implicit env-root lookups beyond the given
/// `.env` file — used by tests and embedded callers).
pub fn load_pool_at(
    path: &Path,
    provider: &str,
    global_path: Option<&Path>,
    env_file: Option<&Path>,
) -> Result<CredentialPool> {
    let store = AuthStore::load(path)?;
    let rows = merged_pool_rows(&store, path, global_path);
    let suppressed = store
        .suppressed_sources
        .get(provider)
        .cloned()
        .unwrap_or_default();
    // Whether the LOCAL store already had rows for this provider (global-fallback rows must
    // not be persisted into a profile that has none — profiles stay islands unless they act).
    let had_local_rows = store
        .credential_pool
        .get(provider)
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    let mut entries: Vec<PooledCredential> = rows
        .get(provider)
        .map(|v| {
            v.iter()
                .filter_map(|row| serde_json::from_value::<PooledCredential>(row.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    for e in entries.iter_mut() {
        e.provider = provider.to_string();
    }

    // Seed a row from the providers map entry when it carries a tokens sub-map — unless an
    // entry with that source already exists (or the source is suppressed).
    let mut seeded = false;
    let has_device_code = entries.iter().any(|e| e.source == "device_code");
    if !has_device_code
        && !suppressed.iter().any(|s| s == "device_code")
        && let Some(tokens) = store
            .providers
            .get(provider)
            .and_then(|v| v.get("tokens"))
            .and_then(Value::as_object)
    {
        let mut seeded_row = PooledCredential::new(provider);
        seeded_row.source = "device_code".to_string();
        seeded_row.auth_type = "oauth".to_string();
        if let Some(t) = tokens.get("access_token").and_then(Value::as_str) {
            seeded_row.access_token = t.to_string();
        }
        if let Some(rt) = tokens.get("refresh_token").and_then(Value::as_str) {
            seeded_row.refresh_token = Some(rt.to_string());
        }
        entries.push(seeded_row);
        seeded = true;
    }

    // Hydrate borrowed env sources: re-read the variable (process env, then .env file).
    for e in entries.iter_mut() {
        if let Some(var) = e.source.strip_prefix("env:")
            && !var.is_empty()
            && e.access_token.is_empty()
            && !suppressed.contains(&e.source)
            && let Some(v) = read_env_value(var, env_file)
        {
            e.access_token = v;
        }
    }

    // Prune rows whose external (env:) source no longer yields a value — manual/owned rows
    // survive. Record pruned IDs so `write_credential_pool_at` does not resurrect them.
    let mut pruned_env_ids: Vec<String> = Vec::new();
    entries.retain(|e| match e.source.strip_prefix("env:") {
        Some(var) => {
            let keep = !var.is_empty() && read_env_value(var, env_file).is_some();
            if !keep {
                pruned_env_ids.push(e.id.clone());
            }
            keep
        }
        None => true,
    });

    // Normalize priorities to contiguous 0..n, preserving order (stable sort by priority).
    entries.sort_by_key(|e| e.priority);
    for (i, e) in entries.iter_mut().enumerate() {
        e.priority = i as i32;
    }

    // Persist if anything changed vs the LOCAL rows on disk (sanitized comparison — no
    // write churn from in-memory env hydration). Global-fallback-only changes are NOT
    // persisted, keeping profiles isolated.
    let stored_local: Vec<Value> = store
        .credential_pool
        .get(provider)
        .cloned()
        .unwrap_or_default();
    let now_rows: Vec<Value> = entries
        .iter()
        .filter_map(|e| sanitized_row(e, provider))
        .collect();
    if now_rows != stored_local && (had_local_rows || seeded) {
        write_credential_pool_at(path, provider, entries.clone(), &pruned_env_ids)?;
    }

    Ok(CredentialPool {
        provider: provider.to_string(),
        entries,
        current_id: None, // session-scoped — not persisted in this WP
    })
}

// ── Tests ───────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes the (few) tests that mutate RUSTY_HERMES_HOME so their store paths never
    /// race. All other tests in this crate use path-explicit APIs and never read the var.
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hermes_auth_pool_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Points the active store path at a fresh temp dir (call while holding ENV_MUTEX).
    fn isolate_active_store() -> std::path::PathBuf {
        let dir = temp_dir();
        unsafe { std::env::set_var("RUSTY_HERMES_HOME", &dir) };
        dir
    }

    struct EnvGuard;
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe { std::env::remove_var("RUSTY_HERMES_HOME") };
        }
    }

    fn manual_entry(provider: &str, id: &str, token: &str) -> PooledCredential {
        let mut e = PooledCredential::new(provider);
        e.id = id.to_string();
        e.label = format!("label-{id}");
        e.access_token = token.to_string();
        e.source = "manual".to_string();
        e
    }

    #[test]
    fn select_fill_first_skips_exhausted_until_cooldown_expiry() {
        let e1 = manual_entry("p", "aaaaaa", "k1");
        let e2 = manual_entry("p", "bbbbbb", "k2");
        let mut pool = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e1.clone(), e2.clone()],
            current_id: None,
        };

        // Exhaust the first row via runtime-key hint (401 → 300 s cooldown).
        let next_id = pool
            .mark_exhausted_and_rotate(401, None, Some("k1"), None, None)
            .map(|e| e.id.clone());
        assert_eq!(pool.entries()[0].last_status.as_deref(), Some("exhausted"));
        assert!(pool.entries()[0].last_status_at.unwrap() > now_epoch());
        // mark_exhausted_and_rotate selects the next row → second entry.
        assert_eq!(next_id, Some("bbbbbb".to_string()));

        // fill_first: first eligible by priority → second row while first is benched.
        let sel = pool.select(None).unwrap();
        assert_eq!(sel.id, "bbbbbb");

        // After cooldown expiry (last_status_at in the past) the first row is eligible again.
        pool.entries[0].last_status_at = Some(now_epoch() - 10_000.0);
        let sel = pool.select(None).unwrap();
        assert_eq!(sel.id, "aaaaaa");

        // Request counters were bumped for both selections.
        assert_eq!(pool.entries()[0].request_count, 1);
        assert_eq!(pool.entries()[1].request_count, 2);
    }

    #[test]
    fn mark_exhausted_model_scoped_and_terminal_dead() {
        // Part 1: 429 with a model → only that model is benched.
        let e = manual_entry("p", "cccccc", "k3");
        let mut pool = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e.clone()],
            current_id: None,
        };
        pool.mark_exhausted_and_rotate(
            429,
            Some("rate_limited"),
            None,
            Some(&e.id),
            Some("model-a"),
        );

        // No global exhausted status (per-model path).
        assert!(pool.entries()[0].last_status.is_none());
        let cd = pool.entries()[0]
            .model_cooldowns
            .as_ref()
            .expect("per-model cooldown stored");
        assert!(cd.get("model-a").copied().unwrap() > now_epoch());

        // model-a benched, other models still selectable.
        assert!(pool.select(Some("model-a")).is_none());
        let sel = pool.select(Some("model-b")).unwrap();
        assert_eq!(sel.id, "cccccc");

        // Part 2: terminal reason → dead and never selected again.
        let e2 = manual_entry("p", "dddddd", "k4");
        let mut pool2 = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e2.clone()],
            current_id: None,
        };
        pool2.mark_exhausted_and_rotate(401, Some("invalid_grant"), None, Some(&e2.id), None);
        assert_eq!(pool2.entries()[0].last_status.as_deref(), Some("dead"));
        assert!(
            pool2.select(None).is_none(),
            "dead rows must never be selected"
        );

        // Error details were stored (message truncated to 300 chars max).
        let e3 = manual_entry("p", "eeeeee", "k5");
        let mut pool3 = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e3.clone()],
            current_id: None,
        };
        let long_reason = "x".repeat(500);
        pool3.mark_exhausted_and_rotate(401, Some(&long_reason), None, Some(&e3.id), None);
        assert_eq!(pool3.entries()[0].last_error_code, Some(401));
        assert_eq!(
            pool3.entries()[0]
                .last_error_message
                .as_ref()
                .map(|s| s.len()),
            Some(300)
        );
    }

    /// Full CRUD against the active store path — isolated via RUSTY_HERMES_HOME (serialized
    /// with ENV_MUTEX; all other tests use path-explicit APIs and never read this variable).
    #[test]
    fn pool_crud_add_remove_move_resolve() {
        let _env_lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        isolate_active_store(); // sets RUSTY_HERMES_HOME to a fresh temp dir
        let _guard = EnvGuard;

        // Fresh pool.
        let mut pool = load_pool("crudprov").unwrap();
        assert!(pool.entries().is_empty());
        assert!(!pool.has_credentials());

        // Add three rows (add_entry appends with priority = len).
        for label in ["alpha", "beta", "gamma"] {
            let mut e = PooledCredential::new("crudprov");
            e.label = label.to_string();
            e.access_token = format!("key-{label}");
            pool.add_entry(e).unwrap();
        }
        assert_eq!(pool.entries().len(), 3);
        assert!(pool.has_credentials());
        assert_eq!(pool.entries()[0].priority, 0);
        assert_eq!(pool.entries()[1].priority, 1);
        assert_eq!(pool.entries()[2].priority, 2);

        // resolve_target: exact id → unique label (case-insensitive) → 1-based index.
        let first_id = pool.entries()[0].id.clone();
        let (i, e) = pool.resolve_target(&first_id).unwrap();
        assert_eq!(i, 0);
        assert_eq!(e.id, first_id);
        let (_i, e) = pool.resolve_target("Beta").unwrap();
        assert_eq!(e.label, "beta");
        let (_i, e) = pool.resolve_target("3").unwrap();
        assert_eq!(e.label, "gamma");

        // Duplicate labels → ambiguity error.
        for _ in 0..2 {
            let mut dup = PooledCredential::new("crudprov");
            dup.label = "dup".to_string();
            dup.access_token = "k-dup".to_string();
            pool.add_entry(dup).unwrap();
        }
        assert!(pool.resolve_target("dup").is_err());

        // remove_index(2) → removes 1-based row #2 ("beta"); priorities renumber.
        let removed = pool.remove_index(2).unwrap();
        assert_eq!(removed.label, "beta");
        assert_eq!(pool.entries().len(), 4);
        assert_eq!(pool.entries()[0].label, "alpha");
        assert_eq!(pool.entries()[1].label, "gamma");
        assert_eq!(pool.entries()[1].priority, 1);

        // move_entry: last row to the front.
        let last_id = pool.entries().last().unwrap().id.clone();
        let moved = pool.move_entry(&last_id, 0).unwrap();
        assert_eq!(moved.id, last_id);
        assert_eq!(pool.entries()[0].id, last_id);

        // Everything persisted: reload from disk sees the same rows (no "beta").
        let reloaded = load_pool("crudprov").unwrap();
        assert_eq!(reloaded.entries().len(), 4);
        assert!(!reloaded.entries().iter().any(|e| e.label == "beta"));

        // read_credential_pool (convenience, active path) agrees.
        let rows = read_credential_pool(Some("crudprov")).unwrap();
        let arr = rows
            .as_array()
            .expect("single-provider read returns an array");
        assert_eq!(arr.len(), 4);
    }

    #[test]
    fn write_credential_pool_merges_disk_rows_and_honors_removed_ids() {
        let dir = temp_dir();
        let path = dir.join("auth.json");

        // Pre-seed disk row A directly via the store.
        let a = manual_entry("p", "aaaaaa", "ka");
        let mut store = AuthStore::empty();
        store
            .credential_pool
            .insert("p".to_string(), vec![serde_json::to_value(&a).unwrap()]);
        store.save(&path).unwrap();

        // Write payload containing only B → merged result contains both A and B.
        let b = manual_entry("p", "bbbbbb", "kb");
        let merged = write_credential_pool_at(&path, "p", vec![b], &[]).unwrap();
        assert_eq!(merged.len(), 2);
        let ids: HashSet<String> = merged.iter().map(|e| e.id.clone()).collect();
        assert!(ids.contains("aaaaaa"), "disk row A must survive the merge");
        assert!(ids.contains("bbbbbb"));

        // With removed_ids containing A → only B remains.
        let b2 = manual_entry("p", "bbbbbb", "kb");
        let merged2 =
            write_credential_pool_at(&path, "p", vec![b2], &["aaaaaa".to_string()]).unwrap();
        assert_eq!(merged2.len(), 1);
        assert_eq!(merged2[0].id, "bbbbbb");

        // And the store on disk agrees.
        let stored = AuthStore::load(&path).unwrap();
        assert_eq!(stored.credential_pool["p"].len(), 1);
    }

    #[test]
    fn profile_isolation_between_roots() {
        let root1 = temp_dir().join("root1");
        let root2 = temp_dir().join("root2");
        std::fs::create_dir_all(&root1).unwrap();
        std::fs::create_dir_all(&root2).unwrap();
        let path1 = root1.join("auth.json");
        let path2 = root2.join("auth.json");

        // Store a row in root1 only.
        let e = manual_entry("p", "eeeeee", "ke");
        write_credential_pool_at(&path1, "p", vec![e], &[]).unwrap();

        // Invisible from root2 (no global fallback given).
        let value = read_credential_pool_at(&path2, None, None).unwrap();
        assert!(
            value.as_object().map(|o| o.is_empty()).unwrap_or(true),
            "root2 must be empty"
        );
        let pool2 = load_pool_at(&path2, "p", None, None).unwrap();
        assert!(pool2.entries().is_empty());

        // Visible from root1.
        let value1 = read_credential_pool_at(&path1, Some("p"), None).unwrap();
        assert_eq!(value1.as_array().map(|a| a.len()).unwrap_or(0), 1);
    }

    #[test]
    fn borrowed_env_row_never_writes_plaintext() {
        let dir = temp_dir();
        let path = dir.join("auth.json");

        let mut e = PooledCredential::new("p");
        e.id = "fffff1".to_string();
        e.source = "env:TEST_SECRET_VAR".to_string();
        e.access_token = "sk-super-secret-xyz".to_string();
        write_credential_pool_at(&path, "p", vec![e], &[]).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("sk-super-secret-xyz"),
            "plaintext secret must not reach disk"
        );
        assert!(
            raw.contains("sha256:"),
            "fingerprint must be present on disk"
        );
    }

    #[test]
    fn load_pool_seeds_from_provider_tokens_map() {
        let dir = temp_dir();
        let path = dir.join("auth.json");

        // Provider config with a tokens sub-map (as written by OAuth flows).
        let mut store = AuthStore::empty();
        store.providers.insert(
            "nous".to_string(),
            serde_json::json!({
                "tokens": {
                    "access_token": "at-seeded",
                    "refresh_token": "rt-seeded"
                }
            }),
        );
        store.save(&path).unwrap();

        let pool = load_pool_at(&path, "nous", None, None).unwrap();
        assert_eq!(pool.entries().len(), 1);
        let e = &pool.entries()[0];
        assert_eq!(e.source, "device_code");
        assert_eq!(e.auth_type, "oauth");
        assert_eq!(e.access_token, "at-seeded");
        assert_eq!(e.refresh_token.as_deref(), Some("rt-seeded"));

        // Seeding is idempotent: a second load does not duplicate the row.
        let pool2 = load_pool_at(&path, "nous", None, None).unwrap();
        assert_eq!(pool2.entries().len(), 1);
    }

    #[test]
    fn suppress_source_roundtrip_and_hydration_gating() {
        let dir = temp_dir();
        let path = dir.join("auth.json");
        // .env file providing the borrowed variable (simple KEY=VALUE parser).
        std::fs::write(
            dir.join(".env"),
            "UNSET_VAR_FOR_TEST_XYZ=secret-from-file\n",
        )
        .unwrap();

        // A manual row + an env: row.
        let m = manual_entry("p", "111111", "km");
        let mut env_row = PooledCredential::new("p");
        env_row.id = "222222".to_string();
        env_row.source = "env:UNSET_VAR_FOR_TEST_XYZ".to_string();
        write_credential_pool_at(&path, "p", vec![m.clone(), env_row], &[]).unwrap();

        // Load hydrates the env row from the .env file.
        let pool = load_pool_at(&path, "p", None, Some(&dir.join(".env"))).unwrap();
        assert_eq!(pool.entries().len(), 2);
        let hydrated = pool.entries().iter().find(|e| e.id == "222222").unwrap();
        assert_eq!(hydrated.access_token, "secret-from-file");

        // Suppress the env source → row is kept on disk but NOT hydrated (keyless).
        suppress_credential_source_at(&path, "p", "env:UNSET_VAR_FOR_TEST_XYZ").unwrap();
        assert!(is_source_suppressed_at(
            &path,
            "p",
            "env:UNSET_VAR_FOR_TEST_XYZ"
        ));
        let pool = load_pool_at(&path, "p", None, Some(&dir.join(".env"))).unwrap();
        assert_eq!(pool.entries().len(), 2, "suppression must not delete rows");
        let keyless = pool.entries().iter().find(|e| e.id == "222222").unwrap();
        assert_eq!(
            keyless.access_token, "",
            "suppressed source must not be hydrated"
        );

        // Unsuppress roundtrip: true once, false when already absent.
        assert!(unsuppress_credential_source_at(&path, "p", "env:UNSET_VAR_FOR_TEST_XYZ").unwrap());
        assert!(
            !unsuppress_credential_source_at(&path, "p", "env:UNSET_VAR_FOR_TEST_XYZ").unwrap()
        );
        let pool = load_pool_at(&path, "p", None, Some(&dir.join(".env"))).unwrap();
        let rehydrated = pool.entries().iter().find(|e| e.id == "222222").unwrap();
        assert_eq!(rehydrated.access_token, "secret-from-file");

        // Pruning: an env row whose variable yields nothing is dropped on load.
        let mut dead_env_row = PooledCredential::new("p");
        dead_env_row.id = "333333".to_string();
        dead_env_row.source = "env:TOTALLY_UNSET_VAR_XYZ".to_string();
        write_credential_pool_at(&path, "p", vec![m.clone(), dead_env_row], &[]).unwrap();
        let pool = load_pool_at(&path, "p", None, Some(&dir.join(".env"))).unwrap();
        assert!(
            !pool.entries().iter().any(|e| e.id == "333333"),
            "dead env row must be pruned"
        );
    }

    #[test]
    fn global_fallback_merge_only_for_empty_local_pools() {
        let dir = temp_dir();
        let local_path = dir.join("local.json");
        let global_path = dir.join("global.json");

        // Global store has rows for providers "a" and "b".
        let mut gstore = AuthStore::empty();
        gstore.credential_pool.insert(
            "a".to_string(),
            vec![serde_json::to_value(&manual_entry("a", "gggaaa", "ka")).unwrap()],
        );
        gstore.credential_pool.insert(
            "b".to_string(),
            vec![serde_json::to_value(&manual_entry("b", "gggbbb", "kb")).unwrap()],
        );
        gstore.save(&global_path).unwrap();

        // Local store has rows for "a" only.
        let mut lstore = AuthStore::empty();
        lstore.credential_pool.insert(
            "a".to_string(),
            vec![serde_json::to_value(&manual_entry("a", "lllaaa", "ka2")).unwrap()],
        );
        lstore.save(&local_path).unwrap();

        // Merged read: "a" keeps local rows, "b" falls back to global.
        let value = read_credential_pool_at(&local_path, None, Some(&global_path)).unwrap();
        let obj = value.as_object().expect("whole-map read");
        assert_eq!(obj["a"].as_array().map(|a| a.len()).unwrap_or(0), 1);
        assert_eq!(
            obj["a"][0].get("id").and_then(Value::as_str),
            Some("lllaaa"),
            "local rows must win"
        );
        assert_eq!(obj["b"].as_array().map(|a| a.len()).unwrap_or(0), 1);
        assert_eq!(
            obj["b"][0].get("id").and_then(Value::as_str),
            Some("gggbbb")
        );

        // load_pool_at with the same fallback: provider "b" hydrated from global.
        let pool_b = load_pool_at(&local_path, "b", Some(&global_path), None).unwrap();
        assert_eq!(pool_b.entries().len(), 1);
        assert_eq!(pool_b.entries()[0].id, "gggbbb");
    }

    #[test]
    fn reset_status_clears_and_stamps() {
        // reset_* persist to the active store path → isolate it (serialized with ENV_MUTEX).
        let _env_lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        isolate_active_store();
        let _guard = EnvGuard;

        let e = manual_entry("p", "rrrrr1", "kr");
        let mut pool = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e],
            current_id: None,
        };
        // Bench it (single-row pool → capped to 60 s).
        pool.mark_exhausted_and_rotate(429, None, None, Some("rrrrr1"), None);
        assert_eq!(pool.entries()[0].last_status.as_deref(), Some("exhausted"));

        let n = pool.reset_statuses();
        assert_eq!(n, 1);
        assert!(pool.entries()[0].last_status.is_none());
        assert!(pool.entries()[0].model_cooldowns.is_none());
        assert!(pool.entries()[0].status_cleared_at.unwrap() > now_epoch() - 5.0);

        // Eligible again.
        assert!(pool.select(None).is_some());
    }

    #[test]
    fn only_non_dead_entry_is_capped_to_60s() {
        let e = manual_entry("p", "cappp1", "kc");
        let mut pool = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e.clone()],
            current_id: None,
        };
        // Single-row pool + 401 → base 300 s capped to 60 s.
        pool.mark_exhausted_and_rotate(401, None, Some("kc"), None, None);
        let until = pool.entries()[0].last_status_at.unwrap();
        assert!(
            until <= now_epoch() + 61.0,
            "single-row cooldown must be capped to ~60 s"
        );
        assert!(until > now_epoch());

        // With a second (non-dead) row the cap does not apply → full 300 s for 401.
        let e2 = manual_entry("p", "cappp2", "kc2");
        let mut pool2 = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e.clone(), e2],
            current_id: None,
        };
        pool2.mark_exhausted_and_rotate(401, None, Some("kc"), None, None);
        let until2 = pool2.entries()[0].last_status_at.unwrap();
        assert!(
            until2 > now_epoch() + 290.0,
            "two-row pool must get the full 300 s cooldown"
        );
    }

    #[test]
    fn provider_reset_epoch_overrides_cooldown() {
        let mut e = manual_entry("p", "reset1", "kr2");
        e.last_error_reset_at = Some(now_epoch() + 999.0); // provider says: retry in ~16 min
        let mut pool = CredentialPool {
            provider: "p".to_string(),
            entries: vec![e],
            current_id: None,
        };
        pool.mark_exhausted_and_rotate(429, None, None, Some("reset1"), None);
        // Single-row cap (60 s) is overridden by the in-future reset epoch.
        let until = pool.entries()[0].last_status_at.unwrap();
        assert!(
            until > now_epoch() + 900.0,
            "reset epoch must override the cooldown"
        );
    }

    #[test]
    fn get_pool_strategy_defaults_to_fill_first() {
        assert_eq!(get_pool_strategy("anthropic"), "fill_first");
        assert_eq!(get_pool_strategy("nous"), "fill_first");
    }

    #[test]
    fn round_robin_random_and_least_used_strategies_work_without_starvation() {
        let _env_lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        isolate_active_store();
        let _guard = EnvGuard;

        let mut e1 = manual_entry("p_rr", "id1", "k1");
        e1.priority = 0;
        let mut e2 = manual_entry("p_rr", "id2", "k2");
        e2.priority = 1;
        let mut e3 = manual_entry("p_rr", "id3", "k3");
        e3.priority = 2;
        let mut pool = CredentialPool {
            provider: "p_rr".to_string(),
            entries: vec![e1, e2, e3],
            current_id: None,
        };
        let mut seen = Vec::new();
        for _ in 0..3 {
            seen.push(pool.select_with_strategy(None, "round_robin").unwrap().id.clone());
        }
        assert_eq!(seen, vec!["id1", "id2", "id3"], "all 3 credentials must rotate evenly");
        assert_eq!(pool.select_with_strategy(None, "round_robin").unwrap().id, "id1");

        // Now order after pushing id1 to back is [id2, id3, id1]; set request_counts by ID
        for e in pool.entries.iter_mut() {
            e.request_count = match e.id.as_str() {
                "id1" => 10,
                "id2" => 1,
                _ => 5,
            };
        }
        assert_eq!(pool.select_with_strategy(None, "least_used").unwrap().id, "id2");

        // `random` picks deterministically using sum(request_counts) % len(eligible)
        let r = pool.select_with_strategy(None, "random").unwrap().id.clone();
        assert!(matches!(r.as_str(), "id1" | "id2" | "id3"));
    }

    #[test]
    fn load_pool_at_does_not_resurrect_pruned_env_row_on_disk() {
        let dir = temp_dir();
        let path = dir.join("auth.json");
        let mut dead_env = PooledCredential::new("p_env_prune");
        dead_env.id = "envdead1".to_string();
        dead_env.label = "dead-env".to_string();
        dead_env.source = "env:HERMES_NONEXISTENT_TEST_ENV_KEY_XYZ".to_string();
        dead_env.priority = 0;
        let keep_manual = manual_entry("p_env_prune", "man1", "k_keep");
        write_credential_pool_at(&path, "p_env_prune", vec![dead_env, keep_manual], &[]).unwrap();

        let pool = load_pool_at(&path, "p_env_prune", None, None).unwrap();
        assert_eq!(pool.entries().len(), 1);
        assert_eq!(pool.entries()[0].id, "man1");

        // Reload raw auth.json -> pruned env row must be gone on disk too (no resurrection).
        let store = AuthStore::load(&path).unwrap();
        let disk_rows = store.credential_pool.get("p_env_prune").unwrap();
        assert_eq!(disk_rows.len(), 1);
        assert_eq!(disk_rows[0]["id"], "man1");
    }
}
