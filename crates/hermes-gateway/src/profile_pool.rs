//! Stufe 3: Multi-Profile-Runtime-Pool (`ProfileRuntimePool`).
//!
//! Kapselt pro Profil eine eigene `StateDb`, einen eigenen `AgentLoop` sowie einen eigenen
//! `CronScheduler`, sodass mehrere HTTP-, WebSocket-, TUI- und Cron-Clients gleichzeitig
//! gegen verschiedene Profile arbeiten können, ohne den globalen Serverzustand umzuschalten.

use anyhow::Result;
use axum::http::{HeaderMap, Uri};
use hermes_agent::AgentLoop;
use hermes_state::StateDb;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::bots_and_cron::CronScheduler;

#[derive(Clone)]
pub struct ProfileRuntime {
    pub name: String,
    pub db: Arc<StateDb>,
    pub agent: Arc<AgentLoop>,
    pub cron_scheduler: Arc<CronScheduler>,
}

#[derive(Default)]
pub struct ProfileRuntimePool {
    runtimes: RwLock<HashMap<String, Arc<ProfileRuntime>>>,
}

impl ProfileRuntimePool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Normalisiert Profilnamen: `""` / `"current"` / `"default"` -> `"default"`.
    pub fn canonical_name(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("default")
            || trimmed.eq_ignore_ascii_case("current")
        {
            "default".to_string()
        } else {
            StateDb::sanitize_profile_name(trimmed)
        }
    }

    /// Registriert eine bereits geöffnete Runtime (z. B. beim Serverstart oder in In-Memory-Tests).
    pub fn seed(
        &self,
        name: &str,
        db: Arc<StateDb>,
        agent: Arc<AgentLoop>,
        cron_scheduler: Arc<CronScheduler>,
    ) -> Arc<ProfileRuntime> {
        let key = Self::canonical_name(name);
        let rt = Arc::new(ProfileRuntime {
            name: key.clone(),
            db,
            agent,
            cron_scheduler,
        });
        let mut map = self.runtimes.write().unwrap_or_else(|e| e.into_inner());
        map.insert(key, Arc::clone(&rt));
        rt
    }

    /// Liefert die gecachte Runtime für `raw_name` oder öffnet sie lazy von Platte.
    pub fn get_or_open(&self, raw_name: &str) -> Result<Arc<ProfileRuntime>> {
        let key = Self::canonical_name(raw_name);
        {
            let map = self.runtimes.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&key) {
                return Ok(Arc::clone(existing));
            }
        }
        let db_path = if key == "default" {
            StateDb::default_db_path()
        } else {
            StateDb::profile_db_path(&key)
        };
        let db = Arc::new(StateDb::open_for_profile(&key, &db_path)?);
        let _ = db.recover_orphaned_running_delegations();
        let _ = db.recover_orphaned_runs();
        let agent = Arc::new(AgentLoop::new(Arc::clone(&db)));
        let cron_scheduler = Arc::new(CronScheduler::with_persistence(Arc::clone(&db)));
        let rt = Arc::new(ProfileRuntime {
            name: key.clone(),
            db,
            agent,
            cron_scheduler,
        });
        let mut map = self.runtimes.write().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(key).or_insert_with(|| rt);
        Ok(Arc::clone(entry))
    }

    /// True if `raw_name` refers to an existing profile (already open in memory or persisted on disk).
    /// Unlike `get_or_open`, this never creates anything.
    pub fn exists(&self, raw_name: &str) -> bool {
        let key = Self::canonical_name(raw_name);
        if key == "default" {
            return true;
        }
        {
            let map = self.runtimes.read().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(&key) {
                return true;
            }
        }
        StateDb::profile_db_path(&key).exists()
    }

    /// Alle bereits im Speicher befindlichen Profile-Runtimes (inkl. Default).
    pub fn list_loaded(&self) -> Vec<Arc<ProfileRuntime>> {
        self.runtimes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }
}

/// Extrahiert das gewünschte Profil aus HTTP-Header (`X-Hermes-Profile`) oder Query (`?profile=...`).
/// Liefert `None`, wenn kein explizites Profil (oder nur `"current"`) angegeben wurde.
pub fn extract_requested_profile(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(val) = headers
        .get("x-hermes-profile")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("current"))
    {
        return Some(val.to_string());
    }
    uri.query().and_then(|q| {
        q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if k == "profile" {
                let decoded = v.trim();
                if !decoded.is_empty() && !decoded.eq_ignore_ascii_case("current") {
                    return Some(decoded.to_string());
                }
            }
            None
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, Request};

    #[test]
    fn extract_prefers_header_then_query_and_skips_current() {
        let mut req = Request::builder()
            .uri("/api/sessions?profile=work")
            .body(())
            .unwrap();
        assert_eq!(
            extract_requested_profile(req.headers(), req.uri()).as_deref(),
            Some("work")
        );

        req.headers_mut()
            .insert("x-hermes-profile", HeaderValue::from_static("alpha"));
        assert_eq!(
            extract_requested_profile(req.headers(), req.uri()).as_deref(),
            Some("alpha")
        );

        let cur = Request::builder()
            .uri("/api/sessions?profile=current")
            .body(())
            .unwrap();
        assert_eq!(extract_requested_profile(cur.headers(), cur.uri()), None);
    }

    #[test]
    fn pool_seeds_and_reuses_same_profile_instance() {
        let pool = ProfileRuntimePool::new();
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let agent = Arc::new(AgentLoop::new(db.clone()));
        let cron = Arc::new(CronScheduler::new());
        let rt1 = pool.seed("default", db, agent, cron);
        let rt2 = pool.get_or_open("CURRENT").unwrap();
        assert!(Arc::ptr_eq(&rt1, &rt2));
    }
}
