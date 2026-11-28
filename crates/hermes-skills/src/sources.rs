//! Pluggable source adapters for the Skills Hub.
//!
//! Each adapter implements `SourceAdapter` — a trait with search/list/resolve methods.
//! Built-in adapters: GitHub, ClawHub, LobeHub, BrowseSh, WellKnown, Url.
//! Tests use an in-process axum mock server to verify HTTP-based adapters.

use crate::types::*;
use anyhow::{Context, Result};
use percent_encoding::utf8_percent_encode;
use std::collections::HashMap;
use tracing::debug;

const ENCODER: &percent_encoding::AsciiSet = percent_encoding::NON_ALPHANUMERIC;

// ─────────────── Source adapter trait ───────────────

/// Trait that every pluggable source adapter must implement.
/// Mirrors upstream `create_source_router()`'s per-source objects.
#[async_trait::async_trait]
pub trait SourceAdapter: Send + Sync {
    /// Returns the unique source identifier (e.g. "github", "clawhub").
    fn source_id(&self) -> &str;

    /// Returns a human-readable label for this source.
    fn label(&self) -> &str;

    /// Search skills across this source with the given query.
    async fn search(&self, query: &str, limit: usize) -> Result<Vec<SkillMeta>>;

    /// List all skills from this source (used for official catalog).
    async fn list_all(&self) -> Result<Vec<SkillMeta>>;

    /// Resolve a skill by identifier and return its bundle (files + metadata).
    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>>;
}

/// Returns true if the source is one of the API-backed sources that can be
/// subsumed by a working hermes-index (progressive per-source fan-out).
pub fn is_api_source(source_id: &str) -> bool {
    matches!(
        source_id,
        "github" | "skills-sh" | "clawhub" | "lobehub" | "well-known"
    )
}

// ─────────────── Mock adapter (for tests) ───────────────

/// A mock source adapter that returns deterministic data for testing.
pub struct MockSourceAdapter {
    id: String,
    label: String,
    skills: Vec<SkillMeta>,
    bundles: HashMap<String, SkillBundle>,
}

impl MockSourceAdapter {
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        let id = id.into();
        let label = label.into();
        let mut skills = Vec::new();
        let mut bundles = HashMap::new();

        // Seed with deterministic test skills.
        for (name, desc) in [
            ("test-skill-alpha", "Alpha skill for testing"),
            ("test-skill-beta", "Beta skill for testing"),
            ("test-skill-gamma", "Gamma skill for testing"),
        ] {
            let name_str = name.to_string();
            let desc_str = desc.to_string();
            let meta = SkillMeta {
                name: name_str.clone(),
                description: desc_str.clone(),
                source: id.clone(),
                identifier: Some(format!("{}/{}", id, name)),
                trust_level: Some(TrustLevel::Community),
                repo: None,
                tags: vec![],
            };
            let meta_id = meta.identifier.clone().unwrap();
            skills.push(meta);

            let bundle = SkillBundle {
                name: name_str.clone(),
                description: Some(desc_str.clone()),
                source: Some(id.clone()),
                identifier: Some(format!("{}/{}", id, name)),
                files: [("SKILL.md".to_string(), format!("# {}\n\n{}\n", name, desc))]
                    .into_iter()
                    .collect(),
            };
            bundles.insert(meta_id, bundle);
        }

        Self {
            id,
            label,
            skills,
            bundles,
        }
    }
}

#[async_trait::async_trait]
impl SourceAdapter for MockSourceAdapter {
    fn source_id(&self) -> &str {
        &self.id
    }

    fn label(&self) -> &str {
        &self.label
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<SkillMeta>> {
        let q = query.to_lowercase();
        let results: Vec<SkillMeta> = self
            .skills
            .iter()
            .filter(|s| {
                s.name.to_lowercase().contains(&q) || s.description.to_lowercase().contains(&q)
            })
            .cloned()
            .collect();

        let capped = if limit == 0 { results.len() } else { limit };
        Ok(results.into_iter().take(capped).collect())
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        Ok(self.skills.clone())
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        if let Some(bundle) = self.bundles.get(identifier) {
            let meta = self
                .skills
                .iter()
                .find(|s| s.identifier.as_deref() == Some(identifier))
                .cloned();
            return Ok(meta.map(|m| (m, bundle.clone())));
        }
        Ok(None)
    }
}

// ─────────────── Source registry ───────────────

/// Manages a collection of source adapters.
pub struct SourceRegistry {
    pub sources: Vec<Box<dyn SourceAdapter>>,
}

impl Default for SourceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SourceRegistry {
    pub fn new() -> Self {
        Self {
            sources: Vec::new(),
        }
    }

    /// Register a source adapter.
    pub fn register(&mut self, adapter: Box<dyn SourceAdapter>) {
        debug!(source_id = %adapter.source_id(), "registered source adapter");
        self.sources.push(adapter);
    }

    /// Get all registered sources (for the /sources endpoint).
    pub fn list_sources(&self) -> Vec<SourceEntry> {
        self.sources
            .iter()
            .map(|s| SourceEntry {
                id: s.source_id().to_string(),
                label: s.label().to_string(),
                rate_limited: None,
                available: Some(true),
                searchable: !is_api_source(s.source_id()),
            })
            .collect()
    }

    /// Search across all sources.
    pub async fn search_all(&self, query: &str, limit: usize) -> Result<SearchResponse> {
        let mut all_results = Vec::new();
        let mut source_counts = HashMap::new();
        let mut timed_out = Vec::new();

        for source in &self.sources {
            match source.search(query, limit).await {
                Ok(results) => {
                    if !results.is_empty() {
                        all_results.extend(results);
                        *source_counts
                            .entry(source.source_id().to_string())
                            .or_insert(0) += 1;
                    }
                }
                Err(e) => {
                    debug!(source = %source.source_id(), error = %e, "search failed");
                    timed_out.push(source.source_id().to_string());
                }
            }
        }

        // Dedupe by identifier, preferring higher trust.
        let rank = |t: &TrustLevel| match t {
            TrustLevel::Builtin => 2,
            TrustLevel::Trusted => 1,
            TrustLevel::Community => 0,
        };
        let mut seen: HashMap<String, SkillMeta> = HashMap::new();
        for r in all_results.drain(..) {
            if let Some(ref ident) = r.identifier {
                let prev = seen.get(ident);
                let r_trust = r.trust_level.as_ref().map(rank).unwrap_or(0);
                match prev {
                    None => {
                        seen.insert(ident.clone(), r);
                    }
                    Some(prev_meta) => {
                        let prev_rank = prev_meta.trust_level.as_ref().map(rank).unwrap_or(0);
                        if r_trust > prev_rank {
                            seen.insert(ident.clone(), r);
                        }
                    }
                }
            } else {
                // No identifier — keep as-is.
                seen.insert(format!("unidentified-{}", r.name), r);
            }
        }

        let deduped: Vec<SkillMeta> = seen.into_values().collect();
        Ok(SearchResponse {
            results: deduped,
            source_counts,
            timed_out,
        })
    }

    /// Resolve a skill by identifier from any registered source.
    pub async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        for source in &self.sources {
            match source.resolve(identifier).await {
                Ok(Some(result)) => return Ok(Some(result)),
                Ok(None) => continue,
                Err(e) => {
                    debug!(source = %source.source_id(), error = %e, "resolve failed");
                }
            }
        }
        Ok(None)
    }

    /// List all skills from a specific source (for official catalog).
    pub async fn list_from_source(&self, source_id: &str) -> Result<Vec<SkillMeta>> {
        for source in &self.sources {
            if source.source_id() == source_id {
                return source.list_all().await;
            }
        }
        anyhow::bail!("source '{}' not found", source_id);
    }
}

// ─────────────── Mock HTTP adapter (for testing against real HTTP) ───────────────

/// An adapter that talks to a mock server via HTTP. Used in integration tests.
pub struct HttpSourceAdapter {
    id: String,
    label: String,
    base_url: String,
}

impl HttpSourceAdapter {
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            base_url: base_url.into(),
        }
    }
}

#[async_trait::async_trait]
impl SourceAdapter for HttpSourceAdapter {
    fn source_id(&self) -> &str {
        &self.id
    }

    fn label(&self) -> &str {
        &self.label
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<SkillMeta>> {
        let url = format!(
            "{}/search?q={}&limit={}",
            self.base_url,
            utf8_percent_encode(query, ENCODER),
            limit
        );
        let resp = reqwest::get(&url)
            .await
            .context("HTTP search request failed")?;

        if !resp.status().is_success() {
            anyhow::bail!("search returned {}", resp.status());
        }

        let body: Vec<SkillMeta> = resp.json().await.context("parse search results")?;
        Ok(body)
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        let url = format!("{}/list", self.base_url);
        let resp = reqwest::get(&url)
            .await
            .context("HTTP list request failed")?;

        if !resp.status().is_success() {
            anyhow::bail!("list returned {}", resp.status());
        }

        let body: Vec<SkillMeta> = resp.json().await.context("parse list results")?;
        Ok(body)
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        let url = format!(
            "{}/resolve/{}",
            self.base_url,
            utf8_percent_encode(identifier, ENCODER)
        );
        let resp = reqwest::get(&url)
            .await
            .context("HTTP resolve request failed")?;

        if resp.status() == 404 {
            return Ok(None);
        }

        if !resp.status().is_success() {
            anyhow::bail!("resolve returned {}", resp.status());
        }

        let body: (SkillMeta, SkillBundle) = resp.json().await.context("parse resolve result")?;
        Ok(Some(body))
    }
}

// ── WP-7.1b: Source adapter / registry behavior tests ─────────────────────────────────────────

#[cfg(test)]
mod sources_tests {
    use super::*;

    /// Adapter, der ein festes Skill mit konfigurierbarem Trust-Level liefert (Dedupe-Tests).
    struct DupAdapter {
        id: &'static str,
        trust: TrustLevel,
    }

    #[async_trait::async_trait]
    impl SourceAdapter for DupAdapter {
        fn source_id(&self) -> &str {
            self.id
        }
        fn label(&self) -> &str {
            "dup"
        }
        async fn search(&self, _query: &str, _limit: usize) -> Result<Vec<SkillMeta>> {
            Ok(vec![SkillMeta {
                name: "same-skill".to_string(),
                description: "d".to_string(),
                source: self.id.to_string(),
                identifier: Some("shared/same".to_string()),
                trust_level: Some(self.trust.clone()),
                repo: None,
                tags: vec![],
            }])
        }
        async fn list_all(&self) -> Result<Vec<SkillMeta>> {
            Ok(vec![])
        }
        async fn resolve(&self, _identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
            Ok(None)
        }
    }

    /// Adapter mit fehlerhafter Suche (timed_out-Pfad).
    struct FailAdapter;

    #[async_trait::async_trait]
    impl SourceAdapter for FailAdapter {
        fn source_id(&self) -> &str {
            "fail"
        }
        fn label(&self) -> &str {
            "failing"
        }
        async fn search(&self, _query: &str, _limit: usize) -> Result<Vec<SkillMeta>> {
            Err(anyhow::anyhow!("boom"))
        }
        async fn list_all(&self) -> Result<Vec<SkillMeta>> {
            Ok(vec![])
        }
        async fn resolve(&self, _identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
            Ok(None)
        }
    }

    /// MockSourceAdapter: case-insensitive Search (Name + Description), Limit-Cap (0 = alle).
    #[tokio::test]
    async fn mock_adapter_search_and_resolve() -> Result<()> {
        let adapter = MockSourceAdapter::new("mock", "Mock Source");

        // Case-insensitive, Name- und Description-Match.
        let hits = adapter.search("ALPHA", 0).await?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "test-skill-alpha");

        let all = adapter.search("", 0).await?; // leerer Query matcht alles
        assert_eq!(all.len(), 3, "leerer Query + limit=0 → alle Skills");

        // Limit-Cap.
        let capped = adapter.search("", 2).await?;
        assert_eq!(capped.len(), 2, "limit=2 muss auf 2 kappen");

        // Resolve: bekannter Identifier → Meta + Bundle mit SKILL.md; unbekannt → None.
        let resolved = adapter.resolve("mock/test-skill-beta").await?.expect("bekannter Identifier");
        assert_eq!(resolved.0.name, "test-skill-beta");
        assert!(resolved.1.skill_md().contains("# test-skill-beta"));
        assert!(adapter.resolve("mock/nope").await?.is_none());

        Ok(())
    }

    /// Registry::search_all: Dedupe nach Identifier (höheres Trust-Level gewinnt),
    /// fehlerhafte Sources landen in timed_out, source_counts pro Source.
    #[tokio::test]
    async fn registry_search_dedupe_and_timeouts() -> Result<()> {
        let mut reg = SourceRegistry::new();
        reg.register(Box::new(DupAdapter { id: "dupA", trust: TrustLevel::Community }));
        reg.register(Box::new(DupAdapter { id: "dupB", trust: TrustLevel::Trusted }));
        reg.register(Box::new(FailAdapter));

        let resp = reg.search_all("x", 10).await?;
        assert_eq!(resp.results.len(), 1, "gleicher Identifier muss deduped werden: {resp:?}");
        assert_eq!(
            resp.results[0].trust_level,
            Some(TrustLevel::Trusted),
            "höheres Trust-Level muss gewinnen"
        );
        assert_eq!(resp.source_counts.get("dupA"), Some(&1));
        assert_eq!(resp.source_counts.get("dupB"), Some(&1));
        assert_eq!(resp.timed_out, vec!["fail".to_string()], "fehlgeschlagene Source wird gemeldet");

        Ok(())
    }

    /// Registry::list_sources: searchable = !is_api_source(id); available = true.
    #[test]
    fn registry_list_sources_flags() {
        let mut reg = SourceRegistry::new();
        reg.register(Box::new(MockSourceAdapter::new("mock", "Mock")));
        reg.register(Box::new(DupAdapter { id: "github", trust: TrustLevel::Builtin }));

        let sources = reg.list_sources();
        assert_eq!(sources.len(), 2);
        for s in &sources {
            assert_eq!(s.available, Some(true));
        }
        let github = sources.iter().find(|s| s.id == "github").expect("github-Source");
        assert!(!github.searchable, "API-Sources sind nicht direkt searchable");
        let mock = sources.iter().find(|s| s.id == "mock").expect("mock-Source");
        assert!(mock.searchable);
    }

    /// is_api_source: exakt die API-gestützten Source-IDs.
    #[test]
    fn is_api_source_classification() {
        for id in ["github", "skills-sh", "clawhub", "lobehub", "well-known"] {
            assert!(is_api_source(id), "{id} muss eine API-Source sein");
        }
        for id in ["url", "browse-sh", "custom-source"] {
            assert!(!is_api_source(id), "{id} ist keine API-Source");
        }
    }

    /// Registry::resolve + list_from_source: Resolve findet das Skill über alle Sources;
    /// unbekannte Source-ID → Fehler.
    #[tokio::test]
    async fn registry_resolve_and_list_from_source() -> Result<()> {
        let mut reg = SourceRegistry::new();
        reg.register(Box::new(MockSourceAdapter::new("mock", "Mock")));

        let resolved = reg.resolve("mock/test-skill-gamma").await?.expect("resolve über Registry");
        assert_eq!(resolved.0.name, "test-skill-gamma");
        assert!(reg.resolve("mock/unknown").await?.is_none());

        let skills = reg.list_from_source("mock").await?;
        assert_eq!(skills.len(), 3);

        let err = reg.list_from_source("nope").await.unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");

        Ok(())
    }
}
