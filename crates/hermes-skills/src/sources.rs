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
const PATH_SEG_ENCODER: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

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

fn is_ssrf_or_metadata_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o == [169, 254, 169, 254]
                || v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                || o[0] >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_ssrf_or_metadata_ip(std::net::IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                || (seg[0] == 0x0064 && seg[1] == 0xff9b)
                || v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
        }
    }
}

pub(crate) fn validate_http_source_url(raw_url: &str) -> Result<reqwest::Url> {
    let trimmed = raw_url.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .with_context(|| format!("Ungültige URL '{raw_url}'"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!(
            "URL-Scheme '{}' ist nicht erlaubt (nur http/https): {}",
            parsed.scheme(),
            raw_url
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!(
            "URL mit eingebetteten Zugangsdaten (@-Authority) aus SSRF-Gründen blockiert: {}",
            raw_url
        );
    }
    let Some(host_raw) = parsed.host_str() else {
        anyhow::bail!("URL ohne Host abgelehnt: {raw_url}");
    };
    let host = host_raw
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        anyhow::bail!("URL ohne Host abgelehnt: {raw_url}");
    }
    if matches!(
        host.as_str(),
        "metadata" | "metadata.goog" | "metadata.google.internal" | "instance-data"
    ) {
        anyhow::bail!("Cloud-Metadata-Zugriff blockiert: {raw_url}");
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host == "local"
        || host.ends_with(".local")
    {
        anyhow::bail!("Lokaler Hostname blockiert (SSRF-Schutz): {raw_url}");
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && is_ssrf_or_metadata_ip(ip)
    {
        anyhow::bail!("Private/Loopback/Metadata-IP blockiert (SSRF-Schutz): {raw_url}");
    }
    Ok(parsed)
}

pub(crate) fn check_content_length_cap(content_length: Option<u64>, max_bytes: usize) -> Result<()> {
    if let Some(len) = content_length
        && len > max_bytes as u64
    {
        anyhow::bail!("HTTP response exceeds {max_bytes} byte safety limit ({len} bytes)");
    }
    Ok(())
}

/// An adapter that talks to a remote source via HTTP (SSRF-validated).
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

    fn http_client() -> Result<reqwest::Client> {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!(
                "rainbow-hermes-skills-hub/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .context("build HttpSourceAdapter client")
    }

    async fn send_guarded_get_with_policy(
        url: &str,
        allow_loopback_for_tests: bool,
    ) -> Result<reqwest::Response> {
        let mut parsed = if allow_loopback_for_tests {
            let trimmed = url.trim();
            let p = reqwest::Url::parse(trimmed)
                .with_context(|| format!("Ungültige URL '{url}'"))?;
            if !matches!(p.scheme(), "http" | "https") {
                anyhow::bail!("URL-Scheme '{}' ist nicht erlaubt: {url}", p.scheme());
            }
            if !p.username().is_empty() || p.password().is_some() {
                anyhow::bail!("URL mit eingebetteten Zugangsdaten blockiert: {url}");
            }
            let host = p
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("URL ohne Host abgelehnt: {url}"))?
                .trim()
                .trim_matches(['[', ']']);
            if let Ok(ip) = host.parse::<std::net::IpAddr>()
                && ip.is_loopback()
            {
                p
            } else {
                validate_http_source_url(url)?
            }
        } else {
            validate_http_source_url(url)?
        };
        let host_raw = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("URL ohne Host"))?
            .to_string();
        let host = host_raw
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let client = if host.parse::<std::net::IpAddr>().is_err() {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .with_context(|| format!("DNS-Auflösung fehlgeschlagen für '{host}'"))?
                .collect();
            if addrs.is_empty() {
                anyhow::bail!("DNS-Auflösung lieferte keine Adressen für '{host}'");
            }
            for addr in &addrs {
                if is_ssrf_or_metadata_ip(addr.ip()) {
                    anyhow::bail!(
                        "DNS-Rebinding/SSRF-Ziel blockiert für '{host}': {}",
                        addr.ip()
                    );
                }
            }
            if host_raw.ends_with('.') {
                let _ = parsed.set_host(Some(&host));
            }
            let mut b = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!(
                    "rainbow-hermes-skills-hub/",
                    env!("CARGO_PKG_VERSION")
                ));
            b = if addrs.len() == 1 {
                b.resolve(&host, addrs[0])
            } else {
                b.resolve_to_addrs(&host, &addrs)
            };
            b.build().context("build HttpSourceAdapter client")?
        } else {
            Self::http_client()?
        };
        client
            .get(parsed)
            .send()
            .await
            .context("HTTP source request failed")
    }

    pub(crate) async fn send_guarded_get(url: &str) -> Result<reqwest::Response> {
        Self::send_guarded_get_with_policy(url, false).await
    }

    pub(crate) async fn read_limited_bytes(
        resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        check_content_length_cap(resp.content_length(), max_bytes)?;
        let mut resp = resp;
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.context("read HTTP chunk")? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                anyhow::bail!("HTTP response exceeded {max_bytes} byte safety limit");
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    pub(crate) async fn guarded_http_get_bytes(
        url: &str,
        max_bytes: usize,
    ) -> Result<(reqwest::StatusCode, Vec<u8>)> {
        Self::guarded_http_get_bytes_with_policy(url, max_bytes, false).await
    }

    async fn guarded_http_get_bytes_with_policy(
        url: &str,
        max_bytes: usize,
        allow_loopback_for_tests: bool,
    ) -> Result<(reqwest::StatusCode, Vec<u8>)> {
        let resp = Self::send_guarded_get_with_policy(url, allow_loopback_for_tests).await?;
        let status = resp.status();
        if status.is_redirection() {
            anyhow::bail!("HTTP redirect rejected by SSRF guard ({status})");
        }
        if !status.is_success() {
            return Ok((status, Vec::new()));
        }
        let bytes = Self::read_limited_bytes(resp, max_bytes).await?;
        Ok((status, bytes))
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
            self.base_url.trim_end_matches('/'),
            utf8_percent_encode(query, ENCODER),
            limit
        );
        let resp = Self::send_guarded_get(&url).await?;

        if !resp.status().is_success() {
            anyhow::bail!("search returned {}", resp.status());
        }

        let bytes = Self::read_limited_bytes(resp, 4 * 1024 * 1024).await?;
        let body: Vec<SkillMeta> = serde_json::from_slice(&bytes).context("parse search results")?;
        Ok(body)
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        let url = format!("{}/list", self.base_url.trim_end_matches('/'));
        let resp = Self::send_guarded_get(&url).await?;

        if !resp.status().is_success() {
            anyhow::bail!("list returned {}", resp.status());
        }

        let bytes = Self::read_limited_bytes(resp, 4 * 1024 * 1024).await?;
        let body: Vec<SkillMeta> = serde_json::from_slice(&bytes).context("parse list results")?;
        Ok(body)
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        let url = format!(
            "{}/resolve/{}",
            self.base_url.trim_end_matches('/'),
            utf8_percent_encode(identifier, ENCODER)
        );
        let resp = Self::send_guarded_get(&url).await?;

        if resp.status() == 404 {
            return Ok(None);
        }

        if !resp.status().is_success() {
            anyhow::bail!("resolve returned {}", resp.status());
        }

        let bytes = Self::read_limited_bytes(resp, 10 * 1024 * 1024).await?;
        let body: (SkillMeta, SkillBundle) =
            serde_json::from_slice(&bytes).context("parse resolve result")?;
        Ok(Some(body))
    }
}

// ─────────────── Real Skills Hub Registry Adapters ───────────────

pub const DEFAULT_GITHUB_TAP_REPOS: &[&str] = &[
    "NousResearch/hermes-agent",
    "openai/skills",
    "anthropics/skills",
    "huggingface/skills",
];

fn shared_hub_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .user_agent(concat!(
            "rainbow-hermes-skills-hub/",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .context("build skills hub HTTP client")
}

/// Extracts `name`, `description`, and `tags` from `SKILL.md` YAML frontmatter or markdown heading.
pub fn parse_skill_frontmatter(md: &str, fallback_name: &str) -> (String, String, Vec<String>) {
    let mut name = fallback_name.to_string();
    let mut desc = String::new();
    let mut tags = Vec::new();
    let trimmed = md.trim_start();
    if let Some(after_open) = trimmed.strip_prefix("---") {
        let rest = after_open.trim_start_matches(['\r', '\n']);
        if let Some(end) = rest.find("\n---") {
            for line in rest[..end].lines() {
                let l = line.trim();
                if let Some((k, v)) = l.split_once(':') {
                    let key = k.trim();
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    match key {
                        "name" if !val.is_empty() => name = val.to_string(),
                        "description" if !val.is_empty() => desc = val.to_string(),
                        "tags" if val.starts_with('[') && val.ends_with(']') => {
                            tags = val[1..val.len() - 1]
                                .split(',')
                                .map(|t| t.trim().trim_matches('"').trim_matches('\'').to_string())
                                .filter(|t| !t.is_empty())
                                .collect();
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if desc.is_empty() {
        for line in md.lines() {
            let t = line.trim();
            if t.is_empty() || t == "---" || t.starts_with('#') {
                continue;
            }
            desc = t.chars().take(160).collect();
            break;
        }
    }
    (name, desc, tags)
}

fn trust_for_repo(repo: &str) -> TrustLevel {
    if crate::guard::TRUSTED_REPOS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(repo))
        || repo.eq_ignore_ascii_case("NousResearch/hermes-agent")
    {
        TrustLevel::Trusted
    } else {
        TrustLevel::Community
    }
}

/// Official / configured GitHub tap adapter (`GitHub REST Git Trees API` + `raw.githubusercontent.com`).
pub struct GitHubTapAdapter {
    pub id: String,
    pub label: String,
    pub repos: Vec<String>,
    pub api_base: String,
    pub raw_base: String,
    pub branch: String,
    pub token: Option<String>,
}

impl GitHubTapAdapter {
    pub fn new(repos: Vec<String>) -> Self {
        Self {
            id: "github".to_string(),
            label: "GitHub Official & Taps".to_string(),
            repos: if repos.is_empty() {
                DEFAULT_GITHUB_TAP_REPOS.iter().map(|s| s.to_string()).collect()
            } else {
                repos
            },
            api_base: "https://api.github.com".to_string(),
            raw_base: "https://raw.githubusercontent.com".to_string(),
            branch: "main".to_string(),
            token: std::env::var("GITHUB_TOKEN").ok().filter(|s| !s.trim().is_empty()),
        }
    }

    pub fn with_endpoints(
        mut self,
        api_base: impl Into<String>,
        raw_base: impl Into<String>,
    ) -> Self {
        self.api_base = api_base.into().trim_end_matches('/').to_string();
        self.raw_base = raw_base.into().trim_end_matches('/').to_string();
        self
    }

    async fn fetch_repo_tree(&self, repo: &str) -> Result<Vec<String>> {
        let client = shared_hub_client()?;
        let url = format!(
            "{}/repos/{}/git/trees/{}?recursive=1",
            self.api_base, repo, self.branch
        );
        let mut req = client.get(&url).header("Accept", "application/vnd.github+json");
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("GitHub tree API returned {} for {}", resp.status(), repo);
        }
        let val: serde_json::Value = resp.json().await?;
        let mut paths = Vec::new();
        if let Some(arr) = val["tree"].as_array() {
            for item in arr {
                if item["type"].as_str() == Some("blob")
                    && let Some(p) = item["path"].as_str()
                {
                    paths.push(p.to_string());
                }
            }
        }
        Ok(paths)
    }

    fn skill_entries_from_paths(repo: &str, paths: &[String]) -> Vec<SkillMeta> {
        let trust = trust_for_repo(repo);
        let mut out = Vec::new();
        for p in paths {
            let norm = p.replace('\\', "/");
            if let Some(dir) = norm.strip_suffix("/SKILL.md") {
                let name = dir.rsplit('/').next().unwrap_or(dir).to_string();
                if name.is_empty() {
                    continue;
                }
                out.push(SkillMeta {
                    name: name.clone(),
                    description: format!("GitHub skill from {repo} ({dir})"),
                    source: "github".to_string(),
                    identifier: Some(format!("github:{repo}/{dir}")),
                    trust_level: Some(trust.clone()),
                    repo: Some(repo.to_string()),
                    tags: vec![],
                });
            }
        }
        out
    }

    fn parse_identifier(identifier: &str) -> Option<(String, String)> {
        let trimmed = identifier.trim();
        let rest = trimmed
            .strip_prefix("github:")
            .or_else(|| trimmed.strip_prefix("github/"))
            .unwrap_or(trimmed);
        let mut parts = rest.splitn(3, '/');
        let owner = parts.next()?.trim();
        let repo = parts.next()?.trim();
        let path = parts.next()?.trim().trim_end_matches("/SKILL.md").trim_matches('/');
        if owner.is_empty() || repo.is_empty() || path.is_empty() {
            return None;
        }
        if owner.contains("..") || repo.contains("..") || !crate::guard::is_safe_bundle_rel_path(path) {
            return None;
        }
        Some((format!("{owner}/{repo}"), path.to_string()))
    }
}

#[async_trait::async_trait]
impl SourceAdapter for GitHubTapAdapter {
    fn source_id(&self) -> &str {
        &self.id
    }

    fn label(&self) -> &str {
        &self.label
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<SkillMeta>> {
        let q = query.trim().to_ascii_lowercase();
        let all = self.list_all().await?;
        let filtered: Vec<SkillMeta> = all
            .into_iter()
            .filter(|s| {
                q.is_empty()
                    || s.name.to_ascii_lowercase().contains(&q)
                    || s.description.to_ascii_lowercase().contains(&q)
                    || s.repo
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .collect();
        let capped = if limit == 0 { filtered.len() } else { limit };
        Ok(filtered.into_iter().take(capped).collect())
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        let mut out = Vec::new();
        for repo in &self.repos {
            if let Ok(paths) = self.fetch_repo_tree(repo).await {
                out.extend(Self::skill_entries_from_paths(repo, &paths));
            }
        }
        Ok(out)
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        if identifier.starts_with("http://")
            || identifier.starts_with("https://")
            || identifier.starts_with("skills-sh:")
            || identifier.starts_with("clawhub:")
            || identifier.starts_with("well-known:")
        {
            return Ok(None);
        }
        let Some((repo, skill_dir)) = Self::parse_identifier(identifier) else {
            return Ok(None);
        };
        let client = shared_hub_client()?;
        let tree_paths = self.fetch_repo_tree(&repo).await.unwrap_or_default();
        let prefix = format!("{skill_dir}/");
        let mut candidate_files: Vec<(String, String)> = tree_paths
            .iter()
            .filter_map(|p| {
                let norm = p.replace('\\', "/");
                let rel = norm.strip_prefix(&prefix)?;
                if crate::guard::is_safe_bundle_rel_path(rel) {
                    Some((rel.to_string(), norm))
                } else {
                    None
                }
            })
            .take(32)
            .collect();
        if candidate_files.is_empty() {
            candidate_files.push(("SKILL.md".to_string(), format!("{skill_dir}/SKILL.md")));
        }

        let mut files = HashMap::new();
        for (rel, full_path) in candidate_files {
            let raw_url = format!("{}/{}/{}/{}", self.raw_base, repo, self.branch, full_path);
            let mut req = client.get(&raw_url);
            if let Some(tok) = &self.token {
                req = req.bearer_auth(tok);
            }
            if let Ok(resp) = req.send().await
                && resp.status().is_success()
                && let Ok(text) = resp.text().await
            {
                files.insert(rel, text);
            }
        }

        if !files.contains_key("SKILL.md") {
            return Ok(None);
        }
        let fallback_name = skill_dir.rsplit('/').next().unwrap_or(&skill_dir);
        let (parsed_name, desc, tags) =
            parse_skill_frontmatter(files.get("SKILL.md").map(String::as_str).unwrap_or(""), fallback_name);
        let canonical_id = format!("github:{repo}/{skill_dir}");
        let meta = SkillMeta {
            name: parsed_name.clone(),
            description: desc.clone(),
            source: repo.clone(),
            identifier: Some(canonical_id.clone()),
            trust_level: Some(trust_for_repo(&repo)),
            repo: Some(repo.clone()),
            tags,
        };
        let bundle = SkillBundle {
            name: parsed_name,
            description: Some(desc),
            source: Some(repo),
            identifier: Some(canonical_id),
            files,
        };
        Ok(Some((meta, bundle)))
    }
}

/// `skills.sh` directory registry adapter.
pub struct SkillsShAdapter {
    pub base_url: String,
}

impl Default for SkillsShAdapter {
    fn default() -> Self {
        Self::new("https://skills.sh")
    }
}

impl SkillsShAdapter {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    fn parse_items(&self, val: &serde_json::Value) -> Vec<SkillMeta> {
        let arr = val["skills"]
            .as_array()
            .or_else(|| val["results"].as_array())
            .or_else(|| val.as_array());
        let Some(items) = arr else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|item| {
                let name = item["name"]
                    .as_str()
                    .or_else(|| item["skillId"].as_str())?
                    .trim()
                    .to_string();
                let source_repo = item["topSource"]
                    .as_str()
                    .or_else(|| item["source"].as_str())
                    .or_else(|| item["repo"].as_str())
                    .unwrap_or("skills-sh")
                    .to_string();
                let raw_id = item["id"]
                    .as_str()
                    .or_else(|| item["identifier"].as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("skills-sh:{source_repo}/{name}"));
                let ident = if raw_id.starts_with("skills-sh:") {
                    raw_id
                } else {
                    format!("skills-sh:{raw_id}")
                };
                let desc = item["description"]
                    .as_str()
                    .unwrap_or("Skill listed on skills.sh")
                    .to_string();
                Some(SkillMeta {
                    name,
                    description: desc,
                    source: "skills-sh".to_string(),
                    identifier: Some(ident),
                    trust_level: Some(trust_for_repo(&source_repo)),
                    repo: Some(source_repo),
                    tags: vec![],
                })
            })
            .collect()
    }
}

#[async_trait::async_trait]
impl SourceAdapter for SkillsShAdapter {
    fn source_id(&self) -> &str {
        "skills-sh"
    }

    fn label(&self) -> &str {
        "skills.sh Directory"
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<SkillMeta>> {
        let client = shared_hub_client()?;
        let capped = if limit == 0 { 25 } else { limit };
        let url = format!(
            "{}/api/search?q={}&limit={}",
            self.base_url,
            utf8_percent_encode(query, ENCODER),
            capped
        );
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("skills.sh search returned {}", resp.status());
        }
        let val: serde_json::Value = resp.json().await?;
        Ok(self.parse_items(&val).into_iter().take(capped).collect())
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        let client = shared_hub_client()?;
        let url = format!("{}/api/skills", self.base_url);
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return self.search("", 25).await;
        }
        let val: serde_json::Value = resp.json().await?;
        Ok(self.parse_items(&val))
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        let Some(slug) = identifier
            .strip_prefix("skills-sh:")
            .or_else(|| identifier.strip_prefix("skills-sh/"))
        else {
            return Ok(None);
        };
        let client = shared_hub_client()?;
        let url = format!(
            "{}/api/skills/{}",
            self.base_url,
            slug.trim_start_matches('/')
        );
        let resp = client.get(&url).send().await?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            anyhow::bail!("skills.sh resolve returned {}", resp.status());
        }
        let val: serde_json::Value = resp.json().await?;
        let mut files = HashMap::new();
        if let Some(obj) = val["files"].as_object() {
            for (k, v) in obj {
                if let Some(text) = v.as_str()
                    && crate::guard::is_safe_bundle_rel_path(k)
                {
                    files.insert(k.clone(), text.to_string());
                }
            }
        }
        if !files.contains_key("SKILL.md")
            && let Some(md) = val["skill_md"].as_str().or_else(|| val["content"].as_str())
        {
            files.insert("SKILL.md".to_string(), md.to_string());
        }
        if !files.contains_key("SKILL.md") {
            return Ok(None);
        }
        let fallback = slug.rsplit('/').next().unwrap_or(slug);
        let (name, desc, tags) = parse_skill_frontmatter(
            files.get("SKILL.md").map(String::as_str).unwrap_or(""),
            val["name"].as_str().unwrap_or(fallback),
        );
        let repo = val["repo"].as_str().or_else(|| val["source"].as_str()).map(str::to_string);
        let meta = SkillMeta {
            name: name.clone(),
            description: desc.clone(),
            source: "skills-sh".to_string(),
            identifier: Some(format!("skills-sh:{slug}")),
            trust_level: Some(repo.as_deref().map(trust_for_repo).unwrap_or(TrustLevel::Community)),
            repo,
            tags,
        };
        let bundle = SkillBundle {
            name,
            description: Some(desc),
            source: Some("skills-sh".to_string()),
            identifier: meta.identifier.clone(),
            files,
        };
        Ok(Some((meta, bundle)))
    }
}

/// ClawHub (`clawhub.ai`) registry adapter.
pub struct ClawHubAdapter {
    pub base_url: String,
}

impl Default for ClawHubAdapter {
    fn default() -> Self {
        Self::new("https://clawhub.ai")
    }
}

impl ClawHubAdapter {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    fn parse_items(&self, val: &serde_json::Value) -> Vec<SkillMeta> {
        let arr = val["results"]
            .as_array()
            .or_else(|| val["items"].as_array())
            .or_else(|| val.as_array());
        let Some(items) = arr else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|item| {
                let slug = item["slug"]
                    .as_str()
                    .or_else(|| item["name"].as_str())?
                    .trim()
                    .to_string();
                let name = item["displayName"]
                    .as_str()
                    .or_else(|| item["name"].as_str())
                    .unwrap_or(&slug)
                    .to_string();
                let desc = item["summary"]
                    .as_str()
                    .or_else(|| item["description"].as_str())
                    .unwrap_or("ClawHub community skill")
                    .to_string();
                Some(SkillMeta {
                    name,
                    description: desc,
                    source: "clawhub".to_string(),
                    identifier: Some(format!("clawhub:{slug}")),
                    trust_level: Some(TrustLevel::Community),
                    repo: None,
                    tags: vec![],
                })
            })
            .collect()
    }
}

#[async_trait::async_trait]
impl SourceAdapter for ClawHubAdapter {
    fn source_id(&self) -> &str {
        "clawhub"
    }

    fn label(&self) -> &str {
        "ClawHub"
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<SkillMeta>> {
        let client = shared_hub_client()?;
        let capped = if limit == 0 { 25 } else { limit };
        let url = format!(
            "{}/api/v1/search?q={}&limit={}",
            self.base_url,
            utf8_percent_encode(query, ENCODER),
            capped
        );
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("ClawHub search returned {}", resp.status());
        }
        let val: serde_json::Value = resp.json().await?;
        Ok(self.parse_items(&val).into_iter().take(capped).collect())
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        let client = shared_hub_client()?;
        let url = format!("{}/api/v1/skills", self.base_url);
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return self.search("", 25).await;
        }
        let val: serde_json::Value = resp.json().await?;
        Ok(self.parse_items(&val))
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        let Some(slug) = identifier
            .strip_prefix("clawhub:")
            .or_else(|| identifier.strip_prefix("clawhub/"))
        else {
            return Ok(None);
        };
        let slug = slug.trim().trim_matches('/');
        if !crate::guard::is_safe_bundle_rel_path(slug) {
            return Ok(None);
        }
        let client = shared_hub_client()?;
        let bundle_url = format!(
            "{}/api/v1/skills/{}/bundle",
            self.base_url,
            utf8_percent_encode(slug, PATH_SEG_ENCODER)
        );
        let resp = client.get(&bundle_url).send().await?;
        let mut files = HashMap::new();
        let mut fallback_name = slug.to_string();
        if resp.status().is_success() {
            let val: serde_json::Value = resp.json().await?;
            if let Some(n) = val["name"].as_str() {
                fallback_name = n.to_string();
            }
            if let Some(obj) = val["files"].as_object() {
                for (k, v) in obj {
                    if let Some(t) = v.as_str()
                        && crate::guard::is_safe_bundle_rel_path(k)
                    {
                        files.insert(k.clone(), t.to_string());
                    }
                }
            }
            if !files.contains_key("SKILL.md")
                && let Some(md) = val["skill_md"].as_str().or_else(|| val["content"].as_str())
            {
                files.insert("SKILL.md".to_string(), md.to_string());
            }
        } else if resp.status().as_u16() != 404 {
            // Fallback raw file endpoint
            let file_url = format!(
                "{}/api/v1/skills/{}/file?path=SKILL.md",
                self.base_url,
                utf8_percent_encode(slug, PATH_SEG_ENCODER)
            );
            if let Ok(r2) = client.get(&file_url).send().await
                && r2.status().is_success()
                && let Ok(md) = r2.text().await
            {
                files.insert("SKILL.md".to_string(), md);
            }
        }
        if !files.contains_key("SKILL.md") {
            return Ok(None);
        }
        let (name, desc, tags) = parse_skill_frontmatter(
            files.get("SKILL.md").map(String::as_str).unwrap_or(""),
            &fallback_name,
        );
        let meta = SkillMeta {
            name: name.clone(),
            description: desc.clone(),
            source: "clawhub".to_string(),
            identifier: Some(format!("clawhub:{slug}")),
            trust_level: Some(TrustLevel::Community),
            repo: None,
            tags,
        };
        let bundle = SkillBundle {
            name,
            description: Some(desc),
            source: Some("clawhub".to_string()),
            identifier: meta.identifier.clone(),
            files,
        };
        Ok(Some((meta, bundle)))
    }
}

const WELL_KNOWN_INDEX_MAX_BYTES: usize = 4 * 1024 * 1024;
const SKILL_FILE_MAX_BYTES: usize = 2 * 1024 * 1024;
const WELL_KNOWN_MAX_FILES_PER_SKILL: usize = 64;

/// `.well-known/skills/index.json` source adapter.
#[derive(Default)]
pub struct WellKnownSourceAdapter {
    pub origin_base: Option<String>,
    #[cfg(test)]
    allow_loopback_for_tests: bool,
}

impl WellKnownSourceAdapter {
    pub fn new(origin_base: Option<String>) -> Self {
        Self {
            origin_base: origin_base.map(|s| s.trim_end_matches('/').to_string()),
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn allow_loopback_for_tests(mut self) -> Self {
        self.allow_loopback_for_tests = true;
        self
    }

    fn loopback_allowed(&self) -> bool {
        #[cfg(test)]
        {
            self.allow_loopback_for_tests
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    async fn fetch_index(&self, base: &str) -> Result<Vec<(SkillMeta, Vec<String>)>> {
        let url = format!("{}/.well-known/skills/index.json", base.trim_end_matches('/'));
        let (status, bytes) = HttpSourceAdapter::guarded_http_get_bytes_with_policy(
            &url,
            WELL_KNOWN_INDEX_MAX_BYTES,
            self.loopback_allowed(),
        )
        .await?;
        if !status.is_success() {
            anyhow::bail!("well-known index returned {}", status);
        }
        let val: serde_json::Value =
            serde_json::from_slice(&bytes).context("parse well-known skills index")?;
        let mut out = Vec::new();
        if let Some(arr) = val["skills"].as_array() {
            for item in arr {
                let Some(name) = item["name"].as_str() else {
                    continue;
                };
                let desc = item["description"]
                    .as_str()
                    .unwrap_or("Well-known skill")
                    .to_string();
                let mut files: Vec<String> = item["files"]
                    .as_array()
                    .map(|farr| {
                        farr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if files.is_empty() {
                    files.push("SKILL.md".to_string());
                }
                let meta = SkillMeta {
                    name: name.to_string(),
                    description: desc,
                    source: "well-known".to_string(),
                    identifier: Some(format!("well-known:{}/{}", base.trim_end_matches('/'), name)),
                    trust_level: Some(TrustLevel::Community),
                    repo: None,
                    tags: vec![],
                };
                out.push((meta, files));
            }
        }
        Ok(out)
    }
}

#[async_trait::async_trait]
impl SourceAdapter for WellKnownSourceAdapter {
    fn source_id(&self) -> &str {
        "well-known"
    }

    fn label(&self) -> &str {
        "Well-Known Skills (.well-known)"
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<SkillMeta>> {
        let Some(base) = &self.origin_base else {
            return Ok(Vec::new());
        };
        let q = query.trim().to_ascii_lowercase();
        let all = self.fetch_index(base).await?;
        let capped = if limit == 0 { all.len() } else { limit };
        Ok(all
            .into_iter()
            .map(|(m, _)| m)
            .filter(|m| {
                q.is_empty()
                    || m.name.to_ascii_lowercase().contains(&q)
                    || m.description.to_ascii_lowercase().contains(&q)
            })
            .take(capped)
            .collect())
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        let Some(base) = &self.origin_base else {
            return Ok(Vec::new());
        };
        Ok(self.fetch_index(base).await?.into_iter().map(|(m, _)| m).collect())
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        let Some(rest) = identifier.strip_prefix("well-known:") else {
            return Ok(None);
        };
        let Some((base_raw, skill_name)) = rest.rsplit_once('/') else {
            return Ok(None);
        };
        if !crate::guard::is_safe_bundle_rel_path(skill_name) {
            return Ok(None);
        }
        let base = if base_raw.starts_with("http://") || base_raw.starts_with("https://") {
            base_raw.trim_end_matches('/').to_string()
        } else {
            format!("https://{}", base_raw.trim_end_matches('/'))
        };
        let index = self.fetch_index(&base).await?;
        let Some((meta, rel_files)) = index.into_iter().find(|(m, _)| m.name == skill_name) else {
            return Ok(None);
        };
        let mut files = HashMap::new();
        for rel in rel_files.into_iter().take(WELL_KNOWN_MAX_FILES_PER_SKILL) {
            if !crate::guard::is_safe_bundle_rel_path(&rel) {
                continue;
            }
            let file_url = format!("{}/.well-known/skills/{}/{}", base, skill_name, rel);
            if let Ok((status, bytes)) = HttpSourceAdapter::guarded_http_get_bytes_with_policy(
                &file_url,
                SKILL_FILE_MAX_BYTES,
                self.loopback_allowed(),
            )
            .await
                && status.is_success()
                && let Ok(text) = String::from_utf8(bytes)
            {
                files.insert(rel, text);
            }
        }
        if !files.contains_key("SKILL.md") {
            return Ok(None);
        }
        let bundle = SkillBundle {
            name: meta.name.clone(),
            description: Some(meta.description.clone()),
            source: Some("well-known".to_string()),
            identifier: meta.identifier.clone(),
            files,
        };
        Ok(Some((meta, bundle)))
    }
}

/// Direct `http://`/`https://` `SKILL.md` URL adapter (SSRF-guarded, no redirects, bounded response).
pub struct UrlSkillAdapter;

impl UrlSkillAdapter {
    async fn resolve_inner(
        &self,
        identifier: &str,
        allow_loopback_for_tests: bool,
    ) -> Result<Option<(SkillMeta, SkillBundle)>> {
        let (explicit_prefix, raw_url) = match identifier.strip_prefix("url:") {
            Some(rest) => (true, rest.trim()),
            None => (false, identifier.trim()),
        };
        if !explicit_prefix && !raw_url.starts_with("http://") && !raw_url.starts_with("https://") {
            return Ok(None);
        }
        let parsed = reqwest::Url::parse(raw_url).context("invalid skill URL")?;
        let (status, bytes) = if allow_loopback_for_tests {
            HttpSourceAdapter::guarded_http_get_bytes_with_policy(
                raw_url,
                SKILL_FILE_MAX_BYTES,
                true,
            )
            .await?
        } else {
            HttpSourceAdapter::guarded_http_get_bytes(raw_url, SKILL_FILE_MAX_BYTES).await?
        };
        if status.as_u16() == 404 {
            return Ok(None);
        }
        if !status.is_success() {
            anyhow::bail!("skill URL returned {}", status);
        }
        let md = String::from_utf8(bytes).context("skill URL response is not valid UTF-8")?;
        let fallback_name = parsed
            .path_segments()
            .and_then(|mut s| s.rfind(|seg| !seg.is_empty() && *seg != "SKILL.md"))
            .unwrap_or("url-skill")
            .to_string();
        let (name, desc, tags) = parse_skill_frontmatter(&md, &fallback_name);
        let mut files = HashMap::new();
        files.insert("SKILL.md".to_string(), md);
        let meta = SkillMeta {
            name: name.clone(),
            description: desc.clone(),
            source: "url".to_string(),
            identifier: Some(raw_url.to_string()),
            trust_level: Some(TrustLevel::Community),
            repo: None,
            tags,
        };
        let bundle = SkillBundle {
            name,
            description: Some(desc),
            source: Some("url".to_string()),
            identifier: Some(raw_url.to_string()),
            files,
        };
        Ok(Some((meta, bundle)))
    }

    #[cfg(test)]
    async fn resolve_for_tests_allow_loopback(
        &self,
        identifier: &str,
    ) -> Result<Option<(SkillMeta, SkillBundle)>> {
        self.resolve_inner(identifier, true).await
    }
}

#[async_trait::async_trait]
impl SourceAdapter for UrlSkillAdapter {
    fn source_id(&self) -> &str {
        "url"
    }

    fn label(&self) -> &str {
        "Direct Skill URL"
    }

    async fn search(&self, _query: &str, _limit: usize) -> Result<Vec<SkillMeta>> {
        Ok(Vec::new())
    }

    async fn list_all(&self) -> Result<Vec<SkillMeta>> {
        Ok(Vec::new())
    }

    async fn resolve(&self, identifier: &str) -> Result<Option<(SkillMeta, SkillBundle)>> {
        self.resolve_inner(identifier, false).await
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

    async fn spawn_mock_http_server() -> Result<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, content_type, body) = if path.starts_with("/repos/openai/skills/git/trees/") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"tree":[{"path":"skills/demo-skill/SKILL.md","type":"blob"}]}"#.to_string(),
                        )
                    } else if path == "/openai/skills/main/skills/demo-skill/SKILL.md" {
                        (
                            "200 OK",
                            "text/markdown",
                            "---\nname: demo-skill\ndescription: Real GitHub skill\ntags: [\"git\",\"demo\"]\n---\n# Demo\nClean.\n".to_string(),
                        )
                    } else if path.starts_with("/api/search") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"skills":[{"name":"sh-skill","id":"owner/repo/sh-skill","description":"From skills.sh","topSource":"owner/repo"}]}"#.to_string(),
                        )
                    } else if path.starts_with("/api/skills/owner/repo/sh-skill") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"name":"sh-skill","source":"owner/repo","files":{"SKILL.md":"---\nname: sh-skill\ndescription: SkillsSh desc\n---\n# SH\n"}}"#.to_string(),
                        )
                    } else if path.starts_with("/api/v1/search") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"results":[{"slug":"claw-one","displayName":"Claw One","summary":"ClawHub summary"}]}"#.to_string(),
                        )
                    } else if path == "/api/v1/skills/claw-one/bundle" {
                        (
                            "200 OK",
                            "application/json",
                            r##"{"name":"claw-one","files":{"SKILL.md":"# Claw One\nSafe.\n"}}"##.to_string(),
                        )
                    } else if path == "/.well-known/skills/index.json" {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"skills":[{"name":"wk-skill","description":"WK desc","files":["SKILL.md"]}]}"#.to_string(),
                        )
                    } else if path == "/.well-known/skills/wk-skill/SKILL.md" || path == "/direct/my-url/SKILL.md" {
                        (
                            "200 OK",
                            "text/markdown",
                            "---\nname: wk-or-url\ndescription: Direct SKILL.md\n---\n# Body\n".to_string(),
                        )
                    } else {
                        ("404 Not Found", "application/json", r#"{"error":"not found"}"#.to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        Ok(format!("http://{addr}"))
    }

    #[tokio::test]
    async fn real_hub_adapters_search_and_resolve_over_http() -> Result<()> {
        let base = spawn_mock_http_server().await?;

        let gh = GitHubTapAdapter::new(vec!["openai/skills".to_string()])
            .with_endpoints(&base, &base);
        let gh_hits = gh.search("demo", 10).await?;
        assert_eq!(gh_hits.len(), 1);
        assert_eq!(gh_hits[0].trust_level, Some(TrustLevel::Trusted));
        let (gh_meta, gh_bundle) = gh
            .resolve("github:openai/skills/skills/demo-skill")
            .await?
            .expect("github resolve");
        assert_eq!(gh_meta.description, "Real GitHub skill");
        assert!(gh_bundle.skill_md().contains("# Demo"));

        let sh = SkillsShAdapter::new(&base);
        let sh_hits = sh.search("sh", 5).await?;
        assert_eq!(sh_hits.len(), 1);
        let (sh_meta, _) = sh
            .resolve("skills-sh:owner/repo/sh-skill")
            .await?
            .expect("skills-sh resolve");
        assert_eq!(sh_meta.name, "sh-skill");

        let ch = ClawHubAdapter::new(&base);
        assert_eq!(ch.search("claw", 5).await?.len(), 1);
        let (ch_meta, _) = ch
            .resolve("clawhub:claw-one")
            .await?
            .expect("clawhub resolve");
        assert_eq!(ch_meta.name, "claw-one");

        // Default adapters must fail-closed on loopback SSRF targets.
        let wk_default = WellKnownSourceAdapter::new(Some(base.clone()));
        assert!(wk_default.list_all().await.is_err());
        assert!(
            wk_default
                .resolve(&format!("well-known:{base}/wk-skill"))
                .await
                .is_err()
        );
        let url_ad = UrlSkillAdapter;
        assert!(
            url_ad
                .resolve(&format!("{base}/direct/my-url/SKILL.md"))
                .await
                .is_err()
        );

        // Explicit test-only loopback opt-in verifies parsing & bounded guarded HTTP retrieval.
        let wk = WellKnownSourceAdapter::new(Some(base.clone())).allow_loopback_for_tests();
        assert_eq!(wk.list_all().await?.len(), 1);
        let (wk_meta, _) = wk
            .resolve(&format!("well-known:{base}/wk-skill"))
            .await?
            .expect("well-known resolve");
        assert_eq!(wk_meta.name, "wk-skill");

        let (u_meta, _) = url_ad
            .resolve_for_tests_allow_loopback(&format!("{base}/direct/my-url/SKILL.md"))
            .await?
            .expect("url resolve");
        assert_eq!(u_meta.name, "wk-or-url");

        Ok(())
    }

    #[tokio::test]
    async fn http_source_adapter_blocks_ssrf_targets_and_avoids_32bit_content_length_truncation() {
        for bad_base in [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://169.254.169.254",
            "http://[fd00:ec2::254]",
            "http://localhost:8080",
            "http://sub.localhost.",
            "http://box.local.",
            "http://metadata.goog.",
            "http://metadata.google.internal",
            "https://user:pass@example.com",
            "file:///etc",
        ] {
            let ad = HttpSourceAdapter::new("bad", "Bad", bad_base);
            assert!(ad.search("x", 5).await.is_err(), "search must reject {bad_base}");
            assert!(ad.list_all().await.is_err(), "list_all must reject {bad_base}");
            assert!(ad.resolve("bad/skill").await.is_err(), "resolve must reject {bad_base}");
        }

        // > 4 GiB Content-Length ((u32::MAX as u64) + 42) must fail even if cast to 32-bit usize would wrap to 41
        let over_4gib = (u32::MAX as u64) + 42;
        assert!(check_content_length_cap(Some(over_4gib), 4 * 1024 * 1024).is_err());
        assert!(check_content_length_cap(Some(1024), 4 * 1024 * 1024).is_ok());
    }
}
