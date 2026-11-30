//! Shared types for the Skills Hub + Curator subsystem.
//!
//! Mirrors upstream `tools.skills_hub_models` and `hermes_cli.web_models`:
//! SkillMeta, SkillBundle, SourceAdapter trait, index-cache entries, curator states.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ─────────────── Skill metadata (from source adapters) ───────────────

/// Trust level of a skill from its source — mirrors upstream `TRUST_RANK`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustLevel {
    #[serde(rename = "builtin")]
    Builtin,
    #[serde(rename = "trusted")]
    Trusted,
    #[serde(rename = "community")]
    #[default]
    Community,
}

/// A skill entry as returned by a source adapter's search/list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillMeta {
    pub name: String,
    pub description: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<TrustLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

// ─────────────── Skill bundle (downloaded files) ───────────────

/// A skill's file payload as returned by a source adapter's resolve/preview.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkillBundle {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// Files keyed by relative path → content (text).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub files: HashMap<String, String>,
}

impl SkillBundle {
    /// Returns the SKILL.md content if present.
    pub fn skill_md(&self) -> &str {
        self.files.get("SKILL.md").map(|s| s.as_str()).unwrap_or("")
    }
}

// ─────────────── Source adapter configuration ───────────────

/// Configuration for one pluggable source adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    pub id: String,
    pub label: String,
    #[serde(rename = "type")]
    pub source_type: SourceType,
    /// URL or repo identifier depending on source type.
    pub url: Option<String>,
    /// Optional API key for authenticated sources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Whether this source is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Supported pluggable source types — mirrors upstream `_SKILL_HUB_SOURCE_LABELS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceType {
    #[serde(rename = "github")]
    GitHub,
    #[serde(rename = "clawhub")]
    ClawHub,
    #[serde(rename = "lobehub")]
    LobeHub,
    #[serde(rename = "browse-sh")]
    BrowseSh,
    #[serde(rename = "well-known")]
    WellKnown,
    #[serde(rename = "url")]
    Url,
}

impl SourceConfig {
    pub fn new(id: impl Into<String>, label: impl Into<String>, source_type: SourceType) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            source_type,
            url: None,
            api_key: None,
            enabled: true,
        }
    }
}

// ─────────────── Index cache ───────────────

/// One entry in the index-cache JSON file (mirrors upstream structure).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexCacheEntry {
    pub name: String,
    pub description: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<TrustLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

// ─────────────── Local skill store ───────────────

/// Provenance of a locally installed skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkillProvenance {
    #[serde(rename = "hub")]
    Hub,
    #[serde(rename = "bundled")]
    Bundled,
    #[serde(rename = "external")]
    External,
    #[serde(rename = "agent")]
    Agent,
}

/// A skill as stored locally (on disk + metadata).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSkill {
    pub name: String,
    pub path: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<SkillProvenance>,
    #[serde(default)]
    pub usage: u64,
}

// ─────────────── Curator state machine ───────────────

/// Lifecycle state of a skill in the curator workflow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CuratorState {
    #[serde(rename = "active")]
    #[default]
    Active,
    #[serde(rename = "stale")]
    Stale,
    #[serde(rename = "archived")]
    Archived,
}

/// Persistent curator scheduler state (mirrors `.curator_state`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CuratorSchedulerState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_duration_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_report_path: Option<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub run_count: u32,
}

/// A skill record for the curator report (mirrors `skill_usage.curated_report`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuratedSkillReport {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<CuratorState>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub use_count: u64,
    #[serde(default)]
    pub activity_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<SkillProvenance>,
}

/// Result of a curator review pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuratorReviewResult {
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_transitions: Option<CuratorTransitionCounts>,
    pub summary: String,
}

/// Counts from the automatic (non-LLM) transition pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CuratorTransitionCounts {
    #[serde(default)]
    pub checked: u32,
    #[serde(default)]
    pub marked_stale: u32,
    #[serde(default)]
    pub archived: u32,
    #[serde(default)]
    pub reactivated: u32,
}

/// A consolidation entry from the curator's LLM pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsolidationEntry {
    pub name: String,
    pub into: String,
    pub reason: String,
}

/// A pruning entry from the curator's LLM pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruningEntry {
    pub name: String,
    pub reason: String,
}

// ─────────────── Gateway request/response shapes ───────────────

/// POST /api/skills/hub/install body.
#[derive(Debug, Deserialize)]
pub struct SkillInstallRequest {
    pub identifier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
}

/// POST /api/skills/hub/uninstall body.
#[derive(Debug, Deserialize)]
pub struct SkillUninstallRequest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// POST /api/skills/hub/update body.
#[derive(Debug, Default, Deserialize)]
pub struct SkillsUpdateRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
}

/// GET /api/skills/toggle body (PUT).
#[derive(Debug, Deserialize)]
pub struct SkillToggleRequest {
    pub name: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// POST /api/skills (create) body.
#[derive(Debug, Deserialize)]
pub struct SkillCreateRequest {
    pub name: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

/// PUT /api/skills/content (update) body.
#[derive(Debug, Deserialize)]
pub struct SkillContentUpdateRequest {
    pub name: String,
    pub content: String,
}

// ─────────────── Hub search result ───────────────

/// GET /api/skills/hub/search response shape.
#[derive(Debug, Serialize)]
pub struct SearchResponse {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<SkillMeta>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub source_counts: HashMap<String, u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timed_out: Vec<String>,
}

// ─────────────── Hub scan result ───────────────

/// GET /api/skills/hub/scan response shape.
#[derive(Debug, Serialize)]
pub struct ScanResult {
    pub name: String,
    pub identifier: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<TrustLevel>,
    pub verdict: String,
    pub summary: String,
    pub policy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ScanFinding>,
}

/// One security finding from a scan.
#[derive(Debug, Serialize)]
pub struct ScanFinding {
    pub severity: String,
    pub category: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub description: String,
}

// ─────────────── Hub sources response ───────────────

/// GET /api/skills/hub/sources response shape.
#[derive(Debug, Serialize)]
pub struct SourcesResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceEntry>,
    #[serde(default)]
    pub index_available: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub featured: Vec<SkillMeta>,
}

/// One source entry in the hub sources response.
#[derive(Debug, Serialize)]
pub struct SourceEntry {
    pub id: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limited: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
    #[serde(default)]
    pub searchable: bool,
}

// ─────────────── Hub official response ───────────────

/// GET /api/skills/hub/official response shape.
#[derive(Debug, Serialize)]
pub struct OfficialSkillsResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<OfficialSkillEntry>,
}

/// One official skill entry.
#[derive(Debug, Serialize)]
pub struct OfficialSkillEntry {
    pub name: String,
    pub description: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<TrustLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub installed: bool,
}

// ─────────────── Hub preview response ───────────────

/// GET /api/skills/hub/preview response shape.
#[derive(Debug, Serialize)]
pub struct PreviewResponse {
    pub name: String,
    pub description: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<TrustLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub skill_md: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

// ─────────────── Curator status response ───────────────

/// GET /api/skills/curator/status response shape.
#[derive(Debug, Serialize)]
pub struct CuratorStatusResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_summary: Option<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub run_count: u32,
}

// ─────────────── Curator review response ───────────────

/// POST /api/skills/curator/review response shape.
#[derive(Debug, Serialize)]
pub struct CuratorReviewResponse {
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_transitions: Option<CuratorTransitionCounts>,
    pub summary: String,
}

// ─────────────── Curator archive response ───────────────

/// POST /api/skills/curator/archive body + response.
#[derive(Debug, Deserialize)]
pub struct ArchiveRequest {
    pub name: String,
}

/// POST /api/skills/curator/archive response shape.
#[derive(Debug, Serialize)]
pub struct ArchiveResponse {
    pub name: String,
    pub archived: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub into: Option<String>,
}

// ─────────────── Curator restore response ───────────────

/// POST /api/skills/curator/restore body + response.
#[derive(Debug, Deserialize)]
pub struct RestoreRequest {
    pub name: String,
}

/// POST /api/skills/curator/restore response shape.
#[derive(Debug, Serialize)]
pub struct RestoreResponse {
    pub name: String,
    pub restored: bool,
}

// ─────────────── Curator state machine tests ───────────────

/// Helper to create a test skill report entry.
pub fn test_skill_report(name: &str, state: CuratorState, pinned: bool) -> CuratedSkillReport {
    CuratedSkillReport {
        name: name.to_string(),
        state: Some(state),
        pinned,
        use_count: 0,
        activity_count: 0,
        last_activity_at: None,
        provenance: Some(SkillProvenance::Agent),
    }
}

// ── WP-7.1b: Type invariants / serde roundtrips ────────────────────────────────────────────────

#[cfg(test)]
mod types_tests {
    use super::*;

    /// Serde-Renames der Lifecycle-/Trust-Enums (Wire-Format bleibt stabil).
    #[test]
    fn enum_serde_renames_roundtrip() -> anyhow::Result<()> {
        assert_eq!(serde_json::to_string(&TrustLevel::Builtin)?, "\"builtin\"");
        assert_eq!(serde_json::to_string(&TrustLevel::Trusted)?, "\"trusted\"");
        assert_eq!(serde_json::to_string(&TrustLevel::Community)?, "\"community\"");

        let t: TrustLevel = serde_json::from_str("\"builtin\"")?;
        assert_eq!(t, TrustLevel::Builtin);

        assert_eq!(serde_json::to_string(&CuratorState::Stale)?, "\"stale\"");
        let s: CuratorState = serde_json::from_str("\"archived\"")?;
        assert_eq!(s, CuratorState::Archived);

        Ok(())
    }

    /// SourceConfig: `type`-Rename + Default für `enabled` (fehlend → true).
    #[test]
    fn source_config_defaults_and_type_rename() -> anyhow::Result<()> {
        let cfg: SourceConfig = serde_json::from_str(
            r#"{"id":"gh","label":"GitHub","type":"github"}"#,
        )?;
        assert_eq!(cfg.source_type, SourceType::GitHub);
        assert!(cfg.enabled, "enabled fehlt → Default true");
        assert!(cfg.url.is_none());

        // Roundtrip inkl. enabled=false + url.
        let mut cfg2 = SourceConfig::new("x", "X", SourceType::Url);
        cfg2.enabled = false;
        cfg2.url = Some("https://example.com".to_string());
        let json = serde_json::to_string(&cfg2)?;
        assert!(json.contains(r#""type":"url""#), "type-Rename im JSON: {json}");
        let back: SourceConfig = serde_json::from_str(&json)?;
        assert!(!back.enabled);
        assert_eq!(back.url.as_deref(), Some("https://example.com"));

        Ok(())
    }

    /// SkillBundle::skill_md: Inhalt bei vorhandener SKILL.md, sonst leere String.
    #[test]
    fn skill_bundle_skill_md() {
        let mut files = std::collections::HashMap::new();
        files.insert("SKILL.md".to_string(), "# My Skill\n".to_string());
        let bundle = SkillBundle {
            name: "s".to_string(),
            description: None,
            source: None,
            identifier: None,
            files,
        };
        assert_eq!(bundle.skill_md(), "# My Skill\n");

        let empty = SkillBundle::default();
        assert_eq!(empty.skill_md(), "", "ohne SKILL.md → leerer String (kein Fehler)");
    }

    /// test_skill_report-Helper liefert die erwarteten Felder.
    #[test]
    fn test_skill_report_helper_fields() {
        let r = test_skill_report("demo", CuratorState::Stale, true);
        assert_eq!(r.name, "demo");
        assert_eq!(r.state, Some(CuratorState::Stale));
        assert!(r.pinned);
        assert_eq!(r.provenance, Some(SkillProvenance::Agent));
    }
}
