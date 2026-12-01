//! Curator — background skill maintenance orchestrator.
//!
//! Implements the review/archive state machine from upstream `agent/curator.py`:
//! - Automatic transitions: active → stale → archived based on activity timestamps
//! - Review pass: LLM-driven consolidation (simplified: deterministic merge)
//! - Archive/restore workflow with backup semantics

use crate::types::*;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json;
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::debug;

/// Default intervals (mirrors upstream defaults).
const DEFAULT_INTERVAL_HOURS: u64 = 24 * 7; // 7 days
const DEFAULT_STALE_AFTER_DAYS: u64 = 14;
const DEFAULT_ARCHIVE_AFTER_DAYS: u64 = 30;

/// Curator state file name.
const CURATOR_STATE_FILE: &str = ".curator_state";

/// The curator — manages skill lifecycle states and review/archive workflow.
pub struct Curator {
    /// Path to the skills directory (contains .curator_state).
    skills_dir: PathBuf,
}

impl Curator {
    pub fn new(skills_dir: impl Into<PathBuf>) -> Self {
        let dir = skills_dir.into();
        // Ensure state file exists — create-only, NEVER truncate an existing state file
        // (File::create would wipe .curator_state on every Curator construction).
        let state_path = dir.join(CURATOR_STATE_FILE);
        if !state_path.exists() {
            let _ = std::fs::File::create(&state_path);
        }
        Self { skills_dir: dir }
    }

    /// Load the persistent curator scheduler state.
    pub fn load_state(&self) -> CuratorSchedulerState {
        let path = self.skills_dir.join(CURATOR_STATE_FILE);
        if !path.exists() {
            return CuratorSchedulerState::default();
        }

        match std::fs::read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
            Err(e) => {
                debug!("Failed to read curator state: {}", e);
                CuratorSchedulerState::default()
            }
        }
    }

    /// Save the persistent curator scheduler state.
    pub fn save_state(&self, state: &CuratorSchedulerState) -> Result<()> {
        let path = self.skills_dir.join(CURATOR_STATE_FILE);
        let json = serde_json::to_string_pretty(state)?;
        std::fs::write(&path, json)?;
        Ok(())
    }

    /// Check if the curator should run now (mirrors upstream `should_run_now`).
    pub fn should_run_now(&self) -> bool {
        let state = self.load_state();
        if state.paused {
            return false;
        }

        // First observation: seed last_run_at and defer.
        let Some(last_run) = state.last_run_at else {
            return false;
        };

        let now = Utc::now();
        let elapsed = (now - last_run).num_hours();
        elapsed >= DEFAULT_INTERVAL_HOURS as i64
    }

    /// Mark the curator as paused/unpaused.
    pub fn set_paused(&self, paused: bool) -> Result<()> {
        let mut state = self.load_state();
        state.paused = paused;
        self.save_state(&state)?;
        Ok(())
    }

    /// Is the curator paused?
    pub fn is_paused(&self) -> bool {
        self.load_state().paused
    }

    /// Apply automatic state transitions (mirrors `apply_automatic_transitions`).
    /// Returns counts of transitions made.
    pub fn apply_automatic_transitions(
        &self,
        skills: &[CuratedSkillReport],
    ) -> CuratorTransitionCounts {
        let now = Utc::now();
        let stale_cutoff = now - chrono::Duration::days(DEFAULT_STALE_AFTER_DAYS as i64);
        let archive_cutoff = now - chrono::Duration::days(DEFAULT_ARCHIVE_AFTER_DAYS as i64);

        let mut counts = CuratorTransitionCounts::default();

        for skill in skills {
            counts.checked += 1;

            // Pinned skills are never touched.
            if skill.pinned {
                continue;
            }

            // Determine the anchor time (last activity or created_at).
            let anchor = skill.last_activity_at.unwrap_or(now);

            match skill.state.as_ref() {
                Some(CuratorState::Archived) => continue, // Already archived.

                Some(CuratorState::Stale) => {
                    if anchor > stale_cutoff {
                        // Used again after going stale → reactivate.
                        counts.reactivated += 1;
                    }
                }

                None | Some(CuratorState::Active) => {
                    // Never-used skill younger than stale cutoff: stay active.
                    if skill.use_count == 0 && anchor > stale_cutoff {
                        continue;
                    }

                    if anchor <= archive_cutoff {
                        counts.archived += 1;
                    } else if anchor <= stale_cutoff {
                        counts.marked_stale += 1;
                    }
                }
            }
        }

        counts
    }

    /// Run a curator review pass (simplified deterministic version).
    /// In the full upstream, this forks an AIAgent for LLM consolidation.
    pub fn run_review(
        &self,
        _skills: &[CuratedSkillReport],
        auto_counts: CuratorTransitionCounts,
    ) -> CuratorReviewResult {
        let started_at = Utc::now();

        // Build a summary of what happened.
        let mut summary_parts = Vec::new();
        if auto_counts.marked_stale > 0 {
            summary_parts.push(format!("{} marked stale", auto_counts.marked_stale));
        }
        if auto_counts.archived > 0 {
            summary_parts.push(format!("{} archived", auto_counts.archived));
        }
        if auto_counts.reactivated > 0 {
            summary_parts.push(format!("{} reactivated", auto_counts.reactivated));
        }

        let summary = if summary_parts.is_empty() {
            "no changes".to_string()
        } else {
            summary_parts.join(", ")
        };

        CuratorReviewResult {
            started_at,
            auto_transitions: Some(auto_counts),
            summary,
        }
    }

    /// Archive a skill (mirrors upstream `_archive_as_curator`).
    pub fn archive_skill(&self, name: &str) -> Result<()> {
        let skills_store = crate::store::SkillsStore::new(self.skills_dir.clone());
        skills_store.archive_skill(name)?;
        Ok(())
    }

    /// Restore an archived skill.
    pub fn restore_skill(&self, name: &str) -> Result<()> {
        let skills_store = crate::store::SkillsStore::new(self.skills_dir.clone());
        skills_store.restore_skill(name)?;
        Ok(())
    }

    /// Get curator status (for the /status endpoint).
    pub fn get_status(&self) -> CuratorStatusResponse {
        let state = self.load_state();
        CuratorStatusResponse {
            last_run_at: state.last_run_at,
            last_run_summary: state.last_run_summary.clone(),
            paused: state.paused,
            run_count: state.run_count,
        }
    }

    /// Record a curator run completion.
    pub fn record_run(&self, summary: &str, duration_seconds: f64) -> Result<()> {
        let mut state = self.load_state();
        state.last_run_at = Some(Utc::now());
        state.last_run_duration_seconds = Some(duration_seconds);
        state.last_run_summary = Some(summary.to_string());
        state.run_count += 1;
        self.save_state(&state)?;
        Ok(())
    }

    /// Consolidate skills: merge a list of source names into an umbrella.
    /// Simplified version — in upstream this is LLM-driven.
    pub fn consolidate_skills(&self, sources: &[CuratedSkillReport]) -> Vec<ConsolidationEntry> {
        let mut consolidations = Vec::new();

        // Group skills by prefix (simple clustering).
        let mut clusters: HashMap<String, Vec<&CuratedSkillReport>> = HashMap::new();
        for skill in sources {
            if skill.pinned || matches!(skill.state, Some(CuratorState::Archived)) {
                continue;
            }

            // Extract the first word/prefix as cluster key.
            let prefix = skill
                .name
                .split('-')
                .next()
                .unwrap_or(&skill.name)
                .to_string();
            clusters.entry(prefix).or_default().push(skill);
        }

        // For each cluster with 2+ members, create a consolidation.
        for (_prefix, members) in clusters {
            if members.len() >= 2 {
                let umbrella = format!(
                    "{}-umbrella",
                    members[0].name.split('-').next().unwrap_or("cluster")
                );
                for member in &members[1..] {
                    consolidations.push(ConsolidationEntry {
                        name: member.name.clone(),
                        into: umbrella.clone(),
                        reason: format!(
                            "Merged with {} other skills sharing prefix '{}'",
                            members.len() - 1,
                            _prefix
                        ),
                    });
                }
            }
        }

        consolidations
    }

    /// Prune old archived skills (cleanup).
    pub fn prune_archived(&self, max_age_days: u64) -> Result<Vec<String>> {
        let archive_dir = self.skills_dir.join(crate::store::ARCHIVE_DIR);
        let Ok(archive_meta) = std::fs::symlink_metadata(&archive_dir) else {
            return Ok(Vec::new());
        };
        if archive_meta.file_type().is_symlink() || !archive_meta.is_dir() {
            return Ok(Vec::new());
        }

        let cutoff = Utc::now() - chrono::Duration::days(max_age_days as i64);
        let mut pruned = Vec::new();

        for entry in archive_dir.read_dir()? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            let is_reparse_or_symlink = {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    ft.is_symlink()
                        || std::fs::symlink_metadata(&path)
                            .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                            .unwrap_or(false)
                }
                #[cfg(not(windows))]
                {
                    ft.is_symlink()
                }
            };
            if is_reparse_or_symlink {
                // Never follow symlinks/junctions out of the archive directory.
                if std::fs::remove_file(&path).is_err() {
                    let _ = std::fs::remove_dir(&path);
                }
                continue;
            }
            let metadata = std::fs::symlink_metadata(&path)?;
            if let Ok(modified) = metadata.modified() {
                // SystemTime → DateTime<Utc>.
                let duration = modified.duration_since(std::time::UNIX_EPOCH)?;
                let mod_dt = DateTime::<Utc>::from_timestamp(duration.as_secs() as i64, 0);
                if let Some(mod_dt) = mod_dt && mod_dt < cutoff {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if ft.is_dir() {
                        std::fs::remove_dir_all(&path)?;
                    } else {
                        std::fs::remove_file(&path)?;
                    }
                    pruned.push(name);
                }
            }
        }

        Ok(pruned)
    }
}

// ── WP-7.1b: Curator state-machine behavior tests (tempdir-isolated) ──────────────────────────

#[cfg(test)]
mod curator_tests {
    use super::*;
    use crate::types::{test_skill_report, CuratedSkillReport};

    fn report_with_activity(
        name: &str,
        state: CuratorState,
        pinned: bool,
        days_since_activity: i64,
        use_count: u64,
    ) -> CuratedSkillReport {
        let mut r = test_skill_report(name, state, pinned);
        r.use_count = use_count;
        r.last_activity_at = Some(Utc::now() - chrono::Duration::days(days_since_activity));
        r
    }

    /// Automatische Transitionen: >30 Tage → archived, 14–30 Tage → stale, jung bleibt aktiv;
    /// Pinned wird nie angefasst, bereits Archived übersprungen.
    #[test]
    fn curator_transitions_stale_and_archived() {
        let dir = tempfile::tempdir().unwrap();
        let cur = Curator::new(dir.path());

        let skills = vec![
            report_with_activity("old-used", CuratorState::Active, false, 40, 3), // → archived
            report_with_activity("mid-used", CuratorState::Active, false, 20, 1), // → stale
            report_with_activity("recent", CuratorState::Active, false, 1, 5),    // bleibt aktiv
            report_with_activity("pinned-old", CuratorState::Active, true, 60, 9),// Pinned: unangetastet
            report_with_activity("already-archived", CuratorState::Archived, false, 90, 2),
        ];

        let counts = cur.apply_automatic_transitions(&skills);
        assert_eq!(counts.checked, 5, "alle Skills werden geprüft");
        assert_eq!(counts.archived, 1, "genau das >30-Tage-Skill wird archiviert: {counts:?}");
        assert_eq!(counts.marked_stale, 1, "genau das 14–30-Tage-Skill wird stale: {counts:?}");
        assert_eq!(counts.reactivated, 0);
    }

    /// Stale + frische Aktivität → reaktiviert; nie genutztes junges Skill bleibt aktiv.
    #[test]
    fn curator_reactivation_and_never_used_stay() {
        let dir = tempfile::tempdir().unwrap();
        let cur = Curator::new(dir.path());

        let stale_recently_used = report_with_activity("stale-used-again", CuratorState::Stale, false, 1, 7);
        // Stale mit alter Aktivität → bleibt stale (keine Transition).
        let stale_still_old = report_with_activity("stale-old", CuratorState::Stale, false, 20, 2);
        // Nie genutzt + jung (anchor=now) → aktiv.
        let mut never_used_young = test_skill_report("fresh-skill", CuratorState::Active, false);
        never_used_young.use_count = 0;
        never_used_young.last_activity_at = None;

        let counts = cur.apply_automatic_transitions(&[stale_recently_used.clone(), stale_still_old, never_used_young]);
        assert_eq!(counts.reactivated, 1, "nur das frisch genutzte Stale-Skill wird reaktiviert: {counts:?}");
        assert_eq!(counts.marked_stale, 0);
        assert_eq!(counts.archived, 0);
    }

    /// should_run_now: ohne last_run_at → false; nach record_run (<7 Tage) → false;
    /// 8-Tage-alter State → true; pausiert → immer false.
    #[test]
    fn curator_should_run_now_lifecycle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cur = Curator::new(dir.path());

        assert!(!cur.should_run_now(), "First Observation: seed + defer");

        cur.record_run("first run", 1.5)?;
        assert!(!cur.should_run_now(), "<7 Tage nach Run: noch nicht fällig");

        // 8-Tage-alter State → fällig (Intervall = 7 Tage).
        let mut state = cur.load_state();
        state.last_run_at = Some(Utc::now() - chrono::Duration::days(8));
        cur.save_state(&state)?;
        assert!(cur.should_run_now(), "≥7 Tage nach Run: fällig");

        // Pausiert → nie.
        cur.set_paused(true)?;
        assert!(!cur.should_run_now(), "Pausierter Curator läuft nicht");
        Ok(())
    }

    /// Pause/Status/record_run: State-Datei persistiert paused, run_count und Summary.
    #[test]
    fn curator_pause_status_and_record_run() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cur = Curator::new(dir.path());

        assert!(!cur.is_paused());
        cur.set_paused(true)?;
        assert!(cur.is_paused(), "Pause muss persistiert sein");

        cur.record_run("2 marked stale", 3.25)?;
        let status = cur.get_status();
        assert_eq!(status.run_count, 1);
        assert_eq!(status.last_run_summary.as_deref(), Some("2 marked stale"));
        assert!(status.paused, "Pause überlebt record_run");
        assert!(status.last_run_at.is_some());

        // Zweiter Curator auf demselben Dir liest denselben State (Persistenz).
        let cur2 = Curator::new(dir.path());
        assert_eq!(cur2.get_status().run_count, 1);
        Ok(())
    }

    /// consolidate_skills: Cluster mit ≥2 Mitgliedern (gemeinsamer Prefix) → Einträge für alle
    /// außer dem ersten; Pinned/Archived werden ausgeschlossen.
    #[test]
    fn curator_consolidate_prefix_clusters() {
        let dir = tempfile::tempdir().unwrap();
        let cur = Curator::new(dir.path());

        let pinned_one = test_skill_report("gamma-one", CuratorState::Active, true); // Pinned → ausgeschlossen
        let skills = vec![
            test_skill_report("alpha-one", CuratorState::Active, false),
            test_skill_report("alpha-two", CuratorState::Active, false),
            test_skill_report("beta-solo", CuratorState::Active, false), // Cluster mit 1 → nichts
            pinned_one,
            test_skill_report("gamma-two", CuratorState::Archived, false), // Archived → ausgeschlossen
        ];

        let entries = cur.consolidate_skills(&skills);
        assert_eq!(entries.len(), 1, "genau ein Consolidation-Eintrag erwartet: {entries:?}");
        assert_eq!(entries[0].name, "alpha-two", "zweites Cluster-Mitglied wird gemerged");
        assert_eq!(entries[0].into, "alpha-umbrella");
    }

    /// prune_archived: alte Archiv-Einträge (>max_age) werden entfernt, frische bleiben;
    /// ohne .archive → leerer Vec.
    #[test]
    fn curator_prune_archived_by_age() -> Result<()> {
        let dir = tempfile::tempdir()?;

        // Ohne .archive-Dir → leer.
        let cur_fresh = Curator::new(dir.path());
        assert!(cur_fresh.prune_archived(30)?.is_empty());

        let archive_dir = dir.path().join(crate::store::ARCHIVE_DIR);
        std::fs::create_dir_all(&archive_dir)?;
        let old_entry = archive_dir.join("old-skill-20240101");
        let recent_entry = archive_dir.join("recent-skill-20990101");
        std::fs::create_dir_all(&old_entry)?;
        std::fs::create_dir_all(&recent_entry)?;

        // Mtime des alten Eintrags auf 40 Tage zurücksetzen.
        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 86400);
        std::fs::set_times(&old_entry, std::fs::FileTimes::new().set_modified(old_time))?;

        let cur = Curator::new(dir.path());
        let pruned = cur.prune_archived(30)?;
        assert_eq!(pruned, vec!["old-skill-20240101".to_string()], "nur der alte Eintrag wird gepruned: {pruned:?}");
        assert!(!old_entry.exists(), "alter Eintrag muss entfernt sein");
        assert!(recent_entry.exists(), "frischer Eintrag bleibt erhalten");

        Ok(())
    }

    /// run_review: Summary-Strings aus den Auto-Transition-Zählungen.
    #[test]
    fn curator_review_summary_strings() {
        let dir = tempfile::tempdir().unwrap();
        let cur = Curator::new(dir.path());

        let none = cur.run_review(&[], CuratorTransitionCounts::default());
        assert_eq!(none.summary, "no changes");
        assert!(none.auto_transitions.is_some());

        let counts = CuratorTransitionCounts {
            checked: 10,
            marked_stale: 2,
            archived: 1,
            reactivated: 3,
        };
        let result = cur.run_review(&[], counts);
        assert_eq!(result.summary, "2 marked stale, 1 archived, 3 reactivated");
    }
}
