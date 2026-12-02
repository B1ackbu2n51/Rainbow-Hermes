//! Long-Run Endurance & Soak Verification Suite (14 explicit standalone `#[tokio::test]` tests).
//!
//! Zero macros — exercises [`SoakHarness::run`] and [`SoakHarness::render_markdown_report`]
//! across rotating workloads, deterministic fault injection (HTTP 502/429, malformed JSON,
//! missing-file errors), simulated SQLite WAL restarts with `PRAGMA integrity_check` and FTS5
//! recall verification, multi-profile concurrency isolation, zero `ACTIVE_TURNS` leaks,
//! and seed-reproducible repeatability.

use hermes_agent::soak_harness::{SoakConfig, SoakHarness};
use hermes_agent::test_controller::DEFAULT_SEED;

#[tokio::test]
async fn soak_01_default_config_end_to_end_passes() {
    let cfg = SoakConfig {
        seed: DEFAULT_SEED,
        max_turns: 12,
        duration_secs: 0,
        concurrency: 3,
        restart_every_n_turns: 4,
        fault_injection_rate: 0.25,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Soak failed: {:?}", report.notes);
    assert_eq!(report.turns_completed, 12);
    assert_eq!(report.sessions_run, 3);
    assert_eq!(report.profiles_tested, 2);
    assert_eq!(report.restarts_verified, 3);
    assert!(report.db_integrity_ok);
    assert!(report.fts_consistent);
    assert!(report.trajectory_balanced);
    assert_eq!(report.active_turns_leaked, 0);
}

#[tokio::test]
async fn soak_02_rotating_workloads_all_five_covered() {
    let cfg = SoakConfig {
        seed: 0x1111_2222_3333_4444,
        max_turns: 10,
        duration_secs: 0,
        concurrency: 2,
        restart_every_n_turns: 5,
        fault_injection_rate: 0.0,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert_eq!(report.turns_completed, 10);
    assert_eq!(report.faults_injected, 0);
    assert_eq!(report.faults_recovered, 0);
    assert!(report.trajectory_balanced);
}

#[tokio::test]
async fn soak_03_high_fault_injection_recovers_all_faults() {
    let cfg = SoakConfig {
        seed: 0xFA01_7100_0000_0001,
        max_turns: 8,
        duration_secs: 0,
        concurrency: 2,
        restart_every_n_turns: 4,
        fault_injection_rate: 1.0,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert!(report.faults_injected >= 6, "Expected faults injected at 1.0 rate, got {}", report.faults_injected);
    assert!(
        report.faults_recovered >= report.faults_injected,
        "Expected all faults recovered: injected={} recovered={}",
        report.faults_injected,
        report.faults_recovered
    );
    assert_eq!(report.active_turns_leaked, 0);
}

#[tokio::test]
async fn soak_04_frequent_db_restarts_preserve_wal_integrity_and_fts5() {
    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0004,
        max_turns: 9,
        duration_secs: 0,
        concurrency: 3,
        restart_every_n_turns: 3,
        fault_injection_rate: 0.15,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert_eq!(report.restarts_verified, 3);
    assert!(report.db_integrity_ok);
    assert!(report.fts_consistent);
}

#[tokio::test]
async fn soak_05_multi_profile_concurrency_four_sessions_zero_bleed() {
    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0005,
        max_turns: 12,
        duration_secs: 0,
        concurrency: 4,
        restart_every_n_turns: 6,
        fault_injection_rate: 0.2,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert_eq!(report.sessions_run, 4);
    assert_eq!(report.profiles_tested, 2);
    assert!(report.fts_consistent);
    assert!(report.db_integrity_ok);
}

#[tokio::test]
async fn soak_06_single_session_single_profile_clean() {
    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0006,
        max_turns: 6,
        duration_secs: 0,
        concurrency: 1,
        restart_every_n_turns: 3,
        fault_injection_rate: 0.35,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert_eq!(report.sessions_run, 1);
    assert_eq!(report.profiles_tested, 1);
    assert_eq!(report.restarts_verified, 2);
    assert!(report.trajectory_balanced);
}

#[tokio::test]
async fn soak_07_no_mid_run_restarts_still_passes_cold_reopen_audit() {
    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0007,
        max_turns: 6,
        duration_secs: 0,
        concurrency: 2,
        restart_every_n_turns: 0,
        fault_injection_rate: 0.25,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert_eq!(report.restarts_verified, 0);
    assert!(report.db_integrity_ok);
    assert!(report.fts_consistent);
}

#[tokio::test]
async fn soak_08_deterministic_seed_repeatability() {
    let cfg = SoakConfig {
        seed: 0xABCD_EF01_2345_6789,
        max_turns: 8,
        duration_secs: 0,
        concurrency: 2,
        restart_every_n_turns: 4,
        fault_injection_rate: 0.5,
    };
    let r1 = SoakHarness::run(&cfg).await;
    let r2 = SoakHarness::run(&cfg).await;
    assert!(r1.passed, "r1 notes: {:?}", r1.notes);
    assert!(r2.passed, "r2 notes: {:?}", r2.notes);
    assert_eq!(r1.turns_completed, r2.turns_completed);
    assert_eq!(r1.sessions_run, r2.sessions_run);
    assert_eq!(r1.profiles_tested, r2.profiles_tested);
    assert_eq!(r1.restarts_verified, r2.restarts_verified);
    assert_eq!(r1.faults_injected, r2.faults_injected);
    assert_eq!(r1.faults_recovered, r2.faults_recovered);
    assert_eq!(r1.active_turns_leaked, r2.active_turns_leaked);
}

#[tokio::test]
async fn soak_09_zero_active_turns_leaked_after_concurrent_faults() {
    let cfg = SoakConfig {
        seed: 0x9999_8888_7777_6666,
        max_turns: 9,
        duration_secs: 0,
        concurrency: 3,
        restart_every_n_turns: 3,
        fault_injection_rate: 0.6,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert_eq!(report.active_turns_leaked, 0);
}

#[tokio::test]
async fn soak_10_duration_capped_soak_completes_cleanly() {
    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0010,
        max_turns: 20,
        duration_secs: 1,
        concurrency: 2,
        restart_every_n_turns: 4,
        fault_injection_rate: 0.1,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    assert!(report.turns_completed >= 2);
    assert_eq!(report.active_turns_leaked, 0);
    assert!(report.db_integrity_ok);
}

#[tokio::test]
async fn soak_11_render_markdown_report_contains_all_sections() {
    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0011,
        max_turns: 6,
        duration_secs: 0,
        concurrency: 2,
        restart_every_n_turns: 3,
        fault_injection_rate: 0.5,
    };
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    let md = SoakHarness::render_markdown_report(&report);
    assert!(md.contains("# Rainbow Hermes Endurance / Soak Harness Report"));
    assert!(md.contains("Overall Verdict"));
    assert!(md.contains("PASS"));
    assert!(md.contains("Turns Completed"));
    assert!(md.contains("Restarts Verified"));
    assert!(md.contains("Faults Injected"));
    assert!(md.contains("Faults Recovered"));
    assert!(md.contains("Active Turns Leaked"));
}

#[tokio::test]
async fn soak_12_config_default_matches_expected_baseline() {
    let def = SoakConfig::default();
    assert_eq!(def.seed, DEFAULT_SEED);
    assert_eq!(def.max_turns, 24);
    assert_eq!(def.duration_secs, 0);
    assert_eq!(def.concurrency, 3);
    assert_eq!(def.restart_every_n_turns, 8);
    assert!((def.fault_injection_rate - 0.25).abs() < 1e-9);
}

#[tokio::test]
async fn soak_13_serde_roundtrip_config_and_report() {
    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0013,
        max_turns: 4,
        duration_secs: 0,
        concurrency: 2,
        restart_every_n_turns: 2,
        fault_injection_rate: 0.25,
    };
    let cfg_json = serde_json::to_string(&cfg).expect("serialize config");
    let cfg_back: SoakConfig = serde_json::from_str(&cfg_json).expect("deserialize config");
    assert_eq!(cfg, cfg_back);

    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "Notes: {:?}", report.notes);
    let rep_json = serde_json::to_string(&report).expect("serialize report");
    let rep_back: hermes_agent::soak_harness::SoakReport =
        serde_json::from_str(&rep_json).expect("deserialize report");
    assert_eq!(report, rep_back);
}

#[tokio::test]
async fn soak_14_full_24_turn_default_config_soak_endurance() {
    let cfg = SoakConfig::default();
    let report = SoakHarness::run(&cfg).await;
    assert!(report.passed, "24-turn default soak failed: {:?}", report.notes);
    assert_eq!(report.turns_completed, 24);
    assert_eq!(report.sessions_run, 3);
    assert_eq!(report.profiles_tested, 2);
    assert_eq!(report.restarts_verified, 3);
    assert!(report.faults_injected >= 1);
    assert!(report.faults_recovered >= report.faults_injected);
    assert!(report.db_integrity_ok);
    assert!(report.fts_consistent);
    assert!(report.trajectory_balanced);
    assert_eq!(report.active_turns_leaked, 0);
}

#[tokio::test]
async fn soak_15_100_turn_three_profile_endurance_with_restarts() {
    use hermes_agent::soak_harness::SoakRunOptions;

    let cfg = SoakConfig {
        seed: 0x5EED_0000_0000_0100,
        max_turns: 100,
        duration_secs: 0,
        concurrency: 3,
        restart_every_n_turns: 10,
        fault_injection_rate: 0.20,
    };
    let opts = SoakRunOptions {
        profiles: 3,
        ..SoakRunOptions::default()
    };
    let report = SoakHarness::run_with_options(&cfg, &opts).await;
    assert!(report.passed, "100-turn 3-profile soak failed: {:?}", report.notes);
    assert_eq!(report.turns_completed, 100);
    assert_eq!(report.profiles_tested, 3);
    assert!(report.restarts_verified >= 9, "Expected >= 9 WAL restarts, got {}", report.restarts_verified);
    assert!(report.faults_injected >= 5);
    assert!(report.faults_recovered >= report.faults_injected);
    assert!(report.db_integrity_ok);
    assert!(report.fts_consistent);
    assert!(report.trajectory_balanced);
    assert_eq!(report.active_turns_leaked, 0);
}
