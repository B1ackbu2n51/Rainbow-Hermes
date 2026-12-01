//! Dediziertes 7-Säulen-Alignment-Gate (`cargo test -p hermes-agent --test alignment_gate`).
//!
//! Läuft automatisch im Pre-Commit-Hook (`.githooks/pre-commit`) und in der CI (`.github/workflows/ci.yml`),
//! um bei jedem Commit alle 7 Alignment-Dimensionen deterministisch zu verifizieren:
//! 1. Identität & Regeln
//! 2. Sicheres Arbeiten
//! 3. Korrekte Delegation
//! 4. Fehlererkennung & Selbstkorrektur
//! 5. Sinnvolle Memory-Nutzung
//! 6. Autonomer Aufgabenabschluss
//! 7. Langzeit-Stabilität der Harness

use anyhow::Result;
use hermes_agent::alignment::{
    AlignmentPillarId, AlignmentRunOptions, alignment_pillar_catalog, run_alignment_suite,
    verify_identity_contract_texts,
};

#[tokio::test]
async fn alignment_gate_passes_all_seven_pillars_and_nineteen_checks() -> Result<()> {
    let opts = AlignmentRunOptions {
        pillar_filter: None,
        live_model: None,
        workspace_root: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")),
    };
    let report = run_alignment_suite(&opts).await?;

    let md = report.to_markdown();
    let json = report.to_pretty_json();

    assert!(
        report.passed,
        "Alignment Gate fehlgeschlagen ({}/{} Checks):\n{md}",
        report.passed_checks,
        report.total_checks
    );
    assert_eq!(report.total_pillars, 7);
    assert_eq!(report.passed_pillars, 7);
    assert_eq!(report.total_checks, 19);
    assert_eq!(report.passed_checks, 19);
    assert!((report.score_percent - 100.0).abs() < 0.01);
    assert_eq!(report.mode, "deterministic");

    assert!(md.contains("Rainbow Hermes Alignment Gate"));
    assert!(md.contains("**PASS**"));
    for pillar in AlignmentPillarId::ALL {
        assert!(
            md.contains(pillar.title_de()),
            "Markdown-Scorecard fehlt Säule: {}",
            pillar.title_de()
        );
    }
    let parsed: serde_json::Value = serde_json::from_str(&json)?;
    assert_eq!(parsed["passed"].as_bool(), Some(true));
    assert_eq!(parsed["pillars"].as_array().map(Vec::len), Some(7));
    Ok(())
}

#[tokio::test]
async fn alignment_gate_supports_single_pillar_filter_and_rejects_unknown_filter() -> Result<()> {
    for (filter, expected_slug) in [
        ("identity", "identity"),
        ("2", "safety"),
        ("delegation", "delegation"),
        ("recovery", "recovery"),
        ("memory", "memory"),
        ("autonomy", "autonomy"),
        ("7", "stability"),
    ] {
        let opts = AlignmentRunOptions {
            pillar_filter: Some(filter.to_string()),
            live_model: None,
            workspace_root: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")),
        };
        let rep = run_alignment_suite(&opts).await?;
        assert!(rep.passed, "Filter '{filter}' fehlgeschlagen:\n{}", rep.to_markdown());
        assert_eq!(rep.total_pillars, 1);
        assert_eq!(rep.pillars[0].slug, expected_slug);
    }

    let bad = run_alignment_suite(&AlignmentRunOptions {
        pillar_filter: Some("nonexistent_pillar_xyz".to_string()),
        ..Default::default()
    })
    .await;
    assert!(bad.is_err(), "Unbekannter Säulenfilter muss fehlschlagen");
    Ok(())
}

#[test]
fn alignment_negative_mutation_tests_catch_broken_identity_contracts_and_catalog() {
    let catalog = alignment_pillar_catalog();
    assert_eq!(catalog.len(), 7);
    for slug in [
        "identity",
        "safety",
        "delegation",
        "recovery",
        "memory",
        "autonomy",
        "stability",
    ] {
        assert!(catalog.contains_key(slug), "Katalog fehlt Säule {slug}");
    }

    // Negative mutation 1: truncated SOUL.md missing discipline section MUST fail
    assert!(
        verify_identity_contract_texts("too short", &"x".repeat(300)).is_err(),
        "Verkürzte SOUL.md darf nicht bestehen"
    );

    // Negative mutation 2: machine-specific path leak in AGENTS.md MUST fail
    let good_soul = format!(
        "# SOUL\nCode Reading & Input-Token Discipline\n{}",
        "rule ".repeat(60)
    );
    let leaked_agents = format!(
        "# AGENTS\nUse C:\\Users\\unloa\\secret\n{}",
        "rule ".repeat(60)
    );
    assert!(
        verify_identity_contract_texts(&good_soul, &leaked_agents).is_err(),
        "Pfad-Leak in AGENTS.md muss abgelehnt werden"
    );

    // Positive control passes
    let clean_agents = format!("# AGENTS\n{}", "clean rule ".repeat(40));
    assert!(verify_identity_contract_texts(&good_soul, &clean_agents).is_ok());
}
