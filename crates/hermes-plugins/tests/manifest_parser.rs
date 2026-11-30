//! WP-2.1 manifest parser + kind dispatch — integration tests against the 107 real upstream
//! `plugin.yaml` fixtures in `tests/fixtures/manifests` (see its README for provenance).

use std::path::{Path, PathBuf};

use anyhow::Context;
use hermes_plugins::manifest::{
    PluginKind, PluginManifest, classify_kind, detect_upstream_kind_from_source, discover_plugins,
    parse_manifest_text,
};

/// Root of the copied upstream fixtures.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/manifests");

/// All `plugin.yaml` files under the fixture root, sorted for deterministic output.
fn fixture_manifest_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_yaml(Path::new(FIXTURES), &mut files);
    files.sort();
    files
}

fn collect_yaml(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_yaml(&path, out);
        } else if path.file_name().is_some_and(|name| name == "plugin.yaml") {
            out.push(path);
        }
    }
}

/// Parse one fixture file; `rel` is its path relative to the fixture root.
fn parse_fixture(file: &Path) -> anyhow::Result<hermes_plugins::manifest::ManifestParse> {
    let rel = file.strip_prefix(FIXTURES).unwrap_or(file);
    let dir_name = file
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", rel.display()))?;
    parse_manifest_text(&text, &dir_name)
}

#[test]
fn fixtures_contain_all_107_upstream_manifests() {
    let files = fixture_manifest_files();
    assert_eq!(
        files.len(),
        107,
        "fixture set must be the complete upstream manifest inventory"
    );
}

/// Parser against ALL 107 real manifests: 100% (107/107) must parse clean with zero failures.
#[test]
fn parse_all_107_fixtures_at_least_90_percent_clean() {
    let files = fixture_manifest_files();
    assert_eq!(files.len(), 107);

    let mut failures: Vec<(String, String)> = Vec::new();
    for file in &files {
        match parse_fixture(file) {
            Ok(_) => {}
            Err(err) => {
                let rel = file.strip_prefix(FIXTURES).unwrap_or(file);
                failures.push((rel.to_string_lossy().into_owned(), err.to_string()));
            }
        }
    }

    // Every failure must be visible in the test output with its reason.
    for (rel, reason) in &failures {
        eprintln!("PARSE FAILURE {rel}: {reason}");
    }
    let clean = files.len() - failures.len();
    println!("parse-clean: {clean}/{}", files.len());

    assert!(
        failures.is_empty(),
        "expected all {} fixtures to parse clean, got {} failures (listed above)",
        files.len(),
        failures.len()
    );
}

/// Discovery over the fixture root: all 107 manifests found, zero per-file errors.
#[test]
fn discovery_over_fixture_root_finds_all_107_without_errors() {
    let discovery = discover_plugins(Path::new(FIXTURES));
    assert_eq!(discovery.plugins.len(), 107);
    assert!(
        discovery.errors.is_empty(),
        "unexpected parse errors: {:?}",
        discovery.errors
    );

    // Registry keys follow the upstream scheme (cat/name for category plugins, name otherwise).
    let by_key: std::collections::HashMap<&str, &hermes_plugins::manifest::DiscoveredPlugin> =
        discovery
            .plugins
            .iter()
            .map(|p| (p.key.as_str(), p))
            .collect();
    assert_eq!(by_key["memory/byterover"].rel_dir, "memory/byterover");
    assert_eq!(by_key["platforms/telegram"].key, "platforms/telegram");
    assert_eq!(by_key["disk-cleanup"].rel_dir, "disk-cleanup");
}

/// Kind classification for at least one representative real manifest per kind family.
#[test]
fn kind_classification_representative_fixtures() {
    let discovery = discover_plugins(Path::new(FIXTURES));
    let by_key: std::collections::HashMap<&str, &hermes_plugins::manifest::DiscoveredPlugin> =
        discovery
            .plugins
            .iter()
            .map(|p| (p.key.as_str(), p))
            .collect();

    // memory/byterover — no kind field; the memory/ category dir routes it to provider discovery.
    let byterover = &by_key["memory/byterover"];
    assert_eq!(byterover.kind(), PluginKind::MemoryProvider);
    assert_eq!(
        byterover.manifest.config_keys,
        vec!["memory.byterover", "memory.provider_config"]
    );

    // model-providers/anthropic — explicit kind: model-provider.
    let anthropic = &by_key["model-providers/anthropic"];
    assert_eq!(anthropic.kind(), PluginKind::ModelProvider);
    assert_eq!(anthropic.manifest.normalized_kind(), "model-provider");

    // platforms/telegram — explicit kind: platform, env-spec metadata parsed.
    let telegram = &by_key["platforms/telegram"];
    assert_eq!(telegram.kind(), PluginKind::PlatformAdapter);
    assert_eq!(telegram.manifest.label.as_deref(), Some("Telegram"));
    assert_eq!(telegram.manifest.requires_env.len(), 1);
    assert_eq!(
        telegram.manifest.requires_env[0].name(),
        Some("TELEGRAM_BOT_TOKEN")
    );

    // image_gen/openai — manifest says kind: backend, but the image_gen/ category dir wins.
    let openai_img = &by_key["image_gen/openai"];
    assert_eq!(openai_img.kind(), PluginKind::ImageGen);
    assert_eq!(openai_img.manifest.normalized_kind(), "backend");

    // delegation/default — same: kind: backend, directory routes to the delegation family.
    let default_delegation = &by_key["delegation/default"];
    assert_eq!(default_delegation.kind(), PluginKind::Delegation);

    // disk-cleanup — general plugin with hooks (provides_hooks).
    let disk_cleanup = &by_key["disk-cleanup"];
    assert_eq!(disk_cleanup.kind(), PluginKind::General);
    assert_eq!(
        disk_cleanup.manifest.effective_provides_hooks(),
        ["pre_tool_call", "post_tool_call", "on_session_end"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
            .as_slice()
    );

    // google_meet — general plugin with kind: standalone, tools + hooks + OS gate.
    let meet = &by_key["google_meet"];
    assert_eq!(meet.kind(), PluginKind::General);
    assert!(!meet.manifest.provides_tools.is_empty());
    assert_eq!(meet.manifest.platforms, vec!["linux", "macos"]);

    // web/tavily — backend family (pluggable core-tool backend) stays General.
    let tavily = &by_key["web/tavily"];
    assert_eq!(tavily.kind(), PluginKind::General);
    assert_eq!(tavily.manifest.provides_web_providers, vec!["tavily"]);

    // Kind-family distribution across all 107 fixtures (sanity check of the dispatch).
    let mut counts = std::collections::BTreeMap::<PluginKind, usize>::new();
    for plugin in &discovery.plugins {
        *counts.entry(plugin.kind()).or_insert(0) += 1;
    }
    println!("kind distribution: {:?}", counts);
    assert_eq!(counts[&PluginKind::MemoryProvider], 2); // byterover, retaindb
    assert_eq!(counts[&PluginKind::ModelProvider], 39);
    assert_eq!(counts[&PluginKind::PlatformAdapter], 27);
    assert_eq!(counts[&PluginKind::ImageGen], 8);
    assert_eq!(counts[&PluginKind::Delegation], 1);
    assert_eq!(counts[&PluginKind::General], 30); // backends + top-level general plugins
}

/// Synthetic kind classification: context_engine (no fixture exists upstream), unknown kind
/// values, and explicit kinds outside their category dirs.
#[test]
fn kind_classification_synthetic_cases() {
    let mut manifest = PluginManifest::default();

    // context_engine/<name>/ — dedicated provider discovery (upstream has no such fixture).
    assert_eq!(
        classify_kind(&manifest, Some("context_engine"), None),
        PluginKind::ContextEngine
    );

    // Unknown kind value → treated as standalone/General (upstream warns and continues).
    manifest.kind = Some("warp-drive".to_string());
    assert_eq!(classify_kind(&manifest, None, None), PluginKind::General);
    assert_eq!(manifest.normalized_kind(), "standalone");

    // Explicit model-provider / platform outside their category dirs still classify correctly.
    manifest.kind = Some("model-provider".to_string());
    assert_eq!(
        classify_kind(&manifest, None, None),
        PluginKind::ModelProvider
    );
    manifest.kind = Some("platform".to_string());
    assert_eq!(
        classify_kind(&manifest, None, None),
        PluginKind::PlatformAdapter
    );

    // Category dir wins over an explicit kind (upstream dedicated discovery).
    manifest.kind = Some("standalone".to_string());
    assert_eq!(
        classify_kind(&manifest, Some("memory"), None),
        PluginKind::MemoryProvider
    );

    // Source-marker auto-detection only applies when no kind is declared.
    manifest.kind = None;
    let model_src = "def register(ctx):\n    ctx.register_provider(ProviderProfile())\n";
    assert_eq!(
        classify_kind(&manifest, None, Some(model_src)),
        PluginKind::ModelProvider
    );
    let memory_src = "class RetainDb(MemoryProvider): ...";
    // exclusive markers outside a category dir stay General in this port's six-family scheme.
    assert_eq!(
        classify_kind(&manifest, None, Some(memory_src)),
        PluginKind::General
    );
    assert_eq!(
        detect_upstream_kind_from_source(memory_src),
        Some("exclusive")
    );
}

/// Roundtrip/stability: parse → serialize (JSON) → re-parse yields an identical manifest;
/// parsing twice from the same text is stable. Uses platforms/telegram, the richest fixture
/// (folded-scalar description + env-spec mappings).
#[test]
fn roundtrip_and_stability() {
    let file = Path::new(FIXTURES).join("platforms/telegram/plugin.yaml");
    let first = parse_fixture(&file).expect("parse telegram manifest");

    // JSON value roundtrip.
    let value = serde_json::to_value(&first.manifest).expect("serialize");
    let second: PluginManifest = serde_json::from_value(value).expect("deserialize");
    assert_eq!(first.manifest, second, "JSON roundtrip must be lossless");

    // Double-parse stability.
    let text = std::fs::read_to_string(&file).unwrap();
    let again = parse_manifest_text(&text, "telegram").expect("re-parse");
    assert_eq!(first.manifest, again.manifest);
    assert_eq!(first.unknown_fields, again.unknown_fields);

    // Spot-check the parsed content survived.
    assert_eq!(second.name, "telegram-platform");
    assert_eq!(second.label.as_deref(), Some("Telegram"));
    assert!(second.description.contains("python-telegram-bot"));
}

/// Unknown-field tolerance: a synthetic manifest with extra keys parses fine and the extras
/// are reported (upstream forward-compat contract: warn, never fail).
#[test]
fn unknown_fields_are_tolerated() {
    let text = r#"
name: future-proof
version: 1.0.0
description: has fields this build does not know yet
brand_new_feature: [1, 2, 3]
mystery_block:
  alpha: beta
"#;
    let parsed =
        parse_manifest_text(text, "future-proof").expect("must parse despite unknown keys");
    assert_eq!(parsed.manifest.name, "future-proof");
    assert_eq!(parsed.manifest.version, "1.0.0");
    assert_eq!(
        parsed.unknown_fields,
        vec!["brand_new_feature".to_string(), "mystery_block".to_string()]
    );

    // And the unknown keys do not leak into known fields or break roundtripping of known ones.
    let value = serde_json::to_value(&parsed.manifest).expect("serialize");
    assert!(value.get("brand_new_feature").is_none());
}

#[test]
fn multibyte_utf8_description_and_long_fields_parse_without_panic() {
    let long_utf8 = "Übung 🚀 — 日本語テスト — ".repeat(60);
    let text = format!(
        "name: utf8-plugin\nversion: 0.2.5\ndescription: \"{long_utf8}\"\n"
    );
    let parsed = parse_manifest_text(&text, "utf8-plugin").expect("UTF-8 manifest must parse");
    assert_eq!(parsed.manifest.name, "utf8-plugin");
    assert!(parsed.manifest.description.contains("🚀"));
    assert!(parsed.manifest.description.contains("日本語テスト"));
}
