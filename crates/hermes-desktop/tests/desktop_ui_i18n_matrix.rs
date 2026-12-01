//! Phase 2 Track D — Desktop UI, i18n DE/EN Parity, Tauri v2 Schema/CSP & Asset Matrix.
//!
//! Pure static + parser verification against `crates/hermes-desktop/` sources:
//! - `ui/js/i18n.js`: full DE/EN catalog parity (>= 110 keys), legacy key preservation, domain coverage,
//!   `window.hermesTranslate` helper contract, duplicate/empty/placeholder guards.
//! - `tauri.conf.json` & `capabilities/default.json`: schema v2, version matching `CARGO_PKG_VERSION`, identifier, CSP
//!   hardening invariants (no unsafe remote script origins, no `unsafe-eval`, loopback-only connect/script,
//!   strict `object-src`/`base-uri`/`form-action`/`frame-ancestors`), icons & window dimensions.
//! - `ui/index.html`, `ui/css/app.css`, `ui/js/*`, `ui/vendor/*`: offline asset integrity, zero CDN links.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_crate_file(rel: &str) -> String {
    let path = crate_root().join(rel);
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

#[derive(Debug)]
struct ParsedCatalog {
    de: BTreeMap<String, String>,
    en: BTreeMap<String, String>,
    de_duplicates: Vec<String>,
    en_duplicates: Vec<String>,
}

/// Parses `window.HERMES_I18N = { de: { ... }, en: { ... } }` from `ui/js/i18n.js`
/// with full single-quote unescaping and duplicate key detection.
fn parse_i18n_catalog() -> ParsedCatalog {
    let src = read_crate_file("ui/js/i18n.js");
    let mut de = BTreeMap::new();
    let mut en = BTreeMap::new();
    let mut de_duplicates = Vec::new();
    let mut en_duplicates = Vec::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        De,
        En,
    }
    let mut section = Section::None;

    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line == "de: {" {
            section = Section::De;
            continue;
        }
        if line == "en: {" {
            section = Section::En;
            continue;
        }
        if line == "}," || line == "}" || line == "};" {
            if section != Section::None {
                section = Section::None;
            }
            continue;
        }
        if section == Section::None {
            continue;
        }
        if let Some((k_raw, v_raw)) = line.split_once(':') {
            let key = k_raw.trim().to_string();
            let val_trimmed = v_raw.trim().trim_end_matches(',').trim();
            let val = if let Some(inner) = val_trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
            {
                inner.replace("\\'", "'").replace("\\\\", "\\")
            } else if let Some(inner) = val_trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
            {
                inner.replace("\\\"", "\"").replace("\\\\", "\\")
            } else {
                panic!("unexpected value syntax for key `{key}` in i18n.js: {val_trimmed}");
            };
            match section {
                Section::De => {
                    if de.insert(key.clone(), val).is_some() {
                        de_duplicates.push(key);
                    }
                }
                Section::En => {
                    if en.insert(key.clone(), val).is_some() {
                        en_duplicates.push(key);
                    }
                }
                Section::None => {}
            }
        }
    }

    ParsedCatalog {
        de,
        en,
        de_duplicates,
        en_duplicates,
    }
}

fn parse_tauri_conf() -> serde_json::Value {
    let raw = read_crate_file("tauri.conf.json");
    serde_json::from_str(&raw).expect("tauri.conf.json must be valid JSON")
}

fn parse_csp_directives() -> BTreeMap<String, Vec<String>> {
    let conf = parse_tauri_conf();
    let csp = conf["app"]["security"]["csp"]
        .as_str()
        .expect("app.security.csp must be a string");
    let mut map = BTreeMap::new();
    for segment in csp.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let Some(directive) = parts.next() {
            let values = parts.map(ToString::to_string).collect();
            map.insert(directive.to_string(), values);
        }
    }
    map
}

fn extract_html_attr_values(html: &str, tag_prefix: &str, attr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("{attr}=\"");
    for line in html.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with(tag_prefix) {
            continue;
        }
        if let Some(start) = trimmed.find(&needle) {
            let rest = &trimmed[start + needle.len()..];
            if let Some(end) = rest.find('"') {
                out.push(rest[..end].to_string());
            }
        }
    }
    out
}

fn assert_keys_present_and_non_empty(cat: &ParsedCatalog, keys: &[&str]) {
    for &key in keys {
        let de_val = cat
            .de
            .get(key)
            .unwrap_or_else(|| panic!("missing DE i18n key `{key}`"));
        let en_val = cat
            .en
            .get(key)
            .unwrap_or_else(|| panic!("missing EN i18n key `{key}`"));
        assert!(!de_val.trim().is_empty(), "empty DE value for `{key}`");
        assert!(!en_val.trim().is_empty(), "empty EN value for `{key}`");
    }
}

// ============================================================================
// Section 1: i18n DE/EN Catalog Structure, Parity & Legacy Preservation (1..26)
// ============================================================================

#[test]
fn i18n_file_exists_and_declares_window_hermes_i18n() {
    let src = read_crate_file("ui/js/i18n.js");
    assert!(src.contains("window.HERMES_I18N = {"));
    assert!(src.contains("de: {"));
    assert!(src.contains("en: {"));
}

#[test]
fn i18n_catalog_has_at_least_110_keys_in_de_and_en() {
    let cat = parse_i18n_catalog();
    assert!(
        cat.de.len() >= 110,
        "expected >= 110 DE keys, found {}",
        cat.de.len()
    );
    assert!(
        cat.en.len() >= 110,
        "expected >= 110 EN keys, found {}",
        cat.en.len()
    );
}

#[test]
fn i18n_de_and_en_key_sets_are_strictly_identical() {
    let cat = parse_i18n_catalog();
    let de_keys: BTreeSet<&String> = cat.de.keys().collect();
    let en_keys: BTreeSet<&String> = cat.en.keys().collect();
    let missing_in_en: Vec<&&String> = de_keys.difference(&en_keys).collect();
    let missing_in_de: Vec<&&String> = en_keys.difference(&de_keys).collect();
    assert!(
        missing_in_en.is_empty(),
        "keys in DE but missing in EN: {missing_in_en:?}"
    );
    assert!(
        missing_in_de.is_empty(),
        "keys in EN but missing in DE: {missing_in_de:?}"
    );
    assert_eq!(cat.de.len(), cat.en.len());
}

#[test]
fn i18n_contains_zero_duplicate_keys_in_de_or_en() {
    let cat = parse_i18n_catalog();
    assert!(
        cat.de_duplicates.is_empty(),
        "duplicate DE keys: {:?}",
        cat.de_duplicates
    );
    assert!(
        cat.en_duplicates.is_empty(),
        "duplicate EN keys: {:?}",
        cat.en_duplicates
    );
}

#[test]
fn i18n_no_empty_or_whitespace_only_values() {
    let cat = parse_i18n_catalog();
    for (k, v) in &cat.de {
        assert!(!v.trim().is_empty(), "DE key `{k}` has empty value");
    }
    for (k, v) in &cat.en {
        assert!(!v.trim().is_empty(), "EN key `{k}` has empty value");
    }
}

#[test]
fn i18n_all_keys_follow_snake_case_identifier_convention() {
    let cat = parse_i18n_catalog();
    for key in cat.de.keys() {
        assert!(
            key.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "i18n key `{key}` violates snake_case identifier rule"
        );
        assert!(
            !key.starts_with('_') && !key.ends_with('_'),
            "i18n key `{key}` must not start/end with underscore"
        );
    }
}

#[test]
fn i18n_no_untranslated_todo_or_placeholder_markers() {
    let cat = parse_i18n_catalog();
    for (lang, map) in [("de", &cat.de), ("en", &cat.en)] {
        for (k, v) in map {
            let upper = v.to_ascii_uppercase();
            assert!(!upper.contains("TODO"), "{lang}.{k} contains TODO: {v}");
            assert!(!upper.contains("FIXME"), "{lang}.{k} contains FIXME: {v}");
            assert!(!v.contains("???"), "{lang}.{k} contains ???: {v}");
        }
    }
}

#[test]
fn i18n_has_balanced_braces_and_parentheses() {
    let src = read_crate_file("ui/js/i18n.js");
    let mut braces = 0i32;
    let mut parens = 0i32;
    let mut in_single = false;
    let mut escaped = false;
    for ch in src.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\\' {
                escaped = true;
            } else if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '{' => braces += 1,
            '}' => braces -= 1,
            '(' => parens += 1,
            ')' => parens -= 1,
            _ => {}
        }
        assert!(braces >= 0, "unbalanced closing brace in i18n.js");
        assert!(parens >= 0, "unbalanced closing paren in i18n.js");
    }
    assert!(!in_single, "unterminated string literal in i18n.js");
    assert_eq!(braces, 0, "unbalanced braces in i18n.js");
    assert_eq!(parens, 0, "unbalanced parens in i18n.js");
}

#[test]
fn i18n_preserves_legacy_navigation_rail_keys_exact_values() {
    let cat = parse_i18n_catalog();
    let expected = [
        ("rail_chat", "Chat", "Chat"),
        ("rail_center", "Command Center", "Command Center"),
        ("rail_command_center", "Command Center", "Command Center"),
        ("rail_skills", "Fähigkeiten", "Capabilities"),
        ("rail_capabilities", "Fähigkeiten", "Capabilities"),
        ("rail_bots", "Messaging", "Messaging"),
        ("rail_messaging", "Messaging", "Messaging"),
        ("rail_artifacts", "Artefakte", "Artifacts"),
        ("rail_cron", "Cron", "Cron"),
        ("rail_agents", "Agents", "Agents"),
        ("rail_settings", "Einstellungen", "Settings"),
        ("rail_info", "Über", "About"),
        ("rail_about", "Über", "About"),
    ];
    for (k, de, en) in expected {
        assert_eq!(cat.de.get(k).map(String::as_str), Some(de), "DE.{k}");
        assert_eq!(cat.en.get(k).map(String::as_str), Some(en), "EN.{k}");
    }
}

#[test]
fn i18n_preserves_legacy_chat_and_session_keys_exact_values() {
    let cat = parse_i18n_catalog();
    let expected = [
        ("new_session", "+ Neue Session", "+ New Session"),
        ("sessions_tab", "SESSIONS", "SESSIONS"),
        ("bots_tab", "BOTS", "BOTS"),
        (
            "composer_placeholder",
            "Nachricht an Hermes… (Enter senden, Shift+Enter Zeilenumbruch, / für Befehle)",
            "Message Hermes… (Enter to send, Shift+Enter newline, / for commands)",
        ),
        ("send_btn", "Senden", "Send"),
        ("stop_btn", "Stopp", "Stop"),
        ("terminal_toggle", "Terminal", "Terminal"),
        ("changed_files_title", "Geänderte Dateien", "Changed Files"),
        ("timeline_title", "Verlauf", "Timeline"),
        ("queue_label", "Warteschlange", "Queued"),
        ("status_connecting", "Verbinde…", "Connecting…"),
        ("model_loading", "Lade Modell…", "Loading model…"),
        ("profile_default", "Standard", "Default"),
    ];
    for (k, de, en) in expected {
        assert_eq!(cat.de.get(k).map(String::as_str), Some(de), "DE.{k}");
        assert_eq!(cat.en.get(k).map(String::as_str), Some(en), "EN.{k}");
    }
}

#[test]
fn i18n_preserves_legacy_artifacts_keys_exact_values() {
    let cat = parse_i18n_catalog();
    let expected = [
        ("art_all", "Alle Artefakte", "All Artifacts"),
        ("art_markdown", "Berichte & Pläne", "Reports & Plans"),
        ("art_code", "Generierter Code", "Generated Code"),
        ("art_images", "Bilder & Grafiken", "Images & Graphics"),
        ("art_documents", "Dokumente (PDF)", "Documents (PDF)"),
        ("art_links", "Links & URLs", "Links & URLs"),
    ];
    for (k, de, en) in expected {
        assert_eq!(cat.de.get(k).map(String::as_str), Some(de), "DE.{k}");
        assert_eq!(cat.en.get(k).map(String::as_str), Some(en), "EN.{k}");
    }
}

#[test]
fn i18n_preserves_legacy_capabilities_keys_exact_values() {
    let cat = parse_i18n_catalog();
    let expected = [
        ("cap_skills", "Skills-Katalog", "Skills Catalog"),
        ("cap_memory", "Gedächtnis & Persona", "Memory & Persona"),
        ("cap_mcp", "MCP-Server", "MCP Servers"),
        ("cap_toolsets", "Toolsets", "Toolsets"),
        ("cap_plugins", "Desktop-Plugins", "Desktop Plugins"),
        ("cap_connectors", "Connectors & Accounts", "Connectors & Accounts"),
    ];
    for (k, de, en) in expected {
        assert_eq!(cat.de.get(k).map(String::as_str), Some(de), "DE.{k}");
        assert_eq!(cat.en.get(k).map(String::as_str), Some(en), "EN.{k}");
    }
}

#[test]
fn i18n_domain_core_actions_primary_set_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "send", "stop", "reasoning", "search", "save", "cancel", "delete", "refresh", "copy",
            "close", "apply",
        ],
    );
}

#[test]
fn i18n_domain_core_actions_state_set_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "reset", "confirm", "export", "import", "retry", "loading", "empty", "enabled",
            "disabled", "active", "inactive",
        ],
    );
}

#[test]
fn i18n_domain_command_center_and_kanban_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "cc_title",
            "cc_goals",
            "cc_kanban",
            "cc_todo",
            "cc_in_progress",
            "cc_review",
            "cc_done",
            "cc_blocked",
            "cc_new_goal",
            "cc_verify",
            "cc_heartbeat",
        ],
    );
}

#[test]
fn i18n_domain_dashboard_and_telemetry_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "dash_title",
            "dash_overview",
            "dash_health",
            "dash_sessions",
            "dash_tokens",
            "dash_cache_hits",
            "dash_platforms",
            "dash_plugins",
            "dash_mcp",
            "dash_uptime",
            "dash_open_webapp",
        ],
    );
}

#[test]
fn i18n_domain_test_controller_core_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "tc_title",
            "tc_run",
            "tc_trends",
            "tc_score",
            "tc_regressions",
            "tc_failures",
            "tc_repro_verified",
        ],
    );
}

#[test]
fn i18n_domain_test_controller_suites_and_alignment_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "tc_suite_soul",
            "tc_suite_agents",
            "tc_suite_security",
            "tc_suite_memory",
            "tc_suite_agent",
            "tc_suite_multi_agent",
            "align_gate_title",
            "align_pass",
            "align_fail",
        ],
    );
}

#[test]
fn i18n_domain_plugins_and_commands_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "plug_disk_cleanup",
            "plug_security_guidance",
            "plug_native",
            "plug_bridge",
            "cmd_palette",
            "cmd_registry",
        ],
    );
}

#[test]
fn i18n_domain_security_keys_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "sec_audit",
            "sec_approvals",
            "sec_sandbox",
            "sec_vault",
            "sec_pairing",
        ],
    );
}

#[test]
fn i18n_domain_updater_keys_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "upd_title",
            "upd_check",
            "upd_apply",
            "upd_channel_nix",
            "upd_channel_github",
            "upd_channel_docker",
            "upd_channel_git",
        ],
    );
}

#[test]
fn i18n_domain_error_messages_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &["err_generic", "err_network", "err_unauthorized", "err_blocked"],
    );
}

#[test]
fn i18n_domain_timestamps_export_and_fork_complete() {
    let cat = parse_i18n_catalog();
    assert_keys_present_and_non_empty(
        &cat,
        &[
            "msg_role_user",
            "msg_role_assistant",
            "msg_role_system",
            "chat_fork_btn",
            "chat_fork_tooltip",
            "chat_export_btn",
            "chat_export_tooltip",
            "export_markdown",
            "export_html",
            "export_json",
            "export_saved",
            "export_no_session",
            "fork_session_action",
            "fork_from_msg_tooltip",
            "fork_toast_done",
            "fork_from_msg_toast",
            "fork_no_session",
            "fork_provenance_prefix",
            "fork_open_parent",
        ],
    );
    assert_eq!(cat.de["msg_role_user"], "Du");
    assert_eq!(cat.en["msg_role_user"], "You");
    assert_eq!(cat.de["fork_provenance_prefix"], "Verzweigt aus");
    assert_eq!(cat.en["fork_provenance_prefix"], "Forked from");
}

#[test]
fn i18n_de_and_en_actually_diverge_for_localized_terms() {
    let cat = parse_i18n_catalog();
    let mut localized_count = 0usize;
    for (k, de_val) in &cat.de {
        if let Some(en_val) = cat.en.get(k)
            && de_val != en_val
        {
            localized_count += 1;
        }
    }
    assert!(
        localized_count >= 90,
        "expected >= 90 distinct DE vs EN translations, found {localized_count}"
    );
}

#[test]
fn i18n_german_error_strings_are_proper_german_sentences() {
    let cat = parse_i18n_catalog();
    assert!(cat.de["err_generic"].contains("Fehler"));
    assert!(cat.de["err_network"].contains("Netzwerk"));
    assert!(cat.de["err_unauthorized"].contains("autorisiert"));
    assert!(cat.de["err_blocked"].contains("blockiert"));
}

#[test]
fn i18n_english_error_strings_are_proper_english_sentences() {
    let cat = parse_i18n_catalog();
    assert!(cat.en["err_generic"].to_ascii_lowercase().contains("error"));
    assert!(cat.en["err_network"].to_ascii_lowercase().contains("network"));
    assert!(cat.en["err_unauthorized"].to_ascii_lowercase().contains("unauthorized"));
    assert!(cat.en["err_blocked"].to_ascii_lowercase().contains("blocked"));
}

#[test]
fn i18n_exports_hermes_translate_helper_with_fallback_chain() {
    let src = read_crate_file("ui/js/i18n.js");
    assert!(src.contains("window.hermesTranslate = function(lang, key, fallback)"));
    assert!(src.contains("catalogs.de"));
    assert!(src.contains("catalogs.en"));
    assert!(src.contains("hasOwnProperty.call"));
    assert!(src.contains("fallback"));
}

// ============================================================================
// Section 2: Tauri v2 Config Schema, Version & Security / CSP Matrix (27..48)
// ============================================================================

#[test]
fn tauri_conf_is_valid_json_object() {
    let conf = parse_tauri_conf();
    assert!(conf.is_object(), "tauri.conf.json root must be a JSON object");
}

#[test]
fn tauri_conf_schema_targets_tauri_v2() {
    let conf = parse_tauri_conf();
    assert_eq!(
        conf["$schema"].as_str(),
        Some("https://schema.tauri.app/config/2")
    );
}

#[test]
fn tauri_conf_version_matches_0_3_2_and_cargo_pkg() {
    let conf = parse_tauri_conf();
    let ver = conf["version"].as_str().expect("version string");
    assert_eq!(ver, env!("CARGO_PKG_VERSION"));
    assert_eq!(ver, env!("CARGO_PKG_VERSION"));
}

#[test]
fn tauri_conf_product_name_is_rainbow_hermes() {
    let conf = parse_tauri_conf();
    assert_eq!(conf["productName"].as_str(), Some("Rainbow Hermes"));
}

#[test]
fn tauri_conf_identifier_is_valid_reverse_dns() {
    let conf = parse_tauri_conf();
    let id = conf["identifier"].as_str().expect("identifier string");
    assert_eq!(id, "b1ackbu2n51.rainbow-hermes");
    assert!(id.contains('.'));
    assert!(
        id.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    );
}

#[test]
fn tauri_conf_frontend_dist_points_to_existing_ui_dir() {
    let conf = parse_tauri_conf();
    let dist = conf["build"]["frontendDist"]
        .as_str()
        .expect("build.frontendDist string");
    assert_eq!(dist, "ui");
    assert!(crate_root().join(dist).is_dir());
}

#[test]
fn tauri_conf_with_global_tauri_disabled() {
    let conf = parse_tauri_conf();
    assert_eq!(conf["app"]["withGlobalTauri"].as_bool(), Some(false));
}

#[test]
fn tauri_conf_windows_array_is_valid_and_bounded() {
    let conf = parse_tauri_conf();
    let windows = conf["app"]["windows"]
        .as_array()
        .expect("app.windows must be an array");
    for win in windows {
        if let Some(w) = win.get("width").and_then(|v| v.as_f64()) {
            assert!((200.0..=7680.0).contains(&w), "invalid window width: {w}");
        }
        if let Some(h) = win.get("height").and_then(|v| v.as_f64()) {
            assert!((60.0..=4320.0).contains(&h), "invalid window height: {h}");
        }
    }
}

#[test]
fn tauri_conf_csp_is_present_and_non_empty() {
    let conf = parse_tauri_conf();
    let csp = conf["app"]["security"]["csp"]
        .as_str()
        .expect("app.security.csp must be present");
    assert!(!csp.trim().is_empty());
}

#[test]
fn tauri_conf_csp_default_src_is_self_and_loopback_only() {
    let directives = parse_csp_directives();
    let vals = directives
        .get("default-src")
        .expect("default-src directive required");
    assert!(vals.iter().any(|v| v == "'self'"));
    for v in vals {
        assert_ne!(v, "*", "wildcard * forbidden in default-src");
        assert!(
            !v.starts_with("https://"),
            "remote https origin forbidden in default-src: {v}"
        );
        if v.starts_with("http://") {
            assert!(
                v.starts_with("http://127.0.0.1:") || v.starts_with("http://localhost:"),
                "non-loopback http origin in default-src: {v}"
            );
        }
    }
}

#[test]
fn tauri_conf_csp_script_src_blocks_unsafe_eval_and_remote_origins() {
    let directives = parse_csp_directives();
    let vals = directives
        .get("script-src")
        .expect("script-src directive required");
    assert!(vals.iter().any(|v| v == "'self'"));
    for v in vals {
        assert_ne!(v, "'unsafe-eval'", "unsafe-eval must never be allowed in script-src");
        assert_ne!(v, "'unsafe-inline'", "unsafe-inline must never be allowed in script-src");
        assert_ne!(v, "*", "wildcard * forbidden in script-src");
        assert!(
            !v.starts_with("https://"),
            "external https script origin forbidden: {v}"
        );
        assert!(
            !v.starts_with("data:"),
            "data: script origin forbidden: {v}"
        );
        if v.starts_with("http://") {
            assert!(
                v.starts_with("http://127.0.0.1:") || v.starts_with("http://localhost:"),
                "non-loopback script origin forbidden: {v}"
            );
        }
    }
}

#[test]
fn tauri_conf_csp_script_src_forbids_unsafe_inline_while_style_src_keeps_inline() {
    let directives = parse_csp_directives();
    let script_vals = directives
        .get("script-src")
        .expect("script-src directive required");
    assert!(
        !script_vals.iter().any(|v| v == "'unsafe-inline'"),
        "script-src must not contain 'unsafe-inline': {script_vals:?}"
    );
    assert!(script_vals.iter().any(|v| v == "'self'"));
    assert!(script_vals.iter().any(|v| v == "http://127.0.0.1:*"));
    assert!(script_vals.iter().any(|v| v == "http://localhost:*"));

    let style_vals = directives
        .get("style-src")
        .expect("style-src directive required");
    assert!(
        style_vals.iter().any(|v| v == "'unsafe-inline'"),
        "style-src should keep 'unsafe-inline' for dynamic theme variables"
    );
}

#[test]
fn tauri_conf_csp_style_src_blocks_remote_origins() {
    let directives = parse_csp_directives();
    let vals = directives
        .get("style-src")
        .expect("style-src directive required");
    assert!(vals.iter().any(|v| v == "'self'"));
    for v in vals {
        assert_ne!(v, "*");
        assert!(!v.starts_with("https://"), "remote style origin forbidden: {v}");
    }
}

#[test]
fn tauri_conf_csp_connect_src_restricts_http_and_ws_to_loopback() {
    let directives = parse_csp_directives();
    let vals = directives
        .get("connect-src")
        .expect("connect-src directive required");
    assert!(vals.iter().any(|v| v == "'self'"));
    assert!(vals.iter().any(|v| v == "ws://127.0.0.1:*"));
    assert!(vals.iter().any(|v| v == "ws://localhost:*"));
    for v in vals {
        assert_ne!(v, "*");
        assert!(!v.starts_with("https://"), "remote connect-src forbidden: {v}");
        assert!(!v.starts_with("wss://"), "remote wss connect-src forbidden: {v}");
    }
}

#[test]
fn tauri_conf_csp_img_src_allows_self_data_blob_and_loopback_only() {
    let directives = parse_csp_directives();
    let vals = directives
        .get("img-src")
        .expect("img-src directive required");
    assert!(vals.iter().any(|v| v == "'self'"));
    assert!(vals.iter().any(|v| v == "data:"));
    assert!(vals.iter().any(|v| v == "blob:"));
    for v in vals {
        assert_ne!(v, "*");
        assert!(!v.starts_with("https://"), "external img-src forbidden: {v}");
    }
}

#[test]
fn tauri_conf_csp_forbids_plugins_via_object_src_none() {
    let directives = parse_csp_directives();
    assert_eq!(
        directives.get("object-src").map(Vec::as_slice),
        Some(&["'none'".to_string()][..])
    );
}

#[test]
fn tauri_conf_csp_locks_base_uri_to_self() {
    let directives = parse_csp_directives();
    assert_eq!(
        directives.get("base-uri").map(Vec::as_slice),
        Some(&["'self'".to_string()][..])
    );
}

#[test]
fn tauri_conf_csp_locks_form_action_to_self() {
    let directives = parse_csp_directives();
    assert_eq!(
        directives.get("form-action").map(Vec::as_slice),
        Some(&["'self'".to_string()][..])
    );
}

#[test]
fn tauri_conf_csp_blocks_clickjacking_via_frame_ancestors_none() {
    let directives = parse_csp_directives();
    assert_eq!(
        directives.get("frame-ancestors").map(Vec::as_slice),
        Some(&["'none'".to_string()][..])
    );
}

#[test]
fn tauri_conf_bundle_icons_all_exist_and_are_non_empty() {
    let conf = parse_tauri_conf();
    let icons = conf["bundle"]["icon"]
        .as_array()
        .expect("bundle.icon array required");
    assert!(icons.len() >= 3, "expected at least 3 icon assets");
    for icon in icons {
        let rel = icon.as_str().expect("icon path string");
        let full = crate_root().join(rel);
        assert!(full.is_file(), "missing icon file: {}", full.display());
        assert!(
            fs::metadata(&full).unwrap().len() > 0,
            "icon file is empty: {}",
            full.display()
        );
    }
}

#[test]
fn tauri_capabilities_default_json_is_valid_and_loopback_only() {
    let raw = read_crate_file("capabilities/default.json");
    let cap: serde_json::Value =
        serde_json::from_str(&raw).expect("capabilities/default.json must be valid JSON");
    assert_eq!(cap["identifier"].as_str(), Some("hermes-local-gateway"));
    let urls = cap["remote"]["urls"]
        .as_array()
        .expect("remote.urls must be an array");
    assert!(!urls.is_empty());
    for url in urls {
        let s = url.as_str().expect("url string");
        assert!(
            s.starts_with("http://127.0.0.1:") || s.starts_with("http://localhost:"),
            "non-loopback capability URL forbidden: {s}"
        );
    }
}

#[test]
fn tauri_capabilities_covers_all_shell_windows_and_permissions() {
    let raw = read_crate_file("capabilities/default.json");
    let cap: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let windows: Vec<&str> = cap["windows"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for required in ["main", "quick-entry", "pet-overlay", "wake-indicator", "lm-monitor"] {
        assert!(
            windows.contains(&required),
            "missing window `{required}` in capabilities/default.json"
        );
    }
    let perms = cap["permissions"].as_array().unwrap();
    assert!(perms.iter().any(|p| p.as_str() == Some("core:default")));
}

#[test]
fn shell_rs_aux_window_dimensions_are_positive_and_sane() {
    let src = read_crate_file("src/shell.rs");
    for (label, width, height) in [
        ("\"quick-entry\"", "width: 640.0", "height: 240.0"),
        ("\"pet-overlay\"", "width: 260.0", "height: 260.0"),
        ("\"wake-indicator\"", "width: 300.0", "height: 68.0"),
        ("\"lm-monitor\"", "width: 1120.0", "height: 760.0"),
    ] {
        assert!(src.contains(label), "missing aux window {label} in shell.rs");
        assert!(src.contains(width), "missing {width} for {label} in shell.rs");
        assert!(src.contains(height), "missing {height} for {label} in shell.rs");
    }
}

#[test]
fn shell_rs_never_uses_js_window_eval_for_deep_links() {
    let src = read_crate_file("src/shell.rs");
    assert!(
        !src.contains(".eval("),
        "shell.rs must deliver deep links via Tauri IPC/events, never .eval()"
    );
}

// ============================================================================
// Section 3: Embedded UI Assets, HTML/CSS/JS Integrity & Offline Rules (49..64)
// ============================================================================

#[test]
fn ui_index_html_exists_and_has_valid_document_skeleton() {
    let html = read_crate_file("ui/index.html");
    assert!(html.trim_start().starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<meta charset=\"UTF-8\">"));
    assert!(html.contains("<meta name=\"viewport\""));
    assert!(html.contains("<title>"));
    assert!(html.contains("</html>"));
}

#[test]
fn ui_index_html_references_no_external_cdn_scripts_or_stylesheets() {
    let html = read_crate_file("ui/index.html");
    for script in extract_html_attr_values(&html, "<script ", "src") {
        assert!(
            !script.starts_with("http://")
                && !script.starts_with("https://")
                && !script.starts_with("//"),
            "external CDN script forbidden in offline UI: {script}"
        );
    }
    for css in extract_html_attr_values(&html, "<link ", "href") {
        assert!(
            !css.starts_with("http://")
                && !css.starts_with("https://")
                && !css.starts_with("//"),
            "external CDN stylesheet forbidden in offline UI: {css}"
        );
    }
}

#[test]
fn ui_index_html_every_script_src_resolves_to_existing_non_empty_file() {
    let html = read_crate_file("ui/index.html");
    let ui_root = crate_root().join("ui");
    let scripts = extract_html_attr_values(&html, "<script ", "src");
    assert!(
        scripts.len() >= 20,
        "expected >= 20 local script tags, found {}",
        scripts.len()
    );
    for src in scripts {
        let rel = src.trim_start_matches('/');
        let target = ui_root.join(rel);
        assert!(
            target.is_file(),
            "referenced script missing on disk: {} (from {src})",
            target.display()
        );
        assert!(
            fs::metadata(&target).unwrap().len() > 0,
            "referenced script is empty: {}",
            target.display()
        );
    }
}

#[test]
fn ui_index_html_every_stylesheet_href_resolves_to_existing_non_empty_file() {
    let html = read_crate_file("ui/index.html");
    let ui_root = crate_root().join("ui");
    let sheets = extract_html_attr_values(&html, "<link ", "href");
    assert!(
        sheets.len() >= 3,
        "expected >= 3 local stylesheet links, found {}",
        sheets.len()
    );
    for href in sheets {
        let rel = href.trim_start_matches('/');
        let target = ui_root.join(rel);
        assert!(
            target.is_file(),
            "referenced stylesheet missing on disk: {} (from {href})",
            target.display()
        );
        assert!(
            fs::metadata(&target).unwrap().len() > 0,
            "referenced stylesheet is empty: {}",
            target.display()
        );
    }
}

#[test]
fn ui_index_html_loads_i18n_js_before_app_extras_js() {
    let html = read_crate_file("ui/index.html");
    let i18n_pos = html
        .find("/js/i18n.js")
        .expect("i18n.js script tag required");
    let extras_pos = html
        .find("/js/app-extras.js")
        .expect("app-extras.js script tag required");
    assert!(
        i18n_pos < extras_pos,
        "i18n.js must load before app-extras.js"
    );
}

#[test]
fn ui_index_html_loads_bootstrap_early_before_all_app_scripts() {
    let html = read_crate_file("ui/index.html");
    let boot_pos = html
        .find("/js/bootstrap-early.js")
        .expect("bootstrap-early.js required");
    let core_pos = html
        .find("/js/app-core.js")
        .expect("app-core.js required");
    assert!(boot_pos < core_pos);
}

#[test]
fn ui_index_html_contains_core_interactive_dom_landmarks() {
    let html = read_crate_file("ui/index.html");
    for id in [
        "id=\"main-view\"",
        "id=\"top-header-bar\"",
        "id=\"active-model-name\"",
        "id=\"active-profile-name\"",
        "id=\"session-context-menu\"",
        "id=\"btn-params-trigger\"",
        "id=\"btn-notif-trigger\"",
        "id=\"btn-layout-trigger\"",
    ] {
        assert!(html.contains(id), "missing DOM landmark {id} in index.html");
    }
}

#[test]
fn ui_css_app_css_exists_and_defines_core_design_tokens() {
    let css = read_crate_file("ui/css/app.css");
    assert!(css.len() > 1024, "app.css unexpectedly small");
    assert!(css.contains("--midground"));
    assert!(css.contains("--accent"));
    assert!(css.contains("--border"));
}

#[test]
fn ui_css_top_header_does_not_clip_dropdowns_with_overflow_x_auto() {
    let css = read_crate_file("ui/css/app.css");
    if let Some(idx) = css.find(".top-header {") {
        let block = &css[idx..];
        let end = block.find('}').unwrap_or(block.len());
        let rule = &block[..end];
        assert!(
            !rule.contains("overflow-x: auto"),
            ".top-header must not use overflow-x: auto (clips dropdowns)"
        );
    }
}

#[test]
fn ui_vendor_markdown_and_sanitizer_assets_present() {
    for rel in [
        "ui/vendor/marked.min.js",
        "ui/vendor/purify.min.js",
        "ui/vendor/highlight.min.js",
        "ui/vendor/github-dark.min.css",
    ] {
        let p = crate_root().join(rel);
        assert!(p.is_file(), "missing vendor asset: {}", p.display());
        assert!(fs::metadata(&p).unwrap().len() > 100);
    }
}

#[test]
fn ui_vendor_terminal_and_qr_assets_present() {
    for rel in [
        "ui/vendor/xterm.css",
        "ui/vendor/xterm.min.js",
        "ui/vendor/xterm-addon-fit.min.js",
        "ui/vendor/qrcode.min.js",
    ] {
        let p = crate_root().join(rel);
        assert!(p.is_file(), "missing vendor asset: {}", p.display());
        assert!(fs::metadata(&p).unwrap().len() > 100);
    }
}

#[test]
fn ui_modular_controller_scripts_all_present_and_non_empty() {
    for file in [
        "bootstrap-early.js",
        "i18n.js",
        "diff-card.js",
        "timeline-rail.js",
        "queue-panel.js",
        "subagent-panel.js",
        "settings-panel.js",
        "themes-compat.js",
        "native-bridge.js",
        "pane-shell.js",
        "artifacts-preview.js",
        "capabilities-panel.js",
        "offline-mode.js",
        "pet-mascot.js",
        "pet-drag.js",
        "chat-stream.js",
        "status-metrics.js",
        "lm-monitor-panel.js",
        "version-banner.js",
    ] {
        let p = crate_root().join("ui/js").join(file);
        assert!(p.is_file(), "missing UI module: {}", p.display());
        assert!(fs::metadata(&p).unwrap().len() > 50);
    }
}

#[test]
fn ui_app_split_bundle_scripts_all_present_and_non_empty() {
    for file in [
        "app-core.js",
        "app-composer.js",
        "app-panels.js",
        "app-events.js",
        "app-extras.js",
    ] {
        let p = crate_root().join("ui/js").join(file);
        assert!(p.is_file(), "missing app split script: {}", p.display());
        assert!(fs::metadata(&p).unwrap().len() > 100);
    }
}

#[test]
fn ui_app_extras_consumes_window_hermes_i18n_catalog() {
    let src = read_crate_file("ui/js/app-extras.js");
    assert!(src.contains("window.HERMES_I18N"));
    assert!(src.contains("function applyLanguage()"));
    assert!(src.contains("function cycleLang()"));
}

#[test]
fn ui_js_files_are_valid_utf8_without_utf8_bom() {
    let js_dir = crate_root().join("ui/js");
    let mut count = 0usize;
    for entry in fs::read_dir(&js_dir).expect("read ui/js").flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("js") {
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        assert!(
            !bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            "UTF-8 BOM not allowed in {}",
            path.display()
        );
        assert!(
            std::str::from_utf8(&bytes).is_ok(),
            "invalid UTF-8 in {}",
            path.display()
        );
        count += 1;
    }
    assert!(count >= 20, "expected >= 20 JS files in ui/js");
}

#[test]
fn ui_all_referenced_assets_stay_within_ui_root_no_traversal() {
    let html = read_crate_file("ui/index.html");
    let ui_root = crate_root().join("ui");
    let mut refs = extract_html_attr_values(&html, "<script ", "src");
    refs.extend(extract_html_attr_values(&html, "<link ", "href"));
    for r in refs {
        assert!(!r.contains(".."), "path traversal in UI asset ref: {r}");
        let rel = Path::new(r.trim_start_matches('/'));
        assert!(ui_root.join(rel).starts_with(&ui_root));
    }
}
