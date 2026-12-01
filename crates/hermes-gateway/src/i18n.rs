//! A-15f: Complete DE/EN Internationalization (i18n) Catalog for Rainbow Hermes.
//!
//! Maintains strict 1:1 key symmetry between German (`de`, default) and English (`en`),
//! matching `crates/hermes-desktop/ui/js/i18n.js` plus the legacy RPC key `settings`.

use std::collections::BTreeSet;

use axum::extract::{Path as AxumPath, Query};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Map, Value, json};

const SUPPORTED_LANGUAGES: &[&str] = &["de", "en"];

const DE_ENTRIES: &[(&str, &str)] = &[
    // Navigation & Rail
    ("rail_chat", "Chat"),
    ("rail_center", "Command Center"),
    ("rail_command_center", "Command Center"),
    ("rail_skills", "Fähigkeiten"),
    ("rail_capabilities", "Fähigkeiten"),
    ("rail_bots", "Messaging"),
    ("rail_messaging", "Messaging"),
    ("rail_artifacts", "Artefakte"),
    ("rail_cron", "Cron"),
    ("rail_agents", "Agents"),
    ("rail_settings", "Einstellungen"),
    ("rail_info", "Über"),
    ("rail_about", "Über"),
    // Chat & Session-Shell
    ("new_session", "+ Neue Session"),
    ("sessions_tab", "SESSIONS"),
    ("bots_tab", "BOTS"),
    (
        "composer_placeholder",
        "Nachricht an Hermes… (Enter senden, Shift+Enter Zeilenumbruch, / für Befehle)",
    ),
    ("send_btn", "Senden"),
    ("stop_btn", "Stopp"),
    ("terminal_toggle", "Terminal"),
    ("changed_files_title", "Geänderte Dateien"),
    ("timeline_title", "Verlauf"),
    ("queue_label", "Warteschlange"),
    ("status_connecting", "Verbinde…"),
    ("model_loading", "Lade Modell…"),
    ("profile_default", "Standard"),
    // Artefakte & Fähigkeiten
    ("art_all", "Alle Artefakte"),
    ("art_markdown", "Berichte & Pläne"),
    ("art_code", "Generierter Code"),
    ("art_images", "Bilder & Grafiken"),
    ("art_documents", "Dokumente (PDF)"),
    ("art_links", "Links & URLs"),
    ("cap_skills", "Skills-Katalog"),
    ("cap_memory", "Gedächtnis & Persona"),
    ("cap_mcp", "MCP-Server"),
    ("cap_toolsets", "Toolsets"),
    ("cap_plugins", "Desktop-Plugins"),
    ("cap_connectors", "Connectors & Accounts"),
    // Core Actions (inkl. Legacy-RPC-Key `settings`)
    ("send", "Senden"),
    ("stop", "Stoppen"),
    ("settings", "Einstellungen"),
    ("reasoning", "Denkschritte"),
    ("search", "Suchen"),
    ("save", "Speichern"),
    ("cancel", "Abbrechen"),
    ("delete", "Löschen"),
    ("refresh", "Aktualisieren"),
    ("copy", "Kopieren"),
    ("close", "Schließen"),
    ("apply", "Übernehmen"),
    ("reset", "Zurücksetzen"),
    ("confirm", "Bestätigen"),
    ("export", "Exportieren"),
    ("import", "Importieren"),
    ("retry", "Erneut versuchen"),
    ("loading", "Wird geladen…"),
    ("empty", "Keine Einträge vorhanden"),
    ("enabled", "Aktiviert"),
    ("disabled", "Deaktiviert"),
    ("active", "Aktiv"),
    ("inactive", "Inaktiv"),
    // Command Center & Kanban
    ("cc_title", "Command Center"),
    ("cc_goals", "Ziele"),
    ("cc_kanban", "Kanban-Board"),
    ("cc_todo", "Offen"),
    ("cc_in_progress", "In Arbeit"),
    ("cc_review", "Prüfung"),
    ("cc_done", "Erledigt"),
    ("cc_blocked", "Blockiert"),
    ("cc_new_goal", "Neues Ziel"),
    ("cc_verify", "Verifizieren"),
    ("cc_heartbeat", "Heartbeat-Status"),
    // Dashboard & Telemetry
    ("dash_title", "Dashboard & Telemetrie"),
    ("dash_overview", "Übersicht"),
    ("dash_health", "Systemzustand"),
    ("dash_sessions", "Aktive Sessions"),
    ("dash_tokens", "Token-Verbrauch"),
    ("dash_cache_hits", "Cache-Treffer"),
    ("dash_platforms", "Plattform-Adapter"),
    ("dash_plugins", "Geladene Plugins"),
    ("dash_mcp", "MCP-Verbindungen"),
    ("dash_uptime", "Laufzeit"),
    ("dash_open_webapp", "Web-App öffnen"),
    // Test Controller & Alignment
    ("tc_title", "Test-Controller"),
    ("tc_run", "Tests ausführen"),
    ("tc_trends", "Qualitätstrends"),
    ("tc_score", "Gesamtwertung"),
    ("tc_regressions", "Regressionen"),
    ("tc_failures", "Fehlschläge"),
    ("tc_repro_verified", "Reproduktion verifiziert"),
    ("tc_suite_soul", "Suite: SOUL"),
    ("tc_suite_agents", "Suite: AGENTS"),
    ("tc_suite_security", "Suite: Sicherheit"),
    ("tc_suite_memory", "Suite: Gedächtnis"),
    ("tc_suite_agent", "Suite: Agent-Loop"),
    ("tc_suite_multi_agent", "Suite: Multi-Agent"),
    ("align_gate_title", "Alignment-Gate"),
    ("align_pass", "Bestanden"),
    ("align_fail", "Fehlgeschlagen"),
    // Plugins & Commands
    ("plug_disk_cleanup", "Speicherbereinigung"),
    ("plug_security_guidance", "Sicherheits-Hinweise"),
    ("plug_native", "Natives Plugin"),
    ("plug_bridge", "Bridge-Plugin"),
    ("cmd_palette", "Befehlspalette"),
    ("cmd_registry", "Befehlsregister"),
    // Settings, Security, Updater & Errors
    ("sec_audit", "Sicherheits-Audit"),
    ("sec_approvals", "Freigaben & Regeln"),
    ("sec_sandbox", "Sandbox-Isolation"),
    ("sec_vault", "Geheimnis-Tresor"),
    ("sec_pairing", "Geräte-Kopplung"),
    ("upd_title", "Aktualisierungen"),
    ("upd_check", "Nach Updates suchen"),
    ("upd_apply", "Update installieren"),
    ("upd_channel_nix", "Kanal: Nix"),
    ("upd_channel_github", "Kanal: GitHub Releases"),
    ("upd_channel_docker", "Kanal: Docker"),
    ("upd_channel_git", "Kanal: Git-Quelle"),
    ("err_generic", "Ein unerwarteter Fehler ist aufgetreten."),
    ("err_network", "Netzwerkverbindung fehlgeschlagen."),
    ("err_unauthorized", "Nicht autorisiert – bitte Zugangsdaten prüfen."),
    ("err_blocked", "Aktion aus Sicherheitsgründen blockiert."),
];

const EN_ENTRIES: &[(&str, &str)] = &[
    // Navigation & Rail
    ("rail_chat", "Chat"),
    ("rail_center", "Command Center"),
    ("rail_command_center", "Command Center"),
    ("rail_skills", "Capabilities"),
    ("rail_capabilities", "Capabilities"),
    ("rail_bots", "Messaging"),
    ("rail_messaging", "Messaging"),
    ("rail_artifacts", "Artifacts"),
    ("rail_cron", "Cron"),
    ("rail_agents", "Agents"),
    ("rail_settings", "Settings"),
    ("rail_info", "About"),
    ("rail_about", "About"),
    // Chat & Session Shell
    ("new_session", "+ New Session"),
    ("sessions_tab", "SESSIONS"),
    ("bots_tab", "BOTS"),
    (
        "composer_placeholder",
        "Message Hermes… (Enter to send, Shift+Enter newline, / for commands)",
    ),
    ("send_btn", "Send"),
    ("stop_btn", "Stop"),
    ("terminal_toggle", "Terminal"),
    ("changed_files_title", "Changed Files"),
    ("timeline_title", "Timeline"),
    ("queue_label", "Queued"),
    ("status_connecting", "Connecting…"),
    ("model_loading", "Loading model…"),
    ("profile_default", "Default"),
    // Artifacts & Capabilities
    ("art_all", "All Artifacts"),
    ("art_markdown", "Reports & Plans"),
    ("art_code", "Generated Code"),
    ("art_images", "Images & Graphics"),
    ("art_documents", "Documents (PDF)"),
    ("art_links", "Links & URLs"),
    ("cap_skills", "Skills Catalog"),
    ("cap_memory", "Memory & Persona"),
    ("cap_mcp", "MCP Servers"),
    ("cap_toolsets", "Toolsets"),
    ("cap_plugins", "Desktop Plugins"),
    ("cap_connectors", "Connectors & Accounts"),
    // Core Actions (incl. legacy RPC key `settings`)
    ("send", "Send"),
    ("stop", "Stop"),
    ("settings", "Settings"),
    ("reasoning", "Reasoning"),
    ("search", "Search"),
    ("save", "Save"),
    ("cancel", "Cancel"),
    ("delete", "Delete"),
    ("refresh", "Refresh"),
    ("copy", "Copy"),
    ("close", "Close"),
    ("apply", "Apply"),
    ("reset", "Reset"),
    ("confirm", "Confirm"),
    ("export", "Export"),
    ("import", "Import"),
    ("retry", "Retry"),
    ("loading", "Loading…"),
    ("empty", "No items available"),
    ("enabled", "Enabled"),
    ("disabled", "Disabled"),
    ("active", "Active"),
    ("inactive", "Inactive"),
    // Command Center & Kanban
    ("cc_title", "Command Center"),
    ("cc_goals", "Goals"),
    ("cc_kanban", "Kanban Board"),
    ("cc_todo", "To Do"),
    ("cc_in_progress", "In Progress"),
    ("cc_review", "Review"),
    ("cc_done", "Done"),
    ("cc_blocked", "Blocked"),
    ("cc_new_goal", "New Goal"),
    ("cc_verify", "Verify"),
    ("cc_heartbeat", "Heartbeat Status"),
    // Dashboard & Telemetry
    ("dash_title", "Dashboard & Telemetry"),
    ("dash_overview", "Overview"),
    ("dash_health", "System Health"),
    ("dash_sessions", "Active Sessions"),
    ("dash_tokens", "Token Usage"),
    ("dash_cache_hits", "Cache Hits"),
    ("dash_platforms", "Platform Adapters"),
    ("dash_plugins", "Loaded Plugins"),
    ("dash_mcp", "MCP Connections"),
    ("dash_uptime", "Uptime"),
    ("dash_open_webapp", "Open Web App"),
    // Test Controller & Alignment
    ("tc_title", "Test Controller"),
    ("tc_run", "Run Tests"),
    ("tc_trends", "Quality Trends"),
    ("tc_score", "Overall Score"),
    ("tc_regressions", "Regressions"),
    ("tc_failures", "Failures"),
    ("tc_repro_verified", "Repro Verified"),
    ("tc_suite_soul", "Suite: SOUL"),
    ("tc_suite_agents", "Suite: AGENTS"),
    ("tc_suite_security", "Suite: Security"),
    ("tc_suite_memory", "Suite: Memory"),
    ("tc_suite_agent", "Suite: Agent Loop"),
    ("tc_suite_multi_agent", "Suite: Multi-Agent"),
    ("align_gate_title", "Alignment Gate"),
    ("align_pass", "Passed"),
    ("align_fail", "Failed"),
    // Plugins & Commands
    ("plug_disk_cleanup", "Disk Cleanup"),
    ("plug_security_guidance", "Security Guidance"),
    ("plug_native", "Native Plugin"),
    ("plug_bridge", "Bridge Plugin"),
    ("cmd_palette", "Command Palette"),
    ("cmd_registry", "Command Registry"),
    // Settings, Security, Updater & Errors
    ("sec_audit", "Security Audit"),
    ("sec_approvals", "Approvals & Rules"),
    ("sec_sandbox", "Sandbox Isolation"),
    ("sec_vault", "Secret Vault"),
    ("sec_pairing", "Device Pairing"),
    ("upd_title", "Updates"),
    ("upd_check", "Check for Updates"),
    ("upd_apply", "Install Update"),
    ("upd_channel_nix", "Channel: Nix"),
    ("upd_channel_github", "Channel: GitHub Releases"),
    ("upd_channel_docker", "Channel: Docker"),
    ("upd_channel_git", "Channel: Git Source"),
    ("err_generic", "An unexpected error occurred."),
    ("err_network", "Network connection failed."),
    ("err_unauthorized", "Unauthorized — please verify credentials."),
    ("err_blocked", "Action blocked for security reasons."),
];

/// Supported language codes (`["de", "en"]`).
pub fn supported_languages() -> &'static [&'static str] {
    SUPPORTED_LANGUAGES
}

/// Normalizes locale tags (`"de-DE"` -> `"de"`, `"en-US"` / `"en_GB"` -> `"en"`, default `"de"`).
pub fn normalize_language(lang: &str) -> &'static str {
    let trimmed = lang.trim().to_ascii_lowercase();
    if trimmed == "en"
        || trimmed.starts_with("en-")
        || trimmed.starts_with("en_")
        || trimmed == "english"
    {
        "en"
    } else {
        "de"
    }
}

fn entries_for(lang: &str) -> &'static [(&'static str, &'static str)] {
    match normalize_language(lang) {
        "en" => EN_ENTRIES,
        _ => DE_ENTRIES,
    }
}

/// Returns the full JSON translation map for the normalized language (`"de"` default).
pub fn catalog(lang: &str) -> Map<String, Value> {
    let mut map = Map::new();
    for &(k, v) in entries_for(lang) {
        map.insert(k.to_string(), Value::String(v.to_string()));
    }
    map
}

/// Translates `key` in `lang` with fallback chain: requested lang -> `de` -> `en` -> raw `key`.
pub fn translate(lang: &str, key: &str) -> String {
    let k = key.trim();
    if k.is_empty() {
        return String::new();
    }
    if let Some((_, v)) = entries_for(lang).iter().find(|(ek, _)| *ek == k)
        && !v.is_empty()
    {
        return (*v).to_string();
    }
    if let Some((_, v)) = DE_ENTRIES.iter().find(|(ek, _)| *ek == k)
        && !v.is_empty()
    {
        return (*v).to_string();
    }
    if let Some((_, v)) = EN_ENTRIES.iter().find(|(ek, _)| *ek == k)
        && !v.is_empty()
    {
        return (*v).to_string();
    }
    k.to_string()
}

/// Verifies exact key symmetry and non-empty values across `de` and `en` catalogs.
pub fn verify_catalog_parity() -> Result<usize, String> {
    let mut de_keys = BTreeSet::new();
    for &(k, v) in DE_ENTRIES {
        if k.trim().is_empty() {
            return Err("Empty key in DE catalog".to_string());
        }
        if v.trim().is_empty() {
            return Err(format!("Empty value for key '{k}' in DE catalog"));
        }
        if !de_keys.insert(k) {
            return Err(format!("Duplicate key '{k}' in DE catalog"));
        }
    }

    let mut en_keys = BTreeSet::new();
    for &(k, v) in EN_ENTRIES {
        if k.trim().is_empty() {
            return Err("Empty key in EN catalog".to_string());
        }
        if v.trim().is_empty() {
            return Err(format!("Empty value for key '{k}' in EN catalog"));
        }
        if !en_keys.insert(k) {
            return Err(format!("Duplicate key '{k}' in EN catalog"));
        }
    }

    let missing_in_en: Vec<&str> = de_keys.difference(&en_keys).copied().collect();
    let missing_in_de: Vec<&str> = en_keys.difference(&de_keys).copied().collect();
    if !missing_in_en.is_empty() || !missing_in_de.is_empty() {
        return Err(format!(
            "i18n parity mismatch — missing in en: {missing_in_en:?}, missing in de: {missing_in_de:?}"
        ));
    }

    Ok(de_keys.len())
}

// ─────────────── REST Endpoints ───────────────

#[derive(serde::Deserialize, Default)]
pub struct I18nQuery {
    pub lang: Option<String>,
}

/// `GET /api/i18n` — returns supported languages, default locale, and requested/default catalog.
pub async fn i18n_index_handler(Query(q): Query<I18nQuery>) -> Json<Value> {
    let norm = normalize_language(q.lang.as_deref().unwrap_or("de"));
    let cat = catalog(norm);
    let key_count = cat.len();
    Json(json!({
        "ok": true,
        "default": "de",
        "lang": norm,
        "languages": supported_languages(),
        "key_count": key_count,
        "catalog": cat,
    }))
}

/// `GET /api/i18n/{lang}` — returns the full translation catalog for a specific locale tag.
pub async fn i18n_lang_handler(AxumPath(lang): AxumPath<String>) -> Json<Value> {
    let norm = normalize_language(&lang);
    let cat = catalog(norm);
    let key_count = cat.len();
    Json(json!({
        "ok": true,
        "requested": lang,
        "lang": norm,
        "languages": supported_languages(),
        "key_count": key_count,
        "catalog": cat,
    }))
}

pub fn routes() -> Router<crate::AppState> {
    Router::new()
        .route("/api/i18n", get(i18n_index_handler))
        .route("/api/i18n/{lang}", get(i18n_lang_handler))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_parity_and_minimum_key_count() {
        let count = verify_catalog_parity().expect("DE/EN i18n parity must hold");
        assert!(count >= 120, "expected >= 120 i18n keys, got {count}");
    }

    #[test]
    fn normalization_and_fallback_work() {
        assert_eq!(normalize_language("en-US"), "en");
        assert_eq!(normalize_language("en_GB"), "en");
        assert_eq!(normalize_language("de-DE"), "de");
        assert_eq!(normalize_language("fr-FR"), "de");
        assert_eq!(translate("en-US", "send"), "Send");
        assert_eq!(translate("de-AT", "send"), "Senden");
        assert_eq!(translate("en", "unknown_key_xyz"), "unknown_key_xyz");
    }
}
