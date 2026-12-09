//! WP-6.4: System-/Lifecycle-Kommandos (Parität zu upstream `hermes`).
//!
//! 12 Kommandos: security, approvals, dump, debug, update, uninstall, acp, profile,
//! completion, dashboard, serve, webapp.
//!
//! Upstream-Referenzen (C:\AI\Hermes\hermes_cli): subcommands/security.py +
//! security_audit.py + security_advisories.py; subcommands/approvals.py +
//! approvals_suggest.py; dump.py; debug.py + diagnostics_upload.py; update_cmd*.py;
//! uninstall.py; agent/acp_client.py (subcommands/acp.py); profile_cmd.py;
//! completion.py; main_dashboard.py + gateway_runtime_cli.py + web_server_lifecycle.py;
//! webapp.py.
//!
//! Regeln: Jedes Subkommando wrappt einen echten Fork-Backend oder ist ein ehrlicher
//! "nicht verfügbar"-Seam mit dokumentiertem Grund (G1: nie Fake-Success).
//! Upstream-Subaktions-Namen/-Flags bleiben erhalten, Hilfe-Strings sind Deutsch.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use clap::Subcommand;
use colored::*;
use hermes_state::StateDb;
use regex::Regex;
use serde_json::{Value, json};

// ─────────────────────────────── gemeinsame Helfer ───────────────────────────────

/// Hermes-Home (Auth-/State-Basis): RUSTY_HERMES_HOME > %LOCALAPPDATA%\rusty-hermes > ~/.hermes.
fn hermes_home() -> PathBuf {
    if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v);
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("rusty-hermes");
    }
    std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .map(|p| PathBuf::from(p).join(".hermes"))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Basis-State-Root (profil-unabhängig) für Sticky-/Uninstall-Pfade.
fn base_state_root() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("rusty-hermes");
    }
    std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .map(|p| PathBuf::from(p).join(".hermes"))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Sticky-Profil-Datei (`profile use`): RUSTY_HERMES_HOME/active_profile, sonst Basis-State-Root.
pub fn sticky_profile_path() -> PathBuf {
    if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v).join("active_profile");
    }
    base_state_root().join("active_profile")
}

/// Liest den Sticky-Profil-Namen (leer, wenn nicht gesetzt/ungültig).
pub fn read_sticky_profile() -> String {
    std::fs::read_to_string(sticky_profile_path())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Öffnet einen Browser (Windows: cmd /C start; POSIX: xdg-open). Best-effort.
fn open_browser(url: &str) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// Löst das lokale Gateway-Bearer-Token auf: `HERMES_GATEWAY_TOKEN` > `StateDb["gateway.token"]`.
pub(crate) fn resolve_gateway_token(db: &StateDb) -> Option<String> {
    if let Ok(v) = std::env::var("HERMES_GATEWAY_TOKEN") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    db.get_config("gateway.token")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// HTTP-GET auf /api/status des Gateways (kurzes Timeout) — true, wenn erreichbar.
async fn gateway_reachable(base_url: &str, token: Option<&str>) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(800))
        .build()
    else {
        return false;
    };
    let mut req = client.get(format!("{}/api/status", base_url.trim_end_matches('/')));
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.bearer_auth(tok);
    }
    req.send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// Gateway-URL auflösen: RUSTY_HERMES_GATEWAY_URL > Config gateway.port > 8808.
fn resolve_gateway_url(db: &StateDb) -> String {
    if let Ok(v) = std::env::var("RUSTY_HERMES_GATEWAY_URL")
        && !v.trim().is_empty()
    {
        return v;
    }
    let port = db
        .get_config("gateway.port")
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .unwrap_or(8808);
    format!("http://127.0.0.1:{port}")
}

// ─────────────────────────────── security ────────────────────────────────

#[derive(Subcommand)]
pub enum SecurityAction {
    /// One-shot Supply-Chain-Audit (OSV.dev) für Plugins & MCP-Pins
    Audit {
        /// Exit non-zero when any finding meets this severity (low|moderate|high|critical)
        #[arg(long, default_value = "critical")]
        fail_on: String,
        /// Skip scanning the Hermes Python venv (im Rust-Port ohne Venv ohnehin leer)
        #[arg(long)]
        skip_venv: bool,
        /// Skip scanning plugin requirements files
        #[arg(long)]
        skip_plugins: bool,
        /// Skip scanning pinned MCP servers in mcp.json
        #[arg(long)]
        skip_mcp: bool,
        /// Maschinell lesbares JSON-Ergebnis
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Bekannte Security-Advisories anzeigen (Katalog + Installations-Check)
    Advisories,
    /// Native Llama Prompt Guard 2 (86M / 22M) für externe Web-/Browser-/Datei-Rückgaben verwalten & testen
    PromptGuard {
        #[command(subcommand)]
        action: PromptGuardAction,
    },
}

#[derive(Subcommand)]
pub enum PromptGuardAction {
    /// Installations- & Konfigurationsstatus von Llama Prompt Guard 2 (86M / 22M) anzeigen
    Status {
        /// Maschinell lesbares JSON-Ergebnis
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Modellgewichte (Safetensors + Tokenizer) für 22m, 86m oder both lokal herunterladen
    Download {
        /// Modellvariante (`22m`, `86m` oder `both`)
        #[arg(long, default_value = "86m")]
        variant: String,
        /// Optionales Zielverzeichnis (nur bei einzelner Variante)
        #[arg(long)]
        dir: Option<String>,
        /// Maschinell lesbares JSON-Ergebnis
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Externen Text oder Datei gegen Llama Prompt Guard 2 scannen (512-Token-Chunking + Quarantäne)
    Scan {
        /// Zu prüfender Text oder Dateipfad
        input: String,
        /// Modellvariante (`auto`, `22m`, `86m`)
        #[arg(long, default_value = "auto")]
        variant: String,
        /// Optionales explizites Modellverzeichnis
        #[arg(long)]
        model_dir: Option<String>,
        /// Schwellenwert für MALICIOUS (0.50..0.999)
        #[arg(long)]
        threshold: Option<f32>,
        /// Aktion bei Treffer (`quarantine`, `block`, `warn`)
        #[arg(long, default_value = "quarantine")]
        action: String,
        /// Maschinell lesbares JSON-Ergebnis
        #[arg(long = "json")]
        json_flag: bool,
    },
}

/// OSV.dev Endpunkte (Upstream: security_audit.py).
const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL: &str = "https://api.osv.dev/v1/vulns/{vid}";

/// Severity-Reihenfolge für --fail-on (UNKNOWN liegt unter LOW und blockiert nie).
fn severity_order(sev: &str) -> u8 {
    match sev.to_ascii_uppercase().as_str() {
        "LOW" => 1,
        "MODERATE" | "MEDIUM" => 2,
        "HIGH" => 3,
        "CRITICAL" => 4,
        _ => 0,
    }
}

#[derive(Clone)]
struct Component {
    name: String,
    version: String,
    ecosystem: String, // "PyPI" | "npm" — exakt wie OSV erwartet
    source: String,    // z. B. "plugin:foo", "mcp:bar"
}

/// `name==version`-Pins aus requirements.txt (Upstream-_REQ_LINE-Parität).
fn parse_requirements_pins(text: &str) -> Vec<(String, String)> {
    let re = Regex::new(
        r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*(?P<version>[A-Za-z0-9._+!-]+)\s*(?:;.*)?$",
    )
    .expect("gültiges Pin-Pattern");
    text.lines()
        .filter_map(|raw| {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
                return None;
            }
            re.captures(line)
                .map(|c| (c["name"].to_string(), c["version"].to_string()))
        })
        .collect()
}

fn strip_unquoted_inline_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && (in_single || in_double) {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double {
            return &s[..idx];
        }
    }
    s
}

/// Pins aus pyproject.toml Dependencies-Listen (leichtgewichtiger Scan ohne TOML-Crate).
fn parse_pyproject_pins(text: &str) -> Vec<(String, String)> {
    let mut pins = Vec::new();
    for line in text.lines() {
        let t = strip_unquoted_inline_comment(line).trim();
        if t.starts_with('#') || !(t.starts_with('"') || t.starts_with('\'')) {
            continue;
        }
        let inner = t
            .trim_end_matches(',')
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
        for part in inner.split(',') {
            if let Some((n, v)) = parse_requirements_pins(part).into_iter().next() {
                pins.push((n, v));
            }
        }
    }
    pins
}

/// Python-Dependencies von Plugins unter <home>/plugins (Upstream-_discover_plugins).
fn discover_plugin_components(home: &Path) -> Vec<Component> {
    let plugins_dir = home.join("plugins");
    if !plugins_dir.is_dir() {
        return vec![];
    }
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&plugins_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir()
            || dir.file_name().map(|n| n.to_string_lossy().starts_with('.')).unwrap_or(false)
        {
            continue;
        }
        let pname = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        for (filename, parse) in [
            ("requirements.txt", Box::new(parse_requirements_pins) as Box<dyn Fn(&str) -> Vec<(String, String)>>),
            ("requirements-dev.txt", Box::new(parse_requirements_pins)),
            ("pyproject.toml", Box::new(parse_pyproject_pins)),
        ] {
            let path = dir.join(filename);
            if let Ok(text) = std::fs::read_to_string(&path) {
                for (n, v) in parse(&text) {
                    out.push(Component {
                        name: n,
                        version: v,
                        ecosystem: "PyPI".to_string(),
                        source: format!("plugin:{pname}"),
                    });
                }
            }
        }
    }
    out
}

/// Pinned MCP-Server aus mcp.json (npx/uvx mit exakter Version; Upstream-_discover_mcp).
fn discover_mcp_components() -> Vec<Component> {
    let mut candidates = vec![hermes_home().join("mcp.json"), base_state_root().join("mcp.json")];
    if let Ok(p) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        candidates.push(PathBuf::from(p).join(".hermes").join("mcp.json"));
    }

    let npx_re = Regex::new(
        r"^(@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)@([A-Za-z0-9._+-]+)$",
    )
    .expect("gültiges npx-Pattern");
    let uvx_re = Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9._+!-]+)$").expect("gültiges uvx-Pattern");

    let mut out = Vec::new();
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(cfg) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(servers) = cfg
            .get("mcpServers")
            .or_else(|| cfg.get("servers"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (name, entry) in servers {
            if !entry.is_object() {
                continue;
            }
            let cmd = entry.get("command").and_then(Value::as_str).unwrap_or("").to_string();
            let args: Vec<String> = entry
                .get("args")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let launcher_lower = cmd.to_ascii_lowercase();
            let launcher = launcher_lower.rsplit(['/', '\\']).next().unwrap_or("");
            let Some(ref_token) = args.iter().find(|t| !t.starts_with('-')) else {
                continue;
            };
            if launcher.ends_with("npx") && let Some(c) = npx_re.captures(ref_token) {
                out.push(Component {
                    name: c[1].to_string(),
                    version: c[2].to_string(),
                    ecosystem: "npm".to_string(),
                    source: format!("mcp:{name}"),
                });
            } else if launcher.ends_with("uvx") && let Some(c) = uvx_re.captures(ref_token) {
                out.push(Component {
                    name: c[1].to_string(),
                    version: c[2].to_string(),
                    ecosystem: "PyPI".to_string(),
                    source: format!("mcp:{name}"),
                });
            }
        }
    }
    out
}

/// OSV-Batch-Query + Detail-Fetch (Upstream-_osv_query_batch/_osv_fetch_details).
async fn osv_findings(components: &[Component]) -> Result<Vec<(Component, Value)>> {
    if components.is_empty() {
        return Ok(vec![]);
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;

    // Batch in Chunks à 1000 (OSV-Hard-Cap).
    let mut findings: Vec<(Component, Value)> = vec![];
    for chunk in components.chunks(1000) {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|c| json!({ "package": { "name": c.name, "ecosystem": c.ecosystem }, "version": c.version }))
            .collect();
        let resp: Value = client
            .post(OSV_BATCH_URL)
            .json(&json!({ "queries": queries }))
            .send()
            .await
            .map_err(|e| anyhow!("OSV-Batch-Query fehlgeschlagen: {e}"))?
            .json()
            .await
            .map_err(|e| anyhow!("OSV-Antwort nicht lesbar: {e}"))?;

        let Some(results) = resp.get("results").and_then(Value::as_array) else {
            continue;
        };
        for (comp, result) in chunk.iter().zip(results.iter()) {
            let Some(vulns) = result.get("vulns").and_then(Value::as_array) else {
                continue;
            };
            for v in vulns {
                if let Some(id) = v.get("id").and_then(Value::as_str) {
                    findings.push((comp.clone(), json!({ "osv_id": id })));
                }
            }
        }
    }

    // Details (Severity/Summary/Fixed) pro eindeutiger Vuln-ID.
    let mut unique_ids: Vec<String> = findings
        .iter()
        .filter_map(|(_, v)| v["osv_id"].as_str().map(String::from))
        .collect();
    unique_ids.sort();
    unique_ids.dedup();

    for vid in &unique_ids {
        let Ok(sent) = client.get(OSV_VULN_URL.replace("{vid}", vid)).send().await else {
            continue;
        };
        let Ok(record) = sent.json::<Value>().await else {
            continue;
        };
        // GHSA-Bucket zuerst, dann ecosystem_specific (Upstream-_osv_severity_from_record).
        let mut candidates: Vec<&str> = vec![];
        if let Some(s) = record
            .get("database_specific")
            .and_then(|d| d.get("severity"))
            .and_then(Value::as_str)
        {
            candidates.push(s);
        }
        if let Some(affected) = record.get("affected").and_then(Value::as_array) {
            for e in affected {
                if let Some(s) = e
                    .get("ecosystem_specific")
                    .and_then(|s2| s2.get("severity"))
                    .and_then(Value::as_str)
                {
                    candidates.push(s);
                }
            }
        }
        let mut severity = "UNKNOWN".to_string();
        for c in candidates {
            let t = c.trim().to_ascii_uppercase();
            if matches!(t.as_str(), "LOW" | "MODERATE" | "MEDIUM" | "HIGH" | "CRITICAL") {
                severity = t;
                break;
            }
        }
        let mut fixed: Vec<String> = vec![];
        if let Some(affected) = record.get("affected").and_then(Value::as_array) {
            for entry in affected {
                if let Some(ranges) = entry.get("ranges").and_then(Value::as_array) {
                    for rng in ranges {
                        if let Some(events) = rng.get("events").and_then(Value::as_array) {
                            for ev in events {
                                if let Some(f) = ev.get("fixed").and_then(Value::as_str)
                                    && !fixed.contains(&f.to_string())
                                {
                                    fixed.push(f.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        for (_, v) in findings.iter_mut() {
            if v["osv_id"].as_str() == Some(vid.as_str()) {
                *v = json!({
                    "osv_id": vid,
                    "severity": severity,
                    "summary": record.get("summary").and_then(Value::as_str).unwrap_or("").trim(),
                    "fixed_versions": fixed,
                });
            }
        }
    }

    Ok(findings)
}

pub async fn cmd_security(db: &StateDb, action: SecurityAction) -> Result<i32> {
    match action {
        SecurityAction::Audit { fail_on, skip_venv, skip_plugins, skip_mcp, json_flag } => {
            if !["low", "moderate", "high", "critical"].contains(&fail_on.to_ascii_lowercase().as_str()) {
                eprintln!(
                    "Unbekannter --fail-on-Wert: {} (Wahl: low, moderate, high, critical)",
                    fail_on.to_lowercase()
                );
                return Ok(2);
            }
            let threshold = severity_order(&fail_on);

            let home = hermes_home();
            let mut components: Vec<Component> = vec![];
            if !skip_plugins {
                components.extend(discover_plugin_components(&home));
            }
            if !skip_mcp {
                components.extend(discover_mcp_components());
            }

            // Venv-Scan: ehrlicher Hinweis — der Rust-Port hat kein Python-Venv.
            if !skip_venv && !json_flag {
                println!("{} venv: nicht zutreffend (Rust-Port ohne Python-Venv)", "ℹ".yellow());
            }

            // Ehrlicher Sandbox-Isolationsstatus (insb. Windows-Standardmodus-Warnung).
            let sandbox_backend = db
                .get_config("permissions.sandbox_backend")
                .ok()
                .flatten()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "os".to_string());
            let sandbox_summary = hermes_tools::sandbox::sandbox_isolation_summary(&sandbox_backend);
            let win_sandbox_warning = sandbox_summary
                .get("windows_standard_mode_warning")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty());
            if !json_flag
                && let Some(warn) = win_sandbox_warning
            {
                println!(
                    "{} {}: {}",
                    "⚠".yellow().bold(),
                    "Windows-Sandbox-Hinweis".yellow().bold(),
                    warn
                );
            }

            let total = components.len();
            if total == 0 {
                if json_flag {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "total_components_scanned": 0,
                            "finding_count": 0,
                            "findings": [],
                            "sandbox": sandbox_summary,
                            "windows_standard_mode_warning": sandbox_summary
                                .get("windows_standard_mode_warning")
                                .cloned()
                                .unwrap_or(serde_json::Value::Null),
                        }))?
                    );
                } else {
                    println!("Keine Komponenten entdeckt (alles übersprungen oder leere Umgebung).");
                }
                return Ok(0);
            }

            let findings = match osv_findings(&components).await {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Audit fehlgeschlagen: {e}");
                    return Ok(2);
                }
            };

            if json_flag {
                let payload = json!({
                    "total_components_scanned": total,
                    "finding_count": findings.len(),
                    "findings": findings.iter().map(|(c, v)| json!({
                        "package": c.name, "version": c.version, "ecosystem": c.ecosystem,
                        "source": c.source, "vuln_id": v["osv_id"], "severity": v["severity"],
                        "summary": v["summary"], "fixed_versions": v["fixed_versions"],
                    })).collect::<Vec<_>>(),
                    "sandbox": sandbox_summary,
                    "windows_standard_mode_warning": sandbox_summary
                        .get("windows_standard_mode_warning")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null),
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if findings.is_empty() {
                println!("Keine bekannten Schwachstellen in {} Komponent(en) gefunden.", total);
            } else {
                println!(
                    "{} bekannte(n) Schwachstelle(n) in {} Komponent(en):",
                    findings.len(),
                    total
                );
                let mut last_source = String::new();
                for (c, v) in &findings {
                    if c.source != last_source {
                        println!("[{}]", c.source);
                        last_source = c.source.clone();
                    }
                    println!(
                        "  {:<8} {}=={}  {}",
                        v["severity"].as_str().unwrap_or("UNKNOWN"),
                        c.name,
                        c.version,
                        v["osv_id"].as_str().unwrap_or("?")
                    );
                }
            }

            let failing = findings.iter().any(|(_, v)| {
                severity_order(v["severity"].as_str().unwrap_or("UNKNOWN")) >= threshold
            });
            Ok(if failing { 1 } else { 0 })
        }
        SecurityAction::Advisories => cmd_security_advisories(db).await,
        SecurityAction::PromptGuard { action } => cmd_security_prompt_guard(db, action).await,
    }
}

async fn cmd_security_prompt_guard(db: &StateDb, action: PromptGuardAction) -> Result<i32> {
    let configs = db.get_all_configs().unwrap_or_default();
    match action {
        PromptGuardAction::Status { json_flag } => {
            let status = hermes_agent::prompt_guard::prompt_guard_status(&configs);
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("{}", "Llama Prompt Guard 2 (86M / 22M) Status".cyan().bold());
                println!(
                    "  Modus: {} | Aktiv: {} | Variante: {} | Schwelle: {:.2} | Aktion: {} | Fail-Closed: {}",
                    status.enabled_mode,
                    if status.active { "JA".green().to_string() } else { "NEIN".yellow().to_string() },
                    status.active_variant.as_deref().unwrap_or("-"),
                    status.threshold,
                    status.action,
                    if status.fail_closed { "AKTIV".green().to_string() } else { "aus (Notice bei Chunk-Limit)".yellow().to_string() }
                );
                println!(
                    "  Chunk-Limit: max {} × {} Tokens (Seq-Len {}, Strategie: {})",
                    status.max_chunks,
                    status.chunk_token_budget,
                    status.max_seq_len,
                    status.sampling_strategy
                );
                println!("  Lizenz: {} ({})", status.license, status.license_url);
                println!("  Download-Quelle: {}", status.source_note);
                for m in &status.models {
                    let mb = (m.weights_bytes as f64) / (1024.0 * 1024.0);
                    println!(
                        "  - {} ({}): {} ({:.1} MB) [{}] | HF: {} / Mirror: {}",
                        m.display_name,
                        m.variant,
                        if m.installed { "installiert".green().to_string() } else { "nicht installiert".dimmed().to_string() },
                        mb,
                        m.path,
                        m.official_hf_repo,
                        m.fallback_hf_repo
                    );
                }
            }
            Ok(0)
        }
        PromptGuardAction::Download {
            variant,
            dir,
            json_flag,
        } => {
            let variants: Vec<hermes_agent::PromptGuardVariant> = match variant.trim().to_ascii_lowercase().as_str() {
                "both" | "all" => vec![
                    hermes_agent::PromptGuardVariant::V22M,
                    hermes_agent::PromptGuardVariant::V86M,
                ],
                other => {
                    let Some(v) = hermes_agent::PromptGuardVariant::parse(other) else {
                        bail!("Unbekannte Prompt-Guard-2-Variante '{variant}' (erlaubt: 22m, 86m, both)");
                    };
                    vec![v]
                }
            };
            if variants.len() > 1 && dir.is_some() {
                bail!("--dir darf nur für eine einzelne Variante (`22m` oder `86m`) gesetzt werden.");
            }
            let dir_path = dir.as_deref().map(PathBuf::from);
            let mut results = Vec::new();
            for v in variants {
                if !json_flag {
                    println!("Lade {} herunter...", v.display_name().cyan());
                }
                let res = hermes_agent::download_prompt_guard_model(v, dir_path.as_deref(), None).await?;
                if !json_flag {
                    println!(
                        "✔ {} bereit in {} ({:.1} MB, Repo: {}) | Selbsttest: benign_mal={:.4}, attack_mal={:.4}",
                        v.display_name(),
                        res.model_dir,
                        (res.weights_bytes as f64) / (1024.0 * 1024.0),
                        res.repo_used,
                        res.self_test_benign_score,
                        res.self_test_malicious_score
                    );
                }
                results.push(res);
            }
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&results)?);
            }
            Ok(0)
        }
        PromptGuardAction::Scan {
            input,
            variant,
            model_dir,
            threshold,
            action,
            json_flag,
        } => {
            let mut cfg_map = configs;
            cfg_map.insert("security.prompt_guard.enabled".to_string(), "true".to_string());
            if variant != "auto" {
                cfg_map.insert("security.prompt_guard.variant".to_string(), variant);
            }
            if let Some(md) = model_dir {
                cfg_map.insert("security.prompt_guard.model_dir".to_string(), md);
            }
            if let Some(th) = threshold {
                cfg_map.insert("security.prompt_guard.threshold".to_string(), format!("{th}"));
            }
            cfg_map.insert("security.prompt_guard.action".to_string(), action);

            let (source_label, text) = if Path::new(&input).is_file() {
                (input.clone(), std::fs::read_to_string(&input)?)
            } else {
                ("cli_input".to_string(), input)
            };

            let cfg = hermes_agent::PromptGuardRuntimeConfig::from_configs(&cfg_map);
            let report = tokio::task::spawn_blocking(move || {
                hermes_agent::scan_untrusted_tool_output(&cfg, &source_label, &text)
            })
            .await??;

            let Some(report) = report else {
                bail!("Kein Llama-Prompt-Guard-2-Modell installiert. Bitte zuerst `hermes security prompt-guard download --variant 22m` oder `86m` ausführen.");
            };

            if json_flag {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Prompt Guard 2 ({}) | flagged={} | max_malicious={:.4} (threshold={:.2}) | chunks={}/{} (limit={}, truncated={}) | fail_closed={} | latency={}ms",
                    report.model_variant,
                    report.flagged,
                    report.max_malicious_score,
                    report.threshold,
                    report.chunks_evaluated,
                    report.total_chunks,
                    report.max_chunks_limit,
                    report.truncated_chunks,
                    report.fail_closed_active,
                    report.latency_ms
                );
                if report.flagged {
                    println!("--- Quarantänisierte Ausgabe ---\n{}", report.sanitized_text);
                }
            }
            Ok(if report.flagged { 1 } else { 0 })
        }
    }
}

/// Advisory-Katalog — hartkodiert aus Upstream `hermes_cli/security_advisories.py`
/// (Attribution: Hermes Agent upstream; IDs sind stabil und werden nie wiederverwendet).
struct Advisory {
    id: &'static str,
    title: &'static str,
    summary: &'static str,
    url: &'static str,
    /// (Paketname, kompromittierte Versionen — leere Menge = jede Version)
    compromised: (&'static str, &'static [&'static str]),
    remediation: &'static [&'static str],
    published: &'static str,
    severity: &'static str,
}

const ADVISORIES: &[Advisory] = &[Advisory {
    id: "shai-hulud-2026-05",
    title: "Mini Shai-Hulud worm — mistralai 2.4.6 compromised on PyPI",
    summary: "PyPI quarantined the mistralai package on 2026-05-12 after a malicious 2.4.6 \
              release. The worm steals credentials from environment variables and credential \
              files (~/.npmrc, ~/.pypirc, ~/.aws/credentials, GitHub PATs, cloud SDK tokens) \
              and exfils them to a hardcoded webhook. If you ran any Python process that \
              imported mistralai 2.4.6 — including hermes when configured with provider=mistral \
              for TTS or STT — assume those credentials are exposed.",
    url: "https://socket.dev/blog/mini-shai-hulud-worm-pypi",
    compromised: ("mistralai", &["2.4.6"]),
    remediation: &[
        "Run: pip uninstall -y mistralai  (or: uv pip uninstall mistralai)",
        "Rotate API keys in {hermes_home}/.env (OpenRouter, Anthropic, OpenAI, Nous, GitHub, AWS, Google, Mistral, etc.).",
        "Audit ~/.npmrc, ~/.pypirc, ~/.aws/credentials, ~/.config/gh/hosts.yml and other credential files.",
        "Check GitHub for unexpected new SSH keys, deploy keys, or webhook additions.",
    ],
    published: "2026-05-12",
    severity: "critical",
}];

/// Installed-Version eines Pakets via Python-Interpreter (best-effort; None = nicht gefunden).
fn probe_python_package(pkg: &str) -> Option<String> {
    for exe in ["python", "python3"] {
        let Ok(out) = std::process::Command::new(exe)
            .args([
                "-c",
                &format!("import importlib.metadata as m; print(m.version('{pkg}'))"),
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !v.is_empty() && !v.to_ascii_lowercase().contains("not found") {
                return Some(v);
            }
        }
    }
    None
}

async fn cmd_security_advisories(_db: &StateDb) -> Result<i32> {
    let home = hermes_home();
    println!("{}", "Security-Advisories (Katalog aus Upstream security_advisories.py):".bold());
    let mut active_hits = 0usize;
    for a in ADVISORIES {
        let installed = probe_python_package(a.compromised.0);
        let compromised = matches!(
            &installed,
            Some(v) if a.compromised.1.is_empty() || a.compromised.1.contains(&v.as_str())
        );
        println!("\n=== {} ===", a.title);
        println!("ID:        {}    Severity: {}    Published: {}", a.id, a.severity, a.published);
        match (&installed, compromised) {
            (Some(v), true) => {
                active_hits += 1;
                println!("{} {}=={}", "⚠ AKTIV".red().bold(), a.compromised.0, v);
            }
            (Some(v), false) => println!(
                "Status:    {} installiert (Version {v} — nicht kompromittiert)",
                a.compromised.0
            ),
            (None, _) => println!(
                "Status:    {} nicht in erreichbarer Python-Umgebung gefunden",
                a.compromised.0
            ),
        }
        println!("Reference: {}", a.url);
        println!();
        println!("{}", a.summary);
        println!();
        println!("{}", "Remediation:".bold());
        for (i, step) in a.remediation.iter().enumerate() {
            println!("  {}. {}", i + 1, step.replace("{hermes_home}", &home.to_string_lossy()));
        }
    }
    if active_hits == 0 {
        println!("\nKeine aktiven Advisory-Treffer.");
        Ok(0)
    } else {
        println!("\n{} aktive(n) Advisory-Treffer — Remediation ausführen!", active_hits);
        Ok(1)
    }
}

// ─────────────────────────────── approvals ────────────────────────────────

#[derive(Subcommand)]
pub enum ApprovalsAction {
    /// command_allowlist-Einträge aus der Approval-History vorschlagen
    Suggest {
        /// Merge the numbered proposals (from a prior run) into command_allowlist
        #[arg(long, value_name = "N[,M...]")]
        apply_indices: Option<String>,
        /// How far back to scan session history (default 90; 0 = all)
        #[arg(long, default_value_t = 90)]
        days: i64,
        /// Minimum approval count for a pattern to be proposed (default 2)
        #[arg(long, default_value_t = 2)]
        min_count: u32,
        /// Maximum number of proposals to show (default 20)
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Path to an alternate session database
        #[arg(long)]
        db: Option<PathBuf>,
        /// Maschinell lesbares JSON-Ergebnis
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Dry-run the approval verdict for a command (never executes it)
    Test {
        /// Terminal backend type to evaluate against (default: local; isolated backends skip guards)
        #[arg(long, default_value = "local")]
        env_type: String,
        /// The command to evaluate (prefix with -- to protect its flags)
        #[arg(last = true)]
        command_words: Vec<String>,
    },
}

/// Hardline-Patterns (Upstream-HARDLINE_PATTERNS-Subset, Port mit Attribution):
/// nie umgehbar — auch nicht durch Allowlist.
fn hardline_patterns() -> &'static [regex::Regex] {
    static PATTERNS: std::sync::OnceLock<Vec<regex::Regex>> = std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"(?i)\brm\s+(-[a-zA-Z]+\s+)*/(\s|$)",          // recursive delete of root filesystem
            r"(?i)\brm\s+(-[a-zA-Z]+\s+)*(~|\$HOME)(\s|$)",  // recursive delete of home directory
            r"(?i)\bmkfs([.][a-zA-Z0-9]+)?\b",               // format filesystem (mkfs)
            r"(?i)\bdd\s+if=",                                // dd to raw block device
            r":\(\)\{",                                       // fork bomb
            r"(?i)\bkill\s+(-[^\s]+\s+)*-1\b",                // kill all processes
            r"(?i)\b(shutdown|reboot|halt|poweroff)\b",       // system shutdown/reboot
        ]
        .iter()
        .map(|p| Regex::new(p).expect("gültiges Hardline-Pattern"))
        .collect()
    })
}

/// true, wenn der Befehl ein Hardline-Pattern enthält (Upstream-detect_hardline_command-Parität).
fn is_hardline_command(cmd: &str) -> bool {
    hardline_patterns().iter().any(|re| re.is_match(cmd))
}

/// Root-Binaries, die nie einen Allowlist-Vorschlag verankern dürfen (Upstream-_UNSAFE_ROOT_BINARIES).
const UNSAFE_ROOT_BINARIES: &[&str] = &[
    "rm", "rmdir", "unlink", "shred", "dd", "fdisk", "parted", "wipefs",
    "sudo", "doas", "su", "chmod", "chown", "chgrp",
    "kill", "killall", "pkill",
    "halt", "shutdown", "reboot", "poweroff", "init",
    "del", "format", "truncate", "mkswap",
    "sh", "bash", "zsh", "dash", "fish", "pwsh", "powershell", "powershell.exe",
    "cmd", "cmd.exe", "python", "python3", "node", "perl", "ruby",
    "secret-tool", "cmdkey", "vaultcmd", "security", "kwallet-query", "pass",
];

/// true, wenn der Befehl Shell-Operatoren enthält (kein sicherer Präfix ableitbar).
fn has_shell_operator(cmd: &str) -> bool {
    cmd.contains(['|', '&', ';', '>', '<', '`']) || cmd.contains("$(") || cmd.contains('{')
}

/// Leitet einen schmalen Allowlist-Präfix ab (Upstream-derive_glob-Parität; der Fork nutzt
/// Prefix-Matching in GuardrailConfig::is_allowlisted, daher Präfix statt Glob).
fn derive_prefix(normalized: &str) -> Option<String> {
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    if has_shell_operator(normalized) || tokens.is_empty() {
        return None;
    }
    let raw_bin = tokens[0].trim_matches(|c| c == '"' || c == '\'');
    let base_raw = raw_bin.rsplit(['/', '\\']).next().unwrap_or(raw_bin);
    let base_lower = base_raw.to_ascii_lowercase();
    let stem = ["exe", "cmd", "bat", "ps1"]
        .iter()
        .find_map(|ext| base_lower.strip_suffix(&format!(".{ext}")))
        .unwrap_or(base_lower.as_str());
    if stem.is_empty()
        || UNSAFE_ROOT_BINARIES.contains(&base_lower.as_str())
        || UNSAFE_ROOT_BINARIES.contains(&stem)
        || stem.starts_with("mkfs")
    {
        return None;
    }
    match tokens.len() {
        1 => Some(tokens[0].to_string()),
        _ => {
            let second = tokens[1];
            if second.starts_with('-') || second.contains(['*', '?', '$', '[']) {
                Some(tokens[0].to_string())
            } else {
                Some(format!("{} {}", tokens[0], tokens[1]))
            }
        }
    }
}

/// Liest die Terminal-Befehle aus der Session-DB (Assistant-Messages mit tool_calls).
fn mine_terminal_commands(db: &StateDb, since_ts: f64) -> Vec<String> {
    let mut commands = Vec::new();
    for session in db.list_sessions().unwrap_or_default() {
        let Ok(messages) = db.get_messages(&session.id) else {
            continue;
        };
        for msg in &messages {
            if msg.role != hermes_types::Role::Assistant || (msg.timestamp.timestamp() as f64) < since_ts {
                continue;
            }
            let Some(calls) = &msg.tool_calls else {
                continue;
            };
            for call in calls {
                if !matches!(call.function.name.as_str(), "terminal" | "terminal_exec") {
                    continue;
                }
                if let Ok(args) = serde_json::from_str::<Value>(&call.function.arguments)
                    && let Some(cmd) = args.get("command").or_else(|| args.get("cmd")).and_then(Value::as_str)
                    && !cmd.trim().is_empty()
                {
                    commands.push(cmd.to_string());
                }
            }
        }
    }
    commands
}

/// Liest die aktuelle command_allowlist (Kommaseparat, Config permissions.command_allowlist).
fn load_allowlist(db: &StateDb) -> Vec<String> {
    db.get_config("permissions.command_allowlist")
        .ok()
        .flatten()
        .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

pub fn cmd_approvals(db: &StateDb, action: ApprovalsAction) -> Result<i32> {
    match action {
        ApprovalsAction::Suggest { apply_indices, days, min_count, limit, db: alt_path, json_flag } => {
            let since_ts = if days <= 0 {
                0.0
            } else {
                (chrono::Utc::now().timestamp() - days * 86400) as f64
            };

            // DB auflösen: --db explizit (eigene Handle), sonst die aktive Profil-DB.
            let alt_db = match &alt_path {
                Some(p) => Some(StateDb::open(p)?),
                None => None,
            };
            let scan_ref: &StateDb = alt_db.as_ref().unwrap_or(db);

            let existing = load_allowlist(db);
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for cmd in mine_terminal_commands(scan_ref, since_ts) {
                // Nur destruktive Befehle (implizite Approval nötig) — Hardlines nie vorschlagen.
                if !hermes_tools::guardrails::is_destructive_command(&cmd) || is_hardline_command(&cmd) {
                    continue;
                }
                let normalized = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
                let Some(prefix) = derive_prefix(&normalized) else {
                    continue; // unsafe Root-Binary oder Shell-Operatoren → kein sicherer Präfix
                };
                if existing.iter().any(|e| e.eq_ignore_ascii_case(&prefix)) {
                    continue;
                }
                *counts.entry(prefix).or_insert(0) += 1;
            }

            let mut proposals: Vec<(String, usize)> = counts
                .into_iter()
                .filter(|(_, c)| *c >= min_count.max(1) as usize)
                .collect();
            proposals.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            proposals.truncate(limit.max(1));

            if let Some(spec) = apply_indices {
                // --apply N[,M...]: ausgewählte Vorschläge in die Allowlist mergen.
                let mut indices: Vec<usize> = vec![];
                for part in spec.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    let n: usize = part
                        .parse()
                        .map_err(|_| anyhow!("Ungültige Auswahl '{part}' — erwartet z. B. 1,3"))?;
                    if !(1..=proposals.len()).contains(&n) {
                        bail!("Auswahl {n} außerhalb des Bereichs (1..{})", proposals.len());
                    }
                    let idx = n - 1;
                    if !indices.contains(&idx) {
                        indices.push(idx);
                    }
                }
                if indices.is_empty() {
                    bail!("Keine gültigen Auswahlwerte in --apply");
                }
                let mut merged = load_allowlist(db);
                for idx in &indices {
                    let pattern = proposals[*idx].0.clone();
                    if !merged.iter().any(|e| e.eq_ignore_ascii_case(&pattern)) {
                        merged.push(pattern);
                    }
                }
                db.set_config("permissions.command_allowlist", &merged.join(","))?;
                if json_flag {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "applied": indices.iter().map(|i| proposals[*i].0.clone()).collect::<Vec<_>>(),
                            "allowlist_size": merged.len()
                        }))?
                    );
                } else {
                    println!("{}", "Zu command_allowlist hinzugefügt:".bold());
                    for idx in &indices {
                        println!("  + {}", proposals[*idx].0);
                    }
                    println!(
                        "\ncommand_allowlist hat jetzt {} Einträge (permissions.command_allowlist).",
                        merged.len()
                    );
                }
                return Ok(0);
            }

            let window = if days <= 0 { "gesamte History" } else { &format!("letzte {days} Tage") };
            if proposals.is_empty() {
                println!(
                    "Keine Allowlist-Kandidaten in der Approval-History ({window}).\nEntweder wurde nichts Destruktives oft genug freigegeben (siehe --min-count/--days), oder die Klassen sind sicherheitshalber ausgeschlossen."
                );
                if json_flag {
                    println!("{}", serde_json::to_string_pretty(&json!({ "proposals": [] }))?);
                }
                return Ok(0);
            }

            if json_flag {
                let payload = json!({
                    "days": days,
                    "proposals": proposals.iter().enumerate()
                        .map(|(i, (p, c))| json!({ "n": i + 1, "pattern": p, "count": c }))
                        .collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "{}\n",
                    format!("Vorgeschlagene command_allowlist-Zusätze (aus Approval-History, {window}):").bold()
                );
                for (i, (pattern, count)) in proposals.iter().enumerate() {
                    println!("  {}. {}    — {count}x freigegeben", i + 1, pattern.bold());
                }
                println!(
                    "\nEs wurde nichts geändert. Ausgewählte Einträge anwenden mit:\n  hermes approvals suggest --apply 1,3\nEinträge werden in permissions.command_allowlist gemergt."
                );
            }
            Ok(0)
        }
        ApprovalsAction::Test { env_type, command_words } => {
            let cmd = command_words.join(" ");
            if cmd.trim().is_empty() {
                eprintln!("Kein Befehl angegeben (Tipp: hermes approvals test -- <Befehl>)");
                return Ok(2);
            }

            // Isolierte Backends (docker/…) überspringen die Guards (Upstream-Parität).
            if !env_type.eq_ignore_ascii_case("local") {
                println!(
                    "Verdict: ALLOW — Backend '{env_type}' ist isoliert, Approval-Guards werden übersprungen."
                );
                return Ok(0);
            }

            let normalized = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
            if is_hardline_command(&normalized) {
                println!("Verdict: DENY (hardline) — nie umgehbar, auch nicht durch Allowlist.");
                println!("  Befehl: {}", normalized);
                return Ok(3);
            }

            let guardrails = hermes_tools::guardrails::GuardrailConfig::from_configs(&db.get_all_configs()?);
            if hermes_tools::guardrails::is_destructive_command(&normalized) {
                if guardrails.is_allowlisted(&normalized) {
                    println!("Verdict: ALLOW — destruktives Pattern, aber in command_allowlist.");
                    println!("  Befehl: {}", normalized);
                    return Ok(0);
                }
                println!(
                    "Verdict: ASK — destruktives Pattern erkannt, Freigabe erforderlich (nicht allowlisted)."
                );
                println!("  Befehl: {}", normalized);
                return Ok(2);
            }

            println!("Verdict: ALLOW — kein destruktives Pattern.");
            println!("  Befehl: {}", normalized);
            Ok(0)
        }
    }
}

// ─────────────────────────────── dump ────────────────────────────────

/// API-Key-Env-Variablen in Anzeige-Reihenfolge (Upstream-_API_KEYS).
const API_KEY_ENVS: &[(&str, &str)] = &[
    ("OPENROUTER_API_KEY", "openrouter"), ("OPENAI_API_KEY", "openai"),
    ("ANTHROPIC_API_KEY", "anthropic"), ("ANTHROPIC_TOKEN", "anthropic_token"),
    ("NOUS_API_KEY", "nous"), ("GOOGLE_API_KEY", "google/gemini"), ("GEMINI_API_KEY", "gemini"),
    ("GLM_API_KEY", "glm/zai"), ("ZAI_API_KEY", "zai"), ("KIMI_API_KEY", "kimi"),
    ("MINIMAX_API_KEY", "minimax"), ("DEEPSEEK_API_KEY", "deepseek"),
    ("DASHSCOPE_API_KEY", "dashscope"), ("HF_TOKEN", "huggingface"), ("NVIDIA_API_KEY", "nvidia"),
    ("AI_GATEWAY_API_KEY", "ai_gateway"), ("OPENCODE_ZEN_API_KEY", "opencode_zen"),
    ("OPENCODE_GO_API_KEY", "opencode_go"), ("COMMANDCODE_API_KEY", "commandcode"),
    ("KILOCODE_API_KEY", "kilocode"), ("FIRECRAWL_API_KEY", "firecrawl"), ("TAVILY_API_KEY", "tavily"),
    ("PERPLEXITY_API_KEY", "perplexity"), ("KEENABLE_API_KEY", "keenable"),
    ("BROWSERBASE_API_KEY", "browserbase"), ("FAL_KEY", "fal"),
    ("ELEVENLABS_API_KEY", "elevenlabs"), ("GITHUB_TOKEN", "github"),
];

/// Maskiert einen Key (erste + letzte 4 Zeichen; Upstream-_redact-Parität).
fn mask_secret(value: &str) -> String {
    let cs: Vec<char> = value.chars().collect();
    if cs.len() <= 8 {
        return "***".to_string();
    }
    let head: String = cs.iter().take(4).collect();
    let tail: String = cs.iter().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{head}…{tail}")
}

/// Baut den Setup-Dump (Upstream-run_dump-Parität, Fork-Kontext). Liefert die Zeilen.
pub async fn build_dump_lines(db: &StateDb, show_keys: bool) -> Vec<String> {
    let profile = std::env::var("RUSTY_HERMES_PROFILE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("default"))
        .unwrap_or_else(|| "default".into());

    let (db_path, state_root) = if profile == "default" {
        (StateDb::default_db_path(), base_state_root())
    } else {
        (
            StateDb::profile_db_path(&profile),
            StateDb::profiles_root().join(StateDb::sanitize_profile_name(&profile)),
        )
    };

    let endpoint = db
        .get_config("custom.endpoint.url")
        .ok()
        .flatten()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:1234/v1".to_string());

    let sessions = db.session_count().unwrap_or(0);
    let mcp_servers = hermes_gateway::McpManager::list_all().len();

    // Skills zählen (gleiche Kandidaten wie `hermes skills list`).
    let mut skill_dirs: Vec<PathBuf> = vec![PathBuf::from("skills")];
    if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
        skill_dirs.push(PathBuf::from(v));
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        skill_dirs.push(PathBuf::from(local_app).join("rusty-hermes").join("skills"));
    } else if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        skill_dirs.push(PathBuf::from(home).join(".hermes").join("skills"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut skills = 0usize;
    for dir in &skill_dirs {
        if !dir.is_dir() {
            continue;
        }
        for (name, _path, _desc) in hermes_gateway::walkdir_skills(dir) {
            if seen.insert(name) {
                skills += 1;
            }
        }
    }

    let gateway_url = resolve_gateway_url(db);
    let gateway_token = resolve_gateway_token(db);
    let gateway_status = if gateway_reachable(&gateway_url, gateway_token.as_deref()).await {
        "running".to_string()
    } else {
        format!("stopped ({gateway_url} nicht erreichbar)")
    };

    let mut lines = vec![
        "--- hermes dump ---".to_string(),
        format!("version:          rusty-hermes {} (Rust-Port)", env!("CARGO_PKG_VERSION")),
        format!("os:               {} {}", std::env::consts::OS, std::env::consts::ARCH),
        format!("profile:          {profile}"),
        format!("state_root:       {}", state_root.display()),
        format!("db:               {}", db_path.display()),
        format!("endpoint:         {endpoint}"),
        String::new(),
        "api_keys:".to_string(),
    ];

    for (env_var, label) in API_KEY_ENVS {
        let val = std::env::var(env_var).unwrap_or_default();
        let display = if show_keys && !val.is_empty() {
            mask_secret(&val)
        } else if val.is_empty() {
            "not set".to_string()
        } else {
            "set".to_string()
        };
        lines.push(format!("  {:<20} {}", label, display));
    }

    lines.extend([
        String::new(),
        "features:".to_string(),
        format!("  sessions:         {sessions}"),
        format!("  mcp_servers:      {mcp_servers}"),
        format!("  skills:           {skills}"),
        format!("  gateway:          {gateway_status}"),
    ]);

    lines.push("--- end dump ---".to_string());
    lines
}

pub async fn cmd_dump(db: &StateDb, show_keys: bool) -> Result<i32> {
    for line in build_dump_lines(db, show_keys).await {
        println!("{line}");
    }
    Ok(0)
}

// ─────────────────────────────── debug ────────────────────────────────

#[derive(Subcommand)]
pub enum DebugAction {
    /// Save a redacted local debug report (opt-in `--upload` for external paste services)
    Share {
        /// Number of log lines to include per log file (default 200)
        #[arg(long, default_value_t = 200)]
        lines: u32,
        /// dpaste.com fallback retention in days (minimum 1; default 1)
        #[arg(long, default_value_t = 1)]
        expire: i64,
        /// Print the report to stdout locally instead of writing a bundle file
        #[arg(long)]
        local: bool,
        /// Explicitly opt in to uploading the redacted debug report to an external paste service
        #[arg(long)]
        upload: bool,
        /// Custom output file path for the local diagnostic bundle (default: <hermes_home>/diagnostics/debug-report-<ts>.txt)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Skip the confirmation prompt when uploading (`--upload`)
        #[arg(short = 'y', long)]
        yes: bool,
        /// Disable secret redaction (default: redact)
        #[arg(long)]
        no_redact: bool,
        /// Upload to Nous-internal storage instead of a public paste service (requires `--upload`)
        #[arg(long)]
        nous: bool,
    },
    /// Delete a paste uploaded by 'hermes debug share'
    Delete { urls: Vec<String> },
}

/// Maskiert Secret-artige Werte in Text mit GuardrailConfig + runtime_log::redact_log_secrets
/// sowie zusätzlichen Debug-Mustern (Defense-in-Depth).
fn redact_debug_text(text: &str) -> String {
    let pass1 = hermes_state::runtime_log::redact_log_secrets(text);
    let mut out = hermes_tools::guardrails::GuardrailConfig::default().redact_output(&pass1);
    for (re_src, repl) in [
        (r"(?i)\b(sk-|ghp_|gho_|github_pat_|xoxb-|xoxp-|glpat-|AIza)[A-Za-z0-9_-]{8,}\b", "$1***REDACTED***"),
        (r"\bAKIA[A-Z0-9]{12,}\b", "AKIA***REDACTED***"),
        (r"(?i)\b((?:api[_-]?key|secret|token|password|passwd|authorization)\s*[=:]\s*)[^\s,;]+", "$1***REDACTED***"),
        (r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", "$1***REDACTED***"),
    ] {
        if let Ok(re) = Regex::new(re_src) {
            out = re.replace_all(&out, repl).to_string();
        }
    }
    out
}

fn debug_pastes_path() -> PathBuf {
    hermes_home().join("debug-pastes.json")
}

fn load_debug_pastes() -> Vec<Value> {
    let path = debug_pastes_path();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<Value>>(raw.strip_prefix('\u{feff}').unwrap_or(&raw))
        .unwrap_or_default()
}

fn save_debug_pastes(entries: &[Value]) -> Result<()> {
    let path = debug_pastes_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(entries)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn read_recent_log_tail(db: &StateDb, max_lines: usize) -> (Option<PathBuf>, Vec<String>) {
    let limit = max_lines.clamp(1, 5000);
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(Some(cfg_file)) = db.get_config("logging.file") {
        let trimmed = cfg_file.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Some(active) = hermes_state::runtime_log::log_file_path() {
        candidates.push(active);
    }
    candidates.push(hermes_home().join("logs").join("hermes.log"));

    for path in candidates {
        if path.is_file()
            && let Ok(bytes) = std::fs::read(&path)
        {
            let slice = if bytes.len() > 2 * 1024 * 1024 {
                &bytes[bytes.len() - 2 * 1024 * 1024..]
            } else {
                &bytes[..]
            };
            let lossy = String::from_utf8_lossy(slice);
            let mut lines: Vec<String> = lossy.lines().map(str::to_string).collect();
            if lines.len() > limit {
                lines = lines.split_off(lines.len() - limit);
            }
            return (Some(path), lines);
        }
    }

    let mem = hermes_state::runtime_log::recent_logs(limit, None);
    (None, mem)
}

fn validate_paste_url(raw: &str) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| anyhow!("Ungültige Paste-URL '{}': {e}", raw.trim()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Paste-URL enthält keinen Host: {raw}"))?
        .to_ascii_lowercase();
    if host == "169.254.169.254" || host == "metadata.google.internal" {
        bail!("Cloud-Metadaten-Host für Paste-Upload/-Löschung blockiert: {host}");
    }
    let is_loopback = host == "localhost"
        || host == "127.0.0.1"
        || host == "::1"
        || host == "[::1]";
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback => Ok(parsed),
        "http" => bail!("Unverschlüsseltes http:// ist nur für Loopback-Endpunkte erlaubt (Host: {host})"),
        other => bail!("Nicht unterstütztes URL-Schema '{other}' (erlaubt: https:// oder loopback http://)"),
    }
}

pub async fn cmd_debug(db: &StateDb, action: DebugAction) -> Result<i32> {
    match action {
        DebugAction::Share {
            lines,
            expire,
            local,
            upload,
            output,
            yes,
            no_redact,
            nous,
        } => {
            let mut report = vec![
                "--- hermes debug report ---".to_string(),
                format!("generated:      {}", chrono::Utc::now().to_rfc3339()),
                String::new(),
            ];
            for line in build_dump_lines(db, false).await {
                report.push(line);
            }
            let (log_src, log_lines) = read_recent_log_tail(db, lines as usize);
            report.extend([
                String::new(),
                format!("log_lines_requested: {lines}"),
                format!(
                    "log_source:          {}",
                    log_src
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "in-memory-ringbuffer".to_string())
                ),
                format!("log_lines_included:  {}", log_lines.len()),
            ]);
            if log_lines.is_empty() {
                report.push("logs:                (keine Log-Einträge vorhanden)".to_string());
            } else {
                report.push("--- logs ---".to_string());
                report.extend(log_lines);
            }
            report.push("--- end debug report ---".to_string());

            let raw_report = report.join("\n");
            let text = if no_redact {
                raw_report
            } else {
                redact_debug_text(&raw_report)
            };

            if local && !upload {
                if let Some(ref out_path) = output {
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(out_path, &text)?;
                }
                println!("{text}");
                return Ok(0);
            }

            if !upload {
                let out_path = output.unwrap_or_else(|| {
                    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S-%3f");
                    hermes_home()
                        .join("diagnostics")
                        .join(format!("debug-report-{ts}.txt"))
                });
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, &text)?;
                println!(
                    "{} Lokaler Debug-Report gespeichert: {}",
                    "✔".green(),
                    out_path.display()
                );
                println!(
                    "{} Kein externer Upload durchgeführt — für einen externen Paste-Upload explizit `--upload` angeben.",
                    "ℹ".cyan()
                );
                return Ok(0);
            }

            let upload_blocked = db
                .get_config("debug.block_external_upload")
                .ok()
                .flatten()
                .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
            if upload_blocked {
                eprintln!(
                    "{} Externer Debug-Upload ist per Konfiguration deaktiviert (`debug.block_external_upload=true`).",
                    "✖".red()
                );
                return Ok(1);
            }

            if !yes {
                print!("Debug-Report an Paste-Dienst hochladen ({} Bytes)? [y/N] ", text.len());
                let _ = std::io::stdout().flush();
                let mut ans = String::new();
                let n = std::io::stdin().read_line(&mut ans).unwrap_or(0);
                if n == 0
                    || !matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes" | "j" | "ja")
                {
                    println!("Upload abgebrochen.");
                    return Ok(1);
                }
            }

            let endpoints: Vec<String> = if let Ok(ep) = std::env::var("HERMES_PASTE_ENDPOINT")
                && !ep.trim().is_empty()
            {
                vec![ep.trim().to_string()]
            } else if nous {
                match db
                    .get_config("debug.nous_endpoint")
                    .ok()
                    .flatten()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    Some(ep) => vec![ep],
                    None => {
                        eprintln!(
                            "{} Nous-Storage nicht konfiguriert (`debug.nous_endpoint` oder `HERMES_PASTE_ENDPOINT` setzen).",
                            "✖".red()
                        );
                        return Ok(1);
                    }
                }
            } else if let Some(ep) = db
                .get_config("debug.paste_endpoint")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                vec![ep]
            } else {
                vec![
                    "https://paste.rs".to_string(),
                    "https://dpaste.com/api/v2/".to_string(),
                ]
            };

            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;

            let mut last_err = String::new();
            for ep in &endpoints {
                let valid_ep = match validate_paste_url(ep) {
                    Ok(u) => u,
                    Err(e) => {
                        last_err = e.to_string();
                        continue;
                    }
                };
                let is_dpaste = valid_ep
                    .host_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case("dpaste.com"));
                let resp = if is_dpaste {
                    let days = expire.clamp(1, 365).to_string();
                    client
                        .post(valid_ep.as_str())
                        .form(&[("content", text.as_str()), ("expiry_days", days.as_str())])
                        .send()
                        .await
                } else {
                    client
                        .post(valid_ep.as_str())
                        .header("content-type", "text/plain; charset=utf-8")
                        .body(text.clone())
                        .send()
                        .await
                };

                match resp {
                    Ok(r) if r.status().is_success() => {
                        let location = r
                            .headers()
                            .get(reqwest::header::LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let body_url = r.text().await.unwrap_or_default();
                        let uploaded_url = body_url
                            .lines()
                            .map(str::trim)
                            .find(|l| l.starts_with("http://") || l.starts_with("https://"))
                            .map(str::to_string)
                            .or(location)
                            .unwrap_or_default();
                        if uploaded_url.is_empty() {
                            last_err = format!("{} lieferte keine gültige Paste-URL zurück.", valid_ep);
                            continue;
                        }
                        let mut ledger = load_debug_pastes();
                        ledger.push(json!({
                            "url": uploaded_url,
                            "endpoint": valid_ep.as_str(),
                            "created_at": chrono::Utc::now().to_rfc3339(),
                            "expires_days": expire.max(1),
                        }));
                        save_debug_pastes(&ledger)?;
                        println!("{} Debug-Report hochgeladen: {}", "✔".green(), uploaded_url);
                        return Ok(0);
                    }
                    Ok(r) => {
                        let status = r.status();
                        let msg = r.text().await.unwrap_or_default();
                        last_err = format!("HTTP {} von {}: {}", status.as_u16(), valid_ep, msg.trim());
                    }
                    Err(e) => {
                        last_err = format!("Anfrage an {} fehlgeschlagen: {e}", valid_ep);
                    }
                }
            }

            eprintln!("{} Paste-Upload fehlgeschlagen: {}", "✖".red(), last_err);
            Ok(1)
        }
        DebugAction::Delete { urls } => {
            if urls.is_empty() {
                eprintln!("Keine URLs angegeben (z. B. hermes debug delete https://paste.rs/abc123)");
                return Ok(2);
            }
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            let mut ledger = load_debug_pastes();
            let mut failed = 0usize;

            for raw_url in &urls {
                let trimmed = raw_url.trim();
                let valid = match validate_paste_url(trimmed) {
                    Ok(u) => u,
                    Err(e) => {
                        eprintln!("{} {}: {e}", "✖".red(), trimmed);
                        failed += 1;
                        continue;
                    }
                };
                match client.delete(valid.as_str()).send().await {
                    Ok(r) if r.status().is_success() => {
                        ledger.retain(|entry| entry["url"].as_str() != Some(trimmed));
                        println!("{} Gelöscht: {}", "✔".green(), trimmed);
                    }
                    Ok(r) => {
                        eprintln!("{} {} → HTTP {}", "✖".red(), trimmed, r.status().as_u16());
                        failed += 1;
                    }
                    Err(e) => {
                        eprintln!("{} {} → {e}", "✖".red(), trimmed);
                        failed += 1;
                    }
                }
            }
            save_debug_pastes(&ledger)?;
            Ok(if failed == 0 { 0 } else { 1 })
        }
    }
}

// ─────────────────────────────── update ────────────────────────────────

/// `hermes update` — wrappt den WP-4.5 Update-Flow (GitHub Releases & Git-Kanal).
pub fn cmd_update(db: &StateDb, check: bool) -> Result<i32> {
    let result = hermes_gateway::updater::run_update(db, check);
    let channel = result.get("channel").and_then(Value::as_str).unwrap_or("?");

    match result.get("ok").and_then(Value::as_bool) {
        Some(true) if channel == "github" => {
            let repo = result.get("repo").and_then(Value::as_str).unwrap_or("B1ackbu2n51/Rainbow-Hermes");
            let cur = result.get("current_version").or_else(|| result.get("from")).and_then(Value::as_str).unwrap_or("?");
            let latest = result.get("latest_version").or_else(|| result.get("to")).and_then(Value::as_str).unwrap_or("?");
            let url = result.get("release_url").and_then(Value::as_str).unwrap_or("");
            if result.get("staged").and_then(Value::as_bool) == Some(true)
                || result.get("updated").and_then(Value::as_bool) == Some(true)
            {
                let staged = result.get("staged").and_then(Value::as_bool) == Some(true);
                println!(
                    "{} GitHub-Update ({}): v{} → v{}{}",
                    "✔".green(),
                    repo,
                    cur,
                    latest,
                    if staged { " (verifiziert & bereitgestellt — manueller Start erforderlich)" } else { "" }
                );
                if let Some(p) = result.get("downloaded_path").and_then(Value::as_str) {
                    println!("  Installer: {p}");
                }
                if let Some(s) = result.get("sha256").and_then(Value::as_str) {
                    let verified = result.get("checksum_verified").and_then(Value::as_bool);
                    let sig_ok = result.get("signature_verified").and_then(Value::as_bool);
                    println!("  SHA-256: {s} (Checksum: {:?}, Signatur: {:?})", verified, sig_ok);
                }
                if result.get("requires_confirmation").and_then(Value::as_bool) == Some(true) {
                    println!(
                        "  {} Kein automatischer Start. Manuell ausführen oder in der UI / via `POST /api/update/launch {{\"confirm\":true}}` bestätigen.",
                        "ℹ".yellow()
                    );
                } else if result.get("launched").and_then(Value::as_bool) == Some(true) {
                    println!("  {} Installer wurde gestartet.", "▶".cyan());
                }
            } else if result.get("update_available").and_then(Value::as_bool) == Some(true) {
                println!(
                    "Update verfügbar auf GitHub ({repo}): v{cur} → v{latest} ({url})"
                );
            } else {
                println!("Bereits aktuell (v{cur}, GitHub: {repo} / v{latest}).");
            }
            Ok(0)
        }
        Some(true) if channel == "docker" => {
            let image = result["image"].as_str().unwrap_or("?");
            let runtime = result["runtime"].as_str().unwrap_or("docker");
            if check || result.get("dry_run").and_then(Value::as_bool) == Some(true) {
                let avail = result["docker_available"].as_bool().unwrap_or(false);
                let cmd = result["command"].as_str().unwrap_or("");
                println!(
                    "Docker-Update-Vorschau ({runtime}, verfügbar={avail}): Image={image} | Befehl: `{cmd}`"
                );
                if let Some(cur) = result["current_image_id"].as_str() {
                    println!("  Aktuelle Image-ID: {cur}");
                }
            } else {
                println!(
                    "{} Docker-Image aktualisiert ({runtime}): {image}",
                    "✔".green()
                );
                if let Some(from) = result["from"].as_str() {
                    println!("  Vorher:  {from}");
                }
                if let Some(to) = result["to"].as_str() {
                    println!("  Aktuell: {to}");
                }
                if let Some(bd) = result["backup_dir"].as_str() {
                    println!("  DB-Backup: {bd}");
                }
            }
            Ok(0)
        }
        Some(true) => {
            if result.get("updated").and_then(Value::as_bool) == Some(true) {
                println!(
                    "{} Update abgeschlossen: {} → {} ({} Commits).",
                    "✔".green(),
                    result["from"].as_str().unwrap_or("?"),
                    result["to"].as_str().unwrap_or("?"),
                    result["commits"].as_u64().unwrap_or(0)
                );
                if let Some(bd) = result.get("backup_dir").and_then(Value::as_str) {
                    println!("  Backup (Rollback-Punkt): {bd}");
                }
            } else if check || result.get("dry_run").and_then(Value::as_bool) == Some(true) {
                println!(
                    "Update verfügbar: {} Commit(s), {} Datei(en) geändert (von {}).",
                    result["would_update"].as_u64().unwrap_or(0),
                    result["files_changed"].as_u64().unwrap_or(0),
                    result["from"].as_str().unwrap_or("?")
                );
            } else {
                println!(
                    "Bereits aktuell ({}).",
                    result.get("reason").and_then(Value::as_str).unwrap_or("up to date")
                );
            }
            // Ehrlicher Hinweis: der Git-Kanal aktualisiert den Quellbaum, not the binary.
            if !check && result.get("updated").and_then(Value::as_bool) == Some(true) {
                println!(
                    "{} Binary-Neubuild ist ein dokumentierter Seam: `cargo build --release` im Update-Ziel.",
                    "ℹ".yellow()
                );
            }
            Ok(0)
        }
        _ => {
            let channel = result.get("channel").and_then(Value::as_str).unwrap_or("?");
            eprintln!(
                "Update fehlgeschlagen (Kanal '{channel}'): {}",
                result["error"].as_str().unwrap_or("unbekannter Fehler")
            );
            Ok(1)
        }
    }
}

// ─────────────────────────────── uninstall ────────────────────────────────

/// Erzeugt die Liste der zu entfernenden Artefakte (existierende Pfade).
fn collect_uninstall_artifacts(full: bool, gui: bool, data: bool) -> Vec<(String, PathBuf)> {
    let mut items: Vec<(String, PathBuf)> = vec![];

    // Code-Artefakte (Default-Modus wie Upstream run_uninstall: Code weg, Daten bleiben).
    if (full || (!gui && !data)) && let Ok(exe) = std::env::current_exe() {
        items.push(("CLI-Binary".to_string(), exe));
    }

    // GUI-Artefakte.
    if gui || full {
        let mut candidates: Vec<PathBuf> = vec![
            base_state_root().join("bin").join("rusty-hermes-desktop.exe"),
            PathBuf::from(r"target\x86_64-pc-windows-gnu\release\hermes-desktop.exe"),
            PathBuf::from("rusty-hermes-desktop.exe"),
        ];
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            candidates.insert(
                0,
                PathBuf::from(local_app)
                    .join("Rusty_Hermes")
                    .join("bin")
                    .join("rusty-hermes-desktop.exe"),
            );
        }
        for c in candidates {
            if c.is_file() {
                items.push(("Desktop-GUI".to_string(), c));
            }
        }
    }

    // User-Daten (State-Root-Inhalt).
    if data || full {
        let root = base_state_root();
        for entry in ["hermes.db", "profiles", "backups", "skills", "auth.json", "active_profile"] {
            let p = root.join(entry);
            if p.exists() {
                items.push((format!("State: {entry}"), p));
            }
        }
    }

    // Dedupe (gleicher Pfad, z. B. CLI-Binary in State-Root).
    let mut seen = std::collections::HashSet::new();
    items.retain(|(_, p)| seen.insert(p.clone()));
    items
}

pub fn cmd_uninstall(full: bool, gui: bool, data: bool, dry_run: bool) -> Result<i32> {
    let items = collect_uninstall_artifacts(full, gui, data);

    if items.is_empty() {
        println!("Nichts zu entfernen — keine Hermes-Artefakte gefunden.");
        return Ok(0);
    }

    if dry_run {
        println!("{}", "Dry-Run — würde entfernen (nichts wird geändert):".bold());
        for (label, path) in &items {
            let kind = if path.is_dir() { "Verzeichnis" } else { "Datei" };
            println!("  [{label}] {kind}: {}", path.display());
        }
        return Ok(0);
    }

    // Bestätigung (Upstream-_confirm_yes-Parität).
    print!("Wirklich entfernen? [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        println!("Abgebrochen — nichts entfernt.");
        return Ok(1);
    }

    let mut removed = 0usize;
    for (label, path) in &items {
        let result = if path.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        };
        match result {
            Ok(()) => {
                println!("{} [{label}] {}", "✔".green(), path.display());
                removed += 1;
            }
            Err(e) => eprintln!("✖ [{label}] {} nicht entfernt: {e}", path.display()),
        }
    }
    if removed == items.len() {
        println!("\nDeinstalliert ({removed} Artefakt(e)).");
        Ok(0)
    } else {
        bail!("Teilweise Deinstallation — einige Artefakte konnten nicht entfernt werden.");
    }
}

// ─────────────────────────────── acp ────────────────────────────────

/// `hermes acp` — Native Agent Client Protocol (ACP) JSON-RPC 2.0 Server über stdin/stdout
/// für Editoren (VS Code, Zed, JetBrains).
pub async fn cmd_acp(
    db: std::sync::Arc<StateDb>,
    version_flag: bool,
    check: bool,
) -> Result<i32> {
    if version_flag {
        println!(
            "rainbow-hermes-acp v{} (rusty-hermes {})",
            env!("CARGO_PKG_VERSION"),
            env!("CARGO_PKG_VERSION")
        );
        return Ok(0);
    }
    if check {
        let configs = db.get_all_configs().unwrap_or_default();
        let (provider, endpoint, _) = hermes_agent::AgentLoop::resolve_primary_endpoint(&configs);
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "protocol": "acp",
                "protocolVersion": 1,
                "agent": "rainbow-hermes",
                "version": env!("CARGO_PKG_VERSION"),
                "provider": provider,
                "endpoint": endpoint,
                "capabilities": ["initialize", "session/new", "session/list", "session/load", "session/resume", "session/fork", "session/prompt", "session/cancel"]
            }))?
        );
        return Ok(0);
    }
    let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(db));
    hermes_gateway::acp_server::run_stdio_acp_server(agent).await?;
    Ok(0)
}

// ─────────────────────────────── profile ────────────────────────────────

#[derive(Subcommand)]
pub enum ProfileAction {
    /// Alle Profile auflisten
    List,
    /// Sticky-Default-Profil setzen (wirkt ab dem nächsten Start, Env hat Vorrang)
    Use {
        /// Profilname (oder 'default')
        name: String,
    },
    /// Neues Profil anlegen
    Create {
        /// Profilname (kleinbuchstaben, alphanumerisch)
        name: String,
        /// Config aus dem aktiven/Default-Profil kopieren
        #[arg(long)]
        clone: bool,
    },
    /// Profil löschen
    Delete {
        /// Zu löschendes Profil
        name: String,
        /// Bestätigungs-Dialog überspringen
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Profil-Details anzeigen (Pfad, DB, Sessions) — Upstream-`show`/Status
    Show {
        /// Anzuzeigendes Profil (Default: aktives)
        name: Option<String>,
    },
}

/// Validiert einen Profil-Namen (Upstream-_PROFILE_NAME_RE).
fn validate_profile_name(name: &str) -> Result<()> {
    let re = Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$").expect("gültiges Namens-Pattern");
    if !re.is_match(name.trim()) {
        bail!(
            "Ungültiger Profilname '{name}' — erlaubt: kleinbuchstaben, Ziffern, '-' und '_' (max. 64 Zeichen)."
        );
    }
    Ok(())
}

fn active_profile_name() -> String {
    std::env::var("RUSTY_HERMES_PROFILE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("default"))
        .unwrap_or_else(read_sticky_profile)
}

pub fn cmd_profile(db: &StateDb, action: ProfileAction) -> Result<i32> {
    let root = StateDb::profiles_root();
    match action {
        ProfileAction::List => {
            println!("{}", "Profile:".bold());
            let active = active_profile_name();
            let default_active = active.is_empty() || active.eq_ignore_ascii_case("default");
            println!(
                "  {} {} — {}",
                if default_active { "→" } else { " " },
                "default".bold(),
                base_state_root().display()
            );
            if root.is_dir() {
                let mut names: Vec<String> = std::fs::read_dir(&root)?
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                names.sort();
                for name in names {
                    if !root.join(&name).is_dir() {
                        continue;
                    }
                    let is_active = active.eq_ignore_ascii_case(&name);
                    println!(
                        "  {} {} — {}",
                        if is_active { "→" } else { " " },
                        name.bold(),
                        root.join(&name).display()
                    );
                }
            }
            Ok(0)
        }
        ProfileAction::Use { name } => {
            let name = name.trim().to_string();
            if name.eq_ignore_ascii_case("default") {
                let _ = std::fs::remove_file(sticky_profile_path());
                println!("{} Sticky-Default-Profil: default (Sticky-Eintrag entfernt).", "✔".green());
                return Ok(0);
            }
            validate_profile_name(&name)?;
            if !root.join(StateDb::sanitize_profile_name(&name)).is_dir() {
                println!(
                    "{} Profil '{name}' existiert noch nicht — es wird beim nächsten Start angelegt.",
                    "ℹ".yellow()
                );
            }
            std::fs::write(sticky_profile_path(), &name)?;
            println!(
                "{} Sticky-Default-Profil gesetzt: {name} (RUSTY_HERMES_PROFILE hat Vorrang).",
                "✔".green()
            );
            Ok(0)
        }
        ProfileAction::Create { name, clone } => {
            validate_profile_name(&name)?;
            let dir = root.join(StateDb::sanitize_profile_name(&name));
            if dir.exists() {
                bail!("Profil '{name}' existiert bereits.");
            }
            std::fs::create_dir_all(&dir)?;
            // Eigene hermes.db anlegen (Profile sind echte Inseln — kein Auto-Import).
            StateDb::open(dir.join("hermes.db"))?;

            if clone {
                let source = active_profile_name();
                let configs: HashMap<String, String> =
                    if source.is_empty() || source.eq_ignore_ascii_case("default") {
                        db.get_all_configs()?
                    } else {
                        let path = StateDb::profile_db_path(&source);
                        if !path.exists() {
                            HashMap::new()
                        } else {
                            StateDb::open(&path)?.get_all_configs()?
                        }
                    };
                let new_db = StateDb::open(dir.join("hermes.db"))?;
                for (k, v) in &configs {
                    let _ = new_db.set_config(k, v);
                }
                println!(
                    "{} Config aus '{}' kopiert ({} Schlüssel).",
                    "✔".green(),
                    if source.is_empty() { "default" } else { &source },
                    configs.len()
                );
            }

            println!("{} Profil angelegt: {} ({})", "✔".green(), name.bold(), dir.display());
            Ok(0)
        }
        ProfileAction::Delete { name, yes } => {
            if name.eq_ignore_ascii_case("default") {
                bail!("Das Default-Profil kann nicht gelöscht werden.");
            }
            validate_profile_name(&name)?;
            let dir = root.join(StateDb::sanitize_profile_name(&name));
            if !dir.exists() {
                bail!("Profil '{name}' nicht gefunden (siehe `hermes profile list`).");
            }
            if !yes {
                print!("Wirklich Profil '{}' löschen? [y/N] ", name);
                std::io::stdout().flush()?;
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    println!("Abgebrochen — Profil bleibt erhalten.");
                    return Ok(1);
                }
            }
            std::fs::remove_dir_all(&dir)?;
            let _ = hermes_tools::GuardrailConfig::remove_profile_attachment_dir(&name);
            let _ = hermes_tools::GuardrailConfig::remove_profile_sandbox_dir(&name);
            // Sticky-Eintrag aufräumen, falls er auf dieses Profil zeigte.
            if read_sticky_profile().eq_ignore_ascii_case(&name) {
                let _ = std::fs::remove_file(sticky_profile_path());
            }
            println!("{} Profil gelöscht: {}", "✔".green(), name.bold());
            Ok(0)
        }
        ProfileAction::Show { name } => {
            let name = match name {
                Some(n) if !n.eq_ignore_ascii_case("default") => n,
                _ => "default".to_string(),
            };
            if name.eq_ignore_ascii_case("default") {
                let db_path = StateDb::default_db_path();
                println!("{}", "Profil: default".bold());
                println!("  Pfad:   {}", base_state_root().display());
                println!(
                    "  DB:     {} ({})",
                    db_path.display(),
                    if db_path.exists() { "existiert" } else { "noch nicht angelegt" }
                );
                let sessions = db.session_count()?;
                println!("  Sessions: {sessions}");
                return Ok(0);
            }
            validate_profile_name(&name)?;
            let dir = root.join(StateDb::sanitize_profile_name(&name));
            if !dir.exists() {
                bail!("Profil '{name}' nicht gefunden (siehe `hermes profile list`).");
            }
            let db_path = dir.join("hermes.db");
            println!("{}", format!("Profil: {name}").bold());
            println!("  Pfad:   {}", dir.display());
            if db_path.exists() {
                let p_db = StateDb::open(&db_path)?;
                println!(
                    "  DB:     {} ({} Sessions)",
                    db_path.display(),
                    p_db.session_count()?
                );
            } else {
                println!("  DB:     noch nicht angelegt");
            }
            Ok(0)
        }
    }
}

// ─────────────────────────────── completion ────────────────────────────────

/// Generiert Shell-Completion-Skripte aus dem lebenden Clap-Befehlsbaum.
/// (Upstream-completion.py-Parität; statt clap_complete wird der Baum direkt
/// traversiert — keine neue Abhängigkeit, echte nutzbare Skripte.)
pub fn cmd_completion(shell: &str) -> Result<i32> {
    let shell_owned = shell.to_string();
    std::thread::Builder::new()
        .name("hermes-completion".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || cmd_completion_inner(&shell_owned))
        .map_err(|e| anyhow!("Completion-Thread konnte nicht gestartet werden: {e}"))?
        .join()
        .map_err(|_| anyhow!("Completion-Thread abgestürzt"))?
}

fn cmd_completion_inner(shell: &str) -> Result<i32> {
    use clap::CommandFactory;
    let root = crate::Cli::command();
    const BIN_NAME: &str = "rusty-hermes";

    // Baum traversieren: Pfad → (Subcommands, Long-Flags).
    #[derive(Default, Clone)]
    struct Node {
        subs: Vec<String>,
        flags: Vec<String>,
    }
    let mut table: BTreeMap<String, Node> = BTreeMap::new();

    fn walk(cmd: &clap::Command, path: String, table: &mut BTreeMap<String, Node>) {
        let mut node = Node::default();
        for sub in cmd.get_subcommands() {
            node.subs.push(sub.get_name().to_string());
        }
        for arg in cmd.get_arguments() {
            if let Some(long) = arg.get_long() {
                node.flags.push(format!("--{long}"));
            }
        }
        table.insert(path.clone(), node);
        for sub in cmd.get_subcommands() {
            walk(sub, format!("{path} {}", sub.get_name()), table);
        }
    }
    walk(&root, String::new(), &mut table);

    let top = table.get("").cloned().unwrap_or_default();

    match shell {
        "bash" => {
            // Skript als rohe Strings bauen (keine Format-Brace-Eskapierung nötig).
            let mut s = String::new();
            s.push_str(&format!("# bash completion für {BIN_NAME} (generiert von hermes-cli)\n"));
            s.push_str(&format!("_{BIN_NAME}() {{\n"));
            s.push_str("  local cur path i\n");
            s.push_str("  cur=\"${COMP_WORDS[COMP_CWORD]}\"\n");
            s.push_str("  path=\"\"\n");
            s.push_str("  for ((i=1; i<COMP_CWORD; i++)); do\n");
            s.push_str("    case \"${COMP_WORDS[i]}\" in -*) ;; *) path=\"$path ${COMP_WORDS[i]}\";; esac\n");
            s.push_str("  done\n");
            s.push_str(&format!("  local subs=\"{}\"\n", top.subs.join(" ")));
            for (p, node) in &table {
                if p.is_empty() {
                    continue;
                }
                let trimmed = p.trim_start();
                s.push_str(&format!(
                    "  if [[ \"$path\" == *\"{trimmed}\" ]]; then subs=\"{}\"; fi\n",
                    node.subs.join(" ")
                ));
            }
            for (p, node) in &table {
                let trimmed = p.trim_start();
                s.push_str(&format!(
                    "  if [[ \"$path\" == *\"{trimmed}\" ]]; then COMPREPLY=($(compgen -W '{} {}' -- \"$cur\")); return; fi\n",
                    node.flags.join(" "),
                    node.subs.join(" ")
                ));
            }
            s.push_str("  COMPREPLY=($(compgen -W \"${subs}\" -- \"$cur\"))\n");
            s.push_str("}\n");
            s.push_str(&format!("complete -F _{BIN_NAME} {BIN_NAME} hermes-cli\n"));
            print!("{s}");
        }
        "zsh" => {
            let mut s = String::new();
            s.push_str(&format!("#compdef {BIN_NAME} hermes-cli\n"));
            s.push_str(&format!("# zsh completion für {BIN_NAME} (generiert von hermes-cli)\n"));
            s.push_str(&format!("_{BIN_NAME}() {{\n"));
            s.push_str("  local path i\n");
            s.push_str("  path=\"\"\n");
            s.push_str("  for ((i=2; i<${#words}; i++)); do\n");
            s.push_str("    case \"${words[i]}\" in -*) ;; *) path=\"$path ${words[i]}\";; esac\n");
            s.push_str("  done\n");
            let quote_list = |items: &[String]| -> String {
                items.iter().map(|x| format!("\"{x}\"")).collect::<Vec<_>>().join(" ")
            };
            s.push_str(&format!("  local subs=({})\n", quote_list(&top.subs)));
            for (p, node) in &table {
                if p.is_empty() {
                    continue;
                }
                let trimmed = p.trim_start();
                s.push_str(&format!(
                    "  if [[ \"$path\" == *\"{trimmed}\" ]]; then subs=({}); fi\n",
                    quote_list(&node.subs)
                ));
            }
            s.push_str("  local -a completions\n");
            for (p, node) in &table {
                let trimmed = p.trim_start();
                if p.is_empty() {
                    s.push_str(&format!(
                        "  completions=({} {})\n",
                        quote_list(&node.flags),
                        quote_list(&node.subs)
                    ));
                } else {
                    s.push_str(&format!(
                        "  if [[ \"$path\" == *\"{trimmed}\" ]]; then completions=({} {}); fi\n",
                        quote_list(&node.flags),
                        quote_list(&node.subs)
                    ));
                }
            }
            s.push_str("  compadd -- ${completions[@]}\n");
            s.push_str("}\n");
            s.push_str(&format!("compdef _{BIN_NAME} {BIN_NAME} hermes-cli\n"));
            print!("{s}");
        }
        "fish" => {
            let mut s = String::new();
            s.push_str(&format!("# fish completion für {BIN_NAME} (generiert von hermes-cli)\n"));
            for (p, node) in &table {
                if p.is_empty() {
                    for f in &node.flags {
                        s.push_str(&format!("complete -c {BIN_NAME} -f -a \"{f}\"\n"));
                    }
                    for sub in &node.subs {
                        s.push_str(&format!("complete -c {BIN_NAME} -n __fish_use_subcommand -f -a \"{sub}\"\n"));
                    }
                } else {
                    let trimmed = p.trim_start();
                    for f in &node.flags {
                        s.push_str(&format!(
                            "complete -c {BIN_NAME} -n '__fish_seen_subcommand_from {trimmed}' -f -a \"{f}\"\n"
                        ));
                    }
                    for sub in &node.subs {
                        s.push_str(&format!(
                            "complete -c {BIN_NAME} -n '__fish_seen_subcommand_from {trimmed}' -f -a \"{sub}\"\n"
                        ));
                    }
                }
            }
            print!("{s}");
        }
        other => {
            eprintln!("Unbekanntes Shell '{other}' — Wahl: bash, zsh, fish");
            return Ok(2);
        }
    }
    Ok(0)
}

// ─────────────────────────────── dashboard / webapp / serve ────────────────────────────────

/// Startet das Gateway als Kind-Prozess (falls nicht erreichbar) und wartet auf den Port.
async fn spawn_gateway_if_needed(base_url: &str, port: u16, token: Option<&str>) -> Result<()> {
    if gateway_reachable(base_url, token).await {
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    println!(
        "{} Gateway wird gestartet: http://127.0.0.1:{port}",
        "ℹ".yellow()
    );
    std::process::Command::new(&exe)
        .args(["gateway", "--port", &port.to_string()])
        .spawn()?;
    if !hermes_tui::app::wait_for_port("127.0.0.1", port, std::time::Duration::from_secs(15)).await {
        bail!("Gateway wurde nicht erreichbar: http://127.0.0.1:{port}");
    }
    Ok(())
}

/// Holt `/api/dashboard/overview` vom laufenden Gateway (800ms Timeout, graceful Fallback).
async fn fetch_dashboard_overview(base_url: &str, token: Option<&str>) -> Option<Value> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(800))
        .build()
        .ok()?;
    let mut req = client.get(format!(
        "{}/api/dashboard/overview",
        base_url.trim_end_matches('/')
    ));
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}

/// Druckt die kompakte Live-Telemetrie-Zusammenfassung aus `/api/dashboard/overview`.
fn print_dashboard_overview_summary(overview: &Value) {
    let version = overview["version"].as_str().unwrap_or("-");
    let sessions = overview["sessions_count"].as_u64().unwrap_or(0);
    let goals_total = overview["goals_summary"]["total"].as_u64().unwrap_or(0);
    let goals_active = overview["goals_summary"]["active"].as_u64().unwrap_or(0);
    let plugins = overview["plugins_count"].as_u64().unwrap_or(0);
    let tc_score = overview["test_controller_latest_trend"]["latest_score"]
        .as_f64()
        .map(|s| format!("{s:.1}%"))
        .unwrap_or_else(|| "n/a".to_string());
    println!(
        "  Übersicht:  v{version} | Sessions: {sessions} | Goals: {goals_active}/{goals_total} aktiv | Plugins: {plugins} | Test-Controller: {tc_score}"
    );
}

pub async fn cmd_dashboard(db: &StateDb, no_open: bool, no_spawn: bool) -> Result<i32> {
    let url = resolve_gateway_url(db);
    let port: u16 = url.rsplit_once(':').and_then(|p| p.1.parse().ok()).unwrap_or(8808);
    let token = resolve_gateway_token(db);

    if !gateway_reachable(&url, token.as_deref()).await && no_spawn {
        eprintln!("Gateway nicht erreichbar ({url}) — starte es mit `hermes serve`.");
        return Ok(1);
    }
    spawn_gateway_if_needed(&url, port, token.as_deref()).await?;

    let base = url.trim_end_matches('/');
    let dashboard_url = format!("{base}/dashboard");
    println!(
        "{} Dashboard: {}",
        "☤".bold().cyan(),
        dashboard_url.bold().green()
    );
    println!("  API-Status: {base}/api/status");
    println!("  Web-UI:     {base} (direkt vom Gateway ausgeliefert)");
    let token = resolve_gateway_token(db);
    if let Some(overview) = fetch_dashboard_overview(&url, token.as_deref()).await {
        print_dashboard_overview_summary(&overview);
    }
    if no_open {
        println!("Browser nicht geöffnet (--no-open): {dashboard_url}");
    } else {
        open_browser(&dashboard_url);
    }
    Ok(0)
}

pub struct WebappArgs {
    pub no_open: bool,
    pub force_build: bool,
    pub skip_build: bool,
    pub build_only: bool,
    pub status: bool,
    pub sign_out: bool,
}

pub async fn cmd_webapp(db: &StateDb, args: WebappArgs) -> Result<i32> {
    let url = resolve_gateway_url(db);
    let port: u16 = url.rsplit_once(':').and_then(|p| p.1.parse().ok()).unwrap_or(8808);
    let base = url.trim_end_matches('/');
    let dashboard_url = format!("{base}/dashboard");
    let token = resolve_gateway_token(db);

    if args.status {
        if gateway_reachable(&url, token.as_deref()).await {
            println!(
                "Webapp-Status: Gateway + eingebettete Web-UI erreichbar ({url})."
            );
            println!("  Dashboard:  {dashboard_url}");
            if let Some(overview) = fetch_dashboard_overview(&url, token.as_deref()).await {
                print_dashboard_overview_summary(&overview);
            }
        } else {
            println!("Webapp-Status: Gateway nicht erreichbar ({url}).");
        }
        return Ok(0);
    }

    if args.build_only || args.force_build {
        println!(
            "{} Web-UI wird direkt per rust-embed im Gateway ausgeliefert — kein separater JS-Build nötig.",
            "ℹ".cyan()
        );
        return Ok(0);
    }
    if args.sign_out {
        println!("Webapp-Sign-out nicht erforderlich (Loopback-Session ohne separates Token-Cookie).");
        return Ok(0);
    }

    spawn_gateway_if_needed(&url, port, token.as_deref()).await?;
    println!(
        "{} Webapp: {}",
        "☤".bold().cyan(),
        url.bold().green()
    );
    println!("  Dashboard:  {dashboard_url}");
    let token = resolve_gateway_token(db);
    if let Some(overview) = fetch_dashboard_overview(&url, token.as_deref()).await {
        print_dashboard_overview_summary(&overview);
    }
    if args.skip_build {
        println!("{} --skip-build: eingebettete Web-UI des Gateways wird direkt genutzt.", "ℹ".cyan());
    }
    if args.no_open {
        println!("Link nicht geöffnet (--no-open): {url}");
    } else {
        open_browser(&url);
    }
    Ok(0)
}

/// `hermes serve` — Gateway im Vordergrund mit Lifecycle-Handling (Upstream-gateway_runtime_cli.py).
pub async fn cmd_serve(db: std::sync::Arc<StateDb>, port_override: Option<u16>, host: String, isolated: bool) -> Result<()> {
    let port = port_override.unwrap_or_else(|| {
        db.get_config("gateway.port")
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|p| *p > 0)
            .unwrap_or(8808)
    });

    if !isolated
        && let Some(existing) = hermes_gateway::GatewayServer::discover_active_gateway(Some(port)).await
    {
        println!(
            "{} Host-Gateway läuft bereits auf {} ({}, PID {}) — nutze `--isolated` für eine separate Instanz.",
            "ℹ".cyan(),
            existing.dial_url().bold().green(),
            existing.purpose,
            existing.pid
        );
        return Ok(());
    }

    // Vorab-Bind mit Retry-Fenster (Parität zum `gateway`-Kommando).
    let mut listener = None;
    for _ in 0..20 {
        match tokio::net::TcpListener::bind(&format!("{host}:{port}")).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let (listener, actual_port) = match listener {
        Some(l) => {
            let p = l.local_addr()?.port();
            (l, p)
        }
        None => {
            println!(
                "{} Port {port} belegt — weiche auf dynamischen Port aus...",
                "ℹ".yellow()
            );
            let l = tokio::net::TcpListener::bind((host.as_str(), 0)).await?;
            let p = l.local_addr()?.port();
            (l, p)
        }
    };

    // LAN-Token-Generierung (Parität K-01/F-01) + Loopback-Token-Provisioning.
    let non_loopback = host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .map(|ip| !ip.is_loopback())
        .unwrap_or_else(|_| !host.eq_ignore_ascii_case("localhost"));
    if non_loopback
        && std::env::var("HERMES_GATEWAY_TOKEN").map_or(true, |t| t.trim().is_empty())
        && db
            .get_config("gateway.token")
            .ok()
            .flatten()
            .is_none_or(|t| t.trim().is_empty())
    {
        let generated = uuid::Uuid::new_v4().simple().to_string();
        db.set_config("gateway.token", &generated)?;
        println!(
            "{} Gateway bindet an ALLE Schnittstellen — LAN-Zugriff nur mit API-Token: {}",
            "🔑".yellow(),
            generated.bold()
        );
    } else if !non_loopback {
        let allow_unauth_loopback = db
            .get_config("gateway.allow_unauthenticated_loopback")
            .ok()
            .flatten()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
        if !allow_unauth_loopback
            && hermes_gateway::ensure_loopback_gateway_token(&db)?.is_some()
        {
            println!(
                "{} Loopback-Token-Authentifizierung aktiv (Token via HERMES_GATEWAY_TOKEN, StateDb `gateway.token` oder `<state_root>/loopback.token`).",
                "🔒".cyan()
            );
        }
    }

    let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
    let remote_manager = std::sync::Arc::new(hermes_gateway::RemoteSessionManager::new());
    let _ledger_guard = hermes_state::ledger::LedgerGuard::register(actual_port, &host, "serve", isolated);
    let state = hermes_gateway::AppState::new(agent, std::sync::Arc::clone(&db), remote_manager, actual_port);
    let app = hermes_gateway::GatewayServer::create_router(state);

    println!(
        "{} Gateway aktiv auf http://{}:{} (Strg+C zum Beenden)",
        "☤".bold().cyan(),
        host.bold().green(),
        actual_port.to_string().bold().green()
    );

    // Lifecycle: sauber beenden bei Strg+C.
    tokio::select! {
        res = hermes_gateway::GatewayServer::serve_with_listener(listener, app) => {
            res?;
        }
        _ = tokio::signal::ctrl_c() => {
            println!("{}", "Gateway gestoppt.".cyan());
        }
    }
    Ok(())
}

#[derive(Subcommand, Debug, Clone)]
pub enum SandboxAction {
    /// Zeigt aktives Sandbox-Backend, Container-Image-Status und verfügbare Presets
    Status {
        /// Ausgabe als maschinell lesbares JSON
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Baut das eingebettete Dockerfile.sandbox (ohne Git-Checkout) inkl. Offline-Smoke-Test
    #[command(name = "build-image")]
    BuildImage {
        /// Variante aus Dockerfile.sandbox: dev (Standard: bash, git, python3, node, npm, gcc, make, jq, rg) oder minimal (~120 MB ohne Node/GCC)
        #[arg(long, default_value = "dev")]
        variant: String,
        /// Container-Engine: auto | docker | podman
        #[arg(long, default_value = "auto")]
        engine: String,
        /// Optionaler eigener Image-Tag (Default: hermes-sandbox:dev bzw. hermes-sandbox:minimal)
        #[arg(long)]
        tag: Option<String>,
        /// Nach erfolgreichem Build & Smoke-Test sofort als permissions.sandbox_image (und Container-Backend, falls noch os/auto) in hermes.db aktivieren
        #[arg(long)]
        activate: bool,
        /// In Kombination mit --activate: nur permissions.sandbox_image setzen, permissions.sandbox_backend unverändert lassen
        #[arg(long)]
        image_only: bool,
    },
    /// Führt einen gehärteten Offline-Read-Only-Smoke-Test gegen das konfigurierte (oder angegebene) Container-Image aus
    Test {
        /// Optionales zu testendes Image (Default: konfiguriertes permissions.sandbox_image)
        #[arg(long)]
        image: Option<String>,
        /// Container-Engine: auto | docker | podman
        #[arg(long, default_value = "auto")]
        engine: String,
    },
}

fn resolve_preferred_container_engine(db: &StateDb, requested: &str) -> String {
    let trimmed = requested.trim().to_ascii_lowercase();
    if !trimmed.is_empty() && trimmed != "auto" {
        return trimmed;
    }
    if let Ok(Some(cur)) = db.get_config("permissions.sandbox_backend") {
        let norm = cur.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "docker" | "podman") {
            return norm;
        }
    }
    "auto".to_string()
}

fn cli_profile_flag_suffix(db: &StateDb) -> String {
    let prof = db.profile_name();
    let trimmed = prof.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        String::new()
    } else {
        format!(" --profile {trimmed}")
    }
}

fn apply_sandbox_image_activation(
    db: &StateDb,
    engine: &str,
    tag: &str,
    image_only: bool,
) -> Result<(String, bool)> {
    let valid_tag = hermes_tools::sandbox::validate_container_image(tag)
        .map_err(|e| anyhow!("{e}"))?;
    db.set_config("permissions.sandbox_image", &valid_tag)?;
    let cur_backend = db
        .get_config("permissions.sandbox_backend")
        .ok()
        .flatten()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "os".to_string());
    let safe_engine = match engine.trim().to_ascii_lowercase().as_str() {
        "podman" => "podman",
        _ => "docker",
    };
    let mut switched_backend = false;
    if !image_only && cur_backend != safe_engine {
        db.set_config("permissions.sandbox_backend", safe_engine)?;
        switched_backend = true;
    }
    let effective_backend = db
        .get_config("permissions.sandbox_backend")
        .ok()
        .flatten()
        .unwrap_or_else(|| "os".to_string());
    let _ = db.record_audit_event(
        None,
        "sandbox",
        "cli.sandbox.build_image",
        None,
        Some("info"),
        &format!(
            "Sandbox-Image '{valid_tag}' aktiviert (backend={effective_backend}, switched_backend={switched_backend})"
        ),
    );
    Ok((effective_backend, switched_backend))
}

pub fn cmd_sandbox(db: &StateDb, action: SandboxAction) -> Result<i32> {
    match action {
        SandboxAction::Status { json_flag } => {
            let configs = db.get_all_configs().unwrap_or_default();
            let backend = configs
                .get("permissions.sandbox_backend")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "os".to_string());
            let configured_image = configs
                .get("permissions.sandbox_image")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let summary = hermes_tools::sandbox::sandbox_isolation_summary_with_image(
                &backend,
                configured_image.as_deref(),
                true,
            );
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&summary)?);
                return Ok(0);
            }
            let image = summary["sandbox_image"]
                .as_str()
                .unwrap_or(hermes_tools::sandbox::DEFAULT_BASE_SANDBOX_IMAGE);
            let present = summary["sandbox_image_present"].as_bool();
            let minimal = summary["sandbox_image_is_minimal_default"]
                .as_bool()
                .unwrap_or(false);
            println!("{}", "Rainbow Hermes — Sandbox-Status".bold().cyan());
            println!("  Backend:         {}", backend.bold());
            println!(
                "  Container-Image: {} {}",
                image.bold(),
                match present {
                    Some(true) => "(lokal vorhanden ✔)".green().to_string(),
                    Some(false) => "(lokal NICHT gefunden ⚠)".yellow().to_string(),
                    None => "(Docker/Podman-Daemon nicht erreichbar)".dimmed().to_string(),
                }
            );
            if minimal {
                let prof_flag = cli_profile_flag_suffix(db);
                println!(
                    "  {}",
                    format!(
                        "Hinweis: Basis-Alpine enthält kein bash/git/python3/node/gcc. Empfohlen: rusty_hermes sandbox{prof_flag} build-image --activate"
                    )
                    .yellow()
                );
            }
            println!("\nVerfügbare Sandbox-Image-Presets:");
            for p in hermes_tools::sandbox::sandbox_image_presets() {
                let tag_note = if p.builtin_variant.is_some() {
                    "[eingebettetes Dockerfile.sandbox]"
                } else {
                    "[externes Registry-Image]"
                };
                println!("  • {:22} — {} {}", p.image.bold(), p.summary, tag_note.dimmed());
            }
            Ok(0)
        }
        SandboxAction::BuildImage {
            variant,
            engine,
            tag,
            activate,
            image_only,
        } => {
            let norm_variant = match hermes_tools::sandbox::normalize_sandbox_image_variant(&variant) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{} {e}", "Fehler:".red().bold());
                    return Ok(2);
                }
            };
            let preferred_engine = resolve_preferred_container_engine(db, &engine);
            let target_tag = tag
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| hermes_tools::sandbox::default_tag_for_sandbox_variant(norm_variant));
            println!(
                "{} Baue gehärtetes Sandbox-Image '{}' (Variante: {}, Engine: {}) ...",
                "⏳".cyan(),
                target_tag.bold(),
                norm_variant,
                preferred_engine
            );
            match hermes_tools::sandbox::build_embedded_sandbox_image(
                &preferred_engine,
                norm_variant,
                Some(target_tag),
            ) {
                Ok(report) => {
                    println!(
                        "{} Image '{}' erfolgreich gebaut & offline/read-only verifiziert ({}).",
                        "✔".green().bold(),
                        report.tag.bold(),
                        report.engine
                    );
                    println!("  Erkannte Tools: {}", report.verified_tools.join(", "));
                    if activate {
                        let (eff_backend, switched) = apply_sandbox_image_activation(
                            db,
                            &report.engine,
                            &report.tag,
                            image_only,
                        )?;
                        println!(
                            "{} Aktiviert in hermes.db: permissions.sandbox_image = '{}' (permissions.sandbox_backend = '{}'{}).",
                            "✔".green().bold(),
                            report.tag,
                            eff_backend,
                            if switched { ", neu gesetzt" } else { "" }
                        );
                    } else {
                        let prof_flag = cli_profile_flag_suffix(db);
                        println!("  Aktivieren mit:");
                        println!(
                            "    {}",
                            format!(
                                "rusty_hermes config{prof_flag} set permissions.sandbox_image {}",
                                report.tag
                            )
                            .cyan()
                        );
                        println!(
                            "    {}",
                            format!(
                                "rusty_hermes config{prof_flag} set permissions.sandbox_backend {}",
                                report.engine
                            )
                            .cyan()
                        );
                    }
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("{} {e}", "Fehler:".red().bold());
                    Ok(1)
                }
            }
        }
        SandboxAction::Test { image, engine } => {
            let cfg_image = db
                .get_config("permissions.sandbox_image")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| hermes_tools::sandbox::DEFAULT_BASE_SANDBOX_IMAGE.to_string());
            let preferred_engine = resolve_preferred_container_engine(db, &engine);
            let target_image = image
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&cfg_image);
            println!(
                "{} Teste Sandbox-Image '{}' im gehärteten Offline-Read-Only-Modus ({}) ...",
                "⏳".cyan(),
                target_image.bold(),
                preferred_engine
            );
            match hermes_tools::sandbox::smoke_test_container_image(
                &preferred_engine,
                target_image,
                &["sh"],
            ) {
                Ok(tools) => {
                    println!(
                        "{} Offline-Read-Only-Smoke-Test bestanden (--network=none --read-only --cap-drop=ALL --user=65534:65534).",
                        "✔".green().bold()
                    );
                    println!("  Verfügbare Tools: {}", tools.join(", "));
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("{} {e}", "Fehler:".red().bold());
                    Ok(1)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_root_binaries_blocks_shells_and_interpreters() {
        for bin in [
            "rm", "sudo", "sh", "bash", "zsh", "dash", "fish", "pwsh", "powershell", "cmd",
            "python", "python3", "node", "perl", "ruby",
        ] {
            assert!(
                UNSAFE_ROOT_BINARIES.contains(&bin),
                "expected '{bin}' in UNSAFE_ROOT_BINARIES"
            );
        }
    }

    #[test]
    fn parse_requirements_and_pyproject_pins_extracts_exact_pins_only() {
        let reqs = "\
# comment
-r base.txt
requests[security]==2.32.3 ; python_version >= '3.10'
flask>=3.0.0
numpy==2.1.0
";
        assert_eq!(
            parse_requirements_pins(reqs),
            vec![
                ("requests".to_string(), "2.32.3".to_string()),
                ("numpy".to_string(), "2.1.0".to_string()),
            ]
        );

        let pyproj = r#"
[project]
dependencies = [
    "httpx==0.27.2", # inline pin comment
    'uvicorn==0.30.6',  # single-quoted with comment
    "pydantic>=2.0",
]
"#;
        assert_eq!(
            parse_pyproject_pins(pyproj),
            vec![
                ("httpx".to_string(), "0.27.2".to_string()),
                ("uvicorn".to_string(), "0.30.6".to_string()),
            ]
        );
    }

    #[test]
    fn derive_prefix_blocks_full_path_and_windows_ext_unsafe_binaries() {
        for unsafe_cmd in [
            "/bin/bash -c id",
            "/usr/bin/python3 script.py",
            r"C:\Windows\System32\powershell.exe -Command calc",
            r"C:\Windows\System32\cmd.exe /c whoami",
            "/sbin/mkfs.ext4 /dev/sda1",
            "bash.exe -i",
            "rm.exe -rf build",
            "pwsh.cmd -File a.ps1",
        ] {
            assert_eq!(
                derive_prefix(unsafe_cmd),
                None,
                "unsafe binary must be blocked: {unsafe_cmd}"
            );
        }
        assert_eq!(derive_prefix("git status"), Some("git status".to_string()));
        assert_eq!(derive_prefix("cargo --version"), Some("cargo".to_string()));
    }

    #[test]
    fn discover_mcp_and_plugin_components_parse_isolated_home() {
        let _lock = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let _guard = crate::test_env::EnvGuard::set_isolated(tmp.path());

        std::fs::write(
            tmp.path().join("mcp.json"),
            serde_json::json!({
                "mcpServers": {
                    "gh": { "command": "/usr/bin/npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.1.2"] },
                    "py": { "command": "uvx", "args": ["mcp-server-sqlite==1.0.4"] },
                    "unpinned": { "command": "npx", "args": ["some-latest-pkg"] }
                }
            })
            .to_string(),
        )
        .unwrap();
        let pdir = tmp.path().join("plugins").join("demo");
        std::fs::create_dir_all(&pdir).unwrap();
        std::fs::write(pdir.join("requirements.txt"), "rich==13.9.4\n").unwrap();

        let mcp = discover_mcp_components();
        assert!(mcp.iter().any(|c| c.ecosystem == "npm" && c.name == "@modelcontextprotocol/server-github" && c.version == "2025.1.2"));
        assert!(mcp.iter().any(|c| c.ecosystem == "PyPI" && c.name == "mcp-server-sqlite" && c.version == "1.0.4"));
        assert_eq!(mcp.iter().filter(|c| c.source == "mcp:unpinned").count(), 0);

        let plugs = discover_plugin_components(tmp.path());
        assert_eq!(plugs.len(), 1);
        assert_eq!(plugs[0].name, "rich");
        assert_eq!(plugs[0].source, "plugin:demo");
    }

    #[test]
    fn validate_profile_name_and_severity_order() {
        assert!(validate_profile_name("work-01").is_ok());
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("UpperCase").is_err());
        assert_eq!(severity_order("unknown"), 0);
        assert!(severity_order("critical") > severity_order("high"));
        assert!(severity_order("high") > severity_order("moderate"));
    }

    #[test]
    fn unsafe_root_binaries_blocks_os_credential_stores() {
        for bin in [
            "secret-tool",
            "cmdkey",
            "vaultcmd",
            "security",
            "kwallet-query",
            "pass",
        ] {
            assert!(
                UNSAFE_ROOT_BINARIES.contains(&bin),
                "expected OS credential-store binary '{bin}' in UNSAFE_ROOT_BINARIES"
            );
            assert_eq!(
                derive_prefix(&format!("{bin} list")),
                None,
                "derive_prefix must reject '{bin}'"
            );
            assert_eq!(
                derive_prefix(&format!("/usr/bin/{bin} show foo")),
                None,
                "derive_prefix must reject full-path '{bin}'"
            );
            assert_eq!(
                derive_prefix(&format!(r"C:\Windows\System32\{bin}.exe /list")),
                None,
                "derive_prefix must reject Windows .exe '{bin}'"
            );
        }
    }

    #[test]
    fn redact_debug_text_scrubs_secrets_bearer_and_userinfo() {
        let sample = concat!(
            "api_key=sk-testSecretKey1234567890abcdef\n",
            "Authorization: Bearer super_secret_token_9876543210\n",
            "url=https://alice:topsecretpass@example.com/v1\n",
            "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
        );
        let cleaned = redact_debug_text(sample);
        assert!(!cleaned.contains("sk-testSecretKey1234567890abcdef"), "{cleaned}");
        assert!(!cleaned.contains("super_secret_token_9876543210"), "{cleaned}");
        assert!(!cleaned.contains("topsecretpass"), "{cleaned}");
        assert!(!cleaned.contains("MIIBVQIBADANBgkqhkiG9w0BAQEFAASC"), "{cleaned}");
        assert!(cleaned.contains("REDACTED"), "{cleaned}");
    }

    #[test]
    fn v0510_sandbox_image_activation_updates_image_and_optional_backend() {
        let db = StateDb::open_in_memory().unwrap();
        db.set_config("permissions.sandbox_backend", "os").unwrap();

        let (backend, switched) =
            apply_sandbox_image_activation(&db, "docker", "hermes-sandbox:dev", false).unwrap();
        assert_eq!(backend, "docker");
        assert!(switched);
        assert_eq!(
            db.get_config("permissions.sandbox_image").unwrap().as_deref(),
            Some("hermes-sandbox:dev")
        );
        assert_eq!(
            db.get_config("permissions.sandbox_backend").unwrap().as_deref(),
            Some("docker")
        );

        // image_only=true keeps non-container backend untouched
        let db2 = StateDb::open_in_memory().unwrap();
        db2.set_config("permissions.sandbox_backend", "wsl_bwrap").unwrap();
        let (backend2, switched2) =
            apply_sandbox_image_activation(&db2, "docker", "hermes-sandbox:minimal", true).unwrap();
        assert_eq!(backend2, "wsl_bwrap");
        assert!(!switched2);
        assert_eq!(
            db2.get_config("permissions.sandbox_image").unwrap().as_deref(),
            Some("hermes-sandbox:minimal")
        );

        // Engine mismatch (e.g. podman configured, user builds in docker --activate) switches backend to match built image
        let db3 = StateDb::open_in_memory().unwrap();
        db3.set_config("permissions.sandbox_backend", "podman").unwrap();
        assert_eq!(resolve_preferred_container_engine(&db3, "auto"), "podman");
        assert_eq!(resolve_preferred_container_engine(&db3, "docker"), "docker");
        let (backend3, switched3) =
            apply_sandbox_image_activation(&db3, "docker", "hermes-sandbox:dev", false).unwrap();
        assert_eq!(backend3, "docker");
        assert!(switched3);

        // Invalid image names fail closed
        assert!(apply_sandbox_image_activation(&db2, "docker", "--evil=1", false).is_err());
    }
}
