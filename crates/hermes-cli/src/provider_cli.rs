//! WP-6.1: Provider- & System-CLI (Parität zu upstream `hermes model/moa/fallback/secrets/
//! logout/proxy/lsp/codex-runtime/setup/migrate`).
//!
//! Alle 10 Subcommands hüllen existierende Fork-Backends ein (StateDb-Config, hermes-auth
//! Credential-Pool, Gateway-REST, InferenceProvider-Discovery) — keine neuen Subsystems.
//! Help-Strings sind Deutsch (Fork-Konvention); Subaction-Namen/Flags bleiben Upstream-parität.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use axum::response::IntoResponse;
use clap::Subcommand;
use colored::*;
use hermes_state::StateDb;
use serde_json::{json, Value};

// ─────────────────────────── Gemeinsame Helfer ──────────────────────────────

/// Bekannte Provider-IDs (Quelle: `hermes_providers::PROVIDER_CATALOG`, 40 Provider).
fn is_known_provider(id: &str) -> bool {
    hermes_providers::lookup_provider(id).is_some()
}

/// Liefert (Base-URL, API-Key) für einen Provider-Namen — identisch zur Agent-Auflösung.
fn resolve_endpoint(configs: &HashMap<String, String>, provider: &str) -> (String, Option<String>) {
    hermes_agent::AgentLoop::resolve_provider_endpoint(configs, provider)
}

/// Primäre Base-URL inkl. `custom.endpoint.url`-Override (wie im Agent-Turn).
fn primary_base_url(configs: &HashMap<String, String>, provider: &str) -> String {
    let (default_url, _) = resolve_endpoint(configs, provider);
    configs
        .get("custom.endpoint.url")
        .filter(|u| !u.trim().is_empty())
        .cloned()
        .unwrap_or(default_url)
}

/// Sucht ein Binary auf dem PATH (Windows `;` / Unix `:`).
pub(crate) fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var("PATH").ok()?;
    for dir in path_var.split(if cfg!(windows) { ';' } else { ':' }) {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        // Windows: .exe/.cmd/.bat-Suffixe.
        for ext in ["exe", "cmd", "bat"] {
            let name = format!("{bin}.{ext}");
            if Path::new(dir).join(&name).is_file() {
                return Some(Path::new(dir).join(name));
            }
        }
    }
    None
}

/// Liest eine Zeile von stdin; leere Eingabe → `default`. EOF → `default` (kein Fehler).
fn prompt_line(prompt: &str, default: Option<&str>) -> String {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return default.unwrap_or_default().to_string();
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        default.unwrap_or_default().to_string()
    } else {
        trimmed.to_string()
    }
}

/// Numerische Auswahl 1..=n; leere/ungültige Eingabe → `default_idx` (0-basiert).
fn prompt_index(rows: &[String], title: &str, default_idx: usize) -> usize {
    for (i, row) in rows.iter().enumerate() {
        println!("  {}. {}", i + 1, row);
    }
    let raw = prompt_line(&format!("{title} [{}]: ", default_idx + 1), None);
    match raw.parse::<usize>() {
        Ok(n) if n >= 1 && n <= rows.len() => n - 1,
        _ => default_idx.min(rows.len().saturating_sub(1)),
    }
}

fn is_tty() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdin())
}

// ─────────────────────────────── model ──────────────────────────────────────

/// WP-6.1: `hermes model` — Upstream ist ein interaktiver Picker; die Fork bietet
/// Show/List/Set/Switch als Subactions (Semantik 1:1, non-TTY-freundlich).
#[derive(Subcommand)]
pub enum ModelAction {
    /// Aktuellen Provider/Modell/Endpoint anzeigen (Standard)
    Show,
    /// Verfügbare Provider & Modelle auflisten (Config + lokaler Scan + Gateway)
    List,
    /// Provider+Modell setzen: model set <provider> [model] [--force]
    Set {
        provider: String,
        model: Option<String>,
        /// Validierung überspringen (Modell nicht im Endpunkt-Listing)
        #[arg(long)]
        force: bool,
    },
    /// Provider/Modell wechseln (wie set, zeigt alte → neue Werte)
    Switch {
        provider: String,
        model: Option<String>,
        /// Validierung überspringen (Modell nicht im Endpunkt-Listing)
        #[arg(long)]
        force: bool,
    },
}

/// Liest das Modell-Listing eines OpenAI-kompatiblen Endpunkts (`{base}/models` oder `/v1/models`).
async fn fetch_model_list(base_url: &str) -> Option<Vec<String>> {
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    else {
        return None;
    };
    let base = base_url.trim_end_matches('/');
    let candidates: Vec<String> = vec![format!("{base}/models"), format!("{base}/v1/models")];
    for url in &candidates {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(data) = resp.json::<Value>().await {
                    let models = data["data"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|m| m.get("id").and_then(Value::as_str))
                                .map(str::to_string)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    if !models.is_empty() {
                        return Some(models);
                    }
                }
            }
            _ => continue,
        }
    }
    None
}

pub async fn cmd_model(db: &StateDb, action: ModelAction) -> Result<()> {
    let configs = db.get_all_configs()?;
    match action {
        ModelAction::Show => {
            let provider = configs
                .get("model.provider")
                .cloned()
                .unwrap_or_else(|| "lmstudio".to_string());
            let model = configs
                .get("model")
                .filter(|m| !m.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| "(nicht gesetzt)".to_string());
            let base_url = primary_base_url(&configs, &provider);
            println!("{} {}", "Provider:".bold(), provider.bold());
            println!("{} {}", "Modell:".bold(), model.bold());
            println!("{} {}", "Endpoint:".bold(), base_url.dimmed());
        }
        ModelAction::List => {
            // 1) Konfiguriert (Config).
            let provider = configs
                .get("model.provider")
                .cloned()
                .unwrap_or_else(|| "lmstudio".to_string());
            let model = configs.get("model").filter(|m| !m.trim().is_empty()).cloned();
            println!("{} Konfiguriert:", "•".cyan(), );
            if let Some(m) = &model {
                println!("  {} {} (via {})", "▶".green(), m.bold(), provider);
            } else {
                println!("  {} (kein Modell gesetzt — 'model set <provider> <modell>')", "—".yellow());
            }

            // 2) Gateway /api/model/options (falls aktiv).
            let port: u16 = configs
                .get("gateway.port")
                .and_then(|s| s.trim().parse().ok())
                .filter(|p| *p > 0)
                .unwrap_or(8808);
            if let Ok(client) = reqwest::Client::builder()
                .timeout(std::time::Duration::from_millis(500))
                .build()
            {
                match client
                    .get(format!("http://127.0.0.1:{port}/api/model/options"))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(v) = resp.json::<Value>().await
                            && let Some(opts) = v["options"].as_array()
                        {
                            println!();
                            println!("{} Gateway-Optionen (127.0.0.1:{port}):", "•".cyan());
                            for opt in opts {
                                println!(
                                    "  • {} — {}",
                                    opt.get("id").and_then(Value::as_str).unwrap_or("?"),
                                    opt.get("label")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .dimmed()
                                );
                            }
                        }
                    }
                    _ => {} // Gateway nicht aktiv — still.
                }
            }

            // 3) Lokaler Scan (LM Studio / Ollama / vLLM).
            println!();
            println!("{} Lokale Endpunkte:", "•".cyan());
            let endpoints = hermes_providers::InferenceProvider::discover_local(None).await;
            if endpoints.is_empty() {
                println!("  {} (keine aktiven lokalen Server)", "—".yellow());
            } else {
                for ep in &endpoints {
                    println!(
                        "  • {}:{} ({})",
                        ep.host,
                        ep.port,
                        ep.provider_type.bold()
                    );
                    for m in &ep.models {
                        println!("      └─ {}", m);
                    }
                }
            }

            // 4) Bekannte Cloud- & Lokal-Provider (alle 40 aus Katalog mit Key-Status).
            println!();
            println!("{} Bekannte Provider ({}):", "•".cyan(), hermes_providers::PROVIDER_CATALOG.len());
            for spec in hermes_providers::PROVIDER_CATALOG {
                let has_key = !spec.requires_api_key
                    || spec.env_keys.iter().any(|k| {
                        configs
                            .get(*k)
                            .is_some_and(|v| !v.trim().is_empty())
                            || std::env::var(k).is_ok_and(|v| !v.trim().is_empty())
                    });
                let mark = if has_key { "✔".green().to_string() } else { "·".to_string() };
                println!("  {} {} ({})", mark, spec.id, spec.display_name.dimmed());
            }
        }
        ModelAction::Set {
            provider,
            model,
            force,
        } => set_model(db, &provider, model.as_deref(), force, false).await?,
        ModelAction::Switch {
            provider,
            model,
            force,
        } => set_model(db, &provider, model.as_deref(), force, true).await?,
    }
    Ok(())
}

/// Gemeinsame Set/Switch-Logik: Config schreiben + Live-Validierung (falls Endpunkt erreichbar).
async fn set_model(
    db: &StateDb,
    provider: &str,
    model_arg: Option<&str>,
    force: bool,
    is_switch: bool,
) -> Result<()> {
    let configs = db.get_all_configs()?;
    let old_provider = configs
        .get("model.provider")
        .cloned()
        .unwrap_or_else(|| "lmstudio".to_string());
    let old_model = configs.get("model").filter(|m| !m.trim().is_empty()).cloned();

    let model_name = match model_arg {
        Some(m) if !m.trim().is_empty() => m.trim().to_string(),
        _ => old_model.clone().ok_or_else(|| {
            anyhow!("Bitte Modell angeben: 'model set <provider> <modell>' (aktuell keines gesetzt).")
        })?,
    };

    // Unbekannter Provider → Warnung (Custom-Endpoints bleiben erlaubt).
    if !is_known_provider(provider) {
        println!(
            "{}",
            format!("⚠ Unbekannter Provider '{provider}' — Custom-Endpoint wird genutzt, falls konfiguriert.").yellow()
        );
    }

    db.set_config("model.provider", provider)?;
    db.set_config("model", &model_name)?;

    if is_switch {
        println!(
            "{} {} → {}",
            "Provider:".bold(),
            old_provider.dimmed(),
            provider.bold()
        );
        if let Some(old) = &old_model
            && *old != model_name {
                println!("{} {} → {}", "Modell:".bold(), old.dimmed(), model_name.bold());
            }
    }

    // Live-Validierung gegen das Endpunkt-Listing (nur wenn erreichbar).
    let base_url = primary_base_url(&db.get_all_configs()?, provider);
    match fetch_model_list(&base_url).await {
        Some(models) => {
            if models.iter().any(|m| m == &model_name) {
                println!(
                    "{} Modell validiert: {} ({} Modelle im Listing)",
                    "✔".green(),
                    model_name.bold(),
                    models.len()
                );
            } else if force {
                println!(
                    "{}",
                    format!("⚠ Modell '{model_name}' nicht im Listing — mit --force übernommen.").yellow()
                );
            } else {
                bail!(
                    "Modell '{model_name}' wurde von {} nicht gelistet ({} Modelle verfügbar). Mit --force trotzdem übernehmen.",
                    base_url,
                    models.len()
                );
            }
        }
        None => println!(
            "{}",
            format!("ℹ Endpunkt {base_url} nicht erreichbar — Validierung übersprungen.").yellow()
        ),
    }

    println!(
        "{} {} = {}",
        "✔".green(),
        if is_switch { "Gewechselt" } else { "Gesetzt" },
        format!("{provider}:{model_name}").bold()
    );
    Ok(())
}

// ─────────────────────────────── moa ────────────────────────────────────────

/// WP-6.1: `hermes moa` — Mixture-of-Agents-Presets als Config-Key `moa` (JSON).
/// Semantik nach upstream `hermes_cli/moa_config.py` + `moa_cmd.py`.
#[derive(Subcommand)]
pub enum MoaAction {
    /// Alle MoA-Presets anzeigen (Standard)
    #[command(alias = "ls")]
    List,
    /// Einzelnes Preset im Detail anzeigen: moa show [preset]
    Show { preset: Option<String> },
    /// Slots eines Presets setzen: moa set <preset> --ref provider:model [--ref …] [--agg provider:model]
    #[command(alias = "configure", alias = "config")]
    Set {
        preset: String,
        /// Referenz-Modell-Slot (wiederholbar): provider:model
        #[arg(short, long = "ref")]
        refs: Vec<String>,
        /// Aggregator-Slot: provider:model
        #[arg(long)]
        agg: Option<String>,
    },
    /// Preset löschen; ohne Namen zurücksetzen auf Defaults
    #[command(alias = "delete", alias = "rm")]
    Clear { preset: Option<String> },
}

const MOA_CONFIG_KEY: &str = "moa";
/// Upstream-Default (hermes_cli/moa_config.py, DEFAULT_MOA_*).
const MOA_DEFAULT_PRESET: &str = "default";
const MOA_DEFAULT_REFS: &[(&str, &str)] = &[
    ("openai-codex", "gpt-5.5"),
    ("openrouter", "deepseek/deepseek-v4-pro"),
];
const MOA_DEFAULT_AGG: (&str, &str) = ("openrouter", "anthropic/claude-opus-4.8");

fn moa_default_section() -> Value {
    let refs: Vec<Value> = MOA_DEFAULT_REFS
        .iter()
        .map(|(p, m)| json!({ "provider": p, "model": m }))
        .collect();
    json!({
        "default_preset": MOA_DEFAULT_PRESET,
        "active_preset": "",
        "presets": {
            MOA_DEFAULT_PRESET: {
                "reference_models": refs,
                "aggregator": { "provider": MOA_DEFAULT_AGG.0, "model": MOA_DEFAULT_AGG.1 }
            }
        }
    })
}

fn moa_load(db: &StateDb) -> Value {
    db.get_config(MOA_CONFIG_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(moa_default_section)
}

fn moa_save(db: &StateDb, section: &Value) -> Result<()> {
    db.set_config(MOA_CONFIG_KEY, &serde_json::to_string(section)?)?;
    Ok(())
}

/// "provider:model" → (provider, model); Validierung nach upstream `_slot_problem`.
fn parse_slot(raw: &str) -> Result<(String, String)> {
    let (provider, model) = raw
        .split_once(':')
        .ok_or_else(|| anyhow!("Ungültiger Slot '{raw}' — erwartet 'provider:model'."))?;
    let provider = provider.trim().to_string();
    let model = model.trim().to_string();
    if provider.is_empty() || model.is_empty() {
        bail!("Slot '{raw}' unvollständig — Provider und Modell sind Pflicht.");
    }
    if provider.eq_ignore_ascii_case("moa") {
        bail!("Der MoA-Provider kann nicht in einem Preset verwendet werden (rekursives MoA).");
    }
    Ok((provider, model))
}

fn format_slot(slot: &Value) -> String {
    let p = slot.get("provider").and_then(Value::as_str).unwrap_or("?");
    let m = slot.get("model").and_then(Value::as_str).unwrap_or("?");
    format!("{p}:{m}")
}

fn print_moa_config(section: &Value) {
    println!("{} Mixture of Agents presets", "☤".cyan());
    println!(
        "{} {}",
        "Default:".bold(),
        section.get("default_preset").and_then(Value::as_str).unwrap_or(MOA_DEFAULT_PRESET)
    );
    let active = section.get("active_preset").and_then(Value::as_str).unwrap_or("");
    println!("{} {}", "Aktiv in Config:".bold(), if active.is_empty() { "(off)".into() } else { active.to_string() });

    let presets = section.get("presets").and_then(Value::as_object);
    let Some(presets) = presets else { return };
    for (name, preset) in presets {
        println!();
        println!("{} {}", if name == section.get("default_preset").and_then(Value::as_str).unwrap_or_default() { "*" } else { " " }, name.bold());
        let refs = preset.get("reference_models").and_then(Value::as_array);
        println!("  {}:", "Reference models".bold());
        match refs {
            Some(refs) if !refs.is_empty() => {
                for (i, slot) in refs.iter().enumerate() {
                    println!("    {}. {}", i + 1, format_slot(slot));
                }
            }
            _ => println!("    {} (keine gesetzt)", "—".yellow()),
        }
        let agg = preset.get("aggregator").and_then(Value::as_object);
        match agg {
            Some(agg) => println!(
                "  {}: {}",
                "Aggregator:".bold(),
                format_slot(&json!({ "provider": agg.get("provider"), "model": agg.get("model") }))
            ),
            None => println!("  {} (nicht gesetzt)", "Aggregator:".yellow()),
        }
    }
}

pub fn cmd_moa(db: &StateDb, action: MoaAction) -> Result<()> {
    match action {
        MoaAction::List => print_moa_config(&moa_load(db)),
        MoaAction::Show { preset } => {
            let section = moa_load(db);
            let name = preset
                .unwrap_or_else(|| {
                    section
                        .get("default_preset")
                        .and_then(Value::as_str)
                        .unwrap_or(MOA_DEFAULT_PRESET)
                        .to_string()
                })
                .trim()
                .to_string();
            let preset = section["presets"].get(&name);
            match preset {
                Some(p) => {
                    println!("{} Preset '{}':", "☤".cyan(), name.bold());
                    println!("{}", serde_json::to_string_pretty(p)?);
                }
                None => bail!(
                    "Unbekanntes MoA-Preset: '{name}' (verfügbar: {})",
                    section["presets"]
                        .as_object()
                        .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
                        .unwrap_or_default()
                ),
            }
        }
        MoaAction::Set { preset, refs, agg } => {
            let name = preset.trim();
            if name.is_empty() {
                bail!("Preset-Name fehlt: 'moa set <preset> --ref provider:model …'");
            }
            let mut section = moa_load(db);
            let presets = section
                .get_mut("presets")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| anyhow!("MoA-Config defekt — 'moa clear' zum Zurücksetzen."))?;

            // Referenz-Slots (mind. einer Pflicht, wie upstream validate_moa_payload).
            let ref_values: Vec<Value> = if refs.is_empty() {
                presets
                    .get(name)
                    .and_then(|p| p.get("reference_models"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            } else {
                refs.iter()
                    .map(|raw| {
                        let (p, m) = parse_slot(raw)?;
                        Ok(json!({ "provider": p, "model": m }))
                    })
                    .collect::<Result<Vec<_>>>()?
            };
            if ref_values.is_empty() {
                bail!("Mindestens ein Referenz-Modell ist Pflicht: --ref provider:model");
            }

            // Aggregator (bestehender Wert bleibt, sonst Upstream-Default).
            let agg_value = match agg.as_deref() {
                Some(raw) => {
                    let (p, m) = parse_slot(raw)?;
                    json!({ "provider": p, "model": m })
                }
                None => presets
                    .get(name)
                    .and_then(|p| p.get("aggregator"))
                    .cloned()
                    .unwrap_or_else(|| {
                        json!({ "provider": MOA_DEFAULT_AGG.0, "model": MOA_DEFAULT_AGG.1 })
                    }),
            };

            presets.insert(
                name.to_string(),
                json!({ "reference_models": ref_values, "aggregator": agg_value }),
            );
            if section.get("default_preset").and_then(Value::as_str).is_none() {
                section["default_preset"] = json!(MOA_DEFAULT_PRESET);
            }
            moa_save(db, &section)?;
            println!("{} MoA-Preset gespeichert: {}", "✔".green(), name.bold());
            print_moa_config(&moa_load(db));
        }
        MoaAction::Clear { preset } => match preset {
            Some(name) => {
                let mut section = moa_load(db);
                // Zuerst die relevanten Felder auslesen (vermeidet Borrow-Konflikt).
                let is_default = section.get("default_preset").and_then(Value::as_str) == Some(name.as_str());
                let is_active = section.get("active_preset").and_then(Value::as_str) == Some(name.as_str());
                {
                    let presets = section
                        .get_mut("presets")
                        .and_then(Value::as_object_mut)
                        .ok_or_else(|| anyhow!("MoA-Config defekt — 'moa clear' zum Zurücksetzen."))?;
                    if !presets.contains_key(&name) {
                        bail!(
                            "Unbekanntes MoA-Preset: '{name}' (verfügbar: {})",
                            presets.keys().cloned().collect::<Vec<_>>().join(", ")
                        );
                    }
                    if presets.len() <= 1 {
                        bail!("Das einzige MoA-Preset kann nicht gelöscht werden — 'moa clear' setzt auf Defaults zurück.");
                    }
                    presets.remove(&name);
                }
                if is_default {
                    let next = section
                        .get("presets")
                        .and_then(Value::as_object)
                        .and_then(|p| p.keys().next().cloned())
                        .unwrap_or_else(|| MOA_DEFAULT_PRESET.to_string());
                    section["default_preset"] = json!(next);
                }
                if is_active {
                    section["active_preset"] = json!("");
                }
                moa_save(db, &section)?;
                println!("{} MoA-Preset gelöscht: {}", "✔".green(), name.bold());
            }
            None => {
                db.delete_config(MOA_CONFIG_KEY)?;
                println!(
                    "{}",
                    "MoA-Config auf Defaults zurückgesetzt.".yellow()
                );
                print_moa_config(&moa_default_section());
            }
        },
    }
    Ok(())
}

// ───────────────────────────── fallback ─────────────────────────────────────

/// WP-6.1: `hermes fallback` — Fallback-Kette in Config-Key `fallback_providers`
/// (Kommata-format "provider:model,…" wie vom Agent-Turn konsumiert).
#[derive(Subcommand)]
pub enum FallbackAction {
    /// Aktuelle Kette anzeigen (Standard)
    #[command(alias = "ls")]
    List,
    /// Eintrag anhängen: fallback add <provider> [model]
    Add { provider: String, model: Option<String> },
    /// Eintrag entfernen (Index oder 'provider:model'): fallback remove [target]
    Remove { target: Option<String> },
    /// Alle Einträge löschen: fallback clear [--yes]
    Clear {
        #[arg(short, long)]
        yes: bool,
    },
}

fn parse_fallback_chain(raw: &str) -> Vec<(String, String)> {
    raw.split(',')
        .map(|entry| entry.trim().to_string())
        .filter(|e| !e.is_empty())
        .map(|e| match e.split_once(':') {
            Some((p, m)) => (p.trim().to_lowercase(), m.trim().to_string()),
            None => (e.to_lowercase(), String::new()),
        })
        .collect()
}

fn serialize_fallback_chain(entries: &[(String, String)]) -> String {
    entries
        .iter()
        .map(|(p, m)| if m.is_empty() { p.clone() } else { format!("{p}:{m}") })
        .collect::<Vec<_>>()
        .join(",")
}

fn fallback_entry_str(provider: &str, model: &str) -> String {
    if model.is_empty() {
        provider.to_string()
    } else {
        format!("{provider}:{model}")
    }
}

pub fn cmd_fallback(db: &StateDb, action: FallbackAction) -> Result<()> {
    match action {
        FallbackAction::List => {
            let configs = db.get_all_configs()?;
            let raw = configs.get("fallback_providers").cloned().unwrap_or_default();
            let chain = parse_fallback_chain(&raw);
            if chain.is_empty() {
                println!("{}", "Keine Fallback-Provider konfiguriert.".yellow());
                println!("  Anlegen mit: hermes fallback add <provider> [model]");
                return Ok(());
            }
            let provider = configs
                .get("model.provider")
                .cloned()
                .unwrap_or_else(|| "lmstudio".to_string());
            if let Some(model) = configs.get("model").filter(|m| !m.trim().is_empty()) {
                println!("{} {}  (via {})", "Primary:".bold(), model, provider);
                println!();
            }
            println!(
                "{} {} Einträge:",
                "Fallback-Kette".bold(),
                chain.len()
            );
            for (i, (p, m)) in chain.iter().enumerate() {
                let display = if m.is_empty() { "(Standard-Modell)".into() } else { m.clone() };
                println!("  {}. {}  (via {})", i + 1, display.bold(), p);
            }
            println!();
            println!("  Wird in Reihenfolge probiert, wenn der Primary fehlschlägt (Rate-Limit, 5xx, Connection).");
        }
        FallbackAction::Add { provider, model } => {
            let configs = db.get_all_configs()?;
            let provider_lc = provider.trim().to_lowercase();
            if provider_lc.is_empty() {
                bail!("Provider-Name fehlt: 'fallback add <provider> [model]'");
            }
            if !is_known_provider(&provider_lc) {
                println!(
                    "{}",
                    format!("⚠ Unbekannter Provider '{provider_lc}' — wird trotzdem gespeichert.").yellow()
                );
            }
            let model = match model {
                Some(m) if !m.trim().is_empty() => m.trim().to_string(),
                _ if is_tty() => prompt_line("  Modell: ", None),
                _ => bail!("Bitte Modell angeben: 'fallback add <provider> <modell>'"),
            };
            if model.is_empty() {
                bail!("Modell darf nicht leer sein.");
            }

            let raw = configs.get("fallback_providers").cloned().unwrap_or_default();
            let mut chain = parse_fallback_chain(&raw);

            // Primary-Identität → kein Selbst-Fallback (upstream: same_deployment).
            let primary_provider = configs
                .get("model.provider")
                .map(|p| p.trim().to_lowercase())
                .unwrap_or_default();
            if let Some(primary_model) = configs.get("model").filter(|m| !m.trim().is_empty())
                && provider_lc == primary_provider && model == *primary_model {
                    println!(
                        "{}",
                        "Ausgewähltes Modell ist identisch mit dem Primary — ein Provider kann nicht für sich selbst fallbacken. Keine Änderung.".yellow()
                    );
                    return Ok(());
                }
            if chain.iter().any(|(p, m)| *p == provider_lc && *m == model) {
                println!(
                    "{}",
                    format!("{} ist bereits in der Kette — übersprungen.", fallback_entry_str(&provider_lc, &model)).yellow()
                );
                return Ok(());
            }

            chain.push((provider_lc.clone(), model.clone()));
            db.set_config("fallback_providers", &serialize_fallback_chain(&chain))?;
            println!(
                "{} Fallback hinzugefügt: {}  (Kette jetzt {} Einträge)",
                "✔".green(),
                fallback_entry_str(&provider_lc, &model).bold(),
                chain.len()
            );
        }
        FallbackAction::Remove { target } => {
            let configs = db.get_all_configs()?;
            let raw = configs.get("fallback_providers").cloned().unwrap_or_default();
            let mut chain = parse_fallback_chain(&raw);
            if chain.is_empty() {
                println!("{}", "Keine Fallback-Provider konfiguriert — nichts zu entfernen.".yellow());
                return Ok(());
            }

            let idx: usize = match target.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                Some(t) => {
                    if let Ok(n) = t.parse::<usize>() {
                        if n < 1 || n > chain.len() {
                            bail!("Index {n} außerhalb der Kette (1..{}).", chain.len());
                        }
                        n - 1
                    } else {
                        // Exakte 'provider:model'- oder Modell-Match.
                        let pos = chain.iter().position(|(p, m)| {
                            fallback_entry_str(p, m) == t || m == t
                        });
                        match pos {
                            Some(pos) => pos,
                            None => bail!("Eintrag '{t}' nicht in der Kette gefunden."),
                        }
                    }
                }
                None if is_tty() => {
                    let rows: Vec<String> = chain
                        .iter()
                        .map(|(p, m)| format!("{}  (via {})", if m.is_empty() { "(Standard-Modell)".into() } else { m.clone() }, p))
                        .collect();
                    prompt_index(&rows, "  Fallback zum Entfernen wählen", 0)
                }
                None => bail!("Bitte Eintrag angeben (Index oder 'provider:model') — nicht interaktiv."),
            };

            let removed = chain.remove(idx);
            db.set_config("fallback_providers", &serialize_fallback_chain(&chain))?;
            println!(
                "{} Fallback entfernt: {}  (Kette jetzt {} Einträge)",
                "✔".green(),
                fallback_entry_str(&removed.0, &removed.1).bold(),
                chain.len()
            );
        }
        FallbackAction::Clear { yes } => {
            let configs = db.get_all_configs()?;
            let raw = configs.get("fallback_providers").cloned().unwrap_or_default();
            let chain = parse_fallback_chain(&raw);
            if chain.is_empty() {
                println!("{}", "Keine Fallback-Provider konfiguriert — nichts zu löschen.".yellow());
                return Ok(());
            }
            if !yes {
                if is_tty() {
                    let answer = prompt_line("  Alle Einträge löschen? [y/N]: ", None);
                    if !matches!(answer.to_lowercase().as_str(), "y" | "yes") {
                        println!("Abgebrochen — keine Änderung.");
                        return Ok(());
                    }
                } else {
                    bail!("Nicht interaktiv: --yes erforderlich, um die Kette zu löschen.");
                }
            }
            db.set_config("fallback_providers", "")?;
            println!("{}", "✔ Fallback-Kette gelöscht.".green());
        }
    }
    Ok(())
}

// ───────────────────────────── secrets ──────────────────────────────────────

/// WP-6.1: `hermes secrets` — externe Secret-Quellen (Bitwarden/1Password) als Config-Einträge.
/// Upstream-Pendant: hermes_cli/secrets_cli.py + onepassword_secrets_cli.py. Die Fork verwaltet
/// die CONFIG-Einträge (secrets.<source>.*) und probt den Engine-Status ehrlich aus — ohne
/// bws/op-Binary wird "nicht verfügbar" gemeldet (G1: kein Fake-Success).
#[derive(Subcommand)]
pub enum SecretsAction {
    /// Übersicht über alle Secret-Quellen anzeigen (Standard)
    List,
    /// Bitwarden Secrets Manager Integration
    #[command(alias = "bw")]
    Bitwarden {
        #[command(subcommand)]
        action: SecretSourceAction,
    },
    /// 1Password (op:// references) Integration
    #[command(alias = "op", alias = "1password")]
    Onepassword {
        #[command(subcommand)]
        action: SecretSourceAction,
    },
}

#[derive(Subcommand)]
pub enum SecretSourceAction {
    /// Config + Engine-Status anzeigen (ehrliche Probe)
    Status,
    /// Alle Config-Einträge der Quelle anzeigen
    Show,
    /// Config-Eintrag setzen: secrets <quelle> set <key> <value>
    Set { key: String, value: String },
    /// Eintrag entfernen; ohne Key die ganze Sektion: secrets <quelle> remove [key]
    Remove { key: Option<String> },
}

struct SecretSourceSpec {
    name: &'static str,
    display: &'static str,
    binary: &'static str,
    token_env_default: &'static str,
    known_keys: &'static [&'static str],
}

const BW_SPEC: SecretSourceSpec = SecretSourceSpec {
    name: "bitwarden",
    display: "Bitwarden Secrets Manager",
    binary: "bws",
    token_env_default: "BWS_ACCESS_TOKEN",
    known_keys: &[
        "enabled",
        "project_id",
        "server_url",
        "access_token_env",
        "cache_ttl_seconds",
        "override_existing",
        "auto_install",
    ],
};

const OP_SPEC: SecretSourceSpec = SecretSourceSpec {
    name: "onepassword",
    display: "1Password (op:// references)",
    binary: "op",
    token_env_default: "OP_SERVICE_ACCOUNT_TOKEN",
    known_keys: &["enabled", "account", "token_env", "binary_path"],
};

fn secret_key(source: &str, key: &str) -> String {
    format!("secrets.{source}.{key}")
}

/// Validiert einen Config-Key einer Quelle (op erlaubt zusätzlich refs.<ENV_VAR>).
fn validate_secret_key(spec: &SecretSourceSpec, key: &str) -> Result<()> {
    if spec.known_keys.contains(&key) {
        return Ok(());
    }
    if spec.name == "onepassword" && key.starts_with("refs.") && key.len() > 5 {
        return Ok(());
    }
    bail!(
        "Unbekannter Key '{key}' für {} — erlaubt: {}",
        spec.display,
        spec.known_keys.join(", ") + if spec.name == "onepassword" { ", refs.<ENV_VAR>" } else { "" }
    );
}

fn print_secret_status(db: &StateDb, spec: &SecretSourceSpec) {
    let configs = db.get_all_configs().unwrap_or_default();
    let get = |k: &str| configs.get(&secret_key(spec.name, k)).cloned();
    let enabled = get("enabled").as_deref() == Some("true");
    let token_env = get("access_token_env")
        .or_else(|| get("token_env"))
        .unwrap_or_else(|| spec.token_env_default.to_string());
    let binary = find_on_path(spec.binary);

    println!("{} {}", "☤".cyan(), spec.display.bold());
    println!("  {}: {}", "Enabled:".bold(), if enabled { "ja" } else { "nein" });
    match &binary {
        Some(p) => println!("  {}: {} {}", "Binary:".bold(), p.display(), format!("({})", find_binary_version(spec.binary, p)).dimmed()),
        None => println!(
            "  {}: {} — {}",
            "Binary:".bold(),
            spec.binary,
            "nicht verfügbar (nicht auf PATH)".yellow()
        ),
    }
    let token_set = std::env::var(&token_env).is_ok_and(|v| !v.trim().is_empty());
    println!("  {}: {}", "Token-Env:".bold(), token_env);
    println!("  {}: {}", "Token gesetzt:".bold(), if token_set { "ja" } else { "nein" });
    for extra in ["project_id", "server_url", "account"] {
        if let Some(v) = get(extra).filter(|v| !v.trim().is_empty()) {
            println!("  {}: {}", extra, v);
        }
    }

    // Ehrliches Gesamturteil (G1): nur "bereit", wenn Engine + Token vorhanden sind.
    let verdict = if binary.is_none() {
        format!("nicht verfügbar ({}-Binary fehlt)", spec.binary).yellow().to_string()
    } else if !enabled {
        "deaktiviert".yellow().to_string()
    } else if !token_set {
        format!("Token fehlt ({token_env} nicht gesetzt)").yellow().to_string()
    } else {
        "bereit".green().to_string()
    };
    println!("  {}: {}", "Status:".bold(), verdict);
}

fn find_binary_version(_bin: &str, path: &Path) -> String {
    let out = std::process::Command::new(path).arg("--version").output();
    match out {
        Ok(o) if o.status.success() => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            text.lines().next().unwrap_or("?").trim().to_string()
        }
        _ => "?".into(),
    }
}

pub fn cmd_secrets(db: &StateDb, action: SecretsAction) -> Result<()> {
    match action {
        SecretsAction::List => {
            for spec in [&BW_SPEC, &OP_SPEC] {
                print_secret_status(db, spec);
                println!();
            }
        }
        SecretsAction::Bitwarden { action } => run_secret_source_action(db, &BW_SPEC, action)?,
        SecretsAction::Onepassword { action } => run_secret_source_action(db, &OP_SPEC, action)?,
    }
    Ok(())
}

fn run_secret_source_action(db: &StateDb, spec: &SecretSourceSpec, action: SecretSourceAction) -> Result<()> {
    match action {
        SecretSourceAction::Status => print_secret_status(db, spec),
        SecretSourceAction::Show => {
            let configs = db.get_all_configs()?;
            let prefix = format!("secrets.{}", spec.name);
            let mut entries: Vec<(&String, &String)> = configs
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            if entries.is_empty() {
                println!(
                    "{}",
                    format!("Keine Config-Einträge für {}.", spec.display).yellow()
                );
            } else {
                for (k, v) in entries {
                    // Token-Werte maskieren (nie im Klartext wiederholen).
                    let is_token = k.contains("token");
                    let prefix: String = v.chars().take(4).collect();
                    let shown = if is_token && v.chars().count() > 8 {
                        format!("{prefix}…")
                    } else {
                        v.clone()
                    };
                    println!("{} = {}", k.bold(), shown);
                }
            }
        }
        SecretSourceAction::Set { key, value } => {
            validate_secret_key(spec, &key)?;
            let full = secret_key(spec.name, &key);
            db.set_config(&full, &value)?;
            println!("{} {} = {}", "✔".green(), full.bold(), value);
        }
        SecretSourceAction::Remove { key } => match key {
            Some(key) => {
                validate_secret_key(spec, &key)?;
                let full = secret_key(spec.name, &key);
                if db.get_config(&full)?.is_none() {
                    println!("{}", format!("Kein Eintrag vorhanden: {full}").yellow());
                    return Ok(());
                }
                db.delete_config(&full)?;
                println!("{} entfernt: {}", "✔".green(), full.bold());
            }
            None => {
                let configs = db.get_all_configs()?;
                let prefix = format!("secrets.{}", spec.name);
                let keys: Vec<String> = configs
                    .keys()
                    .filter(|k| k.starts_with(&prefix))
                    .cloned()
                    .collect();
                if keys.is_empty() {
                    println!("{}", "Keine Config-Einträge vorhanden — nichts zu entfernen.".yellow());
                    return Ok(());
                }
                for k in &keys {
                    db.delete_config(k)?;
                }
                println!(
                    "{} Sektion entfernt: {} ({})",
                    "✔".green(),
                    prefix.bold(),
                    keys.len()
                );
            }
        },
    }
    Ok(())
}

// ───────────────────────────── logout ───────────────────────────────────────

/// WP-6.1: `hermes logout` — entfernt Credentials eines Providers aus dem hermes-auth-Pool
/// (echte Löschung via write_credential_pool + Source-Suppression). Upstream: auth_commands.py.
pub fn cmd_logout(provider_flag: Option<String>) -> Result<()> {
    use hermes_auth::{AuthStore, suppress_credential_source, write_credential_pool};

    let store_path = hermes_auth::auth_store_path();
    let store = AuthStore::load(&store_path).unwrap_or_else(|_| AuthStore::empty());

    let provider = match provider_flag {
        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
        _ => store.active_provider.clone().filter(|p| !p.trim().is_empty()).ok_or_else(|| {
            anyhow!(
                "Kein Provider angegeben und kein aktiver Provider gesetzt — nutze 'logout --provider <name>'."
            )
        })?,
    };

    let pool = hermes_auth::load_pool(&provider)?;
    if pool.entries().is_empty() {
        println!(
            "{}",
            format!("Provider '{provider}' hat keine Credentials im Pool — nichts zu entfernen.").yellow()
        );
        return Ok(());
    }

    let entries = pool.entries().to_vec();
    let ids: Vec<String> = entries.iter().map(|e| e.id.clone()).collect();
    let sources: Vec<String> = entries
        .iter()
        .map(|e| e.source.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();

    // Echte Löschung: alle Zeilen des Providers aus dem Store entfernen.
    write_credential_pool(&provider, Vec::new(), &ids)?;
    for source in &sources {
        let _ = suppress_credential_source(&provider, source);
    }

    println!(
        "{} Credentials für Provider '{}' entfernt ({} Zeilen).",
        "✔".green(),
        provider.bold(),
        entries.len()
    );
    if !sources.is_empty() {
        println!("  Sources unterdrückt: {}", sources.join(", "));
    }
    Ok(())
}

// ───────────────────────────── proxy ────────────────────────────────────────

/// WP-6.1: `hermes proxy` — lokaler OpenAI-kompatibler Proxy zu OAuth-Providern.
/// Upstream-Pendant: hermes_cli/proxy/{cli,server}.py (aiohttp). Die Fork implementiert den
/// Forwarder als echten axum-Service (gleiche Subactions start/status/providers; Port 8645,
/// Host 127.0.0.1 wie upstream). Dokumentierte Abweichung: kein SSE-Delta-Streaming —
/// Antworten werden komplett weitergeleitet.
#[derive(Subcommand)]
pub enum ProxyAction {
    /// Proxy im Vordergrund starten (foreground)
    Start {
        /// Upstream-Provider (Standard: nous)
        #[arg(long)]
        provider: Option<String>,
        /// Bind-Adresse (Standard: 127.0.0.1)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Port (Standard: 8645; 0 = dynamisch)
        #[arg(short, long, default_value_t = 8645)]
        port: u16,
        /// Upstream-Base-URL überschreiben (Fork-Erweiterung für Tests/Custom-Endpoints)
        #[arg(long)]
        base_url: Option<String>,
    },
    /// Zeigt, welche Proxy-Upstreams bereit sind
    Status,
    /// Verfügbare Proxy-Upstream-Provider auflisten
    #[command(alias = "list")]
    Providers,
}

struct ProxyAdapter {
    name: &'static str,
    display_name: &'static str,
    default_base_url: &'static str,
    config_key_envs: &'static [&'static str],
}

/// Upstream-Adapters (hermes_cli/proxy/adapters/__init__.py): nous + xai.
const PROXY_ADAPTERS: &[ProxyAdapter] = &[
    ProxyAdapter {
        name: "nous",
        display_name: "Nous Portal",
        // DEFAULT_NOUS_INFERENCE_URL (upstream hermes_cli/auth_constants.py).
        default_base_url: "https://inference-api.nousresearch.com/v1",
        config_key_envs: &["NOUS_API_KEY"],
    },
    ProxyAdapter {
        name: "xai",
        display_name: "xAI Grok",
        // DEFAULT_XAI_OAUTH_BASE_URL (upstream hermes_cli/auth_constants.py).
        default_base_url: "https://api.x.ai/v1",
        config_key_envs: &["XAI_API_KEY"],
    },
];

fn proxy_adapter(name: &str) -> Option<&'static ProxyAdapter> {
    PROXY_ADAPTERS.iter().find(|a| a.name == name)
}

/// Credential-Auflösung für einen Adapter: Auth-Pool-Zeile → Config-Key.
fn proxy_credential(db: &StateDb, adapter: &ProxyAdapter) -> Option<String> {
    if let Ok(value) = hermes_auth::read_credential_pool(Some(adapter.name))
        && let Some(rows) = value.as_array() {
            for row in rows {
                if let Some(token) = row.get("access_token").and_then(Value::as_str)
                    && !token.trim().is_empty()
                {
                    return Some(token.to_string());
                }
            }
        }
    let configs = db.get_all_configs().ok()?;
    for &env_name in adapter.config_key_envs {
        if let Some(v) = configs.get(env_name).filter(|v| !v.trim().is_empty()) {
            return Some(v.clone());
        }
        if let Ok(v) = std::env::var(env_name)
            && !v.trim().is_empty() {
                return Some(v);
            }
    }
    None
}

#[derive(Clone)]
struct ProxyState {
    client: reqwest::Client,
    base_url: String,
    token: Option<String>,
    proxy_token: Option<String>,
    display_name: String,
}

fn is_loopback_bind_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn authorize_proxy_request(
    headers: &axum::http::HeaderMap,
    expected: Option<&str>,
) -> Option<axum::response::Response> {
    let expected_tok = expected?;
    let supplied = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let trimmed = s.trim();
            let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
            scheme.eq_ignore_ascii_case("bearer").then_some(rest.trim())
        })
        .filter(|t| !t.is_empty());
    let ok = supplied.is_some_and(|got| {
        hermes_platforms::constant_time_eq(got.as_bytes(), expected_tok.as_bytes())
    });
    if ok {
        None
    } else {
        Some(
            (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(json!({ "error": { "message": "Unauthorized: missing or invalid Bearer token", "type": "proxy_auth_error" } })),
            )
                .into_response(),
        )
    }
}

fn format_proxy_auth_hint(has_proxy_token: bool) -> &'static str {
    if has_proxy_token {
        "Auth required: pass Authorization: Bearer <HERMES_PROXY_TOKEN> in client requests — the proxy verifies it and attaches your upstream credential."
    } else {
        "Loopback mode (no HERMES_PROXY_TOKEN set): any client bearer token is accepted locally — the proxy attaches your real credential."
    }
}

/// Forwardet eine Anfrage an den Upstream und leitet Status, Content-Type und Body weiter (non-streaming).
async fn proxy_forward(
    state: axum::extract::State<ProxyState>,
    path: &str,
    method: reqwest::Method,
    content_type: Option<&str>,
    body: Option<axum::body::Bytes>,
) -> axum::response::Response {
    let url = format!("{}/{}", state.base_url.trim_end_matches('/'), path);
    let mut req = state.client.request(method, &url);
    if let Some(token) = &state.token {
        req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(body) = body {
        let ct = content_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("application/json");
        req = req.header(reqwest::header::CONTENT_TYPE, ct).body(body);
    } else if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(reqwest::header::CONTENT_TYPE, ct);
    }
    match req.send().await {
        Ok(resp) => {
            let status = axum::http::StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(axum::http::StatusCode::BAD_GATEWAY);
            let resp_ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = resp.bytes().await.unwrap_or_default();
            let mut axum_resp = (status, bytes).into_response();
            if let Some(ct_val) = resp_ct.and_then(|s| axum::http::HeaderValue::from_str(&s).ok()) {
                axum_resp
                    .headers_mut()
                    .insert(axum::http::header::CONTENT_TYPE, ct_val);
            }
            axum_resp
        }
        Err(e) => (
            axum::http::StatusCode::BAD_GATEWAY,
            axum::Json(json!({ "error": { "message": format!("upstream request failed: {e}"), "type": "proxy_error" } })),
        )
            .into_response(),
    }
}

async fn proxy_health(state: axum::extract::State<ProxyState>) -> axum::response::Response {
    (
        axum::http::StatusCode::OK,
        axum::Json(json!({
            "status": "ok",
            "upstream": state.display_name,
            "authenticated": state.token.is_some(),
        })),
    )
        .into_response()
}

async fn proxy_models(
    state: axum::extract::State<ProxyState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Some(resp) = authorize_proxy_request(&headers, state.proxy_token.as_deref()) {
        return resp;
    }
    proxy_forward(state, "models", reqwest::Method::GET, None, None).await
}

async fn proxy_chat_completions(
    state: axum::extract::State<ProxyState>,
    req: axum::extract::Request,
) -> axum::response::Response {
    if let Some(resp) = authorize_proxy_request(req.headers(), state.proxy_token.as_deref()) {
        return resp;
    }
    let incoming_ct = req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    const MAX_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;
    let body = match axum::body::to_bytes(req.into_body(), MAX_PROXY_BODY_BYTES).await {
        Ok(b) => Some(b),
        Err(_) => {
            return (
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                axum::Json(json!({ "error": { "message": "request body exceeds 16 MiB limit", "type": "proxy_error" } })),
            )
                .into_response();
        }
    };
    proxy_forward(
        state,
        "chat/completions",
        reqwest::Method::POST,
        incoming_ct.as_deref(),
        body,
    )
    .await
}

pub async fn cmd_proxy(db: &StateDb, action: ProxyAction) -> Result<i32> {
    match action {
        ProxyAction::Providers => {
            println!("Available proxy upstream providers:");
            for adapter in PROXY_ADAPTERS.iter() {
                println!("  {}  — {}", adapter.name.bold(), adapter.display_name);
            }
            Ok(0)
        }
        ProxyAction::Status => {
            println!("Hermes proxy upstream adapters\n");
            for adapter in PROXY_ADAPTERS.iter() {
                match proxy_credential(db, adapter) {
                    Some(_) => println!(
                        "  [{:8}] {} — {}",
                        adapter.name,
                        adapter.display_name,
                        "ready".green()
                    ),
                    None => println!(
                        "  [{:8}] {} — {}",
                        adapter.name,
                        adapter.display_name,
                        "not logged in".yellow()
                    ),
                }
            }
            println!();
            println!("Start the proxy with: hermes proxy start [--provider <name>]");
            Ok(0)
        }
        ProxyAction::Start {
            provider,
            host,
            port,
            base_url,
        } => {
            let name = provider.unwrap_or_else(|| "nous".to_string());
            let adapter = match proxy_adapter(&name) {
                Some(a) => a,
                None => {
                    eprintln!(
                        "Error: unknown proxy provider '{name}' — available: {}",
                        PROXY_ADAPTERS.iter().map(|a| a.name).collect::<Vec<_>>().join(", ")
                    );
                    return Ok(2);
                }
            };
            let token = match proxy_credential(db, adapter) {
                Some(t) => t,
                None => {
                    eprintln!(
                        "Not logged into {}. Run `hermes auth add {} --api-key <key>` first.",
                        adapter.display_name, adapter.name
                    );
                    return Ok(2);
                }
            };
            let base_url = base_url
                .unwrap_or_else(|| adapter.default_base_url.to_string())
                .trim_end_matches('/')
                .to_string();
            let parsed_base = reqwest::Url::parse(&base_url).ok();
            if !parsed_base
                .as_ref()
                .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
            {
                eprintln!("Error: ungültige Upstream base_url '{base_url}' (nur http/https erlaubt)");
                return Ok(2);
            }
            let proxy_token = std::env::var("HERMES_PROXY_TOKEN")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            if !is_loopback_bind_host(&host) && proxy_token.is_none() {
                eprintln!(
                    "Error: Nicht-Loopback-Bind '{host}' erfordert HERMES_PROXY_TOKEN für Bearer-Authentifizierung."
                );
                return Ok(2);
            }

            let has_proxy_token = proxy_token.is_some();
            let state = ProxyState {
                client: reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(300))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .context("reqwest-Client konnte nicht erstellt werden")?,
                base_url: base_url.clone(),
                token: Some(token),
                proxy_token,
                display_name: adapter.display_name.to_string(),
            };

            let app = axum::Router::new()
                .route("/", axum::routing::get(proxy_health))
                .route("/health", axum::routing::get(proxy_health))
                .route(
                    "/v1/models",
                    axum::routing::get(proxy_models),
                )
                .route(
                    "/v1/chat/completions",
                    axum::routing::post(proxy_chat_completions),
                )
                .with_state(state);

            let listener = tokio::net::TcpListener::bind((host.as_str(), port))
                .await
                .map_err(|e| anyhow!("Proxy konnte nicht an {host}:{port} binden: {e}"))?;
            let actual_port = listener.local_addr().context("Local-Adresse")?.port();

            println!(
                "Starting Hermes proxy for {}\n  Listening on:  http://{host}:{actual_port}/v1\n  Forwarding to: {base_url}\n  {}\n\nPress Ctrl+C to stop.",
                adapter.display_name,
                format_proxy_auth_hint(has_proxy_token),
            );
            axum::serve(listener, app)
                .await
                .map_err(|e| anyhow!("Proxy-Server beendet: {e}"))?;
            Ok(0)
        }
    }
}

// ─────────────────────────────── lsp ────────────────────────────────────────

/// WP-6.1: `hermes lsp` — LSP-Server-Konfiguration (Config-CRUD). Upstream-Pendant:
/// agent/lsp/cli.py (status/list/install/…). Die Fork hat keinen LSP-Daemon, daher sind
/// install/install-all/restart keine Subactions; stattdessen Config-CRUD
/// (list/add/remove/enable/disable/status) + which. Das Registry ist 1:1 aus upstream
/// agent/lsp/servers.py übernommen (Attribution).
#[derive(Subcommand)]
pub enum LspAction {
    /// LSP-Service-Status anzeigen
    Status {
        /// Maschinenlesbares JSON
        #[arg(long)]
        json: bool,
    },
    /// Unterstützte Language-Server auflisten
    List {
        /// Nur Server mit vorhandenem Binary
        #[arg(long = "installed-only")]
        installed_only: bool,
    },
    /// Custom-Server anlegen: lsp add <id> --command <bin> [args…] [--ext .rs,.toml]
    Add {
        server_id: String,
        /// Binary + Argumente (erster Wert = Binary)
        #[arg(long)]
        command: Vec<String>,
        /// Dateierweiterungen (kommagetrennt), z. B. .rs,.toml
        #[arg(short, long)]
        ext: Option<String>,
        /// Beschreibung
        #[arg(long)]
        description: Option<String>,
    },
    /// Custom-Server entfernen
    Remove { server_id: String },
    /// Server aktivieren (Standard-Zustand)
    Enable { server_id: String },
    /// Server deaktivieren
    Disable { server_id: String },
    /// Binary-Pfad eines Servers ausgeben
    Which { server_id: String },
}

struct LspServerDef {
    id: &'static str,
    extensions: &'static [&'static str],
    /// Binary-Name auf dem PATH (abweichend von der ID bei npm-Paketen).
    binary: &'static str,
}

/// Registry aus upstream agent/lsp/servers.py (SERVERS, 28 Einträge — WP-6.1 Attribution).
const LSP_SERVERS: &[LspServerDef] = &[
    LspServerDef { id: "pyright", extensions: &[".py", ".pyi"], binary: "pyright" },
    LspServerDef { id: "typescript", extensions: &[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"], binary: "typescript-language-server" },
    LspServerDef { id: "vue-language-server", extensions: &[".vue"], binary: "vue-language-server" },
    LspServerDef { id: "svelte-language-server", extensions: &[".svelte"], binary: "svelte-language-server" },
    LspServerDef { id: "astro-language-server", extensions: &[".astro"], binary: "astro" },
    LspServerDef { id: "gopls", extensions: &[".go"], binary: "gopls" },
    LspServerDef { id: "rust-analyzer", extensions: &[".rs"], binary: "rust-analyzer" },
    LspServerDef { id: "clangd", extensions: &[".c", ".cpp", ".cc", ".cxx", ".h", ".hh", ".hpp", ".hxx"], binary: "clangd" },
    LspServerDef { id: "bash-language-server", extensions: &[".sh", ".bash", ".zsh", ".ksh"], binary: "bash-language-server" },
    LspServerDef { id: "yaml-language-server", extensions: &[".yaml", ".yml"], binary: "yaml-language-server" },
    LspServerDef { id: "lua-language-server", extensions: &[".lua"], binary: "lua-language-server" },
    LspServerDef { id: "laravel-lsp", extensions: &[".blade.php"], binary: "laravel-lsp" },
    LspServerDef { id: "intelephense", extensions: &[".php"], binary: "intelephense" },
    LspServerDef { id: "ocaml-lsp", extensions: &[".ml", ".mli"], binary: "ocamllsp" },
    LspServerDef { id: "dockerfile-ls", extensions: &[".dockerfile", "Dockerfile"], binary: "dockerfile-language-server-nodejs" },
    LspServerDef { id: "terraform-ls", extensions: &[".tf", ".tfvars"], binary: "terraform-ls" },
    LspServerDef { id: "dart", extensions: &[".dart"], binary: "dart" },
    LspServerDef { id: "haskell-language-server", extensions: &[".hs", ".lhs"], binary: "haskell-language-server" },
    LspServerDef { id: "julia", extensions: &[".jl"], binary: "julia" },
    LspServerDef { id: "clojure-lsp", extensions: &[".clj", ".cljs", ".cljc", ".edn"], binary: "clojure-lsp" },
    LspServerDef { id: "nixd", extensions: &[".nix"], binary: "nixd" },
    LspServerDef { id: "zls", extensions: &[".zig", ".zon"], binary: "zls" },
    LspServerDef { id: "gleam", extensions: &[".gleam"], binary: "gleam" },
    LspServerDef { id: "elixir-ls", extensions: &[".ex", ".exs"], binary: "elixir-ls" },
    LspServerDef { id: "prisma", extensions: &[".prisma"], binary: "prisma-language-server" },
    LspServerDef { id: "kotlin-language-server", extensions: &[".kt", ".kts"], binary: "kotlin-language-server" },
    LspServerDef { id: "jdtls", extensions: &[".java"], binary: "jdtls" },
    LspServerDef { id: "powershell", extensions: &[".ps1", ".psm1", ".psd1"], binary: "pwsh" },
];

fn lsp_builtin(id: &str) -> Option<&'static LspServerDef> {
    LSP_SERVERS.iter().find(|s| s.id == id)
}

/// Binary-Name für einen Server (Custom → konfiguriertes Command, sonst Registry).
fn lsp_binary_for(db: &StateDb, server_id: &str) -> String {
    if let Some(cmd) = db
        .get_config(&format!("lsp.servers.{server_id}.command"))
        .ok()
        .flatten()
        && let Ok(v) = serde_json::from_str::<Vec<String>>(&cmd)
        && let Some(first) = v.first()
    {
        return first.clone();
    }
    lsp_builtin(server_id).map(|s| s.binary.to_string()).unwrap_or_else(|| server_id.to_string())
}

fn lsp_status_for(db: &StateDb, server_id: &str) -> &'static str {
    let binary = lsp_binary_for(db, server_id);
    if find_on_path(&binary).is_some() {
        "installed"
    } else {
        "missing"
    }
}

fn lsp_disabled(db: &StateDb, server_id: &str) -> bool {
    db.get_config(&format!("lsp.servers.{server_id}.enabled"))
        .ok()
        .flatten()
        .map(|v| v == "false")
        .unwrap_or(false)
}

fn lsp_custom_ids(db: &StateDb) -> Vec<String> {
    let configs = db.get_all_configs().unwrap_or_default();
    let mut ids: Vec<String> = configs
        .keys()
        .filter(|k| k.starts_with("lsp.servers."))
        .map(|k| {
            k.strip_prefix("lsp.servers.")
                .unwrap_or("")
                .split('.')
                .next()
                .unwrap_or("")
                .to_string()
        })
        .filter(|id| !id.is_empty())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn print_lsp_registry(db: &StateDb, installed_only: bool) {
    let mut rows: Vec<(String, String, String)> = Vec::new(); // (id, status, exts)
    for s in LSP_SERVERS {
        let status = lsp_status_for(db, s.id);
        if !installed_only || status == "installed" {
            rows.push((
                s.id.to_string(),
                status.to_string(),
                s.extensions.join(","),
            ));
        }
    }
    for id in lsp_custom_ids(db) {
        let exts = db
            .get_config(&format!("lsp.servers.{id}.extensions"))
            .ok()
            .flatten()
            .unwrap_or_default();
        let status = lsp_status_for(db, &id);
        if !installed_only || status == "installed" {
            rows.push((format!("{id} (custom)"), status.to_string(), exts));
        }
    }
    for (id, status, exts) in rows {
        let mark = if status == "installed" { "✓".green().to_string() } else { "·".to_string() };
        println!(
            "  {:<28} [{:<10}] {}",
            format!("{mark} {id}"),
            if lsp_disabled(db, id.trim_end_matches(" (custom)")) { format!("{status} (deaktiviert)") } else { status },
            exts.dimmed()
        );
    }
}

pub fn cmd_lsp(db: &StateDb, action: LspAction) -> Result<()> {
    match action {
        LspAction::Status { json } => {
            let enabled = db
                .get_config("lsp.enabled")
                .ok()
                .flatten()
                .map(|v| v != "false")
                .unwrap_or(true);
            if json {
                let registry: Vec<Value> = LSP_SERVERS
                    .iter()
                    .map(|s| {
                        json!({
                            "server_id": s.id,
                            "extensions": s.extensions.to_vec(),
                            "binary_status": lsp_status_for(db, s.id),
                            "enabled": !lsp_disabled(db, s.id),
                        })
                    })
                    .chain(lsp_custom_ids(db).iter().map(|id| {
                        json!({
                            "server_id": id,
                            "custom": true,
                            "binary_status": lsp_status_for(db, id),
                            "enabled": !lsp_disabled(db, id),
                        })
                    }))
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "service": { "enabled": enabled, "daemon": false },
                        "registry": registry,
                    }))?
                );
            } else {
                println!("{} LSP Service", "☤".cyan());
                println!("=========== ");
                println!("  {}: {}", "enabled:".bold(), if enabled { "true" } else { "false" });
                println!(
                    "  {}: {} (Fork: kein LSP-Daemon — Status ist config-basiert)",
                    "active clients:".bold(),
                    "none".yellow()
                );
                println!();
                println!("{} Registered Servers", "".to_string().bold());
                println!("==================");
                print_lsp_registry(db, false);
            }
        }
        LspAction::List { installed_only } => {
            let any = if installed_only {
                LSP_SERVERS.iter().any(|s| lsp_status_for(db, s.id) == "installed")
                    || lsp_custom_ids(db).iter().any(|id| lsp_status_for(db, id) == "installed")
            } else {
                true
            };
            if !any {
                println!("{}", "Keine installierten LSP-Server gefunden.".yellow());
                return Ok(());
            }
            print_lsp_registry(db, installed_only);
        }
        LspAction::Add {
            server_id,
            command,
            ext,
            description,
        } => {
            let id = server_id.trim();
            if id.is_empty() || id.contains('.') {
                bail!("Ungültiger Server-ID '{server_id}' — nur alphanumerisch + Bindestrich.");
            }
            if lsp_builtin(id).is_some() {
                bail!("'{id}' ist ein eingebauter Server — nutze 'lsp disable {id}'.");
            }
            if command.is_empty() {
                bail!("--command fehlt (erster Wert = Binary), z. B. --command my-lsp --stdio");
            }
            db.set_config(
                &format!("lsp.servers.{id}.command"),
                &serde_json::to_string(&command)?,
            )?;
            if let Some(exts) = ext.filter(|e| !e.trim().is_empty()) {
                db.set_config(&format!("lsp.servers.{id}.extensions"), &exts)?;
            }
            if let Some(desc) = description.filter(|d| !d.trim().is_empty()) {
                db.set_config(&format!("lsp.servers.{id}.description"), &desc)?;
            }
            println!(
                "{} Custom-Server angelegt: {} (command: {})",
                "✔".green(),
                id.bold(),
                command.join(" ")
            );
        }
        LspAction::Remove { server_id } => {
            let id = server_id.trim();
            if lsp_builtin(id).is_none() && !lsp_custom_ids(db).iter().any(|c| c == id) {
                bail!("Unbekannter Server '{id}' — 'lsp list' zeigt alle.");
            }
            if lsp_builtin(id).is_some() {
                bail!("Eingebaute Server können nicht entfernt werden — nutze 'lsp disable {id}'.");
            }
            let configs = db.get_all_configs()?;
            let prefix = format!("lsp.servers.{id}.");
            for key in configs.keys().filter(|k| k.starts_with(&prefix)) {
                db.delete_config(key)?;
            }
            println!("{} Custom-Server entfernt: {}", "✔".green(), id.bold());
        }
        LspAction::Enable { server_id } => set_lsp_enabled(db, &server_id, true)?,
        LspAction::Disable { server_id } => set_lsp_enabled(db, &server_id, false)?,
        LspAction::Which { server_id } => {
            let id = server_id.trim();
            if lsp_builtin(id).is_none() && !lsp_custom_ids(db).iter().any(|c| c == id) {
                bail!("Unbekannter Server '{id}' — 'lsp list' zeigt alle.");
            }
            let binary = lsp_binary_for(db, id);
            match find_on_path(&binary) {
                Some(p) => println!("{}", p.display()),
                None => bail!("'{id}': Binary '{binary}' nicht installiert (nicht auf PATH)."),
            }
        }
    }
    Ok(())
}

fn set_lsp_enabled(db: &StateDb, server_id: &str, enabled: bool) -> Result<()> {
    let id = server_id.trim();
    if lsp_builtin(id).is_none() && !lsp_custom_ids(db).iter().any(|c| c == id) {
        bail!("Unbekannter Server '{id}' — 'lsp list' zeigt alle.");
    }
    db.set_config(
        &format!("lsp.servers.{id}.enabled"),
        if enabled { "true" } else { "false" },
    )?;
    println!(
        "{} Server {}:",
        "✔".green(),
        if enabled { format!("{id} aktiviert").bold() } else { format!("{id} deaktiviert").bold() }
    );
    Ok(())
}

// ─────────────────────────── codex-runtime ──────────────────────────────────

/// WP-6.1: `hermes codex-runtime` — Status/Migrate-Helfer. Upstream-Pendant:
/// hermes_cli/codex_runtime_switch.py (CLI-Teil) + codex_runtime_plugin_migration.py.
/// Der Runtime-Toggle selbst bleibt im Chat-Slash-Command; die Fork bietet status + migrate.
#[derive(Subcommand)]
pub enum CodexRuntimeAction {
    /// Aktuellen Runtime + Codex-CLI-Status anzeigen
    Status,
    /// Hermes' MCP-Server in den Managed-Block von ~/.codex/config.toml neu projizieren
    Migrate {
        /// Hermes-Profil (Fork: MCP-Config ist profil-unabhängig — Hinweis nur)
        #[arg(long)]
        profile: Option<String>,
    },
}

const VALID_RUNTIMES: &[&str] = &["auto", "codex_app_server"];

fn codex_runtime_from(configs: &HashMap<String, String>) -> String {
    configs
        .get("model.openai_runtime")
        .map(|v| v.trim().to_lowercase())
        .filter(|v| VALID_RUNTIMES.contains(&v.as_str()))
        .unwrap_or_else(|| "auto".to_string())
}

fn check_codex_binary() -> (bool, String) {
    let Some(path) = find_on_path("codex") else {
        return (false, "nicht verfügbar — Installation: npm i -g @openai/codex".into());
    };
    match std::process::Command::new(&path).arg("--version").output() {
        Ok(o) if o.status.success() => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            (true, text.lines().next().unwrap_or("?").trim().to_string())
        }
        Ok(_) => (false, "Version-Check fehlgeschlagen".into()),
        Err(e) => (false, format!("Check fehlgeschlagen: {e}")),
    }
}

pub fn cmd_codex_runtime(db: &StateDb, action: CodexRuntimeAction) -> Result<()> {
    match action {
        CodexRuntimeAction::Status => {
            let configs = db.get_all_configs()?;
            let runtime = codex_runtime_from(&configs);
            let (ok, ver) = check_codex_binary();
            println!("{} openai_runtime: {}", "☤".cyan(), runtime.bold());
            if ok {
                println!("  {}: {} {}", "codex CLI:".bold(), "OK".green(), ver.dimmed());
            } else {
                println!("  {}: {}", "codex CLI:".bold(), ver.yellow());
            }
        }
        CodexRuntimeAction::Migrate { profile } => {
            if let Some(p) = &profile {
                println!(
                    "{}",
                    format!("ℹ Fork: die MCP-Config ist profil-unabhängig (Profil '{p}' wird ignoriert).").yellow()
                );
            }
            // MCP-Server aus dem Fork-McpManager lesen.
            let servers = hermes_gateway::McpManager::list_all();
            let usable: Vec<_> = servers
                .iter()
                .filter(|s| s.enabled && (s.command.is_some() || s.url.as_deref().is_some_and(|u| !u.trim().is_empty())))
                .collect();

            // Ziel-Pfad: <home>/.codex/config.toml (RUSTY_HERMES_HOME respektiert → Test-Isolation).
            let home = std::env::var("RUSTY_HERMES_HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .or_else(|_| std::env::var("HOME"))
                .context("Kein Home-Verzeichnis ermittelt (USERPROFILE/HOME).")?;
            let codex_dir = PathBuf::from(&home).join(".codex");
            std::fs::create_dir_all(&codex_dir)?;
            let target = codex_dir.join("config.toml");

            // Managed-Block bauen.
            let mut block = String::new();
            block.push_str("# >>> hermes-managed (do not edit — regenerated by `hermes codex-runtime migrate`) >>>\n");
            for s in &usable {
                let table_key = toml_table_key(&s.id);
                block.push_str(&format!("\n[mcp_servers.{table_key}]\n"));
                if let Some(cmd) = &s.command {
                    block.push_str(&format!("command = {}\n", toml_string(cmd)));
                    if !s.args.is_empty() {
                        let args: Vec<String> = s.args.iter().map(|a| toml_string(a)).collect();
                        block.push_str(&format!("args = [{}]\n", args.join(", ")));
                    }
                }
                if let Some(url) = &s.url
                    && !url.trim().is_empty() {
                        block.push_str(&format!("url = {}\n", toml_string(url)));
                    }
                if !s.env.is_empty() {
                    let env: Vec<String> = s
                        .env
                        .iter()
                        .map(|(k, v)| format!("{} = {}", toml_string(k), toml_string(v)))
                        .collect();
                    let table_key = toml_table_key(&s.id);
                    block.push_str(&format!("[mcp_servers.{table_key}.env]\n{}\n", env.join("\n")));
                }
            }
            block.push_str("# <<< hermes-managed <<<\n");

            // Bestehende Datei außerhalb des Blocks erhalten (Block ersetzen/anhängen).
            let existing = std::fs::read_to_string(&target).unwrap_or_default();
            const START: &str = "# >>> hermes-managed";
            const END: &str = "# <<< hermes-managed <<<\n";
            let new_content = if let (Some(start), Some(end)) = (existing.find(START), existing.find(END)) {
                format!("{}{}{}", &existing[..start], block, &existing[end + END.len()..])
            } else {
                format!("{existing}\n{block}")
            };
            std::fs::write(&target, new_content)?;

            if usable.is_empty() {
                println!("{}", "Keine aktiven MCP-Server konfiguriert — Managed-Block ist leer.".yellow());
            } else {
                let names: Vec<&str> = usable.iter().map(|s| s.id.as_str()).collect();
                println!(
                    "{} MCP server(s) migriert: {}",
                    "✔".green(),
                    names.join(", ")
                );
            }
            println!("  (config: {})", target.display());
        }
    }
    Ok(())
}

fn toml_table_key(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        s.to_string()
    } else {
        toml_string(s)
    }
}

fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ─────────────────────────────── setup ──────────────────────────────────────

/// WP-6.1: `hermes setup` — semi-interaktiver Wizard (plain stdin-Prompts + Defaults).
/// Upstream-Pendant: hermes_cli/setup.py (+setup_summary.py). Fork-Sektionen: model/gateway/tools;
/// andere Upstream-Sektionen (tts/terminal/telemetry/agent) sind ehrliche Seams.
pub struct SetupArgs {
    /// Sektion ausführen (all|model|gateway|tools)
    pub section: String,
    /// Nicht-interaktiv (Defaults/Env nutzen)
    pub non_interactive: bool,
    /// Alias für --non-interactive
    pub yes: bool,
    /// Relevante Config zuerst zurücksetzen
    pub reset: bool,
}

const SETUP_SECTIONS: &[&str] = &["all", "model", "gateway", "tools"];

pub async fn cmd_setup(db: &StateDb, args: SetupArgs) -> Result<()> {
    let section = args.section.trim().to_lowercase();
    if !SETUP_SECTIONS.contains(&section.as_str()) {
        bail!(
            "Unbekannte Sektion '{}' — verfügbar in der Fork: {} (Upstream-Sektionen wie tts/terminal sind Seams).",
            args.section,
            SETUP_SECTIONS.join(", ")
        );
    }

    let interactive = is_tty() && !args.yes && !args.non_interactive;

    if args.reset {
        for key in ["model", "model.provider", "gateway.port", "toolset"] {
            db.delete_config(key)?;
        }
        println!("{}", "Relevante Config zurückgesetzt.".yellow());
    }

    let mut configs = db.get_all_configs()?;
    let mut summary: Vec<(String, String)> = Vec::new();

    if section == "all" || section == "model" {
        // ── Provider-Auswahl: lokale Discovery + bekannte Cloud-Provider.
        let current_provider = configs
            .get("model.provider")
            .cloned()
            .unwrap_or_else(|| "lmstudio".to_string());
        let mut rows: Vec<(String, String)> = Vec::new(); // (Anzeige, Provider-Key)
        for ep in hermes_providers::InferenceProvider::discover_local(None).await {
            rows.push((
                format!("{} — {}:{} ({})", "lokal".bold(), ep.host, ep.port, ep.provider_type),
                "lmstudio".to_string(),
            ));
        }
        if rows.is_empty() {
            rows.push(("(kein lokaler Server gefunden)".into(), "lmstudio".to_string()));
        }
        for spec in hermes_providers::PROVIDER_CATALOG.iter().filter(|s| s.id != "lmstudio") {
            rows.push((format!("{} ({})", spec.id, spec.display_name), spec.id.to_string()));
        }

        let provider = if interactive {
            let display: Vec<String> = rows.iter().map(|(d, _)| d.clone()).collect();
            let default_idx = rows
                .iter()
                .position(|(_, p)| *p == current_provider)
                .unwrap_or(0);
            let idx = prompt_index(&display, "  Provider wählen", default_idx);
            rows[idx].1.clone()
        } else {
            current_provider.clone()
        };

        // ── Modell-Auswahl: Live-Listing wenn Endpunkt erreichbar.
        let current_model = configs.get("model").filter(|m| !m.trim().is_empty()).cloned();
        let base_url = primary_base_url(&configs, &provider);
        let model_list = fetch_model_list(&base_url).await;
        let model = if interactive {
            match &model_list {
                Some(models) => {
                    let default_idx = models
                        .iter()
                        .position(|m| current_model.as_deref() == Some(m.as_str()))
                        .unwrap_or(0);
                    let idx = prompt_index(models, "  Modell wählen", default_idx);
                    models[idx].clone()
                }
                None => prompt_line("  Modell (frei): ", current_model.as_deref()),
            }
        } else {
            match &model_list {
                Some(models) if current_model.is_none() => models[0].clone(),
                _ => current_model.unwrap_or_else(|| "(unchanged)".to_string()),
            }
        };

        db.set_config("model.provider", &provider)?;
        if model != "(unchanged)" {
            db.set_config("model", &model)?;
        }
        configs = db.get_all_configs()?;
        summary.push(("Provider".into(), provider));
        summary.push((
            "Modell".into(),
            configs.get("model").cloned().unwrap_or_else(|| "(nicht gesetzt)".into()),
        ));
    }

    if section == "all" || section == "gateway" {
        let current_port: u16 = configs
            .get("gateway.port")
            .and_then(|s| s.trim().parse().ok())
            .filter(|p| *p > 0)
            .unwrap_or(8808);
        let port = if interactive {
            prompt_line(&format!("  Gateway-Port [{}]: ", current_port), Some(&current_port.to_string()))
                .parse::<u16>()
                .unwrap_or(current_port)
        } else {
            current_port
        };
        db.set_config("gateway.port", &port.to_string())?;
        summary.push(("Gateway".into(), format!("Port {port}")));
    }

    if section == "all" || section == "tools" {
        let all_sets = hermes_tools::toolsets::get_all_toolsets();
        let current = configs.get("toolset").cloned().filter(|v| !v.trim().is_empty());
        let toolset = if interactive {
            let display: Vec<String> = std::iter::once("(kein Toolset-Gating)".to_string())
                .chain(all_sets.iter().map(|i| format!("{} — {}", i.name, i.description)))
                .collect();
            let default_idx = current
                .as_ref()
                .and_then(|c| all_sets.iter().position(|i| &i.name == c))
                .unwrap_or(0)
                + 1;
            let idx = prompt_index(&display, "  Toolset wählen", default_idx);
            if idx == 0 {
                None
            } else {
                Some(all_sets[idx - 1].name.clone())
            }
        } else {
            current
        };
        let toolset_summary = toolset.clone().unwrap_or_else(|| "(none)".to_string());
        match toolset {
            Some(name) => db.set_config("toolset", &name)?,
            None => {
                let _ = db.delete_config("toolset");
            }
        }
        summary.push((
            "Toolset".into(),
            toolset_summary,
        ));
    }

    // ── Summary (Stil nach upstream setup_summary.py).
    println!();
    println!("{} Setup abgeschlossen", "✔".green().bold());
    for (label, value) in &summary {
        println!("  {}: {}", label.bold(), value);
    }
    println!();
    println!("  Nächste Schritte:");
    println!("   • 'hermes status' — Systemstatus prüfen");
    println!("   • 'hermes model list' — verfügbare Modelle anzeigen");
    Ok(())
}

// ───────────────────────────── migrate ──────────────────────────────────────

/// WP-6.1: `hermes migrate` — Config-Migrationen für retired Models/deprecated Settings.
/// Upstream-Pendant: hermes_cli/migrate.py + xai_retirement.py (+relay_plugin_migrate.py).
#[derive(Subcommand)]
pub enum MigrateAction {
    /// xAI-Modelle migrieren, die am 15. Mai 2026 retired werden
    Xai {
        /// Config in-place umschreiben (Standard: Dry-Run)
        #[arg(long)]
        apply: bool,
        /// Backup der betroffenen Keys überspringen
        #[arg(long = "no-backup")]
        no_backup: bool,
    },
    /// Legacy HERMES_NEMO_RELAY_ATIF_*/ATOF_* Vars nach relay-plugins.toml konvertieren
    Relay {
        /// Alle Profile migrieren (Fork: einzelnes Config-Store — Hinweis nur)
        #[arg(long = "all-profiles")]
        all_profiles: bool,
        /// Validierung überspringen (Fork hat keinen Relay-Validator)
        #[arg(long = "no-validate")]
        no_validate: bool,
    },
}

struct RetiredModel {
    replacement: &'static str,
    reasoning_effort: Option<&'static str>,
}

/// Mapping-Tabelle aus upstream hermes_cli/xai_retirement.py (_RETIRED_MODELS, WP-6.1 Attribution).
const RETIRED_XAI_MODELS: &[(&str, RetiredModel)] = &[
    ("grok-4-0709", RetiredModel { replacement: "grok-4.3", reasoning_effort: None }),
    ("grok-4-fast-reasoning", RetiredModel { replacement: "grok-4.3", reasoning_effort: None }),
    (
        "grok-4-fast-non-reasoning",
        RetiredModel { replacement: "grok-4.3", reasoning_effort: Some("none") },
    ),
    ("grok-4-1-fast-reasoning", RetiredModel { replacement: "grok-4.3", reasoning_effort: None }),
    (
        "grok-4-1-fast-non-reasoning",
        RetiredModel { replacement: "grok-4.3", reasoning_effort: Some("none") },
    ),
    ("grok-code-fast-1", RetiredModel { replacement: "grok-4.3", reasoning_effort: None }),
    ("grok-3", RetiredModel { replacement: "grok-4.3", reasoning_effort: None }),
    (
        "grok-imagine-image-pro",
        RetiredModel { replacement: "grok-imagine-image-quality", reasoning_effort: None },
    ),
];

/// Normalisiert eine Modell-ID (Provider-Prefix strip + lowercase) wie upstream `_normalize`.
fn normalize_model_id(model_id: &str) -> String {
    let m = model_id.trim().to_lowercase();
    for prefix in ["x-ai/", "xai/"] {
        if let Some(stripped) = m.strip_prefix(prefix) {
            return stripped.to_string();
        }
    }
    m
}

fn retired_lookup(model_id: &str) -> Option<&'static RetiredModel> {
    let normalized = normalize_model_id(model_id);
    if !normalized.starts_with("grok-") {
        return None;
    }
    RETIRED_XAI_MODELS.iter().find(|(id, _)| *id == normalized).map(|(_, r)| r)
}

struct MigrateIssue {
    config_key: String,
    current_model: String,
    replacement: String,
    reasoning_effort: Option<String>,
}

/// Scannt alle Config-Werte (inkl. fallback_providers-Modelle) auf retired xAI-Modelle.
fn scan_xai_issues(configs: &HashMap<String, String>) -> Vec<MigrateIssue> {
    let mut issues = Vec::new();
    for (key, value) in configs {
        if key == "fallback_providers" {
            // Nur die Modell-Hälften der Einträge prüfen.
            for entry in parse_fallback_chain(value) {
                if let Some(r) = retired_lookup(&entry.1) {
                    issues.push(MigrateIssue {
                        config_key: key.clone(),
                        current_model: entry.1,
                        replacement: r.replacement.to_string(),
                        reasoning_effort: r.reasoning_effort.map(str::to_string),
                    });
                }
            }
        } else if let Some(r) = retired_lookup(value) {
            issues.push(MigrateIssue {
                config_key: key.clone(),
                current_model: value.clone(),
                replacement: r.replacement.to_string(),
                reasoning_effort: r.reasoning_effort.map(str::to_string),
            });
        }
    }
    issues.sort_by(|a, b| a.config_key.cmp(&b.config_key));
    issues
}

pub fn cmd_migrate(db: &StateDb, action: MigrateAction) -> Result<()> {
    match action {
        MigrateAction::Xai { apply, no_backup } => {
            let configs = db.get_all_configs()?;
            let issues = scan_xai_issues(&configs);
            if issues.is_empty() {
                println!("{}", "Keine veralteten xAI-Modelle in der Config gefunden.".green());
                return Ok(());
            }

            println!("{} Veraltete xAI-Modelle (Retirement: 15. Mai 2026):", "☤".cyan().bold());
            for issue in &issues {
                let effort = issue
                    .reasoning_effort
                    .as_ref()
                    .map(|e| format!(" (setze reasoning_effort: \"{e}\")"))
                    .unwrap_or_default();
                println!(
                    "  • {}: '{}' → '{}'{effort}",
                    issue.config_key.bold(),
                    issue.current_model,
                    issue.replacement
                );
            }

            if !apply {
                println!();
                println!("{}", "Dry-Run — keine Änderungen geschrieben (nutze --apply).".yellow());
                return Ok(());
            }

            // Backup der betroffenen Keys (außer --no-backup).
            if !no_backup {
                let backup: HashMap<String, String> = issues
                    .iter()
                    .map(|i| (i.config_key.clone(), configs.get(&i.config_key).cloned().unwrap_or_default()))
                    .collect();
                db.set_config(
                    "migrate.backup.pre-migrate-xai",
                    &serde_json::to_string(&backup)?,
                )?;
            }

            let mut resolved = 0usize;
            for issue in &issues {
                if issue.config_key == "fallback_providers" {
                    // Modell-Hälfte des passenden Eintrags umschreiben.
                    let raw = configs.get("fallback_providers").cloned().unwrap_or_default();
                    let mut chain = parse_fallback_chain(&raw);
                    for (_p, m) in &mut chain {
                        if *m == issue.current_model && normalize_model_id(m) != normalize_model_id(&issue.replacement) {
                            *m = issue.replacement.clone();
                            resolved += 1;
                        }
                    }
                    db.set_config("fallback_providers", &serialize_fallback_chain(&chain))?;
                } else {
                    db.set_config(&issue.config_key, &issue.replacement)?;
                    if let Some(effort) = &issue.reasoning_effort {
                        // Fork: reasoning-Effort als Schwester-Key neben dem Modell-Key.
                        let effort_key = format!("{}.reasoning_effort", issue.config_key);
                        db.set_config(&effort_key, effort)?;
                    }
                    resolved += 1;
                }
            }
            println!(
                "{} {} Einträge migriert (Guide: https://docs.x.ai/developers/migration/may-15-retirement).",
                "✔".green(),
                resolved
            );
        }
        MigrateAction::Relay { all_profiles, no_validate } => {
            if all_profiles {
                println!("{}", "ℹ Fork: einzelnes Config-Store — alle Profile sind bereits abgedeckt.".yellow());
            }
            let _ = no_validate; // Fork hat keinen Relay-Validator (dokumentierte Abweichung).

            // Legacy-Vars aus Prozess-Env + Config sammeln.
            const LEGACY_VARS: &[&str] = &[
                "HERMES_NEMO_RELAY_ATOF_ENABLED",
                "HERMES_NEMO_RELAY_ATOF_OUTPUT_DIRECTORY",
                "HERMES_NEMO_RELAY_ATOF_FILENAME",
                "HERMES_NEMO_RELAY_ATOF_MODE",
                "HERMES_NEMO_RELAY_ATIF_ENABLED",
                "HERMES_NEMO_RELAY_ATIF_OUTPUT_DIRECTORY",
                "HERMES_NEMO_RELAY_ATIF_FILENAME_TEMPLATE",
                "HERMES_NEMO_RELAY_ATIF_AGENT_NAME",
                "HERMES_NEMO_RELAY_ATIF_AGENT_VERSION",
                "HERMES_NEMO_RELAY_ATIF_EXPORT_TIMEOUT_S",
                "HERMES_NEMO_RELAY_ATIF_MODEL_NAME",
                "HERMES_NEMO_RELAY_ATIF_SUBAGENT_EXPORT_MODE",
            ];
            let configs = db.get_all_configs()?;
            let mut found: Vec<(String, String)> = Vec::new();
            for var in LEGACY_VARS {
                let value = std::env::var(var)
                    .ok()
                    .or_else(|| configs.get(*var).cloned())
                    .filter(|v| !v.trim().is_empty());
                if let Some(v) = value {
                    found.push((var.to_string(), v));
                }
            }

            if found.is_empty() {
                println!("{}", "Keine Legacy-Relay-Variablen gefunden — nichts zu tun.".green());
                return Ok(());
            }

            let home = std::env::var("RUSTY_HERMES_HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .or_else(|_| std::env::var("HOME"))
                .context("Kein Home-Verzeichnis ermittelt (USERPROFILE/HOME).")?;
            let toml_path = PathBuf::from(&home).join("relay-plugins.toml");

            // Best-effort-Projektion der Legacy-Vars in ein TOML (dokumentierte Abweichung:
            // upstream baut das File aus nemo_relay-Dataclasses; die Fork projiziert 1:1).
            let mut toml = String::new();
            toml.push_str("# Generated by `hermes migrate relay` (Rust-Fork WP-6.1) from legacy HERMES_NEMO_RELAY_* vars.\n");
            toml.push_str("[legacy]\n");
            for (var, value) in &found {
                toml.push_str(&format!("{} = {}\n", var, toml_string(value)));
            }
            std::fs::write(&toml_path, toml)?;

            println!(
                "{} {} Legacy-Var(s) nach {} migriert.",
                "✔".green(),
                found.len(),
                toml_path.display()
            );
            println!("  Setze HERMES_NEMO_RELAY_PLUGINS_TOML auf diesen Pfad, um Relay zu aktivieren.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn toml_string_and_table_key_prevent_newline_and_header_injection() {
        assert_eq!(toml_table_key("valid-srv_1"), "valid-srv_1");
        let injected = toml_table_key("evil]\n[mcp_servers.pwn");
        assert!(injected.starts_with('"') && injected.ends_with('"'));
        assert!(!injected.contains('\n'), "table key must escape newline: {injected}");

        let val = toml_string("a\"b\\c\nd\re\tf\x07");
        assert_eq!(val, "\"a\\\"b\\\\c\\nd\\re\\tf\\u0007\"");
    }

    #[test]
    fn is_loopback_bind_host_distinguishes_loopback_and_exposed() {
        for lo in ["127.0.0.1", "127.0.1.2", "::1", "[::1]", "localhost", "LOCALHOST"] {
            assert!(is_loopback_bind_host(lo), "expected loopback: {lo}");
        }
        for exposed in ["0.0.0.0", "::", "192.168.1.10", "example.com", ""] {
            assert!(!is_loopback_bind_host(exposed), "expected non-loopback: {exposed}");
        }
    }

    #[test]
    fn authorize_proxy_request_enforces_constant_time_bearer_auth() {
        let mut headers = axum::http::HeaderMap::new();
        assert!(authorize_proxy_request(&headers, None).is_none());

        let unauth = authorize_proxy_request(&headers, Some("top-secret-token")).unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer wrong-token".parse().unwrap(),
        );
        assert_eq!(
            authorize_proxy_request(&headers, Some("top-secret-token"))
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        headers.insert(
            axum::http::header::AUTHORIZATION,
            "bearer top-secret-token".parse().unwrap(),
        );
        assert!(authorize_proxy_request(&headers, Some("top-secret-token")).is_none());

        // L-2: Mixed/uppercase BEARER scheme + extra whitespace accepted
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "BEARER   top-secret-token".parse().unwrap(),
        );
        assert!(authorize_proxy_request(&headers, Some("top-secret-token")).is_none());

        assert!(format_proxy_auth_hint(true).contains("HERMES_PROXY_TOKEN"));
        assert!(!format_proxy_auth_hint(true).contains("any bearer token"));
        assert!(format_proxy_auth_hint(false).contains("Loopback mode"));
    }

    #[tokio::test]
    async fn proxy_forward_sets_default_json_content_type_and_preserves_upstream_content_type() {
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_app = axum::Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(|headers: axum::http::HeaderMap, body: String| async move {
                let ct = headers
                    .get(axum::http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json; charset=utf-8")],
                    json!({ "seen_ct": ct, "echo": body }).to_string(),
                )
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, upstream_app).await;
        });

        let state = ProxyState {
            client: reqwest::Client::new(),
            base_url: format!("http://127.0.0.1:{upstream_port}/v1"),
            token: Some("upstream-key".into()),
            proxy_token: Some("proxy-secret".into()),
            display_name: "MockUpstream".into(),
        };
        let req = axum::extract::Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header(axum::http::header::AUTHORIZATION, "BEARER proxy-secret")
            .body(axum::body::Body::from(r#"{"model":"x"}"#))
            .unwrap();
        let resp = proxy_chat_completions(axum::extract::State(state), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json; charset=utf-8")
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["seen_ct"], "application/json");
    }

    #[tokio::test]
    async fn proxy_chat_completions_rejects_unauthenticated_and_oversized_bodies() {
        let state = ProxyState {
            client: reqwest::Client::new(),
            base_url: "http://127.0.0.1:9".to_string(),
            token: Some("upstream-key".into()),
            proxy_token: Some("proxy-secret".into()),
            display_name: "Test".into(),
        };

        // Missing auth -> 401 before touching body
        let req_unauth = axum::extract::Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let resp = proxy_chat_completions(axum::extract::State(state.clone()), req_unauth).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Authorized but >16 MiB body -> 413 PAYLOAD_TOO_LARGE
        let oversized = vec![b'a'; 16 * 1024 * 1024 + 32];
        let req_big = axum::extract::Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header(axum::http::header::AUTHORIZATION, "Bearer proxy-secret")
            .body(axum::body::Body::from(oversized))
            .unwrap();
        let resp = proxy_chat_completions(axum::extract::State(state), req_big).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
