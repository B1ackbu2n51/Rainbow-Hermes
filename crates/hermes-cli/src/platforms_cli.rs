//! WP-6.5 — Platform-/Messaging-CLI: 7 subcommands ported from the upstream Python CLI
//! (`whatsapp`, `whatsapp-cloud`, `slack`, `send`, `logs`, `prompt-size`, `login`).
//!
//! Design rules (WP-6.5):
//! * Every subcommand either wraps a real fork backend (StateDb config keys, the native
//!   Telegram/Discord/Slack adapters in `hermes-platforms`, on-disk log files under
//!   `<home>/logs/`, or the live system-prompt builder in `hermes-agent`) or is an HONEST
//!   seam: it prints why the capability is not available in the Rust fork and exits non-zero.
//!   No fake success (G1).
//! * Upstream subaction names/flags are preserved; help strings are German.
//! * Documented deferrals (never faked): WhatsApp Baileys-bridge install + QR pairing, the
//!   Meta Cloud-API setup wizard, and per-platform toolset filtering for `prompt-size` all run
//!   through the upstream Python bridge backend in this port — the Rust side manages the real
//!   config keys / computes the real prompt budget but says so explicitly.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use colored::*;
use hermes_state::StateDb;
use serde_json::{json, Value};

// ─────────────────────────────── shared helpers ──────────────────────────────

/// HERMES_HOME-Auflösung (gleiche Regel wie `ops_cli::hermes_home`):
/// `RUSTY_HERMES_HOME`, sonst `%LOCALAPPDATA%\rusty-hermes` (Windows) bzw. `~/.hermes`.
fn home_dir() -> PathBuf {
    if let Ok(p) = std::env::var("RUSTY_HERMES_HOME") && !p.trim().is_empty() {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("rusty-hermes");
    }
    #[cfg(not(windows))]
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".hermes");
    }
    PathBuf::from(".")
}

/// Verzeichnis der Hermes-Logdateien (`<home>/logs/`).
fn logs_dir() -> PathBuf {
    home_dir().join("logs")
}

/// Bekannte Logdatei-Namen (Upstream-Parität: `hermes_cli/logs.py` LOG_FILES).
const LOG_FILES: &[(&str, &str)] = &[
    ("agent", "agent.log"),
    ("errors", "errors.log"),
    ("gateway", "gateway.log"),
    ("gui", "gui.log"),
    ("desktop", "desktop.log"),
    ("update", "update.log"),
    ("handoff", "desktop-update-handoff.log"),
    ("mcp", "mcp-stderr.log"),
];

/// Bekannte Komponenten für `--component` (Logger-Namen-Prefixe).
const COMPONENT_PREFIXES: &[(&str, &[&str])] = &[
    ("gateway", &["gateway"]),
    ("agent", &["agent", "run_agent"]),
    ("tools", &["tools"]),
    ("cli", &["cli", "hermes_cli"]),
    ("cron", &["cron"]),
    ("gui", &["gui"]),
];

const LEVEL_ORDER: &[(&str, i32)] = &[("DEBUG", 0), ("INFO", 1), ("WARNING", 2), ("ERROR", 3), ("CRITICAL", 4)];

fn level_rank(level: &str) -> Option<i32> {
    LEVEL_ORDER.iter().find(|(n, _)| *n == level).map(|(_, r)| *r)
}

// ─────────────────────────────── whatsapp / whatsapp-cloud ──────────────────

/// `hermes whatsapp` — WhatsApp-Setup (Baileys-Bridge für persönliche Konten).
///
/// Real Backend: verwaltet die echten Config-Keys (`whatsapp.mode`, `whatsapp.allowed_users`,
/// `whatsapp.enabled`) im StateDb. Dokumentiertes Deferral: die npm-Baileys-Bridge-Installation
/// und das QR-Pairing laufen über den Python-Bridge-Backend — der Rust-Fork hat keinen nativen
/// WhatsApp-Adapter, daher wird das hier ehrlich gemeldet (G1).
pub fn cmd_whatsapp(
    db: &StateDb,
    mode: Option<String>,
    allowed_users: Option<String>,
    enable: bool,
    disable: bool,
) -> Result<i32> {
    println!("{}", "☤ WhatsApp Setup".bold().cyan());

    // Explizite Werte setzen (non-interactive; Upstream nutzt interaktive Prompts).
    if let Some(m) = &mode {
        let m = m.trim().to_lowercase();
        if !matches!(m.as_str(), "bot" | "self-chat") {
            bail!("Ungültiger Modus '{}'. Erwartet: bot oder self-chat.", m);
        }
        db.set_config("whatsapp.mode", &m)?;
    }
    if let Some(users) = &allowed_users {
        let cleaned: String = users.chars().filter(|c| !c.is_whitespace()).collect();
        db.set_config("whatsapp.allowed_users", &cleaned)?;
    }
    if enable && disable {
        bail!("--enable und --disable schließen sich aus.");
    }
    if enable {
        db.set_config("whatsapp.enabled", "true")?;
    } else if disable {
        db.set_config("whatsapp.enabled", "false")?;
    }

    // Aktueller Status (echte Config-Keys).
    let configs = db.get_all_configs()?;
    let cur_mode = configs.get("whatsapp.mode").cloned().unwrap_or_else(|| "(nicht gesetzt)".into());
    let cur_users = configs.get("whatsapp.allowed_users").cloned().unwrap_or_else(|| "(keine Allowlist — alle Nachrichten)".into());
    let enabled = configs.get("whatsapp.enabled").map(|v| v == "true").unwrap_or(false);

    println!("  Modus:          {}", cur_mode.bold());
    println!("  Erlaubte Nutzer:{}", cur_users);
    println!(
        "  Aktiviert:      {}",
        if enabled { "ja".green().to_string() } else { "nein".yellow().to_string() }
    );

    // Ehrliche Seam (G1): Bridge-Installation + QR-Pairing sind im Rust-Fork nicht verfügbar.
    println!(
        "\n  {}",
        "ℹ Baileys-Bridge-Installation & QR-Pairing: nicht verfügbar in der Rust-Fork.".yellow()
    );
    println!(
        "{}",
        "    Der WhatsApp-Adapter läuft über den Python-Bridge-Backend (`whatsapp.backend=bridge`).\n    Die Config-Keys oben sind gesetzt — Pairing erfolgt dort (dokumentiertes Deferral)."
            .dimmed()
    );
    Ok(0)
}

/// `hermes whatsapp-cloud` — Meta WhatsApp Business Cloud API Setup.
///
/// Real Backend: verwaltet die echten Config-Keys (`whatsapp_cloud.*`). Dokumentiertes Deferral:
/// der Cloud-API-Adapter + Setup-Wizard laufen über den Python-Bridge-Backend (kein nativer
/// Rust-Adapter) → ehrlich gemeldet (G1).
#[allow(clippy::too_many_arguments)]
pub fn cmd_whatsapp_cloud(
    db: &StateDb,
    token: Option<String>,
    phone_number_id: Option<String>,
    app_secret: Option<String>,
    verify_token: Option<String>,
    webhook_url: Option<String>,
    enable: bool,
    disable: bool,
) -> Result<i32> {
    println!("{}", "☤ WhatsApp Business Cloud API Setup".bold().cyan());

    if let Some(t) = &token {
        db.set_config("whatsapp_cloud.access_token", t)?;
    }
    if let Some(p) = &phone_number_id {
        db.set_config("whatsapp_cloud.phone_number_id", p)?;
    }
    if let Some(s) = &app_secret {
        db.set_config("whatsapp_cloud.app_secret", s)?;
    }
    if let Some(v) = &verify_token {
        db.set_config("whatsapp_cloud.verify_token", v)?;
    }
    if let Some(u) = &webhook_url {
        db.set_config("whatsapp_cloud.webhook_url", u)?;
    }
    if enable && disable {
        bail!("--enable und --disable schließen sich aus.");
    }
    if enable {
        db.set_config("whatsapp_cloud.enabled", "true")?;
    } else if disable {
        db.set_config("whatsapp_cloud.enabled", "false")?;
    }

    let configs = db.get_all_configs()?;
    let has_token = configs
        .get("whatsapp_cloud.access_token")
        .or_else(|| configs.get("whatsapp_cloud.token"))
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let phone_id = configs
        .get("whatsapp_cloud.phone_number_id")
        .cloned()
        .unwrap_or_else(|| "(nicht gesetzt)".into());
    let webhook = configs
        .get("whatsapp_cloud.webhook_url")
        .cloned()
        .unwrap_or_else(|| "(nicht gesetzt)".into());
    let enabled = configs.get("whatsapp_cloud.enabled").map(|v| v == "true").unwrap_or(false);

    println!(
        "  Access-Token:   {}",
        if has_token { "gesetzt".green().to_string() } else { "(nicht gesetzt)".yellow().to_string() }
    );
    println!("  Phone-ID:       {}", phone_id);
    println!("  Webhook-URL:    {}", webhook);
    println!(
        "  Aktiviert:      {}",
        if enabled { "ja".green().to_string() } else { "nein".yellow().to_string() }
    );

    // Ehrliche Seam (G1): Interaktiver Setup-Wizard ist im Rust-Fork nicht verfügbar;
    // der native Rust-Adapter (`WhatsAppCloudAdapter`) arbeitet direkt mit den gesetzten Keys.
    println!(
        "\n  {}",
        "ℹ Interaktiver Setup-Wizard: nicht verfügbar in der Rust-Fork (nativer Cloud-API-Adapter nutzt whatsapp_cloud.access_token & whatsapp_cloud.phone_number_id).".yellow()
    );
    Ok(0)
}

// ─────────────────────────────── slack manifest ──────────────────────────────

/// `hermes slack` — Slack-Integration-Helfer.
#[derive(Subcommand)]
pub enum SlackAction {
    /// Generiert ein Slack-App-Manifest, das alle Gateway-Kommandos als native Slashes registriert.
    Manifest {
        /// Manifest in eine Datei schreiben statt stdout. Ohne Pfad: `<home>/slack-manifest.json`.
        #[arg(long)]
        write: Option<Option<String>>,
        /// Bot-Anzeigename (Default: "Hermes").
        #[arg(long, default_value = "Hermes")]
        name: String,
        /// Bot-Beschreibung im Slack-App-Verzeichnis.
        #[arg(long, default_value = "Your Hermes agent on Slack")]
        description: String,
        /// Lange App-Beschreibung (175–4000 Zeichen).
        #[arg(long)]
        long_description: Option<String>,
        /// Lange App-Beschreibung aus einer UTF-8-Textdatei lesen.
        #[arg(long)]
        long_description_file: Option<PathBuf>,
        /// Nur das `features.slash_commands`-Array ausgeben.
        #[arg(long)]
        slashes_only: bool,
        /// Slack-AI-Assistant-Modus weglassen (flacher Chat statt Assistant-Pane).
        #[arg(long)]
        no_assistant: bool,
        /// Slacks Agent-Messaging-Erfahrung statt assistant_view ausgeben.
        #[arg(long)]
        agent_view: bool,
    },
}

const SLACK_LONG_DESC_MIN: usize = 175;
const SLACK_LONG_DESC_MAX: usize = 4000;

/// Standard-Plugin-Verzeichnisse für dynamische Command-Registry-Discovery.
fn default_plugin_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![home_dir().join("plugins")];
    let sel_dir = hermes_plugins::selection::plugins_dir();
    if !dirs.contains(&sel_dir) {
        dirs.push(sel_dir);
    }
    let repo_plugins = PathBuf::from("plugins");
    if repo_plugins.is_dir() && !dirs.contains(&repo_plugins) {
        dirs.push(repo_plugins);
    }
    dirs
}

/// Baut das vollständige Slack-Manifest (Upstream-Parität: `slack_cli._build_full_manifest`).
///
/// A-15e: Leitet die Slash-Kommandos dynamisch aus `CommandRegistry::for_runtime` ab
/// (inkl. Built-in-Kommandos und dynamisch erkannter Plugin-Kommandos wie `/disk-cleanup`
/// und `/security-guidance`).
#[allow(dead_code)]
fn build_slack_manifest(
    bot_name: &str,
    bot_description: &str,
    messaging_experience: &str,
    long_description: Option<&str>,
) -> Result<Value> {
    build_slack_manifest_with_db(
        None,
        bot_name,
        bot_description,
        messaging_experience,
        long_description,
    )
}

/// Baut das vollständige Slack-Manifest mit optionaler StateDb-Konfiguration (Custom Commands).
fn build_slack_manifest_with_db(
    db: Option<&StateDb>,
    bot_name: &str,
    bot_description: &str,
    messaging_experience: &str,
    long_description: Option<&str>,
) -> Result<Value> {
    use hermes_agent::command_registry::{CommandRegistry, CommandSource};

    let registry = CommandRegistry::for_runtime(db, &default_plugin_dirs());
    let mut selected: Vec<&hermes_agent::command_registry::CommandSpec> =
        registry.slack_native_slashes();
    let mut seen: std::collections::HashSet<&str> =
        selected.iter().map(|c| c.name.as_str()).collect();
    for spec in registry.list() {
        if matches!(spec.source, CommandSource::Plugin(_)) && seen.insert(spec.name.as_str()) {
            selected.push(spec);
        }
    }
    selected.sort_by(|a, b| a.name.cmp(&b.name));

    let mut slash_entries = Vec::with_capacity(selected.len());
    for spec in selected {
        let cmd_prefix = format!("/{}", spec.name);
        let usage_hint = spec
            .usage
            .trim()
            .strip_prefix(&cmd_prefix)
            .unwrap_or(spec.usage.trim())
            .trim();
        let desc: String = spec.description.chars().take(2000).collect();
        let mut entry = json!({
            "command": cmd_prefix,
            "description": desc,
            "should_escape": false,
            "url": "https://hermes-agent.local/slack/commands",
        });
        if !usage_hint.is_empty() {
            entry["usage_hint"] = json!(usage_hint);
        }
        slash_entries.push(entry);
    }

    let mut bot_scopes: Vec<&str> = vec![
        "app_mentions:read", "channels:history", "channels:read", "chat:write", "commands",
        "files:read", "files:write", "groups:history", "groups:read", "im:history", "im:read",
        "im:write", "mpim:history", "mpim:read", "reactions:read", "users:read",
    ];
    let mut bot_events: Vec<&str> = vec![
        "app_mention", "message.channels", "message.groups", "message.im", "message.mpim",
        "reaction_added", "reaction_removed",
    ];

    let mut features = json!({
        "app_home": {
            "home_tab_enabled": false,
            "messages_tab_enabled": true,
            "messages_tab_read_only_enabled": false
        },
        "bot_user": { "display_name": bot_name.chars().take(80).collect::<String>(), "always_online": true },
        "slash_commands": slash_entries,
    });

    match messaging_experience {
        "assistant" => {
            features["assistant_view"] = json!({ "assistant_description": "Chat with Hermes in threads and DMs." });
            bot_scopes.push("assistant:write");
            bot_events.extend(["assistant_thread_context_changed", "assistant_thread_started"]);
        }
        "agent" => {
            features["agent_view"] = json!({ "agent_description": "Chat with Hermes in Slack Messages." });
            bot_scopes.push("assistant:write");
            bot_events.extend(["app_context_changed", "app_home_opened"]);
        }
        _ => {} // "none"
    }
    bot_scopes.sort();
    bot_events.sort();

    let mut display = json!({
        "name": bot_name.chars().take(35).collect::<String>(),
        "description": (bot_description.to_string()).chars().take(140).collect::<String>(),
        "background_color": "#1a1a2e",
    });
    if let Some(ld) = long_description {
        display["long_description"] = json!(ld);
    }

    Ok(json!({
        "_metadata": { "major_version": 1, "minor_version": 1 },
        "display_information": display,
        "features": features,
        "oauth_config": { "scopes": { "bot": bot_scopes } },
        "settings": {
            "event_subscriptions": { "bot_events": bot_events },
            "interactivity": { "is_enabled": true },
            "org_deploy_enabled": false,
            "socket_mode_enabled": true,
            "token_rotation_enabled": false
        }
    }))
}

#[allow(dead_code)]
pub fn cmd_slack(action: SlackAction) -> Result<i32> {
    cmd_slack_with_db(None, action)
}

pub fn cmd_slack_with_db(db: Option<&StateDb>, action: SlackAction) -> Result<i32> {
    match action {
        SlackAction::Manifest {
            write,
            name,
            description,
            long_description,
            long_description_file,
            slashes_only,
            no_assistant,
            agent_view,
        } => {
            let fail = |msg: &str| -> Result<i32> {
                eprintln!("hermes slack manifest: {msg}");
                Ok(2)
            };

            if slashes_only && (long_description.is_some() || long_description_file.is_some()) {
                return fail("long description options cannot be used with --slashes-only");
            }

            let mut ld = long_description;
            if let Some(path) = &long_description_file {
                match std::fs::read_to_string(path) {
                    Ok(text) => ld = Some(text),
                    Err(e) => return fail(&format!("cannot read long description from {}: {}", path.display(), e)),
                }
            }
            if let Some(ld_text) = &ld {
                let n = ld_text.chars().count();
                if n < SLACK_LONG_DESC_MIN {
                    return fail(&format!(
                        "long description must be at least {SLACK_LONG_DESC_MIN} characters (got {n})"
                    ));
                }
                if n > SLACK_LONG_DESC_MAX {
                    return fail(&format!(
                        "long description must be at most {SLACK_LONG_DESC_MAX} characters (got {n})"
                    ));
                }
            }

            let messaging_experience = if agent_view {
                "agent"
            } else if no_assistant {
                "none"
            } else {
                "assistant"
            };

            let manifest: Value = if slashes_only {
                json!({ "features": { "slash_commands": build_slack_manifest_with_db(db, &name, &description, messaging_experience, ld.as_deref())?["features"]["slash_commands"] } })
            } else {
                build_slack_manifest_with_db(db, &name, &description, messaging_experience, ld.as_deref())?
            };

            let payload = serde_json::to_string_pretty(&manifest).context("serialize manifest")?;
            let mut out = payload.clone();
            out.push('\n');

            match write {
                None => {
                    print!("{out}");
                    Ok(0)
                }
                Some(None) => {
                    // Bare --write → default location.
                    let target = home_dir().join("slack-manifest.json");
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&target, &out).with_context(|| format!("could not write {}", target.display()))?;
                    eprintln!("Slack manifest written to: {}", target.display());
                    print_next_steps(&target);
                    Ok(0)
                }
                Some(Some(p)) => {
                    let target = PathBuf::from(p);
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&target, &out).with_context(|| format!("could not write {}", target.display()))?;
                    eprintln!("Slack manifest written to: {}", target.display());
                    print_next_steps(&target);
                    Ok(0)
                }
            }
        }
    }
}

fn print_next_steps(target: &Path) {
    eprintln!(
        "\nNext steps:\n  1. Open https://api.slack.com/apps and pick your Hermes app\n     (or create a new one: Create New App → From an app manifest).\n  2. Features → App Manifest → paste the contents of\n     {}\n  3. Save; Slack will prompt to reinstall the app if scopes or\n     slash commands changed.\n  4. Make sure Socket Mode is enabled and you have a bot token\n     (xoxb-...) configured via `hermes config set slack.bot_token <token>`.",
        target.display()
    );
}

// ─────────────────────────────── send ────────────────────────────────────────

/// Konfigurierte Plattformen auflösen (echte Config-Keys) → Name → primärer Config-Key.
fn configured_platforms(configs: &std::collections::HashMap<String, String>) -> Vec<(&'static str, &'static str)> {
    let has_non_empty = |k: &str| configs.get(k).is_some_and(|v| !v.trim().is_empty());
    let mut out = Vec::new();
    let checks: &[(&str, &str, &[&str])] = &[
        ("telegram", "telegram.bot_token", &["telegram.bot_token"]),
        ("discord", "discord.bot_token", &["discord.bot_token"]),
        ("slack", "slack.bot_token", &["slack.bot_token"]),
        ("matrix", "matrix.access_token", &["matrix.access_token"]),
        ("signal", "signal.api_url", &["signal.api_url"]),
        ("email", "email.username", &["email.username"]),
        (
            "whatsapp",
            "whatsapp.bridge_url",
            &["whatsapp.bridge_url", "whatsapp.bridge_token"],
        ),
        (
            "whatsapp_cloud",
            "whatsapp_cloud.access_token",
            &["whatsapp_cloud.access_token", "whatsapp_cloud.token"],
        ),
        ("teams", "teams.app_id", &["teams.app_id"]),
        (
            "google_chat",
            "google_chat.access_token",
            &["google_chat.access_token", "google_chat.webhook_url"],
        ),
        ("irc", "irc.server", &["irc.server"]),
        ("line", "line.channel_access_token", &["line.channel_access_token"]),
        ("mattermost", "mattermost.token", &["mattermost.token"]),
        ("ntfy", "ntfy.topic", &["ntfy.topic", "ntfy.server_url"]),
        (
            "bluebubbles",
            "bluebubbles.password",
            &["bluebubbles.password", "bluebubbles.server_url"],
        ),
        ("simplex", "simplex.ws_url", &["simplex.ws_url"]),
    ];
    for &(name, primary_key, candidates) in checks {
        let configured = candidates.iter().any(|k| has_non_empty(k))
            || (name == "whatsapp" && configs.get("whatsapp.enabled").is_some_and(|v| v == "true"));
        if configured {
            out.push((name, primary_key));
        }
    }
    out
}

fn parse_send_target(target: &str) -> (String, Option<String>) {
    match target.split_once(':') {
        None => {
            let plat = target.trim().to_lowercase().replace('-', "_");
            (plat, None)
        }
        Some((plat_raw, rest)) => {
            let plat = plat_raw.trim().to_lowercase().replace('-', "_");
            let raw_chat = if matches!(plat.as_str(), "telegram" | "discord" | "slack") {
                rest.split(':').next().unwrap_or("")
            } else {
                rest
            };
            let cid = raw_chat.trim();
            (
                plat,
                if cid.is_empty() {
                    None
                } else {
                    Some(cid.to_string())
                },
            )
        }
    }
}

/// `hermes send` — pipe text to a configured messaging platform (no running gateway required).
///
/// Real Backend: konstruiert den nativen Adapter (Telegram/Discord/Slack) direkt aus den
/// Config-Keys und ruft `.send()` auf — exakt wie Upstream ("no LLM, no agent loop, no running
/// gateway"). Ehrliche Seams (G1): Plattformen ohne nativen Rust-Adapter (z. B. whatsapp) und
/// fehlende Credentials werden klar gemeldet statt gefaked.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_send(
    db: &StateDb,
    to: Option<String>,
    message: Option<String>,
    file: Option<PathBuf>,
    subject: Option<String>,
    mentions: Vec<String>,
    list_flag: bool,
    quiet: bool,
    json_flag: bool,
) -> Result<i32> {
    let configs = db.get_all_configs()?;

    // --list short-circuits everything else. `hermes send --list telegram` puts "telegram" in the positional.
    if list_flag {
        return cmd_send_list(configs, message.as_deref(), json_flag);
    }

    let target = to.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    let target = match target {
        Some(t) => t,
        None => {
            eprintln!(
                "hermes send: --to PLATFORM[:chat_id[:thread]] ist erforderlich.\nBeispiele:\n  hermes send --to telegram \"hallo\"\n  hermes send --to discord:#ops --file report.md\n  hermes send --list      # verfügbare Ziele auflisten"
            );
            return Ok(2);
        }
    };

    let (platform, parsed_chat_id) = parse_send_target(&target);

    if !mentions.is_empty() && !matches!(platform.as_str(), "whatsapp" | "whatsapp_cloud") {
        eprintln!("hermes send: --mention wird nur für WhatsApp-Ziele unterstützt.");
        return Ok(2);
    }

    // Message-Body auflösen: positional → --file (oder '-' = stdin) → piped stdin.
    let body = match message.as_ref() {
        Some(m) if !m.trim().is_empty() => m.clone(),
        _ => match &file {
            Some(p) if p == Path::new("-") => read_stdin_all()?,
            Some(p) => match std::fs::read_to_string(p) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("hermes send: {} kann nicht gelesen werden: {}", p.display(), e);
                    return Ok(2);
                }
            },
            None => read_stdin_all()?,
        },
    };
    if body.trim().is_empty() {
        eprintln!(
            "hermes send: keine Nachricht angegeben. Text als Positional-Argument, --file PATH oder per stdin pipe übergeben."
        );
        return Ok(2);
    }

    let mut content = match subject {
        Some(s) if !s.trim().is_empty() => format!("{}\n\n{}", s, body.trim_start()),
        _ => body,
    };
    // WhatsApp-Mentions: native JID-Erwähnung (Upstream-Parität; Adapter-seitig wird sie ignoriert).
    let _ = &mentions;

    // Bare platform → Home-Channel aus Config (Upstream-Semantik).
    let chat_id = match parsed_chat_id {
        Some(c) => c,
        None => {
            let key = format!("{platform}.home_chat");
            match configs.get(&key).cloned().filter(|v| !v.trim().is_empty()) {
                Some(v) => v,
                None => {
                    eprintln!(
                        "hermes send: kein Standard-Chat für '{platform}' konfiguriert ({key} fehlt).\nZiel explizit angeben: hermes send --to {platform}:<chat_id> \"…\""
                    );
                    return Ok(1);
                }
            }
        }
    };

    // Adapter konstruieren (echte Config-Keys) und senden.
    let result = dispatch_send(&configs, &platform, &chat_id, &content).await;
    content.clear(); // (no-op; keeps borrow-checker happy for the json path below)

    match result {
        Ok(msg_id) => {
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&json!({ "success": true, "platform": platform, "chat_id": chat_id, "message_id": msg_id }))?);
            } else if !quiet {
                println!("sent");
            }
            Ok(0)
        }
        Err(e) => {
            let err_msg = format!("{e}"); // String (Display) — robust für Serialize + colored
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&json!({ "error": err_msg, "platform": platform, "chat_id": chat_id }))?);
            } else {
                eprintln!("hermes send: {}", err_msg.red());
            }
            Ok(1)
        }
    }
}

/// Liest die gesamte stdin (leer bei EOF/geschlossener Pipe).
fn read_stdin_all() -> Result<String> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

/// Konstruiert den passenden nativen Adapter und sendet. Ehrliche Fehler bei fehlenden
/// Credentials oder Plattformen ohne nativen Rust-Adapter (G1).
async fn dispatch_send(
    configs: &std::collections::HashMap<String, String>,
    platform: &str,
    chat_id: &str,
    content: &str,
) -> Result<String> {
    use hermes_platforms::PlatformAdapter;

    let get = |k: &str| configs.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    match platform {
        "telegram" => {
            let token = get("telegram.bot_token")
                .ok_or_else(|| anyhow!("Telegram nicht konfiguriert (telegram.bot_token fehlt)"))?;
            let adapter = hermes_platforms::telegram::TelegramAdapter::new(&token, get("telegram.api_base").as_deref());
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "discord" => {
            let token = get("discord.bot_token")
                .ok_or_else(|| anyhow!("Discord nicht konfiguriert (discord.bot_token fehlt)"))?;
            let adapter = hermes_platforms::discord::DiscordAdapter::new(
                &token,
                get("discord.api_base").as_deref(),
                get("discord.gateway_url").as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "slack" => {
            let token = get("slack.bot_token")
                .ok_or_else(|| anyhow!("Slack nicht konfiguriert (slack.bot_token fehlt)"))?;
            let secret = get("slack.signing_secret").unwrap_or_default();
            let adapter = hermes_platforms::slack::SlackAdapter::new(&token, &secret, get("slack.api_base").as_deref());
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "matrix" => {
            let hs = get("matrix.homeserver_url")
                .ok_or_else(|| anyhow!("Matrix nicht konfiguriert (matrix.homeserver_url fehlt)"))?;
            let token = get("matrix.access_token")
                .ok_or_else(|| anyhow!("Matrix nicht konfiguriert (matrix.access_token fehlt)"))?;
            let adapter = hermes_platforms::matrix::MatrixAdapter::new(
                &hs,
                &token,
                get("matrix.user_id").as_deref(),
                Vec::new(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "signal" => {
            let api_url = get("signal.api_url")
                .ok_or_else(|| anyhow!("Signal nicht konfiguriert (signal.api_url fehlt)"))?;
            let phone = get("signal.phone_number")
                .ok_or_else(|| anyhow!("Signal nicht konfiguriert (signal.phone_number fehlt)"))?;
            let adapter = hermes_platforms::signal::SignalAdapter::new(&api_url, &phone);
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "email" => {
            let cfg = hermes_platforms::email::EmailConfig::from_map(configs)
                .ok_or_else(|| anyhow!("E-Mail nicht konfiguriert (email.smtp_host / email.username / email.password fehlt)"))?;
            let adapter = hermes_platforms::email::EmailAdapter::new(cfg);
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "whatsapp" => {
            let bridge_url = get("whatsapp.bridge_url");
            let bridge_token = get("whatsapp.bridge_token");
            let enabled = get("whatsapp.enabled").is_some_and(|v| v == "true");
            if bridge_url.is_none() && bridge_token.is_none() && !enabled {
                return Err(anyhow!(
                    "WhatsApp nicht konfiguriert (whatsapp.bridge_url fehlt — ohne gekoppelte Baileys-Bridge hat WhatsApp keinen nativen Adapter aktiv)"
                ));
            }
            let url = bridge_url.unwrap_or_else(|| "http://127.0.0.1:3001".to_string());
            let adapter = hermes_platforms::whatsapp::WhatsAppAdapter::new(
                &url,
                bridge_token.as_deref(),
                get("whatsapp.own_jid").as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "whatsapp_cloud" => {
            let access_token = get("whatsapp_cloud.access_token")
                .or_else(|| get("whatsapp_cloud.token"))
                .ok_or_else(|| anyhow!("WhatsApp Cloud nicht konfiguriert (whatsapp_cloud.access_token fehlt)"))?;
            let phone_id = get("whatsapp_cloud.phone_number_id")
                .ok_or_else(|| anyhow!("WhatsApp Cloud nicht konfiguriert (whatsapp_cloud.phone_number_id fehlt)"))?;
            let app_secret = get("whatsapp_cloud.app_secret").unwrap_or_default();
            let verify_token = get("whatsapp_cloud.verify_token").unwrap_or_default();
            let adapter = hermes_platforms::whatsapp_cloud::WhatsAppCloudAdapter::new(
                &access_token,
                &phone_id,
                &app_secret,
                &verify_token,
                get("whatsapp_cloud.api_base").as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "teams" => {
            let app_id = get("teams.app_id")
                .ok_or_else(|| anyhow!("Teams nicht konfiguriert (teams.app_id fehlt)"))?;
            let app_password = get("teams.app_password")
                .ok_or_else(|| anyhow!("Teams nicht konfiguriert (teams.app_password fehlt)"))?;
            let webhook_secret = get("teams.webhook_secret")
                .or_else(|| get("messaging.teams.webhook_secret"))
                .unwrap_or_default();
            let adapter = hermes_platforms::teams::TeamsAdapter::new(
                &app_id,
                &app_password,
                &webhook_secret,
                get("teams.oauth_url").as_deref(),
                get("teams.service_url").as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "google_chat" => {
            let access_token = get("google_chat.access_token");
            let webhook_url = get("google_chat.webhook_url");
            let target_is_url = chat_id.starts_with("http://") || chat_id.starts_with("https://");
            if access_token.is_none() && webhook_url.is_none() && !target_is_url {
                return Err(anyhow!(
                    "Google Chat nicht konfiguriert (google_chat.access_token oder google_chat.webhook_url fehlt)"
                ));
            }
            let verification_token = get("google_chat.verification_token")
                .or_else(|| get("messaging.google_chat.webhook_secret"))
                .unwrap_or_default();
            let adapter = hermes_platforms::google_chat::GoogleChatAdapter::new(
                &verification_token,
                access_token.as_deref(),
                webhook_url.as_deref(),
                get("google_chat.api_base").as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "irc" => {
            let server = get("irc.server")
                .ok_or_else(|| anyhow!("IRC nicht konfiguriert (irc.server fehlt)"))?;
            let nick = get("irc.nick").unwrap_or_else(|| "hermes".to_string());
            let use_tls = get("irc.use_tls")
                .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "false" | "0"))
                .unwrap_or(true);
            let port = get("irc.port")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(if use_tls { 6697 } else { 6667 });
            let channels = get("irc.channels")
                .map(|s| {
                    s.split(',')
                        .map(|c| c.trim().to_string())
                        .filter(|c| !c.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let adapter = hermes_platforms::irc::IrcAdapter::new(hermes_platforms::irc::IrcConfig {
                server,
                port,
                nick,
                password: get("irc.password"),
                channels,
                use_tls,
                allowed_senders: Vec::new(),
            });
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "line" => {
            let token = get("line.channel_access_token")
                .ok_or_else(|| anyhow!("LINE nicht konfiguriert (line.channel_access_token fehlt)"))?;
            let secret = get("line.channel_secret").unwrap_or_default();
            let adapter = hermes_platforms::line::LineAdapter::new(
                &token,
                &secret,
                get("line.api_base").as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "mattermost" => {
            let url = get("mattermost.url")
                .or_else(|| get("mattermost.base_url"))
                .ok_or_else(|| anyhow!("Mattermost nicht konfiguriert (mattermost.url fehlt)"))?;
            let token = get("mattermost.token")
                .ok_or_else(|| anyhow!("Mattermost nicht konfiguriert (mattermost.token fehlt)"))?;
            let adapter = hermes_platforms::mattermost::MattermostAdapter::new(&url, &token);
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "ntfy" => {
            let server_url = get("ntfy.server_url").or_else(|| get("ntfy.url"));
            let topic_cfg = get("ntfy.topic");
            let token = get("ntfy.token");
            let enabled = get("ntfy.enabled").is_some_and(|v| v == "true");
            if server_url.is_none() && topic_cfg.is_none() && token.is_none() && !enabled {
                return Err(anyhow!(
                    "ntfy nicht konfiguriert (ntfy.server_url oder ntfy.topic fehlt)"
                ));
            }
            let resolved_url = server_url.unwrap_or_else(|| "https://ntfy.sh".to_string());
            let resolved_topic = topic_cfg.unwrap_or_else(|| chat_id.to_string());
            let adapter = hermes_platforms::ntfy::NtfyAdapter::new(
                &resolved_url,
                &resolved_topic,
                token.as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "bluebubbles" => {
            let server_url = get("bluebubbles.server_url")
                .ok_or_else(|| anyhow!("BlueBubbles nicht konfiguriert (bluebubbles.server_url fehlt)"))?;
            let password = get("bluebubbles.password")
                .ok_or_else(|| anyhow!("BlueBubbles nicht konfiguriert (bluebubbles.password fehlt)"))?;
            let webhook_secret = get("bluebubbles.webhook_secret")
                .or_else(|| get("messaging.bluebubbles.webhook_secret"));
            let adapter = hermes_platforms::bluebubbles::BlueBubblesAdapter::new(
                &server_url,
                &password,
                webhook_secret.as_deref(),
            );
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        "simplex" => {
            let ws_url = get("simplex.ws_url")
                .ok_or_else(|| anyhow!("SimpleX nicht konfiguriert (simplex.ws_url fehlt)"))?;
            let adapter = hermes_platforms::simplex::SimplexAdapter::new(&ws_url);
            adapter.send(chat_id, content).await.map_err(|e| anyhow!("{e}"))
        }
        // Ehrliche Seam (G1): unbekannte Plattform oder kein nativer Rust-Adapter.
        other => Err(anyhow!(
            "Plattform '{other}' hat keinen nativen Adapter in der Rust-Fork (Bridge-Backend erforderlich — dokumentiertes Deferral)"
        )),
    }
}

/// `hermes send --list [platform]` — konfigurierte Plattformen auflisten.
fn cmd_send_list(configs: std::collections::HashMap<String, String>, filter: Option<&str>, json_flag: bool) -> Result<i32> {
    let mut platforms: BTreeMap<String, Vec<Value>> = BTreeMap::new();

    // Konfigurierte (native) Plattformen.
    for (name, _key) in configured_platforms(&configs) {
        platforms.entry(name.to_string()).or_default();
    }

    // Entdeckte Channels aus channel_directory.json (falls vorhanden — Fork-Parität zu Upstream).
    let dir_path = home_dir().join("channel_directory.json");
    if let Ok(raw) = std::fs::read_to_string(&dir_path)
        && let Ok(v) = serde_json::from_str::<Value>(&raw)
            && let Some(plats) = v.get("platforms").and_then(Value::as_object) {
                for (k, arr) in plats {
                    platforms.entry(k.clone()).or_insert_with(|| {
                        arr.as_array().cloned().unwrap_or_default()
                    });
                }
            }

    // Filter anwenden.
    if let Some(f) = filter.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()) {
        let filtered: BTreeMap<String, Vec<Value>> = platforms
            .into_iter()
            .filter(|(k, _)| k.to_lowercase() == f)
            .collect();
        if filtered.is_empty() {
            eprintln!(
                "hermes send: keine Ziele für Plattform '{f}' gefunden. Konfiguriert: {}",
                configured_platforms(&configs).iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
                    .if_empty_or_default()
            );
            return Ok(1);
        }
        platforms = filtered;
    }

    if json_flag {
        let v = json!({ "platforms": platforms });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(0);
    }

    if platforms.is_empty() {
        println!("Keine Messaging-Plattformen konfiguriert oder noch keine Channels entdeckt.");
        println!("Eine Plattform einrichten: hermes config set telegram.bot_token <token>");
        return Ok(0);
    }

    for (plat, channels) in &platforms {
        println!("{plat}:");
        if channels.is_empty() {
            println!("  (noch keine Channels entdeckt)");
        } else {
            for ch in channels {
                let name = ch.get("name").and_then(Value::as_str).unwrap_or("?");
                let chat_id = ch.get("id").or_else(|| ch.get("chat_id")).and_then(Value::as_str).unwrap_or("");
                if !chat_id.is_empty() && chat_id != name {
                    println!("  {plat}:{name}  [{chat_id}]");
                } else {
                    println!("  {plat}:{name}");
                }
            }
        }
    }
    Ok(0)
}

// ─────────────────────────────── logs ────────────────────────────────────────

/// `hermes logs` — Hermes-Logdateien anzeigen/filtern.
///
/// Real Backend: liest echte Logdateien unter `<home>/logs/` (tail, follow, level/session/since/
/// component-Filter). Der Rust-Fork schreibt aktuell noch keine Logdateien → die repräsentative
/// Aufrufe melden ehrlich "Log-Datei nicht gefunden" (G1); sobald Logs existieren, greift der volle
/// Tail-/Follow-Pfad.
pub fn cmd_logs(
    log_name: Option<String>,
    lines: usize,
    follow: bool,
    level: Option<String>,
    session: Option<String>,
    since: Option<String>,
    component: Option<String>,
) -> Result<i32> {
    let name = log_name.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).unwrap_or_else(|| "agent".into());

    if name == "list" {
        return cmd_logs_list();
    }

    // Filename auflösen.
    let filename = match LOG_FILES.iter().find(|(n, _)| *n == name).map(|(_, f)| *f) {
        Some(f) => f,
        None => {
            eprintln!(
                "Unbekanntes Log: '{name}'. Verfügbar: {}",
                LOG_FILES.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
            );
            return Ok(1);
        }
    };

    // Filter validieren.
    let min_level = match &level {
        Some(l) => {
            let up = l.to_uppercase();
            if level_rank(&up).is_none() {
                eprintln!("Ungültiges --level: '{l}'. Verwende DEBUG, INFO, WARNING, ERROR oder CRITICAL.");
                return Ok(1);
            }
            Some(up)
        }
        None => None,
    };

    let since_dt = match &since {
        Some(s) => {
            let secs = parse_since_secs(s).ok_or_else(|| {
                eprintln!("Ungültiger --since-Wert: '{s}'. Verwende z. B. '1h', '30m', '2d'.");
                std::io::Error::other("bad since")
            })?;
            Some(chrono::Utc::now() - chrono::Duration::seconds(secs))
        }
        None => None,
    };

    let component_prefixes: Option<Vec<String>> = match &component {
        Some(c) => {
            let lower = c.to_lowercase();
            match COMPONENT_PREFIXES.iter().find(|(n, _)| *n == lower).map(|(_, p)| p.iter().map(|s| s.to_string()).collect::<Vec<_>>()) {
                Some(p) => Some(p),
                None => {
                    eprintln!(
                        "Unbekannte Komponente: '{c}'. Verfügbar: {}",
                        COMPONENT_PREFIXES.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
                    );
                    return Ok(1);
                }
            }
        }
        None => None,
    };

    let log_path = logs_dir().join(filename);
    if !log_path.exists() {
        eprintln!("Log-Datei nicht gefunden: {}", log_path.display());
        eprintln!("(Logs werden angelegt, wenn Hermes läuft — z. B. 'hermes chat'. Der Rust-Fork schreibt aktuell noch keine Logdateien.)");
        return Ok(1);
    }

    let has_filters = min_level.is_some() || session.is_some() || since_dt.is_some() || component_prefixes.is_some();
    let raw = read_last_n_lines(&log_path, if has_filters { lines.saturating_mul(20).max(2000) } else { lines });

    // Filter anwenden (stateful: unstamped continuation lines übernehmen das Urteil der Zeile oben).
    let mut carry: Option<bool> = None;
    let filtered: Vec<String> = raw
        .into_iter()
        .filter(|line| {
            if line_has_timestamp(line) {
                carry = Some(matches_filters(
                    line,
                    min_level.as_deref(),
                    session.as_deref(),
                    since_dt,
                    component_prefixes.as_deref(),
                ));
            } else if carry.is_none() {
                let timed = since_dt.is_some() || min_level.is_some();
                carry = Some(!timed && matches_filters(line, min_level.as_deref(), session.as_deref(), None, component_prefixes.as_deref()));
            }
            carry.unwrap_or(false)
        })
        .collect();

    let shown: Vec<&String> = filtered.iter().rev().take(lines).collect();

    // Header.
    let mut filter_parts: Vec<String> = Vec::new();
    if let Some(l) = &min_level {
        filter_parts.push(format!("level>{l}"));
    }
    if let Some(s) = &session {
        filter_parts.push(format!("session={s}"));
    }
    if let Some(c) = &component {
        filter_parts.push(format!("component={c}"));
    }
    if let Some(s) = &since {
        filter_parts.push(format!("since={s}"));
    }
    let filter_desc = if filter_parts.is_empty() { String::new() } else { format!(" [{}]", filter_parts.join(", ")) };
    let mode = if follow { "Ctrl+C zum Stoppen" } else { &format!("letzte {lines}") };
    println!("--- {}{filter_desc} ({mode}) ---", log_path.display());

    for line in shown.iter().rev() {
        println!("{line}");
    }

    if follow {
        follow_log(&log_path, min_level.as_deref(), session.as_deref(), since_dt, component_prefixes.as_deref())?;
    }
    Ok(0)
}

/// `hermes logs list` — verfügbare Logdateien mit Größe/Alter.
fn cmd_logs_list() -> Result<i32> {
    let dir = logs_dir();
    if !dir.is_dir() {
        println!("Kein Log-Verzeichnis unter {}/", dir.display());
        return Ok(0);
    }
    println!("Logdateien in {}/:", dir.display());
    let mut entries: Vec<PathBuf> = dir
        .read_dir()
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("log"))
        .collect();
    entries.sort();

    if entries.is_empty() {
        println!("  (noch keine Logdateien — 'hermes chat' ausführen, um Logs zu erzeugen)");
        return Ok(0);
    }
    let now = chrono::Utc::now();
    for p in &entries {
        if let Ok(meta) = std::fs::metadata(p) {
            let size = meta.len();
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
            let age = mtime.map(|mt| now.timestamp() - mt as i64).unwrap_or(0);
            println!("  {:<28} {:>9}   {}", p.file_name().and_then(|s| s.to_str()).unwrap_or("?"), size_label(size), age_label(age));
        }
    }
    Ok(0)
}

fn read_last_n_lines(path: &Path, n: usize) -> Vec<String> {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    if lines.len() <= n {
        return lines;
    }
    lines[lines.len() - n..].to_vec()
}

fn line_has_timestamp(line: &str) -> bool {
    // "2026-04-05 22:35:00" oder ISO "2026-09-29T21:36:18".
    let bytes = line.as_bytes();
    if bytes.len() < 19 {
        return false;
    }
    (bytes[4] == b'-' || bytes[4] == b'T')
        && bytes[0].is_ascii_digit()
        && bytes[8].is_ascii_digit()
}

fn matches_filters(
    line: &str,
    min_level: Option<&str>,
    session: Option<&str>,
    since: Option<chrono::DateTime<chrono::Utc>>,
    component_prefixes: Option<&[String]>,
) -> bool {
    if let Some(since_dt) = since
        && let Some(ts) = parse_line_timestamp(line) {
            // Naive Vergleich über Unix-Sekunden (lokale Zeitstempel in den Logs).
            if ts < since_dt.naive_local() {
                return false;
            }
        }
    if let Some(min_l) = min_level
        && let Some(lvl) = extract_level(line)
            && level_rank(&lvl).unwrap_or(0) < level_rank(min_l).unwrap_or(0) {
                return false;
            }
    if let Some(sess) = session
        && !line.contains(sess) {
            return false;
        }
    if let Some(prefixes) = component_prefixes {
        match extract_logger_name(line) {
            Some(name) => {
                if !prefixes.iter().any(|p| name.starts_with(p.as_str())) {
                    return false;
                }
            }
            None => return false,
        }
    }
    true
}

fn extract_level(line: &str) -> Option<String> {
    for lvl in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] {
        if line.contains(&format!(" {lvl} ")) || line.ends_with(lvl) {
            return Some(lvl.to_string());
        }
    }
    None
}

fn extract_logger_name(line: &str) -> Option<String> {
    // Token vor ":" nach Level + optionalem "[session]"-Tag, z. B. "INFO gateway.run:".
    let after_level = line.split_whitespace().find(|tok| matches!(*tok, "DEBUG" | "INFO" | "WARNING" | "ERROR" | "CRITICAL"))?;
    let rest = line.split(after_level).nth(1)?;
    // Optionalen "[...]"-Tag überspringen.
    let rest = rest.trim_start();
    let rest = if rest.starts_with('[') {
        {
            let i = rest.find("]")?;
            &rest[i + 1..]
        }
    } else {
        rest
    };
    let name = rest.trim_start().split(':').next()?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn parse_line_timestamp(line: &str) -> Option<chrono::NaiveDateTime> {
    // Ersten "YYYY-MM-DD[ T]HH:MM:SS" im String suchen (UTF-8-sicher).
    let bytes = line.as_bytes();
    for i in 0..bytes.len().saturating_sub(18) {
        if bytes[i].is_ascii_digit()
            && (i + 19 <= bytes.len())
            && line.is_char_boundary(i)
            && line.is_char_boundary(i + 19)
        {
            let chunk = &line[i..i + 19];
            if (chunk.as_bytes()[4] == b'-' || chunk.as_bytes()[4] == b'T')
                && chunk.as_bytes()[13].is_ascii_digit()
                && let Ok(dt) = chrono::NaiveDateTime::parse_from_str(chunk.replace('T', " ").as_str(), "%Y-%m-%d %H:%M:%S") {
                    return Some(dt);
                }
        }
    }
    None
}

fn parse_since_secs(s: &str) -> Option<i64> {
    let s = s.trim().to_lowercase();
    let mut chars = s.chars();
    let num: String = chars.by_ref().filter(|c| c.is_ascii_digit()).collect();
    if num.is_empty() {
        return None;
    }
    let n: i64 = num.parse().ok()?;
    match chars.next()? {
        's' => Some(n),
        'm' => Some(n * 60),
        'h' => Some(n * 3600),
        'd' => Some(n * 86400),
        _ => None,
    }
}

fn size_label(size: u64) -> String {
    if size < 1024 {
        format!("{size}B")
    } else if size < 1024 * 1024 {
        format!("{:.1}KB", size as f64 / 1024.0)
    } else {
        format!("{:.1}MB", size as f64 / (1024.0 * 1024.0))
    }
}

fn age_label(age_secs: i64) -> String {
    if age_secs < 60 {
        "gerade eben".into()
    } else if age_secs < 3600 {
        format!("vor {}m", age_secs / 60)
    } else if age_secs < 86400 {
        format!("vor {}h", age_secs / 3600)
    } else {
        "älter".into()
    }
}

fn follow_log(
    path: &Path,
    min_level: Option<&str>,
    session: Option<&str>,
    since: Option<chrono::DateTime<chrono::Utc>>,
    component_prefixes: Option<&[String]>,
) -> Result<()> {
    use std::io::{BufRead, BufReader, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    // An Ende springen.
    file.seek(SeekFrom::End(0))?;
    let reader = BufReader::new(file);
    println!();
    for line in reader.lines() {
        match line {
            Ok(l) => {
                if matches_filters(&l, min_level, session, since, component_prefixes) {
                    println!("{l}");
                    use std::io::Write as _;
                    let _ = std::io::stdout().flush();
                } else {
                    // Kurze Pause, wenn keine neue Zeile.
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
            Err(_) => break,
        }
    }
    Ok(())
}

// ─────────────────────────────── prompt-size ─────────────────────────────────

/// `hermes prompt-size` — Byte-Aufschlüsselung von System-Prompt + Tool-Schemas.
///
/// Real Backend (A-15a): nutzt den echten Prompt-Builder (`AgentLoop::get_system_prompt`) und die
/// plattformgefilterte Tool-Schema-Liste (`AgentLoop::get_tools_schema_for_platform`) unter
/// Berücksichtigung der aktiven StateDb-Konfiguration → die Zahlen entsprechen exakt dem, was für
/// die gewählte Plattform auf dem Draht landet.
pub fn cmd_prompt_size(db: &std::sync::Arc<StateDb>, platform: &str, json_flag: bool) -> Result<i32> {
    use hermes_agent::AgentLoop;

    let agent = AgentLoop::new(std::sync::Arc::clone(db));
    let system_prompt_text = agent.get_system_prompt();
    let configs = db.get_all_configs().unwrap_or_default();
    let unfiltered_count = AgentLoop::get_tools_schema().len();
    let tools_schema = AgentLoop::get_tools_schema_for_platform(Some(platform), &configs);

    let sp_chars = system_prompt_text.chars().count();
    let sp_bytes = system_prompt_text.len(); // UTF-8 bytes

    // Memory-Block (attributable Sub-Block des System-Prompts).
    let memory_bytes: usize = hermes_state::StateDb::active_profile_file("MEMORY.md")
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len() as usize)
        .unwrap_or(0);

    // Tool-Schemas (echte JSON-Bytes + gefilterte & ungefilterte Anzahl).
    let tools_json = serde_json::to_string(&tools_schema).unwrap_or_default();
    let tools_bytes = tools_json.len();
    let tools_count = tools_schema.len();

    // Skills-Index: SKILL.md on-disk read cost (separat vom System-Prompt).
    let skills = collect_skills_index();

    if json_flag {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "platform": platform,
                "system_prompt": { "chars": sp_chars, "bytes": sp_bytes },
                "memory": { "bytes": memory_bytes },
                "skills_index": { "count": skills.count, "skill_md_bytes": skills.total_bytes },
                "tools": {
                    "count": tools_count,
                    "unfiltered_count": unfiltered_count,
                    "json_bytes": tools_bytes,
                },
            }))?
        );
        return Ok(0);
    }

    println!(
        "{}",
        format!("Prompt-Größe (platform={platform})").bold()
    );
    println!();
    println!(
        "  System-Prompt gesamt : {:>9} B  ({}, {} chars)",
        sp_bytes, fmt_kb(sp_bytes), sp_chars
    );
    println!();
    println!("  Wichtige Blöcke:");
    println!("    memory (MEMORY.md)   : {:>9} B  ({})", memory_bytes, fmt_kb(memory_bytes));
    println!(
        "    skills-Index         : {:>4} Skills, {} SKILL.md on-disk",
        skills.count, size_label(skills.total_bytes)
    );
    println!();
    println!(
        "  Tool-Schemas         : {:>9} B  ({}, {} / {} Tools aktiv)",
        tools_bytes, fmt_kb(tools_bytes), tools_count, unfiltered_count
    );
    if !skills.entries.is_empty() {
        println!();
        println!("  Skills nach Größe (SKILL.md on-disk = Lese-Kosten):");
        for (name, bytes) in skills.entries.iter().take(20) {
            let name_disp: String = name.chars().take(28).collect();
            println!("    {:<30} {:>9} B", name_disp, bytes);
        }
        if skills.count > 20 {
            println!("    … und {} weitere (--json für die volle Liste)", skills.count - 20);
        }
    }
    Ok(0)
}

struct SkillsIndex {
    count: usize,
    total_bytes: u64,
    entries: Vec<(String, u64)>,
}

/// Scannt das Skills-Verzeichnis nach SKILL.md-Dateien (on-disk read cost).
fn collect_skills_index() -> SkillsIndex {
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("skills")];
    if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
        candidates.push(PathBuf::from(v));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("rusty-hermes").join("skills"));
    } else if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        candidates.push(PathBuf::from(home).join(".hermes").join("skills"));
    }

    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    for dir in &candidates {
        if !dir.is_dir() {
            continue;
        }
        walk_skills(dir, &mut seen, 0);
    }
    let total_bytes: u64 = seen.values().sum();
    let mut entries: Vec<(String, u64)> = seen.into_iter().collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    SkillsIndex { count: entries.len(), total_bytes, entries }
}

fn walk_skills(dir: &Path, seen: &mut BTreeMap<String, u64>, depth: usize) {
    const MAX_DEPTH: usize = 32;
    if depth >= MAX_DEPTH {
        return;
    }
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_skills(&p, seen, depth + 1);
        } else if meta.is_file() && p.file_name().and_then(|s| s.to_str()) == Some("SKILL.md") {
            let name = p
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("?")
                .to_string();
            seen.entry(name).or_insert(meta.len());
        }
    }
}

fn fmt_kb(n: usize) -> String {
    format!("{:.1} KB", n as f64 / 1024.0)
}

// ─────────────────────────────── login (hidden, deprecated) ──────────────────

/// `hermes login` — veraltetes Alias-Kommando (Upstream-Parität: hidden in --help).
///
/// Upstream registriert `login` OHNE `help=` (damit es aus `hermes --help` verschwindet); der
/// Handler druckt nur eine Deprecation-Meldung und beendet mit Exit 0. Alle Flags werden akzeptiert,
/// aber ignoriert — exakt wie Upstream.
#[allow(clippy::too_many_arguments)]
pub fn cmd_login(
    _provider: Option<String>,
    _portal_url: Option<String>,
    _inference_url: Option<String>,
    _client_id: Option<String>,
    _scope: Option<String>,
    _no_browser: bool,
    _timeout: f64,
    _ca_bundle: Option<PathBuf>,
    _insecure: bool,
) -> Result<i32> {
    println!(
        "Das Kommando 'hermes login' ist veraltet.\nNutze 'hermes auth' für Credentials,\n'hermes model' für den Provider oder 'hermes setup' für die Vollkonfiguration."
    );
    Ok(0)
}

// ─────────────────────────────── small trait helper ──────────────────────────

trait IfEmptyOrDefault {
    fn if_empty_or_default(self) -> String;
}
impl IfEmptyOrDefault for String {
    fn if_empty_or_default(self) -> String {
        if self.is_empty() { "(keine)".into() } else { self }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_whatsapp_validates_mode_and_persists_configs() {
        let db = StateDb::open_in_memory().unwrap();
        assert!(
            cmd_whatsapp(&db, Some("invalid-mode".into()), None, false, false).is_err(),
            "invalid mode must error"
        );
        assert_eq!(
            cmd_whatsapp(
                &db,
                Some("self-chat".into()),
                Some("+49123,+49456".into()),
                true,
                false,
            )
            .unwrap(),
            0
        );
        assert_eq!(db.get_config("whatsapp.mode").unwrap().as_deref(), Some("self-chat"));
        assert_eq!(db.get_config("whatsapp.enabled").unwrap().as_deref(), Some("true"));
    }

    #[test]
    fn cmd_whatsapp_cloud_writes_access_token_and_all_16_platforms_resolve() {
        let db = StateDb::open_in_memory().unwrap();
        assert_eq!(
            cmd_whatsapp_cloud(
                &db,
                Some("meta-tok-123".into()),
                Some("pn-999".into()),
                Some("app-sec".into()),
                Some("ver-tok".into()),
                Some("https://example.org/wh".into()),
                true,
                false,
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.get_config("whatsapp_cloud.access_token").unwrap().as_deref(),
            Some("meta-tok-123")
        );
        assert_eq!(
            db.get_config("whatsapp_cloud.phone_number_id").unwrap().as_deref(),
            Some("pn-999")
        );

        let mut map = std::collections::HashMap::new();
        for (k, v) in [
            ("telegram.bot_token", "1"),
            ("discord.bot_token", "1"),
            ("slack.bot_token", "1"),
            ("matrix.access_token", "1"),
            ("signal.api_url", "http://127.0.0.1:8080"),
            ("email.username", "a@b.c"),
            ("whatsapp.bridge_url", "http://127.0.0.1:3001"),
            ("whatsapp_cloud.access_token", "1"),
            ("teams.app_id", "1"),
            ("google_chat.access_token", "1"),
            ("irc.server", "irc.example.org"),
            ("line.channel_access_token", "1"),
            ("mattermost.token", "1"),
            ("ntfy.topic", "alerts"),
            ("bluebubbles.password", "pw"),
            ("simplex.ws_url", "ws://127.0.0.1:5225"),
        ] {
            map.insert(k.to_string(), v.to_string());
        }
        let names: Vec<&str> = configured_platforms(&map).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names.len(), 16);
        assert!(names.contains(&"whatsapp_cloud"));
        assert!(names.contains(&"simplex"));

        assert_eq!(
            parse_send_target("simplex:contact:42"),
            ("simplex".to_string(), Some("contact:42".to_string()))
        );
        assert_eq!(
            parse_send_target("whatsapp-cloud:49170123456"),
            ("whatsapp_cloud".to_string(), Some("49170123456".to_string()))
        );
        assert_eq!(
            parse_send_target("telegram:12345:99"),
            ("telegram".to_string(), Some("12345".to_string()))
        );
    }

    #[test]
    fn level_rank_fmt_kb_and_deprecated_login() {
        assert_eq!(level_rank("DEBUG"), Some(0));
        assert_eq!(level_rank("ERROR"), Some(3));
        assert_eq!(level_rank("NOPE"), None);
        assert_eq!(fmt_kb(2048), "2.0 KB");
        assert_eq!(
            cmd_login(None, None, None, None, None, true, 1.0, None, false).unwrap(),
            0
        );
    }
}
